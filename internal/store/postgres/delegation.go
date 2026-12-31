package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const grantColumns = `id, workspace_id, root_grant_id, parent_grant_id, parent_principal_id, parent_principal_type,
	child_subject, depth, token_hash, allowed_tools_json, allowed_perms_json, resource_scope_json,
	single_use, max_uses, use_count, consumed_at, revoked_at, revoked_reason, expires_at, created_at`

const receiptColumns = `id, workspace_id, grant_id, root_grant_id, parent_grant_id, parent_identity, child_identity,
	event_type, tool_name, attenuated_scope_json, outcome, reason, governance_seq, receipt_hash, created_at`

type delegationReader struct {
	querier
	lock bool
}

func (q delegationReader) locking(clause string) string {
	if q.lock {
		return clause
	}
	return ""
}

func (s *PostgresStore) GetOAuthTokenByID(ctx context.Context, tokenID string) (*models.OAuthToken, error) {
	return delegationReader{querier: s.db}.GetOAuthTokenByID(ctx, tokenID)
}

func (q delegationReader) GetOAuthTokenByID(ctx context.Context, tokenID string) (*models.OAuthToken, error) {
	return authTokenOrNotFound(q.QueryRowContext(ctx, `SELECT `+authOAuthTokenColumns+`
		FROM oauth_tokens WHERE id = $1 AND token_hash <> ''`+q.locking(" FOR SHARE"), tokenID))
}

func (s *PostgresStore) GetAPIKeyByID(ctx context.Context, workspaceID, keyID string) (*models.APIKey, error) {
	return delegationReader{querier: s.db}.GetAPIKeyByID(ctx, workspaceID, keyID)
}

func (q delegationReader) GetAPIKeyByID(ctx context.Context, workspaceID, keyID string) (*models.APIKey, error) {
	k, err := authScanAPIKey(q.QueryRowContext(ctx, `SELECT `+authAPIKeyColumns+`
		FROM api_keys WHERE workspace_id = $1 AND id = $2 AND key_hash <> ''`+q.locking(" FOR SHARE"), workspaceID, keyID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &k, nil
}

func (q delegationReader) GetWorkspaceMember(ctx context.Context, workspaceID, userID string) (*models.WorkspaceMember, error) {
	m, err := authScanWorkspaceMember(q.QueryRowContext(ctx, `SELECT `+authMemberColumns+` FROM workspace_members wm
		JOIN users u ON u.id = wm.user_id JOIN workspace_roles wr ON wr.id = wm.role_id AND wr.workspace_id = wm.workspace_id
		WHERE wm.workspace_id = $1 AND wm.user_id = $2`+q.locking(" FOR SHARE"), workspaceID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &m, nil
}

func (q delegationReader) IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error) {
	return isSCIMDeniedQ(ctx, q, workspaceID, userID, email)
}

func scanDelegatedGrant(row rowScanner) (*models.DelegatedGrant, error) {
	var g models.DelegatedGrant
	var parent, consumed, revoked sql.NullString
	var tools, perms, scope, expires, created string
	err := row.Scan(&g.ID, &g.WorkspaceID, &g.RootGrantID, &parent, &g.ParentPrincipalID, &g.ParentPrincipalType,
		&g.ChildSubject, &g.Depth, &g.TokenHash, &tools, &perms, &scope, &g.SingleUse, &g.MaxUses,
		&g.UseCount, &consumed, &revoked, &g.RevokedReason, &expires, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	if json.Unmarshal([]byte(tools), &g.AllowedTools) != nil || json.Unmarshal([]byte(perms), &g.AllowedPerms) != nil ||
		json.Unmarshal([]byte(scope), &g.ResourceScope) != nil {
		return nil, errors.New("invalid delegation scope")
	}
	g.ParentGrantID = parent.String
	g.ConsumedAt, g.RevokedAt = parseNullTime(consumed), parseNullTime(revoked)
	g.ExpiresAt, g.CreatedAt = parseTime(expires), parseTime(created)
	return &g, nil
}

func (s *PostgresStore) GetDelegatedGrant(ctx context.Context, workspaceID, grantID string) (*models.DelegatedGrant, error) {
	return delegationReader{querier: s.db}.GetDelegatedGrant(ctx, workspaceID, grantID)
}

func (q delegationReader) GetDelegatedGrant(ctx context.Context, workspaceID, grantID string) (*models.DelegatedGrant, error) {
	return scanDelegatedGrant(q.QueryRowContext(ctx, `SELECT `+grantColumns+` FROM delegated_grants
		WHERE workspace_id = $1 AND id = $2`+q.locking(" FOR UPDATE"), workspaceID, grantID))
}

func (s *PostgresStore) GetDelegatedGrantByTokenHash(ctx context.Context, tokenHash string) (*models.DelegatedGrant, error) {
	return scanDelegatedGrant(s.db.QueryRowContext(ctx, `SELECT `+grantColumns+`
		FROM delegated_grants WHERE token_hash = $1 AND token_hash <> ''`, tokenHash))
}

func scanDelegationReceipt(row rowScanner) (*models.DelegationReceipt, error) {
	var r models.DelegationReceipt
	var parent sql.NullString
	var scope, created string
	err := row.Scan(&r.ID, &r.WorkspaceID, &r.GrantID, &r.RootGrantID, &parent, &r.ParentIdentity, &r.ChildIdentity,
		&r.EventType, &r.ToolName, &scope, &r.Outcome, &r.Reason, &r.GovernanceSeq, &r.ReceiptHash, &created)
	if err != nil {
		return nil, SanitizeError(err)
	}
	if err := json.Unmarshal([]byte(scope), &r.AttenuatedScope); err != nil {
		return nil, errors.New("invalid delegation receipt scope")
	}
	r.ParentGrantID, r.CreatedAt = parent.String, parseTime(created)
	return &r, nil
}

func delegationRows[T any](ctx context.Context, q querier, scan func(rowScanner) (*T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, rebind(query), args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, SanitizeError(rows.Err())
}

type delegationFilter struct{ column, value string }

func delegationPage(query string, args []any, limit, offset int, filters []delegationFilter) (string, []any) {
	for _, f := range filters {
		if f.value != "" {
			query += ` AND ` + f.column + ` = ?`
			args = append(args, f.value)
		}
	}
	if limit <= 0 {
		limit = 100
	}
	return query + ` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, append(args, min(limit, 1000), max(offset, 0))
}

func (s *PostgresStore) ListDelegatedGrants(ctx context.Context, workspaceID string, f store.DelegatedGrantFilter) ([]models.DelegatedGrant, error) {
	query := `SELECT ` + grantColumns + ` FROM delegated_grants dg WHERE dg.workspace_id = ?`
	args := []any{workspaceID}
	if f.ActiveOnly {
		stamp := formatTime(resolveCredentialNow(nil, f.Now))
		query += ` AND dg.revoked_at IS NULL AND dg.expires_at > ? AND dg.use_count < dg.max_uses
			AND NOT EXISTS (
				WITH RECURSIVE anc(parent_grant_id, revoked_at, expires_at, use_count, max_uses, step) AS (
					SELECT dg.parent_grant_id, dg.revoked_at, dg.expires_at, dg.use_count, dg.max_uses, 0
					UNION ALL
					SELECT p.parent_grant_id, p.revoked_at, p.expires_at, p.use_count, p.max_uses, a.step + 1
					FROM delegated_grants p JOIN anc a ON p.id = a.parent_grant_id
					WHERE p.workspace_id = dg.workspace_id AND a.step < 16
				)
				SELECT 1 FROM anc WHERE revoked_at IS NOT NULL OR expires_at <= ? OR use_count >= max_uses
			)`
		args = append(args, stamp, stamp)
	}
	query, args = delegationPage(query, args, f.Limit, f.Offset, []delegationFilter{
		{"root_grant_id", f.RootGrantID}, {"parent_grant_id", f.ParentGrantID},
		{"parent_principal_id", f.ParentPrincipalID}, {"parent_principal_type", f.ParentPrincipalType},
		{"child_subject", f.ChildSubject},
	})
	return delegationRows(ctx, s.db, scanDelegatedGrant, query, args...)
}

func (s *PostgresStore) ListDelegationReceipts(ctx context.Context, workspaceID string, f store.DelegationReceiptFilter) ([]models.DelegationReceipt, error) {
	query, args := delegationPage(`SELECT `+receiptColumns+` FROM delegation_receipts WHERE workspace_id = ?`,
		[]any{workspaceID}, f.Limit, f.Offset, []delegationFilter{
			{"grant_id", f.GrantID}, {"root_grant_id", f.RootGrantID}, {"parent_grant_id", f.ParentGrantID},
			{"parent_identity", f.ParentIdentity}, {"child_identity", f.ChildIdentity}, {"event_type", f.EventType},
			{"tool_name", f.ToolName}, {"outcome", f.Outcome},
		})
	return delegationRows(ctx, s.db, scanDelegationReceipt, query, args...)
}

func appendDelegationReceipt(ctx context.Context, tx *sql.Tx, r models.DelegationReceipt, build store.DelegationAuditBuilder) (*models.DelegationReceipt, *store.GovernanceAuditAppendResult, error) {
	if build == nil {
		return nil, nil, errors.New("delegation governance audit builder is required")
	}
	r.GovernanceSeq, r.ReceiptHash = 0, ""
	params, err := build(r)
	if err != nil {
		return nil, nil, err
	}
	if params.WorkspaceID != r.WorkspaceID {
		return nil, nil, store.ErrForbidden
	}
	audit, err := appendGovernanceAuditTx(ctx, tx, params)
	if err != nil {
		return nil, nil, err
	}
	r.GovernanceSeq = audit.Entry.Seq
	r.ReceiptHash = models.ComputeDelegationReceiptHash(r)
	if r.ReceiptHash == "" || r.ID == "" || r.WorkspaceID == "" || r.GrantID == "" {
		return nil, nil, errors.New("invalid delegation receipt")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO delegation_receipts (`+receiptColumns+`)
		VALUES ($1,$2,$3,$4,NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		r.ID, r.WorkspaceID, r.GrantID, r.RootGrantID, r.ParentGrantID, r.ParentIdentity, r.ChildIdentity,
		r.EventType, r.ToolName, encodeJSON(r.AttenuatedScope), r.Outcome, r.Reason, r.GovernanceSeq, r.ReceiptHash, formatTime(r.CreatedAt))
	if err != nil {
		return nil, nil, SanitizeError(err)
	}
	return &r, audit, nil
}

func (s *PostgresStore) withDelegationTx(ctx context.Context, workspaceID string, fn func(*sql.Tx) error) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		// Serialize tree changes with membership and SCIM edits before reading any ancestors.
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s *PostgresStore) RecordDelegationReceipt(ctx context.Context, p store.RecordDelegationReceiptParams) (*models.DelegationReceipt, *store.GovernanceAuditAppendResult, error) {
	var receipt *models.DelegationReceipt
	var audit *store.GovernanceAuditAppendResult
	err := s.withDelegationTx(ctx, p.Receipt.WorkspaceID, func(tx *sql.Tx) error {
		var err error
		receipt, audit, err = appendDelegationReceipt(ctx, tx, p.Receipt, p.BuildAudit)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return receipt, audit, nil
}

func (s *PostgresStore) CreateDelegatedGrant(ctx context.Context, p store.CreateDelegatedGrantParams) (*models.DelegatedGrant, *models.DelegationReceipt, *store.GovernanceAuditAppendResult, error) {
	g := p.Grant
	var receipt *models.DelegationReceipt
	var audit *store.GovernanceAuditAppendResult
	err := s.withDelegationTx(ctx, g.WorkspaceID, func(tx *sql.Tx) error {
		now := resolveCredentialNow(p.NowFunc, time.Time{})
		if !now.Before(g.ExpiresAt) || g.ExpiresAt.After(now.Add(models.MaxDelegationTTL)) {
			return store.ErrDelegationTTLExceeded
		}
		if g.TokenHash == "" || g.ChildSubject == "" || g.MaxUses < 1 || g.MaxUses > models.MaxDelegationUses ||
			(g.SingleUse && g.MaxUses != 1) || g.UseCount != 0 || g.RevokedAt != nil || g.ConsumedAt != nil {
			return store.ErrForbidden
		}
		reader := delegationReader{querier: tx, lock: true}
		chain, err := store.DelegationChain(ctx, reader, g)
		if err != nil {
			return err
		}
		for _, ancestor := range chain[1:] {
			if ancestor.DenyReason(now) != "" || g.MaxUses > ancestor.MaxUses-ancestor.UseCount {
				return store.ErrDelegationScopeEscalation
			}
		}
		if err := store.CheckDelegationRoot(ctx, reader, chain[len(chain)-1], now); err != nil {
			return err
		}
		g.CreatedAt = now
		_, err = tx.ExecContext(ctx, `INSERT INTO delegated_grants (`+grantColumns+`)
			VALUES ($1,$2,$3,NULLIF($4,''),$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,0,NULL,NULL,'',$15,$16)`,
			g.ID, g.WorkspaceID, g.RootGrantID, g.ParentGrantID, g.ParentPrincipalID, g.ParentPrincipalType,
			g.ChildSubject, g.Depth, g.TokenHash, encodeJSON(g.AllowedTools), encodeJSON(g.AllowedPerms), encodeJSON(g.ResourceScope),
			g.SingleUse, g.MaxUses, formatTime(g.ExpiresAt), formatTime(g.CreatedAt))
		if err != nil {
			return mapConflict(err)
		}
		r := store.NewDelegationReceipt(g, models.DelegationEventMinted, "", "", now)
		receipt, audit, err = appendDelegationReceipt(ctx, tx, r, p.BuildAudit)
		return err
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return &g, receipt, audit, nil
}

func consumeGrantChain(ctx context.Context, tx *sql.Tx, grant models.DelegatedGrant, now time.Time) (string, error) {
	reader := delegationReader{querier: tx, lock: true}
	chain, err := store.DelegationChain(ctx, reader, grant)
	if err == nil {
		err = store.CheckDelegationRoot(ctx, reader, chain[len(chain)-1], now)
	}
	if err != nil {
		if errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrNotFound) ||
			errors.Is(err, store.ErrDelegationScopeEscalation) || errors.Is(err, store.ErrDelegationTTLExceeded) {
			return "invalid parent", nil
		}
		return "", err
	}
	// All rows are locked, so an inactive ancestor can deny the use before any counter changes.
	for _, g := range chain {
		if reason := g.DenyReason(now); reason != "" {
			if g.ID != grant.ID {
				reason = "ancestor " + reason
			}
			return reason, nil
		}
	}
	stamp := formatTime(now)
	for _, g := range chain {
		n, err := rowsAffected(tx.ExecContext(ctx, `UPDATE delegated_grants SET use_count = use_count + 1,
			consumed_at = CASE WHEN use_count + 1 >= max_uses THEN $1 ELSE consumed_at END
			WHERE id = $2 AND workspace_id = $3 AND revoked_at IS NULL AND expires_at > $1
			AND use_count < max_uses AND (NOT single_use OR use_count = 0)`, stamp, g.ID, g.WorkspaceID))
		if err != nil {
			return "", err
		}
		if n != 1 {
			return "", store.ErrConflict
		}
	}
	return "", nil
}

func (s *PostgresStore) ConsumeDelegatedGrant(ctx context.Context, p store.ConsumeDelegatedGrantParams) (*store.ConsumeDelegatedGrantResult, error) {
	var result store.ConsumeDelegatedGrantResult
	err := s.withDelegationTx(ctx, p.WorkspaceID, func(tx *sql.Tx) error {
		reader := delegationReader{querier: tx, lock: true}
		g, err := reader.GetDelegatedGrant(ctx, p.WorkspaceID, p.GrantID)
		if err != nil {
			return err
		}
		now := resolveCredentialNow(p.NowFunc, time.Time{})
		reason, err := consumeGrantChain(ctx, tx, *g, now)
		if err != nil {
			return err
		}
		event := models.DelegationEventConsumed
		if reason != "" {
			event = models.DelegationEventDenied
		}
		result.Consumed, result.DenyReason = reason == "", reason
		r := store.NewDelegationReceipt(*g, event, p.ToolName, reason, now)
		result.Receipt, result.AuditResult, err = appendDelegationReceipt(ctx, tx, r, p.BuildAudit)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) RevokeDelegatedGrant(ctx context.Context, p store.RevokeDelegatedGrantParams) (*store.RevokeDelegatedGrantResult, error) {
	if p.GrantID == "" {
		return nil, store.ErrNotFound
	}
	return s.revokeDelegationTree(ctx, p, "", "")
}

func (s *PostgresStore) RevokeDelegatedGrantsByParentPrincipal(ctx context.Context, p store.RevokeDelegatedGrantsByPrincipalParams) (*store.RevokeDelegatedGrantResult, error) {
	if p.ParentPrincipalType == "" || p.ParentPrincipalID == "" {
		return nil, store.ErrForbidden
	}
	return s.revokeDelegationTree(ctx, store.RevokeDelegatedGrantParams{
		WorkspaceID: p.WorkspaceID, Reason: p.Reason, BuildAudit: p.BuildAudit, NowFunc: p.NowFunc,
	}, p.ParentPrincipalType, p.ParentPrincipalID)
}

func (s *PostgresStore) revokeDelegationTree(ctx context.Context, p store.RevokeDelegatedGrantParams, principalType, principalID string) (*store.RevokeDelegatedGrantResult, error) {
	var result store.RevokeDelegatedGrantResult
	err := s.withDelegationTx(ctx, p.WorkspaceID, func(tx *sql.Tx) error {
		result = store.RevokeDelegatedGrantResult{}
		selector := `id = ?`
		args := []any{p.WorkspaceID, p.GrantID}
		if p.GrantID == "" {
			selector = `parent_principal_type = ? AND parent_principal_id = ?`
			args = []any{p.WorkspaceID, principalType, principalID}
		}
		grants, err := delegationRows(ctx, tx, scanDelegatedGrant, `WITH RECURSIVE tree(id, step) AS (
			SELECT id, 0 FROM delegated_grants WHERE workspace_id = ? AND `+selector+`
			UNION ALL SELECT g.id, t.step + 1 FROM delegated_grants g JOIN tree t ON g.parent_grant_id = t.id
			WHERE g.workspace_id = ? AND t.step < 16
		) SELECT `+grantColumns+` FROM delegated_grants WHERE workspace_id = ? AND id IN (SELECT id FROM tree)
		ORDER BY depth, id FOR UPDATE`, append(args, p.WorkspaceID, p.WorkspaceID)...)
		if err != nil {
			return err
		}
		if len(grants) == 0 && p.GrantID != "" {
			return store.ErrNotFound
		}
		now := resolveCredentialNow(p.NowFunc, time.Time{})
		for _, g := range grants {
			if g.RevokedAt != nil {
				continue
			}
			if err := notFoundIfEmpty(tx.ExecContext(ctx, `UPDATE delegated_grants SET revoked_at = $1, revoked_reason = $2
				WHERE workspace_id = $3 AND id = $4 AND revoked_at IS NULL`, formatTime(now), p.Reason, p.WorkspaceID, g.ID)); err != nil {
				return err
			}
			event := models.DelegationEventCascadeRevoked
			if g.ID == p.GrantID || (p.GrantID == "" && g.ParentPrincipalType == principalType && g.ParentPrincipalID == principalID) {
				event = models.DelegationEventRevoked
			}
			r := store.NewDelegationReceipt(g, event, "", p.Reason, now)
			receipt, audit, err := appendDelegationReceipt(ctx, tx, r, p.BuildAudit)
			if err != nil {
				return err
			}
			result.RevokedCount++
			result.RevokedGrantIDs = append(result.RevokedGrantIDs, g.ID)
			result.Receipts = append(result.Receipts, *receipt)
			result.AuditResults = append(result.AuditResults, audit)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}
