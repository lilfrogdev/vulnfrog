package sqlite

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

type delegationReader struct{ querier }

func (s *SQLiteStore) GetOAuthTokenByID(ctx context.Context, tokenID string) (*models.OAuthToken, error) {
	return delegationReader{s.reader()}.GetOAuthTokenByID(ctx, tokenID)
}

func (q delegationReader) GetOAuthTokenByID(ctx context.Context, tokenID string) (*models.OAuthToken, error) {
	return tokenOrNotFound(q.QueryRowContext(ctx,
		`SELECT `+oauthTokenColumns+` FROM oauth_tokens WHERE id = ? AND token_hash <> ''`, tokenID))
}

func (s *SQLiteStore) GetAPIKeyByID(ctx context.Context, workspaceID, keyID string) (*models.APIKey, error) {
	return delegationReader{s.reader()}.GetAPIKeyByID(ctx, workspaceID, keyID)
}

func (q delegationReader) GetAPIKeyByID(ctx context.Context, workspaceID, keyID string) (*models.APIKey, error) {
	var k models.APIKey
	var scopes, created string
	var userID, lastUsed, expires sql.NullString
	err := q.QueryRowContext(ctx, `SELECT id, workspace_id, user_id, name, key_hash, key_prefix,
		scopes_json, last_used_at, expires_at, created_at FROM api_keys WHERE workspace_id = ? AND id = ? AND key_hash <> ''`,
		workspaceID, keyID).Scan(&k.ID, &k.WorkspaceID, &userID, &k.Name, &k.KeyHash, &k.KeyPrefix, &scopes, &lastUsed, &expires, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.UserID, k.Scopes = userID.String, decodeStrings(scopes)
	k.LastUsedAt, k.ExpiresAt, k.CreatedAt = parseNullTime(lastUsed), parseNullTime(expires), parseTime(created)
	return &k, nil
}

func (q delegationReader) GetWorkspaceMember(ctx context.Context, workspaceID, userID string) (*models.WorkspaceMember, error) {
	m, err := scanWorkspaceMember(q.QueryRowContext(ctx, `SELECT `+workspaceMemberColumns+` FROM workspace_members wm
		JOIN users u ON u.id = wm.user_id JOIN workspace_roles wr ON wr.id = wm.role_id AND wr.workspace_id = wm.workspace_id
		WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return &m, err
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
		return nil, err
	}
	if err := json.Unmarshal([]byte(tools), &g.AllowedTools); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(perms), &g.AllowedPerms); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(scope), &g.ResourceScope); err != nil {
		return nil, err
	}
	g.ParentGrantID = parent.String
	g.ConsumedAt, g.RevokedAt = parseNullTime(consumed), parseNullTime(revoked)
	g.ExpiresAt, g.CreatedAt = parseTime(expires), parseTime(created)
	return &g, nil
}

func (s *SQLiteStore) GetDelegatedGrant(ctx context.Context, workspaceID, grantID string) (*models.DelegatedGrant, error) {
	return delegationReader{s.reader()}.GetDelegatedGrant(ctx, workspaceID, grantID)
}

func (q delegationReader) GetDelegatedGrant(ctx context.Context, workspaceID, grantID string) (*models.DelegatedGrant, error) {
	return scanDelegatedGrant(q.QueryRowContext(ctx,
		`SELECT `+grantColumns+` FROM delegated_grants WHERE workspace_id = ? AND id = ?`, workspaceID, grantID))
}

func (s *SQLiteStore) GetDelegatedGrantByTokenHash(ctx context.Context, tokenHash string) (*models.DelegatedGrant, error) {
	return scanDelegatedGrant(s.reader().QueryRowContext(ctx,
		`SELECT `+grantColumns+` FROM delegated_grants WHERE token_hash = ? AND token_hash <> ''`, tokenHash))
}

func scanDelegationReceipt(row rowScanner) (*models.DelegationReceipt, error) {
	var r models.DelegationReceipt
	var parent sql.NullString
	var scope, created string
	err := row.Scan(&r.ID, &r.WorkspaceID, &r.GrantID, &r.RootGrantID, &parent, &r.ParentIdentity, &r.ChildIdentity,
		&r.EventType, &r.ToolName, &scope, &r.Outcome, &r.Reason, &r.GovernanceSeq, &r.ReceiptHash, &created)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(scope), &r.AttenuatedScope); err != nil {
		return nil, err
	}
	r.ParentGrantID, r.CreatedAt = parent.String, parseTime(created)
	return &r, nil
}

func delegationRows[T any](ctx context.Context, q querier, scan func(rowScanner) (*T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]T, 0)
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

type delegationFilter struct{ column, value string }

func delegationPage(workspaceID string, limit, offset int, filters ...delegationFilter) (string, []any) {
	query := ` WHERE workspace_id = ?`
	args := []any{workspaceID}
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

func (s *SQLiteStore) ListDelegatedGrants(ctx context.Context, workspaceID string, f store.DelegatedGrantFilter) ([]models.DelegatedGrant, error) {
	query := ` WHERE dg.workspace_id = ?`
	args := []any{workspaceID}
	for _, filter := range []delegationFilter{
		{"dg.root_grant_id", f.RootGrantID}, {"dg.parent_grant_id", f.ParentGrantID},
		{"dg.parent_principal_id", f.ParentPrincipalID}, {"dg.parent_principal_type", f.ParentPrincipalType},
		{"dg.child_subject", f.ChildSubject},
	} {
		if filter.value != "" {
			query += ` AND ` + filter.column + ` = ?`
			args = append(args, filter.value)
		}
	}
	if f.ActiveOnly {
		now := f.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		stamp := formatTime(now)
		query += ` AND dg.revoked_at IS NULL AND dg.expires_at > ? AND dg.use_count < dg.max_uses
			AND NOT EXISTS (
				WITH RECURSIVE anc(id, parent_grant_id, revoked_at, expires_at, use_count, max_uses, step) AS (
					SELECT id, parent_grant_id, revoked_at, expires_at, use_count, max_uses, 0
					FROM delegated_grants WHERE workspace_id = dg.workspace_id AND id = dg.id
					UNION ALL
					SELECT p.id, p.parent_grant_id, p.revoked_at, p.expires_at, p.use_count, p.max_uses, a.step + 1
					FROM delegated_grants p JOIN anc a ON p.id = a.parent_grant_id
					WHERE p.workspace_id = dg.workspace_id AND a.step < 16
				)
				SELECT 1 FROM anc WHERE revoked_at IS NOT NULL OR expires_at <= ? OR use_count >= max_uses
			)`
		args = append(args, stamp, stamp)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	query += ` ORDER BY dg.created_at DESC, dg.id DESC LIMIT ? OFFSET ?`
	args = append(args, min(limit, 1000), max(f.Offset, 0))
	return delegationRows(ctx, s.reader(), scanDelegatedGrant, `SELECT `+grantColumns+` FROM delegated_grants dg`+query, args...)
}

func (s *SQLiteStore) ListDelegationReceipts(ctx context.Context, workspaceID string, f store.DelegationReceiptFilter) ([]models.DelegationReceipt, error) {
	page, args := delegationPage(workspaceID, f.Limit, f.Offset,
		delegationFilter{"grant_id", f.GrantID}, delegationFilter{"root_grant_id", f.RootGrantID},
		delegationFilter{"parent_grant_id", f.ParentGrantID}, delegationFilter{"parent_identity", f.ParentIdentity},
		delegationFilter{"child_identity", f.ChildIdentity}, delegationFilter{"event_type", f.EventType},
		delegationFilter{"tool_name", f.ToolName}, delegationFilter{"outcome", f.Outcome})
	return delegationRows(ctx, s.reader(), scanDelegationReceipt, `SELECT `+receiptColumns+` FROM delegation_receipts`+page, args...)
}

func appendDelegationReceipt(ctx context.Context, conn *sql.Conn, r models.DelegationReceipt, build store.DelegationAuditBuilder) (*models.DelegationReceipt, *store.GovernanceAuditAppendResult, error) {
	if build == nil {
		return nil, nil, errors.New("delegation governance audit builder is required")
	}
	var auditResult *store.GovernanceAuditAppendResult
	r.GovernanceSeq, r.ReceiptHash = 0, ""
	params, err := build(r)
	if err != nil {
		return nil, nil, err
	}
	if params.WorkspaceID != r.WorkspaceID {
		return nil, nil, store.ErrForbidden
	}
	auditResult, err = appendGovernanceAuditConn(ctx, conn, params)
	if err != nil {
		return nil, nil, err
	}
	r.GovernanceSeq = auditResult.Entry.Seq
	r.ReceiptHash = models.ComputeDelegationReceiptHash(r)
	if r.ReceiptHash == "" || r.ID == "" || r.WorkspaceID == "" || r.GrantID == "" {
		return nil, nil, errors.New("invalid delegation receipt")
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO delegation_receipts (`+receiptColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.WorkspaceID, r.GrantID, r.RootGrantID, nullableString(r.ParentGrantID), r.ParentIdentity, r.ChildIdentity,
		r.EventType, r.ToolName, encodeJSON(r.AttenuatedScope), r.Outcome, r.Reason, r.GovernanceSeq, r.ReceiptHash, formatTime(r.CreatedAt))
	if err != nil {
		return nil, nil, err
	}
	return &r, auditResult, nil
}

func (s *SQLiteStore) RecordDelegationReceipt(ctx context.Context, p store.RecordDelegationReceiptParams) (*models.DelegationReceipt, *store.GovernanceAuditAppendResult, error) {
	var receipt *models.DelegationReceipt
	var auditResult *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var err error
		receipt, auditResult, err = appendDelegationReceipt(ctx, conn, p.Receipt, p.BuildAudit)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return receipt, auditResult, nil
}

func (s *SQLiteStore) CreateDelegatedGrant(ctx context.Context, p store.CreateDelegatedGrantParams) (*models.DelegatedGrant, *models.DelegationReceipt, *store.GovernanceAuditAppendResult, error) {
	g := p.Grant
	var receipt *models.DelegationReceipt
	var auditResult *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := resolveCredentialNow(p.NowFunc, time.Time{})
		if !now.Before(g.ExpiresAt) || g.ExpiresAt.After(now.Add(models.MaxDelegationTTL)) {
			return store.ErrDelegationTTLExceeded
		}
		if g.TokenHash == "" || g.ChildSubject == "" || g.MaxUses < 1 || g.MaxUses > models.MaxDelegationUses ||
			(g.SingleUse && g.MaxUses != 1) || g.UseCount != 0 || g.RevokedAt != nil || g.ConsumedAt != nil {
			return store.ErrForbidden
		}
		reader := delegationReader{conn}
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
		_, err = conn.ExecContext(ctx, `INSERT INTO delegated_grants (`+grantColumns+`)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, '', ?, ?)`,
			g.ID, g.WorkspaceID, g.RootGrantID, nullableString(g.ParentGrantID), g.ParentPrincipalID, g.ParentPrincipalType,
			g.ChildSubject, g.Depth, g.TokenHash, encodeJSON(g.AllowedTools), encodeJSON(g.AllowedPerms), encodeJSON(g.ResourceScope),
			boolInt(g.SingleUse), g.MaxUses, formatTime(g.ExpiresAt), formatTime(g.CreatedAt))
		if err != nil {
			return mapConflict(err)
		}
		r := store.NewDelegationReceipt(g, models.DelegationEventMinted, "", "", now)
		receipt, auditResult, err = appendDelegationReceipt(ctx, conn, r, p.BuildAudit)
		return err
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return &g, receipt, auditResult, nil
}

func consumeGrantChain(ctx context.Context, conn *sql.Conn, grant models.DelegatedGrant, now time.Time) (string, error) {
	reader := delegationReader{conn}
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
	// Roll back the whole use path without losing the denial in the outer transaction.
	if _, err := conn.ExecContext(ctx, `SAVEPOINT sp_consume`); err != nil {
		return "", err
	}
	stamp := formatTime(now)
	var reason string
	for _, g := range chain {
		res, err := conn.ExecContext(ctx, `UPDATE delegated_grants SET use_count = use_count + 1,
			consumed_at = CASE WHEN use_count + 1 >= max_uses THEN ? ELSE consumed_at END
			WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL AND expires_at > ? AND use_count < max_uses`,
			stamp, g.ID, g.WorkspaceID, stamp)
		if err != nil {
			return "", err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return "", err
		}
		if n != 1 {
			if _, err := conn.ExecContext(ctx, `ROLLBACK TO sp_consume`); err != nil {
				return "", err
			}
			reason = g.DenyReason(now)
			if reason == "" {
				reason = "inactive grant"
			}
			if g.ID != grant.ID {
				reason = "ancestor " + reason
			}
			break
		}
	}
	_, err = conn.ExecContext(ctx, `RELEASE sp_consume`)
	return reason, err
}

func (s *SQLiteStore) ConsumeDelegatedGrant(ctx context.Context, p store.ConsumeDelegatedGrantParams) (*store.ConsumeDelegatedGrantResult, error) {
	var result store.ConsumeDelegatedGrantResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		g, err := (delegationReader{conn}).GetDelegatedGrant(ctx, p.WorkspaceID, p.GrantID)
		if err != nil {
			return err
		}
		now := resolveCredentialNow(p.NowFunc, time.Time{})
		reason, err := consumeGrantChain(ctx, conn, *g, now)
		if err != nil {
			return err
		}
		event := models.DelegationEventConsumed
		if reason != "" {
			event = models.DelegationEventDenied
		}
		result.Consumed, result.DenyReason = reason == "", reason
		r := store.NewDelegationReceipt(*g, event, p.ToolName, reason, now)
		result.Receipt, result.AuditResult, err = appendDelegationReceipt(ctx, conn, r, p.BuildAudit)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) RevokeDelegatedGrant(ctx context.Context, p store.RevokeDelegatedGrantParams) (*store.RevokeDelegatedGrantResult, error) {
	if p.GrantID == "" {
		return nil, store.ErrNotFound
	}
	return s.revokeDelegationTree(ctx, p, "", "")
}

func (s *SQLiteStore) RevokeDelegatedGrantsByParentPrincipal(ctx context.Context, p store.RevokeDelegatedGrantsByPrincipalParams) (*store.RevokeDelegatedGrantResult, error) {
	if p.ParentPrincipalType == "" || p.ParentPrincipalID == "" {
		return nil, store.ErrForbidden
	}
	return s.revokeDelegationTree(ctx, store.RevokeDelegatedGrantParams{
		WorkspaceID: p.WorkspaceID, Reason: p.Reason, BuildAudit: p.BuildAudit, NowFunc: p.NowFunc,
	}, p.ParentPrincipalType, p.ParentPrincipalID)
}

func (s *SQLiteStore) revokeDelegationTree(ctx context.Context, p store.RevokeDelegatedGrantParams, principalType, principalID string) (*store.RevokeDelegatedGrantResult, error) {
	var result store.RevokeDelegatedGrantResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		selector := `id = ?`
		args := []any{p.WorkspaceID, p.GrantID}
		if p.GrantID == "" {
			selector = `parent_principal_type = ? AND parent_principal_id = ?`
			args = []any{p.WorkspaceID, principalType, principalID}
		}
		grants, err := delegationRows(ctx, conn, scanDelegatedGrant, `WITH RECURSIVE tree(id, step) AS (
			SELECT id, 0 FROM delegated_grants WHERE workspace_id = ? AND `+selector+`
			UNION ALL SELECT g.id, t.step + 1 FROM delegated_grants g JOIN tree t ON g.parent_grant_id = t.id WHERE g.workspace_id = ? AND t.step < 16
		) SELECT `+grantColumns+` FROM delegated_grants WHERE workspace_id = ? AND id IN (SELECT DISTINCT id FROM tree)
		ORDER BY depth, id`, append(args, p.WorkspaceID, p.WorkspaceID)...)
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
			res, err := conn.ExecContext(ctx, `UPDATE delegated_grants SET revoked_at = ?, revoked_reason = ?
				WHERE workspace_id = ? AND id = ? AND revoked_at IS NULL`, formatTime(now), p.Reason, p.WorkspaceID, g.ID)
			if err := notFoundIfEmpty(res, err); err != nil {
				return err
			}
			event := models.DelegationEventCascadeRevoked
			if g.ID == p.GrantID || (p.GrantID == "" && g.ParentPrincipalType == principalType && g.ParentPrincipalID == principalID) {
				event = models.DelegationEventRevoked
			}
			r := store.NewDelegationReceipt(g, event, "", p.Reason, now)
			receipt, auditResult, err := appendDelegationReceipt(ctx, conn, r, p.BuildAudit)
			if err != nil {
				return err
			}
			result.RevokedCount++
			result.RevokedGrantIDs = append(result.RevokedGrantIDs, g.ID)
			result.Receipts = append(result.Receipts, *receipt)
			result.AuditResults = append(result.AuditResults, auditResult)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}
