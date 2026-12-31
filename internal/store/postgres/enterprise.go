package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.EnterpriseWorkflowStore = (*PostgresStore)(nil)

func entNormalizeNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func entAppendAuditTx(ctx context.Context, tx *sql.Tx, workspaceID string, audit *store.GovernanceAuditAppendParams, build func() (store.GovernanceAuditAppendParams, error), now time.Time) (*store.GovernanceAuditAppendResult, error) {
	var params store.GovernanceAuditAppendParams
	switch {
	case build != nil:
		built, err := build()
		if err != nil {
			return nil, err
		}
		params = built
	case audit != nil:
		params = *audit
	default:
		return nil, nil
	}
	if params.WorkspaceID == "" {
		params.WorkspaceID = workspaceID
	}
	if params.Now.IsZero() {
		params.Now = now
	}
	return appendGovernanceAuditTx(ctx, tx, params)
}

func entExecCount(ctx context.Context, tx *sql.Tx, query string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	return rowsAffected(res, err)
}

// Suppressions

func entScanSuppression(row rowScanner) (models.Suppression, error) {
	var sup models.Suppression
	var expires sql.NullTime
	var createdAt time.Time
	err := row.Scan(&sup.ID, &sup.WorkspaceID, &sup.HostID, &sup.Fingerprint, &sup.Reason, &sup.CreatedBy, &expires, &createdAt)
	if err != nil {
		return sup, err
	}
	sup.ExpiresAt = nullTimePtr(expires)
	sup.CreatedAt = createdAt.UTC()
	return sup, nil
}

func entLoadActiveSuppressions(ctx context.Context, q querier, workspaceID string, now time.Time) ([]models.Suppression, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at
		 FROM suppressions WHERE workspace_id = $1 AND (expires_at IS NULL OR expires_at > $2)`,
		workspaceID, pgTime(now))
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	sups := []models.Suppression{}
	for rows.Next() {
		sup, err := entScanSuppression(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		sups = append(sups, sup)
	}
	return sups, SanitizeError(rows.Err())
}

func entLoadActiveSuppressionsAdaptive(ctx context.Context, q querier, workspaceID, hostID string, fingerprints []string, now time.Time) ([]models.Suppression, error) {
	fps := make([]string, 0, len(fingerprints))
	seen := make(map[string]struct{}, len(fingerprints))
	for _, fp := range fingerprints {
		if fp == "" {
			continue
		}
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		fps = append(fps, fp)
	}
	if len(fps) == 0 {
		return nil, nil
	}
	selective := len(fps) <= 64
	if !selective {
		var probe int
		err := q.QueryRowContext(ctx,
			`SELECT 1 FROM suppressions WHERE workspace_id = $1 LIMIT 1 OFFSET $2`,
			workspaceID, len(fps)*2).Scan(&probe)
		switch {
		case err == nil:
			selective = true
		case errors.Is(err, sql.ErrNoRows):
			selective = false
		default:
			return nil, SanitizeError(err)
		}
	}
	if !selective {
		return entLoadActiveSuppressions(ctx, q, workspaceID, now)
	}
	query := `SELECT id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at
		FROM suppressions
		WHERE workspace_id = $1 AND fingerprint = ANY($2::text[]) AND (expires_at IS NULL OR expires_at > $3)`
	args := []any{workspaceID, fps, pgTime(now)}
	if hostID != "" {
		query += ` AND (host_id = '' OR host_id = $4)`
		args = append(args, hostID)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	sups := []models.Suppression{}
	for rows.Next() {
		sup, err := entScanSuppression(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		sups = append(sups, sup)
	}
	return sups, SanitizeError(rows.Err())
}

func entSuppressionMatcher(sups []models.Suppression) func(string, string) (models.Suppression, bool) {
	byHost := make(map[string]models.Suppression)
	wildcard := make(map[string]models.Suppression)
	for _, sup := range sups {
		if sup.HostID == "" {
			wildcard[sup.Fingerprint] = sup
		} else {
			byHost[sup.HostID+"\x00"+sup.Fingerprint] = sup
		}
	}
	return func(hostID, fingerprint string) (models.Suppression, bool) {
		if sup, ok := byHost[hostID+"\x00"+fingerprint]; ok {
			return sup, true
		}
		sup, ok := wildcard[fingerprint]
		return sup, ok
	}
}

func entFindingFingerprints(findings []models.Finding) []string {
	out := make([]string, len(findings))
	for i, f := range findings {
		out[i] = f.Fingerprint
	}
	return out
}

func entQueryFindingHostIDsTx(ctx context.Context, q sqlTxConn, dest map[string]struct{}, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return SanitizeError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var hostID string
		if err := rows.Scan(&hostID); err != nil {
			return SanitizeError(err)
		}
		if hostID != "" {
			dest[hostID] = struct{}{}
		}
	}
	return SanitizeError(rows.Err())
}

func entUpsertSuppressionTx(ctx context.Context, tx *sql.Tx, sup models.Suppression, now time.Time) (map[string]struct{}, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if sup.ID == "" {
		sup.ID = id.New("sup")
	}
	if sup.CreatedAt.IsZero() {
		sup.CreatedAt = now
	}
	hostIDs := map[string]struct{}{}
	var existingHostID string
	err := tx.QueryRowContext(ctx, `SELECT host_id FROM suppressions WHERE workspace_id = $1 AND fingerprint = $2`, sup.WorkspaceID, sup.Fingerprint).Scan(&existingHostID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, SanitizeError(err)
	}
	if existingHostID != "" {
		hostIDs[existingHostID] = struct{}{}
	}
	if err := entQueryFindingHostIDsTx(ctx, tx, hostIDs,
		`SELECT DISTINCT host_id FROM findings WHERE workspace_id = $1 AND fingerprint = $2 AND status = 'suppressed'`,
		sup.WorkspaceID, sup.Fingerprint); err != nil {
		return nil, err
	}
	if sup.ExpiresAt == nil || sup.ExpiresAt.After(now) {
		query := `SELECT DISTINCT host_id FROM findings WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved'`
		args := []any{sup.WorkspaceID, sup.Fingerprint}
		if sup.HostID != "" {
			query += ` AND host_id = $3`
			args = append(args, sup.HostID)
		}
		if err := entQueryFindingHostIDsTx(ctx, tx, hostIDs, query, args...); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO suppressions(id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at) VALUES($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (workspace_id, fingerprint) DO UPDATE SET
		 host_id = EXCLUDED.host_id,
		 reason = EXCLUDED.reason,
		 created_by = EXCLUDED.created_by,
		 expires_at = EXCLUDED.expires_at`,
		sup.ID, sup.WorkspaceID, sup.HostID, sup.Fingerprint, sup.Reason, sup.CreatedBy, nullableTimeValue(sup.ExpiresAt), pgTime(sup.CreatedAt)); err != nil {
		return nil, mapConflict(err)
	}
	scope := entNewSuppressionReconcileScope()
	scope.addFingerprint(sup.Fingerprint)
	changedHosts, err := entReconcileSuppressionStatusScoped(ctx, tx, sup.WorkspaceID, now, scope, true)
	if err != nil {
		return nil, err
	}
	for hostID := range changedHosts {
		hostIDs[hostID] = struct{}{}
	}
	if err := entApplyHostSuppressionEffects(ctx, tx, sup.WorkspaceID, hostIDs, now); err != nil {
		return nil, err
	}
	return hostIDs, nil
}

func (s *PostgresStore) UpsertSuppressionWithAuditAtomic(ctx context.Context, params store.SuppressionWithAuditParams) (*store.GovernanceAuditAppendResult, error) {
	sup := params.Suppression
	if strings.TrimSpace(sup.WorkspaceID) == "" {
		return nil, fmt.Errorf("suppression upsert: workspace_id is required")
	}
	now := entNormalizeNow(params.Audit.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.GovernanceAuditAppendResult, error) {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", strings.TrimSpace(sup.WorkspaceID)); err != nil {
			return nil, err
		}
		if _, err := entUpsertSuppressionTx(ctx, tx, sup, now); err != nil {
			return nil, err
		}
		auditParams := params.Audit
		if auditParams.WorkspaceID == "" {
			auditParams.WorkspaceID = sup.WorkspaceID
		}
		if auditParams.Now.IsZero() {
			auditParams.Now = now
		}
		return appendGovernanceAuditTx(ctx, tx, auditParams)
	})
}

func (s *PostgresStore) DeleteSuppressionWithAuditAtomic(ctx context.Context, params store.DeleteSuppressionWithAuditParams) (*store.GovernanceAuditAppendResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	fingerprint := strings.TrimSpace(params.Fingerprint)
	if workspaceID == "" || fingerprint == "" {
		return nil, fmt.Errorf("suppression delete: workspace_id and fingerprint are required")
	}
	now := entNormalizeNow(params.Audit.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.GovernanceAuditAppendResult, error) {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", workspaceID); err != nil {
			return nil, err
		}
		hostIDs := map[string]struct{}{}
		var existingHostID string
		err := tx.QueryRowContext(ctx,
			`SELECT host_id FROM suppressions WHERE workspace_id = $1 AND fingerprint = $2`, workspaceID, fingerprint).Scan(&existingHostID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, SanitizeError(err)
		}
		if existingHostID != "" {
			hostIDs[existingHostID] = struct{}{}
		}
		if err := entQueryFindingHostIDsTx(ctx, tx, hostIDs,
			`SELECT DISTINCT host_id FROM findings WHERE workspace_id = $1 AND fingerprint = $2 AND status = 'suppressed'`,
			workspaceID, fingerprint); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM suppressions WHERE workspace_id = $1 AND fingerprint = $2`, workspaceID, fingerprint); err != nil {
			return nil, SanitizeError(err)
		}
		changedHosts, err := entReconcileSuppressionStatusQ(ctx, tx, workspaceID, now, "", fingerprint, false)
		if err != nil {
			return nil, err
		}
		for hostID := range changedHosts {
			hostIDs[hostID] = struct{}{}
		}
		if err := entApplyHostSuppressionEffects(ctx, tx, workspaceID, hostIDs, now); err != nil {
			return nil, err
		}
		auditParams := params.Audit
		if auditParams.WorkspaceID == "" {
			auditParams.WorkspaceID = workspaceID
		}
		if auditParams.Now.IsZero() {
			auditParams.Now = now
		}
		return appendGovernanceAuditTx(ctx, tx, auditParams)
	})
}

// SCIM tokens, denial tombstones, users and groups

const entSCIMTokenColumns = `id, workspace_id, name, token_hash, token_prefix, created_by, last_used_at, expires_at, revoked_at, created_at`

func entScanSCIMToken(row rowScanner) (models.SCIMToken, error) {
	var t models.SCIMToken
	var lastUsed, expires, revoked sql.NullTime
	var createdAt time.Time
	err := row.Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.TokenHash, &t.TokenPrefix, &t.CreatedBy,
		&lastUsed, &expires, &revoked, &createdAt)
	if err != nil {
		return t, err
	}
	t.LastUsedAt = nullTimePtr(lastUsed)
	t.ExpiresAt = nullTimePtr(expires)
	t.RevokedAt = nullTimePtr(revoked)
	t.CreatedAt = createdAt.UTC()
	return t, nil
}

func (s *PostgresStore) CreateSCIMToken(ctx context.Context, token models.SCIMToken) error {
	if token.WorkspaceID == "" || token.TokenHash == "" {
		return fmt.Errorf("scim token: workspace_id and token_hash are required")
	}
	if token.ID == "" {
		token.ID = id.New("sct")
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_tokens(`+entSCIMTokenColumns+`) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		token.ID, token.WorkspaceID, token.Name, token.TokenHash, token.TokenPrefix, token.CreatedBy,
		nullableTimeValue(token.LastUsedAt), nullableTimeValue(token.ExpiresAt), nullableTimeValue(token.RevokedAt), pgTime(token.CreatedAt))
	return mapConflict(err)
}

func (s *PostgresStore) GetSCIMTokenByHash(ctx context.Context, tokenHash string) (*models.SCIMToken, error) {
	t, err := entScanSCIMToken(s.db.QueryRowContext(ctx,
		`SELECT `+entSCIMTokenColumns+` FROM scim_tokens WHERE token_hash = $1`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &t, nil
}

func (s *PostgresStore) ListSCIMTokens(ctx context.Context, workspaceID string) ([]models.SCIMToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+entSCIMTokenColumns+` FROM scim_tokens WHERE workspace_id = $1 ORDER BY created_at DESC, id ASC`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.SCIMToken{}
	for rows.Next() {
		t, err := entScanSCIMToken(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, t)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) TouchSCIMToken(ctx context.Context, workspaceID, tokenID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scim_tokens SET last_used_at = $1 WHERE workspace_id = $2 AND id = $3`,
		pgTime(usedAt.UTC()), workspaceID, tokenID)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) RevokeSCIMToken(ctx context.Context, workspaceID, tokenID string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scim_tokens SET revoked_at = $1 WHERE workspace_id = $2 AND id = $3 AND revoked_at IS NULL`,
		pgTime(revokedAt.UTC()), workspaceID, tokenID)
	n, err := rowsAffected(res, err)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM scim_tokens WHERE workspace_id = $1 AND id = $2)`, workspaceID, tokenID).Scan(&exists); err != nil {
		return SanitizeError(err)
	}
	if !exists {
		return store.ErrNotFound
	}
	return nil
}

const entSCIMUserColumns = `id, workspace_id, user_id, external_id, user_name, email, display_name, active, deleted_at, created_at, updated_at`

func entScanSCIMUser(row rowScanner) (models.SCIMUser, error) {
	var u models.SCIMUser
	var deleted sql.NullTime
	var createdAt, updatedAt time.Time
	err := row.Scan(&u.ID, &u.WorkspaceID, &u.UserID, &u.ExternalID, &u.UserName, &u.Email, &u.DisplayName, &u.Active, &deleted, &createdAt, &updatedAt)
	if err != nil {
		return u, err
	}
	u.DeletedAt = nullTimePtr(deleted)
	u.CreatedAt = createdAt.UTC()
	u.UpdatedAt = updatedAt.UTC()
	return u, nil
}

func entSCIMDenialEmail(su models.SCIMUser) string {
	email := strings.ToLower(strings.TrimSpace(su.Email))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(su.UserName))
	}
	return email
}

func isSCIMDeniedQ(ctx context.Context, q querier, workspaceID, userID, email string) (bool, error) {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	if userID == "" && emailLower == "" {
		return false, nil
	}
	var exists bool
	if err := q.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM scim_workspace_denials
		 WHERE workspace_id = $1 AND cleared_at IS NULL
		   AND (($2 <> '' AND user_id <> '' AND user_id = $2) OR ($3 <> '' AND email_lower <> '' AND email_lower = $3)))`,
		workspaceID, userID, emailLower).Scan(&exists); err != nil {
		return false, SanitizeError(err)
	}
	return exists, nil
}

func (s *PostgresStore) IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error) {
	return isSCIMDeniedQ(ctx, s.db, workspaceID, userID, email)
}

func entInsertSCIMDenialIfAbsent(ctx context.Context, tx *sql.Tx, workspaceID, userID, email, externalID string, now time.Time) error {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	externalID = strings.TrimSpace(externalID)
	if userID == "" && emailLower == "" && externalID == "" {
		return nil
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM scim_workspace_denials
		 WHERE workspace_id = $1 AND cleared_at IS NULL
		   AND (($2 <> '' AND user_id <> '' AND user_id = $2) OR ($3 <> '' AND email_lower <> '' AND email_lower = $3)))`,
		workspaceID, userID, emailLower).Scan(&exists); err != nil {
		return SanitizeError(err)
	}
	if exists {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, external_id, reason, denied_at, cleared_at) VALUES($1, $2, $3, $4, $5, $6, $7, NULL)`,
		id.New("scd"), workspaceID, userID, emailLower, externalID, "deprovisioned", pgTime(now))
	return mapConflict(err)
}

func entClearSCIMDenials(ctx context.Context, tx *sql.Tx, workspaceID, userID, email, externalID string, now time.Time) error {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	externalID = strings.TrimSpace(externalID)
	if userID == "" && emailLower == "" && externalID == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`UPDATE scim_workspace_denials SET cleared_at = $1
		 WHERE workspace_id = $2 AND cleared_at IS NULL
		   AND (($3 <> '' AND user_id = $3) OR ($4 <> '' AND email_lower = $4) OR ($5 <> '' AND external_id = $5))`,
		pgTime(now), workspaceID, userID, emailLower, externalID)
	return SanitizeError(err)
}

type entRoleInfo struct {
	ID          string
	Name        string
	Permissions []string
	IsSystem    bool
	IsOwner     bool
}

func entResolveWorkspaceRole(ctx context.Context, q querier, workspaceID, ref string) (*entRoleInfo, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, store.ErrNotFound
	}
	var info entRoleInfo
	var perms string
	err := q.QueryRowContext(ctx,
		`SELECT id, name, permissions_json, is_system FROM workspace_roles
		 WHERE workspace_id = $1 AND (lower(name) = lower($2) OR id = $2)
		 ORDER BY CASE WHEN lower(name) = lower($2) THEN 0 ELSE 1 END LIMIT 1`,
		workspaceID, ref).Scan(&info.ID, &info.Name, &perms, &info.IsSystem)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	info.Permissions = decodeStrings(perms)
	info.IsOwner = strings.EqualFold(info.Name, models.SystemRoleOwner)
	return &info, nil
}

func entLoadMembershipRole(ctx context.Context, q querier, workspaceID, userID string) (entRoleInfo, bool, error) {
	var info entRoleInfo
	var perms string
	err := q.QueryRowContext(ctx,
		`SELECT wr.id, wr.name, wr.permissions_json, wr.is_system
		 FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID).
		Scan(&info.ID, &info.Name, &perms, &info.IsSystem)
	if errors.Is(err, sql.ErrNoRows) {
		return info, false, nil
	}
	if err != nil {
		return info, false, SanitizeError(err)
	}
	info.Permissions = decodeStrings(perms)
	info.IsOwner = strings.EqualFold(info.Name, models.SystemRoleOwner)
	return info, true, nil
}

func entSCIMMappedRoles(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string) ([]entRoleInfo, int, error) {
	return entSCIMMappedRolesFiltered(ctx, q, workspaceID, userID, excludeGroupID, true)
}

func entSCIMMappedRolesIncludeInactive(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string) ([]entRoleInfo, int, error) {
	return entSCIMMappedRolesFiltered(ctx, q, workspaceID, userID, excludeGroupID, false)
}

func entSCIMMappedRolesFiltered(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string, requireActive bool) ([]entRoleInfo, int, error) {
	query := `SELECT g.mapped_role FROM scim_users su
		JOIN scim_group_members gm ON gm.workspace_id = su.workspace_id AND gm.scim_user_id = su.id
		JOIN scim_groups g ON g.workspace_id = gm.workspace_id AND g.id = gm.group_id
		WHERE su.workspace_id = $1 AND su.user_id = $2 AND su.deleted_at IS NULL AND g.mapped_role <> ''`
	if requireActive {
		query += ` AND su.active = TRUE`
	}
	args := []any{workspaceID, userID}
	if excludeGroupID != "" {
		query += fmt.Sprintf(` AND g.id <> $%d`, len(args)+1)
		args = append(args, excludeGroupID)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, SanitizeError(err)
	}
	var refs []string
	for rows.Next() {
		var ref string
		if err := rows.Scan(&ref); err != nil {
			rows.Close()
			return nil, 0, SanitizeError(err)
		}
		if strings.TrimSpace(ref) != "" {
			refs = append(refs, ref)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, SanitizeError(err)
	}
	rows.Close()
	roles := make([]entRoleInfo, 0, len(refs))
	seen := map[string]struct{}{}
	for _, ref := range refs {
		info, err := entResolveWorkspaceRole(ctx, q, workspaceID, ref)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if _, ok := seen[info.ID]; ok {
			continue
		}
		seen[info.ID] = struct{}{}
		roles = append(roles, *info)
	}
	return roles, len(refs), nil
}

func entChooseDominantRole(roles []entRoleInfo) *entRoleInfo {
	if len(roles) == 0 {
		return nil
	}
	best := roles[0]
	for _, r := range roles[1:] {
		if len(r.Permissions) > len(best.Permissions) ||
			(len(r.Permissions) == len(best.Permissions) && r.IsOwner && !best.IsOwner) ||
			(len(r.Permissions) == len(best.Permissions) && r.IsOwner == best.IsOwner && r.Name < best.Name) {
			best = r
		}
	}
	copyBest := best
	return &copyBest
}

type entSCIMMemberRoleState struct {
	SCIMUser        models.SCIMUser
	MemberExists    bool
	Role            entRoleInfo
	HadMappedGroups bool
}

func entCaptureSCIMRoleState(ctx context.Context, q querier, workspaceID, scimUserID string) (entSCIMMemberRoleState, error) {
	var st entSCIMMemberRoleState
	su, err := entScanSCIMUser(q.QueryRowContext(ctx,
		`SELECT `+entSCIMUserColumns+` FROM scim_users WHERE workspace_id = $1 AND id = $2`, workspaceID, scimUserID))
	if errors.Is(err, sql.ErrNoRows) {
		return st, store.ErrSCIMNotFound
	}
	if err != nil {
		return st, SanitizeError(err)
	}
	st.SCIMUser = su
	role, exists, err := entLoadMembershipRole(ctx, q, workspaceID, su.UserID)
	if err != nil {
		return st, err
	}
	st.MemberExists = exists
	st.Role = role
	_, mappedCount, err := entSCIMMappedRoles(ctx, q, workspaceID, su.UserID, "")
	if err != nil {
		return st, err
	}
	st.HadMappedGroups = mappedCount > 0
	return st, nil
}

func entEnsureNotLastSystemOwner(ctx context.Context, tx *sql.Tx, workspaceID string) error {
	var owners int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = $1 AND wr.is_system = TRUE AND lower(wr.name) = lower($2)`,
		workspaceID, models.SystemRoleOwner).Scan(&owners); err != nil {
		return SanitizeError(err)
	}
	if owners <= 1 {
		return store.ErrLastOwner
	}
	return nil
}

func entRevokeUserCredentials(ctx context.Context, tx *sql.Tx, workspaceID, userID string, now time.Time) (models.CredentialRevocationSummary, error) {
	var summary models.CredentialRevocationSummary
	stamp := pgTime(now)
	n, err := entExecCount(ctx, tx,
		`UPDATE auth_sessions SET revoked_at = $1 WHERE user_id = $2 AND workspace_id = $3 AND revoked_at IS NULL`,
		stamp, userID, workspaceID)
	if err != nil {
		return summary, err
	}
	summary.SessionsRevoked = n
	n, err = entExecCount(ctx, tx,
		`UPDATE oauth_tokens SET revoked_at = $1 WHERE user_id = $2 AND (workspace_id = $3 OR workspace_id = '') AND revoked_at IS NULL`,
		stamp, userID, workspaceID)
	if err != nil {
		return summary, err
	}
	summary.OAuthTokensRevoked = n
	n, err = entExecCount(ctx, tx,
		`DELETE FROM oauth_auth_codes WHERE user_id = $1 AND (workspace_id = $2 OR workspace_id = '')`,
		userID, workspaceID)
	if err != nil {
		return summary, err
	}
	summary.OAuthCodesRevoked += n
	n, err = entExecCount(ctx, tx,
		`DELETE FROM oauth_device_codes WHERE user_id = $1 AND (workspace_id = $2 OR workspace_id = '')`,
		userID, workspaceID)
	if err != nil {
		return summary, err
	}
	summary.OAuthCodesRevoked += n
	n, err = entExecCount(ctx, tx,
		`DELETE FROM api_keys WHERE workspace_id = $1 AND user_id = $2`,
		workspaceID, userID)
	if err != nil {
		return summary, err
	}
	summary.APIKeysRevoked = n
	return summary, nil
}

func entRemoveSCIMUserMembership(ctx context.Context, tx *sql.Tx, workspaceID, userID string, enforceOwner bool) (bool, error) {
	role, exists, err := entLoadMembershipRole(ctx, tx, workspaceID, userID)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	if enforceOwner && role.IsOwner {
		if err := entEnsureNotLastSystemOwner(ctx, tx, workspaceID); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, userID); err != nil {
		return false, SanitizeError(err)
	}
	return true, nil
}

func entApplySCIMRoleRecompute(ctx context.Context, tx *sql.Tx, workspaceID string, states map[string]entSCIMMemberRoleState, now time.Time) (map[string]models.CredentialRevocationSummary, error) {
	revocations := map[string]models.CredentialRevocationSummary{}
	ids := make([]string, 0, len(states))
	for id := range states {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, scimUserID := range ids {
		st := states[scimUserID]
		su, err := entScanSCIMUser(tx.QueryRowContext(ctx,
			`SELECT `+entSCIMUserColumns+` FROM scim_users WHERE workspace_id = $1 AND id = $2`, workspaceID, scimUserID))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if su.DeletedAt != nil {
			continue
		}
		roles, mappedCount, err := entSCIMMappedRoles(ctx, tx, workspaceID, su.UserID, "")
		if err != nil {
			return nil, err
		}
		dominant := entChooseDominantRole(roles)
		if mappedCount == 0 || dominant == nil {
			if !st.HadMappedGroups {
				continue
			}
			if st.MemberExists && st.Role.IsOwner {
				continue
			}
			if su.Active {
				if _, err := tx.ExecContext(ctx,
					`UPDATE scim_users SET active = FALSE, updated_at = $1 WHERE workspace_id = $2 AND id = $3`,
					pgTime(now), workspaceID, su.ID); err != nil {
					return nil, SanitizeError(err)
				}
			}
			if st.MemberExists {
				if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, su.UserID); err != nil {
					return nil, SanitizeError(err)
				}
			}
			if err := entInsertSCIMDenialIfAbsent(ctx, tx, workspaceID, su.UserID, entSCIMDenialEmail(su), su.ExternalID, now); err != nil {
				return nil, err
			}
			rev, err := entRevokeUserCredentials(ctx, tx, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if !su.Active {
			continue
		}
		if st.MemberExists && st.Role.ID == dominant.ID {
			continue
		}
		if st.MemberExists && st.Role.IsOwner {
			if dominant.IsOwner {
				continue
			}
			if err := entEnsureNotLastSystemOwner(ctx, tx, workspaceID); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE workspace_members SET role_id = $1 WHERE workspace_id = $2 AND user_id = $3`, dominant.ID, workspaceID, su.UserID); err != nil {
				return nil, SanitizeError(err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE users SET role = $1 WHERE id = $2`, dominant.Name, su.UserID); err != nil {
				return nil, SanitizeError(err)
			}
			rev, err := entRevokeUserCredentials(ctx, tx, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if st.MemberExists && !permCovers(dominant.Permissions, st.Role.Permissions) {
			if _, err := tx.ExecContext(ctx,
				`UPDATE scim_users SET active = FALSE, updated_at = $1 WHERE workspace_id = $2 AND id = $3`,
				pgTime(now), workspaceID, su.ID); err != nil {
				return nil, SanitizeError(err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, su.UserID); err != nil {
				return nil, SanitizeError(err)
			}
			if err := entInsertSCIMDenialIfAbsent(ctx, tx, workspaceID, su.UserID, entSCIMDenialEmail(su), su.ExternalID, now); err != nil {
				return nil, err
			}
			rev, err := entRevokeUserCredentials(ctx, tx, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if st.MemberExists {
			if _, err := tx.ExecContext(ctx,
				`UPDATE workspace_members SET role_id = $1 WHERE workspace_id = $2 AND user_id = $3`, dominant.ID, workspaceID, su.UserID); err != nil {
				return nil, SanitizeError(err)
			}
		} else {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES($1, $2, $3, $4)
				 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
				workspaceID, su.UserID, dominant.ID, pgTime(now)); err != nil {
				return nil, mapConflict(err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET role = $1 WHERE id = $2`, dominant.Name, su.UserID); err != nil {
			return nil, SanitizeError(err)
		}
	}
	return revocations, nil
}

func (s *PostgresStore) ProvisionOrUpdateSCIMUserAtomic(ctx context.Context, params store.SCIMUserUpsertParams) (*store.SCIMUserMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("scim user: workspace_id is required")
	}
	now := entNormalizeNow(params.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.SCIMUserMutationResult, error) {
		var wsExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)`, workspaceID).Scan(&wsExists); err != nil {
			return nil, SanitizeError(err)
		}
		if !wsExists {
			return nil, store.ErrNotFound
		}
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return nil, err
		}
		var revocation models.CredentialRevocationSummary
		var scimUserID string
		if params.IsCreate {
			scimUserID = strings.TrimSpace(params.SCIMUserID)
			if scimUserID == "" {
				scimUserID = id.New("scu")
			}
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scim_users WHERE id = $1)`, scimUserID).Scan(&exists); err != nil {
				return nil, SanitizeError(err)
			}
			if exists {
				return nil, store.ErrConflict
			}
			userName := strings.TrimSpace(params.UserName)
			if userName == "" {
				return nil, fmt.Errorf("scim user: user_name is required")
			}
			email := strings.TrimSpace(params.Email)
			displayName := strings.TrimSpace(params.DisplayName)
			externalID := strings.TrimSpace(params.ExternalID)
			roleRef := strings.TrimSpace(params.RoleName)
			if roleRef == "" {
				roleRef = models.SystemRoleMember
			}
			roleInfo, err := entResolveWorkspaceRole(ctx, tx, workspaceID, roleRef)
			if err != nil {
				return nil, err
			}
			effectiveEmail := strings.ToLower(email)
			if effectiveEmail == "" {
				effectiveEmail = strings.ToLower(userName)
			}
			userID := strings.TrimSpace(params.UserID)
			userExists := false
			if userID != "" {
				var found bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)`, userID).Scan(&found); err != nil {
					return nil, SanitizeError(err)
				}
				userExists = found
			} else if effectiveEmail != "" {
				err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE workspace_id = $1 AND lower(email) = lower($2) LIMIT 1`, workspaceID, effectiveEmail).Scan(&userID)
				if err == nil {
					userExists = true
				} else if !errors.Is(err, sql.ErrNoRows) {
					return nil, SanitizeError(err)
				}
				if !userExists {
					candidates := []string{}
					seenCandidate := map[string]struct{}{}
					for _, raw := range []string{userName, email, effectiveEmail} {
						candidate := strings.ToLower(strings.TrimSpace(raw))
						if candidate == "" {
							continue
						}
						if _, ok := seenCandidate[candidate]; ok {
							continue
						}
						seenCandidate[candidate] = struct{}{}
						candidates = append(candidates, candidate)
					}
					if len(candidates) > 0 {
						in1 := inPlaceholders(2, len(candidates))
						in2 := inPlaceholders(2+len(candidates), len(candidates))
						args := make([]any, 0, 1+2*len(candidates))
						args = append(args, workspaceID)
						for _, candidate := range candidates {
							args = append(args, candidate)
						}
						for _, candidate := range candidates {
							args = append(args, candidate)
						}
						err := tx.QueryRowContext(ctx,
							`SELECT user_id FROM scim_users
							 WHERE workspace_id = $1 AND (lower(user_name) IN (`+in1+`) OR lower(email) IN (`+in2+`))
							 ORDER BY CASE WHEN deleted_at IS NOT NULL THEN 0 ELSE 1 END, created_at DESC LIMIT 1`,
							args...).Scan(&userID)
						if err == nil {
							var found bool
							if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)`, userID).Scan(&found); err != nil {
								return nil, SanitizeError(err)
							}
							userExists = found
							if !userExists {
								userID = ""
							}
						} else if !errors.Is(err, sql.ErrNoRows) {
							return nil, SanitizeError(err)
						}
					}
				}
			}
			if !userExists {
				if userID == "" {
					userID = id.New("usr")
				}
				if effectiveEmail == "" {
					effectiveEmail = strings.ToLower(userID)
				}
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES($1, $2, $3, '', $4, 'scim', '', '', $5)`,
					userID, workspaceID, effectiveEmail, roleInfo.Name, pgTime(now)); err != nil {
					return nil, mapConflict(err)
				}
			} else if effectiveEmail != "" {
				var currentEmail string
				err := tx.QueryRowContext(ctx,
					`SELECT email FROM users WHERE id = $1 AND workspace_id = $2`, userID, workspaceID).Scan(&currentEmail)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return nil, SanitizeError(err)
				}
				if err == nil && !strings.EqualFold(currentEmail, effectiveEmail) {
					var collide bool
					if err := tx.QueryRowContext(ctx,
						`SELECT EXISTS(SELECT 1 FROM users WHERE workspace_id = $1 AND id <> $2 AND lower(email) = lower($3))`,
						workspaceID, userID, effectiveEmail).Scan(&collide); err != nil {
						return nil, SanitizeError(err)
					}
					if !collide {
						if _, err := tx.ExecContext(ctx,
							`UPDATE users SET email = $1 WHERE id = $2 AND workspace_id = $3`,
							effectiveEmail, userID, workspaceID); err != nil {
							return nil, mapConflict(err)
						}
					}
				}
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO scim_users(id, workspace_id, user_id, external_id, user_name, email, display_name, active, deleted_at, created_at, updated_at)
				 VALUES($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10)`,
				scimUserID, workspaceID, userID, externalID, userName, email, displayName, params.Active, pgTime(now), pgTime(now)); err != nil {
				return nil, mapConflict(err)
			}
			if params.Active {
				if err := entClearSCIMDenials(ctx, tx, workspaceID, userID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return nil, err
				}
				current, memberExists, err := entLoadMembershipRole(ctx, tx, workspaceID, userID)
				if err != nil {
					return nil, err
				}
				if !memberExists || !current.IsOwner {
					if _, err := tx.ExecContext(ctx,
						`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES($1, $2, $3, $4)
						 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
						workspaceID, userID, roleInfo.ID, pgTime(now)); err != nil {
						return nil, mapConflict(err)
					}
					if _, err := tx.ExecContext(ctx, `UPDATE users SET role = $1 WHERE id = $2`, roleInfo.Name, userID); err != nil {
						return nil, SanitizeError(err)
					}
				}
			} else {
				if _, err := entRemoveSCIMUserMembership(ctx, tx, workspaceID, userID, true); err != nil {
					return nil, err
				}
				if err := entInsertSCIMDenialIfAbsent(ctx, tx, workspaceID, userID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return nil, err
				}
				var err error
				revocation, err = entRevokeUserCredentials(ctx, tx, workspaceID, userID, now)
				if err != nil {
					return nil, err
				}
			}
		} else {
			scimUserID = strings.TrimSpace(params.SCIMUserID)
			if scimUserID == "" {
				return nil, fmt.Errorf("scim user update: scim_user_id is required")
			}
			existing, err := entScanSCIMUser(tx.QueryRowContext(ctx,
				`SELECT `+entSCIMUserColumns+` FROM scim_users WHERE workspace_id = $1 AND id = $2`, workspaceID, scimUserID))
			if errors.Is(err, sql.ErrNoRows) {
				return nil, store.ErrSCIMNotFound
			}
			if err != nil {
				return nil, SanitizeError(err)
			}
			if existing.DeletedAt != nil {
				return nil, store.ErrSCIMNotFound
			}
			if params.ExpectedUpdatedAt != nil && !pgTime(existing.UpdatedAt).Equal(pgTime(*params.ExpectedUpdatedAt)) {
				return nil, store.ErrConflict
			}
			userName := existing.UserName
			email := existing.Email
			displayName := existing.DisplayName
			externalID := existing.ExternalID
			if params.IsPatch {
				if params.UserNameSet != nil {
					userName = strings.TrimSpace(*params.UserNameSet)
				}
				if params.EmailSet != nil {
					email = strings.TrimSpace(*params.EmailSet)
				}
				if params.DisplayNameSet != nil {
					displayName = strings.TrimSpace(*params.DisplayNameSet)
				}
				if params.ExternalIDSet != nil {
					externalID = strings.TrimSpace(*params.ExternalIDSet)
				}
			} else {
				userName = firstNonEmpty(strings.TrimSpace(params.UserName), existing.UserName)
				email = strings.TrimSpace(params.Email)
				displayName = strings.TrimSpace(params.DisplayName)
				externalID = strings.TrimSpace(params.ExternalID)
			}
			requestedActive := existing.Active
			if params.ActiveSet != nil {
				requestedActive = *params.ActiveSet
			}
			currentRole, memberExists, err := entLoadMembershipRole(ctx, tx, workspaceID, existing.UserID)
			if err != nil {
				return nil, err
			}
			roleRef := strings.TrimSpace(params.RoleName)
			var desired entRoleInfo
			switch {
			case roleRef != "":
				info, err := entResolveWorkspaceRole(ctx, tx, workspaceID, roleRef)
				if err != nil {
					return nil, err
				}
				desired = *info
			case memberExists:
				desired = currentRole
			default:
				info, err := entResolveWorkspaceRole(ctx, tx, workspaceID, models.SystemRoleMember)
				if err != nil {
					return nil, err
				}
				desired = *info
			}
			if !memberExists && requestedActive {
				roles, mappedCount, err := entSCIMMappedRolesIncludeInactive(ctx, tx, workspaceID, existing.UserID, "")
				if err != nil {
					return nil, err
				}
				if mappedRole := entChooseDominantRole(roles); mappedCount > 0 && mappedRole != nil && !mappedRole.IsOwner {
					desired = *mappedRole
				}
			}
			if memberExists && currentRole.IsOwner && (!requestedActive || desired.ID != currentRole.ID) {
				if err := entEnsureNotLastSystemOwner(ctx, tx, workspaceID); err != nil {
					return nil, err
				}
			}
			finalActive := requestedActive
			demoted := false
			if requestedActive && memberExists && !currentRole.IsOwner && desired.ID != currentRole.ID &&
				!permCovers(desired.Permissions, currentRole.Permissions) {
				demoted = true
				finalActive = false
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE scim_users SET external_id = $1, user_name = $2, email = $3, display_name = $4, active = $5, updated_at = $6
				 WHERE workspace_id = $7 AND id = $8 AND deleted_at IS NULL AND updated_at = $9`,
				externalID, userName, email, displayName, finalActive, pgTime(now), workspaceID, scimUserID, pgTime(existing.UpdatedAt))
			if err != nil {
				return nil, mapConflict(err)
			}
			if err := conflictIfUnchanged(res); err != nil {
				return nil, err
			}
			if desiredEmail := strings.ToLower(strings.TrimSpace(firstNonEmpty(email, userName))); desiredEmail != "" {
				var primaryWS, currentEmail string
				err := tx.QueryRowContext(ctx, `SELECT workspace_id, email FROM users WHERE id = $1`, existing.UserID).Scan(&primaryWS, &currentEmail)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return nil, SanitizeError(err)
				}
				if err == nil && primaryWS == workspaceID && !strings.EqualFold(currentEmail, desiredEmail) {
					var collide bool
					if err := tx.QueryRowContext(ctx,
						`SELECT EXISTS(SELECT 1 FROM users WHERE workspace_id = $1 AND id <> $2 AND lower(email) = lower($3))`,
						workspaceID, existing.UserID, desiredEmail).Scan(&collide); err != nil {
						return nil, SanitizeError(err)
					}
					if !collide {
						if _, err := tx.ExecContext(ctx, `UPDATE users SET email = $1 WHERE id = $2 AND workspace_id = $3`, desiredEmail, existing.UserID, workspaceID); err != nil {
							return nil, mapConflict(err)
						}
					}
				}
			}
			if !finalActive || demoted {
				if memberExists {
					if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, existing.UserID); err != nil {
						return nil, SanitizeError(err)
					}
				}
				if err := entInsertSCIMDenialIfAbsent(ctx, tx, workspaceID, existing.UserID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return nil, err
				}
				var err error
				revocation, err = entRevokeUserCredentials(ctx, tx, workspaceID, existing.UserID, now)
				if err != nil {
					return nil, err
				}
			} else {
				if err := entClearSCIMDenials(ctx, tx, workspaceID, existing.UserID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return nil, err
				}
				if !memberExists {
					if _, err := tx.ExecContext(ctx,
						`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES($1, $2, $3, $4)
						 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
						workspaceID, existing.UserID, desired.ID, pgTime(now)); err != nil {
						return nil, mapConflict(err)
					}
					if _, err := tx.ExecContext(ctx, `UPDATE users SET role = $1 WHERE id = $2`, desired.Name, existing.UserID); err != nil {
						return nil, SanitizeError(err)
					}
				} else if desired.ID != currentRole.ID {
					if _, err := tx.ExecContext(ctx,
						`UPDATE workspace_members SET role_id = $1 WHERE workspace_id = $2 AND user_id = $3`,
						desired.ID, workspaceID, existing.UserID); err != nil {
						return nil, SanitizeError(err)
					}
					if _, err := tx.ExecContext(ctx, `UPDATE users SET role = $1 WHERE id = $2`, desired.Name, existing.UserID); err != nil {
						return nil, SanitizeError(err)
					}
					if currentRole.IsOwner {
						var err error
						revocation, err = entRevokeUserCredentials(ctx, tx, workspaceID, existing.UserID, now)
						if err != nil {
							return nil, err
						}
					}
				}
			}
		}
		updated, err := entScanSCIMUser(tx.QueryRowContext(ctx,
			`SELECT `+entSCIMUserColumns+` FROM scim_users WHERE workspace_id = $1 AND id = $2`, workspaceID, scimUserID))
		if err != nil {
			return nil, SanitizeError(err)
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(updated, revocation, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.SCIMUserMutationResult{User: updated, Revocation: revocation, Deleted: false, AuditResult: auditRes}, nil
	})
}

func (s *PostgresStore) DeleteSCIMUserAtomic(ctx context.Context, params store.SCIMUserDeleteParams) (*store.SCIMUserMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	scimUserID := strings.TrimSpace(params.SCIMUserID)
	if workspaceID == "" || scimUserID == "" {
		return nil, fmt.Errorf("scim user delete: workspace_id and scim_user_id are required")
	}
	now := entNormalizeNow(params.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.SCIMUserMutationResult, error) {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return nil, err
		}
		existing, err := entScanSCIMUser(tx.QueryRowContext(ctx,
			`SELECT `+entSCIMUserColumns+` FROM scim_users WHERE workspace_id = $1 AND id = $2`, workspaceID, scimUserID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrSCIMNotFound
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if existing.DeletedAt != nil {
			return nil, store.ErrSCIMNotFound
		}
		role, memberExists, err := entLoadMembershipRole(ctx, tx, workspaceID, existing.UserID)
		if err != nil {
			return nil, err
		}
		if memberExists && role.IsOwner {
			if err := entEnsureNotLastSystemOwner(ctx, tx, workspaceID); err != nil {
				return nil, err
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE scim_users SET active = FALSE, deleted_at = $1, updated_at = $2 WHERE workspace_id = $3 AND id = $4 AND deleted_at IS NULL`,
			pgTime(now), pgTime(now), workspaceID, scimUserID); err != nil {
			return nil, SanitizeError(err)
		}
		groupStamp := pgTime(now)
		var maxGroupUpdated sql.NullTime
		if err := tx.QueryRowContext(ctx,
			`SELECT MAX(g.updated_at) FROM scim_groups g
			 JOIN scim_group_members gm ON gm.workspace_id = g.workspace_id AND gm.group_id = g.id
			 WHERE gm.workspace_id = $1 AND gm.scim_user_id = $2`, workspaceID, scimUserID).Scan(&maxGroupUpdated); err != nil {
			return nil, SanitizeError(err)
		}
		if maxGroupUpdated.Valid {
			maxTime := maxGroupUpdated.Time.UTC()
			if !pgTime(now).After(maxTime) {
				groupStamp = maxTime.Add(time.Microsecond)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE scim_groups SET updated_at = $1 WHERE workspace_id = $2 AND id IN (
			 SELECT group_id FROM scim_group_members WHERE workspace_id = $3 AND scim_user_id = $4)`,
			groupStamp, workspaceID, workspaceID, scimUserID); err != nil {
			return nil, SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM scim_group_members WHERE workspace_id = $1 AND scim_user_id = $2`, workspaceID, scimUserID); err != nil {
			return nil, SanitizeError(err)
		}
		if memberExists {
			if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, existing.UserID); err != nil {
				return nil, SanitizeError(err)
			}
		}
		if err := entInsertSCIMDenialIfAbsent(ctx, tx, workspaceID, existing.UserID, entSCIMDenialEmail(existing), existing.ExternalID, now); err != nil {
			return nil, err
		}
		revocation, err := entRevokeUserCredentials(ctx, tx, workspaceID, existing.UserID, now)
		if err != nil {
			return nil, err
		}
		updated, err := entScanSCIMUser(tx.QueryRowContext(ctx,
			`SELECT `+entSCIMUserColumns+` FROM scim_users WHERE workspace_id = $1 AND id = $2`, workspaceID, scimUserID))
		if err != nil {
			return nil, SanitizeError(err)
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(updated, revocation, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.SCIMUserMutationResult{User: updated, Revocation: revocation, Deleted: true, AuditResult: auditRes}, nil
	})
}

func (s *PostgresStore) GetSCIMUser(ctx context.Context, workspaceID, scimUserID string) (*models.SCIMUser, error) {
	u, err := entScanSCIMUser(s.db.QueryRowContext(ctx,
		`SELECT `+entSCIMUserColumns+` FROM scim_users WHERE workspace_id = $1 AND id = $2 AND deleted_at IS NULL`, workspaceID, scimUserID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrSCIMNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &u, nil
}

func (s *PostgresStore) ListSCIMUsers(ctx context.Context, workspaceID string, filter store.SCIMUserFilter) ([]models.SCIMUser, int, error) {
	where := ` WHERE workspace_id = $1 AND deleted_at IS NULL`
	args := []any{workspaceID}
	if strings.TrimSpace(filter.UserName) != "" {
		args = append(args, strings.TrimSpace(filter.UserName))
		where += fmt.Sprintf(` AND lower(user_name) = lower($%d)`, len(args))
	}
	if strings.TrimSpace(filter.ExternalID) != "" {
		args = append(args, strings.TrimSpace(filter.ExternalID))
		where += fmt.Sprintf(` AND external_id = $%d`, len(args))
	}
	if strings.TrimSpace(filter.Email) != "" {
		args = append(args, strings.TrimSpace(filter.Email))
		where += fmt.Sprintf(` AND lower(email) = lower($%d)`, len(args))
	}
	if filter.Active != nil {
		args = append(args, *filter.Active)
		where += fmt.Sprintf(` AND active = $%d`, len(args))
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_users`+where, args...).Scan(&total); err != nil {
		return nil, 0, SanitizeError(err)
	}
	query := `SELECT ` + entSCIMUserColumns + ` FROM scim_users` + where + ` ORDER BY created_at ASC, id ASC`
	queryArgs := append([]any(nil), args...)
	if filter.HasLimit {
		if filter.Limit <= 0 {
			return []models.SCIMUser{}, total, nil
		}
		queryArgs = append(queryArgs, filter.Limit)
		limitPos := len(queryArgs)
		queryArgs = append(queryArgs, max(0, filter.Offset))
		offsetPos := len(queryArgs)
		query += fmt.Sprintf(` LIMIT $%d OFFSET $%d`, limitPos, offsetPos)
	} else if filter.Offset > 0 {
		queryArgs = append(queryArgs, max(0, filter.Offset))
		query += fmt.Sprintf(` OFFSET $%d`, len(queryArgs))
	}
	rows, err := s.db.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.SCIMUser{}
	for rows.Next() {
		u, err := entScanSCIMUser(rows)
		if err != nil {
			return nil, 0, SanitizeError(err)
		}
		out = append(out, u)
	}
	return out, total, SanitizeError(rows.Err())
}

const entSCIMGroupColumns = `id, workspace_id, external_id, display_name, mapped_role, created_at, updated_at`

func entScanSCIMGroup(row rowScanner) (models.SCIMGroup, error) {
	var g models.SCIMGroup
	var createdAt, updatedAt time.Time
	err := row.Scan(&g.ID, &g.WorkspaceID, &g.ExternalID, &g.DisplayName, &g.MappedRole, &createdAt, &updatedAt)
	if err != nil {
		return g, err
	}
	g.CreatedAt = createdAt.UTC()
	g.UpdatedAt = updatedAt.UTC()
	g.MemberIDs = []string{}
	return g, nil
}

func entSCIMGroupMemberIDs(ctx context.Context, q querier, workspaceID, groupID string) ([]string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT gm.scim_user_id FROM scim_group_members gm
		 JOIN scim_users su ON su.workspace_id = gm.workspace_id AND su.id = gm.scim_user_id
		 WHERE gm.workspace_id = $1 AND gm.group_id = $2 AND su.deleted_at IS NULL
		 ORDER BY gm.scim_user_id ASC`, workspaceID, groupID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, id)
	}
	return out, SanitizeError(rows.Err())
}

func entLoadSCIMGroup(ctx context.Context, q querier, workspaceID, groupID string) (*models.SCIMGroup, error) {
	g, err := entScanSCIMGroup(q.QueryRowContext(ctx,
		`SELECT `+entSCIMGroupColumns+` FROM scim_groups WHERE workspace_id = $1 AND id = $2`, workspaceID, groupID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrSCIMNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	members, err := entSCIMGroupMemberIDs(ctx, q, workspaceID, groupID)
	if err != nil {
		return nil, err
	}
	g.MemberIDs = members
	return &g, nil
}

func entDedupeIDs(ids []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func entValidateSCIMGroupMemberIDs(ctx context.Context, q querier, workspaceID string, ids []string) error {
	for _, scimUserID := range ids {
		var exists bool
		if err := q.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM scim_users WHERE workspace_id = $1 AND id = $2 AND deleted_at IS NULL)`,
			workspaceID, scimUserID).Scan(&exists); err != nil {
			return SanitizeError(err)
		}
		if !exists {
			return store.ErrSCIMNotFound
		}
	}
	return nil
}

func (s *PostgresStore) UpsertSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupUpsertParams) (*store.SCIMGroupMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("scim group: workspace_id is required")
	}
	now := entNormalizeNow(params.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.SCIMGroupMutationResult, error) {
		var wsExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)`, workspaceID).Scan(&wsExists); err != nil {
			return nil, SanitizeError(err)
		}
		if !wsExists {
			return nil, store.ErrNotFound
		}
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return nil, err
		}
		var groupID string
		revocations := map[string]models.CredentialRevocationSummary{}
		if params.IsCreate {
			groupID = strings.TrimSpace(params.SCIMGroupID)
			if groupID == "" {
				groupID = id.New("scg")
			}
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scim_groups WHERE id = $1)`, groupID).Scan(&exists); err != nil {
				return nil, SanitizeError(err)
			}
			if exists {
				return nil, store.ErrConflict
			}
			displayName := strings.TrimSpace(params.DisplayName)
			if displayName == "" {
				return nil, fmt.Errorf("scim group: display_name is required")
			}
			members := entDedupeIDs(params.MemberIDs)
			if err := entValidateSCIMGroupMemberIDs(ctx, tx, workspaceID, members); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO scim_groups(id, workspace_id, external_id, display_name, mapped_role, created_at, updated_at) VALUES($1, $2, $3, $4, '', $5, $6)`,
				groupID, workspaceID, strings.TrimSpace(params.ExternalID), displayName, pgTime(now), pgTime(now)); err != nil {
				return nil, mapConflict(err)
			}
			for _, memberID := range members {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES($1, $2, $3, $4)`,
					workspaceID, groupID, memberID, pgTime(now)); err != nil {
					return nil, mapConflict(err)
				}
			}
		} else {
			groupID = strings.TrimSpace(params.SCIMGroupID)
			if groupID == "" {
				return nil, fmt.Errorf("scim group update: scim_group_id is required")
			}
			existing, err := entLoadSCIMGroup(ctx, tx, workspaceID, groupID)
			if err != nil {
				return nil, err
			}
			if params.ExpectedUpdatedAt != nil && !pgTime(existing.UpdatedAt).Equal(pgTime(*params.ExpectedUpdatedAt)) {
				return nil, store.ErrConflict
			}
			oldMembers := entDedupeIDs(existing.MemberIDs)
			var newMembers []string
			if params.ReplaceMembers {
				newMembers = entDedupeIDs(params.MemberIDs)
			} else {
				set := map[string]struct{}{}
				for _, id := range oldMembers {
					set[id] = struct{}{}
				}
				for _, id := range params.RemoveMemberIDs {
					delete(set, strings.TrimSpace(id))
				}
				for _, id := range params.AddMemberIDs {
					if id = strings.TrimSpace(id); id != "" {
						set[id] = struct{}{}
					}
				}
				newMembers = make([]string, 0, len(set))
				for id := range set {
					newMembers = append(newMembers, id)
				}
				sort.Strings(newMembers)
			}
			oldSet := map[string]struct{}{}
			newSet := map[string]struct{}{}
			for _, id := range oldMembers {
				oldSet[id] = struct{}{}
			}
			for _, id := range newMembers {
				newSet[id] = struct{}{}
			}
			var added, removed, affected []string
			for id := range newSet {
				if _, ok := oldSet[id]; !ok {
					added = append(added, id)
					affected = append(affected, id)
				}
			}
			for id := range oldSet {
				if _, ok := newSet[id]; !ok {
					removed = append(removed, id)
					affected = append(affected, id)
				}
			}
			sort.Strings(added)
			sort.Strings(removed)
			sort.Strings(affected)
			if err := entValidateSCIMGroupMemberIDs(ctx, tx, workspaceID, added); err != nil {
				return nil, err
			}
			states := map[string]entSCIMMemberRoleState{}
			for _, scimUserID := range affected {
				st, err := entCaptureSCIMRoleState(ctx, tx, workspaceID, scimUserID)
				if errors.Is(err, store.ErrSCIMNotFound) {
					continue
				}
				if err != nil {
					return nil, err
				}
				states[scimUserID] = st
			}
			displayName := existing.DisplayName
			externalID := existing.ExternalID
			if params.IsPatch {
				if params.DisplayNameSet != nil {
					displayName = strings.TrimSpace(*params.DisplayNameSet)
				}
				if params.ExternalIDSet != nil {
					externalID = strings.TrimSpace(*params.ExternalIDSet)
				}
			} else {
				displayName = firstNonEmpty(strings.TrimSpace(params.DisplayName), existing.DisplayName)
				externalID = strings.TrimSpace(params.ExternalID)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE scim_groups SET external_id = $1, display_name = $2, updated_at = $3 WHERE workspace_id = $4 AND id = $5`,
				externalID, displayName, pgTime(now), workspaceID, groupID); err != nil {
				return nil, mapConflict(err)
			}
			for _, scimUserID := range removed {
				if _, err := tx.ExecContext(ctx,
					`DELETE FROM scim_group_members WHERE workspace_id = $1 AND group_id = $2 AND scim_user_id = $3`,
					workspaceID, groupID, scimUserID); err != nil {
					return nil, SanitizeError(err)
				}
			}
			for _, scimUserID := range added {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES($1, $2, $3, $4)`,
					workspaceID, groupID, scimUserID, pgTime(now)); err != nil {
					return nil, mapConflict(err)
				}
			}
			revocations, err = entApplySCIMRoleRecompute(ctx, tx, workspaceID, states, now)
			if err != nil {
				return nil, err
			}
		}
		group, err := entLoadSCIMGroup(ctx, tx, workspaceID, groupID)
		if err != nil {
			return nil, err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*group, revocations, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.SCIMGroupMutationResult{Group: *group, Revocations: revocations, AuditResult: auditRes}, nil
	})
}

func (s *PostgresStore) DeleteSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupDeleteParams) (*store.SCIMGroupMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	groupID := strings.TrimSpace(params.SCIMGroupID)
	if workspaceID == "" || groupID == "" {
		return nil, fmt.Errorf("scim group delete: workspace_id and scim_group_id are required")
	}
	now := entNormalizeNow(params.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.SCIMGroupMutationResult, error) {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return nil, err
		}
		group, err := entLoadSCIMGroup(ctx, tx, workspaceID, groupID)
		if err != nil {
			return nil, err
		}
		members := entDedupeIDs(group.MemberIDs)
		states := map[string]entSCIMMemberRoleState{}
		for _, scimUserID := range members {
			st, err := entCaptureSCIMRoleState(ctx, tx, workspaceID, scimUserID)
			if errors.Is(err, store.ErrSCIMNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			states[scimUserID] = st
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM scim_group_members WHERE workspace_id = $1 AND group_id = $2`, workspaceID, groupID); err != nil {
			return nil, SanitizeError(err)
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM scim_groups WHERE workspace_id = $1 AND id = $2`, workspaceID, groupID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return nil, err
		}
		revocations, err := entApplySCIMRoleRecompute(ctx, tx, workspaceID, states, now)
		if err != nil {
			return nil, err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*group, revocations, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.SCIMGroupMutationResult{Group: *group, Revocations: revocations, AuditResult: auditRes}, nil
	})
}

func entResultingRolePermissions(ctx context.Context, q querier, workspaceID, groupID string, proposedRole *entRoleInfo, st entSCIMMemberRoleState) ([]string, error) {
	roles, otherCount, err := entSCIMMappedRoles(ctx, q, workspaceID, st.SCIMUser.UserID, groupID)
	if err != nil {
		return nil, err
	}
	postRoles := append([]entRoleInfo(nil), roles...)
	postCount := otherCount
	if proposedRole != nil {
		postRoles = append(postRoles, *proposedRole)
		postCount++
	}
	dominant := entChooseDominantRole(postRoles)
	var current []string
	if st.MemberExists {
		current = st.Role.Permissions
	}
	if postCount == 0 || dominant == nil {
		if st.HadMappedGroups {
			if st.MemberExists && st.Role.IsOwner {
				return current, nil
			}
			return nil, nil
		}
		return current, nil
	}
	if st.MemberExists && st.Role.IsOwner {
		return dominant.Permissions, nil
	}
	if !st.MemberExists {
		return dominant.Permissions, nil
	}
	if st.Role.ID == dominant.ID {
		return current, nil
	}
	if !permCovers(dominant.Permissions, st.Role.Permissions) {
		return nil, nil
	}
	return dominant.Permissions, nil
}

func (s *PostgresStore) SetSCIMGroupMappedRoleAuthorized(ctx context.Context, actor store.MutationActor, params store.SCIMGroupRoleParams) (*store.SCIMGroupRoleResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	groupID := strings.TrimSpace(params.SCIMGroupID)
	if workspaceID == "" || groupID == "" {
		return nil, fmt.Errorf("scim group role: workspace_id and scim_group_id are required")
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.SCIMGroupRoleResult, error) {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return nil, err
		}
		callerPerms, err := authorizeActorTx(ctx, tx, actor, workspaceID, models.PermMembersManage)
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		if !params.Now.IsZero() {
			now = params.Now.UTC()
		}
		group, err := entLoadSCIMGroup(ctx, tx, workspaceID, groupID)
		if err != nil {
			return nil, err
		}
		var previousRole *entRoleInfo
		if strings.TrimSpace(group.MappedRole) != "" {
			previousRole, err = entResolveWorkspaceRole(ctx, tx, workspaceID, group.MappedRole)
			if err != nil {
				return nil, err
			}
			if !permCovers(callerPerms, previousRole.Permissions) {
				return nil, store.ErrForbidden
			}
		}
		proposedRef := strings.TrimSpace(params.MappedRole)
		var proposedRole *entRoleInfo
		if proposedRef != "" {
			if strings.EqualFold(proposedRef, models.SystemRoleOwner) {
				return nil, store.ErrForbidden
			}
			proposedRole, err = entResolveWorkspaceRole(ctx, tx, workspaceID, proposedRef)
			if err != nil {
				return nil, err
			}
			if proposedRole.IsOwner {
				return nil, store.ErrForbidden
			}
			if !permCovers(callerPerms, proposedRole.Permissions) {
				return nil, store.ErrForbidden
			}
		}
		members := entDedupeIDs(group.MemberIDs)
		states := map[string]entSCIMMemberRoleState{}
		for _, scimUserID := range members {
			st, err := entCaptureSCIMRoleState(ctx, tx, workspaceID, scimUserID)
			if errors.Is(err, store.ErrSCIMNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			var currentPerms []string
			if st.MemberExists {
				currentPerms = st.Role.Permissions
			}
			resultingPerms, err := entResultingRolePermissions(ctx, tx, workspaceID, groupID, proposedRole, st)
			if err != nil {
				return nil, err
			}
			if !permCovers(callerPerms, currentPerms) || !permCovers(callerPerms, resultingPerms) {
				return nil, store.ErrForbidden
			}
			states[scimUserID] = st
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE scim_groups SET mapped_role = $1, updated_at = $2 WHERE workspace_id = $3 AND id = $4`,
			proposedRef, pgTime(now), workspaceID, groupID); err != nil {
			return nil, SanitizeError(err)
		}
		revocations, err := entApplySCIMRoleRecompute(ctx, tx, workspaceID, states, now)
		if err != nil {
			return nil, err
		}
		updated, err := entLoadSCIMGroup(ctx, tx, workspaceID, groupID)
		if err != nil {
			return nil, err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*updated, revocations, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.SCIMGroupRoleResult{Group: *updated, Revocations: revocations, AuditResult: auditRes}, nil
	})
}

func (s *PostgresStore) GetSCIMGroup(ctx context.Context, workspaceID, scimGroupID string) (*models.SCIMGroup, error) {
	return entLoadSCIMGroup(ctx, s.db, workspaceID, scimGroupID)
}

func (s *PostgresStore) ListSCIMGroups(ctx context.Context, workspaceID string, filter store.SCIMGroupFilter) ([]models.SCIMGroup, int, error) {
	where := ` WHERE workspace_id = $1`
	args := []any{workspaceID}
	if strings.TrimSpace(filter.DisplayName) != "" {
		args = append(args, strings.TrimSpace(filter.DisplayName))
		where += fmt.Sprintf(` AND lower(display_name) = lower($%d)`, len(args))
	}
	if strings.TrimSpace(filter.ExternalID) != "" {
		args = append(args, strings.TrimSpace(filter.ExternalID))
		where += fmt.Sprintf(` AND external_id = $%d`, len(args))
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_groups`+where, args...).Scan(&total); err != nil {
		return nil, 0, SanitizeError(err)
	}
	query := `SELECT ` + entSCIMGroupColumns + ` FROM scim_groups` + where + ` ORDER BY created_at ASC, id ASC`
	queryArgs := append([]any(nil), args...)
	if filter.HasLimit {
		if filter.Limit <= 0 {
			return []models.SCIMGroup{}, total, nil
		}
		queryArgs = append(queryArgs, filter.Limit)
		limitPos := len(queryArgs)
		queryArgs = append(queryArgs, max(0, filter.Offset))
		offsetPos := len(queryArgs)
		query += fmt.Sprintf(` LIMIT $%d OFFSET $%d`, limitPos, offsetPos)
	} else if filter.Offset > 0 {
		queryArgs = append(queryArgs, max(0, filter.Offset))
		query += fmt.Sprintf(` OFFSET $%d`, len(queryArgs))
	}
	rows, err := s.db.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, SanitizeError(err)
	}
	groups := []models.SCIMGroup{}
	for rows.Next() {
		g, err := entScanSCIMGroup(rows)
		if err != nil {
			rows.Close()
			return nil, 0, SanitizeError(err)
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, SanitizeError(err)
	}
	rows.Close()
	for i := range groups {
		members, err := entSCIMGroupMemberIDs(ctx, s.db, workspaceID, groups[i].ID)
		if err != nil {
			return nil, 0, err
		}
		groups[i].MemberIDs = members
	}
	return groups, total, nil
}

// Risk acceptance, applicability and suppression union

const entRiskAcceptanceColumns = `id, workspace_id, target_type, target_value, host_id, owner, approver_id, approver_email, justification_code, justification, vex_status, impact_statement, status, expires_at, revoked_at, revoked_by, revoke_reason, created_at, updated_at`

func entScanRiskAcceptance(row rowScanner, extra ...any) (models.RiskAcceptance, error) {
	var a models.RiskAcceptance
	var targetType, status string
	var expiresAt, createdAt, updatedAt time.Time
	var revokedAt sql.NullTime
	dest := []any{&a.ID, &a.WorkspaceID, &targetType, &a.TargetValue, &a.HostID, &a.Owner, &a.ApproverID, &a.ApproverEmail,
		&a.JustificationCode, &a.Justification, &a.VEXStatus, &a.ImpactStatement, &status, &expiresAt, &revokedAt,
		&a.RevokedBy, &a.RevokeReason, &createdAt, &updatedAt}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return a, err
	}
	a.TargetType = models.RiskAcceptanceTargetType(targetType)
	a.Status = models.RiskAcceptanceStatus(status)
	a.ExpiresAt = expiresAt.UTC()
	a.RevokedAt = nullTimePtr(revokedAt)
	a.CreatedAt = createdAt.UTC()
	a.UpdatedAt = updatedAt.UTC()
	return a, nil
}

type entActiveRiskAcceptance struct {
	Acceptance models.RiskAcceptance
	Coverages  []models.RiskAcceptanceCoverage
}

func entLoadActiveRiskAcceptances(ctx context.Context, q querier, workspaceID string, now time.Time) ([]entActiveRiskAcceptance, error) {
	return entLoadRiskAcceptancesByExpiry(ctx, q, workspaceID, now, false)
}

func entLoadRiskAcceptancesByExpiry(ctx context.Context, q querier, workspaceID string, now time.Time, expired bool) ([]entActiveRiskAcceptance, error) {
	op := ">"
	if expired {
		op = "<="
	}
	rows, err := q.QueryContext(ctx,
		`SELECT a.*, c.acceptance_id, COALESCE(c.fingerprint, ''), COALESCE(c.host_id, ''), COALESCE(c.cve_id, ''),
		        COALESCE(c.package_name, ''), COALESCE(c.package_version, ''), COALESCE(c.ecosystem, ''), COALESCE(c.product_id, '')
		 FROM (SELECT `+entRiskAcceptanceColumns+` FROM risk_acceptances
		       WHERE workspace_id = $1 AND status = $2 AND expires_at `+op+` $3) a
		 LEFT JOIN risk_acceptance_coverages c ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 ORDER BY a.created_at, a.id, c.fingerprint, c.host_id, c.cve_id`,
		workspaceID, string(models.RiskAcceptanceStatusActive), pgTime(now))
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	var acceptances []entActiveRiskAcceptance
	for rows.Next() {
		var covID sql.NullString
		var c models.RiskAcceptanceCoverage
		a, err := entScanRiskAcceptance(rows, &covID, &c.Fingerprint, &c.HostID, &c.CVEID, &c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID)
		if err != nil {
			return nil, SanitizeError(err)
		}
		if len(acceptances) == 0 || acceptances[len(acceptances)-1].Acceptance.ID != a.ID {
			acceptances = append(acceptances, entActiveRiskAcceptance{Acceptance: a})
		}
		if covID.Valid {
			c.AcceptanceID, c.WorkspaceID = covID.String, workspaceID
			last := &acceptances[len(acceptances)-1]
			last.Coverages = append(last.Coverages, c)
		}
	}
	return acceptances, SanitizeError(rows.Err())
}

func entCoverageIsZero(cov models.RiskAcceptanceCoverage) bool {
	return strings.TrimSpace(cov.Fingerprint) == "" && strings.TrimSpace(cov.CVEID) == "" && strings.TrimSpace(cov.ProductID) == ""
}

func entNormalizeProductIDForCompare(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	p, err := purl.Parse(trimmed)
	if err != nil {
		return trimmed
	}
	rest := p.Raw[4:]
	end := strings.IndexAny(rest, "/?#")
	prefix := strings.ToLower(p.Raw[:4])
	if end < 0 {
		return prefix + p.Type
	}
	return prefix + p.Type + rest[end:]
}

func entCoveragePinsMatch(cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	pkgName, pkgVersion, ecosystem, productID := models.ExtractFindingProductIdentity(f)
	if cov.PackageName != "" && cov.PackageName != pkgName {
		return false
	}
	if cov.PackageVersion != "" && cov.PackageVersion != pkgVersion {
		return false
	}
	if cov.Ecosystem != "" && !strings.EqualFold(strings.TrimSpace(cov.Ecosystem), strings.TrimSpace(ecosystem)) {
		return false
	}
	if cov.ProductID != "" && entNormalizeProductIDForCompare(cov.ProductID) != entNormalizeProductIDForCompare(productID) {
		return false
	}
	return true
}

func entRiskAcceptanceActive(a entActiveRiskAcceptance, now time.Time) bool {
	if a.Acceptance.Status != models.RiskAcceptanceStatusActive {
		return false
	}
	if a.Acceptance.RevokedAt != nil {
		return false
	}
	return a.Acceptance.ExpiresAt.After(now)
}

func entSyntheticRiskSuppression(a entActiveRiskAcceptance, f models.Finding) models.Suppression {
	expires := a.Acceptance.ExpiresAt
	reason := strings.TrimSpace(a.Acceptance.Justification)
	if reason == "" {
		reason = "risk acceptance " + a.Acceptance.ID
	}
	createdBy := strings.TrimSpace(a.Acceptance.Owner)
	if createdBy == "" {
		createdBy = a.Acceptance.ApproverID
	}
	return models.Suppression{
		ID:          a.Acceptance.ID,
		WorkspaceID: a.Acceptance.WorkspaceID,
		HostID:      a.Acceptance.HostID,
		Fingerprint: f.Fingerprint,
		Reason:      reason,
		CreatedBy:   createdBy,
		ExpiresAt:   &expires,
		CreatedAt:   a.Acceptance.CreatedAt,
	}
}

type entSuppressionReconcileScope struct {
	hostIDs      map[string]struct{}
	fingerprints map[string]struct{}
	all          bool
}

func entNewSuppressionReconcileScope() *entSuppressionReconcileScope {
	return &entSuppressionReconcileScope{
		hostIDs:      map[string]struct{}{},
		fingerprints: map[string]struct{}{},
	}
}

func (sc *entSuppressionReconcileScope) addHost(hostID string) {
	if hostID = strings.TrimSpace(hostID); hostID != "" {
		sc.hostIDs[hostID] = struct{}{}
	}
}

func (sc *entSuppressionReconcileScope) addFingerprint(fingerprint string) {
	if fingerprint = strings.TrimSpace(fingerprint); fingerprint != "" {
		sc.fingerprints[fingerprint] = struct{}{}
	}
}

func (sc *entSuppressionReconcileScope) addAcceptance(a entActiveRiskAcceptance) {
	sc.addHost(a.Acceptance.HostID)
	targetType := strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType)))
	targetValue := strings.TrimSpace(a.Acceptance.TargetValue)
	if targetType == string(models.RiskAcceptanceTargetFinding) || targetType == string(models.RiskAcceptanceTargetFingerprint) {
		sc.addFingerprint(targetValue)
	}
	valid := 0
	for _, cov := range a.Coverages {
		if entCoverageIsZero(cov) {
			continue
		}
		valid++
		sc.addHost(cov.HostID)
		sc.addFingerprint(cov.Fingerprint)
		if strings.TrimSpace(cov.HostID) == "" && strings.TrimSpace(cov.Fingerprint) == "" {
			sc.all = true
		}
	}
	if valid == 0 {
		if targetType == string(models.RiskAcceptanceTargetCVE) || targetValue == "" {
			sc.all = true
		}
	}
}

func entSuppressionScopeForAcceptances(acceptances []entActiveRiskAcceptance, extra map[string]struct{}) *entSuppressionReconcileScope {
	sc := entNewSuppressionReconcileScope()
	for hostID := range extra {
		sc.addHost(hostID)
	}
	for _, a := range acceptances {
		sc.addAcceptance(a)
	}
	return sc
}

type entRiskAcceptanceCoverageRef struct {
	acceptanceIdx int
	coverage      models.RiskAcceptanceCoverage
}

type entRiskAcceptanceIndex struct {
	acceptances []entActiveRiskAcceptance
	coverages   []entRiskAcceptanceCoverageRef
	byHostFP    map[string][]int
	byHostFPCVE map[string][]int
}

func entNewRiskAcceptanceIndex(acceptances []entActiveRiskAcceptance) *entRiskAcceptanceIndex {
	idx := &entRiskAcceptanceIndex{
		acceptances: acceptances,
		byHostFP:    map[string][]int{},
		byHostFPCVE: map[string][]int{},
	}
	for i := range acceptances {
		a := acceptances[i]
		targetType := strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType)))
		targetCVE := strings.ToUpper(strings.TrimSpace(a.Acceptance.TargetValue))
		for _, cov := range a.Coverages {
			if entCoverageIsZero(cov) {
				continue
			}
			entryIdx := len(idx.coverages)
			idx.coverages = append(idx.coverages, entRiskAcceptanceCoverageRef{acceptanceIdx: i, coverage: cov})
			baseKey := cov.HostID + "\x00" + cov.Fingerprint
			if targetType == string(models.RiskAcceptanceTargetCVE) {
				cve := strings.ToUpper(strings.TrimSpace(cov.CVEID))
				if cve == "" {
					cve = targetCVE
				}
				if cve == "" {
					continue
				}
				idx.byHostFPCVE[baseKey+"\x00"+cve] = append(idx.byHostFPCVE[baseKey+"\x00"+cve], entryIdx)
			} else {
				idx.byHostFP[baseKey] = append(idx.byHostFP[baseKey], entryIdx)
			}
		}
	}
	return idx
}

func (idx *entRiskAcceptanceIndex) candidateCoverageRefs(f models.Finding) []entRiskAcceptanceCoverageRef {
	if idx == nil || len(idx.coverages) == 0 {
		return nil
	}
	hosts := []string{""}
	if f.HostID != "" {
		hosts = append(hosts, f.HostID)
	}
	fingerprints := []string{""}
	if f.Fingerprint != "" {
		fingerprints = append(fingerprints, f.Fingerprint)
	}
	seen := map[int]struct{}{}
	var out []entRiskAcceptanceCoverageRef
	add := func(items []int) {
		for _, i := range items {
			if _, ok := seen[i]; ok {
				continue
			}
			seen[i] = struct{}{}
			out = append(out, idx.coverages[i])
		}
	}
	for _, hostID := range hosts {
		for _, fp := range fingerprints {
			add(idx.byHostFP[hostID+"\x00"+fp])
		}
	}
	for _, cve := range models.ExtractFindingCVEs(f) {
		cve = strings.ToUpper(strings.TrimSpace(cve))
		if cve == "" {
			continue
		}
		for _, hostID := range hosts {
			for _, fp := range fingerprints {
				add(idx.byHostFPCVE[hostID+"\x00"+fp+"\x00"+cve])
			}
		}
	}
	return out
}

func entDirectCoverageMatches(a entActiveRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	targetType := strings.ToLower(strings.TrimSpace(string(acc.TargetType)))
	if targetType != string(models.RiskAcceptanceTargetFinding) && targetType != string(models.RiskAcceptanceTargetFingerprint) {
		return false
	}
	targetValue := strings.TrimSpace(acc.TargetValue)
	targetOK := targetValue == ""
	if targetType == string(models.RiskAcceptanceTargetFingerprint) && targetValue == f.Fingerprint {
		targetOK = true
	}
	if targetType == string(models.RiskAcceptanceTargetFinding) && (targetValue == f.ID || targetValue == f.Fingerprint) {
		targetOK = true
	}
	if !targetOK {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return entCoveragePinsMatch(cov, f)
}

func entCVECoverageMatches(a entActiveRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding, cve string) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	if strings.ToLower(strings.TrimSpace(string(acc.TargetType))) != string(models.RiskAcceptanceTargetCVE) {
		return false
	}
	cveID := strings.TrimSpace(cov.CVEID)
	if cveID == "" {
		cveID = strings.TrimSpace(acc.TargetValue)
	}
	if !strings.EqualFold(cveID, cve) {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return entCoveragePinsMatch(cov, f)
}

func entRiskAcceptanceSuppressionForFindingIndexed(idx *entRiskAcceptanceIndex, f models.Finding, now time.Time) (models.Suppression, bool) {
	if idx == nil {
		return models.Suppression{}, false
	}
	refs := idx.candidateCoverageRefs(f)
	if len(refs) == 0 {
		return models.Suppression{}, false
	}
	directIdx := -1
	for _, ref := range refs {
		a := idx.acceptances[ref.acceptanceIdx]
		if !entRiskAcceptanceActive(a, now) {
			continue
		}
		if !entDirectCoverageMatches(a, ref.coverage, f) {
			continue
		}
		if directIdx < 0 || ref.acceptanceIdx < directIdx {
			directIdx = ref.acceptanceIdx
		}
	}
	if directIdx >= 0 {
		return entSyntheticRiskSuppression(idx.acceptances[directIdx], f), true
	}
	cves := models.ExtractFindingCVEs(f)
	if len(cves) == 0 {
		return models.Suppression{}, false
	}
	firstMatch := -1
	for _, cve := range cves {
		matchIdx := -1
		for _, ref := range refs {
			a := idx.acceptances[ref.acceptanceIdx]
			if !entRiskAcceptanceActive(a, now) {
				continue
			}
			if !entCVECoverageMatches(a, ref.coverage, f, cve) {
				continue
			}
			if matchIdx < 0 || ref.acceptanceIdx < matchIdx {
				matchIdx = ref.acceptanceIdx
			}
		}
		if matchIdx < 0 {
			return models.Suppression{}, false
		}
		if firstMatch < 0 {
			firstMatch = matchIdx
		}
	}
	if firstMatch < 0 {
		return models.Suppression{}, false
	}
	return entSyntheticRiskSuppression(idx.acceptances[firstMatch], f), true
}

func entDecodeAnyMap(raw string) map[string]any {
	out := map[string]any{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func entLoadFindingsForSuppression(ctx context.Context, q querier, workspaceID, hostFilter, fingerprintFilter string) ([]models.Finding, error) {
	query := `SELECT id, workspace_id, host_id, fingerprint, status, cve_ids_json, evidence_json, service
		FROM findings WHERE workspace_id = $1 AND status IN ('open', 'suppressed')`
	args := []any{workspaceID}
	if hostFilter != "" {
		args = append(args, hostFilter)
		query += fmt.Sprintf(` AND host_id = $%d`, len(args))
	}
	if fingerprintFilter != "" {
		args = append(args, fingerprintFilter)
		query += fmt.Sprintf(` AND fingerprint = $%d`, len(args))
	}
	return entScanSuppressionFindings(ctx, q, query, args...)
}

func entScanSuppressionFindings(ctx context.Context, q querier, query string, args ...any) ([]models.Finding, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.Finding{}
	for rows.Next() {
		var f models.Finding
		var status, cves, evidence string
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.HostID, &f.Fingerprint, &status, &cves, &evidence, &f.Service); err != nil {
			return nil, SanitizeError(err)
		}
		f.Status = models.FindingStatus(status)
		f.CVEIDs = decodeStrings(cves)
		f.Evidence = entDecodeAnyMap(evidence)
		out = append(out, f)
	}
	return out, SanitizeError(rows.Err())
}

func entLoadFindingsForSuppressionScope(ctx context.Context, q querier, workspaceID string, scope *entSuppressionReconcileScope) ([]models.Finding, error) {
	if scope == nil || scope.all {
		return entLoadFindingsForSuppression(ctx, q, workspaceID, "", "")
	}
	hostIDs := make([]string, 0, len(scope.hostIDs))
	for hostID := range scope.hostIDs {
		hostIDs = append(hostIDs, hostID)
	}
	sort.Strings(hostIDs)
	fingerprints := make([]string, 0, len(scope.fingerprints))
	for fp := range scope.fingerprints {
		fingerprints = append(fingerprints, fp)
	}
	sort.Strings(fingerprints)
	if len(hostIDs) == 0 && len(fingerprints) == 0 {
		return []models.Finding{}, nil
	}
	query := `SELECT id, workspace_id, host_id, fingerprint, status, cve_ids_json, evidence_json, service
		FROM findings WHERE workspace_id = $1 AND status IN ('open', 'suppressed') AND (`
	args := []any{workspaceID}
	var clauses []string
	if len(hostIDs) > 0 {
		args = append(args, hostIDs)
		clauses = append(clauses, fmt.Sprintf(`host_id = ANY($%d::text[])`, len(args)))
	}
	if len(fingerprints) > 0 {
		args = append(args, fingerprints)
		clauses = append(clauses, fmt.Sprintf(`fingerprint = ANY($%d::text[])`, len(args)))
	}
	query += strings.Join(clauses, " OR ") + `)`
	return entScanSuppressionFindings(ctx, q, query, args...)
}

func entReconcileSuppressionStatusScoped(ctx context.Context, q sqlTxConn, workspaceID string, now time.Time, scope *entSuppressionReconcileScope, promoteOpen bool) (map[string]struct{}, error) {
	findings, err := entLoadFindingsForSuppressionScope(ctx, q, workspaceID, scope)
	if err != nil {
		return nil, err
	}
	changed := map[string]struct{}{}
	if len(findings) == 0 {
		return changed, nil
	}
	sups, err := entLoadActiveSuppressionsAdaptive(ctx, q, workspaceID, "", entFindingFingerprints(findings), now)
	if err != nil {
		return nil, err
	}
	acceptances, err := entLoadActiveRiskAcceptances(ctx, q, workspaceID, now)
	if err != nil {
		return nil, err
	}
	idx := entNewRiskAcceptanceIndex(acceptances)
	matcher := entSuppressionMatcher(sups)
	for _, f := range findings {
		covered := false
		if _, ok := matcher(f.HostID, f.Fingerprint); ok {
			covered = true
		} else if _, ok := entRiskAcceptanceSuppressionForFindingIndexed(idx, f, now); ok {
			covered = true
		}
		desired := f.Status
		if f.Status == models.FindingStatusSuppressed && !covered {
			desired = models.FindingStatusOpen
		} else if f.Status == models.FindingStatusOpen && covered && promoteOpen {
			desired = models.FindingStatusSuppressed
		}
		if f.Status == desired {
			continue
		}
		n, err := rowsAffected(q.ExecContext(ctx,
			`UPDATE findings SET status = $1, resolved_at = CASE WHEN $2 = 'open' THEN NULL ELSE resolved_at END WHERE workspace_id = $3 AND id = $4 AND status = $5`,
			string(desired), string(desired), workspaceID, f.ID, string(f.Status)))
		if err != nil {
			return nil, err
		}
		if n == 1 && f.HostID != "" {
			changed[f.HostID] = struct{}{}
		}
	}
	return changed, nil
}

func entReconcileSuppressionStatusQ(ctx context.Context, q sqlTxConn, workspaceID string, now time.Time, hostFilter, fingerprintFilter string, promoteOpen bool) (map[string]struct{}, error) {
	scope := entNewSuppressionReconcileScope()
	if hostFilter == "" && fingerprintFilter == "" {
		scope.all = true
	} else {
		scope.addHost(hostFilter)
		scope.addFingerprint(fingerprintFilter)
	}
	return entReconcileSuppressionStatusScoped(ctx, q, workspaceID, now, scope, promoteOpen)
}

func entApplyHostSuppressionEffects(ctx context.Context, tx *sql.Tx, workspaceID string, hostIDs map[string]struct{}, now time.Time) error {
	if len(hostIDs) == 0 {
		return nil
	}
	if err := invalidateHostCaseVerificationTx(ctx, tx, workspaceID, hostIDs); err != nil {
		return err
	}
	for _, hostID := range entSortedHostSet(hostIDs) {
		all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
		if err != nil {
			return SanitizeError(err)
		}
		counts := analyzer.CountOpenFindings(all)
		var latestSnapshotID string
		err = tx.QueryRowContext(ctx, `SELECT latest_snapshot_id FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID).Scan(&latestSnapshotID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return SanitizeError(err)
		}
		postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, latestSnapshotID)
		if err != nil {
			return SanitizeError(err)
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET posture_score = $1, finding_counts_json = $2 WHERE workspace_id = $3 AND id = $4`,
			score, encodeJSON(counts), workspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
	}
	return nil
}

func entValidateRiskAcceptanceCoverages(coverages []models.RiskAcceptanceCoverage) error {
	for _, cov := range coverages {
		if entCoverageIsZero(cov) {
			return fmt.Errorf("risk acceptance: coverage requires fingerprint, cve_id, or product_id")
		}
	}
	return nil
}

func entRiskAcceptanceLifecycleAuditParams(workspaceID, eventID, action, message string, a models.RiskAcceptance, extra map[string]string, now time.Time) (store.GovernanceAuditAppendParams, error) {
	fields := map[string]string{
		"action":        action,
		"resource_type": "risk_acceptance",
		"resource_id":   a.ID,
		"workspace_id":  workspaceID,
		"status":        string(a.Status),
		"target_type":   string(a.TargetType),
		"target_value":  a.TargetValue,
		"host_id":       a.HostID,
	}
	for k, v := range extra {
		fields[k] = v
	}
	event := models.SecurityLogEvent{
		ID:          eventID,
		WorkspaceID: workspaceID,
		Hostname:    "server",
		Timestamp:   now.UTC(),
		Source:      "audit",
		Category:    action,
		Severity:    models.SeverityInfo,
		Actor:       "system",
		Process:     "risk_acceptance",
		Message:     message,
		Fields:      fields,
	}
	_, params, err := audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
	if err != nil {
		return store.GovernanceAuditAppendParams{}, err
	}
	params.Now = now
	return params, nil
}

func entInsertRiskAcceptanceTx(ctx context.Context, tx *sql.Tx, acceptance models.RiskAcceptance, coverages []models.RiskAcceptanceCoverage, now time.Time) (models.RiskAcceptance, error) {
	if strings.TrimSpace(acceptance.WorkspaceID) == "" {
		return acceptance, fmt.Errorf("risk acceptance: workspace_id is required")
	}
	if err := entValidateRiskAcceptanceCoverages(coverages); err != nil {
		return acceptance, err
	}
	if acceptance.ID == "" {
		acceptance.ID = id.New("ra")
	}
	if acceptance.Status == "" {
		acceptance.Status = models.RiskAcceptanceStatusActive
	}
	if acceptance.CreatedAt.IsZero() {
		acceptance.CreatedAt = now
	}
	if acceptance.UpdatedAt.IsZero() {
		acceptance.UpdatedAt = now
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO risk_acceptances(`+entRiskAcceptanceColumns+`) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`,
		acceptance.ID, acceptance.WorkspaceID, string(acceptance.TargetType), acceptance.TargetValue, acceptance.HostID,
		acceptance.Owner, acceptance.ApproverID, acceptance.ApproverEmail, acceptance.JustificationCode, acceptance.Justification,
		acceptance.VEXStatus, acceptance.ImpactStatement, string(acceptance.Status), pgTime(acceptance.ExpiresAt),
		nullableTimeValue(acceptance.RevokedAt), acceptance.RevokedBy, acceptance.RevokeReason,
		pgTime(acceptance.CreatedAt), pgTime(acceptance.UpdatedAt)); err != nil {
		return acceptance, mapConflict(err)
	}
	seen := map[string]struct{}{}
	for _, cov := range coverages {
		cov.WorkspaceID = acceptance.WorkspaceID
		cov.AcceptanceID = acceptance.ID
		key := strings.Join([]string{cov.AcceptanceID, cov.Fingerprint, cov.HostID, cov.CVEID, cov.PackageName, cov.PackageVersion, cov.Ecosystem, cov.ProductID}, "\x00")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO risk_acceptance_coverages(workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id)
			 VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			cov.WorkspaceID, cov.AcceptanceID, cov.Fingerprint, cov.HostID, cov.CVEID, cov.PackageName, cov.PackageVersion, cov.Ecosystem, cov.ProductID); err != nil {
			return acceptance, mapConflict(err)
		}
	}
	return acceptance, nil
}

func entSortedHostSet(hosts map[string]struct{}) []string {
	if len(hosts) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(hosts))
	for hostID := range hosts {
		if hostID != "" {
			out = append(out, hostID)
		}
	}
	sort.Strings(out)
	return out
}

func entRiskAcceptanceAffectedHosts(ctx context.Context, q querier, workspaceID string, acceptances []entActiveRiskAcceptance, extra map[string]struct{}, scope *entSuppressionReconcileScope, now time.Time) (map[string]struct{}, error) {
	hosts := map[string]struct{}{}
	for k := range extra {
		if k != "" {
			hosts[k] = struct{}{}
		}
	}
	for _, a := range acceptances {
		if a.Acceptance.HostID != "" {
			hosts[a.Acceptance.HostID] = struct{}{}
		}
		for _, cov := range a.Coverages {
			if cov.HostID != "" {
				hosts[cov.HostID] = struct{}{}
			}
		}
	}
	if len(acceptances) == 0 {
		return hosts, nil
	}
	if scope == nil {
		scope = entSuppressionScopeForAcceptances(acceptances, extra)
	}
	findings, err := entLoadFindingsForSuppressionScope(ctx, q, workspaceID, scope)
	if err != nil {
		return nil, err
	}
	idx := entNewRiskAcceptanceIndex(acceptances)
	for _, f := range findings {
		if _, covered := entRiskAcceptanceSuppressionForFindingIndexed(idx, f, now); covered {
			if f.HostID != "" {
				hosts[f.HostID] = struct{}{}
			}
		}
	}
	return hosts, nil
}

func (s *PostgresStore) CreateRiskAcceptanceAtomic(ctx context.Context, params store.RiskAcceptanceCreateParams) (*store.RiskAcceptanceMutationResult, error) {
	workspaceID := strings.TrimSpace(params.Acceptance.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("risk acceptance: workspace_id is required")
	}
	if len(params.Coverages) == 0 {
		return nil, fmt.Errorf("risk acceptance: at least one coverage is required")
	}
	if err := entValidateRiskAcceptanceCoverages(params.Coverages); err != nil {
		return nil, err
	}
	now := entNormalizeNow(params.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.RiskAcceptanceMutationResult, error) {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", workspaceID); err != nil {
			return nil, err
		}
		var wsExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)`, workspaceID).Scan(&wsExists); err != nil {
			return nil, SanitizeError(err)
		}
		if !wsExists {
			return nil, store.ErrNotFound
		}
		persisted, err := entInsertRiskAcceptanceTx(ctx, tx, params.Acceptance, params.Coverages, now)
		if err != nil {
			return nil, err
		}
		extra := map[string]struct{}{}
		for _, cov := range params.Coverages {
			if cov.HostID != "" {
				extra[cov.HostID] = struct{}{}
			}
		}
		active, err := entLoadActiveRiskAcceptances(ctx, tx, workspaceID, now)
		if err != nil {
			return nil, err
		}
		var matching []entActiveRiskAcceptance
		for _, a := range active {
			if a.Acceptance.ID == persisted.ID {
				matching = append(matching, a)
			}
		}
		scope := entSuppressionScopeForAcceptances(matching, extra)
		affected, err := entRiskAcceptanceAffectedHosts(ctx, tx, workspaceID, matching, extra, scope, now)
		if err != nil {
			return nil, err
		}
		changed, err := entReconcileSuppressionStatusScoped(ctx, tx, workspaceID, now, scope, true)
		if err != nil {
			return nil, err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := entApplyHostSuppressionEffects(ctx, tx, workspaceID, affected, now); err != nil {
			return nil, err
		}
		affectedList := entSortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(persisted, affectedList, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.RiskAcceptanceMutationResult{Acceptance: persisted, AffectedHosts: affectedList, AuditResult: auditRes}, nil
	})
}

func (s *PostgresStore) CreateRiskAcceptancesBatchAtomic(ctx context.Context, params store.RiskAcceptanceBatchCreateParams) (*store.RiskAcceptanceBatchResult, error) {
	now := entNormalizeNow(params.Now)
	if len(params.Items) == 0 {
		return &store.RiskAcceptanceBatchResult{Acceptances: []models.RiskAcceptance{}, AffectedHosts: []string{}}, nil
	}
	workspaceID := strings.TrimSpace(params.Items[0].Acceptance.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("risk acceptance batch: workspace_id is required")
	}
	for _, item := range params.Items {
		if strings.TrimSpace(item.Acceptance.WorkspaceID) != workspaceID {
			return nil, fmt.Errorf("risk acceptance batch: all items must belong to the same workspace")
		}
		if len(item.Coverages) == 0 {
			return nil, fmt.Errorf("risk acceptance batch: at least one coverage is required per item")
		}
		if err := entValidateRiskAcceptanceCoverages(item.Coverages); err != nil {
			return nil, err
		}
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.RiskAcceptanceBatchResult, error) {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", workspaceID); err != nil {
			return nil, err
		}
		var wsExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)`, workspaceID).Scan(&wsExists); err != nil {
			return nil, SanitizeError(err)
		}
		if !wsExists {
			return nil, store.ErrNotFound
		}
		persisted := make([]models.RiskAcceptance, 0, len(params.Items))
		extra := map[string]struct{}{}
		persistedIDs := map[string]struct{}{}
		for _, item := range params.Items {
			a, err := entInsertRiskAcceptanceTx(ctx, tx, item.Acceptance, item.Coverages, now)
			if err != nil {
				return nil, err
			}
			persisted = append(persisted, a)
			persistedIDs[a.ID] = struct{}{}
			if a.HostID != "" {
				extra[a.HostID] = struct{}{}
			}
			for _, cov := range item.Coverages {
				if cov.HostID != "" {
					extra[cov.HostID] = struct{}{}
				}
			}
		}
		active, err := entLoadActiveRiskAcceptances(ctx, tx, workspaceID, now)
		if err != nil {
			return nil, err
		}
		var matching []entActiveRiskAcceptance
		for _, a := range active {
			if _, ok := persistedIDs[a.Acceptance.ID]; ok {
				matching = append(matching, a)
			}
		}
		scope := entSuppressionScopeForAcceptances(matching, extra)
		affected, err := entRiskAcceptanceAffectedHosts(ctx, tx, workspaceID, matching, extra, scope, now)
		if err != nil {
			return nil, err
		}
		changed, err := entReconcileSuppressionStatusScoped(ctx, tx, workspaceID, now, scope, true)
		if err != nil {
			return nil, err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := entApplyHostSuppressionEffects(ctx, tx, workspaceID, affected, now); err != nil {
			return nil, err
		}
		affectedList := entSortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(persisted, affectedList, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.RiskAcceptanceBatchResult{Acceptances: persisted, AffectedHosts: affectedList, AuditResult: auditRes}, nil
	})
}

func (s *PostgresStore) GetRiskAcceptance(ctx context.Context, workspaceID, acceptanceID string) (*models.RiskAcceptance, error) {
	a, err := entScanRiskAcceptance(s.db.QueryRowContext(ctx,
		`SELECT `+entRiskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = $1 AND id = $2`, workspaceID, acceptanceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &a, nil
}

func (s *PostgresStore) ListRiskAcceptances(ctx context.Context, workspaceID string) ([]models.RiskAcceptance, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+entRiskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = $1 ORDER BY created_at DESC, id ASC`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.RiskAcceptance{}
	for rows.Next() {
		a, err := entScanRiskAcceptance(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, a)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListWorkspaceRiskAcceptanceCoverages(ctx context.Context, workspaceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = $1
		 ORDER BY acceptance_id ASC, fingerprint ASC, host_id ASC, cve_id ASC, package_name ASC, package_version ASC, ecosystem ASC, product_id ASC`,
		workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, c)
	}
	return out, SanitizeError(rows.Err())
}

func listActiveRiskAcceptanceFingerprintsTx(ctx context.Context, q querier, workspaceID, hostID string, now time.Time) ([]store.ActiveRiskAcceptanceFingerprint, error) {
	query := `SELECT a.id, a.target_type, a.target_value, a.host_id, c.host_id, c.fingerprint, a.expires_at
		 FROM risk_acceptances a
		 JOIN risk_acceptance_coverages c
		   ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 WHERE a.workspace_id = $1 AND a.status = $2 AND a.expires_at > $3`
	args := []any{workspaceID, string(models.RiskAcceptanceStatusActive), pgTime(now)}
	if hostID != "" {
		query += ` AND (a.host_id = '' OR a.host_id = $4) AND (c.host_id = '' OR c.host_id = $4)`
		args = append(args, hostID)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []store.ActiveRiskAcceptanceFingerprint{}
	for rows.Next() {
		var row store.ActiveRiskAcceptanceFingerprint
		var targetType string
		var expiresAt time.Time
		if err := rows.Scan(&row.AcceptanceID, &targetType, &row.TargetValue, &row.AccHostID, &row.CovHostID, &row.Fingerprint, &expiresAt); err != nil {
			return nil, SanitizeError(err)
		}
		row.TargetType = models.RiskAcceptanceTargetType(targetType)
		row.ExpiresAt = expiresAt.UTC()
		out = append(out, row)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListActiveRiskAcceptanceFingerprints(ctx context.Context, workspaceID, hostID string, now time.Time) ([]store.ActiveRiskAcceptanceFingerprint, error) {
	return listActiveRiskAcceptanceFingerprintsTx(ctx, s.db, workspaceID, hostID, now)
}

func (s *PostgresStore) ListRiskAcceptanceCoverages(ctx context.Context, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = $1 AND acceptance_id = $2
		 ORDER BY fingerprint ASC, host_id ASC, cve_id ASC, package_name ASC, package_version ASC, ecosystem ASC, product_id ASC`,
		workspaceID, acceptanceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, c)
	}
	return out, SanitizeError(rows.Err())
}

func entLoadRiskAcceptanceCoverages(ctx context.Context, q querier, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = $1 AND acceptance_id = $2`,
		workspaceID, acceptanceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, c)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) RevokeRiskAcceptanceAtomic(ctx context.Context, params store.RiskAcceptanceRevokeParams) (*store.RiskAcceptanceMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	acceptanceID := strings.TrimSpace(params.AcceptanceID)
	if workspaceID == "" || acceptanceID == "" {
		return nil, fmt.Errorf("risk acceptance revoke: workspace_id and acceptance_id are required")
	}
	now := entNormalizeNow(params.Now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.RiskAcceptanceMutationResult, error) {
		if err := advisoryLockTx(ctx, tx, "risk_acceptance", workspaceID); err != nil {
			return nil, err
		}
		existing, err := entScanRiskAcceptance(tx.QueryRowContext(ctx,
			`SELECT `+entRiskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = $1 AND id = $2`, workspaceID, acceptanceID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		coverages, err := entLoadRiskAcceptanceCoverages(ctx, tx, workspaceID, acceptanceID)
		if err != nil {
			return nil, err
		}
		extra := map[string]struct{}{}
		if existing.HostID != "" {
			extra[existing.HostID] = struct{}{}
		}
		for _, cov := range coverages {
			if cov.HostID != "" {
				extra[cov.HostID] = struct{}{}
			}
		}
		matching := []entActiveRiskAcceptance{{Acceptance: existing, Coverages: coverages}}
		scope := entSuppressionScopeForAcceptances(matching, extra)
		affected, err := entRiskAcceptanceAffectedHosts(ctx, tx, workspaceID, matching, extra, scope, now)
		if err != nil {
			return nil, err
		}
		if existing.Status != models.RiskAcceptanceStatusRevoked {
			revokedAt := now
			if _, err := tx.ExecContext(ctx,
				`UPDATE risk_acceptances SET status = $1, revoked_at = $2, revoked_by = $3, revoke_reason = $4, updated_at = $5
				 WHERE workspace_id = $6 AND id = $7`,
				string(models.RiskAcceptanceStatusRevoked), pgTime(now), params.RevokedBy, params.RevokeReason, pgTime(now),
				workspaceID, acceptanceID); err != nil {
				return nil, SanitizeError(err)
			}
			existing.Status = models.RiskAcceptanceStatusRevoked
			existing.RevokedAt = &revokedAt
			existing.RevokedBy = params.RevokedBy
			existing.RevokeReason = params.RevokeReason
			existing.UpdatedAt = pgTime(now)
		}
		changed, err := entReconcileSuppressionStatusScoped(ctx, tx, workspaceID, now, scope, false)
		if err != nil {
			return nil, err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := entApplyHostSuppressionEffects(ctx, tx, workspaceID, affected, now); err != nil {
			return nil, err
		}
		affectedList := entSortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(existing, affectedList, now)
			}
		}
		auditRes, err := entAppendAuditTx(ctx, tx, workspaceID, params.Audit, build, now)
		if err != nil {
			return nil, err
		}
		return &store.RiskAcceptanceMutationResult{Acceptance: existing, AffectedHosts: affectedList, AuditResult: auditRes}, nil
	})
}

func entExpireWorkspaceRiskAcceptancesTx(ctx context.Context, tx *sql.Tx, ws string, now time.Time) (int64, []entActiveRiskAcceptance, error) {
	now = entNormalizeNow(now)
	stamp := pgTime(now)
	if err := advisoryLockTx(ctx, tx, "risk_acceptance", ws); err != nil {
		return 0, nil, err
	}
	expired, err := entLoadRiskAcceptancesByExpiry(ctx, tx, ws, now, true)
	if err != nil {
		return 0, nil, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE risk_acceptances SET status = $1, updated_at = $2 WHERE workspace_id = $3 AND status = $4 AND expires_at <= $5`,
		string(models.RiskAcceptanceStatusExpired), stamp, ws, string(models.RiskAcceptanceStatusActive), stamp)
	n, err := rowsAffected(res, err)
	if err != nil {
		return 0, nil, err
	}
	for i := range expired {
		expired[i].Acceptance.Status = models.RiskAcceptanceStatusExpired
		expired[i].Acceptance.UpdatedAt = pgTime(now)
		eventID := "aud_ra_exp_" + expired[i].Acceptance.ID
		auditParams, err := entRiskAcceptanceLifecycleAuditParams(ws, eventID, "risk_acceptance.expired",
			"risk acceptance expired", expired[i].Acceptance,
			map[string]string{"expires_at": formatTime(expired[i].Acceptance.ExpiresAt)}, now)
		if err != nil {
			return 0, nil, err
		}
		if _, err := appendGovernanceAuditTx(ctx, tx, auditParams); err != nil {
			return 0, nil, err
		}
	}
	return n, expired, nil
}

func (s *PostgresStore) ExpireStaleRiskAcceptances(ctx context.Context, now time.Time) (int64, error) {
	now = entNormalizeNow(now)
	stamp := pgTime(now)
	return withTxResult(ctx, s, func(tx *sql.Tx) (int64, error) {
		rows, err := tx.QueryContext(ctx,
			`SELECT DISTINCT workspace_id FROM risk_acceptances WHERE status = $1 AND expires_at <= $2 ORDER BY workspace_id ASC`,
			string(models.RiskAcceptanceStatusActive), stamp)
		if err != nil {
			return 0, SanitizeError(err)
		}
		var workspaces []string
		for rows.Next() {
			var ws string
			if err := rows.Scan(&ws); err != nil {
				rows.Close()
				return 0, SanitizeError(err)
			}
			workspaces = append(workspaces, ws)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, SanitizeError(err)
		}
		rows.Close()
		sort.Strings(workspaces)
		var total int64
		for _, ws := range workspaces {
			n, expired, err := entExpireWorkspaceRiskAcceptancesTx(ctx, tx, ws, now)
			if err != nil {
				return 0, err
			}
			total += n
			if len(expired) == 0 {
				continue
			}
			scope := entSuppressionScopeForAcceptances(expired, nil)
			changed, err := entReconcileSuppressionStatusScoped(ctx, tx, ws, now, scope, false)
			if err != nil {
				return 0, err
			}
			if err := entApplyHostSuppressionEffects(ctx, tx, ws, changed, now); err != nil {
				return 0, err
			}
		}
		return total, nil
	})
}
