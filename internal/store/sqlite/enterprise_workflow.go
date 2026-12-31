package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.EnterpriseWorkflowStore = (*SQLiteStore)(nil)

func normalizeNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func appendEnterpriseAuditConn(ctx context.Context, conn *sql.Conn, workspaceID string, audit *store.GovernanceAuditAppendParams, build func() (store.GovernanceAuditAppendParams, error), now time.Time) (*store.GovernanceAuditAppendResult, error) {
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
	return appendGovernanceAuditConn(ctx, conn, params)
}

func scimAccessDeniedError() error {
	return fmt.Errorf("%w: %w", store.ErrSCIMUserDisabled, store.ErrForbidden)
}

func (s *SQLiteStore) UpsertSuppressionWithAuditAtomic(ctx context.Context, params store.SuppressionWithAuditParams) (*store.GovernanceAuditAppendResult, error) {
	sup := params.Suppression
	if strings.TrimSpace(sup.WorkspaceID) == "" {
		return nil, fmt.Errorf("suppression upsert: workspace_id is required")
	}
	defer s.invalidateSuppressionExpiry(sup.WorkspaceID)
	now := normalizeNow(params.Audit.Now)
	var auditRes *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := upsertSuppressionConn(ctx, conn, sup, now); err != nil {
			return err
		}
		audit := params.Audit
		if audit.WorkspaceID == "" {
			audit.WorkspaceID = sup.WorkspaceID
		}
		if audit.Now.IsZero() {
			audit.Now = now
		}
		ar, err := appendGovernanceAuditConn(ctx, conn, audit)
		if err != nil {
			return err
		}
		auditRes = ar
		return nil
	})
	if err != nil {
		return nil, err
	}
	return auditRes, nil
}

func (s *SQLiteStore) DeleteSuppressionWithAuditAtomic(ctx context.Context, params store.DeleteSuppressionWithAuditParams) (*store.GovernanceAuditAppendResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	fingerprint := strings.TrimSpace(params.Fingerprint)
	if workspaceID == "" || fingerprint == "" {
		return nil, fmt.Errorf("suppression delete: workspace_id and fingerprint are required")
	}
	defer s.invalidateSuppressionExpiry(workspaceID)
	now := normalizeNow(params.Audit.Now)
	var auditRes *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		hostIDs := map[string]struct{}{}
		var existingHostID string
		err := conn.QueryRowContext(ctx,
			`SELECT host_id FROM suppressions WHERE workspace_id = ? AND fingerprint = ?`, workspaceID, fingerprint).Scan(&existingHostID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if existingHostID != "" {
			hostIDs[existingHostID] = struct{}{}
		}
		if err := queryFindingHostIDsTx(ctx, conn, hostIDs,
			`SELECT DISTINCT host_id FROM findings WHERE workspace_id = ? AND fingerprint = ? AND status = 'suppressed'`,
			workspaceID, fingerprint); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM suppressions WHERE workspace_id = ? AND fingerprint = ?`, workspaceID, fingerprint); err != nil {
			return err
		}
		changedHosts, err := reconcileSuppressionStatusQ(ctx, conn, workspaceID, now, "", fingerprint, false)
		if err != nil {
			return err
		}
		for hostID := range changedHosts {
			hostIDs[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, hostIDs, now); err != nil {
			return err
		}
		audit := params.Audit
		if audit.WorkspaceID == "" {
			audit.WorkspaceID = workspaceID
		}
		if audit.Now.IsZero() {
			audit.Now = now
		}
		ar, err := appendGovernanceAuditConn(ctx, conn, audit)
		if err != nil {
			return err
		}
		auditRes = ar
		return nil
	})
	if err != nil {
		return nil, err
	}
	return auditRes, nil
}

// SCIM tokens, denial tombstones, users and groups

const scimTokenColumns = `id, workspace_id, name, token_hash, token_prefix, created_by, last_used_at, expires_at, revoked_at, created_at`

func scanSCIMToken(row rowScanner) (models.SCIMToken, error) {
	var t models.SCIMToken
	var lastUsed, expires, revoked sql.NullString
	var createdAt string
	err := row.Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.TokenHash, &t.TokenPrefix, &t.CreatedBy,
		&lastUsed, &expires, &revoked, &createdAt)
	if err != nil {
		return t, err
	}
	t.LastUsedAt = parseNullTime(lastUsed)
	t.ExpiresAt = parseNullTime(expires)
	t.RevokedAt = parseNullTime(revoked)
	t.CreatedAt = parseTime(createdAt)
	return t, nil
}

func (s *SQLiteStore) CreateSCIMToken(ctx context.Context, token models.SCIMToken) error {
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
		`INSERT INTO scim_tokens(`+scimTokenColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		token.ID, token.WorkspaceID, token.Name, token.TokenHash, token.TokenPrefix, token.CreatedBy,
		timePtrParam(token.LastUsedAt), timePtrParam(token.ExpiresAt), timePtrParam(token.RevokedAt), formatTime(token.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) GetSCIMTokenByHash(ctx context.Context, tokenHash string) (*models.SCIMToken, error) {
	t, err := scanSCIMToken(s.reader().QueryRowContext(ctx,
		`SELECT `+scimTokenColumns+` FROM scim_tokens WHERE token_hash = ?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *SQLiteStore) ListSCIMTokens(ctx context.Context, workspaceID string) ([]models.SCIMToken, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+scimTokenColumns+` FROM scim_tokens WHERE workspace_id = ? ORDER BY created_at DESC, id ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SCIMToken{}
	for rows.Next() {
		t, err := scanSCIMToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) TouchSCIMToken(ctx context.Context, workspaceID, tokenID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scim_tokens SET last_used_at = ? WHERE workspace_id = ? AND id = ?`,
		formatTime(usedAt.UTC()), workspaceID, tokenID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) RevokeSCIMToken(ctx context.Context, workspaceID, tokenID string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scim_tokens SET revoked_at = ? WHERE workspace_id = ? AND id = ? AND revoked_at IS NULL`,
		formatTime(revokedAt.UTC()), workspaceID, tokenID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var exists int
	if err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scim_tokens WHERE workspace_id = ? AND id = ?`, workspaceID, tokenID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return nil
}

const scimUserColumns = `id, workspace_id, user_id, external_id, user_name, email, display_name, active, deleted_at, created_at, updated_at`

func scanSCIMUser(row rowScanner) (models.SCIMUser, error) {
	var u models.SCIMUser
	var active int
	var deleted sql.NullString
	var createdAt, updatedAt string
	err := row.Scan(&u.ID, &u.WorkspaceID, &u.UserID, &u.ExternalID, &u.UserName, &u.Email, &u.DisplayName, &active, &deleted, &createdAt, &updatedAt)
	if err != nil {
		return u, err
	}
	u.Active = active != 0
	u.DeletedAt = parseNullTime(deleted)
	u.CreatedAt = parseTime(createdAt)
	u.UpdatedAt = parseTime(updatedAt)
	return u, nil
}

func scimDenialEmail(su models.SCIMUser) string {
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
	var exists int
	if err := q.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM scim_workspace_denials
		 WHERE workspace_id = ? AND cleared_at IS NULL
		   AND ((? <> '' AND user_id <> '' AND user_id = ?) OR (? <> '' AND email_lower <> '' AND email_lower = ?)))`,
		workspaceID, userID, userID, emailLower, emailLower).Scan(&exists); err != nil {
		return false, err
	}
	return exists != 0, nil
}

func (s *SQLiteStore) IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error) {
	return isSCIMDeniedQ(ctx, s.reader(), workspaceID, userID, email)
}

func insertSCIMDenialIfAbsentConn(ctx context.Context, conn *sql.Conn, workspaceID, userID, email, externalID string, now time.Time) error {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	externalID = strings.TrimSpace(externalID)
	if userID == "" && emailLower == "" && externalID == "" {
		return nil
	}
	var existing int
	if err := conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scim_workspace_denials
		 WHERE workspace_id = ? AND cleared_at IS NULL
		   AND ((? <> '' AND user_id <> '' AND user_id = ?) OR (? <> '' AND email_lower <> '' AND email_lower = ?))`,
		workspaceID, userID, userID, emailLower, emailLower).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	_, err := conn.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, external_id, reason, denied_at, cleared_at) VALUES(?, ?, ?, ?, ?, ?, ?, NULL)`,
		id.New("scd"), workspaceID, userID, emailLower, externalID, "deprovisioned", formatTime(now))
	return mapConflict(err)
}

func clearSCIMDenialsConn(ctx context.Context, conn *sql.Conn, workspaceID, userID, email, externalID string, now time.Time) error {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	externalID = strings.TrimSpace(externalID)
	if userID == "" && emailLower == "" && externalID == "" {
		return nil
	}
	_, err := conn.ExecContext(ctx,
		`UPDATE scim_workspace_denials SET cleared_at = ?
		 WHERE workspace_id = ? AND cleared_at IS NULL
		   AND ((? <> '' AND user_id = ?) OR (? <> '' AND email_lower = ?) OR (? <> '' AND external_id = ?))`,
		formatTime(now), workspaceID, userID, userID, emailLower, emailLower, externalID, externalID)
	return err
}

type wsRoleInfo struct {
	ID          string
	Name        string
	Permissions []string
	IsSystem    bool
	IsOwner     bool
}

func resolveWorkspaceRoleQ(ctx context.Context, q querier, workspaceID, ref string) (*wsRoleInfo, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, store.ErrNotFound
	}
	var info wsRoleInfo
	var perms string
	var isSystem int
	err := q.QueryRowContext(ctx,
		`SELECT id, name, permissions_json, is_system FROM workspace_roles
		 WHERE workspace_id = ? AND (lower(name) = lower(?) OR id = ?)
		 ORDER BY CASE WHEN lower(name) = lower(?) THEN 0 ELSE 1 END LIMIT 1`,
		workspaceID, ref, ref, ref).Scan(&info.ID, &info.Name, &perms, &isSystem)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	info.Permissions = decodeStrings(perms)
	info.IsSystem = isSystem != 0
	info.IsOwner = strings.EqualFold(info.Name, models.SystemRoleOwner)
	return &info, nil
}

func loadMembershipRoleQ(ctx context.Context, q querier, workspaceID, userID string) (wsRoleInfo, bool, error) {
	var info wsRoleInfo
	var perms string
	var isSystem int
	err := q.QueryRowContext(ctx,
		`SELECT wr.id, wr.name, wr.permissions_json, wr.is_system
		 FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).
		Scan(&info.ID, &info.Name, &perms, &isSystem)
	if errors.Is(err, sql.ErrNoRows) {
		return info, false, nil
	}
	if err != nil {
		return info, false, err
	}
	info.Permissions = decodeStrings(perms)
	info.IsSystem = isSystem != 0
	info.IsOwner = strings.EqualFold(info.Name, models.SystemRoleOwner)
	return info, true, nil
}

func scimMappedRolesQ(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string) ([]wsRoleInfo, int, error) {
	return scimMappedRolesFilteredQ(ctx, q, workspaceID, userID, excludeGroupID, true)
}

func scimMappedRolesIncludeInactiveQ(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string) ([]wsRoleInfo, int, error) {
	return scimMappedRolesFilteredQ(ctx, q, workspaceID, userID, excludeGroupID, false)
}

func scimMappedRolesFilteredQ(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string, requireActive bool) ([]wsRoleInfo, int, error) {
	query := `SELECT g.mapped_role FROM scim_users su
		JOIN scim_group_members gm ON gm.workspace_id = su.workspace_id AND gm.scim_user_id = su.id
		JOIN scim_groups g ON g.workspace_id = gm.workspace_id AND g.id = gm.group_id
		WHERE su.workspace_id = ? AND su.user_id = ? AND su.deleted_at IS NULL AND g.mapped_role <> ''`
	if requireActive {
		query += ` AND su.active = 1`
	}
	args := []any{workspaceID, userID}
	if excludeGroupID != "" {
		query += ` AND g.id <> ?`
		args = append(args, excludeGroupID)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	var refs []string
	for rows.Next() {
		var ref string
		if err := rows.Scan(&ref); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if strings.TrimSpace(ref) != "" {
			refs = append(refs, ref)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	roles := make([]wsRoleInfo, 0, len(refs))
	seen := map[string]struct{}{}
	for _, ref := range refs {
		info, err := resolveWorkspaceRoleQ(ctx, q, workspaceID, ref)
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

func chooseDominantRole(roles []wsRoleInfo) *wsRoleInfo {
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

func scimMappedRoleForUserQ(ctx context.Context, q querier, workspaceID, userID string) (*wsRoleInfo, int, error) {
	roles, count, err := scimMappedRolesQ(ctx, q, workspaceID, userID, "")
	if err != nil {
		return nil, 0, err
	}
	return chooseDominantRole(roles), count, nil
}

type scimMemberRoleState struct {
	SCIMUser        models.SCIMUser
	MemberExists    bool
	Role            wsRoleInfo
	HadMappedGroups bool
}

func captureSCIMRoleStateQ(ctx context.Context, q querier, workspaceID, scimUserID string) (scimMemberRoleState, error) {
	var st scimMemberRoleState
	su, err := scanSCIMUser(q.QueryRowContext(ctx,
		`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
	if errors.Is(err, sql.ErrNoRows) {
		return st, store.ErrSCIMNotFound
	}
	if err != nil {
		return st, err
	}
	st.SCIMUser = su
	role, exists, err := loadMembershipRoleQ(ctx, q, workspaceID, su.UserID)
	if err != nil {
		return st, err
	}
	st.MemberExists = exists
	st.Role = role
	_, mappedCount, err := scimMappedRolesQ(ctx, q, workspaceID, su.UserID, "")
	if err != nil {
		return st, err
	}
	st.HadMappedGroups = mappedCount > 0
	return st, nil
}

func removeSCIMUserMembershipConn(ctx context.Context, conn *sql.Conn, workspaceID, userID string, enforceOwner bool) (bool, error) {
	role, exists, err := loadMembershipRoleQ(ctx, conn, workspaceID, userID)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	if enforceOwner && role.IsOwner {
		if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
			return false, err
		}
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID); err != nil {
		return false, err
	}
	return true, nil
}

func applySCIMRoleRecomputeConn(ctx context.Context, conn *sql.Conn, workspaceID string, states map[string]scimMemberRoleState, now time.Time) (map[string]models.CredentialRevocationSummary, error) {
	revocations := map[string]models.CredentialRevocationSummary{}
	ids := make([]string, 0, len(states))
	for id := range states {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, scimUserID := range ids {
		st := states[scimUserID]
		su, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if su.DeletedAt != nil {
			continue
		}
		roles, mappedCount, err := scimMappedRolesQ(ctx, conn, workspaceID, su.UserID, "")
		if err != nil {
			return nil, err
		}
		dominant := chooseDominantRole(roles)
		if mappedCount == 0 || dominant == nil {
			if !st.HadMappedGroups {
				continue
			}
			if st.MemberExists && st.Role.IsOwner {
				continue
			}
			if su.Active {
				if _, err := conn.ExecContext(ctx,
					`UPDATE scim_users SET active = 0, updated_at = ? WHERE workspace_id = ? AND id = ?`,
					formatTime(now), workspaceID, su.ID); err != nil {
					return nil, err
				}
			}
			if st.MemberExists {
				if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, su.UserID); err != nil {
					return nil, err
				}
			}
			if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, su.UserID, scimDenialEmail(su), su.ExternalID, now); err != nil {
				return nil, err
			}
			rev, err := revokeUserCredentialsConn(ctx, conn, workspaceID, su.UserID, now)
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
			if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`, dominant.ID, workspaceID, su.UserID); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, dominant.Name, su.UserID); err != nil {
				return nil, err
			}
			rev, err := revokeUserCredentialsConn(ctx, conn, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if st.MemberExists && !permCovers(dominant.Permissions, st.Role.Permissions) {
			if _, err := conn.ExecContext(ctx,
				`UPDATE scim_users SET active = 0, updated_at = ? WHERE workspace_id = ? AND id = ?`,
				formatTime(now), workspaceID, su.ID); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, su.UserID); err != nil {
				return nil, err
			}
			if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, su.UserID, scimDenialEmail(su), su.ExternalID, now); err != nil {
				return nil, err
			}
			rev, err := revokeUserCredentialsConn(ctx, conn, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if st.MemberExists {
			if _, err := conn.ExecContext(ctx,
				`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`, dominant.ID, workspaceID, su.UserID); err != nil {
				return nil, err
			}
		} else {
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
				 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
				workspaceID, su.UserID, dominant.ID, formatTime(now)); err != nil {
				return nil, mapConflict(err)
			}
		}
		if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, dominant.Name, su.UserID); err != nil {
			return nil, err
		}
	}
	return revocations, nil
}

func (s *SQLiteStore) ProvisionOrUpdateSCIMUserAtomic(ctx context.Context, params store.SCIMUserUpsertParams) (*store.SCIMUserMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("scim user: workspace_id is required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMUserMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		var revocation models.CredentialRevocationSummary
		var scimUserID string
		if params.IsCreate {
			scimUserID = strings.TrimSpace(params.SCIMUserID)
			if scimUserID == "" {
				scimUserID = id.New("scu")
			}
			var exists int
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_users WHERE id = ?`, scimUserID).Scan(&exists); err != nil {
				return err
			}
			if exists > 0 {
				return store.ErrConflict
			}
			userName := strings.TrimSpace(params.UserName)
			if userName == "" {
				return fmt.Errorf("scim user: user_name is required")
			}
			email := strings.TrimSpace(params.Email)
			displayName := strings.TrimSpace(params.DisplayName)
			externalID := strings.TrimSpace(params.ExternalID)
			roleRef := strings.TrimSpace(params.RoleName)
			if roleRef == "" {
				roleRef = models.SystemRoleMember
			}
			roleInfo, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, roleRef)
			if err != nil {
				return err
			}
			effectiveEmail := strings.ToLower(email)
			if effectiveEmail == "" {
				effectiveEmail = strings.ToLower(userName)
			}
			userID := strings.TrimSpace(params.UserID)
			userExists := false
			if userID != "" {
				var found int
				if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&found); err != nil {
					return err
				}
				userExists = found > 0
			} else if effectiveEmail != "" {
				err := conn.QueryRowContext(ctx, `SELECT id FROM users WHERE workspace_id = ? AND lower(email) = lower(?) LIMIT 1`, workspaceID, effectiveEmail).Scan(&userID)
				if err == nil {
					userExists = true
				} else if !errors.Is(err, sql.ErrNoRows) {
					return err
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
						placeholders := make([]string, len(candidates))
						args := make([]any, 0, 1+2*len(candidates))
						args = append(args, workspaceID)
						for i, candidate := range candidates {
							placeholders[i] = "?"
							args = append(args, candidate)
						}
						for _, candidate := range candidates {
							args = append(args, candidate)
						}
						inClause := strings.Join(placeholders, ",")
						err := conn.QueryRowContext(ctx,
							`SELECT user_id FROM scim_users
							 WHERE workspace_id = ? AND (lower(user_name) IN (`+inClause+`) OR lower(email) IN (`+inClause+`))
							 ORDER BY CASE WHEN deleted_at IS NOT NULL THEN 0 ELSE 1 END, created_at DESC LIMIT 1`,
							args...).Scan(&userID)
						if err == nil {
							var found int
							if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&found); err != nil {
								return err
							}
							userExists = found > 0
							if !userExists {
								userID = ""
							}
						} else if !errors.Is(err, sql.ErrNoRows) {
							return err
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
				if _, err := conn.ExecContext(ctx,
					`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES(?, ?, ?, '', ?, 'scim', '', '', ?)`,
					userID, workspaceID, effectiveEmail, roleInfo.Name, formatTime(now)); err != nil {
					return mapConflict(err)
				}
			} else if effectiveEmail != "" {
				var currentEmail string
				err := conn.QueryRowContext(ctx,
					`SELECT email FROM users WHERE id = ? AND workspace_id = ?`, userID, workspaceID).Scan(&currentEmail)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if err == nil && !strings.EqualFold(currentEmail, effectiveEmail) {
					var collide int
					if err := conn.QueryRowContext(ctx,
						`SELECT COUNT(*) FROM users WHERE workspace_id = ? AND id <> ? AND lower(email) = lower(?)`,
						workspaceID, userID, effectiveEmail).Scan(&collide); err != nil {
						return err
					}
					if collide == 0 {
						if _, err := conn.ExecContext(ctx,
							`UPDATE users SET email = ? WHERE id = ? AND workspace_id = ?`,
							effectiveEmail, userID, workspaceID); err != nil {
							return mapConflict(err)
						}
					}
				}
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO scim_users(id, workspace_id, user_id, external_id, user_name, email, display_name, active, deleted_at, created_at, updated_at)
				 VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
				scimUserID, workspaceID, userID, externalID, userName, email, displayName, boolInt(params.Active), formatTime(now), formatTime(now)); err != nil {
				return mapConflict(err)
			}
			if params.Active {
				if err := clearSCIMDenialsConn(ctx, conn, workspaceID, userID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				current, memberExists, err := loadMembershipRoleQ(ctx, conn, workspaceID, userID)
				if err != nil {
					return err
				}
				if !memberExists || !current.IsOwner {
					if _, err := conn.ExecContext(ctx,
						`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
						 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
						workspaceID, userID, roleInfo.ID, formatTime(now)); err != nil {
						return mapConflict(err)
					}
					if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, roleInfo.Name, userID); err != nil {
						return err
					}
				}
			} else {
				if _, err := removeSCIMUserMembershipConn(ctx, conn, workspaceID, userID, true); err != nil {
					return err
				}
				if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, userID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				revocation, err = revokeUserCredentialsConn(ctx, conn, workspaceID, userID, now)
				if err != nil {
					return err
				}
			}
		} else {
			scimUserID = strings.TrimSpace(params.SCIMUserID)
			if scimUserID == "" {
				return fmt.Errorf("scim user update: scim_user_id is required")
			}
			existing, err := scanSCIMUser(conn.QueryRowContext(ctx,
				`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrSCIMNotFound
			}
			if err != nil {
				return err
			}
			if existing.DeletedAt != nil {
				return store.ErrSCIMNotFound
			}
			if params.ExpectedUpdatedAt != nil && !existing.UpdatedAt.Equal(params.ExpectedUpdatedAt.UTC()) {
				return store.ErrConflict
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
			currentRole, memberExists, err := loadMembershipRoleQ(ctx, conn, workspaceID, existing.UserID)
			if err != nil {
				return err
			}
			roleRef := strings.TrimSpace(params.RoleName)
			var desired wsRoleInfo
			switch {
			case roleRef != "":
				info, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, roleRef)
				if err != nil {
					return err
				}
				desired = *info
			case memberExists:
				desired = currentRole
			default:
				info, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, models.SystemRoleMember)
				if err != nil {
					return err
				}
				desired = *info
			}
			if !memberExists && requestedActive {
				roles, mappedCount, err := scimMappedRolesIncludeInactiveQ(ctx, conn, workspaceID, existing.UserID, "")
				if err != nil {
					return err
				}
				if mappedRole := chooseDominantRole(roles); mappedCount > 0 && mappedRole != nil && !mappedRole.IsOwner {
					desired = *mappedRole
				}
			}
			if memberExists && currentRole.IsOwner && (!requestedActive || desired.ID != currentRole.ID) {
				if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
					return err
				}
			}
			finalActive := requestedActive
			demoted := false
			if requestedActive && memberExists && !currentRole.IsOwner && desired.ID != currentRole.ID &&
				!permCovers(desired.Permissions, currentRole.Permissions) {
				demoted = true
				finalActive = false
			}
			res, err := conn.ExecContext(ctx,
				`UPDATE scim_users SET external_id = ?, user_name = ?, email = ?, display_name = ?, active = ?, updated_at = ?
				 WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL AND updated_at = ?`,
				externalID, userName, email, displayName, boolInt(finalActive), formatTime(now), workspaceID, scimUserID, formatTime(existing.UpdatedAt))
			if err != nil {
				return mapConflict(err)
			}
			if err := conflictIfUnchanged(res); err != nil {
				return err
			}
			if desiredEmail := strings.ToLower(strings.TrimSpace(firstNonEmpty(email, userName))); desiredEmail != "" {
				var primaryWS, currentEmail string
				err := conn.QueryRowContext(ctx, `SELECT workspace_id, email FROM users WHERE id = ?`, existing.UserID).Scan(&primaryWS, &currentEmail)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if err == nil && primaryWS == workspaceID && !strings.EqualFold(currentEmail, desiredEmail) {
					var collide int
					if err := conn.QueryRowContext(ctx,
						`SELECT COUNT(*) FROM users WHERE workspace_id = ? AND id <> ? AND lower(email) = lower(?)`,
						workspaceID, existing.UserID, desiredEmail).Scan(&collide); err != nil {
						return err
					}
					if collide == 0 {
						if _, err := conn.ExecContext(ctx, `UPDATE users SET email = ? WHERE id = ? AND workspace_id = ?`, desiredEmail, existing.UserID, workspaceID); err != nil {
							return mapConflict(err)
						}
					}
				}
			}
			if !finalActive || demoted {
				if memberExists {
					if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, existing.UserID); err != nil {
						return err
					}
				}
				if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, existing.UserID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				revocation, err = revokeUserCredentialsConn(ctx, conn, workspaceID, existing.UserID, now)
				if err != nil {
					return err
				}
			} else {
				if err := clearSCIMDenialsConn(ctx, conn, workspaceID, existing.UserID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				if !memberExists {
					if _, err := conn.ExecContext(ctx,
						`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
						 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
						workspaceID, existing.UserID, desired.ID, formatTime(now)); err != nil {
						return mapConflict(err)
					}
					if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, desired.Name, existing.UserID); err != nil {
						return err
					}
				} else if desired.ID != currentRole.ID {
					if _, err := conn.ExecContext(ctx,
						`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`,
						desired.ID, workspaceID, existing.UserID); err != nil {
						return err
					}
					if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, desired.Name, existing.UserID); err != nil {
						return err
					}
					if currentRole.IsOwner {
						revocation, err = revokeUserCredentialsConn(ctx, conn, workspaceID, existing.UserID, now)
						if err != nil {
							return err
						}
					}
				}
			}
		}
		updated, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(updated, revocation, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMUserMutationResult{User: updated, Revocation: revocation, Deleted: false, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) DeleteSCIMUserAtomic(ctx context.Context, params store.SCIMUserDeleteParams) (*store.SCIMUserMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	scimUserID := strings.TrimSpace(params.SCIMUserID)
	if workspaceID == "" || scimUserID == "" {
		return nil, fmt.Errorf("scim user delete: workspace_id and scim_user_id are required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMUserMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrSCIMNotFound
		}
		if err != nil {
			return err
		}
		if existing.DeletedAt != nil {
			return store.ErrSCIMNotFound
		}
		role, memberExists, err := loadMembershipRoleQ(ctx, conn, workspaceID, existing.UserID)
		if err != nil {
			return err
		}
		if memberExists && role.IsOwner {
			if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE scim_users SET active = 0, deleted_at = ?, updated_at = ? WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL`,
			formatTime(now), formatTime(now), workspaceID, scimUserID); err != nil {
			return err
		}
		groupStamp := formatTime(now)
		var maxGroupUpdated sql.NullString
		if err := conn.QueryRowContext(ctx,
			`SELECT MAX(g.updated_at) FROM scim_groups g
			 JOIN scim_group_members gm ON gm.workspace_id = g.workspace_id AND gm.group_id = g.id
			 WHERE gm.workspace_id = ? AND gm.scim_user_id = ?`, workspaceID, scimUserID).Scan(&maxGroupUpdated); err != nil {
			return err
		}
		if maxGroupUpdated.Valid && maxGroupUpdated.String != "" {
			if maxTime := parseTime(maxGroupUpdated.String); !now.After(maxTime) {
				groupStamp = formatTime(maxTime.Add(time.Nanosecond))
			}
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE scim_groups SET updated_at = ? WHERE workspace_id = ? AND id IN (
			 SELECT group_id FROM scim_group_members WHERE workspace_id = ? AND scim_user_id = ?)`,
			groupStamp, workspaceID, workspaceID, scimUserID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM scim_group_members WHERE workspace_id = ? AND scim_user_id = ?`, workspaceID, scimUserID); err != nil {
			return err
		}
		if memberExists {
			if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, existing.UserID); err != nil {
				return err
			}
		}
		if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, existing.UserID, scimDenialEmail(existing), existing.ExternalID, now); err != nil {
			return err
		}
		revocation, err := revokeUserCredentialsConn(ctx, conn, workspaceID, existing.UserID, now)
		if err != nil {
			return err
		}
		updated, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(updated, revocation, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMUserMutationResult{User: updated, Revocation: revocation, Deleted: true, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) GetSCIMUser(ctx context.Context, workspaceID, scimUserID string) (*models.SCIMUser, error) {
	u, err := scanSCIMUser(s.reader().QueryRowContext(ctx,
		`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL`, workspaceID, scimUserID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrSCIMNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *SQLiteStore) ListSCIMUsers(ctx context.Context, workspaceID string, filter store.SCIMUserFilter) ([]models.SCIMUser, int, error) {
	where := ` WHERE workspace_id = ? AND deleted_at IS NULL`
	args := []any{workspaceID}
	if strings.TrimSpace(filter.UserName) != "" {
		where += ` AND lower(user_name) = lower(?)`
		args = append(args, strings.TrimSpace(filter.UserName))
	}
	if strings.TrimSpace(filter.ExternalID) != "" {
		where += ` AND external_id = ?`
		args = append(args, strings.TrimSpace(filter.ExternalID))
	}
	if strings.TrimSpace(filter.Email) != "" {
		where += ` AND lower(email) = lower(?)`
		args = append(args, strings.TrimSpace(filter.Email))
	}
	if filter.Active != nil {
		where += ` AND active = ?`
		args = append(args, boolInt(*filter.Active))
	}
	var total int
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_users`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + scimUserColumns + ` FROM scim_users` + where + ` ORDER BY created_at ASC, id ASC`
	queryArgs := append([]any(nil), args...)
	if filter.HasLimit {
		if filter.Limit <= 0 {
			return []models.SCIMUser{}, total, nil
		}
		query += ` LIMIT ? OFFSET ?`
		queryArgs = append(queryArgs, filter.Limit, max(0, filter.Offset))
	} else if filter.Offset > 0 {
		query += ` LIMIT -1 OFFSET ?`
		queryArgs = append(queryArgs, filter.Offset)
	}
	rows, err := s.reader().QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []models.SCIMUser{}
	for rows.Next() {
		u, err := scanSCIMUser(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

const scimGroupColumns = `id, workspace_id, external_id, display_name, mapped_role, created_at, updated_at`

func scanSCIMGroup(row rowScanner) (models.SCIMGroup, error) {
	var g models.SCIMGroup
	var createdAt, updatedAt string
	err := row.Scan(&g.ID, &g.WorkspaceID, &g.ExternalID, &g.DisplayName, &g.MappedRole, &createdAt, &updatedAt)
	if err != nil {
		return g, err
	}
	g.CreatedAt = parseTime(createdAt)
	g.UpdatedAt = parseTime(updatedAt)
	g.MemberIDs = []string{}
	return g, nil
}

func scimGroupMemberIDsQ(ctx context.Context, q querier, workspaceID, groupID string) ([]string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT gm.scim_user_id FROM scim_group_members gm
		 JOIN scim_users su ON su.workspace_id = gm.workspace_id AND su.id = gm.scim_user_id
		 WHERE gm.workspace_id = ? AND gm.group_id = ? AND su.deleted_at IS NULL
		 ORDER BY gm.scim_user_id ASC`, workspaceID, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func loadSCIMGroupQ(ctx context.Context, q querier, workspaceID, groupID string) (*models.SCIMGroup, error) {
	g, err := scanSCIMGroup(q.QueryRowContext(ctx,
		`SELECT `+scimGroupColumns+` FROM scim_groups WHERE workspace_id = ? AND id = ?`, workspaceID, groupID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrSCIMNotFound
	}
	if err != nil {
		return nil, err
	}
	members, err := scimGroupMemberIDsQ(ctx, q, workspaceID, groupID)
	if err != nil {
		return nil, err
	}
	g.MemberIDs = members
	return &g, nil
}

func dedupeIDs(ids []string) []string {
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

func validateSCIMGroupMemberIDsQ(ctx context.Context, q querier, workspaceID string, ids []string) error {
	for _, scimUserID := range ids {
		var exists int
		if err := q.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM scim_users WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL`,
			workspaceID, scimUserID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return store.ErrSCIMNotFound
		}
	}
	return nil
}

func (s *SQLiteStore) UpsertSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupUpsertParams) (*store.SCIMGroupMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("scim group: workspace_id is required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMGroupMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		var groupID string
		revocations := map[string]models.CredentialRevocationSummary{}
		if params.IsCreate {
			groupID = strings.TrimSpace(params.SCIMGroupID)
			if groupID == "" {
				groupID = id.New("scg")
			}
			var exists int
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_groups WHERE id = ?`, groupID).Scan(&exists); err != nil {
				return err
			}
			if exists > 0 {
				return store.ErrConflict
			}
			displayName := strings.TrimSpace(params.DisplayName)
			if displayName == "" {
				return fmt.Errorf("scim group: display_name is required")
			}
			members := dedupeIDs(params.MemberIDs)
			if err := validateSCIMGroupMemberIDsQ(ctx, conn, workspaceID, members); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO scim_groups(id, workspace_id, external_id, display_name, mapped_role, created_at, updated_at) VALUES(?, ?, ?, ?, '', ?, ?)`,
				groupID, workspaceID, strings.TrimSpace(params.ExternalID), displayName, formatTime(now), formatTime(now)); err != nil {
				return mapConflict(err)
			}
			for _, memberID := range members {
				if _, err := conn.ExecContext(ctx,
					`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES(?, ?, ?, ?)`,
					workspaceID, groupID, memberID, formatTime(now)); err != nil {
					return mapConflict(err)
				}
			}
		} else {
			groupID = strings.TrimSpace(params.SCIMGroupID)
			if groupID == "" {
				return fmt.Errorf("scim group update: scim_group_id is required")
			}
			existing, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
			if err != nil {
				return err
			}
			if params.ExpectedUpdatedAt != nil && !existing.UpdatedAt.Equal(params.ExpectedUpdatedAt.UTC()) {
				return store.ErrConflict
			}
			oldMembers := dedupeIDs(existing.MemberIDs)
			var newMembers []string
			if params.ReplaceMembers {
				newMembers = dedupeIDs(params.MemberIDs)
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
			if err := validateSCIMGroupMemberIDsQ(ctx, conn, workspaceID, added); err != nil {
				return err
			}
			states := map[string]scimMemberRoleState{}
			for _, scimUserID := range affected {
				st, err := captureSCIMRoleStateQ(ctx, conn, workspaceID, scimUserID)
				if errors.Is(err, store.ErrSCIMNotFound) {
					continue
				}
				if err != nil {
					return err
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
			if _, err := conn.ExecContext(ctx,
				`UPDATE scim_groups SET external_id = ?, display_name = ?, updated_at = ? WHERE workspace_id = ? AND id = ?`,
				externalID, displayName, formatTime(now), workspaceID, groupID); err != nil {
				return mapConflict(err)
			}
			for _, scimUserID := range removed {
				if _, err := conn.ExecContext(ctx,
					`DELETE FROM scim_group_members WHERE workspace_id = ? AND group_id = ? AND scim_user_id = ?`,
					workspaceID, groupID, scimUserID); err != nil {
					return err
				}
			}
			for _, scimUserID := range added {
				if _, err := conn.ExecContext(ctx,
					`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES(?, ?, ?, ?)`,
					workspaceID, groupID, scimUserID, formatTime(now)); err != nil {
					return mapConflict(err)
				}
			}
			revocations, err = applySCIMRoleRecomputeConn(ctx, conn, workspaceID, states, now)
			if err != nil {
				return err
			}
		}
		group, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*group, revocations, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMGroupMutationResult{Group: *group, Revocations: revocations, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) DeleteSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupDeleteParams) (*store.SCIMGroupMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	groupID := strings.TrimSpace(params.SCIMGroupID)
	if workspaceID == "" || groupID == "" {
		return nil, fmt.Errorf("scim group delete: workspace_id and scim_group_id are required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMGroupMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		group, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		members := dedupeIDs(group.MemberIDs)
		states := map[string]scimMemberRoleState{}
		for _, scimUserID := range members {
			st, err := captureSCIMRoleStateQ(ctx, conn, workspaceID, scimUserID)
			if errors.Is(err, store.ErrSCIMNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			states[scimUserID] = st
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM scim_group_members WHERE workspace_id = ? AND group_id = ?`, workspaceID, groupID); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `DELETE FROM scim_groups WHERE workspace_id = ? AND id = ?`, workspaceID, groupID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return err
		}
		revocations, err := applySCIMRoleRecomputeConn(ctx, conn, workspaceID, states, now)
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*group, revocations, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMGroupMutationResult{Group: *group, Revocations: revocations, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func resultingRolePermissionsQ(ctx context.Context, q querier, workspaceID, groupID string, proposedRole *wsRoleInfo, st scimMemberRoleState) ([]string, error) {
	roles, otherCount, err := scimMappedRolesQ(ctx, q, workspaceID, st.SCIMUser.UserID, groupID)
	if err != nil {
		return nil, err
	}
	postRoles := append([]wsRoleInfo(nil), roles...)
	postCount := otherCount
	if proposedRole != nil {
		postRoles = append(postRoles, *proposedRole)
		postCount++
	}
	dominant := chooseDominantRole(postRoles)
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

func (s *SQLiteStore) SetSCIMGroupMappedRoleAuthorized(ctx context.Context, actor store.MutationActor, params store.SCIMGroupRoleParams) (*store.SCIMGroupRoleResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	groupID := strings.TrimSpace(params.SCIMGroupID)
	if workspaceID == "" || groupID == "" {
		return nil, fmt.Errorf("scim group role: workspace_id and scim_group_id are required")
	}
	var result *store.SCIMGroupRoleResult
	err := s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(conn *sql.Conn, now time.Time, callerPerms []string) error {
		if !params.Now.IsZero() {
			now = params.Now.UTC()
		}
		group, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		var previousRole *wsRoleInfo
		if strings.TrimSpace(group.MappedRole) != "" {
			previousRole, err = resolveWorkspaceRoleQ(ctx, conn, workspaceID, group.MappedRole)
			if err != nil {
				return err
			}
			if !permCovers(callerPerms, previousRole.Permissions) {
				return store.ErrForbidden
			}
		}
		proposedRef := strings.TrimSpace(params.MappedRole)
		var proposedRole *wsRoleInfo
		if proposedRef != "" {
			if strings.EqualFold(proposedRef, models.SystemRoleOwner) {
				return store.ErrForbidden
			}
			proposedRole, err = resolveWorkspaceRoleQ(ctx, conn, workspaceID, proposedRef)
			if err != nil {
				return err
			}
			if proposedRole.IsOwner {
				return store.ErrForbidden
			}
			if !permCovers(callerPerms, proposedRole.Permissions) {
				return store.ErrForbidden
			}
		}
		members := dedupeIDs(group.MemberIDs)
		states := map[string]scimMemberRoleState{}
		for _, scimUserID := range members {
			st, err := captureSCIMRoleStateQ(ctx, conn, workspaceID, scimUserID)
			if errors.Is(err, store.ErrSCIMNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			var currentPerms []string
			if st.MemberExists {
				currentPerms = st.Role.Permissions
			}
			resultingPerms, err := resultingRolePermissionsQ(ctx, conn, workspaceID, groupID, proposedRole, st)
			if err != nil {
				return err
			}
			if !permCovers(callerPerms, currentPerms) || !permCovers(callerPerms, resultingPerms) {
				return store.ErrForbidden
			}
			states[scimUserID] = st
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE scim_groups SET mapped_role = ?, updated_at = ? WHERE workspace_id = ? AND id = ?`,
			proposedRef, formatTime(now), workspaceID, groupID); err != nil {
			return err
		}
		revocations, err := applySCIMRoleRecomputeConn(ctx, conn, workspaceID, states, now)
		if err != nil {
			return err
		}
		updated, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*updated, revocations, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMGroupRoleResult{Group: *updated, Revocations: revocations, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) GetSCIMGroup(ctx context.Context, workspaceID, scimGroupID string) (*models.SCIMGroup, error) {
	return loadSCIMGroupQ(ctx, s.reader(), workspaceID, scimGroupID)
}

func (s *SQLiteStore) ListSCIMGroups(ctx context.Context, workspaceID string, filter store.SCIMGroupFilter) ([]models.SCIMGroup, int, error) {
	where := ` WHERE workspace_id = ?`
	args := []any{workspaceID}
	if strings.TrimSpace(filter.DisplayName) != "" {
		where += ` AND lower(display_name) = lower(?)`
		args = append(args, strings.TrimSpace(filter.DisplayName))
	}
	if strings.TrimSpace(filter.ExternalID) != "" {
		where += ` AND external_id = ?`
		args = append(args, strings.TrimSpace(filter.ExternalID))
	}
	var total int
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_groups`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + scimGroupColumns + ` FROM scim_groups` + where + ` ORDER BY created_at ASC, id ASC`
	queryArgs := append([]any(nil), args...)
	if filter.HasLimit {
		if filter.Limit <= 0 {
			return []models.SCIMGroup{}, total, nil
		}
		query += ` LIMIT ? OFFSET ?`
		queryArgs = append(queryArgs, filter.Limit, max(0, filter.Offset))
	} else if filter.Offset > 0 {
		query += ` LIMIT -1 OFFSET ?`
		queryArgs = append(queryArgs, filter.Offset)
	}
	rows, err := s.reader().QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	groups := []models.SCIMGroup{}
	for rows.Next() {
		g, err := scanSCIMGroup(rows)
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	for i := range groups {
		members, err := scimGroupMemberIDsQ(ctx, s.reader(), workspaceID, groups[i].ID)
		if err != nil {
			return nil, 0, err
		}
		groups[i].MemberIDs = members
	}
	return groups, total, nil
}

// Risk acceptance, applicability and suppression union

const riskAcceptanceColumns = `id, workspace_id, target_type, target_value, host_id, owner, approver_id, approver_email, justification_code, justification, vex_status, impact_statement, status, expires_at, revoked_at, revoked_by, revoke_reason, created_at, updated_at`

func scanRiskAcceptance(row rowScanner, extra ...any) (models.RiskAcceptance, error) {
	var a models.RiskAcceptance
	var targetType, status, expiresAt, createdAt, updatedAt string
	var revokedAt sql.NullString
	dest := []any{&a.ID, &a.WorkspaceID, &targetType, &a.TargetValue, &a.HostID, &a.Owner, &a.ApproverID, &a.ApproverEmail,
		&a.JustificationCode, &a.Justification, &a.VEXStatus, &a.ImpactStatement, &status, &expiresAt, &revokedAt,
		&a.RevokedBy, &a.RevokeReason, &createdAt, &updatedAt}
	err := row.Scan(append(dest, extra...)...)
	if err != nil {
		return a, err
	}
	a.TargetType = models.RiskAcceptanceTargetType(targetType)
	a.Status = models.RiskAcceptanceStatus(status)
	a.ExpiresAt = parseTime(expiresAt)
	a.RevokedAt = parseNullTime(revokedAt)
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

type activeRiskAcceptance struct {
	Acceptance models.RiskAcceptance
	Coverages  []models.RiskAcceptanceCoverage
}

type riskAcceptanceCacheEntry struct {
	index          *riskAcceptanceIndex
	loadedAt       time.Time
	earliestExpiry time.Time
}

func (s *SQLiteStore) cachedRiskAcceptanceIndex(ctx context.Context, q querier, workspaceID string, now time.Time) (*riskAcceptanceIndex, error) {
	var uv int64
	if err := q.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&uv); err != nil {
		return nil, err
	}

	s.riskAcceptanceMu.RLock()
	knownUV := s.riskAcceptanceUserVersion
	s.riskAcceptanceMu.RUnlock()
	if diff := int32(uv - knownUV); diff > 0 {
		s.riskAcceptanceMu.Lock()
		if int32(uv-s.riskAcceptanceUserVersion) > 0 {
			s.riskAcceptanceGen++
			clear(s.riskAcceptanceCache)
			s.riskAcceptanceUserVersion = uv
		}
		s.riskAcceptanceMu.Unlock()
	} else if diff < 0 {
		active, err := loadActiveRiskAcceptances(ctx, q, workspaceID, now)
		if err != nil {
			return nil, err
		}
		return newRiskAcceptanceIndex(active), nil
	}

	s.riskAcceptanceMu.RLock()
	entry, ok := s.riskAcceptanceCache[workspaceID]
	gen := s.riskAcceptanceGen
	curUV := s.riskAcceptanceUserVersion
	s.riskAcceptanceMu.RUnlock()
	if ok && curUV == uv && !now.Before(entry.loadedAt) && (entry.earliestExpiry.IsZero() || now.Before(entry.earliestExpiry)) {
		return entry.index, nil
	}
	active, err := loadActiveRiskAcceptances(ctx, q, workspaceID, now)
	if err != nil {
		return nil, err
	}
	entry = riskAcceptanceCacheEntry{index: newRiskAcceptanceIndex(active), loadedAt: now}
	for _, a := range active {
		if expiry := a.Acceptance.ExpiresAt; entry.earliestExpiry.IsZero() || expiry.Before(entry.earliestExpiry) {
			entry.earliestExpiry = expiry
		}
	}
	s.riskAcceptanceMu.Lock()
	if s.riskAcceptanceGen == gen && s.riskAcceptanceUserVersion == uv {
		s.riskAcceptanceCache[workspaceID] = entry
	}
	s.riskAcceptanceMu.Unlock()
	return entry.index, nil
}

// Hold the cache lock across COMMIT so the next writer cannot observe the previous generation.
func (s *SQLiteStore) withRiskAcceptanceTx(ctx context.Context, fn func(*sql.Conn, func(...string)) error) error {
	var changed, clearAll bool
	var workspaces []string
	var prevUV, nextUV int64
	invalidate := func(ids ...string) {
		changed = true
		if len(ids) == 0 {
			clearAll = true
			return
		}
		workspaces = append(workspaces, ids...)
	}
	locked := false
	defer func() {
		if locked {
			s.riskAcceptanceMu.Unlock()
		}
	}()
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := fn(conn, invalidate); err != nil {
			return err
		}
		if changed {
			if err := conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&prevUV); err != nil {
				return err
			}
			nextUV = int64(int32(prevUV) + 1)
			if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, nextUV)); err != nil {
				return err
			}
			s.riskAcceptanceMu.Lock()
			locked = true
		}
		return nil
	})
	if err == nil && changed {
		s.riskAcceptanceGen++
		if clearAll || prevUV != s.riskAcceptanceUserVersion {
			clear(s.riskAcceptanceCache)
		} else {
			for _, ws := range workspaces {
				delete(s.riskAcceptanceCache, ws)
			}
		}
		s.riskAcceptanceUserVersion = nextUV
	}
	return err
}

func loadActiveRiskAcceptances(ctx context.Context, q querier, workspaceID string, now time.Time) ([]activeRiskAcceptance, error) {
	return loadRiskAcceptancesByExpiry(ctx, q, workspaceID, now, false)
}

func loadRiskAcceptancesByExpiry(ctx context.Context, q querier, workspaceID string, now time.Time, expired bool) ([]activeRiskAcceptance, error) {
	op := ">"
	if expired {
		op = "<="
	}
	rows, err := q.QueryContext(ctx,
		`SELECT a.*, c.acceptance_id, COALESCE(c.fingerprint,''), COALESCE(c.host_id,''), COALESCE(c.cve_id,''),
		        COALESCE(c.package_name,''), COALESCE(c.package_version,''), COALESCE(c.ecosystem,''), COALESCE(c.product_id,'')
		 FROM (SELECT `+riskAcceptanceColumns+` FROM risk_acceptances
		       WHERE workspace_id = ? AND status = ? AND expires_at `+op+` ?) a
		 LEFT JOIN risk_acceptance_coverages c ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 ORDER BY a.created_at, a.id, c.fingerprint, c.host_id, c.cve_id`,
		workspaceID, string(models.RiskAcceptanceStatusActive), formatTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var acceptances []activeRiskAcceptance
	for rows.Next() {
		var id sql.NullString
		var c models.RiskAcceptanceCoverage
		a, err := scanRiskAcceptance(rows, &id, &c.Fingerprint, &c.HostID, &c.CVEID, &c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID)
		if err != nil {
			return nil, err
		}
		if len(acceptances) == 0 || acceptances[len(acceptances)-1].Acceptance.ID != a.ID {
			acceptances = append(acceptances, activeRiskAcceptance{Acceptance: a})
		}
		if id.Valid {
			c.AcceptanceID, c.WorkspaceID = id.String, workspaceID
			last := &acceptances[len(acceptances)-1]
			last.Coverages = append(last.Coverages, c)
		}
	}
	return acceptances, rows.Err()
}

func coverageIsZero(cov models.RiskAcceptanceCoverage) bool {
	return strings.TrimSpace(cov.Fingerprint) == "" && strings.TrimSpace(cov.CVEID) == "" && strings.TrimSpace(cov.ProductID) == ""
}

func normalizeProductIDForCompare(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "pkg:") {
		rest := trimmed[4:]
		end := strings.IndexAny(rest, "/?#@")
		if end < 0 {
			return "pkg:" + strings.ToLower(rest)
		}
		return "pkg:" + strings.ToLower(rest[:end]) + rest[end:]
	}
	return trimmed
}

func coveragePinsMatch(cov models.RiskAcceptanceCoverage, f models.Finding) bool {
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
	if cov.ProductID != "" && normalizeProductIDForCompare(cov.ProductID) != normalizeProductIDForCompare(productID) {
		return false
	}
	return true
}

func riskAcceptanceActive(a activeRiskAcceptance, now time.Time) bool {
	if a.Acceptance.Status != models.RiskAcceptanceStatusActive {
		return false
	}
	if a.Acceptance.RevokedAt != nil {
		return false
	}
	return a.Acceptance.ExpiresAt.After(now)
}

func syntheticRiskSuppression(a activeRiskAcceptance, f models.Finding) models.Suppression {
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

type suppressionReconcileScope struct {
	hostIDs      map[string]struct{}
	fingerprints map[string]struct{}
	all          bool
}

func newSuppressionReconcileScope() *suppressionReconcileScope {
	return &suppressionReconcileScope{
		hostIDs:      map[string]struct{}{},
		fingerprints: map[string]struct{}{},
	}
}

func (sc *suppressionReconcileScope) addHost(hostID string) {
	if hostID = strings.TrimSpace(hostID); hostID != "" {
		sc.hostIDs[hostID] = struct{}{}
	}
}

func (sc *suppressionReconcileScope) addFingerprint(fingerprint string) {
	if fingerprint = strings.TrimSpace(fingerprint); fingerprint != "" {
		sc.fingerprints[fingerprint] = struct{}{}
	}
}

func (sc *suppressionReconcileScope) addAcceptance(a activeRiskAcceptance) {
	sc.addHost(a.Acceptance.HostID)
	targetType := strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType)))
	targetValue := strings.TrimSpace(a.Acceptance.TargetValue)
	if targetType == string(models.RiskAcceptanceTargetFinding) || targetType == string(models.RiskAcceptanceTargetFingerprint) {
		sc.addFingerprint(targetValue)
	}
	valid := 0
	for _, cov := range a.Coverages {
		if coverageIsZero(cov) {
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

func suppressionScopeForAcceptances(acceptances []activeRiskAcceptance, extra map[string]struct{}) *suppressionReconcileScope {
	sc := newSuppressionReconcileScope()
	for hostID := range extra {
		sc.addHost(hostID)
	}
	for _, a := range acceptances {
		sc.addAcceptance(a)
	}
	return sc
}

type riskAcceptanceCoverageRef struct {
	acceptanceIdx int
	coverage      models.RiskAcceptanceCoverage
}

type riskAcceptanceIndex struct {
	acceptances []activeRiskAcceptance
	coverages   []riskAcceptanceCoverageRef
	byHostFP    map[string][]int
	byHostFPCVE map[string][]int
}

func newRiskAcceptanceIndex(acceptances []activeRiskAcceptance) *riskAcceptanceIndex {
	idx := &riskAcceptanceIndex{
		acceptances: acceptances,
		byHostFP:    map[string][]int{},
		byHostFPCVE: map[string][]int{},
	}
	for i := range acceptances {
		a := acceptances[i]
		targetType := strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType)))
		targetCVE := strings.ToUpper(strings.TrimSpace(a.Acceptance.TargetValue))
		for _, cov := range a.Coverages {
			if coverageIsZero(cov) {
				continue
			}
			entryIdx := len(idx.coverages)
			idx.coverages = append(idx.coverages, riskAcceptanceCoverageRef{acceptanceIdx: i, coverage: cov})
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

func (idx *riskAcceptanceIndex) candidateCoverageRefs(f models.Finding) []riskAcceptanceCoverageRef {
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
	var out []riskAcceptanceCoverageRef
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

func directCoverageMatches(a activeRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding) bool {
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
	return coveragePinsMatch(cov, f)
}

func cveCoverageMatches(a activeRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding, cve string) bool {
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
	return coveragePinsMatch(cov, f)
}

func riskAcceptanceSuppressionForFindingIndexed(idx *riskAcceptanceIndex, f models.Finding, now time.Time) (models.Suppression, bool) {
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
		if !riskAcceptanceActive(a, now) {
			continue
		}
		if !directCoverageMatches(a, ref.coverage, f) {
			continue
		}
		if directIdx < 0 || ref.acceptanceIdx < directIdx {
			directIdx = ref.acceptanceIdx
		}
	}
	if directIdx >= 0 {
		return syntheticRiskSuppression(idx.acceptances[directIdx], f), true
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
			if !riskAcceptanceActive(a, now) {
				continue
			}
			if !cveCoverageMatches(a, ref.coverage, f, cve) {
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
	return syntheticRiskSuppression(idx.acceptances[firstMatch], f), true
}

func loadFindingsForSuppressionQ(ctx context.Context, q querier, workspaceID, hostFilter, fingerprintFilter string) ([]models.Finding, error) {
	query := `SELECT id, workspace_id, host_id, fingerprint, status, cve_ids_json, evidence_json, service
		FROM findings WHERE workspace_id = ? AND status IN ('open', 'suppressed')`
	args := []any{workspaceID}
	if hostFilter != "" {
		query += ` AND host_id = ?`
		args = append(args, hostFilter)
	}
	if fingerprintFilter != "" {
		query += ` AND fingerprint = ?`
		args = append(args, fingerprintFilter)
	}
	return scanSuppressionFindingsQ(ctx, q, query, args...)
}

func scanSuppressionFindingsQ(ctx context.Context, q querier, query string, args ...any) ([]models.Finding, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Finding{}
	for rows.Next() {
		var f models.Finding
		var status, cves, evidence string
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.HostID, &f.Fingerprint, &status, &cves, &evidence, &f.Service); err != nil {
			return nil, err
		}
		f.Status = models.FindingStatus(status)
		f.CVEIDs = decodeStrings(cves)
		f.Evidence = decodeAnyMap(evidence)
		out = append(out, f)
	}
	return out, rows.Err()
}

func loadFindingsForSuppressionScopeQ(ctx context.Context, q querier, workspaceID string, scope *suppressionReconcileScope) ([]models.Finding, error) {
	if scope == nil {
		return loadFindingsForSuppressionQ(ctx, q, workspaceID, "", "")
	}
	if scope.all {
		return loadFindingsForSuppressionQ(ctx, q, workspaceID, "", "")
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
		FROM findings WHERE workspace_id = ? AND status IN ('open', 'suppressed') AND (`
	args := []any{workspaceID}
	var clauses []string
	if len(hostIDs) > 0 {
		clauses = append(clauses, `host_id IN (SELECT value FROM json_each(?))`)
		args = append(args, encodeJSON(hostIDs))
	}
	if len(fingerprints) > 0 {
		clauses = append(clauses, `fingerprint IN (SELECT value FROM json_each(?))`)
		args = append(args, encodeJSON(fingerprints))
	}
	query += strings.Join(clauses, " OR ") + `)`
	return scanSuppressionFindingsQ(ctx, q, query, args...)
}

func reconcileSuppressionStatusScopedQ(ctx context.Context, q sqlExecutor, workspaceID string, now time.Time, scope *suppressionReconcileScope, promoteOpen bool) (map[string]struct{}, error) {
	findings, err := loadFindingsForSuppressionScopeQ(ctx, q, workspaceID, scope)
	if err != nil {
		return nil, err
	}
	changed := map[string]struct{}{}
	if len(findings) == 0 {
		return changed, nil
	}
	sups, err := loadActiveSuppressionsAdaptive(ctx, q, workspaceID, "", findingFingerprints(findings), now)
	if err != nil {
		return nil, err
	}
	acceptances, err := loadActiveRiskAcceptances(ctx, q, workspaceID, now)
	if err != nil {
		return nil, err
	}
	idx := newRiskAcceptanceIndex(acceptances)
	matcher := suppressionMatcher(sups)
	for _, f := range findings {
		covered := false
		if _, ok := matcher(f.HostID, f.Fingerprint); ok {
			covered = true
		} else if _, ok := riskAcceptanceSuppressionForFindingIndexed(idx, f, now); ok {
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
		if _, err := q.ExecContext(ctx,
			`UPDATE findings SET status = ?, resolved_at = CASE WHEN ? = 'open' THEN NULL ELSE resolved_at END WHERE workspace_id = ? AND id = ?`,
			string(desired), string(desired), workspaceID, f.ID); err != nil {
			return nil, err
		}
		if f.HostID != "" {
			changed[f.HostID] = struct{}{}
		}
	}
	return changed, nil
}

func reconcileSuppressionStatusQ(ctx context.Context, q sqlExecutor, workspaceID string, now time.Time, hostFilter, fingerprintFilter string, promoteOpen bool) (map[string]struct{}, error) {
	scope := newSuppressionReconcileScope()
	if hostFilter == "" && fingerprintFilter == "" {
		scope.all = true
	} else {
		scope.addHost(hostFilter)
		scope.addFingerprint(fingerprintFilter)
	}
	return reconcileSuppressionStatusScopedQ(ctx, q, workspaceID, now, scope, promoteOpen)
}

func applyHostSuppressionEffectsQ(ctx context.Context, q sqlExecutor, workspaceID string, hostIDs map[string]struct{}, now time.Time) error {
	if len(hostIDs) == 0 {
		return nil
	}
	if err := invalidateHostCaseVerificationTx(ctx, q, workspaceID, hostIDs); err != nil {
		return err
	}
	for hostID := range hostIDs {
		all, err := loadHostFindingsTx(ctx, q, workspaceID, hostID)
		if err != nil {
			return err
		}
		counts := analyzer.CountOpenFindings(all)
		var latestSnapshotID string
		err = q.QueryRowContext(ctx, `SELECT latest_snapshot_id FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&latestSnapshotID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		postureSnap, err := loadSnapshotForPostureTx(ctx, q, workspaceID, latestSnapshotID)
		if err != nil {
			return err
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
		if _, err := q.ExecContext(ctx,
			`UPDATE hosts SET posture_score = ?, finding_counts_json = ? WHERE workspace_id = ? AND id = ?`,
			score, encodeJSON(counts), workspaceID, hostID); err != nil {
			return err
		}
	}
	return nil
}

func nextSuppressionExpiryQ(ctx context.Context, q querier, workspaceID string, now time.Time) (time.Time, error) {
	stamp := formatTime(now)
	var manual, risk sql.NullString
	if err := q.QueryRowContext(ctx,
		`SELECT (SELECT MIN(expires_at) FROM suppressions WHERE workspace_id = ? AND expires_at > ?),
		        (SELECT MIN(expires_at) FROM risk_acceptances WHERE workspace_id = ? AND status = ? AND expires_at > ?)`,
		workspaceID, stamp, workspaceID, string(models.RiskAcceptanceStatusActive), stamp).Scan(&manual, &risk); err != nil {
		return time.Time{}, err
	}
	var next time.Time
	for _, ns := range []sql.NullString{manual, risk} {
		if !ns.Valid || ns.String == "" {
			continue
		}
		t := parseTime(ns.String)
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	return next, nil
}

func validateRiskAcceptanceCoverages(coverages []models.RiskAcceptanceCoverage) error {
	for _, cov := range coverages {
		if coverageIsZero(cov) {
			return fmt.Errorf("risk acceptance: coverage requires fingerprint, cve_id, or product_id")
		}
	}
	return nil
}

func riskAcceptanceLifecycleAuditParams(workspaceID, eventID, action, message string, a models.RiskAcceptance, extra map[string]string, now time.Time) (store.GovernanceAuditAppendParams, error) {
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

func insertRiskAcceptanceConn(ctx context.Context, conn *sql.Conn, acceptance models.RiskAcceptance, coverages []models.RiskAcceptanceCoverage, now time.Time) (models.RiskAcceptance, error) {
	if strings.TrimSpace(acceptance.WorkspaceID) == "" {
		return acceptance, fmt.Errorf("risk acceptance: workspace_id is required")
	}
	if err := validateRiskAcceptanceCoverages(coverages); err != nil {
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
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO risk_acceptances(`+riskAcceptanceColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		acceptance.ID, acceptance.WorkspaceID, string(acceptance.TargetType), acceptance.TargetValue, acceptance.HostID,
		acceptance.Owner, acceptance.ApproverID, acceptance.ApproverEmail, acceptance.JustificationCode, acceptance.Justification,
		acceptance.VEXStatus, acceptance.ImpactStatement, string(acceptance.Status), formatTime(acceptance.ExpiresAt),
		timePtrParam(acceptance.RevokedAt), acceptance.RevokedBy, acceptance.RevokeReason,
		formatTime(acceptance.CreatedAt), formatTime(acceptance.UpdatedAt)); err != nil {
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
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO risk_acceptance_coverages(workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cov.WorkspaceID, cov.AcceptanceID, cov.Fingerprint, cov.HostID, cov.CVEID, cov.PackageName, cov.PackageVersion, cov.Ecosystem, cov.ProductID); err != nil {
			return acceptance, mapConflict(err)
		}
	}
	return acceptance, nil
}

func riskAcceptanceAffectedHostsQ(ctx context.Context, q querier, workspaceID string, acceptances []activeRiskAcceptance, extra map[string]struct{}, scope *suppressionReconcileScope, now time.Time) (map[string]struct{}, error) {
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
		scope = suppressionScopeForAcceptances(acceptances, extra)
	}
	findings, err := loadFindingsForSuppressionScopeQ(ctx, q, workspaceID, scope)
	if err != nil {
		return nil, err
	}
	idx := newRiskAcceptanceIndex(acceptances)
	for _, f := range findings {
		if _, covered := riskAcceptanceSuppressionForFindingIndexed(idx, f, now); covered {
			if f.HostID != "" {
				hosts[f.HostID] = struct{}{}
			}
		}
	}
	return hosts, nil
}

func (s *SQLiteStore) CreateRiskAcceptanceAtomic(ctx context.Context, params store.RiskAcceptanceCreateParams) (*store.RiskAcceptanceMutationResult, error) {
	workspaceID := strings.TrimSpace(params.Acceptance.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("risk acceptance: workspace_id is required")
	}
	if len(params.Coverages) == 0 {
		return nil, fmt.Errorf("risk acceptance: at least one coverage is required")
	}
	if err := validateRiskAcceptanceCoverages(params.Coverages); err != nil {
		return nil, err
	}
	now := normalizeNow(params.Now)
	defer s.invalidateSuppressionExpiry(workspaceID)
	var result *store.RiskAcceptanceMutationResult
	err := s.withRiskAcceptanceTx(ctx, func(conn *sql.Conn, invalidate func(...string)) error {
		invalidate(workspaceID)
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		persisted, err := insertRiskAcceptanceConn(ctx, conn, params.Acceptance, params.Coverages, now)
		if err != nil {
			return err
		}
		extra := map[string]struct{}{}
		for _, cov := range params.Coverages {
			if cov.HostID != "" {
				extra[cov.HostID] = struct{}{}
			}
		}
		active, err := loadActiveRiskAcceptances(ctx, conn, workspaceID, now)
		if err != nil {
			return err
		}
		var matching []activeRiskAcceptance
		for _, a := range active {
			if a.Acceptance.ID == persisted.ID {
				matching = append(matching, a)
			}
		}
		scope := suppressionScopeForAcceptances(matching, extra)
		affected, err := riskAcceptanceAffectedHostsQ(ctx, conn, workspaceID, matching, extra, scope, now)
		if err != nil {
			return err
		}
		changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, workspaceID, now, scope, true)
		if err != nil {
			return err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, affected, now); err != nil {
			return err
		}
		affectedList := sortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(persisted, affectedList, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.RiskAcceptanceMutationResult{Acceptance: persisted, AffectedHosts: affectedList, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func sortedHostSet(hosts map[string]struct{}) []string {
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

func (s *SQLiteStore) CreateRiskAcceptancesBatchAtomic(ctx context.Context, params store.RiskAcceptanceBatchCreateParams) (*store.RiskAcceptanceBatchResult, error) {
	now := normalizeNow(params.Now)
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
		if err := validateRiskAcceptanceCoverages(item.Coverages); err != nil {
			return nil, err
		}
	}
	defer s.invalidateSuppressionExpiry(workspaceID)
	var result *store.RiskAcceptanceBatchResult
	err := s.withRiskAcceptanceTx(ctx, func(conn *sql.Conn, invalidate func(...string)) error {
		invalidate(workspaceID)
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		persisted := make([]models.RiskAcceptance, 0, len(params.Items))
		extra := map[string]struct{}{}
		persistedIDs := map[string]struct{}{}
		for _, item := range params.Items {
			a, err := insertRiskAcceptanceConn(ctx, conn, item.Acceptance, item.Coverages, now)
			if err != nil {
				return err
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
		active, err := loadActiveRiskAcceptances(ctx, conn, workspaceID, now)
		if err != nil {
			return err
		}
		var matching []activeRiskAcceptance
		for _, a := range active {
			if _, ok := persistedIDs[a.Acceptance.ID]; ok {
				matching = append(matching, a)
			}
		}
		scope := suppressionScopeForAcceptances(matching, extra)
		affected, err := riskAcceptanceAffectedHostsQ(ctx, conn, workspaceID, matching, extra, scope, now)
		if err != nil {
			return err
		}
		changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, workspaceID, now, scope, true)
		if err != nil {
			return err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, affected, now); err != nil {
			return err
		}
		affectedList := sortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(persisted, affectedList, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.RiskAcceptanceBatchResult{Acceptances: persisted, AffectedHosts: affectedList, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) GetRiskAcceptance(ctx context.Context, workspaceID, acceptanceID string) (*models.RiskAcceptance, error) {
	a, err := scanRiskAcceptance(s.reader().QueryRowContext(ctx,
		`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = ? AND id = ?`, workspaceID, acceptanceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *SQLiteStore) ListRiskAcceptances(ctx context.Context, workspaceID string) ([]models.RiskAcceptance, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = ? ORDER BY created_at DESC, id ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptance{}
	for rows.Next() {
		a, err := scanRiskAcceptance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListWorkspaceRiskAcceptanceCoverages(ctx context.Context, workspaceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = ?
		 ORDER BY acceptance_id ASC, fingerprint ASC, host_id ASC, cve_id ASC, package_name ASC, package_version ASC, ecosystem ASC, product_id ASC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListActiveRiskAcceptanceFingerprints(ctx context.Context, workspaceID, hostID string, now time.Time) ([]store.ActiveRiskAcceptanceFingerprint, error) {
	query := `SELECT a.id, a.target_type, a.target_value, a.host_id, c.host_id, c.fingerprint, a.expires_at
		 FROM risk_acceptances a
		 CROSS JOIN risk_acceptance_coverages c
		   ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 WHERE a.workspace_id = ? AND a.status = ? AND a.expires_at > ?`
	args := []any{workspaceID, string(models.RiskAcceptanceStatusActive), formatTime(now)}
	if hostID != "" {
		query += ` AND (a.host_id = '' OR a.host_id = ?) AND (c.host_id = '' OR c.host_id = ?)`
		args = append(args, hostID, hostID)
	}
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.ActiveRiskAcceptanceFingerprint{}
	for rows.Next() {
		var row store.ActiveRiskAcceptanceFingerprint
		var targetType, expiresAt string
		if err := rows.Scan(&row.AcceptanceID, &targetType, &row.TargetValue, &row.AccHostID, &row.CovHostID, &row.Fingerprint, &expiresAt); err != nil {
			return nil, err
		}
		row.TargetType = models.RiskAcceptanceTargetType(targetType)
		row.ExpiresAt = parseTime(expiresAt)
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListRiskAcceptanceCoverages(ctx context.Context, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = ? AND acceptance_id = ?
		 ORDER BY fingerprint ASC, host_id ASC, cve_id ASC, package_name ASC, package_version ASC, ecosystem ASC, product_id ASC`,
		workspaceID, acceptanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func loadRiskAcceptanceCoveragesQ(ctx context.Context, q querier, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = ? AND acceptance_id = ?`,
		workspaceID, acceptanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RevokeRiskAcceptanceAtomic(ctx context.Context, params store.RiskAcceptanceRevokeParams) (*store.RiskAcceptanceMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	acceptanceID := strings.TrimSpace(params.AcceptanceID)
	if workspaceID == "" || acceptanceID == "" {
		return nil, fmt.Errorf("risk acceptance revoke: workspace_id and acceptance_id are required")
	}
	now := normalizeNow(params.Now)
	defer s.invalidateSuppressionExpiry(workspaceID)
	var result *store.RiskAcceptanceMutationResult
	err := s.withRiskAcceptanceTx(ctx, func(conn *sql.Conn, invalidate func(...string)) error {
		invalidate(workspaceID)
		existing, err := scanRiskAcceptance(conn.QueryRowContext(ctx,
			`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = ? AND id = ?`, workspaceID, acceptanceID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		coverages, err := loadRiskAcceptanceCoveragesQ(ctx, conn, workspaceID, acceptanceID)
		if err != nil {
			return err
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
		var matching []activeRiskAcceptance
		if existing.Status == models.RiskAcceptanceStatusActive {
			matching = append(matching, activeRiskAcceptance{Acceptance: existing, Coverages: coverages})
		} else {
			matching = append(matching, activeRiskAcceptance{Acceptance: existing, Coverages: coverages})
		}
		scope := suppressionScopeForAcceptances(matching, extra)
		affected, err := riskAcceptanceAffectedHostsQ(ctx, conn, workspaceID, matching, extra, scope, now)
		if err != nil {
			return err
		}
		if existing.Status != models.RiskAcceptanceStatusRevoked {
			revokedAt := now
			if _, err := conn.ExecContext(ctx,
				`UPDATE risk_acceptances SET status = ?, revoked_at = ?, revoked_by = ?, revoke_reason = ?, updated_at = ?
				 WHERE workspace_id = ? AND id = ?`,
				string(models.RiskAcceptanceStatusRevoked), formatTime(now), params.RevokedBy, params.RevokeReason, formatTime(now),
				workspaceID, acceptanceID); err != nil {
				return err
			}
			existing.Status = models.RiskAcceptanceStatusRevoked
			existing.RevokedAt = &revokedAt
			existing.RevokedBy = params.RevokedBy
			existing.RevokeReason = params.RevokeReason
			existing.UpdatedAt = now
		}
		changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, workspaceID, now, scope, false)
		if err != nil {
			return err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, affected, now); err != nil {
			return err
		}
		affectedList := sortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(existing, affectedList, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.RiskAcceptanceMutationResult{Acceptance: existing, AffectedHosts: affectedList, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) ExpireStaleRiskAcceptances(ctx context.Context, now time.Time) (int64, error) {
	now = normalizeNow(now)
	stamp := formatTime(now)
	var total int64
	var workspaces []string
	err := s.withRiskAcceptanceTx(ctx, func(conn *sql.Conn, invalidate func(...string)) error {
		rows, err := conn.QueryContext(ctx,
			`SELECT DISTINCT workspace_id FROM risk_acceptances WHERE status = ? AND expires_at <= ? ORDER BY workspace_id ASC`,
			string(models.RiskAcceptanceStatusActive), stamp)
		if err != nil {
			return err
		}
		for rows.Next() {
			var ws string
			if err := rows.Scan(&ws); err != nil {
				rows.Close()
				return err
			}
			workspaces = append(workspaces, ws)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(workspaces) > 0 {
			invalidate()
		}
		for _, ws := range workspaces {
			expired, err := loadRiskAcceptancesByExpiry(ctx, conn, ws, now, true)
			if err != nil {
				return err
			}
			res, err := conn.ExecContext(ctx,
				`UPDATE risk_acceptances SET status = ?, updated_at = ? WHERE workspace_id = ? AND status = ? AND expires_at <= ?`,
				string(models.RiskAcceptanceStatusExpired), stamp, ws, string(models.RiskAcceptanceStatusActive), stamp)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			total += n
			if len(expired) == 0 {
				continue
			}
			for i := range expired {
				expired[i].Acceptance.Status = models.RiskAcceptanceStatusExpired
				expired[i].Acceptance.UpdatedAt = now
				eventID := "aud_ra_exp_" + expired[i].Acceptance.ID
				auditParams, err := riskAcceptanceLifecycleAuditParams(ws, eventID, "risk_acceptance.expired",
					"risk acceptance expired", expired[i].Acceptance,
					map[string]string{"expires_at": formatTime(expired[i].Acceptance.ExpiresAt)}, now)
				if err != nil {
					return err
				}
				if _, err := appendGovernanceAuditConn(ctx, conn, auditParams); err != nil {
					return err
				}
			}
			scope := suppressionScopeForAcceptances(expired, nil)
			changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, ws, now, scope, false)
			if err != nil {
				return err
			}
			if err := applyHostSuppressionEffectsQ(ctx, conn, ws, changed, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, ws := range workspaces {
		s.invalidateSuppressionExpiry(ws)
	}
	return total, nil
}
