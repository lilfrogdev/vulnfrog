package postgres

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.AuthRBACStore = (*PostgresStore)(nil)

const authUserColumns = `id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at`

const authAPIKeyColumns = `id, workspace_id, user_id, name, key_hash, key_prefix, scopes_json, last_used_at, expires_at, created_at`

const authEnrollmentTokenColumns = `id, workspace_id, label, token_hash, token_prefix, expires_at, used_at, used_by_host, created_at`

const authRoleColumns = `id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at`

const authMemberColumns = `wm.workspace_id, wm.user_id, u.email, wm.role_id, wr.name, wr.permissions_json, wm.created_at`

const authInviteColumns = `i.id, i.workspace_id, i.email, i.role_id, wr.name, i.token_hash, i.token_prefix, i.invited_by, i.expires_at, i.accepted_at, i.accepted_by, i.created_at`

const authOAuthClientColumns = `client_id, client_name, redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at, is_dynamic`

const authOAuthAuthCodeColumns = `code_hash, client_id, user_id, workspace_id, redirect_uri, scope, permissions_json, code_challenge, code_challenge_method, expires_at, used_at, created_at`

const authOAuthDeviceCodeColumns = `device_code_hash, user_code, client_id, scope, workspace_id, user_id, permissions_json, status, interval_seconds, expires_at, created_at`

const authOAuthTokenColumns = `id, token_hash, refresh_token_hash, client_id, user_id, workspace_id, scope, permissions_json, expires_at, refresh_expires_at, revoked_at, created_at, last_used_at, family_id, auth_code_hash, case_id, wakeup_id, wakeup_updated_at, wakeup_binding_hash, resource`

const authPairingColumns = `id, pairing_code, secret_hash, hostname, os, distro, distro_version, kernel, arch, ips_json, agent_version, tags_json, status, workspace_id, approved_by, host_id, expires_at, created_at, updated_at`

const (
	authDynamicClientStaleRetention = 24 * time.Hour
	authOAuthRevokedRetention       = 7 * 24 * time.Hour
)

func authSCIMDeniedError() error {
	return fmt.Errorf("%w: %w", store.ErrSCIMUserDisabled, store.ErrForbidden)
}

func authScanUser(row rowScanner) (*models.User, error) {
	var u models.User
	var createdAt time.Time
	if err := row.Scan(&u.ID, &u.WorkspaceID, &u.Email, &u.PasswordHash, &u.Role, &u.AuthProvider, &u.OIDCIssuer, &u.OIDCSubject, &createdAt); err != nil {
		return nil, err
	}
	u.CreatedAt = createdAt.UTC()
	return &u, nil
}

func authGetUser(ctx context.Context, q querier, query string, args ...any) (*models.User, error) {
	u, err := authScanUser(q.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return u, nil
}

func (s *PostgresStore) CountUsers(ctx context.Context, workspaceID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE workspace_id = $1`, workspaceID).Scan(&n)
	return n, SanitizeError(err)
}

func (s *PostgresStore) CreateUser(ctx context.Context, user models.User) error {
	if user.ID == "" {
		user.ID = id.New("usr")
	}
	if user.AuthProvider == "" {
		user.AuthProvider = "local"
	}
	if user.CreatedAt.IsZero() {
		user.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		user.ID, user.WorkspaceID, user.Email, user.PasswordHash, user.Role, user.AuthProvider, user.OIDCIssuer, user.OIDCSubject, pgTime(user.CreatedAt))
	return mapConflict(err)
}

func (s *PostgresStore) GetUserByEmail(ctx context.Context, workspaceID, email string) (*models.User, error) {
	return authGetUser(ctx, s.db, `SELECT `+authUserColumns+` FROM users WHERE workspace_id = $1 AND email = $2`, workspaceID, email)
}

func (s *PostgresStore) GetUserByID(ctx context.Context, workspaceID, userID string) (*models.User, error) {
	return authGetUser(ctx, s.db, `SELECT `+authUserColumns+` FROM users WHERE workspace_id = $1 AND id = $2`, workspaceID, userID)
}

func (s *PostgresStore) GetUserByEmailGlobal(ctx context.Context, email string) (*models.User, error) {
	return authGetUser(ctx, s.db, `SELECT `+authUserColumns+` FROM users WHERE lower(email) = lower($1) ORDER BY created_at ASC LIMIT 1`, email)
}

func (s *PostgresStore) GetUserByIDGlobal(ctx context.Context, userID string) (*models.User, error) {
	return authGetUser(ctx, s.db, `SELECT `+authUserColumns+` FROM users WHERE id = $1`, userID)
}

func (s *PostgresStore) GetUserByOIDCIdentity(ctx context.Context, issuer, subject string) (*models.User, error) {
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return nil, store.ErrNotFound
	}
	return authGetUser(ctx, s.db, `SELECT `+authUserColumns+` FROM users WHERE oidc_issuer = $1 AND oidc_subject = $2`, issuer, subject)
}

func (s *PostgresStore) LinkUserOIDCIdentity(ctx context.Context, userID, issuer, subject string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET oidc_issuer = $1, oidc_subject = $2 WHERE id = $3 AND (oidc_subject = '' OR (oidc_issuer = $1 AND oidc_subject = $2))`,
		issuer, subject, userID)
	if err != nil {
		return mapConflict(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return SanitizeError(err)
	}
	if n > 0 {
		return nil
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = $1`, userID).Scan(&count); err != nil {
		return SanitizeError(err)
	}
	if count == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

func (s *PostgresStore) UpdateUserPasswordHash(ctx context.Context, userID, passwordHash string, now time.Time) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $1 WHERE id = $2`, passwordHash, userID)
		if err != nil {
			return SanitizeError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return SanitizeError(err)
		}
		if n == 0 {
			return store.ErrNotFound
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE auth_sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`,
			pgTime(now), userID)
		return SanitizeError(err)
	})
}

func (s *PostgresStore) BootstrapInitialAdmin(ctx context.Context, workspaceID string, user models.User) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "bootstrap", "admin"); err != nil {
			return err
		}
		var workspaceExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = $1`, workspaceID).Scan(&workspaceExists); err != nil {
			return SanitizeError(err)
		}
		if workspaceExists == 0 {
			return store.ErrNotFound
		}
		var existingUsers int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE workspace_id = $1`, workspaceID).Scan(&existingUsers); err != nil {
			return SanitizeError(err)
		}
		if existingUsers > 0 {
			return store.ErrAlreadyInitialized
		}

		now := time.Now().UTC()
		if user.ID == "" {
			user.ID = id.New("usr")
		}
		user.WorkspaceID = workspaceID
		if user.AuthProvider == "" {
			user.AuthProvider = "local"
		}
		if user.CreatedAt.IsZero() {
			user.CreatedAt = now
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			user.ID, user.WorkspaceID, user.Email, user.PasswordHash, user.Role, user.AuthProvider, user.OIDCIssuer, user.OIDCSubject, pgTime(user.CreatedAt)); err != nil {
			return mapConflict(err)
		}
		if err := seedSystemRolesTx(ctx, tx, workspaceID, now); err != nil {
			return err
		}
		var ownerRoleID string
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM workspace_roles WHERE workspace_id = $1 AND lower(name) = lower($2) AND is_system = TRUE LIMIT 1`,
			workspaceID, models.SystemRoleOwner).Scan(&ownerRoleID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("bootstrap: built-in owner role missing")
		}
		if err != nil {
			return SanitizeError(err)
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES ($1,$2,$3,$4)
			 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
			workspaceID, user.ID, ownerRoleID, pgTime(now))
		return mapConflict(err)
	})
}

type authSCIMRoleInfo struct {
	id          string
	name        string
	permissions []string
	isOwner     bool
}

func authResolveWorkspaceRoleQ(ctx context.Context, q querier, workspaceID, ref string) (*authSCIMRoleInfo, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, store.ErrNotFound
	}
	var info authSCIMRoleInfo
	var perms string
	err := q.QueryRowContext(ctx,
		`SELECT id, name, permissions_json FROM workspace_roles
		 WHERE workspace_id = $1 AND (lower(name) = lower($2) OR id = $3)
		 ORDER BY CASE WHEN lower(name) = lower($2) THEN 0 ELSE 1 END LIMIT 1`,
		workspaceID, ref, ref).Scan(&info.id, &info.name, &perms)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	info.permissions = decodeStrings(perms)
	info.isOwner = strings.EqualFold(info.name, models.SystemRoleOwner)
	return &info, nil
}

func authSCIMDominantMappedRole(ctx context.Context, q querier, workspaceID, userID string) (*authSCIMRoleInfo, int, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT g.mapped_role FROM scim_users su
		 JOIN scim_group_members gm ON gm.workspace_id = su.workspace_id AND gm.scim_user_id = su.id
		 JOIN scim_groups g ON g.workspace_id = gm.workspace_id AND g.id = gm.group_id
		 WHERE su.workspace_id = $1 AND su.user_id = $2 AND su.deleted_at IS NULL AND su.active = TRUE AND g.mapped_role <> ''`,
		workspaceID, userID)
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
	roles := make([]authSCIMRoleInfo, 0, len(refs))
	seen := map[string]struct{}{}
	for _, ref := range refs {
		info, err := authResolveWorkspaceRoleQ(ctx, q, workspaceID, ref)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if _, ok := seen[info.id]; ok {
			continue
		}
		seen[info.id] = struct{}{}
		roles = append(roles, *info)
	}
	if len(roles) == 0 {
		return nil, len(refs), nil
	}
	best := roles[0]
	for _, r := range roles[1:] {
		if len(r.permissions) > len(best.permissions) ||
			(len(r.permissions) == len(best.permissions) && r.isOwner && !best.isOwner) ||
			(len(r.permissions) == len(best.permissions) && r.isOwner == best.isOwner && r.name < best.name) {
			best = r
		}
	}
	return &best, len(refs), nil
}

func (s *PostgresStore) ReconcileOIDCUser(ctx context.Context, params store.OIDCReconcileParams) (*store.OIDCReconcileResult, error) {
	params.Issuer = strings.TrimRight(strings.TrimSpace(params.Issuer), "/")
	params.Subject = strings.TrimSpace(params.Subject)
	params.Email = strings.ToLower(strings.TrimSpace(params.Email))
	if params.Issuer == "" || params.Subject == "" || params.Email == "" {
		return nil, fmt.Errorf("oidc reconcile: issuer, subject, and email are required")
	}
	roleName := strings.ToLower(strings.TrimSpace(params.RoleName))
	switch roleName {
	case models.SystemRoleAdmin, models.SystemRoleMember, models.SystemRoleViewer:
	default:
		return nil, fmt.Errorf("oidc reconcile: role %q is not assignable", params.RoleName)
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.OIDCReconcileResult, error) {
		if err := advisoryLockTx(ctx, tx, "rbac", params.WorkspaceID); err != nil {
			return nil, err
		}
		var workspaceExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = $1`, params.WorkspaceID).Scan(&workspaceExists); err != nil {
			return nil, SanitizeError(err)
		}
		if workspaceExists == 0 {
			return nil, store.ErrNotFound
		}
		if err := seedSystemRolesTx(ctx, tx, params.WorkspaceID, now); err != nil {
			return nil, err
		}
		if denied, err := isSCIMDeniedQ(ctx, tx, params.WorkspaceID, "", params.Email); err != nil {
			return nil, err
		} else if denied {
			return nil, authSCIMDeniedError()
		}
		var systemRoleID string
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM workspace_roles WHERE workspace_id = $1 AND lower(name) = lower($2) AND is_system = TRUE LIMIT 1`,
			params.WorkspaceID, roleName).Scan(&systemRoleID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("oidc reconcile: built-in role %q is missing", roleName)
		}
		if err != nil {
			return nil, SanitizeError(err)
		}

		user, err := authScanUser(tx.QueryRowContext(ctx,
			`SELECT `+authUserColumns+` FROM users WHERE oidc_issuer = $1 AND oidc_subject = $2`, params.Issuer, params.Subject))
		if errors.Is(err, sql.ErrNoRows) {
			user, err = nil, nil
		}
		if err != nil {
			return nil, SanitizeError(err)
		}

		if user == nil && params.EmailVerified {
			existing, lookupErr := authScanUser(tx.QueryRowContext(ctx,
				`SELECT `+authUserColumns+` FROM users WHERE lower(email) = lower($1) ORDER BY created_at ASC LIMIT 1`, params.Email))
			if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
				return nil, SanitizeError(lookupErr)
			}
			if lookupErr == nil {
				if existing.OIDCSubject != "" && (existing.OIDCIssuer != params.Issuer || existing.OIDCSubject != params.Subject) {
					return nil, store.ErrOIDCIdentityConflict
				}
				res, linkErr := tx.ExecContext(ctx,
					`UPDATE users SET oidc_issuer = $1, oidc_subject = $2 WHERE id = $3 AND (oidc_subject = '' OR (oidc_issuer = $1 AND oidc_subject = $2))`,
					params.Issuer, params.Subject, existing.ID)
				if linkErr != nil {
					return nil, mapConflict(linkErr)
				}
				linked, linkErr := res.RowsAffected()
				if linkErr != nil {
					return nil, SanitizeError(linkErr)
				}
				if linked == 0 {
					return nil, store.ErrOIDCIdentityConflict
				}
				existing.OIDCIssuer = params.Issuer
				existing.OIDCSubject = params.Subject
				user = existing
			}
		}
		if user != nil {
			if denied, err := isSCIMDeniedQ(ctx, tx, params.WorkspaceID, user.ID, user.Email); err != nil {
				return nil, err
			} else if denied {
				return nil, authSCIMDeniedError()
			}
		}

		provisioned := false
		if user == nil {
			if !params.AutoProvision {
				return nil, store.ErrOIDCUserNotProvisioned
			}
			newUserID := params.NewUserID
			if newUserID == "" {
				newUserID = id.New("usr")
			}
			newUser := models.User{
				ID:           newUserID,
				WorkspaceID:  params.WorkspaceID,
				Email:        params.Email,
				Role:         roleName,
				AuthProvider: "oidc",
				OIDCIssuer:   params.Issuer,
				OIDCSubject:  params.Subject,
				CreatedAt:    now,
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				newUser.ID, newUser.WorkspaceID, newUser.Email, "", newUser.Role, newUser.AuthProvider, newUser.OIDCIssuer, newUser.OIDCSubject, pgTime(newUser.CreatedAt)); err != nil {
				return nil, mapConflict(err)
			}
			user = &newUser
			provisioned = true
		}

		var existingRoleName string
		var existingIsSystem bool
		err = tx.QueryRowContext(ctx,
			`SELECT wr.name, wr.is_system FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, params.WorkspaceID, user.ID).Scan(&existingRoleName, &existingIsSystem)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, SanitizeError(err)
		}
		effectiveRoleID := systemRoleID
		mappedRole, mappedCount, err := authSCIMDominantMappedRole(ctx, tx, params.WorkspaceID, user.ID)
		if err != nil {
			return nil, SanitizeError(err)
		}
		if mappedCount > 0 && mappedRole != nil && !mappedRole.isOwner {
			effectiveRoleID = mappedRole.id
		}
		if !(existingIsSystem && strings.EqualFold(existingRoleName, models.SystemRoleOwner)) {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES ($1,$2,$3,$4)
				 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
				params.WorkspaceID, user.ID, effectiveRoleID, pgTime(now)); err != nil {
				return nil, mapConflict(err)
			}
		}
		user.WorkspaceID = params.WorkspaceID
		return &store.OIDCReconcileResult{User: *user, Provisioned: provisioned}, nil
	})
}

func authScanAPIKey(row rowScanner) (models.APIKey, error) {
	var k models.APIKey
	var userID sql.NullString
	var scopes string
	var lastUsed, expires sql.NullTime
	var createdAt time.Time
	if err := row.Scan(&k.ID, &k.WorkspaceID, &userID, &k.Name, &k.KeyHash, &k.KeyPrefix, &scopes, &lastUsed, &expires, &createdAt); err != nil {
		return k, err
	}
	if userID.Valid {
		k.UserID = userID.String
	}
	k.Scopes = decodeStrings(scopes)
	k.LastUsedAt = nullTimePtr(lastUsed)
	k.ExpiresAt = nullTimePtr(expires)
	k.CreatedAt = createdAt.UTC()
	return k, nil
}

func (s *PostgresStore) CreateAPIKey(ctx context.Context, key models.APIKey) error {
	if key.ID == "" {
		key.ID = id.New("key")
	}
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	var userID any
	if strings.TrimSpace(key.UserID) != "" {
		userID = key.UserID
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_keys(id, workspace_id, user_id, name, key_hash, key_prefix, scopes_json, last_used_at, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		key.ID, key.WorkspaceID, userID, key.Name, key.KeyHash, key.KeyPrefix, encodeStrings(key.Scopes),
		nullableTimeValue(key.LastUsedAt), nullableTimeValue(key.ExpiresAt), pgTime(key.CreatedAt))
	return mapConflict(err)
}

func (s *PostgresStore) ListAPIKeys(ctx context.Context, workspaceID string) ([]models.APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+authAPIKeyColumns+` FROM api_keys WHERE workspace_id = $1 ORDER BY created_at DESC`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	keys := []models.APIKey{}
	for rows.Next() {
		k, err := authScanAPIKey(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		keys = append(keys, k)
	}
	return keys, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetAPIKeyByHash(ctx context.Context, keyHash string) (*models.APIKey, error) {
	k, err := authScanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+authAPIKeyColumns+` FROM api_keys WHERE key_hash = $1 AND key_hash <> ''`, keyHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &k, nil
}

func (s *PostgresStore) TouchAPIKey(ctx context.Context, workspaceID, keyID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET last_used_at = $1 WHERE workspace_id = $2 AND id = $3`, pgTime(usedAt), workspaceID, keyID)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) DeleteAPIKey(ctx context.Context, workspaceID, keyID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_keys WHERE workspace_id = $1 AND id = $2`, workspaceID, keyID)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) CreateAuthSession(ctx context.Context, session models.AuthSession) error {
	if session.ID == "" || session.UserID == "" || strings.TrimSpace(session.WorkspaceID) == "" {
		return fmt.Errorf("auth session id, user id, and workspace id are required")
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions(id, user_id, workspace_id, workspace_bound, created_at, expires_at, revoked_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		session.ID, session.UserID, session.WorkspaceID, session.WorkspaceBound, pgTime(session.CreatedAt), pgTime(session.ExpiresAt), nullableTimeValue(session.RevokedAt))
	return mapConflict(err)
}

func (s *PostgresStore) CreateAuthSessionIfPasswordHash(ctx context.Context, session models.AuthSession, expectedPasswordHash string) error {
	if session.ID == "" || session.UserID == "" || strings.TrimSpace(session.WorkspaceID) == "" {
		return fmt.Errorf("auth session id, user id, and workspace id are required")
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions(id, user_id, workspace_id, workspace_bound, created_at, expires_at, revoked_at)
		 SELECT $1::text, $2::text, $3::text, $4::boolean, $5::timestamptz, $6::timestamptz, $7::timestamptz
		 FROM users WHERE id = $8 AND password_hash = $9`,
		session.ID, session.UserID, session.WorkspaceID, session.WorkspaceBound, pgTime(session.CreatedAt), pgTime(session.ExpiresAt), nullableTimeValue(session.RevokedAt),
		session.UserID, expectedPasswordHash)
	if err != nil {
		return mapConflict(err)
	}
	return conflictIfUnchanged(res)
}

func (s *PostgresStore) GetAuthSession(ctx context.Context, sessionID string) (*models.AuthSession, error) {
	var session models.AuthSession
	var createdAt, expiresAt time.Time
	var revokedAt sql.NullTime
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, workspace_id, workspace_bound, created_at, expires_at, revoked_at FROM auth_sessions WHERE id = $1`, sessionID).
		Scan(&session.ID, &session.UserID, &session.WorkspaceID, &session.WorkspaceBound, &createdAt, &expiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	session.CreatedAt = createdAt.UTC()
	session.ExpiresAt = expiresAt.UTC()
	session.RevokedAt = nullTimePtr(revokedAt)
	return &session, nil
}

func (s *PostgresStore) RevokeAuthSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE auth_sessions SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL`, pgTime(revokedAt), sessionID)
	return SanitizeError(err)
}

func (s *PostgresStore) RevokeUserAuthSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE auth_sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`, pgTime(revokedAt), userID)
	return SanitizeError(err)
}

func (s *PostgresStore) PruneAuthSessions(ctx context.Context, now time.Time) error {
	now = now.UTC()
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE expires_at <= $1`, pgTime(now)); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM auth_sessions WHERE revoked_at IS NOT NULL AND revoked_at < $1`,
			pgTime(now.Add(-24*time.Hour))); err != nil {
			return SanitizeError(err)
		}
		return nil
	})
}

func authScanEnrollmentToken(row rowScanner) (models.EnrollmentToken, error) {
	var t models.EnrollmentToken
	var expiresAt, createdAt time.Time
	var usedAt sql.NullTime
	if err := row.Scan(&t.ID, &t.WorkspaceID, &t.Label, &t.TokenHash, &t.TokenPrefix, &expiresAt, &usedAt, &t.UsedByHost, &createdAt); err != nil {
		return t, err
	}
	t.ExpiresAt = expiresAt.UTC()
	t.UsedAt = nullTimePtr(usedAt)
	t.CreatedAt = createdAt.UTC()
	return t, nil
}

func (s *PostgresStore) CreateEnrollmentToken(ctx context.Context, token models.EnrollmentToken) error {
	if token.ID == "" {
		token.ID = id.New("enr")
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO enrollment_tokens(id, workspace_id, label, token_hash, token_prefix, expires_at, used_at, used_by_host, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		token.ID, token.WorkspaceID, token.Label, token.TokenHash, token.TokenPrefix, pgTime(token.ExpiresAt),
		nullableTimeValue(token.UsedAt), token.UsedByHost, pgTime(token.CreatedAt))
	return mapConflict(err)
}

func (s *PostgresStore) ListEnrollmentTokens(ctx context.Context, workspaceID string) ([]models.EnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+authEnrollmentTokenColumns+` FROM enrollment_tokens WHERE workspace_id = $1 ORDER BY created_at DESC`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	tokens := []models.EnrollmentToken{}
	for rows.Next() {
		t, err := authScanEnrollmentToken(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		tokens = append(tokens, t)
	}
	return tokens, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetEnrollmentTokenByHash(ctx context.Context, tokenHash string) (*models.EnrollmentToken, error) {
	t, err := authScanEnrollmentToken(s.db.QueryRowContext(ctx,
		`SELECT `+authEnrollmentTokenColumns+` FROM enrollment_tokens WHERE token_hash = $1`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &t, nil
}

func (s *PostgresStore) MarkEnrollmentTokenUsed(ctx context.Context, workspaceID, tokenID, hostID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE enrollment_tokens SET used_at = $1, used_by_host = $2 WHERE workspace_id = $3 AND id = $4 AND used_at IS NULL`,
		pgTime(usedAt), hostID, workspaceID, tokenID)
	if err != nil {
		return SanitizeError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return SanitizeError(err)
	}
	if n > 0 {
		return nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM enrollment_tokens WHERE workspace_id = $1 AND id = $2`, workspaceID, tokenID).Scan(&exists); err != nil {
		return SanitizeError(err)
	}
	if exists > 0 {
		return store.ErrConflict
	}
	return store.ErrNotFound
}

func (s *PostgresStore) EnsureSystemRoles(ctx context.Context, workspaceID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		return seedSystemRolesTx(ctx, tx, workspaceID, time.Now().UTC())
	})
}

func (s *PostgresStore) CreateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error {
	role.Name = strings.TrimSpace(role.Name)
	if role.Name == "" {
		return fmt.Errorf("workspace role name is required")
	}
	perms, err := models.NormalizePermissions(role.Permissions)
	if err != nil {
		return err
	}
	if role.ID == "" {
		role.ID = id.New("rol")
	}
	now := time.Now().UTC()
	if role.CreatedAt.IsZero() {
		role.CreatedAt = now
	}
	if role.UpdatedAt.IsZero() {
		role.UpdatedAt = now
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", role.WorkspaceID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,FALSE,$6,$7)`,
			role.ID, role.WorkspaceID, role.Name, role.Description, encodeStrings(perms), pgTime(role.CreatedAt), pgTime(role.UpdatedAt))
		return mapConflict(err)
	})
}

func (s *PostgresStore) UpdateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", role.WorkspaceID); err != nil {
			return err
		}
		existing, err := authScanWorkspaceRole(tx.QueryRowContext(ctx,
			`SELECT `+authRoleColumns+` FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, role.WorkspaceID, role.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if existing.IsSystem {
			return store.ErrSystemRole
		}
		role.Name = strings.TrimSpace(role.Name)
		if role.Name == "" {
			return fmt.Errorf("workspace role name is required")
		}
		perms, err := models.NormalizePermissions(role.Permissions)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if !permCovers(existing.Permissions, perms) {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM workspace_invites WHERE workspace_id = $1 AND role_id = $2 AND accepted_at IS NULL`,
				role.WorkspaceID, role.ID); err != nil {
				return SanitizeError(err)
			}
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE workspace_roles SET name = $1, description = $2, permissions_json = $3, updated_at = $4 WHERE workspace_id = $5 AND id = $6`,
			role.Name, role.Description, encodeStrings(perms), pgTime(now), role.WorkspaceID, role.ID)
		if err != nil {
			return mapConflict(err)
		}
		if err := notFoundIfEmpty(res, nil); err != nil {
			return err
		}
		if role.Name != existing.Name {
			if _, err := tx.ExecContext(ctx,
				`UPDATE scim_groups SET mapped_role = $1 WHERE workspace_id = $2 AND lower(mapped_role) = lower($3)`,
				role.Name, role.WorkspaceID, existing.Name); err != nil {
				return SanitizeError(err)
			}
		}
		return nil
	})
}

func authCheckRoleExpansionPendingInvites(ctx context.Context, tx sqlTxConn, workspaceID, roleID string, oldPerms, newPerms []string, now time.Time) error {
	if permCovers(oldPerms, newPerms) {
		return nil
	}
	var activeInvites int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM workspace_invites WHERE workspace_id = $1 AND role_id = $2 AND accepted_at IS NULL AND expires_at > $3`,
		workspaceID, roleID, pgTime(now)).Scan(&activeInvites); err != nil {
		return SanitizeError(err)
	}
	if activeInvites > 0 {
		return store.ErrRoleHasPendingInvites
	}
	return nil
}

func (s *PostgresStore) DeleteWorkspaceRole(ctx context.Context, workspaceID, roleID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		var isSystem bool
		var roleName string
		err := tx.QueryRowContext(ctx, `SELECT is_system, name FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID).Scan(&isSystem, &roleName)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if isSystem {
			return store.ErrSystemRole
		}
		var groupRefs int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM scim_groups WHERE workspace_id = $1 AND (lower(mapped_role) = lower($2) OR mapped_role = $3)`,
			workspaceID, roleName, roleID).Scan(&groupRefs); err != nil {
			return SanitizeError(err)
		}
		if groupRefs > 0 {
			return store.ErrInUse
		}
		var members, pendingInvites int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_members WHERE workspace_id = $1 AND role_id = $2`, workspaceID, roleID).Scan(&members); err != nil {
			return SanitizeError(err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_invites WHERE workspace_id = $1 AND role_id = $2 AND accepted_at IS NULL`, workspaceID, roleID).Scan(&pendingInvites); err != nil {
			return SanitizeError(err)
		}
		if members > 0 || pendingInvites > 0 {
			return store.ErrInUse
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_invites WHERE workspace_id = $1 AND role_id = $2 AND accepted_at IS NOT NULL`, workspaceID, roleID); err != nil {
			return SanitizeError(err)
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return err
		}
		return nil
	})
}

func (s *PostgresStore) GetWorkspaceRole(ctx context.Context, workspaceID, roleID string) (*models.WorkspaceRole, error) {
	return authGetWorkspaceRole(ctx, s.db, `SELECT `+authRoleColumns+` FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID)
}

func authGetWorkspaceRole(ctx context.Context, q querier, query string, args ...any) (*models.WorkspaceRole, error) {
	role, err := authScanWorkspaceRole(q.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &role, nil
}

func (s *PostgresStore) GetWorkspaceRoleByName(ctx context.Context, workspaceID, name string) (*models.WorkspaceRole, error) {
	return authGetWorkspaceRole(ctx, s.db, `SELECT `+authRoleColumns+` FROM workspace_roles WHERE workspace_id = $1 AND lower(name) = lower($2) LIMIT 1`, workspaceID, name)
}

func (s *PostgresStore) ListWorkspaceRoles(ctx context.Context, workspaceID string) ([]models.WorkspaceRole, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+authRoleColumns+` FROM workspace_roles WHERE workspace_id = $1 ORDER BY is_system DESC, lower(name) ASC`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.WorkspaceRole{}
	for rows.Next() {
		role, err := authScanWorkspaceRole(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, role)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) UpsertWorkspaceMember(ctx context.Context, workspaceID, userID, roleID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		var roleExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID).Scan(&roleExists); err != nil {
			return SanitizeError(err)
		}
		if roleExists == 0 {
			return store.ErrNotFound
		}
		var userExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = $1`, userID).Scan(&userExists); err != nil {
			return SanitizeError(err)
		}
		if userExists == 0 {
			return store.ErrNotFound
		}
		var currentRoleID string
		err := tx.QueryRowContext(ctx, `SELECT role_id FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, userID).Scan(&currentRoleID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return SanitizeError(err)
		}
		if err == nil {
			var ownerRoleID string
			ownerErr := tx.QueryRowContext(ctx, `SELECT id FROM workspace_roles WHERE workspace_id = $1 AND name = $2`, workspaceID, models.SystemRoleOwner).Scan(&ownerRoleID)
			if errors.Is(ownerErr, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			if ownerErr != nil {
				return SanitizeError(ownerErr)
			}
			if currentRoleID == ownerRoleID && roleID != ownerRoleID {
				var owners int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_members WHERE workspace_id = $1 AND role_id = $2`, workspaceID, ownerRoleID).Scan(&owners); err != nil {
					return SanitizeError(err)
				}
				if owners <= 1 {
					return store.ErrLastOwner
				}
			}
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES ($1,$2,$3,$4)
			 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
			workspaceID, userID, roleID, pgTime(time.Now().UTC()))
		return mapConflict(err)
	})
}

func (s *PostgresStore) GetWorkspaceMember(ctx context.Context, workspaceID, userID string) (*models.WorkspaceMember, error) {
	m, err := authScanWorkspaceMember(s.db.QueryRowContext(ctx,
		`SELECT `+authMemberColumns+` FROM workspace_members wm
		 JOIN users u ON u.id = wm.user_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &m, nil
}

func (s *PostgresStore) ListWorkspaceMembers(ctx context.Context, workspaceID string) ([]models.WorkspaceMember, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+authMemberColumns+` FROM workspace_members wm
		 JOIN users u ON u.id = wm.user_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = $1
		 ORDER BY lower(u.email) ASC`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.WorkspaceMember{}
	for rows.Next() {
		m, err := authScanWorkspaceMember(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, m)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListUserWorkspaces(ctx context.Context, userID string) ([]models.WorkspaceSummary, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT w.id, w.name, wm.role_id, wr.name, wr.permissions_json,
			(SELECT COUNT(*) FROM hosts h WHERE h.workspace_id = w.id), w.created_at
		 FROM workspace_members wm
		 JOIN workspaces w ON w.id = wm.workspace_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.user_id = $1
		 ORDER BY w.created_at ASC, lower(w.name) ASC`, userID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.WorkspaceSummary{}
	for rows.Next() {
		var ws models.WorkspaceSummary
		var perms string
		var createdAt time.Time
		if err := rows.Scan(&ws.ID, &ws.Name, &ws.RoleID, &ws.RoleName, &perms, &ws.HostCount, &createdAt); err != nil {
			return nil, SanitizeError(err)
		}
		ws.Permissions = decodeStrings(perms)
		ws.CreatedAt = createdAt.UTC()
		out = append(out, ws)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) DeleteWorkspaceMember(ctx context.Context, workspaceID, userID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		var roleName string
		err := tx.QueryRowContext(ctx,
			`SELECT wr.name FROM workspace_members wm
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID).Scan(&roleName)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if strings.EqualFold(roleName, models.SystemRoleOwner) {
			var owners int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM workspace_members wm
				 JOIN workspace_roles wr ON wr.id = wm.role_id
				 WHERE wm.workspace_id = $1 AND lower(wr.name) = lower($2)`, workspaceID, models.SystemRoleOwner).Scan(&owners); err != nil {
				return SanitizeError(err)
			}
			if owners <= 1 {
				return store.ErrLastOwner
			}
		}
		now := pgTime(time.Now().UTC())
		if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, userID); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = $1 WHERE user_id = $2 AND workspace_id = $3 AND revoked_at IS NULL`,
			now, userID, workspaceID); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE auth_sessions SET revoked_at = $1 WHERE user_id = $2 AND workspace_id = $3 AND revoked_at IS NULL`,
			now, userID, workspaceID); err != nil {
			return SanitizeError(err)
		}
		return nil
	})
}

func (s *PostgresStore) CreateWorkspaceInvite(ctx context.Context, invite models.WorkspaceInvite) error {
	if invite.ID == "" {
		invite.ID = id.New("inv")
	}
	if invite.CreatedAt.IsZero() {
		invite.CreatedAt = time.Now().UTC()
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", invite.WorkspaceID); err != nil {
			return err
		}
		var roleExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, invite.WorkspaceID, invite.RoleID).Scan(&roleExists); err != nil {
			return SanitizeError(err)
		}
		if roleExists == 0 {
			return store.ErrNotFound
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO workspace_invites(id, workspace_id, email, role_id, token_hash, token_prefix, invited_by, expires_at, accepted_at, accepted_by, created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			invite.ID, invite.WorkspaceID, invite.Email, invite.RoleID, invite.TokenHash, invite.TokenPrefix, invite.InvitedBy,
			pgTime(invite.ExpiresAt), nullableTimeValue(invite.AcceptedAt), invite.AcceptedBy, pgTime(invite.CreatedAt))
		return mapConflict(err)
	})
}

func (s *PostgresStore) ListWorkspaceInvites(ctx context.Context, workspaceID string) ([]models.WorkspaceInvite, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+authInviteColumns+` FROM workspace_invites i
		 LEFT JOIN workspace_roles wr ON wr.id = i.role_id AND wr.workspace_id = i.workspace_id
		 WHERE i.workspace_id = $1
		 ORDER BY i.created_at DESC`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.WorkspaceInvite{}
	for rows.Next() {
		inv, err := authScanWorkspaceInvite(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, inv)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetWorkspaceInviteByHash(ctx context.Context, tokenHash string) (*models.WorkspaceInvite, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+authInviteColumns+` FROM workspace_invites i
		 LEFT JOIN workspace_roles wr ON wr.id = i.role_id AND wr.workspace_id = i.workspace_id
		 WHERE i.token_hash = $1`, tokenHash)
	inv, err := authScanWorkspaceInvite(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &inv, nil
}

func (s *PostgresStore) DeleteWorkspaceInvite(ctx context.Context, workspaceID, inviteID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM workspace_invites WHERE workspace_id = $1 AND id = $2`, workspaceID, inviteID)
		return notFoundIfEmpty(res, err)
	})
}

func (s *PostgresStore) MarkWorkspaceInviteAccepted(ctx context.Context, inviteID, userID string, acceptedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE workspace_invites SET accepted_at = $1, accepted_by = $2 WHERE id = $3 AND accepted_at IS NULL`,
		pgTime(acceptedAt), userID, inviteID)
	if err != nil {
		return SanitizeError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return SanitizeError(err)
	}
	if n > 0 {
		return nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_invites WHERE id = $1`, inviteID).Scan(&exists); err != nil {
		return SanitizeError(err)
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

func (s *PostgresStore) AcceptWorkspaceInvite(ctx context.Context, inviteID, workspaceID, userID, roleID string, acceptedAt time.Time) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		now := time.Now().UTC()
		effectiveNow := now
		if acceptedAt.UTC().After(effectiveNow) {
			effectiveNow = acceptedAt.UTC()
		}
		var inviteWorkspace, inviteRole, inviteEmail string
		var acceptedRaw sql.NullTime
		var expiresAt time.Time
		err := tx.QueryRowContext(ctx,
			`SELECT workspace_id, role_id, email, accepted_at, expires_at FROM workspace_invites WHERE id = $1 FOR UPDATE`, inviteID).
			Scan(&inviteWorkspace, &inviteRole, &inviteEmail, &acceptedRaw, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if acceptedRaw.Valid {
			return store.ErrConflict
		}
		if inviteWorkspace != workspaceID {
			return store.ErrNotFound
		}
		if !expiresAt.After(effectiveNow) {
			return store.ErrConflict
		}
		if inviteRole != roleID {
			return store.ErrConflict
		}
		var userEmail sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&userEmail)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return SanitizeError(err)
		}
		if denied, err := isSCIMDeniedQ(ctx, tx, workspaceID, userID, userEmail.String); err != nil {
			return err
		} else if denied {
			return authSCIMDeniedError()
		}
		if denied, err := isSCIMDeniedQ(ctx, tx, workspaceID, "", inviteEmail); err != nil {
			return err
		} else if denied {
			return authSCIMDeniedError()
		}

		var currentRoleName string
		err = tx.QueryRowContext(ctx,
			`SELECT wr.name FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID).Scan(&currentRoleName)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return SanitizeError(err)
		}
		if strings.EqualFold(currentRoleName, models.SystemRoleOwner) {
			var newRoleName string
			if err := tx.QueryRowContext(ctx,
				`SELECT name FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID).Scan(&newRoleName); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return store.ErrNotFound
				}
				return SanitizeError(err)
			}
			if !strings.EqualFold(newRoleName, models.SystemRoleOwner) {
				var owners int
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
					 WHERE wm.workspace_id = $1 AND lower(wr.name) = lower($2)`, workspaceID, models.SystemRoleOwner).Scan(&owners); err != nil {
					return SanitizeError(err)
				}
				if owners <= 1 {
					return store.ErrLastOwner
				}
			}
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE workspace_invites SET accepted_at = $1, accepted_by = $2 WHERE id = $3 AND workspace_id = $4 AND accepted_at IS NULL`,
			pgTime(effectiveNow), userID, inviteID, workspaceID)
		if err != nil {
			return SanitizeError(err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return SanitizeError(err)
		} else if n != 1 {
			return store.ErrConflict
		}

		var roleExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID).Scan(&roleExists); err != nil {
			return SanitizeError(err)
		}
		if roleExists == 0 {
			return store.ErrNotFound
		}
		var userExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = $1`, userID).Scan(&userExists); err != nil {
			return SanitizeError(err)
		}
		if userExists == 0 {
			return store.ErrNotFound
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES ($1,$2,$3,$4)
			 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
			workspaceID, userID, roleID, pgTime(effectiveNow))
		return mapConflict(err)
	})
}

func (s *PostgresStore) AcceptWorkspaceInviteWithNewUser(ctx context.Context, inviteID, workspaceID, roleID string, user models.User, acceptedAt time.Time) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		user.Email = strings.ToLower(strings.TrimSpace(user.Email))
		if user.ID == "" {
			user.ID = id.New("usr")
		}
		if user.AuthProvider == "" {
			user.AuthProvider = "local"
		}
		effectiveNow := time.Now().UTC()
		if acceptedAt.UTC().After(effectiveNow) {
			effectiveNow = acceptedAt.UTC()
		}
		var inviteWorkspace, inviteEmail, inviteRole string
		var acceptedRaw sql.NullTime
		var expiresAt time.Time
		err := tx.QueryRowContext(ctx,
			`SELECT workspace_id, email, role_id, accepted_at, expires_at FROM workspace_invites WHERE id = $1 FOR UPDATE`, inviteID).
			Scan(&inviteWorkspace, &inviteEmail, &inviteRole, &acceptedRaw, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if acceptedRaw.Valid {
			return store.ErrConflict
		}
		if inviteWorkspace != workspaceID {
			return store.ErrNotFound
		}
		if !strings.EqualFold(inviteEmail, user.Email) {
			return store.ErrConflict
		}
		if !expiresAt.After(effectiveNow) {
			return store.ErrConflict
		}
		if inviteRole != roleID {
			return store.ErrConflict
		}
		if denied, err := isSCIMDeniedQ(ctx, tx, workspaceID, user.ID, user.Email); err != nil {
			return err
		} else if denied {
			return authSCIMDeniedError()
		}
		if denied, err := isSCIMDeniedQ(ctx, tx, workspaceID, "", inviteEmail); err != nil {
			return err
		} else if denied {
			return authSCIMDeniedError()
		}
		var roleExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID).Scan(&roleExists); err != nil {
			return SanitizeError(err)
		}
		if roleExists == 0 {
			return store.ErrNotFound
		}
		var emailExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE lower(email) = lower($1)`, user.Email).Scan(&emailExists); err != nil {
			return SanitizeError(err)
		}
		if emailExists > 0 {
			return store.ErrConflict
		}
		user.WorkspaceID = workspaceID
		if user.CreatedAt.IsZero() {
			user.CreatedAt = effectiveNow
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			user.ID, user.WorkspaceID, user.Email, user.PasswordHash, user.Role, user.AuthProvider, user.OIDCIssuer, user.OIDCSubject, pgTime(user.CreatedAt)); err != nil {
			return mapConflict(err)
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE workspace_invites SET accepted_at = $1, accepted_by = $2 WHERE id = $3 AND workspace_id = $4 AND accepted_at IS NULL`,
			pgTime(effectiveNow), user.ID, inviteID, workspaceID)
		if err != nil {
			return SanitizeError(err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return SanitizeError(err)
		} else if n != 1 {
			return store.ErrConflict
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES ($1,$2,$3,$4)
			 ON CONFLICT (workspace_id, user_id) DO UPDATE SET role_id = EXCLUDED.role_id`,
			workspaceID, user.ID, roleID, pgTime(effectiveNow))
		return mapConflict(err)
	})
}

func authMemberPermissions(ctx context.Context, q querier, workspaceID, userID string) ([]string, bool, error) {
	var permsJSON string
	err := q.QueryRowContext(ctx,
		`SELECT wr.permissions_json FROM workspace_members wm
		 JOIN users u ON u.id = wm.user_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID).Scan(&permsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return decodeStrings(permsJSON), true, nil
}

func authResolveActorPermissions(ctx context.Context, tx sqlTxConn, actor store.MutationActor, workspaceID string, now time.Time) ([]string, error) {
	switch actor.Kind {
	case store.MutationActorUser:
		uid := strings.TrimSpace(actor.UserID)
		sid := strings.TrimSpace(actor.SessionID)
		if uid == "" || sid == "" {
			return nil, store.ErrForbidden
		}
		if !actor.AllWorkspaces && actor.WorkspaceID != workspaceID {
			return nil, store.ErrForbidden
		}
		var sessUserID, sessWorkspace string
		var sessExpiresAt time.Time
		var sessRevokedAt sql.NullTime
		err := tx.QueryRowContext(ctx,
			`SELECT user_id, workspace_id, expires_at, revoked_at FROM auth_sessions WHERE id = $1`, sid).
			Scan(&sessUserID, &sessWorkspace, &sessExpiresAt, &sessRevokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrForbidden
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if sessRevokedAt.Valid || !sessExpiresAt.After(now) || strings.TrimSpace(sessUserID) != uid || (!actor.AllWorkspaces && sessWorkspace != workspaceID) {
			return nil, store.ErrForbidden
		}
		live, ok, err := authMemberPermissions(ctx, tx, workspaceID, uid)
		if err != nil {
			return nil, SanitizeError(err)
		}
		if !ok {
			return nil, store.ErrForbidden
		}
		if len(actor.PermCeiling) > 0 {
			live = strictIntersect(live, actor.PermCeiling)
		}
		return live, nil

	case store.MutationActorOAuth:
		uid := strings.TrimSpace(actor.UserID)
		tokID := strings.TrimSpace(actor.ID)
		if uid == "" || tokID == "" {
			return nil, store.ErrForbidden
		}
		if !actor.AllWorkspaces && actor.WorkspaceID != workspaceID {
			return nil, store.ErrForbidden
		}
		var tokUserID sql.NullString
		var tokWorkspace, permsJSON string
		var expiresAt time.Time
		var revokedAt sql.NullTime
		err := tx.QueryRowContext(ctx,
			`SELECT user_id, workspace_id, permissions_json, expires_at, revoked_at FROM oauth_tokens WHERE id = $1`, tokID).
			Scan(&tokUserID, &tokWorkspace, &permsJSON, &expiresAt, &revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrForbidden
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if revokedAt.Valid || !expiresAt.After(now) {
			return nil, store.ErrForbidden
		}
		if !tokUserID.Valid || strings.TrimSpace(tokUserID.String) != uid {
			return nil, store.ErrForbidden
		}
		if tokWorkspace != "" && tokWorkspace != workspaceID {
			return nil, store.ErrForbidden
		}
		memberPerms, ok, err := authMemberPermissions(ctx, tx, workspaceID, uid)
		if err != nil {
			return nil, SanitizeError(err)
		}
		if !ok {
			return nil, store.ErrForbidden
		}
		live := strictIntersect(memberPerms, decodeStrings(permsJSON))
		if len(actor.PermCeiling) > 0 {
			live = strictIntersect(live, actor.PermCeiling)
		}
		return live, nil

	case store.MutationActorAPIKey:
		kid := strings.TrimSpace(actor.ID)
		if kid == "" || actor.WorkspaceID != workspaceID {
			return nil, store.ErrForbidden
		}
		var scopesJSON string
		var expiresAt sql.NullTime
		var keyUserID sql.NullString
		err := tx.QueryRowContext(ctx,
			`SELECT scopes_json, expires_at, user_id FROM api_keys WHERE workspace_id = $1 AND id = $2`, workspaceID, kid).
			Scan(&scopesJSON, &expiresAt, &keyUserID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrForbidden
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if exp := nullTimePtr(expiresAt); exp != nil && !exp.After(now) {
			return nil, store.ErrForbidden
		}
		scopePerms := models.PermissionsForScopes(decodeStrings(scopesJSON))
		var live []string
		if keyUserID.Valid && strings.TrimSpace(keyUserID.String) != "" {
			uid := strings.TrimSpace(keyUserID.String)
			var email sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, uid).Scan(&email)
			if errors.Is(err, sql.ErrNoRows) {
				return nil, store.ErrForbidden
			}
			if err != nil {
				return nil, SanitizeError(err)
			}
			if denied, err := isSCIMDeniedQ(ctx, tx, workspaceID, uid, email.String); err != nil {
				return nil, err
			} else if denied {
				return nil, store.ErrForbidden
			}
			memberPerms, ok, err := authMemberPermissions(ctx, tx, workspaceID, uid)
			if err != nil {
				return nil, SanitizeError(err)
			}
			if !ok {
				return nil, store.ErrForbidden
			}
			live = strictIntersect(scopePerms, memberPerms)
			if len(live) == 0 {
				return nil, store.ErrForbidden
			}
		} else {
			live = scopePerms
		}
		if len(actor.PermCeiling) > 0 {
			live = strictIntersect(live, actor.PermCeiling)
			if len(live) == 0 {
				return nil, store.ErrForbidden
			}
		}
		return live, nil

	default:
		return nil, store.ErrForbidden
	}
}

func authorizeActorTx(ctx context.Context, tx sqlTxConn, actor store.MutationActor, workspaceID, requiredPermission string) ([]string, error) {
	now := time.Now().UTC()
	callerPerms, err := authResolveActorPermissions(ctx, tx, actor, workspaceID, now)
	if err != nil {
		return nil, err
	}
	if !permContains(callerPerms, requiredPermission) {
		return nil, store.ErrForbidden
	}
	return callerPerms, nil
}

func (s *PostgresStore) withAuthorizedWorkspaceTx(ctx context.Context, actor store.MutationActor, workspaceID, requiredPermission string, fn func(tx *sql.Tx, now time.Time, callerPerms []string) error) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
			return err
		}
		now := time.Now().UTC()
		callerPerms, err := authorizeActorTx(ctx, tx, actor, workspaceID, requiredPermission)
		if err != nil {
			return err
		}
		return fn(tx, now, callerPerms)
	})
}

func authEnsureNotLastSystemOwner(ctx context.Context, tx sqlTxConn, workspaceID string) error {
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

func (s *PostgresStore) UpdateWorkspaceMemberAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, userID, roleID string) (*models.WorkspaceMember, error) {
	var result *models.WorkspaceMember
	err := s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(tx *sql.Tx, _ time.Time, callerPerms []string) error {
		var currentRoleID, currentRoleName, currentPermsJSON string
		var currentIsSystem bool
		err := tx.QueryRowContext(ctx,
			`SELECT wm.role_id, wr.name, wr.is_system, wr.permissions_json FROM workspace_members wm
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID).
			Scan(&currentRoleID, &currentRoleName, &currentIsSystem, &currentPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		var proposedName string
		var proposedIsSystem bool
		var proposedPermsJSON string
		err = tx.QueryRowContext(ctx,
			`SELECT name, is_system, permissions_json FROM workspace_roles WHERE workspace_id = $1 AND id = $2`,
			workspaceID, roleID).Scan(&proposedName, &proposedIsSystem, &proposedPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		_ = proposedName
		_ = proposedIsSystem
		currentPerms := decodeStrings(currentPermsJSON)
		proposedPerms := decodeStrings(proposedPermsJSON)
		if !permCovers(callerPerms, currentPerms) || !permCovers(callerPerms, proposedPerms) {
			return store.ErrForbidden
		}
		if currentIsSystem && strings.EqualFold(currentRoleName, models.SystemRoleOwner) && roleID != currentRoleID {
			if err := authEnsureNotLastSystemOwner(ctx, tx, workspaceID); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE workspace_members SET role_id = $1 WHERE workspace_id = $2 AND user_id = $3`, roleID, workspaceID, userID)
		if err != nil {
			return SanitizeError(err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return SanitizeError(err)
		} else if n != 1 {
			return store.ErrNotFound
		}
		m, err := authScanWorkspaceMember(tx.QueryRowContext(ctx,
			`SELECT `+authMemberColumns+` FROM workspace_members wm
			 JOIN users u ON u.id = wm.user_id
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID))
		if err != nil {
			return SanitizeError(err)
		}
		result = &m
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *PostgresStore) DeleteWorkspaceMemberAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, userID string) error {
	return s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(tx *sql.Tx, now time.Time, callerPerms []string) error {
		var targetRoleName, targetPermsJSON string
		var targetIsSystem bool
		err := tx.QueryRowContext(ctx,
			`SELECT wr.name, wr.is_system, wr.permissions_json FROM workspace_members wm
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID).
			Scan(&targetRoleName, &targetIsSystem, &targetPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if !permCovers(callerPerms, decodeStrings(targetPermsJSON)) {
			return store.ErrForbidden
		}
		if targetIsSystem && strings.EqualFold(targetRoleName, models.SystemRoleOwner) {
			if err := authEnsureNotLastSystemOwner(ctx, tx, workspaceID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`, workspaceID, userID); err != nil {
			return SanitizeError(err)
		}
		nowStr := pgTime(now)
		if _, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = $1 WHERE user_id = $2 AND workspace_id = $3 AND revoked_at IS NULL`,
			nowStr, userID, workspaceID); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE auth_sessions SET revoked_at = $1 WHERE user_id = $2 AND workspace_id = $3 AND revoked_at IS NULL`,
			nowStr, userID, workspaceID); err != nil {
			return SanitizeError(err)
		}
		return nil
	})
}

func (s *PostgresStore) CreateWorkspaceRoleAuthorized(ctx context.Context, actor store.MutationActor, role models.WorkspaceRole) (*models.WorkspaceRole, error) {
	name := strings.TrimSpace(role.Name)
	if name == "" {
		return nil, fmt.Errorf("workspace role name is required")
	}
	if _, reserved := models.SystemRolePermissions(name); reserved {
		return nil, store.ErrConflict
	}
	perms, err := models.NormalizePermissions(role.Permissions)
	if err != nil {
		return nil, err
	}
	if len(perms) == 0 {
		return nil, fmt.Errorf("workspace role requires at least one permission")
	}
	var result models.WorkspaceRole
	err = s.withAuthorizedWorkspaceTx(ctx, actor, role.WorkspaceID, models.PermRolesManage, func(tx *sql.Tx, now time.Time, callerPerms []string) error {
		if !permCovers(callerPerms, perms) {
			return store.ErrForbidden
		}
		var dup int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = $1 AND lower(name) = lower($2)`,
			role.WorkspaceID, name).Scan(&dup); err != nil {
			return SanitizeError(err)
		}
		if dup > 0 {
			return store.ErrConflict
		}
		result = role
		result.Name = name
		result.Permissions = perms
		result.IsSystem = false
		if result.ID == "" {
			result.ID = id.New("rol")
		}
		if result.CreatedAt.IsZero() {
			result.CreatedAt = now
		}
		if result.UpdatedAt.IsZero() {
			result.UpdatedAt = now
		}
		_, execErr := tx.ExecContext(ctx,
			`INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,FALSE,$6,$7)`,
			result.ID, result.WorkspaceID, result.Name, result.Description, encodeStrings(perms), pgTime(result.CreatedAt), pgTime(result.UpdatedAt))
		return mapConflict(execErr)
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) UpdateWorkspaceRoleAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, roleID string, patch store.RolePatch) (*models.WorkspaceRole, error) {
	var result models.WorkspaceRole
	err := s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermRolesManage, func(tx *sql.Tx, now time.Time, callerPerms []string) error {
		existing, err := authScanWorkspaceRole(tx.QueryRowContext(ctx,
			`SELECT `+authRoleColumns+` FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if existing.IsSystem {
			return store.ErrSystemRole
		}
		name := existing.Name
		if patch.Name != nil {
			name = strings.TrimSpace(*patch.Name)
			if name == "" {
				return fmt.Errorf("workspace role name is required")
			}
			if _, reserved := models.SystemRolePermissions(name); reserved {
				return store.ErrConflict
			}
			var dup int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = $1 AND id <> $2 AND lower(name) = lower($3)`,
				workspaceID, roleID, name).Scan(&dup); err != nil {
				return SanitizeError(err)
			}
			if dup > 0 {
				return store.ErrConflict
			}
		}
		description := existing.Description
		if patch.Description != nil {
			description = strings.TrimSpace(*patch.Description)
		}
		proposedPerms := existing.Permissions
		if patch.Permissions != nil {
			perms, err := models.NormalizePermissions(*patch.Permissions)
			if err != nil {
				return err
			}
			if len(perms) == 0 {
				return fmt.Errorf("workspace role requires at least one permission")
			}
			proposedPerms = perms
		}
		if !permCovers(callerPerms, existing.Permissions) || !permCovers(callerPerms, proposedPerms) {
			return store.ErrForbidden
		}
		if err := authCheckRoleExpansionPendingInvites(ctx, tx, workspaceID, roleID, existing.Permissions, proposedPerms, now); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE workspace_roles SET name = $1, description = $2, permissions_json = $3, updated_at = $4 WHERE workspace_id = $5 AND id = $6`,
			name, description, encodeStrings(proposedPerms), pgTime(now), workspaceID, roleID)
		if err != nil {
			return mapConflict(err)
		}
		if err := notFoundIfEmpty(res, nil); err != nil {
			return err
		}
		if name != existing.Name {
			if _, err := tx.ExecContext(ctx,
				`UPDATE scim_groups SET mapped_role = $1 WHERE workspace_id = $2 AND lower(mapped_role) = lower($3)`,
				name, workspaceID, existing.Name); err != nil {
				return SanitizeError(err)
			}
		}
		existing.Name = name
		existing.Description = description
		existing.Permissions = proposedPerms
		existing.UpdatedAt = now
		result = existing
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) DeleteWorkspaceRoleAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, roleID string) error {
	return s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermRolesManage, func(tx *sql.Tx, _ time.Time, callerPerms []string) error {
		var isSystem bool
		var roleName, existingPermsJSON string
		err := tx.QueryRowContext(ctx,
			`SELECT is_system, name, permissions_json FROM workspace_roles WHERE workspace_id = $1 AND id = $2`,
			workspaceID, roleID).Scan(&isSystem, &roleName, &existingPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if isSystem {
			return store.ErrSystemRole
		}
		if !permCovers(callerPerms, decodeStrings(existingPermsJSON)) {
			return store.ErrForbidden
		}
		var groupRefs int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM scim_groups WHERE workspace_id = $1 AND (lower(mapped_role) = lower($2) OR mapped_role = $3)`,
			workspaceID, roleName, roleID).Scan(&groupRefs); err != nil {
			return SanitizeError(err)
		}
		if groupRefs > 0 {
			return store.ErrInUse
		}
		var members, pendingInvites int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM workspace_members WHERE workspace_id = $1 AND role_id = $2`,
			workspaceID, roleID).Scan(&members); err != nil {
			return SanitizeError(err)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM workspace_invites WHERE workspace_id = $1 AND role_id = $2 AND accepted_at IS NULL`,
			workspaceID, roleID).Scan(&pendingInvites); err != nil {
			return SanitizeError(err)
		}
		if members > 0 || pendingInvites > 0 {
			return store.ErrInUse
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM workspace_invites WHERE workspace_id = $1 AND role_id = $2 AND accepted_at IS NOT NULL`,
			workspaceID, roleID); err != nil {
			return SanitizeError(err)
		}
		res, err := tx.ExecContext(ctx,
			`DELETE FROM workspace_roles WHERE workspace_id = $1 AND id = $2`, workspaceID, roleID)
		return notFoundIfEmpty(res, err)
	})
}

func (s *PostgresStore) CreateWorkspaceInviteAuthorized(ctx context.Context, actor store.MutationActor, invite models.WorkspaceInvite) (*models.WorkspaceInvite, error) {
	var result models.WorkspaceInvite
	err := s.withAuthorizedWorkspaceTx(ctx, actor, invite.WorkspaceID, models.PermMembersManage, func(tx *sql.Tx, now time.Time, callerPerms []string) error {
		var roleName, rolePermsJSON string
		err := tx.QueryRowContext(ctx,
			`SELECT name, permissions_json FROM workspace_roles WHERE workspace_id = $1 AND id = $2`,
			invite.WorkspaceID, invite.RoleID).Scan(&roleName, &rolePermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if !permCovers(callerPerms, decodeStrings(rolePermsJSON)) {
			return store.ErrForbidden
		}
		result = invite
		if result.ID == "" {
			result.ID = id.New("inv")
		}
		if result.CreatedAt.IsZero() {
			result.CreatedAt = now
		}
		result.RoleName = roleName
		_, execErr := tx.ExecContext(ctx,
			`INSERT INTO workspace_invites(id, workspace_id, email, role_id, token_hash, token_prefix, invited_by, expires_at, accepted_at, accepted_by, created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			result.ID, result.WorkspaceID, result.Email, result.RoleID, result.TokenHash, result.TokenPrefix, result.InvitedBy,
			pgTime(result.ExpiresAt), nullableTimeValue(result.AcceptedAt), result.AcceptedBy, pgTime(result.CreatedAt))
		return mapConflict(execErr)
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) DeleteWorkspaceInviteAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, inviteID string) error {
	return s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(tx *sql.Tx, _ time.Time, callerPerms []string) error {
		var rolePermsJSON string
		err := tx.QueryRowContext(ctx,
			`SELECT wr.permissions_json FROM workspace_invites i
			 JOIN workspace_roles wr ON wr.id = i.role_id AND wr.workspace_id = i.workspace_id
			 WHERE i.workspace_id = $1 AND i.id = $2`, workspaceID, inviteID).Scan(&rolePermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if !permCovers(callerPerms, decodeStrings(rolePermsJSON)) {
			return store.ErrForbidden
		}
		res, err := tx.ExecContext(ctx,
			`DELETE FROM workspace_invites WHERE workspace_id = $1 AND id = $2`, workspaceID, inviteID)
		return notFoundIfEmpty(res, err)
	})
}

func authScanWorkspaceRole(row rowScanner) (models.WorkspaceRole, error) {
	var role models.WorkspaceRole
	var perms string
	var createdAt, updatedAt time.Time
	if err := row.Scan(&role.ID, &role.WorkspaceID, &role.Name, &role.Description, &perms, &role.IsSystem, &createdAt, &updatedAt); err != nil {
		return role, err
	}
	role.Permissions = decodeStrings(perms)
	role.CreatedAt = createdAt.UTC()
	role.UpdatedAt = updatedAt.UTC()
	return role, nil
}

func authScanWorkspaceMember(row rowScanner) (models.WorkspaceMember, error) {
	var m models.WorkspaceMember
	var perms string
	var createdAt time.Time
	if err := row.Scan(&m.WorkspaceID, &m.UserID, &m.Email, &m.RoleID, &m.RoleName, &perms, &createdAt); err != nil {
		return m, err
	}
	m.Permissions = decodeStrings(perms)
	m.CreatedAt = createdAt.UTC()
	return m, nil
}

func authScanWorkspaceInvite(row rowScanner) (models.WorkspaceInvite, error) {
	var inv models.WorkspaceInvite
	var roleName sql.NullString
	var expiresAt time.Time
	var acceptedAt sql.NullTime
	var createdAt time.Time
	if err := row.Scan(&inv.ID, &inv.WorkspaceID, &inv.Email, &inv.RoleID, &roleName, &inv.TokenHash, &inv.TokenPrefix,
		&inv.InvitedBy, &expiresAt, &acceptedAt, &inv.AcceptedBy, &createdAt); err != nil {
		return inv, err
	}
	inv.RoleName = roleName.String
	inv.ExpiresAt = expiresAt.UTC()
	inv.AcceptedAt = nullTimePtr(acceptedAt)
	inv.CreatedAt = createdAt.UTC()
	return inv, nil
}

func authScanOAuthClient(row rowScanner) (models.OAuthClient, error) {
	var c models.OAuthClient
	var redirects, grants string
	var createdAt time.Time
	if err := row.Scan(&c.ClientID, &c.ClientName, &redirects, &grants, &c.TokenEndpointAuthMethod, &createdAt, &c.Dynamic); err != nil {
		return c, err
	}
	c.RedirectURIs = decodeStrings(redirects)
	c.GrantTypes = decodeStrings(grants)
	c.CreatedAt = createdAt.UTC()
	return c, nil
}

func (s *PostgresStore) CreateOAuthClient(ctx context.Context, client models.OAuthClient) error {
	if client.CreatedAt.IsZero() {
		client.CreatedAt = time.Now().UTC()
	}
	if client.TokenEndpointAuthMethod == "" {
		client.TokenEndpointAuthMethod = "none"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_clients(client_id, client_name, redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at, is_dynamic) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		client.ClientID, client.ClientName, encodeStrings(client.RedirectURIs), encodeStrings(client.GrantTypes), client.TokenEndpointAuthMethod, pgTime(client.CreatedAt), client.Dynamic)
	return mapConflict(err)
}

func authPruneStaleDynamicOAuthClientsTx(ctx context.Context, tx sqlTxConn, staleCutoff, now time.Time) (int64, error) {
	res, err := tx.ExecContext(ctx,
		`DELETE FROM oauth_clients WHERE is_dynamic = TRUE AND created_at < $1
		 AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes ac WHERE ac.client_id = oauth_clients.client_id AND ac.used_at IS NULL AND ac.expires_at > $2)
		 AND NOT EXISTS (SELECT 1 FROM oauth_device_codes dc WHERE dc.client_id = oauth_clients.client_id AND dc.status IN ('pending', 'approved') AND dc.expires_at > $2)
		 AND NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.client_id = oauth_clients.client_id AND t.revoked_at IS NULL AND (t.expires_at > $2 OR (t.refresh_expires_at IS NOT NULL AND t.refresh_expires_at > $2)))`,
		pgTime(staleCutoff), pgTime(now))
	if err != nil {
		return 0, SanitizeError(err)
	}
	n, err := res.RowsAffected()
	return n, SanitizeError(err)
}

func (s *PostgresStore) PruneStaleDynamicOAuthClients(ctx context.Context, staleCutoff, now time.Time) (int64, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (int64, error) {
		return authPruneStaleDynamicOAuthClientsTx(ctx, tx, staleCutoff, now)
	})
}

func (s *PostgresStore) RegisterDynamicOAuthClient(ctx context.Context, client models.OAuthClient, maxClients int, staleCutoff time.Time, now time.Time) error {
	client.Dynamic = true
	if client.CreatedAt.IsZero() {
		client.CreatedAt = now.UTC()
	}
	if client.TokenEndpointAuthMethod == "" {
		client.TokenEndpointAuthMethod = "none"
	}
	var limitReached bool
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		limitReached = false
		if err := advisoryLockTx(ctx, tx, "oauth_clients", "dynamic"); err != nil {
			return err
		}
		if maxClients > 0 {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_clients WHERE is_dynamic = TRUE`).Scan(&count); err != nil {
				return SanitizeError(err)
			}
			if count >= maxClients {
				if _, err := authPruneStaleDynamicOAuthClientsTx(ctx, tx, staleCutoff, now); err != nil {
					return err
				}
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_clients WHERE is_dynamic = TRUE`).Scan(&count); err != nil {
					return SanitizeError(err)
				}
				if count >= maxClients {
					limitReached = true
					return nil
				}
			}
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO oauth_clients(client_id, client_name, redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at, is_dynamic) VALUES ($1,$2,$3,$4,$5,$6,TRUE)`,
			client.ClientID, client.ClientName, encodeStrings(client.RedirectURIs), encodeStrings(client.GrantTypes), client.TokenEndpointAuthMethod, pgTime(client.CreatedAt))
		return mapConflict(err)
	})
	if err == nil && limitReached {
		return store.ErrOAuthClientLimitReached
	}
	return err
}

func (s *PostgresStore) GetOAuthClient(ctx context.Context, clientID string) (*models.OAuthClient, error) {
	client, err := authScanOAuthClient(s.db.QueryRowContext(ctx,
		`SELECT `+authOAuthClientColumns+` FROM oauth_clients WHERE client_id = $1`, clientID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &client, nil
}

func authScanOAuthAuthCode(row rowScanner) (models.OAuthAuthCode, error) {
	var c models.OAuthAuthCode
	var perms string
	var expiresAt, createdAt time.Time
	var usedAt sql.NullTime
	if err := row.Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.WorkspaceID, &c.RedirectURI, &c.Scope, &perms,
		&c.CodeChallenge, &c.CodeChallengeMethod, &expiresAt, &usedAt, &createdAt); err != nil {
		return c, err
	}
	c.Permissions = decodeStrings(perms)
	c.ExpiresAt = expiresAt.UTC()
	c.UsedAt = nullTimePtr(usedAt)
	c.CreatedAt = createdAt.UTC()
	return c, nil
}

func (s *PostgresStore) CreateOAuthAuthCode(ctx context.Context, code models.OAuthAuthCode) error {
	if code.CreatedAt.IsZero() {
		code.CreatedAt = time.Now().UTC()
	}
	if code.CodeChallengeMethod == "" {
		code.CodeChallengeMethod = "S256"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_auth_codes(code_hash, client_id, user_id, workspace_id, redirect_uri, scope, permissions_json, code_challenge, code_challenge_method, expires_at, used_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		code.CodeHash, code.ClientID, code.UserID, code.WorkspaceID, code.RedirectURI, code.Scope, encodeStrings(code.Permissions),
		code.CodeChallenge, code.CodeChallengeMethod, pgTime(code.ExpiresAt), nullableTimeValue(code.UsedAt), pgTime(code.CreatedAt))
	return mapConflict(err)
}

func (s *PostgresStore) CreateOAuthAuthCodeIfPasswordHash(ctx context.Context, code models.OAuthAuthCode, expectedPasswordHash string) error {
	if code.CreatedAt.IsZero() {
		code.CreatedAt = time.Now().UTC()
	}
	if code.CodeChallengeMethod == "" {
		code.CodeChallengeMethod = "S256"
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_auth_codes(code_hash, client_id, user_id, workspace_id, redirect_uri, scope, permissions_json, code_challenge, code_challenge_method, expires_at, used_at, created_at)
		 SELECT $1::text, $2::text, $3::text, $4::text, $5::text, $6::text, $7::text, $8::text, $9::text, $10::timestamptz, $11::timestamptz, $12::timestamptz
		 FROM users
		 WHERE id = $13 AND password_hash = $14`,
		code.CodeHash, code.ClientID, code.UserID, code.WorkspaceID, code.RedirectURI, code.Scope, encodeStrings(code.Permissions),
		code.CodeChallenge, code.CodeChallengeMethod, pgTime(code.ExpiresAt), nullableTimeValue(code.UsedAt), pgTime(code.CreatedAt),
		code.UserID, expectedPasswordHash)
	if err != nil {
		return mapConflict(err)
	}
	return conflictIfUnchanged(res)
}

func (s *PostgresStore) GetOAuthAuthCode(ctx context.Context, codeHash string) (*models.OAuthAuthCode, error) {
	code, err := authScanOAuthAuthCode(s.db.QueryRowContext(ctx,
		`SELECT `+authOAuthAuthCodeColumns+` FROM oauth_auth_codes WHERE code_hash = $1`, codeHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &code, nil
}

func (s *PostgresStore) ConsumeOAuthAuthCode(ctx context.Context, codeHash string, usedAt time.Time) (*models.OAuthAuthCode, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (*models.OAuthAuthCode, error) {
		code, err := authScanOAuthAuthCode(tx.QueryRowContext(ctx,
			`SELECT `+authOAuthAuthCodeColumns+` FROM oauth_auth_codes WHERE code_hash = $1 FOR UPDATE`, codeHash))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if code.UsedAt != nil {
			return nil, store.ErrConflict
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_auth_codes SET used_at = $1 WHERE code_hash = $2 AND used_at IS NULL`,
			pgTime(usedAt), codeHash)
		if err != nil {
			return nil, SanitizeError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, SanitizeError(err)
		}
		if n != 1 {
			return nil, store.ErrConflict
		}
		used := usedAt.UTC()
		code.UsedAt = &used
		return &code, nil
	})
}

func oauthIssuanceUserAllowedQ(ctx context.Context, q querier, workspaceID, userID string) error {
	workspaceID = strings.TrimSpace(workspaceID)
	userID = strings.TrimSpace(userID)
	if workspaceID == "" {
		if userID == "" {
			return store.ErrForbidden
		}
		rows, err := q.QueryContext(ctx,
			`SELECT wm.workspace_id, u.email FROM workspace_members wm
			 JOIN users u ON u.id = wm.user_id
			 WHERE wm.user_id = $1 ORDER BY wm.workspace_id ASC`, userID)
		if err != nil {
			return SanitizeError(err)
		}
		type membershipEmail struct {
			workspaceID string
			email       string
		}
		var memberships []membershipEmail
		for rows.Next() {
			var memberWS, email string
			if err := rows.Scan(&memberWS, &email); err != nil {
				rows.Close()
				return SanitizeError(err)
			}
			memberships = append(memberships, membershipEmail{workspaceID: memberWS, email: email})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return SanitizeError(err)
		}
		rows.Close()
		eligible := false
		for _, m := range memberships {
			denied, err := isSCIMDeniedQ(ctx, q, m.workspaceID, userID, m.email)
			if err != nil {
				return err
			}
			if !denied {
				eligible = true
				break
			}
		}
		if !eligible {
			return authSCIMDeniedError()
		}
		return nil
	}
	if userID == "" {
		return store.ErrForbidden
	}
	var email string
	err := q.QueryRowContext(ctx,
		`SELECT u.email FROM workspace_members wm JOIN users u ON u.id = wm.user_id
		 WHERE wm.workspace_id = $1 AND wm.user_id = $2`, workspaceID, userID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrForbidden
	}
	if err != nil {
		return SanitizeError(err)
	}
	denied, err := isSCIMDeniedQ(ctx, q, workspaceID, userID, email)
	if err != nil {
		return err
	}
	if denied {
		return authSCIMDeniedError()
	}
	return nil
}

func (s *PostgresStore) ExchangeOAuthAuthCode(ctx context.Context, codeHash string, usedAt time.Time, tok models.OAuthToken) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if tok.WorkspaceID != "" {
			if err := advisoryLockTx(ctx, tx, "rbac", tok.WorkspaceID); err != nil {
				return err
			}
		}
		if err := oauthIssuanceUserAllowedQ(ctx, tx, tok.WorkspaceID, tok.UserID); err != nil {
			return err
		}
		var locked string
		err := tx.QueryRowContext(ctx,
			`SELECT code_hash FROM oauth_auth_codes WHERE code_hash = $1 FOR UPDATE`, codeHash).Scan(&locked)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrConflict
		}
		if err != nil {
			return SanitizeError(err)
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_auth_codes SET used_at = $1 WHERE code_hash = $2 AND used_at IS NULL`,
			pgTime(usedAt), codeHash)
		if err != nil {
			return SanitizeError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return SanitizeError(err)
		}
		if n != 1 {
			return store.ErrConflict
		}
		return insertOAuthTokenTx(ctx, tx, tok)
	})
}

func authScanOAuthDeviceCode(row rowScanner) (models.OAuthDeviceCode, error) {
	var d models.OAuthDeviceCode
	var perms string
	var expiresAt, createdAt time.Time
	if err := row.Scan(&d.DeviceCodeHash, &d.UserCode, &d.ClientID, &d.Scope, &d.WorkspaceID, &d.UserID, &perms,
		&d.Status, &d.IntervalSeconds, &expiresAt, &createdAt); err != nil {
		return d, err
	}
	d.Permissions = decodeStrings(perms)
	d.ExpiresAt = expiresAt.UTC()
	d.CreatedAt = createdAt.UTC()
	return d, nil
}

func (s *PostgresStore) CreateOAuthDeviceCode(ctx context.Context, dc models.OAuthDeviceCode) error {
	if dc.CreatedAt.IsZero() {
		dc.CreatedAt = time.Now().UTC()
	}
	if dc.Status == "" {
		dc.Status = models.DeviceCodeStatusPending
	}
	if dc.IntervalSeconds <= 0 {
		dc.IntervalSeconds = 5
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_device_codes(device_code_hash, user_code, client_id, scope, workspace_id, user_id, permissions_json, status, interval_seconds, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		dc.DeviceCodeHash, dc.UserCode, dc.ClientID, dc.Scope, dc.WorkspaceID, dc.UserID, encodeStrings(dc.Permissions),
		dc.Status, dc.IntervalSeconds, pgTime(dc.ExpiresAt), pgTime(dc.CreatedAt))
	return mapConflict(err)
}

func (s *PostgresStore) GetOAuthDeviceCodeByHash(ctx context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error) {
	dc, err := authScanOAuthDeviceCode(s.db.QueryRowContext(ctx,
		`SELECT `+authOAuthDeviceCodeColumns+` FROM oauth_device_codes WHERE device_code_hash = $1`, deviceCodeHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &dc, nil
}

func (s *PostgresStore) GetOAuthDeviceCodeByUserCode(ctx context.Context, userCode string) (*models.OAuthDeviceCode, error) {
	dc, err := authScanOAuthDeviceCode(s.db.QueryRowContext(ctx,
		`SELECT `+authOAuthDeviceCodeColumns+` FROM oauth_device_codes WHERE upper(user_code) = upper($1)`, userCode))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &dc, nil
}

func (s *PostgresStore) ApproveOAuthDeviceCode(ctx context.Context, userCode, userID, workspaceID string, perms []string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE oauth_device_codes SET status = $1, user_id = $2, workspace_id = $3, permissions_json = $4 WHERE user_code = $5 AND status = $6`,
		models.DeviceCodeStatusApproved, userID, workspaceID, encodeStrings(perms), userCode, models.DeviceCodeStatusPending)
	return s.authDeviceCodeUpdateResult(ctx, res, err, userCode)
}

func (s *PostgresStore) DenyOAuthDeviceCode(ctx context.Context, userCode string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE oauth_device_codes SET status = $1 WHERE user_code = $2 AND status = $3`,
		models.DeviceCodeStatusDenied, userCode, models.DeviceCodeStatusPending)
	return s.authDeviceCodeUpdateResult(ctx, res, err, userCode)
}

func (s *PostgresStore) authDeviceCodeUpdateResult(ctx context.Context, res sql.Result, err error, userCode string) error {
	if err != nil {
		return SanitizeError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return SanitizeError(err)
	}
	if n > 0 {
		return nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_device_codes WHERE user_code = $1`, userCode).Scan(&exists); err != nil {
		return SanitizeError(err)
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

func (s *PostgresStore) ConsumeOAuthDeviceCode(ctx context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (*models.OAuthDeviceCode, error) {
		dc, err := authScanOAuthDeviceCode(tx.QueryRowContext(ctx,
			`SELECT `+authOAuthDeviceCodeColumns+` FROM oauth_device_codes WHERE device_code_hash = $1 FOR UPDATE`, deviceCodeHash))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if dc.Status != models.DeviceCodeStatusApproved {
			return nil, store.ErrConflict
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_device_codes SET status = $1 WHERE device_code_hash = $2 AND status = $3`,
			models.DeviceCodeStatusConsumed, deviceCodeHash, models.DeviceCodeStatusApproved)
		if err != nil {
			return nil, SanitizeError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, SanitizeError(err)
		}
		if n != 1 {
			return nil, store.ErrConflict
		}
		dc.Status = models.DeviceCodeStatusConsumed
		return &dc, nil
	})
}

func (s *PostgresStore) ExchangeOAuthDeviceCode(ctx context.Context, deviceCodeHash string, now time.Time, tok models.OAuthToken) (*models.OAuthDeviceCode, error) {
	liveClock := now.IsZero()
	return withTxResult(ctx, s, func(tx *sql.Tx) (*models.OAuthDeviceCode, error) {
		if liveClock {
			now = time.Now().UTC()
		} else {
			now = now.UTC()
		}
		lockWS := tok.WorkspaceID
		if lockWS == "" {
			if err := tx.QueryRowContext(ctx, `SELECT workspace_id FROM oauth_device_codes WHERE device_code_hash = $1`, deviceCodeHash).Scan(&lockWS); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, SanitizeError(err)
			}
		}
		if lockWS != "" {
			if err := advisoryLockTx(ctx, tx, "rbac", lockWS); err != nil {
				return nil, err
			}
		}
		dc, err := authScanOAuthDeviceCode(tx.QueryRowContext(ctx,
			`SELECT `+authOAuthDeviceCodeColumns+` FROM oauth_device_codes WHERE device_code_hash = $1 FOR UPDATE`, deviceCodeHash))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if dc.Status != models.DeviceCodeStatusApproved || !dc.ExpiresAt.After(now) {
			if !now.Before(dc.ExpiresAt) {
				return nil, store.ErrTokenExpired
			}
			return nil, store.ErrConflict
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_device_codes SET status = $1 WHERE device_code_hash = $2 AND status = $3`,
			models.DeviceCodeStatusConsumed, deviceCodeHash, models.DeviceCodeStatusApproved)
		if err != nil {
			return nil, SanitizeError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, SanitizeError(err)
		}
		if n != 1 {
			return nil, store.ErrConflict
		}
		dc.Status = models.DeviceCodeStatusConsumed
		if liveClock && !time.Now().UTC().Before(dc.ExpiresAt) {
			return nil, store.ErrTokenExpired
		}
		if err := oauthIssuanceUserAllowedQ(ctx, tx, tok.WorkspaceID, tok.UserID); err != nil {
			return nil, err
		}
		if err := insertOAuthTokenTx(ctx, tx, tok); err != nil {
			return nil, fmt.Errorf("insert oauth token: %w", err)
		}
		return &dc, nil
	})
}

func insertOAuthTokenTx(ctx context.Context, tx sqlTxConn, tok models.OAuthToken) error {
	if tok.ID == "" {
		tok.ID = id.New("otok")
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	var refreshHash any
	if strings.TrimSpace(tok.RefreshTokenHash) != "" {
		refreshHash = tok.RefreshTokenHash
	}
	var userID any
	if strings.TrimSpace(tok.UserID) != "" {
		userID = tok.UserID
	}
	var bindingHash any
	if len(tok.WakeupBindingHash) > 0 {
		bindingHash = tok.WakeupBindingHash
	}
	var wakeupUpdated any
	if strings.TrimSpace(tok.WakeupUpdatedAt) != "" {
		if parsed := parseTime(tok.WakeupUpdatedAt); !parsed.IsZero() {
			wakeupUpdated = pgTime(parsed)
		}
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO oauth_tokens(id, token_hash, refresh_token_hash, client_id, user_id, workspace_id, scope, permissions_json, expires_at, refresh_expires_at, revoked_at, created_at, last_used_at, family_id, auth_code_hash, case_id, wakeup_id, wakeup_updated_at, wakeup_binding_hash, resource) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		tok.ID, tok.TokenHash, refreshHash, tok.ClientID, userID, tok.WorkspaceID, tok.Scope, encodeStrings(tok.Permissions),
		pgTime(tok.ExpiresAt), nullableTimeValue(tok.RefreshExpiresAt), nullableTimeValue(tok.RevokedAt), pgTime(tok.CreatedAt), nullableTimeValue(tok.LastUsedAt),
		tok.FamilyID, tok.AuthCodeHash, tok.CaseID, tok.WakeupID, wakeupUpdated, bindingHash, tok.Resource)
	return mapConflict(err)
}

func (s *PostgresStore) CreateOAuthToken(ctx context.Context, tok models.OAuthToken) error {
	return insertOAuthTokenTx(ctx, s.db, tok)
}

func (s *PostgresStore) RotateOAuthRefreshToken(ctx context.Context, oldTokenID string, newTok models.OAuthToken, now time.Time) error {
	now = now.UTC()
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var lockWS string
		if err := tx.QueryRowContext(ctx, `SELECT workspace_id FROM oauth_tokens WHERE id = $1`, oldTokenID).Scan(&lockWS); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return SanitizeError(err)
		}
		if lockWS == "" {
			lockWS = newTok.WorkspaceID
		}
		if lockWS != "" {
			if err := advisoryLockTx(ctx, tx, "rbac", lockWS); err != nil {
				return err
			}
		}
		var revoked sql.NullTime
		var refreshExpires sql.NullTime
		var oldWS, oldUser sql.NullString
		err := tx.QueryRowContext(ctx,
			`SELECT revoked_at, refresh_expires_at, workspace_id, user_id FROM oauth_tokens WHERE id = $1 FOR UPDATE`, oldTokenID).Scan(&revoked, &refreshExpires, &oldWS, &oldUser)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if revoked.Valid {
			return store.ErrTokenAlreadyRevoked
		}
		if !refreshExpires.Valid || !refreshExpires.Time.After(now) {
			return store.ErrTokenExpired
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL AND refresh_expires_at IS NOT NULL AND refresh_expires_at > $1`,
			pgTime(now), oldTokenID)
		if err != nil {
			return SanitizeError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return SanitizeError(err)
		}
		if n != 1 {
			return store.ErrTokenExpired
		}
		checkWS, checkUser := oldWS.String, oldUser.String
		if checkWS == "" {
			checkWS = newTok.WorkspaceID
			if checkUser == "" {
				checkUser = newTok.UserID
			}
		}
		if err := oauthIssuanceUserAllowedQ(ctx, tx, checkWS, checkUser); err != nil {
			return err
		}
		if err := insertOAuthTokenTx(ctx, tx, newTok); err != nil {
			return fmt.Errorf("insert replacement OAuth token: %w", err)
		}
		return nil
	})
}

func authScanOAuthToken(row rowScanner) (models.OAuthToken, error) {
	var t models.OAuthToken
	var refresh, userID sql.NullString
	var perms string
	var expiresAt, createdAt time.Time
	var refreshExpires, revokedAt, lastUsed sql.NullTime
	var wakeupRaw any
	var bindingHash []byte
	if err := row.Scan(&t.ID, &t.TokenHash, &refresh, &t.ClientID, &userID, &t.WorkspaceID, &t.Scope, &perms,
		&expiresAt, &refreshExpires, &revokedAt, &createdAt, &lastUsed, &t.FamilyID, &t.AuthCodeHash,
		&t.CaseID, &t.WakeupID, &wakeupRaw, &bindingHash, &t.Resource); err != nil {
		return t, err
	}
	if refresh.Valid {
		t.RefreshTokenHash = refresh.String
	}
	if userID.Valid {
		t.UserID = userID.String
	}
	switch v := wakeupRaw.(type) {
	case time.Time:
		t.WakeupUpdatedAt = formatTime(v)
	case string:
		t.WakeupUpdatedAt = v
	case []byte:
		t.WakeupUpdatedAt = string(v)
	}
	if len(bindingHash) > 0 {
		t.WakeupBindingHash = bindingHash
	}
	t.Permissions = decodeStrings(perms)
	t.ExpiresAt = expiresAt.UTC()
	t.RefreshExpiresAt = nullTimePtr(refreshExpires)
	t.RevokedAt = nullTimePtr(revokedAt)
	t.CreatedAt = createdAt.UTC()
	t.LastUsedAt = nullTimePtr(lastUsed)
	return t, nil
}

func authTokenOrNotFound(row *sql.Row) (*models.OAuthToken, error) {
	tok, err := authScanOAuthToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &tok, nil
}

func (s *PostgresStore) GetOAuthTokenByAccessHash(ctx context.Context, tokenHash string) (*models.OAuthToken, error) {
	return authTokenOrNotFound(s.db.QueryRowContext(ctx,
		`SELECT `+authOAuthTokenColumns+` FROM oauth_tokens WHERE token_hash = $1 AND token_hash <> ''`, tokenHash))
}

func (s *PostgresStore) GetOAuthTokenByRefreshHash(ctx context.Context, refreshHash string) (*models.OAuthToken, error) {
	return authTokenOrNotFound(s.db.QueryRowContext(ctx,
		`SELECT `+authOAuthTokenColumns+` FROM oauth_tokens WHERE refresh_token_hash = $1 AND refresh_token_hash IS NOT NULL AND refresh_token_hash <> ''`, refreshHash))
}

func (s *PostgresStore) TouchOAuthToken(ctx context.Context, tokenID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oauth_tokens SET last_used_at = $1 WHERE id = $2`, pgTime(usedAt), tokenID)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) RevokeOAuthToken(ctx context.Context, tokenID string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oauth_tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL`, pgTime(revokedAt), tokenID)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) RevokeOAuthTokenByHash(ctx context.Context, hash string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = $1 WHERE (token_hash = $2 OR refresh_token_hash = $2) AND revoked_at IS NULL`,
		pgTime(revokedAt), hash)
	return notFoundIfEmpty(res, err)
}

func (s *PostgresStore) RevokeOAuthTokenFamily(ctx context.Context, familyID string, revokedAt time.Time) error {
	if strings.TrimSpace(familyID) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = $1 WHERE family_id = $2 AND revoked_at IS NULL`, pgTime(revokedAt), familyID)
	return SanitizeError(err)
}

func (s *PostgresStore) RevokeOAuthTokensByAuthCodeHash(ctx context.Context, authCodeHash string, revokedAt time.Time) error {
	if strings.TrimSpace(authCodeHash) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = $1 WHERE auth_code_hash = $2 AND revoked_at IS NULL`, pgTime(revokedAt), authCodeHash)
	return SanitizeError(err)
}

func (s *PostgresStore) PruneExpiredOAuthArtifacts(ctx context.Context, now time.Time) error {
	now = now.UTC()
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_auth_codes WHERE expires_at < $1`, pgTime(now)); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_device_codes WHERE expires_at < $1`, pgTime(now)); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM oauth_tokens WHERE revoked_at IS NOT NULL AND revoked_at < $1`,
			pgTime(now.Add(-authOAuthRevokedRetention))); err != nil {
			return SanitizeError(err)
		}
		expiredBefore := pgTime(now.Add(-authOAuthRevokedRetention))
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM oauth_tokens WHERE (refresh_expires_at IS NULL AND expires_at < $1) OR (refresh_expires_at IS NOT NULL AND refresh_expires_at < $1)`,
			expiredBefore); err != nil {
			return SanitizeError(err)
		}
		if _, err := authPruneStaleDynamicOAuthClientsTx(ctx, tx, now.Add(-authDynamicClientStaleRetention), now); err != nil {
			return err
		}
		return nil
	})
}

func authScanHostPairing(row rowScanner) (models.HostPairing, error) {
	var p models.HostPairing
	var ips, tags, status string
	var expiresAt, createdAt, updatedAt time.Time
	err := row.Scan(&p.ID, &p.PairingCode, &p.SecretHash, &p.Hostname, &p.OS, &p.Distro, &p.DistroVersion, &p.Kernel, &p.Arch,
		&ips, &p.AgentVersion, &tags, &status, &p.WorkspaceID, &p.ApprovedBy, &p.HostID, &expiresAt, &createdAt, &updatedAt)
	if err != nil {
		return p, err
	}
	p.IPs = decodeStrings(ips)
	p.Tags = decodeStringMap(tags)
	p.Status = models.PairingStatus(status)
	p.ExpiresAt = expiresAt.UTC()
	p.CreatedAt = createdAt.UTC()
	p.UpdatedAt = updatedAt.UTC()
	return p, nil
}

func (s *PostgresStore) CreateHostPairing(ctx context.Context, p models.HostPairing) error {
	return s.CreateHostPairingForCaller(ctx, p, true)
}

func (s *PostgresStore) CreateHostPairingForCaller(ctx context.Context, p models.HostPairing, authorized bool) error {
	if p.ID == "" {
		p.ID = id.New("pair")
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	if p.Status == "" {
		p.Status = models.PairingStatusPending
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "host_pairings", "global"); err != nil {
			return err
		}
		txNow := time.Now().UTC()
		if p.Status == models.PairingStatusPending {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM host_pairings WHERE status IN ($1, $2) AND expires_at <= $3`,
				string(models.PairingStatusPending), string(models.PairingStatusApproved), pgTime(txNow.Add(-store.ExpiredPairingRetention))); err != nil {
				return SanitizeError(err)
			}
			wsCap := store.MaxPendingPairingsPerWorkspace
			globalCap := store.MaxPendingPairingsGlobal
			if !authorized {
				wsCap = store.MaxUnauthPendingPairingsPerWorkspace
				globalCap = store.MaxUnauthPendingPairingsGlobal
			}
			var wsCount int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM host_pairings WHERE status = $1 AND expires_at > $2 AND workspace_id = $3`,
				string(models.PairingStatusPending), pgTime(txNow), p.WorkspaceID).Scan(&wsCount); err != nil {
				return SanitizeError(err)
			}
			if wsCount >= wsCap {
				return store.ErrPairingCapacity
			}
			var globalCount int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM host_pairings WHERE status = $1 AND expires_at > $2`,
				string(models.PairingStatusPending), pgTime(txNow)).Scan(&globalCount); err != nil {
				return SanitizeError(err)
			}
			if globalCount >= globalCap {
				return store.ErrPairingCapacity
			}
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO host_pairings(id, pairing_code, secret_hash, hostname, os, distro, distro_version, kernel, arch, ips_json, agent_version, tags_json, status, workspace_id, approved_by, host_id, expires_at, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
			p.ID, p.PairingCode, p.SecretHash, p.Hostname, p.OS, p.Distro, p.DistroVersion, p.Kernel, p.Arch,
			encodeStrings(p.IPs), p.AgentVersion, encodeStringMap(p.Tags), string(p.Status), p.WorkspaceID, p.ApprovedBy, p.HostID,
			pgTime(p.ExpiresAt), pgTime(p.CreatedAt), pgTime(p.UpdatedAt))
		return mapConflict(err)
	})
}

func (s *PostgresStore) GetHostPairing(ctx context.Context, idOrCode string) (*models.HostPairing, error) {
	p, err := authScanHostPairing(s.db.QueryRowContext(ctx,
		`SELECT `+authPairingColumns+` FROM host_pairings WHERE id = $1 OR LOWER(pairing_code) = LOWER($2)`, idOrCode, idOrCode))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &p, nil
}

func (s *PostgresStore) ListHostPairings(ctx context.Context, workspaceID string, status models.PairingStatus, now time.Time, limit int) ([]models.HostPairing, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, errors.New("pairing: workspace is required")
	}
	if limit <= 0 {
		limit = 100
	}
	now = now.UTC()
	var query string
	var args []any
	switch status {
	case "":
		query = `SELECT ` + authPairingColumns + ` FROM host_pairings
			WHERE (
				status = 'pending' AND expires_at > $1 AND (
					workspace_id = $2 OR (workspace_id = '' AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = $3))
				)
			) OR (
				status != 'pending' AND workspace_id = $4
			)
			ORDER BY created_at DESC LIMIT $5`
		args = []any{pgTime(now), workspaceID, workspaceID, workspaceID, limit}
	case models.PairingStatusPending:
		query = `SELECT ` + authPairingColumns + ` FROM host_pairings
			WHERE status = $1 AND expires_at > $2 AND (
				workspace_id = $3 OR (workspace_id = '' AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = $4))
			)
			ORDER BY created_at DESC LIMIT $5`
		args = []any{string(status), pgTime(now), workspaceID, workspaceID, limit}
	default:
		query = `SELECT ` + authPairingColumns + ` FROM host_pairings
			WHERE status = $1 AND workspace_id = $2
			ORDER BY created_at DESC LIMIT $3`
		args = []any{string(status), workspaceID, limit}
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	pairings := []models.HostPairing{}
	for rows.Next() {
		p, err := authScanHostPairing(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		pairings = append(pairings, p)
	}
	return pairings, SanitizeError(rows.Err())
}

func (s *PostgresStore) ApproveHostPairing(ctx context.Context, idOrCode, workspaceID, approvedBy string, now time.Time) (*models.HostPairing, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, errors.New("pairing: workspace is required")
	}
	return s.authTransitionHostPairing(ctx, idOrCode, workspaceID, now, func(ctx context.Context, tx *sql.Tx, p models.HostPairing, at time.Time) error {
		var res sql.Result
		var err error
		if p.WorkspaceID != "" {
			res, err = tx.ExecContext(ctx,
				`UPDATE host_pairings SET status = $1, approved_by = $2, updated_at = $3 WHERE id = $4 AND status = $5 AND workspace_id = $6 AND expires_at > $3`,
				string(models.PairingStatusApproved), approvedBy, at, p.ID, string(models.PairingStatusPending), workspaceID)
		} else {
			res, err = tx.ExecContext(ctx,
				`UPDATE host_pairings SET status = $1, workspace_id = $2, approved_by = $3, updated_at = $4 WHERE id = $5 AND status = $6 AND workspace_id = '' AND expires_at > $4 AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = $7)`,
				string(models.PairingStatusApproved), workspaceID, approvedBy, at, p.ID, string(models.PairingStatusPending), workspaceID)
		}
		if err != nil {
			return SanitizeError(err)
		}
		return conflictIfUnchanged(res)
	})
}

func (s *PostgresStore) RejectHostPairing(ctx context.Context, idOrCode, workspaceID, rejectedBy string, now time.Time) (*models.HostPairing, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, errors.New("pairing: workspace is required")
	}
	return s.authTransitionHostPairing(ctx, idOrCode, workspaceID, now, func(ctx context.Context, tx *sql.Tx, p models.HostPairing, at time.Time) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE host_pairings SET status = $1, approved_by = $2, updated_at = $3 WHERE id = $4 AND status = $5 AND expires_at > $3 AND (workspace_id = $6 OR (workspace_id = '' AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = $7)))`,
			string(models.PairingStatusRejected), rejectedBy, at, p.ID, string(models.PairingStatusPending), workspaceID, workspaceID)
		if err != nil {
			return SanitizeError(err)
		}
		return conflictIfUnchanged(res)
	})
}

func (s *PostgresStore) authTransitionHostPairing(ctx context.Context, idOrCode, workspaceID string, now time.Time, apply func(context.Context, *sql.Tx, models.HostPairing, time.Time) error) (*models.HostPairing, error) {
	now = now.UTC()
	return withTxResult(ctx, s, func(tx *sql.Tx) (*models.HostPairing, error) {
		p, err := authScanHostPairing(tx.QueryRowContext(ctx,
			`SELECT `+authPairingColumns+` FROM host_pairings WHERE id = $1 OR LOWER(pairing_code) = LOWER($2) FOR UPDATE`, idOrCode, idOrCode))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		var wsCount int
		var onlyWSID string
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(id), '') FROM workspaces`).Scan(&wsCount, &onlyWSID); err != nil {
			return nil, SanitizeError(err)
		}
		if !(p.WorkspaceID == workspaceID || (p.WorkspaceID == "" && wsCount == 1 && onlyWSID == workspaceID)) {
			return nil, store.ErrNotFound
		}
		if p.Status != models.PairingStatusPending || !p.ExpiresAt.After(now) {
			return nil, store.ErrConflict
		}
		if err := apply(ctx, tx, p, pgTime(now)); err != nil {
			return nil, err
		}
		updated, err := authScanHostPairing(tx.QueryRowContext(ctx,
			`SELECT `+authPairingColumns+` FROM host_pairings WHERE id = $1`, p.ID))
		if err != nil {
			return nil, SanitizeError(err)
		}
		return &updated, nil
	})
}

func (s *PostgresStore) ConsumeHostPairing(ctx context.Context, pairingID, secretHash, hostID string, now time.Time) (*models.HostPairing, error) {
	now = now.UTC()
	return withTxResult(ctx, s, func(tx *sql.Tx) (*models.HostPairing, error) {
		p, err := authScanHostPairing(tx.QueryRowContext(ctx,
			`SELECT `+authPairingColumns+` FROM host_pairings WHERE id = $1 FOR UPDATE`, pairingID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if subtle.ConstantTimeCompare([]byte(p.SecretHash), []byte(secretHash)) != 1 || p.Status != models.PairingStatusApproved || !p.ExpiresAt.After(now) {
			return nil, store.ErrConflict
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE host_pairings SET status = $1, host_id = $2, updated_at = $3 WHERE id = $4 AND secret_hash = $5 AND status = $6`,
			string(models.PairingStatusConsumed), hostID, pgTime(now), p.ID, secretHash, string(models.PairingStatusApproved))
		if err != nil {
			return nil, SanitizeError(err)
		}
		if err := conflictIfUnchanged(res); err != nil {
			return nil, err
		}
		updated, err := authScanHostPairing(tx.QueryRowContext(ctx,
			`SELECT `+authPairingColumns+` FROM host_pairings WHERE id = $1`, p.ID))
		if err != nil {
			return nil, SanitizeError(err)
		}
		return &updated, nil
	})
}

func (s *PostgresStore) PruneExpiredHostPairings(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM host_pairings WHERE status IN ($1, $2) AND expires_at < $3`,
		string(models.PairingStatusPending), string(models.PairingStatusApproved), pgTime(now))
	return SanitizeError(err)
}
