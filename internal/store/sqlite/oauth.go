package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const oauthClientColumns = `client_id, client_name, redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at, is_dynamic`

const oauthAuthCodeColumns = `code_hash, client_id, user_id, workspace_id, redirect_uri, scope, permissions_json, code_challenge, code_challenge_method, expires_at, used_at, created_at`

const oauthDeviceCodeColumns = `device_code_hash, user_code, client_id, scope, workspace_id, user_id, permissions_json, status, interval_seconds, expires_at, created_at`

const oauthTokenColumns = `id, token_hash, refresh_token_hash, client_id, user_id, workspace_id, scope, permissions_json, expires_at, refresh_expires_at, revoked_at, created_at, last_used_at, family_id, auth_code_hash, case_id, wakeup_id, wakeup_updated_at, wakeup_binding_hash, resource`

func (s *SQLiteStore) CreateOAuthClient(ctx context.Context, client models.OAuthClient) error {
	if client.CreatedAt.IsZero() {
		client.CreatedAt = time.Now().UTC()
	}
	if client.TokenEndpointAuthMethod == "" {
		client.TokenEndpointAuthMethod = "none"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_clients(client_id, client_name, redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at, is_dynamic) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		client.ClientID, client.ClientName, encodeStrings(client.RedirectURIs), encodeStrings(client.GrantTypes), client.TokenEndpointAuthMethod, formatTime(client.CreatedAt), boolInt(client.Dynamic))
	return mapConflict(err)
}

const oauthDynamicClientStaleRetention = 24 * time.Hour

func pruneStaleDynamicOAuthClientsTx(ctx context.Context, tx sqlTxConn, staleCutoff, now time.Time) (int64, error) {
	nowStr := formatTime(now.UTC())
	res, err := tx.ExecContext(ctx,
		`DELETE FROM oauth_clients WHERE is_dynamic = 1 AND created_at < ?
		 AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes ac WHERE ac.client_id = oauth_clients.client_id AND ac.used_at IS NULL AND ac.expires_at > ?)
		 AND NOT EXISTS (SELECT 1 FROM oauth_device_codes dc WHERE dc.client_id = oauth_clients.client_id AND dc.status IN ('pending', 'approved') AND dc.expires_at > ?)
		 AND NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.client_id = oauth_clients.client_id AND t.revoked_at IS NULL AND (t.expires_at > ? OR (t.refresh_expires_at IS NOT NULL AND t.refresh_expires_at > ?)))`,
		formatTime(staleCutoff.UTC()), nowStr, nowStr, nowStr, nowStr)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) PruneStaleDynamicOAuthClients(ctx context.Context, staleCutoff, now time.Time) (int64, error) {
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (int64, error) {
		return pruneStaleDynamicOAuthClientsTx(ctx, tx, staleCutoff, now)
	})
}

func (s *SQLiteStore) RegisterDynamicOAuthClient(ctx context.Context, client models.OAuthClient, maxClients int, staleCutoff time.Time, now time.Time) error {
	client.Dynamic = true
	if client.CreatedAt.IsZero() {
		client.CreatedAt = now.UTC()
	}
	if client.TokenEndpointAuthMethod == "" {
		client.TokenEndpointAuthMethod = "none"
	}
	var limitReached bool
	err := s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		if maxClients > 0 {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_clients WHERE is_dynamic = 1`).Scan(&count); err != nil {
				return err
			}
			if count >= maxClients {
				if _, err := pruneStaleDynamicOAuthClientsTx(ctx, tx, staleCutoff, now); err != nil {
					return err
				}
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_clients WHERE is_dynamic = 1`).Scan(&count); err != nil {
					return err
				}
				if count >= maxClients {
					limitReached = true
					return nil
				}
			}
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO oauth_clients(client_id, client_name, redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at, is_dynamic) VALUES(?, ?, ?, ?, ?, ?, 1)`,
			client.ClientID, client.ClientName, encodeStrings(client.RedirectURIs), encodeStrings(client.GrantTypes), client.TokenEndpointAuthMethod, formatTime(client.CreatedAt)); err != nil {
			return mapConflict(err)
		}
		return nil
	})
	if err == nil && limitReached {
		return store.ErrOAuthClientLimitReached
	}
	return err
}

func (s *SQLiteStore) GetOAuthClient(ctx context.Context, clientID string) (*models.OAuthClient, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+oauthClientColumns+` FROM oauth_clients WHERE client_id = ?`, clientID)
	client, err := scanOAuthClient(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &client, nil
}

func (s *SQLiteStore) CreateOAuthAuthCode(ctx context.Context, code models.OAuthAuthCode) error {
	if code.CreatedAt.IsZero() {
		code.CreatedAt = time.Now().UTC()
	}
	if code.CodeChallengeMethod == "" {
		code.CodeChallengeMethod = "S256"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_auth_codes(code_hash, client_id, user_id, workspace_id, redirect_uri, scope, permissions_json, code_challenge, code_challenge_method, expires_at, used_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		code.CodeHash, code.ClientID, code.UserID, code.WorkspaceID, code.RedirectURI, code.Scope, encodeStrings(code.Permissions),
		code.CodeChallenge, code.CodeChallengeMethod, formatTime(code.ExpiresAt), timePtrParam(code.UsedAt), formatTime(code.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) CreateOAuthAuthCodeIfPasswordHash(ctx context.Context, code models.OAuthAuthCode, expectedPasswordHash string) error {
	if code.CreatedAt.IsZero() {
		code.CreatedAt = time.Now().UTC()
	}
	if code.CodeChallengeMethod == "" {
		code.CodeChallengeMethod = "S256"
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO oauth_auth_codes(code_hash, client_id, user_id, workspace_id, redirect_uri, scope, permissions_json, code_challenge, code_challenge_method, expires_at, used_at, created_at)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		 FROM users
		 WHERE id = ? AND password_hash = ?`,
		code.CodeHash, code.ClientID, code.UserID, code.WorkspaceID, code.RedirectURI, code.Scope, encodeStrings(code.Permissions),
		code.CodeChallenge, code.CodeChallengeMethod, formatTime(code.ExpiresAt), timePtrParam(code.UsedAt), formatTime(code.CreatedAt),
		code.UserID, expectedPasswordHash)
	if err != nil {
		return mapConflict(err)
	}
	return conflictIfUnchanged(res)
}

func (s *SQLiteStore) GetOAuthAuthCode(ctx context.Context, codeHash string) (*models.OAuthAuthCode, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+oauthAuthCodeColumns+` FROM oauth_auth_codes WHERE code_hash = ?`, codeHash)
	code, err := scanOAuthAuthCode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &code, nil
}

func (s *SQLiteStore) ConsumeOAuthAuthCode(ctx context.Context, codeHash string, usedAt time.Time) (*models.OAuthAuthCode, error) {
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (*models.OAuthAuthCode, error) {
		code, err := scanOAuthAuthCode(tx.QueryRowContext(ctx,
			`SELECT `+oauthAuthCodeColumns+` FROM oauth_auth_codes WHERE code_hash = ?`, codeHash))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if code.UsedAt != nil {
			return nil, store.ErrConflict
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL`,
			formatTime(usedAt), codeHash)
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n != 1 {
			return nil, store.ErrConflict
		}
		used := usedAt
		code.UsedAt = &used
		return &code, nil
	})
}

func (s *SQLiteStore) CreateOAuthDeviceCode(ctx context.Context, dc models.OAuthDeviceCode) error {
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
		`INSERT INTO oauth_device_codes(device_code_hash, user_code, client_id, scope, workspace_id, user_id, permissions_json, status, interval_seconds, expires_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		dc.DeviceCodeHash, dc.UserCode, dc.ClientID, dc.Scope, dc.WorkspaceID, dc.UserID, encodeStrings(dc.Permissions),
		dc.Status, dc.IntervalSeconds, formatTime(dc.ExpiresAt), formatTime(dc.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) GetOAuthDeviceCodeByHash(ctx context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+oauthDeviceCodeColumns+` FROM oauth_device_codes WHERE device_code_hash = ?`, deviceCodeHash)
	dc, err := scanOAuthDeviceCode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &dc, nil
}

func (s *SQLiteStore) GetOAuthDeviceCodeByUserCode(ctx context.Context, userCode string) (*models.OAuthDeviceCode, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+oauthDeviceCodeColumns+` FROM oauth_device_codes WHERE upper(user_code) = upper(?)`, userCode)
	dc, err := scanOAuthDeviceCode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &dc, nil
}

func (s *SQLiteStore) ApproveOAuthDeviceCode(ctx context.Context, userCode, userID, workspaceID string, perms []string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE oauth_device_codes SET status = ?, user_id = ?, workspace_id = ?, permissions_json = ? WHERE user_code = ? AND status = ?`,
		models.DeviceCodeStatusApproved, userID, workspaceID, encodeStrings(perms), userCode, models.DeviceCodeStatusPending)
	return s.deviceCodeUpdateResult(ctx, res, err, userCode)
}

func (s *SQLiteStore) DenyOAuthDeviceCode(ctx context.Context, userCode string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE oauth_device_codes SET status = ? WHERE user_code = ? AND status = ?`,
		models.DeviceCodeStatusDenied, userCode, models.DeviceCodeStatusPending)
	return s.deviceCodeUpdateResult(ctx, res, err, userCode)
}

func (s *SQLiteStore) deviceCodeUpdateResult(ctx context.Context, res sql.Result, err error, userCode string) error {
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
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_device_codes WHERE user_code = ?`, userCode).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

func (s *SQLiteStore) ConsumeOAuthDeviceCode(ctx context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error) {
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (*models.OAuthDeviceCode, error) {
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_device_codes SET status = ? WHERE device_code_hash = ? AND status = ?`,
			models.DeviceCodeStatusConsumed, deviceCodeHash, models.DeviceCodeStatusApproved)
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_device_codes WHERE device_code_hash = ?`, deviceCodeHash).Scan(&exists); err != nil {
				return nil, err
			}
			if exists == 0 {
				return nil, store.ErrNotFound
			}
			return nil, store.ErrConflict
		}

		dc, err := scanOAuthDeviceCode(tx.QueryRowContext(ctx,
			`SELECT `+oauthDeviceCodeColumns+` FROM oauth_device_codes WHERE device_code_hash = ?`, deviceCodeHash))
		if err != nil {
			return nil, err
		}
		return &dc, nil
	})
}

func isSCIMDeniedInWorkspaceExec(ctx context.Context, q querier, workspaceID, userID, email string) (bool, error) {
	return isSCIMDeniedQ(ctx, q, workspaceID, userID, email)
}

func oauthIssuanceUserAllowedTx(ctx context.Context, q querier, workspaceID, userID string) error {
	workspaceID = strings.TrimSpace(workspaceID)
	userID = strings.TrimSpace(userID)
	if workspaceID == "" {
		if userID == "" {
			return store.ErrForbidden
		}
		rows, err := q.QueryContext(ctx,
			`SELECT wm.workspace_id, u.email FROM workspace_members wm
			 JOIN users u ON u.id = wm.user_id
			 WHERE wm.user_id = ? ORDER BY wm.workspace_id ASC`, userID)
		if err != nil {
			return err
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
				return err
			}
			memberships = append(memberships, membershipEmail{workspaceID: memberWS, email: email})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		eligible := false
		for _, m := range memberships {
			denied, err := isSCIMDeniedInWorkspaceExec(ctx, q, m.workspaceID, userID, m.email)
			if err != nil {
				return err
			}
			if !denied {
				eligible = true
				break
			}
		}
		if !eligible {
			return scimAccessDeniedError()
		}
		return nil
	}
	if userID == "" {
		return store.ErrForbidden
	}
	var email string
	err := q.QueryRowContext(ctx,
		`SELECT u.email FROM workspace_members wm JOIN users u ON u.id = wm.user_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrForbidden
	}
	if err != nil {
		return err
	}
	denied, err := isSCIMDeniedInWorkspaceExec(ctx, q, workspaceID, userID, email)
	if err != nil {
		return err
	}
	if denied {
		return scimAccessDeniedError()
	}
	return nil
}

func (s *SQLiteStore) ExchangeOAuthDeviceCode(ctx context.Context, deviceCodeHash string, now time.Time, tok models.OAuthToken) (*models.OAuthDeviceCode, error) {
	liveClock := now.IsZero()
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (*models.OAuthDeviceCode, error) {
		if liveClock {
			now = time.Now().UTC()
		} else {
			now = now.UTC()
		}

		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_device_codes SET status = ? WHERE device_code_hash = ? AND status = ? AND expires_at > ?`,
			models.DeviceCodeStatusConsumed, deviceCodeHash, models.DeviceCodeStatusApproved, formatTime(now))
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			var status, expiresAt string
			err := tx.QueryRowContext(ctx,
				`SELECT status, expires_at FROM oauth_device_codes WHERE device_code_hash = ?`, deviceCodeHash).Scan(&status, &expiresAt)
			if errors.Is(err, sql.ErrNoRows) {
				return nil, store.ErrNotFound
			}
			if err != nil {
				return nil, err
			}
			if !now.Before(parseTime(expiresAt)) {
				return nil, store.ErrTokenExpired
			}
			return nil, store.ErrConflict
		}

		dc, err := scanOAuthDeviceCode(tx.QueryRowContext(ctx,
			`SELECT `+oauthDeviceCodeColumns+` FROM oauth_device_codes WHERE device_code_hash = ?`, deviceCodeHash))
		if err != nil {
			return nil, err
		}
		if liveClock && !time.Now().UTC().Before(dc.ExpiresAt) {
			return nil, store.ErrTokenExpired
		}
		if err := oauthIssuanceUserAllowedTx(ctx, tx, tok.WorkspaceID, tok.UserID); err != nil {
			return nil, err
		}
		if err := insertOAuthToken(ctx, tx, tok); err != nil {
			return nil, fmt.Errorf("insert oauth token: %v", err)
		}
		return &dc, nil
	})
}

func (s *SQLiteStore) CreateOAuthToken(ctx context.Context, tok models.OAuthToken) error {
	return insertOAuthToken(ctx, s.db, tok)
}

func (s *SQLiteStore) RotateOAuthRefreshToken(ctx context.Context, oldTokenID string, newTok models.OAuthToken, now time.Time) error {
	now = now.UTC()
	nowStr := formatTime(now)
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL AND refresh_expires_at IS NOT NULL AND refresh_expires_at > ?`,
			nowStr, oldTokenID, nowStr)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			var revoked, expiry sql.NullString
			err = tx.QueryRowContext(ctx, `SELECT revoked_at, refresh_expires_at FROM oauth_tokens WHERE id = ?`, oldTokenID).Scan(&revoked, &expiry)
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			if err != nil {
				return err
			}
			if revoked.Valid {
				return store.ErrTokenAlreadyRevoked
			}
			return store.ErrTokenExpired
		}
		var oldWS, oldUser sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT workspace_id, user_id FROM oauth_tokens WHERE id = ?`, oldTokenID).Scan(&oldWS, &oldUser); err != nil {
			return err
		}
		checkWS, checkUser := oldWS.String, oldUser.String
		if checkWS == "" {
			checkWS = newTok.WorkspaceID
			if checkUser == "" {
				checkUser = newTok.UserID
			}
		}
		if err := oauthIssuanceUserAllowedTx(ctx, tx, checkWS, checkUser); err != nil {
			return err
		}
		if err := insertOAuthToken(ctx, tx, newTok); err != nil {
			return fmt.Errorf("insert replacement OAuth token: %w", err)
		}
		return nil
	})
}

// ExchangeOAuthAuthCode claims the code and inserts its token in one transaction.
func (s *SQLiteStore) ExchangeOAuthAuthCode(ctx context.Context, codeHash string, usedAt time.Time, tok models.OAuthToken) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		if err := oauthIssuanceUserAllowedTx(ctx, tx, tok.WorkspaceID, tok.UserID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL`,
			formatTime(usedAt), codeHash)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return store.ErrConflict
		}
		if err := insertOAuthToken(ctx, tx, tok); err != nil {
			return err
		}
		return nil
	})
}

type tokenExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertOAuthToken(ctx context.Context, db tokenExecer, tok models.OAuthToken) error {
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
	_, err := db.ExecContext(ctx,
		`INSERT INTO oauth_tokens(id, token_hash, refresh_token_hash, client_id, user_id, workspace_id, scope, permissions_json, expires_at, refresh_expires_at, revoked_at, created_at, last_used_at, family_id, auth_code_hash, case_id, wakeup_id, wakeup_updated_at, wakeup_binding_hash, resource) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.TokenHash, refreshHash, tok.ClientID, userID, tok.WorkspaceID, tok.Scope, encodeStrings(tok.Permissions),
		formatTime(tok.ExpiresAt), timePtrParam(tok.RefreshExpiresAt), timePtrParam(tok.RevokedAt), formatTime(tok.CreatedAt), timePtrParam(tok.LastUsedAt),
		tok.FamilyID, tok.AuthCodeHash, tok.CaseID, tok.WakeupID, tok.WakeupUpdatedAt, bindingHash, tok.Resource)
	return mapConflict(err)
}

func (s *SQLiteStore) GetOAuthTokenByAccessHash(ctx context.Context, tokenHash string) (*models.OAuthToken, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+oauthTokenColumns+` FROM oauth_tokens WHERE token_hash = ? AND token_hash <> ''`, tokenHash)
	return tokenOrNotFound(row)
}

func (s *SQLiteStore) GetOAuthTokenByRefreshHash(ctx context.Context, refreshHash string) (*models.OAuthToken, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+oauthTokenColumns+` FROM oauth_tokens WHERE refresh_token_hash = ? AND refresh_token_hash IS NOT NULL AND refresh_token_hash <> ''`, refreshHash)
	return tokenOrNotFound(row)
}

func (s *SQLiteStore) TouchOAuthToken(ctx context.Context, tokenID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oauth_tokens SET last_used_at = ? WHERE id = ?`, formatTime(usedAt), tokenID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) RevokeOAuthToken(ctx context.Context, tokenID string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oauth_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, formatTime(revokedAt), tokenID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) RevokeOAuthTokenByHash(ctx context.Context, hash string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = ? WHERE (token_hash = ? OR refresh_token_hash = ?) AND revoked_at IS NULL`,
		formatTime(revokedAt), hash, hash)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) RevokeOAuthTokenFamily(ctx context.Context, familyID string, revokedAt time.Time) error {
	if strings.TrimSpace(familyID) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`,
		formatTime(revokedAt), familyID)
	return err
}

func (s *SQLiteStore) RevokeOAuthTokensByAuthCodeHash(ctx context.Context, authCodeHash string, revokedAt time.Time) error {
	if strings.TrimSpace(authCodeHash) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = ? WHERE auth_code_hash = ? AND revoked_at IS NULL`,
		formatTime(revokedAt), authCodeHash)
	return err
}

// Keep recently revoked tokens so refresh-token reuse detection still works.
const oauthRevokedRetention = 7 * 24 * time.Hour

func (s *SQLiteStore) PruneExpiredOAuthArtifacts(ctx context.Context, now time.Time) error {
	now = now.UTC()
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_auth_codes WHERE expires_at < ?`, formatTime(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_device_codes WHERE expires_at < ?`, formatTime(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM oauth_tokens WHERE revoked_at IS NOT NULL AND revoked_at < ?`,
			formatTime(now.Add(-oauthRevokedRetention))); err != nil {
			return err
		}
		expiredBefore := formatTime(now.Add(-oauthRevokedRetention))
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM oauth_tokens WHERE (refresh_expires_at IS NULL AND expires_at < ?) OR (refresh_expires_at IS NOT NULL AND refresh_expires_at < ?)`,
			expiredBefore, expiredBefore); err != nil {
			return err
		}
		if _, err := pruneStaleDynamicOAuthClientsTx(ctx, tx, now.Add(-oauthDynamicClientStaleRetention), now); err != nil {
			return err
		}
		return nil
	})
}

func tokenOrNotFound(row *sql.Row) (*models.OAuthToken, error) {
	tok, err := scanOAuthToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &tok, nil
}

func strictIntersect(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(b))
	for _, p := range b {
		allowed[p] = struct{}{}
	}
	seen := make(map[string]struct{}, len(a))
	out := make([]string, 0, len(a))
	for _, p := range a {
		if _, ok := allowed[p]; !ok {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func permContains(list []string, target string) bool {
	for _, candidate := range list {
		if candidate == target {
			return true
		}
	}
	return false
}

func permCovers(have, need []string) bool {
	for _, perm := range need {
		if !permContains(have, perm) {
			return false
		}
	}
	return true
}

func (s *SQLiteStore) RevokeCaseOAuthTokens(ctx context.Context, workspaceID, caseID string, revokedAt time.Time) error {
	if strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(caseID) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = ? WHERE workspace_id = ? AND case_id = ? AND revoked_at IS NULL`,
		formatTime(revokedAt.UTC()), workspaceID, caseID)
	return err
}

func revokeUserCredentialsConn(ctx context.Context, conn *sql.Conn, workspaceID, userID string, now time.Time) (models.CredentialRevocationSummary, error) {
	var summary models.CredentialRevocationSummary
	nowStr := formatTime(now.UTC())
	res, err := conn.ExecContext(ctx,
		`UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND workspace_id = ? AND revoked_at IS NULL`,
		nowStr, userID, workspaceID)
	if err != nil {
		return summary, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return summary, err
	} else {
		summary.SessionsRevoked = n
	}
	res, err = conn.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = ? WHERE user_id = ? AND (workspace_id = ? OR workspace_id = '') AND revoked_at IS NULL`,
		nowStr, userID, workspaceID)
	if err != nil {
		return summary, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return summary, err
	} else {
		summary.OAuthTokensRevoked = n
	}
	res, err = conn.ExecContext(ctx,
		`DELETE FROM oauth_auth_codes WHERE user_id = ? AND (workspace_id = ? OR workspace_id = '')`,
		userID, workspaceID)
	if err != nil {
		return summary, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return summary, err
	} else {
		summary.OAuthCodesRevoked += n
	}
	res, err = conn.ExecContext(ctx,
		`DELETE FROM oauth_device_codes WHERE user_id = ? AND (workspace_id = ? OR workspace_id = '')`,
		userID, workspaceID)
	if err != nil {
		return summary, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return summary, err
	} else {
		summary.OAuthCodesRevoked += n
	}
	res, err = conn.ExecContext(ctx,
		`DELETE FROM api_keys WHERE workspace_id = ? AND user_id = ?`,
		workspaceID, userID)
	if err != nil {
		return summary, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return summary, err
	} else {
		summary.APIKeysRevoked = n
	}
	return summary, nil
}

func scanOAuthClient(row rowScanner) (models.OAuthClient, error) {
	var c models.OAuthClient
	var redirects, grants, createdAt string
	var isDynamic int
	if err := row.Scan(&c.ClientID, &c.ClientName, &redirects, &grants, &c.TokenEndpointAuthMethod, &createdAt, &isDynamic); err != nil {
		return c, err
	}
	c.RedirectURIs = decodeStrings(redirects)
	c.GrantTypes = decodeStrings(grants)
	c.CreatedAt = parseTime(createdAt)
	c.Dynamic = isDynamic != 0
	return c, nil
}

func scanOAuthAuthCode(row rowScanner) (models.OAuthAuthCode, error) {
	var c models.OAuthAuthCode
	var perms, expiresAt, createdAt string
	var usedAt sql.NullString
	if err := row.Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.WorkspaceID, &c.RedirectURI, &c.Scope, &perms,
		&c.CodeChallenge, &c.CodeChallengeMethod, &expiresAt, &usedAt, &createdAt); err != nil {
		return c, err
	}
	c.Permissions = decodeStrings(perms)
	c.ExpiresAt = parseTime(expiresAt)
	c.UsedAt = parseNullTime(usedAt)
	c.CreatedAt = parseTime(createdAt)
	return c, nil
}

func scanOAuthDeviceCode(row rowScanner) (models.OAuthDeviceCode, error) {
	var d models.OAuthDeviceCode
	var perms, expiresAt, createdAt string
	if err := row.Scan(&d.DeviceCodeHash, &d.UserCode, &d.ClientID, &d.Scope, &d.WorkspaceID, &d.UserID, &perms,
		&d.Status, &d.IntervalSeconds, &expiresAt, &createdAt); err != nil {
		return d, err
	}
	d.Permissions = decodeStrings(perms)
	d.ExpiresAt = parseTime(expiresAt)
	d.CreatedAt = parseTime(createdAt)
	return d, nil
}

func scanOAuthToken(row rowScanner) (models.OAuthToken, error) {
	var t models.OAuthToken
	var refresh, userID sql.NullString
	var perms, expiresAt, createdAt string
	var refreshExpires, revokedAt, lastUsed sql.NullString
	var bindingHash []byte
	if err := row.Scan(&t.ID, &t.TokenHash, &refresh, &t.ClientID, &userID, &t.WorkspaceID, &t.Scope, &perms,
		&expiresAt, &refreshExpires, &revokedAt, &createdAt, &lastUsed, &t.FamilyID, &t.AuthCodeHash,
		&t.CaseID, &t.WakeupID, &t.WakeupUpdatedAt, &bindingHash, &t.Resource); err != nil {
		return t, err
	}
	if len(bindingHash) > 0 {
		t.WakeupBindingHash = bindingHash
	}
	if refresh.Valid {
		t.RefreshTokenHash = refresh.String
	}
	if userID.Valid {
		t.UserID = userID.String
	}
	t.Permissions = decodeStrings(perms)
	t.ExpiresAt = parseTime(expiresAt)
	t.RefreshExpiresAt = parseNullTime(refreshExpires)
	t.RevokedAt = parseNullTime(revokedAt)
	t.CreatedAt = parseTime(createdAt)
	t.LastUsedAt = parseNullTime(lastUsed)
	return t, nil
}
