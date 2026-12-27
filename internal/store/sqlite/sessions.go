package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *SQLiteStore) CreateAuthSession(ctx context.Context, session models.AuthSession) error {
	if session.ID == "" || session.UserID == "" || strings.TrimSpace(session.WorkspaceID) == "" {
		return fmt.Errorf("auth session id, user id, and workspace id are required")
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions(id, user_id, workspace_id, workspace_bound, created_at, expires_at, revoked_at) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		session.ID, session.UserID, session.WorkspaceID, boolInt(session.WorkspaceBound), formatTime(session.CreatedAt.UTC()), formatTime(session.ExpiresAt.UTC()), timePtrParam(session.RevokedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) CreateAuthSessionIfPasswordHash(ctx context.Context, session models.AuthSession, expectedPasswordHash string) error {
	if session.ID == "" || session.UserID == "" || strings.TrimSpace(session.WorkspaceID) == "" {
		return fmt.Errorf("auth session id, user id, and workspace id are required")
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions(id, user_id, workspace_id, workspace_bound, created_at, expires_at, revoked_at)
		 SELECT ?, ?, ?, ?, ?, ?, ?
		 FROM users
		 WHERE id = ? AND password_hash = ?`,
		session.ID, session.UserID, session.WorkspaceID, boolInt(session.WorkspaceBound), formatTime(session.CreatedAt.UTC()), formatTime(session.ExpiresAt.UTC()), timePtrParam(session.RevokedAt),
		session.UserID, expectedPasswordHash)
	if err != nil {
		return mapConflict(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrConflict
	}
	return nil
}

func (s *SQLiteStore) GetAuthSession(ctx context.Context, sessionID string) (*models.AuthSession, error) {
	var session models.AuthSession
	var createdAt, expiresAt string
	var revokedAt sql.NullString
	var workspaceBound int
	err := s.reader().QueryRowContext(ctx,
		`SELECT id, user_id, workspace_id, workspace_bound, created_at, expires_at, revoked_at FROM auth_sessions WHERE id = ?`, sessionID).
		Scan(&session.ID, &session.UserID, &session.WorkspaceID, &workspaceBound, &createdAt, &expiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	session.WorkspaceBound = workspaceBound != 0
	session.CreatedAt = parseTime(createdAt)
	session.ExpiresAt = parseTime(expiresAt)
	session.RevokedAt = parseNullTime(revokedAt)
	return &session, nil
}

func (s *SQLiteStore) RevokeAuthSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE auth_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		formatTime(revokedAt.UTC()), sessionID)
	return err
}

func (s *SQLiteStore) RevokeUserAuthSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		formatTime(revokedAt.UTC()), userID)
	return err
}

func (s *SQLiteStore) PruneAuthSessions(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	nowStr := formatTime(now.UTC())
	revokedBefore := formatTime(now.UTC().Add(-24 * time.Hour))
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE expires_at <= ?`, nowStr); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_sessions WHERE revoked_at IS NOT NULL AND revoked_at < ?`,
		revokedBefore); err != nil {
		return err
	}
	return tx.Commit()
}
