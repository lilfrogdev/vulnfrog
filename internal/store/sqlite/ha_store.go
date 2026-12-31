package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.HACoordinator = (*SQLiteStore)(nil)

func haNow(now time.Time) time.Time {
	if now.IsZero() {
		now = time.Now()
	}
	return now.UTC()
}

func (s *SQLiteStore) AllowRateLimit(ctx context.Context, bucketKey string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error) {
	if strings.TrimSpace(bucketKey) == "" || limit <= 0 || window <= 0 {
		return false, 0, time.Time{}, errors.New("invalid rate limit parameters")
	}
	now = haNow(now)
	var count int
	var reset string
	var allowed bool
	err := s.db.QueryRowContext(ctx, `INSERT INTO ha_rate_limits(bucket_key, count, reset_at)
		VALUES (?1, 1, ?3)
		ON CONFLICT (bucket_key) DO UPDATE SET
			allowed = reset_at <= ?4 OR count < ?2,
			count = CASE WHEN reset_at <= ?4 THEN 1 WHEN count < ?2 THEN count + 1 ELSE count END,
			reset_at = CASE WHEN reset_at <= ?4 THEN excluded.reset_at ELSE reset_at END
		RETURNING count, reset_at, allowed`, bucketKey, limit, formatTime(now.Add(window)), formatTime(now)).
		Scan(&count, &reset, &allowed)
	if err != nil {
		return false, 0, time.Time{}, err
	}
	resetAt, err := time.Parse(sqlTimeLayout, reset)
	if err != nil {
		return false, 0, time.Time{}, err
	}
	return allowed, max(0, limit-count), resetAt, nil
}

func validStream(workspaceID, principalID, streamID string) bool {
	return strings.TrimSpace(workspaceID) != "" && strings.TrimSpace(principalID) != "" && strings.TrimSpace(streamID) != ""
}

func (s *SQLiteStore) AcquireStreamLease(ctx context.Context, workspaceID, principalID, streamID string, maxStreams int, ttl time.Duration, now time.Time) (bool, error) {
	if !validStream(workspaceID, principalID, streamID) || maxStreams <= 0 || ttl <= 0 {
		return false, errors.New("invalid stream lease parameters")
	}
	now = haNow(now)
	stamp, expires := formatTime(now), formatTime(now.Add(ttl))
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (bool, error) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ha_stream_leases
			WHERE workspace_id = ? AND principal_id = ? AND expires_at <= ?`, workspaceID, principalID, stamp); err != nil {
			return false, err
		}
		res, err := tx.ExecContext(ctx, `UPDATE ha_stream_leases SET expires_at = ?, updated_at = ?
			WHERE workspace_id = ? AND principal_id = ? AND stream_id = ?`, expires, stamp, workspaceID, principalID, streamID)
		if err != nil {
			return false, err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return n == 1, err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ha_stream_leases
			WHERE workspace_id = ? AND principal_id = ? AND expires_at > ?`, workspaceID, principalID, stamp).Scan(&count); err != nil {
			return false, err
		}
		if count >= maxStreams {
			return false, nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ha_stream_leases(workspace_id, principal_id, stream_id, expires_at, updated_at)
			VALUES (?, ?, ?, ?, ?)`, workspaceID, principalID, streamID, expires, stamp)
		return err == nil, err
	})
}

func (s *SQLiteStore) RenewStreamLease(ctx context.Context, workspaceID, principalID, streamID string, ttl time.Duration, now time.Time) (bool, error) {
	if !validStream(workspaceID, principalID, streamID) || ttl <= 0 {
		return false, errors.New("invalid stream lease parameters")
	}
	now = haNow(now)
	res, err := s.db.ExecContext(ctx, `UPDATE ha_stream_leases SET expires_at = ?4, updated_at = ?5
		WHERE workspace_id = ?1 AND principal_id = ?2 AND stream_id = ?3 AND expires_at > ?5`,
		workspaceID, principalID, streamID, formatTime(now.Add(ttl)), formatTime(now))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1 && err == nil, err
}

func (s *SQLiteStore) ReleaseStreamLease(ctx context.Context, workspaceID, principalID, streamID string) error {
	if !validStream(workspaceID, principalID, streamID) {
		return errors.New("invalid stream lease identity")
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM ha_stream_leases
		WHERE workspace_id = ? AND principal_id = ? AND stream_id = ?`, workspaceID, principalID, streamID)
	return err
}

func (s *SQLiteStore) ClaimReplayNonce(ctx context.Context, scope, nonceHash string, expiresAt, now time.Time) (bool, error) {
	now = haNow(now)
	if strings.TrimSpace(scope) == "" || strings.TrimSpace(nonceHash) == "" || !expiresAt.After(now) {
		return false, errors.New("invalid replay nonce parameters")
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO ha_replay_nonces(scope, nonce_hash, expires_at) VALUES (?, ?, ?)
		ON CONFLICT (scope, nonce_hash) DO UPDATE SET expires_at = excluded.expires_at
		WHERE ha_replay_nonces.expires_at <= ?`, scope, nonceHash, formatTime(expiresAt), formatTime(now))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1 && err == nil, err
}

func (s *SQLiteStore) PruneExpiredHAState(ctx context.Context, now time.Time) error {
	stamp := formatTime(haNow(now))
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		for _, query := range []string{
			`DELETE FROM ha_rate_limits WHERE reset_at <= ?`,
			`DELETE FROM ha_stream_leases WHERE expires_at <= ?`,
			`DELETE FROM ha_replay_nonces WHERE expires_at <= ?`,
		} {
			if _, err := tx.ExecContext(ctx, query, stamp); err != nil {
				return err
			}
		}
		return nil
	})
}
