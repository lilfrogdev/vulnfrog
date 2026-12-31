package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.HACoordinator = (*PostgresStore)(nil)

func haNow(now time.Time) time.Time {
	if now.IsZero() {
		now = time.Now()
	}
	return now.UTC().Truncate(time.Microsecond)
}

// Round up so sub-microsecond lifetimes never expire at the instant of issue.
func haExpiry(t time.Time) time.Time {
	return t.UTC().Add(time.Microsecond - 1).Truncate(time.Microsecond)
}

const rateLimitSQL = `INSERT INTO ha_rate_limits(bucket_key, count, reset_at)
	VALUES ($1, 1, $3)
	ON CONFLICT (bucket_key) DO UPDATE SET
		allowed = ha_rate_limits.reset_at <= $4 OR ha_rate_limits.count < $2,
		count = CASE WHEN ha_rate_limits.reset_at <= $4 THEN 1
			WHEN ha_rate_limits.count < $2 THEN ha_rate_limits.count + 1 ELSE ha_rate_limits.count END,
		reset_at = CASE WHEN ha_rate_limits.reset_at <= $4 THEN EXCLUDED.reset_at ELSE ha_rate_limits.reset_at END
	RETURNING count, reset_at, allowed`

func (s *PostgresStore) AllowRateLimit(ctx context.Context, bucketKey string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error) {
	if strings.TrimSpace(bucketKey) == "" || limit <= 0 || window <= 0 {
		return false, 0, time.Time{}, errors.New("invalid rate limit parameters")
	}
	now = haNow(now)
	var count int
	var allowed bool
	var reset time.Time
	if err := s.db.QueryRowContext(ctx, rateLimitSQL, bucketKey, limit, haExpiry(now.Add(window)), now).
		Scan(&count, &reset, &allowed); err != nil {
		return false, 0, time.Time{}, SanitizeError(err)
	}
	return allowed, max(0, limit-count), reset.UTC(), nil
}

func validStream(workspaceID, principalID, streamID string) bool {
	return strings.TrimSpace(workspaceID) != "" && strings.TrimSpace(principalID) != "" && strings.TrimSpace(streamID) != ""
}

func (s *PostgresStore) AcquireStreamLease(ctx context.Context, workspaceID, principalID, streamID string, maxStreams int, ttl time.Duration, now time.Time) (bool, error) {
	if !validStream(workspaceID, principalID, streamID) || maxStreams <= 0 || ttl <= 0 {
		return false, errors.New("invalid stream lease parameters")
	}
	now = haNow(now)
	expires := haExpiry(now.Add(ttl))
	return withTxResult(ctx, s, func(tx *sql.Tx) (bool, error) {
		if err := advisoryLockTx(ctx, tx, "ha_stream", workspaceID+"\x00"+principalID); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ha_stream_leases
			WHERE workspace_id = $1 AND principal_id = $2 AND expires_at <= $3`, workspaceID, principalID, now); err != nil {
			return false, SanitizeError(err)
		}
		n, err := rowsAffected(tx.ExecContext(ctx, `UPDATE ha_stream_leases SET expires_at = $4, updated_at = $5
			WHERE workspace_id = $1 AND principal_id = $2 AND stream_id = $3`, workspaceID, principalID, streamID, expires, now))
		if err != nil || n == 1 {
			return n == 1, err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ha_stream_leases
			WHERE workspace_id = $1 AND principal_id = $2 AND expires_at > $3`, workspaceID, principalID, now).Scan(&count); err != nil {
			return false, SanitizeError(err)
		}
		if count >= maxStreams {
			return false, nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ha_stream_leases(workspace_id, principal_id, stream_id, expires_at, updated_at)
			VALUES ($1, $2, $3, $4, $5)`, workspaceID, principalID, streamID, expires, now)
		return err == nil, SanitizeError(err)
	})
}

func (s *PostgresStore) RenewStreamLease(ctx context.Context, workspaceID, principalID, streamID string, ttl time.Duration, now time.Time) (bool, error) {
	if !validStream(workspaceID, principalID, streamID) || ttl <= 0 {
		return false, errors.New("invalid stream lease parameters")
	}
	now = haNow(now)
	n, err := rowsAffected(s.db.ExecContext(ctx, `UPDATE ha_stream_leases SET expires_at = $4, updated_at = $5
		WHERE workspace_id = $1 AND principal_id = $2 AND stream_id = $3 AND expires_at > $5`,
		workspaceID, principalID, streamID, haExpiry(now.Add(ttl)), now))
	return n == 1 && err == nil, err
}

func (s *PostgresStore) ReleaseStreamLease(ctx context.Context, workspaceID, principalID, streamID string) error {
	if !validStream(workspaceID, principalID, streamID) {
		return errors.New("invalid stream lease identity")
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM ha_stream_leases
		WHERE workspace_id = $1 AND principal_id = $2 AND stream_id = $3`, workspaceID, principalID, streamID)
	return SanitizeError(err)
}

const claimNonceSQL = `INSERT INTO ha_replay_nonces(scope, nonce_hash, expires_at) VALUES ($1, $2, $3)
	ON CONFLICT (scope, nonce_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at
	WHERE ha_replay_nonces.expires_at <= $4 RETURNING 1`

func (s *PostgresStore) ClaimReplayNonce(ctx context.Context, scope, nonceHash string, expiresAt, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if strings.TrimSpace(scope) == "" || strings.TrimSpace(nonceHash) == "" || !expiresAt.After(now) {
		return false, errors.New("invalid replay nonce parameters")
	}
	now = haNow(now)
	expiresAt = expiresAt.UTC().Truncate(time.Microsecond)
	if !expiresAt.After(now) {
		expiresAt = now.Add(time.Microsecond)
	}
	var claimed int
	err := s.db.QueryRowContext(ctx, claimNonceSQL, scope, nonceHash, expiresAt, now).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && claimed == 1, SanitizeError(err)
}

func (s *PostgresStore) PruneExpiredHAState(ctx context.Context, now time.Time) error {
	now = haNow(now)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		for _, query := range []string{
			`DELETE FROM ha_rate_limits WHERE reset_at <= $1`,
			`DELETE FROM ha_stream_leases WHERE expires_at <= $1`,
			`DELETE FROM ha_replay_nonces WHERE expires_at <= $1`,
		} {
			if _, err := tx.ExecContext(ctx, query, now); err != nil {
				return SanitizeError(err)
			}
		}
		return nil
	})
}
