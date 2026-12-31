package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const analysisJobColumns = `id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts,
	lease_until, lease_token, last_error, base_url, created_at, updated_at`

func newFencingToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func scanAnalysisJob(row rowScanner) (*models.AnalysisJob, error) {
	var job models.AnalysisJob
	err := row.Scan(&job.ID, &job.WorkspaceID, &job.HostID, &job.SnapshotID, &job.HostRevision, &job.Status,
		&job.Attempts, &job.MaxAttempts, &job.LeaseUntil, &job.LeaseToken, &job.LastError, &job.BaseURL, &job.CreatedAt, &job.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	job.CreatedAt, job.UpdatedAt = job.CreatedAt.UTC(), job.UpdatedAt.UTC()
	if job.Status != models.AnalysisJobStatusRunning {
		job.LeaseToken = ""
	}
	if job.LeaseUntil != nil {
		*job.LeaseUntil = job.LeaseUntil.UTC()
	}
	return &job, nil
}

const leaseAnalysisJobSQL = `UPDATE analysis_jobs SET
	status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'running' END,
	attempts = CASE WHEN attempts >= max_attempts THEN attempts ELSE attempts + 1 END,
	lease_until = CASE WHEN attempts >= max_attempts THEN NULL ELSE $2::timestamptz END,
	lease_token = CASE WHEN attempts >= max_attempts THEN '' ELSE $3 END,
	last_error = CASE WHEN attempts >= max_attempts THEN 'lease expired after max attempts' ELSE last_error END,
	updated_at = $1
	WHERE id = (SELECT id FROM analysis_jobs
		WHERE status IN ('pending','running') AND (lease_until IS NULL OR lease_until <= $1)
		ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
	RETURNING ` + analysisJobColumns

func (s *PostgresStore) LeaseAnalysisJob(ctx context.Context, now time.Time, leaseDuration time.Duration) (*models.AnalysisJob, error) {
	if leaseDuration <= 0 {
		return nil, errors.New("analysis lease must be positive")
	}
	job, err := withTxResult(ctx, s, func(tx *sql.Tx) (*models.AnalysisJob, error) {
		token, err := newFencingToken()
		if err != nil {
			return nil, err
		}
		for {
			j, err := scanAnalysisJob(tx.QueryRowContext(ctx, leaseAnalysisJobSQL, now, haExpiry(now.Add(leaseDuration)), token))
			if errors.Is(err, store.ErrNotFound) {
				return nil, nil
			}
			if err != nil || j.Status == models.AnalysisJobStatusRunning {
				return j, err
			}
		}
	})
	if err == nil && job == nil {
		return nil, store.ErrNotFound
	}
	return job, err
}

const analysisLeaseWhere = ` WHERE id = $1 AND snapshot_id = $2 AND status = 'running' AND lease_token <> '' AND lease_token = $3`

func (s *PostgresStore) CompleteAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, leaseToken string, now time.Time) error {
	if leaseToken == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE analysis_jobs SET status = 'completed', lease_until = NULL,
		lease_token = '', last_error = '', updated_at = $4`+analysisLeaseWhere,
		jobID, expectedSnapshotID, leaseToken, now)
	return SanitizeError(err)
}

func (s *PostgresStore) FailAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, leaseToken, errMsg string, retryAfter time.Duration, now time.Time) error {
	if leaseToken == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE analysis_jobs SET
		status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
		lease_until = CASE WHEN attempts >= max_attempts THEN NULL ELSE $5::timestamptz END,
		lease_token = '', last_error = $4, updated_at = $6`+analysisLeaseWhere,
		jobID, expectedSnapshotID, leaseToken, safeDiagnostic(errMsg), now.Add(retryAfter), now)
	return SanitizeError(err)
}

func (s *PostgresStore) ReleaseAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, leaseToken string, now time.Time) error {
	if leaseToken == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE analysis_jobs SET status = 'pending', attempts = GREATEST(0, attempts - 1),
		lease_until = NULL, lease_token = '', updated_at = $4`+analysisLeaseWhere,
		jobID, expectedSnapshotID, leaseToken, now)
	return SanitizeError(err)
}

func (s *PostgresStore) RecoverRunningAnalysisJobs(ctx context.Context, now time.Time) (int64, error) {
	// A starting replica cannot recover a live lease held by a peer.
	var recovered int64
	err := s.db.QueryRowContext(ctx, `WITH recovered AS (
		UPDATE analysis_jobs SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
			last_error = CASE WHEN attempts >= max_attempts AND last_error = '' THEN 'lease expired after max attempts' ELSE last_error END,
			lease_until = NULL, lease_token = '', updated_at = $1
		WHERE status = 'running' AND (lease_until IS NULL OR lease_until <= $1) RETURNING status
	) SELECT COUNT(*) FROM recovered WHERE status = 'pending'`, now).Scan(&recovered)
	return recovered, SanitizeError(err)
}

func (s *PostgresStore) CountPendingAnalysisJobs(ctx context.Context, workspaceID string, hostIDs []string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM analysis_jobs
		WHERE workspace_id = $1 AND status IN ('pending','running') AND ($2::text[] IS NULL OR host_id = ANY($2))`,
		workspaceID, hostIDs).Scan(&count)
	return count, SanitizeError(err)
}

func (s *PostgresStore) AnalysisJobStats(ctx context.Context, workspaceID string, hostIDs []string, now time.Time) (models.AnalysisJobStats, error) {
	var stats models.AnalysisJobStats
	if now.IsZero() {
		now = time.Now()
	}
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE status = 'pending'), COUNT(*) FILTER (WHERE status = 'running'),
		COUNT(*) FILTER (WHERE status = 'failed'), MIN(updated_at) FILTER (WHERE status = 'pending')
		FROM analysis_jobs WHERE status IN ('pending','running','failed')
		AND ($1 = '' OR workspace_id = $1) AND ($2::text[] IS NULL OR host_id = ANY($2))`,
		workspaceID, hostIDs).Scan(&stats.Pending, &stats.Running, &stats.Failed, &stats.OldestPendingAt)
	if err != nil {
		return models.AnalysisJobStats{}, SanitizeError(err)
	}
	if stats.OldestPendingAt != nil {
		*stats.OldestPendingAt = stats.OldestPendingAt.UTC()
		stats.OldestPendingSeconds = max(0, int64(now.Sub(*stats.OldestPendingAt)/time.Second))
	}
	return stats, nil
}

func (s *PostgresStore) GetHostAnalysisJob(ctx context.Context, workspaceID, hostID string) (*models.AnalysisJob, error) {
	return scanAnalysisJob(s.db.QueryRowContext(ctx, `SELECT `+analysisJobColumns+`
		FROM analysis_jobs WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID))
}
