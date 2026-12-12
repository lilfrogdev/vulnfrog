package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const analysisJobColumns = `id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, lease_until, last_error, base_url, created_at, updated_at`

func scanAnalysisJob(row rowScanner) (models.AnalysisJob, error) {
	var job models.AnalysisJob
	var leaseUntil sql.NullString
	var createdAt, updatedAt string
	err := row.Scan(&job.ID, &job.WorkspaceID, &job.HostID, &job.SnapshotID, &job.HostRevision, &job.Status,
		&job.Attempts, &job.MaxAttempts, &leaseUntil, &job.LastError, &job.BaseURL, &createdAt, &updatedAt)
	if err != nil {
		return job, err
	}
	job.LeaseUntil = parseNullTime(leaseUntil)
	job.CreatedAt = parseTime(createdAt)
	job.UpdatedAt = parseTime(updatedAt)
	return job, nil
}

func (s *SQLiteStore) RecordHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, agentVersion string, uptimeSeconds *int64, agentUptimeSeconds ...*int64) (*models.Host, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	set := []string{
		`last_heartbeat_at = ?`,
		`status = CASE WHEN latest_snapshot_id = '' THEN ? ELSE ? END`,
	}
	args := []any{formatTime(at), string(models.HostStatusAwaitingFirstSnapshot), string(models.HostStatusOnline)}
	if agentVersion != "" {
		set = append(set, `agent_version = ?`)
		args = append(args, agentVersion)
	}
	if len(agentUptimeSeconds) > 0 && agentUptimeSeconds[0] != nil {
		set = append(set, `agent_uptime_seconds = ?`)
		args = append(args, *agentUptimeSeconds[0])
	}
	if uptimeSeconds != nil {
		set = append(set, `uptime_seconds = ?`)
		args = append(args, *uptimeSeconds)
	}
	args = append(args, workspaceID, hostID)

	res, err := tx.ExecContext(ctx, `UPDATE hosts SET `+strings.Join(set, ", ")+` WHERE workspace_id = ? AND id = ?`, args...)
	if err != nil {
		return nil, err
	}
	if err := notFoundIfEmpty(res, nil); err != nil {
		return nil, err
	}

	row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID)
	host, err := scanHost(row)
	if err != nil {
		return nil, err
	}
	tags, err := loadHostTags(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	if tags == nil {
		tags = map[string]string{}
	}
	host.Tags = tags

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &host, nil
}

func (s *SQLiteStore) RecalculateHostPosture(ctx context.Context, workspaceID, hostID string, score int, counts models.SeverityCounts) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET posture_score = ?, finding_counts_json = ? WHERE workspace_id = ? AND id = ?`,
		score, encodeJSON(counts), workspaceID, hostID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) AcceptSnapshotAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	var currentRev int64
	var currentHostname string
	err = tx.QueryRowContext(ctx,
		`SELECT revision, hostname FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, host.ID).
		Scan(&currentRev, &currentHostname)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, store.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}

	if enqueueJob && maxPending > 0 {
		var existingStatus string
		err := tx.QueryRowContext(ctx,
			`SELECT status FROM analysis_jobs WHERE workspace_id = ? AND host_id = ?`, workspaceID, host.ID).
			Scan(&existingStatus)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, err
		}
		if existingStatus != models.AnalysisJobStatusPending {
			var pending int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM analysis_jobs WHERE status = ?`, models.AnalysisJobStatusPending).
				Scan(&pending); err != nil {
				return nil, nil, err
			}
			if pending >= maxPending {
				return nil, nil, store.ErrQueueFull
			}
		}
	}

	if snap.ID == "" {
		snap.ID = id.New("snp")
	}
	now := snap.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	snap.CreatedAt = now
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = now
	}
	snap.WorkspaceID = workspaceID
	snap.HostID = host.ID
	normalizeFacts(&snap.Facts)

	hostname := firstNonEmpty(host.Hostname, snap.Facts.Host.Hostname, currentHostname)
	agentVersion := firstNonEmpty(host.AgentVersion, snap.Facts.Host.AgentVersion)
	uptime := host.UptimeSeconds
	if uptime == 0 {
		uptime = snap.Facts.Host.UptimeSeconds
	}
	ips := host.IPs
	if len(ips) == 0 {
		ips = snap.Facts.Host.IPs
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, ?)`,
		snap.ID, workspaceID, host.ID, formatTime(snap.CollectedAt), formatTime(snap.CreatedAt), encodeJSON(snap.Facts)); err != nil {
		return nil, nil, mapConflict(err)
	}
	if err := replaceHostInventoryTx(ctx, tx, workspaceID, host.ID, hostname, snap.Facts, snap.CollectedAt); err != nil {
		return nil, nil, err
	}

	newRev := currentRev + 1
	res, err := tx.ExecContext(ctx,
		`UPDATE hosts SET hostname = ?, os = ?, distro = ?, distro_version = ?, kernel = ?, arch = ?, uptime_seconds = ?, ips_json = ?, agent_version = ?, status = ?, latest_snapshot_id = ?, last_snapshot_at = ?, last_heartbeat_at = ?, revision = ? WHERE workspace_id = ? AND id = ?`,
		hostname, firstNonEmpty(host.OS, snap.Facts.Host.OS), firstNonEmpty(host.Distro, snap.Facts.Host.Distro),
		firstNonEmpty(host.DistroVersion, snap.Facts.Host.DistroVersion), firstNonEmpty(host.Kernel, snap.Facts.Host.Kernel),
		firstNonEmpty(host.Arch, snap.Facts.Host.Arch), uptime, encodeStrings(ips), agentVersion,
		string(models.HostStatusOnline), snap.ID, formatTime(now), formatTime(now), newRev, workspaceID, host.ID)
	if err != nil {
		return nil, nil, err
	}
	if rows, err := res.RowsAffected(); err != nil {
		return nil, nil, err
	} else if rows == 0 {
		return nil, nil, store.ErrNotFound
	}

	if len(drift) > 0 {
		if err := createDriftEventsTx(ctx, tx, drift); err != nil {
			return nil, nil, err
		}
	}
	if len(fimFindings) > 0 {
		if _, err := syncHostFindingsTx(ctx, tx, workspaceID, host.ID, fimFindings, now, false); err != nil {
			return nil, nil, err
		}
	}

	var job *models.AnalysisJob
	if enqueueJob {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, lease_until, last_error, base_url, created_at, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, 0, ?, NULL, '', ?, ?, ?)
			 ON CONFLICT(workspace_id, host_id) DO UPDATE SET
				snapshot_id = excluded.snapshot_id,
				host_revision = excluded.host_revision,
				status = excluded.status,
				attempts = excluded.attempts,
				max_attempts = excluded.max_attempts,
				lease_until = NULL,
				last_error = '',
				base_url = excluded.base_url,
				updated_at = excluded.updated_at`,
			id.New("job"), workspaceID, host.ID, snap.ID, newRev, models.AnalysisJobStatusPending, 3, baseURL,
			formatTime(now), formatTime(now)); err != nil {
			return nil, nil, err
		}
		row := tx.QueryRowContext(ctx,
			`SELECT `+analysisJobColumns+` FROM analysis_jobs WHERE workspace_id = ? AND host_id = ?`, workspaceID, host.ID)
		created, err := scanAnalysisJob(row)
		if err != nil {
			return nil, nil, err
		}
		job = &created
	}

	row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, host.ID)
	updated, err := scanHost(row)
	if err != nil {
		return nil, nil, err
	}
	tags, err := loadHostTags(ctx, tx, workspaceID, host.ID)
	if err != nil {
		return nil, nil, err
	}
	if tags == nil {
		tags = map[string]string{}
	}
	updated.Tags = tags

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return &updated, job, nil
}

func (s *SQLiteStore) CommitHostAnalysisIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, drift []models.DriftEvent, now time.Time) ([]models.Finding, *models.Host, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID)
	current, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, store.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if current.Revision != expectedRevision {
		return nil, nil, store.ErrStaleRevision
	}

	persisted, err := syncHostFindingsTx(ctx, tx, workspaceID, hostID, findings, now, true)
	if err != nil {
		return nil, nil, err
	}
	if len(drift) > 0 {
		if err := createDriftEventsTx(ctx, tx, drift); err != nil {
			return nil, nil, err
		}
	}

	all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, nil, err
	}
	counts := analyzer.CountOpenFindings(all)
	score := analyzer.ComputePostureScore(all)

	if _, err := tx.ExecContext(ctx,
		`UPDATE hosts SET posture_score = ?, finding_counts_json = ?, status = CASE WHEN status = ? AND latest_snapshot_id <> '' THEN ? ELSE status END WHERE workspace_id = ? AND id = ? AND revision = ?`,
		score, encodeJSON(counts), string(models.HostStatusAwaitingFirstSnapshot), string(models.HostStatusOnline),
		workspaceID, hostID, expectedRevision); err != nil {
		return nil, nil, err
	}

	current.PostureScore = score
	current.FindingCounts = counts
	if current.Status == models.HostStatusAwaitingFirstSnapshot && current.LatestSnapshotID != "" {
		current.Status = models.HostStatusOnline
	}
	tags, err := loadHostTags(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, nil, err
	}
	if tags == nil {
		tags = map[string]string{}
	}
	current.Tags = tags

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return persisted, &current, nil
}

func loadHostFindingsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) ([]models.Finding, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT category, severity, status, evidence_json FROM findings WHERE workspace_id = ? AND host_id = ?`,
		workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	findings := []models.Finding{}
	for rows.Next() {
		var category, severity, status, evidence string
		if err := rows.Scan(&category, &severity, &status, &evidence); err != nil {
			return nil, err
		}
		findings = append(findings, models.Finding{
			Category: models.FindingCategory(category),
			Severity: models.Severity(severity),
			Status:   models.FindingStatus(status),
			Evidence: decodeAnyMap(evidence),
		})
	}
	return findings, rows.Err()
}

func (s *SQLiteStore) LeaseAnalysisJob(ctx context.Context, now time.Time, leaseDuration time.Duration) (*models.AnalysisJob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	nowStr := formatTime(now)
	for {
		row := tx.QueryRowContext(ctx,
			`SELECT `+analysisJobColumns+` FROM analysis_jobs
			 WHERE (status = ? AND (lease_until IS NULL OR lease_until <= ?))
			    OR (status = ? AND (lease_until IS NULL OR lease_until <= ?))
			 ORDER BY created_at ASC, id ASC LIMIT 1`,
			models.AnalysisJobStatusPending, nowStr, models.AnalysisJobStatusRunning, nowStr)
		job, err := scanAnalysisJob(row)
		if errors.Is(err, sql.ErrNoRows) {
			if err := tx.Commit(); err != nil {
				return nil, err
			}
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, err
		}

		if job.Attempts >= job.MaxAttempts {
			if _, err := tx.ExecContext(ctx,
				`UPDATE analysis_jobs SET status = ?, lease_until = NULL, last_error = ?, updated_at = ? WHERE id = ?`,
				models.AnalysisJobStatusFailed, "lease expired after max attempts", nowStr, job.ID); err != nil {
				return nil, err
			}
			continue
		}

		leaseUntil := now.Add(leaseDuration)
		if _, err := tx.ExecContext(ctx,
			`UPDATE analysis_jobs SET status = ?, attempts = attempts + 1, lease_until = ?, updated_at = ? WHERE id = ?`,
			models.AnalysisJobStatusRunning, formatTime(leaseUntil), nowStr, job.ID); err != nil {
			return nil, err
		}
		job.Status = models.AnalysisJobStatusRunning
		job.Attempts++
		job.LeaseUntil = &leaseUntil
		job.UpdatedAt = now.UTC()

		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &job, nil
	}
}

func (s *SQLiteStore) CompleteAnalysisJob(ctx context.Context, jobID, expectedSnapshotID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE analysis_jobs SET status = ?, lease_until = NULL, last_error = '', updated_at = ? WHERE id = ? AND snapshot_id = ?`,
		models.AnalysisJobStatusCompleted, formatTime(now), jobID, expectedSnapshotID)
	return err
}

func (s *SQLiteStore) FailAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, errMsg string, retryAfter time.Duration, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var attempts, maxAttempts int
	err = tx.QueryRowContext(ctx,
		`SELECT attempts, max_attempts FROM analysis_jobs WHERE id = ? AND snapshot_id = ?`, jobID, expectedSnapshotID).
		Scan(&attempts, &maxAttempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	if attempts >= maxAttempts {
		if _, err := tx.ExecContext(ctx,
			`UPDATE analysis_jobs SET status = ?, lease_until = NULL, last_error = ?, updated_at = ? WHERE id = ?`,
			models.AnalysisJobStatusFailed, errMsg, formatTime(now), jobID); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx,
			`UPDATE analysis_jobs SET status = ?, lease_until = ?, last_error = ?, updated_at = ? WHERE id = ?`,
			models.AnalysisJobStatusPending, formatTime(now.Add(retryAfter)), errMsg, formatTime(now), jobID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) ReleaseAnalysisJob(ctx context.Context, jobID, expectedSnapshotID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE analysis_jobs SET status = ?, attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, lease_until = NULL, updated_at = ? WHERE id = ? AND snapshot_id = ? AND status = ?`,
		models.AnalysisJobStatusPending, formatTime(now), jobID, expectedSnapshotID, models.AnalysisJobStatusRunning)
	return err
}

func (s *SQLiteStore) RecoverRunningAnalysisJobs(ctx context.Context, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	nowStr := formatTime(now)
	if _, err := tx.ExecContext(ctx,
		`UPDATE analysis_jobs SET status = ?, lease_until = NULL, last_error = CASE WHEN last_error = '' THEN ? ELSE last_error END, updated_at = ? WHERE status = ? AND attempts >= max_attempts`,
		models.AnalysisJobStatusFailed, "lease expired after max attempts", nowStr, models.AnalysisJobStatusRunning); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE analysis_jobs SET status = ?, lease_until = NULL, updated_at = ? WHERE status = ? AND attempts < max_attempts`,
		models.AnalysisJobStatusPending, nowStr, models.AnalysisJobStatusRunning)
	if err != nil {
		return 0, err
	}
	recovered, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return recovered, nil
}

func (s *SQLiteStore) AnalysisJobStats(ctx context.Context, workspaceID string, hostIDs []string, now time.Time) (models.AnalysisJobStats, error) {
	var stats models.AnalysisJobStats
	if now.IsZero() {
		now = time.Now().UTC()
	}
	query := `SELECT COUNT(*) FILTER (WHERE status='pending'), COUNT(*) FILTER (WHERE status='running'),
 COUNT(*) FILTER (WHERE status='failed'), MIN(updated_at) FILTER (WHERE status='pending')
 FROM analysis_jobs WHERE status IN ('pending','running','failed')`
	if workspaceID != "" {
		query += " AND workspace_id = ?"
	}
	err := forHostBatches(hostIDs, "host_id", func(filter string, args []any) error {
		if workspaceID != "" {
			args = append([]any{workspaceID}, args...)
		}
		var pending, running, failed int
		var oldest sql.NullString
		if err := s.db.QueryRowContext(ctx, query+filter, args...).Scan(&pending, &running, &failed, &oldest); err != nil {
			return err
		}
		stats.Pending += pending
		stats.Running += running
		stats.Failed += failed
		if t := parseNullTime(oldest); t != nil && (stats.OldestPendingAt == nil || t.Before(*stats.OldestPendingAt)) {
			stats.OldestPendingAt = t
		}
		return nil
	})
	if err != nil {
		return models.AnalysisJobStats{}, err
	}
	if stats.OldestPendingAt != nil {
		stats.OldestPendingSeconds = max(0, int64(now.Sub(*stats.OldestPendingAt)/time.Second))
	}
	return stats, nil
}

func (s *SQLiteStore) CountPendingAnalysisJobs(ctx context.Context, workspaceID string, hostIDs []string) (int, error) {
	if hostIDs != nil && len(hostIDs) == 0 {
		return 0, nil
	}
	query := `SELECT COUNT(*) FROM analysis_jobs WHERE workspace_id = ? AND status IN (?, ?)`
	args := []any{workspaceID, models.AnalysisJobStatusPending, models.AnalysisJobStatusRunning}
	if hostIDs != nil {
		placeholders := make([]string, len(hostIDs))
		for i, hostID := range hostIDs {
			placeholders[i] = "?"
			args = append(args, hostID)
		}
		query += ` AND host_id IN (` + strings.Join(placeholders, ",") + `)`
	}
	var count int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *SQLiteStore) GetHostAnalysisJob(ctx context.Context, workspaceID, hostID string) (*models.AnalysisJob, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+analysisJobColumns+` FROM analysis_jobs WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID)
	job, err := scanAnalysisJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
