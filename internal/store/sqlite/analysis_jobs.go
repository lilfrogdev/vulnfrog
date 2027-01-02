package sqlite

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

const analysisJobColumns = `id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, lease_until, lease_token, last_error, base_url, created_at, updated_at`

func newFencingToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func scanAnalysisJob(row rowScanner) (models.AnalysisJob, error) {
	var job models.AnalysisJob
	var leaseUntil sql.NullString
	var createdAt, updatedAt string
	err := row.Scan(&job.ID, &job.WorkspaceID, &job.HostID, &job.SnapshotID, &job.HostRevision, &job.Status,
		&job.Attempts, &job.MaxAttempts, &leaseUntil, &job.LeaseToken, &job.LastError, &job.BaseURL, &createdAt, &updatedAt)
	if err != nil {
		return job, err
	}
	if job.Status != models.AnalysisJobStatusRunning {
		job.LeaseToken = ""
	}
	job.LeaseUntil = parseNullTime(leaseUntil)
	job.CreatedAt = parseTime(createdAt)
	job.UpdatedAt = parseTime(updatedAt)
	return job, nil
}

func (s *SQLiteStore) RecordHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, agentVersion string, uptimeSeconds *int64, agentUptimeSeconds ...*int64) (*models.Host, error) {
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

	row := s.db.QueryRowContext(ctx, `UPDATE hosts SET `+strings.Join(set, ", ")+` WHERE workspace_id = ? AND id = ? RETURNING `+hostColumns, args...)
	host, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := attachSingleHostTagSources(ctx, s.reader(), &host); err != nil {
		return nil, err
	}
	return &host, nil
}

func (s *SQLiteStore) RecordHostHeartbeatWithTokenConfirm(ctx context.Context, workspaceID, hostID string, at time.Time, agentVersion string, uptimeSeconds *int64, agentUptimeSeconds *int64, confirm store.AgentTokenConfirmation) (*models.Host, *store.AgentTokenConfirmResult, error) {
	var updated *models.Host
	var confirmRes *store.AgentTokenConfirmResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		cred, err := loadHostCredentialStateConn(ctx, conn, workspaceID, hostID)
		if err != nil {
			return err
		}
		plan, err := prepareCredentialConfirmation(cred, confirm, at)
		if err != nil {
			return err
		}

		set := []string{
			`last_heartbeat_at = ?`,
			`status = CASE WHEN latest_snapshot_id = '' THEN ? ELSE ? END`,
		}
		args := []any{formatTime(at), string(models.HostStatusAwaitingFirstSnapshot), string(models.HostStatusOnline)}
		if agentVersion != "" {
			set = append(set, `agent_version = ?`)
			args = append(args, agentVersion)
		}
		if agentUptimeSeconds != nil {
			set = append(set, `agent_uptime_seconds = ?`)
			args = append(args, *agentUptimeSeconds)
		}
		if uptimeSeconds != nil {
			set = append(set, `uptime_seconds = ?`)
			args = append(args, *uptimeSeconds)
		}
		if plan.clearPrevious {
			set = append(set, `previous_agent_token_hash = NULL`, `previous_agent_token_expires_at = NULL`)
		}
		where := `WHERE workspace_id = ? AND id = ?` + plan.fenceWhereClause()
		args = append(args, workspaceID, hostID, plan.fenceHash, plan.generation)
		row := conn.QueryRowContext(ctx, `UPDATE hosts SET `+strings.Join(set, ", ")+` `+where+` RETURNING `+hostColumns, args...)
		host, err := scanHost(row)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrHostTokenUnauthorized
		}
		if err != nil {
			return mapConflict(err)
		}
		if err := attachSingleHostTagSources(ctx, conn, &host); err != nil {
			return err
		}

		confirmRes, err = persistCredentialConfirmationAuditConn(ctx, conn, workspaceID, hostID, plan, confirm)
		if err != nil {
			return err
		}
		updated = &host
		return nil
	})
	if err != nil {
		return nil, nil, wrapBusyError(err)
	}
	return updated, confirmRes, nil
}

func loadSnapshotForPostureTx(ctx context.Context, tx sqlExecutor, workspaceID, snapshotID string) (*models.Snapshot, error) {
	if snapshotID == "" {
		return nil, nil
	}
	var mode, reportsJSON string
	err := tx.QueryRowContext(ctx,
		`SELECT collection_mode, node_reports_json FROM host_snapshot_projections WHERE workspace_id = ? AND snapshot_id = ? AND projection_version = ?`,
		workspaceID, snapshotID, store.CurrentSnapshotProjectionVersion).Scan(&mode, &reportsJSON)
	if err == nil {
		switch mode {
		case "", models.CollectionModeStandard:
			if reportsJSON == "" {
				return nil, nil
			}
		case models.CollectionModeNodePosture:
			trimmed := strings.TrimSpace(reportsJSON)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				var reports map[string]models.CollectorReport
				if json.Unmarshal([]byte(trimmed), &reports) == nil {
					return &models.Snapshot{
						ID:          snapshotID,
						WorkspaceID: workspaceID,
						Facts: models.SnapshotFacts{
							CollectionMode:   mode,
							CollectorReports: reports,
						},
					}, nil
				}
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var factsEncoding int
	var factsJSON string
	var factsBlob, factsSHA []byte
	var factsRawLen int64
	var pkgDigest, cpkgDigest string
	err = tx.QueryRowContext(ctx,
		`SELECT facts_encoding, facts_json, facts_blob, facts_raw_len, facts_sha256, pkg_block_digest, container_pkg_block_digest
		 FROM snapshots WHERE workspace_id = ? AND id = ?`,
		workspaceID, snapshotID).Scan(&factsEncoding, &factsJSON, &factsBlob, &factsRawLen, &factsSHA, &pkgDigest, &cpkgDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if factsEncoding != snapshotEncodingLegacy {
		facts, err := decodeDynamicFactsV1(factsEncoding, factsBlob, factsRawLen, factsSHA, pkgDigest, cpkgDigest)
		if err != nil {
			return nil, err
		}
		if facts.CollectionMode != models.CollectionModeNodePosture {
			return nil, nil
		}
		return &models.Snapshot{
			ID:          snapshotID,
			WorkspaceID: workspaceID,
			Facts: models.SnapshotFacts{
				CollectionMode:   facts.CollectionMode,
				CollectorReports: facts.CollectorReports,
			},
		}, nil
	}
	if err := validateLegacySnapshotRow(storedSnapshotFields{
		factsJSON:               factsJSON,
		factsEncoding:           factsEncoding,
		factsBlob:               factsBlob,
		factsRawLen:             factsRawLen,
		factsSHA256:             factsSHA,
		pkgBlockDigest:          pkgDigest,
		containerPkgBlockDigest: cpkgDigest,
	}); err != nil {
		return nil, err
	}
	err = tx.QueryRowContext(ctx,
		`SELECT COALESCE(json_extract(facts_json, '$.collection_mode'), ''),
		        CASE WHEN json_extract(facts_json, '$.collection_mode') = ?
		             THEN COALESCE(json_extract(facts_json, '$.collector_reports'), '')
		             ELSE '' END
		 FROM snapshots WHERE workspace_id = ? AND id = ?`,
		models.CollectionModeNodePosture, workspaceID, snapshotID).Scan(&mode, &reportsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if mode != models.CollectionModeNodePosture {
		return nil, nil
	}
	var reports map[string]models.CollectorReport
	if reportsJSON != "" {
		_ = json.Unmarshal([]byte(reportsJSON), &reports)
	}
	return &models.Snapshot{
		ID:          snapshotID,
		WorkspaceID: workspaceID,
		Facts: models.SnapshotFacts{
			CollectionMode:   mode,
			CollectorReports: reports,
		},
	}, nil
}

func (s *SQLiteStore) RecalculateHostPosture(ctx context.Context, workspaceID, hostID string, score int, counts models.SeverityCounts) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET posture_score = ?, finding_counts_json = ? WHERE workspace_id = ? AND id = ?`,
		score, encodeJSON(counts), workspaceID, hostID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) AcceptSnapshotAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error) {
	return s.AcceptSnapshotWithEvidenceAtomic(ctx, workspaceID, host, snap, drift, fimFindings, nil, enqueueJob, baseURL, maxPending)
}

func (s *SQLiteStore) AcceptSnapshotWithEvidenceAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error) {
	updated, job, _, err := s.acceptSnapshotWithEvidenceAtomic(ctx, workspaceID, host, snap, drift, fimFindings, evidenceMeta, enqueueJob, baseURL, maxPending, nil)
	return updated, job, err
}

func (s *SQLiteStore) AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int, confirm store.AgentTokenConfirmation, opts ...store.CommitAnalysisOptions) (*models.Host, *models.AnalysisJob, *store.AgentTokenConfirmResult, error) {
	return s.acceptSnapshotWithEvidenceAtomic(ctx, workspaceID, host, snap, drift, fimFindings, evidenceMeta, enqueueJob, baseURL, maxPending, &confirm, opts...)
}

func (s *SQLiteStore) acceptSnapshotWithEvidenceAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int, confirm *store.AgentTokenConfirmation, opts ...store.CommitAnalysisOptions) (*models.Host, *models.AnalysisJob, *store.AgentTokenConfirmResult, error) {
	if snap.ID == "" {
		snap.ID = id.New("snp")
	}
	now := snap.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	snap.CreatedAt = now
	clock := newAnalysisClock(now, opts...)
	origCollectedAtPresent := !snap.CollectedAt.IsZero()
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = now
	}
	snap.WorkspaceID = workspaceID
	snap.HostID = host.ID
	normalizeFacts(&snap.Facts)

	var collectorsBlob []byte
	var collectorsRawLen int
	var collectorsSum []byte
	if evidenceMeta != nil {
		var err error
		collectorsBlob, collectorsRawLen, collectorsSum, err = encodeEvidenceCollectors(evidenceMeta.CollectorsJSON)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	encoded, err := encodeSnapshotForStorage(snap.Facts)
	if err != nil {
		return nil, nil, nil, err
	}
	summary := snapshotSummary(snap)
	projection := buildSnapshotProjection(snap)
	inv := prepareHostInventory(firstNonEmpty(host.Hostname, snap.Facts.Host.Hostname), snap.Facts)
	var updatedHost *models.Host
	var createdJob *models.AnalysisJob
	var confirmResult *store.AgentTokenConfirmResult
	var signalNotifications []store.SignalNotification

	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := clock.checkExpiry(); err != nil {
			return err
		}
		var currentRev int64
		var currentHostname string
		var cred hostCredentialState
		dest := append([]any{&currentRev, &currentHostname}, cred.scanDest()...)
		err := conn.QueryRowContext(ctx,
			`SELECT revision, hostname, `+hostCredentialColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`,
			workspaceID, host.ID).Scan(dest...)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}

		var plan hostCredentialConfirmPlan
		if confirm != nil {
			plan, err = prepareCredentialConfirmation(cred, *confirm, now)
			if err != nil {
				return err
			}
		}

		if enqueueJob && maxPending > 0 {
			var existingStatus string
			err := conn.QueryRowContext(ctx,
				`SELECT status FROM analysis_jobs WHERE workspace_id = ? AND host_id = ?`, workspaceID, host.ID).
				Scan(&existingStatus)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if existingStatus != models.AnalysisJobStatusPending {
				var pending int
				if err := conn.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM analysis_jobs WHERE status = ?`, models.AnalysisJobStatusPending).
					Scan(&pending); err != nil {
					return err
				}
				if pending >= maxPending {
					return store.ErrQueueFull
				}
			}
		}

		if snap.Tags != nil {
			if _, err := syncAgentHostTagsTx(ctx, conn, workspaceID, host.ID, snap.Tags, now); err != nil {
				return err
			}
		}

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

		if err := upsertSnapshotInventoryBlocks(ctx, conn, workspaceID, host.ID, encoded); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json, facts_encoding, facts_blob, facts_raw_len, facts_sha256, pkg_block_digest, container_pkg_block_digest)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			snap.ID, workspaceID, host.ID, formatTime(snap.CollectedAt), formatTime(snap.CreatedAt),
			encoded.factsJSON, encoded.encoding, encoded.blob, encoded.rawLen, encoded.sum, encoded.pkgBlockDigest, encoded.containerPkgBlockDigest); err != nil {
			return mapConflict(err)
		}
		if evidenceMeta != nil {
			collectedAtPresent := origCollectedAtPresent && evidenceMeta.CollectedAtPresent
			createdMs := evidenceMeta.CreatedMs
			if createdMs <= 0 {
				createdMs = now.UnixMilli()
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, collectors_encoding, collectors_blob, collectors_raw_len, collectors_sha256, osv_failed, osv_recorded, collected_at_present, created_ms)
				 VALUES(?, ?, ?, ?, '{}', ?, ?, ?, ?, 0, 0, ?, ?)`,
				workspaceID, snap.ID, host.ID, evidenceMeta.EvidenceEpoch, evidenceEncodingZlibV1, collectorsBlob, collectorsRawLen, collectorsSum, boolInt(collectedAtPresent), createdMs); err != nil {
				return mapConflict(err)
			}
		}
		if err := replaceHostInventoryTx(ctx, conn, workspaceID, host.ID, hostname, inv, snap.CollectedAt); err != nil {
			return err
		}

		newRev := currentRev + 1
		updateSQL := `UPDATE hosts SET hostname = ?, os = ?, distro = ?, distro_version = ?, kernel = ?, arch = ?, uptime_seconds = ?, ips_json = ?, agent_version = ?, status = ?, latest_snapshot_id = ?, last_snapshot_at = ?, last_heartbeat_at = ?, revision = ?, ` + summaryAssignments
		if confirm != nil && plan.clearPrevious {
			updateSQL += `, previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL`
		}
		updateSQL += ` WHERE workspace_id = ? AND id = ?`
		updateArgs := []any{
			hostname, firstNonEmpty(host.OS, snap.Facts.Host.OS), firstNonEmpty(host.Distro, snap.Facts.Host.Distro),
			firstNonEmpty(host.DistroVersion, snap.Facts.Host.DistroVersion), firstNonEmpty(host.Kernel, snap.Facts.Host.Kernel),
			firstNonEmpty(host.Arch, snap.Facts.Host.Arch), uptime, encodeStrings(ips), agentVersion,
			string(models.HostStatusOnline), snap.ID, formatTime(now), formatTime(now), newRev, summary.HasCollectorGap, summary.RuntimeEventsDropped, summary.RuntimeDeliveryDropped, summary.ExposedPortCount, formatTime(summary.LatestCollectedAt), summary.SurfaceJSON, workspaceID, host.ID,
		}
		if confirm != nil {
			updateSQL += plan.fenceWhereClause()
			updateArgs = append(updateArgs, plan.fenceHash, plan.generation)
		}
		res, err := conn.ExecContext(ctx, updateSQL, updateArgs...)
		if err != nil {
			return err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if confirm != nil {
			if rows != 1 {
				return store.ErrHostTokenUnauthorized
			}
		} else if rows == 0 {
			return store.ErrNotFound
		}
		if err := upsertSnapshotProjection(ctx, conn, workspaceID, host.ID, snap.ID, snap.CollectedAt, projection); err != nil {
			return err
		}

		if confirm != nil {
			confirmResult, err = persistCredentialConfirmationAuditConn(ctx, conn, workspaceID, host.ID, plan, *confirm)
			if err != nil {
				return err
			}
		}

		if len(drift) > 0 {
			if err := createDriftEventsTx(ctx, conn, drift); err != nil {
				return err
			}
		}
		if len(fimFindings) > 0 {
			_, emitted, err := s.syncHostFindingsWithSignalsCategoryTx(ctx, conn, workspaceID, host.ID, fimFindings, now, false, true, "")
			if err != nil {
				return err
			}
			signalNotifications = emitted
		}

		if enqueueJob {
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, lease_until, last_error, base_url, created_at, updated_at)
				 VALUES(?, ?, ?, ?, ?, ?, 0, ?, NULL, '', ?, ?, ?)
				 ON CONFLICT(workspace_id, host_id) DO UPDATE SET
					snapshot_id = excluded.snapshot_id,
					host_revision = excluded.host_revision,
					status = excluded.status,
					attempts = excluded.attempts,
					max_attempts = excluded.max_attempts,
					lease_until = NULL,
					lease_token = '',
					last_error = '',
					base_url = excluded.base_url,
					updated_at = excluded.updated_at`,
				id.New("job"), workspaceID, host.ID, snap.ID, newRev, models.AnalysisJobStatusPending, 3, baseURL,
				formatTime(now), formatTime(now)); err != nil {
				return err
			}
			row := conn.QueryRowContext(ctx,
				`SELECT `+analysisJobColumns+` FROM analysis_jobs WHERE workspace_id = ? AND host_id = ?`, workspaceID, host.ID)
			created, err := scanAnalysisJob(row)
			if err != nil {
				return err
			}
			createdJob = &created
		}

		row := conn.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, host.ID)
		updated, err := scanHost(row)
		if err != nil {
			return err
		}
		if err := attachSingleHostTagSources(ctx, conn, &updated); err != nil {
			return err
		}
		updatedHost = &updated
		return clock.checkExpiry()
	})
	if err != nil {
		return nil, nil, nil, wrapBusyError(err)
	}
	s.notifySignals(signalNotifications)
	return updatedHost, createdJob, confirmResult, nil
}

func (s *SQLiteStore) CommitHostAnalysisIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, drift []models.DriftEvent, now time.Time) ([]models.Finding, *models.Host, error) {
	return s.CommitHostAnalysisWithOrigin(ctx, workspaceID, hostID, expectedRevision, models.OriginPolicy, "", findings, drift, now)
}

func (s *SQLiteStore) CommitHostAnalysisWithOrigin(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, findings []models.Finding, drift []models.DriftEvent, now time.Time, opts ...store.CommitAnalysisOptions) ([]models.Finding, *models.Host, error) {
	var opt store.CommitAnalysisOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	return s.commitHostAnalysisWithEvidence(ctx, workspaceID, hostID, expectedRevision, origin, snapshotID, false, false, findings, drift, now, true, opt)
}

func (s *SQLiteStore) CommitHostAnalysisWithEvidence(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, osvFailed bool, osvRecorded bool, findings []models.Finding, drift []models.DriftEvent, now time.Time, opts ...store.CommitAnalysisOptions) ([]models.Finding, *models.Host, error) {
	var opt store.CommitAnalysisOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	return s.commitHostAnalysisWithEvidence(ctx, workspaceID, hostID, expectedRevision, origin, snapshotID, osvFailed, osvRecorded, findings, drift, now, false, opt)
}

func (s *SQLiteStore) verifyHostSuppressionParityTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID string, findings []models.Finding, now time.Time, knownActiveFPs, knownActiveRA map[string]struct{}) error {
	nowStr := formatTime(now)
	seenFPs := make(map[string]struct{}, len(knownActiveFPs))
	seenRA := make(map[string]struct{}, len(knownActiveRA))
	rows, err := tx.QueryContext(ctx,
		`SELECT fingerprint FROM suppressions
		 WHERE workspace_id = ? AND (host_id = '' OR host_id = ?)
		   AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?)`,
		workspaceID, hostID, nowStr,
	)
	if err != nil {
		return err
	}
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			rows.Close()
			return err
		}
		if fp = strings.TrimSpace(fp); fp != "" {
			if _, ok := knownActiveFPs[fp]; !ok {
				rows.Close()
				return store.ErrSuppressionStateChanged
			}
			seenFPs[fp] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	raRows, err := tx.QueryContext(ctx,
		`SELECT a.id, a.target_type, a.target_value, a.host_id, c.host_id, c.fingerprint, COALESCE(f.fingerprint, ''), COALESCE(f.host_id, '')
		 FROM risk_acceptances a
		 CROSS JOIN risk_acceptance_coverages c
		   ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 LEFT JOIN findings f
		   ON f.workspace_id = a.workspace_id AND a.target_type = ? AND f.id = a.target_value
		 WHERE a.workspace_id = ? AND a.status = ? AND a.expires_at > ?
		   AND (a.host_id = '' OR a.host_id = ?) AND (c.host_id = '' OR c.host_id = ?)`,
		string(models.RiskAcceptanceTargetFinding), workspaceID, string(models.RiskAcceptanceStatusActive), nowStr, hostID, hostID,
	)
	if err != nil {
		return err
	}
	for raRows.Next() {
		var accID, targetType, targetVal, accHost, covHost, covFP, findingFP, findingHost string
		if err := raRows.Scan(&accID, &targetType, &targetVal, &accHost, &covHost, &covFP, &findingFP, &findingHost); err != nil {
			raRows.Close()
			return err
		}
		accHost, covHost = strings.TrimSpace(accHost), strings.TrimSpace(covHost)
		if accHost != "" && covHost != "" && accHost != covHost {
			continue
		}
		if accID = strings.TrimSpace(accID); accID != "" {
			if _, ok := knownActiveRA[accID]; !ok {
				raRows.Close()
				return store.ErrSuppressionStateChanged
			}
			seenRA[accID] = struct{}{}
		}
		fp := strings.TrimSpace(covFP)
		if fp == "" {
			tv := strings.TrimSpace(targetVal)
			if strings.EqualFold(strings.TrimSpace(targetType), string(models.RiskAcceptanceTargetFingerprint)) {
				fp = tv
			} else if strings.EqualFold(strings.TrimSpace(targetType), string(models.RiskAcceptanceTargetFinding)) && tv != "" {
				if _, ok := knownActiveFPs[tv]; !ok {
					raRows.Close()
					return store.ErrSuppressionStateChanged
				}
				seenFPs[tv] = struct{}{}
				if findingFP != "" && (findingHost == "" || findingHost == hostID) {
					fp = strings.TrimSpace(findingFP)
				}
			}
		}
		if fp != "" {
			if _, ok := knownActiveFPs[fp]; !ok {
				raRows.Close()
				return store.ErrSuppressionStateChanged
			}
			seenFPs[fp] = struct{}{}
		}
	}
	if err := raRows.Err(); err != nil {
		raRows.Close()
		return err
	}
	raRows.Close()

	if len(seenFPs) != len(knownActiveFPs) || len(seenRA) != len(knownActiveRA) {
		return store.ErrSuppressionStateChanged
	}

	if len(findings) > 0 {
		riskIdx, err := s.cachedRiskAcceptanceIndex(ctx, tx, workspaceID, now)
		if err != nil {
			return err
		}
		if len(riskIdx.acceptances) > 0 {
			for _, f := range findings {
				if f.RuleID != analyzer.RuleCVEPackage {
					continue
				}
				f.HostID = hostID
				if riskSup, matched := riskAcceptanceSuppressionForFindingIndexed(riskIdx, f, now); matched {
					_, okFP := knownActiveFPs[f.Fingerprint]
					_, okRA := knownActiveRA[strings.TrimSpace(riskSup.ID)]
					if !okFP && !okRA {
						return store.ErrSuppressionStateChanged
					}
				}
			}
		}
	}
	return nil
}

type analysisClock struct {
	base, start, expiry time.Time
	now                 func() time.Time
}

func newAnalysisClock(base time.Time, opts ...store.CommitAnalysisOptions) analysisClock {
	c := analysisClock{base: base}
	if len(opts) > 0 {
		opt := opts[0]
		c.expiry, c.now = opt.EvidenceExpiry, opt.Now
		if opt.EnforceSuppressionParity || !c.expiry.IsZero() {
			c.start = time.Now()
		}
	}
	return c
}

func (c analysisClock) current() time.Time {
	if c.now != nil {
		if t := c.now(); !t.IsZero() {
			if t.After(c.base) {
				return t
			}
			return c.base
		}
	}
	if !c.start.IsZero() {
		return c.base.Add(time.Since(c.start))
	}
	return c.base
}

func (c analysisClock) checkExpiry() error {
	if !c.expiry.IsZero() && c.current().After(c.expiry) {
		return store.ErrEvidenceExpired
	}
	return nil
}

func (s *SQLiteStore) commitHostAnalysisWithEvidence(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, osvFailed bool, osvRecorded bool, findings []models.Finding, drift []models.DriftEvent, now time.Time, preserveExistingOSV bool, opt store.CommitAnalysisOptions) ([]models.Finding, *models.Host, error) {
	clock := newAnalysisClock(now, opt)
	var current models.Host
	var persisted []models.Finding
	var signalNotifications []store.SignalNotification
	err := s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		now = clock.current()
		if !opt.EvidenceExpiry.IsZero() && now.After(opt.EvidenceExpiry) {
			return store.ErrEvidenceExpired
		}

		row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID)
		var err error
		current, err = scanHost(row)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if current.Revision != expectedRevision {
			return store.ErrStaleRevision
		}
		if err := attachSingleHostTagSources(ctx, tx, &current); err != nil {
			return err
		}
		if origin == models.OriginSnapshot {
			if snapshotID == "" || current.LatestSnapshotID != snapshotID {
				return store.ErrStaleRevision
			}
		}

		if opt.ExpectedCaseGeneration != nil {
			var currentCaseGen int64
			if err := tx.QueryRowContext(ctx, `SELECT case_generation FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&currentCaseGen); err != nil {
				return err
			}
			if currentCaseGen != *opt.ExpectedCaseGeneration {
				return store.ErrAnalysisGenerationChanged
			}
		}

		if opt.EnforceSuppressionParity {
			if err := s.verifyHostSuppressionParityTx(ctx, tx, workspaceID, hostID, findings, now, opt.KnownActiveSuppressionFPs, opt.KnownActiveRiskAcceptanceIDs); err != nil {
				return err
			}
		}

		persisted, signalNotifications, err = s.syncHostFindingsWithSignalsCategoryTx(ctx, tx, workspaceID, hostID, findings, now, true, false, "")
		if err != nil {
			return err
		}
		if len(opt.ResolvedEvidencePatches) > 0 {
			if err := patchResolvedFindingsEvidenceTx(ctx, tx, workspaceID, hostID, opt.ResolvedEvidencePatches); err != nil {
				return err
			}
		}
		if len(drift) > 0 {
			if err := createDriftEventsTx(ctx, tx, drift); err != nil {
				return err
			}
		}

		all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		counts := analyzer.CountOpenFindings(all)
		postureSnapshotID := current.LatestSnapshotID
		if origin == models.OriginSnapshot && snapshotID != "" {
			postureSnapshotID = snapshotID
		}
		postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, postureSnapshotID)
		if err != nil {
			return err
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)

		grantVerification := false
		if origin == models.OriginSnapshot {
			switch {
			case osvRecorded:
				res, err := tx.ExecContext(ctx,
					`UPDATE snapshot_evidence_meta SET osv_failed = ?, osv_recorded = 1
				 WHERE workspace_id = ? AND snapshot_id = ? AND host_id = ?`,
					boolInt(osvFailed), workspaceID, snapshotID, hostID)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				grantVerification = n == 1
			case preserveExistingOSV:
				var exists int
				if err := tx.QueryRowContext(ctx,
					`SELECT EXISTS(SELECT 1 FROM snapshot_evidence_meta WHERE workspace_id = ? AND snapshot_id = ? AND host_id = ? AND osv_recorded = 1)`,
					workspaceID, snapshotID, hostID).Scan(&exists); err != nil {
					return err
				}
				grantVerification = exists == 1
			default:
				res, err := tx.ExecContext(ctx,
					`UPDATE snapshot_evidence_meta SET osv_failed = 0, osv_recorded = 0
				 WHERE workspace_id = ? AND snapshot_id = ? AND host_id = ?`,
					workspaceID, snapshotID, hostID)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				grantVerification = n == 1
			}
		}

		update := `UPDATE hosts SET posture_score = ?, finding_counts_json = ?, status = CASE WHEN status = ? AND latest_snapshot_id <> '' THEN ? ELSE status END, case_generation = case_generation + 1, case_pending = 1`
		args := []any{score, encodeJSON(counts), string(models.HostStatusAwaitingFirstSnapshot), string(models.HostStatusOnline)}
		if grantVerification {
			update += `, verification_snapshot_id = ?, verification_case_gen = case_generation + 1`
			args = append(args, snapshotID)
		} else {
			update += `, verification_snapshot_id = '', verification_case_gen = 0`
		}
		update += ` WHERE workspace_id = ? AND id = ? AND revision = ?`
		args = append(args, workspaceID, hostID, expectedRevision)
		if _, err := tx.ExecContext(ctx, update, args...); err != nil {
			return err
		}

		current.PostureScore = score
		current.FindingCounts = counts
		if current.Status == models.HostStatusAwaitingFirstSnapshot && current.LatestSnapshotID != "" {
			current.Status = models.HostStatusOnline
		}

		if err := clock.checkExpiry(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	for _, f := range persisted {
		if f.Status == models.FindingStatusSuppressed && f.Suppression != nil && f.Suppression.ExpiresAt != nil {
			s.invalidateSuppressionExpiry(workspaceID)
			break
		}
	}
	s.notifySignals(signalNotifications)
	return persisted, &current, nil
}

var postureBuckets = [...]models.Finding{
	{},
	{Evidence: map[string]any{"exposed": true}},
	{Evidence: map[string]any{"exposed": true, "exposure_linkage": analyzer.ExposureLinkageLoadedLibrary, "fix_available": false}},
	{Evidence: map[string]any{"fix_available": false}},
	{Reachability: &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}},
	{Evidence: map[string]any{"fix_available": false}, Reachability: &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}},
}

var (
	notObservedBytes = []byte(models.NotObserved)
	completeBytes    = []byte(models.ReachabilityCoverageComplete)
)

const hostPostureFindingsSQL = `SELECT category, severity,
	CASE WHEN category = 'cve' THEN evidence_json ELSE '' END,
	CASE WHEN category = 'cve' THEN reachability_json ELSE '' END,
	CASE WHEN category = 'cve' THEN kev ELSE 0 END
FROM findings WHERE workspace_id = ? AND host_id = ? AND status = 'open'`

const (
	postureBitExposed uint16 = 1 << iota
	postureBitRunning
	postureBitKEV
	postureBitFixAvail
	postureBitEPSS
	postureBitFixStatus
	postureBitFixedVer
	postureBitLinkage
	postureBitPkg
)

func skipJSONWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func scanPlainJSONString(b []byte, i int) ([]byte, int, bool) {
	if i >= len(b) || b[i] != '"' {
		return nil, i, false
	}
	start := i + 1
	for j := start; j < len(b); j++ {
		if b[j] == '\\' {
			return nil, j, false
		}
		if b[j] == '"' {
			return b[start:j], j + 1, true
		}
	}
	return nil, len(b), false
}

func scanJSONBool(b []byte, i int) (bool, int, bool) {
	if i+4 <= len(b) && b[i] == 't' && b[i+1] == 'r' && b[i+2] == 'u' && b[i+3] == 'e' {
		return true, i + 4, true
	}
	if i+5 <= len(b) && b[i] == 'f' && b[i+1] == 'a' && b[i+2] == 'l' && b[i+3] == 's' && b[i+4] == 'e' {
		return false, i + 5, true
	}
	return false, i, false
}

func scanJSONNull(b []byte, i int) (int, bool) {
	if i+4 <= len(b) && b[i] == 'n' && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
		return i + 4, true
	}
	return i, false
}

func scanJSONNumberEnd(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '-', '+', '.', 'e', 'E':
			i++
		default:
			return i
		}
	}
	return i
}

func scanPlainJSONStringArray(b []byte, i int) (int, bool) {
	if next, ok := scanJSONNull(b, i); ok {
		return next, true
	}
	if i >= len(b) || b[i] != '[' {
		return i, false
	}
	i = skipJSONWS(b, i+1)
	if i < len(b) && b[i] == ']' {
		return i + 1, true
	}
	for {
		var ok bool
		if _, i, ok = scanPlainJSONString(b, i); !ok {
			return i, false
		}
		i = skipJSONWS(b, i)
		if i >= len(b) {
			return i, false
		}
		if b[i] == ']' {
			return i + 1, true
		}
		if b[i] != ',' {
			return i, false
		}
		i = skipJSONWS(b, i+1)
	}
}

func skipJSONValue(b []byte, i int, depth int) (int, bool) {
	if depth > 32 || i >= len(b) {
		return i, false
	}
	switch b[i] {
	case '"':
		i++
		for i < len(b) {
			if b[i] == '\\' {
				i += 2
				continue
			}
			if b[i] == '"' {
				return i + 1, true
			}
			i++
		}
		return i, false
	case '{':
		i = skipJSONWS(b, i+1)
		if i < len(b) && b[i] == '}' {
			return i + 1, true
		}
		for {
			var ok bool
			if i, ok = skipJSONValue(b, i, depth+1); !ok {
				return i, false
			}
			i = skipJSONWS(b, i)
			if i >= len(b) || b[i] != ':' {
				return i, false
			}
			i = skipJSONWS(b, i+1)
			if i, ok = skipJSONValue(b, i, depth+1); !ok {
				return i, false
			}
			i = skipJSONWS(b, i)
			if i >= len(b) {
				return i, false
			}
			if b[i] == '}' {
				return i + 1, true
			}
			if b[i] != ',' {
				return i, false
			}
			i = skipJSONWS(b, i+1)
		}
	case '[':
		i = skipJSONWS(b, i+1)
		if i < len(b) && b[i] == ']' {
			return i + 1, true
		}
		for {
			var ok bool
			if i, ok = skipJSONValue(b, i, depth+1); !ok {
				return i, false
			}
			i = skipJSONWS(b, i)
			if i >= len(b) {
				return i, false
			}
			if b[i] == ']' {
				return i + 1, true
			}
			if b[i] != ',' {
				return i, false
			}
			i = skipJSONWS(b, i+1)
		}
	case 't':
		return i + 4, i+4 <= len(b)
	case 'f':
		return i + 5, i+5 <= len(b)
	case 'n':
		return i + 4, i+4 <= len(b)
	default:
		end := scanJSONNumberEnd(b, i)
		if end == i {
			return i, false
		}
		num := b[i:end]
		if len(num) > 300 || bytes.IndexByte(num, 'e') >= 0 || bytes.IndexByte(num, 'E') >= 0 {
			if _, err := strconv.ParseFloat(string(num), 64); err != nil {
				return end, false
			}
		}
		return end, true
	}
}

func parseReachabilityDormant(raw []byte) (bool, bool) {
	if len(raw) == 0 {
		return false, true
	}
	if !bytes.Contains(raw, notObservedBytes) && bytes.IndexByte(raw, '\\') < 0 {
		return false, true
	}
	if !json.Valid(raw) {
		return false, false
	}
	i := skipJSONWS(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return false, false
	}
	i = skipJSONWS(raw, i+1)
	if i < len(raw) && raw[i] == '}' {
		return false, true
	}
	var seen uint8
	var isNotObserved, isComplete bool
	for {
		key, next, ok := scanPlainJSONString(raw, i)
		if !ok {
			return false, false
		}
		i = skipJSONWS(raw, next)
		if i >= len(raw) || raw[i] != ':' {
			return false, false
		}
		i = skipJSONWS(raw, i+1)
		switch string(key) {
		case "state":
			if seen&1 != 0 {
				return false, false
			}
			seen |= 1
			val, next, ok := scanPlainJSONString(raw, i)
			if !ok {
				return false, false
			}
			isNotObserved = bytes.Equal(val, notObservedBytes)
			i = next
		case "coverage":
			if seen&2 != 0 {
				return false, false
			}
			seen |= 2
			val, next, ok := scanPlainJSONString(raw, i)
			if !ok {
				return false, false
			}
			isComplete = bytes.Equal(val, completeBytes)
			i = next
		case "highest_stage":
			if seen&4 != 0 {
				return false, false
			}
			seen |= 4
			if _, i, ok = scanPlainJSONString(raw, i); !ok {
				return false, false
			}
		case "verdict_version":
			if seen&8 != 0 {
				return false, false
			}
			seen |= 8
			if _, i, ok = scanPlainJSONString(raw, i); !ok {
				return false, false
			}
		case "reasons":
			if seen&16 != 0 {
				return false, false
			}
			seen |= 16
			if i, ok = scanPlainJSONStringArray(raw, i); !ok {
				return false, false
			}
		case "evidence_hashes":
			if seen&32 != 0 {
				return false, false
			}
			seen |= 32
			if i, ok = scanPlainJSONStringArray(raw, i); !ok {
				return false, false
			}
		case "observed_at":
			if seen&64 != 0 {
				return false, false
			}
			seen |= 64
			if next, ok := scanJSONNull(raw, i); ok {
				i = next
			} else {
				start := i
				_, next, ok := scanPlainJSONString(raw, i)
				if !ok {
					return false, false
				}
				var ts time.Time
				if err := ts.UnmarshalJSON(raw[start:next]); err != nil {
					return false, false
				}
				i = next
			}
		default:
			return false, false
		}
		i = skipJSONWS(raw, i)
		if i >= len(raw) {
			return false, false
		}
		if raw[i] == '}' {
			return isNotObserved && isComplete, true
		}
		if raw[i] != ',' {
			return false, false
		}
		i = skipJSONWS(raw, i+1)
	}
}

// Classify clean CVE JSON in one scan; bail to full Go decode on ambiguous or malformed inputs.
func classifyOpenCVE(evRaw, reachRaw []byte, kev int) (uint8, bool) {
	if !json.Valid(evRaw) {
		return 0, false
	}
	i := skipJSONWS(evRaw, 0)
	if i >= len(evRaw) || evRaw[i] != '{' {
		return 0, false
	}
	i = skipJSONWS(evRaw, i+1)
	var seen uint16
	var exposed, running, kevFlag, fixAvail bool
	var epss float64
	var fixStatus, fixedVer, linkage, pkg []byte
	if i < len(evRaw) && evRaw[i] != '}' {
		for {
			key, next, ok := scanPlainJSONString(evRaw, i)
			if !ok {
				return 0, false
			}
			i = skipJSONWS(evRaw, next)
			if i >= len(evRaw) || evRaw[i] != ':' {
				return 0, false
			}
			i = skipJSONWS(evRaw, i+1)
			switch string(key) {
			case "exposed":
				if seen&postureBitExposed != 0 {
					return 0, false
				}
				seen |= postureBitExposed
				if exposed, i, ok = scanJSONBool(evRaw, i); !ok {
					return 0, false
				}
			case "running":
				if seen&postureBitRunning != 0 {
					return 0, false
				}
				seen |= postureBitRunning
				if running, i, ok = scanJSONBool(evRaw, i); !ok {
					return 0, false
				}
			case "kev":
				if seen&postureBitKEV != 0 {
					return 0, false
				}
				seen |= postureBitKEV
				if kevFlag, i, ok = scanJSONBool(evRaw, i); !ok {
					return 0, false
				}
			case "fix_available":
				if seen&postureBitFixAvail != 0 {
					return 0, false
				}
				seen |= postureBitFixAvail
				if fixAvail, i, ok = scanJSONBool(evRaw, i); !ok {
					return 0, false
				}
			case "epss_score":
				if seen&postureBitEPSS != 0 || i >= len(evRaw) || evRaw[i] < '0' || evRaw[i] > '9' {
					return 0, false
				}
				seen |= postureBitEPSS
				end := scanJSONNumberEnd(evRaw, i)
				v, err := strconv.ParseFloat(string(evRaw[i:end]), 64)
				if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || math.Signbit(v) || v < 0 {
					return 0, false
				}
				epss, i = v, end
			case "fix_status":
				if seen&postureBitFixStatus != 0 {
					return 0, false
				}
				seen |= postureBitFixStatus
				if fixStatus, i, ok = scanPlainJSONString(evRaw, i); !ok {
					return 0, false
				}
			case "fixed_version":
				if seen&postureBitFixedVer != 0 {
					return 0, false
				}
				seen |= postureBitFixedVer
				if fixedVer, i, ok = scanPlainJSONString(evRaw, i); !ok {
					return 0, false
				}
			case "exposure_linkage":
				if seen&postureBitLinkage != 0 {
					return 0, false
				}
				seen |= postureBitLinkage
				if linkage, i, ok = scanPlainJSONString(evRaw, i); !ok {
					return 0, false
				}
			case "package":
				if seen&postureBitPkg != 0 {
					return 0, false
				}
				seen |= postureBitPkg
				if pkg, i, ok = scanPlainJSONString(evRaw, i); !ok {
					return 0, false
				}
			default:
				if i, ok = skipJSONValue(evRaw, i, 0); !ok {
					return 0, false
				}
			}
			i = skipJSONWS(evRaw, i)
			if i >= len(evRaw) {
				return 0, false
			}
			if evRaw[i] == '}' {
				break
			}
			if evRaw[i] != ',' {
				return 0, false
			}
			i = skipJSONWS(evRaw, i+1)
		}
	}
	if kev == 1 && !kevFlag {
		return 0, false
	}
	dormant, ok := parseReachabilityDormant(reachRaw)
	if !ok {
		return 0, false
	}
	highRisk := kevFlag || ((seen&postureBitEPSS) != 0 && epss >= 0.1)
	unknownFix := (seen&postureBitFixStatus) != 0 && strings.EqualFold(string(bytes.TrimSpace(fixStatus)), "unknown")
	hasFixedVer := (seen&postureBitFixedVer) != 0 && len(bytes.TrimSpace(fixedVer)) > 0
	loadedLib := (seen&postureBitLinkage) != 0 && strings.EqualFold(string(bytes.TrimSpace(linkage)), analyzer.ExposureLinkageLoadedLibrary)
	fixFalse := (seen&postureBitFixAvail) != 0 && !fixAvail
	fixTrue := (seen&postureBitFixAvail) != 0 && fixAvail
	unfixable := fixFalse || (!fixTrue && len(bytes.TrimSpace(pkg)) > 0 && !hasFixedVer)
	if exposed {
		if loadedLib && !highRisk && !unknownFix && !hasFixedVer && fixFalse {
			return 2, true
		}
		return 1, true
	}
	if highRisk || unknownFix {
		return 0, true
	}
	if dormant && !running && !(fixFalse && hasFixedVer) {
		if unfixable {
			return 5, true
		}
		return 4, true
	}
	if unfixable {
		return 3, true
	}
	return 0, true
}

func loadHostFindingsTx(ctx context.Context, tx sqlExecutor, workspaceID, hostID string) ([]models.Finding, error) {
	rows, err := tx.QueryContext(ctx, hostPostureFindingsSQL, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type postureGroupKey struct {
		category models.FindingCategory
		severity models.Severity
		bucket   uint8
	}
	groups := make(map[postureGroupKey]int, 16)
	var fallbacks []models.Finding
	total := 0
	var cat models.FindingCategory
	var sev models.Severity
	var evidence, reachability []byte
	var kev int
	for rows.Next() {
		if err := rows.Scan(&cat, &sev, &evidence, &reachability, &kev); err != nil {
			return nil, err
		}
		total++
		if cat != models.CategoryCVE {
			groups[postureGroupKey{category: cat, severity: sev, bucket: 0}]++
			continue
		}
		if bucket, ok := classifyOpenCVE(evidence, reachability, kev); ok {
			groups[postureGroupKey{category: cat, severity: sev, bucket: bucket}]++
			continue
		}
		ev := decodeAnyMap(string(evidence))
		// A numeric kev of 1 is indexed as true but is not a boolean flag to the analyzer.
		_, hasKEV := ev["kev"]
		fallbacks = append(fallbacks, models.Finding{
			Status:       models.FindingStatusOpen,
			Category:     cat,
			Severity:     sev,
			Evidence:     ev,
			Reachability: decodeReachability(string(reachability)),
			KEV:          kev == 1 && (!hasKEV || evidenceBool(ev, "kev")),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	findings := make([]models.Finding, 0, total)
	for key, count := range groups {
		f := models.Finding{
			Status:       models.FindingStatusOpen,
			Category:     key.category,
			Severity:     key.severity,
			Evidence:     postureBuckets[key.bucket].Evidence,
			Reachability: postureBuckets[key.bucket].Reachability,
		}
		for range count {
			findings = append(findings, f)
		}
	}
	findings = append(findings, fallbacks...)
	return findings, nil
}

const leaseAnalysisJobSQL = `SELECT ` + analysisJobColumns + ` FROM analysis_jobs
WHERE status = 'pending' AND (lease_until IS NULL OR lease_until <= ?)
UNION ALL
SELECT ` + analysisJobColumns + ` FROM analysis_jobs
WHERE status = 'running' AND (lease_until IS NULL OR lease_until <= ?)
ORDER BY created_at ASC, id ASC LIMIT 1`

func (s *SQLiteStore) LeaseAnalysisJob(ctx context.Context, now time.Time, leaseDuration time.Duration) (*models.AnalysisJob, error) {
	var leased *models.AnalysisJob
	err := s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		nowStr := formatTime(now)
		for {
			row := tx.QueryRowContext(ctx, leaseAnalysisJobSQL, nowStr, nowStr)
			job, err := scanAnalysisJob(row)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}

			if job.Attempts >= job.MaxAttempts {
				if _, err := tx.ExecContext(ctx,
					`UPDATE analysis_jobs SET status = ?, lease_until = NULL, lease_token = '', last_error = ?, updated_at = ? WHERE id = ?`,
					models.AnalysisJobStatusFailed, "lease expired after max attempts", nowStr, job.ID); err != nil {
					return err
				}
				continue
			}

			job.LeaseToken, err = newFencingToken()
			if err != nil {
				return err
			}
			leaseUntil := now.Add(leaseDuration)
			if _, err := tx.ExecContext(ctx,
				`UPDATE analysis_jobs SET status = ?, attempts = attempts + 1, lease_until = ?, lease_token = ?, updated_at = ? WHERE id = ?`,
				models.AnalysisJobStatusRunning, formatTime(leaseUntil), job.LeaseToken, nowStr, job.ID); err != nil {
				return err
			}
			job.Status = models.AnalysisJobStatusRunning
			job.Attempts++
			job.LeaseUntil = &leaseUntil
			job.UpdatedAt = now.UTC()

			leased = &job
			return nil
		}
	})
	if err != nil {
		return nil, err
	}
	if leased == nil {
		return nil, store.ErrNotFound
	}
	return leased, nil
}

const analysisLeaseWhere = ` WHERE id = ? AND snapshot_id = ? AND status = 'running' AND lease_token <> '' AND lease_token = ?`

func (s *SQLiteStore) CompleteAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, leaseToken string, now time.Time) error {
	if leaseToken == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE analysis_jobs SET status = 'completed', lease_until = NULL, lease_token = '', last_error = '', updated_at = ?`+analysisLeaseWhere,
		formatTime(now), jobID, expectedSnapshotID, leaseToken)
	return err
}

func (s *SQLiteStore) FailAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, leaseToken, errMsg string, retryAfter time.Duration, now time.Time) error {
	if leaseToken == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE analysis_jobs SET
		status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
		lease_until = CASE WHEN attempts >= max_attempts THEN NULL ELSE ? END,
		lease_token = '', last_error = ?, updated_at = ?`+analysisLeaseWhere,
		formatTime(now.Add(retryAfter)), errMsg, formatTime(now), jobID, expectedSnapshotID, leaseToken)
	return err
}

func (s *SQLiteStore) ReleaseAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, leaseToken string, now time.Time) error {
	if leaseToken == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE analysis_jobs SET status = 'pending', attempts = MAX(0, attempts - 1),
		lease_until = NULL, lease_token = '', updated_at = ?`+analysisLeaseWhere,
		formatTime(now), jobID, expectedSnapshotID, leaseToken)
	return err
}

func (s *SQLiteStore) RecoverRunningAnalysisJobs(ctx context.Context, now time.Time) (int64, error) {
	return withImmediateResult(ctx, s, func(tx *sql.Conn) (int64, error) {
		nowStr := formatTime(now)
		if _, err := tx.ExecContext(ctx,
			`UPDATE analysis_jobs SET status = ?, lease_until = NULL, lease_token = '', last_error = CASE WHEN last_error = '' THEN ? ELSE last_error END, updated_at = ? WHERE status = ? AND attempts >= max_attempts`,
			models.AnalysisJobStatusFailed, "lease expired after max attempts", nowStr, models.AnalysisJobStatusRunning); err != nil {
			return 0, err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE analysis_jobs SET status = ?, lease_until = NULL, lease_token = '', updated_at = ? WHERE status = ? AND attempts < max_attempts`,
			models.AnalysisJobStatusPending, nowStr, models.AnalysisJobStatusRunning)
		if err != nil {
			return 0, err
		}
		recovered, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		return recovered, nil
	})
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
		if err := s.reader().QueryRowContext(ctx, query+filter, args...).Scan(&pending, &running, &failed, &oldest); err != nil {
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
		for _, hostID := range hostIDs {
			args = append(args, hostID)
		}
		query += ` AND host_id IN (` + sqlutil.InPlaceholders(len(hostIDs)) + `)`
	}
	var count int
	if err := s.reader().QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *SQLiteStore) GetHostAnalysisJob(ctx context.Context, workspaceID, hostID string) (*models.AnalysisJob, error) {
	row := s.reader().QueryRowContext(ctx,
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
