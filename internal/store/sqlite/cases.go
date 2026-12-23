package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const caseSelectColumns = `c.workspace_id, c.id, c.host_id, COALESCE(h.hostname, ''), c.case_key, c.episode, c.kind, c.target_json, c.state, c.severity, c.version, c.member_hash, c.created_ms, c.updated_ms, c.last_seen_ms, c.acknowledged_by, c.acknowledged_ms, c.active_change_id, c.blocked_reason, c.accepted_until_ms, c.resolution_kind, c.resolution_reason, c.closed_ms, c.detached_ms, c.delivery_state_json, c.open_notified, c.open_notified_severity, (SELECT COUNT(*) FROM case_findings cf WHERE cf.workspace_id = c.workspace_id AND cf.case_id = c.id AND cf.active = 1)`

const caseSelectFrom = ` FROM cases c LEFT JOIN hosts h ON h.workspace_id = c.workspace_id AND h.id = c.host_id`

const caseChangeColumns = `workspace_id, id, case_id, idempotency_key, request_hash, kind, repository_ref, change_ref, commit_digest, artifact_digest, phase, actor_kind, actor_id, created_ms, deployed_ms, deployment_revision, baseline_snapshot_id, baseline_member_hash, predicate_version, predicates_json`

const maintenanceWindowColumns = `workspace_id, id, scope, host_id, selector_json, starts_ms, ends_ms, reason, created_by, created_ms, cancelled_ms, version`

func caseNowMs(nowMs int64) int64 {
	if nowMs > 0 {
		return nowMs
	}
	return time.Now().UTC().UnixMilli()
}

func nullableString(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func nullableInt64Ptr(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	out := v.Int64
	return &out
}

func scanCase(row rowScanner) (models.Case, error) {
	var c models.Case
	var hostname, kind, targetJSON, state, severity, deliveryJSON, openNotifiedSeverity string
	var caseKey, memberHash []byte
	var ackBy, activeChange, blockedReason, resKind, resReason sql.NullString
	var ackMs, acceptedUntil, closedMs, detachedMs sql.NullInt64
	err := row.Scan(&c.WorkspaceID, &c.ID, &c.HostID, &hostname, &caseKey, &c.Episode, &kind, &targetJSON, &state, &severity,
		&c.Version, &memberHash, &c.CreatedMs, &c.UpdatedMs, &c.LastSeenMs, &ackBy, &ackMs, &activeChange, &blockedReason,
		&acceptedUntil, &resKind, &resReason, &closedMs, &detachedMs, &deliveryJSON, &c.OpenNotified, &openNotifiedSeverity, &c.ActiveFindingCount)
	if err != nil {
		return c, err
	}
	c.Hostname = hostname
	c.CaseKey = caseKey
	c.CaseKeyHex = hex.EncodeToString(caseKey)
	c.Kind = models.CaseKind(kind)
	c.TargetJSON = targetJSON
	_ = json.Unmarshal([]byte(targetJSON), &c.Target)
	c.State = models.CaseState(state)
	c.Severity = models.Severity(severity)
	c.OpenNotifiedSeverity = models.Severity(openNotifiedSeverity)
	c.MemberHash = memberHash
	c.MemberHashHex = hex.EncodeToString(memberHash)
	c.AcknowledgedBy = ackBy.String
	c.AcknowledgedMs = nullInt64Ptr(ackMs)
	c.ActiveChangeID = activeChange.String
	c.BlockedReason = blockedReason.String
	c.AcceptedUntilMs = nullInt64Ptr(acceptedUntil)
	c.ResolutionKind = resKind.String
	c.ResolutionReason = resReason.String
	c.ClosedMs = nullInt64Ptr(closedMs)
	c.DetachedMs = nullInt64Ptr(detachedMs)
	c.DeliveryStateJSON = deliveryJSON
	var states map[string]models.CaseChannelDeliveryState
	if deliveryJSON != "" {
		_ = json.Unmarshal([]byte(deliveryJSON), &states)
	}
	if states == nil {
		states = map[string]models.CaseChannelDeliveryState{}
	}
	c.DeliveryState = states
	return c, nil
}

func loadCaseByIDTx(ctx context.Context, q rowQuerier, workspaceID, caseID string) (models.Case, error) {
	c, err := scanCase(q.QueryRowContext(ctx,
		`SELECT `+caseSelectColumns+caseSelectFrom+` WHERE c.workspace_id = ? AND c.id = ?`, workspaceID, caseID))
	if errors.Is(err, sql.ErrNoRows) {
		return c, store.ErrNotFound
	}
	return c, err
}

func (s *SQLiteStore) GetCase(ctx context.Context, workspaceID, caseID string) (*models.Case, error) {
	c, err := loadCaseByIDTx(ctx, s.reader(), workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *SQLiteStore) ListCases(ctx context.Context, workspaceID string, filter store.CaseFilter) ([]models.Case, error) {
	query := `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = ?`
	args := []any{workspaceID}
	if filter.HostID != "" {
		query += ` AND c.host_id = ?`
		args = append(args, filter.HostID)
	}
	if filter.State != "" {
		query += ` AND c.state = ?`
		args = append(args, string(filter.State))
	}
	if len(filter.States) > 0 {
		placeholders := make([]string, len(filter.States))
		for i, st := range filter.States {
			placeholders[i] = "?"
			args = append(args, string(st))
		}
		query += ` AND c.state IN (` + strings.Join(placeholders, ",") + `)`
	}
	if filter.Kind != "" {
		query += ` AND c.kind = ?`
		args = append(args, string(filter.Kind))
	}
	if filter.Severity != "" {
		query += ` AND c.severity = ?`
		args = append(args, string(filter.Severity))
	}
	if filter.Cursor != "" {
		var updatedMs int64
		var id string
		err := s.reader().QueryRowContext(ctx,
			`SELECT updated_ms, id FROM cases WHERE workspace_id = ? AND id = ?`, workspaceID, filter.Cursor).Scan(&updatedMs, &id)
		if errors.Is(err, sql.ErrNoRows) {
			return []models.Case{}, nil
		}
		if err != nil {
			return nil, err
		}
		query += ` AND (c.updated_ms < ? OR (c.updated_ms = ? AND c.id > ?))`
		args = append(args, updatedMs, updatedMs, id)
	}
	query += ` ORDER BY c.updated_ms DESC, c.id ASC`
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	query += ` LIMIT ?`
	args = append(args, limit)
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Case{}
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListHostCases(ctx context.Context, workspaceID, hostID string, includeClosed bool) ([]models.Case, error) {
	query := `SELECT ` + caseSelectColumns + caseSelectFrom + ` WHERE c.workspace_id = ? AND c.host_id = ?`
	if !includeClosed {
		query += ` AND c.detached_ms IS NULL AND c.closed_ms IS NULL AND c.state <> 'closed'`
	}
	query += ` ORDER BY c.updated_ms DESC, c.id ASC`
	rows, err := s.reader().QueryContext(ctx, query, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Case{}
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanCaseFinding(row rowScanner) (models.CaseFinding, error) {
	var cf models.CaseFinding
	var category string
	var active int
	var evidenceHash []byte
	err := row.Scan(&cf.WorkspaceID, &cf.CaseID, &cf.FindingID, &cf.Fingerprint, &cf.RuleID, &category,
		&cf.TargetHash, &cf.FirstSeenMs, &cf.LastSeenMs, &active, &evidenceHash)
	if err != nil {
		return cf, err
	}
	cf.Category = models.FindingCategory(category)
	cf.Active = active != 0
	if len(evidenceHash) > 0 {
		cf.EvidenceHash = evidenceHash
	}
	return cf, nil
}

func (s *SQLiteStore) ListCaseFindings(ctx context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error) {
	query := `SELECT workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active, evidence_hash FROM case_findings WHERE workspace_id = ? AND case_id = ?`
	if activeOnly {
		query += ` AND active = 1`
	}
	query += ` ORDER BY first_seen_ms ASC, finding_id ASC`
	rows, err := s.reader().QueryContext(ctx, query, workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.CaseFinding{}
	for rows.Next() {
		cf, err := scanCaseFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cf)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetActiveCaseForFinding(ctx context.Context, workspaceID, findingID string) (*models.Case, error) {
	c, err := scanCase(s.reader().QueryRowContext(ctx,
		`SELECT `+caseSelectColumns+caseSelectFrom+`
		 JOIN case_findings cf ON cf.workspace_id = c.workspace_id AND cf.case_id = c.id
		 WHERE cf.workspace_id = ? AND cf.finding_id = ? AND cf.active = 1
		   AND c.closed_ms IS NULL AND c.detached_ms IS NULL
		 ORDER BY c.updated_ms DESC LIMIT 1`, workspaceID, findingID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *SQLiteStore) GetHostCaseState(ctx context.Context, workspaceID, hostID string) (*models.HostCaseState, error) {
	var st models.HostCaseState
	var pending int
	err := s.reader().QueryRowContext(ctx,
		`SELECT workspace_id, id, revision, latest_snapshot_id, case_generation, case_pending, verification_snapshot_id, verification_case_gen, evidence_epoch FROM hosts WHERE workspace_id = ? AND id = ?`,
		workspaceID, hostID).Scan(&st.WorkspaceID, &st.HostID, &st.Revision, &st.LatestSnapshotID, &st.CaseGeneration, &pending, &st.VerificationSnapshotID, &st.VerificationCaseGen, &st.EvidenceEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	st.CasePending = pending != 0
	return &st, nil
}

func (s *SQLiteStore) ListPendingCaseHosts(ctx context.Context, limit int) ([]models.HostCaseState, error) {
	return s.ListHostsWithPendingCasesAfter(ctx, "", "", limit)
}

func (s *SQLiteStore) ListHostsWithPendingCasesAfter(ctx context.Context, afterWorkspaceID, afterHostID string, limit int) ([]store.PendingCaseHost, error) {
	return s.ListHostsWithPendingCasesAtAfter(ctx, afterWorkspaceID, afterHostID, time.Now().UTC().UnixMilli(), limit)
}

func pendingCaseHostsQuery(hasCursor bool) string {
	query := `WITH candidates(workspace_id, host_id) AS MATERIALIZED (
		SELECT workspace_id, id FROM hosts WHERE case_pending = 1
		UNION
		SELECT workspace_id, host_id FROM cases
		WHERE state = 'accepted_risk' AND closed_ms IS NULL AND detached_ms IS NULL AND accepted_until_ms IS NULL
		UNION
		SELECT workspace_id, host_id FROM cases
		WHERE state = 'accepted_risk' AND closed_ms IS NULL AND detached_ms IS NULL AND accepted_until_ms <= ?
	)
	SELECT h.workspace_id, h.id, h.revision, h.latest_snapshot_id, h.case_generation, h.case_pending,
		h.verification_snapshot_id, h.verification_case_gen, h.evidence_epoch
	FROM candidates cand
	CROSS JOIN hosts h ON h.workspace_id = cand.workspace_id AND h.id = cand.host_id`
	if hasCursor {
		query += ` WHERE (cand.workspace_id > ? OR (cand.workspace_id = ? AND cand.host_id > ?))`
	}
	query += ` ORDER BY h.workspace_id ASC, h.id ASC LIMIT ?`
	return query
}

func (s *SQLiteStore) ListHostsWithPendingCasesAtAfter(ctx context.Context, afterWorkspaceID, afterHostID string, nowMs int64, limit int) ([]store.PendingCaseHost, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	nowMs = caseNowMs(nowMs)
	hasCursor := afterWorkspaceID != "" || afterHostID != ""
	query := pendingCaseHostsQuery(hasCursor)
	args := []any{nowMs}
	if hasCursor {
		args = append(args, afterWorkspaceID, afterWorkspaceID, afterHostID)
	}
	args = append(args, limit)
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.PendingCaseHost{}
	for rows.Next() {
		var st models.HostCaseState
		var pending int
		if err := rows.Scan(&st.WorkspaceID, &st.HostID, &st.Revision, &st.LatestSnapshotID, &st.CaseGeneration, &pending, &st.VerificationSnapshotID, &st.VerificationCaseGen, &st.EvidenceEpoch); err != nil {
			return nil, err
		}
		st.CasePending = pending != 0
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SetHostEvidenceEpoch(ctx context.Context, workspaceID, hostID, epoch string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET evidence_epoch = ? WHERE workspace_id = ? AND id = ?`, epoch, workspaceID, hostID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) SaveSnapshotEvidenceMeta(ctx context.Context, meta models.SnapshotEvidenceMeta) error {
	if strings.TrimSpace(meta.WorkspaceID) == "" || strings.TrimSpace(meta.SnapshotID) == "" || strings.TrimSpace(meta.HostID) == "" {
		return fmt.Errorf("snapshot evidence meta requires workspace_id, snapshot_id, and host_id")
	}
	collectorsJSON := meta.CollectorsJSON
	if collectorsJSON == "" {
		collectorsJSON = "{}"
	}
	if !json.Valid([]byte(collectorsJSON)) {
		return fmt.Errorf("collectors_json is not valid json")
	}
	if len(collectorsJSON) > 16384 {
		return fmt.Errorf("collectors_json exceeds 16384 bytes")
	}
	createdMs := meta.CreatedMs
	if createdMs <= 0 {
		createdMs = time.Now().UTC().UnixMilli()
	}
	osvFailed := boolInt(meta.OSVFailed)
	osvRecorded := boolInt(meta.OSVOutcomeRecorded)
	collectedAtPresent := boolInt(meta.CollectedAtPresent)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, osv_failed, osv_recorded, collected_at_present, created_ms)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, snapshot_id) DO UPDATE SET
			host_id = excluded.host_id,
			evidence_epoch = excluded.evidence_epoch,
			collectors_json = excluded.collectors_json,
			osv_failed = excluded.osv_failed,
			osv_recorded = excluded.osv_recorded,
			collected_at_present = excluded.collected_at_present`,
		meta.WorkspaceID, meta.SnapshotID, meta.HostID, meta.EvidenceEpoch, collectorsJSON, osvFailed, osvRecorded, collectedAtPresent, createdMs)
	return err
}

func (s *SQLiteStore) UpdateSnapshotEvidenceOSVFailed(ctx context.Context, workspaceID, snapshotID string, osvFailed bool) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_evidence_meta SET osv_failed = ?, osv_recorded = 1 WHERE workspace_id = ? AND snapshot_id = ?`,
		boolInt(osvFailed), workspaceID, snapshotID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error) {
	var meta models.SnapshotEvidenceMeta
	var osvFailed, osvRecorded, collectedAtPresent int
	err := s.reader().QueryRowContext(ctx,
		`SELECT workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, osv_failed, osv_recorded, collected_at_present, created_ms
		 FROM snapshot_evidence_meta WHERE workspace_id = ? AND snapshot_id = ?`,
		workspaceID, snapshotID).Scan(&meta.WorkspaceID, &meta.SnapshotID, &meta.HostID, &meta.EvidenceEpoch,
		&meta.CollectorsJSON, &osvFailed, &osvRecorded, &collectedAtPresent, &meta.CreatedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	meta.OSVFailed = osvFailed != 0
	meta.OSVOutcomeRecorded = osvRecorded != 0
	meta.CollectedAtPresent = collectedAtPresent != 0
	return &meta, nil
}

func validateCaseHashes(c models.Case, existing *models.Case) ([]byte, error) {
	if len(c.CaseKey) == 0 && existing != nil {
		// keep existing key
	} else if len(c.CaseKey) != 32 {
		return nil, fmt.Errorf("case_key must be 32 bytes")
	}
	memberHash := c.MemberHash
	if len(memberHash) == 0 && existing != nil {
		memberHash = existing.MemberHash
	}
	if len(memberHash) != 32 {
		return nil, fmt.Errorf("member_hash must be 32 bytes")
	}
	return memberHash, nil
}

func encodeCaseTarget(c models.Case, existing string) (string, error) {
	raw := c.TargetJSON
	if raw == "" {
		if c.Target != (models.CaseTarget{}) {
			b, err := json.Marshal(c.Target)
			if err != nil {
				return "", err
			}
			raw = string(b)
		} else if existing != "" {
			raw = existing
		} else {
			b, err := json.Marshal(c.Target)
			if err != nil {
				return "", err
			}
			raw = string(b)
		}
	}
	if !json.Valid([]byte(raw)) {
		return "", fmt.Errorf("target_json is not valid json")
	}
	if len(raw) > models.MaxCaseTargetJSONBytes {
		return "", fmt.Errorf("target_json exceeds %d bytes", models.MaxCaseTargetJSONBytes)
	}
	return raw, nil
}

func encodeCaseDeliveryState(c models.Case, existing string) (string, error) {
	raw := c.DeliveryStateJSON
	if raw == "" && c.DeliveryState != nil {
		b, err := json.Marshal(c.DeliveryState)
		if err != nil {
			return "", err
		}
		raw = string(b)
	}
	if raw == "" {
		if existing != "" {
			raw = existing
		} else {
			raw = "{}"
		}
	}
	if !json.Valid([]byte(raw)) {
		return "", fmt.Errorf("delivery_state_json is not valid json")
	}
	if len(raw) > models.MaxCaseDeliveryStateJSONBytes {
		return "", fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
	}
	return raw, nil
}

func upsertReconciledCaseTx(ctx context.Context, conn *sql.Conn, workspaceID, hostID string, c models.Case, nowMs int64) (string, error) {
	if c.Kind == "" {
		c.Kind = models.CaseKindFallback
	}
	if !models.ValidCaseKind(c.Kind) {
		return "", fmt.Errorf("invalid case kind %q", c.Kind)
	}
	if c.State != "" && !models.ValidCaseState(c.State) {
		return "", fmt.Errorf("invalid case state %q", c.State)
	}
	if c.State == models.CaseStateVerified || c.ResolutionKind == models.CaseResolutionVerified {
		return "", store.ErrInvalidTransition
	}

	var existing *models.Case
	if c.Version > 0 {
		if c.ID == "" {
			return "", store.ErrStaleCaseVersion
		}
		loaded, err := loadCaseByIDTx(ctx, conn, workspaceID, c.ID)
		if errors.Is(err, store.ErrNotFound) {
			return "", store.ErrStaleCaseVersion
		}
		if err != nil {
			return "", err
		}
		if loaded.ClosedMs != nil || loaded.DetachedMs != nil || loaded.HostID != hostID || loaded.Version != c.Version {
			return "", store.ErrStaleCaseVersion
		}
		existing = &loaded
	} else if c.Version < 0 {
		return "", store.ErrStaleCaseVersion
	} else {
		if c.ID != "" {
			var exists int
			if err := conn.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM cases WHERE workspace_id = ? AND id = ? AND closed_ms IS NULL AND detached_ms IS NULL)`,
				workspaceID, c.ID).Scan(&exists); err != nil {
				return "", err
			}
			if exists == 1 {
				return "", store.ErrStaleCaseVersion
			}
		}
		if len(c.CaseKey) > 0 {
			var exists int
			if err := conn.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM cases WHERE workspace_id = ? AND case_key = ? AND closed_ms IS NULL AND detached_ms IS NULL)`,
				workspaceID, c.CaseKey).Scan(&exists); err != nil {
				return "", err
			}
			if exists == 1 {
				return "", store.ErrStaleCaseVersion
			}
		}
	}

	memberHash, err := validateCaseHashes(c, existing)
	if err != nil {
		return "", err
	}

	if existing != nil {
		targetJSON, err := encodeCaseTarget(c, existing.TargetJSON)
		if err != nil {
			return "", err
		}
		severity := c.Severity
		if severity == "" {
			severity = existing.Severity
		}
		lastSeen := c.LastSeenMs
		if lastSeen <= 0 {
			lastSeen = nowMs
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE cases SET target_json = ?, severity = ?, version = version + 1,
			 member_hash = ?, updated_ms = ?, last_seen_ms = ?,
			 state = CASE WHEN state = 'accepted_risk' AND (accepted_until_ms IS NULL OR accepted_until_ms <= ?) THEN 'open' ELSE state END,
			 accepted_until_ms = CASE WHEN state = 'accepted_risk' AND (accepted_until_ms IS NULL OR accepted_until_ms <= ?) THEN NULL ELSE accepted_until_ms END
			 WHERE workspace_id = ? AND id = ? AND version = ? AND closed_ms IS NULL AND detached_ms IS NULL`,
			targetJSON, string(severity), memberHash, nowMs, lastSeen, nowMs, nowMs,
			workspaceID, existing.ID, c.Version)
		if err != nil {
			return "", mapConflict(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", store.ErrStaleCaseVersion
		}
		return existing.ID, nil
	}

	targetJSON, err := encodeCaseTarget(c, "")
	if err != nil {
		return "", err
	}
	deliveryJSON, err := encodeCaseDeliveryState(c, "")
	if err != nil {
		return "", err
	}
	caseID := c.ID
	if caseID == "" {
		caseID = id.New("case")
	}
	var maxEpisode int
	if err := conn.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(episode), 0) FROM cases WHERE workspace_id = ? AND case_key = ?`,
		workspaceID, c.CaseKey).Scan(&maxEpisode); err != nil {
		return "", err
	}
	episode := maxEpisode + 1
	state := c.State
	if state == "" {
		state = models.CaseStateOpen
	}
	createdMs := c.CreatedMs
	if createdMs <= 0 {
		createdMs = nowMs
	}
	lastSeen := c.LastSeenMs
	if lastSeen <= 0 {
		lastSeen = nowMs
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash,
		 created_ms, updated_ms, last_seen_ms, acknowledged_by, acknowledged_ms, active_change_id, blocked_reason,
		 accepted_until_ms, resolution_kind, resolution_reason, closed_ms, detached_ms, delivery_state_json, open_notified, open_notified_severity)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
		workspaceID, caseID, hostID, c.CaseKey, episode, string(c.Kind), targetJSON, string(state), string(c.Severity), 1,
		memberHash, createdMs, nowMs, lastSeen, nullableString(c.AcknowledgedBy), nullableInt64Ptr(c.AcknowledgedMs),
		nullableString(c.ActiveChangeID), nullableString(c.BlockedReason), nullableInt64Ptr(c.AcceptedUntilMs),
		nullableString(c.ResolutionKind), nullableString(c.ResolutionReason), deliveryJSON, c.OpenNotified, string(c.OpenNotifiedSeverity)); err != nil {
		return "", mapConflict(err)
	}
	return caseID, nil
}
func syncCaseFindingsTx(ctx context.Context, conn *sql.Conn, workspaceID, caseID string, findings []models.CaseFinding, nowMs int64) error {
	var exists int
	if err := conn.QueryRowContext(ctx, `SELECT 1 FROM cases WHERE workspace_id = ? AND id = ?`, workspaceID, caseID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`UPDATE case_findings SET active = 0 WHERE workspace_id = ? AND case_id = ? AND active = 1`, workspaceID, caseID); err != nil {
		return err
	}
	for _, f := range findings {
		if len(f.TargetHash) != 32 {
			return fmt.Errorf("case finding target_hash must be 32 bytes")
		}
		if len(f.EvidenceHash) != 0 && len(f.EvidenceHash) != 32 {
			return fmt.Errorf("case finding evidence_hash must be 32 bytes")
		}
		firstSeen := f.FirstSeenMs
		if firstSeen <= 0 {
			firstSeen = nowMs
		}
		lastSeen := f.LastSeenMs
		if lastSeen <= 0 {
			lastSeen = nowMs
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE case_findings SET active = 0 WHERE workspace_id = ? AND finding_id = ? AND active = 1 AND NOT (case_id = ?)`,
			workspaceID, f.FindingID, caseID); err != nil {
			return err
		}
		var evidenceHash any
		if len(f.EvidenceHash) == 32 {
			evidenceHash = f.EvidenceHash
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash,
			 first_seen_ms, last_seen_ms, active, evidence_hash)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
			 ON CONFLICT(workspace_id, case_id, finding_id) DO UPDATE SET
			 fingerprint = excluded.fingerprint,
			 rule_id = excluded.rule_id,
			 category = excluded.category,
			 target_hash = excluded.target_hash,
			 last_seen_ms = excluded.last_seen_ms,
			 active = 1,
			 evidence_hash = excluded.evidence_hash`,
			workspaceID, caseID, f.FindingID, f.Fingerprint, f.RuleID, string(f.Category), f.TargetHash,
			firstSeen, lastSeen, evidenceHash); err != nil {
			return mapConflict(err)
		}
	}
	return nil
}

func insertOutboxTx(ctx context.Context, exec execer, item models.DeliveryOutboxItem, workspaceFallback string, now time.Time) error {
	if item.WorkspaceID == "" {
		item.WorkspaceID = workspaceFallback
	}
	if item.WorkspaceID != workspaceFallback {
		return fmt.Errorf("delivery outbox item workspace %q does not match %q", item.WorkspaceID, workspaceFallback)
	}
	if item.ID == "" {
		item.ID = id.New("dlv")
	}
	if item.Status == "" {
		item.Status = models.DeliveryStatusPending
	}
	if item.MaxAttempts <= 0 {
		item.MaxAttempts = 5
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = now
	}
	if item.NextAttemptAt.IsZero() {
		item.NextAttemptAt = item.CreatedAt
	}
	_, err := exec.ExecContext(ctx,
		`INSERT INTO delivery_outbox (`+deliveryColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(workspace_id, kind, dedupe_key) WHERE dedupe_key <> '' DO NOTHING`,
		item.ID, item.WorkspaceID, item.Kind, item.DedupeKey, item.PayloadJSON, item.Status, item.Attempts, item.MaxAttempts,
		formatTime(item.NextAttemptAt), timePtrParam(item.LeaseUntil), item.LastError, formatTime(item.CreatedAt),
		formatTime(item.UpdatedAt), timePtrParam(item.DeliveredAt))
	return err
}

func insertOutboxItemsTx(ctx context.Context, exec execer, items []models.DeliveryOutboxItem, workspaceID string, nowMs int64) error {
	if len(items) == 0 {
		return nil
	}
	now := time.UnixMilli(caseNowMs(nowMs)).UTC()
	for _, item := range items {
		if err := insertOutboxTx(ctx, exec, item, workspaceID, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) ApplyHostCaseReconciliation(ctx context.Context, update store.CaseReconcileHostUpdate) error {
	if update.WorkspaceID == "" || update.HostID == "" {
		return fmt.Errorf("workspace_id and host_id are required")
	}
	nowMs := caseNowMs(update.NowMs)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var revision, generation int64
		var verificationSnapshot, latestSnapshot string
		err := conn.QueryRowContext(ctx,
			`SELECT revision, case_generation, verification_snapshot_id, latest_snapshot_id FROM hosts WHERE workspace_id = ? AND id = ?`,
			update.WorkspaceID, update.HostID).Scan(&revision, &generation, &verificationSnapshot, &latestSnapshot)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		snapshotOK := verificationSnapshot == update.ExpectedSnapshotID
		if !snapshotOK && verificationSnapshot == "" && latestSnapshot == update.ExpectedSnapshotID {
			snapshotOK = true
		}
		if revision != update.ExpectedHostRevision || generation != update.ExpectedCaseGeneration || !snapshotOK {
			return store.ErrStaleRevision
		}
		if update.ExpectedActiveCaseVersions != nil {
			rows, err := conn.QueryContext(ctx,
				`SELECT id, version FROM cases WHERE workspace_id = ? AND host_id = ? AND closed_ms IS NULL AND detached_ms IS NULL`,
				update.WorkspaceID, update.HostID)
			if err != nil {
				return err
			}
			active := map[string]int64{}
			for rows.Next() {
				var caseID string
				var version int64
				if err := rows.Scan(&caseID, &version); err != nil {
					rows.Close()
					return err
				}
				active[caseID] = version
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if len(active) != len(update.ExpectedActiveCaseVersions) {
				return store.ErrStaleCaseVersion
			}
			for caseID, version := range update.ExpectedActiveCaseVersions {
				got, ok := active[caseID]
				if !ok || got != version {
					return store.ErrStaleCaseVersion
				}
			}
		}
		for _, caseID := range update.RetireVerifiedCaseIDs {
			res, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, resolution_kind = ?, closed_ms = ?, updated_ms = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND state = ? AND closed_ms IS NULL AND detached_ms IS NULL`,
				string(models.CaseStateClosed), models.CaseResolutionVerified, nowMs, nowMs,
				update.WorkspaceID, caseID, string(models.CaseStateVerified))
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrStaleCaseVersion
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE case_findings SET active = 0 WHERE workspace_id = ? AND case_id = ?`,
				update.WorkspaceID, caseID); err != nil {
				return err
			}
		}
		for _, c := range update.UpsertCases {
			if _, err := upsertReconciledCaseTx(ctx, conn, update.WorkspaceID, update.HostID, c, nowMs); err != nil {
				return err
			}
		}
		caseIDs := make([]string, 0, len(update.CaseFindings))
		for caseID := range update.CaseFindings {
			caseIDs = append(caseIDs, caseID)
		}
		sort.Strings(caseIDs)
		for _, caseID := range caseIDs {
			if err := syncCaseFindingsTx(ctx, conn, update.WorkspaceID, caseID, update.CaseFindings[caseID], nowMs); err != nil {
				return err
			}
		}
		for _, caseID := range update.DeactivateCaseIDs {
			if _, err := conn.ExecContext(ctx,
				`UPDATE case_findings SET active = 0 WHERE workspace_id = ? AND case_id = ?`, update.WorkspaceID, caseID); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, closed_ms = ?, updated_ms = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND closed_ms IS NULL AND detached_ms IS NULL`,
				string(models.CaseStateClosed), nowMs, nowMs, update.WorkspaceID, caseID); err != nil {
				return err
			}
		}
		for _, blocked := range update.BlockedUpdates {
			if blocked.ExpectedVersion < 1 || strings.TrimSpace(blocked.ActiveChangeID) == "" {
				return store.ErrStaleCaseVersion
			}
			c, err := loadCaseByIDTx(ctx, conn, update.WorkspaceID, blocked.CaseID)
			if err != nil {
				return err
			}
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return store.ErrCaseDetached
			}
			if c.Version != blocked.ExpectedVersion {
				return store.ErrStaleCaseVersion
			}
			updatedMs := blocked.UpdatedMs
			if updatedMs <= 0 {
				updatedMs = nowMs
			}
			res, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = 'verification_blocked', blocked_reason = ?, updated_ms = ?, version = version + 1
				 WHERE workspace_id = ? AND host_id = ? AND id = ? AND active_change_id = ? AND version = ?
				   AND closed_ms IS NULL AND detached_ms IS NULL AND state IN ('deployed', 'verification_blocked')`,
				nullableString(blocked.Reason), updatedMs, update.WorkspaceID, update.HostID, blocked.CaseID,
				blocked.ActiveChangeID, blocked.ExpectedVersion)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrStaleCaseVersion
			}
		}
		if err := insertOutboxItemsTx(ctx, conn, update.OutboxItems, update.WorkspaceID, nowMs); err != nil {
			return err
		}
		for _, item := range update.OutboxItems {
			if item.Kind != models.DeliveryKindCaseOpened {
				continue
			}
			var payload struct {
				CaseID       string          `json:"case_id"`
				OpenSeverity models.Severity `json:"open_severity"`
			}
			if strings.TrimSpace(item.PayloadJSON) != "" {
				if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
					return err
				}
			}
			caseID := payload.CaseID
			if caseID == "" {
				if raw, ok := strings.CutPrefix(item.DedupeKey, "case_opened:"); ok && raw != "" {
					caseID, _, _ = strings.Cut(raw, ":severity:")
				}
			}
			if caseID == "" {
				continue
			}
			var currentSeverity models.Severity
			err := conn.QueryRowContext(ctx,
				`SELECT open_notified_severity FROM cases WHERE workspace_id = ? AND id = ?`,
				update.WorkspaceID, caseID).Scan(&currentSeverity)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			nextSeverity := currentSeverity
			if payload.OpenSeverity != "" && models.SeverityRank(payload.OpenSeverity) > models.SeverityRank(currentSeverity) {
				nextSeverity = payload.OpenSeverity
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET open_notified = 1, open_notified_severity = ? WHERE workspace_id = ? AND id = ?`,
				string(nextSeverity), update.WorkspaceID, caseID); err != nil {
				return err
			}
		}
		if update.ClearCasePending {
			if _, err := conn.ExecContext(ctx,
				`UPDATE hosts SET case_pending = 0 WHERE workspace_id = ? AND id = ? AND case_generation = ?`,
				update.WorkspaceID, update.HostID, update.ExpectedCaseGeneration); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) AcknowledgeCase(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	nowMs := caseNowMs(params.NowMs)
	var result models.Case
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		c, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		if c.ClosedMs != nil || c.DetachedMs != nil {
			return store.ErrCaseDetached
		}
		if c.Version != params.ExpectedCaseVersion {
			return store.ErrStaleCaseVersion
		}
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
			return store.ErrInvalidTransition
		}
		if c.State != models.CaseStateOpen && c.State != models.CaseStateInvestigating {
			if c.State == models.CaseStateInvestigating && c.AcknowledgedBy == params.Actor {
				result = c
				return nil
			}
			return store.ErrInvalidTransition
		}
		if c.AcknowledgedBy == params.Actor && c.State == models.CaseStateInvestigating {
			result = c
			return nil
		}
		deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "acknowledge", nowMs)
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE cases SET state = ?, acknowledged_by = ?, acknowledged_ms = ?, updated_ms = ?, delivery_state_json = ?, version = version + 1
			 WHERE workspace_id = ? AND id = ? AND version = ?`,
			string(models.CaseStateInvestigating), params.Actor, nowMs, nowMs, deliveryJSON, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
			return err
		}
		outboxItems := appendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem)
		if err := insertOutboxItemsTx(ctx, conn, outboxItems, params.WorkspaceID, nowMs); err != nil {
			return err
		}
		loaded, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		result = loaded
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) ResolveCaseManual(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	if !models.ValidManualResolutionKind(params.ResolutionKind) {
		return nil, fmt.Errorf("%w: invalid resolution kind %q", store.ErrInvalidTransition, params.ResolutionKind)
	}
	nowMs := caseNowMs(params.NowMs)
	var result models.Case
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		c, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
			return store.ErrInvalidTransition
		}
		if c.ClosedMs != nil || c.DetachedMs != nil {
			return store.ErrCaseDetached
		}
		if c.Version != params.ExpectedCaseVersion {
			return store.ErrStaleCaseVersion
		}
		if !models.IsActiveCaseState(c.State) {
			return store.ErrInvalidTransition
		}
		deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "resolve", nowMs)
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE cases SET state = ?, resolution_kind = ?, resolution_reason = ?, closed_ms = ?, updated_ms = ?, delivery_state_json = ?, version = version + 1
			 WHERE workspace_id = ? AND id = ? AND version = ?`,
			string(models.CaseStateClosed), params.ResolutionKind, params.Reason, nowMs, nowMs, deliveryJSON, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
			return err
		}
		outboxItems := appendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem)
		if err := insertOutboxItemsTx(ctx, conn, outboxItems, params.WorkspaceID, nowMs); err != nil {
			return err
		}
		loaded, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		result = loaded
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) AcceptCaseRisk(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	if params.AcceptedUntilMs == nil || *params.AcceptedUntilMs <= caseNowMs(params.NowMs) {
		return nil, fmt.Errorf("%w: accepted_until_ms must be in the future", store.ErrInvalidTransition)
	}
	nowMs := caseNowMs(params.NowMs)
	var result models.Case
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		c, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		if c.ClosedMs != nil || c.DetachedMs != nil {
			return store.ErrCaseDetached
		}
		if c.Version != params.ExpectedCaseVersion {
			return store.ErrStaleCaseVersion
		}
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
			return store.ErrInvalidTransition
		}
		if !models.IsActiveCaseState(c.State) {
			return store.ErrInvalidTransition
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE cases SET state = ?, accepted_until_ms = ?, resolution_reason = ?, updated_ms = ?, version = version + 1
			 WHERE workspace_id = ? AND id = ? AND version = ?`,
			string(models.CaseStateAcceptedRisk), *params.AcceptedUntilMs, params.Reason, nowMs, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
			return err
		}
		if err := insertOutboxItemsTx(ctx, conn, params.OutboxItems, params.WorkspaceID, nowMs); err != nil {
			return err
		}
		loaded, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		result = loaded
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func scanCaseChange(row rowScanner) (models.CaseChange, error) {
	var ch models.CaseChange
	var kind, phase string
	var artifact, baselineSnapshot, predicates sql.NullString
	var deployedMs, deploymentRevision, predicateVersion sql.NullInt64
	var baselineMemberHash []byte
	err := row.Scan(&ch.WorkspaceID, &ch.ID, &ch.CaseID, &ch.IdempotencyKey, &ch.RequestHash, &kind,
		&ch.RepositoryRef, &ch.ChangeRef, &ch.CommitDigest, &artifact, &phase, &ch.ActorKind, &ch.ActorID,
		&ch.CreatedMs, &deployedMs, &deploymentRevision, &baselineSnapshot, &baselineMemberHash, &predicateVersion, &predicates)
	if err != nil {
		return ch, err
	}
	ch.Kind = models.CaseChangeKind(kind)
	ch.ArtifactDigest = artifact.String
	ch.Phase = models.CaseChangePhase(phase)
	ch.DeployedMs = nullInt64Ptr(deployedMs)
	ch.DeploymentRevision = nullInt64Ptr(deploymentRevision)
	ch.BaselineSnapshotID = baselineSnapshot.String
	if len(baselineMemberHash) > 0 {
		ch.BaselineMemberHash = baselineMemberHash
	}
	if predicateVersion.Valid {
		v := int(predicateVersion.Int64)
		ch.PredicateVersion = &v
	}
	ch.PredicatesJSON = predicates.String
	return ch, nil
}

func caseChangeRequestMatches(ch, other models.CaseChange) bool {
	if len(ch.RequestHash) != len(other.RequestHash) || !bytes.Equal(ch.RequestHash, other.RequestHash) {
		return false
	}
	return ch.Kind == other.Kind && ch.RepositoryRef == other.RepositoryRef && ch.ChangeRef == other.ChangeRef &&
		ch.CommitDigest == other.CommitDigest && ch.ArtifactDigest == other.ArtifactDigest &&
		ch.Phase == other.Phase && ch.ActorKind == other.ActorKind && ch.ActorID == other.ActorID
}

func caseKindPredicateFamily(kind models.CaseKind) string {
	switch kind {
	case models.CaseKindPackage:
		return "package"
	case models.CaseKindContainerPackage:
		return "container_package"
	case models.CaseKindPort:
		return "port"
	case models.CaseKindSSH:
		return "ssh"
	case models.CaseKindTLS:
		return "tls"
	default:
		return "fallback"
	}
}

func validateDeployedCaseChangeTx(ctx context.Context, conn *sql.Conn, params store.RecordCaseChangeParams, c models.Case, ch *models.CaseChange) error {
	if params.ExpectedCaseGeneration < 1 {
		return fmt.Errorf("%w: expected_case_generation must be >= 1", store.ErrInvalidTransition)
	}
	if strings.TrimSpace(params.NewEvidenceEpoch) == "" {
		return fmt.Errorf("%w: new_evidence_epoch is required", store.ErrInvalidTransition)
	}
	if ch.DeploymentRevision == nil || *ch.DeploymentRevision < 1 {
		return fmt.Errorf("%w: deployment_revision must be >= 1", store.ErrInvalidTransition)
	}
	if strings.TrimSpace(ch.BaselineSnapshotID) == "" {
		return fmt.Errorf("%w: baseline_snapshot_id is required", store.ErrInvalidTransition)
	}
	if len(ch.BaselineMemberHash) != 32 {
		return fmt.Errorf("%w: baseline_member_hash is required", store.ErrInvalidTransition)
	}
	if ch.PredicateVersion == nil || *ch.PredicateVersion != 1 {
		return fmt.Errorf("%w: predicate_version must be 1", store.ErrInvalidTransition)
	}
	if strings.TrimSpace(ch.PredicatesJSON) == "" || len(ch.PredicatesJSON) > models.MaxCasePredicatesJSONBytes || !json.Valid([]byte(ch.PredicatesJSON)) {
		return fmt.Errorf("%w: predicates_json is invalid or too large", store.ErrInvalidTransition)
	}
	var set models.FrozenPredicateSet
	if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
		return fmt.Errorf("%w: predicates_json is invalid", store.ErrInvalidTransition)
	}
	if set.Version != *ch.PredicateVersion || set.CaseKind != c.Kind || len(set.Predicates) == 0 {
		return fmt.Errorf("%w: frozen predicate set does not match case", store.ErrInvalidTransition)
	}
	expectedFamily := caseKindPredicateFamily(c.Kind)
	for _, pred := range set.Predicates {
		if strings.TrimSpace(pred.ID) == "" {
			return fmt.Errorf("%w: predicate id is required", store.ErrInvalidTransition)
		}
		if pred.Family != expectedFamily {
			return fmt.Errorf("%w: predicate family %q does not match case kind %q", store.ErrInvalidTransition, pred.Family, c.Kind)
		}
	}
	if !bytes.Equal(ch.BaselineMemberHash, c.MemberHash) {
		return store.ErrStaleCaseVersion
	}
	var hostRev, caseGen int64
	var latestSnap, hostEpoch string
	err := conn.QueryRowContext(ctx,
		`SELECT revision, latest_snapshot_id, case_generation, evidence_epoch FROM hosts WHERE workspace_id = ? AND id = ?`,
		params.WorkspaceID, c.HostID).Scan(&hostRev, &latestSnap, &caseGen, &hostEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if hostRev != *ch.DeploymentRevision || latestSnap != ch.BaselineSnapshotID {
		return store.ErrStaleRevision
	}
	if caseGen != params.ExpectedCaseGeneration {
		return store.ErrStaleRevision
	}
	if params.NewEvidenceEpoch == hostEpoch {
		return fmt.Errorf("%w: new_evidence_epoch reuses current epoch", store.ErrConflict)
	}
	var reused bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM case_changes cc JOIN cases c ON c.workspace_id = cc.workspace_id AND c.id = cc.case_id
		WHERE cc.workspace_id = ?1 AND c.host_id = ?2 AND cc.deployment_epoch = ?3
	) OR EXISTS(SELECT 1 FROM snapshot_evidence_meta WHERE workspace_id = ?1 AND host_id = ?2 AND evidence_epoch = ?3)`,
		params.WorkspaceID, c.HostID, params.NewEvidenceEpoch).Scan(&reused); err != nil {
		return err
	}
	if reused {
		return fmt.Errorf("%w: new_evidence_epoch reuses historical epoch", store.ErrConflict)
	}
	rows, err := conn.QueryContext(ctx,
		`SELECT finding_id FROM case_findings WHERE workspace_id = ? AND case_id = ? AND active = 1`,
		params.WorkspaceID, params.CaseID)
	if err != nil {
		return err
	}
	active := map[string]bool{}
	for rows.Next() {
		var fid string
		if err := rows.Scan(&fid); err != nil {
			rows.Close()
			return err
		}
		active[fid] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(active) == 0 {
		return fmt.Errorf("%w: case has no active findings", store.ErrStaleCaseVersion)
	}
	covered := map[string]bool{}
	for _, pred := range set.Predicates {
		if pred.FindingID == "" {
			continue
		}
		if !active[pred.FindingID] {
			return store.ErrStaleCaseVersion
		}
		covered[pred.FindingID] = true
	}
	for fid := range active {
		if !covered[fid] {
			return store.ErrStaleCaseVersion
		}
	}
	return nil
}

func (s *SQLiteStore) RecordCaseChange(ctx context.Context, params store.RecordCaseChangeParams) (*store.RecordCaseChangeResult, error) {
	nowMs := caseNowMs(params.NowMs)
	ch := params.Change
	if ch.ID == "" {
		ch.ID = id.New("chg")
	}
	if ch.CreatedMs <= 0 {
		ch.CreatedMs = nowMs
	}
	if len(ch.RequestHash) != 32 {
		return nil, fmt.Errorf("request_hash must be 32 bytes")
	}
	if strings.TrimSpace(ch.IdempotencyKey) == "" {
		return nil, fmt.Errorf("idempotency_key is required")
	}
	if !models.ValidCaseChangeKind(ch.Kind) {
		return nil, fmt.Errorf("invalid change kind %q", ch.Kind)
	}
	if !models.ValidCaseChangePhase(ch.Phase) {
		return nil, fmt.Errorf("invalid change phase %q", ch.Phase)
	}
	if !models.ValidCommitDigest(ch.CommitDigest) {
		return nil, fmt.Errorf("invalid commit digest %q", ch.CommitDigest)
	}
	if !models.ValidArtifactDigest(ch.ArtifactDigest) {
		return nil, fmt.Errorf("invalid artifact digest %q", ch.ArtifactDigest)
	}
	if len(ch.BaselineMemberHash) != 0 && len(ch.BaselineMemberHash) != 32 {
		return nil, fmt.Errorf("baseline_member_hash must be 32 bytes")
	}
	if ch.PredicatesJSON != "" {
		if !json.Valid([]byte(ch.PredicatesJSON)) || len(ch.PredicatesJSON) > models.MaxCasePredicatesJSONBytes {
			return nil, fmt.Errorf("predicates_json is invalid or too large")
		}
	}
	var result store.RecordCaseChangeResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		c, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		existing, err := scanCaseChange(conn.QueryRowContext(ctx,
			`SELECT `+caseChangeColumns+` FROM case_changes WHERE workspace_id = ? AND case_id = ? AND idempotency_key = ?`,
			params.WorkspaceID, params.CaseID, ch.IdempotencyKey))
		if err == nil {
			if !bytes.Equal(existing.RequestHash, params.Change.RequestHash) {
				return store.ErrIdempotencyConflict
			}
			epoch, err := hostEvidenceEpochTx(ctx, conn, params.WorkspaceID, c.HostID)
			if err != nil {
				return err
			}
			result = store.RecordCaseChangeResult{Case: c, Change: existing, IdempotentHit: true, EvidenceEpoch: epoch}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
			return store.ErrInvalidTransition
		}
		if c.ClosedMs != nil || c.DetachedMs != nil {
			return store.ErrCaseDetached
		}
		if c.Version != params.ExpectedCaseVersion {
			return store.ErrStaleCaseVersion
		}
		var deploymentEpoch string
		if ch.Phase == models.CaseChangePhaseDeployed {
			if err := validateDeployedCaseChangeTx(ctx, conn, params, c, &ch); err != nil {
				return err
			}
			deploymentEpoch = params.NewEvidenceEpoch
		}
		if ch.Phase == models.CaseChangePhaseDeployed && ch.DeployedMs == nil {
			ms := nowMs
			ch.DeployedMs = &ms
		}
		ch.WorkspaceID = params.WorkspaceID
		ch.CaseID = params.CaseID

		var deployedMs any
		if ch.DeployedMs != nil {
			deployedMs = *ch.DeployedMs
		}
		var deploymentRev any
		if ch.DeploymentRevision != nil {
			deploymentRev = *ch.DeploymentRevision
		}
		var predicateVersion any
		if ch.PredicateVersion != nil {
			predicateVersion = *ch.PredicateVersion
		}
		var baselineHash any
		if len(ch.BaselineMemberHash) == 32 {
			baselineHash = ch.BaselineMemberHash
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO case_changes(workspace_id, id, case_id, idempotency_key, request_hash, kind, repository_ref, change_ref,
			 commit_digest, artifact_digest, phase, actor_kind, actor_id, created_ms, deployed_ms, deployment_revision,
			 baseline_snapshot_id, baseline_member_hash, predicate_version, predicates_json, deployment_epoch)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			params.WorkspaceID, ch.ID, params.CaseID, ch.IdempotencyKey, ch.RequestHash, string(ch.Kind), ch.RepositoryRef,
			ch.ChangeRef, ch.CommitDigest, nullableString(ch.ArtifactDigest), string(ch.Phase), ch.ActorKind, ch.ActorID,
			ch.CreatedMs, deployedMs, deploymentRev, nullableString(ch.BaselineSnapshotID), baselineHash,
			predicateVersion, nullableString(ch.PredicatesJSON), deploymentEpoch); err != nil {
			return mapConflict(err)
		}

		epoch, err := hostEvidenceEpochTx(ctx, conn, params.WorkspaceID, c.HostID)
		if err != nil {
			return err
		}
		if ch.Phase != models.CaseChangePhaseSuperseded {
			if _, err := conn.ExecContext(ctx,
				`UPDATE case_changes SET phase = ? WHERE workspace_id = ? AND case_id = ? AND id <> ? AND phase <> ?`,
				string(models.CaseChangePhaseSuperseded), params.WorkspaceID, params.CaseID, ch.ID, string(models.CaseChangePhaseSuperseded)); err != nil {
				return err
			}
			state := string(models.CaseStateChangeProposed)
			if ch.Phase == models.CaseChangePhaseDeployed {
				state = string(models.CaseStateDeployed)
				if _, err := conn.ExecContext(ctx,
					`UPDATE hosts SET evidence_epoch = ? WHERE workspace_id = ? AND id = ?`,
					params.NewEvidenceEpoch, params.WorkspaceID, c.HostID); err != nil {
					return err
				}
				epoch = params.NewEvidenceEpoch
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, active_change_id = ?, blocked_reason = NULL, updated_ms = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND version = ?`,
				state, ch.ID, nowMs, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
				return err
			}
		}
		loaded, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		result = store.RecordCaseChangeResult{Case: loaded, Change: ch, EvidenceEpoch: epoch}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func hostEvidenceEpochTx(ctx context.Context, q rowQuerier, workspaceID, hostID string) (string, error) {
	var epoch string
	err := q.QueryRowContext(ctx, `SELECT evidence_epoch FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return epoch, err
}

func (s *SQLiteStore) ListCaseChanges(ctx context.Context, workspaceID, caseID string) ([]models.CaseChange, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes WHERE workspace_id = ? AND case_id = ? ORDER BY created_ms DESC, id ASC`,
		workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.CaseChange{}
	for rows.Next() {
		ch, err := scanCaseChange(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetCaseChange(ctx context.Context, workspaceID, changeID string) (*models.CaseChange, error) {
	ch, err := scanCaseChange(s.reader().QueryRowContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes WHERE workspace_id = ? AND id = ?`, workspaceID, changeID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *SQLiteStore) GetCaseChangeByIdempotencyKey(ctx context.Context, workspaceID, caseID, idempotencyKey string) (*models.CaseChange, error) {
	ch, err := scanCaseChange(s.reader().QueryRowContext(ctx,
		`SELECT `+caseChangeColumns+` FROM case_changes WHERE workspace_id = ? AND case_id = ? AND idempotency_key = ?`,
		workspaceID, caseID, idempotencyKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *SQLiteStore) UpdateCaseDeliveryState(ctx context.Context, workspaceID, caseID, channelID string, state models.CaseChannelDeliveryState) error {
	if strings.TrimSpace(channelID) == "" {
		return fmt.Errorf("channel id is required")
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var raw string
		err := conn.QueryRowContext(ctx,
			`SELECT delivery_state_json FROM cases WHERE workspace_id = ? AND id = ?`, workspaceID, caseID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		states := map[string]models.CaseChannelDeliveryState{}
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &states)
		}
		if states == nil {
			states = map[string]models.CaseChannelDeliveryState{}
		}
		if existing, ok := states[channelID]; ok {
			if existing.TriggerAttempted {
				state.TriggerAttempted = true
			}
			if existing.Triggered {
				state.Triggered = true
			}
			if existing.Acknowledged {
				state.Acknowledged = true
			}
			if existing.Resolved {
				state.Resolved = true
			}
			if state.LastAction != existing.DesiredAction && caseAlertActionPriority(existing.DesiredAction) > caseAlertActionPriority(state.DesiredAction) {
				state.DesiredAction = existing.DesiredAction
			}
			if state.DedupKey == "" {
				state.DedupKey = existing.DedupKey
			}
		}
		states[channelID] = state
		b, err := json.Marshal(states)
		if err != nil {
			return err
		}
		if len(b) > models.MaxCaseDeliveryStateJSONBytes {
			return fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
		}
		_, err = conn.ExecContext(ctx,
			`UPDATE cases SET delivery_state_json = ?, updated_ms = ? WHERE workspace_id = ? AND id = ?`,
			string(b), time.Now().UTC().UnixMilli(), workspaceID, caseID)
		return err
	})
}

func (s *SQLiteStore) SetCaseChannelDesiredAction(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64) (models.CaseChannelDeliveryState, error) {
	return s.SetCaseChannelDesiredActionWithOutbox(ctx, workspaceID, caseID, channelID, desiredAction, dedupKey, nowMs, nil)
}

func (s *SQLiteStore) SetCaseChannelDesiredActionWithOutbox(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64, item *models.DeliveryOutboxItem) (models.CaseChannelDeliveryState, error) {
	if strings.TrimSpace(channelID) == "" {
		return models.CaseChannelDeliveryState{}, fmt.Errorf("channel id is required")
	}
	nowMs = caseNowMs(nowMs)
	var result models.CaseChannelDeliveryState
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var raw string
		err := conn.QueryRowContext(ctx,
			`SELECT delivery_state_json FROM cases WHERE workspace_id = ? AND id = ?`, workspaceID, caseID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		states := map[string]models.CaseChannelDeliveryState{}
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &states)
		}
		if states == nil {
			states = map[string]models.CaseChannelDeliveryState{}
		}
		cur := states[channelID]
		if desiredAction != "" && caseAlertActionPriority(desiredAction) >= caseAlertActionPriority(cur.DesiredAction) {
			cur.DesiredAction = desiredAction
		}
		if cur.DedupKey == "" && dedupKey != "" {
			cur.DedupKey = dedupKey
		}
		states[channelID] = cur
		b, err := json.Marshal(states)
		if err != nil {
			return err
		}
		if len(b) > models.MaxCaseDeliveryStateJSONBytes {
			return fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE cases SET delivery_state_json = ?, updated_ms = ? WHERE workspace_id = ? AND id = ?`,
			string(b), nowMs, workspaceID, caseID); err != nil {
			return err
		}
		result = cur
		if item != nil {
			return insertOutboxItemsTx(ctx, conn, []models.DeliveryOutboxItem{*item}, workspaceID, nowMs)
		}
		return nil
	})
	if err != nil {
		return models.CaseChannelDeliveryState{}, err
	}
	return result, nil
}

func caseAlertActionPriority(action string) int {
	switch action {
	case "trigger":
		return 1
	case "acknowledge":
		return 2
	case "resolve":
		return 3
	default:
		return 0
	}
}

func appendChannelOutboxItems(items []models.DeliveryOutboxItem, c models.Case, channelIDs []string, build func(models.Case, string) *models.DeliveryOutboxItem) []models.DeliveryOutboxItem {
	if build == nil || len(channelIDs) == 0 {
		return items
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item.DedupeKey != "" {
			seen[item.DedupeKey] = struct{}{}
		}
	}
	for _, channelID := range channelIDs {
		item := build(c, channelID)
		if item == nil {
			continue
		}
		if item.DedupeKey != "" {
			if _, ok := seen[item.DedupeKey]; ok {
				continue
			}
			seen[item.DedupeKey] = struct{}{}
		}
		items = append(items, *item)
	}
	return items
}

func caseDeliveryStateWithDesiredAction(c models.Case, desired string, nowMs int64) (string, []string, error) {
	if len(c.DeliveryState) == 0 {
		if strings.TrimSpace(c.DeliveryStateJSON) != "" {
			return c.DeliveryStateJSON, nil, nil
		}
		return "{}", nil, nil
	}
	changed := false
	channelIDs := make([]string, 0, len(c.DeliveryState))
	for channelID, st := range c.DeliveryState {
		switch desired {
		case "acknowledge":
			if st.Resolved || st.Acknowledged || st.DesiredAction == "resolve" || (!st.Triggered && st.DesiredAction != "trigger") {
				continue
			}
		case "resolve":
			if st.Resolved || (!st.Triggered && !st.TriggerAttempted && st.DesiredAction != "trigger" && st.DesiredAction != "acknowledge" && st.DesiredAction != "resolve") {
				continue
			}
		default:
			return "", nil, fmt.Errorf("%w: invalid desired action %q", store.ErrInvalidTransition, desired)
		}
		st.DesiredAction = desired
		st.LastActionAtMs = nowMs
		c.DeliveryState[channelID] = st
		channelIDs = append(channelIDs, channelID)
		changed = true
	}
	sort.Strings(channelIDs)
	if !changed {
		if strings.TrimSpace(c.DeliveryStateJSON) != "" {
			return c.DeliveryStateJSON, nil, nil
		}
	} else {
		c.DeliveryStateJSON = ""
	}
	b, err := json.Marshal(c.DeliveryState)
	if err != nil {
		return "", nil, err
	}
	if len(b) > models.MaxCaseDeliveryStateJSONBytes {
		return "", nil, fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
	}
	return string(b), channelIDs, nil
}

func (s *SQLiteStore) CompleteCaseAlertDelivery(ctx context.Context, params store.CompleteCaseAlertDeliveryParams) (models.CaseChannelDeliveryState, error) {
	if strings.TrimSpace(params.WorkspaceID) == "" || strings.TrimSpace(params.CaseID) == "" || strings.TrimSpace(params.ChannelID) == "" {
		return models.CaseChannelDeliveryState{}, fmt.Errorf("workspace_id, case_id, and channel_id are required")
	}
	if caseAlertActionPriority(params.Action) == 0 {
		return models.CaseChannelDeliveryState{}, fmt.Errorf("%w: invalid alert action %q", store.ErrInvalidTransition, params.Action)
	}
	nowMs := caseNowMs(params.NowMs)
	var next models.CaseChannelDeliveryState
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var raw string
		var acknowledgedMs, closedMs, detachedMs sql.NullInt64
		var caseState models.CaseState
		err := conn.QueryRowContext(ctx,
			`SELECT delivery_state_json, acknowledged_ms, closed_ms, detached_ms, state
			 FROM cases WHERE workspace_id = ? AND id = ?`, params.WorkspaceID, params.CaseID).
			Scan(&raw, &acknowledgedMs, &closedMs, &detachedMs, &caseState)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		var states map[string]models.CaseChannelDeliveryState
		_ = json.Unmarshal([]byte(raw), &states)
		if states == nil {
			states = map[string]models.CaseChannelDeliveryState{}
		}
		cur := states[params.ChannelID]
		next = cur
		if params.DedupKey != "" {
			next.DedupKey = params.DedupKey
		}
		next.LastAction = params.Action
		next.LastActionAtMs = nowMs
		switch params.Action {
		case "trigger":
			next.TriggerAttempted = true
			next.Triggered = true
			next.Acknowledged = false
			next.Resolved = false
		case "acknowledge":
			next.Acknowledged = true
		case "resolve":
			next.Resolved = true
		}
		if cur.DesiredAction != "" {
			if cur.DesiredAction == params.Action || caseAlertActionPriority(cur.DesiredAction) <= caseAlertActionPriority(params.Action) {
				next.DesiredAction = ""
			} else {
				next.DesiredAction = cur.DesiredAction
			}
		}
		if params.Action == "trigger" && next.DesiredAction != "resolve" {
			if closedMs.Valid || detachedMs.Valid || caseState == models.CaseStateVerified || caseState == models.CaseStateClosed {
				next.DesiredAction = "resolve"
			} else if acknowledgedMs.Valid && !next.Acknowledged {
				next.DesiredAction = "acknowledge"
			}
		}
		states[params.ChannelID] = next
		b, err := json.Marshal(states)
		if err != nil {
			return err
		}
		if len(b) > models.MaxCaseDeliveryStateJSONBytes {
			return fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE cases SET delivery_state_json = ?, updated_ms = ? WHERE workspace_id = ? AND id = ?`,
			string(b), nowMs, params.WorkspaceID, params.CaseID); err != nil {
			return err
		}
		if (params.Action == "trigger" || params.Action == "acknowledge") && next.Triggered && !next.Resolved && next.DesiredAction == "resolve" && params.ReconciledResolveOutbox != nil {
			if err := insertOutboxItemsTx(ctx, conn, []models.DeliveryOutboxItem{*params.ReconciledResolveOutbox}, params.WorkspaceID, nowMs); err != nil {
				return err
			}
		} else if params.Action == "trigger" && next.Triggered && !next.Acknowledged && !next.Resolved && next.DesiredAction == "acknowledge" && params.ReconciledAckOutbox != nil {
			if err := insertOutboxItemsTx(ctx, conn, []models.DeliveryOutboxItem{*params.ReconciledAckOutbox}, params.WorkspaceID, nowMs); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return models.CaseChannelDeliveryState{}, err
	}
	return next, nil
}

func (s *SQLiteStore) HasDeliveryDedupeKey(ctx context.Context, workspaceID, dedupeKey string) (bool, error) {
	var found bool
	err := s.reader().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM delivery_outbox WHERE workspace_id = ? AND dedupe_key = ?)`, workspaceID, dedupeKey).Scan(&found)
	return found, err
}

func (s *SQLiteStore) DeferDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int, nextAttemptAt time.Time, now time.Time) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var workspaceID, payloadJSON string
		err := conn.QueryRowContext(ctx,
			`SELECT workspace_id, payload_json FROM delivery_outbox WHERE id = ? AND status = 'leased' AND attempts = ?`,
			itemID, expectedAttempts).Scan(&workspaceID, &payloadJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		var payload struct {
			HostID string `json:"host_id"`
		}
		_ = json.Unmarshal([]byte(payloadJSON), &payload)
		nowMs := now.UTC().UnixMilli()
		rows, err := conn.QueryContext(ctx,
			`SELECT scope, host_id, selector_json, ends_ms FROM maintenance_windows
			 WHERE workspace_id = ? AND cancelled_ms IS NULL AND starts_ms <= ? AND ends_ms > ?`,
			workspaceID, nowMs, nowMs)
		if err != nil {
			return err
		}
		type maintenanceWindowMatch struct {
			scope    string
			hostID   string
			selector string
			endsMs   int64
		}
		windows := make([]maintenanceWindowMatch, 0)
		for rows.Next() {
			var w maintenanceWindowMatch
			var hostID, selector sql.NullString
			if err := rows.Scan(&w.scope, &hostID, &selector, &w.endsMs); err != nil {
				rows.Close()
				return err
			}
			w.hostID = hostID.String
			w.selector = selector.String
			windows = append(windows, w)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var hostTags map[string]string
		matched := false
		var maxEndsMs int64
		for _, w := range windows {
			active := false
			switch models.MaintenanceWindowScope(w.scope) {
			case models.MaintenanceScopeWorkspace:
				active = true
			case models.MaintenanceScopeHost:
				active = payload.HostID != "" && w.hostID == payload.HostID
			case models.MaintenanceScopeTags:
				if payload.HostID != "" && w.selector != "" {
					var selector map[string]string
					if json.Unmarshal([]byte(w.selector), &selector) == nil && len(selector) > 0 {
						if hostTags == nil {
							hostTags, err = loadHostTags(ctx, conn, workspaceID, payload.HostID)
							if err != nil {
								return err
							}
						}
						active = models.MatchHostTags(hostTags, selector)
					}
				}
			}
			if !active {
				continue
			}
			matched = true
			if w.endsMs > maxEndsMs {
				maxEndsMs = w.endsMs
			}
		}
		effectiveNext := nextAttemptAt
		if !matched {
			effectiveNext = now
		} else if maxEndsMs > 0 {
			windowEnd := time.UnixMilli(maxEndsMs).UTC()
			if windowEnd.Before(effectiveNext) {
				effectiveNext = windowEnd
			}
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE delivery_outbox SET status = 'pending', lease_until = NULL, attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, next_attempt_at = ?, updated_at = ?
			 WHERE id = ? AND status = 'leased' AND attempts = ?`,
			formatTime(effectiveNext), formatTime(now), itemID, expectedAttempts)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return store.ErrNotFound
		}
		return nil
	})
}

func (s *SQLiteStore) WakeDeferredDeliveriesByKind(ctx context.Context, workspaceID, kind string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE delivery_outbox SET next_attempt_at = ?, updated_at = ?
		 WHERE workspace_id = ? AND kind = ? AND status IN ('pending','retry') AND next_attempt_at > ?`,
		formatTime(now), formatTime(now), workspaceID, kind, formatTime(now))
	return err
}

func scanMaintenanceWindow(row rowScanner) (models.MaintenanceWindow, error) {
	var w models.MaintenanceWindow
	var scope string
	var hostID, selector sql.NullString
	var cancelled sql.NullInt64
	err := row.Scan(&w.WorkspaceID, &w.ID, &scope, &hostID, &selector, &w.StartsMs, &w.EndsMs,
		&w.Reason, &w.CreatedBy, &w.CreatedMs, &cancelled, &w.Version)
	if err != nil {
		return w, err
	}
	w.Scope = models.MaintenanceWindowScope(scope)
	w.HostID = hostID.String
	w.SelectorJSON = selector.String
	if w.SelectorJSON != "" {
		_ = json.Unmarshal([]byte(w.SelectorJSON), &w.Selector)
	}
	w.CancelledMs = nullInt64Ptr(cancelled)
	return w, nil
}

func (s *SQLiteStore) CreateMaintenanceWindow(ctx context.Context, win models.MaintenanceWindow) error {
	if !models.ValidMaintenanceWindowScope(win.Scope) {
		return fmt.Errorf("invalid maintenance window scope %q", win.Scope)
	}
	if win.StartsMs <= 0 || win.EndsMs <= win.StartsMs {
		return fmt.Errorf("invalid maintenance window time range")
	}
	if win.EndsMs-win.StartsMs > models.MaxMaintenanceWindowDuration.Milliseconds() {
		return fmt.Errorf("maintenance window exceeds maximum duration")
	}
	if win.Scope == models.MaintenanceScopeHost && strings.TrimSpace(win.HostID) == "" {
		return fmt.Errorf("host_id is required for host maintenance window")
	}
	if win.ID == "" {
		win.ID = id.New("mwin")
	}
	if win.CreatedMs <= 0 {
		win.CreatedMs = time.Now().UTC().UnixMilli()
	}
	if win.Version <= 0 {
		win.Version = 1
	}
	selectorJSON := win.SelectorJSON
	if selectorJSON == "" && win.Selector != nil {
		b, err := json.Marshal(win.Selector)
		if err != nil {
			return err
		}
		selectorJSON = string(b)
	}
	var selector any
	if selectorJSON != "" {
		if !json.Valid([]byte(selectorJSON)) {
			return fmt.Errorf("selector_json is not valid json")
		}
		if len(selectorJSON) > 4096 {
			return fmt.Errorf("selector_json exceeds 4096 bytes")
		}
		selector = selectorJSON
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO maintenance_windows(`+maintenanceWindowColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		win.WorkspaceID, win.ID, string(win.Scope), nullableString(win.HostID), selector, win.StartsMs, win.EndsMs,
		win.Reason, win.CreatedBy, win.CreatedMs, nullableInt64Ptr(win.CancelledMs), win.Version)
	return mapConflict(err)
}

func (s *SQLiteStore) ListMaintenanceWindows(ctx context.Context, workspaceID string, includeCancelled bool) ([]models.MaintenanceWindow, error) {
	query := `SELECT ` + maintenanceWindowColumns + ` FROM maintenance_windows WHERE workspace_id = ?`
	if !includeCancelled {
		query += ` AND cancelled_ms IS NULL`
	}
	query += ` ORDER BY starts_ms DESC, id ASC`
	rows, err := s.reader().QueryContext(ctx, query, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.MaintenanceWindow{}
	for rows.Next() {
		w, err := scanMaintenanceWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetMaintenanceWindow(ctx context.Context, workspaceID, windowID string) (*models.MaintenanceWindow, error) {
	w, err := scanMaintenanceWindow(s.reader().QueryRowContext(ctx,
		`SELECT `+maintenanceWindowColumns+` FROM maintenance_windows WHERE workspace_id = ? AND id = ?`, workspaceID, windowID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

func (s *SQLiteStore) CancelMaintenanceWindow(ctx context.Context, workspaceID, windowID string, cancelledAt time.Time) error {
	if cancelledAt.IsZero() {
		cancelledAt = time.Now().UTC()
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`UPDATE maintenance_windows SET cancelled_ms = ?, version = version + 1
			 WHERE workspace_id = ? AND id = ? AND cancelled_ms IS NULL`,
			cancelledAt.UTC().UnixMilli(), workspaceID, windowID)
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
		err = conn.QueryRowContext(ctx,
			`SELECT 1 FROM maintenance_windows WHERE workspace_id = ? AND id = ?`, workspaceID, windowID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return err
	})
}

func (s *SQLiteStore) ListActiveMaintenanceWindows(ctx context.Context, workspaceID string, at time.Time) ([]models.MaintenanceWindow, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	atMs := at.UTC().UnixMilli()
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+maintenanceWindowColumns+` FROM maintenance_windows
		 WHERE workspace_id = ? AND cancelled_ms IS NULL AND starts_ms <= ? AND ends_ms > ?
		 ORDER BY starts_ms ASC, id ASC`,
		workspaceID, atMs, atMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.MaintenanceWindow{}
	for rows.Next() {
		w, err := scanMaintenanceWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func recordStorm(ctx context.Context, s *SQLiteStore, table string, workspaceID, entityID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if window <= 0 {
		window = time.Minute
	}
	if threshold <= 0 {
		threshold = 1
	}
	if pauseDuration <= 0 {
		pauseDuration = time.Minute
	}
	nowMs := now.UTC().UnixMilli()
	windowMs := window.Milliseconds()
	pauseMs := pauseDuration.Milliseconds()
	var state models.StormState
	var paused, justPaused bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		err := conn.QueryRowContext(ctx,
			`SELECT storm_bucket_ms, storm_count, storm_paused_until_ms FROM `+table+` WHERE workspace_id = ? AND id = ?`,
			workspaceID, entityID).Scan(&state.StormBucketMs, &state.StormCount, &state.StormPausedUntilMs)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if state.StormPausedUntilMs > nowMs {
			paused = true
			return nil
		}
		if state.StormBucketMs == 0 || nowMs-state.StormBucketMs >= windowMs {
			state.StormBucketMs = nowMs
			state.StormCount = 0
		}
		state.StormCount++
		if state.StormCount >= threshold {
			state.StormPausedUntilMs = nowMs + pauseMs
			paused = true
			justPaused = true
		} else {
			state.StormPausedUntilMs = 0
		}
		_, err = conn.ExecContext(ctx,
			`UPDATE `+table+` SET storm_bucket_ms = ?, storm_count = ?, storm_paused_until_ms = ? WHERE workspace_id = ? AND id = ?`,
			state.StormBucketMs, state.StormCount, state.StormPausedUntilMs, workspaceID, entityID)
		return err
	})
	if err != nil {
		return false, false, models.StormState{}, err
	}
	return paused, justPaused, state, nil
}

func (s *SQLiteStore) RecordAlertChannelStorm(ctx context.Context, workspaceID, channelID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
	return recordStorm(ctx, s, "alert_channels", workspaceID, channelID, now, window, threshold, pauseDuration)
}

func (s *SQLiteStore) RecordWakeupStorm(ctx context.Context, workspaceID, wakeupID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
	return recordStorm(ctx, s, "agent_wakeups", workspaceID, wakeupID, now, window, threshold, pauseDuration)
}
