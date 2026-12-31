package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

type activeReconciledCase struct {
	ID              string
	Version         int64
	CaseKey         []byte
	TargetJSON      string
	Severity        models.Severity
	MemberHash      []byte
	RouteInputsHash string
}

func loadActiveReconciledCasesTx(ctx context.Context, conn *sql.Conn, workspaceID, hostID string) (map[string]activeReconciledCase, error) {
	rows, err := conn.QueryContext(ctx,
		`SELECT id, version, case_key, target_json, severity, member_hash, route_inputs_hash
		 FROM cases WHERE workspace_id = ? AND host_id = ? AND closed_ms IS NULL AND detached_ms IS NULL`,
		workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]activeReconciledCase{}
	for rows.Next() {
		var ac activeReconciledCase
		if err := rows.Scan(&ac.ID, &ac.Version, &ac.CaseKey, &ac.TargetJSON, &ac.Severity, &ac.MemberHash, &ac.RouteInputsHash); err != nil {
			return nil, err
		}
		out[ac.ID] = ac
	}
	return out, rows.Err()
}

func upsertReconciledCaseTx(ctx context.Context, conn *sql.Conn, workspaceID, hostID string, c models.Case, nowMs int64, activeCases map[string]activeReconciledCase, activeKeys map[string]struct{}) (string, error) {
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

	var existing *activeReconciledCase
	if c.Version > 0 {
		if c.ID == "" {
			return "", store.ErrStaleCaseVersion
		}
		ac, ok := activeCases[c.ID]
		if !ok || ac.Version != c.Version {
			return "", store.ErrStaleCaseVersion
		}
		existing = &ac
	} else if c.Version < 0 {
		return "", store.ErrStaleCaseVersion
	} else {
		if c.ID != "" {
			if _, ok := activeCases[c.ID]; ok {
				return "", store.ErrStaleCaseVersion
			}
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
			if _, ok := activeKeys[string(c.CaseKey)]; ok {
				return "", store.ErrStaleCaseVersion
			}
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

	var existingCase *models.Case
	if existing != nil {
		existingCase = &models.Case{
			ID: existing.ID, Version: existing.Version, CaseKey: existing.CaseKey,
			TargetJSON: existing.TargetJSON, Severity: existing.Severity, MemberHash: existing.MemberHash,
		}
	}
	memberHash, err := validateCaseHashes(c, existingCase)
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
		routeInputsHash := c.RouteInputsHash
		if routeInputsHash == "" {
			routeInputsHash = existing.RouteInputsHash
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE cases SET target_json = ?, severity = ?, version = version + 1,
			 member_hash = ?, updated_ms = ?, last_seen_ms = ?, route_inputs_hash = ?,
			 state = CASE WHEN state = 'accepted_risk' AND (accepted_until_ms IS NULL OR accepted_until_ms <= ?) THEN 'open' ELSE state END,
			 accepted_until_ms = CASE WHEN state = 'accepted_risk' AND (accepted_until_ms IS NULL OR accepted_until_ms <= ?) THEN NULL ELSE accepted_until_ms END
			 WHERE workspace_id = ? AND id = ? AND version = ? AND closed_ms IS NULL AND detached_ms IS NULL`,
			targetJSON, string(severity), memberHash, nowMs, lastSeen, routeInputsHash, nowMs, nowMs,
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
		updated := *existing
		updated.Version = c.Version + 1
		updated.TargetJSON = targetJSON
		updated.Severity = severity
		updated.MemberHash = memberHash
		updated.RouteInputsHash = routeInputsHash
		activeCases[existing.ID] = updated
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
		 accepted_until_ms, resolution_kind, resolution_reason, closed_ms, detached_ms, delivery_state_json, open_notified, open_notified_severity, route_inputs_hash)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?)`,
		workspaceID, caseID, hostID, c.CaseKey, episode, string(c.Kind), targetJSON, string(state), string(c.Severity), 1,
		memberHash, createdMs, nowMs, lastSeen, nullableString(c.AcknowledgedBy), nullableInt64Ptr(c.AcknowledgedMs),
		nullableString(c.ActiveChangeID), nullableString(c.BlockedReason), nullableInt64Ptr(c.AcceptedUntilMs),
		nullableString(c.ResolutionKind), nullableString(c.ResolutionReason), deliveryJSON, c.OpenNotified, string(c.OpenNotifiedSeverity), c.RouteInputsHash); err != nil {
		return "", mapConflict(err)
	}
	activeCases[caseID] = activeReconciledCase{
		ID: caseID, Version: 1, CaseKey: append([]byte(nil), c.CaseKey...),
		TargetJSON: targetJSON, Severity: c.Severity, MemberHash: append([]byte(nil), memberHash...),
		RouteInputsHash: c.RouteInputsHash,
	}
	activeKeys[string(c.CaseKey)] = struct{}{}
	return caseID, nil
}

func syncCaseFindingsTx(ctx context.Context, conn *sql.Conn, workspaceID, caseID string, findings []models.CaseFinding, nowMs int64, caseKnown bool) error {
	if !caseKnown {
		var exists int
		if err := conn.QueryRowContext(ctx, `SELECT 1 FROM cases WHERE workspace_id = ? AND id = ?`, workspaceID, caseID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return err
		}
	}
	if _, err := conn.ExecContext(ctx,
		`UPDATE case_findings SET active = 0 WHERE workspace_id = ? AND case_id = ? AND active = 1`, workspaceID, caseID); err != nil {
		return err
	}
	if len(findings) == 0 {
		return nil
	}
	type preparedCaseFinding struct {
		findingID    string
		fingerprint  string
		ruleID       string
		category     models.FindingCategory
		targetHash   []byte
		firstSeenMs  int64
		lastSeenMs   int64
		evidenceHash any
	}
	prepared := make([]preparedCaseFinding, 0, len(findings))
	findingIDs := make([]string, 0, len(findings))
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
		var evidenceHash any
		if len(f.EvidenceHash) == 32 {
			evidenceHash = f.EvidenceHash
		}
		prepared = append(prepared, preparedCaseFinding{
			findingID: f.FindingID, fingerprint: f.Fingerprint, ruleID: f.RuleID,
			category: f.Category, targetHash: f.TargetHash, firstSeenMs: firstSeen,
			lastSeenMs: lastSeen, evidenceHash: evidenceHash,
		})
		findingIDs = append(findingIDs, f.FindingID)
	}
	for _, chunk := range sqlutil.ChunkStrings(findingIDs, 64) {
		if _, err := conn.ExecContext(ctx,
			`UPDATE case_findings SET active = 0
			 WHERE workspace_id = ? AND active = 1 AND case_id <> ? AND finding_id IN (SELECT value FROM json_each(?))`,
			workspaceID, caseID, encodeJSON(chunk)); err != nil {
			return err
		}
	}
	for start := 0; start < len(prepared); start += 64 {
		end := start + 64
		if end > len(prepared) {
			end = len(prepared)
		}
		chunk := prepared[start:end]
		var sb strings.Builder
		sb.WriteString(`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active, evidence_hash) VALUES `)
		args := make([]any, 0, len(chunk)*10)
		for i, f := range chunk {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(`(?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`)
			args = append(args, workspaceID, caseID, f.findingID, f.fingerprint, f.ruleID, string(f.category),
				f.targetHash, f.firstSeenMs, f.lastSeenMs, f.evidenceHash)
		}
		sb.WriteString(` ON CONFLICT(workspace_id, case_id, finding_id) DO UPDATE SET
			 fingerprint = excluded.fingerprint,
			 rule_id = excluded.rule_id,
			 category = excluded.category,
			 target_hash = excluded.target_hash,
			 last_seen_ms = excluded.last_seen_ms,
			 active = 1,
			 evidence_hash = excluded.evidence_hash`)
		if _, err := conn.ExecContext(ctx, sb.String(), args...); err != nil {
			return mapConflict(err)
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
		activeCases, err := loadActiveReconciledCasesTx(ctx, conn, update.WorkspaceID, update.HostID)
		if err != nil {
			return err
		}
		activeKeys := make(map[string]struct{}, len(activeCases))
		for _, ac := range activeCases {
			activeKeys[string(ac.CaseKey)] = struct{}{}
		}
		if update.ExpectedActiveCaseVersions != nil {
			if len(activeCases) != len(update.ExpectedActiveCaseVersions) {
				return store.ErrStaleCaseVersion
			}
			for caseID, version := range update.ExpectedActiveCaseVersions {
				got, ok := activeCases[caseID]
				if !ok || got.Version != version {
					return store.ErrStaleCaseVersion
				}
			}
		}
		knownCaseIDs := make(map[string]bool, len(activeCases))
		for caseID := range activeCases {
			knownCaseIDs[caseID] = true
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
			if ac, ok := activeCases[caseID]; ok {
				delete(activeKeys, string(ac.CaseKey))
			}
			delete(activeCases, caseID)
			knownCaseIDs[caseID] = true
		}
		for _, c := range update.UpsertCases {
			caseID, err := upsertReconciledCaseTx(ctx, conn, update.WorkspaceID, update.HostID, c, nowMs, activeCases, activeKeys)
			if err != nil {
				return err
			}
			knownCaseIDs[caseID] = true
		}
		caseIDs := make([]string, 0, len(update.CaseFindings))
		for caseID := range update.CaseFindings {
			caseIDs = append(caseIDs, caseID)
		}
		sort.Strings(caseIDs)
		for _, caseID := range caseIDs {
			if err := syncCaseFindingsTx(ctx, conn, update.WorkspaceID, caseID, update.CaseFindings[caseID], nowMs, knownCaseIDs[caseID]); err != nil {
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
				RouteRecheck bool            `json:"route_recheck"`
			}
			if strings.TrimSpace(item.PayloadJSON) != "" {
				if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
					return err
				}
			}
			if payload.RouteRecheck {
				continue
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
