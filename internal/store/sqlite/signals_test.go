package sqlite

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func testFinding(fp string, kind models.FindingCategory, sev models.Severity, rule string) models.Finding {
	return models.Finding{
		Fingerprint: fp,
		Category:    kind,
		Severity:    sev,
		RuleID:      rule,
		Title:       fp,
	}
}

func upsertFindings(t *testing.T, s *SQLiteStore, ws, host string, now time.Time, findings ...models.Finding) {
	t.Helper()
	if _, err := s.UpsertFindings(context.Background(), ws, host, findings, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
}

func readSignals(t *testing.T, s *SQLiteStore, ws, kind string) []store.SignalRecord {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(),
		`SELECT workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind
		 FROM mcp_signals WHERE workspace_id = ? AND kind = ? ORDER BY seq ASC`, ws, kind)
	if err != nil {
		t.Fatalf("query signals: %v", err)
	}
	defer rows.Close()
	out := []store.SignalRecord{}
	for rows.Next() {
		var rec store.SignalRecord
		var occurredAt, category string
		if err := rows.Scan(&rec.WorkspaceID, &rec.Kind, &rec.Seq, &rec.EventID, &occurredAt, &rec.HostID, &rec.FindingID, &category, &rec.SeverityRank, &rec.RuleID, &rec.ChangeKind); err != nil {
			t.Fatalf("scan signal: %v", err)
		}
		rec.OccurredAt = parseTime(occurredAt)
		rec.Category = models.FindingCategory(category)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate signals: %v", err)
	}
	return out
}

func signalChanges(records []store.SignalRecord) []string {
	out := make([]string, len(records))
	for i, rec := range records {
		out[i] = rec.ChangeKind
	}
	return out
}

func assertChanges(t *testing.T, label string, got []store.SignalRecord, want ...string) {
	t.Helper()
	changes := signalChanges(got)
	if len(changes) != len(want) {
		t.Fatalf("%s changes = %v, want %v", label, changes, want)
	}
	for i := range want {
		if changes[i] != want[i] {
			t.Fatalf("%s changes = %v, want %v", label, changes, want)
		}
	}
}

func markFindingStatus(t *testing.T, s *SQLiteStore, ws, fingerprint string, status models.FindingStatus) {
	t.Helper()
	res, err := s.db.ExecContext(context.Background(),
		`UPDATE findings SET status = ? WHERE workspace_id = ? AND fingerprint = ?`, string(status), ws, fingerprint)
	if err != nil {
		t.Fatalf("mark finding status: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		t.Fatalf("mark finding status affected %d (err=%v)", n, err)
	}
}

func TestSignalMigrationV17SchemaIndexesAndCascade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)

	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	for _, table := range []string{"mcp_signal_heads", "mcp_signals"} {
		var sqlText string
		if err := s.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&sqlText); err != nil {
			t.Fatalf("table %s missing: %v", table, err)
		}
		if !strings.Contains(sqlText, "STRICT") || !strings.Contains(sqlText, "REFERENCES workspaces(id) ON DELETE CASCADE") {
			t.Fatalf("table %s schema = %s", table, sqlText)
		}
	}
	for _, idx := range []string{"idx_mcp_signals_ws_kind_host_seq", "idx_mcp_signals_ws_host", "idx_mcp_signals_occurred_at"} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&count); err != nil || count != 1 {
			t.Fatalf("index %s count = %d (err=%v)", idx, count, err)
		}
	}

	const ws2 = "ws_signal_cascade"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Cascade"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	mustHost(t, s, ws2, "h_cascade", "cascade")
	now := ts(2026, 1, 1, 10, 0, 0)
	upsertFindings(t, s, ws2, "h_cascade", now, testFinding("fp-cascade", models.CategoryExposure, models.SeverityCritical, "r"))
	if got := len(readSignals(t, s, ws2, store.SignalKindFindingCritical)); got != 1 {
		t.Fatalf("cascade pre-delete signals = %d, want 1", got)
	}
	if err := s.DeleteWorkspace(ctx, ws2); err != nil {
		t.Fatalf("DeleteWorkspace: %v", err)
	}
	for _, table := range []string{"mcp_signals", "mcp_signal_heads"} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE workspace_id = ?`, ws2).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s rows after workspace delete = %d (err=%v)", table, count, err)
		}
	}
}

func TestSignalRuntimeDetectedRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_rt", "rt")
	t0 := ts(2026, 1, 1, 10, 0, 0)
	high := testFinding("fp-rt", models.CategoryRuntime, models.SeverityHigh, "runtime-exec")

	upsertFindings(t, s, ws, "h_rt", t0, high)
	assertChanges(t, "initial", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened")

	upsertFindings(t, s, ws, "h_rt", t0.Add(10*time.Minute), high)
	upsertFindings(t, s, ws, "h_rt", t0.Add(35*time.Minute), high)
	assertChanges(t, "rolling quiet", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened")

	upsertFindings(t, s, ws, "h_rt", t0.Add(65*time.Minute), high)
	assertChanges(t, "recurring", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened", "recurring")

	critical := high
	critical.Severity = models.SeverityCritical
	upsertFindings(t, s, ws, "h_rt", t0.Add(70*time.Minute), critical)
	assertChanges(t, "escalated", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened", "recurring", "escalated")

	medium := high
	medium.Fingerprint = "fp-rt-medium"
	medium.Severity = models.SeverityMedium
	upsertFindings(t, s, ws, "h_rt", t0.Add(71*time.Minute), medium)
	assertChanges(t, "below high", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened", "recurring", "escalated")

	markFindingStatus(t, s, ws, "fp-rt", models.FindingStatusResolved)
	upsertFindings(t, s, ws, "h_rt", t0.Add(72*time.Minute), high)
	assertChanges(t, "reopened", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened", "recurring", "escalated", "reopened")

	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("runtime produced %d finding.critical signals", got)
	}
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindRuntimeDetected)
	if err != nil || head.HeadSeq != 4 || head.FloorSeq != 0 {
		t.Fatalf("runtime head = %+v (err=%v)", head, err)
	}
}

func TestSignalFIMRulesAndSnapshotCoalescing(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_fim", "fim")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	integrity := testFinding("fp-fim-int", models.CategoryFIM, models.SeverityHigh, "fim-integrity-change")
	integrity.SnapshotID = "snap1"
	upsertFindings(t, s, ws, "h_fim", t0, integrity)
	assertChanges(t, "fim opened", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")

	upsertFindings(t, s, ws, "h_fim", t0.Add(time.Minute), integrity)
	assertChanges(t, "fim coalesce", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")

	integrity.SnapshotID = "snap2"
	upsertFindings(t, s, ws, "h_fim", t0.Add(2*time.Minute), integrity)
	assertChanges(t, "fim changed", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened", "changed")

	escalated := integrity
	escalated.Severity = models.SeverityCritical
	escalated.SnapshotID = "snap3"
	upsertFindings(t, s, ws, "h_fim", t0.Add(3*time.Minute), escalated)
	assertChanges(t, "fim escalated", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened", "changed", "escalated")

	markFindingStatus(t, s, ws, "fp-fim-int", models.FindingStatusResolved)
	reopened := integrity
	reopened.SnapshotID = "snap4"
	upsertFindings(t, s, ws, "h_fim", t0.Add(4*time.Minute), reopened)
	assertChanges(t, "fim reopened", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened", "changed", "escalated", "reopened")

	preload := testFinding("fp-preload", models.CategoryFIM, models.SeverityHigh, analyzer.RuleFIMLdSoPreloadPresent)
	preload.SnapshotID = "p1"
	upsertFindings(t, s, ws, "h_fim", t0.Add(5*time.Minute), preload)
	preload.SnapshotID = "p2"
	upsertFindings(t, s, ws, "h_fim", t0.Add(6*time.Minute), preload)
	preload.Severity = models.SeverityCritical
	preload.SnapshotID = "p3"
	upsertFindings(t, s, ws, "h_fim", t0.Add(7*time.Minute), preload)
	all := readSignals(t, s, ws, store.SignalKindFIMChanged)
	var preloadChanges []string
	for _, rec := range all {
		if rec.RuleID == analyzer.RuleFIMLdSoPreloadPresent {
			preloadChanges = append(preloadChanges, rec.ChangeKind)
		}
	}
	if strings.Join(preloadChanges, ",") != "opened,escalated" {
		t.Fatalf("preload changes = %v, want [opened escalated]", preloadChanges)
	}
	markFindingStatus(t, s, ws, "fp-preload", models.FindingStatusResolved)
	preload.Severity = models.SeverityHigh
	preload.SnapshotID = "p4"
	upsertFindings(t, s, ws, "h_fim", t0.Add(8*time.Minute), preload)
	preloadChanges = nil
	for _, rec := range readSignals(t, s, ws, store.SignalKindFIMChanged) {
		if rec.RuleID == analyzer.RuleFIMLdSoPreloadPresent {
			preloadChanges = append(preloadChanges, rec.ChangeKind)
		}
	}
	if strings.Join(preloadChanges, ",") != "opened,escalated,reopened" {
		t.Fatalf("preload changes after reopen = %v", preloadChanges)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("fim produced %d finding.critical signals", got)
	}
}

func TestSignalFIMCoalescingAcrossAcceptAndCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	host := models.Host{ID: "h_fim_accept", WorkspaceID: ws, Hostname: "accept", Status: models.HostStatusOnline}
	if err := s.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	t0 := ts(2026, 1, 1, 10, 0, 0)
	finding := testFinding("fp-fim-accept", models.CategoryFIM, models.SeverityHigh, "fim-integrity-change")
	finding.SnapshotID = "snapA"
	snap := models.Snapshot{ID: "snapA", WorkspaceID: ws, HostID: host.ID, CollectedAt: t0, CreatedAt: t0}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, host, snap, nil, []models.Finding{finding}, false, "", 0); err != nil {
		t.Fatalf("AcceptSnapshotAtomic: %v", err)
	}
	assertChanges(t, "accept opened", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")

	if _, _, err := s.CommitHostAnalysisIfRevision(ctx, ws, host.ID, 1, []models.Finding{finding}, nil, t0.Add(time.Minute)); err != nil {
		t.Fatalf("CommitHostAnalysisIfRevision same snapshot: %v", err)
	}
	assertChanges(t, "same snapshot coalesced", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")

	next := finding
	next.SnapshotID = "snapB"
	if _, _, err := s.CommitHostAnalysisIfRevision(ctx, ws, host.ID, 0, []models.Finding{next}, nil, t0.Add(2*time.Minute)); !errors.Is(err, store.ErrStaleRevision) {
		t.Fatalf("stale revision err = %v, want ErrStaleRevision", err)
	}
	assertChanges(t, "stale revision emits nothing", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")

	if _, _, err := s.CommitHostAnalysisIfRevision(ctx, ws, host.ID, 1, []models.Finding{next}, nil, t0.Add(3*time.Minute)); err != nil {
		t.Fatalf("CommitHostAnalysisIfRevision new snapshot: %v", err)
	}
	assertChanges(t, "new snapshot changed", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened", "changed")
}

func TestSignalAttackPathAndFindingCriticalRules(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_rules", "rules")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	toxic := testFinding("fp-toxic", models.CategoryToxicCombo, models.SeverityHigh, "toxic")
	upsertFindings(t, s, ws, "h_rules", t0, toxic)
	upsertFindings(t, s, ws, "h_rules", t0.Add(time.Minute), toxic)
	toxicCritical := toxic
	toxicCritical.Severity = models.SeverityCritical
	upsertFindings(t, s, ws, "h_rules", t0.Add(2*time.Minute), toxicCritical)
	assertChanges(t, "toxic high only", readSignals(t, s, ws, store.SignalKindAttackPathOpened), "opened")

	markFindingStatus(t, s, ws, "fp-toxic", models.FindingStatusResolved)
	upsertFindings(t, s, ws, "h_rules", t0.Add(3*time.Minute), toxic)
	assertChanges(t, "toxic reopened", readSignals(t, s, ws, store.SignalKindAttackPathOpened), "opened", "reopened")

	toxicMedium := testFinding("fp-toxic-medium", models.CategoryToxicCombo, models.SeverityMedium, "toxic")
	upsertFindings(t, s, ws, "h_rules", t0.Add(4*time.Minute), toxicMedium)
	toxicMediumHigh := toxicMedium
	toxicMediumHigh.Severity = models.SeverityHigh
	upsertFindings(t, s, ws, "h_rules", t0.Add(5*time.Minute), toxicMediumHigh)
	assertChanges(t, "toxic escalation below high emits nothing", readSignals(t, s, ws, store.SignalKindAttackPathOpened), "opened", "reopened")

	exposure := testFinding("fp-exp", models.CategoryExposure, models.SeverityCritical, "exposure")
	upsertFindings(t, s, ws, "h_rules", t0.Add(6*time.Minute), exposure)
	assertChanges(t, "critical opened", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened")
	upsertFindings(t, s, ws, "h_rules", t0.Add(7*time.Minute), exposure)
	assertChanges(t, "critical unchanged", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened")
	markFindingStatus(t, s, ws, "fp-exp", models.FindingStatusResolved)
	upsertFindings(t, s, ws, "h_rules", t0.Add(8*time.Minute), exposure)
	assertChanges(t, "critical reopened", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened", "reopened")

	exposureMedium := testFinding("fp-exp-2", models.CategoryExposure, models.SeverityMedium, "exposure")
	upsertFindings(t, s, ws, "h_rules", t0.Add(9*time.Minute), exposureMedium)
	exposureMedium.Severity = models.SeverityCritical
	upsertFindings(t, s, ws, "h_rules", t0.Add(10*time.Minute), exposureMedium)
	assertChanges(t, "critical escalated", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened", "reopened", "escalated")

	upsertFindings(t, s, ws, "h_rules", t0.Add(11*time.Minute),
		testFinding("fp-comp", models.CategoryCompliance, models.SeverityCritical, "comp"),
		testFinding("fp-logs", models.CategoryLogs, models.SeverityCritical, "logs"),
	)
	assertChanges(t, "compliance/logs excluded", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened", "reopened", "escalated")
	if got := len(readSignals(t, s, ws, store.SignalKindAttackPathOpened)); got != 2 {
		t.Fatalf("toxic emitted %d signals, want 2", got)
	}
}

func TestSignalCVEKEVAndFallthrough(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_kev", "kev")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	cve := testFinding("fp-cve", models.CategoryCVE, models.SeverityCritical, "cve")
	upsertFindings(t, s, ws, "h_kev", t0, cve)
	assertChanges(t, "non-kev critical falls through", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened")
	assertChanges(t, "non-kev no kev signal", readSignals(t, s, ws, store.SignalKindCVEKEV))

	promoted := cve
	promoted.KEV = true
	promoted.Evidence = map[string]any{"cvss": 9.8}
	upsertFindings(t, s, ws, "h_kev", t0.Add(time.Minute), promoted)
	assertChanges(t, "kev promoted", readSignals(t, s, ws, store.SignalKindCVEKEV), "kev_promoted")
	assertChanges(t, "kev promotion does not duplicate critical", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened")
	stored, err := s.GetFindingByFingerprint(ctx, ws, "fp-cve")
	if err != nil {
		t.Fatalf("GetFindingByFingerprint: %v", err)
	}
	if !evidenceBool(stored.Evidence, "kev") {
		t.Fatalf("persisted evidence missing kev=true: %+v", stored.Evidence)
	}

	fromEvidence := cve
	fromEvidence.Fingerprint = "fp-cve-ev"
	fromEvidence.Evidence = map[string]any{"kev": true}
	upsertFindings(t, s, ws, "h_kev", t0.Add(2*time.Minute), fromEvidence)
	upsertFindings(t, s, ws, "h_kev", t0.Add(3*time.Minute), fromEvidence)
	assertChanges(t, "kev evidence opened once", readSignals(t, s, ws, store.SignalKindCVEKEV), "kev_promoted", "opened")

	markFindingStatus(t, s, ws, "fp-cve-ev", models.FindingStatusResolved)
	upsertFindings(t, s, ws, "h_kev", t0.Add(4*time.Minute), fromEvidence)
	assertChanges(t, "kev reopened", readSignals(t, s, ws, store.SignalKindCVEKEV), "kev_promoted", "opened", "reopened")

	highCVE := testFinding("fp-cve-high", models.CategoryCVE, models.SeverityHigh, "cve")
	upsertFindings(t, s, ws, "h_kev", t0.Add(5*time.Minute), highCVE)
	assertChanges(t, "high non-kev cve ignored", readSignals(t, s, ws, store.SignalKindFindingCritical), "opened")
}

func TestSignalRollbackAndSuppressionOnlyEditsEmitNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_tx", "tx")
	mustHost(t, s, ws, "h_sup", "sup")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	finding := testFinding("fp-rollback", models.CategoryRuntime, models.SeverityHigh, "runtime")
	if _, _, err := s.syncHostFindingsWithSignalsCategoryTx(ctx, tx, ws, "h_tx", []models.Finding{finding}, t0, false, true, ""); err != nil {
		t.Fatalf("syncHostFindingsWithSignalsCategoryTx: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindRuntimeDetected)); got != 0 {
		t.Fatalf("rolled back tx emitted %d signals", got)
	}

	supFinding := testFinding("fp-sup", models.CategoryExposure, models.SeverityCritical, "exposure")
	if err := s.UpsertSuppression(ctx, models.Suppression{
		WorkspaceID: ws, HostID: "h_sup", Fingerprint: "fp-sup", Reason: "test", CreatedBy: "user",
	}); err != nil {
		t.Fatalf("UpsertSuppression: %v", err)
	}
	upsertFindings(t, s, ws, "h_sup", t0, supFinding)
	if err := s.DeleteSuppressionByFingerprint(ctx, ws, "fp-sup"); err != nil {
		t.Fatalf("DeleteSuppressionByFingerprint: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{
		WorkspaceID: ws, HostID: "h_sup", Fingerprint: "fp-sup", Reason: "again", CreatedBy: "user",
	}); err != nil {
		t.Fatalf("UpsertSuppression second: %v", err)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("suppression-only edits emitted %d signals", got)
	}
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != 0 {
		t.Fatalf("suppression head = %+v (err=%v)", head, err)
	}
}

func TestSignalDeleteHostAndMoveHostPurge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	const ws2 = "ws_move_dst"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "MoveDst"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	mustHost(t, s, ws, "h_del", "del")
	mustHost(t, s, ws, "h_move", "move")
	t0 := ts(2026, 1, 1, 10, 0, 0)
	upsertFindings(t, s, ws, "h_del", t0, testFinding("fp-del", models.CategoryExposure, models.SeverityCritical, "r"))
	upsertFindings(t, s, ws, "h_move", t0.Add(time.Minute), testFinding("fp-move", models.CategoryExposure, models.SeverityCritical, "r"))
	all := readSignals(t, s, ws, store.SignalKindFindingCritical)
	if len(all) != 2 || all[0].HostID != "h_del" || all[1].HostID != "h_move" {
		t.Fatalf("setup signals = %+v", all)
	}

	if err := s.DeleteHost(ctx, ws, "h_del"); err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}
	all = readSignals(t, s, ws, store.SignalKindFindingCritical)
	if len(all) != 1 || all[0].HostID != "h_move" || all[0].Seq != 2 {
		t.Fatalf("signals after DeleteHost = %+v", all)
	}
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != 2 || head.FloorSeq != 0 {
		t.Fatalf("head after DeleteHost = %+v (err=%v)", head, err)
	}

	if err := s.MoveHost(ctx, ws, ws2, "h_move"); err != nil {
		t.Fatalf("MoveHost: %v", err)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("source signals after MoveHost = %d, want 0", got)
	}
	if got := len(readSignals(t, s, ws2, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("destination signals after MoveHost = %d, want 0", got)
	}
	if _, err := s.UpsertFindings(ctx, ws, "h_move", []models.Finding{
		testFinding("fp-move-stale", models.CategoryExposure, models.SeverityCritical, "r"),
	}, t0.Add(2*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale UpsertFindings after MoveHost err = %v, want ErrNotFound", err)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("source signals after stale UpsertFindings = %d, want 0", got)
	}
	if got := len(readSignals(t, s, ws2, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("destination signals after stale UpsertFindings = %d, want 0", got)
	}
	head, err = s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != 2 || head.FloorSeq != 0 {
		t.Fatalf("head after MoveHost = %+v (err=%v)", head, err)
	}
	dstHead, err := s.GetSignalHead(ctx, ws2, store.SignalKindFindingCritical)
	if err != nil || dstHead.HeadSeq != 0 || dstHead.FloorSeq != 0 {
		t.Fatalf("destination head = %+v (err=%v)", dstHead, err)
	}

	if err := s.DeleteHost(ctx, ws, "h_del"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("DeleteHost missing err = %v, want ErrNotFound", err)
	}
}

func TestSignalPruneRetentionAndMonotonicHeads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_prune", "prune")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	upsertFindings(t, s, ws, "h_prune", t0, testFinding("fp-old", models.CategoryExposure, models.SeverityCritical, "r"))
	upsertFindings(t, s, ws, "h_prune", t0.Add(25*time.Hour), testFinding("fp-new", models.CategoryExposure, models.SeverityCritical, "r"))

	pruned, err := s.PruneExpiredSignals(ctx, t0.Add(25*time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredSignals = (%d, %v), want (1, nil)", pruned, err)
	}
	records := readSignals(t, s, ws, store.SignalKindFindingCritical)
	if len(records) != 1 || records[0].Seq != 2 || records[0].FindingID == "" {
		t.Fatalf("remaining signals = %+v", records)
	}
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != 2 || head.FloorSeq != 1 {
		t.Fatalf("head after expiry = %+v (err=%v)", head, err)
	}
	page, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		AfterSeq: 0, HasCursor: true, Now: t0.Add(25 * time.Hour),
	})
	if err != nil || !page.Truncated || len(page.Records) != 1 || page.Records[0].Seq != 2 {
		t.Fatalf("poll after retention gap = %+v (err=%v)", page, err)
	}

	pruned, err = s.PruneExpiredSignals(ctx, t0.Add(50*time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredSignals all = (%d, %v), want (1, nil)", pruned, err)
	}
	head, err = s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != 2 || head.FloorSeq != 2 {
		t.Fatalf("head after full expiry = %+v (err=%v)", head, err)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("signals after full expiry = %d", got)
	}
}

func TestSignalPruneBatchAndPerKindCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_cap", "cap")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	const totalSignals = 2010
	findings := make([]models.Finding, totalSignals)
	for i := range findings {
		findings[i] = testFinding("fp-cap-"+time.Duration(i).String(), models.CategoryExposure, models.SeverityCritical, "r")
	}
	upsertFindings(t, s, ws, "h_cap", t0, findings...)
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != totalSignals || head.FloorSeq != 0 {
		t.Fatalf("cap setup head = %+v (err=%v)", head, err)
	}

	pruned, err := s.PruneExpiredSignals(ctx, t0)
	if err != nil || pruned != 10 {
		t.Fatalf("per-kind cap prune = (%d, %v), want (10, nil)", pruned, err)
	}
	var count, minSeq, maxSeq int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), MIN(seq), MAX(seq) FROM mcp_signals WHERE workspace_id = ? AND kind = ?`,
		ws, store.SignalKindFindingCritical).Scan(&count, &minSeq, &maxSeq); err != nil {
		t.Fatalf("query capped signals: %v", err)
	}
	if count != store.SignalMaxPerWorkspaceKind || minSeq != 11 || maxSeq != totalSignals {
		t.Fatalf("capped signals count=%d min=%d max=%d", count, minSeq, maxSeq)
	}
	head, err = s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != totalSignals || head.FloorSeq != 10 {
		t.Fatalf("head after cap = %+v (err=%v)", head, err)
	}

	pruned, err = s.PruneExpiredSignals(ctx, t0.Add(48*time.Hour))
	if err != nil || pruned != int64(store.SignalMaxPerWorkspaceKind) {
		t.Fatalf("batched expiry prune = (%d, %v), want (%d, nil)", pruned, err, store.SignalMaxPerWorkspaceKind)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("signals after batched expiry = %d", got)
	}
	head, err = s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != totalSignals || head.FloorSeq != totalSignals {
		t.Fatalf("head after batched expiry = %+v (err=%v)", head, err)
	}
}

func TestSignalPollPaginationFilteringAndMaxAge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_poll_a", "poll-a")
	mustHost(t, s, ws, "h_poll_b", "poll-b")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	upsertFindings(t, s, ws, "h_poll_a", t0,
		testFinding("fp-p1", models.CategoryExposure, models.SeverityCritical, "r1"),
		testFinding("fp-p2", models.CategoryExposure, models.SeverityCritical, "r2"),
		testFinding("fp-p3", models.CategoryExposure, models.SeverityCritical, "r3"),
	)
	upsertFindings(t, s, ws, "h_poll_b", t0.Add(10*time.Minute),
		testFinding("fp-p4", models.CategoryExposure, models.SeverityCritical, "r4"),
	)
	upsertFindings(t, s, ws, "h_poll_b", t0.Add(11*time.Minute),
		testFinding("fp-rt-poll", models.CategoryRuntime, models.SeverityHigh, "runtime"),
	)

	bootstrap, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		MaxAge: 1 * time.Second, HasMaxAge: true, Now: t0.Add(100 * time.Hour),
	})
	if err != nil {
		t.Fatalf("PollSignals bootstrap: %v", err)
	}
	if len(bootstrap.Records) != 0 || bootstrap.Records == nil || bootstrap.HeadSeq != 4 || bootstrap.FloorSeq != 0 ||
		bootstrap.NextSeq != 4 || bootstrap.HasMore || bootstrap.Truncated {
		t.Fatalf("bootstrap = %+v", bootstrap)
	}

	page, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		AfterSeq: bootstrap.NextSeq, HasCursor: true, Limit: 2,
	})
	if err != nil {
		t.Fatalf("PollSignals page1: %v", err)
	}
	if len(page.Records) != 0 || page.NextSeq != 4 || page.Truncated {
		t.Fatalf("page at bootstrap head = %+v", page)
	}
	page, err = s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		AfterSeq: 0, HasCursor: true, Limit: 2,
	})
	if err != nil {
		t.Fatalf("PollSignals replay page1: %v", err)
	}
	if len(page.Records) != 2 || !page.HasMore || page.NextSeq != 2 || page.HeadSeq != 4 || page.FloorSeq != 0 {
		t.Fatalf("page1 = %+v", page)
	}
	page2, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical, AfterSeq: page.NextSeq, HasCursor: true, Limit: 2,
	})
	if err != nil {
		t.Fatalf("PollSignals page2: %v", err)
	}
	if len(page2.Records) != 2 || page2.HasMore || page2.NextSeq != 4 || page2.Records[0].Seq != 3 {
		t.Fatalf("page2 = %+v", page2)
	}

	hostPage, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical, HostID: "h_poll_b", AfterSeq: 0, HasCursor: true,
	})
	if err != nil || len(hostPage.Records) != 1 || hostPage.Records[0].HostID != "h_poll_b" || hostPage.Records[0].Seq != 4 {
		t.Fatalf("host filter = %+v (err=%v)", hostPage, err)
	}
	sevPage, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindRuntimeDetected, MinSeverityRank: 5, AfterSeq: 0, HasCursor: true,
	})
	if err != nil || len(sevPage.Records) != 0 || sevPage.Records == nil {
		t.Fatalf("severity filter = %+v (err=%v)", sevPage, err)
	}

	ageNow := t0.Add(25 * time.Minute)
	agePage, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		AfterSeq: 0, HasCursor: true, MaxAge: 15 * time.Minute, HasMaxAge: true, Now: ageNow,
	})
	if err != nil {
		t.Fatalf("PollSignals maxAge: %v", err)
	}
	if !agePage.Truncated || len(agePage.Records) != 1 || agePage.Records[0].Seq != 4 {
		t.Fatalf("maxAge page = %+v", agePage)
	}
	freshPage, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindRuntimeDetected,
		AfterSeq: 0, HasCursor: true, MaxAge: 15 * time.Minute, HasMaxAge: true, Now: ageNow,
	})
	if err != nil || freshPage.Truncated || len(freshPage.Records) != 1 {
		t.Fatalf("fresh maxAge page = %+v (err=%v)", freshPage, err)
	}

	zeroAgePage, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		AfterSeq: 0, HasCursor: true, MaxAge: 0, HasMaxAge: true, Now: ageNow,
	})
	if err != nil || !zeroAgePage.Truncated || len(zeroAgePage.Records) != 0 {
		t.Fatalf("zero maxAge page = %+v (err=%v)", zeroAgePage, err)
	}
	upsertFindings(t, s, ws, "h_poll_b", ageNow,
		testFinding("fp-p5", models.CategoryExposure, models.SeverityCritical, "r5"),
	)
	zeroAgeFresh, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		AfterSeq: 0, HasCursor: true, MaxAge: 0, HasMaxAge: true, Now: ageNow,
	})
	if err != nil || !zeroAgeFresh.Truncated || len(zeroAgeFresh.Records) != 1 || zeroAgeFresh.Records[0].Seq != 5 {
		t.Fatalf("zero maxAge fresh page = %+v (err=%v)", zeroAgeFresh, err)
	}

	beyond, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical, AfterSeq: 99, HasCursor: true,
	})
	if err != nil || !beyond.Truncated || len(beyond.Records) != 0 || beyond.NextSeq != 5 || beyond.Records == nil {
		t.Fatalf("beyond head page = %+v (err=%v)", beyond, err)
	}
}

func TestSignalRuntimeOutOfOrderDoesNotRegressLastSeen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_rt_oo", "rt-oo")
	t0 := ts(2026, 1, 1, 10, 0, 0)
	high := testFinding("fp-rt-oo", models.CategoryRuntime, models.SeverityHigh, "runtime-exec")

	upsertFindings(t, s, ws, "h_rt_oo", t0, high)
	assertChanges(t, "initial", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened")

	upsertFindings(t, s, ws, "h_rt_oo", t0.Add(-10*time.Minute), high)
	assertChanges(t, "out of order", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened")
	stored, err := s.GetFindingByFingerprint(ctx, ws, "fp-rt-oo")
	if err != nil {
		t.Fatalf("GetFindingByFingerprint: %v", err)
	}
	if !stored.LastSeenAt.Equal(t0) {
		t.Fatalf("last_seen_at regressed to %s, want %s", stored.LastSeenAt, t0)
	}

	upsertFindings(t, s, ws, "h_rt_oo", t0.Add(25*time.Minute), high)
	assertChanges(t, "within quiet window since latest seen", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened")
	upsertFindings(t, s, ws, "h_rt_oo", t0.Add(55*time.Minute), high)
	assertChanges(t, "recurring after quiet window", readSignals(t, s, ws, store.SignalKindRuntimeDetected), "opened", "recurring")
}

func TestSignalFIMEmptySnapshotAndSuppressionExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_fim_empty", "fim-empty")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	empty := testFinding("fp-fim-empty", models.CategoryFIM, models.SeverityHigh, "fim-integrity-change")
	upsertFindings(t, s, ws, "h_fim_empty", t0, empty)
	assertChanges(t, "empty snapshot opened", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")
	upsertFindings(t, s, ws, "h_fim_empty", t0.Add(time.Minute), empty)
	assertChanges(t, "repeated empty snapshot coalesced", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")

	expires := t0.Add(2 * time.Hour)
	for _, fp := range []string{"fp-sup-same", "fp-sup-esc"} {
		if err := s.UpsertSuppression(ctx, models.Suppression{
			WorkspaceID: ws, HostID: "h_fim_empty", Fingerprint: fp, Reason: "test", CreatedBy: "user", ExpiresAt: &expires,
		}); err != nil {
			t.Fatalf("UpsertSuppression %s: %v", fp, err)
		}
	}
	sameSup := testFinding("fp-sup-same", models.CategoryFIM, models.SeverityHigh, "fim-integrity-change")
	sameSup.SnapshotID = "s1"
	escSup := testFinding("fp-sup-esc", models.CategoryExposure, models.SeverityHigh, "exposure")
	upsertFindings(t, s, ws, "h_fim_empty", t0.Add(time.Hour), sameSup, escSup)
	assertChanges(t, "suppressed findings emit nothing", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("suppressed critical finding emitted %d signals", got)
	}

	escAfter := escSup
	escAfter.Severity = models.SeverityCritical
	upsertFindings(t, s, ws, "h_fim_empty", t0.Add(3*time.Hour), sameSup, escAfter)
	assertChanges(t, "same-severity suppression expiry emits nothing", readSignals(t, s, ws, store.SignalKindFIMChanged), "opened")
	assertChanges(t, "escalated suppression expiry emits escalated", readSignals(t, s, ws, store.SignalKindFindingCritical), "escalated")
}

func TestSignalPreservesIdentifiersAndRuleAllowlist(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_ident", "ident")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	builtin := testFinding("fp-builtin", models.CategoryExposure, models.SeverityCritical, " "+analyzer.RuleExposurePublicPort+" ")
	builtin.ID = strings.Repeat("i", 300)
	custom := testFinding("fp-custom", models.CategoryExposure, models.SeverityCritical, "custom-injected-rule")
	custom.ID = "fnd-keep\x01verbatim"

	upsertFindings(t, s, ws, "h_ident", t0, builtin, custom)
	records := readSignals(t, s, ws, store.SignalKindFindingCritical)
	if len(records) != 2 {
		t.Fatalf("ident signals = %d, want 2", len(records))
	}
	if records[0].RuleID != analyzer.RuleExposurePublicPort {
		t.Fatalf("builtin rule_id = %q, want %q", records[0].RuleID, analyzer.RuleExposurePublicPort)
	}
	if records[0].FindingID != strings.Repeat("i", 300) {
		t.Fatalf("long finding_id = %q, want verbatim", records[0].FindingID)
	}
	if records[1].RuleID != "" {
		t.Fatalf("custom rule_id = %q, want empty", records[1].RuleID)
	}
	if records[1].FindingID != "fnd-keep\x01verbatim" {
		t.Fatalf("control finding_id = %q, want verbatim", records[1].FindingID)
	}

	allRules := []string{
		analyzer.RuleFirewallInactive, analyzer.RuleFirewallDefaultAllow,
		analyzer.RuleExposureSensitive, analyzer.RuleExposureFirewalled, analyzer.RuleExposurePublicPort,
		analyzer.RuleSSHRootLogin, analyzer.RuleSSHPasswordAuth, analyzer.RuleSSHEmptyPasswords,
		analyzer.RuleDockerPrivileged, analyzer.RuleDockerSockMount, analyzer.RuleDockerRootUser, analyzer.RuleDockerHostNamespace,
		analyzer.RuleTLSExpired, analyzer.RuleTLSExpiringSoon, analyzer.RuleTLSSelfSigned, analyzer.RuleTLSLegacyProtocol,
		analyzer.RuleTLSWeakKey, analyzer.RuleCryptoNoPQCKex, analyzer.RuleCVEPackage,
		analyzer.RuleToxicPublicDocker, analyzer.RuleToxicPublicService, analyzer.RuleToxicPublicSSH,
		analyzer.RuleServiceNeedsRestart,
		analyzer.RuleComplianceFIPSDisabled, analyzer.RuleComplianceAuditdInactive, analyzer.RuleComplianceASLRWeak,
		analyzer.RuleComplianceMACDisabled, analyzer.RuleComplianceTimeSyncMissing, analyzer.RuleComplianceUID0Extra,
		analyzer.RuleComplianceEmptyPassword, analyzer.RuleComplianceSSHWeakCrypto, analyzer.RuleComplianceAutoUpdatesMissing,
		analyzer.RuleComplianceFapolicydInactive, analyzer.RuleComplianceFapolicydPermissive,
		analyzer.RuleFIMCriticalFileChanged, analyzer.RuleFIMLdSoPreloadPresent, analyzer.RuleLogsSSHBruteforce,
		analyzer.RuleRuntimeReverseShell, analyzer.RuleRuntimeContainerEscape, analyzer.RuleRuntimeMemfdExec,
		analyzer.RuleRuntimeCryptoMiner, analyzer.RuleRuntimeCredentialAccess, analyzer.RuleRuntimeUnexpectedPrivEsc,
		analyzer.RuleRuntimeSuspiciousOutbound, analyzer.RuleRuntimeAgenticReconBurst, analyzer.RuleRuntimeAgenticExploitLoop,
		analyzer.RuleRuntimeOffensiveTooling, analyzer.RuleRuntimeAgenticAttackChain, analyzer.RuleRuntimeCanaryAccess,
	}
	for _, rule := range allRules {
		if !store.IsBuiltinSignalRuleID(rule) {
			t.Fatalf("builtin rule %q rejected by IsBuiltinSignalRuleID", rule)
		}
	}
}

func TestSignalNoncanonicalLongHostIDPurged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	const ws2 = "ws_long_move"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "LongMove"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	longDel := " host-del:" + strings.Repeat("d", 200) + " "
	longMove := "host-move:" + strings.Repeat("m", 200)
	mustHost(t, s, ws, longDel, "long-del")
	mustHost(t, s, ws, longMove, "long-move")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	upsertFindings(t, s, ws, longDel, t0, testFinding("fp-long-del", models.CategoryExposure, models.SeverityCritical, analyzer.RuleExposurePublicPort))
	upsertFindings(t, s, ws, longMove, t0.Add(time.Minute), testFinding("fp-long-move", models.CategoryExposure, models.SeverityCritical, analyzer.RuleExposurePublicPort))
	all := readSignals(t, s, ws, store.SignalKindFindingCritical)
	if len(all) != 2 || all[0].HostID != longDel || all[1].HostID != longMove {
		t.Fatalf("long host signals = %+v", all)
	}

	if err := s.DeleteHost(ctx, ws, longDel); err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}
	all = readSignals(t, s, ws, store.SignalKindFindingCritical)
	if len(all) != 1 || all[0].HostID != longMove {
		t.Fatalf("signals after DeleteHost long host = %+v", all)
	}
	if err := s.MoveHost(ctx, ws, ws2, longMove); err != nil {
		t.Fatalf("MoveHost: %v", err)
	}
	if got := len(readSignals(t, s, ws, store.SignalKindFindingCritical)); got != 0 {
		t.Fatalf("source signals after MoveHost long host = %d, want 0", got)
	}
}

func TestSignalKEVWhitespaceEvidenceNoReemit(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_kev_ws", "kev-ws")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	cve := testFinding("fp-cve-ws", models.CategoryCVE, models.SeverityCritical, analyzer.RuleCVEPackage)
	upsertFindings(t, s, ws, "h_kev_ws", t0, cve)
	withWS := cve
	withWS.Evidence = map[string]any{"kev": " true \n"}
	upsertFindings(t, s, ws, "h_kev_ws", t0.Add(time.Minute), withWS)
	upsertFindings(t, s, ws, "h_kev_ws", t0.Add(2*time.Minute), withWS)
	withUnicodeWS := cve
	withUnicodeWS.Evidence = map[string]any{"kev": "\vtrue\f\u00a0"}
	upsertFindings(t, s, ws, "h_kev_ws", t0.Add(3*time.Minute), withUnicodeWS)
	upsertFindings(t, s, ws, "h_kev_ws", t0.Add(4*time.Minute), withUnicodeWS)
	assertChanges(t, "kev whitespace no reemit", readSignals(t, s, ws, store.SignalKindCVEKEV), "kev_promoted")
}

func TestSignalPollAtHeadShortCircuit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_head", "head")
	t0 := ts(2026, 1, 1, 10, 0, 0)
	upsertFindings(t, s, ws, "h_head", t0, testFinding("fp-head", models.CategoryExposure, models.SeverityCritical, analyzer.RuleExposurePublicPort))
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != 1 {
		t.Fatalf("head = %+v (err=%v)", head, err)
	}
	page, err := s.PollSignals(ctx, store.SignalQuery{
		WorkspaceID: ws, Kind: store.SignalKindFindingCritical,
		AfterSeq: head.HeadSeq, HasCursor: true, Limit: 100,
		MaxAge: time.Nanosecond, HasMaxAge: true, Now: t0.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("PollSignals at head: %v", err)
	}
	if page.Records == nil || len(page.Records) != 0 || page.HeadSeq != head.HeadSeq || page.FloorSeq != head.FloorSeq ||
		page.NextSeq != head.HeadSeq || page.HasMore || page.Truncated {
		t.Fatalf("poll at head = %+v", page)
	}
}

func TestSignalMultiKindRetentionAndWorkspaceCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	t0 := ts(2026, 1, 1, 10, 0, 0)
	kinds := []string{
		store.SignalKindFindingCritical, store.SignalKindFIMChanged, store.SignalKindAttackPathOpened,
		store.SignalKindCVEKEV, store.SignalKindRuntimeDetected, "custom.kind",
	}
	const perKind = store.SignalMaxPerWorkspaceKind

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	headStmt, err := tx.PrepareContext(ctx, `INSERT INTO mcp_signal_heads(workspace_id, kind, head_seq, floor_seq) VALUES(?, ?, ?, 0)`)
	if err != nil {
		t.Fatalf("prepare head: %v", err)
	}
	defer headStmt.Close()
	for _, kind := range kinds {
		if _, err := headStmt.ExecContext(ctx, ws, kind, perKind); err != nil {
			t.Fatalf("insert head %s: %v", kind, err)
		}
	}
	insertStmt, err := tx.PrepareContext(ctx,
		`INSERT INTO mcp_signals(workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind)
		 VALUES(?, ?, ?, ?, ?, '', '', 'exposure', 5, 'r', 'opened')`)
	if err != nil {
		t.Fatalf("prepare signal: %v", err)
	}
	defer insertStmt.Close()
	for seq := 1; seq <= perKind; seq++ {
		for _, kind := range kinds {
			eventID := kind + ":" + time.Duration(seq).String()
			if _, err := insertStmt.ExecContext(ctx, ws, kind, seq, eventID, formatTime(t0)); err != nil {
				t.Fatalf("insert signal %s/%d: %v", kind, seq, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}

	total, err := s.PruneExpiredSignals(ctx, t0)
	if err != nil {
		t.Fatalf("PruneExpiredSignals: %v", err)
	}
	if total != int64(len(kinds)*perKind-store.SignalMaxPerWorkspace) {
		t.Fatalf("workspace cap pruned = %d, want %d", total, len(kinds)*perKind-store.SignalMaxPerWorkspace)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_signals WHERE workspace_id = ?`, ws).Scan(&count); err != nil {
		t.Fatalf("count signals: %v", err)
	}
	if count != store.SignalMaxPerWorkspace {
		t.Fatalf("workspace signals after cap = %d, want %d", count, store.SignalMaxPerWorkspace)
	}
	for _, kind := range kinds {
		var kindCount int
		var floor, minSeq int64
		if err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*), COALESCE(MIN(seq), 0) FROM mcp_signals WHERE workspace_id = ? AND kind = ?`,
			ws, kind).Scan(&kindCount, &minSeq); err != nil {
			t.Fatalf("count kind %s: %v", kind, err)
		}
		head, err := s.GetSignalHead(ctx, ws, kind)
		if err != nil {
			t.Fatalf("head kind %s: %v", kind, err)
		}
		floor = head.FloorSeq
		if kindCount == 0 || floor == 0 || minSeq <= floor {
			t.Fatalf("kind %s count=%d floor=%d minSeq=%d", kind, kindCount, floor, minSeq)
		}
	}
}

func TestSignalPruneExpiryQueryPlanUsesOccurredAtIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	rows, err := s.db.QueryContext(ctx,
		`EXPLAIN QUERY PLAN SELECT rowid, workspace_id, kind, seq FROM mcp_signals WHERE occurred_at < ? ORDER BY occurred_at ASC, rowid ASC LIMIT ?`,
		formatTime(ts(2026, 1, 1, 10, 0, 0)), store.SignalPruneBatchSize)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate plan: %v", err)
	}
	if !strings.Contains(strings.Join(details, " | "), "idx_mcp_signals_occurred_at") {
		t.Fatalf("query plan = %v, want use of idx_mcp_signals_occurred_at", details)
	}
}

func TestSignalOnSignalCommittedFiresAfterCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_notify", "notify")
	t0 := ts(2026, 1, 1, 10, 0, 0)

	var got []store.SignalNotification
	var callbackHead store.SignalHead
	var callbackErr error
	unsubscribe := s.OnSignalCommitted(func(n store.SignalNotification) {
		got = append(got, n)
		callbackHead, callbackErr = s.GetSignalHead(ctx, n.WorkspaceID, n.Kind)
	})
	t.Cleanup(unsubscribe)

	expect := func(label string, want ...store.SignalNotification) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s notifications = %+v, want %+v", label, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s notifications = %+v, want %+v", label, got, want)
			}
		}
	}

	upsertFindings(t, s, ws, "h_notify", t0, testFinding("fp-notify-crit", models.CategoryExposure, models.SeverityCritical, "r"))
	expect("UpsertFindings", store.SignalNotification{WorkspaceID: ws, Kind: store.SignalKindFindingCritical, HeadSeq: 1})
	if callbackErr != nil || callbackHead.HeadSeq != 1 {
		t.Fatalf("committed signal not visible in callback: head=%+v err=%v", callbackHead, callbackErr)
	}

	got = nil
	if _, err := s.ReplaceHostFindings(ctx, ws, "h_notify", []models.Finding{
		testFinding("fp-notify-rt", models.CategoryRuntime, models.SeverityHigh, "runtime-exec"),
	}, t0.Add(time.Minute)); err != nil {
		t.Fatalf("ReplaceHostFindings: %v", err)
	}
	expect("ReplaceHostFindings", store.SignalNotification{WorkspaceID: ws, Kind: store.SignalKindRuntimeDetected, HeadSeq: 1})

	host, err := s.GetHost(ctx, ws, "h_notify")
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	got = nil
	fim := testFinding("fp-notify-fim", models.CategoryFIM, models.SeverityHigh, "fim-integrity-change")
	fim.SnapshotID = "snap_notify"
	snap := models.Snapshot{ID: "snap_notify", CollectedAt: t0.Add(2 * time.Minute), CreatedAt: t0.Add(2 * time.Minute)}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, *host, snap, nil, []models.Finding{fim}, false, "", 0); err != nil {
		t.Fatalf("AcceptSnapshotAtomic: %v", err)
	}
	expect("AcceptSnapshotAtomic", store.SignalNotification{WorkspaceID: ws, Kind: store.SignalKindFIMChanged, HeadSeq: 1})

	got = nil
	if _, _, err := s.CommitHostAnalysisIfRevision(ctx, ws, host.ID, 1,
		[]models.Finding{testFinding("fp-notify-commit", models.CategoryExposure, models.SeverityCritical, "r")},
		nil, t0.Add(3*time.Minute)); err != nil {
		t.Fatalf("CommitHostAnalysisIfRevision: %v", err)
	}
	expect("CommitHostAnalysisIfRevision", store.SignalNotification{WorkspaceID: ws, Kind: store.SignalKindFindingCritical, HeadSeq: 2})

	got = nil
	if _, _, err := s.CommitHostAnalysisIfRevision(ctx, ws, host.ID, 0,
		[]models.Finding{testFinding("fp-notify-stale", models.CategoryExposure, models.SeverityCritical, "r")},
		nil, t0.Add(4*time.Minute)); !errors.Is(err, store.ErrStaleRevision) {
		t.Fatalf("stale revision error = %v, want ErrStaleRevision", err)
	}
	expect("stale revision")

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if _, _, err := s.syncHostFindingsWithSignalsCategoryTx(ctx, tx, ws, "h_notify",
		[]models.Finding{testFinding("fp-notify-rollback", models.CategoryExposure, models.SeverityCritical, "r")},
		t0.Add(5*time.Minute), false, true, ""); err != nil {
		t.Fatalf("syncHostFindingsWithSignalsCategoryTx: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	expect("rollback")

	got = nil
	unsubscribe()
	upsertFindings(t, s, ws, "h_notify", t0.Add(6*time.Minute),
		testFinding("fp-notify-after-unsub", models.CategoryExposure, models.SeverityCritical, "r"))
	expect("unsubscribed")
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	if err != nil || head.HeadSeq != 3 {
		t.Fatalf("head after unsubscribe = %+v err=%v, want HeadSeq 3", head, err)
	}
	s.OnSignalCommitted(nil)()
}
