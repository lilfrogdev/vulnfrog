package sqlite

import (
	"encoding/json"
	"math"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestFindingReachabilityMigrationV35(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "v34.db")
	raw := openLegacyEnterpriseDB(t, path, 34)
	_, err := raw.ExecContext(ctx, `
		INSERT INTO workspaces(id, name, created_at) VALUES ('ws', 'existing', CURRENT_TIMESTAMP);
		INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES ('host', 'ws', 'host', CURRENT_TIMESTAMP);
		INSERT INTO findings(id, workspace_id, host_id, fingerprint, category, severity, status, evidence_json, first_seen_at, last_seen_at)
			VALUES ('f', 'ws', 'host', 'fp', 'cve', 'high', 'open', '{"package":"lib"}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
		INSERT INTO governance_prune_leases(workspace_id, prune_token, started_at_ms) VALUES ('ws', 'lease', 123);
		INSERT INTO ebpf_workload_baselines(id, workspace_id, host_id, workload_key, observation_count,
			first_observed_at, last_observed_at, created_at, updated_at)
			VALUES ('baseline', 'ws', 'host', 'host:web', 42, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
		INSERT INTO cloud_posture_snapshots(id, workspace_id, provider, account_id, region, collected_at, received_at,
			coverage_status, asset_count, finding_count, content_hash, coverage_json, assets_json, findings_json)
			VALUES ('cloud', 'ws', 'aws', 'account', 'west', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'complete', 0, 0,
				'hash', CAST('{}' AS BLOB), CAST('[]' AS BLOB), CAST('[]' AS BLOB))`)
	if closeErr := raw.Close(); err != nil || closeErr != nil {
		t.Fatalf("seed v34: %v, close: %v", err, closeErr)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var version, leases, baselines, cloud int
	var reachability string
	err = s.db.QueryRowContext(ctx, `SELECT (SELECT MAX(version) FROM schema_migrations),
		(SELECT COUNT(*) FROM governance_prune_leases WHERE workspace_id='ws' AND prune_token='lease' AND started_at_ms=123),
		(SELECT COUNT(*) FROM ebpf_workload_baselines WHERE workspace_id='ws' AND id='baseline' AND observation_count=42),
		(SELECT COUNT(*) FROM cloud_posture_snapshots WHERE workspace_id='ws' AND id='cloud' AND content_hash='hash'),
		reachability_json FROM findings WHERE id='f'`).Scan(&version, &leases, &baselines, &cloud, &reachability)
	if err != nil || version != expectedSchemaVersion || leases != 1 || baselines != 1 || cloud != 1 || reachability != "" {
		t.Fatalf("v%d leases=%d baselines=%d cloud=%d reachability=%q err=%v", version, leases, baselines, cloud, reachability, err)
	}
	f, err := s.GetFinding(ctx, "ws", "f")
	if err != nil || f.Fingerprint != "fp" || f.Evidence["package"] != "lib" || f.Reachability != nil {
		t.Fatalf("upgraded finding = %+v, err=%v", f, err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET reachability_json='{"state":"reachable"}' WHERE id='f';
		DELETE FROM schema_migrations WHERE version=35`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if f, err := s.GetFinding(ctx, "ws", "f"); err != nil || f.Reachability == nil || f.Reachability.State != models.Reachable {
		t.Fatalf("repeated migration lost reachability: %+v, %v", f, err)
	}
}

func TestFindingReachabilityRoundTrip(t *testing.T) {
	t.Parallel()
	s, ctx := newTestStore(t), t.Context()
	const ws, host, dst = models.DefaultWorkspaceID, "host", "destination"
	mustHost(t, s, ws, host, host)
	seedEnterpriseWorkspace(t, s, dst)
	h, err := s.GetHost(ctx, ws, host)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	decision := models.ReachabilityDecision{
		State: models.Reachable, HighestStage: models.ReachabilityStageLoaded,
		Coverage: models.ReachabilityCoverageComplete, Reasons: []string{"library mapped", "observed twice"},
		EvidenceHashes: []string{"sha256:abc", "sha256:def"}, VerdictVersion: models.ReachabilityVerdictVersion,
		ObservedAt: time.Date(2026, 9, 1, 12, 31, 59, 123456789, time.FixedZone("offset", 19800)),
	}
	f := testFinding("fp", models.CategoryCVE, models.SeverityCritical, "rule")
	f.ID, f.Reachability = "f", &decision
	upsertFindings(t, s, ws, host, now, f)
	want := decision
	want.ObservedAt = want.ObservedAt.UTC()
	check := func(label string, got *models.Finding, err error) {
		t.Helper()
		if err != nil || got == nil || got.ID != f.ID || !reflect.DeepEqual(got.Reachability, &want) {
			t.Fatalf("%s: got %+v err=%v, want reachability %+v", label, got, err, want)
		}
	}
	got, err := s.GetFinding(ctx, ws, f.ID)
	check("GetFinding", got, err)
	got, err = s.GetFindingByFingerprint(ctx, ws, f.Fingerprint)
	check("GetFindingByFingerprint", got, err)
	byID, err := s.GetFindingsByIDs(ctx, ws, []string{f.ID})
	fromIDs := byID[f.ID]
	check("GetFindingsByIDs", &fromIDs, err)
	checkList := func(label string, findings []models.Finding, err error) {
		t.Helper()
		if err != nil || len(findings) != 1 {
			t.Fatalf("%s: got %d findings, err=%v", label, len(findings), err)
		}
		check(label, &findings[0], nil)
	}
	listed, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: host})
	checkList("ListFindings", listed, err)
	overview, err := s.GetFleetFindingOverview(ctx, ws, store.FindingFilter{}, 10)
	checkList("GetFleetFindingOverview", overview.TopToxicFindings, err)
	insertCaseTestRow(t, s, ws, host, "case", "key", "open", 1, now.UnixMilli(), nil, nil)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id,
		category, target_hash, first_seen_ms, last_seen_ms, active) VALUES (?, 'case', 'f', 'fp', 'rule', 'cve', ?, ?, ?, 1)`,
		ws, caseTestHash("target"), now.UnixMilli(), now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	linked, err := s.LoadOpenCaseFindings(ctx, ws, "case")
	checkList("LoadOpenCaseFindings", linked.Findings, err)

	want.State, want.HighestStage = models.NotObserved, models.ReachabilityStagePresent
	f.Reachability = &want
	replaced, err := s.ReplaceHostFindings(ctx, ws, host, []models.Finding{f}, now)
	checkList("ReplaceHostFindings", replaced, err)
	got, err = s.GetFinding(ctx, ws, f.ID)
	check("replaced", got, err)
	f.Reachability = nil
	upsertFindings(t, s, ws, host, now, f)
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT reachability_json FROM findings WHERE id=?`, f.ID).Scan(&raw); err != nil || raw != "" {
		t.Fatalf("cleared reachability = %q, err=%v", raw, err)
	}
	f.Reachability = &want
	committed, _, err := s.CommitHostAnalysisIfRevision(ctx, ws, host, h.Revision, []models.Finding{f}, nil, now)
	checkList("CommitHostAnalysisIfRevision", committed, err)
	bad := want
	bad.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	f.Reachability = &bad
	if _, err := s.UpsertFindings(ctx, ws, host, []models.Finding{f}, now.Add(time.Second)); err == nil {
		t.Fatal("expected error for unmarshalable reachability ObservedAt")
	}
	got, err = s.GetFinding(ctx, ws, f.ID)
	check("failed marshal preserved prior decision", got, err)
	f.Reachability = &want
	for _, badEPSS := range []any{json.Number("bad"), json.Number("NaN"), json.Number("Inf"), json.Number(" "), math.NaN()} {
		badFinding := f
		badFinding.Evidence = map[string]any{"package": "lib", "epss_score": badEPSS}
		if _, err := s.UpsertFindings(ctx, ws, host, []models.Finding{badFinding}, now.Add(2*time.Second)); err == nil {
			t.Fatalf("expected error for unmarshalable evidence epss_score=%#v", badEPSS)
		}
		got, err = s.GetFinding(ctx, ws, f.ID)
		check("failed evidence marshal preserved prior finding", got, err)
	}
	resolved, _, err := s.ResolveFinding(ctx, ws, f.ID, now)
	check("ResolveFinding", resolved, err)
	log := testFinding("log", models.CategoryLogs, models.SeverityHigh, analyzer.RuleLogsSSHBruteforce)
	log.Reachability = &want
	opts := store.CommitAnalysisOptions{ResolvedEvidencePatches: map[string]map[string]any{f.Fingerprint: {"source": "patched"}}}
	if _, _, err := s.CommitHostAnalysisWithOrigin(ctx, ws, host, h.Revision, models.OriginPolicy, "", []models.Finding{log}, nil, now, opts); err != nil {
		t.Fatal(err)
	}
	if err := s.MoveHost(ctx, ws, dst, host); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetFinding(ctx, dst, f.ID)
	check("moved resolved finding", got, err)
	if got.Status != models.FindingStatusResolved || got.Evidence["source"] != "patched" {
		t.Fatalf("resolved evidence patch missing: %+v", got)
	}
	moved, err := s.GetFindingByFingerprint(ctx, dst, log.Fingerprint)
	if err != nil || moved.Evidence["workspace_moved_at"] == nil || !reflect.DeepEqual(moved.Reachability, &want) {
		t.Fatalf("moved log finding = %+v, err=%v", moved, err)
	}

	for _, invalid := range []string{"", " \t\n", "null", "[", "[]", "true", "1", `"reachable"`, `{"state":"reachable","observed_at":"bad"}`} {
		if _, err := s.db.ExecContext(ctx, `UPDATE findings SET reachability_json=? WHERE id=?`, invalid, f.ID); err != nil {
			t.Fatal(err)
		}
		if got, err := s.GetFinding(ctx, dst, f.ID); err != nil || got.Reachability != nil {
			t.Fatalf("reachability %q: got %+v, err=%v", invalid, got, err)
		}
	}
}
