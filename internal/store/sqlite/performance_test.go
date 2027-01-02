package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestMigration26KEVAndTrigramIndexes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const ws = models.DefaultWorkspaceID
	path := filepath.Join(t.TempDir(), "v25.db")
	raw := openLegacyEnterpriseDB(t, path, 25)
	defer raw.Close()
	now := time.Now().UTC()
	stamp := formatTime(now)
	exec := func(db *sql.DB, query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(raw, `INSERT INTO workspaces(id,name,created_at) VALUES(?, 'test', ?)`, ws, stamp)
	exec(raw, `INSERT INTO hosts(id,workspace_id,hostname,created_at) VALUES('host', ?, 'test', ?)`, ws, stamp)
	const seed = `INSERT INTO findings(id,workspace_id,host_id,fingerprint,title,category,evidence_json,status,first_seen_at,last_seen_at)
		VALUES(?,?,'host',?,?,?,?,'open',?,?)`
	for i, tc := range []struct{ category, value string }{
		{"cve", "true"}, {"cve", "1"}, {"cve", `" On "`}, {"cve", `"YES"`}, {"cve", `"\tTrUe\n"`}, {"cve", `"1"`},
		{"cve", "false"}, {"cve", "0"}, {"cve", `"no"`}, {"cve", "null"}, {"logs", "true"}, {"cve", "{}"},
	} {
		id := fmt.Sprintf("f%02d", i)
		exec(raw, seed, id, ws, id, "legacytext", tc.category, `{"kev":`+tc.value+`}`, stamp, stamp)
	}
	const pkgSeed = `INSERT INTO inventory_packages(workspace_id,host_id,name,updated_at) VALUES(?,'host',?,?)`
	exec(raw, pkgSeed, ws, "legacytext", stamp)
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("upgraded schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	var ids string
	if err := s.db.QueryRowContext(ctx, `SELECT group_concat(id ORDER BY id) FROM findings WHERE kev = 1`).Scan(&ids); err != nil || ids != "f00,f01,f02,f03,f04,f05" {
		t.Fatalf("backfilled KEV ids = %s, err = %v", ids, err)
	}
	check := func(needle string, findings, packages int) {
		t.Helper()
		for table, want := range map[string]int{"findings_fts": findings, "inventory_packages_fts": packages} {
			var got int
			if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE `+table+` MATCH ?`, trigramMatch(needle)).Scan(&got); err != nil || got != want {
				t.Fatalf("%s MATCH %q = %d, want %d, err = %v", table, needle, got, want, err)
			}
		}
	}
	check("legacytext", 12, 1)
	exec(s.db, seed, "new", ws, "new", "inserttext", "cve", "{}", stamp, stamp)
	exec(s.db, pkgSeed, ws, "inserttext", stamp)
	check("inserttext", 1, 1)
	const value = `UpdateText "FOO" */%_ 東京魚🦊 !!! a""b c++`
	exec(s.db, `UPDATE findings SET title = ? WHERE id = 'new'`, value)
	exec(s.db, `UPDATE inventory_packages SET name = ? WHERE name = 'inserttext'`, value)
	check("inserttext", 0, 0)
	check("updatetext", 1, 1)
	for _, q := range []string{"  updATEtext ", `"foo"`, "*/%_", "東京魚", "魚🦊", "!!!", `a""b`, "c++", "x-y", "NOT zzz"} {
		want := 1
		if q == "x-y" || q == "NOT zzz" {
			want = 0
		}
		findings, err := s.ListFindings(ctx, ws, store.FindingFilter{Query: q})
		if err != nil || len(findings) != want {
			t.Fatalf("finding search %q = %d, want %d, err = %v", q, len(findings), want, err)
		}
		packages, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{Query: q})
		if err != nil || len(packages) != want {
			t.Fatalf("package search %q = %d, want %d, err = %v", q, len(packages), want, err)
		}
	}
	exec(s.db, `DELETE FROM findings WHERE id = 'new'`)
	exec(s.db, `DELETE FROM inventory_packages WHERE name = ?`, value)
	check("updatetext", 0, 0)
}

func TestSQLiteQueryPlansV27(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	check := func(query string, args []any, wants ...string) string {
		t.Helper()
		plan := explainPlanDetails(t, s, query, args...)
		wave1PlanContains(t, query, plan, wants...)
		return plan
	}
	where, args := findingWhere(ws, store.FindingFilter{Status: models.FindingStatusOpen})
	check(fleetFindingCountsSQL+where, args, "COVERING INDEX idx_findings_ws_status_rank_cat")
	check(workspacePostureCountsSQL, []any{ws}, "COVERING INDEX idx_findings_ws_status_rank_cat")
	check(`SELECT EXISTS(SELECT 1 FROM delivery_outbox WHERE workspace_id = ? AND kind = ? AND status IN ('pending','leased')
        AND json_extract(payload_json, '$.case_id') = ? AND json_extract(payload_json, '$.webhook_id') = ?)`,
		[]any{ws, models.DeliveryKindCaseWebhook, "case", "webhook"}, "idx_delivery_outbox_ws_kind_active")
	check(pendingDeliveryCountsSQL, nil, "COVERING INDEX idx_delivery_outbox_kind_active")
	query, args := listCasesQuery(ws, store.CaseFilter{}, 0, "")
	check(query, args, "idx_case_findings_ws_case_active")
	stamp := formatTime(time.Now())
	check(expiredSuppressionsSQL, []any{ws, stamp}, "idx_suppressions_ws_expires")
	for i := range 50 {
		hid := fmt.Sprintf("plan_host_%03d", i)
		mustHost(t, s, ws, hid, hid)
		status := models.AnalysisJobStatusCompleted
		if i < 3 {
			status = models.AnalysisJobStatusPending
		} else if i < 5 {
			status = models.AnalysisJobStatusRunning
		}
		if _, err := s.db.ExecContext(t.Context(),
			`INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, created_at, updated_at) VALUES(?, ?, ?, ?, 1, ?, 0, 3, ?, ?)`,
			fmt.Sprintf("job_%04d", i), ws, hid, fmt.Sprintf("snap_%04d", i), status, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.ExecContext(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	plan := check(leaseAnalysisJobSQL, []any{stamp, stamp}, "MERGE (UNION ALL)")
	if strings.Count(plan, "idx_analysis_jobs_active_created") != 2 || strings.Contains(plan, "TEMP B-TREE") || strings.Contains(plan, "MULTI-INDEX OR") {
		t.Fatalf("lease plan = %s", plan)
	}
	for _, q := range []string{"東京", "東京魚"} {
		query, args := listFindingsPlanQuery(store.FindingFilter{Query: q})
		pkgQuery, pkgArgs := searchInventoryPackagesQuery(ws, store.InventoryFilter{Query: q})
		for name, plan := range map[string]string{"findings_fts": explainPlanDetails(t, s, query, args...), "inventory_packages_fts": explainPlanDetails(t, s, pkgQuery, pkgArgs...)} {
			if strings.Contains(plan, name+" VIRTUAL TABLE INDEX") != (q == "東京魚") {
				t.Fatalf("search %q plan = %s", q, plan)
			}
		}
	}
}

func checkHostPosture(t *testing.T, s *SQLiteStore, host string, want []models.Finding) {
	t.Helper()
	got, err := loadHostFindingsTx(t.Context(), s.reader(), models.DefaultWorkspaceID, host)
	if err != nil {
		t.Fatal(err)
	}
	if analyzer.CountOpenFindings(got) != analyzer.CountOpenFindings(want) {
		t.Fatalf("posture counts: got %v want %v", analyzer.CountOpenFindings(got), analyzer.CountOpenFindings(want))
	}
	// Some tiers round to the same penalty for one critical finding.
	for _, n := range []int{1, 5} {
		score := analyzer.ComputePostureScore(slices.Repeat(got, n))
		expected := analyzer.ComputePostureScore(slices.Repeat(want, n))
		if score != expected {
			t.Fatalf("score for %d copies = %d, want %d; aggregate=%+v findings=%+v", n, score, expected, got, want)
		}
	}
}

func TestHostPostureAggregateMatchesAnalyzer(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const host = "posture"
	mustHost(t, s, ws, host, host)
	now := time.Now().UTC()
	check := func(ev map[string]any, decision *models.ReachabilityDecision, kev bool) {
		t.Helper()
		f := testFinding("cve", models.CategoryCVE, models.SeverityCritical, "rule")
		f.Evidence, f.Reachability, f.KEV = ev, decision, kev
		persisted, err := s.ReplaceHostFindings(t.Context(), ws, host, []models.Finding{f}, now)
		if err != nil {
			t.Fatal(err)
		}
		checkHostPosture(t, s, host, persisted)
	}
	dormant := &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}
	for _, decision := range []*models.ReachabilityDecision{
		nil, {State: models.Reachable, Coverage: models.ReachabilityCoverageComplete},
		{State: models.Unknown, Coverage: models.ReachabilityCoverageComplete},
		{State: models.NotObserved, Coverage: models.ReachabilityCoveragePartial},
		{State: models.NotObserved, Coverage: models.ReachabilityCoverageUnavailable}, dormant,
	} {
		check(nil, decision, false)
		check(map[string]any{"package": "lib"}, decision, false)
	}
	check(map[string]any{"package": "lib"}, dormant, true)
	check(map[string]any{"kev": 1, "package": "lib"}, dormant, true)
	for _, ev := range []map[string]any{
		nil, {"exposed": true}, {"exposed": "\tON\n"}, {"exposed": " yEs "}, {"exposed": "1"}, {"exposed": 1, "fix_available": false},
		{"exposed": false, "package": "lib"}, {"exposed": "no", "package": "lib"}, {"exposed": []any{true}, "package": "lib"},
		{"kev": true, "package": "lib"}, {"kev": "\u2003TRue\n", "package": "lib"}, {"kev": "on", "package": "lib"},
		{"kev": "1", "package": "lib"}, {"kev": 1, "package": "lib"}, {"kev": false, "package": "lib"},
		{"epss_score": 0.1, "package": "lib"}, {"epss_score": 0.09999, "package": "lib"}, {"epss_score": 1, "package": "lib"},
		{"epss_score": "0.5", "package": "lib"}, {"epss_score": true, "package": "lib"}, {"epss_score": nil, "package": "lib"},
		{"fix_status": " Unknown\t", "fix_available": false}, {"fix_status": "unKnown", "package": "lib"},
		{"fix_status": false, "package": "lib"}, {"fix_available": true, "package": "lib"}, {"fix_available": false, "fixed_version": "2"},
		{"fix_available": "false"}, {"fix_available": 0}, {"fix_available": "true", "package": "lib"},
		{"package": "\u00a0 "}, {"package": 1}, {"package": "lib", "fixed_version": 1}, {"package": "lib", "fixed_version": " \t"},
		{"package": "lib", "fixed_version": "2"}, {"package": "lib", "fixed_version": nil}, {"package": "lib", "fix_available": nil},
		{"running": true}, {"running": "falſe"}, {"running": 1}, {"running": []any{}}, {"exposed": "falſe"},
		{"kev": "falſe", "package": "lib"}, {"kev": []any{false}, "package": "lib"},
		{"epss_score": "-0.0"}, {"epss_score": "-1e-400"}, {"epss_score": "0.05"}, {"epss_score": "bad"},
		{"epss_score": 0.0}, {"epss_score": -0.02}, {"epss_score": json.Number("0.5"), "package": "lib"},
		{"epss_score": json.Number("0.05"), "package": "lib"}, {"epss_score": json.Number("-0.0"), "package": "lib"},
		{"epss_score": json.Number("-1e-400"), "package": "lib"}, {"epss_score": json.Number("1e400"), "package": "lib"},
		{"epss_score": json.Number(""), "package": "lib"},
		{"epss_score": int32(1), "package": "lib"}, {"epss_score": uint(1), "package": "lib"},
		{"fix_available": true, "fixed_version": "2"},
	} {
		check(ev, dormant, false)
	}
	for _, key := range []string{"exposed", "running", "kev", "fix_available", "epss_score", "fix_status", "fixed_version", "exposure_linkage", "package"} {
		ev := map[string]any{"package": "lib"}
		ev[key] = nil
		check(ev, dormant, false)
	}
	for _, override := range []map[string]any{
		nil, {"exposure_linkage": " \tLoAdEd_LiBrArY\u2003"}, {"exposure_linkage": "listening"}, {"exposure_linkage": 1},
		{"exposure_linkage": nil}, {"exposed": "yes"}, {"kev": true}, {"kev": 1}, {"kev": nil},
		{"epss_score": 0.1}, {"epss_score": 0.09999}, {"epss_score": "0.5"}, {"epss_score": "0.05"},
		{"fix_available": true}, {"fix_available": "false"}, {"fixed_version": "2"}, {"fixed_version": nil},
		{"fix_status": " unknown "}, {"fix_status": "unKnown"}, {"fix_status": 1}, {"fix_status": nil},
	} {
		ev := map[string]any{"exposed": true, "exposure_linkage": analyzer.ExposureLinkageLoadedLibrary, "fix_available": false}
		for k, v := range override {
			ev[k] = v
		}
		check(ev, dormant, false)
	}
	var input []models.Finding
	for i, category := range []models.FindingCategory{models.CategoryToxicCombo, models.CategoryRuntime, models.CategoryCVE, models.CategoryCompliance, models.CategoryLogs, models.CategoryCVE, models.CategoryCVE} {
		input = append(input, testFinding(fmt.Sprint(i), category, models.SeverityHigh, "r"))
	}
	input[2].Evidence = map[string]any{"exposed": "yes"}
	input[5].Evidence = map[string]any{"running": "falſe", "fix_available": false}
	input[5].Reachability = dormant
	persisted, err := s.ReplaceHostFindings(t.Context(), ws, host, input, now)
	if err != nil {
		t.Fatal(err)
	}
	markFindingStatus(t, s, ws, "1", models.FindingStatusSuppressed)
	persisted[1].Status = models.FindingStatusSuppressed
	checkHostPosture(t, s, host, persisted)
}

func TestHostPostureFallbackMatchesHydratedFindings(t *testing.T) {
	t.Parallel()
	s, ctx := newTestStore(t), t.Context()
	const ws, host = models.DefaultWorkspaceID, "fallback"
	mustHost(t, s, ws, host, host)
	f := testFinding("fp", models.CategoryCVE, models.SeverityCritical, "rule")
	f.ID = "f"
	upsertFindings(t, s, ws, host, time.Now().UTC(), f)
	const dormant = `{"state":"not_observed","coverage":"complete"}`
	check := func(evidence, reachability string, kev int, wantKEV bool, wantFallback bool) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, `UPDATE findings SET evidence_json=?, reachability_json=?, kev=? WHERE id='f'`, evidence, reachability, kev); err != nil {
			t.Fatal(err)
		}
		if _, ok := classifyOpenCVE([]byte(evidence), []byte(reachability), kev); ok == wantFallback {
			t.Fatalf("evidence=%q reachability=%q fast-path=%v, want fallback=%v", evidence, reachability, ok, wantFallback)
		}
		got, err := s.GetFinding(ctx, ws, f.ID)
		if err != nil {
			t.Fatal(err)
		}
		got.KEV = wantKEV
		checkHostPosture(t, s, host, []models.Finding{*got})
	}
	for _, ev := range []string{
		"invalid", "null", "[]", `{"exposed":true,"exposed":false}`, `{"exposed\u0000suffix":true}`, `{"\u0065xposed":true}`,
		`{"fix_available":false,"epss_score":-0.0}`, `{"exposed":true,"other":1e400}`,
		`{"epss_score":-1e-400}`, `{"epss_score":1e400}`, `{"fix_available":null}`,
	} {
		check(ev, dormant, 0, false, true)
	}
	check(`{"package":"lib"}`, dormant, 1, true, true)
	check(`{"package":"lib","kev":1}`, dormant, 1, false, true)
	for _, reach := range []string{
		"invalid", "null", "[]",
	} {
		check("{}", reach, 0, false, false)
	}
	for _, reach := range []string{
		`{"State":"not_observed","coverage":"complete"}`,
		`{"state":"reachable","state":"not_observed","coverage":"complete"}`,
		`{"state":"not_observed","coverage":"complete","Coverage":"partial"}`,
		`{"state":"not_observed","coverage":"complete","extra":1}`,
	} {
		check("{}", reach, 0, false, true)
	}
	for _, field := range []string{
		`"observed_at":"bad"`, `"observed_at":"2026-02-30T12:00:00Z"`, `"observed_at":"2026-01-01TbadZ"`,
		`"observed_at":"2026-01-01T12:00:00.12xZ"`, `"observed_at":"2026-01-01T12:00:00\u005a"`,
		`"highest_stage":123`, `"verdict_version":{}`, `"reasons":["valid",1]`, `"evidence_hashes":[{}]`, `"reasons":false`,
	} {
		check("{}", `{"state":"not_observed","coverage":"complete",`+field+`}`, 0, false, true)
	}
	check("{}", `{"state":"not_observed","coverage":"complete","observed_at":"2026-01-01T12:00:00+02:00"}`, 0, false, false)
}

func TestHostPostureSQLBucketsAndStoredScore(t *testing.T) {
	t.Parallel()
	s, ctx := newTestStore(t), t.Context()
	const ws, host = models.DefaultWorkspaceID, "tiers"
	mustHost(t, s, ws, host, host)
	h, err := s.GetHost(ctx, ws, host)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	dormant := &models.ReachabilityDecision{
		State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete,
		HighestStage: models.ReachabilityStagePresent, Reasons: []string{"inventory"}, EvidenceHashes: []string{"hash"},
		ObservedAt: now, VerdictVersion: models.ReachabilityVerdictVersion,
	}
	var input []models.Finding
	for bucket, example := range []models.Finding{
		{Evidence: map[string]any{"fix_available": true, "epss_score": 0.0}},
		{Evidence: map[string]any{"exposed": true, "kev": true}},
		{Evidence: map[string]any{"exposed": true, "fix_available": false, "exposure_linkage": " LOADED_LIBRARY ", "epss_score": 0.05}},
		{Evidence: map[string]any{"package": "lib", "running": true}, Reachability: dormant},
		{Evidence: map[string]any{"fixed_version": "2"}, Reachability: dormant},
		{Evidence: map[string]any{"fix_available": false, "fixed_version": ""}, Reachability: dormant},
	} {
		for i := 0; i <= bucket; i++ {
			f := testFinding(fmt.Sprintf("%d-%d", bucket, i), models.CategoryCVE, models.SeverityCritical, "rule")
			f.Evidence, f.Reachability = example.Evidence, example.Reachability
			input = append(input, f)
		}
	}
	persisted, committed, err := s.CommitHostAnalysisIfRevision(ctx, ws, host, h.Revision, input, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	want := analyzer.ComputePostureScore(persisted)
	if committed.PostureScore != want {
		t.Fatalf("committed score = %d, want %d", committed.PostureScore, want)
	}
	checkStored := func() {
		t.Helper()
		got, err := s.GetHost(ctx, ws, host)
		if err != nil || got.PostureScore != want || got.FindingCounts != analyzer.CountOpenFindings(persisted) {
			t.Fatalf("stored host = %+v, err=%v, want score %d", got, err, want)
		}
	}
	checkStored()
	rows, err := s.reader().QueryContext(ctx, hostPostureFindingsSQL, ws, host)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	counts := [6]int{}
	for rows.Next() {
		var cat, sev string
		var evRaw, reachRaw []byte
		var kev int
		if err := rows.Scan(&cat, &sev, &evRaw, &reachRaw, &kev); err != nil {
			t.Fatal(err)
		}
		bucket, ok := classifyOpenCVE(evRaw, reachRaw, kev)
		if !ok {
			t.Fatalf("unexpected fallback for clean finding evidence=%s reachability=%s", evRaw, reachRaw)
		}
		counts[bucket]++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for b, n := range counts {
		if n != b+1 {
			t.Fatalf("bucket %d count = %d, want %d", b, n, b+1)
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET posture_score=0, finding_counts_json='{}' WHERE id=?`, host); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshHostPosture(ctx, ws, host); err != nil {
		t.Fatal(err)
	}
	checkStored()
}

func TestRiskAcceptanceCacheLifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newTestStore(t)
	const ws, dst, host = "cache-from", "cache-to", "cache-host"
	seedEnterpriseWorkspace(t, s, ws)
	seedEnterpriseWorkspace(t, s, dst)
	mustHost(t, s, ws, host, host)
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	item := func(id string, until time.Time) store.RiskAcceptanceBatchItem {
		return store.RiskAcceptanceBatchItem{
			Acceptance: models.RiskAcceptance{ID: id, WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint, TargetValue: "fp", ExpiresAt: until},
			Coverages:  []models.RiskAcceptanceCoverage{{HostID: host, Fingerprint: "fp"}},
		}
	}
	load := func(workspace string, at time.Time, want int) *riskAcceptanceIndex {
		t.Helper()
		idx, err := s.cachedRiskAcceptanceIndex(ctx, s.reader(), workspace, at)
		if err != nil || len(idx.acceptances) != want {
			t.Fatalf("%s at %v got %+v, want %d, err = %v", workspace, at, idx, want, err)
		}
		return idx
	}
	invalidated := func(ids ...string) {
		t.Helper()
		s.riskAcceptanceMu.RLock()
		defer s.riskAcceptanceMu.RUnlock()
		for _, id := range ids {
			if _, ok := s.riskAcceptanceCache[id]; ok {
				t.Fatalf("workspace %s still cached", id)
			}
		}
	}
	f := testFinding("fp", models.CategoryCVE, models.SeverityMedium, "r")
	f.ID = "f"
	upsertFindings(t, s, ws, host, now, f)
	empty := load(ws, now, 0)
	other := load(dst, now, 0)
	if empty != load(ws, now.Add(time.Second), 0) {
		t.Fatal("empty cache miss")
	}
	first := item("ra", expires)
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{Acceptance: first.Acceptance, Coverages: first.Coverages, Now: now}); err != nil {
		t.Fatal(err)
	}
	invalidated(ws)
	idx := load(ws, now, 1)
	if other != load(dst, now, 0) || idx != load(ws, expires.Add(-time.Nanosecond), 1) {
		t.Fatal("unrelated entry evicted or acceptance expired early")
	}
	if idx == load(ws, expires, 0) {
		t.Fatal("cache hit at expiry")
	}
	idx = load(ws, now, 1)
	one, err := s.GetFinding(ctx, ws, "f")
	if err != nil || one.Suppression == nil || one.Suppression.ID != "ra" {
		t.Fatalf("single finding %+v, err = %v", one, err)
	}
	byFP, err := s.GetFindingByFingerprint(ctx, ws, "fp")
	if err != nil || byFP.Suppression == nil {
		t.Fatalf("fingerprint %+v, err = %v", byFP, err)
	}
	batch, err := s.GetFindingsByIDs(ctx, ws, []string{"f"})
	if err != nil || batch["f"].Suppression == nil {
		t.Fatalf("batch %+v, err = %v", batch, err)
	}
	list, err := s.ListFindings(ctx, ws, store.FindingFilter{})
	if err != nil || len(list) != 1 || list[0].Suppression == nil {
		t.Fatalf("list %+v, err = %v", list, err)
	}
	upsertFindings(t, s, ws, host, now.Add(time.Second), f)
	if idx != load(ws, now.Add(time.Minute), 1) {
		t.Fatal("finding reads or sync rebuilt a valid cache entry")
	}
	if _, err := s.RevokeRiskAcceptanceAtomic(ctx, store.RiskAcceptanceRevokeParams{WorkspaceID: ws, AcceptanceID: "ra", Now: now}); err != nil {
		t.Fatal(err)
	}
	invalidated(ws)
	load(ws, now, 0)
	if _, err := s.CreateRiskAcceptancesBatchAtomic(ctx, store.RiskAcceptanceBatchCreateParams{Items: []store.RiskAcceptanceBatchItem{item("a", expires), item("b", expires.Add(time.Hour))}, Now: now}); err != nil {
		t.Fatal(err)
	}
	invalidated(ws)
	load(ws, now, 2)
	load(ws, expires, 1)
	load(ws, now, 2)
	if n, err := s.ExpireStaleRiskAcceptances(ctx, expires); err != nil || n != 1 {
		t.Fatalf("expired = %d err = %v", n, err)
	}
	invalidated(ws, dst)
	load(ws, now, 1)
	past := item("past", now.Add(-time.Minute))
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{Acceptance: past.Acceptance, Coverages: past.Coverages, Now: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	load(ws, now.Add(-time.Hour), 2)
	if err := s.expireStaleSuppressions(ctx, ws); err != nil {
		t.Fatal(err)
	}
	invalidated(ws)
	load(ws, now, 1)
	load(dst, now, 0)
	if err := s.MoveHost(ctx, ws, dst, host); err != nil {
		t.Fatal(err)
	}
	invalidated(ws, dst)
	load(ws, now, 0)
	load(dst, now, 0)
	if err := s.DeleteWorkspace(ctx, ws); err != nil {
		t.Fatal(err)
	}
	invalidated(ws)
	if _, err := s.DeleteWorkspaceWithAudit(ctx, dst, enterpriseAuditParams(models.DefaultWorkspaceID, "audit_cache", now)); err != nil {
		t.Fatal(err)
	}
	invalidated(dst)
}

func TestRiskAcceptanceCacheMultiHandleCoherence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "multi-handle-ra.db")
	storeA, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer storeA.Close()
	storeB, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer storeB.Close()

	const ws, host = models.DefaultWorkspaceID, "multi-host"
	mustHost(t, storeA, ws, host, host)
	now := time.Now().UTC()
	f := testFinding("fp-multi", models.CategoryCVE, models.SeverityHigh, "cve-pkg")
	f.ID = "f-multi"
	if _, err := storeA.UpsertFindings(ctx, ws, host, []models.Finding{f}, now); err != nil {
		t.Fatal(err)
	}
	listA, err := storeA.ListFindings(ctx, ws, store.FindingFilter{HostID: host})
	if err != nil || len(listA) != 1 || listA[0].Status != models.FindingStatusOpen {
		t.Fatalf("initial listA = %+v err = %v", listA, err)
	}
	if _, err := storeB.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID: "ra-multi", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint,
			TargetValue: "fp-multi", ExpiresAt: now.Add(time.Hour),
		},
		Coverages: []models.RiskAcceptanceCoverage{{HostID: host, Fingerprint: "fp-multi"}},
		Now:       now,
	}); err != nil {
		t.Fatal(err)
	}
	listA2, err := storeA.ListFindings(ctx, ws, store.FindingFilter{HostID: host})
	if err != nil || len(listA2) != 1 || listA2[0].Suppression == nil || listA2[0].Status != models.FindingStatusSuppressed {
		t.Fatalf("reader handle missed cross-handle acceptance: %+v err = %v", listA2, err)
	}
	persisted, err := storeA.UpsertFindings(ctx, ws, host, []models.Finding{f}, now.Add(time.Second))
	if err != nil || len(persisted) != 1 || persisted[0].Status != models.FindingStatusSuppressed {
		t.Fatalf("writer handle reverted suppressed finding to open: %+v err = %v", persisted, err)
	}

	// Workspace delete + recreate with identical acceptance ID/timestamp/coverage count must not collide.
	const ws2 = "ws-recreate"
	seedEnterpriseWorkspace(t, storeA, ws2)
	mustHost(t, storeA, ws2, "h2", "h2")
	f2 := testFinding("fp-orig", models.CategoryCVE, models.SeverityHigh, "cve-pkg")
	f2.ID = "f-orig"
	if _, err := storeA.UpsertFindings(ctx, ws2, "h2", []models.Finding{f2}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := storeA.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID: "ra-same", WorkspaceID: ws2, TargetType: models.RiskAcceptanceTargetFingerprint,
			TargetValue: "fp-orig", ExpiresAt: now.Add(time.Hour),
		},
		Coverages: []models.RiskAcceptanceCoverage{{HostID: "h2", Fingerprint: "fp-orig"}},
		Now:       now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := storeA.ListFindings(ctx, ws2, store.FindingFilter{HostID: "h2"}); err != nil {
		t.Fatal(err)
	}
	if err := storeB.DeleteWorkspace(ctx, ws2); err != nil {
		t.Fatal(err)
	}
	seedEnterpriseWorkspace(t, storeB, ws2)
	mustHost(t, storeB, ws2, "h2", "h2")
	if _, err := storeB.UpsertFindings(ctx, ws2, "h2", []models.Finding{f2}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := storeB.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID: "ra-same", WorkspaceID: ws2, TargetType: models.RiskAcceptanceTargetFingerprint,
			TargetValue: "fp-different", ExpiresAt: now.Add(time.Hour),
		},
		Coverages: []models.RiskAcceptanceCoverage{{HostID: "h2", Fingerprint: "fp-different"}},
		Now:       now,
	}); err != nil {
		t.Fatal(err)
	}
	listRec, err := storeA.ListFindings(ctx, ws2, store.FindingFilter{HostID: "h2"})
	if err != nil || len(listRec) != 1 || listRec[0].Suppression != nil || listRec[0].Status != models.FindingStatusOpen {
		t.Fatalf("stale cache survived workspace delete+recreate: %+v err = %v", listRec, err)
	}
}

type riskSnapshotQuerier struct {
	*sql.Tx
	beforeQuery func()
}

func (q riskSnapshotQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	q.beforeQuery()
	return q.Tx.QueryContext(ctx, query, args...)
}

func TestRiskAcceptanceInvalidationDuringLoad(t *testing.T) {
	t.Parallel()
	s := newFreshTestStore(t)
	ctx := t.Context()
	const ws = models.DefaultWorkspaceID
	tx, err := s.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM risk_acceptances`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("initial snapshot count = %d, err = %v", n, err)
	}
	now := time.Now().UTC()
	q := riskSnapshotQuerier{tx, func() {
		if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
			Acceptance: models.RiskAcceptance{ID: "new", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint, TargetValue: "fp", ExpiresAt: now.Add(time.Hour)},
			Coverages:  []models.RiskAcceptanceCoverage{{Fingerprint: "fp"}}, Now: now,
		}); err != nil {
			t.Fatal(err)
		}
	}}
	old, err := s.cachedRiskAcceptanceIndex(ctx, q, ws, now)
	if err != nil || len(old.acceptances) != 0 {
		t.Fatalf("snapshot = %+v, err = %v", old, err)
	}
	current, err := s.cachedRiskAcceptanceIndex(ctx, s.reader(), ws, now)
	if err != nil || len(current.acceptances) != 1 {
		t.Fatalf("stale snapshot entered cache: %+v, err = %v", current, err)
	}
}

func TestFindingSyncChunkResolutionAndKEV(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	const ws, host = models.DefaultWorkspaceID, "bulk"
	mustHost(t, s, ws, host, host)
	now := time.Now().UTC()
	findings := make([]models.Finding, batchLoadChunkSize+4)
	for i := range findings {
		findings[i] = testFinding(fmt.Sprintf("bulk-%d", i), models.CategoryCVE, models.SeverityLow, "rule")
	}
	findings[0].Category = models.CategoryLogs
	findings[1].Category = models.CategoryRuntime
	findings[2].Evidence = map[string]any{"kev": "on"}
	upsertFindings(t, s, ws, host, now, findings...)
	check := func(fp string, want int) {
		t.Helper()
		var kev int
		if err := s.db.QueryRowContext(t.Context(), `SELECT kev FROM findings WHERE fingerprint=?`, fp).Scan(&kev); err != nil || kev != want {
			t.Fatalf("%s KEV = %d, want %d, err = %v", fp, kev, want, err)
		}
	}
	check("bulk-2", 1)
	findings[2].Evidence = nil
	markFindingStatus(t, s, ws, "bulk-3", models.FindingStatusSuppressed)
	if _, err := s.ReplaceHostFindings(t.Context(), ws, host, findings[2:3], now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	check("bulk-2", 0)
	var resolved int
	if err := s.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM findings WHERE status = 'resolved' AND category = 'cve' AND resolved_at = ?`, formatTime(now.Add(time.Minute))).Scan(&resolved); err != nil || resolved != len(findings)-3 {
		t.Fatalf("resolved %d, err = %v", resolved, err)
	}
	if err := s.withImmediateTx(t.Context(), func(conn *sql.Conn) error {
		return patchResolvedFindingsEvidenceTx(t.Context(), conn, ws, host, map[string]map[string]any{"bulk-3": {"kev": " yes "}})
	}); err != nil {
		t.Fatal(err)
	}
	check("bulk-3", 1)
}

func TestAnalysisDeadlineRecheckRollsBackFindingsAndSignals(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ctx := t.Context()
	const ws, host = models.DefaultWorkspaceID, "deadline"
	mustHost(t, s, ws, host, host)
	h, err := s.GetHost(ctx, ws, host)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expiry := now.Add(time.Minute)
	upsertFindings(t, s, ws, host, now, testFinding("prior", models.CategoryExposure, models.SeverityLow, "r"))
	var notifications int
	defer s.OnSignalCommitted(func(store.SignalNotification) { notifications++ })()
	f := testFinding("incoming", models.CategoryExposure, models.SeverityCritical, "r")
	commit := func(end time.Time) error {
		calls := 0
		opts := store.CommitAnalysisOptions{EvidenceExpiry: expiry, Now: func() time.Time {
			calls++
			if calls == 1 {
				return now
			}
			return end
		}}
		_, _, err := s.CommitHostAnalysisWithOrigin(ctx, ws, host, h.Revision, models.OriginPolicy, "", []models.Finding{f}, nil, now, opts)
		return err
	}
	if err := commit(expiry.Add(time.Nanosecond)); !errors.Is(err, store.ErrEvidenceExpired) {
		t.Fatalf("late commit = %v", err)
	}
	rows, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: host})
	if err != nil || len(rows) != 1 || rows[0].Fingerprint != "prior" || rows[0].Status != models.FindingStatusOpen || notifications != 0 || len(readSignals(t, s, ws, store.SignalKindFindingCritical)) != 0 {
		t.Fatalf("rollback left findings %v, notifications %d, err = %v", rows, notifications, err)
	}
	if err := commit(expiry); err != nil || notifications != 1 {
		t.Fatalf("boundary commit notifications %d err = %v", notifications, err)
	}
}

func TestSQLiteContentionImmediateWrites(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const ws, host = models.DefaultWorkspaceID, "contended"
	s := newFreshTestStore(t)
	mustHost(t, s, ws, host, host)
	second, err := Open(s.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for worker := range 8 {
		db := []*SQLiteStore{s, second}[worker%2]
		wg.Go(func() {
			<-start
			for i := range 24 {
				var err error
				switch {
				case worker < 2:
					_, err = db.UpdateHostTags(ctx, ws, host, map[string]string{fmt.Sprintf("worker%d", worker): fmt.Sprint(i)}, nil, time.Now())
				case worker < 4:
					_, err = db.UpsertFindings(ctx, ws, host, []models.Finding{testFinding(fmt.Sprint(worker), models.CategoryExposure, models.SeverityLow, "r")}, time.Now())
				default:
					_, err = db.ListFindings(ctx, ws, store.FindingFilter{HostID: host, Status: models.FindingStatusOpen})
				}
				if err != nil {
					t.Errorf("worker %d iteration %d: %v", worker, i, err)
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
	h, err := s.GetHost(ctx, ws, host)
	if err != nil || h.Tags["worker0"] != "23" || h.Tags["worker1"] != "23" {
		t.Fatalf("lost tag write: host=%+v err=%v", h, err)
	}
	rows, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: host})
	if err != nil || len(rows) != 2 {
		t.Fatalf("finding count = %d err = %v", len(rows), err)
	}
}

func benchmarkFindings(b *testing.B, n int) (*SQLiteStore, []models.Finding) {
	b.Helper()
	s, err := Open(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	const ws = models.DefaultWorkspaceID
	if err := s.UpsertHost(b.Context(), models.Host{ID: "bench", WorkspaceID: ws, Hostname: "bench"}); err != nil {
		b.Fatal(err)
	}
	findings := make([]models.Finding, n)
	for i := range findings {
		f := testFinding(fmt.Sprintf("package-%05d", i), models.CategoryCVE, models.SeverityHigh, "package")
		f.Evidence = map[string]any{"package": f.Title, "epss_score": 0.01, "fix_available": i%2 == 0}
		findings[i] = f
	}
	if _, err := s.ReplaceHostFindings(b.Context(), ws, "bench", findings, time.Now()); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	return s, findings
}

func BenchmarkSyncHostFindings(b *testing.B) {
	s, findings := benchmarkFindings(b, 1000)
	for b.Loop() {
		if _, err := s.ReplaceHostFindings(b.Context(), models.DefaultWorkspaceID, "bench", findings, time.Now()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoadHostFindingsPosture(b *testing.B) {
	s, findings := benchmarkFindings(b, 1000)
	dormant := &models.ReachabilityDecision{
		State: models.NotObserved, HighestStage: models.ReachabilityStagePresent,
		Coverage: models.ReachabilityCoverageComplete, Reasons: []string{"packages_authoritative", "not_observed"},
		EvidenceHashes: []string{"sha256:abcdef0123456789"}, ObservedAt: time.Now().UTC(),
		VerdictVersion: models.ReachabilityVerdictVersion,
	}
	for i := range findings {
		findings[i].Evidence = map[string]any{
			"package": findings[i].Title, "version": "3.0.13-1", "fixed_version": "3.0.15-1",
			"ecosystem": "Debian:12", "cve_id": "CVE-2025-12345", "source": "osv",
			"exposed": false, "running": false, "kev": false, "epss_score": 0.0123,
			"fix_available": i%2 == 0, "fix_status": "fixed", "exposure_linkage": "none",
		}
		findings[i].Reachability = dormant
	}
	if _, err := s.ReplaceHostFindings(b.Context(), models.DefaultWorkspaceID, "bench", findings, time.Now()); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := loadHostFindingsTx(b.Context(), s.reader(), models.DefaultWorkspaceID, "bench"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkListFindings(b *testing.B) {
	s, _ := benchmarkFindings(b, 1000)
	for _, tc := range []struct{ name, q string }{{"host", ""}, {"search", "age-0099"}} {
		b.Run(tc.name, func(b *testing.B) {
			filter := store.FindingFilter{HostID: "bench", Status: models.FindingStatusOpen, Limit: 100, Query: tc.q}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.ListFindings(b.Context(), models.DefaultWorkspaceID, filter); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSQLiteContention(b *testing.B) {
	s, findings := benchmarkFindings(b, 100)
	var seq atomic.Uint64
	filter := store.FindingFilter{HostID: "bench", Status: models.FindingStatusOpen, Limit: 25}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var err error
			if seq.Add(1)%5 == 0 {
				_, err = s.UpsertFindings(b.Context(), models.DefaultWorkspaceID, "bench", findings[:10], time.Now())
			} else {
				_, err = s.ListFindings(b.Context(), models.DefaultWorkspaceID, filter)
			}
			if err != nil {
				b.Error(err)
				return
			}
		}
	})
}
