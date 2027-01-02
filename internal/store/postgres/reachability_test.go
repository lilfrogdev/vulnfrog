package postgres

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func TestFindingReachabilityDDL(t *testing.T) {
	const column = `reachability_json TEXT NOT NULL DEFAULT ''`
	if schemaVersion != 35 || !strings.Contains(schemaDDL, column) ||
		!strings.Contains(findingReachabilityDDL, `ALTER TABLE findings ADD COLUMN IF NOT EXISTS `+column) {
		t.Fatalf("schema version %d, reachability migration %q", schemaVersion, findingReachabilityDDL)
	}
}

func TestFindingReachabilityPostgresUpgradeAndRoundTrip(t *testing.T) {
	ctx, pg := t.Context(), testPostgres(t)
	ws, at := models.DefaultWorkspaceID, time.Unix(1770000000, 0).UTC()
	host := models.Host{ID: "host", WorkspaceID: ws, Hostname: "host", Revision: 1, CreatedAt: at}
	_, err := pg.db.ExecContext(ctx, `ALTER TABLE findings DROP COLUMN reachability_json;
		DELETE FROM schema_migrations WHERE version >= 35`)
	mustNoErr(t, err)
	mustNoErr(t, pg.UpsertHost(ctx, host))
	_, err = pg.db.ExecContext(ctx, `INSERT INTO findings(id, workspace_id, host_id, fingerprint, category, status, evidence_json, first_seen_at, last_seen_at)
		VALUES ('legacy', $1, $2, 'legacy-fp', 'cve', 'open', '{"package":"legacy"}', $3, $3)`, ws, host.ID, at)
	mustNoErr(t, err)
	leased, err := pg.AcquireStreamLease(ctx, ws, "principal", "stream", 1, time.Hour, at)
	mustNoErr(t, err)
	if !leased {
		t.Fatal("could not seed stream lease")
	}
	_, err = pg.UpsertEBPFBaseline(ctx, models.EBPFBaseline{ID: "baseline", WorkspaceID: ws, HostID: host.ID,
		WorkloadKey: "host:web", ObservationCount: 42, CreatedAt: at, UpdatedAt: at})
	mustNoErr(t, err)
	mustNoErr(t, pg.SaveCloudPostureSnapshot(ctx, models.CloudPostureSnapshot{
		ID: "cloud", WorkspaceID: ws, Provider: "aws", AccountID: "account", CollectedAt: at, ReceivedAt: at,
		Assets: []models.CloudAsset{{ID: "bucket", Kind: models.CloudAssetKindStorageBucket}},
	}))
	mustNoErr(t, pg.migrate(ctx))
	var version int
	mustNoErr(t, pg.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version))
	legacy, err := pg.GetFinding(ctx, ws, "legacy")
	mustNoErr(t, err)
	renewed, err := pg.RenewStreamLease(ctx, ws, "principal", "stream", time.Hour, at.Add(time.Minute))
	mustNoErr(t, err)
	baseline, err := pg.GetEBPFBaseline(ctx, ws, "baseline")
	mustNoErr(t, err)
	cloud, err := pg.GetCloudPostureSnapshot(ctx, ws, "cloud")
	mustNoErr(t, err)
	if version != 35 || legacy.Reachability != nil || legacy.Evidence["package"] != "legacy" || !renewed ||
		baseline.ObservationCount != 42 || len(cloud.Assets) != 1 || cloud.Assets[0].ID != "bucket" {
		t.Fatalf("upgrade version=%d legacy=%+v lease=%v baseline=%+v cloud=%+v", version, legacy, renewed, baseline, cloud)
	}

	decision := models.ReachabilityDecision{
		State: models.Reachable, HighestStage: models.ReachabilityStageLoaded, Coverage: models.ReachabilityCoverageComplete,
		Reasons: []string{"installed", "loaded"}, EvidenceHashes: []string{"sha256:abc", "sha256:def"},
		ObservedAt: at.Add(123456789 * time.Nanosecond).In(time.FixedZone("offset", 19800)), VerdictVersion: models.ReachabilityVerdictVersion,
	}
	want := decision
	want.ObservedAt = want.ObservedAt.UTC()
	f := models.Finding{ID: "cve", Fingerprint: "cve-fp", RuleID: "cve-pkg", Category: models.CategoryCVE,
		Severity: models.SeverityCritical, Evidence: map[string]any{"package": "lib"}, Reachability: &decision}
	check := func(source string, expected *models.ReachabilityDecision, rows ...models.Finding) {
		t.Helper()
		if len(rows) != 1 || rows[0].ID != f.ID {
			t.Fatalf("%s: unexpected findings %+v", source, rows)
		}
		if !reflect.DeepEqual(rows[0].Reachability, expected) {
			t.Fatalf("%s: got %+v, want %+v", source, rows[0].Reachability, expected)
		}
	}
	rows, err := pg.UpsertFindings(ctx, ws, host.ID, []models.Finding{f}, at)
	mustNoErr(t, err)
	check("upsert", &decision, rows...)
	got, err := pg.GetFinding(ctx, ws, f.ID)
	mustNoErr(t, err)
	check("get", &want, *got)

	updated := want
	updated.State, updated.HighestStage = models.NotObserved, models.ReachabilityStagePresent
	updated.Reasons = []string{"not loaded"}
	f.Reachability = &updated
	rows, err = pg.ReplaceHostFindings(ctx, ws, host.ID, []models.Finding{f}, at.Add(time.Second))
	mustNoErr(t, err)
	check("replace", &updated, rows...)
	got, err = pg.GetFindingByFingerprint(ctx, ws, f.Fingerprint)
	mustNoErr(t, err)
	check("by fingerprint", &updated, *got)

	f.Reachability = nil
	_, err = pg.UpsertFindings(ctx, ws, host.ID, []models.Finding{f}, at.Add(2*time.Second))
	mustNoErr(t, err)
	var raw string
	mustNoErr(t, pg.db.QueryRowContext(ctx, `SELECT reachability_json FROM findings WHERE id=$1`, f.ID).Scan(&raw))
	if raw != "" {
		t.Fatalf("cleared reachability stored as %q", raw)
	}
	got, err = pg.GetFinding(ctx, ws, f.ID)
	mustNoErr(t, err)
	check("cleared", nil, *got)
	for _, invalid := range []string{" \n\t", "null", "{", "[]", "true", "42", `"text"`, `{"state":"not_observed","coverage":"complete","observed_at":"bad"}`} {
		_, err = pg.db.ExecContext(ctx, `UPDATE findings SET reachability_json=$1 WHERE id=$2`, invalid, f.ID)
		mustNoErr(t, err)
		got, err = pg.GetFinding(ctx, ws, f.ID)
		mustNoErr(t, err)
		check(invalid, nil, *got)
	}

	f.Reachability = &decision
	rows, _, err = pg.CommitHostAnalysisIfRevision(ctx, ws, host.ID, host.Revision, []models.Finding{f}, nil, at.Add(3*time.Second))
	mustNoErr(t, err)
	check("commit", &decision, rows...)
	bad := want
	bad.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	f.Reachability = &bad
	if _, err := pg.UpsertFindings(ctx, ws, host.ID, []models.Finding{f}, at.Add(3500*time.Millisecond)); err == nil {
		t.Fatal("expected error for unmarshalable reachability ObservedAt")
	}
	got, err = pg.GetFinding(ctx, ws, f.ID)
	mustNoErr(t, err)
	check("failed marshal preserved prior decision", &want, *got)
	f.Reachability = &decision
	for _, badEPSS := range []any{json.Number("bad"), json.Number("NaN"), json.Number("Inf"), json.Number(" "), math.NaN()} {
		badFinding := f
		badFinding.Evidence = map[string]any{"package": "lib", "epss_score": badEPSS}
		if _, err := pg.UpsertFindings(ctx, ws, host.ID, []models.Finding{badFinding}, at.Add(3600*time.Millisecond)); err == nil {
			t.Fatalf("expected error for unmarshalable evidence epss_score=%#v", badEPSS)
		}
		got, err = pg.GetFinding(ctx, ws, f.ID)
		mustNoErr(t, err)
		check("failed evidence marshal preserved prior finding", &want, *got)
	}
	byID, err := pg.GetFindingsByIDs(ctx, ws, []string{f.ID})
	mustNoErr(t, err)
	check("by IDs", &want, byID[f.ID])
	filter := store.FindingFilter{HostID: host.ID, Status: models.FindingStatusOpen}
	rows, err = pg.ListFindings(ctx, ws, filter)
	mustNoErr(t, err)
	check("list", &want, rows...)
	overview, err := pg.GetFleetFindingOverview(ctx, ws, filter, 1)
	mustNoErr(t, err)
	check("overview", &want, overview.TopToxicFindings...)

	state, err := pg.GetHostCaseState(ctx, ws, host.ID)
	mustNoErr(t, err)
	mustNoErr(t, pg.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: host.ID, ExpectedCaseGeneration: state.CaseGeneration, ExpectedHostRevision: state.Revision,
		NowMs: at.Add(4 * time.Second).UnixMilli(),
		UpsertCases: []models.Case{{
			ID: "case", Kind: models.CaseKindPackage, CaseKey: make([]byte, 32), MemberHash: make([]byte, 32),
			Target: models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "lib"}, State: models.CaseStateOpen, Severity: f.Severity,
		}},
		CaseFindings: map[string][]models.CaseFinding{"case": {{
			FindingID: f.ID, Fingerprint: f.Fingerprint, RuleID: f.RuleID, Category: f.Category, TargetHash: make([]byte, 32),
		}}},
	}))
	open, err := pg.LoadOpenCaseFindings(ctx, ws, "case")
	mustNoErr(t, err)
	check("open case", &want, open.Findings...)
	resolved, _, err := pg.ResolveFinding(ctx, ws, f.ID, at.Add(5*time.Second))
	mustNoErr(t, err)
	check("resolve", &want, *resolved)

	log := models.Finding{ID: "log", Fingerprint: "log-fp", RuleID: analyzer.RuleLogsSSHBruteforce,
		Category: models.CategoryLogs, Severity: models.SeverityHigh, Reachability: &updated}
	_, _, err = pg.CommitHostAnalysisWithOrigin(ctx, ws, host.ID, host.Revision, models.OriginPolicy, "", []models.Finding{log}, nil,
		at.Add(6*time.Second), store.CommitAnalysisOptions{ResolvedEvidencePatches: map[string]map[string]any{f.Fingerprint: {"fixed_version": "2"}}})
	mustNoErr(t, err)
	got, err = pg.GetFinding(ctx, ws, f.ID)
	mustNoErr(t, err)
	if got.Status != models.FindingStatusResolved || got.Evidence["fixed_version"] != "2" {
		t.Fatalf("resolved evidence patch missing: %+v", got)
	}
	check("evidence patch", &want, *got)
	mustNoErr(t, pg.EnsureWorkspace(ctx, models.Workspace{ID: "other", Name: "Other", CreatedAt: at}))
	mustNoErr(t, pg.MoveHost(ctx, ws, "other", host.ID))
	got, err = pg.GetFinding(ctx, "other", f.ID)
	mustNoErr(t, err)
	check("move", &want, *got)
	movedLog, err := pg.GetFinding(ctx, "other", log.ID)
	mustNoErr(t, err)
	if movedLog.Evidence["workspace_moved_at"] == nil || !reflect.DeepEqual(movedLog.Reachability, &updated) {
		t.Fatalf("moved log evidence=%v reachability=%+v", movedLog.Evidence, movedLog.Reachability)
	}
}

func TestPostgresHostPostureParityMatchesAnalyzer(t *testing.T) {
	ctx, pg := t.Context(), testPostgres(t)
	ws, at := models.DefaultWorkspaceID, time.Unix(1770000000, 123456789).UTC()
	host := models.Host{ID: "posture", WorkspaceID: ws, Hostname: "posture", Revision: 1, CreatedAt: at}
	mustNoErr(t, pg.UpsertHost(ctx, host))

	checkLoaded := func(t *testing.T, persisted []models.Finding) {
		t.Helper()
		loaded, err := loadHostFindingsTx(ctx, pg.db, ws, host.ID)
		mustNoErr(t, err)
		want := analyzer.ComputePostureScore(persisted)
		if score := analyzer.ComputePostureScoreForSnapshot(loaded, nil); len(loaded) != len(persisted) || score != want {
			t.Fatalf("loaded %d findings, score %d, want %d findings, score %d: %+v", len(loaded), score, len(persisted), want, loaded)
		}
		for _, f := range loaded {
			if !reflect.DeepEqual(f.Reachability, persisted[0].Reachability) {
				t.Fatalf("posture reachability %+v, want %+v", f.Reachability, persisted[0].Reachability)
			}
		}
	}
	checkRefresh := func(t *testing.T, s store.Store, want int) {
		t.Helper()
		mustNoErr(t, s.RecalculateHostPosture(ctx, ws, host.ID, 0, models.SeverityCounts{}))
		mustNoErr(t, s.RefreshHostPosture(ctx, ws, host.ID))
		got, err := s.GetHost(ctx, ws, host.ID)
		mustNoErr(t, err)
		if got.PostureScore != want {
			t.Fatalf("%T refreshed score %d, want %d", s, got.PostureScore, want)
		}
	}
	commit := func(t *testing.T, s store.Store, f models.Finding) []models.Finding {
		t.Helper()
		// Four critical findings give all six CVE classifications distinct rounded scores.
		batch := make([]models.Finding, 4)
		f.Category, f.Severity = models.CategoryCVE, models.SeverityCritical
		for i := range batch {
			f.Fingerprint = fmt.Sprintf("cve-%d", i)
			batch[i] = f
		}
		persisted, committed, err := s.CommitHostAnalysisIfRevision(ctx, ws, host.ID, host.Revision, batch, nil, at)
		mustNoErr(t, err)
		if len(persisted) != len(batch) {
			t.Fatalf("%T persisted %d of %d findings", s, len(persisted), len(batch))
		}
		want := analyzer.ComputePostureScore(persisted)
		stored, err := s.GetHost(ctx, ws, host.ID)
		mustNoErr(t, err)
		if committed.PostureScore != want || stored.PostureScore != want {
			t.Fatalf("%T committed=%d stored=%d want=%d evidence=%v", s, committed.PostureScore, stored.PostureScore, want, f.Evidence)
		}
		if s == pg {
			checkLoaded(t, persisted)
		}
		checkRefresh(t, s, want)
		return persisted
	}

	dormant := &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete,
		HighestStage: models.ReachabilityStagePresent, Reasons: []string{"not loaded"}, EvidenceHashes: []string{"sha256:abc"},
		ObservedAt: at, VerdictVersion: models.ReachabilityVerdictVersion}
	reachable := &models.ReachabilityDecision{State: models.Reachable, Coverage: models.ReachabilityCoverageComplete, HighestStage: models.ReachabilityStageLoaded}
	loaded := map[string]any{"exposed": true, "exposure_linkage": analyzer.ExposureLinkageLoadedLibrary, "fix_available": false}
	fixable := map[string]any{"package": "lib", "fix_available": true, "fixed_version": "2"}
	unfixable := map[string]any{"package": "lib"}
	t.Run("SQLitePostgresParity", func(t *testing.T) {
		lite, err := sqlite.Open(":memory:")
		mustNoErr(t, err)
		t.Cleanup(func() { mustNoErr(t, lite.Close()) })
		mustNoErr(t, lite.UpsertHost(ctx, host))
		for _, tc := range []struct {
			tier     string
			evidence map[string]any
			decision *models.ReachabilityDecision
		}{
			{"T1", map[string]any{"exposed": true}, reachable},
			{"T2", loaded, reachable},
			{"T3f", fixable, nil},
			{"T3u", unfixable, reachable},
			{"T4f", fixable, dormant},
			{"T4u", unfixable, dormant},
		} {
			t.Run(tc.tier, func(t *testing.T) {
				f := models.Finding{Evidence: tc.evidence, Reachability: tc.decision}
				run := func(s store.Store) int {
					t.Helper()
					rows := commit(t, s, f)
					got, err := s.GetFinding(ctx, ws, rows[0].ID)
					mustNoErr(t, err)
					if !reflect.DeepEqual(got.Reachability, tc.decision) {
						t.Fatalf("%T hydrated %+v, want %+v", s, got.Reachability, tc.decision)
					}
					return analyzer.ComputePostureScore(rows)
				}
				if pgScore, liteScore := run(pg), run(lite); pgScore != liteScore {
					t.Fatalf("PostgreSQL score %d, SQLite score %d", pgScore, liteScore)
				}
			})
		}
	})
	for _, decision := range []*models.ReachabilityDecision{
		{State: models.Unknown, Coverage: models.ReachabilityCoverageComplete},
		{State: models.NotObserved, Coverage: models.ReachabilityCoveragePartial},
		{State: models.NotObserved, Coverage: models.ReachabilityCoverageUnavailable},
	} {
		t.Run(string(decision.State)+"/"+decision.Coverage, func(t *testing.T) {
			commit(t, pg, models.Finding{Evidence: unfixable, Reachability: decision})
		})
	}
	for _, tc := range []struct {
		key    string
		values []any
	}{
		{"epss_score", []any{nil, math.Copysign(0, -1), json.Number("-0.0"), json.Number("-1e-400"), json.Number("1e400"),
			json.Number(""), json.Number("0.5"), json.Number("0.05"), int32(1), uint(1),
			"-0.0", "-1e-400", "0.05", "0.5", "bad", 0.05, 0.1, 0.5, -0.1, []any{}}},
		{"fix_status", []any{nil, "unknown", "unKnown", 1}},
		{"fix_available", []any{nil, "false", 0}},
		{"fixed_version", []any{nil, []string{"2"}, 2, "2"}},
		{"exposed", []any{nil, 1, []any{}, "unknown", " off "}},
		{"running", []any{nil, 1, true, "unknown", "NO"}},
		{"kev", []any{nil, 1, "unknown", "yes", false, true}},
		{"exposure_linkage", []any{nil, 1, []any{}}},
		{"package", []any{nil, 1, []any{}}},
	} {
		for _, value := range tc.values {
			t.Run(fmt.Sprintf("%s/%T-%v", tc.key, value, value), func(t *testing.T) {
				if tc.key != "exposure_linkage" {
					ev := maps.Clone(unfixable)
					ev[tc.key] = value
					commit(t, pg, models.Finding{Evidence: ev, Reachability: dormant})
				}
				if tc.key != "running" && tc.key != "package" {
					ev := maps.Clone(loaded)
					ev[tc.key] = value
					commit(t, pg, models.Finding{Evidence: ev, Reachability: reachable})
				}
			})
		}
	}
	t.Run("contradictory fix", func(t *testing.T) {
		commit(t, pg, models.Finding{Evidence: map[string]any{"fix_available": false, "fixed_version": "2"}, Reachability: dormant})
	})
	t.Run("materialized KEV", func(t *testing.T) {
		for _, kev := range []bool{false, true} {
			f := models.Finding{Evidence: map[string]any{"package": "lib", "kev": 1}, Reachability: dormant, KEV: kev}
			persisted := commit(t, pg, f)
			got, err := pg.GetFinding(ctx, ws, persisted[0].ID)
			mustNoErr(t, err)
			if !got.KEV || persisted[0].KEV != kev || findingsEvidenceBool(got.Evidence, "kev") != kev {
				t.Fatalf("explicit KEV=%v materialized=%v evidence=%v", kev, got.KEV, got.Evidence)
			}
		}
	})
	t.Run("column-only KEV", func(t *testing.T) {
		persisted := commit(t, pg, models.Finding{KEV: true, Reachability: dormant})
		_, err := pg.db.ExecContext(ctx, `UPDATE findings SET evidence_json='{}', kev=TRUE WHERE host_id=$1`, host.ID)
		mustNoErr(t, err)
		checkLoaded(t, persisted)
		checkRefresh(t, pg, analyzer.ComputePostureScore(persisted))
	})
	t.Run("corrupt decision", func(t *testing.T) {
		persisted := commit(t, pg, models.Finding{Evidence: unfixable})
		_, err := pg.db.ExecContext(ctx, `UPDATE findings SET reachability_json='{"state":"not_observed","coverage":"complete","reasons":1}' WHERE host_id=$1`, host.ID)
		mustNoErr(t, err)
		checkLoaded(t, persisted)
		checkRefresh(t, pg, analyzer.ComputePostureScore(persisted))
	})
}
