package cases

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

func ptrBool(v bool) *bool { return &v }
func ptrInt(v int) *int    { return &v }

func testMemberHash() []byte {
	sum := sha256.Sum256([]byte("member-set"))
	return sum[:]
}

func newValidInput(set models.FrozenPredicateSet, facts models.SnapshotFacts) VerificationInput {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	deployedMs := now.Add(-time.Hour).UnixMilli()
	revision := int64(5)
	predicateVersion := 1
	payload, _ := json.Marshal(set)
	members := testMemberHash()
	memberCopy := append([]byte(nil), members...)
	change := models.CaseChange{
		ID:                 "chg_1",
		WorkspaceID:        "ws_1",
		CaseID:             "case_1",
		Phase:              models.CaseChangePhaseDeployed,
		DeployedMs:         &deployedMs,
		DeploymentRevision: &revision,
		BaselineMemberHash: memberCopy,
		PredicateVersion:   &predicateVersion,
		PredicatesJSON:     string(payload),
	}
	caseModel := models.Case{
		WorkspaceID:    "ws_1",
		ID:             "case_1",
		HostID:         "host_1",
		Kind:           set.CaseKind,
		Target:         models.CaseTarget{Kind: set.CaseKind},
		ActiveChangeID: "chg_1",
	}
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	collectors := make(map[string]CollectorObservation)
	for _, name := range observationCollectors {
		collectors[name] = CollectorObservation{
			Present:               true,
			Status:                models.CollectorStatusComplete,
			Authoritative:         true,
			StartedAt:             started,
			CollectedAt:           collected,
			CoverageVersion:       1,
			SSHIncludesReadable:   ptrBool(true),
			SSHEffectiveObserved:  true,
			PortsCompleteFamilies: ptrBool(true),
		}
	}
	return VerificationInput{
		Case:                  caseModel,
		Change:                change,
		ExpectedEvidenceEpoch: "epoch_1",
		CurrentMemberHash:     members,
		Observation: FreshEvidenceObservation{
			Origin:              models.OriginSnapshot,
			WorkspaceID:         "ws_1",
			HostID:              "host_1",
			HostRevision:        6,
			LatestSnapshotID:    "snap_1",
			AnalyzedSnapshotID:  "snap_1",
			SnapshotID:          "snap_1",
			SnapshotCollectedAt: collected,
			SnapshotIngestedAt:  now.Add(-10 * time.Minute),
			EvidenceEpoch:       "epoch_1",
			Collectors:          collectors,
			Facts:               facts,
			OSVOutcomeRecorded:  true,
			CollectedAtPresent:  true,
			SigningAvailable:    true,
		},
		Now: now,
	}
}

func emptyPortSet() models.FrozenPredicateSet {
	return models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindPort,
		Predicates: []models.FrozenPredicate{{
			ID:     "port:f1",
			Family: string(models.CaseKindPort),
			Port:   &models.PortPredicateSpec{Protocol: "tcp", Port: 5432, NetNamespace: "host", BindScope: "public"},
		}},
	}
}

func TestEvaluateVerificationEligibilityGates(t *testing.T) {
	base := func() VerificationInput {
		return newValidInput(emptyPortSet(), models.SnapshotFacts{})
	}
	if got := EvaluateVerification(base()); got.Status != models.VerificationStatusPassed {
		t.Fatalf("baseline outcome = %+v", got)
	}

	tests := []struct {
		name   string
		mutate func(*VerificationInput)
		reason string
	}{
		{"non snapshot origin", func(in *VerificationInput) { in.Observation.Origin = models.OriginAdvisory }, "non_snapshot_origin"},
		{"workspace mismatch", func(in *VerificationInput) { in.Observation.WorkspaceID = "ws_other" }, "identity_mismatch"},
		{"host mismatch", func(in *VerificationInput) { in.Observation.HostID = "host_other" }, "identity_mismatch"},
		{"snapshot not latest", func(in *VerificationInput) { in.Observation.LatestSnapshotID = "snap_2" }, "snapshot_not_latest_or_unanalyzed"},
		{"snapshot not analyzed", func(in *VerificationInput) { in.Observation.AnalyzedSnapshotID = "snap_2" }, "snapshot_not_latest_or_unanalyzed"},
		{"snapshot missing", func(in *VerificationInput) { in.Observation.SnapshotID = "" }, "snapshot_not_latest_or_unanalyzed"},
		{"no active change", func(in *VerificationInput) { in.Case.ActiveChangeID = "" }, "no_deployed_change"},
		{"change id mismatch", func(in *VerificationInput) { in.Change.ID = "chg_2" }, "no_deployed_change"},
		{"change not deployed", func(in *VerificationInput) { in.Change.Phase = models.CaseChangePhaseProposed }, "no_deployed_change"},
		{"missing deployed ms", func(in *VerificationInput) { in.Change.DeployedMs = nil }, "no_deployed_change"},
		{"missing deployment revision", func(in *VerificationInput) { in.Change.DeploymentRevision = nil }, "no_deployed_change"},
		{"predeployment revision equal", func(in *VerificationInput) { in.Observation.HostRevision = 5 }, "predeployment_revision"},
		{"predeployment revision lower", func(in *VerificationInput) { in.Observation.HostRevision = 4 }, "predeployment_revision"},
		{"missing expected epoch", func(in *VerificationInput) { in.ExpectedEvidenceEpoch = "" }, "evidence_epoch_mismatch"},
		{"epoch mismatch", func(in *VerificationInput) { in.Observation.EvidenceEpoch = "epoch_2" }, "evidence_epoch_mismatch"},
		{"member drift", func(in *VerificationInput) {
			drifted := sha256.Sum256([]byte("different-members"))
			in.CurrentMemberHash = drifted[:]
		}, "membership_changed"},
		{"member hash wrong length", func(in *VerificationInput) { in.CurrentMemberHash = []byte("short") }, "membership_changed"},
		{"baseline member hash wrong length", func(in *VerificationInput) { in.Change.BaselineMemberHash = []byte("short") }, "membership_changed"},
		{"missing frozen predicates json", func(in *VerificationInput) { in.Change.PredicatesJSON = "" }, "missing_frozen_predicates"},
		{"missing predicate version", func(in *VerificationInput) { in.Change.PredicateVersion = nil }, "missing_frozen_predicates"},
		{"zero predicate version", func(in *VerificationInput) { in.Change.PredicateVersion = ptrInt(0) }, "missing_frozen_predicates"},
		{"unsupported predicate version", func(in *VerificationInput) { in.Change.PredicateVersion = ptrInt(2) }, "invalid_predicates"},
		{"invalid frozen predicates json", func(in *VerificationInput) { in.Change.PredicatesJSON = "{not-json" }, "invalid_frozen_predicates"},
		{"empty predicates", func(in *VerificationInput) {
			in.Change.PredicatesJSON = `{"version":1,"case_kind":"port","predicates":[]}`
		}, "empty_predicates"},
		{"frozen set version mismatch", func(in *VerificationInput) {
			in.Change.PredicatesJSON = `{"version":2,"case_kind":"port","predicates":[{"id":"port:a","family":"port","port":{"protocol":"tcp","port":1}}]}`
		}, "invalid_predicates"},
		{"frozen set case kind mismatch", func(in *VerificationInput) {
			in.Change.PredicatesJSON = `{"version":1,"case_kind":"ssh","predicates":[{"id":"ssh:a","family":"ssh"}]}`
		}, "invalid_predicates"},
		{"predicate family mismatch", func(in *VerificationInput) {
			in.Change.PredicatesJSON = `{"version":1,"case_kind":"port","predicates":[{"id":"pkg:a","family":"package"}]}`
		}, "invalid_predicates"},
		{"predicate empty id", func(in *VerificationInput) {
			in.Change.PredicatesJSON = `{"version":1,"case_kind":"port","predicates":[{"id":"","family":"port","port":{"protocol":"tcp","port":1}}]}`
		}, "invalid_predicates"},
		{"predicate fallback family blocked", func(in *VerificationInput) {
			in.Case.Kind = models.CaseKindFallback
			in.Case.Target.Kind = models.CaseKindFallback
			in.Change.PredicatesJSON = `{"version":1,"case_kind":"fallback","predicates":[{"id":"fallback:a","family":"fallback"}]}`
		}, "invalid_predicates"},
		{"missing collected at present", func(in *VerificationInput) {
			in.Observation.CollectedAtPresent = false
		}, "missing_collected_at"},
		{"missing collector", func(in *VerificationInput) {
			delete(in.Observation.Collectors, "ports")
		}, "missing_collector_report"},
		{"collector present false", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.Present = false
			in.Observation.Collectors["ports"] = c
		}, "missing_collector_report"},
		{"collector partial", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.Status = models.CollectorStatusPartial
			in.Observation.Collectors["ports"] = c
		}, "collector_not_authoritative"},
		{"collector not authoritative", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.Authoritative = false
			in.Observation.Collectors["ports"] = c
		}, "collector_not_authoritative"},
		{"legacy collector report", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.CoverageVersion = 0
			c.StartedAt = time.Time{}
			in.Observation.Collectors["ports"] = c
		}, "legacy_collector_report"},
		{"unsupported coverage version", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.CoverageVersion = 0
			in.Observation.Collectors["ports"] = c
		}, "unsupported_coverage_version"},
		{"collector truncated", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.Truncated = true
			in.Observation.Collectors["ports"] = c
		}, "collector_truncated"},
		{"evidence carried forward", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.CarriedForward = true
			in.Observation.Collectors["ports"] = c
		}, "evidence_carried_forward"},
		{"predeployment collection", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.StartedAt = in.Now.Add(-70 * time.Minute)
			c.CollectedAt = in.Now.Add(-65 * time.Minute)
			in.Observation.Collectors["ports"] = c
		}, "predeployment_collection"},
		{"invalid collector timestamps", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.CollectedAt = c.StartedAt.Add(-time.Minute)
			in.Observation.Collectors["ports"] = c
		}, "invalid_collector_timestamps"},
		{"missing collected timestamp", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.CollectedAt = time.Time{}
			in.Observation.Collectors["ports"] = c
		}, "invalid_collector_timestamps"},
		{"stale evidence", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.StartedAt = in.Now.Add(-40 * time.Minute)
			c.CollectedAt = in.Now.Add(-35 * time.Minute)
			in.Observation.Collectors["ports"] = c
		}, "stale_or_skewed_evidence"},
		{"clock skew evidence", func(in *VerificationInput) {
			in.Observation.SnapshotIngestedAt = in.Now.Add(-30 * time.Minute)
		}, "stale_or_skewed_evidence"},
		{"missing ingested timestamp", func(in *VerificationInput) {
			in.Observation.SnapshotIngestedAt = time.Time{}
		}, "missing_ingestion_time"},
		{"missing collection timestamp", func(in *VerificationInput) {
			in.Observation.SnapshotCollectedAt = time.Time{}
		}, "missing_collected_at"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := base()
			tc.mutate(&in)
			got := EvaluateVerification(in)
			if got.Status != models.VerificationStatusUnknown {
				t.Fatalf("status = %q, reason = %q; want unknown", got.Status, got.ReasonCode)
			}
			if got.ReasonCode != tc.reason {
				t.Fatalf("reason = %q, want %q", got.ReasonCode, tc.reason)
			}
			wantObserved := int64(0)
			if !in.Observation.SnapshotCollectedAt.IsZero() {
				wantObserved = in.Observation.SnapshotCollectedAt.UnixMilli()
			}
			if got.ObservedAtMs != wantObserved || len(got.EvidenceHash) != 32 || len(got.EvidenceHashHex) != 64 {
				t.Fatalf("outcome metadata incomplete: got observed=%d want=%d outcome=%+v", got.ObservedAtMs, wantObserved, got)
			}
		})
	}
}

func TestObservationFromSnapshotLegacyAndOverrides(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	snap := models.Snapshot{
		ID:          "snap_1",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		CollectedAt: collected,
		CreatedAt:   ingested,
	}
	obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "", false, true)
	if obs.EvidenceEpoch != "" {
		t.Fatalf("legacy snapshot must not inherit expected host epoch, got %q", obs.EvidenceEpoch)
	}
	obs = ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	if obs.Origin != models.OriginSnapshot || obs.WorkspaceID != "ws_1" || obs.HostID != "host_1" ||
		obs.HostRevision != 6 || obs.SnapshotID != "snap_1" || obs.LatestSnapshotID != "snap_1" ||
		obs.AnalyzedSnapshotID != "snap_1" || obs.EvidenceEpoch != "epoch_1" {
		t.Fatalf("unexpected observation: %+v", obs)
	}
	if c := obs.Collectors["ports"]; c.Present {
		t.Fatalf("snapshot without raw collector_reports entry should not mark collector present: %+v", c)
	}

	in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
	in.Observation = obs
	got := EvaluateVerification(in)
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_collector_report" {
		t.Fatalf("missing raw report outcome = %+v", got)
	}

	snap.Facts.CollectorReports = map[string]models.CollectorReport{
		"ports": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: collected},
	}
	obs = ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	if c := obs.Collectors["ports"]; !c.Present || c.CoverageVersion != 0 || !c.StartedAt.IsZero() {
		t.Fatalf("legacy collector should be present without timestamps/coverage: %+v", c)
	}
	in.Observation = obs
	got = EvaluateVerification(in)
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "legacy_collector_report" {
		t.Fatalf("legacy snapshot outcome = %+v", got)
	}

	overrides := map[string]CollectorObservation{
		"ports": {
			Present:               true,
			Status:                models.CollectorStatusComplete,
			Authoritative:         true,
			StartedAt:             started,
			CollectedAt:           collected,
			CoverageVersion:       1,
			PortsCompleteFamilies: ptrBool(true),
		},
	}
	obs = ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, overrides, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	in.Observation = obs
	got = EvaluateVerification(in)
	if got.Status != models.VerificationStatusPassed {
		t.Fatalf("overridden snapshot outcome = %+v", got)
	}
}

func TestEvaluateVerificationSigningAndDeterminism(t *testing.T) {
	in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
	out1 := EvaluateVerification(in)
	in.Observation.SigningAvailable = false
	out2 := EvaluateVerification(in)
	if out2.Status != models.VerificationStatusUnknown || out2.ReasonCode != "signing_unavailable" {
		t.Fatalf("signing unavailable outcome = %+v", out2)
	}
	if out1.EvidenceHashHex == "" || out1.EvidenceHashHex != EvaluateVerification(in).EvidenceHashHex {
		t.Fatal("evidence hash not deterministic")
	}
	otherEpoch := in
	otherEpoch.ExpectedEvidenceEpoch = "epoch_2"
	otherEpoch.Observation.EvidenceEpoch = "epoch_2"
	if EvaluateVerification(otherEpoch).EvidenceHashHex == out1.EvidenceHashHex {
		t.Fatal("evidence hash did not change with epoch")
	}
	otherSnap := in
	otherSnap.Observation.SnapshotID = "snap_2"
	otherSnap.Observation.LatestSnapshotID = "snap_2"
	otherSnap.Observation.AnalyzedSnapshotID = "snap_2"
	if EvaluateVerification(otherSnap).EvidenceHashHex == out1.EvidenceHashHex {
		t.Fatal("evidence hash did not change with snapshot")
	}
}

func packageCaseFixture(t *testing.T, advisories map[string][]PackageAdvisoryFix) (models.Case, []models.Finding) {
	t.Helper()
	f := finding("f_cve", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "openssl", "version": "2.0.0", "ecosystem": "debian", "fixed_version": "3.0.0",
	})
	f.CVEIDs = []string{"CVE-2026-0001", "CVE-2026-0002"}
	c := models.Case{
		WorkspaceID: "ws_1", ID: "case_1", HostID: "host_1", Kind: models.CaseKindPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl", Arch: "amd64"},
	}
	return c, []models.Finding{f}
}

func TestEvaluateVerificationPackagePredicates(t *testing.T) {
	c, findings := packageCaseFixture(t, nil)
	advisories := map[string][]PackageAdvisoryFix{
		"f_cve": {
			{AdvisoryID: "CVE-2026-0001", Ecosystem: "debian", PackageName: "openssl", Arch: "amd64", RequiredFixedVersion: "2.0.0"},
			{AdvisoryID: "CVE-2026-0002", Ecosystem: "debian", PackageName: "openssl", Arch: "amd64", RequiredFixedVersion: "3.0.0"},
		},
	}
	set, err := FreezePredicates(c, findings, nil, advisories)
	if err != nil {
		t.Fatalf("FreezePredicates: %v", err)
	}
	factsWith := func(versions ...string) models.SnapshotFacts {
		pkgs := make([]models.PackageInfo, 0, len(versions))
		for _, v := range versions {
			pkgs = append(pkgs, models.PackageInfo{Name: "openssl", Version: v, Ecosystem: "debian:12", Manager: "apt", Arch: "amd64"})
		}
		return models.SnapshotFacts{Packages: pkgs}
	}
	in := newValidInput(set, factsWith("3.0.0"))
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("patched package outcome = %+v", got)
	}
	in = newValidInput(set, factsWith("2.5.0"))
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "package_version_below_fix" {
		t.Fatalf("still vulnerable outcome = %+v", got)
	}
	in = newValidInput(set, models.SnapshotFacts{})
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_absent_not_proven" {
		t.Fatalf("absent package outcome = %+v", got)
	}
	in = newValidInput(set, factsWith("3.0.0"))
	in.Case = c
	in.Observation.OSVFailed = true
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "osv_unavailable" {
		t.Fatalf("osv failed outcome = %+v", got)
	}
	in = newValidInput(set, factsWith("3.0.0"))
	in.Case = c
	in.Observation.OSVOutcomeRecorded = false
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "osv_outcome_missing" {
		t.Fatalf("osv outcome missing = %+v", got)
	}
	in = newValidInput(set, factsWith("2.5.0", "3.5.0"))
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "package_version_below_fix" {
		t.Fatalf("ambiguous with vulnerable version outcome = %+v", got)
	}
	in = newValidInput(set, factsWith("3.5.0", "4.0.0"))
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
		t.Fatalf("ambiguous known versions outcome = %+v", got)
	}

	unsupportedSet := models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID:     "package:f_bad",
			Family: string(models.CaseKindPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-X", Ecosystem: "mystery", PackageName: "openssl", RequiredFixedVersion: "3.0.0",
			}},
		}},
	}
	in = newValidInput(unsupportedSet, factsWith("3.0.0"))
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unsupported_version_comparator" {
		t.Fatalf("unsupported comparator outcome = %+v", got)
	}
}

func TestEvaluateVerificationContainerPackagePredicates(t *testing.T) {
	f := finding("f_cnt", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "ecosystem": "debian", "fixed_version": "3.0.0", "image_id": containerImageID(),
	})
	f.CVEIDs = []string{"CVE-2026-0003"}
	c := models.Case{
		WorkspaceID: "ws_1", ID: "case_cnt", HostID: "host_1", Kind: models.CaseKindContainerPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: containerImageID(), Ecosystem: "debian", PackageName: "libssl"},
	}
	set, err := FreezePredicates(c, []models.Finding{f}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates container: %v", err)
	}
	if set.Predicates[0].Family != string(models.CaseKindContainerPackage) {
		t.Fatalf("container predicate family = %q", set.Predicates[0].Family)
	}
	facts := models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{{
			ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID(),
		}}},
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "cid1", ContainerName: "web", Image: "nginx:latest",
			Name: "libssl", Version: "3.0.0", Ecosystem: "debian", Arch: "amd64",
		}},
	}
	in := newValidInput(set, facts)
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("patched container outcome = %+v", got)
	}
	wrongImageSet := models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindContainerPackage,
		Predicates: []models.FrozenPredicate{{
			ID:     "container_package:f_cnt",
			Family: string(models.CaseKindContainerPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-2026-0003", Ecosystem: "debian", PackageName: "libssl",
				ImageID: "sha256:" + strings.Repeat("d", 64), RequiredFixedVersion: "3.0.0",
			}},
		}},
	}
	in = newValidInput(wrongImageSet, facts)
	in.Case = c
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_identity_mismatch" {
		t.Fatalf("wrong image outcome = %+v", got)
	}
}

func TestEvaluateVerificationPortPredicatesDetails(t *testing.T) {
	portFinding := finding("f_port", models.CategoryExposure, analyzer.RuleExposureSensitive, models.SeverityCritical, map[string]any{
		"port": 5432, "protocol": "tcp", "bind_address": "0.0.0.0",
	})
	portFinding.Port = 5432
	c := models.Case{Kind: models.CaseKindPort, Target: models.CaseTarget{Kind: models.CaseKindPort, Protocol: "tcp", Port: 5432, NetNamespace: "host", BindScope: "public"}}
	set, err := FreezePredicates(c, []models.Finding{portFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates port: %v", err)
	}
	in := newValidInput(set, models.SnapshotFacts{})
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("closed port outcome = %+v", got)
	}
	publicTCP := models.SnapshotFacts{Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 5432, BindAddress: "0.0.0.0", Public: true}}}
	in = newValidInput(set, publicTCP)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "port_still_listening" {
		t.Fatalf("open tcp port outcome = %+v", got)
	}
	udpOnly := models.SnapshotFacts{Ports: []models.ListeningSocket{{Protocol: "udp", Port: 5432, BindAddress: "0.0.0.0", Public: true}}}
	in = newValidInput(set, udpOnly)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("udp-only outcome = %+v", got)
	}
	loopback := models.SnapshotFacts{Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 5432, BindAddress: "127.0.0.1"}}}
	in = newValidInput(set, loopback)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("loopback-only outcome = %+v", got)
	}
	dockerPublished := models.SnapshotFacts{Docker: models.DockerPosture{Containers: []models.DockerContainer{{
		ID: "cid", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"}},
	}}}}
	in = newValidInput(set, dockerPublished)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "port_still_listening" {
		t.Fatalf("docker published outcome = %+v", got)
	}
	in = newValidInput(set, publicTCP)
	col := in.Observation.Collectors["ports"]
	col.PortsCompleteFamilies = ptrBool(false)
	in.Observation.Collectors["ports"] = col
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "incomplete_port_coverage" {
		t.Fatalf("incomplete coverage outcome = %+v", got)
	}
}

func TestEvaluateVerificationSSHPredicates(t *testing.T) {
	sshFindings := []models.Finding{
		finding("f_root", models.CategorySSH, analyzer.RuleSSHRootLogin, models.SeverityHigh, map[string]any{}),
		finding("f_pass", models.CategorySSH, analyzer.RuleSSHPasswordAuth, models.SeverityMedium, map[string]any{}),
	}
	c := models.Case{Kind: models.CaseKindSSH, Target: models.CaseTarget{Kind: models.CaseKindSSH, SSHFamily: "sshd", ConfigID: "sshd"}}
	set, err := FreezePredicates(c, sshFindings, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates ssh: %v", err)
	}
	secureFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{SSH: models.SSHConfig{
			Present: true, EffectiveObserved: true, PermitRootLogin: "no", PasswordAuthentication: "no",
		}}
	}
	in := newValidInput(set, secureFacts())
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("secure ssh outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	facts := in.Observation.Facts
	facts.SSH.PermitRootLogin = "prohibit-password"
	in.Observation.Facts = facts
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("prohibit-password outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	facts = in.Observation.Facts
	facts.SSH.PasswordAuthentication = "yes"
	in.Observation.Facts = facts
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "ssh_directive_insecure" {
		t.Fatalf("insecure password outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	facts = in.Observation.Facts
	facts.SSH.PasswordAuthentication = ""
	in.Observation.Facts = facts
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_directive_unobserved" {
		t.Fatalf("unobserved directive outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	col := in.Observation.Collectors["ssh"]
	col.SSHUnresolvedMatch = true
	in.Observation.Collectors["ssh"] = col
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_config_ambiguous" {
		t.Fatalf("unresolved match outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	facts = in.Observation.Facts
	facts.SSH.Present = false
	in.Observation.Facts = facts
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_directive_unobserved" {
		t.Fatalf("missing ssh outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	col = in.Observation.Collectors["ssh"]
	col.SSHEffectiveObserved = false
	in.Observation.Collectors["ssh"] = col
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_directive_unobserved" {
		t.Fatalf("unobserved effective config outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	facts = in.Observation.Facts
	facts.SSH.ConfigFiles = []string{"/etc/ssh/sshd_config"}
	in.Observation.Facts = facts
	col = in.Observation.Collectors["ssh"]
	col.SSHEffectiveObserved = false
	col.SSHIncludesReadable = ptrBool(true)
	in.Observation.Collectors["ssh"] = col
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_directive_unobserved" {
		t.Fatalf("explicit config without effective observation outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	facts = in.Observation.Facts
	facts.SSH.EffectiveObserved = false
	in.Observation.Facts = facts
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_directive_unobserved" {
		t.Fatalf("facts effective unobserved outcome = %+v", got)
	}
	in = newValidInput(set, secureFacts())
	col = in.Observation.Collectors["ssh"]
	col.SSHIncludesReadable = nil
	in.Observation.Collectors["ssh"] = col
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown {
		t.Fatalf("missing readable pointer outcome = %+v", got)
	}

	// Additional rules.
	extra := []models.Finding{
		finding("f_x11", models.CategorySSH, ruleSSHX11Forward, models.SeverityLow, map[string]any{}),
		finding("f_tries", models.CategorySSH, ruleSSHMaxAuthTries, models.SeverityLow, map[string]any{}),
		finding("f_pqc", models.CategorySSH, analyzer.RuleCryptoNoPQCKex, models.SeverityMedium, map[string]any{"protocol": "ssh"}),
	}
	extraSet, err := FreezePredicates(c, extra, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates extra ssh: %v", err)
	}
	extraFacts := models.SnapshotFacts{
		SSH:        models.SSHConfig{Present: true, EffectiveObserved: true, X11Forwarding: "no", MaxAuthTries: 4},
		Compliance: &models.CompliancePosture{SSHPQCKex: true, SSHKexAlgorithms: []string{"curve25519-sha256"}},
	}
	in = newValidInput(extraSet, extraFacts)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("extra ssh pass outcome = %+v", got)
	}
	extraFacts.SSH.MaxAuthTries = 5
	extraFacts.Compliance.SSHPQCKex = false
	in = newValidInput(extraSet, extraFacts)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "ssh_directive_insecure" {
		t.Fatalf("extra ssh fail outcome = %+v", got)
	}
	// SSH PQC requires a fresh authoritative compliance collector.
	in = newValidInput(extraSet, models.SnapshotFacts{
		SSH:        models.SSHConfig{Present: true, EffectiveObserved: true, X11Forwarding: "no", MaxAuthTries: 4},
		Compliance: &models.CompliancePosture{SSHPQCKex: true, SSHKexAlgorithms: []string{"curve25519-sha256"}},
	})
	delete(in.Observation.Collectors, "compliance")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_collector_report" {
		t.Fatalf("ssh pqc without compliance collector outcome = %+v", got)
	}
	// Frozen expectation "no" must not accept prohibit-password.
	noOnlySet := models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindSSH,
		Predicates: []models.FrozenPredicate{{
			ID:     "ssh:f_root",
			Family: string(models.CaseKindSSH),
			SSH:    &models.SSHPredicateSpec{Directive: "permit_root_login", Expected: "no", ConfigID: "sshd"},
		}},
	}
	in = newValidInput(noOnlySet, models.SnapshotFacts{SSH: models.SSHConfig{Present: true, EffectiveObserved: true, PermitRootLogin: "prohibit-password"}})
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "ssh_directive_insecure" {
		t.Fatalf("strict no expectation accepted prohibit-password: %+v", got)
	}
}

func tlsSetForRule(t *testing.T, rule string) models.FrozenPredicateSet {
	t.Helper()
	f := finding("f_tls", models.CategoryTLS, rule, models.SeverityHigh, map[string]any{
		"source": "probe", "target": "api.example.com:443",
	})
	if rule == analyzer.RuleCryptoNoPQCKex {
		f.Evidence["protocol"] = "tls"
	}
	c := models.Case{Kind: models.CaseKindTLS, Target: models.CaseTarget{Kind: models.CaseKindTLS, TLSSource: "probe", TLSEndpoint: "api.example.com:443"}}
	set, err := FreezePredicates(c, []models.Finding{f}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates tls %s: %v", rule, err)
	}
	return set
}

func TestEvaluateVerificationTLSPredicates(t *testing.T) {
	certBase := func() models.TLSCertInfo {
		return models.TLSCertInfo{
			Source: "probe", Target: "api.example.com:443",
			TLSVersion: "TLS 1.3", PublicKeyAlgo: "RSA", PublicKeyBits: 2048,
			SignatureAlgo: "SHA256-RSA", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
			NotAfter: time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		}
	}
	makeIn := func(set models.FrozenPredicateSet, cert models.TLSCertInfo, trust bool) VerificationInput {
		in := newValidInput(set, models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{cert}})
		col := in.Observation.Collectors["tls"]
		if trust {
			col.TLSTrustValidated = map[string]bool{"api.example.com:443": true}
		}
		in.Observation.Collectors["tls"] = col
		return in
	}

	legacy := tlsSetForRule(t, analyzer.RuleTLSLegacyProtocol)
	in := makeIn(legacy, certBase(), false)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("tls legacy fixed outcome = %+v", got)
	}
	cert := certBase()
	cert.TLSVersion = "TLS 1.1"
	if got := EvaluateVerification(makeIn(legacy, cert, false)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_protocol_below_minimum" {
		t.Fatalf("tls legacy fail outcome = %+v", got)
	}
	cert = certBase()
	cert.TLSVersion = ""
	if got := EvaluateVerification(makeIn(legacy, cert, false)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_observation_missing_or_failed" {
		t.Fatalf("tls legacy unobserved outcome = %+v", got)
	}

	weak := tlsSetForRule(t, analyzer.RuleTLSWeakKey)
	if got := EvaluateVerification(makeIn(weak, certBase(), false)); got.Status != models.VerificationStatusPassed {
		t.Fatalf("weak key fixed outcome = %+v", got)
	}
	cert = certBase()
	cert.PublicKeyBits = 1024
	if got := EvaluateVerification(makeIn(weak, cert, false)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_weak_key" {
		t.Fatalf("weak key fail outcome = %+v", got)
	}
	cert = certBase()
	cert.SignatureAlgo = "SHA1-RSA"
	if got := EvaluateVerification(makeIn(weak, cert, false)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_weak_signature" {
		t.Fatalf("weak signature fail outcome = %+v", got)
	}
	cert = certBase()
	cert.PublicKeyAlgo = "Ed25519"
	cert.PublicKeyBits = 256
	if got := EvaluateVerification(makeIn(weak, cert, false)); got.Status != models.VerificationStatusPassed {
		t.Fatalf("ed25519 outcome = %+v", got)
	}
	cert = certBase()
	cert.PublicKeyAlgo = ""
	if got := EvaluateVerification(makeIn(weak, cert, false)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_key_metadata_missing" {
		t.Fatalf("missing key observation outcome = %+v", got)
	}
	cert = certBase()
	cert.SignatureAlgo = ""
	if got := EvaluateVerification(makeIn(weak, cert, false)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_key_metadata_missing" {
		t.Fatalf("missing signature metadata outcome = %+v", got)
	}

	pqc := tlsSetForRule(t, analyzer.RuleCryptoNoPQCKex)
	if got := EvaluateVerification(makeIn(pqc, certBase(), false)); got.Status != models.VerificationStatusPassed {
		t.Fatalf("pqc fixed outcome = %+v", got)
	}
	cert = certBase()
	cert.PQCKeyExchange = false
	if got := EvaluateVerification(makeIn(pqc, cert, false)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_pqc_kex_absent" {
		t.Fatalf("pqc absent outcome = %+v", got)
	}
	cert = certBase()
	cert.KeyExchange = ""
	if got := EvaluateVerification(makeIn(pqc, cert, false)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_pqc_kex_unobserved" {
		t.Fatalf("pqc unobserved outcome = %+v", got)
	}
	for _, classical := range []string{"X25519", "secp256r1", "P-256", "ECDHE", "RSA"} {
		cert = certBase()
		cert.PQCKeyExchange = true
		cert.KeyExchange = classical
		if got := EvaluateVerification(makeIn(pqc, cert, false)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_pqc_kex_absent" {
			t.Fatalf("classical kex %q outcome = %+v", classical, got)
		}
	}
	for _, hybrid := range []string{"X25519MLKEM768", "X25519Kyber768", "sntrup761x25519", "FrodoKEM640"} {
		cert = certBase()
		cert.PQCKeyExchange = true
		cert.KeyExchange = hybrid
		if got := EvaluateVerification(makeIn(pqc, cert, false)); got.Status != models.VerificationStatusPassed {
			t.Fatalf("pqc hybrid %q outcome = %+v", hybrid, got)
		}
	}

	valid := tlsSetForRule(t, analyzer.RuleTLSSelfSigned)
	if got := EvaluateVerification(makeIn(valid, certBase(), true)); got.Status != models.VerificationStatusPassed {
		t.Fatalf("valid trusted outcome = %+v", got)
	}
	if got := EvaluateVerification(makeIn(valid, certBase(), false)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_trust_unvalidated" {
		t.Fatalf("trust unvalidated outcome = %+v", got)
	}
	cert = certBase()
	cert.SelfSigned = true
	if got := EvaluateVerification(makeIn(valid, cert, true)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_certificate_self_signed" {
		t.Fatalf("self signed outcome = %+v", got)
	}
	cert = certBase()
	cert.Expired = true
	if got := EvaluateVerification(makeIn(valid, cert, true)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_certificate_expired" {
		t.Fatalf("expired outcome = %+v", got)
	}

	expiring := tlsSetForRule(t, analyzer.RuleTLSExpiringSoon)
	cert = certBase()
	cert.NotAfter = time.Date(2026, 2, 20, 0, 0, 0, 0, time.UTC)
	if got := EvaluateVerification(makeIn(expiring, cert, true)); got.Status != models.VerificationStatusPassed {
		t.Fatalf("renewed expiring outcome = %+v", got)
	}
	cert = certBase()
	cert.NotAfter = time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	if got := EvaluateVerification(makeIn(expiring, cert, true)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_certificate_expiring" {
		t.Fatalf("expiring outcome = %+v", got)
	}
	cert = certBase()
	cert.NotAfter = time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
	if got := EvaluateVerification(makeIn(expiring, cert, true)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_certificate_expiring" {
		t.Fatalf("boundary min days outcome = %+v", got)
	}
	cert = certBase()
	cert.NotAfter = time.Time{}
	cert.DaysRemaining = 14
	if got := EvaluateVerification(makeIn(expiring, cert, true)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_cert_not_after" {
		t.Fatalf("missing not after outcome = %+v", got)
	}
	cert = certBase()
	cert.NotAfter = time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	cert.Expired = true
	if got := EvaluateVerification(makeIn(expiring, cert, true)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_certificate_expired" {
		t.Fatalf("expired min days outcome = %+v", got)
	}

	// Missing and errored certs.
	in = newValidInput(legacy, models.SnapshotFacts{})
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_observation_missing_or_failed" {
		t.Fatalf("missing cert outcome = %+v", got)
	}
	cert = certBase()
	cert.Error = "handshake failed"
	if got := EvaluateVerification(makeIn(legacy, cert, false)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_collector_error" {
		t.Fatalf("errored cert outcome = %+v", got)
	}
}

func TestEvaluateVerificationFallbackBlocks(t *testing.T) {
	f := finding("f_fb", models.CategoryDocker, analyzer.RuleDockerPrivileged, models.SeverityHigh, map[string]any{})
	c := models.Case{Kind: models.CaseKindFallback, Target: models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: "fp_fb"}}
	set, err := FreezePredicates(c, []models.Finding{f}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates fallback: %v", err)
	}
	in := newValidInput(set, models.SnapshotFacts{})
	// No collector is required for fallback; remove all collectors to prove that.
	in.Observation.Collectors = nil
	got := EvaluateVerification(in)
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "invalid_predicates" {
		t.Fatalf("fallback outcome = %+v", got)
	}
}

func TestEvaluateVerificationMultiplePredicateAggregation(t *testing.T) {
	set := models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindPort,
		Predicates: []models.FrozenPredicate{
			{ID: "port:a", Family: string(models.CaseKindPort), Port: &models.PortPredicateSpec{Protocol: "tcp", Port: 1001, NetNamespace: "host", BindScope: "public"}},
			{ID: "port:b", Family: string(models.CaseKindPort), Port: &models.PortPredicateSpec{Protocol: "tcp", Port: 1002, NetNamespace: "host", BindScope: "public"}},
		},
	}
	in := newValidInput(set, models.SnapshotFacts{})
	got := EvaluateVerification(in)
	if got.Status != models.VerificationStatusPassed || len(got.Predicates) != 2 {
		t.Fatalf("two-predicate pass outcome = %+v", got)
	}
	if got.Predicates[0].PredicateID != "port:a" || got.Predicates[1].PredicateID != "port:b" {
		t.Fatal("predicate evaluation order not deterministic")
	}
	in = newValidInput(set, models.SnapshotFacts{Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 1002, BindAddress: "0.0.0.0", Public: true}}})
	got = EvaluateVerification(in)
	if got.Status != models.VerificationStatusFailed || got.ReasonCode != "port_still_listening" {
		t.Fatalf("two-predicate fail outcome = %+v", got)
	}
	// One unknown and one failed must aggregate to failed.
	mixed := models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindPort,
		Predicates: []models.FrozenPredicate{
			{ID: "port:unknown", Family: string(models.CaseKindPort), UnsupportedReason: "invalid_port_predicate"},
			{ID: "port:failed", Family: string(models.CaseKindPort), Port: &models.PortPredicateSpec{Protocol: "tcp", Port: 1002, NetNamespace: "host", BindScope: "public"}},
		},
	}
	in = newValidInput(mixed, models.SnapshotFacts{Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 1002, BindAddress: "0.0.0.0", Public: true}}})
	got = EvaluateVerification(in)
	if got.Status != models.VerificationStatusFailed || got.ReasonCode != "port_still_listening" {
		t.Fatalf("mixed aggregation outcome = %+v", got)
	}
}

func TestObservedAtComesFromRequiredCollector(t *testing.T) {
	in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
	got := EvaluateVerification(in)
	if got.Status != models.VerificationStatusPassed {
		t.Fatalf("baseline outcome = %+v", got)
	}
	want := in.Observation.Collectors["ports"].CollectedAt.UnixMilli()
	if got.ObservedAtMs != want {
		t.Fatalf("ObservedAtMs = %d, want collector CollectedAt %d", got.ObservedAtMs, want)
	}
	if got.ObservedAtMs == in.Now.UnixMilli() {
		t.Fatal("ObservedAtMs must not be verification time")
	}
}

func TestObservationFromSnapshotPreservesRawCollectorAuthority(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}

	t.Run("non-authoritative raw report cannot be upgraded by overrides", func(t *testing.T) {
		snap := models.Snapshot{
			ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
			CollectedAt: collected, CreatedAt: ingested,
			Facts: models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
				"ports": {Status: models.CollectorStatusComplete, Authoritative: false, CollectedAt: collected},
			}},
		}
		overrides := map[string]CollectorObservation{
			"ports": {Present: true, Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CoverageVersion: 1},
		}
		obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, overrides, "epoch_1", false, true)
		obs.CollectedAtPresent = true
		in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
		in.Observation = obs
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "collector_not_authoritative" {
			t.Fatalf("raw non-authoritative outcome = %+v", got)
		}
	})

	t.Run("raw error cannot be cleared by overrides", func(t *testing.T) {
		snap := models.Snapshot{
			ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
			CollectedAt: collected, CreatedAt: ingested,
			Facts: models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
				"ports": {Status: models.CollectorStatusComplete, Authoritative: true, Error: "collector crashed", CollectedAt: collected},
			}},
		}
		overrides := map[string]CollectorObservation{
			"ports": {Present: true, Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CoverageVersion: 1},
		}
		obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, overrides, "epoch_1", false, true)
		obs.CollectedAtPresent = true
		in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
		in.Observation = obs
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "collector_error" {
			t.Fatalf("raw error outcome = %+v", got)
		}
	})

	t.Run("override cannot manufacture presence without raw report", func(t *testing.T) {
		snap := models.Snapshot{
			ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
			CollectedAt: collected, CreatedAt: ingested,
		}
		overrides := map[string]CollectorObservation{
			"ports": {Present: true, Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected, CoverageVersion: 1, PortsCompleteFamilies: ptrBool(true)},
		}
		obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, overrides, "epoch_1", false, true)
		obs.CollectedAtPresent = true
		if c := obs.Collectors["ports"]; c.Present {
			t.Fatalf("override manufactured collector presence: %+v", c)
		}
		in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
		in.Observation = obs
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_collector_report" {
			t.Fatalf("manufactured presence outcome = %+v", got)
		}
	})
}

func TestPortPredicateBindScopeAndDockerCoverage(t *testing.T) {
	freezePort := func(t *testing.T, bindAddr string) models.FrozenPredicateSet {
		t.Helper()
		f := finding("f_port", models.CategoryExposure, analyzer.RuleExposureSensitive, models.SeverityCritical, map[string]any{
			"port": 5432, "protocol": "tcp", "bind_address": bindAddr,
		})
		f.Port = 5432
		c := models.Case{Kind: models.CaseKindPort, Target: models.CaseTarget{Kind: models.CaseKindPort, Protocol: "tcp", Port: 5432, NetNamespace: "host"}}
		set, err := FreezePredicates(c, []models.Finding{f}, nil, nil)
		if err != nil {
			t.Fatalf("FreezePredicates: %v", err)
		}
		return set
	}

	for _, addr := range []string{"203.0.113.10", "2001:db8::10"} {
		t.Run("explicit listener "+addr, func(t *testing.T) {
			set := freezePort(t, addr)
			facts := models.SnapshotFacts{Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 5432, BindAddress: addr}}}
			in := newValidInput(set, facts)
			if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "port_still_listening" {
				t.Fatalf("unchanged explicit listener outcome = %+v", got)
			}
		})
	}

	t.Run("public predicate catches explicit public listener", func(t *testing.T) {
		set := freezePort(t, "0.0.0.0")
		for _, addr := range []string{"203.0.113.10", "2001:db8::10"} {
			facts := models.SnapshotFacts{Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 5432, BindAddress: addr, Public: true}}}
			in := newValidInput(set, facts)
			if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "port_still_listening" {
				t.Fatalf("public listener %s outcome = %+v", addr, got)
			}
		}
	})

	t.Run("nil complete families blocks", func(t *testing.T) {
		set := freezePort(t, "0.0.0.0")
		in := newValidInput(set, models.SnapshotFacts{})
		col := in.Observation.Collectors["ports"]
		col.PortsCompleteFamilies = nil
		in.Observation.Collectors["ports"] = col
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "incomplete_port_coverage" {
			t.Fatalf("nil coverage outcome = %+v", got)
		}
	})

	t.Run("docker containers without authoritative docker collector block", func(t *testing.T) {
		set := freezePort(t, "0.0.0.0")
		facts := models.SnapshotFacts{Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
			ID: "cid", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"}},
		}}}}
		in := newValidInput(set, facts)
		col := in.Observation.Collectors["docker"]
		col.Authoritative = false
		in.Observation.Collectors["docker"] = col
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "collector_not_authoritative" {
			t.Fatalf("non-authoritative docker outcome = %+v", got)
		}
		delete(in.Observation.Collectors, "docker")
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_collector_report" {
			t.Fatalf("missing docker collector outcome = %+v", got)
		}
	})

	t.Run("loopback docker binding does not fail public predicate", func(t *testing.T) {
		set := freezePort(t, "0.0.0.0")
		facts := models.SnapshotFacts{Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
			ID: "cid", Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"}},
		}}}}
		in := newValidInput(set, facts)
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
			t.Fatalf("loopback docker binding outcome = %+v", got)
		}
	})
}

func TestEvidenceHashChangesWithObservedFacts(t *testing.T) {
	t.Run("package version", func(t *testing.T) {
		c, findings := packageCaseFixture(t, nil)
		findings[0].CVEIDs = []string{"CVE-2026-0001"}
		advisories := map[string][]PackageAdvisoryFix{
			"f_cve": {
				{AdvisoryID: "CVE-2026-0001", Ecosystem: "debian", PackageName: "openssl", Arch: "amd64", RequiredFixedVersion: "3.0.0"},
			},
		}
		set, err := FreezePredicates(c, findings, nil, advisories)
		if err != nil {
			t.Fatalf("FreezePredicates: %v", err)
		}
		factsWith := func(version string) models.SnapshotFacts {
			return models.SnapshotFacts{Packages: []models.PackageInfo{{
				Name: "openssl", Version: version, Ecosystem: "debian:12", Manager: "apt", Arch: "amd64",
			}}}
		}
		inA := newValidInput(set, factsWith("3.0.0"))
		inA.Case = c
		outA := EvaluateVerification(inA)
		inB := newValidInput(set, factsWith("3.0.1"))
		inB.Case = c
		outB := EvaluateVerification(inB)
		if outA.Status != models.VerificationStatusPassed || outB.Status != models.VerificationStatusPassed {
			t.Fatalf("outcomes = %+v / %+v", outA, outB)
		}
		if outA.EvidenceHashHex == outB.EvidenceHashHex {
			t.Fatal("evidence hash did not change with observed patched package version")
		}
	})

	t.Run("tls cipher and key exchange", func(t *testing.T) {
		set := tlsSetForRule(t, analyzer.RuleTLSWeakKey)
		certA := models.TLSCertInfo{
			Source: "probe", Target: "api.example.com:443", TLSVersion: "TLS 1.3",
			PublicKeyAlgo: "ECDSA", PublicKeyBits: 384, SignatureAlgo: "SHA384-ECDSA",
			CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
			NotAfter: time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		}
		outA := EvaluateVerification(newValidInput(set, models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{certA}}))
		certB := certA
		certB.CipherSuite = "TLS_AES_128_GCM_SHA256"
		certB.KeyExchange = "X25519"
		outB := EvaluateVerification(newValidInput(set, models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{certB}}))
		if outA.Status != models.VerificationStatusPassed || outB.Status != models.VerificationStatusPassed {
			t.Fatalf("outcomes = %+v / %+v", outA, outB)
		}
		if outA.EvidenceHashHex == outB.EvidenceHashHex {
			t.Fatal("evidence hash did not change with TLS cipher/key exchange")
		}
	})
}

func TestObservationFromSnapshotExplicitStatusAndMeta(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: ingested,
		Facts: models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
			"ports": {Status: "", Authoritative: true, CollectedAt: collected},
		}},
	}
	obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	if got := obs.Collectors["ports"]; got.Status != "" {
		t.Fatalf("blank raw collector status was rewritten to %q", got.Status)
	}
	in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "collector_not_authoritative" {
		t.Fatalf("blank collector status outcome = %+v", got)
	}

	meta := &models.SnapshotEvidenceMeta{
		WorkspaceID: "ws_1", SnapshotID: "snap_1", HostID: "host_1", EvidenceEpoch: "epoch_1",
		OSVOutcomeRecorded: true, CollectedAtPresent: true,
	}
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", meta, true)
	if !obs.OSVOutcomeRecorded || !obs.CollectedAtPresent || obs.EvidenceEpoch != "epoch_1" {
		t.Fatalf("meta fields not propagated: %+v", obs)
	}
	meta.CollectedAtPresent = false
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", meta, true)
	if obs.CollectedAtPresent {
		t.Fatal("meta CollectedAtPresent=false was lost")
	}
	in = newValidInput(emptyPortSet(), models.SnapshotFacts{})
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_collected_at" {
		t.Fatalf("missing collected-at outcome = %+v", got)
	}
}

func TestPortVerificationIncludesDockerCollectorFreshnessAndObservedAt(t *testing.T) {
	set := emptyPortSet()
	facts := models.SnapshotFacts{Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
		ID: "cid", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"}},
	}}}}

	in := newValidInput(set, facts)
	dockerCol := in.Observation.Collectors["docker"]
	dockerCol.StartedAt = in.Now.Add(-70 * time.Minute)
	dockerCol.CollectedAt = in.Now.Add(-65 * time.Minute)
	in.Observation.Collectors["docker"] = dockerCol
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "predeployment_collection" {
		t.Fatalf("predeployment docker outcome = %+v", got)
	}

	in = newValidInput(set, facts)
	dockerCol = in.Observation.Collectors["docker"]
	dockerCol.StartedAt = in.Now.Add(-40 * time.Minute)
	dockerCol.CollectedAt = in.Now.Add(-35 * time.Minute)
	in.Observation.Collectors["docker"] = dockerCol
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "stale_or_skewed_evidence" {
		t.Fatalf("stale docker outcome = %+v", got)
	}

	in = newValidInput(set, facts)
	portsCol := in.Observation.Collectors["ports"]
	portsCol.CollectedAt = in.Now.Add(-15 * time.Minute)
	in.Observation.Collectors["ports"] = portsCol
	dockerCol = in.Observation.Collectors["docker"]
	dockerCol.StartedAt = in.Now.Add(-13 * time.Minute)
	dockerCol.CollectedAt = in.Now.Add(-12 * time.Minute)
	in.Observation.Collectors["docker"] = dockerCol
	got := EvaluateVerification(in)
	if got.Status != models.VerificationStatusFailed || got.ReasonCode != "port_still_listening" {
		t.Fatalf("fresh docker outcome = %+v", got)
	}
	if got.ObservedAtMs != dockerCol.CollectedAt.UnixMilli() {
		t.Fatalf("ObservedAtMs = %d, want docker collected %d", got.ObservedAtMs, dockerCol.CollectedAt.UnixMilli())
	}
}

func TestHostPackageVerificationManagerEnforcement(t *testing.T) {
	newSet := func(manager string) models.FrozenPredicateSet {
		return models.FrozenPredicateSet{
			Version: 1, CaseKind: models.CaseKindPackage,
			Predicates: []models.FrozenPredicate{{
				ID: "package:f1", Family: string(models.CaseKindPackage),
				Package: []models.PackageFixRequirement{{
					AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "openssl",
					Manager: manager, Arch: "amd64", RequiredFixedVersion: "3.0.0",
				}},
			}},
		}
	}
	caseFor := func(manager string) models.Case {
		return models.Case{
			WorkspaceID: "ws_1", ID: "case_1", HostID: "host_1", Kind: models.CaseKindPackage,
			ActiveChangeID: "chg_1",
			Target:         models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl", Manager: manager, Arch: "amd64"},
		}
	}

	set := newSet("apt")
	in := newValidInput(set, models.SnapshotFacts{Packages: []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "debian:12", Manager: "pip", Arch: "amd64"},
	}})
	in.Case = caseFor("apt")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_absent_not_proven" {
		t.Fatalf("wrong manager outcome = %+v", got)
	}

	in = newValidInput(set, models.SnapshotFacts{Packages: []models.PackageInfo{
		{Name: "openssl", Version: "2.0.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "debian:12", Manager: "pip", Arch: "amd64"},
	}})
	in.Case = caseFor("apt")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "package_version_below_fix" {
		t.Fatalf("wrong manager satisfied predicate: %+v", got)
	}

	ambiguousSet := newSet("")
	in = newValidInput(ambiguousSet, models.SnapshotFacts{Packages: []models.PackageInfo{
		{Name: "openssl", Version: "2.0.0", Ecosystem: "debian", Manager: "apt", Arch: "amd64"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "debian", Manager: "pip", Arch: "amd64"},
	}})
	in.Case = caseFor("")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_manager" {
		t.Fatalf("ambiguous manager outcome = %+v", got)
	}
}

func TestContainerPackageVerificationStrictIdentity(t *testing.T) {
	set := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindContainerPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "container_package:f_cnt", Family: string(models.CaseKindContainerPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "libssl",
				ImageID: containerImageID(), RequiredFixedVersion: "3.0.0",
			}},
		}},
	}
	caseModel := models.Case{
		WorkspaceID: "ws_1", ID: "case_cnt", HostID: "host_1", Kind: models.CaseKindContainerPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: containerImageID(), Ecosystem: "debian", PackageName: "libssl"},
	}
	pkg := func() models.ContainerPackageInfo {
		return models.ContainerPackageInfo{
			ContainerID: "cid1", ContainerName: "web", Image: "nginx:latest",
			Name: "libssl", Version: "3.0.0", Ecosystem: "debian", Arch: "amd64",
		}
	}

	conflictPkg := pkg()
	conflictPkg.ContainerID = "cid2"
	in := newValidInput(set, models.SnapshotFacts{
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid1", Name: "web", ImageID: containerImageID()}}},
		ContainerPackages: []models.ContainerPackageInfo{conflictPkg},
	})
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_identity_mismatch" {
		t.Fatalf("conflicting container id outcome = %+v", got)
	}

	ambiguousPkg := pkg()
	ambiguousPkg.ContainerID = ""
	in = newValidInput(set, models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "cid1", Name: "web", ImageID: containerImageID()},
			{ID: "cid2", Name: "web", ImageID: containerImageID()},
		}},
		ContainerPackages: []models.ContainerPackageInfo{ambiguousPkg},
	})
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_container_inventory" {
		t.Fatalf("ambiguous container name outcome = %+v", got)
	}

	in = newValidInput(set, models.SnapshotFacts{
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid1", Name: "web", ImageID: ""}}},
		ContainerPackages: []models.ContainerPackageInfo{pkg()},
	})
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_identity_mismatch" {
		t.Fatalf("missing container image outcome = %+v", got)
	}

	in = newValidInput(set, models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID()},
			{ID: "cid1", Name: "api", Image: "nginx:latest", ImageID: containerImageID()},
		}},
		ContainerPackages: []models.ContainerPackageInfo{pkg()},
	})
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_container_inventory" {
		t.Fatalf("duplicate container id outcome = %+v", got)
	}

	unattributed := pkg()
	unattributed.ContainerID = ""
	unattributed.ContainerName = ""
	in = newValidInput(set, models.SnapshotFacts{
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID()}}},
		ContainerPackages: []models.ContainerPackageInfo{unattributed},
	})
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unattributed_container_package" {
		t.Fatalf("unattributed container package outcome = %+v", got)
	}

	nameMismatch := pkg()
	nameMismatch.ContainerName = "api"
	in = newValidInput(set, models.SnapshotFacts{
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID()}}},
		ContainerPackages: []models.ContainerPackageInfo{nameMismatch},
	})
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_identity_mismatch" {
		t.Fatalf("container id/name mismatch outcome = %+v", got)
	}

	imageMismatch := pkg()
	imageMismatch.Image = "sha256:" + strings.Repeat("f", 64)
	in = newValidInput(set, models.SnapshotFacts{
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID()}}},
		ContainerPackages: []models.ContainerPackageInfo{imageMismatch},
	})
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_identity_mismatch" {
		t.Fatalf("contradictory row image id outcome = %+v", got)
	}

	in = newValidInput(set, models.SnapshotFacts{
		Docker:            models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID()}}},
		ContainerPackages: []models.ContainerPackageInfo{pkg()},
	})
	in.Case = caseModel
	stale := in.Observation.Collectors["container_packages"]
	stale.CarriedForward = true
	in.Observation.Collectors["container_packages"] = stale
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "evidence_carried_forward" {
		t.Fatalf("stale container packages collector outcome = %+v", got)
	}
}

func TestContainerPackageVerificationUnattributedAndInventoryPrecedence(t *testing.T) {
	set := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindContainerPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "container_package:f_cnt", Family: string(models.CaseKindContainerPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "libssl",
				ImageID: containerImageID(), RequiredFixedVersion: "3.0.0",
			}},
		}},
	}
	caseModel := models.Case{
		WorkspaceID: "ws_1", ID: "case_cnt", HostID: "host_1", Kind: models.CaseKindContainerPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: containerImageID(), Ecosystem: "debian", PackageName: "libssl"},
	}
	docker := models.DockerPosture{Containers: []models.DockerContainer{
		{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID(), State: "running"},
	}}
	validPkg := models.ContainerPackageInfo{
		ContainerID: "cid1", ContainerName: "web", Image: containerImageID(),
		Name: "libssl", Version: "3.0.0", Ecosystem: "debian", Arch: "amd64", Manager: "dpkg",
	}

	eval := func(facts models.SnapshotFacts) VerificationOutcome {
		in := newValidInput(set, facts)
		in.Case = caseModel
		return EvaluateVerification(in)
	}

	// validateContainerInventory runs before unattributed detection and package filtering.
	ambiguousFacts := models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "cid1", Name: "web", ImageID: containerImageID()},
			{ID: "cid1", Name: "other", ImageID: containerImageID()},
		}},
		ContainerPackages: []models.ContainerPackageInfo{{
			Name: "otherpkg", Version: "1.0", Ecosystem: "debian", Manager: "dpkg",
		}},
	}
	if got := eval(ambiguousFacts); got.ReasonCode != "ambiguous_container_inventory" {
		t.Fatalf("ambiguous inventory precedence outcome = %+v", got)
	}

	// An unattributed package with a different package name still fails closed.
	unattributedOther := models.SnapshotFacts{
		Docker: docker,
		ContainerPackages: []models.ContainerPackageInfo{{
			Name: "otherpkg", Version: "1.0", Ecosystem: "debian", Arch: "amd64", Manager: "dpkg",
		}},
	}
	if got := eval(unattributedOther); got.ReasonCode != "unattributed_container_package" {
		t.Fatalf("unattributed non-matching package outcome = %+v", got)
	}

	// Earlier matching-package identity failure keeps original slice-order precedence.
	mismatchThenUnattributed := models.SnapshotFacts{
		Docker: docker,
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "cid2", ContainerName: "web", Image: containerImageID(), Name: "libssl", Version: "3.0.0", Ecosystem: "debian", Arch: "amd64", Manager: "dpkg"},
			{Name: "otherpkg", Version: "1.0", Ecosystem: "debian", Arch: "amd64", Manager: "dpkg"},
		},
	}
	if got := eval(mismatchThenUnattributed); got.ReasonCode != "container_identity_mismatch" {
		t.Fatalf("mismatch before unattributed outcome = %+v", got)
	}

	// A later unattributed package still fails closed before returning a pass.
	validThenUnattributed := models.SnapshotFacts{
		Docker: docker,
		ContainerPackages: []models.ContainerPackageInfo{
			validPkg,
			{Name: "otherpkg", Version: "1.0", Ecosystem: "debian", Arch: "amd64", Manager: "dpkg"},
		},
	}
	if got := eval(validThenUnattributed); got.ReasonCode != "unattributed_container_package" {
		t.Fatalf("valid then unattributed outcome = %+v", got)
	}

	// Large unrelated inventory resolves through the package index without affecting the match.
	largeFacts := models.SnapshotFacts{
		Docker:            docker,
		ContainerPackages: []models.ContainerPackageInfo{validPkg},
	}
	for i := 0; i < 2000; i++ {
		largeFacts.ContainerPackages = append(largeFacts.ContainerPackages, models.ContainerPackageInfo{
			ContainerID: "cid1", ContainerName: "web", Image: containerImageID(),
			Name: fmt.Sprintf("noise-container-pkg-%04d", i), Version: "1.0", Ecosystem: "debian", Arch: "amd64", Manager: "dpkg",
		})
	}
	if got := eval(largeFacts); got.Status != models.VerificationStatusPassed {
		t.Fatalf("large container inventory outcome = %+v", got)
	}
}

func TestContainerPackageVerificationManagerAndUnresolvedIdentity(t *testing.T) {
	containerSet := func(manager string) models.FrozenPredicateSet {
		return models.FrozenPredicateSet{
			Version: 1, CaseKind: models.CaseKindContainerPackage,
			Predicates: []models.FrozenPredicate{{
				ID: "container_package:f_cnt", Family: string(models.CaseKindContainerPackage),
				Package: []models.PackageFixRequirement{{
					AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "libssl",
					Manager: manager, ImageID: containerImageID(), RequiredFixedVersion: "3.0.0",
				}},
			}},
		}
	}
	containerCase := func(manager string) models.Case {
		return models.Case{
			WorkspaceID: "ws_1", ID: "case_cnt", HostID: "host_1", Kind: models.CaseKindContainerPackage,
			ActiveChangeID: "chg_1",
			Target:         models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: containerImageID(), Ecosystem: "debian", PackageName: "libssl", Manager: manager},
		}
	}
	docker := models.DockerPosture{Containers: []models.DockerContainer{{
		ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID(),
	}}}
	pkg := func(id, name, image, version, manager string) models.ContainerPackageInfo {
		return models.ContainerPackageInfo{
			ContainerID: id, ContainerName: name, Image: image,
			Name: "libssl", Version: version, Ecosystem: "debian", Arch: "amd64", Manager: manager,
		}
	}

	in := newValidInput(containerSet("apt"), models.SnapshotFacts{
		Docker:            docker,
		ContainerPackages: []models.ContainerPackageInfo{pkg("cid1", "web", containerImageID(), "3.0.0", "pip")},
	})
	in.Case = containerCase("apt")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_absent_not_proven" {
		t.Fatalf("wrong manager outcome = %+v", got)
	}

	in = newValidInput(containerSet("apt"), models.SnapshotFacts{
		Docker:            docker,
		ContainerPackages: []models.ContainerPackageInfo{pkg("cid1", "web", containerImageID(), "3.0.0", "apt")},
	})
	in.Case = containerCase("pip")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_manager_mismatch" {
		t.Fatalf("manager mismatch outcome = %+v", got)
	}

	in = newValidInput(containerSet(""), models.SnapshotFacts{
		Docker: docker,
		ContainerPackages: []models.ContainerPackageInfo{
			pkg("cid1", "web", containerImageID(), "2.0.0", "apt"),
			pkg("cid1", "web", containerImageID(), "3.0.0", "pip"),
		},
	})
	in.Case = containerCase("")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_manager" {
		t.Fatalf("ambiguous container manager outcome = %+v", got)
	}

	in = newValidInput(containerSet("dpkg"), models.SnapshotFacts{
		Docker: docker,
		ContainerPackages: []models.ContainerPackageInfo{
			pkg("cid1", "web", containerImageID(), "3.0.0", "dpkg"),
			pkg("cid_missing", "other", containerImageID(), "2.0.0", "dpkg"),
		},
	})
	in.Case = containerCase("dpkg")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_container_package" {
		t.Fatalf("unresolved container id outcome = %+v", got)
	}

	in = newValidInput(containerSet("dpkg"), models.SnapshotFacts{
		Docker: docker,
		ContainerPackages: []models.ContainerPackageInfo{
			pkg("cid1", "web", containerImageID(), "3.0.0", "dpkg"),
			pkg("", "ghost", containerImageID(), "2.0.0", "dpkg"),
		},
	})
	in.Case = containerCase("dpkg")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_container_package" {
		t.Fatalf("unresolved container name outcome = %+v", got)
	}

	foreignImage := "sha256:" + strings.Repeat("a", 64)
	in = newValidInput(containerSet("dpkg"), models.SnapshotFacts{
		Docker: docker,
		ContainerPackages: []models.ContainerPackageInfo{
			pkg("cid1", "web", containerImageID(), "3.0.0", "dpkg"),
			pkg("cid_missing", "other", foreignImage, "2.0.0", "dpkg"),
		},
	})
	in.Case = containerCase("dpkg")
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("foreign image unresolved row outcome = %+v", got)
	}
	for _, badImage := range []string{"sha256:", "sha256:latest", "sha256:short", "nginx:latest"} {
		in = newValidInput(containerSet("dpkg"), models.SnapshotFacts{
			Docker: docker,
			ContainerPackages: []models.ContainerPackageInfo{
				pkg("cid1", "web", containerImageID(), "3.0.0", "dpkg"),
				pkg("cid_missing", "other", badImage, "2.0.0", "dpkg"),
			},
		})
		in.Case = containerCase("dpkg")
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_container_package" {
			t.Fatalf("non-digest container image %q outcome = %+v", badImage, got)
		}
	}

	bare := strings.Repeat("c", 64)
	for _, tc := range []struct{ target, image, reason string }{
		{containerImageID(), bare, "unresolved_container_package"},
		{bare, containerImageID(), "unresolved_container_package"},
		{"sha256:latest", "sha256:latest", "invalid_container_image_id"},
	} {
		set := containerSet("dpkg")
		set.Predicates[0].Package[0].ImageID = tc.target
		facts := models.SnapshotFacts{Docker: models.DockerPosture{Containers: []models.DockerContainer{{ID: "cid1", Name: "web", ImageID: tc.target}}}, ContainerPackages: []models.ContainerPackageInfo{pkg("cid1", "web", tc.target, "3.0.0", "dpkg")}}
		if tc.reason == "unresolved_container_package" {
			facts.ContainerPackages = append(facts.ContainerPackages, pkg("missing", "ghost", tc.image, "2.0.0", "dpkg"))
		}
		in := newValidInput(set, facts)
		in.Case = containerCase("dpkg")
		in.Case.Target.ImageID = tc.target
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != tc.reason {
			t.Fatalf("target %s image %s: %+v", tc.target, tc.image, got)
		}
	}
	noImageSet := containerSet("dpkg")
	noImageSet.Predicates[0].Package[0].ImageID = ""
	in = newValidInput(noImageSet, models.SnapshotFacts{
		Docker:            docker,
		ContainerPackages: []models.ContainerPackageInfo{pkg("cid1", "web", containerImageID(), "3.0.0", "dpkg")},
	})
	noImageCase := containerCase("dpkg")
	noImageCase.Target.ImageID = ""
	in.Case = noImageCase
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_container_image_id" {
		t.Fatalf("missing container image id outcome = %+v", got)
	}
}

func TestContainerTargetsNeverSatisfiedByHostPackages(t *testing.T) {
	hostFacts := models.SnapshotFacts{Packages: []models.PackageInfo{{
		Name: "openssl", Version: "3.0.0", Ecosystem: "debian:12", Manager: "apt", Arch: "amd64",
	}}}
	hostSet := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "package:f1", Family: string(models.CaseKindPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "openssl",
				Manager: "apt", Arch: "amd64", RequiredFixedVersion: "3.0.0", ImageID: containerImageID(),
			}},
		}},
	}
	hostCase := models.Case{
		WorkspaceID: "ws_1", ID: "case_1", HostID: "host_1", Kind: models.CaseKindPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl", Manager: "apt", Arch: "amd64"},
	}
	in := newValidInput(hostSet, hostFacts)
	in.Case = hostCase
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_target_mismatch" {
		t.Fatalf("host package satisfying container image outcome = %+v", got)
	}

	targetImageSet := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "package:f1", Family: string(models.CaseKindPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "openssl",
				Manager: "apt", Arch: "amd64", RequiredFixedVersion: "3.0.0",
			}},
		}},
	}
	targetImageCase := hostCase
	targetImageCase.Target.ImageID = containerImageID()
	in = newValidInput(targetImageSet, hostFacts)
	in.Case = targetImageCase
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_target_mismatch" {
		t.Fatalf("host package satisfying container target outcome = %+v", got)
	}

	managerSet := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "package:f1", Family: string(models.CaseKindPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "openssl",
				Manager: "pip", Arch: "amd64", RequiredFixedVersion: "3.0.0",
			}},
		}},
	}
	in = newValidInput(managerSet, hostFacts)
	in.Case = hostCase
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_manager_mismatch" {
		t.Fatalf("host manager mismatch outcome = %+v", got)
	}

	conflictFinding := finding("f_nested", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "libssl", "ecosystem": "debian",
		"advisory_fixes": []any{map[string]any{
			"advisory_id": "CVE-1", "ecosystem": "debian", "package_name": "libssl",
			"image_id": "sha256:" + strings.Repeat("e", 64), "required_fixed_version": "3.0.0",
		}},
	})
	conflictFinding.CVEIDs = []string{"CVE-1"}
	containerCase := models.Case{
		WorkspaceID: "ws_1", ID: "case_cnt", HostID: "host_1", Kind: models.CaseKindContainerPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: containerImageID(), Ecosystem: "debian", PackageName: "libssl"},
	}
	set, err := FreezePredicates(containerCase, []models.Finding{conflictFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates nested conflict: %v", err)
	}
	in = newValidInput(set, models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{{
			ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: containerImageID(),
		}}},
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "cid1", ContainerName: "web", Image: containerImageID(),
			Name: "libssl", Version: "3.0.0", Ecosystem: "debian", Arch: "amd64",
		}},
	})
	in.Case = containerCase
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "container_identity_mismatch" {
		t.Fatalf("nested advisory image conflict outcome = %+v", got)
	}
}

func TestObservationDurableCollectorsCannotBeOverridden(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: now,
		Facts: models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: collected},
		}},
	}
	durable := map[string]CollectorObservation{
		"packages": {
			Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
			StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
			Truncated: true, CarriedForward: true,
		},
	}
	raw, err := json.Marshal(durable)
	if err != nil {
		t.Fatalf("marshal durable collectors: %v", err)
	}
	meta := &models.SnapshotEvidenceMeta{
		WorkspaceID: "ws_1", SnapshotID: "snap_1", HostID: "host_1", EvidenceEpoch: "epoch_1",
		CollectorsJSON: string(raw), OSVOutcomeRecorded: true, CollectedAtPresent: true,
	}
	override := map[string]CollectorObservation{
		"packages": {
			Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
			StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
		},
	}
	obs := ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, override, "", meta, true)
	got := obs.Collectors["packages"]
	if !got.Truncated || !got.CarriedForward {
		t.Fatalf("durable collector failure flags cleared by override: %+v", got)
	}

	durable["packages"] = CollectorObservation{
		Present: true, Status: models.CollectorStatusPartial, Authoritative: false,
		StartedAt: started, CollectedAt: collected, CoverageVersion: 2,
	}
	raw, _ = json.Marshal(durable)
	meta.CollectorsJSON = string(raw)
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, override, "", meta, true)
	got = obs.Collectors["packages"]
	if got.Authoritative || got.Status != models.CollectorStatusPartial || got.CoverageVersion != 2 {
		t.Fatalf("durable collector authority/status/coverage upgraded by override: %+v", got)
	}

	durable["packages"] = CollectorObservation{
		Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
		StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
	}
	raw, _ = json.Marshal(durable)
	meta.CollectorsJSON = string(raw)
	conflicting := map[string]CollectorObservation{
		"packages": {
			Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
			StartedAt: started, CollectedAt: collected, CoverageVersion: 2,
		},
	}
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, conflicting, "", meta, true)
	if obs.Collectors["packages"].Authoritative {
		t.Fatalf("conflicting coverage version did not fail closed: %+v", obs.Collectors["packages"])
	}

	meta.CollectorsJSON = "{bad"
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, override, "", meta, true)
	if len(obs.Collectors) != 0 {
		t.Fatalf("undecodable durable collectors did not fail closed: %+v", obs.Collectors)
	}
}

func TestPackageVersionPredicatesPEP440AndMavenQualifiers(t *testing.T) {
	check := func(t *testing.T, ecosystem, installed, fixed, wantStatus, wantReason string) {
		t.Helper()
		set := models.FrozenPredicateSet{
			Version: 1, CaseKind: models.CaseKindPackage,
			Predicates: []models.FrozenPredicate{{
				ID: "package:f1", Family: string(models.CaseKindPackage),
				Package: []models.PackageFixRequirement{{
					AdvisoryID: "CVE-1", Ecosystem: ecosystem, PackageName: "pkg", RequiredFixedVersion: fixed,
				}},
			}},
		}
		in := newValidInput(set, models.SnapshotFacts{Packages: []models.PackageInfo{{
			Name: "pkg", Version: installed, Ecosystem: ecosystem, Manager: "mgr",
		}}})
		in.Case = models.Case{
			WorkspaceID: "ws_1", ID: "case_1", HostID: "host_1", Kind: models.CaseKindPackage,
			ActiveChangeID: "chg_1",
			Target:         models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: ecosystem, PackageName: "pkg"},
		}
		got := EvaluateVerification(in)
		if got.Status != wantStatus || got.ReasonCode != wantReason {
			t.Fatalf("%s %s vs %s outcome = %+v; want %s/%s", ecosystem, installed, fixed, got, wantStatus, wantReason)
		}
	}

	check(t, "pypi", "1.0rc1", "1.0rc1.post1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0rc1.post1", "1.0rc1.post1", models.VerificationStatusPassed, "")
	check(t, "pypi", "1.0.dev1", "1.0a1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0rc2", "1.0", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0.dev1", "1.0a1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0rc1", "1.0rc1.post1.dev1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0rc1.dev1", "1.0rc1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0.post1", "1.0.post1.dev1", models.VerificationStatusPassed, "")
	check(t, "maven", "1.0", "1.0-foo", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0-foo", "1.0-foo", models.VerificationStatusPassed, "")
	check(t, "maven", "1.0", "1.0-1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0-1", "1.0.1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0-1", "1.0.0-1", models.VerificationStatusPassed, "")
	check(t, "maven", "1.0-alpha", "1.0-beta", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0-rc1", "1.0-snapshot", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0", "1.0-sp", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0-sp", "1.0-foo", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0rc1", "1.0rc-2", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0rc-2", "1.0rc2", models.VerificationStatusPassed, "")
	check(t, "pypi", "1.0rc2", "1.0rc-2", models.VerificationStatusPassed, "")
	check(t, "pypi", "1.0", "1.0.post-1", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "pypi", "1.0.post-1", "1.0.post1", models.VerificationStatusPassed, "")
	check(t, "maven", "1.0.RC2", "1.0-RC3", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0-RC2", "1.0.RC2", models.VerificationStatusPassed, "")
	check(t, "maven", "1.0.RC2", "1.0-snapshot", models.VerificationStatusFailed, "package_version_below_fix")
	check(t, "maven", "1.0.Final", "1.0", models.VerificationStatusPassed, "")
	check(t, "maven", "1.0", "1.0.Final", models.VerificationStatusPassed, "")
}

func TestTLSVerificationPolicyWindowNotBeforeAndContradictions(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	certBase := func() models.TLSCertInfo {
		return models.TLSCertInfo{
			Source: "probe", Target: "api.example.com:443",
			TLSVersion: "TLS 1.3", PublicKeyAlgo: "RSA", PublicKeyBits: 2048,
			SignatureAlgo: "SHA256-RSA", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
			NotAfter: now.Add(90 * 24 * time.Hour),
		}
	}
	makeIn := func(set models.FrozenPredicateSet, certs ...models.TLSCertInfo) VerificationInput {
		in := newValidInput(set, models.SnapshotFacts{TLSCerts: certs})
		col := in.Observation.Collectors["tls"]
		col.TLSTrustValidated = map[string]bool{"api.example.com:443": true}
		in.Observation.Collectors["tls"] = col
		return in
	}

	expiringFinding := finding("f_tls_exp", models.CategoryTLS, analyzer.RuleTLSExpiringSoon, models.SeverityMedium, map[string]any{
		"source": "probe", "target": "api.example.com:443",
	})
	tlsCase := models.Case{Kind: models.CaseKindTLS, Target: models.CaseTarget{Kind: models.CaseKindTLS, TLSSource: "probe", TLSEndpoint: "api.example.com:443"}}
	policySet, err := FreezePredicatesWithPolicy(tlsCase, []models.Finding{expiringFinding}, nil, nil, models.Policy{CertHighDays: 30, CertWarnDays: 14})
	if err != nil {
		t.Fatalf("FreezePredicatesWithPolicy: %v", err)
	}
	cert := certBase()
	cert.NotAfter = now.Add(20 * 24 * time.Hour)
	if got := EvaluateVerification(makeIn(policySet, cert)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_certificate_expiring" {
		t.Fatalf("20-day cert under 30-day window outcome = %+v", got)
	}
	cert = certBase()
	cert.NotAfter = now.Add(40 * 24 * time.Hour)
	if got := EvaluateVerification(makeIn(policySet, cert)); got.Status != models.VerificationStatusPassed {
		t.Fatalf("40-day cert under 30-day window outcome = %+v", got)
	}

	legacy := tlsSetForRule(t, analyzer.RuleTLSLegacyProtocol)
	cert = certBase()
	cert.NotBefore = now.Add(time.Hour)
	if got := EvaluateVerification(makeIn(legacy, cert)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "cert_not_yet_valid" {
		t.Fatalf("future not-before outcome = %+v", got)
	}
	cert = certBase()
	cert.NotBefore = now.Add(2 * time.Hour)
	cert.NotAfter = now.Add(time.Hour)
	if got := EvaluateVerification(makeIn(legacy, cert)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "invalid_cert_interval" {
		t.Fatalf("invalid cert interval outcome = %+v", got)
	}

	validSet := tlsSetForRule(t, analyzer.RuleTLSSelfSigned)
	validCert := certBase()
	expiredCert := certBase()
	expiredCert.NotAfter = now.Add(-24 * time.Hour)
	expiredCert.Expired = true
	if got := EvaluateVerification(makeIn(validSet, validCert, expiredCert)); got.Status != models.VerificationStatusFailed || got.ReasonCode != "tls_certificate_expired" {
		t.Fatalf("contradictory dual cert outcome = %+v", got)
	}
	errorCert := certBase()
	errorCert.Error = "handshake failed"
	if got := EvaluateVerification(makeIn(validSet, validCert, errorCert)); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_collector_error" {
		t.Fatalf("dual cert with collector error outcome = %+v", got)
	}
}

func TestObservationWithoutDurableCollectedAtMetaBlocks(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	collected := now.Add(-15 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: now.Add(-10 * time.Minute),
	}
	obs := ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "epoch_1", nil, true)
	if obs.CollectedAtPresent {
		t.Fatalf("nil durable meta inferred collected_at from snapshot: %+v", obs)
	}
	in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "missing_collected_at" {
		t.Fatalf("nil durable meta outcome = %+v", got)
	}
}

func TestContainerMetadataIsolationFromHostPackages(t *testing.T) {
	imageID := "sha256:" + strings.Repeat("a", 64)
	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		Packages: []models.PackageInfo{{
			Name: "openssl", Version: "1.0.0", Ecosystem: "debian", Manager: "dpkg", Arch: "amd64",
		}},
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "ctr_alpine", ContainerName: "alpine-app", Image: imageID,
			Name: "openssl", Version: "3.0.1", Ecosystem: "alpine", Manager: "apk", Arch: "x86_64",
		}},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
			ID: "ctr_alpine", Name: "alpine-app", Image: "alpine:3.20", ImageID: imageID, State: "running",
		}}},
	}}
	f := finding("f_cnt_isolation", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "openssl", "fixed_version": "3.0.1", "image_id": imageID,
	})
	f.CVEIDs = []string{"CVE-2026-0100"}
	target := ClassifyFindingTarget(f, snap)
	if target.Kind != models.CaseKindContainerPackage || target.Ecosystem != "alpine" || target.Arch != "x86_64" {
		t.Fatalf("container target leaked host metadata: %+v", target)
	}
	caseModel := models.Case{
		WorkspaceID: "ws_1", ID: "case_cnt", HostID: "host_1", Kind: models.CaseKindContainerPackage,
		ActiveChangeID: "chg_1",
		Target:         target,
	}
	set, err := FreezePredicates(caseModel, []models.Finding{f}, snap, nil)
	if err != nil {
		t.Fatalf("FreezePredicates container isolation: %v", err)
	}
	req := set.Predicates[0].Package[0]
	if req.Manager != "apk" || req.Ecosystem != "alpine" || req.Manager == "dpkg" {
		t.Fatalf("container predicate leaked host metadata: %+v", req)
	}
	in := newValidInput(set, snap.Facts)
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("patched alpine container outcome = %+v", got)
	}
	vulnFacts := snap.Facts
	vulnFacts.ContainerPackages = []models.ContainerPackageInfo{{
		ContainerID: "ctr_alpine", ContainerName: "alpine-app", Image: imageID,
		Name: "openssl", Version: "3.0.0", Ecosystem: "alpine", Manager: "apk", Arch: "x86_64",
	}}
	in = newValidInput(set, vulnFacts)
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusFailed || got.ReasonCode != "package_version_below_fix" {
		t.Fatalf("vulnerable alpine container outcome = %+v", got)
	}

	hostFinding := finding("f_host_isolation", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "openssl", "ecosystem": "debian", "fixed_version": "3.0.1",
	})
	hostFinding.CVEIDs = []string{"CVE-2026-0101"}
	hostCase := models.Case{
		WorkspaceID: "ws_1", ID: "case_host", HostID: "host_1", Kind: models.CaseKindPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian", PackageName: "openssl"},
	}
	containerOnlySnap := &models.Snapshot{Facts: models.SnapshotFacts{
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "ctr_alpine", ContainerName: "alpine-app", Image: imageID,
			Name: "openssl", Version: "3.0.1", Ecosystem: "alpine", Manager: "apk", Arch: "x86_64",
		}},
	}}
	hostSet, err := FreezePredicates(hostCase, []models.Finding{hostFinding}, containerOnlySnap, nil)
	if err != nil {
		t.Fatalf("FreezePredicates host isolation: %v", err)
	}
	hostReq := hostSet.Predicates[0].Package[0]
	if hostReq.Manager != "" || hostReq.ImageID != "" {
		t.Fatalf("host predicate leaked container metadata: %+v", hostReq)
	}
}

func TestContainerVerificationSkipsUnrelatedCleanlyResolvedContainers(t *testing.T) {
	targetImage := "sha256:" + strings.Repeat("a", 64)
	otherImage := "sha256:" + strings.Repeat("b", 64)
	set := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindContainerPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "container_package:f_cnt", Family: string(models.CaseKindContainerPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "CVE-1", Ecosystem: "debian", PackageName: "libssl",
				ImageID: targetImage, RequiredFixedVersion: "3.0.13",
			}},
		}},
	}
	caseModel := models.Case{
		WorkspaceID: "ws_1", ID: "case_cnt", HostID: "host_1", Kind: models.CaseKindContainerPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: targetImage, Ecosystem: "debian", PackageName: "libssl"},
	}
	facts := models.SnapshotFacts{
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			{ID: "cid1", Name: "web", Image: "nginx:latest", ImageID: targetImage, State: "running"},
			{ID: "cid2", Name: "other", Image: "nginx:old", ImageID: otherImage, State: "running"},
		}},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "cid1", ContainerName: "web", Image: targetImage, Name: "libssl", Version: "3.0.13", Ecosystem: "debian", Arch: "amd64"},
			{ContainerID: "cid2", ContainerName: "other", Image: otherImage, Name: "libssl", Version: "3.0.10", Ecosystem: "debian", Arch: "amd64"},
		},
	}
	in := newValidInput(set, facts)
	in.Case = caseModel
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("unrelated container blocked target verification: %+v", got)
	}
}

func TestObservationFromSnapshotEvidenceContract(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: ingested,
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "epoch_facts",
			CollectorReports: map[string]models.CollectorReport{
				"ports": {
					Status: models.CollectorStatusComplete, Authoritative: true,
					StartedAt: started, CollectedAt: collected, CoverageVersion: 1, Truncated: true,
				},
			},
		},
	}
	obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "", false, true)
	obs.CollectedAtPresent = true
	if obs.EvidenceEpoch != "epoch_facts" {
		t.Fatalf("evidence epoch fallback = %q, want epoch_facts", obs.EvidenceEpoch)
	}
	col := obs.Collectors["ports"]
	if !col.StartedAt.Equal(started) || !col.CollectedAt.Equal(collected) || col.CoverageVersion != 1 || !col.Truncated {
		t.Fatalf("raw collector fields not propagated: %+v", col)
	}

	meta := &models.SnapshotEvidenceMeta{
		WorkspaceID: "ws_1", SnapshotID: "snap_1", HostID: "host_1",
		EvidenceEpoch: "epoch_facts", CollectedAtPresent: true,
	}
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", meta, true)
	if obs.EvidenceEpoch != "epoch_facts" {
		t.Fatalf("durable meta epoch = %q, want epoch_facts", obs.EvidenceEpoch)
	}
	meta.EvidenceEpoch = "epoch_contradiction"
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", meta, true)
	if obs.EvidenceEpoch != "" {
		t.Fatalf("contradictory meta epoch must be invalidated, got %q", obs.EvidenceEpoch)
	}
	meta.EvidenceEpoch = ""
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", meta, true)
	if obs.EvidenceEpoch != "" {
		t.Fatalf("meta without epoch must not fall back to snapshot facts, got %q", obs.EvidenceEpoch)
	}
}

func TestEvaluateVerificationSnapshotValidationContract(t *testing.T) {
	in := newValidInput(emptyPortSet(), models.SnapshotFacts{CollectionMode: "bogus"})
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "invalid_collection_mode" {
		t.Fatalf("invalid collection mode outcome = %+v", got)
	}

	libs := make([]models.LoadedLibrary, models.MaxLoadedLibraries+1)
	for i := range libs {
		libs[i] = models.LoadedLibrary{PID: i + 1, PackageName: "openssl", Provenance: "dpkg_owner"}
	}
	in = newValidInput(emptyPortSet(), models.SnapshotFacts{LoadedLibraries: libs})
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "loaded_libraries_limit_exceeded" {
		t.Fatalf("loaded libraries overflow outcome = %+v", got)
	}

	in = newValidInput(emptyPortSet(), models.SnapshotFacts{LoadedLibraries: []models.LoadedLibrary{{PID: 0}}})
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "invalid_loaded_library" {
		t.Fatalf("invalid loaded library outcome = %+v", got)
	}
}

func TestObservationFromSnapshotTypedSSHAndTLSTrust(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}

	sshSet := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindSSH,
		Predicates: []models.FrozenPredicate{{
			ID: "ssh:f_root", Family: string(models.CaseKindSSH),
			SSH: &models.SSHPredicateSpec{Directive: "permit_root_login", Expected: "no", ConfigID: "sshd"},
		}},
	}
	sshSnap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: ingested,
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "epoch_1",
			SSH:           models.SSHConfig{Present: true, EffectiveObserved: true, PermitRootLogin: "no"},
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected, CoverageVersion: 1},
			},
		},
	}
	obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, sshSnap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	sshCol := obs.Collectors["ssh"]
	if !sshCol.SSHEffectiveObserved || sshCol.SSHIncludesReadable == nil || !*sshCol.SSHIncludesReadable || sshCol.SSHUnresolvedMatch {
		t.Fatalf("typed effective ssh fields not propagated: %+v", sshCol)
	}
	in := newValidInput(sshSet, models.SnapshotFacts{})
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("typed effective ssh outcome = %+v", got)
	}

	sshSnap.Facts.SSH.UnreadableIncludes = []string{"/etc/ssh/conf.d/bad"}
	obs = ObservationFromSnapshot(models.OriginSnapshot, host, state, sshSnap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	sshCol = obs.Collectors["ssh"]
	if sshCol.SSHIncludesReadable == nil || *sshCol.SSHIncludesReadable {
		t.Fatalf("unreadable includes must set SSHIncludesReadable=false: %+v", sshCol)
	}
	in = newValidInput(sshSet, models.SnapshotFacts{})
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_config_ambiguous" {
		t.Fatalf("unreadable ssh includes outcome = %+v", got)
	}

	sshSnap.Facts.SSH = models.SSHConfig{Present: true, PermitRootLogin: "no", HasMatchBlocks: true}
	obs = ObservationFromSnapshot(models.OriginSnapshot, host, state, sshSnap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	sshCol = obs.Collectors["ssh"]
	if !sshCol.SSHUnresolvedMatch || sshCol.SSHIncludesReadable != nil || sshCol.SSHEffectiveObserved {
		t.Fatalf("legacy ssh fields must stay fail-closed: %+v", sshCol)
	}

	cert := models.TLSCertInfo{
		Source: "probe", Target: "api.example.com:443", Subject: "CN=api.example.com", Issuer: "CN=Test CA",
		TLSVersion: "TLS 1.3", PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA",
		KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
		NotAfter:      time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		TrustVerified: ptrBool(true),
	}
	tlsSnap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: ingested,
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "epoch_1",
			TLSCerts:      []models.TLSCertInfo{cert},
			CollectorReports: map[string]models.CollectorReport{
				"tls": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected, CoverageVersion: 1},
			},
		},
	}
	tlsSet := tlsSetForRule(t, analyzer.RuleTLSSelfSigned)
	obs = ObservationFromSnapshot(models.OriginSnapshot, host, state, tlsSnap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	if !obs.Collectors["tls"].TLSTrustValidated["api.example.com:443"] {
		t.Fatalf("typed TLS trust verified not propagated: %+v", obs.Collectors["tls"].TLSTrustValidated)
	}
	in = newValidInput(tlsSet, models.SnapshotFacts{})
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("typed trusted TLS outcome = %+v", got)
	}

	cert.TrustError = "x509: certificate signed by unknown authority"
	tlsSnap.Facts.TLSCerts = []models.TLSCertInfo{cert}
	obs = ObservationFromSnapshot(models.OriginSnapshot, host, state, tlsSnap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	if obs.Collectors["tls"].TLSTrustValidated["api.example.com:443"] {
		t.Fatalf("typed TLS trust error must invalidate trust: %+v", obs.Collectors["tls"].TLSTrustValidated)
	}
	in = newValidInput(tlsSet, models.SnapshotFacts{})
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_trust_unvalidated" {
		t.Fatalf("untrusted TLS outcome = %+v", got)
	}
}

func TestObservationDurableMetaContradictionsBlockVerification(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	durableBase := CollectorObservation{
		Present:               true,
		Status:                models.CollectorStatusComplete,
		Authoritative:         true,
		StartedAt:             started,
		CollectedAt:           collected,
		CoverageVersion:       1,
		PortsCompleteFamilies: ptrBool(true),
	}
	makeSnap := func() models.Snapshot {
		return models.Snapshot{
			ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
			CollectedAt: collected, CreatedAt: now.Add(-10 * time.Minute),
			Facts: models.SnapshotFacts{
				EvidenceEpoch: "epoch_1",
				CollectorReports: map[string]models.CollectorReport{
					"ports": {
						Status:                models.CollectorStatusComplete,
						Authoritative:         true,
						StartedAt:             started,
						CollectedAt:           collected,
						CoverageVersion:       1,
						PortsCompleteFamilies: ptrBool(true),
					},
				},
			},
		}
	}
	makeMeta := func(mutate func(map[string]CollectorObservation), epoch string) *models.SnapshotEvidenceMeta {
		cols := map[string]CollectorObservation{"ports": durableBase}
		if mutate != nil {
			mutate(cols)
		}
		raw, err := json.Marshal(cols)
		if err != nil {
			t.Fatalf("marshal durable collectors: %v", err)
		}
		return &models.SnapshotEvidenceMeta{
			WorkspaceID: "ws_1", SnapshotID: "snap_1", HostID: "host_1",
			EvidenceEpoch: epoch, CollectorsJSON: string(raw),
			OSVOutcomeRecorded: true, CollectedAtPresent: true,
		}
	}

	in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
	in.Observation = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, makeSnap(), nil, "", makeMeta(nil, "epoch_1"), true)
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("consistent durable meta outcome = %+v", got)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*models.SnapshotEvidenceMeta)
		reason string
	}{
		{
			name: "coverage version mismatch",
			mutate: func(meta *models.SnapshotEvidenceMeta) {
				meta.CollectorsJSON = func() string {
					cols := map[string]CollectorObservation{"ports": durableBase}
					obs := cols["ports"]
					obs.CoverageVersion = 2
					cols["ports"] = obs
					raw, _ := json.Marshal(cols)
					return string(raw)
				}()
			},
			reason: "collector_not_authoritative",
		},
		{
			name: "started_at mismatch",
			mutate: func(meta *models.SnapshotEvidenceMeta) {
				cols := map[string]CollectorObservation{"ports": durableBase}
				obs := cols["ports"]
				obs.StartedAt = started.Add(time.Second)
				cols["ports"] = obs
				raw, _ := json.Marshal(cols)
				meta.CollectorsJSON = string(raw)
			},
			reason: "collector_not_authoritative",
		},
		{
			name: "collected_at mismatch",
			mutate: func(meta *models.SnapshotEvidenceMeta) {
				cols := map[string]CollectorObservation{"ports": durableBase}
				obs := cols["ports"]
				obs.CollectedAt = collected.Add(time.Second)
				cols["ports"] = obs
				raw, _ := json.Marshal(cols)
				meta.CollectorsJSON = string(raw)
			},
			reason: "collector_not_authoritative",
		},
		{
			name: "missing durable report",
			mutate: func(meta *models.SnapshotEvidenceMeta) {
				raw, _ := json.Marshal(map[string]CollectorObservation{})
				meta.CollectorsJSON = string(raw)
			},
			reason: "missing_collector_report",
		},
		{
			name: "contradictory epoch",
			mutate: func(meta *models.SnapshotEvidenceMeta) {
				meta.EvidenceEpoch = "epoch_other"
			},
			reason: "evidence_epoch_mismatch",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
			meta := makeMeta(nil, "epoch_1")
			tc.mutate(meta)
			in.Observation = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, makeSnap(), nil, "", meta, true)
			got := EvaluateVerification(in)
			if got.Status != models.VerificationStatusUnknown || got.ReasonCode != tc.reason {
				t.Fatalf("outcome = %+v, want unknown/%s", got, tc.reason)
			}
		})
	}
}

func TestSSHVerificationBlocksWhenEffectiveObservationContradicts(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	sshSet := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindSSH,
		Predicates: []models.FrozenPredicate{{
			ID: "ssh:f_root", Family: string(models.CaseKindSSH),
			SSH: &models.SSHPredicateSpec{Directive: "permit_root_login", Expected: "no", ConfigID: "sshd"},
		}},
	}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: ingested,
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "epoch_1",
			SSH:           models.SSHConfig{Present: true, PermitRootLogin: "no"},
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected, CoverageVersion: 1},
			},
		},
	}

	t.Run("durable effective observed cannot upgrade unobserved facts", func(t *testing.T) {
		durableSSH := CollectorObservation{
			Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
			StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
			SSHIncludesReadable: ptrBool(true), SSHEffectiveObserved: true,
		}
		raw, err := json.Marshal(map[string]CollectorObservation{"ssh": durableSSH})
		if err != nil {
			t.Fatalf("marshal durable collectors: %v", err)
		}
		meta := &models.SnapshotEvidenceMeta{
			WorkspaceID: "ws_1", SnapshotID: "snap_1", HostID: "host_1",
			EvidenceEpoch: "epoch_1", CollectorsJSON: string(raw),
			OSVOutcomeRecorded: true, CollectedAtPresent: true,
		}
		obs := ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", meta, true)
		if obs.Collectors["ssh"].SSHEffectiveObserved {
			t.Fatalf("durable merge upgraded SSHEffectiveObserved: %+v", obs.Collectors["ssh"])
		}
		in := newValidInput(sshSet, snap.Facts)
		in.Observation = obs
		got := EvaluateVerification(in)
		if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "collector_not_authoritative" {
			t.Fatalf("contradictory durable ssh outcome = %+v", got)
		}
	})

	t.Run("override effective observed cannot upgrade unobserved facts", func(t *testing.T) {
		overrides := map[string]CollectorObservation{
			"ssh": {
				Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
				StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
				SSHIncludesReadable: ptrBool(true), SSHEffectiveObserved: true,
			},
		}
		obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, overrides, "epoch_1", false, true)
		obs.CollectedAtPresent = true
		if obs.Collectors["ssh"].SSHEffectiveObserved {
			t.Fatalf("override upgraded SSHEffectiveObserved: %+v", obs.Collectors["ssh"])
		}
		in := newValidInput(sshSet, snap.Facts)
		in.Observation = obs
		got := EvaluateVerification(in)
		if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ssh_directive_unobserved" {
			t.Fatalf("override ssh outcome = %+v", got)
		}
	})
}

func TestEvaluateVerificationStrictDeploymentBoundary(t *testing.T) {
	in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
	deployed := time.UnixMilli(*in.Change.DeployedMs).UTC()
	col := in.Observation.Collectors["ports"]
	col.StartedAt = deployed.Add(-time.Second)
	col.CollectedAt = deployed.Add(time.Second)
	in.Observation.Collectors["ports"] = col
	got := EvaluateVerification(in)
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "predeployment_collection" {
		t.Fatalf("one second pre-deployment outcome = %+v, want predeployment_collection", got)
	}
}

func TestTLSVerificationTrustErrorsAndDuplicateCerts(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	certBase := func() models.TLSCertInfo {
		return models.TLSCertInfo{
			Source: "probe", Target: "api.example.com:443",
			TLSVersion: "TLS 1.3", PublicKeyAlgo: "RSA", PublicKeyBits: 2048,
			SignatureAlgo: "SHA256-RSA", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
			NotAfter: now.Add(90 * 24 * time.Hour),
		}
	}
	makeObs := func(certs ...models.TLSCertInfo) FreshEvidenceObservation {
		snap := models.Snapshot{
			ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
			CollectedAt: collected, CreatedAt: ingested,
			Facts: models.SnapshotFacts{
				EvidenceEpoch: "epoch_1",
				TLSCerts:      certs,
				CollectorReports: map[string]models.CollectorReport{
					"tls": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected, CoverageVersion: 1},
				},
			},
		}
		obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "epoch_1", false, true)
		obs.CollectedAtPresent = true
		return obs
	}
	set := tlsSetForRule(t, analyzer.RuleTLSSelfSigned)

	t.Run("trust verified with trust error blocks", func(t *testing.T) {
		cert := certBase()
		cert.TrustVerified = ptrBool(true)
		cert.TrustError = "x509: certificate signed by unknown authority"
		obs := makeObs(cert)
		if obs.Collectors["tls"].TLSTrustValidated["api.example.com:443"] {
			t.Fatalf("trust error must invalidate trust map: %+v", obs.Collectors["tls"].TLSTrustValidated)
		}
		in := newValidInput(set, obs.Facts)
		in.Observation = obs
		if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_trust_unvalidated" {
			t.Fatalf("trust error outcome = %+v, want tls_trust_unvalidated", got)
		}
		direct := newValidInput(set, models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{cert}})
		col := direct.Observation.Collectors["tls"]
		col.TLSTrustValidated = map[string]bool{"api.example.com:443": true}
		direct.Observation.Collectors["tls"] = col
		if got := EvaluateVerification(direct); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_trust_unvalidated" {
			t.Fatalf("direct trust error outcome = %+v, want tls_trust_unvalidated", got)
		}
	})

	t.Run("duplicate certificates with one failing trust block in any order", func(t *testing.T) {
		failing := certBase()
		failing.TrustVerified = ptrBool(false)
		passing := certBase()
		passing.TrustVerified = ptrBool(true)
		for _, certs := range [][]models.TLSCertInfo{{failing, passing}, {passing, failing}} {
			obs := makeObs(certs...)
			if obs.Collectors["tls"].TLSTrustValidated["api.example.com:443"] {
				t.Fatalf("duplicate certificate trust map must stay false: %+v", obs.Collectors["tls"].TLSTrustValidated)
			}
			in := newValidInput(set, obs.Facts)
			in.Observation = obs
			if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_trust_unvalidated" {
				t.Fatalf("duplicate certificate outcome = %+v, want tls_trust_unvalidated", got)
			}
		}
	})
}

func TestPortVerificationDockerAbsentVsIncomplete(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}

	makeIn := func(docker *models.CollectorReport, unsupportedRuntime string) VerificationInput {
		reports := map[string]models.CollectorReport{
			"ports": {
				Status:                models.CollectorStatusComplete,
				Authoritative:         true,
				StartedAt:             started,
				CollectedAt:           collected,
				CoverageVersion:       1,
				PortsCompleteFamilies: ptrBool(true),
			},
		}
		if docker != nil {
			reports["docker"] = *docker
		}
		snap := models.Snapshot{
			ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
			CollectedAt: collected, CreatedAt: ingested,
			Facts: models.SnapshotFacts{
				EvidenceEpoch:    "epoch_1",
				CollectorReports: reports,
				Docker:           models.DockerPosture{UnsupportedRuntime: unsupportedRuntime},
			},
		}
		obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "epoch_1", false, true)
		obs.CollectedAtPresent = true
		if ports := obs.Collectors["ports"]; ports.PortsCompleteFamilies == nil || !*ports.PortsCompleteFamilies {
			t.Fatalf("raw port completion flag not propagated: %+v", ports)
		}
		in := newValidInput(emptyPortSet(), snap.Facts)
		in.Observation = obs
		return in
	}

	if got := EvaluateVerification(makeIn(nil, "")); got.Status != models.VerificationStatusPassed {
		t.Fatalf("shipped agent without docker report outcome = %+v", got)
	}
	absent := &models.CollectorReport{Status: models.CollectorStatusUnsupported, Error: "docker not installed", StartedAt: started, CollectedAt: collected, CoverageVersion: 1}
	if got := EvaluateVerification(makeIn(absent, "")); got.Status != models.VerificationStatusPassed {
		t.Fatalf("docker not installed outcome = %+v", got)
	}
	shipped := &models.CollectorReport{Status: models.CollectorStatusUnsupported, StartedAt: started, CollectedAt: collected, CoverageVersion: 1}
	if got := EvaluateVerification(makeIn(shipped, "")); got.Status != models.VerificationStatusPassed {
		t.Fatalf("shipped-agent docker-free outcome = %+v", got)
	}
	for _, tc := range []struct {
		name       string
		col        *models.CollectorReport
		runtime    string
		reason     string
		statusWant string
	}{
		{"unsupported without docker-not-installed error", &models.CollectorReport{Status: models.CollectorStatusUnsupported, Error: "containerd socket is not supported", StartedAt: started, CollectedAt: collected, CoverageVersion: 1}, "", "collector_error", models.VerificationStatusUnknown},
		{"containerd detected", &models.CollectorReport{Status: models.CollectorStatusUnsupported, StartedAt: started, CollectedAt: collected, CoverageVersion: 1}, "containerd", "collector_not_authoritative", models.VerificationStatusUnknown},
		{"cri-o detected", &models.CollectorReport{Status: models.CollectorStatusUnsupported, StartedAt: started, CollectedAt: collected, CoverageVersion: 1}, "cri-o", "collector_not_authoritative", models.VerificationStatusUnknown},
		{"unavailable", &models.CollectorReport{Status: models.CollectorStatusUnavailable, Error: "docker daemon unreachable", StartedAt: started, CollectedAt: collected, CoverageVersion: 1}, "", "collector_error", models.VerificationStatusUnknown},
		{"partial", &models.CollectorReport{Status: models.CollectorStatusPartial, Error: "docker container list incomplete", StartedAt: started, CollectedAt: collected, CoverageVersion: 1}, "", "collector_error", models.VerificationStatusUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateVerification(makeIn(tc.col, tc.runtime))
			if got.Status != tc.statusWant || got.ReasonCode != tc.reason {
				t.Fatalf("incomplete docker outcome = %+v, want %s/%s", got, tc.statusWant, tc.reason)
			}
		})
	}
}

func TestTLSMixedObservedAndUnobservedDuplicatesBlock(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	tlsSet := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindTLS,
		Predicates: []models.FrozenPredicate{{
			ID: "tls:f_1", Family: string(models.CaseKindTLS),
			TLS: &models.TLSPredicateSpec{Source: "probe", Endpoint: "api.example.com:443", RequireValid: true},
		}},
	}
	trusted := true
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: ingested,
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "epoch_1",
			TLSCerts: []models.TLSCertInfo{
				{
					Source: "probe", Target: "api.example.com:443", Subject: "CN=api.example.com", Issuer: "CN=CA",
					NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(60 * 24 * time.Hour), DaysRemaining: 60,
					TLSVersion: "TLS 1.3", TrustVerified: &trusted,
				},
				{
					Source: "probe", Target: "api.example.com:443", Subject: "CN=api.example.com", Issuer: "CN=Other",
					NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(60 * 24 * time.Hour), DaysRemaining: 60,
					TLSVersion: "TLS 1.3", TrustVerified: nil,
				},
			},
			CollectorReports: map[string]models.CollectorReport{
				"tls": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected, CoverageVersion: 1},
			},
		},
	}
	obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "epoch_1", false, true)
	obs.CollectedAtPresent = true
	in := newValidInput(tlsSet, snap.Facts)
	in.Observation = obs
	got := EvaluateVerification(in)
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "tls_trust_unvalidated" {
		t.Fatalf("mixed observed/unobserved TLS outcome = %+v, want unknown/tls_trust_unvalidated", got)
	}
}

func TestObservationTLSTrustCompleteOverridesFailClosed(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	ingested := now.Add(-10 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
		CollectedAt: collected, CreatedAt: ingested,
		Facts: models.SnapshotFacts{
			EvidenceEpoch: "epoch_1",
			CollectorReports: map[string]models.CollectorReport{
				"tls": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected, CoverageVersion: 1},
			},
		},
	}
	base := CollectorObservation{
		Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
		StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
	}
	observe := func(durable, override *bool) *bool {
		t.Helper()
		durableObs := base
		durableObs.TLSTrustComplete = durable
		raw, err := json.Marshal(map[string]CollectorObservation{"tls": durableObs})
		if err != nil {
			t.Fatalf("marshal durable collectors: %v", err)
		}
		meta := &models.SnapshotEvidenceMeta{
			WorkspaceID: "ws_1", SnapshotID: "snap_1", HostID: "host_1",
			EvidenceEpoch: "epoch_1", CollectorsJSON: string(raw),
			OSVOutcomeRecorded: true, CollectedAtPresent: true,
		}
		overrideObs := base
		overrideObs.TLSTrustComplete = override
		obs := ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, map[string]CollectorObservation{"tls": overrideObs}, "", meta, true)
		return obs.Collectors["tls"].TLSTrustComplete
	}
	for _, tc := range []struct {
		name              string
		durable, override *bool
		want              *bool
	}{
		{"durable false override true stays false", ptrBool(false), ptrBool(true), ptrBool(false)},
		{"durable true override false fails closed", ptrBool(true), ptrBool(false), ptrBool(false)},
		{"durable nil override true", nil, ptrBool(true), ptrBool(true)},
		{"durable nil override false", nil, ptrBool(false), ptrBool(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := observe(tc.durable, tc.override); !boolPtrEqual(got, tc.want) {
				t.Fatalf("TLSTrustComplete = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEvaluateVerificationFreshnessBudgetStricterOnly(t *testing.T) {
	budgetFor := func(minutes int) time.Duration {
		m := minutes
		policy := &models.Policy{PolicyOptions: models.PolicyOptions{VerificationFreshnessMinutes: &m}}
		return notification.EffectiveVerificationFreshness(policy)
	}
	makeInput := func(age time.Duration, budget time.Duration) VerificationInput {
		in := newValidInput(emptyPortSet(), models.SnapshotFacts{})
		in.FreshnessBudget = budget
		started := in.Now.Add(-age - time.Minute)
		collected := in.Now.Add(-age)
		for name, c := range in.Observation.Collectors {
			c.StartedAt = started
			c.CollectedAt = collected
			in.Observation.Collectors[name] = c
		}
		in.Observation.SnapshotCollectedAt = collected
		in.Observation.SnapshotIngestedAt = in.Now.Add(-time.Second)
		return in
	}
	if got := budgetFor(5); got != 5*time.Minute {
		t.Fatalf("budgetFor(5) = %v, want 5m", got)
	}
	if got := budgetFor(30); got != DefaultFreshnessBudget {
		t.Fatalf("budgetFor(30) = %v, want clamped %v", got, DefaultFreshnessBudget)
	}
	if got := EvaluateVerification(makeInput(3*time.Minute, budgetFor(5))); got.Status != models.VerificationStatusPassed {
		t.Fatalf("3 minute snapshot with 5 minute policy = %+v, want passed", got)
	}
	for _, tc := range []struct {
		name   string
		age    time.Duration
		budget time.Duration
	}{
		{"7 minute snapshot with 5 minute policy", 7 * time.Minute, budgetFor(5)},
		{"16 minute snapshot with 30 minute policy clamped", 16 * time.Minute, budgetFor(30)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateVerification(makeInput(tc.age, tc.budget))
			if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "stale_or_skewed_evidence" {
				t.Fatalf("outcome = %+v, want stale_or_skewed_evidence", got)
			}
		})
	}
}

func kernelVerificationFacts(now time.Time, hostKernel, hostBuild string, hostObservedAt time.Time, installedName, installedVersion, pkgArch, ecosystem string) models.SnapshotFacts {
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	observed := hostObservedAt
	return models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
		Host: models.HostMetadata{
			Distro:        "debian",
			Kernel:        hostKernel,
			KernelVersion: hostKernel,
			KernelBuild:   hostBuild,
			Arch:          "amd64",
			KernelObservation: &models.Observation{
				State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &observed,
			},
			KernelLivepatch: &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
		},
		Packages: []models.PackageInfo{{
			Name: installedName, Version: installedVersion, Arch: pkgArch, Ecosystem: ecosystem, Manager: "dpkg",
		}},
		CollectorReports: map[string]models.CollectorReport{
			"host": {
				Status: models.CollectorStatusComplete, StartedAt: started, CollectedAt: collected,
				Authoritative: true, CoverageVersion: models.CurrentCoverageVersion,
			},
			"packages": {
				Status: models.CollectorStatusComplete, StartedAt: started, CollectedAt: collected,
				Authoritative: true, CoverageVersion: models.CurrentCoverageVersion,
			},
		},
	}
}

func TestObservationPropagationAndContradictions(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-20 * time.Minute)
	collected := now.Add(-15 * time.Minute)
	observed := now.Add(-16 * time.Minute)
	host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
	state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
	snap := models.Snapshot{
		ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1", CollectedAt: collected, CreatedAt: now.Add(-10 * time.Minute),
		Facts: models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
			"host": {
				Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: started, CollectedAt: collected,
				CoverageVersion: 1, SchemaVersion: 1,
				Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: 1, ObservedAt: &observed},
			},
		}},
	}
	obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, nil, "epoch_1", false, true)
	col := obs.Collectors["host"]
	if !col.Present || col.ObservationState != models.ObservationStatePresent || col.ObservationReason != "" ||
		col.ObservationObservedAt == nil || !col.ObservationObservedAt.Equal(observed) || col.SchemaVersion != 1 {
		t.Fatalf("raw host observation propagation = %+v", col)
	}

	durableBase := CollectorObservation{
		Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
		StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
		ObservationState: models.ObservationStatePresent, SchemaVersion: 1, ObservationSchemaVersion: 1,
		ObservationObservedAt: &observed,
	}
	makeMeta := func(durable CollectorObservation) *models.SnapshotEvidenceMeta {
		raw, err := json.Marshal(map[string]CollectorObservation{"host": durable})
		if err != nil {
			t.Fatalf("marshal durable: %v", err)
		}
		return &models.SnapshotEvidenceMeta{
			WorkspaceID: "ws_1", SnapshotID: "snap_1", HostID: "host_1", EvidenceEpoch: "epoch_1",
			CollectorsJSON: string(raw), OSVOutcomeRecorded: true, CollectedAtPresent: true,
		}
	}
	mergedObs := ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", makeMeta(durableBase), true)
	if mc := mergedObs.Collectors["host"]; mc.ObservationState != models.ObservationStatePresent || mc.SchemaVersion != 1 ||
		mc.ObservationSchemaVersion != 1 || mc.ObservationObservedAt == nil || !mc.ObservationObservedAt.Equal(observed) || !mc.Authoritative {
		t.Fatalf("consistent durable merge = %+v", mc)
	}

	conflicting := durableBase
	conflicting.ObservationState = models.ObservationStateUnknown
	conflicting.ObservationReason = models.ObservationReasonDenied
	mergedObs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, nil, "", makeMeta(conflicting), true)
	if mc := mergedObs.Collectors["host"]; mc.ObservationState != models.ObservationStateUnknown || mc.Authoritative {
		t.Fatalf("contradictory durable observation must fail closed unknown: %+v", mc)
	}

	override := CollectorObservation{
		Present: true, Status: models.CollectorStatusComplete, Authoritative: true,
		StartedAt: started, CollectedAt: collected, CoverageVersion: 1,
		ObservationState: models.ObservationStatePresent, SchemaVersion: 1, ObservationSchemaVersion: 1,
		ObservationObservedAt: &observed,
	}
	mergedObs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, map[string]CollectorObservation{"host": override}, "", makeMeta(conflicting), true)
	mc := mergedObs.Collectors["host"]
	if mc.ObservationState != models.ObservationStateUnknown || mc.ObservationReason != models.ObservationReasonDenied || mc.Authoritative {
		t.Fatalf("override must not clear unknown observation: %+v", mc)
	}

	meta := makeMeta(durableBase)
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, map[string]CollectorObservation{"host": override}, "", meta, true)
	if mc := obs.Collectors["host"]; !mc.Authoritative {
		t.Fatalf("matching override unnecessarily failed closed: %+v", mc)
	}

	otherObserved := observed.Add(time.Minute)
	overrideConflict := override
	overrideConflict.ObservationObservedAt = &otherObserved
	obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, host, state, snap, map[string]CollectorObservation{"host": overrideConflict}, "", meta, true)
	if obs.Collectors["host"].Authoritative {
		t.Fatalf("conflicting observed_at override must fail closed: %+v", obs.Collectors["host"])
	}
	if !timePtrEqual(CollectorObservation{}.ObservationObservedAt, nil) || timePtrEqual(&observed, nil) || timePtrEqual(&observed, &otherObserved) {
		t.Fatal("timePtrEqual helper misbehaved")
	}
}

func TestCollectorFailureReasonObservationStates(t *testing.T) {
	base := func() VerificationInput {
		return newValidInput(emptyPortSet(), models.SnapshotFacts{})
	}
	cases := []struct {
		name   string
		mutate func(*VerificationInput)
		reason string
	}{
		{"unknown state with reason", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.ObservationState = models.ObservationStateUnknown
			c.ObservationReason = models.ObservationReasonDenied
			in.Observation.Collectors["ports"] = c
		}, "observation_denied"},
		{"unknown state missing reason", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			c.ObservationState = models.ObservationStateUnknown
			in.Observation.Collectors["ports"] = c
		}, "observation_unknown"},
		{"zero observation timestamp", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			zero := time.Time{}
			c.ObservationObservedAt = &zero
			in.Observation.Collectors["ports"] = c
		}, "invalid_collector_timestamps"},
		{"predeployment observation", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			pre := in.Now.Add(-2 * time.Hour)
			c.ObservationObservedAt = &pre
			in.Observation.Collectors["ports"] = c
		}, "predeployment_collection"},
		{"future skewed observation", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			future := in.Observation.SnapshotIngestedAt.Add(10 * time.Minute)
			c.ObservationObservedAt = &future
			in.Observation.Collectors["ports"] = c
		}, "stale_or_skewed_evidence"},
		{"stale observation", func(in *VerificationInput) {
			c := in.Observation.Collectors["ports"]
			stale := in.Observation.SnapshotIngestedAt.Add(-30 * time.Minute)
			c.ObservationObservedAt = &stale
			in.Observation.Collectors["ports"] = c
		}, "stale_or_skewed_evidence"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := base()
			tc.mutate(&in)
			got := EvaluateVerification(in)
			if got.Status != models.VerificationStatusUnknown || got.ReasonCode != tc.reason {
				t.Fatalf("outcome = %+v, want unknown/%s", got, tc.reason)
			}
		})
	}

	valid := base()
	c := valid.Observation.Collectors["ports"]
	observed := valid.Observation.SnapshotIngestedAt.Add(-time.Minute)
	c.ObservationState = models.ObservationStatePresent
	c.ObservationObservedAt = &observed
	c.ObservationSchemaVersion = models.CurrentObservationSchemaVersion
	valid.Observation.Collectors["ports"] = c
	if got := EvaluateVerification(valid); got.Status != models.VerificationStatusPassed {
		t.Fatalf("valid observation timestamp outcome = %+v", got)
	}

	invalidSchema := base()
	c = invalidSchema.Observation.Collectors["ports"]
	c.ObservationState = models.ObservationStatePresent
	c.ObservationSchemaVersion = models.CurrentObservationSchemaVersion + 1
	invalidSchema.Observation.Collectors["ports"] = c
	if got := EvaluateVerification(invalidSchema); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "inconsistent_collector_observation" {
		t.Fatalf("invalid observation schema outcome = %+v", got)
	}
}

func kernelRequirementSet(t *testing.T) models.FrozenPredicateSet {
	t.Helper()
	c := models.Case{
		WorkspaceID: "ws_1", ID: "case_kernel", HostID: "host_1", Kind: models.CaseKindPackage,
		ActiveChangeID: "chg_1",
		Target:         models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "Debian:12", PackageName: "linux-image-6.1.0-27-amd64", Arch: "amd64"},
	}
	f := finding("f_kernel", models.CategoryCVE, analyzer.RuleCVEPackage, models.SeverityHigh, map[string]any{
		"package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1", "ecosystem": "Debian:12",
		"fixed_version": "6.1.120-1", "arch": "amd64", "manager": "dpkg",
	})
	f.CVEIDs = []string{"CVE-2026-1000"}
	set, err := FreezePredicates(c, []models.Finding{f}, nil, map[string][]PackageAdvisoryFix{
		"f_kernel": {{AdvisoryID: "CVE-2026-1000", Ecosystem: "Debian:12", PackageName: "linux-image-6.1.0-27-amd64", Arch: "amd64", RequiredFixedVersion: "6.1.120-1"}},
	})
	if err != nil {
		t.Fatalf("FreezePredicates kernel: %v", err)
	}
	return set
}

func TestEvaluateVerificationKernelPackagePredicates(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	deployed := now.Add(-time.Hour)
	deployedMs := deployed.UnixMilli()
	observed := now.Add(-15 * time.Minute)
	set := kernelRequirementSet(t)
	newInput := func(facts models.SnapshotFacts) VerificationInput {
		in := newValidInput(set, facts)
		in.Case = models.Case{
			WorkspaceID: "ws_1", ID: "case_kernel", HostID: "host_1", Kind: models.CaseKindPackage,
			ActiveChangeID: "chg_1",
			Target:         models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "Debian:12", PackageName: "linux-image-6.1.0-27-amd64", Arch: "amd64"},
		}
		in.Change.DeployedMs = &deployedMs
		return in
	}

	required := requiredCollectorsForCase(newInput(kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.119-1", observed, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")).Case, set, models.Snapshot{Facts: models.SnapshotFacts{}}, FreshEvidenceObservation{})
	hasHost := false
	for _, name := range required {
		if name == "host" {
			hasHost = true
		}
	}
	if !hasHost {
		t.Fatalf("kernel package requirements must require host collector, got %v", required)
	}

	facts := kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.119-1", observed, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")
	got := EvaluateVerification(newInput(facts))
	if got.Status != models.VerificationStatusFailed || got.ReasonCode != "running_kernel_below_fix" {
		t.Fatalf("running kernel below fix outcome = %+v", got)
	}

	facts = kernelVerificationFacts(now, "6.1.0-28-amd64", "6.1.120-1", observed, "linux-image-6.1.0-28-amd64", "6.1.120-1", "amd64", "Debian:12")
	got = EvaluateVerification(newInput(facts))
	if got.Status != models.VerificationStatusPassed || len(got.Predicates) != 1 || len(got.Predicates[0].Result.EvidenceRefs) == 0 {
		t.Fatalf("post-reboot kernel outcome = %+v", got)
	}
	ref := got.Predicates[0].Result.EvidenceRefs[0]
	if ref.Collector != "host" || ref.Kind != "kernel" {
		t.Fatalf("kernel evidence ref = %+v", ref)
	}

	predeployObserved := deployed.Add(-time.Second)
	facts = kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.119-1", predeployObserved, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")
	got = EvaluateVerification(newInput(facts))
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "predeployment_kernel_observation" {
		t.Fatalf("predeployment kernel observation outcome = %+v", got)
	}

	facts = kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.119-1", observed, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")
	facts.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: true, State: models.ObservationStatePresent, Patches: []string{"patch"}}
	got = EvaluateVerification(newInput(facts))
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "kernel_livepatched" {
		t.Fatalf("livepatched kernel outcome = %+v", got)
	}

	facts = kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.119-1", observed, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")
	facts.Host.Arch = "unknown-arch"
	got = EvaluateVerification(newInput(facts))
	if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "running_kernel_ambiguous" {
		t.Fatalf("ambiguous kernel outcome = %+v", got)
	}

	facts = kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.119-1", observed, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")
	facts.Packages = append(facts.Packages, models.PackageInfo{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"})
	got = EvaluateVerification(newInput(facts))
	if got.Status != models.VerificationStatusFailed || got.ReasonCode != "running_kernel_below_fix" {
		t.Fatalf("running kernel with newer package on disk outcome = %+v", got)
	}

	facts = kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.120-1", observed, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")
	got = EvaluateVerification(newInput(facts))
	if got.Status != models.VerificationStatusPassed {
		t.Fatalf("exact matching kernel requirement outcome = %+v", got)
	}
}

func TestEvaluateVerificationKernelPredicateIdentityChecks(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	deployed := now.Add(-time.Hour)
	deployedMs := deployed.UnixMilli()
	observed := now.Add(-15 * time.Minute)
	newSet := func(manager, imageID string) models.FrozenPredicateSet {
		return models.FrozenPredicateSet{
			Version:  1,
			CaseKind: models.CaseKindPackage,
			Predicates: []models.FrozenPredicate{{
				ID:     "package:f_kernel",
				Family: string(models.CaseKindPackage),
				Package: []models.PackageFixRequirement{{
					AdvisoryID:           "CVE-2026-1000",
					Ecosystem:            "Debian:12",
					PackageName:          "linux-image-6.1.0-27-amd64",
					Manager:              manager,
					Arch:                 "amd64",
					ImageID:              imageID,
					RequiredFixedVersion: "6.1.120-1",
				}},
			}},
		}
	}
	newInput := func(set models.FrozenPredicateSet, facts models.SnapshotFacts, targetManager, targetImageID string) VerificationInput {
		in := newValidInput(set, facts)
		in.Case = models.Case{
			WorkspaceID: "ws_1", ID: "case_kernel", HostID: "host_1", Kind: models.CaseKindPackage,
			ActiveChangeID: "chg_1",
			Target: models.CaseTarget{
				Kind: models.CaseKindPackage, Ecosystem: "Debian:12",
				PackageName: "linux-image-6.1.0-27-amd64", Manager: targetManager, ImageID: targetImageID, Arch: "amd64",
			},
		}
		in.Change.DeployedMs = &deployedMs
		return in
	}
	passingFacts := func() models.SnapshotFacts {
		return kernelVerificationFacts(now, "6.1.0-28-amd64", "6.1.120-1", observed, "linux-image-6.1.0-28-amd64", "6.1.120-1", "amd64", "Debian:12")
	}

	baseline := newInput(newSet("dpkg", ""), passingFacts(), "dpkg", "")
	if got := EvaluateVerification(baseline); got.Status != models.VerificationStatusPassed {
		t.Fatalf("baseline kernel predicate outcome = %+v", got)
	}

	tests := []struct {
		name          string
		reqManager    string
		reqImageID    string
		targetManager string
		targetImageID string
		reason        string
	}{
		{name: "request and target manager conflict", reqManager: "rpm", targetManager: "dpkg", reason: "package_manager_mismatch"},
		{name: "running package manager conflicts with request", reqManager: "rpm", reason: "package_manager_mismatch"},
		{name: "running package manager conflicts with target", targetManager: "rpm", reason: "package_manager_mismatch"},
		{name: "request image id on host kernel", reqManager: "dpkg", reqImageID: containerImageID(), targetManager: "dpkg", reason: "container_target_mismatch"},
		{name: "target image id on host kernel", reqManager: "dpkg", targetManager: "dpkg", targetImageID: containerImageID(), reason: "container_target_mismatch"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := newInput(newSet(tc.reqManager, tc.reqImageID), passingFacts(), tc.targetManager, tc.targetImageID)
			got := EvaluateVerification(in)
			if got.Status != models.VerificationStatusUnknown || got.ReasonCode != tc.reason {
				t.Fatalf("kernel predicate outcome = %+v, want unknown/%s", got, tc.reason)
			}
		})
	}

	t.Run("missing running package manager fails closed", func(t *testing.T) {
		facts := passingFacts()
		for i := range facts.Packages {
			facts.Packages[i].Manager = ""
		}
		in := newInput(newSet("dpkg", ""), facts, "dpkg", "")
		got := EvaluateVerification(in)
		if got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_manager_mismatch" {
			t.Fatalf("empty running package manager outcome = %+v, want unknown/package_manager_mismatch", got)
		}
	})
}

func TestPackageVerificationSeparatesReportAndObservationSchemaVersions(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-5 * time.Minute)
	collected := now.Add(-2 * time.Minute)
	observed := now.Add(-90 * time.Second)
	ingested := now.Add(-time.Minute)
	c, findings := packageCaseFixture(t, nil)
	set, err := FreezePredicates(c, findings, nil, map[string][]PackageAdvisoryFix{
		"f_cve": {
			{AdvisoryID: "CVE-2026-0001", Ecosystem: "debian", PackageName: "openssl", Arch: "amd64", RequiredFixedVersion: "3.0.0"},
			{AdvisoryID: "CVE-2026-0002", Ecosystem: "debian", PackageName: "openssl", Arch: "amd64", RequiredFixedVersion: "3.0.0"},
		},
	})
	if err != nil {
		t.Fatalf("FreezePredicates: %v", err)
	}
	makeSnapshot := func(pkgStatus string, pkgAuth bool, pkgObs *models.Observation) FreshEvidenceObservation {
		facts := models.SnapshotFacts{
			CollectionMode:        models.CollectionModeStandard,
			EvidenceEpoch:         "epoch_1",
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1},
			Host: models.HostMetadata{
				Distro: "debian", Kernel: "6.1.0-27-amd64", KernelBuild: "6.1.119-1", Arch: "amd64",
				KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &observed},
				KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
			},
			Packages: []models.PackageInfo{{
				Name: "openssl", Version: "3.0.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {
					Status: models.CollectorStatusComplete, StartedAt: started, CollectedAt: collected,
					Authoritative: pkgAuth, CoverageVersion: models.CurrentCoverageVersion,
					SchemaVersion: models.CurrentEvidenceSchemaVersion,
					Observation:   pkgObs,
				},
				"ssh": {
					Status: models.CollectorStatusPartial, StartedAt: started, CollectedAt: collected,
					Authoritative: false, CoverageVersion: models.CurrentCoverageVersion,
					SchemaVersion: models.CurrentEvidenceSchemaVersion,
					Observation: &models.Observation{
						State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale,
						SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &observed,
					},
				},
				"fim": {
					Status: models.CollectorStatusPartial, StartedAt: started, CollectedAt: collected,
					Authoritative: false, CoverageVersion: models.CurrentCoverageVersion,
					SchemaVersion: models.CurrentEvidenceSchemaVersion,
					Observation: &models.Observation{
						State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale,
						SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &observed,
					},
				},
			},
		}
		host := models.Host{ID: "host_1", WorkspaceID: "ws_1", Revision: 6}
		state := models.HostCaseState{WorkspaceID: "ws_1", HostID: "host_1", LatestSnapshotID: "snap_1", EvidenceEpoch: "epoch_1"}
		snap := models.Snapshot{
			ID: "snap_1", WorkspaceID: "ws_1", HostID: "host_1",
			CollectedAt: collected, CreatedAt: ingested, Facts: facts,
		}
		obs := ObservationFromSnapshot(models.OriginSnapshot, host, state, snap, map[string]CollectorObservation{
			"ssh": {CarriedForward: true},
			"fim": {CarriedForward: true},
		}, "epoch_1", false, true)
		obs.CollectedAtPresent = true
		obs.OSVOutcomeRecorded = true
		return obs
	}
	pkgPresentObs := &models.Observation{
		State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &observed,
	}
	obs := makeSnapshot(models.CollectorStatusComplete, true, pkgPresentObs)
	if col := obs.Collectors["ssh"]; col.SchemaVersion != 2 || col.ObservationSchemaVersion != 1 || !col.CarriedForward {
		t.Fatalf("unrelated collector schema separation = %+v", col)
	}
	if col := obs.Collectors["packages"]; col.SchemaVersion != 2 || col.ObservationSchemaVersion != 1 {
		t.Fatalf("package collector schema separation = %+v", col)
	}
	in := newValidInput(set, obs.Facts)
	in.Case = c
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusPassed {
		t.Fatalf("production-shaped snapshot package verification = %+v", got)
	}

	pkgUnknownObs := &models.Observation{
		State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale,
		SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &observed,
	}
	obs = makeSnapshot(models.CollectorStatusPartial, false, pkgUnknownObs)
	in = newValidInput(set, obs.Facts)
	in.Case = c
	in.Observation = obs
	if got := EvaluateVerification(in); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "observation_stale" {
		t.Fatalf("required collector unknown observation = %+v", got)
	}
}

func TestGroupingPostureRulesRouteToFallback(t *testing.T) {
	rules := []struct {
		ruleID   string
		category models.FindingCategory
	}{
		{"kernel-reboot-required", models.CategoryExposure},
		{"posture-process-masquerade", models.CategoryFIM},
		{"posture-process-fileless", models.CategoryFIM},
		{"container-ld-so-preload-present", models.CategoryDocker},
	}
	for _, tc := range rules {
		f := models.Finding{
			ID: "f_" + tc.ruleID, RuleID: tc.ruleID, Category: tc.category, Severity: models.SeverityHigh,
			Fingerprint: "fp_" + tc.ruleID, Port: 22,
			Evidence: map[string]any{"package": "linux-image-6.1.0-27-amd64", "port": 22, "protocol": "tcp"},
		}
		target := ClassifyFindingTarget(f, nil)
		if target.Kind != models.CaseKindFallback || target.Fingerprint != "fp_"+tc.ruleID {
			t.Fatalf("%s target = %+v, want fallback", tc.ruleID, target)
		}
	}
}
