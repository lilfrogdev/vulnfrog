package cases

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

	required := requiredCollectorsForCase(newInput(kernelVerificationFacts(now, "6.1.0-27-amd64", "6.1.119-1", observed, "linux-image-6.1.0-27-amd64", "6.1.120-1", "amd64", "Debian:12")).Case, set, FreshEvidenceObservation{}, nil)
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

func TestR77ReintroducedKernelAndSemverVerificationFailClosed(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)

	// R77 #2: Single-CVE reintroduced kernel advisory must block scalar fallback so affected 6.1.123-1 cannot pass verification.
	reintroSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "linux-image-6.1.0-27-amd64" && q.Version == "6.1.119-1" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "CVE-2026-7702", "summary": "single-CVE reintroduced kernel bug",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": q.Package.Name, "ecosystem": "Debian:12"},
						"ranges": []map[string]any{{
							"type":   "ECOSYSTEM",
							"events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.121-1"}, {"introduced": "6.1.122-1"}},
						}},
					}},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer reintroSrv.Close()
	kObs := &models.Observation{State: models.ObservationStatePresent, ObservedAt: &now, SchemaVersion: models.CurrentObservationSchemaVersion}
	kernFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host: models.HostMetadata{
			Hostname: "deb12-r77", Distro: "debian", DistroVersion: "12",
			Kernel: "6.1.0-27-amd64", KernelBuild: "6.1.119-1", KernelObservation: kObs,
		},
		Packages: []models.PackageInfo{
			{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
			{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.123-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		},
	}
	kernRes := analyzer.New(analyzer.NewOSVClient(reintroSrv.URL, reintroSrv.Client())).AnalyzeWithOptions(
		context.Background(), "ws_1", models.Host{ID: "host_1", Distro: "debian", DistroVersion: "12"},
		models.Snapshot{ID: "snap_k1", CreatedAt: now, Facts: kernFacts}, nil, models.Policy{EnableOSV: true}, nil,
		analyzer.AnalyzeOptions{ReferenceNow: now},
	)
	var kernFinding *models.Finding
	for i := range kernRes.Findings {
		if kernRes.Findings[i].RuleID == analyzer.RuleCVEPackage && kernRes.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			kernFinding = &kernRes.Findings[i]
			break
		}
	}
	if kernFinding == nil {
		t.Fatalf("expected kernel CVE finding, got %+v", kernRes.Findings)
	}
	kernCase := models.Case{
		WorkspaceID: "ws_1", ID: "case_k_reintro", HostID: "host_1", Kind: models.CaseKindPackage, ActiveChangeID: "chg_1",
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian:12", PackageName: "linux-image-6.1.0-27-amd64", Manager: "dpkg", Arch: "amd64"},
	}
	kernSet, err := FreezePredicates(kernCase, []models.Finding{*kernFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates reintroduced kernel: %v", err)
	}
	if len(kernSet.Predicates) != 1 || kernSet.Predicates[0].UnsupportedReason != "non_monotonic_fix" {
		t.Fatalf("reintroduced kernel predicate = %+v, want UnsupportedReason=non_monotonic_fix", kernSet.Predicates)
	}
	bootedAffectedFacts := kernFacts
	bootedAffectedFacts.Host.Kernel = "6.1.0-28-amd64"
	bootedAffectedFacts.Host.KernelBuild = "6.1.123-1"
	kernIn := newValidInput(kernSet, bootedAffectedFacts)
	kernIn.Case = kernCase
	if got := EvaluateVerification(kernIn); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "non_monotonic_fix" {
		t.Fatalf("reintroduced kernel verification on 6.1.123-1 = %+v, want unknown/non_monotonic_fix", got)
	}

	// R77 #3: SEMVER range on Debian prerelease 1.0.0-alpha.1 must preserve semver comparator through freeze and verification.
	semverSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "CVE-2026-7703", "summary": "semver debian prerelease",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"name": "debsem", "ecosystem": "Debian:12"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}, {"fixed": "1.0.0"}}}},
				}},
			}},
		}}})
	}))
	defer semverSrv.Close()
	semFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "deb12-sem", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{{Name: "debsem", Version: "1.0.0-alpha.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports:      map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now}},
	}
	semRes := analyzer.New(analyzer.NewOSVClient(semverSrv.URL, semverSrv.Client())).AnalyzeWithOptions(
		context.Background(), "ws_1", models.Host{ID: "host_1", Distro: "debian", DistroVersion: "12"},
		models.Snapshot{ID: "snap_s1", CreatedAt: now, Facts: semFacts}, nil, models.Policy{EnableOSV: true}, nil,
		analyzer.AnalyzeOptions{ReferenceNow: now},
	)
	var semFinding *models.Finding
	for i := range semRes.Findings {
		if semRes.Findings[i].RuleID == analyzer.RuleCVEPackage && semRes.Findings[i].Evidence["package"] == "debsem" {
			semFinding = &semRes.Findings[i]
			break
		}
	}
	if semFinding == nil {
		t.Fatalf("expected debsem CVE finding, got %+v", semRes.Findings)
	}
	semCase := models.Case{
		WorkspaceID: "ws_1", ID: "case_sem", HostID: "host_1", Kind: models.CaseKindPackage, ActiveChangeID: "chg_1",
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian:12", PackageName: "debsem", Manager: "dpkg", Arch: "amd64"},
	}
	semSet, err := FreezePredicates(semCase, []models.Finding{*semFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates semver Debian: %v", err)
	}
	if len(semSet.Predicates) != 1 || len(semSet.Predicates[0].Package) != 1 || semSet.Predicates[0].Package[0].Comparator != "semver" {
		t.Fatalf("semver Debian predicate = %+v, want Comparator=semver", semSet.Predicates)
	}
	semInUnchanged := newValidInput(semSet, semFacts)
	semInUnchanged.Case = semCase
	if got := EvaluateVerification(semInUnchanged); got.Status != models.VerificationStatusFailed || got.ReasonCode != "package_version_below_fix" {
		t.Fatalf("unchanged Debian 1.0.0-alpha.1 verification = %+v, want failed/package_version_below_fix", got)
	}
	fixedSemFacts := semFacts
	fixedSemFacts.Packages = []models.PackageInfo{{Name: "debsem", Version: "1.0.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	semInFixed := newValidInput(semSet, fixedSemFacts)
	semInFixed.Case = semCase
	if got := EvaluateVerification(semInFixed); got.Status != models.VerificationStatusPassed {
		t.Fatalf("patched Debian 1.0.0 verification = %+v, want passed", got)
	}

	// R78 #1: Changing fix_comparator, fix_non_monotonic, or requirement Comparator must change memberHashForTarget.
	baseMember := models.Finding{
		ID: "f_m1", Fingerprint: "fp_m1", RuleID: analyzer.RuleCVEPackage, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-7801"},
		Evidence: map[string]any{"package": "debsem", "ecosystem": "debian:12", "fixed_version": "1.0.0"},
	}
	semMember := baseMember
	semMember.Evidence = map[string]any{"package": "debsem", "ecosystem": "debian:12", "fixed_version": "1.0.0", "fix_comparator": "semver"}
	nonMonoMember := baseMember
	nonMonoMember.Evidence = map[string]any{"package": "debsem", "ecosystem": "debian:12", "fixed_version": "1.0.0", "fix_non_monotonic": true}
	hBase := memberHashForTarget([]models.Finding{baseMember}, semCase.Target)
	hSem := memberHashForTarget([]models.Finding{semMember}, semCase.Target)
	hNonMono := memberHashForTarget([]models.Finding{nonMonoMember}, semCase.Target)
	if string(hBase) == string(hSem) {
		t.Fatal("memberHashForTarget must differ when fix_comparator changes from ecosystem to semver")
	}
	if string(hBase) == string(hNonMono) {
		t.Fatal("memberHashForTarget must differ when fix_non_monotonic changes")
	}
	reqEcoMember := baseMember
	reqEcoMember.Evidence = map[string]any{
		"package": "debsem", "ecosystem": "debian:12",
		"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-7801", Ecosystem: "debian:12", PackageName: "debsem", RequiredFixedVersion: "1.0.0"}},
	}
	reqSemMember := baseMember
	reqSemMember.Evidence = map[string]any{
		"package": "debsem", "ecosystem": "debian:12",
		"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-7801", Ecosystem: "debian:12", Comparator: "semver", PackageName: "debsem", RequiredFixedVersion: "1.0.0"}},
	}
	if string(memberHashForTarget([]models.Finding{reqEcoMember}, semCase.Target)) == string(memberHashForTarget([]models.Finding{reqSemMember}, semCase.Target)) {
		t.Fatal("memberHashForTarget must differ when advisory_fixes requirement Comparator changes")
	}

	// R78 #4: Debian SEMVER [0,1.0.0-1) + explicit affected versions:["1.0.0"] must fail closed under SEMVER proof ordering.
	expVerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{
			"vulns": []map[string]any{{
				"id": "CVE-2026-7804", "summary": "semver fix + explicit affected 1.0.0",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{
					{
						"package": map[string]any{"name": "debexp", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}, {"fixed": "1.0.0-1"}}}},
					},
					{
						"package":  map[string]any{"name": "debexp", "ecosystem": "Debian:12"},
						"versions": []string{"1.0.0"},
					},
				},
			}},
		}}})
	}))
	defer expVerSrv.Close()
	expFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "deb12-exp", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{{Name: "debexp", Version: "0.9.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports:      map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now}},
	}
	expRes := analyzer.New(analyzer.NewOSVClient(expVerSrv.URL, expVerSrv.Client())).AnalyzeWithOptions(
		context.Background(), "ws_1", models.Host{ID: "host_1", Distro: "debian", DistroVersion: "12"},
		models.Snapshot{ID: "snap_e1", CreatedAt: now, Facts: expFacts}, nil, models.Policy{EnableOSV: true}, nil,
		analyzer.AnalyzeOptions{ReferenceNow: now},
	)
	var expFinding *models.Finding
	for i := range expRes.Findings {
		if expRes.Findings[i].RuleID == analyzer.RuleCVEPackage && expRes.Findings[i].Evidence["package"] == "debexp" {
			expFinding = &expRes.Findings[i]
			break
		}
	}
	if expFinding == nil {
		t.Fatalf("expected debexp CVE finding, got %+v", expRes.Findings)
	}
	if nonMono, _ := expFinding.Evidence["fix_non_monotonic"].(bool); !nonMono {
		t.Fatalf("SEMVER [0,1.0.0-1) + explicit versions:[1.0.0] missing fix_non_monotonic=true: %+v", expFinding.Evidence)
	}
	expCase := models.Case{
		WorkspaceID: "ws_1", ID: "case_exp", HostID: "host_1", Kind: models.CaseKindPackage, ActiveChangeID: "chg_1",
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian:12", PackageName: "debexp", Manager: "dpkg", Arch: "amd64"},
	}
	expSet, err := FreezePredicates(expCase, []models.Finding{*expFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates explicit version reintro: %v", err)
	}
	if len(expSet.Predicates) != 1 || expSet.Predicates[0].UnsupportedReason != "non_monotonic_fix" {
		t.Fatalf("SEMVER explicit version reintro predicate = %+v, want non_monotonic_fix", expSet.Predicates)
	}
	expAffectedFacts := expFacts
	expAffectedFacts.Packages = []models.PackageInfo{{Name: "debexp", Version: "1.0.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	expIn := newValidInput(expSet, expAffectedFacts)
	expIn.Case = expCase
	if got := EvaluateVerification(expIn); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "non_monotonic_fix" {
		t.Fatalf("verification on explicit affected 1.0.0 = %+v, want unknown/non_monotonic_fix", got)
	}

	// R79 #2: Paginated kernel OSV response returning a single CVE without aliases must set fix_status=unknown so scalar fallback cannot freeze a passing proof.
	pagKernSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "linux-image-6.1.0-27-amd64" && q.Version == "6.1.119-1" {
				results[i] = map[string]any{
					"next_page_token": "page-2",
					"vulns": []map[string]any{{
						"id": "CVE-2026-7902", "summary": "paginated single CVE",
						"database_specific": map[string]any{"severity": "HIGH"},
						"affected": []map[string]any{{
							"package": map[string]any{"name": q.Package.Name, "ecosystem": "Debian:12"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.120-1"}}}},
						}},
					}},
				}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer pagKernSrv.Close()
	pagRes := analyzer.New(analyzer.NewOSVClient(pagKernSrv.URL, pagKernSrv.Client())).AnalyzeWithOptions(
		context.Background(), "ws_1", models.Host{ID: "host_1", Distro: "debian", DistroVersion: "12"},
		models.Snapshot{ID: "snap_pag", CreatedAt: now, Facts: kernFacts}, nil, models.Policy{EnableOSV: true}, nil,
		analyzer.AnalyzeOptions{ReferenceNow: now},
	)
	var pagFinding *models.Finding
	for i := range pagRes.Findings {
		if pagRes.Findings[i].RuleID == analyzer.RuleCVEPackage && pagRes.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			pagFinding = &pagRes.Findings[i]
			break
		}
	}
	if pagFinding == nil {
		t.Fatalf("expected paginated kernel CVE finding, got %+v", pagRes.Findings)
	}
	if pagFinding.Evidence["fix_status"] != "unknown" {
		t.Fatalf("paginated kernel CVE finding fix_status = %v, want unknown", pagFinding.Evidence["fix_status"])
	}
	pagSet, err := FreezePredicates(kernCase, []models.Finding{*pagFinding}, nil, nil)
	if err != nil {
		t.Fatalf("FreezePredicates paginated kernel: %v", err)
	}
	if len(pagSet.Predicates) != 1 || pagSet.Predicates[0].UnsupportedReason != "unresolved_fix" {
		t.Fatalf("paginated kernel predicate = %+v, want unresolved_fix", pagSet.Predicates)
	}
	booted120Facts := kernFacts
	booted120Facts.Host.Kernel = "6.1.0-28-amd64"
	booted120Facts.Host.KernelBuild = "6.1.120-1"
	booted120Facts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	}
	pagIn := newValidInput(pagSet, booted120Facts)
	pagIn.Case = kernCase
	if got := EvaluateVerification(pagIn); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
		t.Fatalf("paginated kernel verification on 6.1.120-1 = %+v, want unknown/unresolved_fix", got)
	}

	// R79 #4: Legacy SSH/port/ECOSYSTEM cases without new fix semantics must preserve exact legacy memberHashForTarget encoding.
	sshFinding := models.Finding{
		ID: "f_ssh_legacy", Fingerprint: "fp_ssh_legacy", RuleID: analyzer.RuleSSHRootLogin,
		Status: models.FindingStatusOpen, Evidence: map[string]any{"directive": "PermitRootLogin"},
	}
	sshTarget := models.CaseTarget{Kind: models.CaseKindSSH}
	legacyBuf := make([]byte, 0, 256)
	legacyBuf = append(legacyBuf, MemberHashDomain...)
	for _, s := range []string{
		sshFinding.ID, sshFinding.Fingerprint, sshFinding.RuleID, string(sshFinding.Status),
		"", "", "", "", "", "", "", "", "", "", "", "", "", "",
	} {
		legacyBuf = appendLenPrefixed(legacyBuf, s)
	}
	legacySum := sha256.Sum256(legacyBuf)
	if got := memberHashForTarget([]models.Finding{sshFinding}, sshTarget); string(got) != string(legacySum[:]) {
		t.Fatalf("legacy SSH memberHashForTarget changed: got %x, want %x", got, legacySum[:])
	}

	// R80 #2: Equivalent RPM versions (0:1.0-1 complete + 1.0-1 empty paginated) must keep fix_status=unknown on cold and cached runs.
	rpmPagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Version string `json:"version"`
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "r80rpm" && q.Version == "0:1.0-1" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "RHSA-R80-EPOCH", "summary": "epoch fix", "aliases": []string{"CVE-2026-8002"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "r80rpm", "ecosystem": "Red Hat:9"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0-1"}}}},
					}},
				}}}
			} else if q.Package.Name == "r80rpm" && q.Version == "1.0-1" {
				results[i] = map[string]any{"vulns": []any{}, "next_page_token": "more-rpm"}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer rpmPagSrv.Close()
	rpmPagClient := analyzer.NewOSVClient(rpmPagSrv.URL, rpmPagSrv.Client())
	rpmHost := models.Host{ID: "host_1", Hostname: "r80-rpm", OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"}
	rpmFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "r80-rpm", OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
		Packages: []models.PackageInfo{
			{Name: "r80rpm", Version: "0:1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "r80rpm", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		},
	}
	rpmCase := models.Case{
		ID: "case_r80_rpm", WorkspaceID: "ws_1", HostID: rpmHost.ID, Kind: models.CaseKindPackage, ActiveChangeID: "chg_1",
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "red hat:9", PackageName: "r80rpm", Manager: "rpm", Arch: "x86_64"},
	}
	rpmUpgraded := rpmFacts
	rpmUpgraded.Packages = []models.PackageInfo{{Name: "r80rpm", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
	for _, run := range []string{"cold", "cached"} {
		res := analyzer.New(rpmPagClient).AnalyzeWithOptions(context.Background(), "ws_1", rpmHost, models.Snapshot{ID: "snap-r80-" + run, HostID: rpmHost.ID, CreatedAt: now, CollectedAt: now, Facts: rpmFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: now})
		var rpmFinding *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == analyzer.RuleCVEPackage && res.Findings[i].Evidence["package"] == "r80rpm" {
				rpmFinding = &res.Findings[i]
				break
			}
		}
		if rpmFinding == nil {
			t.Fatalf("%s: expected r80rpm CVE finding", run)
		}
		if rpmFinding.Evidence["fix_status"] != "unknown" {
			t.Fatalf("%s: r80rpm fix_status = %v, want unknown", run, rpmFinding.Evidence["fix_status"])
		}
		if _, hasFixes := rpmFinding.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("%s: r80rpm emitted advisory_fixes despite paginated equivalent version: %+v", run, rpmFinding.Evidence)
		}
		pset, err := FreezePredicates(rpmCase, []models.Finding{*rpmFinding}, nil, nil)
		if err != nil {
			t.Fatalf("%s: FreezePredicates: %v", run, err)
		}
		if len(pset.Predicates) != 1 || pset.Predicates[0].UnsupportedReason != "unresolved_fix" {
			t.Fatalf("%s: frozen predicate = %+v, want unresolved_fix", run, pset.Predicates)
		}
		vin := newValidInput(pset, rpmUpgraded)
		vin.Case = rpmCase
		if got := EvaluateVerification(vin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
			t.Fatalf("%s: verification on 2.0-1 = %+v, want unknown/unresolved_fix", run, got)
		}
	}

	// R86 #2 & R87 #11: Withdrawing kernel A while raising B's fix from 6.1.120-1 to 6.1.130-1 must update carried advisory_fixes so verification fails at 6.1.120-1 and passes at 6.1.130-1.
	r86Now := time.Date(2026, 2, 1, 11, 40, 0, 0, time.UTC)
	r86After := time.Date(2026, 2, 1, 11, 45, 0, 0, time.UTC)
	r86Host := models.Host{ID: "host_1", Hostname: "r86-kern", OS: "linux", Distro: "debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64", Arch: "amd64"}
	makeR86Facts := func(obsTime time.Time, runningVer string, pkgs []models.PackageInfo) models.SnapshotFacts {
		tCopy := obsTime
		mkRep := func(caps ...string) models.CollectorReport {
			return models.CollectorReport{
				Status:          models.CollectorStatusComplete,
				Authoritative:   true,
				StartedAt:       obsTime,
				CollectedAt:     obsTime,
				CoverageVersion: models.CurrentCoverageVersion,
				SchemaVersion:   models.CurrentObservationSchemaVersion,
				Capabilities:    caps,
				Observation: &models.Observation{
					State:         models.ObservationStatePresent,
					SchemaVersion: models.CurrentObservationSchemaVersion,
					ObservedAt:    &tCopy,
				},
			}
		}
		return models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
			Host: models.HostMetadata{
				Hostname: "r86-kern", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64",
				Kernel: "6.1.0-27-amd64", KernelVersion: "Linux version 6.1.0-27-amd64", KernelBuild: runningVer,
				KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &tCopy},
				KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
			},
			Packages: pkgs,
			CollectorReports: map[string]models.CollectorReport{
				"host":     mkRep(models.CapabilityKernelPosture),
				"packages": mkRep(),
			},
		}
	}
	r86Facts := makeR86Facts(r86Now, "6.1.119-1", []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	})
	r86Bundle1 := &analyzer.OfflineBundle{
		GeneratedAt: r86Now,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R86-KA", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8621"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}}},
			{ID: "DSA-R86-KB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8622"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}}},
		},
	}
	r86Res1 := analyzer.New(r86Bundle1).AnalyzeWithOptions(context.Background(), "ws_1", r86Host, models.Snapshot{ID: "snap-r86-1", HostID: r86Host.ID, CreatedAt: r86Now, CollectedAt: r86Now, Facts: r86Facts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86Now})
	if !r86Res1.KernelQuerySucceeded {
		t.Fatalf("R86 #2 scan1 KernelQuerySucceeded=false, want true")
	}
	r86Prev := make(map[string]models.Finding, 1)
	for _, f := range r86Res1.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r86Prev[f.Fingerprint] = f
		}
	}
	r86Bundle2 := &analyzer.OfflineBundle{
		GeneratedAt: r86After,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R86-KA", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8621"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "6.1.120-1"}}},
			{ID: "DSA-R86-KB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8622"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}}},
		},
	}
	r86Facts2 := makeR86Facts(r86After, "6.1.119-1", r86Facts.Packages)
	r86Res2 := analyzer.New(r86Bundle2).AnalyzeWithOptions(context.Background(), "ws_1", r86Host, models.Snapshot{ID: "snap-r86-2", HostID: r86Host.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: r86Facts2}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
	if !r86Res2.KernelQuerySucceeded {
		t.Fatalf("R86 #2 scan2 KernelQuerySucceeded=false, want true")
	}
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&r86Res2, r86Facts2, r86Prev, analyzer.CarryForwardOptions{
		Host: r86Host, OSVFailed: r86Res2.OSVFailed, OSVEvaluated: r86Res2.OSVEvaluated, OSVUnavailable: r86Res2.OSVUnavailable,
		KernelQuerySucceeded: r86Res2.KernelQuerySucceeded, ReferenceNow: r86After,
	})
	var r86Carried *models.Finding
	for i := range r86Res2.Findings {
		if r86Res2.Findings[i].RuleID == analyzer.RuleCVEPackage {
			r86Carried = &r86Res2.Findings[i]
			break
		}
	}
	if r86Carried == nil {
		t.Fatalf("R86 #2 expected carried kernel CVE finding")
	}
	r86Case := models.Case{
		ID: "case_r86_kern", WorkspaceID: "ws_1", HostID: r86Host.ID, Kind: models.CaseKindPackage, ActiveChangeID: "chg_1",
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian:12", PackageName: "linux-image-6.1.0-27-amd64", Manager: "dpkg", Arch: "amd64"},
	}
	r86PSet, err := FreezePredicates(r86Case, []models.Finding{*r86Carried}, nil, nil)
	if err != nil {
		t.Fatalf("R86 #2 FreezePredicates: %v", err)
	}
	foundRaisedB := false
	for _, req := range r86PSet.Predicates[0].Package {
		if req.AdvisoryID == "DSA-R86-KB" && req.RequiredFixedVersion == "6.1.130-1" {
			foundRaisedB = true
		}
	}
	if !foundRaisedB {
		t.Fatalf("R86 #2 frozen predicate missing DSA-R86-KB@6.1.130-1: %+v", r86PSet.Predicates)
	}
	r86At120 := makeR86Facts(r86After, "6.1.120-1", []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	})
	r86Vin120 := newValidInput(r86PSet, r86At120)
	r86Vin120.Case = r86Case
	if got := EvaluateVerification(r86Vin120); got.Status != models.VerificationStatusFailed || got.ReasonCode != "running_kernel_below_fix" {
		t.Fatalf("R86 #2 verification at 6.1.120-1 = %+v, want failed/running_kernel_below_fix", got)
	}
	r86At130 := makeR86Facts(r86After, "6.1.130-1", []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.130-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	})
	r86Vin130 := newValidInput(r86PSet, r86At130)
	r86Vin130.Case = r86Case
	if got := EvaluateVerification(r86Vin130); got.Status != models.VerificationStatusPassed {
		t.Fatalf("R86 #2 passing control at 6.1.130-1 = %+v, want passed", got)
	}

	// R87 #1: Merging retained Debian fix 6.1.130-1+deb12u1 with fresh SEMVER fix 6.1.120-1 must mark fix_comparator=mixed, preserve per-advisory comparators, fail at 6.1.130-1, and pass at 6.1.130-1+deb12u1.
	r87Bundle1 := &analyzer.OfflineBundle{
		GeneratedAt: r86Now,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R87-DEB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8701"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1+deb12u1"}}},
		},
	}
	r87Res1 := analyzer.New(r87Bundle1).AnalyzeWithOptions(context.Background(), "ws_1", r86Host, models.Snapshot{ID: "snap-r87-1", HostID: r86Host.ID, CreatedAt: r86Now, CollectedAt: r86Now, Facts: r86Facts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86Now})
	r87Prev := make(map[string]models.Finding, 1)
	for _, f := range r87Res1.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r87Prev[f.Fingerprint] = f
		}
	}
	r87Bundle2 := &analyzer.OfflineBundle{
		GeneratedAt: r86After,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R87-DEB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8701"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "6.1.130-1+deb12u1"}}},
			{ID: "DSA-R87-SEM", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8702"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "6.1.120-1"}}},
		},
	}
	r87Res2 := analyzer.New(r87Bundle2).AnalyzeWithOptions(context.Background(), "ws_1", r86Host, models.Snapshot{ID: "snap-r87-2", HostID: r86Host.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: r86Facts2}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&r87Res2, r86Facts2, r87Prev, analyzer.CarryForwardOptions{
		Host: r86Host, OSVFailed: r87Res2.OSVFailed, OSVEvaluated: r87Res2.OSVEvaluated, OSVUnavailable: r87Res2.OSVUnavailable,
		KernelQuerySucceeded: r87Res2.KernelQuerySucceeded, ReferenceNow: r86After,
	})
	var r87Carried *models.Finding
	for i := range r87Res2.Findings {
		if r87Res2.Findings[i].RuleID == analyzer.RuleCVEPackage {
			r87Carried = &r87Res2.Findings[i]
			break
		}
	}
	if r87Carried == nil || r87Carried.Evidence["fix_comparator"] != "mixed" {
		t.Fatalf("R87 #1 merged finding = %+v, want fix_comparator=mixed", r87Carried)
	}
	r87PSet, err := FreezePredicates(r86Case, []models.Finding{*r87Carried}, nil, nil)
	if err != nil {
		t.Fatalf("R87 #1 FreezePredicates: %v", err)
	}
	r87Vin130 := newValidInput(r87PSet, r86At130)
	r87Vin130.Case = r86Case
	if got := EvaluateVerification(r87Vin130); got.Status != models.VerificationStatusFailed || got.ReasonCode != "running_kernel_below_fix" {
		t.Fatalf("R87 #1 verification at 6.1.130-1 = %+v, want failed/running_kernel_below_fix (pred=%+v)", got, r87PSet.Predicates)
	}
	r87AtDeb12u1 := makeR86Facts(r86After, "6.1.130-1+deb12u1", []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.130-1+deb12u1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	})
	r87VinPass := newValidInput(r87PSet, r87AtDeb12u1)
	r87VinPass.Case = r86Case
	if got := EvaluateVerification(r87VinPass); got.Status != models.VerificationStatusPassed {
		t.Fatalf("R87 #1 passing control at 6.1.130-1+deb12u1 = %+v, want passed", got)
	}

	// R90 #1: Reconciled incomplete finding with fix_status=unknown must not freeze a passing verification predicate at stale 2:1.0.0-1.
	r90DebHost := models.Host{ID: "host_1", Hostname: "host-r90", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}
	r90F1 := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r86Now, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r90B1A := &analyzer.OfflineBundle{GeneratedAt: r86Now, Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9100", Severity: models.SeverityLow,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"}},
	}}}
	r90B1B := &analyzer.OfflineBundle{GeneratedAt: r86After, Advisories: []models.TriageAdvisory{
		{ID: "CVE-2026-9100", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"}}},
		{ID: "CVE-2026-9101", Severity: models.SeverityCritical, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3:1.0.0-1"}}},
		{ID: "CVE-2026-9102", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0"}}},
	}}
	r90Res1A := analyzer.New(r90B1A).AnalyzeWithOptions(context.Background(), "ws_1", r90DebHost, models.Snapshot{ID: "s-r90-c1a", HostID: r90DebHost.ID, CreatedAt: r86Now, CollectedAt: r86Now, Facts: r90F1}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86Now})
	r90Prev1 := map[string]models.Finding{}
	for _, f := range r90Res1A.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r90Prev1[f.Fingerprint] = f
		}
	}
	r90Res1B := analyzer.New(r90B1B).AnalyzeWithOptions(context.Background(), "ws_1", r90DebHost, models.Snapshot{ID: "s-r90-c1b", HostID: r90DebHost.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: r90F1}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&r90Res1B, r90F1, r90Prev1, analyzer.CarryForwardOptions{
		Host: r90DebHost, OSVFailed: r90Res1B.OSVFailed, OSVEvaluated: r90Res1B.OSVEvaluated, OSVUnavailable: r90Res1B.OSVUnavailable, ReferenceNow: r86After,
	})
	var r90Rec1 models.Finding
	for _, f := range r90Res1B.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r90Rec1 = f
		}
	}
	r90Case1 := models.Case{ID: "case-r90-1", WorkspaceID: "ws_1", HostID: r90DebHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(r90Rec1, &models.Snapshot{Facts: r90F1})}
	r90PSet1, err := FreezePredicates(r90Case1, []models.Finding{r90Rec1}, &models.Snapshot{Facts: r90F1}, nil)
	if err != nil {
		t.Fatalf("R90 #1 FreezePredicates: %v", err)
	}
	r90At2 := r90F1
	r90At2.Packages = []models.PackageInfo{{Name: "widget", Version: "2:1.0.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	r90Vin1 := newValidInput(r90PSet1, r90At2)
	r90Vin1.Case = r90Case1
	if got := EvaluateVerification(r90Vin1); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
		t.Fatalf("R90 #1 incomplete finding verification at stale 2:1.0.0-1 = %+v, want unknown/unresolved_fix", got)
	}

	// R90 #7: Bare Debian finding on Debian 12 freezes release-qualified Debian:12 and rejects Debian:11, bare Debian on host release 11, and third-party PPA origin.
	r90BareFacts := r90F1
	r90BareFacts.Packages = []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"}}
	r90BareRes := analyzer.New(r90B1A).AnalyzeWithOptions(context.Background(), "ws_1", r90DebHost, models.Snapshot{ID: "s-r90-7", HostID: r90DebHost.ID, CreatedAt: r86Now, CollectedAt: r86Now, Facts: r90BareFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86Now})
	var r90BareFinding models.Finding
	for _, f := range r90BareRes.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r90BareFinding = f
		}
	}
	r90BareSnap := &models.Snapshot{Facts: r90BareFacts}
	r90BareCase := models.Case{ID: "case-r90-7", WorkspaceID: "ws_1", HostID: r90DebHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(r90BareFinding, r90BareSnap)}
	r90PSet7, err := FreezePredicates(r90BareCase, []models.Finding{r90BareFinding}, r90BareSnap, nil)
	if err != nil || len(r90PSet7.Predicates) != 1 || len(r90PSet7.Predicates[0].Package) != 1 || r90PSet7.Predicates[0].Package[0].Ecosystem != "debian:12" {
		t.Fatalf("R90 #7 frozen predicate did not freeze debian:12: set=%+v err=%v", r90PSet7, err)
	}
	for _, tc := range []struct {
		name       string
		host       models.HostMetadata
		pkg        models.PackageInfo
		wantStatus string
		wantReason string
	}{
		{"debian11_explicit", models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "11", Arch: "amd64"}, models.PackageInfo{Name: "widget", Version: "2:1.0.0-1", Arch: "amd64", Ecosystem: "Debian:11", Manager: "dpkg"}, models.VerificationStatusUnknown, "package_absent_not_proven"},
		{"debian11_bare", models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "11", Arch: "amd64"}, models.PackageInfo{Name: "widget", Version: "2:1.0.0-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"}, models.VerificationStatusUnknown, "package_absent_not_proven"},
		{"ppa_origin", models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}, models.PackageInfo{Name: "widget", Version: "2:1.0.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "LP-PPA-acme"}, models.VerificationStatusUnknown, "package_absent_not_proven"},
		{"debian12_official", models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}, models.PackageInfo{Name: "widget", Version: "2:1.0.0-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"}, models.VerificationStatusPassed, ""},
	} {
		fCheck := r90BareFacts
		fCheck.Host = tc.host
		fCheck.Packages = []models.PackageInfo{tc.pkg}
		vin := newValidInput(r90PSet7, fCheck)
		vin.Case = r90BareCase
		if got := EvaluateVerification(vin); got.Status != tc.wantStatus || (tc.wantReason != "" && got.ReasonCode != tc.wantReason) {
			t.Fatalf("R90 #7 %s verification = %+v, want %s/%s", tc.name, got, tc.wantStatus, tc.wantReason)
		}
	}

	// R90 #8: Case-disambiguated Widget@1.0-1 must not pass when only lowercase widget@2.0-1 remains.
	r90RpmHost := models.Host{ID: "host_1", Hostname: "host-r90-rpm", OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"}
	r90CaseFacts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
		Packages: []models.PackageInfo{
			{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r86Now, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r90CaseBundle := &analyzer.OfflineBundle{GeneratedAt: r86Now, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R90-8", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r90CaseRes := analyzer.New(r90CaseBundle).AnalyzeWithOptions(context.Background(), "ws_1", r90RpmHost, models.Snapshot{ID: "s-r90-8", HostID: r90RpmHost.ID, CreatedAt: r86Now, CollectedAt: r86Now, Facts: r90CaseFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86Now})
	var r90UpperFinding models.Finding
	for _, f := range r90CaseRes.Findings {
		if f.RuleID == analyzer.RuleCVEPackage && f.Evidence["package"] == "Widget" {
			r90UpperFinding = f
		}
	}
	r90CaseSnap := &models.Snapshot{Facts: r90CaseFacts}
	r90Case8 := models.Case{ID: "case-r90-8", WorkspaceID: "ws_1", HostID: r90RpmHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(r90UpperFinding, r90CaseSnap)}
	r90PSet8, err := FreezePredicates(r90Case8, []models.Finding{r90UpperFinding}, r90CaseSnap, nil)
	if err != nil || len(r90PSet8.Predicates) != 1 || len(r90PSet8.Predicates[0].Package) != 1 || r90PSet8.Predicates[0].Package[0].PackageName != "Widget" || !r90PSet8.Predicates[0].Package[0].CaseSensitive {
		t.Fatalf("R90 #8 frozen requirement lost Widget case sensitivity: set=%+v err=%v", r90PSet8, err)
	}
	r90LowerOnly := r90CaseFacts
	r90LowerOnly.Packages = []models.PackageInfo{{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
	r90Vin8Lower := newValidInput(r90PSet8, r90LowerOnly)
	r90Vin8Lower.Case = r90Case8
	if got := EvaluateVerification(r90Vin8Lower); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_absent_not_proven" {
		t.Fatalf("R90 #8 lowercase widget@2.0-1 satisfied Widget case: %+v, want unknown/package_absent_not_proven", got)
	}
	r90UpperPatched := r90CaseFacts
	r90UpperPatched.Packages = []models.PackageInfo{{Name: "Widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
	r90Vin8Upper := newValidInput(r90PSet8, r90UpperPatched)
	r90Vin8Upper.Case = r90Case8
	if got := EvaluateVerification(r90Vin8Upper); got.Status != models.VerificationStatusPassed {
		t.Fatalf("R90 #8 patched Widget@2.0-1 = %+v, want passed", got)
	}

	// R90 #10: Empty or malformed advisory_fixes must reject scalar fixed_version fallback during predicate freezing.
	for _, bad := range []any{[]any{}, []any{"corrupt"}, "bad", nil, []any{nil, map[string]any{"advisory_id": "CVE-2026-9010", "ecosystem": "Debian:12", "package_name": "widget", "required_fixed_version": "3.0.0"}}} {
		fBad := models.Finding{
			ID: "f-r90-10", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9010"},
			Evidence: map[string]any{
				"package": "widget", "ecosystem": "Debian:12", "manager": "dpkg", "arch": "amd64",
				"fixed_version": "3.0.0", "advisory_fixes": bad,
			},
		}
		cBad := models.Case{ID: "case-r90-10", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(fBad, nil)}
		psBad, err := FreezePredicates(cBad, []models.Finding{fBad}, nil, nil)
		if err != nil || len(psBad.Predicates) != 1 || psBad.Predicates[0].UnsupportedReason != "unresolved_fix" {
			t.Fatalf("R90 #10 / R91 #14 malformed advisory_fixes=%#v froze as %+v (err=%v), want unsupported/unresolved_fix", bad, psBad, err)
		}
	}

	// R91 #1: Carried kernel finding after revised bundle fix (6.1.120-1 -> 6.1.130-1) must not freeze passing verification at 6.1.121-1.
	r91K27 := models.PackageInfo{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
	r91K28 := models.PackageInfo{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
	r91K29 := models.PackageInfo{Name: "linux-image-6.1.0-29-amd64", Version: "6.1.121-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
	r91KF1 := makeR86Facts(r86Now, "6.1.119-1", []models.PackageInfo{r91K27, r91K28})
	r91KF1.Host.Kernel = "6.1.0-27-amd64"
	r91KF1.Host.KernelVersion = "6.1.0-27-amd64"
	r91KF2 := makeR86Facts(r86After, "6.1.120-1", []models.PackageInfo{r91K27, r91K28, r91K29})
	r91KF2.Host.Kernel = "6.1.0-28-amd64"
	r91KF2.Host.KernelVersion = "6.1.0-28-amd64"
	r91KF3 := makeR86Facts(r86After, "6.1.121-1", []models.PackageInfo{r91K29})
	r91KF3.Host.Kernel = "6.1.0-29-amd64"
	r91KF3.Host.KernelVersion = "6.1.0-29-amd64"
	r91KB1 := &analyzer.OfflineBundle{GeneratedAt: r86Now, Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9100", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}},
	}}}
	r91KB2 := &analyzer.OfflineBundle{GeneratedAt: r86After, Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9100", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}},
	}}}
	r91KRes1 := analyzer.New(r91KB1).AnalyzeWithOptions(context.Background(), "ws_1", r90DebHost, models.Snapshot{ID: "s-r91-k1", HostID: r90DebHost.ID, CreatedAt: r86Now, CollectedAt: r86Now, Facts: r91KF1}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86Now})
	r91KPrev := map[string]models.Finding{}
	for _, f := range r91KRes1.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r91KPrev[f.Fingerprint] = f
		}
	}
	r91KRes2 := analyzer.New(r91KB2).AnalyzeWithOptions(context.Background(), "ws_1", r90DebHost, models.Snapshot{ID: "s-r91-k2", HostID: r90DebHost.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: r91KF2}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&r91KRes2, r91KF2, r91KPrev, analyzer.CarryForwardOptions{
		Host: r90DebHost, OSVFailed: r91KRes2.OSVFailed, OSVEvaluated: r91KRes2.OSVEvaluated, OSVUnavailable: r91KRes2.OSVUnavailable,
		KernelQuerySucceeded: r91KRes2.KernelQuerySucceeded, ReferenceNow: r86After,
	})
	var r91KCarried models.Finding
	for _, f := range r91KRes2.Findings {
		if f.RuleID == analyzer.RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			r91KCarried = f
		}
	}
	r91KCase := models.Case{ID: "case-r91-1", WorkspaceID: "ws_1", HostID: r90DebHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(r91KCarried, &models.Snapshot{Facts: r91KF2})}
	r91KPSet, err := FreezePredicates(r91KCase, []models.Finding{r91KCarried}, &models.Snapshot{Facts: r91KF2}, nil)
	if err != nil {
		t.Fatalf("R91 #1 FreezePredicates: %v", err)
	}
	r91KVin := newValidInput(r91KPSet, r91KF3)
	r91KVin.Case = r91KCase
	if got := EvaluateVerification(r91KVin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
		t.Fatalf("R91 #1 revised kernel carry verification at 6.1.121-1 = %+v, want unknown/unresolved_fix", got)
	}

	// R91 #3: Comparator-incomplete unmatched carry must not freeze passing verification at stale 2.0-1.
	r91CompFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
		Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r86Now, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r91CompB1 := &analyzer.OfflineBundle{GeneratedAt: r86Now, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R91-3C", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r91CompB2 := &analyzer.OfflineBundle{GeneratedAt: r86After, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R91-3C", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"}},
	}}}
	r91CompR1 := analyzer.New(r91CompB1).AnalyzeWithOptions(context.Background(), "ws_1", r90RpmHost, models.Snapshot{ID: "s-r91-3c1", HostID: r90RpmHost.ID, CreatedAt: r86Now, CollectedAt: r86Now, Facts: r91CompFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86Now})
	r91CompPrev := map[string]models.Finding{}
	for _, f := range r91CompR1.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r91CompPrev[f.Fingerprint] = f
		}
	}
	r91CompR2 := analyzer.New(r91CompB2).AnalyzeWithOptions(context.Background(), "ws_1", r90RpmHost, models.Snapshot{ID: "s-r91-3c2", HostID: r90RpmHost.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: r91CompFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&r91CompR2, r91CompFacts, r91CompPrev, analyzer.CarryForwardOptions{
		Host: r90RpmHost, OSVFailed: r91CompR2.OSVFailed, OSVEvaluated: r91CompR2.OSVEvaluated, OSVUnavailable: r91CompR2.OSVUnavailable, ReferenceNow: r86After,
	})
	var r91CompCarried models.Finding
	for _, f := range r91CompR2.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r91CompCarried = f
		}
	}
	r91CompCase := models.Case{ID: "case-r91-3", WorkspaceID: "ws_1", HostID: r90RpmHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(r91CompCarried, &models.Snapshot{Facts: r91CompFacts})}
	r91CompPSet, err := FreezePredicates(r91CompCase, []models.Finding{r91CompCarried}, &models.Snapshot{Facts: r91CompFacts}, nil)
	if err != nil {
		t.Fatalf("R91 #3 FreezePredicates: %v", err)
	}
	r91CompPatched := r91CompFacts
	r91CompPatched.Packages = []models.PackageInfo{{Name: "Widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
	r91CompVin := newValidInput(r91CompPSet, r91CompPatched)
	r91CompVin.Case = r91CompCase
	if got := EvaluateVerification(r91CompVin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
		t.Fatalf("R91 #3 comparator-incomplete carry verification at 2.0-1 = %+v, want unknown/unresolved_fix", got)
	}

	// R91 #7: Reconciled Widget@1.0-1 after adding widget@2.0-1 keeps case sensitivity and rejects lowercase-only inventory.
	r91CaseBoth := r91CompFacts
	r91CaseBoth.Packages = []models.PackageInfo{
		{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
	}
	r91CaseR2 := analyzer.New(r91CompB1).AnalyzeWithOptions(context.Background(), "ws_1", r90RpmHost, models.Snapshot{ID: "s-r91-7c", HostID: r90RpmHost.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: r91CaseBoth}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&r91CaseR2, r91CaseBoth, r91CompPrev, analyzer.CarryForwardOptions{
		Host: r90RpmHost, OSVFailed: r91CaseR2.OSVFailed, OSVEvaluated: r91CaseR2.OSVEvaluated, OSVUnavailable: r91CaseR2.OSVUnavailable, ReferenceNow: r86After,
	})
	var r91CaseF models.Finding
	for _, f := range r91CaseR2.Findings {
		if f.RuleID == analyzer.RuleCVEPackage && f.Evidence["package"] == "Widget" {
			r91CaseF = f
		}
	}
	r91Case7 := models.Case{ID: "case-r91-7", WorkspaceID: "ws_1", HostID: r90RpmHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(r91CaseF, &models.Snapshot{Facts: r91CaseBoth})}
	r91PSet7, err := FreezePredicates(r91Case7, []models.Finding{r91CaseF}, &models.Snapshot{Facts: r91CaseBoth}, nil)
	if err != nil {
		t.Fatalf("R91 #7 FreezePredicates: %v", err)
	}
	r91Vin7 := newValidInput(r91PSet7, r90LowerOnly)
	r91Vin7.Case = r91Case7
	if got := EvaluateVerification(r91Vin7); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_absent_not_proven" {
		t.Fatalf("R91 #7 reconciled Widget accepted lowercase-only widget@2.0-1: %+v", got)
	}

	// R91 #8: Release-qualified Red Hat:9 predicate rejects bare Red Hat on RHEL 8 and unresolved host release, while passing RHEL 9.
	r91RhelSet := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "package:f-r91-8", Family: string(models.CaseKindPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "RHSA-R91-8", Ecosystem: "red hat:9", PackageName: "widget", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1",
			}},
		}},
	}
	r91RhelCase := models.Case{
		ID: "case-r91-8", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage,
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "red hat:9", PackageName: "widget", Manager: "rpm", Arch: "x86_64"},
	}
	for _, tc := range []struct {
		name       string
		host       models.HostMetadata
		wantStatus string
		wantReason string
	}{
		{"rhel8_bare", models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "8.10", Arch: "x86_64"}, models.VerificationStatusUnknown, "package_absent_not_proven"},
		{"unknown_release_bare", models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "", Arch: "x86_64"}, models.VerificationStatusUnknown, "ambiguous_package_identity"},
		{"rhel9_bare", models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"}, models.VerificationStatusPassed, ""},
	} {
		fRhel := models.SnapshotFacts{
			Host:     tc.host,
			Packages: []models.PackageInfo{{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"}},
		}
		vin := newValidInput(r91RhelSet, fRhel)
		vin.Case = r91RhelCase
		if got := EvaluateVerification(vin); got.Status != tc.wantStatus || (tc.wantReason != "" && got.ReasonCode != tc.wantReason) {
			t.Fatalf("R91 #8 %s verification = %+v, want %s/%s", tc.name, got, tc.wantStatus, tc.wantReason)
		}
	}

	// R91 #16: Toggling advisory_fixes[0].CaseSensitive on a non-RPM requirement must change memberHashForTarget.
	makeR91HashFinding := func(caseSensitive bool) models.Finding {
		return models.Finding{
			ID: "f-r91-16", Fingerprint: "fp-r91-16", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9116"},
			Evidence: map[string]any{
				"package": "widget", "ecosystem": "go", "manager": "gomod", "arch": "x86_64", "fixed_version": "2.0.0",
				"advisory_fixes": []models.PackageFixRequirement{{
					AdvisoryID: "CVE-2026-9116", Ecosystem: "go", PackageName: "widget", Manager: "gomod", Arch: "x86_64",
					RequiredFixedVersion: "2.0.0", CaseSensitive: caseSensitive,
				}},
			},
		}
	}
	r91HFalse := memberHashForTarget([]models.Finding{makeR91HashFinding(false)}, models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "go", PackageName: "widget", Manager: "gomod", Arch: "x86_64"})
	r91HTrue := memberHashForTarget([]models.Finding{makeR91HashFinding(true)}, models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "go", PackageName: "widget", Manager: "gomod", Arch: "x86_64"})
	if string(r91HFalse) == string(r91HTrue) {
		t.Fatalf("R91 #16 toggling advisory_fixes[0].CaseSensitive produced identical memberHash %x", r91HFalse)
	}

	// R92 #2: Revised kernel advisory targeting replacement ABI -29 must invalidate carried -27 proof and reject -29@6.1.121-1 verification.
	r92KB2 := &analyzer.OfflineBundle{GeneratedAt: r86After, Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9100", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-29-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}},
	}}}
	r92KRes2 := analyzer.New(r92KB2).AnalyzeWithOptions(context.Background(), "ws_1", r90DebHost, models.Snapshot{ID: "s-r92-k2", HostID: r90DebHost.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: r91KF2}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
	analyzer.CarryForwardUnverifiedFindingsWithOptions(&r92KRes2, r91KF2, r91KPrev, analyzer.CarryForwardOptions{
		Host: r90DebHost, OSVFailed: r92KRes2.OSVFailed, OSVEvaluated: r92KRes2.OSVEvaluated, OSVUnavailable: r92KRes2.OSVUnavailable,
		KernelQuerySucceeded: r92KRes2.KernelQuerySucceeded, ReferenceNow: r86After,
	})
	var r92KCarried models.Finding
	for _, f := range r92KRes2.Findings {
		if f.RuleID == analyzer.RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			r92KCarried = f
		}
	}
	r92KCase := models.Case{ID: "case-r92-2", WorkspaceID: "ws_1", HostID: r90DebHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(r92KCarried, &models.Snapshot{Facts: r91KF2})}
	r92KPSet, err := FreezePredicates(r92KCase, []models.Finding{r92KCarried}, &models.Snapshot{Facts: r91KF2}, nil)
	if err != nil {
		t.Fatalf("R92 #2 FreezePredicates: %v", err)
	}
	r92KVin := newValidInput(r92KPSet, r91KF3)
	r92KVin.Case = r92KCase
	if got := EvaluateVerification(r92KVin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
		t.Fatalf("R92 #2 replacement-ABI revision verification at -29@6.1.121-1 = %+v, want unknown/unresolved_fix", got)
	}

	// R92 #6: Comparator failure after version change (1.1-1, 2.0-1, or empty version) must invalidate stale passing 2.0-1 proof.
	r92CompSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "RHSA-R91-3C", "summary": "bad semver",
					"affected": []map[string]any{{
						"package": map[string]any{"name": "Widget", "ecosystem": "Red Hat:9"},
						"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}, {"fixed": "3.0.0~rc1"}}}},
					}},
				}},
			}},
		})
	}))
	defer r92CompSrv.Close()
	r92CompClient := analyzer.NewOSVClient(r92CompSrv.URL, r92CompSrv.Client())
	for _, nextVer := range []string{"1.1-1", "2.0-1", ""} {
		fNext := r91CompFacts
		fNext.Packages = []models.PackageInfo{{Name: "Widget", Version: nextVer, Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
		resNext := analyzer.New(r92CompClient).AnalyzeWithOptions(context.Background(), "ws_1", r90RpmHost, models.Snapshot{ID: "s-r92-6-" + nextVer, HostID: r90RpmHost.ID, CreatedAt: r86After, CollectedAt: r86After, Facts: fNext}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r86After})
		analyzer.CarryForwardUnverifiedFindingsWithOptions(&resNext, fNext, r91CompPrev, analyzer.CarryForwardOptions{
			Host: r90RpmHost, OSVFailed: resNext.OSVFailed, OSVEvaluated: resNext.OSVEvaluated, OSVUnavailable: resNext.OSVUnavailable, ReferenceNow: r86After,
		})
		var carriedNext models.Finding
		for _, f := range resNext.Findings {
			if f.RuleID == analyzer.RuleCVEPackage {
				carriedNext = f
			}
		}
		cNext := models.Case{ID: "case-r92-6", WorkspaceID: "ws_1", HostID: r90RpmHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(carriedNext, &models.Snapshot{Facts: fNext})}
		psNext, err := FreezePredicates(cNext, []models.Finding{carriedNext}, &models.Snapshot{Facts: fNext}, nil)
		if err != nil {
			t.Fatalf("R92 #6 nextVer=%q FreezePredicates: %v", nextVer, err)
		}
		vinNext := newValidInput(psNext, r91CompPatched)
		vinNext.Case = cNext
		if got := EvaluateVerification(vinNext); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
			t.Fatalf("R92 #6 nextVer=%q verification at 2.0-1 = %+v, want unknown/unresolved_fix", nextVer, got)
		}
	}

	// R92 #10: Sole mixed-case RPM Widget must freeze as case-sensitive and reject lowercase-only widget@2.0-1.
	var r92SoleWidget models.Finding
	for _, f := range r91CompPrev {
		r92SoleWidget = f
	}
	r92SoleTarget := ClassifyFindingTarget(r92SoleWidget, &models.Snapshot{Facts: r91CompFacts})
	if r92SoleTarget.PackageName != "Widget" || !r92SoleTarget.CaseSensitive {
		t.Fatalf("R92 #10 sole RPM Widget target = %+v, want exact Widget + CaseSensitive=true", r92SoleTarget)
	}
	r92SoleCase := models.Case{ID: "case-r92-10", WorkspaceID: "ws_1", HostID: r90RpmHost.ID, ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r92SoleTarget}
	r92SolePSet, err := FreezePredicates(r92SoleCase, []models.Finding{r92SoleWidget}, &models.Snapshot{Facts: r91CompFacts}, nil)
	if err != nil {
		t.Fatalf("R92 #10 FreezePredicates: %v", err)
	}
	r92SoleVin := newValidInput(r92SolePSet, r90LowerOnly)
	r92SoleVin.Case = r92SoleCase
	if got := EvaluateVerification(r92SoleVin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "package_absent_not_proven" {
		t.Fatalf("R92 #10 sole RPM Widget accepted lowercase widget@2.0-1: %+v", got)
	}

	// R92 #11: Explicit case-sensitive lowercase widget requirement on Widget target must be rejected and have a distinct membership hash.
	r92MismatchF := makeR91HashFinding(true)
	r92MismatchF.Evidence["package"] = "Widget"
	r92MismatchF.Evidence["case_disambiguated"] = true
	r92MatchF := makeR91HashFinding(true)
	r92MatchF.Evidence["package"] = "Widget"
	r92MatchF.Evidence["case_disambiguated"] = true
	r92MatchF.Evidence["advisory_fixes"] = []models.PackageFixRequirement{{
		AdvisoryID: "CVE-2026-9116", Ecosystem: "Red Hat:9", PackageName: "Widget", Manager: "rpm", Arch: "x86_64",
		RequiredFixedVersion: "2.0-1", CaseSensitive: true,
	}}
	r92TargetUpper := models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "red hat:9", PackageName: "Widget", CaseSensitive: true, Manager: "rpm", Arch: "x86_64"}
	if string(memberHashForTarget([]models.Finding{r92MismatchF}, r92TargetUpper)) == string(memberHashForTarget([]models.Finding{r92MatchF}, r92TargetUpper)) {
		t.Fatalf("R92 #11 mismatched lowercase explicit requirement produced identical memberHash to Widget")
	}
	r92PSet11, err := FreezePredicates(models.Case{ID: "case-r92-11", Kind: models.CaseKindPackage, Target: r92TargetUpper}, []models.Finding{r92MismatchF}, nil, nil)
	if err != nil || len(r92PSet11.Predicates) != 1 || r92PSet11.Predicates[0].UnsupportedReason != "target_identity_mismatch" {
		t.Fatalf("R92 #11 mismatched explicit requirement froze as %+v (err=%v), want unsupported/target_identity_mismatch", r92PSet11, err)
	}

	// R92 #16: Malformed non-string requirement comparator fields must be rejected instead of downgrading to native comparison.
	for _, badComp := range []any{[]any{"semver"}, true} {
		fBadComp := models.Finding{
			ID: "f-r92-16", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9216"},
			Evidence: map[string]any{
				"package": "widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64",
				"advisory_fixes": []any{map[string]any{
					"advisory_id": "CVE-2026-9216", "ecosystem": "Red Hat:9", "package_name": "widget",
					"manager": "rpm", "arch": "x86_64", "required_fixed_version": "2.0.0", "comparator": badComp,
				}},
			},
		}
		psBadComp, err := FreezePredicates(models.Case{ID: "case-r92-16", Kind: models.CaseKindPackage, Target: ClassifyFindingTarget(fBadComp, nil)}, []models.Finding{fBadComp}, nil, nil)
		if err != nil || len(psBadComp.Predicates) != 1 || psBadComp.Predicates[0].UnsupportedReason != "unresolved_fix" {
			t.Fatalf("R92 #16 non-string comparator %#v froze as %+v (err=%v), want unsupported/unresolved_fix", badComp, psBadComp, err)
		}
	}

	// R92 #17: Explicit requirement with conflicting Arch, PackageName, or release-qualified Ecosystem must fail both freezing and verification.
	r92Tgt17 := models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "red hat:9", PackageName: "widget", CaseSensitive: true, Manager: "rpm", Arch: "x86_64"}
	for _, tc := range []struct {
		name string
		req  models.PackageFixRequirement
		pkg  models.PackageInfo
	}{
		{"arch_conflict", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9116", Ecosystem: "Red Hat:9", PackageName: "widget", Manager: "rpm", Arch: "aarch64", RequiredFixedVersion: "2.0-1", CaseSensitive: true}, models.PackageInfo{Name: "widget", Version: "2.0-1", Arch: "aarch64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		{"name_conflict", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9116", Ecosystem: "Red Hat:9", PackageName: "other", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1", CaseSensitive: true}, models.PackageInfo{Name: "other", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		{"release_conflict", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9116", Ecosystem: "Red Hat:8", PackageName: "widget", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1", CaseSensitive: true}, models.PackageInfo{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:8", Manager: "rpm"}},
	} {
		f17 := makeR91HashFinding(true)
		f17.Evidence["advisory_fixes"] = []models.PackageFixRequirement{tc.req}
		c17 := models.Case{ID: "case-r92-17", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r92Tgt17}
		ps17, err := FreezePredicates(c17, []models.Finding{f17}, nil, nil)
		if err != nil || len(ps17.Predicates) != 1 || ps17.Predicates[0].UnsupportedReason != "target_identity_mismatch" {
			t.Fatalf("R92 #17 %s FreezePredicates = %+v (err=%v), want unsupported/target_identity_mismatch", tc.name, ps17, err)
		}
		directSet := models.FrozenPredicateSet{
			Version: 1, CaseKind: models.CaseKindPackage,
			Predicates: []models.FrozenPredicate{{ID: "package:f-r92-17", Family: string(models.CaseKindPackage), Package: []models.PackageFixRequirement{tc.req}}},
		}
		vin17 := newValidInput(directSet, models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				tc.pkg,
			},
		})
		vin17.Case = c17
		if got := EvaluateVerification(vin17); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "target_identity_mismatch" {
			t.Fatalf("R92 #17 %s direct verification = %+v, want unknown/target_identity_mismatch", tc.name, got)
		}
	}

	// R93 #16: Direct frozen predicates omitting CaseSensitive, omitting Arch, or using bare Red Hat must inherit target identity constraints.
	r93Tgt16 := models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "red hat:9", PackageName: "Widget", CaseSensitive: true, Manager: "rpm", Arch: "x86_64"}
	r93Case16 := models.Case{ID: "case-r93-16", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r93Tgt16}
	for _, tc := range []struct {
		name string
		req  models.PackageFixRequirement
		pkg  models.PackageInfo
	}{
		{"omit_case_sensitive", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9316", Ecosystem: "Red Hat:9", PackageName: "Widget", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1"}, models.PackageInfo{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		{"omit_arch", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9316", Ecosystem: "Red Hat:9", PackageName: "Widget", Manager: "rpm", RequiredFixedVersion: "2.0-1", CaseSensitive: true}, models.PackageInfo{Name: "Widget", Version: "2.0-1", Arch: "aarch64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		{"bare_red_hat", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9316", Ecosystem: "Red Hat", PackageName: "Widget", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1", CaseSensitive: true}, models.PackageInfo{Name: "Widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:8", Manager: "rpm"}},
	} {
		directSet16 := models.FrozenPredicateSet{
			Version: 1, CaseKind: models.CaseKindPackage,
			Predicates: []models.FrozenPredicate{{ID: "package:f-r93-16", Family: string(models.CaseKindPackage), Package: []models.PackageFixRequirement{tc.req}}},
		}
		vin16 := newValidInput(directSet16, models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{tc.pkg},
		})
		vin16.Case = r93Case16
		if got := EvaluateVerification(vin16); got.Status == models.VerificationStatusPassed {
			t.Fatalf("R93 #16 %s direct predicate passed on wrong package identity: %+v", tc.name, got)
		}
	}

	// R93 #17: Malformed/contradictory proof metadata must not freeze passing requirements and must change memberHashForTarget.
	r93Tgt17 := models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "red hat:9", PackageName: "widget", CaseSensitive: true, Manager: "rpm", Arch: "x86_64"}
	r93Valid17 := models.Finding{
		ID: "f-r93-17", Fingerprint: "fp-r93-17", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9317"},
		Evidence: map[string]any{"package": "widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "fixed_version": "2.0.0"},
	}
	r93ValidHash17 := memberHashForTarget([]models.Finding{r93Valid17}, r93Tgt17)
	for _, tc := range []struct {
		name string
		ev   map[string]any
	}{
		{"non_string_fix_comparator", map[string]any{"package": "widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "fixed_version": "2.0.0", "fix_comparator": []any{"semver"}}},
		{"legacy_advisories_bool_comp", map[string]any{"package": "widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "advisories": []any{map[string]any{"id": "ADV-1", "comparator": true, "required_fixed_version": "2.0.0"}}}},
		{"mixed_with_unqualified_req", map[string]any{"package": "widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "fix_comparator": "mixed", "advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-9317", Ecosystem: "Red Hat:9", PackageName: "widget", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0.0", CaseSensitive: true}}}},
		{"non_bool_non_monotonic", map[string]any{"package": "widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "fixed_version": "2.0.0", "fix_non_monotonic": "true"}},
		{"fix_available_false_with_scalar", map[string]any{"package": "widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "fixed_version": "2.0.0", "fix_available": false}},
	} {
		fBad := models.Finding{ID: "f-r93-17", Fingerprint: "fp-r93-17", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9317"}, Evidence: tc.ev}
		psBad, err := FreezePredicates(models.Case{ID: "case-r93-17", Kind: models.CaseKindPackage, Target: r93Tgt17}, []models.Finding{fBad}, nil, nil)
		if err != nil || len(psBad.Predicates) != 1 || psBad.Predicates[0].UnsupportedReason == "" || len(psBad.Predicates[0].Package) != 0 {
			t.Fatalf("R93 #17 %s froze passing predicate: %+v err=%v", tc.name, psBad, err)
		}
		if h := memberHashForTarget([]models.Finding{fBad}, r93Tgt17); string(h) == string(r93ValidHash17) {
			t.Fatalf("R93 #17 %s matched valid memberHash %x", tc.name, h)
		}
	}

	// R93 #20: Membership hashing must bind CaseSensitive flags to requirement identity, independent of input order.
	r93GoTgt := models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "go", PackageName: "widget", Manager: "gomod"}
	makeGoOrderFinding := func(reqs []models.PackageFixRequirement) models.Finding {
		return models.Finding{
			ID: "f-r93-20", Fingerprint: "fp-r93-20", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"ADV-1", "ADV-2"},
			Evidence: map[string]any{"package": "widget", "ecosystem": "go", "manager": "gomod", "advisory_fixes": reqs},
		}
	}
	reqA := models.PackageFixRequirement{AdvisoryID: "ADV-1", Ecosystem: "go", PackageName: "widget", Manager: "gomod", RequiredFixedVersion: "3.0.0", CaseSensitive: true}
	reqB := models.PackageFixRequirement{AdvisoryID: "ADV-2", Ecosystem: "go", PackageName: "widget", Manager: "gomod", RequiredFixedVersion: "2.0.0", CaseSensitive: false}
	reqASwap := reqA
	reqASwap.CaseSensitive = false
	reqBSwap := reqB
	reqBSwap.CaseSensitive = true
	hOrig := memberHashForTarget([]models.Finding{makeGoOrderFinding([]models.PackageFixRequirement{reqA, reqB})}, r93GoTgt)
	hRev := memberHashForTarget([]models.Finding{makeGoOrderFinding([]models.PackageFixRequirement{reqB, reqA})}, r93GoTgt)
	hSwap := memberHashForTarget([]models.Finding{makeGoOrderFinding([]models.PackageFixRequirement{reqBSwap, reqASwap})}, r93GoTgt)
	if string(hOrig) != string(hRev) {
		t.Fatalf("R93 #20 reversing identical requirements changed memberHash: %x vs %x", hOrig, hRev)
	}
	if string(hOrig) == string(hSwap) {
		t.Fatalf("R93 #20 swapping CaseSensitive across reversed requirements preserved memberHash %x", hOrig)
	}

	// R93 #23: Matching uppercase RPM requirement omitting CaseSensitive or using equivalent rhel:9 alias must freeze cleanly.
	r93Tgt23 := models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "red hat:9", PackageName: "Widget", CaseSensitive: true, Manager: "rpm", Arch: "x86_64"}
	for _, tc := range []struct {
		name string
		req  models.PackageFixRequirement
	}{
		{"omit_case_sensitive", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9323", Ecosystem: "Red Hat:9", PackageName: "Widget", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1"}},
		{"rhel_alias", models.PackageFixRequirement{AdvisoryID: "CVE-2026-9323", Ecosystem: "rhel:9", PackageName: "Widget", Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1", CaseSensitive: true}},
	} {
		f23 := models.Finding{
			ID: "f-r93-23", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9323"},
			Evidence: map[string]any{"package": "Widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "advisory_fixes": []models.PackageFixRequirement{tc.req}},
		}
		ps23, err := FreezePredicates(models.Case{ID: "case-r93-23", Kind: models.CaseKindPackage, Target: r93Tgt23}, []models.Finding{f23}, nil, nil)
		if err != nil || len(ps23.Predicates) != 1 || ps23.Predicates[0].UnsupportedReason != "" || len(ps23.Predicates[0].Package) != 1 || ps23.Predicates[0].Package[0].PackageName != "Widget" {
			t.Fatalf("R93 #23 %s rejected valid RPM requirement: %+v err=%v", tc.name, ps23, err)
		}
	}

	// R93 #24: Container RPM targets must preserve exact package casing without case_disambiguated and verify patched inventory.
	r93Digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	r93ContF := models.Finding{
		ID: "f-r93-24", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9324"},
		Evidence: map[string]any{
			"package": "Widget", "ecosystem": "Red Hat:9", "manager": "rpm", "arch": "x86_64", "image_id": r93Digest, "container_id": "c1", "container_name": "app",
			"fixed_version": "2.0-1",
		},
	}
	r93ContTgt := ClassifyFindingTarget(r93ContF, nil)
	if r93ContTgt.Kind != models.CaseKindContainerPackage || r93ContTgt.PackageName != "Widget" || !r93ContTgt.CaseSensitive {
		t.Fatalf("R93 #24 container RPM target lost casing: %+v", r93ContTgt)
	}
	r93ContCase := models.Case{ID: "case-r93-24", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindContainerPackage, Target: r93ContTgt}
	r93ContPS, err := FreezePredicates(r93ContCase, []models.Finding{r93ContF}, nil, nil)
	if err != nil || len(r93ContPS.Predicates) != 1 || r93ContPS.Predicates[0].UnsupportedReason != "" {
		t.Fatalf("R93 #24 container RPM FreezePredicates = %+v err=%v", r93ContPS, err)
	}
	r93ContVin := newValidInput(r93ContPS, models.SnapshotFacts{
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: r93Digest, ImageID: r93Digest, State: "running"}}},
		ContainerPackages: []models.ContainerPackageInfo{{
			ContainerID: "c1", ContainerName: "app", Image: r93Digest, Name: "Widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm",
		}},
	})
	r93ContVin.Case = r93ContCase
	if got := EvaluateVerification(r93ContVin); got.Status != models.VerificationStatusPassed {
		t.Fatalf("R93 #24 container RPM verification = %+v, want passed", got)
	}

	// R94 #2 & #15: Multiarch amd64+i386 requires both architectures upgraded, hashes arches, and single DSA with CVE alias verifies cleanly.
	r94Now := time.Now().UTC()
	r94MultiBundle := &analyzer.OfflineBundle{GeneratedAt: r94Now, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R94-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9402"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "libssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r94DebHost := models.Host{ID: "h-r94-2", Hostname: "r94-2", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}
	r94MultiFacts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	}
	r94MultiRes := analyzer.New(r94MultiBundle).AnalyzeWithOptions(context.Background(), "ws_1", r94DebHost, models.Snapshot{ID: "s-r94-2", HostID: r94DebHost.ID, Facts: r94MultiFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r94Now})
	var r94MultiF models.Finding
	for _, f := range r94MultiRes.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r94MultiF = f
		}
	}
	if r94MultiF.ID == "" {
		t.Fatal("R94 #2 multiarch finding missing")
	}
	r94MultiTgt := ClassifyFindingTarget(r94MultiF, &models.Snapshot{Facts: r94MultiFacts})
	r94MultiCase := models.Case{ID: "case-r94-2", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94MultiTgt}
	r94MultiPS, err := FreezePredicates(r94MultiCase, []models.Finding{r94MultiF}, &models.Snapshot{Facts: r94MultiFacts}, nil)
	if err != nil || len(r94MultiPS.Predicates) != 1 || r94MultiPS.Predicates[0].UnsupportedReason != "" {
		t.Fatalf("R94 #2 multiarch FreezePredicates = %+v err=%v", r94MultiPS, err)
	}
	r94OnlyAmd64 := newValidInput(r94MultiPS, models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	})
	r94OnlyAmd64.Case = r94MultiCase
	if got := EvaluateVerification(r94OnlyAmd64); got.Status != models.VerificationStatusFailed {
		t.Fatalf("R94 #2 upgrading only amd64 verification = %+v, want failed while i386 stays 1.0", got)
	}
	r94BothUp := newValidInput(r94MultiPS, models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "2.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	})
	r94BothUp.Case = r94MultiCase
	if got := EvaluateVerification(r94BothUp); got.Status != models.VerificationStatusPassed {
		t.Fatalf("R94 #2 upgrading both arches failed verification: %+v", got)
	}
	r94HashA := memberHashForTarget([]models.Finding{{
		ID: "f-r94-h", RuleID: analyzer.RuleCVEPackage, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9402"},
		Evidence: map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arches": []string{"amd64", "i386"}, "fixed_version": "2.0"},
	}}, r94MultiTgt)
	r94HashB := memberHashForTarget([]models.Finding{{
		ID: "f-r94-h", RuleID: analyzer.RuleCVEPackage, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9402"},
		Evidence: map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arches": []string{"amd64", "arm64"}, "fixed_version": "2.0"},
	}}, r94MultiTgt)
	if string(r94HashA) == string(r94HashB) {
		t.Fatalf("R94 #2 changing evidence arches preserved memberHash %x", r94HashA)
	}
	// R94 #15: Single DSA + single CVE alias on single-arch must emit alias-bound advisory_fixes and verify cleanly.
	r94SingleFacts := models.SnapshotFacts{
		Host:     r94MultiFacts.Host,
		Packages: []models.PackageInfo{{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
	}
	r94SingleRes := analyzer.New(r94MultiBundle).AnalyzeWithOptions(context.Background(), "ws_1", r94DebHost, models.Snapshot{ID: "s-r94-15", HostID: r94DebHost.ID, Facts: r94SingleFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r94Now})
	var r94SingleF models.Finding
	for _, f := range r94SingleRes.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r94SingleF = f
		}
	}
	r94SingleTgt := ClassifyFindingTarget(r94SingleF, &models.Snapshot{Facts: r94SingleFacts})
	r94SingleCase := models.Case{ID: "case-r94-15", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94SingleTgt}
	r94SinglePS, err := FreezePredicates(r94SingleCase, []models.Finding{r94SingleF}, &models.Snapshot{Facts: r94SingleFacts}, nil)
	if err != nil || len(r94SinglePS.Predicates) != 1 || r94SinglePS.Predicates[0].UnsupportedReason != "" {
		t.Fatalf("R94 #15 single DSA+CVE alias FreezePredicates = %+v err=%v", r94SinglePS, err)
	}
	r94SinglePatched := newValidInput(r94SinglePS, models.SnapshotFacts{
		Host:     r94MultiFacts.Host,
		Packages: []models.PackageInfo{{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
	})
	r94SinglePatched.Case = r94SingleCase
	if got := EvaluateVerification(r94SinglePatched); got.Status != models.VerificationStatusPassed {
		t.Fatalf("R94 #15 single DSA+CVE alias verification = %+v, want passed", got)
	}

	// R94 #4 (cases): Reject conflicting alias keys, null metadata, sentinel "0", and unsupported top-level fix_comparator across freeze/hash/verify.
	r94Tgt4 := models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "debian:12", Manager: "dpkg", PackageName: "libssl", Arch: "amd64"}
	for _, tc := range []struct {
		name string
		ev   map[string]any
	}{
		{"conflicting_fix_aliases", map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arch": "amd64", "advisory_fixes": []any{map[string]any{"advisory_id": "CVE-2026-9404", "ecosystem": "Debian:12", "package_name": "libssl", "manager": "dpkg", "arch": "amd64", "required_fixed_version": "2.0", "fixed_version": "4.0"}}}},
		{"null_fix_comparator", map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arch": "amd64", "fixed_version": "2.0", "fix_comparator": nil}},
		{"null_fix_non_monotonic", map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arch": "amd64", "fixed_version": "2.0", "fix_non_monotonic": nil}},
		{"null_fix_available", map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arch": "amd64", "fixed_version": "2.0", "fix_available": nil}},
		{"sentinel_zero", map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arch": "amd64", "fixed_version": "0"}},
		{"unsupported_top_comparator", map[string]any{"package": "libssl", "ecosystem": "Debian:12", "manager": "dpkg", "arch": "amd64", "fixed_version": "2.0", "fix_comparator": "bogus"}},
	} {
		f4 := models.Finding{ID: "f-r94-4", RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-9404"}, Evidence: tc.ev}
		ps4, err := FreezePredicates(models.Case{ID: "case-r94-4", Kind: models.CaseKindPackage, Target: r94Tgt4}, []models.Finding{f4}, nil, nil)
		if err != nil || len(ps4.Predicates) != 1 || ps4.Predicates[0].UnsupportedReason == "" {
			t.Fatalf("R94 #4 %s unexpectedly froze without unsupported reason: %+v err=%v", tc.name, ps4, err)
		}
	}
	r94SentinelPS := models.FrozenPredicateSet{
		Version: CurrentPredicateVersion, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "p-r94-4", Family: string(models.CaseKindPackage), FindingID: "f-r94-4", RuleID: analyzer.RuleCVEPackage,
			Package: []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-9404", Ecosystem: "debian:12", PackageName: "libssl", Manager: "dpkg", Arch: "amd64", RequiredFixedVersion: "0"}},
		}},
	}
	r94SentinelVin := newValidInput(r94SentinelPS, r94SingleFacts)
	r94SentinelVin.Case = models.Case{ID: "case-r94-4s", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94Tgt4}
	if got := EvaluateVerification(r94SentinelVin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "unresolved_fix" {
		t.Fatalf("R94 #4 sentinel 0 verification = %+v, want unknown/unresolved_fix", got)
	}

	// R95 #1: Mixed amd64 + blank-arch inventory must NOT verify passed after upgrading only amd64.
	r95MixArchFacts := models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	}
	r95MixArchRes := analyzer.New(r94MultiBundle).AnalyzeWithOptions(context.Background(), "ws_1", r94DebHost, models.Snapshot{ID: "s-r95-1", HostID: r94DebHost.ID, Facts: r95MixArchFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r94Now})
	var r95MixF models.Finding
	for _, f := range r95MixArchRes.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r95MixF = f
		}
	}
	r95MixTgt := ClassifyFindingTarget(r95MixF, &models.Snapshot{Facts: r95MixArchFacts})
	r95MixCase := models.Case{ID: "case-r95-1", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r95MixTgt}
	r95MixPS, err := FreezePredicates(r95MixCase, []models.Finding{r95MixF}, &models.Snapshot{Facts: r95MixArchFacts}, nil)
	if err != nil || len(r95MixPS.Predicates) != 1 || r95MixPS.Predicates[0].UnsupportedReason != "" {
		t.Fatalf("R95 #1 FreezePredicates = %+v err=%v", r95MixPS, err)
	}
	r95PartialUp := newValidInput(r95MixPS, models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	})
	r95PartialUp.Case = r95MixCase
	if got := EvaluateVerification(r95PartialUp); got.Status == models.VerificationStatusPassed {
		t.Fatalf("R95 #1 mixed amd64+blank-arch passed after upgrading only amd64: %+v", got)
	}
	// Even with an explicit amd64-scoped frozen predicate, an accompanying blank-arch package must fail closed as unknown.
	r95ScopedPS := models.FrozenPredicateSet{
		Version: CurrentPredicateVersion, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "p-r95-1", Family: string(models.CaseKindPackage), FindingID: "f-r95-1", RuleID: analyzer.RuleCVEPackage,
			Package: []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-9402", Ecosystem: "debian:12", PackageName: "libssl", Manager: "dpkg", Arch: "amd64", RequiredFixedVersion: "2.0"}},
		}},
	}
	r95ScopedVin := newValidInput(r95ScopedPS, models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	})
	r95ScopedVin.Case = models.Case{ID: "case-r95-1s", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94Tgt4}
	if got := EvaluateVerification(r95ScopedVin); got.Status != models.VerificationStatusUnknown {
		t.Fatalf("R95 #1 amd64-scoped predicate with blank-arch sibling = %+v, want unknown", got)
	}

	// R96 #3: Mixed dpkg + blank-manager inventory must NOT pass verification after upgrading only the dpkg sibling.
	r96MixMgrFacts := models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: ""},
		},
	}
	r96MixMgrRes := analyzer.New(r94MultiBundle).AnalyzeWithOptions(context.Background(), "ws_1", r94DebHost, models.Snapshot{ID: "s-r96-3", HostID: r94DebHost.ID, Facts: r96MixMgrFacts}, nil, models.Policy{EnableOSV: true}, nil, analyzer.AnalyzeOptions{ReferenceNow: r94Now})
	var r96MixMgrF models.Finding
	for _, f := range r96MixMgrRes.Findings {
		if f.RuleID == analyzer.RuleCVEPackage {
			r96MixMgrF = f
		}
	}
	r96MixMgrTgt := ClassifyFindingTarget(r96MixMgrF, &models.Snapshot{Facts: r96MixMgrFacts})
	r96MixMgrCase := models.Case{ID: "case-r96-3", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r96MixMgrTgt}
	r96MixMgrPS, err := FreezePredicates(r96MixMgrCase, []models.Finding{r96MixMgrF}, &models.Snapshot{Facts: r96MixMgrFacts}, nil)
	if err != nil || len(r96MixMgrPS.Predicates) != 1 || r96MixMgrPS.Predicates[0].UnsupportedReason != "" {
		t.Fatalf("R96 #3 FreezePredicates = %+v err=%v", r96MixMgrPS, err)
	}
	r96MgrUp := newValidInput(r96MixMgrPS, models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: ""},
		},
	})
	r96MgrUp.Case = r96MixMgrCase
	if got := EvaluateVerification(r96MgrUp); got.Status == models.VerificationStatusPassed {
		t.Fatalf("R96 #3 mixed dpkg+blank-manager passed after upgrading only dpkg sibling: %+v", got)
	}
	r96ScopedMgrVin := newValidInput(r95ScopedPS, models.SnapshotFacts{
		Host: r94MultiFacts.Host,
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: ""},
		},
	})
	r96ScopedMgrVin.Case = models.Case{ID: "case-r96-3s", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94Tgt4}
	if got := EvaluateVerification(r96ScopedMgrVin); got.Status != models.VerificationStatusUnknown {
		t.Fatalf("R96 #3 dpkg-scoped predicate with blank-manager sibling = %+v, want unknown", got)
	}

	// R96 #4: Schema-2 present observation missing ObservedAt must block verification instead of passing.
	r96ObsVin := newValidInput(r95ScopedPS, models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  r94MultiFacts.Host,
		Packages:              []models.PackageInfo{{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
	})
	r96ObsVin.Case = models.Case{ID: "case-r96-4", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94Tgt4}
	pkgObs := r96ObsVin.Observation.Collectors["packages"]
	pkgObs.ObservationState = models.ObservationStatePresent
	pkgObs.ObservationObservedAt = nil
	r96ObsVin.Observation.Collectors["packages"] = pkgObs
	if got := EvaluateVerification(r96ObsVin); got.Status != models.VerificationStatusUnknown {
		t.Fatalf("R96 #4 schema-2 present observation missing ObservedAt passed verification: %+v", got)
	}

	// R97 #4: Upgraded Debian:12/dpkg/amd64 row alongside blank-manager AND blank-ecosystem sibling must fail closed for host & container verification.
	r97HostVin := newValidInput(r95ScopedPS, models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux"},
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "", Manager: ""},
		},
	})
	r97HostVin.Case = models.Case{ID: "case-r97-4h", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94Tgt4}
	if got := EvaluateVerification(r97HostVin); got.Status != models.VerificationStatusUnknown {
		t.Fatalf("R97 #4 host blank manager+ecosystem sibling passed verification: %+v", got)
	}
	r97ImgDigest := "sha256:" + strings.Repeat("d", 64)
	r97ContPS := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindContainerPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "pkg-cont-r97-4", Family: string(models.CaseKindContainerPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "DSA-R97-4", Ecosystem: "Debian:12", PackageName: "libssl", Manager: "dpkg", Arch: "amd64",
				RequiredFixedVersion: "2.0", ImageID: r97ImgDigest,
			}},
		}},
	}
	r97ContVin := newValidInput(r97ContPS, models.SnapshotFacts{
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{{
				ID: "ctr-r97-4", Name: "app", State: "running", Image: "app:1", ImageID: r97ImgDigest,
			}},
		},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "ctr-r97-4", ContainerName: "app", Image: "app:1", Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{ContainerID: "ctr-r97-4", ContainerName: "app", Image: "app:1", Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "", Manager: ""},
		},
	})
	r97ContVin.Case = models.Case{
		ID: "case-r97-4c", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindContainerPackage,
		Target: models.CaseTarget{Kind: models.CaseKindContainerPackage, Ecosystem: "Debian:12", PackageName: "libssl", Manager: "dpkg", Arch: "amd64", ImageID: r97ImgDigest},
	}
	if got := EvaluateVerification(r97ContVin); got.Status != models.VerificationStatusUnknown {
		t.Fatalf("R97 #4 container blank manager+ecosystem sibling passed verification: %+v", got)
	}

	// R98 #3: Unknown host distro with upgraded Debian:12/dpkg alongside dpkg+blank-ecosystem sibling (and Fedora:40/rpm alongside rpm+blank-ecosystem) must fail closed.
	r98DebVin := newValidInput(r95ScopedPS, models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux"},
		Packages: []models.PackageInfo{
			{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "", Manager: "dpkg"},
		},
	})
	r98DebVin.Case = models.Case{ID: "case-r98-3d", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage, Target: r94Tgt4}
	if got := EvaluateVerification(r98DebVin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
		t.Fatalf("R98 #3 dpkg+blank-ecosystem sibling on unknown host distro = %+v, want unknown/ambiguous_package_identity", got)
	}
	r98FedPS := models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID: "p-r98-3f", Family: string(models.CaseKindPackage),
			Package: []models.PackageFixRequirement{{
				AdvisoryID: "FEDORA-R98-3", Ecosystem: "Fedora:40", PackageName: "widget", CaseSensitive: true, Manager: "rpm", Arch: "x86_64", RequiredFixedVersion: "2.0-1",
			}},
		}},
	}
	r98FedVin := newValidInput(r98FedPS, models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux"},
		Packages: []models.PackageInfo{
			{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Fedora:40", Manager: "rpm"},
			{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "", Manager: "rpm"},
		},
	})
	r98FedVin.Case = models.Case{
		ID: "case-r98-3f", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage,
		Target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "Fedora:40", PackageName: "widget", Manager: "rpm", Arch: "x86_64"},
	}
	if got := EvaluateVerification(r98FedVin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
		t.Fatalf("R98 #3 rpm+blank-ecosystem sibling on unknown host distro = %+v, want unknown/ambiguous_package_identity", got)
	}
	// R99 #4: Non-empty unresolvable host distros ("unknown", "linux") and explicit generic "dpkg"/"rpm" ecosystems must also fail closed.
	for _, tc := range []struct {
		name   string
		distro string
		eco    string
		mgr    string
		ps     models.FrozenPredicateSet
		target models.CaseTarget
		fixed  models.PackageInfo
	}{
		{
			name: "dpkg_unknown_distro", distro: "unknown", eco: "", mgr: "dpkg", ps: r95ScopedPS, target: r94Tgt4,
			fixed: models.PackageInfo{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
		{
			name: "dpkg_linux_distro", distro: "linux", eco: "", mgr: "dpkg", ps: r95ScopedPS, target: r94Tgt4,
			fixed: models.PackageInfo{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
		{
			name: "explicit_generic_dpkg_eco", distro: "unknown", eco: "dpkg", mgr: "dpkg", ps: r95ScopedPS, target: r94Tgt4,
			fixed: models.PackageInfo{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
		{
			name: "rpm_unknown_distro", distro: "unknown", eco: "", mgr: "rpm", ps: r98FedPS,
			target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "Fedora:40", PackageName: "widget", Manager: "rpm", Arch: "x86_64"},
			fixed:  models.PackageInfo{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Fedora:40", Manager: "rpm"},
		},
		{
			name: "explicit_generic_rpm_eco", distro: "linux", eco: "rpm", mgr: "rpm", ps: r98FedPS,
			target: models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "Fedora:40", PackageName: "widget", Manager: "rpm", Arch: "x86_64"},
			fixed:  models.PackageInfo{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Fedora:40", Manager: "rpm"},
		},
	} {
		t.Run("R99_4_"+tc.name, func(t *testing.T) {
			vin := newValidInput(tc.ps, models.SnapshotFacts{
				Host: models.HostMetadata{OS: "linux", Distro: tc.distro},
				Packages: []models.PackageInfo{
					tc.fixed,
					{Name: tc.fixed.Name, Version: "1.0", Arch: tc.fixed.Arch, Ecosystem: tc.eco, Manager: tc.mgr},
				},
			})
			vin.Case = models.Case{
				ID: "case-r99-" + tc.name, WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage,
				Target: tc.target,
			}
			if got := EvaluateVerification(vin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
				t.Fatalf("R99 #4 %s = %+v, want unknown/ambiguous_package_identity", tc.name, got)
			}
		})
	}

	// R100 #2: Generic linux / dpkg:12 host siblings and same-container dpkg sibling must return unknown/ambiguous_package_identity.
	for _, eco := range []string{"linux", "dpkg:12"} {
		t.Run("R100_2_host_"+eco, func(t *testing.T) {
			vin := newValidInput(r95ScopedPS, models.SnapshotFacts{
				Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
				Packages: []models.PackageInfo{
					{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
					{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: eco, Manager: "dpkg"},
				},
			})
			vin.Case = models.Case{
				ID: "case-r100-" + eco, WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage,
				Target: r94Tgt4,
			}
			if got := EvaluateVerification(vin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
				t.Fatalf("R100 #2 host %s = %+v, want unknown/ambiguous_package_identity", eco, got)
			}
		})
	}
	t.Run("R100_2_container_generic_dpkg_sibling", func(t *testing.T) {
		contPS := models.FrozenPredicateSet{
			Version: CurrentPredicateVersion, CaseKind: models.CaseKindContainerPackage,
			Predicates: []models.FrozenPredicate{{
				ID: "p-r100-2", Family: string(models.CaseKindContainerPackage), FindingID: "f-r100-2", RuleID: analyzer.RuleCVEPackage,
				Package: []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-10002", Ecosystem: "debian:12", PackageName: "libssl", Manager: "dpkg", Arch: "amd64", RequiredFixedVersion: "2.0"}},
			}},
		}
		vin := newValidInput(contPS, models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "cid-1", Name: "web", Image: "app:2", ImageID: "sha256:1111111111111111111111111111111111111111111111111111111111111111", State: "running",
				}},
			},
			ContainerPackages: []models.ContainerPackageInfo{
				{ContainerID: "cid-1", ContainerName: "web", Image: "app:2", Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{ContainerID: "cid-1", ContainerName: "web", Image: "app:2", Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "dpkg", Manager: "dpkg"},
			},
		})
		vin.Case = models.Case{
			ID: "case-r100-cont", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindContainerPackage,
			Target: models.CaseTarget{
				Kind: models.CaseKindContainerPackage, ImageID: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
				Ecosystem: "Debian:12", PackageName: "libssl", Manager: "dpkg", Arch: "amd64",
			},
		}
		if got := EvaluateVerification(vin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
			t.Fatalf("R100 #2 container generic dpkg sibling = %+v, want unknown/ambiguous_package_identity", got)
		}
	})

	// R101 #5: Generic apk container sibling and bare host dpkg sibling must return unknown/ambiguous_package_identity.
	t.Run("R101_5_container_generic_apk_sibling", func(t *testing.T) {
		contPS := models.FrozenPredicateSet{
			Version: CurrentPredicateVersion, CaseKind: models.CaseKindContainerPackage,
			Predicates: []models.FrozenPredicate{{
				ID: "p-r101-5", Family: string(models.CaseKindContainerPackage), FindingID: "f-r101-5", RuleID: analyzer.RuleCVEPackage,
				Package: []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-10105", Ecosystem: "Alpine:v3.20", PackageName: "busybox", Manager: "apk", Arch: "x86_64", RequiredFixedVersion: "2.0-r0"}},
			}},
		}
		vin := newValidInput(contPS, models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{{
					ID: "cid-apk", Name: "alpine", Image: "alpine:3.20", ImageID: "sha256:2222222222222222222222222222222222222222222222222222222222222222", State: "running",
				}},
			},
			ContainerPackages: []models.ContainerPackageInfo{
				{ContainerID: "cid-apk", ContainerName: "alpine", Image: "alpine:3.20", Name: "busybox", Version: "2.0-r0", Arch: "x86_64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
				{ContainerID: "cid-apk", ContainerName: "alpine", Image: "alpine:3.20", Name: "busybox", Version: "1.0-r0", Arch: "x86_64", Ecosystem: "apk", Manager: "apk"},
			},
		})
		vin.Case = models.Case{
			ID: "case-r101-apk", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindContainerPackage,
			Target: models.CaseTarget{
				Kind: models.CaseKindContainerPackage, ImageID: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
				Ecosystem: "Alpine:v3.20", PackageName: "busybox", Manager: "apk", Arch: "x86_64",
			},
		}
		if got := EvaluateVerification(vin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
			t.Fatalf("R101 #5 container generic apk sibling = %+v, want unknown/ambiguous_package_identity", got)
		}
	})
	t.Run("R101_5_bare_host_dpkg_sibling", func(t *testing.T) {
		vin := newValidInput(r95ScopedPS, models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{
				{Name: "libssl", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "libssl", Version: "1.0", Arch: "amd64", Ecosystem: "dpkg", Manager: "dpkg"},
			},
		})
		vin.Case = models.Case{
			ID: "case-r101-dpkg", WorkspaceID: "ws_1", HostID: "host_1", ActiveChangeID: "chg_1", Kind: models.CaseKindPackage,
			Target: r94Tgt4,
		}
		if got := EvaluateVerification(vin); got.Status != models.VerificationStatusUnknown || got.ReasonCode != "ambiguous_package_identity" {
			t.Fatalf("R101 #5 bare host dpkg sibling = %+v, want unknown/ambiguous_package_identity", got)
		}
	})
}

func TestR103VerificationHostAndArchitecture(t *testing.T) {
	set := models.FrozenPredicateSet{Version: CurrentPredicateVersion, CaseKind: models.CaseKindPackage, Predicates: []models.FrozenPredicate{{
		ID: "package:widget", Family: string(models.CaseKindPackage), Package: []models.PackageFixRequirement{{
			PackageName: "widget", Ecosystem: "Debian:12", Arch: "amd64", Manager: "dpkg", RequiredFixedVersion: "2.0",
		}},
	}}}
	for _, tc := range []struct{ name, want string }{
		{"fresh", models.VerificationStatusPassed}, {"missing", models.VerificationStatusUnknown}, {"expired", models.VerificationStatusUnknown},
		{"future at ingest", models.VerificationStatusUnknown}, {"carried", models.VerificationStatusUnknown}, {"self qualified", models.VerificationStatusPassed},
		{"x86_64", models.VerificationStatusFailed}, {"x64", models.VerificationStatusFailed}, {"arm64", models.VerificationStatusPassed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := models.PackageInfo{Name: "widget", Version: "2.0", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg"}
			in := newValidInput(set, models.SnapshotFacts{Host: models.HostMetadata{Distro: "debian", DistroVersion: "12"}, Packages: []models.PackageInfo{p}})
			in.Case.Target.Arch = "x86_64"
			col := in.Observation.Collectors["host"]
			switch tc.name {
			case "missing", "self qualified":
				col.Present = false
				if tc.name == "self qualified" {
					in.Observation.Facts.Packages[0].Ecosystem = "Debian:12"
				}
			case "expired":
				col.StartedAt, col.CollectedAt = in.Now.Add(-31*time.Minute), in.Now.Add(-30*time.Minute)
			case "future at ingest":
				col.StartedAt, col.CollectedAt = in.Now.Add(-4*time.Minute), in.Now.Add(-3*time.Minute)
			case "carried":
				col.CarriedForward = true
			case "x86_64", "x64", "arm64":
				p.Version, p.Arch = "1.0", tc.name
				in.Observation.Facts.Packages = append(in.Observation.Facts.Packages, p)
			}
			in.Observation.Collectors["host"] = col
			if got := EvaluateVerification(in); got.Status != tc.want {
				t.Fatalf("verification = %+v, want %s", got, tc.want)
			}
		})
	}
}

func TestR103NestedKernelVerificationClocks(t *testing.T) {
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{20 * time.Minute, models.VerificationStatusPassed}, {24 * time.Minute, models.VerificationStatusUnknown}, {3 * time.Minute, models.VerificationStatusUnknown},
	} {
		facts := kernelVerificationFacts(now, "6.1.0-28-amd64", "6.1.120-1", now.Add(-tc.age), "linux-image-6.1.0-28-amd64", "6.1.120-1", "x64", "Debian:12")
		in := newValidInput(kernelRequirementSet(t), facts)
		if got := EvaluateVerification(in); got.Status != tc.want {
			t.Errorf("kernel observation age %s gave %+v", tc.age, got)
		}
	}
}
