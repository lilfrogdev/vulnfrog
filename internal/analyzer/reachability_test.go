package analyzer

import (
	"context"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func completeLoadedReport() models.CollectorReport {
	return models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		Authoritative:   true,
		CoverageVersion: models.CurrentCoverageVersion,
	}
}

func reachabilitySnapshot(facts models.SnapshotFacts) *models.Snapshot {
	return &models.Snapshot{
		ID:          "snap_1",
		CollectedAt: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
		Facts:       facts,
	}
}

func hasReason(decision models.ReachabilityDecision, want string) bool {
	for _, reason := range decision.Reasons {
		if reason == want {
			return true
		}
	}
	return false
}

func TestEvaluateReachabilityPositiveLoadedListeningExposed(t *testing.T) {
	libA := models.LoadedLibrary{PID: 100, ProcessStart: 1, SONAME: "libssl.so.3", PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner"}
	libB := libA
	libB.PID = 101
	libA.Device = "8:1"
	libB.Device = "8:2"
	collected := time.Date(2026, 5, 1, 11, 59, 0, 0, time.UTC)
	loadedReport := completeLoadedReport()
	loadedReport.CollectedAt = collected
	snap := reachabilitySnapshot(models.SnapshotFacts{
		Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
		LoadedLibraries: []models.LoadedLibrary{libB, libA, libA},
		Ports:           []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: 100, Process: "nginx", Public: true}},
		Firewall:        models.FirewallPosture{Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": loadedReport,
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: collected},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: collected},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: collected},
		},
	})
	decision := EvaluateReachability(ReachabilityRequest{
		Snapshot:       snap,
		PackageName:    "OpenSSL",
		PackageVersion: "3.0.13",
		Architecture:   "amd64",
		Service:        "nginx",
		Exposed:        true,
		Now:            time.Date(2026, 5, 1, 12, 1, 0, 0, time.UTC),
	})
	if decision.State != models.Reachable {
		t.Fatalf("state = %s, want reachable (%+v)", decision.State, decision)
	}
	if decision.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("stage = %s, want exposed", decision.HighestStage)
	}
	if decision.Coverage != models.ReachabilityCoverageComplete {
		t.Fatalf("coverage = %s, want complete", decision.Coverage)
	}
	if decision.VerdictVersion != models.ReachabilityVerdictVersion {
		t.Fatalf("version = %q", decision.VerdictVersion)
	}
	if len(decision.EvidenceHashes) != 2 {
		t.Fatalf("hashes = %v, want 2 deduplicated", decision.EvidenceHashes)
	}
	if decision.EvidenceHashes[0] >= decision.EvidenceHashes[1] {
		t.Fatalf("hashes not sorted: %v", decision.EvidenceHashes)
	}
	if !decision.ObservedAt.Equal(collected) {
		t.Fatalf("observed_at = %v, want collector collected_at %v (never evaluation time)", decision.ObservedAt, collected)
	}
}

func TestEvaluateReachabilityPositiveWithPartialCoverage(t *testing.T) {
	lib := models.LoadedLibrary{PID: 200, ProcessStart: 1, PackageName: "openssl", Provenance: "verified_package_owner"}
	for _, report := range []models.CollectorReport{
		{Status: models.CollectorStatusPartial, Authoritative: false, CoverageVersion: 1},
		{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, Truncated: true},
	} {
		snap := reachabilitySnapshot(models.SnapshotFacts{
			LoadedLibraries: []models.LoadedLibrary{lib},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": report,
			},
		})
		decision := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "openssl"})
		if decision.State != models.Reachable {
			t.Fatalf("state = %s, want reachable with partial coverage", decision.State)
		}
		if decision.HighestStage != models.ReachabilityStageLoaded {
			t.Fatalf("stage = %s, want loaded", decision.HighestStage)
		}
		if decision.Coverage != models.ReachabilityCoveragePartial {
			t.Fatalf("coverage = %s, want partial", decision.Coverage)
		}
	}
}

func TestEvaluateReachabilityListeningNotExposed(t *testing.T) {
	snap := reachabilitySnapshot(models.SnapshotFacts{
		Processes:       []models.ProcessInfo{{PID: 42, Comm: "nginx"}},
		LoadedLibraries: []models.LoadedLibrary{{PID: 42, ProcessStart: 1, PackageName: "nginx", Provenance: "dpkg_owner"}},
		Ports:           []models.ListeningSocket{{Protocol: "tcp", Port: 8080, PID: 42, Process: "nginx", Public: true}},
		Firewall: models.FirewallPosture{Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{
			{Action: "deny", Direction: "inbound", Protocol: "tcp", Port: "8080", From: "any"},
		}},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": completeLoadedReport(),
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
		},
	})
	decision := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "nginx", Service: "nginx"})
	if decision.State != models.Reachable || decision.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("decision = %+v, want reachable/listening", decision)
	}

	snap.Facts.Ports[0].Public = false
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "nginx"})
	if decision.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("loopback stage = %s, want listening", decision.HighestStage)
	}
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "nginx", Exposed: true})
	if decision.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("explicit exposed request promoted loopback socket to stage %s, want listening", decision.HighestStage)
	}

	decision = EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "nginx", Exposed: true, RuntimeSignals: []models.RuntimeEvent{{PID: 42, Comm: "nginx", RuleID: "reverse-shell", Timestamp: snap.CollectedAt}}})
	if decision.State != models.Reachable || decision.HighestStage != models.ReachabilityStageRuntimeSignal {
		t.Fatalf("runtime decision = %+v, want reachable/runtime_signal", decision)
	}
}

func TestEvaluateReachabilitySONAMEOnlyNeverClaimsOwnership(t *testing.T) {
	for _, lib := range []models.LoadedLibrary{
		{PID: 9, SONAME: "libssl.so.3", PackageName: "openssl", Provenance: "elf_soname_only"},
		{PID: 10, SONAME: "libssl.so.3", Provenance: "elf_soname_only"},
		{PID: 11, SONAME: "libssl.so.3", PackageName: "openssl", Provenance: ""},
	} {
		snap := reachabilitySnapshot(models.SnapshotFacts{
			Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13"}},
			LoadedLibraries: []models.LoadedLibrary{lib},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": completeLoadedReport(),
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		})
		decision := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "openssl"})
		if decision.State != models.Unknown {
			t.Fatalf("lib %+v state = %s, want unknown", lib, decision.State)
		}
		if !hasReason(decision, "soname_only_unverified_ownership") {
			t.Fatalf("lib %+v reasons = %v, want soname_only_unverified_ownership", lib, decision.Reasons)
		}
		if len(decision.EvidenceHashes) != 0 {
			t.Fatalf("unverified match produced hashes: %v", decision.EvidenceHashes)
		}
	}
}

func TestEvaluateReachabilityArchitectureMismatchIgnored(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 1, 0, 0, time.UTC)
	loaded := completeLoadedReport()
	loaded.CollectedAt = now
	snap := reachabilitySnapshot(models.SnapshotFacts{
		Packages:        []models.PackageInfo{{Name: "zlib", Version: "1.3", Arch: "arm64"}},
		LoadedLibraries: []models.LoadedLibrary{{PID: 1, PackageName: "zlib", Architecture: "amd64", Provenance: "dpkg_owner"}},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": loaded,
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		},
	})
	decision := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "zlib", Architecture: "arm64", Now: now})
	if decision.State != models.NotObserved {
		t.Fatalf("decision = %+v, want not_observed", decision)
	}
	if decision.HighestStage != models.ReachabilityStagePresent {
		t.Fatalf("stage = %s, want present", decision.HighestStage)
	}
	if !hasReason(decision, "not_observed_in_complete_runtime_scope") {
		t.Fatalf("reasons = %v", decision.Reasons)
	}
}

func TestEvaluateReachabilityNotObservedRequiresCompleteAuthoritative(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 1, 0, 0, time.UTC)
	completeSnap := func(present bool) *models.Snapshot {
		report := completeLoadedReport()
		report.CollectedAt = now
		facts := models.SnapshotFacts{
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": report,
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			},
		}
		if present {
			facts.Packages = []models.PackageInfo{{Name: "redis", Version: "7.0"}}
		}
		return reachabilitySnapshot(facts)
	}
	decision := EvaluateReachability(ReachabilityRequest{Snapshot: completeSnap(true), PackageName: "redis", Now: now})
	if decision.State != models.NotObserved || decision.HighestStage != models.ReachabilityStagePresent {
		t.Fatalf("present decision = %+v, want not_observed/present", decision)
	}
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: completeSnap(false), PackageName: "redis", Now: now})
	if decision.State != models.NotObserved || decision.HighestStage != models.ReachabilityStageDeclared {
		t.Fatalf("absent decision = %+v, want not_observed/declared", decision)
	}
	if !hasReason(decision, "not_observed_in_complete_runtime_scope") {
		t.Fatalf("reasons = %v", decision.Reasons)
	}

	snap := completeSnap(false)
	report := snap.Facts.CollectorReports["packages"]
	report.Authoritative = false
	report.Status = models.CollectorStatusUnavailable
	snap.Facts.CollectorReports["packages"] = report
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "redis", Now: now})
	if decision.State != models.Unknown || !hasReason(decision, "packages_collector_not_authoritative") {
		t.Fatalf("non-authoritative packages decision = %+v", decision)
	}
}

func TestEvaluateReachabilityUnknownCoverageReasons(t *testing.T) {
	partial := &models.Snapshot{Facts: models.SnapshotFacts{
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": {Status: models.CollectorStatusPartial, Authoritative: false, CoverageVersion: 1},
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
		},
	}}
	decision := EvaluateReachability(ReachabilityRequest{Snapshot: partial, PackageName: "openssl"})
	if decision.State != models.Unknown || decision.Coverage != models.ReachabilityCoveragePartial || !hasReason(decision, "loaded_libraries_coverage_partial") {
		t.Fatalf("partial decision = %+v", decision)
	}

	missingRaw := &models.Snapshot{Facts: models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
		},
	}}
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: missingRaw, PackageName: "openssl"})
	if decision.State != models.Unknown || decision.Coverage != models.ReachabilityCoverageUnavailable || !hasReason(decision, "loaded_libraries_coverage_unavailable") {
		t.Fatalf("missing raw decision = %+v", decision)
	}
	if decision.HighestStage != models.ReachabilityStagePresent {
		t.Fatalf("missing raw stage = %s, want present", decision.HighestStage)
	}

	legacyVersion := &models.Snapshot{Facts: models.SnapshotFacts{
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 0},
		},
	}}
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: legacyVersion, PackageName: "openssl"})
	if decision.State != models.Unknown || decision.Coverage != models.ReachabilityCoverageUnavailable {
		t.Fatalf("legacy coverage version decision = %+v", decision)
	}

	decision = EvaluateReachability(ReachabilityRequest{PackageName: "openssl"})
	if decision.State != models.Unknown || !hasReason(decision, "missing_snapshot") {
		t.Fatalf("nil snapshot decision = %+v", decision)
	}
	if decision.VerdictVersion != models.ReachabilityVerdictVersion || decision.HighestStage != models.ReachabilityStageDeclared {
		t.Fatalf("nil snapshot metadata = %+v", decision)
	}
}

func TestEvaluateReachabilityNeverRecommendsDowngrade(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 1, 0, 0, time.UTC)
	report := completeLoadedReport()
	report.CollectedAt = now
	snap := reachabilitySnapshot(models.SnapshotFacts{
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": report,
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		},
	})
	decision := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "openssl", Now: now})
	if decision.State != models.NotObserved {
		t.Fatalf("decision = %+v, want not_observed", decision)
	}
	for _, reason := range decision.Reasons {
		if reason == "close_findings" || reason == "downgrade_severity" || reason == "drop_kev" {
			t.Fatalf("unexpected downgrade reason %q", reason)
		}
	}
	if len(decision.EvidenceHashes) != 0 {
		t.Fatalf("negative conclusion must not carry hashes: %v", decision.EvidenceHashes)
	}
}

func TestEvaluateReachabilityStaleEvidenceReturnsUnknown(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	base := func(report models.CollectorReport, snapCollected time.Time, withLib bool) *models.Snapshot {
		facts := models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13"}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": report,
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			},
		}
		if withLib {
			facts.LoadedLibraries = []models.LoadedLibrary{{
				PID: 10, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Provenance: "dpkg_owner",
			}}
		}
		return &models.Snapshot{ID: "snap_stale", CollectedAt: snapCollected, Facts: facts}
	}
	assertStaleUnknown := func(t *testing.T, decision models.ReachabilityDecision) {
		t.Helper()
		if decision.State != models.Unknown {
			t.Fatalf("decision = %+v, want unknown", decision)
		}
		if !hasReason(decision, "stale_loaded_libraries_evidence") {
			t.Fatalf("reasons = %v, want stale_loaded_libraries_evidence", decision.Reasons)
		}
		if hasReason(decision, "not_observed_in_complete_runtime_scope") {
			t.Fatalf("stale evidence produced not_observed: %v", decision.Reasons)
		}
		if len(decision.EvidenceHashes) != 0 {
			t.Fatalf("stale evidence produced hashes: %v", decision.EvidenceHashes)
		}
	}

	report := completeLoadedReport()
	decision := EvaluateReachability(ReachabilityRequest{
		Snapshot: base(report, time.Time{}, false), PackageName: "openssl", PackageVersion: "3.0.13", Now: now,
	})
	assertStaleUnknown(t, decision)

	report.CollectedAt = now.Add(-models.DefaultMaxFreshnessAge - time.Second)
	decision = EvaluateReachability(ReachabilityRequest{
		Snapshot: base(report, time.Time{}, false), PackageName: "openssl", PackageVersion: "3.0.13", Now: now,
	})
	assertStaleUnknown(t, decision)

	report.CollectedAt = now.Add(-time.Minute)
	decision = EvaluateReachability(ReachabilityRequest{
		Snapshot:    base(report, now.Add(-models.DefaultMaxFreshnessAge-time.Second), false),
		PackageName: "openssl", PackageVersion: "3.0.13", Now: now,
	})
	assertStaleUnknown(t, decision)

	report.CollectedAt = now.Add(-models.DefaultMaxFreshnessAge - time.Second)
	decision = EvaluateReachability(ReachabilityRequest{
		Snapshot: base(report, time.Time{}, true), PackageName: "openssl", PackageVersion: "3.0.13", Now: now,
	})
	assertStaleUnknown(t, decision)

	report = completeLoadedReport()
	decision = EvaluateReachability(ReachabilityRequest{
		Snapshot: base(report, time.Time{}, false), PackageName: "openssl", PackageVersion: "3.0.13",
	})
	if decision.State != models.Unknown || !hasReason(decision, "missing_reference_time") {
		t.Fatalf("zero Now with un-aged report = %+v, want unknown/missing_reference_time", decision)
	}
}

func TestEvaluateReachabilityStrictProvenanceVersionDeletedAndProcessIdentity(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	baseLib := models.LoadedLibrary{
		PID: 10, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner",
	}
	cases := []struct {
		name   string
		lib    models.LoadedLibrary
		reason string
	}{
		{"unknown_provenance", func() models.LoadedLibrary { l := baseLib; l.Provenance = "rpm_owner"; return l }(), "unverified_ownership_provenance"},
		{"elf_build_id_only", func() models.LoadedLibrary { l := baseLib; l.Provenance = "elf_build_id"; return l }(), "unverified_ownership_provenance"},
		{"empty_provenance", func() models.LoadedLibrary { l := baseLib; l.Provenance = ""; return l }(), "unverified_ownership_provenance"},
		{"deleted_mapping", func() models.LoadedLibrary { l := baseLib; l.Deleted = true; return l }(), "deleted_library_mapping_unverified"},
		{"version_mismatch", func() models.LoadedLibrary { l := baseLib; l.Version = "3.0.12"; return l }(), "package_version_mismatch_unverified"},
		{"missing_process_start", func() models.LoadedLibrary { l := baseLib; l.ProcessStart = 0; return l }(), "unverified_process_identity"},
		{"missing_pid", func() models.LoadedLibrary { l := baseLib; l.PID = 0; return l }(), "unverified_process_identity"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := completeLoadedReport()
			report.CollectedAt = now
			snap := reachabilitySnapshot(models.SnapshotFacts{
				Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
				LoadedLibraries: []models.LoadedLibrary{tc.lib},
				CollectorReports: map[string]models.CollectorReport{
					"loaded_libraries": report,
					"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				},
			})
			decision := EvaluateReachability(ReachabilityRequest{
				Snapshot: snap, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: now,
			})
			if decision.State != models.Unknown {
				t.Fatalf("state = %s, want unknown (%+v)", decision.State, decision)
			}
			if !hasReason(decision, tc.reason) {
				t.Fatalf("reasons = %v, want %s", decision.Reasons, tc.reason)
			}
			if hasReason(decision, "not_observed_in_complete_runtime_scope") {
				t.Fatalf("rejected match produced not_observed: %v", decision.Reasons)
			}
			if len(decision.EvidenceHashes) != 0 {
				t.Fatalf("rejected match produced hashes: %v", decision.EvidenceHashes)
			}
		})
	}
	for _, provenance := range []string{"elf_build_id+dpkg_owner", "dpkg_owner", "verified_package_owner"} {
		report := completeLoadedReport()
		report.CollectedAt = now
		lib := baseLib
		lib.Provenance = provenance
		snap := reachabilitySnapshot(models.SnapshotFacts{
			Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
			LoadedLibraries: []models.LoadedLibrary{lib},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": report,
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			},
		})
		decision := EvaluateReachability(ReachabilityRequest{
			Snapshot: snap, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: now,
		})
		if decision.State != models.Reachable || decision.HighestStage != models.ReachabilityStageLoaded {
			t.Fatalf("provenance %q decision = %+v, want reachable/loaded", provenance, decision)
		}
	}
}

func TestEvaluateReachabilityExactPIDSocketAndRuntimeIsolation(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	report := completeLoadedReport()
	report.CollectedAt = now
	snap := reachabilitySnapshot(models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
		LoadedLibraries: []models.LoadedLibrary{{
			PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner",
		}},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", Port: 443, PID: 999, Process: "nginx", Public: true},
			{Protocol: "tcp", Port: 8443, PID: 100, Process: "nginx", Public: false},
		},
		Firewall: models.FirewallPosture{Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": report,
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		},
	})
	request := ReachabilityRequest{
		Snapshot: snap, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64",
		Service: "openssl", Ports: []int{443}, Exposed: true, Now: now,
	}
	decision := EvaluateReachability(request)
	if decision.State != models.Reachable || decision.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("unrelated PID/public request elevated decision: %+v", decision)
	}
	if hasReason(decision, "public_exposure_observed") {
		t.Fatalf("exposure claimed from unrelated PID socket: %v", decision.Reasons)
	}

	wrongPID := request
	wrongPID.RuntimeSignals = []models.RuntimeEvent{{PID: 999, Comm: "openssl", RuleID: "reverse-shell", Timestamp: now}}
	if got := EvaluateReachability(wrongPID); got.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("runtime signal from unrelated PID elevated: %+v", got)
	}
	staleEvent := request
	staleEvent.RuntimeSignals = []models.RuntimeEvent{{PID: 100, Comm: "openssl", RuleID: "reverse-shell", Timestamp: now.Add(-48 * time.Hour)}}
	if got := EvaluateReachability(staleEvent); got.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("stale runtime signal elevated: %+v", got)
	}
	recentEvent := request
	recentEvent.RuntimeSignals = []models.RuntimeEvent{{PID: 100, Comm: "openssl", RuleID: "reverse-shell", Timestamp: now.Add(-time.Minute)}}
	if got := EvaluateReachability(recentEvent); got.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("runtime signal without matching process record elevated: %+v", got)
	}
	recycledPID := request
	recycledPID.RuntimeSignals = []models.RuntimeEvent{{PID: 100, Comm: "openssl", RuleID: "reverse-shell", Timestamp: now.Add(-2 * time.Hour)}}
	if got := EvaluateReachability(recycledPID); got.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("two-hour-old recycled-PID runtime signal elevated: %+v", got)
	}
	snap.Facts.Processes = []models.ProcessInfo{{PID: 100, Comm: "nginx"}}
	emptyComm := request
	emptyComm.RuntimeSignals = []models.RuntimeEvent{{PID: 100, Comm: "", RuleID: "reverse-shell", Timestamp: now.Add(-time.Minute)}}
	if got := EvaluateReachability(emptyComm); got.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("empty comm runtime signal elevated: %+v", got)
	}
	wrongComm := request
	wrongComm.RuntimeSignals = []models.RuntimeEvent{{PID: 100, Comm: "bash", RuleID: "reverse-shell", Timestamp: now.Add(-time.Minute)}}
	if got := EvaluateReachability(wrongComm); got.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("mismatched process comm runtime signal elevated: %+v", got)
	}
	matchingComm := request
	matchingComm.RuntimeSignals = []models.RuntimeEvent{{PID: 100, Comm: "nginx", RuleID: "reverse-shell", Timestamp: now.Add(-time.Minute)}}
	if got := EvaluateReachability(matchingComm); got.HighestStage != models.ReachabilityStageRuntimeSignal {
		t.Fatalf("matching process comm runtime signal not elevated: %+v", got)
	}
	snap.Facts.Processes = nil

	snap.Facts.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: 100, Process: "nginx", Public: true}}
	if got := EvaluateReachability(request); got.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("public same-PID socket not elevated: %+v", got)
	}
	snap.Facts.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: 100, Process: "nginx", Public: false}}
	if got := EvaluateReachability(request); got.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("loopback same-PID socket promoted to exposed: %+v", got)
	}
}

func TestEvaluateReachabilityAmbiguousOwnershipBlocksNotObserved(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		lib  models.LoadedLibrary
	}{
		{"empty_package", models.LoadedLibrary{PID: 1, Provenance: "dpkg_owner"}},
		{"elf_build_id", models.LoadedLibrary{PID: 1, PackageName: "curl", Provenance: "elf_build_id"}},
		{"elf_soname_only", models.LoadedLibrary{PID: 1, PackageName: "curl", Provenance: "elf_soname_only"}},
		{"deleted", models.LoadedLibrary{PID: 1, PackageName: "curl", Provenance: "dpkg_owner", Deleted: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loaded := completeLoadedReport()
			loaded.CollectedAt = now
			snap := reachabilitySnapshot(models.SnapshotFacts{
				LoadedLibraries: []models.LoadedLibrary{tc.lib},
				CollectorReports: map[string]models.CollectorReport{
					"loaded_libraries": loaded,
					"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				},
			})
			decision := EvaluateReachability(ReachabilityRequest{Snapshot: snap, PackageName: "openssl", Now: now})
			if decision.State != models.Unknown {
				t.Fatalf("state = %s, want unknown (%+v)", decision.State, decision)
			}
			if !hasReason(decision, "ambiguous_loaded_library_ownership") {
				t.Fatalf("reasons = %v, want ambiguous_loaded_library_ownership", decision.Reasons)
			}
			if hasReason(decision, "not_observed_in_complete_runtime_scope") {
				t.Fatalf("ambiguous ownership returned not_observed: %v", decision.Reasons)
			}
		})
	}
}

func TestEvaluateReachabilityMissingLibraryVersionOrArchIsUnknown(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		lib  models.LoadedLibrary
		arch string
		ver  string
	}{
		{"missing_version", models.LoadedLibrary{PID: 1, ProcessStart: 1, PackageName: "openssl", Architecture: "amd64", Provenance: "dpkg_owner"}, "amd64", "3.0.13"},
		{"missing_arch", models.LoadedLibrary{PID: 1, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Provenance: "dpkg_owner"}, "amd64", "3.0.13"},
		{"missing_arch_no_req_arch", models.LoadedLibrary{PID: 1, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Provenance: "dpkg_owner"}, "arm64", "3.0.13"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loaded := completeLoadedReport()
			loaded.CollectedAt = now
			snap := reachabilitySnapshot(models.SnapshotFacts{
				Packages:        []models.PackageInfo{{Name: "openssl", Version: tc.ver, Arch: tc.arch}},
				LoadedLibraries: []models.LoadedLibrary{tc.lib},
				CollectorReports: map[string]models.CollectorReport{
					"loaded_libraries": loaded,
					"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				},
			})
			decision := EvaluateReachability(ReachabilityRequest{
				Snapshot: snap, PackageName: "openssl", PackageVersion: tc.ver, Architecture: tc.arch, Now: now,
			})
			if decision.State != models.Unknown {
				t.Fatalf("state = %s, want unknown (%+v)", decision.State, decision)
			}
			if len(decision.EvidenceHashes) != 0 {
				t.Fatalf("ambiguous match produced hashes: %v", decision.EvidenceHashes)
			}
		})
	}
}

func TestEvaluateReachabilityFreshnessFutureAndCoverageBounds(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	makeSnap := func(loaded, packages models.CollectorReport, withLib bool) *models.Snapshot {
		facts := models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": loaded,
				"packages":         packages,
			},
		}
		if withLib {
			facts.LoadedLibraries = []models.LoadedLibrary{{
				PID: 1, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner",
			}}
		}
		return reachabilitySnapshot(facts)
	}
	loaded := completeLoadedReport()
	loaded.CollectedAt = now
	packages := models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now}

	future := loaded
	future.CollectedAt = now.Add(models.DefaultMaxClockSkew + time.Second)
	decision := EvaluateReachability(ReachabilityRequest{Snapshot: makeSnap(future, packages, true), PackageName: "openssl", Architecture: "amd64", PackageVersion: "3.0.13", Now: now})
	if decision.State != models.Unknown || !hasReason(decision, "collector_timestamp_in_future") {
		t.Fatalf("future loaded report = %+v, want unknown collector_timestamp_in_future", decision)
	}
	futurePkgs := packages
	futurePkgs.CollectedAt = now.Add(models.DefaultMaxClockSkew + time.Second)
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: makeSnap(loaded, futurePkgs, true), PackageName: "openssl", Architecture: "amd64", PackageVersion: "3.0.13", Now: now})
	if decision.State != models.Unknown || !hasReason(decision, "collector_timestamp_in_future") {
		t.Fatalf("future packages report = %+v, want unknown collector_timestamp_in_future", decision)
	}
	stalePkgs := packages
	stalePkgs.CollectedAt = now.Add(-models.DefaultMaxFreshnessAge - time.Second)
	decision = EvaluateReachability(ReachabilityRequest{Snapshot: makeSnap(loaded, stalePkgs, true), PackageName: "openssl", Architecture: "amd64", PackageVersion: "3.0.13", Now: now})
	if decision.State != models.Unknown || !hasReason(decision, "stale_packages_evidence") {
		t.Fatalf("stale packages report = %+v, want unknown stale_packages_evidence", decision)
	}

	for _, version := range []int{0, models.CurrentCoverageVersion + 1} {
		badLoaded := loaded
		badLoaded.CoverageVersion = version
		decision = EvaluateReachability(ReachabilityRequest{Snapshot: makeSnap(badLoaded, packages, true), PackageName: "openssl", Architecture: "amd64", PackageVersion: "3.0.13", Now: now})
		if decision.State != models.Unknown {
			t.Fatalf("loaded coverage version %d state = %s, want unknown", version, decision.State)
		}
		badPkgs := packages
		badPkgs.CoverageVersion = version
		decision = EvaluateReachability(ReachabilityRequest{Snapshot: makeSnap(loaded, badPkgs, true), PackageName: "openssl", Architecture: "amd64", PackageVersion: "3.0.13", Now: now})
		if decision.State != models.Unknown || !hasReason(decision, reachabilityReasonUnsupportedPkgCover) {
			t.Fatalf("packages coverage version %d decision = %+v, want unknown/unsupported_package_coverage_version", version, decision)
		}
	}
}

func TestEvaluateReachabilitySocketAndFirewallAuthority(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	loaded := completeLoadedReport()
	loaded.CollectedAt = now
	base := func(ports, firewall models.CollectorReport, hasPorts, hasFirewall bool) *models.Snapshot {
		reports := map[string]models.CollectorReport{
			"loaded_libraries": loaded,
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		}
		if hasPorts {
			reports["ports"] = ports
		}
		if hasFirewall {
			reports["firewall"] = firewall
		}
		return reachabilitySnapshot(models.SnapshotFacts{
			Packages:         []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64"}},
			LoadedLibraries:  []models.LoadedLibrary{{PID: 42, ProcessStart: 1, PackageName: "nginx", Version: "1.0", Architecture: "amd64", Provenance: "dpkg_owner"}},
			Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: 42, Process: "nginx", Public: true}},
			Firewall:         models.FirewallPosture{Active: false},
			CollectorReports: reports,
		})
	}
	ports := models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now}
	firewall := models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now}
	req := func(snap *models.Snapshot) ReachabilityRequest {
		return ReachabilityRequest{Snapshot: snap, PackageName: "nginx", PackageVersion: "1.0", Architecture: "amd64", Now: now}
	}

	decision := EvaluateReachability(req(base(ports, firewall, false, false)))
	if decision.HighestStage != models.ReachabilityStageLoaded {
		t.Fatalf("missing ports report stage = %s, want loaded", decision.HighestStage)
	}
	skippedPorts := models.CollectorReport{Status: models.CollectorStatusSkipped, Authoritative: false, CoverageVersion: 1, CollectedAt: now}
	decision = EvaluateReachability(req(base(skippedPorts, firewall, true, true)))
	if decision.HighestStage != models.ReachabilityStageLoaded {
		t.Fatalf("skipped ports report stage = %s, want loaded", decision.HighestStage)
	}
	stalePorts := ports
	stalePorts.CollectedAt = now.Add(-models.DefaultMaxFreshnessAge - time.Second)
	decision = EvaluateReachability(req(base(stalePorts, firewall, true, true)))
	if decision.HighestStage != models.ReachabilityStageLoaded {
		t.Fatalf("stale ports report stage = %s, want loaded", decision.HighestStage)
	}
	decision = EvaluateReachability(req(base(ports, firewall, true, false)))
	if decision.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("missing firewall report stage = %s, want listening", decision.HighestStage)
	}
	partialFirewall := models.CollectorReport{Status: models.CollectorStatusPartial, Authoritative: false, CoverageVersion: 1, CollectedAt: now}
	decision = EvaluateReachability(req(base(ports, partialFirewall, true, true)))
	if decision.HighestStage != models.ReachabilityStageListening {
		t.Fatalf("partial firewall report stage = %s, want listening", decision.HighestStage)
	}
	decision = EvaluateReachability(req(base(ports, firewall, true, true)))
	if decision.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("authoritative ports and firewall stage = %s, want exposed", decision.HighestStage)
	}
}

func TestEvaluateReachabilityRuntimeEventTimestampBounds(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	loaded := completeLoadedReport()
	loaded.CollectedAt = now
	snap := reachabilitySnapshot(models.SnapshotFacts{
		Packages:        []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64"}},
		Processes:       []models.ProcessInfo{{PID: 42, Comm: "nginx"}},
		LoadedLibraries: []models.LoadedLibrary{{PID: 42, ProcessStart: 1, PackageName: "nginx", Version: "1.0", Architecture: "amd64", Provenance: "dpkg_owner"}},
		Ports:           []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: 42, Process: "nginx", Public: true}},
		Firewall:        models.FirewallPosture{Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": loaded,
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		},
	})
	base := ReachabilityRequest{Snapshot: snap, PackageName: "nginx", PackageVersion: "1.0", Architecture: "amd64", Now: now}
	for _, tc := range []struct {
		name      string
		timestamp time.Time
		want      string
	}{
		{"zero_timestamp", time.Time{}, models.ReachabilityStageExposed},
		{"future_beyond_skew", now.Add(models.DefaultMaxClockSkew + time.Second), models.ReachabilityStageExposed},
		{"older_than_freshness", now.Add(-models.DefaultMaxFreshnessAge - time.Second), models.ReachabilityStageExposed},
		{"future_within_skew", now.Add(models.DefaultMaxClockSkew - time.Second), models.ReachabilityStageRuntimeSignal},
		{"within_freshness", now.Add(-models.DefaultMaxFreshnessAge + time.Second), models.ReachabilityStageRuntimeSignal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			req.RuntimeSignals = []models.RuntimeEvent{{PID: 42, Comm: "nginx", RuleID: "reverse-shell", Timestamp: tc.timestamp}}
			decision := EvaluateReachability(req)
			if decision.HighestStage != tc.want {
				t.Fatalf("stage = %s, want %s (%+v)", decision.HighestStage, tc.want, decision)
			}
		})
	}
}

func TestReachabilityUnknownAndNotObservedNeverDowngradeFindingMetadata(t *testing.T) {
	now := time.Now().UTC()
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@3.0.13": {{
			ID:       "OSV-2024-999",
			Summary:  "critical openssl issue",
			Severity: models.SeverityCritical,
			Aliases:  []string{"CVE-2024-9999"},
		}},
	}}
	makeSnap := func(mode string) models.Snapshot {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "web1"},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: 100, Process: "openssl", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			},
		}
		switch mode {
		case "reachable":
			facts.LoadedLibraries = []models.LoadedLibrary{{
				PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner",
			}}
		case "unknown":
			delete(facts.CollectorReports, "loaded_libraries")
		case "not_observed":
		}
		return models.Snapshot{ID: "snap_" + mode, Facts: facts}
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	wantStates := map[string]models.Reachability{
		"reachable":    models.Reachable,
		"unknown":      models.Unknown,
		"not_observed": models.NotObserved,
	}
	for _, mode := range []string{"reachable", "unknown", "not_observed"} {
		snap := makeSnap(mode)
		result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		finding := mustRule(t, result.Findings, RuleCVEPackage)
		if finding.Reachability == nil || finding.Reachability.State != wantStates[mode] {
			t.Fatalf("%s reachability = %+v, want %s", mode, finding.Reachability, wantStates[mode])
		}
		if finding.Status != models.FindingStatusOpen {
			t.Fatalf("%s finding status downgraded: %s", mode, finding.Status)
		}
		if finding.Severity != models.SeverityCritical {
			t.Fatalf("%s finding severity downgraded: %s", mode, finding.Severity)
		}
		if len(finding.CVEIDs) != 1 || finding.CVEIDs[0] != "CVE-2024-9999" {
			t.Fatalf("%s finding CVE applicability changed: %v", mode, finding.CVEIDs)
		}
		finding.KEV = true
		explanation := BuildHostRiskExplanation(GraphHostInput{
			Host:     baseHost(),
			Snapshot: &snap,
			Findings: []models.Finding{finding},
		}, GraphOptions{Now: now})
		if len(explanation.AttackPaths) != 1 {
			t.Fatalf("%s reachability dropped attack path: %+v", mode, explanation.AttackPaths)
		}
		if explanation.AttackPaths[0].Severity != models.SeverityCritical {
			t.Fatalf("%s reachability downgraded path severity: %s", mode, explanation.AttackPaths[0].Severity)
		}
		var cveNode *models.GraphNode
		for i := range explanation.Nodes {
			if explanation.Nodes[i].Kind == models.GraphNodeCVE {
				cveNode = &explanation.Nodes[i]
				break
			}
		}
		if cveNode == nil {
			t.Fatalf("%s reachability dropped CVE node: %+v", mode, explanation.Nodes)
		}
		if cveNode.Metadata["kev"] != true {
			t.Fatalf("%s reachability dropped KEV flag: %+v", mode, cveNode.Metadata)
		}
		if cveNode.Severity != models.SeverityCritical {
			t.Fatalf("%s reachability downgraded CVE severity: %s", mode, cveNode.Severity)
		}
	}
}

func TestEvaluateReachabilityVersionComparisonIsCaseSensitive(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	loaded := completeLoadedReport()
	loaded.CollectedAt = now
	makeSnap := func(libVersion string) *models.Snapshot {
		return reachabilitySnapshot(models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "openssl", Version: "1.0+A", Arch: "amd64"}},
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 10, ProcessStart: 1, PackageName: "openssl", Version: libVersion, Architecture: "amd64", Provenance: "dpkg_owner",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": loaded,
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			},
		})
	}
	match := EvaluateReachability(ReachabilityRequest{
		Snapshot: makeSnap("1.0+A"), PackageName: "openssl", PackageVersion: "1.0+A", Architecture: "amd64", Now: now,
	})
	if match.State != models.Reachable {
		t.Fatalf("exact case version state = %s, want reachable (%+v)", match.State, match)
	}
	mismatch := EvaluateReachability(ReachabilityRequest{
		Snapshot: makeSnap("1.0+a"), PackageName: "openssl", PackageVersion: "1.0+A", Architecture: "amd64", Now: now,
	})
	if mismatch.State != models.Unknown || !hasReason(mismatch, reachabilityReasonVersionMismatch) {
		t.Fatalf("case-mismatched version decision = %+v, want unknown version mismatch", mismatch)
	}
}

func TestReachabilityIndexPackageHasMultipleVersionsCaseSensitive(t *testing.T) {
	idx := newReachabilityIndex(models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "1.0+A", Arch: "amd64"},
			{Name: "openssl", Version: "1.0+a", Arch: "amd64"},
		},
	})
	if !idx.packageHasMultipleVersions("openssl") {
		t.Fatal("case-distinct Debian versions must be treated as multiple installed versions")
	}
}

func TestEvaluateReachabilitySkipsContainerOwnedSocketsForHostLibrary(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	loaded := completeLoadedReport()
	loaded.CollectedAt = now
	packageReport := models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now}
	firewallReport := models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now}
	for _, tc := range []struct {
		name   string
		socket models.ListeningSocket
	}{
		{
			name:   "explicit container identity",
			socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true, ContainerName: "web", ContainerID: "web1234567890"},
		},
		{
			name:   "published container port",
			socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := reachabilitySnapshot(models.SnapshotFacts{
				Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
				LoadedLibraries: []models.LoadedLibrary{{PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner"}},
				Ports:           []models.ListeningSocket{tc.socket},
				Docker: models.DockerPosture{
					Available: true,
					Containers: []models.DockerContainer{{
						ID: "web1234567890", Name: "web", Image: "nginx:1", State: "running",
						Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443, Protocol: "tcp"}},
					}},
				},
				Firewall: models.FirewallPosture{Active: false},
				CollectorReports: map[string]models.CollectorReport{
					"loaded_libraries": loaded,
					"packages":         packageReport,
					"ports":            packageReport,
					"firewall":         firewallReport,
				},
			})
			decision := EvaluateReachability(ReachabilityRequest{
				Snapshot: snap, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64",
				Service: "openssl", Now: now,
			})
			if decision.State != models.Reachable || decision.HighestStage != models.ReachabilityStageLoaded {
				t.Fatalf("container socket elevated host library reachability: %+v", decision)
			}
			if hasReason(decision, "listening_socket_observed") || hasReason(decision, "public_exposure_observed") {
				t.Fatalf("container socket produced host socket reasons: %v", decision.Reasons)
			}
		})
	}
}
