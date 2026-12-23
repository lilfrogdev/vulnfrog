package models

import (
	"strings"
	"testing"
	"time"
)

func validEvidenceSnapshot(now time.Time) Snapshot {
	started := now.Add(-2 * time.Minute)
	collected := now.Add(-time.Minute)
	return Snapshot{
		ID: "snap_1",
		Facts: SnapshotFacts{
			EvidenceEpoch:  "epoch-1",
			CollectionMode: CollectionModeStandard,
			LoadedLibraries: []LoadedLibrary{{
				PID:          100,
				Device:       "8:1",
				Inode:        42,
				BuildID:      "build-abc",
				SONAME:       "libssl.so.3",
				PackageName:  "openssl",
				Version:      "3.0.13",
				Architecture: "amd64",
				Provenance:   "dpkg_owner",
			}},
			CollectorReports: map[string]CollectorReport{
				"packages": {
					Status:          CollectorStatusComplete,
					StartedAt:       started,
					CollectedAt:     collected,
					Authoritative:   true,
					CoverageVersion: CurrentCoverageVersion,
				},
				"loaded_libraries": {
					Status:          CollectorStatusComplete,
					StartedAt:       started,
					CollectedAt:     collected,
					Authoritative:   true,
					CoverageVersion: CurrentCoverageVersion,
				},
			},
		},
	}
}

func validEvidenceOptions(now time.Time, minStarted time.Time) EvidenceValidationOptions {
	return EvidenceValidationOptions{
		Now:                now,
		RequiredCollectors: []string{"packages", "loaded_libraries"},
		ExpectedEpoch:      "epoch-1",
		MinStartedAt:       minStarted,
		MaxClockSkew:       DefaultMaxClockSkew,
		MaxFreshnessAge:    DefaultMaxFreshnessAge,
		RequireRawReports:  true,
		RequireCoverageVer: CurrentCoverageVersion,
		DisallowTruncated:  true,
	}
}

func hasEvidenceIssue(result EvidenceValidationResult, code string) bool {
	for _, issue := range result.Issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}

func TestValidateSnapshotEvidenceValidPostDeployment(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if !result.Valid || len(result.Issues) != 0 {
		t.Fatalf("result = %+v, want valid without issues", result)
	}
}

func TestValidateSnapshotEvidenceLegacySnapshotWithoutRawReports(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	snap.Facts.CollectorReports = nil
	snap.Facts.Collectors = []CollectorStatus{{Name: "packages", OK: true}, {Name: "loaded_libraries", OK: true}}
	opts := EvidenceValidationOptions{Now: now, RequiredCollectors: []string{"packages"}}
	result := ValidateSnapshotEvidence(snap, opts)
	if !result.Valid {
		t.Fatalf("legacy snapshot with collector statuses rejected: %+v", result)
	}
	opts.RequireRawReports = true
	result = ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "missing_raw_collector_report") {
		t.Fatalf("missing raw report result = %+v", result)
	}
}

func TestValidateSnapshotEvidencePreDeploymentStartedAtFails(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	boundary := now.Add(-10 * time.Minute)
	report := snap.Facts.CollectorReports["packages"]
	report.StartedAt = boundary.Add(-DefaultMaxClockSkew - time.Second)
	snap.Facts.CollectorReports["packages"] = report
	result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, boundary))
	if result.Valid || !hasEvidenceIssue(result, "started_before_boundary") {
		t.Fatalf("result = %+v, want started_before_boundary", result)
	}
	report.StartedAt = boundary.Add(-DefaultMaxClockSkew + time.Second)
	snap.Facts.CollectorReports["packages"] = report
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, boundary))
	if !result.Valid {
		t.Fatalf("started_at within clock skew rejected: %+v", result)
	}
}

func TestValidateSnapshotEvidenceTruncatedFails(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	report := snap.Facts.CollectorReports["loaded_libraries"]
	report.Truncated = true
	snap.Facts.CollectorReports["loaded_libraries"] = report
	opts := validEvidenceOptions(now, now.Add(-5*time.Minute))
	result := ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "collector_truncated") {
		t.Fatalf("truncated result = %+v, want collector_truncated", result)
	}
	opts.DisallowTruncated = false
	result = ValidateSnapshotEvidence(snap, opts)
	if !result.Valid {
		t.Fatalf("truncated allowed result = %+v, want valid", result)
	}
}

func TestValidateSnapshotEvidenceCoverageVersion(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	report := snap.Facts.CollectorReports["packages"]
	report.CoverageVersion = 0
	snap.Facts.CollectorReports["packages"] = report
	result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if result.Valid || !hasEvidenceIssue(result, "unsupported_coverage_version") {
		t.Fatalf("result = %+v, want unsupported_coverage_version", result)
	}
	report.CoverageVersion = CurrentCoverageVersion + 1
	snap.Facts.CollectorReports["packages"] = report
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if result.Valid || !hasEvidenceIssue(result, "unsupported_coverage_version") {
		t.Fatalf("unknown future coverage version result = %+v, want unsupported_coverage_version", result)
	}
	report.CoverageVersion = CurrentCoverageVersion
	snap.Facts.CollectorReports["packages"] = report
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if !result.Valid {
		t.Fatalf("current coverage version rejected: %+v", result)
	}
}

func TestValidateSnapshotEvidenceZeroClockSkewRejectsFuture(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	report := snap.Facts.CollectorReports["packages"]
	report.StartedAt = now.Add(-time.Minute)
	report.CollectedAt = now.Add(time.Second)
	snap.Facts.CollectorReports["packages"] = report
	opts := validEvidenceOptions(now, now.Add(-time.Hour))
	opts.MaxClockSkew = 0
	result := ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "collected_at_in_future") {
		t.Fatalf("zero-skew future result = %+v, want collected_at_in_future", result)
	}
	report.CollectedAt = now
	report.StartedAt = now.Add(time.Second)
	snap.Facts.CollectorReports["packages"] = report
	result = ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "started_at_in_future") {
		t.Fatalf("zero-skew started future result = %+v, want started_at_in_future", result)
	}
}

func TestStrictVerificationOptionsRejectsPreDeploymentAndMissingEvidence(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	boundary := now.Add(-10 * time.Minute)
	opts := StrictVerificationOptions(now, []string{"packages", "loaded_libraries"}, "epoch-1", boundary)
	if !opts.RequireRawReports || !opts.DisallowTruncated || !opts.StrictVerification ||
		opts.RequireCoverageVer != CurrentCoverageVersion || opts.MaxCoverageVer != CurrentCoverageVersion {
		t.Fatalf("strict options = %+v", opts)
	}

	snap := validEvidenceSnapshot(now)
	result := ValidateSnapshotEvidence(snap, opts)
	if !result.Valid {
		t.Fatalf("valid snapshot rejected by strict options: %+v", result)
	}

	// Non-strict mode tolerates clock skew at the deployment boundary; strict mode does not.
	report := snap.Facts.CollectorReports["packages"]
	report.StartedAt = boundary.Add(-DefaultMaxClockSkew + time.Second)
	snap.Facts.CollectorReports["packages"] = report
	if result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, boundary)); !result.Valid {
		t.Fatalf("non-strict skew result = %+v, want valid", result)
	}
	result = ValidateSnapshotEvidence(snap, StrictVerificationOptions(now, []string{"packages", "loaded_libraries"}, "epoch-1", boundary))
	if result.Valid || !hasEvidenceIssue(result, "started_before_boundary") {
		t.Fatalf("strict pre-deployment result = %+v, want started_before_boundary", result)
	}

	snap = validEvidenceSnapshot(now)
	report = snap.Facts.CollectorReports["loaded_libraries"]
	report.CollectedAt = time.Time{}
	snap.Facts.CollectorReports["loaded_libraries"] = report
	result = ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "missing_collected_at") {
		t.Fatalf("strict missing collected_at result = %+v", result)
	}

	snap = validEvidenceSnapshot(now)
	delete(snap.Facts.CollectorReports, "packages")
	result = ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "missing_raw_collector_report") {
		t.Fatalf("strict missing raw report result = %+v", result)
	}

	snap = validEvidenceSnapshot(now)
	report = snap.Facts.CollectorReports["packages"]
	report.Status = CollectorStatusPartial
	report.Authoritative = false
	report.Truncated = true
	snap.Facts.CollectorReports["packages"] = report
	result = ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "collector_not_authoritative") || !hasEvidenceIssue(result, "collector_truncated") {
		t.Fatalf("strict partial result = %+v", result)
	}

	snap = validEvidenceSnapshot(now)
	snap.Facts.EvidenceEpoch = ""
	result = ValidateSnapshotEvidence(snap, StrictVerificationOptions(now, []string{"packages", "loaded_libraries"}, "", boundary))
	if result.Valid || !hasEvidenceIssue(result, "missing_expected_epoch") {
		t.Fatalf("strict missing expected epoch result = %+v", result)
	}
	result = ValidateSnapshotEvidence(snap, StrictVerificationOptions(now, []string{"packages", "loaded_libraries"}, "epoch-1", boundary))
	if result.Valid || !hasEvidenceIssue(result, "evidence_epoch_mismatch") {
		t.Fatalf("strict epoch mismatch result = %+v", result)
	}
}

func TestValidateSnapshotEvidenceFreshnessAndFutureSkew(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	report := snap.Facts.CollectorReports["packages"]
	report.CollectedAt = now.Add(-DefaultMaxFreshnessAge - time.Second)
	snap.Facts.CollectorReports["packages"] = report
	result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-time.Hour)))
	if result.Valid || !hasEvidenceIssue(result, "stale_collector_evidence") {
		t.Fatalf("stale result = %+v, want stale_collector_evidence", result)
	}

	snap = validEvidenceSnapshot(now)
	report = snap.Facts.CollectorReports["packages"]
	report.StartedAt = now.Add(-time.Minute)
	report.CollectedAt = now.Add(DefaultMaxClockSkew + time.Second)
	snap.Facts.CollectorReports["packages"] = report
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-time.Hour)))
	if result.Valid || !hasEvidenceIssue(result, "collected_at_in_future") {
		t.Fatalf("future result = %+v, want collected_at_in_future", result)
	}

	report.CollectedAt = now.Add(DefaultMaxClockSkew - time.Second)
	snap.Facts.CollectorReports["packages"] = report
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-time.Hour)))
	if !result.Valid {
		t.Fatalf("future within skew rejected: %+v", result)
	}
}

func TestValidateSnapshotEvidenceInvertedTimestamps(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	report := snap.Facts.CollectorReports["packages"]
	report.StartedAt = now.Add(-time.Minute)
	report.CollectedAt = now.Add(-2 * time.Minute)
	snap.Facts.CollectorReports["packages"] = report
	result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-time.Hour)))
	if result.Valid || !hasEvidenceIssue(result, "inverted_collector_timestamps") {
		t.Fatalf("result = %+v, want inverted_collector_timestamps", result)
	}
}

func TestValidateSnapshotEvidenceEpoch(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	snap.Facts.EvidenceEpoch = "bad epoch"
	opts := validEvidenceOptions(now, now.Add(-5*time.Minute))
	opts.ExpectedEpoch = ""
	result := ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "invalid_evidence_epoch") {
		t.Fatalf("invalid epoch result = %+v", result)
	}
	if hasEvidenceIssue(result, "evidence_epoch_mismatch") {
		t.Fatalf("invalid epoch should not report mismatch: %+v", result)
	}

	snap = validEvidenceSnapshot(now)
	snap.Facts.EvidenceEpoch = "epoch-2"
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if result.Valid || !hasEvidenceIssue(result, "evidence_epoch_mismatch") {
		t.Fatalf("mismatched epoch result = %+v", result)
	}

	validEpochs := []string{"a", "epoch-1", "with/slash:+tilde", strings.Repeat("x", MaxEvidenceEpochLen)}
	for _, epoch := range validEpochs {
		if !ValidEvidenceEpoch(epoch) {
			t.Fatalf("ValidEvidenceEpoch(%q) = false, want true", epoch)
		}
	}
	invalidEpochs := []string{"", strings.Repeat("x", MaxEvidenceEpochLen+1), "has space", "tab\there", "newline\nhere", "non-ascii-\u00e9", "\x7f"}
	for _, epoch := range invalidEpochs {
		if ValidEvidenceEpoch(epoch) {
			t.Fatalf("ValidEvidenceEpoch(%q) = true, want false", epoch)
		}
	}
}

func TestValidateSnapshotEvidenceStrictVerificationInvariants(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	base := StrictVerificationOptions(now, []string{"packages", "loaded_libraries"}, "epoch-1", now.Add(-5*time.Minute))
	if result := ValidateSnapshotEvidence(validEvidenceSnapshot(now), base); !result.Valid {
		t.Fatalf("valid strict snapshot rejected: %+v", result)
	}

	opts := base
	opts.Now = time.Time{}
	result := ValidateSnapshotEvidence(validEvidenceSnapshot(now), opts)
	if result.Valid || !hasEvidenceIssue(result, "missing_reference_time") {
		t.Fatalf("zero strict Now result = %+v, want missing_reference_time", result)
	}

	opts = base
	opts.MaxFreshnessAge = 0
	result = ValidateSnapshotEvidence(validEvidenceSnapshot(now), opts)
	if result.Valid || !hasEvidenceIssue(result, "invalid_freshness_budget") {
		t.Fatalf("zero strict freshness budget result = %+v, want invalid_freshness_budget", result)
	}
	opts.MaxFreshnessAge = -time.Minute
	result = ValidateSnapshotEvidence(validEvidenceSnapshot(now), opts)
	if result.Valid || !hasEvidenceIssue(result, "invalid_freshness_budget") {
		t.Fatalf("negative strict freshness budget result = %+v, want invalid_freshness_budget", result)
	}

	opts = base
	opts.RequiredCollectors = nil
	result = ValidateSnapshotEvidence(validEvidenceSnapshot(now), opts)
	if result.Valid || !hasEvidenceIssue(result, "missing_required_collectors") {
		t.Fatalf("empty strict required collectors result = %+v, want missing_required_collectors", result)
	}

	snap := validEvidenceSnapshot(now)
	for name, report := range snap.Facts.CollectorReports {
		report.CoverageVersion = CurrentCoverageVersion + 1
		snap.Facts.CollectorReports[name] = report
	}
	opts = base
	opts.MaxCoverageVer = CurrentCoverageVersion + 1
	result = ValidateSnapshotEvidence(snap, opts)
	if result.Valid || !hasEvidenceIssue(result, "unsupported_coverage_version") {
		t.Fatalf("strict MaxCoverageVer beyond current result = %+v, want unsupported_coverage_version", result)
	}
}

func TestValidateSnapshotEvidenceLoadedLibraryLimits(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	snap.Facts.LoadedLibraries = make([]LoadedLibrary, MaxLoadedLibraries+1)
	for i := range snap.Facts.LoadedLibraries {
		snap.Facts.LoadedLibraries[i] = LoadedLibrary{PID: i + 1, Provenance: "dpkg_owner"}
	}
	result := ValidateSnapshotEvidence(snap, EvidenceValidationOptions{Now: now})
	if result.Valid || !hasEvidenceIssue(result, "loaded_libraries_limit_exceeded") {
		t.Fatalf("count limit result = %+v", result)
	}

	snap = validEvidenceSnapshot(now)
	large := strings.Repeat("\u754c", 256)
	build := strings.Repeat("\u754c", 128)
	snap.Facts.LoadedLibraries = make([]LoadedLibrary, MaxLoadedLibraries)
	for i := range snap.Facts.LoadedLibraries {
		snap.Facts.LoadedLibraries[i] = LoadedLibrary{
			PID:         i + 1,
			BuildID:     build,
			SONAME:      large,
			PackageName: large,
			Provenance:  build,
		}
	}
	result = ValidateSnapshotEvidence(snap, EvidenceValidationOptions{Now: now})
	if result.Valid || !hasEvidenceIssue(result, "loaded_libraries_bytes_exceeded") {
		t.Fatalf("byte limit result = %+v", result)
	}
	if hasEvidenceIssue(result, "loaded_libraries_limit_exceeded") {
		t.Fatalf("byte limit snapshot should not hit count limit: %+v", result)
	}

	snap = validEvidenceSnapshot(now)
	snap.Facts.LoadedLibraries[0].PID = 0
	result = ValidateSnapshotEvidence(snap, EvidenceValidationOptions{Now: now})
	if result.Valid || !hasEvidenceIssue(result, "invalid_loaded_library") {
		t.Fatalf("pid validation result = %+v", result)
	}
}
