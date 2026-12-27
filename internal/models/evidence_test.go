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

func validCryptoEvidenceFixture() *CryptoAssetEvidence {
	return &CryptoAssetEvidence{
		LoadedLibs: []LoadedCryptoLibrary{{
			Library:      "libcrypto",
			Path:         "/usr/lib/x86_64-linux-gnu/libcrypto.so.3.0.13",
			Device:       "08:01",
			Inode:        12345,
			NamespaceID:  "mnt:[4026531840]",
			Version:      "3.0.13",
			Provenance:   "dpkg_owner",
			ProcessCount: 2,
			SamplePIDs:   []int{10, 20},
			SampleComms:  []string{"nginx", "ssh"},
		}},
		TrustAnchors: []CATrustAnchor{{
			SourcePath:    "/etc/ssl/certs/ca-certificates.crt",
			Subject:       "CN=Test CA",
			Issuer:        "CN=Test CA",
			SHA256:        strings.Repeat("a", 64),
			DaysRemaining: 30,
			PublicKeyBits: 256,
			IsCA:          true,
		}},
		TrustAnchorTotal: 1,
	}
}

func TestValidateSnapshotEvidenceCryptoAssetsValid(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	snap := validEvidenceSnapshot(now)
	snap.Facts.CryptoAssets = validCryptoEvidenceFixture()
	result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if !result.Valid || len(result.Issues) != 0 {
		t.Fatalf("valid crypto assets rejected: %+v", result)
	}

	deleted := validCryptoEvidenceFixture()
	deleted.LoadedLibs[0] = LoadedCryptoLibrary{
		Library:      "libssl",
		Path:         "/usr/lib/libssl.so.3",
		ProcessCount: 1,
		SamplePIDs:   []int{99},
		Deleted:      true,
		Provenance:   "unknown",
	}
	deleted.TrustAnchors = nil
	deleted.TrustAnchorTotal = 0
	deleted.TrustAnchorsTruncated = true
	snap.Facts.CryptoAssets = deleted
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if !result.Valid || len(result.Issues) != 0 {
		t.Fatalf("deleted library and truncated anchors rejected: %+v", result)
	}
}

func TestValidateSnapshotEvidenceCryptoAssetsLimitsAndBytes(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	base := validCryptoEvidenceFixture()

	tooManyLibs := validCryptoEvidenceFixture()
	for i := 0; i < MaxCryptoLoadedLibs+1; i++ {
		tooManyLibs.LoadedLibs = append(tooManyLibs.LoadedLibs, base.LoadedLibs[0])
	}
	tooManyLibs.LoadedLibs = tooManyLibs.LoadedLibs[1:]
	snap := validEvidenceSnapshot(now)
	snap.Facts.CryptoAssets = tooManyLibs
	result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if result.Valid || !hasEvidenceIssue(result, "crypto_assets_loaded_libs_limit_exceeded") {
		t.Fatalf("loaded libs limit result = %+v", result)
	}

	tooManyAnchors := validCryptoEvidenceFixture()
	for i := 0; i < MaxCryptoTrustAnchors+1; i++ {
		tooManyAnchors.TrustAnchors = append(tooManyAnchors.TrustAnchors, base.TrustAnchors[0])
	}
	tooManyAnchors.TrustAnchors = tooManyAnchors.TrustAnchors[1:]
	tooManyAnchors.TrustAnchorTotal = len(tooManyAnchors.TrustAnchors)
	snap.Facts.CryptoAssets = tooManyAnchors
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if result.Valid || !hasEvidenceIssue(result, "crypto_assets_trust_anchors_limit_exceeded") {
		t.Fatalf("trust anchors limit result = %+v", result)
	}

	oversized := validCryptoEvidenceFixture()
	oversized.LoadedLibs[0].Path = "/" + strings.Repeat("a", MaxCryptoAssetsJSONBytes)
	snap.Facts.CryptoAssets = oversized
	result = ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
	if result.Valid || !hasEvidenceIssue(result, "crypto_assets_bytes_exceeded") {
		t.Fatalf("oversized result = %+v", result)
	}
}

func TestValidateSnapshotEvidenceInvalidCryptoAssets(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	mutate := map[string]func(*CryptoAssetEvidence){
		"invalid library":    func(c *CryptoAssetEvidence) { c.LoadedLibs[0].Library = "libfoo" },
		"empty path":         func(c *CryptoAssetEvidence) { c.LoadedLibs[0].Path = "" },
		"control path":       func(c *CryptoAssetEvidence) { c.LoadedLibs[0].Path = "/usr/lib/\nlibssl.so.3" },
		"overlong path":      func(c *CryptoAssetEvidence) { c.LoadedLibs[0].Path = "/" + strings.Repeat("a", 5000) },
		"control device":     func(c *CryptoAssetEvidence) { c.LoadedLibs[0].Device = "08:\x0101" },
		"control namespace":  func(c *CryptoAssetEvidence) { c.LoadedLibs[0].NamespaceID = "mnt:\x01" },
		"overlong version":   func(c *CryptoAssetEvidence) { c.LoadedLibs[0].Version = strings.Repeat("v", 300) },
		"zero process count": func(c *CryptoAssetEvidence) { c.LoadedLibs[0].ProcessCount = 0; c.LoadedLibs[0].SamplePIDs = nil },
		"too many sample pids": func(c *CryptoAssetEvidence) {
			c.LoadedLibs[0].ProcessCount = 10
			c.LoadedLibs[0].SamplePIDs = []int{1, 2, 3, 4, 5, 6, 7, 8, 9}
		},
		"too many sample comms": func(c *CryptoAssetEvidence) {
			c.LoadedLibs[0].SampleComms = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
		},
		"sample pids exceed proc": func(c *CryptoAssetEvidence) {
			c.LoadedLibs[0].ProcessCount = 1
			c.LoadedLibs[0].SamplePIDs = []int{1, 2}
		},
		"non positive pid":   func(c *CryptoAssetEvidence) { c.LoadedLibs[0].SamplePIDs = []int{0} },
		"invalid provenance": func(c *CryptoAssetEvidence) { c.LoadedLibs[0].Provenance = "guessed" },
		"deleted with version": func(c *CryptoAssetEvidence) {
			c.LoadedLibs[0].Deleted = true
			c.LoadedLibs[0].Provenance = "unknown"
			c.LoadedLibs[0].Version = "3.0"
		},
		"deleted with dpkg provenance": func(c *CryptoAssetEvidence) {
			c.LoadedLibs[0].Deleted = true
			c.LoadedLibs[0].Version = ""
		},
		"total below anchors":      func(c *CryptoAssetEvidence) { c.TrustAnchorTotal = 0 },
		"total above without flag": func(c *CryptoAssetEvidence) { c.TrustAnchorTotal = 2 },
		"invalid sha length":       func(c *CryptoAssetEvidence) { c.TrustAnchors[0].SHA256 = strings.Repeat("a", 63) },
		"invalid sha uppercase":    func(c *CryptoAssetEvidence) { c.TrustAnchors[0].SHA256 = strings.Repeat("A", 64) },
		"invalid sha hex":          func(c *CryptoAssetEvidence) { c.TrustAnchors[0].SHA256 = strings.Repeat("g", 64) },
		"negative key bits":        func(c *CryptoAssetEvidence) { c.TrustAnchors[0].PublicKeyBits = -1 },
		"empty source path":        func(c *CryptoAssetEvidence) { c.TrustAnchors[0].SourcePath = "" },
		"empty subject":            func(c *CryptoAssetEvidence) { c.TrustAnchors[0].Subject = "   " },
		"control issuer":           func(c *CryptoAssetEvidence) { c.TrustAnchors[0].Issuer = "CN=\x01" },
		"overlong subject":         func(c *CryptoAssetEvidence) { c.TrustAnchors[0].Subject = strings.Repeat("s", 2000) },
		"control public key algo":  func(c *CryptoAssetEvidence) { c.TrustAnchors[0].PublicKeyAlgo = "ECDSA\x01" },
		"overlong public key algo": func(c *CryptoAssetEvidence) { c.TrustAnchors[0].PublicKeyAlgo = strings.Repeat("a", 129) },
		"control signature algo":   func(c *CryptoAssetEvidence) { c.TrustAnchors[0].SignatureAlgo = "SHA256-RSA\x00" },
		"overlong signature algo":  func(c *CryptoAssetEvidence) { c.TrustAnchors[0].SignatureAlgo = strings.Repeat("s", 129) },
	}
	for name, fn := range mutate {
		t.Run(name, func(t *testing.T) {
			snap := validEvidenceSnapshot(now)
			crypto := validCryptoEvidenceFixture()
			fn(crypto)
			snap.Facts.CryptoAssets = crypto
			result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute)))
			if result.Valid || !hasEvidenceIssue(result, "invalid_crypto_asset") {
				t.Fatalf("result = %+v, want invalid_crypto_asset", result)
			}
		})
	}

	snap := validEvidenceSnapshot(now)
	truncated := validCryptoEvidenceFixture()
	truncated.TrustAnchorTotal = 5
	truncated.TrustAnchorsTruncated = true
	snap.Facts.CryptoAssets = truncated
	if result := ValidateSnapshotEvidence(snap, validEvidenceOptions(now, now.Add(-5*time.Minute))); !result.Valid {
		t.Fatalf("truncated total rejected: %+v", result)
	}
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
