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

func TestFreshnessWindowClockBoundaries(t *testing.T) {
	now := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	ingest := now.Add(-4 * time.Minute)
	for _, w := range []FreshnessWindow{
		NewFreshnessWindow(now, ingest, 0, -1),
		NewFreshnessWindow(ingest, now, -1, 0),
	} {
		if w.MaxAge != DefaultMaxFreshnessAge || w.MaxClockSkew != DefaultMaxClockSkew || w.EffectiveNow() != now || w.Age(ingest) != 4*time.Minute {
			t.Fatalf("unexpected window %+v, age=%s", w, w.Age(ingest))
		}
		for _, tc := range []struct {
			at            time.Time
			fresh, skewed bool
		}{
			{now.Add(-DefaultMaxFreshnessAge), true, false},
			{now.Add(-DefaultMaxFreshnessAge - time.Nanosecond), false, false},
			{ingest.Add(DefaultMaxClockSkew), true, false},
			{ingest.Add(DefaultMaxClockSkew + time.Nanosecond), false, true},
			{time.Time{}, false, false},
		} {
			fresh, reason := w.ValidateTimestamp(tc.at)
			if fresh != tc.fresh || w.IsFresh(tc.at) != tc.fresh || w.IsFutureSkewed(tc.at) != tc.skewed || (reason == "") != fresh {
				t.Fatalf("window=%+v at=%v: fresh=%t reason=%q skewed=%t", w, tc.at, fresh, reason, w.IsFutureSkewed(tc.at))
			}
		}
	}
	for _, w := range []FreshnessWindow{{}, NewFreshnessWindow(now, time.Time{}, 0, 0), NewFreshnessWindow(time.Time{}, now, 0, 0)} {
		if w.IsFresh(now) {
			t.Fatalf("missing clock accepted: %+v", w)
		}
	}
	if w := NewFreshnessWindow(now, ingest, 2*time.Minute, time.Second); w.Age(now.Add(time.Minute)) != 0 {
		t.Fatalf("future age = %s, want 0", w.Age(now.Add(time.Minute)))
	}
}

func TestEvidenceAuthorityDualClockAndReportRequirements(t *testing.T) {
	now := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	ingest := now.Add(-3 * time.Minute)
	window := NewFreshnessWindow(now, ingest, 10*time.Minute, time.Minute)
	opts := CollectorAuthorityOptions{RequireSchemaVer: CurrentEvidenceSchemaVersion, RequiredCapability: CapabilityProcessExeInspection}
	valid := CollectorReport{
		Status: CollectorStatusComplete, Authoritative: true, CoverageVersion: CurrentCoverageVersion,
		SchemaVersion: CurrentEvidenceSchemaVersion, Capabilities: []string{CapabilityProcessExeInspection},
		StartedAt: ingest.Add(-time.Minute), CollectedAt: ingest,
		Observation: &Observation{State: ObservationStatePresent, ObservedAt: &ingest},
	}
	facts := SnapshotFacts{
		EvidenceSchemaVersion: CurrentEvidenceSchemaVersion, AgentCapabilities: []string{CapabilityEvidenceCoverageV1},
		CollectorReports: map[string]CollectorReport{"processes": valid},
	}
	eval := func() EvidenceAuthority { return EvaluateEvidenceAuthority(facts, "processes", window, opts) }
	a := eval()
	if !a.IsTrustworthy() || !a.HasCapability(CapabilityProcessExeInspection) || !a.HasCapability(CapabilityEvidenceCoverageV1) ||
		a.HasCapability("") || a.HasCapability("other") || a.SchemaVersion != CurrentEvidenceSchemaVersion || a.Collector != "processes" {
		t.Fatalf("complete authority: %+v", a)
	}
	if (EvidenceAuthority{}).IsTrustworthy() || EvaluateEvidenceAuthority(facts, "missing", window, opts).IsTrustworthy() ||
		EvaluateEvidenceAuthority(facts, "processes", FreshnessWindow{}, opts).IsTrustworthy() {
		t.Fatal("missing report or clocks established authority")
	}
	stale := now.Add(-11 * time.Minute)
	for _, tc := range []struct {
		name, reason string
		change       func(*CollectorReport)
	}{
		{"stale at reference", ObservationReasonStale, func(r *CollectorReport) { r.StartedAt = stale }},
		{"future at ingest", ObservationReasonStale, func(r *CollectorReport) { r.CollectedAt = now }},
		{"missing collection time", ObservationReasonStale, func(r *CollectorReport) { r.CollectedAt = time.Time{} }},
		{"inverted timestamps", ObservationReasonStale, func(r *CollectorReport) { r.StartedAt = ingest.Add(time.Second) }},
		{"observation future at ingest", ObservationReasonStale, func(r *CollectorReport) { r.Observation.ObservedAt = &now }},
		{"stale observation", ObservationReasonStale, func(r *CollectorReport) { r.Observation.ObservedAt = &stale }},
		{"missing observation time", ObservationReasonStale, func(r *CollectorReport) { r.Observation.ObservedAt = nil }},
		{"carried detail", ObservationReasonStale, func(r *CollectorReport) { r.Observation.Detail = CarriedInventoryDetailPrefix }},
		{"unknown observation", ObservationReasonDenied, func(r *CollectorReport) {
			r.Observation.State, r.Observation.Reason = ObservationStateUnknown, ObservationReasonDenied
		}},
		{"truncated", ObservationReasonTruncated, func(r *CollectorReport) { r.Truncated = true }},
		{"incomplete", ObservationReasonPartial, func(r *CollectorReport) { r.Status = CollectorStatusPartial }},
		{"not authoritative", ObservationReasonPartial, func(r *CollectorReport) { r.Authoritative = false }},
		{"error", ObservationReasonPartial, func(r *CollectorReport) { r.Error = "unreadable" }},
		{"missing coverage", ObservationReasonPartial, func(r *CollectorReport) { r.CoverageVersion = 0 }},
		{"missing capability", ObservationReasonSkipped, func(r *CollectorReport) { r.Capabilities = nil }},
		{"report below floor", ObservationReasonLegacyAgent, func(r *CollectorReport) { r.SchemaVersion-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, obs := valid, *valid.Observation
			rep.Observation = &obs
			tc.change(&rep)
			facts.CollectorReports["processes"] = rep
			got := eval()
			if got.IsTrustworthy() || got.Authoritative || got.Reason != tc.reason || got.Truncated != rep.Truncated ||
				got.Carried != rep.Observation.IsCarriedInventory() || (tc.reason == ObservationReasonStale && got.Fresh) {
				t.Fatalf("invalid report: %+v", got)
			}
		})
	}
	facts.CollectorReports["processes"] = valid
	opts.CarriedCollectors = map[string]bool{"processes": true}
	if got := eval(); !got.Carried || got.Fresh || got.IsTrustworthy() {
		t.Fatalf("carried report: %+v", got)
	}
	opts.CarriedCollectors = nil
	facts.EvidenceSchemaVersion--
	if got := eval(); got.IsTrustworthy() || got.Reason != ObservationReasonLegacyAgent {
		t.Fatalf("legacy snapshot: %+v", got)
	}
	facts.EvidenceSchemaVersion = CurrentEvidenceSchemaVersion
	facts.CollectorReports["processes"] = func() CollectorReport {
		rep := valid
		rep.Capabilities = []string{"bad capability"}
		return rep
	}()
	if got := eval(); got.IsTrustworthy() || got.Reason != ObservationReasonPartial || len(got.Capabilities) != 0 {
		t.Fatalf("invalid capabilities: %+v", got)
	}
	facts.CollectorReports["processes"] = valid
	opts.MaxFreshnessAge = 2 * time.Minute
	if got := eval(); got.IsTrustworthy() || got.Reason != ObservationReasonStale {
		t.Fatalf("tighter option max age: %+v", got)
	}
	opts.MaxFreshnessAge = 0
	obsAt := ingest.Add(2 * time.Second)
	repWithSkew := valid
	repWithSkew.CollectedAt = obsAt
	repWithSkew.Observation = &Observation{State: ObservationStatePresent, ObservedAt: &obsAt}
	facts.CollectorReports["processes"] = repWithSkew
	if got := eval(); !got.IsTrustworthy() {
		t.Fatalf("skew within window: %+v", got)
	}
	opts.MaxClockSkew = time.Nanosecond
	if got := eval(); got.IsTrustworthy() || got.Reason != ObservationReasonStale {
		t.Fatalf("tighter option skew: %+v", got)
	}
}

func TestCarriedInventoryCannotEstablishAuthority(t *testing.T) {
	now := time.Now().UTC()
	snap := validEvidenceSnapshot(now)
	opts := validEvidenceOptions(now, now.Add(-3*time.Minute))
	for _, detail := range []string{"", CarriedInventoryDetailPrefix, FormatCarriedInventoryDetail("older", now.Add(-time.Hour))} {
		rep := snap.Facts.CollectorReports["packages"]
		rep.Observation = &Observation{State: ObservationStateAbsent, SchemaVersion: CurrentObservationSchemaVersion, ObservedAt: &now, Detail: detail}
		snap.Facts.CollectorReports["packages"] = rep
		want := detail == ""
		auth, reason := EvaluateCollectorAuthority(snap.Facts, "packages", CollectorAuthorityOptions{ReferenceNow: now})
		if auth != want || (!want && reason != ObservationReasonStale) || snap.Facts.CollectorAuthoritative("packages") != want ||
			snap.Facts.CollectorAuthoritativeAt("packages", now) != want || CanCloseFinding(*rep.Observation, true, true) != want {
			t.Fatalf("detail %q: authority=%t reason=%s", detail, auth, reason)
		}
		result := ValidateSnapshotEvidence(snap, opts)
		if hasEvidenceIssue(result, "inconsistent_collector_observation") == want || hasEvidenceIssue(result, "collector_not_authoritative") == want {
			t.Fatalf("detail %q: validation=%+v", detail, result)
		}
	}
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

func TestObservationValidationAndCapabilities(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	validObs := []Observation{
		{State: ObservationStatePresent},
		{State: ObservationStateAbsent, SchemaVersion: CurrentObservationSchemaVersion, ObservedAt: &now},
		{State: ObservationStateUnknown, Reason: ObservationReasonDenied, Detail: "permission denied"},
	}
	for _, o := range validObs {
		if err := ValidateObservation(o); err != nil {
			t.Fatalf("ValidateObservation(%+v) = %v", o, err)
		}
	}
	invalidObs := []Observation{
		{State: "", Reason: ObservationReasonDenied},
		{State: ObservationStateUnknown},
		{State: ObservationStatePresent, Reason: ObservationReasonDenied},
		{State: ObservationStatePresent, SchemaVersion: CurrentObservationSchemaVersion + 1},
		{State: ObservationStatePresent, SchemaVersion: -1},
		{State: ObservationStatePresent, ObservedAt: &time.Time{}},
		{State: ObservationStatePresent, Detail: strings.Repeat("x", MaxObservationDetail+1)},
		{State: ObservationStatePresent, Detail: "bad\nvalue"},
	}
	for _, o := range invalidObs {
		if err := ValidateObservation(o); err == nil {
			t.Fatalf("ValidateObservation(%+v) = nil, want error", o)
		}
	}

	for _, state := range []string{ObservationStatePresent, ObservationStateAbsent, ObservationStateUnknown} {
		if !ValidObservationState(state) {
			t.Fatalf("ValidObservationState(%q) = false", state)
		}
	}
	if ValidObservationState("missing") {
		t.Fatal("ValidObservationState accepted unknown token")
	}
	for _, reason := range []string{"", ObservationReasonDenied, ObservationReasonUnsupported, ObservationReasonTruncated, ObservationReasonPartial, ObservationReasonSkipped, ObservationReasonStale, ObservationReasonLegacyAgent, ObservationReasonLivepatched, ObservationReasonAmbiguous} {
		if !ValidObservationReason(reason) {
			t.Fatalf("ValidObservationReason(%q) = false", reason)
		}
	}
	if ValidObservationReason("mystery") {
		t.Fatal("ValidObservationReason accepted unknown token")
	}
	if !ValidCapabilityToken("evidence_coverage_v1") || ValidCapabilityToken("has space") || ValidCapabilityToken(strings.Repeat("a", 65)) || ValidCapabilityToken("") {
		t.Fatal("ValidCapabilityToken bounds broken")
	}
}

func TestSnapshotFactsHasCollectorCapabilityScoped(t *testing.T) {
	facts := SnapshotFacts{
		AgentCapabilities: []string{CapabilityKernelPosture},
		CollectorReports: map[string]CollectorReport{
			"processes": {Capabilities: []string{CapabilityProcessExeInspection}},
			"docker":    {},
		},
	}
	if !facts.HasCollectorCapability("host", CapabilityKernelPosture) {
		t.Fatal("agent capability not visible")
	}
	if !facts.HasCollectorCapability("processes", CapabilityProcessExeInspection) {
		t.Fatal("collector-scoped capability not visible to own collector")
	}
	if facts.HasCollectorCapability("docker", CapabilityProcessExeInspection) {
		t.Fatal("capability leaked across collectors")
	}
	if facts.HasCollectorCapability("missing", CapabilityKernelPosture) != true {
		t.Fatal("agent capability should apply regardless of collector name")
	}
	if facts.HasCollectorCapability("processes", "") {
		t.Fatal("empty capability must not match")
	}
}

func TestEvaluateCollectorAuthorityStrict(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-2 * time.Minute)
	collected := now.Add(-time.Minute)
	observed := now.Add(-30 * time.Second)
	baseReport := CollectorReport{
		Status:          CollectorStatusComplete,
		StartedAt:       started,
		CollectedAt:     collected,
		Authoritative:   true,
		CoverageVersion: CurrentCoverageVersion,
		SchemaVersion:   CurrentObservationSchemaVersion,
		Observation: &Observation{
			State:         ObservationStatePresent,
			SchemaVersion: CurrentObservationSchemaVersion,
			ObservedAt:    &observed,
		},
		Capabilities: []string{CapabilityProcessExeInspection},
	}
	baseFacts := func() SnapshotFacts {
		return SnapshotFacts{
			EvidenceSchemaVersion: CurrentEvidenceSchemaVersion,
			AgentCapabilities:     []string{CapabilityEvidenceCoverageV1},
			CollectorReports:      map[string]CollectorReport{"processes": baseReport},
		}
	}
	opts := CollectorAuthorityOptions{
		ReferenceNow:       now,
		RequireRawReport:   true,
		RequireSchemaVer:   CurrentEvidenceSchemaVersion,
		RequiredCapability: CapabilityProcessExeInspection,
	}
	if ok, reason := EvaluateCollectorAuthority(baseFacts(), "processes", opts); !ok || reason != "" {
		t.Fatalf("valid authority = (%v, %q)", ok, reason)
	}

	facts := baseFacts()
	delete(facts.CollectorReports, "processes")
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", opts); ok || reason == "" {
		t.Fatalf("missing raw report = (%v, %q)", ok, reason)
	}

	facts = baseFacts()
	facts.CollectorReports["processes"] = func() CollectorReport {
		r := baseReport
		r.Observation = &Observation{State: ObservationStateUnknown, Reason: ObservationReasonDenied}
		return r
	}()
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", opts); ok || reason != ObservationReasonDenied {
		t.Fatalf("unknown observation = (%v, %q), want denied", ok, reason)
	}

	facts = baseFacts()
	facts.CollectorReports["processes"] = func() CollectorReport {
		r := baseReport
		r.Observation = &Observation{State: ObservationStatePresent, SchemaVersion: CurrentObservationSchemaVersion}
		return r
	}()
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", CollectorAuthorityOptions{
		ReferenceNow:       now,
		RequireSchemaVer:   CurrentEvidenceSchemaVersion,
		RequiredCapability: CapabilityProcessExeInspection,
	}); ok || reason != ObservationReasonStale {
		t.Fatalf("missing fresh observed_at = (%v, %q), want stale", ok, reason)
	}

	facts = baseFacts()
	facts.EvidenceSchemaVersion = 1
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", opts); ok || reason != ObservationReasonLegacyAgent {
		t.Fatalf("legacy schema = (%v, %q), want legacy_agent", ok, reason)
	}

	facts = baseFacts()
	facts.CollectorReports["processes"] = func() CollectorReport {
		r := baseReport
		r.Capabilities = nil
		return r
	}()
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", opts); ok || reason != ObservationReasonSkipped {
		t.Fatalf("missing capability = (%v, %q), want skipped", ok, reason)
	}
	facts.CollectorReports["processes"] = func() CollectorReport {
		r := baseReport
		r.Status = CollectorStatusUnsupported
		r.Authoritative = false
		r.Capabilities = nil
		return r
	}()
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", opts); ok || reason != ObservationReasonUnsupported {
		t.Fatalf("unsupported collector = (%v, %q), want unsupported", ok, reason)
	}

	facts = baseFacts()
	facts.CollectorReports["processes"] = func() CollectorReport {
		r := baseReport
		r.CollectedAt = now.Add(-DefaultMaxFreshnessAge - time.Second)
		return r
	}()
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", opts); ok || reason != ObservationReasonStale {
		t.Fatalf("stale collector = (%v, %q), want stale", ok, reason)
	}

	facts = baseFacts()
	facts.CollectorReports["processes"] = func() CollectorReport {
		r := baseReport
		r.Truncated = true
		return r
	}()
	if ok, _ := EvaluateCollectorAuthority(facts, "processes", opts); ok {
		t.Fatal("truncated collector must fail authority")
	}

	facts = baseFacts()
	facts.CollectorReports["processes"] = func() CollectorReport {
		r := baseReport
		r.Error = "partial"
		return r
	}()
	if ok, _ := EvaluateCollectorAuthority(facts, "processes", opts); ok {
		t.Fatal("collector error must fail authority")
	}

	facts = baseFacts()
	carriedOpts := opts
	carriedOpts.CarriedCollectors = map[string]bool{"processes": true}
	if ok, reason := EvaluateCollectorAuthority(facts, "processes", carriedOpts); ok || reason != ObservationReasonStale {
		t.Fatalf("carried collector = (%v, %q), want stale", ok, reason)
	}
}

func TestEvaluateResourceObservationAndCanCloseFinding(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Minute)
	obs := &Observation{State: ObservationStatePresent, SchemaVersion: 1, ObservedAt: &fresh}
	if state, reason := EvaluateResourceObservation(obs, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStatePresent || reason != "" {
		t.Fatalf("fresh present = (%q, %q)", state, reason)
	}
	if state, reason := EvaluateResourceObservation(&Observation{State: ObservationStateAbsent, SchemaVersion: 1, ObservedAt: &fresh}, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStateAbsent || reason != "" {
		t.Fatalf("fresh absent = (%q, %q)", state, reason)
	}
	if state, reason := EvaluateResourceObservation(&Observation{State: ObservationStateUnknown, Reason: ObservationReasonDenied}, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStateUnknown || reason != ObservationReasonDenied {
		t.Fatalf("unknown observation = (%q, %q)", state, reason)
	}
	if state, _ := EvaluateResourceObservation(nil, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStateUnknown {
		t.Fatalf("nil observation state = %q, want unknown", state)
	}
	if state, _ := EvaluateResourceObservation(&Observation{State: ObservationStatePresent, SchemaVersion: 2}, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStateUnknown {
		t.Fatalf("invalid schema observation state = %q, want unknown", state)
	}
	if state, _ := EvaluateResourceObservation(&Observation{State: ObservationStatePresent, SchemaVersion: 1}, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStateUnknown {
		t.Fatal("missing observed_at must be rejected when required")
	}
	stale := now.Add(-DefaultMaxFreshnessAge - time.Second)
	if state, _ := EvaluateResourceObservation(&Observation{State: ObservationStateAbsent, SchemaVersion: 1, ObservedAt: &stale}, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStateUnknown {
		t.Fatal("stale observation must be rejected")
	}
	future := now.Add(DefaultMaxClockSkew + time.Second)
	if state, _ := EvaluateResourceObservation(&Observation{State: ObservationStateAbsent, SchemaVersion: 1, ObservedAt: &future}, now, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true); state != ObservationStateUnknown {
		t.Fatal("future skewed observation must be rejected")
	}

	closeable := Observation{State: ObservationStateAbsent, SchemaVersion: 1, ObservedAt: &fresh}
	if !CanCloseFinding(closeable, true, true) {
		t.Fatal("authoritative fresh absent observation should close finding")
	}
	if CanCloseFinding(closeable, false, true) || CanCloseFinding(closeable, true, false) {
		t.Fatal("non-authoritative or stale observation must not close finding")
	}
	if CanCloseFinding(Observation{State: ObservationStatePresent, SchemaVersion: 1, ObservedAt: &fresh}, true, true) {
		t.Fatal("present observation must not close finding")
	}
	if CanCloseFinding(Observation{State: ObservationStateUnknown, Reason: ObservationReasonDenied}, true, true) {
		t.Fatal("unknown observation must not close finding")
	}
}

func TestValidateSnapshotEvidenceNewEvidenceContradictions(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	opts := EvidenceValidationOptions{Now: now}
	addGood := func(snap *Snapshot) {
		snap.Facts.EvidenceSchemaVersion = CurrentEvidenceSchemaVersion
		snap.Facts.AgentCapabilities = []string{CapabilityKernelPosture}
		rep := snap.Facts.CollectorReports["packages"]
		rep.SchemaVersion = CurrentObservationSchemaVersion
		rep.Capabilities = []string{CapabilityKernelPosture}
		rep.Observation = &Observation{
			State: ObservationStatePresent, SchemaVersion: CurrentObservationSchemaVersion, ObservedAt: &now,
		}
		snap.Facts.CollectorReports["packages"] = rep
		snap.Facts.Processes = []ProcessInfo{{
			PID: 10, Exe: "/usr/bin/sshd", StartTimeTicks: 99,
			ExeObservation: &Observation{State: ObservationStatePresent},
		}}
		snap.Facts.Docker.Containers = []DockerContainer{{
			ID: "abc", PreloadSHA256: strings.Repeat("a", 64),
			PreloadObservation: &Observation{State: ObservationStatePresent},
		}}
		snap.Facts.FIM = []FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: strings.Repeat("b", 64),
			Observation: &Observation{State: ObservationStatePresent}}}
		snap.Facts.Host.KernelVersion = "6.1.0-27-amd64"
		snap.Facts.Host.KernelBuild = "6.1.119-1"
		snap.Facts.Host.KernelObservation = &Observation{State: ObservationStatePresent, ObservedAt: &now}
		snap.Facts.Host.KernelLivepatch = &KernelLivepatchInfo{Active: false, State: ObservationStateAbsent}
	}
	snap := validEvidenceSnapshot(now)
	addGood(&snap)
	if result := ValidateSnapshotEvidence(snap, opts); !result.Valid || len(result.Issues) != 0 {
		t.Fatalf("valid extended evidence rejected: %+v", result)
	}

	cases := []struct {
		name   string
		mutate func(*Snapshot)
		code   string
	}{
		{"negative evidence schema", func(s *Snapshot) { s.Facts.EvidenceSchemaVersion = -1 }, "invalid_evidence_schema_version"},
		{"too many agent capabilities", func(s *Snapshot) {
			s.Facts.AgentCapabilities = make([]string, MaxAgentCapabilities+1)
			for i := range s.Facts.AgentCapabilities {
				s.Facts.AgentCapabilities[i] = "cap"
			}
		}, "invalid_agent_capabilities"},
		{"invalid agent capability token", func(s *Snapshot) { s.Facts.AgentCapabilities = []string{"bad cap"} }, "invalid_agent_capabilities"},
		{"too many collector capabilities", func(s *Snapshot) {
			rep := s.Facts.CollectorReports["packages"]
			rep.Capabilities = make([]string, MaxAgentCapabilities+1)
			for i := range rep.Capabilities {
				rep.Capabilities[i] = "cap"
			}
			s.Facts.CollectorReports["packages"] = rep
		}, "invalid_collector_capabilities"},
		{"unknown authoritative collector observation", func(s *Snapshot) {
			rep := s.Facts.CollectorReports["packages"]
			rep.Observation = &Observation{State: ObservationStateUnknown, Reason: ObservationReasonDenied}
			s.Facts.CollectorReports["packages"] = rep
		}, "inconsistent_authoritative_flag"},
		{"unknown complete collector observation", func(s *Snapshot) {
			rep := s.Facts.CollectorReports["packages"]
			rep.Authoritative = false
			rep.Observation = &Observation{State: ObservationStateUnknown, Reason: ObservationReasonDenied}
			s.Facts.CollectorReports["packages"] = rep
		}, "inconsistent_collector_observation"},
		{"invalid collector observation", func(s *Snapshot) {
			rep := s.Facts.CollectorReports["packages"]
			rep.Observation = &Observation{State: ObservationStateUnknown}
			s.Facts.CollectorReports["packages"] = rep
		}, "inconsistent_collector_observation"},
		{"invalid process exe", func(s *Snapshot) { s.Facts.Processes[0].Exe = "bad\npath" }, "invalid_process_exe"},
		{"present observation missing exe", func(s *Snapshot) { s.Facts.Processes[0].Exe = "" }, "inconsistent_process_exe_observation"},
		{"absent observation with exe", func(s *Snapshot) {
			s.Facts.Processes[0].ExeObservation = &Observation{State: ObservationStateAbsent}
		}, "inconsistent_process_exe_observation"},
		{"invalid preload sha", func(s *Snapshot) { s.Facts.Docker.Containers[0].PreloadSHA256 = strings.Repeat("A", 64) }, "invalid_preload_sha256"},
		{"unknown preload observation with hash", func(s *Snapshot) {
			s.Facts.Docker.Containers[0].PreloadObservation = &Observation{State: ObservationStateUnknown, Reason: ObservationReasonDenied}
		}, "inconsistent_preload_observation"},
		{"truncated preload with hash", func(s *Snapshot) { s.Facts.Docker.Containers[0].PreloadTruncated = true }, "inconsistent_preload_observation"},
		{"invalid preload observation", func(s *Snapshot) {
			s.Facts.Docker.Containers[0].PreloadObservation = &Observation{State: ObservationStateUnknown}
		}, "inconsistent_preload_observation"},
		{"absent fim with exists", func(s *Snapshot) {
			s.Facts.FIM[0].Observation = &Observation{State: ObservationStateAbsent}
		}, "inconsistent_fim_observation"},
		{"present fim missing file", func(s *Snapshot) {
			s.Facts.FIM[0].Exists = false
			s.Facts.FIM[0].SHA256 = ""
		}, "inconsistent_fim_observation"},
		{"invalid fim observation", func(s *Snapshot) {
			s.Facts.FIM[0].Observation = &Observation{State: ObservationStateUnknown}
		}, "inconsistent_fim_observation"},
		{"invalid kernel metadata", func(s *Snapshot) { s.Facts.Host.KernelBuild = "bad\nbuild" }, "invalid_kernel_metadata"},
		{"invalid kernel observation", func(s *Snapshot) {
			s.Facts.Host.KernelObservation = &Observation{State: ObservationStateUnknown}
		}, "invalid_kernel_observation"},
		{"kernel observation zero timestamp", func(s *Snapshot) {
			zero := time.Time{}
			s.Facts.Host.KernelObservation = &Observation{State: ObservationStatePresent, ObservedAt: &zero}
		}, "invalid_kernel_observation"},
		{"livepatch too many patches", func(s *Snapshot) {
			lp := &KernelLivepatchInfo{State: ObservationStateAbsent, Patches: make([]string, MaxKernelLivepatchEntries+1)}
			for i := range lp.Patches {
				lp.Patches[i] = "patch"
			}
			s.Facts.Host.KernelLivepatch = lp
		}, "inconsistent_livepatch_observation"},
		{"livepatch active absent", func(s *Snapshot) {
			s.Facts.Host.KernelLivepatch = &KernelLivepatchInfo{Active: true, State: ObservationStateAbsent}
		}, "inconsistent_livepatch_observation"},
		{"livepatch unknown missing reason", func(s *Snapshot) {
			s.Facts.Host.KernelLivepatch = &KernelLivepatchInfo{State: ObservationStateUnknown}
		}, "inconsistent_livepatch_observation"},
		{"livepatch non unknown with reason", func(s *Snapshot) {
			s.Facts.Host.KernelLivepatch = &KernelLivepatchInfo{State: ObservationStateAbsent, Reason: ObservationReasonDenied}
		}, "inconsistent_livepatch_observation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := validEvidenceSnapshot(now)
			addGood(&candidate)
			tc.mutate(&candidate)
			result := ValidateSnapshotEvidence(candidate, opts)
			if result.Valid || !hasEvidenceIssue(result, tc.code) {
				t.Fatalf("result = %+v, want issue %s", result, tc.code)
			}
		})
	}
}

func TestEvaluateResourceObservationRequiresTimestampWithZeroReference(t *testing.T) {
	obs := &Observation{
		State:         ObservationStateAbsent,
		SchemaVersion: CurrentObservationSchemaVersion,
	}
	state, reason := EvaluateResourceObservation(obs, time.Time{}, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true)
	if state != ObservationStateUnknown || reason != ObservationReasonStale {
		t.Fatalf("nil ObservedAt with zero ref = (%q, %q), want unknown/stale", state, reason)
	}
	zero := time.Time{}
	obs.ObservedAt = &zero
	state, reason = EvaluateResourceObservation(obs, time.Time{}, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true)
	if state != ObservationStateUnknown || reason != ObservationReasonPartial {
		t.Fatalf("zero ObservedAt with zero ref = (%q, %q), want unknown/partial", state, reason)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	obs.ObservedAt = &now
	state, reason = EvaluateResourceObservation(obs, time.Time{}, DefaultMaxFreshnessAge, DefaultMaxClockSkew, true)
	if state != ObservationStateAbsent || reason != "" {
		t.Fatalf("valid ObservedAt with zero ref = (%q, %q), want absent", state, reason)
	}
}
