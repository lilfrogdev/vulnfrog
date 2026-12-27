package models

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	CurrentCoverageVersion = 1

	CollectionModeStandard    = "standard"
	CollectionModeNodePosture = "node_posture"

	MaxEvidenceEpochLen         = 128
	MaxLoadedLibraries          = 128
	MaxLoadedLibrariesJSONBytes = 256 << 10
	MaxCollectorReports         = 32

	DefaultMaxClockSkew    = 5 * time.Minute
	DefaultMaxFreshnessAge = 15 * time.Minute
)

type EvidenceValidationOptions struct {
	Now                time.Time
	RequiredCollectors []string
	ExpectedEpoch      string
	MinStartedAt       time.Time
	MaxClockSkew       time.Duration
	MaxFreshnessAge    time.Duration
	RequireRawReports  bool
	RequireCoverageVer int
	MaxCoverageVer     int
	DisallowTruncated  bool
	StrictVerification bool
}

// StrictVerificationOptions builds options enforcing post-deployment authoritative evidence checks.
func StrictVerificationOptions(now time.Time, requiredCollectors []string, expectedEpoch string, minStartedAt time.Time) EvidenceValidationOptions {
	return EvidenceValidationOptions{
		Now:                now,
		RequiredCollectors: requiredCollectors,
		ExpectedEpoch:      expectedEpoch,
		MinStartedAt:       minStartedAt,
		MaxClockSkew:       DefaultMaxClockSkew,
		MaxFreshnessAge:    DefaultMaxFreshnessAge,
		RequireRawReports:  true,
		RequireCoverageVer: CurrentCoverageVersion,
		MaxCoverageVer:     CurrentCoverageVersion,
		DisallowTruncated:  true,
		StrictVerification: true,
	}
}

type EvidenceValidationIssue struct {
	Collector string `json:"collector,omitempty"`
	Code      string `json:"code"`
	Detail    string `json:"detail"`
}

type EvidenceValidationResult struct {
	Valid  bool                      `json:"valid"`
	Issues []EvidenceValidationIssue `json:"issues,omitempty"`
}

func ValidEvidenceEpoch(epoch string) bool {
	if epoch == "" || len(epoch) > MaxEvidenceEpochLen {
		return false
	}
	for i := 0; i < len(epoch); i++ {
		c := epoch[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validCollectorStatus(status string) bool {
	switch status {
	case CollectorStatusComplete,
		CollectorStatusPartial,
		CollectorStatusUnavailable,
		CollectorStatusUnsupported,
		CollectorStatusSkipped:
		return true
	default:
		return false
	}
}

func (f SnapshotFacts) RawCollectorReport(name string) (CollectorReport, bool) {
	if len(f.CollectorReports) == 0 {
		return CollectorReport{}, false
	}
	rep, ok := f.CollectorReports[name]
	if !ok {
		return CollectorReport{}, false
	}
	rep.Status = strings.ToLower(strings.TrimSpace(rep.Status))
	return rep, true
}

func ValidateSnapshotEvidence(snap Snapshot, opts EvidenceValidationOptions) EvidenceValidationResult {
	res := EvidenceValidationResult{Valid: true}
	addIssue := func(collector, code, detail string) {
		res.Valid = false
		res.Issues = append(res.Issues, EvidenceValidationIssue{
			Collector: collector,
			Code:      code,
			Detail:    detail,
		})
	}

	if opts.StrictVerification {
		opts.RequireRawReports = true
		opts.DisallowTruncated = true
		if opts.RequireCoverageVer <= 0 || opts.RequireCoverageVer > CurrentCoverageVersion {
			opts.RequireCoverageVer = CurrentCoverageVersion
		}
		if opts.MaxCoverageVer <= 0 || opts.MaxCoverageVer > CurrentCoverageVersion {
			opts.MaxCoverageVer = CurrentCoverageVersion
		}
		if opts.Now.IsZero() {
			addIssue("", "missing_reference_time", "strict verification requires a non-zero reference timestamp")
		}
		if opts.MaxFreshnessAge <= 0 {
			addIssue("", "invalid_freshness_budget", "strict verification requires a positive max freshness age")
		}
		if len(opts.RequiredCollectors) == 0 {
			addIssue("", "missing_required_collectors", "strict verification requires at least one required collector")
		}
	}

	skew := opts.MaxClockSkew
	if skew < 0 {
		skew = 0
	}

	epoch := snap.Facts.EvidenceEpoch
	if epoch != "" && !ValidEvidenceEpoch(epoch) {
		addIssue("", "invalid_evidence_epoch", "evidence_epoch must be 1-128 printable non-whitespace ASCII characters")
	}
	if opts.StrictVerification && opts.ExpectedEpoch == "" {
		addIssue("", "missing_expected_epoch", "strict verification requires a non-empty expected evidence_epoch")
	}
	if opts.ExpectedEpoch != "" && epoch != opts.ExpectedEpoch {
		addIssue("", "evidence_epoch_mismatch", "snapshot evidence_epoch does not match expected post-deployment epoch")
	}
	if opts.StrictVerification && opts.MinStartedAt.IsZero() {
		addIssue("", "missing_deployment_boundary", "strict verification requires a deployment boundary timestamp")
	}

	if snap.Facts.CollectionMode != "" &&
		snap.Facts.CollectionMode != CollectionModeStandard &&
		snap.Facts.CollectionMode != CollectionModeNodePosture {
		addIssue("", "invalid_collection_mode", fmt.Sprintf("unsupported collection_mode %q", snap.Facts.CollectionMode))
	}

	if len(snap.Facts.CollectorReports) > MaxCollectorReports {
		addIssue("", "too_many_collector_reports", fmt.Sprintf("collector_reports count %d exceeds limit %d", len(snap.Facts.CollectorReports), MaxCollectorReports))
	}

	if len(snap.Facts.LoadedLibraries) > MaxLoadedLibraries {
		addIssue("loaded_libraries", "loaded_libraries_limit_exceeded", fmt.Sprintf("loaded_libraries count %d exceeds limit %d", len(snap.Facts.LoadedLibraries), MaxLoadedLibraries))
	} else if len(snap.Facts.LoadedLibraries) > 0 {
		raw, err := json.Marshal(snap.Facts.LoadedLibraries)
		if err != nil {
			addIssue("loaded_libraries", "loaded_libraries_marshal_error", err.Error())
		} else if len(raw) > MaxLoadedLibrariesJSONBytes {
			addIssue("loaded_libraries", "loaded_libraries_bytes_exceeded", fmt.Sprintf("loaded_libraries serialized size %d exceeds limit %d", len(raw), MaxLoadedLibrariesJSONBytes))
		}
		for i, lib := range snap.Facts.LoadedLibraries {
			if lib.PID <= 0 {
				addIssue("loaded_libraries", "invalid_loaded_library", fmt.Sprintf("entry %d has non-positive pid", i))
				break
			}
			if !validBoundedText(lib.BuildID, 128) || !validBoundedText(lib.SONAME, 256) || !validBoundedText(lib.PackageName, 256) || !validBoundedText(lib.Provenance, 128) {
				addIssue("loaded_libraries", "invalid_loaded_library", fmt.Sprintf("entry %d contains invalid text", i))
				break
			}
		}
	}

	if cryptoAssets := snap.Facts.CryptoAssets; cryptoAssets != nil {
		if len(cryptoAssets.LoadedLibs) > MaxCryptoLoadedLibs {
			addIssue("crypto_assets", "crypto_assets_loaded_libs_limit_exceeded", fmt.Sprintf("crypto_assets loaded_libs count %d exceeds limit %d", len(cryptoAssets.LoadedLibs), MaxCryptoLoadedLibs))
		}
		if len(cryptoAssets.TrustAnchors) > MaxCryptoTrustAnchors {
			addIssue("crypto_assets", "crypto_assets_trust_anchors_limit_exceeded", fmt.Sprintf("crypto_assets trust_anchors count %d exceeds limit %d", len(cryptoAssets.TrustAnchors), MaxCryptoTrustAnchors))
		}
		raw, err := json.Marshal(cryptoAssets)
		if err != nil {
			addIssue("crypto_assets", "invalid_crypto_asset", err.Error())
		} else if len(raw) > MaxCryptoAssetsJSONBytes {
			addIssue("crypto_assets", "crypto_assets_bytes_exceeded", fmt.Sprintf("crypto_assets serialized size %d exceeds limit %d", len(raw), MaxCryptoAssetsJSONBytes))
		}
		validCryptoAssets := true
		for i, lib := range cryptoAssets.LoadedLibs {
			if !validCryptoLibrary(lib) {
				addIssue("crypto_assets", "invalid_crypto_asset", fmt.Sprintf("loaded_libs entry %d is invalid", i))
				validCryptoAssets = false
				break
			}
		}
		if validCryptoAssets {
			for i, anchor := range cryptoAssets.TrustAnchors {
				if !validCryptoTrustAnchor(anchor) {
					addIssue("crypto_assets", "invalid_crypto_asset", fmt.Sprintf("trust_anchors entry %d is invalid", i))
					validCryptoAssets = false
					break
				}
			}
		}
		if validCryptoAssets {
			if cryptoAssets.TrustAnchorTotal < len(cryptoAssets.TrustAnchors) {
				addIssue("crypto_assets", "invalid_crypto_asset", "trust_anchor_total is less than trust_anchors count")
			} else if cryptoAssets.TrustAnchorTotal > len(cryptoAssets.TrustAnchors) && !cryptoAssets.TrustAnchorsTruncated {
				addIssue("crypto_assets", "invalid_crypto_asset", "trust_anchor_total exceeds trust_anchors count without truncation flag")
			}
		}
	}

	for name, rawRep := range snap.Facts.CollectorReports {
		status := strings.ToLower(strings.TrimSpace(rawRep.Status))
		if !validCollectorStatus(status) {
			addIssue(name, "invalid_collector_status", fmt.Sprintf("unknown collector status %q", rawRep.Status))
		}
		if rawRep.Authoritative && status != CollectorStatusComplete {
			addIssue(name, "inconsistent_authoritative_flag", "authoritative collector report must have complete status")
		}
		if !rawRep.StartedAt.IsZero() && !rawRep.CollectedAt.IsZero() && rawRep.CollectedAt.Before(rawRep.StartedAt) {
			addIssue(name, "inverted_collector_timestamps", "collected_at precedes started_at")
		}
		if !opts.Now.IsZero() {
			maxAllowed := opts.Now.Add(skew)
			if !rawRep.StartedAt.IsZero() && rawRep.StartedAt.After(maxAllowed) {
				addIssue(name, "started_at_in_future", "started_at exceeds allowed clock skew")
			}
			if !rawRep.CollectedAt.IsZero() && rawRep.CollectedAt.After(maxAllowed) {
				addIssue(name, "collected_at_in_future", "collected_at exceeds allowed clock skew")
			}
		}
	}

	maxCoverageVer := opts.MaxCoverageVer
	if maxCoverageVer <= 0 && opts.RequireCoverageVer > 0 {
		maxCoverageVer = CurrentCoverageVersion
	}
	if opts.StrictVerification && maxCoverageVer > CurrentCoverageVersion {
		maxCoverageVer = CurrentCoverageVersion
	}

	for _, name := range opts.RequiredCollectors {
		var rep CollectorReport
		var found bool
		if opts.RequireRawReports {
			rep, found = snap.Facts.RawCollectorReport(name)
			if !found {
				addIssue(name, "missing_raw_collector_report", "explicit collector_reports entry is required")
				continue
			}
		} else {
			rep = snap.Facts.CollectorReportFor(name)
		}

		if rep.Status != CollectorStatusComplete || !rep.Authoritative {
			addIssue(name, "collector_not_authoritative", fmt.Sprintf("collector status is %q (authoritative=%t)", rep.Status, rep.Authoritative))
		}
		if opts.DisallowTruncated && rep.Truncated {
			addIssue(name, "collector_truncated", "collector evidence was truncated")
		}
		if opts.RequireCoverageVer > 0 {
			if rep.CoverageVersion < opts.RequireCoverageVer || (maxCoverageVer > 0 && rep.CoverageVersion > maxCoverageVer) {
				addIssue(name, "unsupported_coverage_version", fmt.Sprintf("coverage_version %d is outside supported range [%d,%d]", rep.CoverageVersion, opts.RequireCoverageVer, maxCoverageVer))
			}
		}
		if !opts.MinStartedAt.IsZero() {
			if rep.StartedAt.IsZero() {
				addIssue(name, "missing_started_at", "collector started_at is required for post-deployment verification")
			} else {
				effectiveStart := rep.StartedAt
				if !opts.StrictVerification && opts.ExpectedEpoch != "" && epoch == opts.ExpectedEpoch {
					effectiveStart = effectiveStart.Add(skew)
				}
				if effectiveStart.Before(opts.MinStartedAt) {
					addIssue(name, "started_before_boundary", "collector started_at precedes deployment boundary")
				}
			}
		}
		if opts.StrictVerification && rep.CollectedAt.IsZero() {
			addIssue(name, "missing_collected_at", "collector collected_at is required for strict verification")
		}
		if !opts.Now.IsZero() && opts.MaxFreshnessAge > 0 {
			if rep.CollectedAt.IsZero() {
				if !opts.StrictVerification {
					addIssue(name, "missing_collected_at", "collector collected_at is required for freshness check")
				}
			} else if opts.Now.Sub(rep.CollectedAt) > opts.MaxFreshnessAge {
				addIssue(name, "stale_collector_evidence", "collector evidence exceeds freshness budget")
			}
		}
	}

	return res
}

func validBoundedText(s string, maxRunes int) bool {
	if s == "" {
		return true
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

const (
	maxCryptoAssetPathRunes      = 4096
	maxCryptoAssetDeviceRunes    = 64
	maxCryptoAssetNamespaceRunes = 128
	maxCryptoAssetVersionRunes   = 256
	maxCryptoAssetSourceRunes    = 4096
	maxCryptoAssetNameRunes      = 1024
	maxCryptoAssetCommRunes      = 256
)

func validRequiredBoundedText(s string, maxRunes int) bool {
	return strings.TrimSpace(s) != "" && validBoundedText(s, maxRunes)
}

func validCryptoLibraryFamily(family string) bool {
	switch family {
	case "libcrypto", "libssl", "libgnutls", "libnss3", "libmbedcrypto":
		return true
	default:
		return false
	}
}

func validCryptoProvenance(provenance string) bool {
	switch provenance {
	case "", "filename_version", "dpkg_owner", "unknown":
		return true
	default:
		return false
	}
}

func validLowerHexSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func validCryptoLibrary(lib LoadedCryptoLibrary) bool {
	if !validCryptoLibraryFamily(lib.Library) {
		return false
	}
	if !validRequiredBoundedText(lib.Path, maxCryptoAssetPathRunes) {
		return false
	}
	if !validBoundedText(lib.Device, maxCryptoAssetDeviceRunes) ||
		!validBoundedText(lib.NamespaceID, maxCryptoAssetNamespaceRunes) ||
		!validBoundedText(lib.Version, maxCryptoAssetVersionRunes) {
		return false
	}
	if !validCryptoProvenance(lib.Provenance) {
		return false
	}
	if lib.ProcessCount < 1 || len(lib.SamplePIDs) > MaxCryptoSamplePIDs || len(lib.SampleComms) > MaxCryptoSamplePIDs {
		return false
	}
	if len(lib.SamplePIDs) > lib.ProcessCount {
		return false
	}
	for _, pid := range lib.SamplePIDs {
		if pid <= 0 {
			return false
		}
	}
	for _, comm := range lib.SampleComms {
		if !validBoundedText(comm, maxCryptoAssetCommRunes) {
			return false
		}
	}
	if lib.Deleted && (lib.Version != "" || (lib.Provenance != "" && lib.Provenance != "unknown")) {
		return false
	}
	return true
}

func validCryptoTrustAnchor(anchor CATrustAnchor) bool {
	if !validRequiredBoundedText(anchor.SourcePath, maxCryptoAssetSourceRunes) ||
		!validRequiredBoundedText(anchor.Subject, maxCryptoAssetNameRunes) ||
		!validBoundedText(anchor.Issuer, maxCryptoAssetNameRunes) ||
		!validBoundedText(anchor.PublicKeyAlgo, 128) ||
		!validBoundedText(anchor.SignatureAlgo, 128) {
		return false
	}
	if !validLowerHexSHA256(anchor.SHA256) {
		return false
	}
	if anchor.PublicKeyBits < 0 {
		return false
	}
	return true
}
