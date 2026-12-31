package cases

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var observationCollectors = []string{
	"packages", "container_packages", "ports", "ssh", "tls", "firewall", "docker", "compliance", "host",
}

func copyTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	value := *t
	return &value
}

func isZeroCollectorObservation(o CollectorObservation) bool {
	return !o.Present && o.Status == "" && !o.Authoritative && o.StartedAt.IsZero() && o.CollectedAt.IsZero() &&
		o.CoverageVersion == 0 && !o.Truncated && !o.CarriedForward && o.Error == "" &&
		o.ObservationState == "" && o.ObservationReason == "" && o.ObservationObservedAt == nil &&
		o.SchemaVersion == 0 && o.ObservationSchemaVersion == 0 &&
		o.SSHIncludesReadable == nil && !o.SSHUnresolvedMatch && !o.SSHEffectiveObserved &&
		o.PortsCompleteFamilies == nil && o.PortNamespaceCoverage == nil && o.TLSTrustComplete == nil && len(o.TLSTrustValidated) == 0
}

type decodedMetaCollectors struct {
	base         bool
	cols         map[string]CollectorObservation
	decodeFailed bool
}

func decodeMetaCollectors(meta *models.SnapshotEvidenceMeta) decodedMetaCollectors {
	if meta == nil || strings.TrimSpace(meta.CollectorsJSON) == "" {
		return decodedMetaCollectors{}
	}
	var cols map[string]CollectorObservation
	if err := json.Unmarshal([]byte(meta.CollectorsJSON), &cols); err != nil {
		return decodedMetaCollectors{base: true, decodeFailed: true}
	}
	return decodedMetaCollectors{base: true, cols: cols}
}

func observationFromSnapshot(origin models.AnalysisOrigin, host models.Host, state models.HostCaseState, snap models.Snapshot, overrides map[string]CollectorObservation, evidenceEpoch string, osvFailed bool, meta *models.SnapshotEvidenceMeta, signingAvailable bool) FreshEvidenceObservation {
	return observationFromSnapshotWithDecodedMeta(origin, host, state, snap, overrides, evidenceEpoch, osvFailed, meta, decodeMetaCollectors(meta), signingAvailable)
}

func ObservationFromSnapshot(origin models.AnalysisOrigin, host models.Host, state models.HostCaseState, snap models.Snapshot, overrides map[string]CollectorObservation, evidenceEpoch string, osvFailed bool, signingAvailable bool) FreshEvidenceObservation {
	return observationFromSnapshot(origin, host, state, snap, overrides, evidenceEpoch, osvFailed, nil, signingAvailable)
}

func ObservationFromSnapshotWithMeta(origin models.AnalysisOrigin, host models.Host, state models.HostCaseState, snap models.Snapshot, overrides map[string]CollectorObservation, evidenceEpoch string, meta *models.SnapshotEvidenceMeta, signingAvailable bool) FreshEvidenceObservation {
	return observationFromSnapshot(origin, host, state, snap, overrides, evidenceEpoch, false, meta, signingAvailable)
}

func mergeTLSTrustValidated(base, extra map[string]bool) map[string]bool {
	trusted := make(map[string]bool, len(base)+len(extra))
	for key, ok := range base {
		canonical := canonicalEndpoint(key)
		if canonical == "" {
			continue
		}
		if prev, seen := trusted[canonical]; seen {
			trusted[canonical] = prev && ok
		} else {
			trusted[canonical] = ok
		}
	}
	for key, ok := range extra {
		canonical := canonicalEndpoint(key)
		if canonical == "" {
			continue
		}
		if prev, seen := trusted[canonical]; seen {
			trusted[canonical] = prev && ok
		} else {
			trusted[canonical] = ok
		}
	}
	return trusted
}

func observationFromSnapshotWithDecodedMeta(origin models.AnalysisOrigin, host models.Host, state models.HostCaseState, snap models.Snapshot, overrides map[string]CollectorObservation, evidenceEpoch string, osvFailed bool, meta *models.SnapshotEvidenceMeta, decoded decodedMetaCollectors, signingAvailable bool) FreshEvidenceObservation {
	collectors := make(map[string]CollectorObservation, len(observationCollectors)+len(overrides))
	for _, name := range observationCollectors {
		rawReport, hasRaw := snap.Facts.CollectorReports[name]
		if !hasRaw {
			collectors[name] = CollectorObservation{Present: false}
			continue
		}
		raw := CollectorObservation{
			Present:         true,
			Status:          strings.TrimSpace(rawReport.Status),
			Authoritative:   rawReport.Authoritative && canonicalText(rawReport.Status) == models.CollectorStatusComplete && !rawReport.Observation.IsCarriedInventory(),
			CarriedForward:  rawReport.Observation.IsCarriedInventory(),
			StartedAt:       rawReport.StartedAt,
			CollectedAt:     rawReport.CollectedAt,
			CoverageVersion: rawReport.CoverageVersion,
			Truncated:       rawReport.Truncated,
			Error:           rawReport.Error,
			SchemaVersion:   rawReport.SchemaVersion,
		}
		if rawReport.Observation != nil {
			raw.ObservationState = rawReport.Observation.State
			raw.ObservationReason = rawReport.Observation.Reason
			raw.ObservationObservedAt = copyTimePtr(rawReport.Observation.ObservedAt)
			raw.ObservationSchemaVersion = rawReport.Observation.SchemaVersion
		}
		if name == "ports" && rawReport.PortsCompleteFamilies != nil {
			complete := *rawReport.PortsCompleteFamilies
			raw.PortsCompleteFamilies = &complete
		}
		if name == "ssh" && snap.Facts.SSH.Present {
			raw.SSHEffectiveObserved = snap.Facts.SSH.EffectiveObserved
			raw.SSHUnresolvedMatch = snap.Facts.SSH.HasMatchBlocks
			if len(snap.Facts.SSH.UnreadableIncludes) > 0 {
				readable := false
				raw.SSHIncludesReadable = &readable
			} else if snap.Facts.SSH.EffectiveObserved {
				readable := true
				raw.SSHIncludesReadable = &readable
			}
		}
		if name == "tls" {
			observed := make(map[string]bool)
			allTrusted := make(map[string]bool)
			for _, cert := range snap.Facts.TLSCerts {
				key := canonicalEndpoint(cert.Target)
				if key == "" {
					continue
				}
				if cert.TrustVerified != nil || strings.TrimSpace(cert.TrustError) != "" {
					observed[key] = true
				}
				ok := cert.TrustVerified != nil && *cert.TrustVerified && strings.TrimSpace(cert.TrustError) == ""
				if prev, seen := allTrusted[key]; seen {
					allTrusted[key] = prev && ok
				} else {
					allTrusted[key] = ok
				}
			}
			trusted := make(map[string]bool, len(observed))
			for key := range observed {
				trusted[key] = allTrusted[key]
			}
			if len(trusted) > 0 {
				raw.TLSTrustValidated = trusted
			}
		}
		collectors[name] = raw
	}
	durableBase := false
	if decoded.base {
		durableBase = true
		if decoded.decodeFailed {
			collectors = make(map[string]CollectorObservation)
		} else {
			durableCols := decoded.cols
			for _, name := range observationCollectors {
				rawObs, hasRaw := collectors[name]
				if !hasRaw || !rawObs.Present {
					continue
				}
				durableObs, ok := durableCols[name]
				if !ok || !durableObs.Present {
					collectors[name] = CollectorObservation{Present: false}
					continue
				}
				merged := rawObs
				if strings.TrimSpace(merged.Error) == "" && strings.TrimSpace(durableObs.Error) != "" {
					merged.Error = durableObs.Error
				}
				merged.Status = durableObs.Status
				merged.Authoritative = rawObs.Authoritative && durableObs.Authoritative &&
					canonicalText(rawObs.Status) == canonicalText(durableObs.Status) &&
					canonicalText(merged.Status) == models.CollectorStatusComplete
				if rawObs.CoverageVersion > 0 && durableObs.CoverageVersion != rawObs.CoverageVersion {
					merged.Authoritative = false
					merged.CoverageVersion = 0
				} else if durableObs.CoverageVersion > 0 {
					merged.CoverageVersion = durableObs.CoverageVersion
				}
				if !rawObs.StartedAt.IsZero() && !durableObs.StartedAt.IsZero() && !rawObs.StartedAt.Equal(durableObs.StartedAt) {
					merged.Authoritative = false
				}
				if !durableObs.StartedAt.IsZero() {
					merged.StartedAt = durableObs.StartedAt
				}
				if !rawObs.CollectedAt.IsZero() && !durableObs.CollectedAt.IsZero() && !rawObs.CollectedAt.Equal(durableObs.CollectedAt) {
					merged.Authoritative = false
				}
				if merged.CollectedAt.IsZero() && !durableObs.CollectedAt.IsZero() {
					merged.CollectedAt = durableObs.CollectedAt
				}
				if rawObs.Truncated && !durableObs.Truncated {
					merged.Truncated = true
					merged.Authoritative = false
				} else {
					merged.Truncated = rawObs.Truncated || durableObs.Truncated
				}
				merged.CarriedForward = rawObs.CarriedForward || durableObs.CarriedForward
				rawState := canonicalText(rawObs.ObservationState)
				durState := canonicalText(durableObs.ObservationState)
				switch {
				case rawState == "" && durState != "":
					merged.ObservationState = durableObs.ObservationState
				case rawState != "" && durState == "":
					merged.ObservationState = rawObs.ObservationState
				case rawState != durState:
					merged.Authoritative = false
					if rawState == models.ObservationStateUnknown || durState == models.ObservationStateUnknown {
						merged.ObservationState = models.ObservationStateUnknown
					}
				}
				rawReason := canonicalText(rawObs.ObservationReason)
				durReason := canonicalText(durableObs.ObservationReason)
				switch {
				case rawReason == "" && durReason != "":
					merged.ObservationReason = durableObs.ObservationReason
				case rawReason != "" && durReason == "":
					merged.ObservationReason = rawObs.ObservationReason
				case rawReason != durReason:
					merged.Authoritative = false
					if rawObs.ObservationReason == "" {
						merged.ObservationReason = durableObs.ObservationReason
					}
				}
				if rawObs.ObservationObservedAt == nil && durableObs.ObservationObservedAt != nil {
					merged.ObservationObservedAt = copyTimePtr(durableObs.ObservationObservedAt)
				} else if rawObs.ObservationObservedAt != nil && durableObs.ObservationObservedAt != nil && !rawObs.ObservationObservedAt.Equal(*durableObs.ObservationObservedAt) {
					merged.Authoritative = false
				}
				if rawObs.SchemaVersion > 0 && durableObs.SchemaVersion > 0 && rawObs.SchemaVersion != durableObs.SchemaVersion {
					merged.Authoritative = false
					merged.SchemaVersion = 0
				} else if rawObs.SchemaVersion == 0 && durableObs.SchemaVersion > 0 {
					merged.SchemaVersion = durableObs.SchemaVersion
				}
				if rawObs.ObservationSchemaVersion > 0 && durableObs.ObservationSchemaVersion > 0 &&
					rawObs.ObservationSchemaVersion != durableObs.ObservationSchemaVersion {
					merged.Authoritative = false
					merged.ObservationSchemaVersion = 0
				} else if rawObs.ObservationSchemaVersion == 0 && durableObs.ObservationSchemaVersion > 0 {
					merged.ObservationSchemaVersion = durableObs.ObservationSchemaVersion
				}
				if canonicalText(merged.ObservationState) == models.ObservationStateUnknown {
					merged.Authoritative = false
				}
				if rawObs.SSHIncludesReadable != nil && durableObs.SSHIncludesReadable != nil && *rawObs.SSHIncludesReadable != *durableObs.SSHIncludesReadable {
					f := false
					merged.SSHIncludesReadable = &f
					merged.Authoritative = false
				} else if durableObs.SSHIncludesReadable != nil {
					merged.SSHIncludesReadable = durableObs.SSHIncludesReadable
				}
				merged.SSHUnresolvedMatch = rawObs.SSHUnresolvedMatch || durableObs.SSHUnresolvedMatch
				if rawObs.SSHEffectiveObserved != durableObs.SSHEffectiveObserved {
					merged.Authoritative = false
				}
				merged.SSHEffectiveObserved = rawObs.SSHEffectiveObserved && durableObs.SSHEffectiveObserved
				if rawObs.PortsCompleteFamilies != nil && durableObs.PortsCompleteFamilies != nil && *rawObs.PortsCompleteFamilies != *durableObs.PortsCompleteFamilies {
					f := false
					merged.PortsCompleteFamilies = &f
					merged.Authoritative = false
				} else if durableObs.PortsCompleteFamilies != nil {
					complete := *durableObs.PortsCompleteFamilies
					merged.PortsCompleteFamilies = &complete
				}
				merged.PortNamespaceCoverage = durableObs.PortNamespaceCoverage
				merged.TLSTrustComplete = durableObs.TLSTrustComplete
				trusted := mergeTLSTrustValidated(rawObs.TLSTrustValidated, durableObs.TLSTrustValidated)
				if len(trusted) > 0 {
					merged.TLSTrustValidated = trusted
				}
				collectors[name] = merged
			}
		}
	}
	for name, override := range overrides {
		base, isBase := collectors[name]
		if !isBase || !base.Present || isZeroCollectorObservation(override) {
			// Overrides may only supplement an existing raw collector report; they cannot manufacture observer presence or authority.
			continue
		}
		merged := base
		if strings.TrimSpace(merged.Error) == "" && strings.TrimSpace(override.Error) != "" {
			merged.Error = override.Error
		}
		if override.Present && !override.Authoritative {
			merged.Authoritative = false
		}
		if durableBase {
			if override.Status != "" && canonicalText(override.Status) != canonicalText(base.Status) {
				if canonicalText(base.Status) == models.CollectorStatusComplete {
					merged.Status = override.Status
				}
			}
			if override.CoverageVersion > 0 && override.CoverageVersion != base.CoverageVersion {
				merged.Authoritative = false
			}
			if merged.StartedAt.IsZero() && !override.StartedAt.IsZero() {
				merged.StartedAt = override.StartedAt
			}
		} else {
			if override.CoverageVersion > 0 {
				merged.CoverageVersion = override.CoverageVersion
			}
			if !override.StartedAt.IsZero() {
				merged.StartedAt = override.StartedAt
			}
		}
		if merged.CollectedAt.IsZero() && !override.CollectedAt.IsZero() {
			merged.CollectedAt = override.CollectedAt
		}
		if override.Truncated {
			merged.Truncated = true
		}
		if override.CarriedForward {
			merged.CarriedForward = true
		}
		if override.ObservationState != "" {
			baseState := canonicalText(merged.ObservationState)
			overrideState := canonicalText(override.ObservationState)
			switch {
			case baseState == "":
				merged.ObservationState = override.ObservationState
			case baseState != overrideState:
				merged.Authoritative = false
				if baseState == models.ObservationStateUnknown || overrideState == models.ObservationStateUnknown {
					merged.ObservationState = models.ObservationStateUnknown
				}
			}
		}
		if override.ObservationReason != "" {
			if strings.TrimSpace(merged.ObservationReason) == "" {
				merged.ObservationReason = override.ObservationReason
			} else if canonicalText(merged.ObservationReason) != canonicalText(override.ObservationReason) {
				merged.Authoritative = false
			}
		}
		if override.ObservationObservedAt != nil {
			if merged.ObservationObservedAt == nil {
				merged.ObservationObservedAt = copyTimePtr(override.ObservationObservedAt)
			} else if !merged.ObservationObservedAt.Equal(*override.ObservationObservedAt) {
				merged.Authoritative = false
			}
		}
		if override.SchemaVersion > 0 {
			if merged.SchemaVersion == 0 {
				merged.SchemaVersion = override.SchemaVersion
			} else if merged.SchemaVersion != override.SchemaVersion {
				merged.Authoritative = false
			}
		}
		if override.ObservationSchemaVersion > 0 {
			if merged.ObservationSchemaVersion == 0 {
				merged.ObservationSchemaVersion = override.ObservationSchemaVersion
			} else if merged.ObservationSchemaVersion != override.ObservationSchemaVersion {
				merged.Authoritative = false
			}
		}
		if canonicalText(merged.ObservationState) == models.ObservationStateUnknown {
			merged.Authoritative = false
		}
		if override.SSHIncludesReadable != nil {
			merged.SSHIncludesReadable = override.SSHIncludesReadable
		}
		if override.SSHUnresolvedMatch {
			merged.SSHUnresolvedMatch = true
		}
		if name == "ssh" && !snap.Facts.SSH.EffectiveObserved {
			if override.SSHEffectiveObserved && durableBase {
				merged.Authoritative = false
			}
			merged.SSHEffectiveObserved = false
		} else if override.SSHEffectiveObserved {
			merged.SSHEffectiveObserved = true
		}
		if override.PortsCompleteFamilies != nil {
			merged.PortsCompleteFamilies = override.PortsCompleteFamilies
		}
		if override.PortNamespaceCoverage != nil && (merged.PortNamespaceCoverage == nil || !*override.PortNamespaceCoverage) {
			merged.PortNamespaceCoverage = override.PortNamespaceCoverage
		}
		if override.TLSTrustComplete != nil && (merged.TLSTrustComplete == nil || !*override.TLSTrustComplete) {
			merged.TLSTrustComplete = override.TLSTrustComplete
		}
		if len(override.TLSTrustValidated) > 0 {
			merged.TLSTrustValidated = mergeTLSTrustValidated(merged.TLSTrustValidated, override.TLSTrustValidated)
		}
		collectors[name] = merged
	}
	workspaceID := strings.TrimSpace(host.WorkspaceID)
	if workspaceID == "" {
		workspaceID = strings.TrimSpace(snap.WorkspaceID)
	}
	hostID := strings.TrimSpace(host.ID)
	if hostID == "" {
		hostID = strings.TrimSpace(snap.HostID)
	}
	latestSnapshotID := strings.TrimSpace(state.LatestSnapshotID)
	if latestSnapshotID == "" {
		latestSnapshotID = strings.TrimSpace(host.LatestSnapshotID)
	}
	if latestSnapshotID == "" {
		latestSnapshotID = snap.ID
	}
	revision := host.Revision
	if revision == 0 {
		revision = state.Revision
	}
	ingestedAt := snap.CreatedAt
	// Observed epoch must come from the snapshot itself, never from host expected state.
	epoch := strings.TrimSpace(evidenceEpoch)
	collectedAtPresent := false
	osvOutcomeRecorded := false
	if meta != nil {
		metaEpoch := strings.TrimSpace(meta.EvidenceEpoch)
		snapEpoch := strings.TrimSpace(snap.Facts.EvidenceEpoch)
		if snapEpoch != "" && metaEpoch != "" && snapEpoch != metaEpoch {
			epoch = ""
		} else {
			epoch = metaEpoch
		}
		osvFailed = meta.OSVFailed
		osvOutcomeRecorded = meta.OSVOutcomeRecorded
		collectedAtPresent = meta.CollectedAtPresent
	} else if epoch == "" {
		epoch = strings.TrimSpace(snap.Facts.EvidenceEpoch)
	}
	return FreshEvidenceObservation{
		Origin:              origin,
		WorkspaceID:         workspaceID,
		HostID:              hostID,
		HostRevision:        revision,
		LatestSnapshotID:    latestSnapshotID,
		AnalyzedSnapshotID:  snap.ID,
		SnapshotID:          snap.ID,
		SnapshotCollectedAt: snap.CollectedAt,
		SnapshotIngestedAt:  ingestedAt,
		EvidenceEpoch:       epoch,
		Collectors:          collectors,
		Facts:               snap.Facts,
		OSVFailed:           osvFailed,
		OSVOutcomeRecorded:  osvOutcomeRecorded,
		CollectedAtPresent:  collectedAtPresent,
		SigningAvailable:    signingAvailable,
	}
}
