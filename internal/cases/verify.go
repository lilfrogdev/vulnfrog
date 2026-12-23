package cases

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	DefaultClockSkewTolerance   = 5 * time.Minute
	DefaultFreshnessBudget      = 15 * time.Minute
	MinSupportedCoverageVersion = 1
)

type CollectorObservation struct {
	Present               bool
	Status                string
	Authoritative         bool
	StartedAt             time.Time
	CollectedAt           time.Time
	CoverageVersion       int
	Truncated             bool
	CarriedForward        bool
	Error                 string
	SSHIncludesReadable   *bool
	SSHUnresolvedMatch    bool
	SSHEffectiveObserved  bool
	PortsCompleteFamilies *bool
	PortNamespaceCoverage *bool `json:"port_namespace_coverage,omitempty"`
	TLSTrustComplete      *bool `json:"tls_trust_complete,omitempty"`
	TLSTrustValidated     map[string]bool
}

type FreshEvidenceObservation struct {
	Origin              models.AnalysisOrigin
	WorkspaceID         string
	HostID              string
	HostRevision        int64
	LatestSnapshotID    string
	AnalyzedSnapshotID  string
	SnapshotID          string
	SnapshotCollectedAt time.Time
	SnapshotIngestedAt  time.Time
	EvidenceEpoch       string
	Collectors          map[string]CollectorObservation
	Facts               models.SnapshotFacts
	OSVFailed           bool
	OSVOutcomeRecorded  bool
	CollectedAtPresent  bool
	SigningAvailable    bool
}

type VerificationInput struct {
	Case                  models.Case
	Change                models.CaseChange
	ExpectedEvidenceEpoch string
	CurrentMemberHash     []byte
	Observation           FreshEvidenceObservation
	Now                   time.Time
	ClockSkewTolerance    time.Duration
	FreshnessBudget       time.Duration
}

type PredicateEvaluation struct {
	PredicateID string
	Family      string
	Result      models.VerificationResult
}

type VerificationOutcome struct {
	Status          string
	ReasonCode      string
	Predicates      []PredicateEvaluation
	EvidenceHash    [32]byte
	EvidenceHashHex string
	ObservedAtMs    int64
}

var observationCollectors = []string{
	"packages", "container_packages", "ports", "ssh", "tls", "firewall", "docker", "compliance",
}

func isZeroCollectorObservation(o CollectorObservation) bool {
	return !o.Present && o.Status == "" && !o.Authoritative && o.StartedAt.IsZero() && o.CollectedAt.IsZero() &&
		o.CoverageVersion == 0 && !o.Truncated && !o.CarriedForward && o.Error == "" &&
		o.SSHIncludesReadable == nil && !o.SSHUnresolvedMatch && !o.SSHEffectiveObserved &&
		o.PortsCompleteFamilies == nil && o.PortNamespaceCoverage == nil && o.TLSTrustComplete == nil && len(o.TLSTrustValidated) == 0
}

func ObservationFromSnapshot(origin models.AnalysisOrigin, host models.Host, state models.HostCaseState, snap models.Snapshot, overrides map[string]CollectorObservation, evidenceEpoch string, osvFailed bool, signingAvailable bool) FreshEvidenceObservation {
	return observationFromSnapshot(origin, host, state, snap, overrides, evidenceEpoch, osvFailed, nil, signingAvailable)
}

func ObservationFromSnapshotWithMeta(origin models.AnalysisOrigin, host models.Host, state models.HostCaseState, snap models.Snapshot, overrides map[string]CollectorObservation, evidenceEpoch string, meta *models.SnapshotEvidenceMeta, signingAvailable bool) FreshEvidenceObservation {
	return observationFromSnapshot(origin, host, state, snap, overrides, evidenceEpoch, false, meta, signingAvailable)
}

func observationFromSnapshot(origin models.AnalysisOrigin, host models.Host, state models.HostCaseState, snap models.Snapshot, overrides map[string]CollectorObservation, evidenceEpoch string, osvFailed bool, meta *models.SnapshotEvidenceMeta, signingAvailable bool) FreshEvidenceObservation {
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
			Authoritative:   rawReport.Authoritative && canonicalText(rawReport.Status) == models.CollectorStatusComplete,
			StartedAt:       rawReport.StartedAt,
			CollectedAt:     rawReport.CollectedAt,
			CoverageVersion: rawReport.CoverageVersion,
			Truncated:       rawReport.Truncated,
			Error:           rawReport.Error,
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
	if meta != nil && strings.TrimSpace(meta.CollectorsJSON) != "" {
		durableBase = true
		var durableCols map[string]CollectorObservation
		if err := json.Unmarshal([]byte(strings.TrimSpace(meta.CollectorsJSON)), &durableCols); err != nil {
			collectors = make(map[string]CollectorObservation)
		} else {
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
				trusted := make(map[string]bool, len(rawObs.TLSTrustValidated)+len(durableObs.TLSTrustValidated))
				for key, ok := range rawObs.TLSTrustValidated {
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
				for key, ok := range durableObs.TLSTrustValidated {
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
			trusted := make(map[string]bool, len(merged.TLSTrustValidated)+len(override.TLSTrustValidated))
			for key, ok := range merged.TLSTrustValidated {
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
			for key, ok := range override.TLSTrustValidated {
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
			merged.TLSTrustValidated = trusted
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

func makeEvidenceRef(kind, collector, id string, material ...string) models.EvidenceRef {
	buf := make([]byte, 0, len(EvidenceHashDomain)+len(material)*32)
	buf = append(buf, EvidenceHashDomain...)
	for _, part := range material {
		buf = appendLenPrefixed(buf, part)
	}
	sum := sha256.Sum256(buf)
	return models.EvidenceRef{
		Kind:      kind,
		Collector: collector,
		ID:        id,
		Hash:      "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func withEvidenceRefs(result models.VerificationResult, refs []models.EvidenceRef) models.VerificationResult {
	if len(refs) == 0 {
		return result
	}
	sorted := append([]models.EvidenceRef(nil), refs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Kind != sorted[j].Kind {
			return sorted[i].Kind < sorted[j].Kind
		}
		if sorted[i].Collector != sorted[j].Collector {
			return sorted[i].Collector < sorted[j].Collector
		}
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		return sorted[i].Hash < sorted[j].Hash
	})
	dedup := sorted[:0]
	for _, ref := range sorted {
		if len(dedup) > 0 && dedup[len(dedup)-1] == ref {
			continue
		}
		dedup = append(dedup, ref)
	}
	result.EvidenceRefs = dedup
	return result
}

func computeEvidenceHash(snapshotID, epoch string, evaluations []PredicateEvaluation) [32]byte {
	buf := make([]byte, 0, len(EvidenceHashDomain)+128+len(evaluations)*64)
	buf = append(buf, EvidenceHashDomain...)
	buf = appendLenPrefixed(buf, snapshotID)
	buf = appendLenPrefixed(buf, epoch)
	sorted := append([]PredicateEvaluation(nil), evaluations...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].PredicateID != sorted[j].PredicateID {
			return sorted[i].PredicateID < sorted[j].PredicateID
		}
		return sorted[i].Family < sorted[j].Family
	})
	for _, eval := range sorted {
		buf = appendLenPrefixed(buf, eval.PredicateID)
		buf = appendLenPrefixed(buf, eval.Family)
		buf = appendLenPrefixed(buf, eval.Result.Status)
		buf = appendLenPrefixed(buf, eval.Result.ReasonCode)
		refs := append([]models.EvidenceRef(nil), eval.Result.EvidenceRefs...)
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].Kind != refs[j].Kind {
				return refs[i].Kind < refs[j].Kind
			}
			if refs[i].Collector != refs[j].Collector {
				return refs[i].Collector < refs[j].Collector
			}
			if refs[i].ID != refs[j].ID {
				return refs[i].ID < refs[j].ID
			}
			return refs[i].Hash < refs[j].Hash
		})
		for _, ref := range refs {
			buf = appendLenPrefixed(buf, ref.Kind)
			buf = appendLenPrefixed(buf, ref.Collector)
			buf = appendLenPrefixed(buf, ref.ID)
			buf = appendLenPrefixed(buf, ref.Hash)
		}
	}
	return sha256.Sum256(buf)
}

func SupportedCoverageVersion(version int) bool {
	return version == 1
}

func buildOutcome(snapshotID, epoch, status, reason string, observedAtMs int64, evaluations []PredicateEvaluation) VerificationOutcome {
	hash := computeEvidenceHash(snapshotID, epoch, evaluations)
	return VerificationOutcome{
		Status:          status,
		ReasonCode:      reason,
		Predicates:      evaluations,
		EvidenceHash:    hash,
		EvidenceHashHex: hex.EncodeToString(hash[:]),
		ObservedAtMs:    observedAtMs,
	}
}

func requiredCollectorsForCase(c models.Case, set models.FrozenPredicateSet, snap models.Snapshot, obs FreshEvidenceObservation) []string {
	kind := c.Kind
	if kind == "" {
		kind = c.Target.Kind
	}
	if kind == "" {
		kind = set.CaseKind
	}
	add := map[string]struct{}{}
	switch kind {
	case models.CaseKindPackage:
		add["packages"] = struct{}{}
	case models.CaseKindContainerPackage:
		add["container_packages"] = struct{}{}
		add["docker"] = struct{}{}
	case models.CaseKindPort:
		add["ports"] = struct{}{}
		dockerDep := false
		if ns := canonicalText(c.Target.NetNamespace); ns != "" && ns != "host" {
			dockerDep = true
		}
		for _, pred := range set.Predicates {
			if pred.Port == nil {
				continue
			}
			if ns := canonicalText(pred.Port.NetNamespace); ns != "" && ns != "host" {
				dockerDep = true
			}
		}
		if snap.Facts.Docker.Available || len(snap.Facts.Docker.Containers) > 0 || strings.TrimSpace(snap.Facts.Docker.UnsupportedRuntime) != "" {
			dockerDep = true
		}
		for _, socket := range snap.Facts.Ports {
			if strings.TrimSpace(socket.ContainerID) != "" || strings.TrimSpace(socket.ContainerName) != "" {
				dockerDep = true
			}
		}
		if col, ok := obs.Collectors["docker"]; ok && col.Present {
			dockerAbsent := canonicalText(col.Status) == models.CollectorStatusUnsupported &&
				strings.TrimSpace(snap.Facts.Docker.UnsupportedRuntime) == "" &&
				(strings.TrimSpace(col.Error) == "" || strings.EqualFold(strings.TrimSpace(col.Error), "docker not installed"))
			if !dockerAbsent {
				dockerDep = true
			}
		}
		if dockerDep {
			add["docker"] = struct{}{}
		}
	case models.CaseKindSSH:
		add["ssh"] = struct{}{}
		for _, pred := range set.Predicates {
			if pred.SSH != nil && canonicalText(pred.SSH.Directive) == "ssh_pqc_kex" {
				add["compliance"] = struct{}{}
			}
		}
	case models.CaseKindTLS:
		add["tls"] = struct{}{}
	}
	required := make([]string, 0, len(add))
	for name := range add {
		required = append(required, name)
	}
	sort.Strings(required)
	return required
}

func predicateFamilyValidForKind(kind models.CaseKind, family string) bool {
	f := canonicalText(family)
	switch kind {
	case models.CaseKindPackage:
		return f == string(models.CaseKindPackage)
	case models.CaseKindContainerPackage:
		return f == string(models.CaseKindContainerPackage) || f == string(models.CaseKindPackage)
	case models.CaseKindPort:
		return f == string(models.CaseKindPort)
	case models.CaseKindSSH:
		return f == string(models.CaseKindSSH)
	case models.CaseKindTLS:
		return f == string(models.CaseKindTLS)
	}
	return false
}

func collectorFailureReason(obs CollectorObservation, deployedMs int64, skew, budget time.Duration, snapshotCollectedAt, ingestedAt, now time.Time) string {
	if !obs.Present {
		return "missing_collector_report"
	}
	if strings.TrimSpace(obs.Error) != "" {
		return "collector_error"
	}
	if canonicalText(obs.Status) != models.CollectorStatusComplete || !obs.Authoritative {
		return "collector_not_authoritative"
	}
	if obs.CoverageVersion == 0 && obs.StartedAt.IsZero() {
		return "legacy_collector_report"
	}
	if !SupportedCoverageVersion(obs.CoverageVersion) {
		return "unsupported_coverage_version"
	}
	if obs.Truncated {
		return "collector_truncated"
	}
	if obs.CarriedForward {
		return "evidence_carried_forward"
	}
	if obs.StartedAt.IsZero() || obs.StartedAt.UnixMilli() < deployedMs {
		return "predeployment_collection"
	}
	if obs.CollectedAt.IsZero() || obs.CollectedAt.Before(obs.StartedAt) {
		return "invalid_collector_timestamps"
	}
	if obs.CollectedAt.After(ingestedAt.Add(skew)) || obs.CollectedAt.After(snapshotCollectedAt.Add(skew)) {
		return "stale_or_skewed_evidence"
	}
	if ingestedAt.Sub(obs.StartedAt) > budget || obs.StartedAt.Sub(ingestedAt) > skew {
		return "stale_or_skewed_evidence"
	}
	if now.Sub(obs.StartedAt) > budget+skew || obs.StartedAt.Sub(now) > skew || obs.CollectedAt.After(now.Add(skew)) {
		return "stale_or_skewed_evidence"
	}
	return ""
}

func EvaluateVerification(in VerificationInput) VerificationOutcome {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	skew := in.ClockSkewTolerance
	if skew <= 0 {
		skew = DefaultClockSkewTolerance
	}
	budget := in.FreshnessBudget
	if budget <= 0 {
		budget = DefaultFreshnessBudget
	}
	obs := in.Observation
	fallbackObservedAt := int64(0)
	if !obs.SnapshotCollectedAt.IsZero() {
		fallbackObservedAt = obs.SnapshotCollectedAt.UnixMilli()
	}
	block := func(reason string) VerificationOutcome {
		return buildOutcome(obs.SnapshotID, obs.EvidenceEpoch, models.VerificationStatusUnknown, reason, fallbackObservedAt, nil)
	}

	if obs.Origin != models.OriginSnapshot {
		return block("non_snapshot_origin")
	}
	if obs.WorkspaceID != in.Case.WorkspaceID || obs.HostID != in.Case.HostID {
		return block("identity_mismatch")
	}
	if obs.SnapshotID == "" || obs.SnapshotID != obs.LatestSnapshotID || obs.SnapshotID != obs.AnalyzedSnapshotID {
		return block("snapshot_not_latest_or_unanalyzed")
	}
	if obs.SnapshotIngestedAt.IsZero() {
		return block("missing_ingestion_time")
	}
	if !obs.CollectedAtPresent || obs.SnapshotCollectedAt.IsZero() {
		return block("missing_collected_at")
	}
	if obs.SnapshotCollectedAt.After(obs.SnapshotIngestedAt.Add(skew)) || obs.SnapshotIngestedAt.Sub(obs.SnapshotCollectedAt) > budget {
		return block("stale_or_skewed_evidence")
	}
	if in.Case.ActiveChangeID == "" || in.Case.ActiveChangeID != in.Change.ID ||
		in.Change.Phase != models.CaseChangePhaseDeployed || in.Change.DeployedMs == nil || in.Change.DeploymentRevision == nil {
		return block("no_deployed_change")
	}
	if obs.HostRevision <= *in.Change.DeploymentRevision {
		return block("predeployment_revision")
	}
	if in.ExpectedEvidenceEpoch == "" || obs.EvidenceEpoch != in.ExpectedEvidenceEpoch {
		return block("evidence_epoch_mismatch")
	}
	if len(in.Change.BaselineMemberHash) != 32 || !bytes.Equal(in.CurrentMemberHash, in.Change.BaselineMemberHash) {
		return block("membership_changed")
	}
	if in.Change.PredicatesJSON == "" || in.Change.PredicateVersion == nil || *in.Change.PredicateVersion < 1 {
		return block("missing_frozen_predicates")
	}
	predicateVersion := *in.Change.PredicateVersion
	if predicateVersion != CurrentPredicateVersion {
		return block("invalid_predicates")
	}
	var set models.FrozenPredicateSet
	if err := json.Unmarshal([]byte(in.Change.PredicatesJSON), &set); err != nil {
		return block("invalid_frozen_predicates")
	}
	if len(set.Predicates) == 0 {
		return block("empty_predicates")
	}
	caseKind := in.Case.Kind
	if caseKind == "" {
		caseKind = in.Case.Target.Kind
	}
	if caseKind == "" || set.Version != predicateVersion || set.Version != CurrentPredicateVersion || set.CaseKind != caseKind {
		return block("invalid_predicates")
	}
	for _, pred := range set.Predicates {
		if strings.TrimSpace(pred.ID) == "" || !predicateFamilyValidForKind(caseKind, pred.Family) {
			return block("invalid_predicates")
		}
	}

	required := requiredCollectorsForCase(in.Case, set, models.Snapshot{Facts: obs.Facts}, obs)
	deployedMs := *in.Change.DeployedMs
	latestRequiredCollected := time.Time{}
	for _, name := range required {
		collector, ok := obs.Collectors[name]
		if !ok {
			return block("missing_collector_report")
		}
		if reason := collectorFailureReason(collector, deployedMs, skew, budget, obs.SnapshotCollectedAt, obs.SnapshotIngestedAt, now); reason != "" {
			return block(reason)
		}
		if collector.CollectedAt.After(latestRequiredCollected) {
			latestRequiredCollected = collector.CollectedAt
		}
	}
	observedAtMs := fallbackObservedAt
	if len(required) > 0 && !latestRequiredCollected.IsZero() {
		observedAtMs = latestRequiredCollected.UnixMilli()
	}
	switch caseKind {
	case models.CaseKindPackage, models.CaseKindContainerPackage:
		if !obs.OSVOutcomeRecorded {
			return block("osv_outcome_missing")
		}
		if obs.OSVFailed {
			return block("osv_unavailable")
		}
	}

	strictOpts := models.StrictVerificationOptions(now, required, in.ExpectedEvidenceEpoch, time.UnixMilli(deployedMs).UTC())
	strictOpts.MaxClockSkew = skew
	strictOpts.MaxFreshnessAge = budget
	valFacts := models.SnapshotFacts{
		CollectionMode:   obs.Facts.CollectionMode,
		EvidenceEpoch:    obs.EvidenceEpoch,
		LoadedLibraries:  obs.Facts.LoadedLibraries,
		CollectorReports: make(map[string]models.CollectorReport, len(obs.Collectors)),
	}
	for name, collector := range obs.Collectors {
		if !collector.Present {
			continue
		}
		valFacts.CollectorReports[name] = models.CollectorReport{
			Status:          collector.Status,
			Error:           collector.Error,
			StartedAt:       collector.StartedAt,
			CollectedAt:     collector.CollectedAt,
			Authoritative:   collector.Authoritative,
			CoverageVersion: collector.CoverageVersion,
			Truncated:       collector.Truncated,
		}
	}
	valRes := models.ValidateSnapshotEvidence(models.Snapshot{
		ID: obs.SnapshotID, WorkspaceID: obs.WorkspaceID, HostID: obs.HostID,
		CollectedAt: obs.SnapshotCollectedAt, CreatedAt: obs.SnapshotIngestedAt,
		Facts: valFacts,
	}, strictOpts)
	if !valRes.Valid && len(valRes.Issues) > 0 {
		return block(valRes.Issues[0].Code)
	}

	obsTime := now
	if observedAtMs != 0 {
		obsTime = time.UnixMilli(observedAtMs).UTC()
	}

	predicates := append([]models.FrozenPredicate(nil), set.Predicates...)
	sort.Slice(predicates, func(i, j int) bool {
		if predicates[i].ID != predicates[j].ID {
			return predicates[i].ID < predicates[j].ID
		}
		return predicates[i].Family < predicates[j].Family
	})

	evaluations := make([]PredicateEvaluation, 0, len(predicates))
	for _, pred := range predicates {
		result := evaluatePredicate(pred, in, obs, obsTime)
		evaluations = append(evaluations, PredicateEvaluation{
			PredicateID: pred.ID,
			Family:      pred.Family,
			Result:      result,
		})
	}

	firstFailed, firstUnknown := "", ""
	for _, eval := range evaluations {
		switch eval.Result.Status {
		case models.VerificationStatusPassed:
			if len(eval.Result.EvidenceRefs) == 0 {
				return buildOutcome(obs.SnapshotID, obs.EvidenceEpoch, models.VerificationStatusUnknown, "missing_evidence_refs", observedAtMs, evaluations)
			}
		case models.VerificationStatusFailed:
			if firstFailed == "" {
				firstFailed = eval.Result.ReasonCode
			}
		case models.VerificationStatusUnknown:
			if firstUnknown == "" {
				firstUnknown = eval.Result.ReasonCode
			}
		}
	}
	switch {
	case firstFailed != "":
		return buildOutcome(obs.SnapshotID, obs.EvidenceEpoch, models.VerificationStatusFailed, firstFailed, observedAtMs, evaluations)
	case firstUnknown != "":
		return buildOutcome(obs.SnapshotID, obs.EvidenceEpoch, models.VerificationStatusUnknown, firstUnknown, observedAtMs, evaluations)
	case !obs.SigningAvailable:
		return buildOutcome(obs.SnapshotID, obs.EvidenceEpoch, models.VerificationStatusUnknown, "signing_unavailable", observedAtMs, evaluations)
	default:
		return buildOutcome(obs.SnapshotID, obs.EvidenceEpoch, models.VerificationStatusPassed, "", observedAtMs, evaluations)
	}
}

func evaluatePredicate(pred models.FrozenPredicate, in VerificationInput, obs FreshEvidenceObservation, obsTime time.Time) models.VerificationResult {
	if pred.UnsupportedReason != "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: pred.UnsupportedReason}
	}
	family := strings.ToLower(strings.TrimSpace(pred.Family))
	caseKind := in.Case.Kind
	if caseKind == "" {
		caseKind = in.Case.Target.Kind
	}
	if caseKind == models.CaseKindPackage || caseKind == models.CaseKindContainerPackage {
		return evaluatePackagePredicate(pred, string(caseKind), in.Case, obs)
	}
	switch family {
	case string(models.CaseKindPackage), string(models.CaseKindContainerPackage):
		return evaluatePackagePredicate(pred, family, in.Case, obs)
	case string(models.CaseKindPort):
		return evaluatePortPredicate(pred, obs)
	case string(models.CaseKindSSH):
		return evaluateSSHPredicate(pred, obs)
	case string(models.CaseKindTLS):
		return evaluateTLSPredicate(pred, obs, obsTime)
	default:
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_case_family"}
	}
}

func ecosystemMatches(required, installed string) bool {
	req := canonicalText(required)
	pkg := canonicalText(installed)
	if req == pkg {
		return true
	}
	reqBase := normalizeEcosystem(req)
	pkgBase := normalizeEcosystem(pkg)
	if reqBase == "" || pkgBase == "" || reqBase != pkgBase {
		return false
	}
	// Base ecosystem match is sufficient when either side carries the host release suffix.
	return !strings.Contains(req, ":") || !strings.Contains(pkg, ":") || req == pkg
}

func packageMatches(req models.PackageFixRequirement, name, ecosystem, arch string) bool {
	if canonicalText(name) != canonicalText(req.PackageName) {
		return false
	}
	if !ecosystemMatches(req.Ecosystem, ecosystem) {
		return false
	}
	if req.Arch != "" && canonicalText(arch) != canonicalText(req.Arch) {
		return false
	}
	return true
}

func validateContainerInventory(facts models.SnapshotFacts) string {
	type namedContainer struct {
		id, imageID, image string
	}
	seenIDs := make(map[string]struct{}, len(facts.Docker.Containers))
	seenNames := make(map[string]namedContainer, len(facts.Docker.Containers))
	for _, container := range facts.Docker.Containers {
		id := canonicalText(container.ID)
		name := canonicalText(container.Name)
		imageID := canonicalImageID(container.ImageID)
		image := canonicalText(container.Image)
		if id != "" {
			if _, duplicate := seenIDs[id]; duplicate {
				return "ambiguous_container_inventory"
			}
			seenIDs[id] = struct{}{}
		}
		if name != "" {
			if prior, duplicate := seenNames[name]; duplicate {
				if prior.id != id || prior.imageID != imageID || prior.image != image {
					return "ambiguous_container_inventory"
				}
			} else {
				seenNames[name] = namedContainer{id: id, imageID: imageID, image: image}
			}
		}
	}
	return ""
}

func matchContainerPackage(expectedImageID string, pkg models.ContainerPackageInfo, facts models.SnapshotFacts) (bool, string) {
	target := canonicalImageID(expectedImageID)
	pkgID := canonicalText(pkg.ContainerID)
	pkgName := canonicalText(pkg.ContainerName)
	if pkgID == "" && pkgName == "" {
		return false, "unattributed_container_package"
	}
	if pkgID != "" {
		var match *models.DockerContainer
		for i := range facts.Docker.Containers {
			container := &facts.Docker.Containers[i]
			cid := canonicalText(container.ID)
			if cid == pkgID {
				match = container
				continue
			}
			if pkgName != "" && canonicalText(container.Name) == pkgName {
				return false, "container_identity_mismatch"
			}
		}
		if match == nil {
			return false, unresolvedContainerPackageReason(pkg, target)
		}
		if pkgName != "" && canonicalText(match.Name) != pkgName {
			return false, "container_identity_mismatch"
		}
		if skip, errReason := containerPackageImageConflict(pkg, *match, target); errReason != "" {
			return false, errReason
		} else if skip {
			return false, ""
		}
		return true, ""
	}
	candidates := make([]models.DockerContainer, 0, 1)
	for _, container := range facts.Docker.Containers {
		if canonicalText(container.Name) == pkgName {
			candidates = append(candidates, container)
		}
	}
	if len(candidates) == 0 {
		return false, unresolvedContainerPackageReason(pkg, target)
	}
	if len(candidates) > 1 {
		return false, "ambiguous_container_mapping"
	}
	if skip, errReason := containerPackageImageConflict(pkg, candidates[0], target); errReason != "" {
		return false, errReason
	} else if skip {
		return false, ""
	}
	return true, ""
}

func unresolvedContainerPackageReason(pkg models.ContainerPackageInfo, target string) string {
	if isContainerImageDigest(pkg.Image) && target != "" && canonicalImageID(pkg.Image) != canonicalImageID(target) {
		return ""
	}
	return "unresolved_container_package"
}

func containerPackageImageConflict(pkg models.ContainerPackageInfo, container models.DockerContainer, expectedImageID string) (bool, string) {
	if pkgName := canonicalText(pkg.ContainerName); pkgName != "" && canonicalText(container.Name) != "" && pkgName != canonicalText(container.Name) {
		return false, "container_identity_mismatch"
	}
	if pkgImage := canonicalText(pkg.Image); pkgImage != "" {
		if isContainerImageDigest(pkgImage) {
			if canonicalImageID(pkgImage) != canonicalImageID(container.ImageID) {
				return false, "container_identity_mismatch"
			}
		} else if containerImage := canonicalText(container.Image); containerImage != "" && pkgImage != containerImage &&
			canonicalImageID(pkg.Image) != canonicalImageID(container.ImageID) {
			return false, "container_identity_mismatch"
		}
	}
	if !isContainerImageDigest(expectedImageID) || !isContainerImageDigest(container.ImageID) {
		return false, "container_identity_mismatch"
	}
	if canonicalImageID(container.ImageID) != canonicalImageID(expectedImageID) {
		if canonicalText(container.State) == "running" {
			return true, ""
		}
		return false, "container_identity_mismatch"
	}
	return false, ""
}

func evaluatePackagePredicate(pred models.FrozenPredicate, family string, c models.Case, obs FreshEvidenceObservation) models.VerificationResult {
	if len(pred.Package) == 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unresolved_fix"}
	}
	if obs.OSVFailed {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "osv_unavailable"}
	}
	reqs := append([]models.PackageFixRequirement(nil), pred.Package...)
	sort.Slice(reqs, func(i, j int) bool {
		if reqs[i].AdvisoryID != reqs[j].AdvisoryID {
			return reqs[i].AdvisoryID < reqs[j].AdvisoryID
		}
		if reqs[i].Ecosystem != reqs[j].Ecosystem {
			return reqs[i].Ecosystem < reqs[j].Ecosystem
		}
		if reqs[i].PackageName != reqs[j].PackageName {
			return reqs[i].PackageName < reqs[j].PackageName
		}
		if reqs[i].Arch != reqs[j].Arch {
			return reqs[i].Arch < reqs[j].Arch
		}
		return reqs[i].RequiredFixedVersion < reqs[j].RequiredFixedVersion
	})
	ambiguous := false
	refs := make([]models.EvidenceRef, 0)
	for _, req := range reqs {
		if !SupportedVersionEcosystem(req.Ecosystem) {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_version_comparator"}
		}
		if strings.TrimSpace(req.PackageName) == "" || strings.TrimSpace(req.RequiredFixedVersion) == "" {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unresolved_fix"}
		}
		versions := make(map[string]struct{})
		reqManager := canonicalText(req.Manager)
		targetManager := canonicalText(c.Target.Manager)
		managerMismatch := reqManager != "" && targetManager != "" && reqManager != targetManager
		if family == string(models.CaseKindContainerPackage) {
			reqImageID := canonicalImageID(req.ImageID)
			targetImageID := canonicalImageID(c.Target.ImageID)
			if reqImageID != "" && targetImageID != "" && reqImageID != targetImageID {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "container_identity_mismatch"}, refs)
			}
			expectedImageID := reqImageID
			if expectedImageID == "" {
				expectedImageID = targetImageID
			}
			if expectedImageID == "" {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "missing_container_image_id"}, refs)
			}
			if !isContainerImageDigest(expectedImageID) {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_container_image_id"}, refs)
			}
			if managerMismatch {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_manager_mismatch"}, refs)
			}
			expectedManager := reqManager
			if expectedManager == "" {
				expectedManager = targetManager
			}
			if reason := validateContainerInventory(obs.Facts); reason != "" {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: reason}, refs)
			}
			matchedPkgs := make([]models.ContainerPackageInfo, 0)
			for _, pkg := range obs.Facts.ContainerPackages {
				if canonicalText(pkg.ContainerID) == "" && canonicalText(pkg.ContainerName) == "" {
					return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unattributed_container_package"}, refs)
				}
				if !packageMatches(req, pkg.Name, pkg.Ecosystem, pkg.Arch) {
					continue
				}
				if expectedManager != "" && canonicalText(pkg.Manager) != expectedManager {
					continue
				}
				matched, reason := matchContainerPackage(expectedImageID, pkg, obs.Facts)
				if reason != "" {
					return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: reason}, refs)
				}
				if !matched {
					continue
				}
				matchedPkgs = append(matchedPkgs, pkg)
			}
			if expectedManager == "" && len(matchedPkgs) > 1 {
				managers := make(map[string]struct{})
				matchedVersions := make(map[string]struct{})
				for _, pkg := range matchedPkgs {
					managers[canonicalText(pkg.Manager)] = struct{}{}
					matchedVersions[strings.TrimSpace(pkg.Version)] = struct{}{}
				}
				if len(managers) > 1 && len(matchedVersions) > 1 {
					return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ambiguous_package_manager"}, refs)
				}
			}
			for _, pkg := range matchedPkgs {
				versions[strings.TrimSpace(pkg.Version)] = struct{}{}
				refs = append(refs, makeEvidenceRef("package", "container_packages", canonicalText(pkg.Name),
					"container_package", canonicalText(pkg.ContainerID), canonicalText(pkg.ContainerName),
					canonicalText(pkg.Image), canonicalText(pkg.Name), strings.TrimSpace(pkg.Version),
					canonicalText(pkg.Ecosystem), canonicalText(pkg.Arch), canonicalText(pkg.Manager)))
			}
		} else {
			if c.Kind != models.CaseKindPackage || canonicalImageID(req.ImageID) != "" || canonicalImageID(c.Target.ImageID) != "" {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "container_target_mismatch"}, refs)
			}
			if managerMismatch {
				return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_manager_mismatch"}, refs)
			}
			expectedManager := reqManager
			if expectedManager == "" {
				expectedManager = targetManager
			}
			matched := make([]models.PackageInfo, 0)
			for _, pkg := range obs.Facts.Packages {
				if !packageMatches(req, pkg.Name, pkg.Ecosystem, pkg.Arch) {
					continue
				}
				if expectedManager != "" && canonicalText(pkg.Manager) != expectedManager {
					continue
				}
				matched = append(matched, pkg)
			}
			if expectedManager == "" && len(matched) > 1 {
				managers := make(map[string]struct{})
				matchedVersions := make(map[string]struct{})
				for _, pkg := range matched {
					managers[canonicalText(pkg.Manager)] = struct{}{}
					matchedVersions[strings.TrimSpace(pkg.Version)] = struct{}{}
				}
				if len(managers) > 1 && len(matchedVersions) > 1 {
					return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ambiguous_package_manager"}, refs)
				}
			}
			for _, pkg := range matched {
				versions[strings.TrimSpace(pkg.Version)] = struct{}{}
				refs = append(refs, makeEvidenceRef("package", "packages", canonicalText(pkg.Name),
					"package", canonicalText(pkg.Name), strings.TrimSpace(pkg.Version),
					canonicalText(pkg.Ecosystem), canonicalText(pkg.Arch), canonicalText(pkg.Manager)))
			}
		}
		if len(versions) == 0 {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_absent_not_proven"}
		}
		sortedVersions := make([]string, 0, len(versions))
		for version := range versions {
			sortedVersions = append(sortedVersions, version)
		}
		sort.Strings(sortedVersions)
		below := false
		for _, version := range sortedVersions {
			if version == "" {
				return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "package_version_missing"}
			}
			cmp, err := CompareEcosystemVersion(req.Ecosystem, version, req.RequiredFixedVersion)
			if err != nil {
				return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_version_comparator"}
			}
			if cmp < 0 {
				below = true
			}
		}
		if below {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "package_version_below_fix"}, refs)
		}
		if len(sortedVersions) > 1 {
			ambiguous = true
		}
	}
	if ambiguous {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ambiguous_package_identity"}, refs)
	}
	return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
}

func protocolMatches(required, observed string) bool {
	req := canonicalProtocol(required)
	if req == "" || req == "any" || req == "all" {
		return true
	}
	return req == canonicalProtocol(observed)
}

func requestedBindScopeMatches(required, observedAddr string, observedPublic bool) bool {
	req := canonicalText(required)
	if req == "" || req == "any" || req == "all" {
		return true
	}
	observed := NormalizeBindScope(observedAddr, observedPublic)
	switch req {
	case "public", "wildcard":
		return observedPublic || observed == "public" || observed == "wildcard"
	default:
		return observed == req || observed == "public" || observed == "wildcard"
	}
}

func containerNamespaceMatches(specNamespace string, socket models.ListeningSocket) bool {
	namespace := canonicalText(specNamespace)
	if namespace == "" || namespace == "host" || namespace == "any" || namespace == "all" {
		return true
	}
	return namespace == canonicalText(socket.ContainerID) || namespace == canonicalText(socket.ContainerName)
}

func portObservationRef(obs FreshEvidenceObservation) models.EvidenceRef {
	entries := make([]string, 0, len(obs.Facts.Ports)+8)
	for _, socket := range obs.Facts.Ports {
		entries = append(entries, strings.Join([]string{
			"socket", canonicalProtocol(socket.Protocol), NormalizeBindScope(socket.BindAddress, socket.Public),
			strconv.Itoa(socket.Port), strconv.FormatBool(socket.Public),
			canonicalText(socket.ContainerID), canonicalText(socket.ContainerName),
		}, "|"))
	}
	for _, container := range obs.Facts.Docker.Containers {
		for _, binding := range container.Ports {
			entries = append(entries, strings.Join([]string{
				"docker", canonicalText(container.ID), canonicalText(container.Name),
				NormalizeBindScope(binding.HostIP, true), strconv.Itoa(binding.HostPort),
				strconv.Itoa(binding.ContainerPort), canonicalProtocol(binding.Protocol),
			}, "|"))
		}
	}
	sort.Strings(entries)
	coverage := "nil"
	if collector, ok := obs.Collectors["ports"]; ok && collector.PortsCompleteFamilies != nil {
		coverage = strconv.FormatBool(*collector.PortsCompleteFamilies)
	}
	entries = append(entries, "coverage="+coverage)
	entries = append(entries, "docker="+strconv.FormatBool(obs.Facts.Docker.Available))
	return makeEvidenceRef("port_scan", "ports", "socket_set", entries...)
}

func evaluatePortPredicate(pred models.FrozenPredicate, observation FreshEvidenceObservation) models.VerificationResult {
	obs := observation
	if pred.Port == nil || pred.Port.Port <= 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_port_predicate"}
	}
	scanRef := portObservationRef(obs)
	refs := []models.EvidenceRef{scanRef}
	collector := obs.Collectors["ports"]
	if collector.PortsCompleteFamilies == nil || !*collector.PortsCompleteFamilies {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "incomplete_port_coverage"}, refs)
	}
	if collector.PortNamespaceCoverage != nil && !*collector.PortNamespaceCoverage {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "incomplete_port_namespace_coverage"}, refs)
	}
	spec := pred.Port
	scope := canonicalText(spec.BindScope)
	if scope != "" && scope != "any" && scope != "all" {
		scope = NormalizeBindScope(scope, scope == "public")
	}
	for _, socket := range obs.Facts.Ports {
		if socket.Port != spec.Port || !protocolMatches(spec.Protocol, socket.Protocol) {
			continue
		}
		if !containerNamespaceMatches(spec.NetNamespace, socket) {
			continue
		}
		if requestedBindScopeMatches(scope, socket.BindAddress, socket.Public) {
			refs = append(refs, makeEvidenceRef("port_listener", "ports", strconv.Itoa(socket.Port),
				canonicalProtocol(socket.Protocol), NormalizeBindScope(socket.BindAddress, socket.Public),
				strconv.Itoa(socket.Port), strconv.FormatBool(socket.Public), canonicalText(socket.ContainerID)))
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "port_still_listening"}, refs)
		}
	}
	for _, container := range obs.Facts.Docker.Containers {
		for _, binding := range container.Ports {
			if binding.HostPort != spec.Port || !protocolMatches(spec.Protocol, binding.Protocol) {
				continue
			}
			bindingScope := NormalizeBindScope(binding.HostIP, false)
			isPublicHostIP := bindingScope != "loopback"
			if !requestedBindScopeMatches(scope, binding.HostIP, isPublicHostIP) {
				continue
			}
			refs = append(refs, makeEvidenceRef("docker_port_binding", "docker", canonicalText(container.ID),
				canonicalText(container.ID), canonicalText(container.Name), NormalizeBindScope(binding.HostIP, true),
				strconv.Itoa(binding.HostPort), canonicalProtocol(binding.Protocol)))
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "port_still_listening"}, refs)
		}
	}
	return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
}

func sshEvidenceRef(obs FreshEvidenceObservation, directive, observedValue string) models.EvidenceRef {
	files := append([]string(nil), obs.Facts.SSH.ConfigFiles...)
	sort.Strings(files)
	return makeEvidenceRef("ssh_directive", "ssh", directive,
		directive, observedValue, strings.Join(files, "\x00"),
		strconv.FormatBool(obs.Facts.SSH.Present))
}

func sshComplianceRef(obs FreshEvidenceObservation) models.EvidenceRef {
	algorithms := []string(nil)
	pqc := false
	if obs.Facts.Compliance != nil {
		algorithms = append(algorithms, obs.Facts.Compliance.SSHKexAlgorithms...)
		pqc = obs.Facts.Compliance.SSHPQCKex
	}
	sort.Strings(algorithms)
	material := append([]string{"ssh_pqc_kex", strings.Join(algorithms, "\x00")}, strconv.FormatBool(pqc))
	return makeEvidenceRef("ssh_pqc_kex", "compliance", canonicalConfigID(""), material...)
}

func evaluateSSHPredicate(pred models.FrozenPredicate, observation FreshEvidenceObservation) models.VerificationResult {
	obs := observation
	if pred.SSH == nil || strings.TrimSpace(pred.SSH.Directive) == "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_ssh_predicate"}
	}
	collector := obs.Collectors["ssh"]
	ssh := obs.Facts.SSH
	if collector.SSHUnresolvedMatch || collector.SSHIncludesReadable == nil || !*collector.SSHIncludesReadable ||
		ssh.HasMatchBlocks || len(ssh.UnreadableIncludes) > 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_config_ambiguous"}
	}
	if !collector.SSHEffectiveObserved || !ssh.Present || !ssh.EffectiveObserved {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}
	}
	directive := canonicalText(pred.SSH.Directive)
	switch directive {
	case "permit_root_login":
		value := canonicalText(ssh.PermitRootLogin)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		expected := canonicalText(pred.SSH.Expected)
		allowed := false
		switch expected {
		case "", "no":
			allowed = value == "no"
		case "no|prohibit-password", "prohibit-password|no":
			allowed = value == "no" || value == "prohibit-password"
		default:
			allowed = value == expected
		}
		if allowed {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "password_authentication":
		value := canonicalText(ssh.PasswordAuthentication)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if value == "no" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "permit_empty_passwords":
		value := canonicalText(ssh.PermitEmptyPasswords)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if value == "no" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "x11_forwarding":
		value := canonicalText(ssh.X11Forwarding)
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, value)}
		if value == "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if value == "no" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "max_auth_tries":
		refs := []models.EvidenceRef{sshEvidenceRef(obs, directive, strconv.Itoa(ssh.MaxAuthTries))}
		if ssh.MaxAuthTries <= 0 {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if ssh.MaxAuthTries <= 4 {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	case "ssh_pqc_kex":
		refs := []models.EvidenceRef{sshComplianceRef(obs), sshEvidenceRef(obs, directive, strconv.FormatBool(obs.Facts.Compliance != nil && obs.Facts.Compliance.SSHPQCKex))}
		if obs.Facts.Compliance == nil {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "ssh_directive_unobserved"}, refs)
		}
		if obs.Facts.Compliance.SSHPQCKex {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
		}
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: "ssh_directive_insecure"}, refs)
	default:
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_ssh_directive"}
	}
}

func parseTLSVersionRank(version string) (int, bool) {
	value := strings.ToUpper(strings.TrimSpace(version))
	if value == "" {
		return 0, false
	}
	value = strings.ReplaceAll(value, "_", ".")
	value = strings.ReplaceAll(value, " ", "")
	value = strings.TrimPrefix(value, "TLS")
	value = strings.TrimPrefix(value, "V")
	value = strings.TrimPrefix(value, ".")
	switch value {
	case "1.0":
		return 10, true
	case "1.1":
		return 11, true
	case "1.2":
		return 12, true
	case "1.3":
		return 13, true
	}
	return 0, false
}

func tlsTrustValidated(trusted map[string]bool, endpoints ...string) bool {
	if len(trusted) == 0 {
		return false
	}
	matched := false
	for _, endpoint := range endpoints {
		if endpoint == "" {
			continue
		}
		canonical := canonicalEndpoint(endpoint)
		if canonical == "" {
			continue
		}
		for key, ok := range trusted {
			if key != endpoint && key != canonical && canonicalEndpoint(key) != canonical {
				continue
			}
			if !ok {
				return false
			}
			matched = true
		}
	}
	return matched
}

func tlsCertEvidenceRefs(obs FreshEvidenceObservation, matches []models.TLSCertInfo) []models.EvidenceRef {
	collector := obs.Collectors["tls"]
	refs := make([]models.EvidenceRef, 0, len(matches))
	for _, cert := range matches {
		trusted := tlsTrustValidated(collector.TLSTrustValidated, cert.Target)
		sans := append([]string(nil), cert.SANs...)
		sort.Strings(sans)
		refs = append(refs, makeEvidenceRef("tls_cert", "tls", canonicalText(cert.Source)+"|"+canonicalEndpoint(cert.Target),
			canonicalText(cert.Source), canonicalEndpoint(cert.Target), cert.Subject, cert.Issuer, strings.Join(sans, "\x00"),
			cert.TLSVersion, cert.CipherSuite, cert.KeyExchange, strconv.FormatBool(cert.PQCKeyExchange),
			strings.ToUpper(strings.TrimSpace(cert.PublicKeyAlgo)), strconv.Itoa(cert.PublicKeyBits),
			strings.ToUpper(strings.TrimSpace(cert.SignatureAlgo)),
			cert.NotBefore.UTC().Format(time.RFC3339Nano), cert.NotAfter.UTC().Format(time.RFC3339Nano),
			strconv.FormatBool(cert.SelfSigned), strconv.FormatBool(cert.Expired), strconv.Itoa(cert.DaysRemaining),
			strconv.FormatBool(trusted), cert.Error))
	}
	return refs
}

func evaluateTLSPredicate(pred models.FrozenPredicate, observation FreshEvidenceObservation, now time.Time) models.VerificationResult {
	obs := observation
	if pred.TLS == nil {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_tls_predicate"}
	}
	spec := pred.TLS
	source := canonicalText(spec.Source)
	endpoint := canonicalEndpoint(spec.Endpoint)
	if source == "" && endpoint == "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_observation_missing_or_failed"}
	}
	matches := make([]models.TLSCertInfo, 0)
	for _, cert := range obs.Facts.TLSCerts {
		if endpoint != "" && canonicalEndpoint(cert.Target) != endpoint {
			continue
		}
		if source != "" && canonicalText(cert.Source) != source {
			continue
		}
		matches = append(matches, cert)
	}
	if len(matches) == 0 {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_observation_missing_or_failed"}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Source != matches[j].Source {
			return matches[i].Source < matches[j].Source
		}
		if matches[i].Target != matches[j].Target {
			return matches[i].Target < matches[j].Target
		}
		return matches[i].Subject < matches[j].Subject
	})
	refs := tlsCertEvidenceRefs(obs, matches)
	for _, cert := range matches {
		if strings.TrimSpace(cert.Error) != "" {
			return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_collector_error"}, refs)
		}
	}
	hasExplicitTrust := false
	for _, cert := range matches {
		if cert.TrustVerified != nil || strings.TrimSpace(cert.TrustError) != "" {
			hasExplicitTrust = true
			break
		}
	}
	firstFailed, firstUnknown := "", ""
	for _, cert := range matches {
		result := evaluateTLSCert(spec, cert, obs.Collectors["tls"], now)
		if spec.RequireValid && hasExplicitTrust && cert.TrustVerified == nil && result.Status == models.VerificationStatusPassed {
			result = models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_trust_unvalidated"}
		}
		if result.Status == models.VerificationStatusFailed && firstFailed == "" {
			firstFailed = result.ReasonCode
		}
		if result.Status == models.VerificationStatusUnknown && firstUnknown == "" {
			firstUnknown = result.ReasonCode
		}
	}
	if firstFailed != "" {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: firstFailed}, refs)
	}
	if firstUnknown != "" {
		return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: firstUnknown}, refs)
	}
	return withEvidenceRefs(models.VerificationResult{Status: models.VerificationStatusPassed}, refs)
}

func evaluateTLSCert(spec *models.TLSPredicateSpec, cert models.TLSCertInfo, collector CollectorObservation, obsTime time.Time) models.VerificationResult {
	if strings.TrimSpace(cert.Error) != "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_collector_error"}
	}
	failedReason, unknownReason := "", ""
	setFailed := func(reason string) {
		if failedReason == "" {
			failedReason = reason
		}
	}
	setUnknown := func(reason string) {
		if unknownReason == "" {
			unknownReason = reason
		}
	}
	if !cert.NotBefore.IsZero() {
		if !cert.NotAfter.IsZero() && cert.NotBefore.After(cert.NotAfter) {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "invalid_cert_interval"}
		}
		if obsTime.Before(cert.NotBefore) {
			setFailed("cert_not_yet_valid")
		}
	}
	if (spec.RequireValid || spec.MinDaysValid > 0) && cert.NotAfter.IsZero() {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "missing_cert_not_after"}
	}
	if spec.RequireMinTLS != "" {
		requiredRank, ok := parseTLSVersionRank(spec.RequireMinTLS)
		if !ok {
			setUnknown("invalid_tls_predicate")
		} else {
			observedRank, observedOK := parseTLSVersionRank(cert.TLSVersion)
			if !observedOK {
				setUnknown("tls_observation_missing_or_failed")
			} else if observedRank < requiredRank {
				setFailed("tls_protocol_below_minimum")
			}
		}
	}
	if spec.RequireNoWeak {
		if strings.TrimSpace(cert.PublicKeyAlgo) == "" || strings.TrimSpace(cert.SignatureAlgo) == "" {
			return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "tls_key_metadata_missing"}
		}
		algo := strings.ToUpper(strings.TrimSpace(cert.PublicKeyAlgo))
		bits := cert.PublicKeyBits
		switch {
		case algo == "":
			setUnknown("tls_key_observation_missing")
		case strings.Contains(algo, "RSA"):
			if bits <= 0 {
				setUnknown("tls_key_observation_missing")
			} else if bits < 2048 {
				setFailed("tls_weak_key")
			}
		case strings.Contains(algo, "ECDSA"):
			if bits <= 0 {
				setUnknown("tls_key_observation_missing")
			} else if bits < 256 {
				setFailed("tls_weak_key")
			}
		case strings.Contains(algo, "ED25519"):
			// Ed25519 is fixed at a strong security level.
		default:
			setUnknown("tls_key_observation_missing")
		}
		signature := strings.ToUpper(strings.TrimSpace(cert.SignatureAlgo))
		for _, weak := range []string{"SHA1", "MD5", "MD2"} {
			if strings.Contains(signature, weak) {
				setFailed("tls_weak_signature")
			}
		}
	}
	if spec.RequirePQCKex {
		liveProbe := canonicalText(cert.Source) == "probe" && strings.TrimSpace(cert.KeyExchange) != ""
		if !liveProbe {
			setUnknown("tls_pqc_kex_unobserved")
		} else if !cert.PQCKeyExchange || !isPQCKeyExchangeGroup(cert.KeyExchange) {
			setFailed("tls_pqc_kex_absent")
		}
	}
	if spec.RequireValid || spec.MinDaysValid > 0 {
		if cert.Expired {
			setFailed("tls_certificate_expired")
		}
		if !cert.NotAfter.IsZero() && !cert.NotAfter.After(obsTime) {
			setFailed("tls_certificate_expired")
		}
	}
	if spec.RequireValid {
		if cert.SelfSigned {
			setFailed("tls_certificate_self_signed")
		}
		if collector.TLSTrustComplete != nil && !*collector.TLSTrustComplete {
			setUnknown("tls_trust_incomplete")
		}
		if strings.TrimSpace(cert.TrustError) != "" || (cert.TrustVerified != nil && !*cert.TrustVerified) {
			setUnknown("tls_trust_unvalidated")
		}
		trusted := tlsTrustValidated(collector.TLSTrustValidated, spec.Endpoint, cert.Target)
		if !trusted {
			setUnknown("tls_trust_unvalidated")
		}
	}
	if spec.MinDaysValid > 0 && !cert.NotAfter.IsZero() {
		remaining := cert.NotAfter.Sub(obsTime)
		if remaining < 0 {
			setFailed("tls_certificate_expired")
		} else if days := int(math.Floor(remaining.Hours() / 24)); days <= spec.MinDaysValid {
			setFailed("tls_certificate_expiring")
		}
		if cert.DaysRemaining < 0 {
			setFailed("tls_certificate_expired")
		} else if cert.DaysRemaining > 0 && cert.DaysRemaining <= spec.MinDaysValid {
			setFailed("tls_certificate_expiring")
		}
	}
	if failedReason != "" {
		return models.VerificationResult{Status: models.VerificationStatusFailed, ReasonCode: failedReason}
	}
	if unknownReason != "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: unknownReason}
	}
	return models.VerificationResult{Status: models.VerificationStatusPassed}
}

func isPQCKeyExchangeGroup(group string) bool {
	lower := strings.ToLower(strings.TrimSpace(group))
	for _, marker := range []string{"mlkem", "kyber", "sntrup", "frodokem"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
