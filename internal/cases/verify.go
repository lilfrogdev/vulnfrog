package cases

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/kernelposture"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/purl"
)

const (
	DefaultClockSkewTolerance   = 5 * time.Minute
	DefaultFreshnessBudget      = 15 * time.Minute
	MinSupportedCoverageVersion = 1
)

type CollectorObservation struct {
	Present                  bool
	Status                   string
	Authoritative            bool
	StartedAt                time.Time
	CollectedAt              time.Time
	CoverageVersion          int
	Truncated                bool
	CarriedForward           bool
	Error                    string
	ObservationState         string     `json:"observation_state,omitempty"`
	ObservationReason        string     `json:"observation_reason,omitempty"`
	ObservationObservedAt    *time.Time `json:"observation_observed_at,omitempty"`
	SchemaVersion            int        `json:"schema_version,omitempty"`
	ObservationSchemaVersion int        `json:"observation_schema_version,omitempty"`
	SSHIncludesReadable      *bool
	SSHUnresolvedMatch       bool
	SSHEffectiveObserved     bool
	PortsCompleteFamilies    *bool
	PortNamespaceCoverage    *bool `json:"port_namespace_coverage,omitempty"`
	TLSTrustComplete         *bool `json:"tls_trust_complete,omitempty"`
	TLSTrustValidated        map[string]bool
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

func requiredCollectorsForCase(c models.Case, set models.FrozenPredicateSet, obs FreshEvidenceObservation, idx *snapshotIndex) []string {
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
	checkHost:
		for _, pred := range set.Predicates {
			for _, req := range pred.Package {
				if kernelposture.IsKernelImagePackageName(req.PackageName) {
					add["host"] = struct{}{}
					break checkHost
				}
				eff := effectivePackageRequirement(req, c.Target)
				manager := canonicalText(eff.Manager)
				if manager == "" {
					manager = canonicalText(c.Target.Manager)
				}
				for _, i := range idx.hostPackageIndices(eff.PackageName) {
					pkg := idx.facts.Packages[i]
					if manager != "" && pkg.Manager != "" && canonicalText(pkg.Manager) != manager {
						continue
					}
					if (eff.CaseSensitive && strings.TrimSpace(pkg.Name) != strings.TrimSpace(eff.PackageName)) ||
						(eff.Arch != "" && pkg.Arch != "" && purl.CanonicalArch(eff.Arch) != purl.CanonicalArch(pkg.Arch)) {
						continue
					}
					if analyzer.PackageRequiresHostIdentity(pkg, eff.Ecosystem, obs.Facts.Host.Distro) {
						add["host"] = struct{}{}
						break checkHost
					}
				}
			}
		}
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
		if obs.Facts.Docker.Available || len(obs.Facts.Docker.Containers) > 0 || strings.TrimSpace(obs.Facts.Docker.UnsupportedRuntime) != "" {
			dockerDep = true
		}
		for _, socket := range obs.Facts.Ports {
			if strings.TrimSpace(socket.ContainerID) != "" || strings.TrimSpace(socket.ContainerName) != "" {
				dockerDep = true
			}
		}
		if col, ok := obs.Collectors["docker"]; ok && col.Present {
			dockerAbsent := canonicalText(col.Status) == models.CollectorStatusUnsupported &&
				strings.TrimSpace(obs.Facts.Docker.UnsupportedRuntime) == "" &&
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

func collectorFailureReason(obs CollectorObservation, factsSchemaVersion int, deployedMs int64, skew, budget time.Duration, snapshotCollectedAt, ingestedAt, now time.Time) string {
	if !obs.Present {
		return "missing_collector_report"
	}
	if canonicalText(obs.ObservationState) == models.ObservationStateUnknown {
		reason := canonicalText(obs.ObservationReason)
		if reason == "" {
			return "observation_unknown"
		}
		return "observation_" + reason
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
	if obs.ObservationObservedAt != nil {
		observedAt := *obs.ObservationObservedAt
		if observedAt.IsZero() {
			return "invalid_collector_timestamps"
		}
		if observedAt.UnixMilli() < deployedMs {
			return "predeployment_collection"
		}
		if observedAt.After(ingestedAt.Add(skew)) || observedAt.After(snapshotCollectedAt.Add(skew)) || observedAt.After(now.Add(skew)) {
			return "stale_or_skewed_evidence"
		}
		if ingestedAt.Sub(observedAt) > budget || now.Sub(observedAt) > budget+skew {
			return "stale_or_skewed_evidence"
		}
	}
	if obs.ObservationState != "" || obs.ObservationReason != "" || obs.ObservationObservedAt != nil || obs.ObservationSchemaVersion != 0 {
		rawObs := models.Observation{
			State:         obs.ObservationState,
			Reason:        obs.ObservationReason,
			ObservedAt:    obs.ObservationObservedAt,
			SchemaVersion: obs.ObservationSchemaVersion,
		}
		if err := models.ValidateObservation(rawObs); err != nil {
			return "inconsistent_collector_observation"
		}
		requireObservedAt := factsSchemaVersion >= models.CurrentEvidenceSchemaVersion ||
			obs.SchemaVersion >= models.CurrentEvidenceSchemaVersion ||
			obs.ObservationSchemaVersion >= models.CurrentObservationSchemaVersion
		if state, reason := models.EvaluateResourceObservation(&rawObs, ingestedAt, budget, skew, requireObservedAt); state == models.ObservationStateUnknown {
			if reason == "" {
				return "observation_unknown"
			}
			return "observation_" + reason
		}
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
	return evaluateVerificationWithContext(in, nil)
}

func evaluateVerificationWithContext(in VerificationInput, vc *verificationContext) VerificationOutcome {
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
	in.Now, in.FreshnessBudget, in.ClockSkewTolerance = now, budget, skew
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

	var observationIdx *snapshotIndex
	if caseKind == models.CaseKindPackage {
		observationIdx = resolveObservationIndex(vc, obs, nil)
	}
	required := requiredCollectorsForCase(in.Case, set, obs, observationIdx)
	deployedMs := *in.Change.DeployedMs
	latestRequiredCollected := time.Time{}
	for _, name := range required {
		collector, ok := obs.Collectors[name]
		if !ok {
			return block("missing_collector_report")
		}
		if reason := collectorFailureReason(collector, obs.Facts.EvidenceSchemaVersion, deployedMs, skew, budget, obs.SnapshotCollectedAt, obs.SnapshotIngestedAt, now); reason != "" {
			return block(reason)
		}
		if rawRep, hasRaw := obs.Facts.RawCollectorReport(name); hasRaw && rawRep.Observation != nil {
			if err := models.ValidateObservation(*rawRep.Observation); err != nil {
				return block("inconsistent_collector_observation")
			}
			if rawRep.Observation.ObservedAt != nil && rawRep.Observation.ObservedAt.UnixMilli() < deployedMs {
				return block("predeployment_collection")
			}
			requireObservedAt := models.ObservationRequiresTimestamp(obs.Facts, rawRep, rawRep.Observation)
			if state, reason := models.EvaluateResourceObservation(rawRep.Observation, obs.SnapshotIngestedAt, budget, skew, requireObservedAt); state == models.ObservationStateUnknown {
				if reason == "" {
					return block("observation_unknown")
				}
				return block("observation_" + reason)
			}
			if state, reason := models.EvaluateResourceObservation(rawRep.Observation, now, budget+skew, skew, requireObservedAt); state == models.ObservationStateUnknown {
				if reason == "" {
					return block("observation_unknown")
				}
				return block("observation_" + reason)
			}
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
		CollectionMode:        obs.Facts.CollectionMode,
		EvidenceEpoch:         obs.EvidenceEpoch,
		EvidenceSchemaVersion: obs.Facts.EvidenceSchemaVersion,
		AgentCapabilities:     obs.Facts.AgentCapabilities,
		LoadedLibraries:       obs.Facts.LoadedLibraries,
		CollectorReports:      make(map[string]models.CollectorReport, len(obs.Collectors)),
	}
	for name, collector := range obs.Collectors {
		if !collector.Present {
			continue
		}
		rep := models.CollectorReport{
			Status:          collector.Status,
			Error:           collector.Error,
			StartedAt:       collector.StartedAt,
			CollectedAt:     collector.CollectedAt,
			Authoritative:   collector.Authoritative,
			CoverageVersion: collector.CoverageVersion,
			Truncated:       collector.Truncated,
			SchemaVersion:   collector.SchemaVersion,
		}
		if collector.ObservationState != "" || collector.ObservationReason != "" ||
			collector.ObservationObservedAt != nil || collector.ObservationSchemaVersion != 0 {
			rep.Observation = &models.Observation{
				State:         collector.ObservationState,
				Reason:        collector.ObservationReason,
				SchemaVersion: collector.ObservationSchemaVersion,
				ObservedAt:    copyTimePtr(collector.ObservationObservedAt),
			}
		}
		valFacts.CollectorReports[name] = rep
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
		result := evaluatePredicate(pred, in, obs, obsTime, vc, &observationIdx)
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

func resolveObservationIndex(vc *verificationContext, obs FreshEvidenceObservation, cached **snapshotIndex) *snapshotIndex {
	if cached != nil && *cached != nil {
		return *cached
	}
	var idx *snapshotIndex
	if vc != nil {
		idx = vc.observationIndex(obs)
	}
	if idx == nil {
		idx = newSnapshotIndexFromFacts(obs.Facts)
	}
	if cached != nil {
		*cached = idx
	}
	return idx
}

func evaluatePredicate(pred models.FrozenPredicate, in VerificationInput, obs FreshEvidenceObservation, obsTime time.Time, vc *verificationContext, observationIdx **snapshotIndex) models.VerificationResult {
	if pred.UnsupportedReason != "" {
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: pred.UnsupportedReason}
	}
	family := strings.ToLower(strings.TrimSpace(pred.Family))
	caseKind := in.Case.Kind
	if caseKind == "" {
		caseKind = in.Case.Target.Kind
	}
	if caseKind == models.CaseKindPackage || caseKind == models.CaseKindContainerPackage {
		return evaluatePackagePredicate(pred, string(caseKind), in, obs, resolveObservationIndex(vc, obs, observationIdx))
	}
	switch family {
	case string(models.CaseKindPackage), string(models.CaseKindContainerPackage):
		return evaluatePackagePredicate(pred, family, in, obs, resolveObservationIndex(vc, obs, observationIdx))
	case string(models.CaseKindPort):
		return evaluatePortPredicate(pred, obs, vc)
	case string(models.CaseKindSSH):
		return evaluateSSHPredicate(pred, obs)
	case string(models.CaseKindTLS):
		return evaluateTLSPredicate(pred, obs, obsTime)
	default:
		return models.VerificationResult{Status: models.VerificationStatusUnknown, ReasonCode: "unsupported_case_family"}
	}
}
