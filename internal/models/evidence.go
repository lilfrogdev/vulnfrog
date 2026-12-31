package models

import (
	"encoding/json"
	"fmt"
	"slices"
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

const (
	CurrentEvidenceSchemaVersion    = 2
	CurrentObservationSchemaVersion = 1

	ObservationStatePresent = "present"
	ObservationStateAbsent  = "absent"
	ObservationStateUnknown = "unknown"

	ObservationReasonDenied      = "denied"
	ObservationReasonUnsupported = "unsupported"
	ObservationReasonTruncated   = "truncated"
	ObservationReasonPartial     = "partial"
	ObservationReasonSkipped     = "skipped"
	ObservationReasonStale       = "stale"
	ObservationReasonLegacyAgent = "legacy_agent"
	ObservationReasonLivepatched = "livepatched"
	ObservationReasonAmbiguous   = "ambiguous"

	CapabilityEvidenceCoverageV1    = "evidence_coverage_v1"
	CapabilityProcessExeInspection  = "process_exe_inspection"
	CapabilityContainerPreloadCheck = "container_preload_check"
	CapabilityKernelPosture         = "kernel_posture"

	MaxAgentCapabilities      = 32
	MaxObservationDetail      = 256
	MaxKernelLivepatchEntries = 32
)

type Observation struct {
	State         string     `json:"state"`
	Reason        string     `json:"reason,omitempty"`
	SchemaVersion int        `json:"schema_version,omitempty"`
	ObservedAt    *time.Time `json:"observed_at,omitempty"`
	Detail        string     `json:"detail,omitempty"`
}

type KernelLivepatchInfo struct {
	Active   bool     `json:"active"`
	Provider string   `json:"provider,omitempty"`
	Patches  []string `json:"patches,omitempty"`
	State    string   `json:"state,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

type CollectorAuthorityOptions struct {
	ReferenceNow       time.Time
	MaxFreshnessAge    time.Duration
	MaxClockSkew       time.Duration
	RequireSchemaVer   int
	RequiredCapability string
	RequireRawReport   bool
	CarriedCollectors  map[string]bool
}

type FreshnessWindow struct {
	ReferenceNow time.Time
	IngestNow    time.Time
	MaxAge       time.Duration
	MaxClockSkew time.Duration
}

func NewFreshnessWindow(referenceNow, ingestNow time.Time, maxAge, maxClockSkew time.Duration) FreshnessWindow {
	if maxAge <= 0 {
		maxAge = DefaultMaxFreshnessAge
	}
	if maxClockSkew <= 0 {
		maxClockSkew = DefaultMaxClockSkew
	}
	return FreshnessWindow{ReferenceNow: referenceNow, IngestNow: ingestNow, MaxAge: maxAge, MaxClockSkew: maxClockSkew}
}

// Age is bounded by the later clock, while future skew is bounded by the earlier clock.
func (w FreshnessWindow) EffectiveNow() time.Time {
	if w.IngestNow.After(w.ReferenceNow) {
		return w.IngestNow
	}
	return w.ReferenceNow
}

func (w FreshnessWindow) Age(observedAt time.Time) time.Duration {
	return max(0, w.EffectiveNow().Sub(observedAt))
}

func (w FreshnessWindow) IsFutureSkewed(observedAt time.Time) bool {
	return (!w.ReferenceNow.IsZero() && observedAt.After(w.ReferenceNow.Add(w.MaxClockSkew))) ||
		(!w.IngestNow.IsZero() && observedAt.After(w.IngestNow.Add(w.MaxClockSkew)))
}

func (w FreshnessWindow) IsFresh(observedAt time.Time) bool {
	return !w.ReferenceNow.IsZero() && !w.IngestNow.IsZero() && !observedAt.IsZero() &&
		w.MaxAge > 0 && w.MaxClockSkew >= 0 && !w.IsFutureSkewed(observedAt) && w.Age(observedAt) <= w.MaxAge
}

func (w FreshnessWindow) ValidateTimestamp(observedAt time.Time) (fresh bool, reason string) {
	if !w.IsFresh(observedAt) {
		return false, ObservationReasonStale
	}
	return true, ""
}

type EvidenceAuthority struct {
	Collector     string
	Authoritative bool
	Fresh         bool
	Carried       bool
	Truncated     bool
	Status        string
	Reason        string
	SchemaVersion int
	Capabilities  []string
}

func (a EvidenceAuthority) HasCapability(cap string) bool {
	return ValidCapabilityToken(cap) && slices.Contains(a.Capabilities, cap)
}

func (a EvidenceAuthority) IsTrustworthy() bool {
	return a.Collector != "" && a.Authoritative && a.Fresh && !a.Carried && !a.Truncated &&
		a.Status == CollectorStatusComplete && a.Reason == ""
}

// The window supplies both clocks; authority options may further restrict its time limits.
func EvaluateEvidenceAuthority(facts SnapshotFacts, collector string, window FreshnessWindow, opts CollectorAuthorityOptions) EvidenceAuthority {
	rep, found := facts.RawCollectorReport(collector)
	a := EvidenceAuthority{
		Collector: collector, Status: rep.Status, Truncated: rep.Truncated, SchemaVersion: rep.SchemaVersion,
		Carried: opts.CarriedCollectors[collector] || rep.Observation.IsCarriedInventory(),
	}
	if !found || strings.TrimSpace(collector) == "" || !validCapabilityList(facts.AgentCapabilities) || !validCapabilityList(rep.Capabilities) {
		a.Reason = ObservationReasonPartial
		return a
	}
	a.Capabilities = slices.Concat(facts.AgentCapabilities, rep.Capabilities)
	if opts.MaxFreshnessAge > 0 {
		window.MaxAge = min(window.MaxAge, opts.MaxFreshnessAge)
	}
	if opts.MaxClockSkew > 0 {
		window.MaxClockSkew = min(window.MaxClockSkew, opts.MaxClockSkew)
	}
	a.Fresh = !a.Carried && window.IsFresh(rep.CollectedAt) &&
		(rep.StartedAt.IsZero() || (!rep.StartedAt.After(rep.CollectedAt) && window.IsFresh(rep.StartedAt)))
	if obs := rep.Observation; obs != nil {
		a.Fresh = a.Fresh && obs.ObservedAt != nil && window.IsFresh(*obs.ObservedAt)
	}
	switch {
	case a.Carried:
		a.Reason = ObservationReasonStale
	case a.Truncated:
		a.Reason = ObservationReasonTruncated
	case rep.SchemaVersion < opts.RequireSchemaVer || facts.EvidenceSchemaVersion < opts.RequireSchemaVer:
		a.Reason = ObservationReasonLegacyAgent
	default:
		opts.ReferenceNow = window.EffectiveNow()
		opts.MaxFreshnessAge, opts.MaxClockSkew = window.MaxAge, window.MaxClockSkew
		a.Authoritative, a.Reason = EvaluateCollectorAuthority(facts, collector, opts)
		if a.Authoritative && !a.Fresh {
			a.Authoritative, a.Reason = false, ObservationReasonStale
		}
	}
	return a
}

func ValidObservationState(state string) bool {
	switch state {
	case ObservationStatePresent, ObservationStateAbsent, ObservationStateUnknown:
		return true
	default:
		return false
	}
}

func ValidObservationReason(reason string) bool {
	switch reason {
	case "",
		ObservationReasonDenied,
		ObservationReasonUnsupported,
		ObservationReasonTruncated,
		ObservationReasonPartial,
		ObservationReasonSkipped,
		ObservationReasonStale,
		ObservationReasonLegacyAgent,
		ObservationReasonLivepatched,
		ObservationReasonAmbiguous:
		return true
	default:
		return false
	}
}

func ValidateObservation(o Observation) error {
	if !ValidObservationState(o.State) {
		return fmt.Errorf("invalid observation state %q", o.State)
	}
	if !ValidObservationReason(o.Reason) {
		return fmt.Errorf("invalid observation reason %q", o.Reason)
	}
	if o.State == ObservationStateUnknown {
		if o.Reason == "" {
			return fmt.Errorf("unknown observation requires a reason")
		}
	} else if o.Reason != "" {
		return fmt.Errorf("observation state %q must not include a reason", o.State)
	}
	if o.SchemaVersion < 0 || o.SchemaVersion > CurrentObservationSchemaVersion {
		return fmt.Errorf("unsupported observation schema_version %d", o.SchemaVersion)
	}
	if o.ObservedAt != nil && o.ObservedAt.IsZero() {
		return fmt.Errorf("observation observed_at must be non-zero")
	}
	if !validBoundedText(o.Detail, MaxObservationDetail) {
		return fmt.Errorf("observation detail is invalid or exceeds %d characters", MaxObservationDetail)
	}
	return nil
}

func ValidCapabilityToken(token string) bool {
	if len(token) == 0 || len(token) > 64 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validCapabilityList(caps []string) bool {
	if len(caps) > MaxAgentCapabilities {
		return false
	}
	for _, token := range caps {
		if !ValidCapabilityToken(token) {
			return false
		}
	}
	return true
}

func (f SnapshotFacts) HasCollectorCapability(collectorName, capability string) bool {
	if capability == "" {
		return false
	}
	for _, token := range f.AgentCapabilities {
		if token == capability {
			return true
		}
	}
	if collectorName == "" {
		return false
	}
	rep, ok := f.CollectorReports[collectorName]
	if !ok {
		return false
	}
	for _, token := range rep.Capabilities {
		if token == capability {
			return true
		}
	}
	return false
}

func EvaluateResourceObservation(obs *Observation, refNow time.Time, maxAge, skew time.Duration, requireObservedAt bool) (string, string) {
	if obs == nil {
		return ObservationStateUnknown, ObservationReasonPartial
	}
	if obs.IsCarriedInventory() {
		return ObservationStateUnknown, ObservationReasonStale
	}
	if err := ValidateObservation(*obs); err != nil {
		return ObservationStateUnknown, ObservationReasonPartial
	}
	if obs.State == ObservationStateUnknown {
		reason := obs.Reason
		if reason == "" {
			reason = ObservationReasonPartial
		}
		return ObservationStateUnknown, reason
	}
	if maxAge < 0 {
		maxAge = 0
	}
	if skew < 0 {
		skew = 0
	}
	if requireObservedAt && (obs.ObservedAt == nil || obs.ObservedAt.IsZero()) {
		return ObservationStateUnknown, ObservationReasonStale
	}
	if !refNow.IsZero() && obs.ObservedAt != nil {
		at := *obs.ObservedAt
		if at.IsZero() || at.After(refNow.Add(skew)) || refNow.Sub(at) > maxAge {
			return ObservationStateUnknown, ObservationReasonStale
		}
	}
	return obs.State, ""
}

const CarriedInventoryDetailPrefix = "carried_forward_inventory"

func FormatCarriedInventoryDetail(snapID string, observedAt time.Time) string {
	snapID = strings.TrimSpace(snapID)
	if snapID == "" {
		return CarriedInventoryDetailPrefix
	}
	if observedAt.IsZero() {
		return CarriedInventoryDetailPrefix + ":" + snapID
	}
	return CarriedInventoryDetailPrefix + ":" + snapID + "|" + observedAt.UTC().Format(time.RFC3339Nano)
}

func ParseCarriedInventoryDetail(detail string) (snapID string, observedAt time.Time, ok bool) {
	detail = strings.TrimSpace(detail)
	if detail == CarriedInventoryDetailPrefix {
		return "", time.Time{}, true
	}
	if !strings.HasPrefix(detail, CarriedInventoryDetailPrefix+":") {
		return "", time.Time{}, false
	}
	rest := strings.TrimPrefix(detail, CarriedInventoryDetailPrefix+":")
	idPart, tsPart, hasTS := strings.Cut(rest, "|")
	snapID = strings.TrimSpace(idPart)
	if hasTS && strings.TrimSpace(tsPart) != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(tsPart)); err == nil {
			observedAt = parsed.UTC()
		}
	}
	return snapID, observedAt, true
}

func (obs *Observation) IsCarriedInventory() bool {
	if obs == nil {
		return false
	}
	_, _, carried := ParseCarriedInventoryDetail(obs.Detail)
	return carried
}

func (rep CollectorReport) LegacyAuthoritativeAt(now time.Time) bool {
	if !strings.EqualFold(strings.TrimSpace(rep.Status), CollectorStatusComplete) || !rep.Authoritative ||
		rep.Truncated || strings.TrimSpace(rep.Error) != "" || rep.Observation != nil ||
		(rep.CoverageVersion != 0 && rep.CoverageVersion != CurrentCoverageVersion) ||
		rep.CollectedAt.IsZero() || rep.StartedAt.After(rep.CollectedAt) {
		return false
	}
	return now.IsZero() || (!rep.CollectedAt.After(now.Add(DefaultMaxClockSkew)) &&
		now.Sub(rep.CollectedAt) <= DefaultMaxFreshnessAge &&
		(rep.StartedAt.IsZero() || now.Sub(rep.StartedAt) <= DefaultMaxFreshnessAge))
}

func (f SnapshotFacts) CollectorAuthoritativeAt(name string, now time.Time) bool {
	rep, ok := f.RawCollectorReport(name)
	if !ok {
		return false
	}
	if f.EvidenceSchemaVersion < CurrentEvidenceSchemaVersion && rep.SchemaVersion < CurrentEvidenceSchemaVersion && rep.Observation == nil {
		return rep.LegacyAuthoritativeAt(now)
	}
	ok, _ = EvaluateCollectorAuthority(f, name, CollectorAuthorityOptions{
		ReferenceNow: now, RequireRawReport: true, RequireSchemaVer: f.EvidenceSchemaVersion,
	})
	return ok
}

func ObservationRequiresTimestamp(facts SnapshotFacts, rep CollectorReport, obs *Observation) bool {
	if facts.EvidenceSchemaVersion >= CurrentEvidenceSchemaVersion || rep.SchemaVersion >= CurrentEvidenceSchemaVersion {
		return true
	}
	return obs != nil && obs.SchemaVersion >= CurrentObservationSchemaVersion
}

func EvaluateCollectorAuthority(facts SnapshotFacts, name string, opts CollectorAuthorityOptions) (bool, string) {
	if opts.CarriedCollectors != nil && opts.CarriedCollectors[name] {
		return false, ObservationReasonStale
	}
	rep, found := facts.RawCollectorReport(name)
	if !found {
		return false, ObservationReasonPartial
	}
	maxAge := opts.MaxFreshnessAge
	if maxAge <= 0 {
		maxAge = DefaultMaxFreshnessAge
	}
	skew := opts.MaxClockSkew
	if skew <= 0 {
		skew = DefaultMaxClockSkew
	}
	if rep.Observation != nil {
		if err := ValidateObservation(*rep.Observation); err != nil {
			return false, ObservationReasonPartial
		}
		requireObservedAt := opts.RequireSchemaVer >= CurrentEvidenceSchemaVersion || ObservationRequiresTimestamp(facts, rep, rep.Observation)
		state, reason := EvaluateResourceObservation(rep.Observation, opts.ReferenceNow, maxAge, skew, requireObservedAt)
		if state == ObservationStateUnknown {
			if reason == "" {
				reason = ObservationReasonPartial
			}
			return false, reason
		}
	}
	if opts.RequireSchemaVer > 0 && facts.EvidenceSchemaVersion < opts.RequireSchemaVer {
		return false, ObservationReasonLegacyAgent
	}
	missingCapability := opts.RequiredCapability != "" && !facts.HasCollectorCapability(name, opts.RequiredCapability)
	if missingCapability {
		if facts.EvidenceSchemaVersion < CurrentEvidenceSchemaVersion {
			return false, ObservationReasonLegacyAgent
		}
		if rep.Status == CollectorStatusUnsupported {
			return false, ObservationReasonUnsupported
		}
	}
	if rep.Status != CollectorStatusComplete || !rep.Authoritative || rep.Truncated ||
		strings.TrimSpace(rep.Error) != "" || rep.CoverageVersion != CurrentCoverageVersion {
		return false, ObservationReasonPartial
	}
	if missingCapability {
		return false, ObservationReasonSkipped
	}
	if !opts.ReferenceNow.IsZero() {
		if rep.CollectedAt.IsZero() {
			return false, ObservationReasonStale
		}
		if !rep.StartedAt.IsZero() && (rep.StartedAt.After(rep.CollectedAt) || rep.StartedAt.After(opts.ReferenceNow.Add(skew)) || opts.ReferenceNow.Sub(rep.StartedAt) > maxAge) {
			return false, ObservationReasonStale
		}
		if rep.CollectedAt.After(opts.ReferenceNow.Add(skew)) {
			return false, ObservationReasonStale
		}
		if opts.ReferenceNow.Sub(rep.CollectedAt) > maxAge {
			return false, ObservationReasonStale
		}
	}
	return true, ""
}

func CanCloseFinding(obs Observation, collectorAuthoritative, fresh bool) bool {
	if !collectorAuthoritative || !fresh || obs.IsCarriedInventory() {
		return false
	}
	if err := ValidateObservation(obs); err != nil {
		return false
	}
	return obs.State == ObservationStateAbsent && obs.Reason == ""
}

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
	if snap.Facts.EvidenceSchemaVersion < 0 {
		addIssue("", "invalid_evidence_schema_version", "evidence_schema_version must be non-negative")
	}
	if !validCapabilityList(snap.Facts.AgentCapabilities) {
		addIssue("", "invalid_agent_capabilities", fmt.Sprintf("agent_capabilities must contain at most %d valid tokens", MaxAgentCapabilities))
	}
	for i, proc := range snap.Facts.Processes {
		if !validBoundedText(proc.Exe, 512) {
			addIssue("processes", "invalid_process_exe", fmt.Sprintf("process %d has invalid exe path", i))
		}
		if proc.ExeObservation == nil {
			continue
		}
		if err := ValidateObservation(*proc.ExeObservation); err != nil {
			addIssue("processes", "inconsistent_process_exe_observation", fmt.Sprintf("process %d observation: %v", i, err))
			continue
		}
		switch proc.ExeObservation.State {
		case ObservationStatePresent:
			if proc.Exe == "" {
				addIssue("processes", "inconsistent_process_exe_observation", fmt.Sprintf("process %d has present observation without exe path", i))
			}
		default:
			if proc.Exe != "" || proc.ExeDeleted || proc.ExeMemfd {
				addIssue("processes", "inconsistent_process_exe_observation", fmt.Sprintf("process %d has exe data with %s observation", i, proc.ExeObservation.State))
			}
		}
	}
	for i, container := range snap.Facts.Docker.Containers {
		if container.PreloadSHA256 != "" && !validLowerHexSHA256(container.PreloadSHA256) {
			addIssue("docker", "invalid_preload_sha256", fmt.Sprintf("container %d has invalid preload sha256", i))
		}
		if container.PreloadTruncated && container.PreloadSHA256 != "" {
			addIssue("docker", "inconsistent_preload_observation", fmt.Sprintf("container %d truncated preload cannot carry sha256", i))
		}
		if container.PreloadObservation == nil {
			continue
		}
		if err := ValidateObservation(*container.PreloadObservation); err != nil {
			addIssue("docker", "inconsistent_preload_observation", fmt.Sprintf("container %d observation: %v", i, err))
			continue
		}
		if container.PreloadObservation.State != ObservationStatePresent && (container.PreloadSHA256 != "" || container.PreloadTruncated) {
			addIssue("docker", "inconsistent_preload_observation", fmt.Sprintf("container %d has preload data with %s observation", i, container.PreloadObservation.State))
		}
	}
	for i, entry := range snap.Facts.FIM {
		if entry.Observation == nil {
			continue
		}
		if err := ValidateObservation(*entry.Observation); err != nil {
			addIssue("fim", "inconsistent_fim_observation", fmt.Sprintf("fim entry %d observation: %v", i, err))
			continue
		}
		switch entry.Observation.State {
		case ObservationStateAbsent:
			if entry.Exists || entry.SHA256 != "" {
				addIssue("fim", "inconsistent_fim_observation", fmt.Sprintf("fim entry %d has file data with absent observation", i))
			}
		case ObservationStatePresent:
			if !entry.Exists {
				addIssue("fim", "inconsistent_fim_observation", fmt.Sprintf("fim entry %d has present observation without existing file", i))
			}
		}
	}
	if !validBoundedText(snap.Facts.Host.KernelVersion, 512) || !validBoundedText(snap.Facts.Host.KernelBuild, 128) {
		addIssue("host", "invalid_kernel_metadata", "host kernel version or build is invalid")
	}
	if snap.Facts.Host.KernelObservation != nil {
		if err := ValidateObservation(*snap.Facts.Host.KernelObservation); err != nil {
			addIssue("host", "invalid_kernel_observation", err.Error())
		}
	}
	if livepatch := snap.Facts.Host.KernelLivepatch; livepatch != nil {
		validLivepatch := true
		if len(livepatch.Patches) > MaxKernelLivepatchEntries {
			validLivepatch = false
		}
		for _, patch := range livepatch.Patches {
			if !validBoundedText(patch, MaxObservationDetail) {
				validLivepatch = false
				break
			}
		}
		if !validBoundedText(livepatch.Provider, MaxObservationDetail) ||
			!validBoundedText(livepatch.State, MaxObservationDetail) ||
			!validBoundedText(livepatch.Reason, MaxObservationDetail) ||
			!validBoundedText(livepatch.Detail, MaxObservationDetail) {
			validLivepatch = false
		}
		if livepatch.State != "" && !ValidObservationState(livepatch.State) {
			validLivepatch = false
		}
		if livepatch.Reason != "" && !ValidObservationReason(livepatch.Reason) {
			validLivepatch = false
		}
		if !validLivepatch {
			addIssue("host", "inconsistent_livepatch_observation", "kernel livepatch metadata is invalid")
		}
		if livepatch.Active && livepatch.State == ObservationStateAbsent {
			addIssue("host", "inconsistent_livepatch_observation", "active kernel livepatch cannot be absent")
		}
		if livepatch.State == ObservationStateUnknown && livepatch.Reason == "" {
			addIssue("host", "inconsistent_livepatch_observation", "unknown kernel livepatch state requires a reason")
		}
		if livepatch.State != ObservationStateUnknown && livepatch.Reason != "" {
			addIssue("host", "inconsistent_livepatch_observation", "kernel livepatch reason requires unknown state")
		}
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
		if !validCapabilityList(rawRep.Capabilities) {
			addIssue(name, "invalid_collector_capabilities", fmt.Sprintf("collector capabilities must contain at most %d valid tokens", MaxAgentCapabilities))
		}
		if rawRep.Observation != nil {
			if rawRep.Observation.IsCarriedInventory() && (status == CollectorStatusComplete || rawRep.Authoritative) {
				addIssue(name, "inconsistent_collector_observation", "carried inventory cannot be complete or authoritative")
			}
			if err := ValidateObservation(*rawRep.Observation); err != nil {
				addIssue(name, "inconsistent_collector_observation", err.Error())
			}
			if rawRep.Observation.State == ObservationStateUnknown {
				if rawRep.Authoritative {
					addIssue(name, "inconsistent_authoritative_flag", "unknown collector observation cannot be authoritative")
				}
				if status == CollectorStatusComplete {
					addIssue(name, "inconsistent_collector_observation", "unknown collector observation cannot have complete status")
				}
			}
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

		if rep.Status != CollectorStatusComplete || !rep.Authoritative || rep.Observation.IsCarriedInventory() {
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
			startMaxAge := opts.MaxFreshnessAge
			if opts.StrictVerification {
				startMaxAge += skew
			}
			if !rep.StartedAt.IsZero() && opts.Now.Sub(rep.StartedAt) > startMaxAge {
				addIssue(name, "stale_collector_evidence", "collector started_at exceeds freshness budget")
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
