package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	HoldoutCorpusVersion    = "v0.22.0-holdout-1"
	holdoutWorkspaceID      = "ws_holdout"
	holdoutIncidentCategory = "incident"
	holdoutCleanCategory    = "clean"
	holdoutDefaultHostID    = "host_holdout"
)

type HoldoutEvent struct {
	Event       models.RuntimeEvent `json:"event"`
	ArrivalTime time.Time           `json:"arrival_time,omitempty"`
}

type HoldoutAuthBurst struct {
	Timestamp   time.Time `json:"timestamp"`
	SrcIP       string    `json:"src_ip"`
	FailedCount int       `json:"failed_count"`
}

type HoldoutTraceInput struct {
	ID          string             `json:"id"`
	HostID      string             `json:"host_id"`
	Allowlist   []string           `json:"allowlist,omitempty"`
	CanaryPaths []string           `json:"canary_paths,omitempty"`
	AuthBursts  []HoldoutAuthBurst `json:"auth_bursts,omitempty"`
	Events      []HoldoutEvent     `json:"events"`
}

type HoldoutTrace struct {
	HoldoutTraceInput
	Name                 string   `json:"name"`
	Category             string   `json:"category"`
	ExpectedPrimaryRules []string `json:"expected_primary_rules,omitempty"`
	ExpectedBurstRules   []string `json:"expected_burst_rules,omitempty"`
	ExpectedStages       []string `json:"expected_stages,omitempty"`
	ForbiddenRules       []string `json:"forbidden_rules,omitempty"`
	ExpectAttackChain    bool     `json:"expect_attack_chain,omitempty"`
	MinChainStages       int      `json:"min_chain_stages,omitempty"`
}

type HoldoutObserved struct {
	PrimaryAlerts []models.RuntimeEvent  `json:"primary_alerts"`
	BurstAlerts   []ebpf.BehavioralAlert `json:"burst_alerts"`
	ChainAlerts   []ebpf.BehavioralAlert `json:"chain_alerts"`
}

type HoldoutRunner func(input HoldoutTraceInput) HoldoutObserved

type HoldoutTraceResult struct {
	ID                 string   `json:"id"`
	Category           string   `json:"category"`
	Passed             bool     `json:"passed"`
	FiredRules         []string `json:"fired_rules,omitempty"`
	ChainStages        []string `json:"chain_stages,omitempty"`
	MissingRules       []string `json:"missing_rules,omitempty"`
	MissingStages      []string `json:"missing_stages,omitempty"`
	FalsePositives     []string `json:"false_positives,omitempty"`
	FalsePositiveCount int      `json:"false_positive_count"`
	AttackChainFired   bool     `json:"attack_chain_fired"`
	MaxChainStages     int      `json:"max_chain_stages"`
}

type HoldoutEvalReport struct {
	CorpusVersion      string               `json:"corpus_version"`
	CorpusDigest       string               `json:"corpus_digest"`
	TotalTraces        int                  `json:"total_traces"`
	IncidentTraces     int                  `json:"incident_traces"`
	IncidentPassed     int                  `json:"incident_passed"`
	CleanTraces        int                  `json:"clean_traces"`
	CleanPassed        int                  `json:"clean_passed"`
	Recall             float64              `json:"recall"`
	FalsePositiveRate  float64              `json:"false_positive_rate"`
	FalsePositiveCount int                  `json:"false_positive_count"`
	Results            []HoldoutTraceResult `json:"results"`
}

type holdoutInputItem struct {
	auth   *HoldoutAuthBurst
	event  *HoldoutEvent
	at     time.Time
	isAuth bool
}

var holdoutFallbackTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func cloneBlindInput(in HoldoutTraceInput) HoldoutTraceInput {
	out := HoldoutTraceInput{ID: in.ID, HostID: in.HostID}
	if in.Allowlist != nil {
		out.Allowlist = append([]string(nil), in.Allowlist...)
	}
	if in.CanaryPaths != nil {
		out.CanaryPaths = append([]string(nil), in.CanaryPaths...)
	}
	if in.AuthBursts != nil {
		out.AuthBursts = make([]HoldoutAuthBurst, len(in.AuthBursts))
		copy(out.AuthBursts, in.AuthBursts)
	}
	if in.Events != nil {
		out.Events = make([]HoldoutEvent, len(in.Events))
		for i := range in.Events {
			ev := in.Events[i]
			ev.Event.RuleID = ""
			ev.Event.RuleTitle = ""
			ev.Event.MITRETechnique = ""
			ev.Event.Severity = models.SeverityInfo
			out.Events[i] = ev
		}
	}
	return out
}

func orderedHoldoutInputs(input HoldoutTraceInput) []holdoutInputItem {
	items := make([]holdoutInputItem, 0, len(input.AuthBursts)+len(input.Events))
	for i := range input.AuthBursts {
		items = append(items, holdoutInputItem{
			auth:   &input.AuthBursts[i],
			at:     input.AuthBursts[i].Timestamp,
			isAuth: true,
		})
	}
	for i := range input.Events {
		arrival := input.Events[i].ArrivalTime
		if arrival.IsZero() {
			arrival = input.Events[i].Event.Timestamp
		}
		items = append(items, holdoutInputItem{
			event: &input.Events[i],
			at:    arrival,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.at.Equal(b.at) {
			if a.isAuth != b.isAuth {
				return a.isAuth
			}
			return false
		}
		return a.at.Before(b.at)
	})
	return items
}

func RunCurrentHoldoutTrace(input HoldoutTraceInput) HoldoutObserved {
	var obs HoldoutObserved
	hostID := strings.TrimSpace(input.HostID)
	if hostID == "" {
		hostID = holdoutDefaultHostID
	}
	engine := ebpf.NewBehavioralEngine()
	suppliedIDs := make(map[string]struct{}, len(input.Events))
	for i := range input.Events {
		if sanitized := ebpf.SanitizeRuntimeEventID(input.Events[i].Event.ID); sanitized != "" {
			suppliedIDs[sanitized] = struct{}{}
		}
	}
	seq := 0
	for _, item := range orderedHoldoutInputs(input) {
		if item.isAuth {
			at := item.at
			if at.IsZero() {
				at = holdoutFallbackTime
			}
			alerts := engine.ObserveAuthBurstScoped(holdoutWorkspaceID, hostID, hostID, item.auth.SrcIP, item.auth.FailedCount, at)
			collectHoldoutAlerts(&obs, alerts, hostID, at)
			continue
		}
		evt := item.event.Event
		evt.RuleID = ""
		evt.RuleTitle = ""
		evt.MITRETechnique = ""
		evt.Severity = models.SeverityInfo
		arrival := item.at
		if arrival.IsZero() {
			arrival = holdoutFallbackTime
		}
		if evt.Timestamp.IsZero() {
			evt.Timestamp = arrival
		}
		origTS := evt.Timestamp
		minTS := arrival.Add(-7 * 24 * time.Hour)
		maxTS := arrival.Add(5 * time.Minute)
		if evt.Timestamp.Before(minTS) {
			evt.Timestamp = minTS
		} else if evt.Timestamp.After(maxTS) {
			evt.Timestamp = maxTS
		}
		evt.WorkspaceID = holdoutWorkspaceID
		evt.HostID = hostID
		if evt.Kind == "" {
			evt.Kind = models.RuntimeKindExec
		}
		switch evt.Kind {
		case models.RuntimeKindExec, models.RuntimeKindNetConnect, models.RuntimeKindFileOpen, models.RuntimeKindPrivEsc, models.RuntimeKindNetBind:
		default:
			evt.Kind = models.RuntimeKindExec
		}
		if evt.SensorMode == "" {
			evt.SensorMode = models.RuntimeModeCoreEBPF
		}
		evt.ID = holdoutEventID(evt.ID, &seq, suppliedIDs)

		tx := engine.BeginRuntimeBatch(holdoutWorkspaceID, hostID, arrival)
		if tx.IsCommittedDuplicate(evt.ID) {
			tx.Rollback()
			continue
		}
		tx.MarkBatchSeen(evt.ID)

		canaryMatch, _, isCanary := ebpf.EvaluateCanaryAccess(&evt, input.CanaryPaths)
		var match ebpf.DetectionMatch
		var matched bool
		if isCanary {
			match, matched = canaryMatch, true
		} else {
			match, matched = ebpf.EvaluateEventWithAllowlist(&evt, input.Allowlist)
		}
		if !matched {
			evt.RuleID = ""
			evt.RuleTitle = ""
			evt.MITRETechnique = ""
			evt.Severity = models.SeverityInfo
		}
		behavioralEvt := evt
		behavioralEvt.Timestamp = origTS
		alerts := tx.ObserveRuntime(behavioralEvt, input.Allowlist, input.CanaryPaths, arrival)
		ebpf.RedactRuntimeEvent(&evt)
		if matched && models.SeverityRank(match.Severity) >= models.SeverityRank(models.SeverityHigh) {
			obs.PrimaryAlerts = append(obs.PrimaryAlerts, evt)
		}
		collectHoldoutAlerts(&obs, alerts, hostID, arrival)
		tx.CommitAfterLogAppend(nil)
		tx.CommitFindingsPersisted([]string{evt.ID})
	}
	return obs
}

func holdoutEventID(raw string, seq *int, supplied map[string]struct{}) string {
	id := ebpf.SanitizeRuntimeEventID(raw)
	if id != "" {
		return id
	}
	for {
		(*seq)++
		candidate := fmt.Sprintf("rte_holdout_%d", *seq)
		if _, exists := supplied[candidate]; !exists {
			return candidate
		}
	}
}

func collectHoldoutAlerts(obs *HoldoutObserved, alerts []ebpf.BehavioralAlert, hostID string, now time.Time) {
	for _, alert := range alerts {
		alert.Event = holdoutAlertEvent(alert.Event, hostID, now)
		ebpf.RedactRuntimeEvent(&alert.Event)
		scrubHoldoutEvidence(alert.Evidence)
		if alert.Match.RuleID == ebpf.RuleAgenticAttackChain {
			obs.ChainAlerts = append(obs.ChainAlerts, alert)
		} else {
			obs.BurstAlerts = append(obs.BurstAlerts, alert)
		}
	}
}

func holdoutAlertEvent(evt models.RuntimeEvent, hostID string, now time.Time) models.RuntimeEvent {
	if evt.WorkspaceID == "" {
		evt.WorkspaceID = holdoutWorkspaceID
	}
	evt.HostID = hostID
	if evt.Timestamp.IsZero() {
		evt.Timestamp = now
	}
	return evt
}

func scrubHoldoutEvidence(evidence map[string]any) {
	for key, value := range evidence {
		evidence[key] = scrubHoldoutEvidenceValue(value)
	}
}

func scrubHoldoutEvidenceValue(value any) any {
	switch typed := value.(type) {
	case string:
		return collectors.ScrubSecrets(typed)
	case []string:
		out := make([]string, len(typed))
		for i, item := range typed {
			out[i] = collectors.ScrubSecrets(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = scrubHoldoutEvidenceValue(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(typed))
		for k, v := range typed {
			out[k] = collectors.ScrubSecrets(v)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, v := range typed {
			out[k] = scrubHoldoutEvidenceValue(v)
		}
		return out
	default:
		return value
	}
}

func ScoreHoldoutTrace(trace HoldoutTrace, obs HoldoutObserved) HoldoutTraceResult {
	result := HoldoutTraceResult{ID: trace.ID, Category: trace.Category}
	primaryFired := make(map[string]struct{})
	for _, evt := range obs.PrimaryAlerts {
		if evt.RuleID != "" {
			primaryFired[evt.RuleID] = struct{}{}
		}
	}
	burstFired := make(map[string]struct{})
	for _, alert := range obs.BurstAlerts {
		if alert.Match.RuleID != "" {
			burstFired[alert.Match.RuleID] = struct{}{}
		}
	}
	chainFired := make(map[string]struct{})
	chainStages := make(map[string]struct{})
	for _, alert := range obs.ChainAlerts {
		if alert.Match.RuleID != "" {
			chainFired[alert.Match.RuleID] = struct{}{}
		}
		stages := holdoutEvidenceStages(alert.Evidence)
		if len(stages) > result.MaxChainStages {
			result.MaxChainStages = len(stages)
		}
		for _, stage := range stages {
			chainStages[stage] = struct{}{}
		}
	}
	result.AttackChainFired = len(obs.ChainAlerts) > 0
	result.ChainStages = sortedHoldoutSet(chainStages)
	allFired := make(map[string]struct{})
	for _, set := range []map[string]struct{}{primaryFired, burstFired, chainFired} {
		for rule := range set {
			allFired[rule] = struct{}{}
		}
	}
	result.FiredRules = sortedHoldoutSet(allFired)

	if trace.Category == holdoutCleanCategory {
		result.FalsePositiveCount = len(obs.PrimaryAlerts) + len(obs.BurstAlerts) + len(obs.ChainAlerts)
		result.Passed = result.FalsePositiveCount == 0
		result.FalsePositives = sortedHoldoutSet(allFired)
		return result
	}

	missingRules := make(map[string]struct{})
	for _, rule := range trace.ExpectedPrimaryRules {
		if _, ok := primaryFired[rule]; !ok {
			missingRules[rule] = struct{}{}
		}
	}
	for _, rule := range trace.ExpectedBurstRules {
		if _, ok := burstFired[rule]; !ok {
			missingRules[rule] = struct{}{}
		}
	}
	missingStages := make(map[string]struct{})
	for _, stage := range trace.ExpectedStages {
		if _, ok := chainStages[stage]; !ok {
			missingStages[stage] = struct{}{}
		}
	}
	forbiddenSet := make(map[string]struct{}, len(trace.ForbiddenRules))
	for _, rule := range trace.ForbiddenRules {
		if rule != "" {
			forbiddenSet[rule] = struct{}{}
		}
	}
	forbiddenHits := make(map[string]struct{})
	falsePositiveCount := 0
	for _, evt := range obs.PrimaryAlerts {
		if _, ok := forbiddenSet[evt.RuleID]; ok {
			forbiddenHits[evt.RuleID] = struct{}{}
			falsePositiveCount++
		}
	}
	for _, alert := range obs.BurstAlerts {
		if _, ok := forbiddenSet[alert.Match.RuleID]; ok {
			forbiddenHits[alert.Match.RuleID] = struct{}{}
			falsePositiveCount++
		}
	}
	for _, alert := range obs.ChainAlerts {
		if _, ok := forbiddenSet[alert.Match.RuleID]; ok {
			forbiddenHits[alert.Match.RuleID] = struct{}{}
			falsePositiveCount++
		}
	}
	result.FalsePositiveCount = falsePositiveCount
	result.MissingRules = sortedHoldoutSet(missingRules)
	result.MissingStages = sortedHoldoutSet(missingStages)
	result.FalsePositives = sortedHoldoutSet(forbiddenHits)
	result.Passed = len(result.MissingRules) == 0 &&
		len(result.MissingStages) == 0 &&
		len(forbiddenHits) == 0 &&
		(!trace.ExpectAttackChain || result.AttackChainFired) &&
		(trace.MinChainStages <= 0 || result.MaxChainStages >= trace.MinChainStages)
	return result
}

func holdoutEvidenceStages(evidence map[string]any) []string {
	if len(evidence) == 0 {
		return nil
	}
	raw, ok := evidence["stages"]
	if !ok || raw == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(stage string) {
		if stage != "" {
			seen[stage] = struct{}{}
		}
	}
	switch typed := raw.(type) {
	case []string:
		for _, stage := range typed {
			add(stage)
		}
	case []any:
		for _, item := range typed {
			if stage, ok := item.(string); ok {
				add(stage)
			}
		}
	case string:
		for _, stage := range strings.Split(typed, ",") {
			add(strings.TrimSpace(stage))
		}
	}
	return sortedHoldoutSet(seen)
}

func sortedHoldoutSet(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for item := range set {
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func EvaluateHoldoutCorpus(version string, traces []HoldoutTrace) HoldoutEvalReport {
	return EvaluateHoldoutCorpusWith(version, traces, RunCurrentHoldoutTrace)
}

func EvaluateHoldoutCorpusWith(version string, traces []HoldoutTrace, run HoldoutRunner) HoldoutEvalReport {
	if run == nil {
		run = RunCurrentHoldoutTrace
	}
	report := HoldoutEvalReport{
		CorpusVersion: version,
		CorpusDigest:  holdoutCorpusDigest(traces),
		TotalTraces:   len(traces),
	}
	if len(traces) > 0 {
		report.Results = make([]HoldoutTraceResult, 0, len(traces))
	}
	for i := range traces {
		trace := traces[i]
		input := cloneBlindInput(trace.HoldoutTraceInput)
		obs := run(input)
		result := ScoreHoldoutTrace(trace, obs)
		report.Results = append(report.Results, result)
		switch trace.Category {
		case holdoutIncidentCategory:
			report.IncidentTraces++
			if result.Passed {
				report.IncidentPassed++
			}
			report.FalsePositiveCount += result.FalsePositiveCount
		case holdoutCleanCategory:
			report.CleanTraces++
			if result.Passed {
				report.CleanPassed++
			}
			report.FalsePositiveCount += result.FalsePositiveCount
		}
	}
	if report.IncidentTraces > 0 {
		report.Recall = float64(report.IncidentPassed) / float64(report.IncidentTraces)
	}
	if report.CleanTraces > 0 {
		report.FalsePositiveRate = float64(report.CleanTraces-report.CleanPassed) / float64(report.CleanTraces)
	}
	return report
}

func holdoutCorpusDigest(traces []HoldoutTrace) string {
	raw, err := json.Marshal(traces)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func CompareHoldoutReports(baseline, candidate HoldoutEvalReport) (bool, string) {
	if reason := validateHoldoutReport("baseline", baseline); reason != "" {
		return false, reason
	}
	if reason := validateHoldoutReport("candidate", candidate); reason != "" {
		return false, reason
	}
	if baseline.CorpusVersion != candidate.CorpusVersion {
		return false, fmt.Sprintf("corpus version mismatch: %q vs %q", baseline.CorpusVersion, candidate.CorpusVersion)
	}
	if baseline.CorpusDigest != candidate.CorpusDigest {
		return false, "corpus digest mismatch"
	}
	if baseline.TotalTraces != candidate.TotalTraces {
		return false, fmt.Sprintf("total traces mismatch: %d vs %d", baseline.TotalTraces, candidate.TotalTraces)
	}
	if !sameHoldoutTraceSet(baseline.Results, candidate.Results) {
		return false, "trace id and category sets do not match"
	}
	if !(candidate.IncidentPassed > baseline.IncidentPassed && candidate.Recall > baseline.Recall) {
		return false, fmt.Sprintf("candidate recall %v (%d/%d) did not improve over baseline %v (%d/%d)",
			candidate.Recall, candidate.IncidentPassed, candidate.IncidentTraces,
			baseline.Recall, baseline.IncidentPassed, baseline.IncidentTraces)
	}
	if !(candidate.FalsePositiveCount <= baseline.FalsePositiveCount) {
		return false, fmt.Sprintf("candidate false positives %d increased over baseline %d", candidate.FalsePositiveCount, baseline.FalsePositiveCount)
	}
	return true, fmt.Sprintf("candidate improved recall from %v to %v with %d false positives", baseline.Recall, candidate.Recall, candidate.FalsePositiveCount)
}

func validateHoldoutReport(label string, report HoldoutEvalReport) string {
	if report.CorpusVersion == "" {
		return label + " report missing corpus version"
	}
	if report.CorpusDigest == "" {
		return label + " report missing corpus digest"
	}
	if math.IsNaN(report.Recall) || math.IsInf(report.Recall, 0) {
		return label + " report has non-finite recall"
	}
	if math.IsNaN(report.FalsePositiveRate) || math.IsInf(report.FalsePositiveRate, 0) {
		return label + " report has non-finite false positive rate"
	}
	if report.TotalTraces < 0 || report.IncidentTraces < 0 || report.IncidentPassed < 0 ||
		report.CleanTraces < 0 || report.CleanPassed < 0 || report.FalsePositiveCount < 0 {
		return label + " report has negative counts"
	}
	if report.IncidentTraces <= 0 {
		return label + " report has no incident traces"
	}
	if report.CleanTraces <= 0 {
		return label + " report has no clean traces"
	}
	if report.TotalTraces <= 0 || report.TotalTraces != report.IncidentTraces+report.CleanTraces {
		return label + " report has inconsistent totals"
	}
	if report.IncidentPassed > report.IncidentTraces {
		return label + " report has invalid incident passed count"
	}
	if report.CleanPassed > report.CleanTraces {
		return label + " report has invalid clean passed count"
	}
	if len(report.Results) != report.TotalTraces {
		return label + " report results are incomplete"
	}
	incident, clean := 0, 0
	incidentPassed, cleanPassed := 0, 0
	falsePositiveCount := 0
	seenIDs := make(map[string]struct{}, len(report.Results))
	for _, result := range report.Results {
		if strings.TrimSpace(result.ID) == "" {
			return label + " report contains blank trace id"
		}
		if _, dup := seenIDs[result.ID]; dup {
			return label + " report contains duplicate trace id"
		}
		seenIDs[result.ID] = struct{}{}
		if result.FalsePositiveCount < 0 {
			return label + " report result has negative false positive count"
		}
		if result.MaxChainStages < 0 {
			return label + " report result has negative max chain stages"
		}
		if len(result.FalsePositives) > result.FalsePositiveCount {
			return label + " report result has more unique false positives than count"
		}
		falsePositiveCount += result.FalsePositiveCount
		switch result.Category {
		case holdoutIncidentCategory:
			incident++
			if result.Passed {
				if len(result.MissingRules) > 0 || len(result.MissingStages) > 0 || result.FalsePositiveCount > 0 || len(result.FalsePositives) > 0 {
					return label + " report incident result marked passed despite missing expectations or false positives"
				}
				incidentPassed++
			}
		case holdoutCleanCategory:
			clean++
			wantCleanPass := result.FalsePositiveCount == 0 && len(result.FalsePositives) == 0 && len(result.FiredRules) == 0
			if result.Passed != wantCleanPass {
				return label + " report clean result passed flag inconsistent with false positives"
			}
			if result.Passed {
				cleanPassed++
			}
		default:
			return label + " report contains unknown trace category"
		}
	}
	if incident != report.IncidentTraces || clean != report.CleanTraces {
		return label + " report category counts do not match results"
	}
	if incidentPassed != report.IncidentPassed || cleanPassed != report.CleanPassed {
		return label + " report passed counts do not match results"
	}
	if falsePositiveCount != report.FalsePositiveCount {
		return label + " report false positive count does not match results"
	}
	expectedRecall := float64(incidentPassed) / float64(incident)
	if report.Recall != expectedRecall {
		return label + " report recall does not match results"
	}
	expectedFalsePositiveRate := float64(clean-cleanPassed) / float64(clean)
	if report.FalsePositiveRate != expectedFalsePositiveRate {
		return label + " report false positive rate does not match results"
	}
	return ""
}

func sameHoldoutTraceSet(a, b []HoldoutTraceResult) bool {
	if len(a) != len(b) {
		return false
	}
	left := make([]string, len(a))
	right := make([]string, len(b))
	for i := range a {
		left[i] = a[i].ID + "\x00" + a[i].Category
	}
	for i := range b {
		right[i] = b[i].ID + "\x00" + b[i].Category
	}
	sort.Strings(left)
	sort.Strings(right)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
