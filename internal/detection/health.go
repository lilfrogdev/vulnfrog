package detection

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type HealthOptions struct {
	Backtest                BacktestOptions
	Now                     time.Time
	RuntimeAllowlist        []string
	WorkspaceFindings       []models.Finding
	RiskAcceptances         []models.RiskAcceptance
	RiskAcceptanceCoverages []models.RiskAcceptanceCoverage
	ManualSuppressions      []models.Suppression
	ExpectedSignalKinds     []string
}

type RuleHealthEntry struct {
	RuleID                         string          `json:"rule_id"`
	Title                          string          `json:"title"`
	Severity                       models.Severity `json:"severity"`
	Source                         RuleSource      `json:"source,omitempty"`
	MatchedEvents                  int             `json:"matched_events"`
	AllowlistSuppressedCount       int             `json:"allowlist_suppressed_count"`
	RiskAcceptanceSuppressedCount  int             `json:"risk_acceptance_suppressed_count"`
	ManualSuppressedCount          int             `json:"manual_suppressed_count"`
	TotalSuppressedCount           int             `json:"total_suppressed_count"`
	SuppressionUnknownCount        int             `json:"suppression_unknown_count"`
	EffectiveAlertCount            int             `json:"effective_alert_count"`
	AllowlistSuppressionRatio      float64         `json:"allowlist_suppression_ratio"`
	RiskAcceptanceSuppressionRatio float64         `json:"risk_acceptance_suppression_ratio"`
	ManualSuppressionRatio         float64         `json:"manual_suppression_ratio"`
	SuppressionRatio               float64         `json:"suppression_ratio"`
	Stale                          bool            `json:"stale"`
}

type HealthReport struct {
	EventsScanned                  int               `json:"events_scanned"`
	ParseErrors                    int               `json:"parse_errors"`
	Truncated                      bool              `json:"truncated"`
	TruncatedReason                string            `json:"truncated_reason,omitempty"`
	Partial                        bool              `json:"partial,omitempty"`
	Warnings                       []string          `json:"warnings,omitempty"`
	DurationMS                     int64             `json:"duration_ms"`
	RulesEvaluated                 int               `json:"rules_evaluated"`
	MatchedEvents                  int               `json:"matched_events"`
	AllowlistSuppressedCount       int               `json:"allowlist_suppressed_count"`
	RiskAcceptanceSuppressedCount  int               `json:"risk_acceptance_suppressed_count"`
	ManualSuppressedCount          int               `json:"manual_suppressed_count"`
	TotalSuppressedCount           int               `json:"total_suppressed_count"`
	SuppressionUnknownCount        int               `json:"suppression_unknown_count"`
	EffectiveAlertCount            int               `json:"effective_alert_count"`
	AllowlistSuppressionRatio      float64           `json:"allowlist_suppression_ratio"`
	RiskAcceptanceSuppressionRatio float64           `json:"risk_acceptance_suppression_ratio"`
	ManualSuppressionRatio         float64           `json:"manual_suppression_ratio"`
	SuppressionRatio               float64           `json:"suppression_ratio"`
	ZeroHitStaleRules              []string          `json:"zero_hit_stale_rules"`
	PerRule                        []RuleHealthEntry `json:"per_rule"`
	ObservedSignalKinds            []string          `json:"observed_signal_kinds"`
	UncoveredObservedSignals       []string          `json:"uncovered_observed_signals"`
	UnobservedSignalKinds          []string          `json:"unobserved_signal_kinds"`
	UnauthorizedSignalKinds        []string          `json:"unauthorized_signal_kinds"`
	UncoveredSignalKinds           []string          `json:"uncovered_signal_kinds"`
}

func DefaultExpectedSignalKinds() []string {
	return []string{
		"host:" + models.RuntimeKindExec,
		"host:" + models.RuntimeKindNetConnect,
		"host:" + models.RuntimeKindFileOpen,
		"host:" + models.RuntimeKindPrivEsc,
		"host:" + models.RuntimeKindNetBind,
		"log:auth",
		"log:dns",
		"log:suricata",
		"k8s:audit",
		"k8s:posture",
		"oci:image",
	}
}

type healthCounter struct {
	matched   int
	allowlist int
	risk      int
	manual    int
	total     int
	unknown   int
}

func (c healthCounter) effective() int {
	return c.matched - c.total
}

func (c healthCounter) ratio(count int) float64 {
	if c.matched == 0 {
		return 0
	}
	return float64(count) / float64(c.matched)
}

type healthRuleState struct {
	rule    Rule
	counter healthCounter
}

type healthActiveAcceptance struct {
	acceptance models.RiskAcceptance
	coverages  []models.RiskAcceptanceCoverage
}

type healthFindingIndex struct {
	findings []models.Finding
	byHostID map[string]int
	byHostFP map[string]int
	byID     map[string][]int
}

func newHealthFindingIndex(findings []models.Finding) *healthFindingIndex {
	if len(findings) == 0 {
		return nil
	}
	idx := &healthFindingIndex{
		findings: append([]models.Finding(nil), findings...),
		byHostID: make(map[string]int, len(findings)),
		byHostFP: make(map[string]int, len(findings)),
		byID:     make(map[string][]int, len(findings)),
	}
	for i := range idx.findings {
		f := &idx.findings[i]
		host := strings.TrimSpace(f.HostID)
		id := strings.TrimSpace(f.ID)
		fp := strings.TrimSpace(f.Fingerprint)
		if id != "" {
			key := host + "\x00" + id
			if _, ok := idx.byHostID[key]; !ok {
				idx.byHostID[key] = i
			}
			idx.byID[id] = append(idx.byID[id], i)
		}
		if fp != "" {
			key := host + "\x00" + fp
			if _, ok := idx.byHostFP[key]; !ok {
				idx.byHostFP[key] = i
			}
		}
	}
	return idx
}

func (idx *healthFindingIndex) resolve(hostID, findingID, fingerprint string) *models.Finding {
	if idx == nil {
		return nil
	}
	hostID = strings.TrimSpace(hostID)
	findingID = strings.TrimSpace(findingID)
	fingerprint = strings.TrimSpace(fingerprint)
	if findingID != "" {
		if i, ok := idx.byHostID[hostID+"\x00"+findingID]; ok {
			return &idx.findings[i]
		}
		if ids := idx.byID[findingID]; len(ids) == 1 {
			f := &idx.findings[ids[0]]
			if strings.TrimSpace(f.HostID) == hostID {
				return f
			}
		}
	}
	if fingerprint != "" {
		if i, ok := idx.byHostFP[hostID+"\x00"+fingerprint]; ok {
			return &idx.findings[i]
		}
	}
	return nil
}

type healthEventContext struct {
	hostID      string
	findingID   string
	fingerprint string
	resolved    *models.Finding
	rtEv        *models.RuntimeEvent
}

type healthEvaluator struct {
	engine           *Engine
	opts             HealthOptions
	normalized       BacktestOptions
	now              time.Time
	start            time.Time
	warnings         *warningCollector
	rules            map[string]*healthRuleState
	observed         map[string]struct{}
	matched          map[string]struct{}
	expected         []string
	expectedSet      map[string]struct{}
	activeAcceptance []healthActiveAcceptance
	activeManual     []models.Suppression
	findingIndex     *healthFindingIndex
}

func newHealthEvaluator(engine *Engine, opts HealthOptions, normalized BacktestOptions) *healthEvaluator {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	ev := &healthEvaluator{
		engine:       engine,
		opts:         opts,
		normalized:   normalized,
		now:          now,
		start:        time.Now(),
		warnings:     &warningCollector{max: maxReplayWarnings},
		rules:        make(map[string]*healthRuleState),
		observed:     make(map[string]struct{}),
		matched:      make(map[string]struct{}),
		expectedSet:  make(map[string]struct{}),
		findingIndex: newHealthFindingIndex(opts.WorkspaceFindings),
	}
	for _, r := range engine.Rules() {
		if !r.IsEnabled() {
			continue
		}
		ev.rules[r.ID] = &healthRuleState{rule: r}
	}
	expectedRaw := opts.ExpectedSignalKinds
	if len(expectedRaw) == 0 {
		expectedRaw = DefaultExpectedSignalKinds()
	}
	for _, raw := range expectedRaw {
		kind := strings.ToLower(strings.TrimSpace(raw))
		if kind == "" {
			continue
		}
		if _, seen := ev.expectedSet[kind]; seen {
			continue
		}
		ev.expectedSet[kind] = struct{}{}
		ev.expected = append(ev.expected, kind)
	}
	sort.Strings(ev.expected)

	coverageByAcceptance := make(map[string][]models.RiskAcceptanceCoverage)
	for _, cov := range opts.RiskAcceptanceCoverages {
		coverageByAcceptance[cov.AcceptanceID] = append(coverageByAcceptance[cov.AcceptanceID], cov)
	}
	for _, acc := range opts.RiskAcceptances {
		if acc.Status != models.RiskAcceptanceStatusActive || acc.RevokedAt != nil || !acc.ExpiresAt.After(now) {
			continue
		}
		ev.activeAcceptance = append(ev.activeAcceptance, healthActiveAcceptance{
			acceptance: acc,
			coverages:  coverageByAcceptance[acc.ID],
		})
	}
	for _, sup := range opts.ManualSuppressions {
		if sup.ExpiresAt != nil && !sup.ExpiresAt.After(now) {
			continue
		}
		ev.activeManual = append(ev.activeManual, sup)
	}
	return ev
}

func (e *healthEvaluator) observe(kind string) {
	if kind == "" {
		return
	}
	e.observed[kind] = struct{}{}
}

func (e *healthEvaluator) markMatched(kind string) {
	if kind == "" {
		return
	}
	e.matched[kind] = struct{}{}
}

func runtimeSignalKind(raw string) string {
	kind := strings.ToLower(strings.TrimSpace(raw))
	if kind == "" {
		return ""
	}
	kind = strings.TrimPrefix(kind, "host:")
	if kind == "" {
		return ""
	}
	return "host:" + truncateUTF8Bytes(kind, 64)
}

func logEventSignalKind(ev models.SecurityLogEvent, canonicalSource string) string {
	if canonicalSource == "ebpf" {
		kind := ""
		if ev.Fields != nil {
			kind = ev.Fields["kind"]
		}
		if strings.TrimSpace(kind) == "" {
			kind = ev.Category
		}
		return runtimeSignalKind(kind)
	}
	category := strings.ToLower(strings.TrimSpace(ev.Category))
	switch canonicalSource {
	case "auth":
		return "log:auth"
	case "dns":
		return "log:dns"
	case "suricata", "eve":
		return "log:suricata"
	case "k8s", "k8s-audit", "k8s_audit":
		if strings.Contains(category, "posture") {
			return "k8s:posture"
		}
		return "k8s:audit"
	case "k8s-posture", "k8s_posture":
		return "k8s:posture"
	case "oci", "oci-image", "oci_image":
		return "oci:image"
	}
	switch canonicalSource {
	case "log:auth", "log:dns", "log:suricata", "k8s:audit", "k8s:posture", "oci:image":
		return canonicalSource
	}
	if strings.Contains(category, "k8s_posture") || strings.Contains(category, "k8s:posture") {
		return "k8s:posture"
	}
	if canonicalSource != "" {
		if strings.HasPrefix(canonicalSource, "log:") {
			return truncateUTF8Bytes(canonicalSource, 68)
		}
		return "log:" + truncateUTF8Bytes(canonicalSource, 64)
	}
	return ""
}

func (e *healthEvaluator) newEventContext(hostID string, fields map[string]string, rtEv *models.RuntimeEvent) healthEventContext {
	ctx := healthEventContext{hostID: hostID, rtEv: rtEv}
	if fields != nil {
		ctx.findingID = strings.TrimSpace(fields["finding_id"])
		ctx.fingerprint = strings.TrimSpace(fields["fingerprint"])
	}
	ctx.resolved = e.findingIndex.resolve(hostID, ctx.findingID, ctx.fingerprint)
	return ctx
}

func (e *healthEvaluator) processLogEvent(ev models.SecurityLogEvent, canonicalSource string) {
	evCopy := ev
	evCopy.Source = canonicalSource
	kind := logEventSignalKind(evCopy, canonicalSource)
	if kind != "" {
		e.observe(kind)
	}
	matches := e.engine.EvaluateLog(evCopy)
	if len(matches) > 0 {
		e.markMatched(kind)
	}
	var rtEv *models.RuntimeEvent
	if canonicalSource == "ebpf" {
		_, uidPresent := evCopy.Fields["uid"]
		reconstructed := ebpf.LogEventToRuntimeEvent(evCopy)
		if !uidPresent {
			reconstructed.UID = 0
		}
		rtEv = &reconstructed
	}
	ctx := e.newEventContext(evCopy.HostID, evCopy.Fields, rtEv)
	for _, m := range matches {
		e.recordMatch(m, ctx)
	}
}

func (e *healthEvaluator) processRuntimeEvent(dec decodedJSONLEvent) {
	kind := runtimeSignalKind(dec.rtEv.Kind)
	if kind != "" {
		e.observe(kind)
	}
	matches := e.engine.EvaluateRuntimeWithFields(dec.rtEv, nil, dec.uidKnown)
	if len(matches) > 0 {
		e.markMatched(kind)
	}
	rtEv := dec.rtEv
	ctx := e.newEventContext(rtEv.HostID, nil, &rtEv)
	for _, m := range matches {
		e.recordMatch(m, ctx)
	}
}

func (e *healthEvaluator) recordMatch(m RuleMatch, ctx healthEventContext) {
	st := e.rules[m.RuleID]
	if st == nil {
		return
	}
	st.counter.matched++
	allowlistSuppressed := false
	if ctx.rtEv != nil && len(e.opts.RuntimeAllowlist) > 0 {
		allowlistSuppressed = ebpf.MatchesAllowlistForRule(ctx.rtEv, m.RuleID, e.opts.RuntimeAllowlist)
	}
	if allowlistSuppressed {
		st.counter.allowlist++
	}
	riskSuppressed := false
	riskUnknown := false
	if ctx.resolved != nil {
		riskSuppressed = healthRiskAcceptanceSuppressed(e.activeAcceptance, ctx.resolved)
	} else if len(e.activeAcceptance) > 0 {
		riskUnknown = true
	}
	if riskSuppressed {
		st.counter.risk++
	}
	manualFP := ctx.fingerprint
	if ctx.resolved != nil && strings.TrimSpace(ctx.resolved.Fingerprint) != "" {
		manualFP = strings.TrimSpace(ctx.resolved.Fingerprint)
	}
	manualSuppressed := false
	manualUnknown := false
	if manualFP != "" {
		manualSuppressed = healthManualSuppressed(e.activeManual, ctx.hostID, manualFP)
	} else if len(e.activeManual) > 0 {
		manualUnknown = true
	}
	if manualSuppressed {
		st.counter.manual++
	}
	if allowlistSuppressed || riskSuppressed || manualSuppressed {
		st.counter.total++
	} else if riskUnknown || manualUnknown {
		st.counter.unknown++
	}
}

func healthCoverageIsZero(cov models.RiskAcceptanceCoverage) bool {
	return strings.TrimSpace(cov.Fingerprint) == "" && strings.TrimSpace(cov.CVEID) == "" && strings.TrimSpace(cov.ProductID) == ""
}

func healthNormalizeProductIDForCompare(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "pkg:") {
		rest := trimmed[4:]
		end := strings.IndexAny(rest, "/?#@")
		if end < 0 {
			return "pkg:" + strings.ToLower(rest)
		}
		return "pkg:" + strings.ToLower(rest[:end]) + rest[end:]
	}
	return trimmed
}

func healthCoveragePinsMatch(cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	pkgName, pkgVersion, ecosystem, productID := models.ExtractFindingProductIdentity(f)
	if cov.PackageName != "" && cov.PackageName != pkgName {
		return false
	}
	if cov.PackageVersion != "" && cov.PackageVersion != pkgVersion {
		return false
	}
	if cov.Ecosystem != "" && !strings.EqualFold(strings.TrimSpace(cov.Ecosystem), strings.TrimSpace(ecosystem)) {
		return false
	}
	if cov.ProductID != "" && healthNormalizeProductIDForCompare(cov.ProductID) != healthNormalizeProductIDForCompare(productID) {
		return false
	}
	return true
}

func healthDirectCoverageMatches(acc models.RiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	targetType := strings.ToLower(strings.TrimSpace(string(acc.TargetType)))
	if targetType != string(models.RiskAcceptanceTargetFinding) && targetType != string(models.RiskAcceptanceTargetFingerprint) {
		return false
	}
	targetValue := strings.TrimSpace(acc.TargetValue)
	targetOK := targetValue == ""
	if targetType == string(models.RiskAcceptanceTargetFingerprint) && targetValue == f.Fingerprint {
		targetOK = true
	}
	if targetType == string(models.RiskAcceptanceTargetFinding) && (targetValue == f.ID || targetValue == f.Fingerprint) {
		targetOK = true
	}
	if !targetOK {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return healthCoveragePinsMatch(cov, f)
}

func healthCVECoverageMatches(acc models.RiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding, cve string) bool {
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	if strings.ToLower(strings.TrimSpace(string(acc.TargetType))) != string(models.RiskAcceptanceTargetCVE) {
		return false
	}
	cveID := strings.TrimSpace(cov.CVEID)
	if cveID == "" {
		cveID = strings.TrimSpace(acc.TargetValue)
	}
	if !strings.EqualFold(cveID, cve) {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return healthCoveragePinsMatch(cov, f)
}

func healthRiskAcceptanceSuppressed(active []healthActiveAcceptance, f *models.Finding) bool {
	if f == nil || len(active) == 0 {
		return false
	}
	for _, a := range active {
		for _, cov := range a.coverages {
			if healthCoverageIsZero(cov) {
				continue
			}
			if healthDirectCoverageMatches(a.acceptance, cov, *f) {
				return true
			}
		}
	}
	cves := models.ExtractFindingCVEs(*f)
	if len(cves) == 0 {
		return false
	}
	for _, cve := range cves {
		covered := false
		for _, a := range active {
			for _, cov := range a.coverages {
				if healthCoverageIsZero(cov) {
					continue
				}
				if healthCVECoverageMatches(a.acceptance, cov, *f, cve) {
					covered = true
					break
				}
			}
			if covered {
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func healthManualSuppressed(suppressions []models.Suppression, hostID, fingerprint string) bool {
	for _, sup := range suppressions {
		if sup.HostID != "" && sup.HostID != hostID {
			continue
		}
		if sup.Fingerprint == "" || sup.Fingerprint != fingerprint {
			continue
		}
		return true
	}
	return false
}

func (e *healthEvaluator) finalize(report *HealthReport, start time.Time, scanned int) {
	report.EventsScanned = scanned
	report.Warnings = e.warnings.items
	report.DurationMS = time.Since(start).Milliseconds()

	entries := make([]RuleHealthEntry, 0, len(e.rules))
	staleRules := make([]string, 0)
	var aggregate healthCounter
	for _, st := range e.rules {
		c := st.counter
		entry := RuleHealthEntry{
			RuleID:                         st.rule.ID,
			Title:                          st.rule.Title,
			Severity:                       st.rule.Severity,
			Source:                         st.rule.Source,
			MatchedEvents:                  c.matched,
			AllowlistSuppressedCount:       c.allowlist,
			RiskAcceptanceSuppressedCount:  c.risk,
			ManualSuppressedCount:          c.manual,
			TotalSuppressedCount:           c.total,
			SuppressionUnknownCount:        c.unknown,
			EffectiveAlertCount:            c.effective(),
			AllowlistSuppressionRatio:      c.ratio(c.allowlist),
			RiskAcceptanceSuppressionRatio: c.ratio(c.risk),
			ManualSuppressionRatio:         c.ratio(c.manual),
			SuppressionRatio:               c.ratio(c.total),
			Stale:                          c.matched == 0,
		}
		entries = append(entries, entry)
		if entry.Stale {
			staleRules = append(staleRules, st.rule.ID)
		}
		aggregate.matched += c.matched
		aggregate.allowlist += c.allowlist
		aggregate.risk += c.risk
		aggregate.manual += c.manual
		aggregate.total += c.total
		aggregate.unknown += c.unknown
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].RuleID < entries[j].RuleID })
	sort.Strings(staleRules)
	report.PerRule = entries
	report.ZeroHitStaleRules = staleRules
	report.MatchedEvents = aggregate.matched
	report.AllowlistSuppressedCount = aggregate.allowlist
	report.RiskAcceptanceSuppressedCount = aggregate.risk
	report.ManualSuppressedCount = aggregate.manual
	report.TotalSuppressedCount = aggregate.total
	report.SuppressionUnknownCount = aggregate.unknown
	report.EffectiveAlertCount = aggregate.effective()
	report.AllowlistSuppressionRatio = aggregate.ratio(aggregate.allowlist)
	report.RiskAcceptanceSuppressionRatio = aggregate.ratio(aggregate.risk)
	report.ManualSuppressionRatio = aggregate.ratio(aggregate.manual)
	report.SuppressionRatio = aggregate.ratio(aggregate.total)

	observed := make([]string, 0, len(e.observed))
	for kind := range e.observed {
		observed = append(observed, kind)
	}
	sort.Strings(observed)
	uncoveredObserved := make([]string, 0)
	for _, kind := range observed {
		if _, matched := e.matched[kind]; !matched {
			uncoveredObserved = append(uncoveredObserved, kind)
		}
	}
	unauthorized := make([]string, 0)
	unauthorizedSet := make(map[string]struct{})
	if !e.normalized.AllowRuntimeEvents {
		for _, kind := range e.expected {
			if strings.HasPrefix(kind, "host:") {
				unauthorized = append(unauthorized, kind)
				unauthorizedSet[kind] = struct{}{}
			}
		}
	}
	unobserved := make([]string, 0)
	for _, kind := range e.expected {
		if _, ok := e.observed[kind]; ok {
			continue
		}
		if _, skip := unauthorizedSet[kind]; skip {
			continue
		}
		unobserved = append(unobserved, kind)
	}
	uncoveredSet := make(map[string]struct{})
	for _, kind := range uncoveredObserved {
		if _, skip := unauthorizedSet[kind]; !skip {
			uncoveredSet[kind] = struct{}{}
		}
	}
	for _, kind := range unobserved {
		if _, skip := unauthorizedSet[kind]; !skip {
			uncoveredSet[kind] = struct{}{}
		}
	}
	uncovered := make([]string, 0, len(uncoveredSet))
	for kind := range uncoveredSet {
		uncovered = append(uncovered, kind)
	}
	sort.Strings(uncovered)
	report.ObservedSignalKinds = observed
	report.UncoveredObservedSignals = uncoveredObserved
	report.UnobservedSignalKinds = unobserved
	report.UnauthorizedSignalKinds = unauthorized
	report.UncoveredSignalKinds = uncovered
}

func EvaluateHealthJSONL(ctx context.Context, engine *Engine, r io.Reader, opts HealthOptions) (HealthReport, error) {
	var report HealthReport
	if engine == nil {
		return report, errors.New("detection: nil engine")
	}
	if r == nil {
		return report, errors.New("detection: nil reader")
	}
	normalized, err := normalizeBacktestOptions(opts.Backtest)
	if err != nil {
		return report, err
	}
	evaluator := newHealthEvaluator(engine, opts, normalized)
	start := evaluator.start
	report.RulesEvaluated = len(evaluator.rules)
	scanned := 0
	var malformedBytes int64
	truncated := false
	setTruncated := func(reason string) {
		if truncated {
			return
		}
		truncated = true
		report.Truncated = true
		report.TruncatedReason = reason
	}
	br := bufio.NewReaderSize(r, 64<<10)
scan:
	for {
		if err := ctx.Err(); err != nil {
			report.Partial = true
			evaluator.finalize(&report, start, scanned)
			return report, err
		}
		if time.Since(start) >= normalized.MaxDuration {
			setTruncated("max_duration")
			break
		}
		line, rawLen, tooLong, readErr := readBoundedJSONLLine(br)
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			evaluator.finalize(&report, start, scanned)
			return report, readErr
		}
		if tooLong {
			report.ParseErrors++
			malformedBytes += rawLen
			setTruncated("malformed_input_limit")
			break
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		if len(trimmed) > MaxLineBytes {
			report.ParseErrors++
			malformedBytes += int64(len(trimmed))
			setTruncated("malformed_input_limit")
			break
		}
		decoded, decodeErr := decodeJSONLEventLine(trimmed)
		if decodeErr != nil {
			report.ParseErrors++
			malformedBytes += rawLen
			if report.ParseErrors > normalized.MaxParseErrors || malformedBytes > normalized.MaxMalformedBytes {
				setTruncated("malformed_input_limit")
				break
			}
			continue
		}
		if decoded.isRuntime {
			if !jsonlEventMatchesFilters(decoded.rtEv.HostID, decoded.rtEv.Timestamp, normalized.Since, normalized.Until, normalized.HostID) {
				continue
			}
			if !normalized.AllowRuntimeEvents {
				continue
			}
			if normalized.Source != "" && normalized.Source != "ebpf" {
				continue
			}
			if scanned >= normalized.MaxEvents {
				setTruncated("max_events")
				break
			}
			scanned++
			evaluator.processRuntimeEvent(decoded)
			continue
		}
		ev := decoded.logEv
		if !jsonlEventMatchesFilters(ev.HostID, ev.Timestamp, normalized.Since, normalized.Until, normalized.HostID) {
			continue
		}
		esrc := canonicalEventSource(ev.Source)
		if esrc == "audit" {
			continue
		}
		if esrc == "ebpf" && !normalized.AllowRuntimeEvents {
			continue
		}
		if normalized.Source != "" && esrc != normalized.Source {
			continue
		}
		if scanned >= normalized.MaxEvents {
			setTruncated("max_events")
			break scan
		}
		scanned++
		evaluator.processLogEvent(ev, esrc)
	}
	evaluator.finalize(&report, start, scanned)
	return report, nil
}

func EvaluateHealthLogStore(ctx context.Context, engine *Engine, ls logstore.LogStore, workspaceID string, opts HealthOptions) (HealthReport, error) {
	var report HealthReport
	if engine == nil {
		return report, errors.New("detection: nil engine")
	}
	if ls == nil {
		return report, errors.New("detection: nil log store")
	}
	normalized, err := normalizeBacktestOptions(opts.Backtest)
	if err != nil {
		return report, err
	}
	evaluator := newHealthEvaluator(engine, opts, normalized)
	start := evaluator.start
	report.RulesEvaluated = len(evaluator.rules)
	scanned := 0
	cursor := ""
	seenCursors := make(map[string]struct{})
	truncated := false
	setTruncated := func(reason string) {
		if truncated {
			return
		}
		truncated = true
		report.Truncated = true
		report.TruncatedReason = reason
	}
	deadline := start.Add(normalized.MaxDuration)
	scanCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
scan:
	for page := 0; page < normalized.MaxPages; page++ {
		if err := ctx.Err(); err != nil {
			report.Partial = true
			evaluator.finalize(&report, start, scanned)
			return report, err
		}
		if scanCtx.Err() == context.DeadlineExceeded {
			setTruncated("duration_limit")
			break
		}
		res, err := ls.Query(scanCtx, workspaceID, models.LogQuery{
			HostID: normalized.HostID,
			Since:  normalized.Since,
			Until:  normalized.Until,
			Source: normalized.Source,
			Limit:  queryPageLimit,
			Cursor: cursor,
		})
		deadlineHit := scanCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
		if err != nil {
			if deadlineHit {
				setTruncated("duration_limit")
				break
			}
			evaluator.finalize(&report, start, scanned)
			return report, err
		}
		if deadlineHit {
			setTruncated("duration_limit")
			break
		}
		if res.Partial {
			report.Partial = true
		}
		for _, w := range res.Warnings {
			evaluator.warnings.add(w)
		}
		for i := range res.Events {
			if err := ctx.Err(); err != nil {
				report.Partial = true
				evaluator.finalize(&report, start, scanned)
				return report, err
			}
			if scanCtx.Err() == context.DeadlineExceeded {
				setTruncated("duration_limit")
				break scan
			}
			ev := res.Events[i]
			esrc := canonicalEventSource(ev.Source)
			if esrc == "audit" {
				continue
			}
			if esrc == "ebpf" && !normalized.AllowRuntimeEvents {
				continue
			}
			if normalized.Source != "" && esrc != normalized.Source {
				continue
			}
			if scanned >= normalized.MaxEvents {
				setTruncated("max_events")
				break scan
			}
			scanned++
			evaluator.processLogEvent(ev, esrc)
		}
		next := res.NextCursor
		if next == "" {
			break
		}
		if next == cursor {
			setTruncated("repeated_cursor")
			break
		}
		if _, seen := seenCursors[next]; seen {
			setTruncated("repeated_cursor")
			break
		}
		if page == normalized.MaxPages-1 {
			setTruncated("max_pages")
			break
		}
		seenCursors[next] = struct{}{}
		cursor = next
	}
	evaluator.finalize(&report, start, scanned)
	return report, nil
}
