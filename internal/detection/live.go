package detection

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	DefaultLiveMaxRulesPerWorkspace     = MaxRulesPerSet
	DefaultLiveMaxMatchesPerEvent       = 16
	DefaultLiveMaxMatchesPerBatch       = 128
	DefaultLiveMaxEvalWorkStepsPerEvent = 16384
	DefaultLiveMaxBatchDuration         = 250 * time.Millisecond
	DefaultLiveMaxWorkspaces            = 1024

	maxLiveMatchesPerEventCap       = 64
	maxLiveMatchesPerBatchCap       = 512
	maxLiveEvalWorkStepsPerEventCap = 65536
	maxLiveBatchDurationCap         = 2 * time.Second
	maxLiveWorkspacesCap            = 4096
	maxLiveRedactedSummaryBytes     = 256
	liveDeadlineCheckRuleStride     = 16
)

type RuleMode string

const (
	RuleModeActive RuleMode = "active"
	RuleModeShadow RuleMode = "shadow"
)

type LiveEngineOptions struct {
	MaxRulesPerWorkspace     int
	MaxMatchesPerEvent       int
	MaxMatchesPerBatch       int
	MaxEvalWorkStepsPerEvent int
	MaxBatchDuration         time.Duration
	MaxWorkspaces            int
	Now                      func() time.Time
}

type WorkspaceRuleConfig struct {
	Rules         []Rule
	DefaultMode   RuleMode
	ShadowRuleIDs map[string]struct{}
}

type LiveRuleSet = WorkspaceRuleConfig

type LiveEventMatch struct {
	EventID         string    `json:"event_id,omitempty"`
	EventIndex      int       `json:"event_index"`
	Timestamp       time.Time `json:"timestamp,omitempty"`
	Mode            RuleMode  `json:"mode"`
	Description     string    `json:"description,omitempty"`
	RuleMatch       `json:"rule_match"`
	RedactedSummary string `json:"redacted_summary,omitempty"`
}

type LiveBatchResult struct {
	Matches         []LiveEventMatch `json:"matches,omitempty"`
	ShadowMatches   []LiveEventMatch `json:"shadow_matches,omitempty"`
	EvaluatedEvents int              `json:"evaluated_events"`
	Truncated       bool             `json:"truncated"`
	TruncatedReason string           `json:"truncated_reason,omitempty"`
}

type compiledWorkspaceRuleSet struct {
	totalRules    int
	logActive     []compiledRule
	logShadow     []compiledRule
	runtimeActive []compiledRule
	runtimeShadow []compiledRule
	lastUsed      atomic.Uint64
}

func (rs *compiledWorkspaceRuleSet) hasAnyEnabled() bool {
	return rs != nil && (len(rs.logActive) > 0 || len(rs.logShadow) > 0 || len(rs.runtimeActive) > 0 || len(rs.runtimeShadow) > 0)
}

func (rs *compiledWorkspaceRuleSet) hasRuntimeEnabled() bool {
	return rs != nil && (len(rs.runtimeActive) > 0 || len(rs.runtimeShadow) > 0)
}

type LiveEngine struct {
	opts       LiveEngineOptions
	mu         sync.RWMutex
	workspaces map[string]*compiledWorkspaceRuleSet
	useSeq     atomic.Uint64
}

func normalizeLiveEngineOptions(opts LiveEngineOptions) LiveEngineOptions {
	if opts.MaxRulesPerWorkspace <= 0 {
		opts.MaxRulesPerWorkspace = DefaultLiveMaxRulesPerWorkspace
	} else if opts.MaxRulesPerWorkspace > MaxRulesPerSet {
		opts.MaxRulesPerWorkspace = MaxRulesPerSet
	}
	if opts.MaxMatchesPerEvent <= 0 {
		opts.MaxMatchesPerEvent = DefaultLiveMaxMatchesPerEvent
	} else if opts.MaxMatchesPerEvent > maxLiveMatchesPerEventCap {
		opts.MaxMatchesPerEvent = maxLiveMatchesPerEventCap
	}
	if opts.MaxMatchesPerBatch <= 0 {
		opts.MaxMatchesPerBatch = DefaultLiveMaxMatchesPerBatch
	} else if opts.MaxMatchesPerBatch > maxLiveMatchesPerBatchCap {
		opts.MaxMatchesPerBatch = maxLiveMatchesPerBatchCap
	}
	if opts.MaxEvalWorkStepsPerEvent <= 0 {
		opts.MaxEvalWorkStepsPerEvent = DefaultLiveMaxEvalWorkStepsPerEvent
	} else if opts.MaxEvalWorkStepsPerEvent > maxLiveEvalWorkStepsPerEventCap {
		opts.MaxEvalWorkStepsPerEvent = maxLiveEvalWorkStepsPerEventCap
	}
	if opts.MaxBatchDuration <= 0 {
		opts.MaxBatchDuration = DefaultLiveMaxBatchDuration
	} else if opts.MaxBatchDuration > maxLiveBatchDurationCap {
		opts.MaxBatchDuration = maxLiveBatchDurationCap
	}
	if opts.MaxWorkspaces <= 0 {
		opts.MaxWorkspaces = DefaultLiveMaxWorkspaces
	} else if opts.MaxWorkspaces > maxLiveWorkspacesCap {
		opts.MaxWorkspaces = maxLiveWorkspacesCap
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return opts
}

func NewLiveEngine(opts LiveEngineOptions) *LiveEngine {
	return &LiveEngine{
		opts:       normalizeLiveEngineOptions(opts),
		workspaces: make(map[string]*compiledWorkspaceRuleSet),
	}
}

func validateWorkspaceID(workspaceID string) error {
	if workspaceID == "" || strings.TrimSpace(workspaceID) != workspaceID || hasControlRune(workspaceID) {
		return errors.New("detection: invalid workspace id")
	}
	if len(workspaceID) > 256 {
		return errors.New("detection: workspace id is too long")
	}
	return nil
}

func (e *LiveEngine) SetWorkspaceRules(workspaceID string, rules []Rule, shadowRuleIDs map[string]struct{}) error {
	return e.SetWorkspaceConfig(workspaceID, WorkspaceRuleConfig{
		Rules:         rules,
		DefaultMode:   RuleModeActive,
		ShadowRuleIDs: shadowRuleIDs,
	})
}

func (e *LiveEngine) SetWorkspaceYAML(workspaceID string, rawYAML []byte, shadowRuleIDs map[string]struct{}) error {
	if err := validateWorkspaceID(workspaceID); err != nil {
		return err
	}
	rules, err := ParseRulesYAML(rawYAML)
	if err != nil {
		return err
	}
	return e.SetWorkspaceRules(workspaceID, rules, shadowRuleIDs)
}

func (e *LiveEngine) SetWorkspaceConfig(workspaceID string, cfg WorkspaceRuleConfig) error {
	if e == nil {
		return errors.New("detection: nil live engine")
	}
	if err := validateWorkspaceID(workspaceID); err != nil {
		return err
	}
	mode := cfg.DefaultMode
	if mode == "" {
		mode = RuleModeActive
	}
	if mode != RuleModeActive && mode != RuleModeShadow {
		return fmt.Errorf("detection: invalid rule mode %q", cfg.DefaultMode)
	}
	if len(cfg.Rules) > e.opts.MaxRulesPerWorkspace {
		return fmt.Errorf("detection: workspace ruleset exceeds %d rules", e.opts.MaxRulesPerWorkspace)
	}
	if len(cfg.Rules) == 0 {
		e.ClearWorkspace(workspaceID)
		return nil
	}

	engine, err := CompileRules(cfg.Rules)
	if err != nil {
		return err
	}
	rs := &compiledWorkspaceRuleSet{
		totalRules: len(engine.rules),
	}
	for i := range engine.rules {
		cr := engine.rules[i]
		if !cr.enabled {
			continue
		}
		isShadow := mode == RuleModeShadow
		if !isShadow && len(cfg.ShadowRuleIDs) > 0 {
			_, isShadow = cfg.ShadowRuleIDs[cr.rule.ID]
		}
		switch cr.rule.Source {
		case SourceLogs:
			if isShadow {
				rs.logShadow = append(rs.logShadow, cr)
			} else {
				rs.logActive = append(rs.logActive, cr)
			}
		case SourceRuntime:
			if isShadow {
				rs.runtimeShadow = append(rs.runtimeShadow, cr)
			} else {
				rs.runtimeActive = append(rs.runtimeActive, cr)
			}
		}
	}
	rs.lastUsed.Store(e.useSeq.Add(1))

	e.mu.Lock()
	if _, exists := e.workspaces[workspaceID]; !exists && len(e.workspaces) >= e.opts.MaxWorkspaces {
		e.evictLeastRecentlyUsedLocked()
	}
	e.workspaces[workspaceID] = rs
	e.mu.Unlock()
	return nil
}

func (e *LiveEngine) evictLeastRecentlyUsedLocked() {
	var oldestKey string
	var oldestSeq uint64
	first := true
	for k, entry := range e.workspaces {
		seq := entry.lastUsed.Load()
		if first || seq < oldestSeq {
			first = false
			oldestKey = k
			oldestSeq = seq
		}
	}
	if !first {
		delete(e.workspaces, oldestKey)
	}
}

func (e *LiveEngine) ClearWorkspace(workspaceID string) {
	if e == nil || workspaceID == "" {
		return
	}
	e.mu.Lock()
	delete(e.workspaces, workspaceID)
	e.mu.Unlock()
}

func (e *LiveEngine) WorkspaceRuleCount(workspaceID string) int {
	if e == nil || workspaceID == "" {
		return 0
	}
	e.mu.RLock()
	rs := e.workspaces[workspaceID]
	e.mu.RUnlock()
	if rs == nil {
		return 0
	}
	return rs.totalRules
}

func (e *LiveEngine) getWorkspaceRuleSet(workspaceID string) *compiledWorkspaceRuleSet {
	if e == nil || workspaceID == "" {
		return nil
	}
	e.mu.RLock()
	rs := e.workspaces[workspaceID]
	e.mu.RUnlock()
	if rs != nil {
		rs.lastUsed.Store(e.useSeq.Add(1))
	}
	return rs
}

func ctxTruncatedReason(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	err := ctx.Err()
	if err == nil {
		return "", false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", true
	}
	return "context_canceled", true
}

func setBatchTruncated(res *LiveBatchResult, reason string) {
	if res.Truncated {
		return
	}
	res.Truncated = true
	res.TruncatedReason = reason
}

func (e *LiveEngine) EvaluateLogBatch(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) LiveBatchResult {
	var res LiveBatchResult
	if e == nil || len(events) == 0 {
		return res
	}
	rs := e.getWorkspaceRuleSet(workspaceID)
	if !rs.hasAnyEnabled() {
		return res
	}
	if reason, canceled := ctxTruncatedReason(ctx); canceled {
		setBatchTruncated(&res, reason)
		return res
	}
	start := e.opts.Now()

	for i := range events {
		if reason, canceled := ctxTruncatedReason(ctx); canceled {
			setBatchTruncated(&res, reason)
			break
		}
		if e.opts.Now().Sub(start) >= e.opts.MaxBatchDuration {
			setBatchTruncated(&res, "timeout")
			break
		}

		if events[i].WorkspaceID != "" && events[i].WorkspaceID != workspaceID {
			continue
		}
		canonicalSrc := CanonicalizeSource(events[i].Source)
		if canonicalSrc == "audit" {
			continue
		}
		isRuntime := canonicalSrc == "ebpf" || canonicalSrc == "runtime"
		activeRules := rs.logActive
		shadowRules := rs.logShadow
		if isRuntime {
			activeRules = rs.runtimeActive
			shadowRules = rs.runtimeShadow
		}
		if len(activeRules) == 0 && len(shadowRules) == 0 {
			res.EvaluatedEvents++
			continue
		}

		activeFull := len(activeRules) == 0 || len(res.Matches) >= e.opts.MaxMatchesPerBatch
		shadowFull := len(shadowRules) == 0 || len(res.ShadowMatches) >= e.opts.MaxMatchesPerBatch
		if activeFull && shadowFull {
			setBatchTruncated(&res, "match_budget")
			break
		}

		evCopy := events[i]
		evCopy.Source = canonicalSrc
		view := eventView{
			logEv:     &evCopy,
			fields:    evCopy.Fields,
			isRuntime: isRuntime,
		}
		res.EvaluatedEvents++

		var summaryCache liveSummaryCache
		stopBatch := e.evalEventRules(ctx, start, &view, activeRules, shadowRules, evCopy.ID, i, evCopy.Timestamp, &summaryCache, &res)
		if stopBatch {
			break
		}
	}
	return res
}

func (e *LiveEngine) EvaluateRuntimeBatch(ctx context.Context, workspaceID string, events []models.RuntimeEvent) LiveBatchResult {
	var res LiveBatchResult
	if e == nil || len(events) == 0 {
		return res
	}
	rs := e.getWorkspaceRuleSet(workspaceID)
	if !rs.hasRuntimeEnabled() {
		return res
	}
	if reason, canceled := ctxTruncatedReason(ctx); canceled {
		setBatchTruncated(&res, reason)
		return res
	}
	start := e.opts.Now()

	for i := range events {
		if reason, canceled := ctxTruncatedReason(ctx); canceled {
			setBatchTruncated(&res, reason)
			break
		}
		if e.opts.Now().Sub(start) >= e.opts.MaxBatchDuration {
			setBatchTruncated(&res, "timeout")
			break
		}

		if events[i].WorkspaceID != "" && events[i].WorkspaceID != workspaceID {
			continue
		}
		activeFull := len(rs.runtimeActive) == 0 || len(res.Matches) >= e.opts.MaxMatchesPerBatch
		shadowFull := len(rs.runtimeShadow) == 0 || len(res.ShadowMatches) >= e.opts.MaxMatchesPerBatch
		if activeFull && shadowFull {
			setBatchTruncated(&res, "match_budget")
			break
		}

		ev := events[i]
		uidKnown := ev.Kind != "" || ev.Comm != "" || ev.PID != 0 || ev.UID != 0
		var fields map[string]string
		if ev.PodName != "" || ev.PodNamespace != "" || ev.ContainerName != "" || ev.ImageDigest != "" {
			fields = make(map[string]string, 4)
			if ev.PodName != "" {
				fields["pod_name"] = ev.PodName
			}
			if ev.PodNamespace != "" {
				fields["pod_namespace"] = ev.PodNamespace
			}
			if ev.ContainerName != "" {
				fields["container_name"] = ev.ContainerName
			}
			if ev.ImageDigest != "" {
				fields["image_digest"] = ev.ImageDigest
			}
		}
		view := eventView{
			rtEv:         &ev,
			fields:       fields,
			isRuntime:    true,
			uidKnown:     uidKnown,
			hasFieldsMap: false,
		}
		res.EvaluatedEvents++

		var summaryCache liveSummaryCache
		stopBatch := e.evalEventRules(ctx, start, &view, rs.runtimeActive, rs.runtimeShadow, ev.ID, i, ev.Timestamp, &summaryCache, &res)
		if stopBatch {
			break
		}
	}
	return res
}

type liveSummaryCache struct {
	computed bool
	value    string
}

func (c *liveSummaryCache) get(view *eventView) string {
	if !c.computed {
		c.computed = true
		if view.rtEv != nil {
			c.value = redactedSummary(summarizeRuntimeEvent(*view.rtEv))
		} else if view.logEv != nil {
			c.value = redactedSummary(summarizeLogEvent(*view.logEv))
		}
	}
	return c.value
}

func (e *LiveEngine) evalEventRules(
	ctx context.Context,
	start time.Time,
	view *eventView,
	activeRules []compiledRule,
	shadowRules []compiledRule,
	eventID string,
	eventIndex int,
	ts time.Time,
	summary *liveSummaryCache,
	res *LiveBatchResult,
) bool {
	steps := 0
	maxSteps := e.opts.MaxEvalWorkStepsPerEvent

	if len(activeRules) > 0 {
		if len(res.Matches) >= e.opts.MaxMatchesPerBatch {
			setBatchTruncated(res, "match_budget")
		} else {
			stopBatch, workExceeded := e.evalRuleSlice(ctx, start, view, activeRules, RuleModeActive, eventID, eventIndex, ts, summary, &steps, maxSteps, res)
			if stopBatch {
				return true
			}
			if workExceeded {
				return false
			}
		}
	}

	if len(shadowRules) > 0 {
		if len(res.ShadowMatches) >= e.opts.MaxMatchesPerBatch {
			setBatchTruncated(res, "match_budget")
		} else {
			stopBatch, _ := e.evalRuleSlice(ctx, start, view, shadowRules, RuleModeShadow, eventID, eventIndex, ts, summary, &steps, maxSteps, res)
			if stopBatch {
				return true
			}
		}
	}
	return false
}

func (e *LiveEngine) evalRuleSlice(
	ctx context.Context,
	start time.Time,
	view *eventView,
	rules []compiledRule,
	mode RuleMode,
	eventID string,
	eventIndex int,
	ts time.Time,
	summary *liveSummaryCache,
	steps *int,
	maxSteps int,
	res *LiveBatchResult,
) (stopBatch bool, workExceeded bool) {
	eventMatches := 0
	dest := &res.Matches
	if mode == RuleModeShadow {
		dest = &res.ShadowMatches
	}
	for rIdx := range rules {
		if rIdx > 0 && rIdx%liveDeadlineCheckRuleStride == 0 {
			if reason, canceled := ctxTruncatedReason(ctx); canceled {
				setBatchTruncated(res, reason)
				return true, false
			}
			if e.opts.Now().Sub(start) >= e.opts.MaxBatchDuration {
				setBatchTruncated(res, "timeout")
				return true, false
			}
		}
		if eventMatches >= e.opts.MaxMatchesPerEvent || len(*dest) >= e.opts.MaxMatchesPerBatch {
			setBatchTruncated(res, "match_budget")
			return false, false
		}

		cr := &rules[rIdx]
		matched, exceeded := evalConditionBudgeted(&cr.cond, view, steps, maxSteps)
		if exceeded {
			setBatchTruncated(res, "work_budget")
			return false, true
		}
		if !matched {
			continue
		}

		rm := RuleMatch{
			RuleID:   cr.rule.ID,
			Title:    cr.rule.Title,
			Severity: cr.rule.Severity,
			Category: cr.rule.Category,
			Source:   cr.rule.Source,
		}
		if len(cr.rule.MITREAttack) > 0 {
			rm.MITREAttack = append([]string(nil), cr.rule.MITREAttack...)
		}
		*dest = append(*dest, LiveEventMatch{
			EventID:         eventID,
			EventIndex:      eventIndex,
			Timestamp:       ts,
			Mode:            mode,
			Description:     cr.rule.Description,
			RuleMatch:       rm,
			RedactedSummary: summary.get(view),
		})
		eventMatches++
	}
	return false, false
}

// evalConditionBudgeted fails closed on budget exhaustion, including inside NOT clauses.
func evalConditionBudgeted(c *compiledCondition, v *eventView, steps *int, maxSteps int) (bool, bool) {
	if *steps >= maxSteps {
		return false, true
	}
	*steps++
	switch c.kind {
	case condAll:
		for i := range c.children {
			ok, exceeded := evalConditionBudgeted(&c.children[i], v, steps, maxSteps)
			if exceeded {
				return false, true
			}
			if !ok {
				return false, false
			}
		}
		return true, false
	case condAny:
		for i := range c.children {
			ok, exceeded := evalConditionBudgeted(&c.children[i], v, steps, maxSteps)
			if exceeded {
				return false, true
			}
			if ok {
				return true, false
			}
		}
		return false, false
	case condNot:
		if len(c.children) == 0 {
			return false, false
		}
		ok, exceeded := evalConditionBudgeted(&c.children[0], v, steps, maxSteps)
		if exceeded {
			return false, true
		}
		return !ok, false
	case condLeaf:
		return c.leaf.eval(lookupLiveLeafField(v, c.leaf.field, c.leaf.op)), false
	default:
		return false, false
	}
}

func fastStringField(raw string) fieldVal {
	if raw == "" {
		return fieldVal{}
	}
	return fieldVal{Raw: raw, Present: true}
}

func fastRuntimeString(fields map[string]string, key, fallback string, hasFallback bool) fieldVal {
	if fields != nil {
		if raw, ok := fields[key]; ok {
			return fastStringField(raw)
		}
	}
	if hasFallback {
		return fastStringField(fallback)
	}
	return fieldVal{}
}

// lookupLiveLeafField skips float parsing for non-numeric operators to avoid per-lookup error allocations.
func lookupLiveLeafField(v *eventView, name string, op Operator) fieldVal {
	if name == "" {
		return fieldVal{}
	}
	switch op {
	case OpGt, OpGte, OpLt, OpLte:
		return v.lookup(name)
	}
	if strings.HasPrefix(name, "fields.") {
		key := name[len("fields."):]
		if v.fields != nil {
			if raw, ok := v.fields[key]; ok {
				return fieldVal{Raw: raw, Present: true}
			}
		}
		return fieldVal{}
	}
	if v.rtEv != nil {
		rt := v.rtEv
		switch name {
		case "comm":
			return fastRuntimeString(v.fields, "comm", rt.Comm, true)
		case "exe":
			return fastRuntimeString(v.fields, "exe", rt.Exe, true)
		case "args":
			return fastRuntimeString(v.fields, "args", rt.Args, true)
		case "proc_args":
			args := fastRuntimeString(v.fields, "args", rt.Args, true)
			if !args.Present {
				return fieldVal{}
			}
			return fastStringField(deriveProcArgs(args.Raw))
		case "kind":
			return fastRuntimeString(v.fields, "kind", rt.Kind, true)
		case "file_path":
			return fastRuntimeString(v.fields, "file_path", rt.FilePath, true)
		case "dest_ip":
			return fastRuntimeString(v.fields, "dest_ip", rt.DestIP, true)
		case "container_id":
			return fastRuntimeString(v.fields, "container_id", rt.ContainerID, true)
		case "sensor_mode":
			return fastRuntimeString(v.fields, "sensor_mode", rt.SensorMode, true)
		case "host_id":
			return fastRuntimeString(v.fields, "host_id", rt.HostID, true)
		case "hostname":
			return fastRuntimeString(v.fields, "hostname", rt.Hostname, true)
		case "actor":
			return fastRuntimeString(v.fields, "actor", "", false)
		case "in_container":
			return computeInContainer(rt.ContainerID, v.fields)
		case "host_context":
			if v.fields != nil {
				if raw, ok := v.fields["host_context"]; ok {
					return fieldVal{Raw: raw, Present: true}
				}
			}
			return fieldVal{}
		case "pid", "ppid", "uid", "dest_port":
			return v.lookupRuntimeNumeric(name)
		}
		return fieldVal{}
	}
	if v.logEv != nil {
		ev := v.logEv
		switch name {
		case "id":
			return fastStringField(ev.ID)
		case "workspace_id":
			return fastStringField(ev.WorkspaceID)
		case "host_id":
			return fastStringField(ev.HostID)
		case "hostname":
			return fastStringField(ev.Hostname)
		case "source":
			return fastStringField(ev.Source)
		case "category":
			return fastStringField(ev.Category)
		case "severity":
			return fastStringField(string(ev.Severity))
		case "actor":
			return fastStringField(ev.Actor)
		case "src_ip":
			return fastStringField(ev.SrcIP)
		case "process":
			return fastStringField(ev.Process)
		case "message":
			return fastStringField(ev.Message)
		}
		if v.isRuntime {
			switch name {
			case "comm":
				return fastRuntimeString(v.fields, "comm", ev.Process, true)
			case "exe":
				return fastRuntimeString(v.fields, "exe", "", false)
			case "args":
				return fastRuntimeString(v.fields, "args", "", false)
			case "proc_args":
				args := fastRuntimeString(v.fields, "args", "", false)
				if !args.Present {
					return fieldVal{}
				}
				return fastStringField(deriveProcArgs(args.Raw))
			case "kind":
				return fastRuntimeString(v.fields, "kind", ev.Category, true)
			case "file_path":
				return fastRuntimeString(v.fields, "file_path", "", false)
			case "dest_ip":
				return fastRuntimeString(v.fields, "dest_ip", ev.SrcIP, true)
			case "container_id":
				return fastRuntimeString(v.fields, "container_id", "", false)
			case "sensor_mode":
				return fastRuntimeString(v.fields, "sensor_mode", "", false)
			case "rule_id":
				return fastRuntimeString(v.fields, "rule_id", "", false)
			case "rule_title":
				return fastRuntimeString(v.fields, "rule_title", "", false)
			case "mitre_technique":
				return fastRuntimeString(v.fields, "mitre_technique", "", false)
			case "parent_comm":
				return fastRuntimeString(v.fields, "parent_comm", "", false)
			case "in_container", "host_context", "pid", "ppid", "uid", "dest_port":
				return v.lookupRuntimeFromLog(name)
			}
		}
	}
	return fieldVal{}
}

func redactedSummary(raw string) string {
	scrubbed := secret.ScrubSecrets(raw)
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			if r == '\t' || r == '\n' || r == '\r' {
				return ' '
			}
			return -1
		}
		return r
	}, scrubbed)
	collapsed := strings.Join(strings.Fields(cleaned), " ")
	return truncateUTF8Bytes(collapsed, maxLiveRedactedSummaryBytes)
}
