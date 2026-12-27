package detection

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	defaultBacktestMaxEvents   = 10000
	maxBacktestEventsCap       = 100000
	defaultReplayMaxEvents     = 50000
	defaultMaxPages            = 200
	maxPagesCap                = 500
	defaultMaxMalformedBytes   = 4 << 20
	maxMalformedBytesCap       = 16 << 20
	defaultMaxParseErrors      = 10000
	defaultMaxSamplesPerRule   = 5
	maxSamplesPerRuleCap       = 20
	defaultBacktestMaxDuration = 10 * time.Second
	maxBacktestDurationCap     = 30 * time.Second
	defaultReplayMaxDuration   = 15 * time.Second
	maxReplayDurationCap       = 30 * time.Second
	maxReplayWarnings          = 100
	maxShadowParseErrors       = 10000
	queryPageLimit             = 1000
	maxTrackedSummaryHosts     = 1000
	maxTrackedContainers       = 1000
	maxStoredHostIDs           = 50
	maxSampleSummaryBytes      = 256
)

type BacktestOptions struct {
	Since              time.Time
	Until              time.Time
	HostID             string
	Source             string
	AllowRuntimeEvents bool
	MaxEvents          int
	MaxPages           int
	MaxMalformedBytes  int64
	MaxParseErrors     int
	MaxSamplesPerRule  int
	MaxDuration        time.Duration
}

type SampleMatch struct {
	EventID   string    `json:"event_id,omitempty"`
	HostID    string    `json:"host_id,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Timestamp time.Time `json:"timestamp,omitempty"`
	Source    string    `json:"source,omitempty"`
	Summary   string    `json:"summary"`
}

type RuleBacktestSummary struct {
	RuleID        string          `json:"rule_id"`
	Title         string          `json:"title"`
	Severity      models.Severity `json:"severity"`
	HitCount      int             `json:"hit_count"`
	DistinctHosts int             `json:"distinct_hosts"`
	HostIDs       []string        `json:"host_ids,omitempty"`
	Samples       []SampleMatch   `json:"samples,omitempty"`
}

type BacktestReport struct {
	EventsScanned   int                   `json:"events_scanned"`
	ParseErrors     int                   `json:"parse_errors"`
	Truncated       bool                  `json:"truncated"`
	TruncatedReason string                `json:"truncated_reason,omitempty"`
	Partial         bool                  `json:"partial,omitempty"`
	Warnings        []string              `json:"warnings,omitempty"`
	DurationMS      int64                 `json:"duration_ms"`
	RulesEvaluated  int                   `json:"rules_evaluated"`
	TotalMatches    int                   `json:"total_matches"`
	PerRule         []RuleBacktestSummary `json:"per_rule"`
}

func CanonicalizeSource(raw string) string {
	cleaned := strings.ReplaceAll(raw, "\x00", "")
	return strings.ToLower(strings.TrimSpace(cleaned))
}

type warningCollector struct {
	items []string
	max   int
}

func (w *warningCollector) add(msg string) {
	if w == nil || len(w.items) >= w.max {
		return
	}
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	w.items = append(w.items, truncateUTF8Bytes(msg, 512))
}

type summaryState struct {
	summary RuleBacktestSummary
	hosts   map[string]struct{}
}

type summaryTracker struct {
	order      []string
	byID       map[string]*summaryState
	maxSamples int
}

func newSummaryTracker(maxSamples int) *summaryTracker {
	return &summaryTracker{byID: make(map[string]*summaryState), maxSamples: maxSamples}
}

func (t *summaryTracker) ensure(ruleID, title string, severity models.Severity) {
	if t == nil || ruleID == "" {
		return
	}
	st, ok := t.byID[ruleID]
	if !ok {
		st = &summaryState{
			summary: RuleBacktestSummary{RuleID: ruleID, Title: title, Severity: severity},
			hosts:   make(map[string]struct{}),
		}
		t.byID[ruleID] = st
		t.order = append(t.order, ruleID)
		return
	}
	if st.summary.Title == "" && title != "" {
		st.summary.Title = title
	}
	if st.summary.Severity == "" && severity != "" {
		st.summary.Severity = severity
	}
}

func (t *summaryTracker) record(ruleID, title string, severity models.Severity, sample SampleMatch) {
	if t == nil || ruleID == "" {
		return
	}
	t.ensure(ruleID, title, severity)
	st := t.byID[ruleID]
	st.summary.HitCount++
	if sample.HostID != "" {
		if _, exists := st.hosts[sample.HostID]; !exists && len(st.hosts) < maxTrackedSummaryHosts {
			st.hosts[sample.HostID] = struct{}{}
		}
	}
	if len(st.summary.Samples) < t.maxSamples {
		sample.Summary = truncateUTF8Bytes(strings.TrimSpace(sample.Summary), maxSampleSummaryBytes)
		st.summary.Samples = append(st.summary.Samples, sample)
	}
}

func (t *summaryTracker) finalize() []RuleBacktestSummary {
	if t == nil {
		return nil
	}
	out := make([]RuleBacktestSummary, 0, len(t.byID))
	for _, id := range t.order {
		st := t.byID[id]
		s := st.summary
		s.DistinctHosts = len(st.hosts)
		if len(st.hosts) > 0 {
			hostIDs := make([]string, 0, len(st.hosts))
			for host := range st.hosts {
				hostIDs = append(hostIDs, host)
			}
			sort.Strings(hostIDs)
			if len(hostIDs) > maxStoredHostIDs {
				hostIDs = hostIDs[:maxStoredHostIDs]
			}
			s.HostIDs = hostIDs
		}
		if len(st.summary.Samples) > 0 {
			s.Samples = append([]SampleMatch(nil), st.summary.Samples...)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out
}

func normalizeBacktestOptions(opts BacktestOptions) (BacktestOptions, error) {
	src := CanonicalizeSource(opts.Source)
	if src == "runtime" {
		src = "ebpf"
	}
	if src == "audit" {
		return opts, errors.New("detection: audit source cannot be backtested")
	}
	if src == "ebpf" && !opts.AllowRuntimeEvents {
		return opts, errors.New("detection: runtime events require authorization")
	}
	opts.Source = src
	if opts.MaxEvents <= 0 {
		opts.MaxEvents = defaultBacktestMaxEvents
	} else if opts.MaxEvents > maxBacktestEventsCap {
		opts.MaxEvents = maxBacktestEventsCap
	}
	if opts.MaxPages <= 0 {
		opts.MaxPages = defaultMaxPages
	} else if opts.MaxPages > maxPagesCap {
		opts.MaxPages = maxPagesCap
	}
	if opts.MaxMalformedBytes <= 0 {
		opts.MaxMalformedBytes = defaultMaxMalformedBytes
	} else if opts.MaxMalformedBytes > maxMalformedBytesCap {
		opts.MaxMalformedBytes = maxMalformedBytesCap
	}
	if opts.MaxParseErrors <= 0 {
		opts.MaxParseErrors = defaultMaxParseErrors
	}
	if opts.MaxSamplesPerRule <= 0 {
		opts.MaxSamplesPerRule = defaultMaxSamplesPerRule
	} else if opts.MaxSamplesPerRule > maxSamplesPerRuleCap {
		opts.MaxSamplesPerRule = maxSamplesPerRuleCap
	}
	if opts.MaxDuration <= 0 {
		opts.MaxDuration = defaultBacktestMaxDuration
	} else if opts.MaxDuration > maxBacktestDurationCap {
		opts.MaxDuration = maxBacktestDurationCap
	}
	return opts, nil
}

func normalizeShadowOptions(opts ShadowReplayOptions) ShadowReplayOptions {
	if opts.MaxEvents <= 0 {
		opts.MaxEvents = defaultReplayMaxEvents
	} else if opts.MaxEvents > maxBacktestEventsCap {
		opts.MaxEvents = maxBacktestEventsCap
	}
	if opts.MaxPages <= 0 {
		opts.MaxPages = defaultMaxPages
	} else if opts.MaxPages > maxPagesCap {
		opts.MaxPages = maxPagesCap
	}
	if opts.MaxMalformedBytes <= 0 {
		opts.MaxMalformedBytes = defaultMaxMalformedBytes
	} else if opts.MaxMalformedBytes > maxMalformedBytesCap {
		opts.MaxMalformedBytes = maxMalformedBytesCap
	}
	if opts.MaxSamplesPerRule <= 0 {
		opts.MaxSamplesPerRule = defaultMaxSamplesPerRule
	} else if opts.MaxSamplesPerRule > maxSamplesPerRuleCap {
		opts.MaxSamplesPerRule = maxSamplesPerRuleCap
	}
	if opts.MaxDuration <= 0 {
		opts.MaxDuration = defaultReplayMaxDuration
	} else if opts.MaxDuration > maxReplayDurationCap {
		opts.MaxDuration = maxReplayDurationCap
	}
	return opts
}

func jsonlEventMatchesFilters(hostID string, ts, since, until time.Time, wantHostID string) bool {
	if wantHostID != "" && hostID != wantHostID {
		return false
	}
	if since.IsZero() && until.IsZero() {
		return true
	}
	if ts.IsZero() {
		return false
	}
	if !since.IsZero() && ts.Before(since) {
		return false
	}
	if !until.IsZero() && ts.After(until) {
		return false
	}
	return true
}

func summarizeLogEvent(ev models.SecurityLogEvent) string {
	s := strings.TrimSpace(ev.Message)
	if s != "" {
		return s
	}
	parts := make([]string, 0, 4)
	for _, p := range []string{ev.Process, ev.Category, ev.Actor, ev.SrcIP} {
		if strings.TrimSpace(p) != "" {
			parts = append(parts, strings.TrimSpace(p))
		}
	}
	return strings.Join(parts, " ")
}

func summarizeRuntimeEvent(ev models.RuntimeEvent) string {
	var b strings.Builder
	proc := ev.Comm
	if proc == "" {
		proc = ev.Exe
	}
	if proc == "" {
		proc = "unknown process"
	}
	b.WriteString(proc)
	if ev.Args != "" {
		b.WriteByte(' ')
		b.WriteString(ev.Args)
	}
	if ev.FilePath != "" {
		b.WriteString(" file=")
		b.WriteString(ev.FilePath)
	}
	if ev.DestIP != "" {
		b.WriteString(" -> ")
		b.WriteString(ev.DestIP)
		if ev.DestPort != 0 {
			b.WriteString(fmt.Sprintf(":%d", ev.DestPort))
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func sampleFromLogEvent(ev models.SecurityLogEvent, canonicalSource string) SampleMatch {
	return SampleMatch{
		EventID:   ev.ID,
		HostID:    ev.HostID,
		Hostname:  ev.Hostname,
		Timestamp: ev.Timestamp,
		Source:    canonicalSource,
		Summary:   truncateUTF8Bytes(strings.TrimSpace(summarizeLogEvent(ev)), maxSampleSummaryBytes),
	}
}

func sampleFromRuntimeEvent(ev models.RuntimeEvent) SampleMatch {
	return SampleMatch{
		EventID:   ev.ID,
		HostID:    ev.HostID,
		Hostname:  ev.Hostname,
		Timestamp: ev.Timestamp,
		Source:    "ebpf",
		Summary:   truncateUTF8Bytes(strings.TrimSpace(summarizeRuntimeEvent(ev)), maxSampleSummaryBytes),
	}
}

type decodedJSONLEvent struct {
	logEv     models.SecurityLogEvent
	rtEv      models.RuntimeEvent
	isRuntime bool
	uidKnown  bool
}

var runtimeJSONLProbeKeys = []string{"kind", "comm", "pid", "ppid", "uid", "exe", "args", "container_id", "dest_ip", "dest_port", "file_path", "sensor_mode"}

func decodeJSONLEventLine(line []byte) (decodedJSONLEvent, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(line, &probe); err != nil {
		return decodedJSONLEvent{}, err
	}
	if probe == nil {
		return decodedJSONLEvent{}, errors.New("event must be a JSON object")
	}
	if _, ok := probe["source"]; ok {
		var ev models.SecurityLogEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return decodedJSONLEvent{}, err
		}
		return decodedJSONLEvent{logEv: ev}, nil
	}
	hasRuntimeKey := false
	for _, key := range runtimeJSONLProbeKeys {
		if _, ok := probe[key]; ok {
			hasRuntimeKey = true
			break
		}
	}
	if !hasRuntimeKey {
		var ev models.SecurityLogEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return decodedJSONLEvent{}, err
		}
		return decodedJSONLEvent{logEv: ev}, nil
	}
	var envelope struct {
		models.RuntimeEvent
		UID *uint32 `json:"uid"`
	}
	if err := json.Unmarshal(line, &envelope); err != nil {
		return decodedJSONLEvent{}, err
	}
	ev := envelope.RuntimeEvent
	uidKnown := envelope.UID != nil
	if uidKnown {
		ev.UID = *envelope.UID
	} else {
		ev.UID = 0
	}
	return decodedJSONLEvent{rtEv: ev, isRuntime: true, uidKnown: uidKnown}, nil
}

func readBoundedJSONLLine(br *bufio.Reader) ([]byte, int64, bool, error) {
	var buf []byte
	var total int64
	tooLong := false
	for {
		frag, err := br.ReadSlice('\n')
		total += int64(len(frag))
		if !tooLong {
			if len(buf)+len(frag) > MaxLineBytes+1 {
				tooLong = true
				buf = nil
				if err == bufio.ErrBufferFull {
					return nil, total, true, nil
				}
			} else {
				buf = append(buf, frag...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			if total == 0 {
				return nil, 0, false, io.EOF
			}
			return buf, total, tooLong, nil
		}
		if err != nil {
			return nil, total, tooLong, err
		}
		return buf, total, tooLong, nil
	}
}

func enabledRuleTracker(engine *Engine, maxSamples int) (int, *summaryTracker) {
	rules := engine.Rules()
	tracker := newSummaryTracker(maxSamples)
	count := 0
	for _, r := range rules {
		if !r.IsEnabled() {
			continue
		}
		count++
		tracker.ensure(r.ID, r.Title, r.Severity)
	}
	return count, tracker
}

func finalizeBacktestReport(report *BacktestReport, tracker *summaryTracker, warnings *warningCollector, start time.Time, scanned int) {
	report.EventsScanned = scanned
	report.Warnings = warnings.items
	report.PerRule = tracker.finalize()
	report.DurationMS = time.Since(start).Milliseconds()
}

func BacktestLogStore(ctx context.Context, engine *Engine, ls logstore.LogStore, workspaceID string, opts BacktestOptions) (BacktestReport, error) {
	var report BacktestReport
	if engine == nil {
		return report, errors.New("detection: nil engine")
	}
	if ls == nil {
		return report, errors.New("detection: nil log store")
	}
	normalized, err := normalizeBacktestOptions(opts)
	if err != nil {
		return report, err
	}
	start := time.Now()
	warnings := &warningCollector{max: maxReplayWarnings}
	var tracker *summaryTracker
	report.RulesEvaluated, tracker = enabledRuleTracker(engine, normalized.MaxSamplesPerRule)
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
			finalizeBacktestReport(&report, tracker, warnings, start, scanned)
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
			finalizeBacktestReport(&report, tracker, warnings, start, scanned)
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
			warnings.add(w)
		}
		for i := range res.Events {
			if err := ctx.Err(); err != nil {
				report.Partial = true
				finalizeBacktestReport(&report, tracker, warnings, start, scanned)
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
			evCopy := ev
			evCopy.Source = esrc
			matches := engine.EvaluateLog(evCopy)
			report.TotalMatches += len(matches)
			sample := sampleFromLogEvent(evCopy, esrc)
			for _, m := range matches {
				tracker.record(m.RuleID, m.Title, m.Severity, sample)
			}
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
	finalizeBacktestReport(&report, tracker, warnings, start, scanned)
	return report, nil
}

func BacktestJSONL(ctx context.Context, engine *Engine, r io.Reader, opts BacktestOptions) (BacktestReport, error) {
	var report BacktestReport
	if engine == nil {
		return report, errors.New("detection: nil engine")
	}
	if r == nil {
		return report, errors.New("detection: nil reader")
	}
	normalized, err := normalizeBacktestOptions(opts)
	if err != nil {
		return report, err
	}
	start := time.Now()
	warnings := &warningCollector{max: maxReplayWarnings}
	var tracker *summaryTracker
	report.RulesEvaluated, tracker = enabledRuleTracker(engine, normalized.MaxSamplesPerRule)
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
			finalizeBacktestReport(&report, tracker, warnings, start, scanned)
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
			finalizeBacktestReport(&report, tracker, warnings, start, scanned)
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
			esrc := "ebpf"
			if !normalized.AllowRuntimeEvents {
				continue
			}
			if normalized.Source != "" && normalized.Source != esrc {
				continue
			}
			if scanned >= normalized.MaxEvents {
				setTruncated("max_events")
				break
			}
			scanned++
			matches := engine.EvaluateRuntimeWithFields(decoded.rtEv, nil, decoded.uidKnown)
			report.TotalMatches += len(matches)
			sample := sampleFromRuntimeEvent(decoded.rtEv)
			for _, m := range matches {
				tracker.record(m.RuleID, m.Title, m.Severity, sample)
			}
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
		evCopy := ev
		evCopy.Source = esrc
		matches := engine.EvaluateLog(evCopy)
		report.TotalMatches += len(matches)
		sample := sampleFromLogEvent(evCopy, esrc)
		for _, m := range matches {
			tracker.record(m.RuleID, m.Title, m.Severity, sample)
		}
	}
	finalizeBacktestReport(&report, tracker, warnings, start, scanned)
	return report, nil
}
