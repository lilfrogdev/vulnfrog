package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/ingest"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	maxIngestBatchEvents   = 500
	maxBacktestMaxEvents   = 50000
	defaultBacktestEvents  = 10000
	maxBacktestSamples     = 20
	defaultBacktestSamples = 5
	maxBacktestSinceWindow = 30 * 24 * time.Hour
)

var errSinceMaxWindow = errors.New("invalid since: max window is 30d")
var errTooManyBatchEvents = errors.New("too many events in batch (max 500)")
var errInvalidEventInBatch = errors.New("invalid event in batch: must be JSON object")

var fallbackBacktestSemaphore = make(chan struct{}, 4)

type validateRulesResponse struct {
	Valid       bool                   `json:"valid"`
	Format      string                 `json:"format"`
	RuleCount   int                    `json:"rule_count"`
	Rules       []detection.Rule       `json:"rules"`
	Diagnostics []detection.Diagnostic `json:"diagnostics"`
	Errors      []string               `json:"errors"`
}

type backtestRulesResponse struct {
	Report      detection.BacktestReport `json:"report"`
	Diagnostics []detection.Diagnostic   `json:"diagnostics"`
}

type rulesHealthResponse struct {
	Report      detection.HealthReport `json:"report"`
	Diagnostics []detection.Diagnostic `json:"diagnostics"`
}

type ingestLogsResponse struct {
	Format      string   `json:"format"`
	Accepted    int      `json:"accepted"`
	Parsed      int      `json:"parsed"`
	ParseErrors int      `json:"parse_errors"`
	DryRun      bool     `json:"dry_run"`
	Warnings    []string `json:"warnings"`
}

func normalizeRuleFormat(raw string) (string, bool) {
	format := strings.ToLower(strings.TrimSpace(raw))
	if format == "" {
		format = "yaml"
	}
	switch format {
	case "yaml", "sigma", "falco":
		return format, true
	default:
		return "", false
	}
}

func (s *Server) handleValidateRules(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	var req struct {
		Format  string `json:"format"`
		Content string `json:"content"`
	}
	if err := readMaybeGzipJSON(w, r, &req, 1<<20, 1<<20); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	format, ok := normalizeRuleFormat(req.Format)
	if !ok {
		writeError(w, http.StatusBadRequest, "unsupported rule format")
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "content is required")
		return
	}
	resp := validateRulesResponse{
		Format:      format,
		Rules:       []detection.Rule{},
		Diagnostics: []detection.Diagnostic{},
		Errors:      []string{},
	}
	raw := []byte(req.Content)
	switch format {
	case "yaml":
		rules, err := detection.ParseRulesYAML(raw)
		if err != nil {
			resp.Errors = []string{err.Error()}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		resp.Rules = nonNil(rules)
		resp.RuleCount = len(resp.Rules)
		engine, err := detection.CompileRules(rules)
		if err != nil {
			resp.Errors = []string{err.Error()}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		resp.Rules = nonNil(engine.Rules())
		resp.RuleCount = len(resp.Rules)
		resp.Valid = true
	case "sigma":
		res, err := detection.ImportSigmaYAML(raw)
		if err != nil {
			resp.Errors = []string{err.Error()}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		resp.Rules = nonNil(res.Rules)
		resp.Diagnostics = nonNil(res.Diagnostics)
		resp.RuleCount = len(resp.Rules)
		resp.Valid = len(res.Rules) > 0 && res.Skipped == 0 && !hasErrorDiagnostic(res.Diagnostics)
	case "falco":
		res, err := detection.ImportFalcoYAML(raw)
		if err != nil {
			resp.Errors = []string{err.Error()}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		resp.Rules = nonNil(res.Rules)
		resp.Diagnostics = nonNil(res.Diagnostics)
		resp.RuleCount = len(res.Rules)
		resp.Valid = len(res.Rules) > 0 && res.Skipped == 0 && !hasErrorDiagnostic(res.Diagnostics)
	}
	writeJSON(w, http.StatusOK, resp)
}

func hasErrorDiagnostic(diagnostics []detection.Diagnostic) bool {
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == "error" {
			return true
		}
	}
	return false
}

func (s *Server) handleBacktestRules(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	sem := s.backtestSem
	if sem == nil {
		sem = fallbackBacktestSemaphore
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		writeError(w, http.StatusTooManyRequests, "too many concurrent backtest requests")
		return
	}
	var req struct {
		Format     string `json:"format"`
		Content    string `json:"content"`
		Since      string `json:"since"`
		HostID     string `json:"host_id"`
		Source     string `json:"source"`
		MaxEvents  int    `json:"max_events"`
		MaxSamples int    `json:"max_samples"`
	}
	if err := readMaybeGzipJSON(w, r, &req, 1<<20, 1<<20); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	format, ok := normalizeRuleFormat(req.Format)
	if !ok {
		writeError(w, http.StatusBadRequest, "unsupported rule format")
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "content is required")
		return
	}
	source := detection.CanonicalizeSource(req.Source)
	if source == "audit" {
		writeError(w, http.StatusBadRequest, "audit source cannot be backtested")
		return
	}
	rules, diagnostics, engine, err := parseBacktestRules(format, []byte(req.Content))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hasRuntimePerm := p.HasPermission(models.PermRuntimeRead)
	needsRuntime := source == "runtime" || source == "ebpf"
	if !needsRuntime {
		for _, rule := range rules {
			if rule.Source == detection.SourceRuntime {
				needsRuntime = true
				break
			}
		}
	}
	if needsRuntime && !hasRuntimePerm {
		writeError(w, http.StatusForbidden, "forbidden: runtime:read permission required")
		return
	}
	now := s.currentTime().UTC()
	since, err := parseBacktestSince(req.Since, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.MaxEvents < 0 {
		writeError(w, http.StatusBadRequest, "invalid max_events")
		return
	}
	maxEvents := req.MaxEvents
	if maxEvents == 0 {
		maxEvents = defaultBacktestEvents
	}
	if maxEvents > maxBacktestMaxEvents {
		maxEvents = maxBacktestMaxEvents
	}
	if req.MaxSamples < 0 {
		writeError(w, http.StatusBadRequest, "invalid max_samples")
		return
	}
	maxSamples := req.MaxSamples
	if maxSamples == 0 {
		maxSamples = defaultBacktestSamples
	}
	if maxSamples > maxBacktestSamples {
		maxSamples = maxBacktestSamples
	}
	if s.logStore == nil {
		writeError(w, http.StatusServiceUnavailable, "log store unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	report, err := detection.BacktestLogStore(ctx, engine, s.logStore, p.WorkspaceID, detection.BacktestOptions{
		Since:              since,
		HostID:             strings.TrimSpace(req.HostID),
		Source:             source,
		AllowRuntimeEvents: hasRuntimePerm,
		MaxEvents:          maxEvents,
		MaxSamplesPerRule:  maxSamples,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "backtest timed out")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to backtest rules")
		return
	}
	writeJSON(w, http.StatusOK, backtestRulesResponse{
		Report:      report,
		Diagnostics: nonNil(diagnostics),
	})
}

func (s *Server) handleRulesHealth(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	sem := s.backtestSem
	if sem == nil {
		sem = fallbackBacktestSemaphore
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		writeError(w, http.StatusTooManyRequests, "too many concurrent rule health requests")
		return
	}
	var req struct {
		Format     string `json:"format"`
		Content    string `json:"content"`
		Since      string `json:"since"`
		HostID     string `json:"host_id"`
		Source     string `json:"source"`
		MaxEvents  int    `json:"max_events"`
		MaxSamples int    `json:"max_samples"`
	}
	if err := readMaybeGzipJSON(w, r, &req, 1<<20, 1<<20); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	format, ok := normalizeRuleFormat(req.Format)
	if !ok {
		writeError(w, http.StatusBadRequest, "unsupported rule format")
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "content is required")
		return
	}
	source := detection.CanonicalizeSource(req.Source)
	if source == "audit" {
		writeError(w, http.StatusBadRequest, "audit source cannot be backtested")
		return
	}
	rules, diagnostics, engine, err := parseBacktestRules(format, []byte(req.Content))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hasRuntimePerm := p.HasPermission(models.PermRuntimeRead)
	needsRuntime := source == "runtime" || source == "ebpf"
	if !needsRuntime {
		for _, rule := range rules {
			if rule.Source == detection.SourceRuntime {
				needsRuntime = true
				break
			}
		}
	}
	if needsRuntime && !hasRuntimePerm {
		writeError(w, http.StatusForbidden, "forbidden: runtime:read permission required")
		return
	}
	now := s.currentTime().UTC()
	since, err := parseBacktestSince(req.Since, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.MaxEvents < 0 {
		writeError(w, http.StatusBadRequest, "invalid max_events")
		return
	}
	maxEvents := req.MaxEvents
	if maxEvents == 0 {
		maxEvents = defaultBacktestEvents
	}
	if maxEvents > maxBacktestMaxEvents {
		maxEvents = maxBacktestMaxEvents
	}
	if req.MaxSamples < 0 {
		writeError(w, http.StatusBadRequest, "invalid max_samples")
		return
	}
	maxSamples := req.MaxSamples
	if maxSamples == 0 {
		maxSamples = defaultBacktestSamples
	}
	if maxSamples > maxBacktestSamples {
		maxSamples = maxBacktestSamples
	}
	if s.logStore == nil {
		writeError(w, http.StatusServiceUnavailable, "log store unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	hostID := strings.TrimSpace(req.HostID)
	healthOpts := detection.HealthOptions{
		Backtest: detection.BacktestOptions{
			Since:              since,
			HostID:             hostID,
			Source:             source,
			AllowRuntimeEvents: hasRuntimePerm,
			MaxEvents:          maxEvents,
			MaxSamplesPerRule:  maxSamples,
		},
		Now: now,
	}
	if s.store != nil {
		policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load policy")
			return
		}
		healthOpts.RuntimeAllowlist = policy.RuntimeAllowlist
		acceptances, err := s.store.ListRiskAcceptances(ctx, p.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load risk acceptances")
			return
		}
		healthOpts.RiskAcceptances = acceptances
		coverages, err := s.store.ListWorkspaceRiskAcceptanceCoverages(ctx, p.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load risk acceptance coverages")
			return
		}
		healthOpts.RiskAcceptanceCoverages = coverages
		suppressions, err := s.store.ListSuppressions(ctx, p.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load suppressions")
			return
		}
		healthOpts.ManualSuppressions = suppressions
		hasActiveAcceptance := false
		for _, acceptance := range acceptances {
			if acceptance.Status == models.RiskAcceptanceStatusActive && acceptance.RevokedAt == nil && acceptance.ExpiresAt.After(now) {
				hasActiveAcceptance = true
				break
			}
		}
		hasActiveManualSuppression := false
		for _, suppression := range suppressions {
			if suppression.ExpiresAt == nil || suppression.ExpiresAt.After(now) {
				hasActiveManualSuppression = true
				break
			}
		}
		if hasActiveAcceptance || hasActiveManualSuppression {
			findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: hostID})
			if err != nil {
				writeError(w, http.StatusInternalServerError, "unable to load findings")
				return
			}
			healthOpts.WorkspaceFindings = findings
		}
	}
	report, err := detection.EvaluateHealthLogStore(ctx, engine, s.logStore, p.WorkspaceID, healthOpts)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "rule health analysis timed out")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to evaluate rule health")
		return
	}
	writeJSON(w, http.StatusOK, rulesHealthResponse{
		Report:      report,
		Diagnostics: nonNil(diagnostics),
	})
}

func parseBacktestRules(format string, raw []byte) ([]detection.Rule, []detection.Diagnostic, *detection.Engine, error) {
	switch format {
	case "yaml":
		rules, err := detection.ParseRulesYAML(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		engine, err := detection.CompileRules(rules)
		if err != nil {
			return nil, nil, nil, err
		}
		return engine.Rules(), []detection.Diagnostic{}, engine, nil
	case "sigma":
		res, err := detection.ImportSigmaYAML(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		if len(res.Rules) == 0 {
			return nil, nonNil(res.Diagnostics), nil, errors.New("no rules imported")
		}
		engine, err := detection.CompileRules(res.Rules)
		if err != nil {
			return nil, nonNil(res.Diagnostics), nil, err
		}
		return engine.Rules(), nonNil(res.Diagnostics), engine, nil
	case "falco":
		res, err := detection.ImportFalcoYAML(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		if len(res.Rules) == 0 {
			return nil, nonNil(res.Diagnostics), nil, errors.New("no rules imported")
		}
		engine, err := detection.CompileRules(res.Rules)
		if err != nil {
			return nil, nonNil(res.Diagnostics), nil, err
		}
		return engine.Rules(), nonNil(res.Diagnostics), engine, nil
	default:
		return nil, nil, nil, errors.New("unsupported rule format")
	}
}

func parseBacktestSince(raw string, now time.Time) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return now.Add(-24 * time.Hour).UTC(), nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return validateBacktestSinceTimestamp(ts, now)
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		return validateBacktestSinceTimestamp(ts, now)
	}
	lower := strings.ToLower(raw)
	if strings.HasSuffix(lower, "d") {
		daysRaw := strings.TrimSuffix(lower, "d")
		if daysRaw == "" {
			return time.Time{}, errors.New("invalid since")
		}
		days, err := strconv.ParseInt(daysRaw, 10, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(daysRaw, "-") {
				return time.Time{}, errSinceMaxWindow
			}
			return time.Time{}, errors.New("invalid since")
		}
		if days <= 0 {
			return time.Time{}, errors.New("invalid since")
		}
		if days > 30 {
			return time.Time{}, errSinceMaxWindow
		}
		return now.Add(-time.Duration(days) * 24 * time.Hour).UTC(), nil
	}
	duration, err := time.ParseDuration(lower)
	if err != nil || duration <= 0 {
		return time.Time{}, errors.New("invalid since")
	}
	if duration > maxBacktestSinceWindow {
		return time.Time{}, errSinceMaxWindow
	}
	return now.Add(-duration).UTC(), nil
}

func validateBacktestSinceTimestamp(ts, now time.Time) (time.Time, error) {
	ts = ts.UTC()
	if ts.After(now) {
		return time.Time{}, errors.New("invalid since: future timestamp")
	}
	if ts.Before(now.Add(-maxBacktestSinceWindow)) {
		return time.Time{}, errSinceMaxWindow
	}
	return ts, nil
}

func (s *Server) handleIngestLogs(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Format   string          `json:"format"`
		Payload  string          `json:"payload"`
		Events   json.RawMessage `json:"events"`
		HostID   string          `json:"host_id"`
		Hostname string          `json:"hostname"`
		Source   string          `json:"source"`
		DryRun   bool            `json:"dry_run"`
	}
	if err := readMaybeGzipJSON(w, r, &req, 2<<20, 4<<20); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "log payload too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	format, err := ingest.ParseFormat(req.Format)
	if err != nil || format == ingest.FormatDatadogS3 {
		writeError(w, http.StatusBadRequest, "unsupported log format")
		return
	}
	source := canonicalIngestSource(req.Source)
	if ingest.IsReservedSource(source) {
		writeError(w, http.StatusBadRequest, "reserved log source")
		return
	}
	defaultHost := canonicalIngestHostname(req.Hostname)
	now := s.currentTime().UTC()
	parseOpts := ingest.ParseOptions{
		Now:           now,
		WorkspaceID:   p.WorkspaceID,
		DefaultHost:   defaultHost,
		DefaultSource: source,
		MaxEvents:     501,
	}
	var (
		events      []models.SecurityLogEvent
		parsedCount int
		parseErrors int
		warnings    []string
	)
	if format == ingest.FormatCanonical {
		if len(req.Payload) > 0 && len(bytes.TrimSpace(req.Events)) == 0 {
			writeError(w, http.StatusBadRequest, "canonical format requires events")
			return
		}
		events, err = decodeCanonicalEvents(req.Events, parseOpts)
		if err != nil {
			switch {
			case errors.Is(err, errTooManyBatchEvents):
				writeError(w, http.StatusBadRequest, "too many events in batch (max 500)")
			case errors.Is(err, ingest.ErrReservedSource):
				writeError(w, http.StatusBadRequest, "reserved log source")
			case errors.Is(err, errInvalidEventInBatch):
				writeError(w, http.StatusBadRequest, errInvalidEventInBatch.Error())
			default:
				writeError(w, http.StatusBadRequest, "invalid event")
			}
			return
		}
		if len(req.Payload) > 0 && len(events) == 0 {
			writeError(w, http.StatusBadRequest, "canonical format requires events")
			return
		}
		parsedCount = len(events)
		warnings = []string{}
	} else {
		res, err := ingest.Parse(format, strings.NewReader(req.Payload), parseOpts)
		if err != nil {
			if errors.Is(err, ingest.ErrReservedSource) {
				writeError(w, http.StatusBadRequest, "reserved log source")
				return
			}
			writeError(w, http.StatusBadRequest, "unable to parse logs")
			return
		}
		if len(res.Events) > maxIngestBatchEvents {
			writeError(w, http.StatusBadRequest, "too many events in batch (max 500)")
			return
		}
		events = res.Events
		parsedCount = res.Parsed
		parseErrors = res.ParseErrors
		warnings = nonNil(res.Warnings)
	}
	ctx := r.Context()
	hostID := strings.TrimSpace(req.HostID)
	if hostID != "" {
		if s.store == nil {
			writeError(w, http.StatusServiceUnavailable, "host store unavailable")
			return
		}
		unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, hostID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "request canceled")
			return
		}
		if unlockHost != nil {
			defer unlockHost()
		}
		host, err := s.store.GetHost(ctx, p.WorkspaceID, hostID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "host not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to load host")
			return
		}
		if host == nil {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		for i := range events {
			events[i].HostID = host.ID
			if events[i].Hostname == "" {
				events[i].Hostname = host.Hostname
			}
		}
	} else {
		for i := range events {
			events[i].HostID = ""
		}
	}
	minTS := now.Add(-30 * 24 * time.Hour)
	maxTS := now.Add(5 * time.Minute)
	for i := range events {
		event := &events[i]
		event.WorkspaceID = p.WorkspaceID
		event.ID = id.New("log")
		if event.Timestamp.IsZero() {
			event.Timestamp = now
		}
		clampIngestTimestamp(event, minTS, maxTS)
	}
	if !req.DryRun && len(events) > 0 {
		if s.logStore == nil {
			writeError(w, http.StatusServiceUnavailable, "log store unavailable")
			return
		}
		if err := s.logStore.Append(ctx, p.WorkspaceID, events); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to store logs")
			return
		}
	}
	writeJSON(w, http.StatusOK, ingestLogsResponse{
		Format:      string(format),
		Accepted:    len(events),
		Parsed:      parsedCount,
		ParseErrors: parseErrors,
		DryRun:      req.DryRun,
		Warnings:    nonNil(warnings),
	})
}

func decodeCanonicalEvents(raw json.RawMessage, opts ingest.ParseOptions) ([]models.SecurityLogEvent, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []models.SecurityLogEvent{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("invalid events")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, errors.New("invalid events")
	}
	events := make([]models.SecurityLogEvent, 0)
	count := 0
	for dec.More() {
		count++
		if count > maxIngestBatchEvents {
			return nil, errTooManyBatchEvents
		}
		var rawEvent json.RawMessage
		if err := dec.Decode(&rawEvent); err != nil {
			return nil, errors.New("invalid event")
		}
		element := bytes.TrimSpace(rawEvent)
		if len(element) == 0 || element[0] != '{' {
			return nil, errInvalidEventInBatch
		}
		var ev models.SecurityLogEvent
		if err := json.Unmarshal(element, &ev); err != nil {
			return nil, errors.New("invalid event")
		}
		if ingest.IsReservedSource(ev.Source) {
			return nil, ingest.ErrReservedSource
		}
		moveExternalHostID(&ev)
		trimFieldsToCap(&ev)
		if err := ingest.SanitizeEvent(&ev, opts); err != nil {
			if errors.Is(err, ingest.ErrReservedSource) {
				return nil, ingest.ErrReservedSource
			}
			return nil, errors.New("invalid event")
		}
		events = append(events, ev)
	}
	if tok, err := dec.Token(); err != nil {
		return nil, errors.New("invalid events")
	} else if delim, ok := tok.(json.Delim); !ok || delim != ']' {
		return nil, errors.New("invalid events")
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid events")
	}
	return events, nil
}

func canonicalIngestSource(raw string) string {
	if raw == "" {
		return ""
	}
	s := strings.Map(func(r rune) rune {
		if r == 0 || unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ToLower(s)
	if len(s) > ingest.MaxSourceBytes {
		s = truncateIngestSource(s, ingest.MaxSourceBytes)
	}
	return s
}

func truncateIngestSource(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 {
		r, size := utf8.DecodeLastRune(b)
		if r == utf8.RuneError && size == 1 {
			b = b[:len(b)-1]
			continue
		}
		break
	}
	return string(b)
}

func canonicalIngestHostname(raw string) string {
	if raw == "" {
		return ""
	}
	s := strings.Map(func(r rune) rune {
		if r == 0 || unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
	s = strings.TrimSpace(s)
	if len(s) > 255 {
		s = truncateIngestSource(s, 255)
	}
	return s
}

func isProvenanceField(key string) bool {
	return key == "external_host_id" || key == "original_timestamp"
}

func trimFieldsToCap(ev *models.SecurityLogEvent) {
	trimFieldsToLimit(ev, ingest.MaxFieldsPerEvent)
}

func trimFieldsToLimit(ev *models.SecurityLogEvent, maxFields int) {
	if len(ev.Fields) <= maxFields {
		return
	}
	nonProv := make([]string, 0, len(ev.Fields))
	provCount := 0
	for k := range ev.Fields {
		if isProvenanceField(k) {
			provCount++
			continue
		}
		nonProv = append(nonProv, k)
	}
	keepLimit := maxFields - provCount
	if keepLimit < 0 {
		keepLimit = 0
	}
	if keepLimit >= len(nonProv) {
		return
	}
	sort.Strings(nonProv)
	for _, k := range nonProv[keepLimit:] {
		delete(ev.Fields, k)
	}
}

func setProvenanceField(ev *models.SecurityLogEvent, key, val string) {
	if ev.Fields == nil {
		ev.Fields = make(map[string]string, 1)
	}
	if _, exists := ev.Fields[key]; !exists && len(ev.Fields) >= ingest.MaxFieldsPerEvent {
		trimFieldsToLimit(ev, ingest.MaxFieldsPerEvent-1)
	}
	ev.Fields[key] = val
}

func moveExternalHostID(ev *models.SecurityLogEvent) {
	incoming := strings.TrimSpace(strings.ReplaceAll(ev.HostID, "\x00", ""))
	ev.HostID = ""
	if incoming == "" {
		return
	}
	if _, exists := ev.Fields["external_host_id"]; exists {
		return
	}
	setProvenanceField(ev, "external_host_id", incoming)
}

func clampIngestTimestamp(ev *models.SecurityLogEvent, minTS, maxTS time.Time) {
	if ev.Timestamp.IsZero() || (!ev.Timestamp.Before(minTS) && !ev.Timestamp.After(maxTS)) {
		return
	}
	original := ev.Timestamp.UTC().Format(time.RFC3339Nano)
	if ev.Timestamp.Before(minTS) {
		ev.Timestamp = minTS
	} else {
		ev.Timestamp = maxTS
	}
	setProvenanceField(ev, "original_timestamp", original)
}
