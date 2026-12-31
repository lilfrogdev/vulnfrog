package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/detection"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/ingest"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	maxLogBatchEvents         = 500
	maxLogBodyBytes           = 1 << 20
	maxLogMessageBytes        = 4096
	maxFIMRecent              = 50
	sshBurstWindow            = 15 * time.Minute
	sshBurstQueryLimit        = 2000
	sshBurstQueryMaxPages     = 6
	liveDetectionBatchTimeout = detection.DefaultLiveMaxBatchDuration
	maxLiveEvidenceEventIDs   = 5
	maxLiveAuditRuleIDs       = 16
	maxLiveAuditMessageBytes  = 512
	maxLiveFindingTitleBytes  = 256
)

func (s *Server) handleAgentLogs(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Events []models.SecurityLogEvent `json:"events"`
	}
	if err := readMaybeGzipJSON(w, r, &req, maxLogBodyBytes, maxLogBodyBytes); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "log payload too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Events) > maxLogBatchEvents {
		writeError(w, http.StatusBadRequest, "too many events in batch")
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()
	for i := range req.Events {
		switch source := ingest.ReservedSource(req.Events[i].Source); source {
		case "audit", models.LogSourceExternalDecoy:
			writeError(w, http.StatusBadRequest, "reserved log source: "+source)
			return
		}
	}
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	defer func() {
		if unlockHost != nil {
			unlockHost()
		}
	}()
	match, err := s.store.ValidateHostAgentToken(ctx, p.WorkspaceID, p.HostID, p.AgentTokenHash, s.currentTime())
	if err != nil {
		switch {
		case errors.Is(err, store.ErrHostTokenUnauthorized), errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, store.ErrBusy):
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "database is busy")
		default:
			writeError(w, http.StatusInternalServerError, "unable to verify host token")
		}
		return
	}
	if s.hostTokenMatchExpired(match) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	host, err := s.store.GetHost(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}
	if len(req.Events) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"accepted": 0, "findings_created": 0})
		return
	}
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}

	for i := range req.Events {
		event := &req.Events[i]
		if event.ID == "" {
			event.ID = id.New("log")
		}
		event.WorkspaceID = p.WorkspaceID
		event.HostID = host.ID
		event.Hostname = host.Hostname
		if event.Timestamp.IsZero() {
			event.Timestamp = now
		} else if event.Timestamp.Before(now.Add(-7 * 24 * time.Hour)) {
			event.Timestamp = now.Add(-7 * 24 * time.Hour)
		} else if event.Timestamp.After(now.Add(5 * time.Minute)) {
			event.Timestamp = now.Add(5 * time.Minute)
		}
		if event.Severity == "" {
			event.Severity = models.SeverityInfo
		}
		event.Message = truncateLogMessage(event.Message)
	}

	if s.logStore == nil {
		writeError(w, http.StatusServiceUnavailable, "log store unavailable")
		return
	}
	if s.hostTokenMatchExpired(match) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := s.logStore.Append(ctx, p.WorkspaceID, req.Events); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to store logs")
		return
	}

	threshold := notification.EffectiveSSHFailedThreshold(policy)
	cutoff := now.Add(-sshBurstWindow)
	seen := map[string]bool{}
	counts := map[string]int{}
	windowEvents := filterSSHBurstEvents(req.Events, cutoff, nil, seen)
	for _, event := range windowEvents {
		counts[strings.TrimSpace(event.SrcIP)]++
	}
	if threshold > 1 && s.logStore != nil {
		for ip := range counts {
			if counts[ip] < threshold {
				if recent, err := s.querySSHBurstWindow(ctx, p.WorkspaceID, host.ID, cutoff); err == nil {
					windowEvents = append(windowEvents, filterSSHBurstEvents(recent, cutoff, counts, seen)...)
				} else {
					log.Printf("api: query ssh burst window: %v", err)
				}
				break
			}
		}
	}
	var anomalies []models.Finding
	if len(counts) > 0 {
		anomalies = analyzer.DetectLogAnomaliesWithPolicy(p.WorkspaceID, *host, windowEvents, policy, now)
	}
	anomalies = s.correlateAuthBurst(ctx, p.WorkspaceID, *host, anomalies, now)
	liveFindings, liveAudit := s.evaluateLiveLogEvents(ctx, p.WorkspaceID, *host, req.Events, policy, now)
	if len(liveFindings) > 0 {
		anomalies = append(anomalies, liveFindings...)
	}
	var persisted []models.Finding
	if len(anomalies) > 0 {
		persisted, err = s.store.UpsertFindings(ctx, p.WorkspaceID, host.ID, anomalies, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to save findings")
			return
		}
		if rerr := s.recalculateHost(ctx, p.WorkspaceID, host.ID); rerr != nil {
			log.Printf("api: recalculate host posture: %v", rerr)
		}
	}
	unlockHost()
	unlockHost = nil
	if len(persisted) > 0 {
		s.afterFindingsPersisted(ctx, p.WorkspaceID, host, persisted, false)
	}
	if liveAudit != nil {
		s.recordLiveDetectionAudit(ctx, p.WorkspaceID, p, host.ID, liveAudit)
	}

	writeJSON(w, http.StatusOK, map[string]any{"accepted": len(req.Events), "findings_created": len(anomalies)})
}

func filterSSHBurstEvents(events []models.SecurityLogEvent, cutoff time.Time, allowed map[string]int, seen map[string]bool) []models.SecurityLogEvent {
	var out []models.SecurityLogEvent
	for _, event := range events {
		ip := strings.TrimSpace(event.SrcIP)
		if ip == "" || !strings.EqualFold(strings.TrimSpace(event.Category), "ssh_failed") || event.Timestamp.Before(cutoff) {
			continue
		}
		if _, ok := allowed[ip]; allowed != nil && !ok {
			continue
		}
		if seen[event.ID] {
			continue
		}
		seen[event.ID] = true
		out = append(out, event)
	}
	return out
}

func (s *Server) querySSHBurstWindow(ctx context.Context, workspaceID, hostID string, since time.Time) ([]models.SecurityLogEvent, error) {
	var events []models.SecurityLogEvent
	cursor := ""
	for range sshBurstQueryMaxPages {
		res, err := s.logStore.Query(ctx, workspaceID, models.LogQuery{HostID: hostID, Category: "ssh_failed", Since: since, Limit: sshBurstQueryLimit, Cursor: cursor})
		if err != nil {
			return nil, err
		}
		events = append(events, res.Events...)
		if res.NextCursor == "" || res.NextCursor == cursor {
			break
		}
		cursor = res.NextCursor
	}
	return events, nil
}

func (s *Server) correlateAuthBurst(ctx context.Context, workspaceID string, host models.Host, anomalies []models.Finding, now time.Time) []models.Finding {
	if s.behavioral == nil || s.logStore == nil {
		return anomalies
	}
	alerts := make([]ebpf.BehavioralAlert, 0)
	for _, finding := range anomalies {
		if finding.RuleID != analyzer.RuleLogsSSHBruteforce {
			continue
		}
		srcIP, _ := finding.Evidence["src_ip"].(string)
		failedCount := evidenceInt(finding.Evidence["failed_count"])
		alerts = append(alerts, s.behavioral.ObserveAuthBurstScoped(workspaceID, host.ID, host.Hostname, srcIP, failedCount, now)...)
	}
	if len(alerts) == 0 {
		return anomalies
	}
	out := anomalies
	for _, alert := range alerts {
		alert.Event = behavioralAlertEvent(alert.Event, workspaceID, host, now)
		if err := s.logStore.Append(ctx, workspaceID, []models.SecurityLogEvent{ebpf.EventToLogEvent(alert.Event)}); err != nil {
			log.Printf("api: append auth-burst chain event: %v", err)
		}
		out = append(out, runtimeBehavioralFinding(workspaceID, host, alert, now))
	}
	return out
}

func evidenceInt(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

func (s *Server) handleQueryLogs(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if s.logStore == nil {
		writeJSON(w, http.StatusOK, models.LogQueryResult{Events: []models.SecurityLogEvent{}, Total: 0, Stats: models.LogStoreStats{Driver: "none"}})
		return
	}

	query := r.URL.Query()
	q := models.LogQuery{
		Cursor:   query.Get("cursor"),
		HostID:   strings.TrimSpace(query.Get("host_id")),
		Source:   strings.TrimSpace(query.Get("source")),
		Category: strings.TrimSpace(query.Get("category")),
		Severity: models.Severity(strings.ToLower(strings.TrimSpace(query.Get("severity")))),
		Query:    strings.TrimSpace(query.Get("q")),
		Limit:    200,
	}
	if raw := strings.TrimSpace(query.Get("since")); raw != "" {
		since, err := parseLogSince(raw, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since")
			return
		}
		q.Since = since
	}
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 2000 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		q.Limit = limit
	}

	if q.Source == "" {
		q.ExcludeSource = "audit"
	}

	res, err := s.logStore.Query(r.Context(), p.WorkspaceID, q)
	if errors.Is(err, logstore.ErrInvalidCursor) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to query logs")
		return
	}
	res.Events = nonNil(res.Events)
	writeJSON(w, http.StatusOK, res)
}

func filterHostsByID(hosts []models.Host, id string) []models.Host {
	if id == "" {
		return hosts
	}
	for i := range hosts {
		if hosts[i].ID == id {
			return hosts[i : i+1]
		}
	}
	return nil
}

func (s *Server) handleFIMStatus(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	hostFilter := strings.TrimSpace(r.URL.Query().Get("host_id"))

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: hostFilter, Category: models.CategoryFIM, Status: models.FindingStatusOpen})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list findings")
		return
	}
	driftEvents, err := s.store.ListDriftEvents(ctx, p.WorkspaceID, hostFilter, 200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list drift events")
		return
	}

	openByPath := make(map[string][]models.Finding, len(findings))
	for _, finding := range findings {
		path := fimFindingPath(finding)
		if path == "" {
			continue
		}
		key := finding.HostID + "\x00" + path
		openByPath[key] = append(openByPath[key], finding)
	}
	driftByPath := make(map[string][]models.DriftEvent, len(driftEvents))
	resp := models.FIMStatusResponse{Hosts: []models.FIMHostSummary{}, Entries: []models.FIMFileStatus{}, RecentChanges: []models.DriftEvent{}}
	for _, event := range driftEvents {
		if !strings.HasPrefix(event.Kind, "fim_") {
			continue
		}
		if len(resp.RecentChanges) < maxFIMRecent {
			resp.RecentChanges = append(resp.RecentChanges, event)
		}
		path := fimDriftPath(event)
		if path == "" {
			continue
		}
		key := event.HostID + "\x00" + path
		driftByPath[key] = append(driftByPath[key], event)
	}

	hosts = filterHostsByID(hosts, hostFilter)
	snapshots, err := s.latestSnapshotProjections(ctx, p.WorkspaceID, hosts, store.SnapshotProjectionFIM)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load snapshots")
		return
	}
	for _, host := range hosts {
		snap := snapshots[host.ID]
		if snap == nil {
			continue
		}

		summary := models.FIMHostSummary{HostID: host.ID, Hostname: host.Hostname, HostStatus: host.Status}
		for _, entry := range snap.Facts.FIM {
			key := host.ID + "\x00" + entry.Path
			status, lastChange := fimEntryStatus(entry, snap.ID, openByPath[key], driftByPath[key])
			file := models.FIMFileStatus{
				HostID: host.ID, Hostname: host.Hostname, Path: entry.Path, SHA256: entry.SHA256,
				Size: entry.Size, Mode: entry.Mode, UID: entry.UID, GID: entry.GID,
				Exists: entry.Exists, MissingReason: entry.MissingReason, Status: status, LastChange: lastChange,
			}
			if !entry.ModTime.IsZero() {
				modTime := entry.ModTime
				file.ModTime = &modTime
			}
			resp.Entries = append(resp.Entries, file)

			summary.MonitoredFiles++
			switch status {
			case "alert":
				summary.AlertFiles++
			case "modified":
				summary.ChangedFiles++
			case "missing":
				summary.MissingFiles++
			default:
				summary.VerifiedFiles++
			}
		}
		if len(snap.Facts.FIM) > 0 {
			checked := snap.CollectedAt
			summary.LastCheckedAt = &checked
		}
		resp.Hosts = append(resp.Hosts, summary)
	}

	sort.SliceStable(resp.Hosts, func(i, j int) bool {
		return resp.Hosts[i].Hostname < resp.Hosts[j].Hostname
	})
	sort.SliceStable(resp.Entries, func(i, j int) bool {
		left := resp.Entries[i]
		right := resp.Entries[j]
		if fimStatusPriority(left.Status) != fimStatusPriority(right.Status) {
			return fimStatusPriority(left.Status) > fimStatusPriority(right.Status)
		}
		if left.Hostname != right.Hostname {
			return left.Hostname < right.Hostname
		}
		return left.Path < right.Path
	})

	resp.Summary = models.FIMSummary{TotalHosts: len(resp.Hosts), RecentChanges: len(resp.RecentChanges)}
	for _, host := range resp.Hosts {
		resp.Summary.MonitoredFiles += host.MonitoredFiles
		resp.Summary.VerifiedFiles += host.VerifiedFiles
		resp.Summary.ChangedFiles += host.ChangedFiles
		resp.Summary.AlertFiles += host.AlertFiles
	}
	writeJSON(w, http.StatusOK, resp)
}

func fimEntryStatus(entry models.FIMEntry, snapID string, findings []models.Finding, drift []models.DriftEvent) (string, string) {
	lastChange := ""
	for _, event := range drift {
		if event.CurrSnapshotID == snapID {
			lastChange = event.Kind
			break
		}
	}
	if !entry.Exists {
		return "missing", lastChange
	}
	if entry.Path == "/etc/ld.so.preload" {
		return "alert", ""
	}
	for _, finding := range findings {
		if finding.Severity == models.SeverityCritical {
			return "alert", ""
		}
	}
	if lastChange != "" {
		return "modified", lastChange
	}
	if len(findings) > 0 {
		return "modified", "modified"
	}
	if entry.SHA256 == "" || entry.MissingReason != "" {
		reason := entry.MissingReason
		if reason == "" {
			reason = "unverified"
		}
		return "modified", reason
	}
	return "verified", ""
}

func fimStatusPriority(status string) int {
	switch status {
	case "alert":
		return 3
	case "modified":
		return 2
	case "missing":
		return 1
	default:
		return 0
	}
}

func fimFindingPath(finding models.Finding) string {
	if path, ok := finding.Evidence["path"].(string); ok && path != "" {
		return path
	}
	return finding.Service
}

func fimDriftPath(event models.DriftEvent) string {
	if event.Metadata != nil {
		if path, ok := event.Metadata["path"].(string); ok {
			return path
		}
	}
	return ""
}

func parseLogSince(raw string, now time.Time) (time.Time, error) {
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC(), nil
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		return ts.UTC(), nil
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasSuffix(lower, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(lower, "d"))
		if err == nil && days > 0 {
			return now.Add(-time.Duration(days) * 24 * time.Hour).UTC(), nil
		}
		return time.Time{}, errors.New("invalid since")
	}
	duration, err := time.ParseDuration(lower)
	if err != nil || duration <= 0 {
		return time.Time{}, errors.New("invalid since")
	}
	return now.Add(-duration).UTC(), nil
}

func truncateLogMessage(message string) string {
	if len(message) <= maxLogMessageBytes {
		return message
	}
	cut := message[:maxLogMessageBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

type workspaceDetectionRuleReader interface {
	GetWorkspaceDetectionRulesYAML(ctx context.Context, workspaceID string) ([]byte, map[string]struct{}, error)
}

type serverLiveDetectionState struct {
	mu       sync.RWMutex
	engine   *detection.LiveEngine
	explicit map[string]bool
	loaded   map[string]bool
}

var serverLiveEngines sync.Map

func (s *Server) getOrCreateLiveDetectionState() *serverLiveDetectionState {
	if s == nil {
		return nil
	}
	if existing, ok := serverLiveEngines.Load(s); ok {
		return existing.(*serverLiveDetectionState)
	}
	created := &serverLiveDetectionState{
		engine:   detection.NewLiveEngine(detection.LiveEngineOptions{}),
		explicit: make(map[string]bool),
		loaded:   make(map[string]bool),
	}
	actual, loaded := serverLiveEngines.LoadOrStore(s, created)
	if !loaded && s.bgCtx != nil && s.bgCtx.Err() == nil {
		context.AfterFunc(s.bgCtx, func() {
			serverLiveEngines.Delete(s)
		})
	}
	return actual.(*serverLiveDetectionState)
}

func (s *Server) SetLiveDetectionEngine(engine *detection.LiveEngine) {
	state := s.getOrCreateLiveDetectionState()
	if state == nil {
		return
	}
	if engine == nil {
		engine = detection.NewLiveEngine(detection.LiveEngineOptions{})
	}
	state.mu.Lock()
	state.engine = engine
	state.loaded = make(map[string]bool)
	state.mu.Unlock()
}

func (s *Server) SetLiveDetectionRules(workspaceID string, rules []detection.Rule, shadowRuleIDs map[string]struct{}) error {
	return s.SetLiveDetectionConfig(workspaceID, detection.WorkspaceRuleConfig{
		Rules:         rules,
		DefaultMode:   detection.RuleModeActive,
		ShadowRuleIDs: shadowRuleIDs,
	})
}

func (s *Server) SetLiveDetectionYAML(workspaceID string, rawYAML []byte, shadowRuleIDs map[string]struct{}) error {
	if s == nil {
		return errors.New("api: nil server")
	}
	rules, err := detection.ParseRulesYAML(rawYAML)
	if err != nil {
		return err
	}
	return s.SetLiveDetectionRules(workspaceID, rules, shadowRuleIDs)
}

func (s *Server) SetLiveDetectionConfig(workspaceID string, cfg detection.WorkspaceRuleConfig) error {
	if s == nil {
		return errors.New("api: nil server")
	}
	state := s.getOrCreateLiveDetectionState()
	state.mu.RLock()
	eng := state.engine
	state.mu.RUnlock()
	if err := eng.SetWorkspaceConfig(workspaceID, cfg); err != nil {
		return err
	}
	state.mu.Lock()
	state.explicit[workspaceID] = true
	state.mu.Unlock()
	return nil
}

func (s *Server) ClearLiveDetectionRules(workspaceID string) {
	if s == nil || workspaceID == "" {
		return
	}
	state := s.getOrCreateLiveDetectionState()
	state.mu.Lock()
	eng := state.engine
	state.explicit[workspaceID] = true
	state.mu.Unlock()
	if eng != nil {
		eng.ClearWorkspace(workspaceID)
	}
}

func (s *Server) liveDetectionEngineForWorkspace(ctx context.Context, workspaceID string) *detection.LiveEngine {
	if s == nil || workspaceID == "" {
		return nil
	}
	var state *serverLiveDetectionState
	if existing, ok := serverLiveEngines.Load(s); ok {
		state = existing.(*serverLiveDetectionState)
	}
	if state != nil {
		state.mu.RLock()
		eng := state.engine
		isExplicit := state.explicit[workspaceID]
		isLoaded := state.loaded[workspaceID]
		state.mu.RUnlock()
		if eng != nil && (isExplicit || isLoaded || eng.WorkspaceRuleCount(workspaceID) > 0) {
			return eng
		}
	}
	if s.store == nil {
		return nil
	}
	reader, ok := s.store.(workspaceDetectionRuleReader)
	if !ok {
		return nil
	}
	if state == nil {
		state = s.getOrCreateLiveDetectionState()
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.explicit[workspaceID] || state.loaded[workspaceID] {
		return state.engine
	}
	rawYAML, shadowIDs, err := reader.GetWorkspaceDetectionRulesYAML(ctx, workspaceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			state.loaded[workspaceID] = true
		} else {
			log.Printf("api: load workspace live detection rules: %v", secret.ScrubSecrets(err.Error()))
		}
		return state.engine
	}
	state.loaded[workspaceID] = true
	if len(bytes.TrimSpace(rawYAML)) > 0 {
		if cerr := state.engine.SetWorkspaceYAML(workspaceID, rawYAML, shadowIDs); cerr != nil {
			log.Printf("api: compile workspace live detection rules: %v", secret.ScrubSecrets(cerr.Error()))
		}
	}
	return state.engine
}

type liveDetectionAuditSummary struct {
	outcome string
	message string
}

func (s *Server) evaluateLiveLogEvents(
	ctx context.Context,
	workspaceID string,
	host models.Host,
	events []models.SecurityLogEvent,
	policy *models.Policy,
	now time.Time,
) ([]models.Finding, *liveDetectionAuditSummary) {
	if len(events) == 0 {
		return nil, nil
	}
	engine := s.liveDetectionEngineForWorkspace(ctx, workspaceID)
	if engine == nil || engine.WorkspaceRuleCount(workspaceID) == 0 {
		return nil, nil
	}

	evalEvents := events
	if policy != nil && len(policy.RuntimeAllowlist) > 0 {
		hasRuntime := false
		for i := range events {
			src := detection.CanonicalizeSource(events[i].Source)
			if src == "ebpf" || src == "runtime" {
				hasRuntime = true
				break
			}
		}
		if hasRuntime {
			filtered := make([]models.SecurityLogEvent, 0, len(events))
			for i := range events {
				src := detection.CanonicalizeSource(events[i].Source)
				if src == "ebpf" || src == "runtime" {
					rt := ebpf.LogEventToRuntimeEvent(events[i])
					if ebpf.MatchesAllowlist(&rt, policy.RuntimeAllowlist) {
						continue
					}
				}
				filtered = append(filtered, events[i])
			}
			evalEvents = filtered
		}
	}
	if len(evalEvents) == 0 {
		return nil, nil
	}

	evalCtx, cancel := context.WithTimeout(ctx, liveDetectionBatchTimeout)
	defer cancel()
	res := engine.EvaluateLogBatch(evalCtx, workspaceID, evalEvents)
	findings := liveLogMatchesToFindings(workspaceID, host, evalEvents, res.Matches, now)
	auditSummary := buildLiveDetectionAuditSummary("logs", res)
	return findings, auditSummary
}

func (s *Server) evaluateLiveRuntimeEvents(
	ctx context.Context,
	workspaceID string,
	host models.Host,
	events []models.RuntimeEvent,
	policy *models.Policy,
	now time.Time,
) ([]models.Finding, map[string][]models.Finding, detection.LiveBatchResult) {
	if len(events) == 0 {
		return nil, nil, detection.LiveBatchResult{}
	}
	engine := s.liveDetectionEngineForWorkspace(ctx, workspaceID)
	if engine == nil || engine.WorkspaceRuleCount(workspaceID) == 0 {
		return nil, nil, detection.LiveBatchResult{}
	}

	evalEvents := events
	if policy != nil && len(policy.RuntimeAllowlist) > 0 {
		filtered := make([]models.RuntimeEvent, 0, len(events))
		for i := range events {
			ev := events[i]
			if ebpf.MatchesAllowlist(&ev, policy.RuntimeAllowlist) {
				continue
			}
			filtered = append(filtered, ev)
		}
		evalEvents = filtered
	}
	if len(evalEvents) == 0 {
		return nil, nil, detection.LiveBatchResult{}
	}

	evalCtx, cancel := context.WithTimeout(ctx, liveDetectionBatchTimeout)
	defer cancel()
	res := engine.EvaluateRuntimeBatch(evalCtx, workspaceID, evalEvents)
	findings, byEvent := liveRuntimeMatchesToFindings(workspaceID, host, evalEvents, res.Matches, now)
	return findings, byEvent, res
}

func canonicalCustomRuleID(ruleID string) string {
	trimmed := strings.TrimSpace(ruleID)
	if strings.HasPrefix(trimmed, "custom:") {
		return trimmed
	}
	return "custom:" + trimmed
}

func liveFindingCategory(match detection.LiveEventMatch) models.FindingCategory {
	if match.Source == detection.SourceRuntime {
		return models.CategoryRuntime
	}
	return models.CategoryLogs
}

func liveFindingTitle(match detection.LiveEventMatch, canonicalRuleID string) string {
	title := strings.TrimSpace(secret.ScrubSecrets(match.Title))
	if title == "" {
		title = canonicalRuleID
	}
	return truncateRuntimeBytes(title, maxLiveFindingTitleBytes)
}

func liveFindingDescription(match detection.LiveEventMatch, canonicalRuleID string) string {
	desc := strings.TrimSpace(secret.ScrubSecrets(match.Description))
	if desc == "" {
		desc = fmt.Sprintf("Custom live detection rule %s matched telemetry.", canonicalRuleID)
	}
	if summary := strings.TrimSpace(secret.ScrubSecrets(match.RedactedSummary)); summary != "" {
		desc += " Matched summary: " + summary
	}
	return truncateRuntimeField(secret.ScrubSecrets(desc))
}

func appendUniqueEventID(ids []string, eventID string) []string {
	if eventID == "" || len(ids) >= maxLiveEvidenceEventIDs {
		return ids
	}
	for _, existing := range ids {
		if existing == eventID {
			return ids
		}
	}
	return append(ids, eventID)
}

func liveLogMatchesToFindings(
	workspaceID string,
	host models.Host,
	events []models.SecurityLogEvent,
	matches []detection.LiveEventMatch,
	now time.Time,
) []models.Finding {
	if len(matches) == 0 {
		return nil
	}
	type aggregated struct {
		finding  models.Finding
		count    int
		eventIDs []string
	}
	order := make([]string, 0, len(matches))
	byFP := make(map[string]*aggregated, len(matches))

	for _, m := range matches {
		if m.EventIndex < 0 || m.EventIndex >= len(events) {
			continue
		}
		ev := events[m.EventIndex]
		eventID := truncateRuntimeBytes(secret.ScrubSecrets(strings.TrimSpace(m.EventID)), maxRuntimeShortBytes)
		canonicalRuleID := canonicalCustomRuleID(m.RuleID)
		category := liveFindingCategory(m)
		fp := analyzer.Fingerprint(workspaceID, host.ID, canonicalRuleID, string(category))

		if agg, exists := byFP[fp]; exists {
			agg.count++
			agg.eventIDs = appendUniqueEventID(agg.eventIDs, eventID)
			agg.finding.Evidence["match_count"] = agg.count
			agg.finding.Evidence["event_ids"] = agg.eventIDs
			continue
		}

		severity := m.Severity
		if severity == "" {
			severity = models.SeverityMedium
		}
		canonicalSrc := detection.CanonicalizeSource(ev.Source)
		service := strings.TrimSpace(secret.ScrubSecrets(ev.Process))
		if service == "" {
			service = canonicalSrc
		}
		service = truncateRuntimeBytes(service, maxRuntimeShortBytes)

		eventIDs := appendUniqueEventID(nil, eventID)
		evidence := map[string]any{
			"rule_id":        canonicalRuleID,
			"custom_rule_id": m.RuleID,
			"rule_source":    string(m.Source),
			"source":         canonicalSrc,
			"event_id":       eventID,
			"event_ids":      eventIDs,
			"match_count":    1,
		}
		if m.RedactedSummary != "" {
			evidence["summary"] = m.RedactedSummary
		}
		if m.Category != "" {
			evidence["rule_category"] = m.Category
		}
		if len(m.MITREAttack) > 0 {
			evidence["mitre_attack"] = append([]string(nil), m.MITREAttack...)
			evidence["mitre_technique"] = m.MITREAttack[0]
		}
		if !m.Timestamp.IsZero() {
			evidence["event_timestamp"] = m.Timestamp.UTC().Format(time.RFC3339Nano)
		}
		if ev.Category != "" {
			evidence["event_category"] = ev.Category
		}
		if ev.SrcIP != "" {
			evidence["src_ip"] = ev.SrcIP
		}
		if ev.Actor != "" {
			evidence["actor"] = ev.Actor
		}
		if ev.Process != "" {
			evidence["process"] = ev.Process
		}
		scrubEvidenceSecrets(evidence)
		boundRuntimeEvidence(evidence)

		finding := models.Finding{
			ID:          id.New("fnd"),
			WorkspaceID: workspaceID,
			HostID:      host.ID,
			Hostname:    host.Hostname,
			SnapshotID:  host.LatestSnapshotID,
			Fingerprint: fp,
			RuleID:      canonicalRuleID,
			Category:    category,
			Severity:    severity,
			Status:      models.FindingStatusOpen,
			Title:       liveFindingTitle(m, canonicalRuleID),
			Description: liveFindingDescription(m, canonicalRuleID),
			Evidence:    evidence,
			Remediation: "Investigate the matching telemetry and review the custom detection rule configuration.",
			Controls:    analyzer.ControlsForRule(canonicalRuleID, string(category)),
			Service:     service,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		order = append(order, fp)
		byFP[fp] = &aggregated{finding: finding, count: 1, eventIDs: eventIDs}
	}

	out := make([]models.Finding, 0, len(order))
	for _, fp := range order {
		out = append(out, byFP[fp].finding)
	}
	return out
}

func liveRuntimeMatchesToFindings(
	workspaceID string,
	host models.Host,
	events []models.RuntimeEvent,
	matches []detection.LiveEventMatch,
	now time.Time,
) ([]models.Finding, map[string][]models.Finding) {
	if len(matches) == 0 {
		return nil, nil
	}
	type aggregated struct {
		finding      models.Finding
		count        int
		eventIDs     []string
		ownerEventID string
	}
	order := make([]string, 0, len(matches))
	byFP := make(map[string]*aggregated, len(matches))

	for _, m := range matches {
		if m.EventIndex < 0 || m.EventIndex >= len(events) {
			continue
		}
		evtCopy := events[m.EventIndex]
		ebpf.RedactRuntimeEvent(&evtCopy)
		truncateRuntimeEventFields(&evtCopy)

		eventID := truncateRuntimeBytes(secret.ScrubSecrets(strings.TrimSpace(m.EventID)), maxRuntimeShortBytes)
		canonicalRuleID := canonicalCustomRuleID(m.RuleID)
		category := liveFindingCategory(m)
		fp := analyzer.Fingerprint(workspaceID, host.ID, canonicalRuleID, string(category))

		if agg, exists := byFP[fp]; exists {
			agg.count++
			agg.eventIDs = appendUniqueEventID(agg.eventIDs, eventID)
			agg.finding.Evidence["match_count"] = agg.count
			agg.finding.Evidence["event_ids"] = agg.eventIDs
			continue
		}

		severity := m.Severity
		if severity == "" {
			severity = models.SeverityMedium
		}
		eventIDs := appendUniqueEventID(nil, eventID)
		evidence := map[string]any{
			"rule_id":        canonicalRuleID,
			"custom_rule_id": m.RuleID,
			"rule_source":    string(m.Source),
			"source":         "ebpf",
			"event_id":       eventID,
			"event_ids":      eventIDs,
			"match_count":    1,
			"kind":           evtCopy.Kind,
			"uid":            evtCopy.UID,
			"sensor_mode":    evtCopy.SensorMode,
		}
		if m.RedactedSummary != "" {
			evidence["summary"] = m.RedactedSummary
		}
		if m.Category != "" {
			evidence["rule_category"] = m.Category
		}
		if len(m.MITREAttack) > 0 {
			evidence["mitre_attack"] = append([]string(nil), m.MITREAttack...)
			evidence["mitre_technique"] = m.MITREAttack[0]
		}
		if !m.Timestamp.IsZero() {
			evidence["event_timestamp"] = m.Timestamp.UTC().Format(time.RFC3339Nano)
		}
		if evtCopy.PID != 0 {
			evidence["pid"] = evtCopy.PID
		}
		if evtCopy.PPID != 0 {
			evidence["ppid"] = evtCopy.PPID
		}
		if evtCopy.Comm != "" {
			evidence["comm"] = evtCopy.Comm
		}
		if evtCopy.Exe != "" {
			evidence["exe"] = evtCopy.Exe
		}
		if evtCopy.Args != "" {
			evidence["args"] = evtCopy.Args
		}
		if evtCopy.FilePath != "" {
			evidence["file_path"] = evtCopy.FilePath
		}
		if evtCopy.DestIP != "" {
			evidence["dest_ip"] = evtCopy.DestIP
		}
		if evtCopy.DestPort != 0 {
			evidence["dest_port"] = int(evtCopy.DestPort)
		}
		if evtCopy.ContainerID != "" {
			evidence["container_id"] = evtCopy.ContainerID
		}
		if evtCopy.PodName != "" {
			evidence["pod_name"] = evtCopy.PodName
		}
		if evtCopy.PodNamespace != "" {
			evidence["pod_namespace"] = evtCopy.PodNamespace
		}
		if evtCopy.ContainerName != "" {
			evidence["container_name"] = evtCopy.ContainerName
		}
		if evtCopy.ImageDigest != "" {
			evidence["image_digest"] = evtCopy.ImageDigest
		}
		scrubEvidenceSecrets(evidence)
		boundRuntimeEvidence(evidence)

		service := truncateRuntimeBytes(strings.TrimSpace(secret.ScrubSecrets(evtCopy.Comm)), maxRuntimeShortBytes)
		finding := models.Finding{
			ID:          id.New("fnd"),
			WorkspaceID: workspaceID,
			HostID:      host.ID,
			Hostname:    host.Hostname,
			SnapshotID:  host.LatestSnapshotID,
			Fingerprint: fp,
			RuleID:      canonicalRuleID,
			Category:    category,
			Severity:    severity,
			Status:      models.FindingStatusOpen,
			Title:       liveFindingTitle(m, canonicalRuleID),
			Description: liveFindingDescription(m, canonicalRuleID),
			Evidence:    evidence,
			Remediation: "Investigate the matching telemetry and review the custom detection rule configuration.",
			Controls:    analyzer.ControlsForRule(canonicalRuleID, string(category)),
			Service:     service,
			Port:        int(evtCopy.DestPort),
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		order = append(order, fp)
		byFP[fp] = &aggregated{finding: finding, count: 1, eventIDs: eventIDs, ownerEventID: events[m.EventIndex].ID}
	}

	out := make([]models.Finding, 0, len(order))
	byEvent := make(map[string][]models.Finding, len(order))
	for _, fp := range order {
		agg := byFP[fp]
		out = append(out, agg.finding)
		if agg.ownerEventID != "" {
			byEvent[agg.ownerEventID] = append(byEvent[agg.ownerEventID], agg.finding)
		}
	}
	return out, byEvent
}

func formatAuditRuleCounts(matches []detection.LiveEventMatch) string {
	if len(matches) == 0 {
		return ""
	}
	counts := make(map[string]int)
	for _, m := range matches {
		counts[m.RuleID]++
	}
	ids := make([]string, 0, len(counts))
	for ruleID := range counts {
		ids = append(ids, ruleID)
	}
	sort.Strings(ids)
	extra := 0
	if len(ids) > maxLiveAuditRuleIDs {
		extra = len(ids) - maxLiveAuditRuleIDs
		ids = ids[:maxLiveAuditRuleIDs]
	}
	parts := make([]string, 0, len(ids)+1)
	for _, ruleID := range ids {
		parts = append(parts, fmt.Sprintf("%s:%d", ruleID, counts[ruleID]))
	}
	if extra > 0 {
		parts = append(parts, fmt.Sprintf("+%d_more", extra))
	}
	return strings.Join(parts, ",")
}

func buildLiveDetectionAuditSummary(stream string, res detection.LiveBatchResult) *liveDetectionAuditSummary {
	if len(res.Matches) == 0 && len(res.ShadowMatches) == 0 && !res.Truncated {
		return nil
	}
	outcome := "matched"
	if res.Truncated {
		outcome = "truncated"
	} else if len(res.Matches) == 0 && len(res.ShadowMatches) > 0 {
		outcome = "shadow"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "live custom detection evaluated %d %s event(s) active=%d shadow=%d", res.EvaluatedEvents, stream, len(res.Matches), len(res.ShadowMatches))
	if activeList := formatAuditRuleCounts(res.Matches); activeList != "" {
		b.WriteString(" rules=")
		b.WriteString(activeList)
	}
	if shadowList := formatAuditRuleCounts(res.ShadowMatches); shadowList != "" {
		b.WriteString(" shadow_rules=")
		b.WriteString(shadowList)
	}
	if res.Truncated {
		reason := res.TruncatedReason
		if reason == "" {
			reason = "budget"
		}
		b.WriteString(" truncated=")
		b.WriteString(reason)
	}
	msg := truncateRuntimeBytes(secret.ScrubSecrets(b.String()), maxLiveAuditMessageBytes)
	return &liveDetectionAuditSummary{
		outcome: outcome,
		message: msg,
	}
}

func mergeCustomLiveFindings(findings []models.Finding) []models.Finding {
	if len(findings) <= 1 {
		return findings
	}
	out := make([]models.Finding, 0, len(findings))
	customIdx := make(map[string]int)
	for _, f := range findings {
		if !strings.HasPrefix(f.RuleID, "custom:") || f.Fingerprint == "" {
			out = append(out, f)
			continue
		}
		idx, exists := customIdx[f.Fingerprint]
		if !exists {
			cp := f
			if f.Evidence != nil {
				ev := make(map[string]any, len(f.Evidence))
				for k, v := range f.Evidence {
					ev[k] = v
				}
				if ids := evidenceStringSlice(f.Evidence["event_ids"]); len(ids) > 0 {
					ev["event_ids"] = ids
				}
				cp.Evidence = ev
			}
			customIdx[f.Fingerprint] = len(out)
			out = append(out, cp)
			continue
		}
		dst := &out[idx]
		if dst.Evidence == nil {
			dst.Evidence = make(map[string]any)
		}
		prevCount := evidenceInt(dst.Evidence["match_count"])
		if prevCount <= 0 {
			prevCount = 1
		}
		addCount := evidenceInt(f.Evidence["match_count"])
		if addCount <= 0 {
			addCount = 1
		}
		dst.Evidence["match_count"] = prevCount + addCount
		ids := evidenceStringSlice(dst.Evidence["event_ids"])
		if evID, _ := dst.Evidence["event_id"].(string); evID != "" {
			ids = appendUniqueEventID(ids, evID)
		}
		for _, id := range evidenceStringSlice(f.Evidence["event_ids"]) {
			ids = appendUniqueEventID(ids, id)
		}
		if evID, _ := f.Evidence["event_id"].(string); evID != "" {
			ids = appendUniqueEventID(ids, evID)
		}
		if len(ids) > 0 {
			dst.Evidence["event_ids"] = ids
		}
	}
	return out
}

func evidenceStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return append([]string(nil), s...)
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok && str != "" {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func buildMergedLiveRuntimeAuditSummary(fresh detection.LiveBatchResult, replayed []models.Finding, replayedEventCount int) *liveDetectionAuditSummary {
	combined := fresh
	if len(fresh.Matches) > 0 {
		combined.Matches = append([]detection.LiveEventMatch(nil), fresh.Matches...)
	}
	hasReplayed := false
	for _, f := range replayed {
		if !strings.HasPrefix(f.RuleID, "custom:") {
			continue
		}
		hasReplayed = true
		ruleID, _ := f.Evidence["custom_rule_id"].(string)
		if ruleID == "" {
			ruleID = strings.TrimPrefix(f.RuleID, "custom:")
		}
		count := evidenceInt(f.Evidence["match_count"])
		if count <= 0 {
			count = 1
		}
		for range count {
			combined.Matches = append(combined.Matches, detection.LiveEventMatch{
				RuleMatch: detection.RuleMatch{RuleID: ruleID},
			})
		}
	}
	if hasReplayed && replayedEventCount > 0 {
		combined.EvaluatedEvents += replayedEventCount
	}
	return buildLiveDetectionAuditSummary("runtime", combined)
}

func (s *Server) recordLiveDetectionAudit(ctx context.Context, workspaceID string, p *auth.Principal, hostID string, summary *liveDetectionAuditSummary) {
	if s == nil || summary == nil {
		return
	}
	s.recordAudit(ctx, workspaceID, p, "detection.live.evaluate", "host", hostID, summary.outcome, summary.message)
}
