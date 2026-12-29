package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	maxLogBatchEvents     = 500
	maxLogBodyBytes       = 1 << 20
	maxLogMessageBytes    = 4096
	maxFIMRecent          = 50
	sshBurstWindow        = 15 * time.Minute
	sshBurstQueryLimit    = 2000
	sshBurstQueryMaxPages = 6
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
		if strings.EqualFold(strings.TrimSpace(req.Events[i].Source), "audit") {
			writeError(w, http.StatusBadRequest, "reserved log source: audit")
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
		s.afterFindingsPersisted(ctx, p.WorkspaceID, host, persisted, nil, r, false)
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
