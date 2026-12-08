package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	maxRuntimeBatchEvents      = 500
	maxRuntimeBodyBytes        = 1 << 20
	maxRuntimeFieldBytes       = 2048
	maxRuntimeShortBytes       = 128
	maxRuntimeRecentDetections = 25
)

func (s *Server) handleAgentRuntime(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRuntimeBodyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(raw) > maxRuntimeBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "runtime payload too large")
		return
	}
	body := raw
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		body, err = io.ReadAll(io.LimitReader(gz, maxRuntimeBodyBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		if len(body) > maxRuntimeBodyBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "runtime payload too large")
			return
		}
	}

	var req struct {
		Events []models.RuntimeEvent `json:"events"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Events) > maxRuntimeBatchEvents {
		writeError(w, http.StatusBadRequest, "too many events in batch")
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()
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
	if s.logStore == nil {
		writeError(w, http.StatusServiceUnavailable, "log store unavailable")
		return
	}

	policy, err := s.store.GetPolicy(ctx, p.WorkspaceID)
	if err != nil {
		fallback := models.DefaultPolicy(p.WorkspaceID)
		policy = &fallback
	}

	logEvents := make([]models.SecurityLogEvent, 0, len(req.Events))
	findings := make([]models.Finding, 0)
	for i := range req.Events {
		evt := &req.Events[i]
		if evt.ID == "" {
			evt.ID = id.New("rte")
		}
		evt.WorkspaceID = p.WorkspaceID
		evt.HostID = host.ID
		evt.Hostname = host.Hostname
		if evt.Timestamp.IsZero() {
			evt.Timestamp = now
		} else if evt.Timestamp.Before(now.Add(-7 * 24 * time.Hour)) {
			evt.Timestamp = now.Add(-7 * 24 * time.Hour)
		} else if evt.Timestamp.After(now.Add(5 * time.Minute)) {
			evt.Timestamp = now.Add(5 * time.Minute)
		}
		if evt.Kind == "" {
			evt.Kind = models.RuntimeKindExec
		}
		switch evt.Kind {
		case models.RuntimeKindExec, models.RuntimeKindNetConnect, models.RuntimeKindFileOpen, models.RuntimeKindPrivEsc:
		default:
			evt.Kind = models.RuntimeKindExec
		}
		if evt.SensorMode == "" {
			evt.SensorMode = models.RuntimeModeCoreEBPF
		}

		canaryMatch, matchedCanary, isCanary := ebpf.EvaluateCanaryAccess(evt, policy.CanaryPaths)
		var match ebpf.DetectionMatch
		var matched bool
		if isCanary {
			match, matched = canaryMatch, true
		} else {
			match, matched = ebpf.EvaluateEventWithAllowlist(evt, policy.RuntimeAllowlist)
		}
		if !matched {
			evt.RuleID = ""
			evt.RuleTitle = ""
			evt.MITRETechnique = ""
			evt.Severity = models.SeverityInfo
		}
		evt.Args = truncateRuntimeField(evt.Args)
		evt.Exe = truncateRuntimeField(evt.Exe)
		evt.FilePath = truncateRuntimeField(evt.FilePath)
		evt.Comm = truncateRuntimeBytes(evt.Comm, maxRuntimeShortBytes)
		evt.ContainerID = truncateRuntimeBytes(evt.ContainerID, maxRuntimeShortBytes)
		evt.DestIP = truncateRuntimeBytes(evt.DestIP, maxRuntimeShortBytes)
		evt.SensorMode = truncateRuntimeBytes(evt.SensorMode, maxRuntimeShortBytes)

		logEvents = append(logEvents, ebpf.EventToLogEvent(*evt))
		if matched && models.SeverityRank(match.Severity) >= models.SeverityRank(models.SeverityHigh) {
			finding := runtimeFinding(p.WorkspaceID, *host, *evt, match, now)
			if isCanary && matchedCanary != "" {
				finding.Evidence["canary_path"] = matchedCanary
			}
			findings = append(findings, finding)
		}

		if s.behavioral != nil {
			for _, alert := range s.behavioral.ObserveRuntime(host.ID, *evt, policy.RuntimeAllowlist, policy.CanaryPaths, now) {
				alert.Event = behavioralAlertEvent(alert.Event, p.WorkspaceID, *host, now)
				logEvents = append(logEvents, ebpf.EventToLogEvent(alert.Event))
				findings = append(findings, runtimeBehavioralFinding(p.WorkspaceID, *host, alert, now))
			}
		}
	}

	if err := s.logStore.Append(ctx, p.WorkspaceID, logEvents); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to store runtime events")
		return
	}

	if len(findings) > 0 {
		persisted, err := s.store.UpsertFindings(ctx, p.WorkspaceID, host.ID, findings, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to save findings")
			return
		}
		if err := s.recalculateHost(ctx, p.WorkspaceID, host.ID); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to recalculate host posture")
			return
		}
		s.recordFleetPosture(ctx, p.WorkspaceID, now)
		if s.alerts != nil {
			alertCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			s.alerts.DispatchFindings(alertCtx, p.WorkspaceID, *host, persisted, *policy, s.baseURL)
			cancel()
		}
		s.dispatchWakeupsAsync(p.WorkspaceID, *host, persisted, s.effectiveBaseURL(r))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"accepted":         len(req.Events),
		"findings_created": len(findings),
	})
}

func runtimeFinding(workspaceID string, host models.Host, evt models.RuntimeEvent, match ebpf.DetectionMatch, now time.Time) models.Finding {
	comm := evt.Comm
	if comm == "" {
		comm = evt.Exe
	}
	if comm == "" {
		comm = "unknown process"
	}
	description := fmt.Sprintf("%s The process %s (pid=%d, uid=%d)", match.Description, comm, evt.PID, evt.UID)
	if evt.Args != "" {
		description += fmt.Sprintf(" ran with arguments %q", evt.Args)
	}
	if evt.FilePath != "" {
		description += fmt.Sprintf(" and accessed %s", evt.FilePath)
	}
	if evt.DestIP != "" {
		description += fmt.Sprintf(" and connected to %s:%d", evt.DestIP, evt.DestPort)
	}
	description += "."

	return models.Finding{
		ID:          id.New("fnd"),
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		SnapshotID:  host.LatestSnapshotID,
		Fingerprint: analyzer.Fingerprint(host.ID, match.RuleID, runtimeFingerprintTarget(evt)),
		RuleID:      match.RuleID,
		Category:    models.CategoryRuntime,
		Severity:    match.Severity,
		Status:      models.FindingStatusOpen,
		Title:       match.Title,
		Description: description,
		Evidence:    runtimeEvidence(evt, match),
		Remediation: match.Remediation,
		Controls:    analyzer.ControlsForRule(match.RuleID, string(models.CategoryRuntime)),
		Service:     evt.Comm,
		Port:        int(evt.DestPort),
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
}

func behavioralAlertEvent(evt models.RuntimeEvent, workspaceID string, host models.Host, now time.Time) models.RuntimeEvent {
	evt.ID = id.New("rte")
	evt.WorkspaceID = workspaceID
	evt.HostID = host.ID
	evt.Hostname = host.Hostname
	if evt.Timestamp.IsZero() {
		evt.Timestamp = now
	}
	return evt
}

// runtimeBehavioralFinding keeps one stable fingerprint per host, rule, and target.
func runtimeBehavioralFinding(workspaceID string, host models.Host, alert ebpf.BehavioralAlert, now time.Time) models.Finding {
	evt := alert.Event
	finding := runtimeFinding(workspaceID, host, evt, alert.Match, now)
	target := runtimeFingerprintTarget(evt)
	switch alert.Match.RuleID {
	case ebpf.RuleAgenticReconBurst, ebpf.RuleAgenticExploitLoop:
		target = fmt.Sprintf("uid:%d", evt.UID)
	case ebpf.RuleAgenticAttackChain:
		target = "chain"
	case ebpf.RuleCanaryAccess:
		if evt.FilePath != "" {
			target = evt.FilePath
		}
	}
	finding.Fingerprint = analyzer.Fingerprint(host.ID, alert.Match.RuleID, target)
	if finding.Evidence == nil {
		finding.Evidence = map[string]any{}
	}
	for key, value := range alert.Evidence {
		finding.Evidence[key] = value
	}
	return finding
}

func runtimeEvidence(evt models.RuntimeEvent, match ebpf.DetectionMatch) map[string]any {
	evidence := map[string]any{
		"rule_id":         match.RuleID,
		"mitre_technique": match.MITRETechnique,
		"kind":            evt.Kind,
		"uid":             evt.UID,
		"sensor_mode":     evt.SensorMode,
	}
	if evt.PID != 0 {
		evidence["pid"] = evt.PID
	}
	if evt.PPID != 0 {
		evidence["ppid"] = evt.PPID
	}
	if evt.Comm != "" {
		evidence["comm"] = evt.Comm
	}
	if evt.Exe != "" {
		evidence["exe"] = evt.Exe
	}
	if evt.Args != "" {
		evidence["args"] = evt.Args
	}
	if evt.ContainerID != "" {
		evidence["container_id"] = evt.ContainerID
	}
	if evt.DestIP != "" {
		evidence["dest_ip"] = evt.DestIP
	}
	if evt.DestPort != 0 {
		evidence["dest_port"] = int(evt.DestPort)
	}
	if evt.FilePath != "" {
		evidence["file_path"] = evt.FilePath
	}
	return evidence
}

func runtimeFingerprintTarget(evt models.RuntimeEvent) string {
	if evt.FilePath != "" {
		return evt.FilePath
	}
	if evt.DestIP != "" {
		return evt.DestIP + ":" + strconv.FormatUint(uint64(evt.DestPort), 10)
	}
	if evt.Comm != "" {
		return evt.Comm
	}
	return evt.Kind
}

func truncateRuntimeField(value string) string {
	return truncateRuntimeBytes(value, maxRuntimeFieldBytes)
}

func truncateRuntimeBytes(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := value[:limit]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func sortRuntimeEventsNewest(events []models.RuntimeEvent) {
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].ID > events[j].ID
		}
		return events[i].Timestamp.After(events[j].Timestamp)
	})
}

func (s *Server) handleRuntimeSummary(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	hostFilter := strings.TrimSpace(r.URL.Query().Get("host_id"))

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{
		HostID:   hostFilter,
		Category: models.CategoryRuntime,
		Status:   models.FindingStatusOpen,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list findings")
		return
	}
	openByHost := make(map[string]int, len(findings))
	for _, finding := range findings {
		openByHost[finding.HostID]++
	}

	resp := models.RuntimeSummaryResponse{
		MITREBreakdown:   []models.RuntimeMITRECount{},
		Hosts:            []models.RuntimeHostSensorSummary{},
		RecentDetections: []models.RuntimeEvent{},
	}
	for _, host := range hosts {
		if hostFilter != "" && host.ID != hostFilter {
			continue
		}
		sensor := models.RuntimeSensorStatus{
			Enabled:        false,
			Active:         false,
			Mode:           models.RuntimeModeDisabled,
			KernelVersion:  host.Kernel,
			ProbesAttached: []string{},
		}
		snap, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load snapshots")
			return
		}
		if err == nil && snap.Facts.RuntimeSensor != nil {
			sensor = *snap.Facts.RuntimeSensor
			sensor.ProbesAttached = append([]string{}, snap.Facts.RuntimeSensor.ProbesAttached...)
		}
		if sensor.ProbesAttached == nil {
			sensor.ProbesAttached = []string{}
		}
		if sensor.Active && host.Status != models.HostStatusOffline {
			resp.ActiveSensors++
		}
		resp.Hosts = append(resp.Hosts, models.RuntimeHostSensorSummary{
			HostID:         host.ID,
			Hostname:       host.Hostname,
			HostStatus:     host.Status,
			OS:             host.OS,
			Kernel:         host.Kernel,
			Sensor:         sensor,
			OpenDetections: openByHost[host.ID],
		})
	}
	resp.TotalHosts = len(resp.Hosts)
	sort.SliceStable(resp.Hosts, func(i, j int) bool {
		if resp.Hosts[i].Sensor.Active != resp.Hosts[j].Sensor.Active {
			return resp.Hosts[i].Sensor.Active
		}
		return resp.Hosts[i].Hostname < resp.Hosts[j].Hostname
	})

	if s.logStore != nil {
		res, err := s.logStore.Query(ctx, p.WorkspaceID, models.LogQuery{
			HostID: hostFilter,
			Source: "ebpf",
			Limit:  500,
		})
		if err != nil {
			log.Printf("api: query runtime summary events: %v", err)
			res = models.LogQueryResult{}
		}
		resp.TotalEvents = res.Total
		type mitreKey struct {
			technique string
			ruleID    string
		}
		breakdown := make(map[mitreKey]*models.RuntimeMITRECount)
		matchedRecent := make([]models.RuntimeEvent, 0, maxRuntimeRecentDetections)
		otherRecent := make([]models.RuntimeEvent, 0, 32)
		for _, logEvent := range res.Events {
			evt := ebpf.LogEventToRuntimeEvent(logEvent)
			if evt.RuleID != "" {
				switch evt.Severity {
				case models.SeverityCritical:
					resp.SeverityCounts.Critical++
				case models.SeverityHigh:
					resp.SeverityCounts.High++
				case models.SeverityMedium:
					resp.SeverityCounts.Medium++
				case models.SeverityLow:
					resp.SeverityCounts.Low++
				case models.SeverityInfo:
					resp.SeverityCounts.Info++
				}
				matchedRecent = append(matchedRecent, evt)
			} else {
				otherRecent = append(otherRecent, evt)
			}
			if evt.MITRETechnique == "" && evt.RuleID == "" {
				continue
			}
			key := mitreKey{technique: evt.MITRETechnique, ruleID: evt.RuleID}
			entry, ok := breakdown[key]
			if !ok {
				entry = &models.RuntimeMITRECount{
					Technique: evt.MITRETechnique,
					RuleID:    evt.RuleID,
					RuleTitle: evt.RuleTitle,
					Severity:  evt.Severity,
				}
				breakdown[key] = entry
			}
			entry.Count++
		}
		for _, entry := range breakdown {
			resp.MITREBreakdown = append(resp.MITREBreakdown, *entry)
		}
		sort.SliceStable(resp.MITREBreakdown, func(i, j int) bool {
			left, right := resp.MITREBreakdown[i], resp.MITREBreakdown[j]
			if left.Count != right.Count {
				return left.Count > right.Count
			}
			if models.SeverityRank(left.Severity) != models.SeverityRank(right.Severity) {
				return models.SeverityRank(left.Severity) > models.SeverityRank(right.Severity)
			}
			return left.Technique < right.Technique
		})

		sortRuntimeEventsNewest(matchedRecent)
		sortRuntimeEventsNewest(otherRecent)
		recent := matchedRecent
		if len(recent) == 0 {
			recent = otherRecent
		}
		if len(recent) > maxRuntimeRecentDetections {
			recent = recent[:maxRuntimeRecentDetections]
		}
		resp.RecentDetections = recent
	}

	resp.LogDriver = s.logDriver()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRuntimeEvents(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	q := models.LogQuery{
		HostID:   strings.TrimSpace(query.Get("host_id")),
		Source:   "ebpf",
		Category: strings.TrimSpace(query.Get("kind")),
		Severity: models.Severity(strings.ToLower(strings.TrimSpace(query.Get("severity")))),
		Query:    strings.TrimSpace(query.Get("q")),
	}
	ruleID := strings.TrimSpace(query.Get("rule_id"))
	if raw := strings.TrimSpace(query.Get("since")); raw != "" {
		since, err := parseLogSince(raw, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since")
			return
		}
		q.Since = since
	}
	limit := 200
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 2000 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	q.Limit = limit
	if ruleID != "" {
		q.Limit = 2000
		if q.Query == "" {
			q.Query = ruleID
		}
	}

	if s.logStore == nil {
		writeJSON(w, http.StatusOK, models.RuntimeEventsResponse{
			Events: []models.RuntimeEvent{},
			Total:  0,
			Stats:  models.LogStoreStats{Driver: "none"},
		})
		return
	}

	res, err := s.logStore.Query(r.Context(), p.WorkspaceID, q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to query runtime events")
		return
	}
	events := make([]models.RuntimeEvent, 0, len(res.Events))
	for _, logEvent := range res.Events {
		evt := ebpf.LogEventToRuntimeEvent(logEvent)
		if ruleID != "" && !strings.EqualFold(evt.RuleID, ruleID) {
			continue
		}
		events = append(events, evt)
	}
	total := res.Total
	if ruleID != "" {
		total = len(events)
		if len(events) > limit {
			events = events[:limit]
		}
	}
	writeJSON(w, http.StatusOK, models.RuntimeEventsResponse{
		Events: nonNil(events),
		Total:  total,
		Stats:  res.Stats,
	})
}
