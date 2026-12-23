package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) graphOptions() analyzer.GraphOptions {
	return analyzer.GraphOptions{
		IsKEV: s.isKEV,
		EPSSScore: func(cveID string) float64 {
			if s.triage == nil {
				return 0
			}
			score, _ := s.triage.EPSSScore(cveID)
			return score
		},
		Now: time.Now().UTC(),
	}
}

// queryRecentRuntimeEvents reads ebpf log events and reconstructs runtime events for graph correlation.
func (s *Server) queryRecentRuntimeEvents(ctx context.Context, workspaceID, hostID string, window time.Duration) []models.RuntimeEvent {
	if s.logStore == nil || window <= 0 {
		return nil
	}
	res, err := s.logStore.Query(ctx, workspaceID, models.LogQuery{
		HostID: hostID,
		Source: "ebpf",
		Since:  time.Now().UTC().Add(-window),
		Limit:  500,
	})
	if err != nil {
		log.Printf("api: query runtime events for graph: %v", err)
		return nil
	}
	out := make([]models.RuntimeEvent, 0, len(res.Events))
	for _, event := range res.Events {
		if !strings.EqualFold(strings.TrimSpace(event.Source), "ebpf") {
			continue
		}
		out = append(out, ebpf.LogEventToRuntimeEvent(event))
	}
	return out
}

// queryRecentRuntimeEventsByHost batches workspace eBPF reads with cursor pagination so busy or excluded hosts cannot starve other hosts.
func (s *Server) queryRecentRuntimeEventsByHost(ctx context.Context, workspaceID string, hostIDs map[string]struct{}, window time.Duration) map[string][]models.RuntimeEvent {
	out := make(map[string][]models.RuntimeEvent, len(hostIDs))
	if s.logStore == nil || window <= 0 || len(hostIDs) == 0 {
		return out
	}
	if len(hostIDs) == 1 {
		for hid := range hostIDs {
			out[hid] = s.queryRecentRuntimeEvents(ctx, workspaceID, hid, window)
		}
		return out
	}

	const (
		perHostLimit = 500
		pageLimit    = 2000
		maxPages     = 10
	)
	since := time.Now().UTC().Add(-window)
	cursor := ""
	fullHosts := 0
	exhausted := false
	for page := 0; page < maxPages; page++ {
		res, err := s.logStore.Query(ctx, workspaceID, models.LogQuery{
			Source: "ebpf",
			Since:  since,
			Limit:  pageLimit,
			Cursor: cursor,
		})
		if err != nil {
			log.Printf("api: query runtime events for graph: %v", err)
			return out
		}
		for _, event := range res.Events {
			if !strings.EqualFold(strings.TrimSpace(event.Source), "ebpf") {
				continue
			}
			if _, want := hostIDs[event.HostID]; !want {
				continue
			}
			if len(out[event.HostID]) >= perHostLimit {
				continue
			}
			out[event.HostID] = append(out[event.HostID], ebpf.LogEventToRuntimeEvent(event))
			if len(out[event.HostID]) == perHostLimit {
				fullHosts++
			}
		}
		if fullHosts >= len(hostIDs) || !res.Truncated || res.NextCursor == "" || res.NextCursor == cursor {
			exhausted = true
			break
		}
		cursor = res.NextCursor
	}
	if !exhausted {
		for hid := range hostIDs {
			if len(out[hid]) == 0 {
				out[hid] = s.queryRecentRuntimeEvents(ctx, workspaceID, hid, window)
			}
		}
	}
	return out
}

// filterHostsForGraph drops non-matching hosts before any snapshot, finding, or log lookups.
func filterHostsForGraph(hosts []models.Host, hostFilter string, tags map[string]string) []models.Host {
	if hostFilter == "" && len(tags) == 0 {
		return hosts
	}
	out := make([]models.Host, 0, len(hosts))
	for _, host := range hosts {
		if hostFilter != "" && host.ID != hostFilter && !strings.EqualFold(host.Hostname, hostFilter) {
			continue
		}
		if len(tags) > 0 && !models.MatchHostTags(host.Tags, tags) {
			continue
		}
		out = append(out, host)
	}
	return out
}

func (s *Server) handleAttackPaths(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	query := r.URL.Query()
	hostFilter := strings.TrimSpace(query.Get("host_id"))
	severity := models.Severity(strings.ToLower(strings.TrimSpace(query.Get("severity"))))
	if severity != "" && !validSeverity(severity) {
		writeError(w, http.StatusBadRequest, "invalid severity")
		return
	}
	limit, ok := parseLimitParam(r, 100, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}

	ctx := r.Context()
	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	hosts = filterHostsForGraph(hosts, hostFilter, tagFilter)
	proj := auth.HostDetailProjectionFor(p)
	filter := analyzer.AttackPathFilter{
		HostID:   hostFilter,
		Tags:     tagFilter,
		Severity: severity,
		Limit:    limit,
	}
	if len(hosts) == 0 {
		response := analyzer.BuildAttackPaths(p.WorkspaceID, nil, filter, s.graphOptions())
		if projected := auth.ProjectAttackPathsResponse(&response, proj); projected != nil {
			response = *projected
		}
		writeJSON(w, http.StatusOK, response)
		return
	}
	snapshots, err := s.latestSnapshots(ctx, p.WorkspaceID, hosts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load snapshots")
		return
	}
	hostID := ""
	if hostFilter != "" && len(hosts) == 1 {
		hostID = hosts[0].ID
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list findings")
		return
	}
	s.enrichFindings(findings)
	findings = auth.FilterFindings(findings, proj)
	byHost := make(map[string][]models.Finding, len(hosts))
	for _, finding := range findings {
		byHost[finding.HostID] = append(byHost[finding.HostID], finding)
	}
	var events map[string][]models.RuntimeEvent
	if proj.CanReadRuntime {
		targetHostIDs := make(map[string]struct{}, len(hosts))
		for _, host := range hosts {
			if snapshots[host.ID] != nil {
				targetHostIDs[host.ID] = struct{}{}
			}
		}
		events = s.queryRecentRuntimeEventsByHost(ctx, p.WorkspaceID, targetHostIDs, 24*time.Hour)
	}
	inputs := make([]analyzer.GraphHostInput, 0, len(hosts))
	for _, host := range hosts {
		input := analyzer.GraphHostInput{
			Host:     host,
			Snapshot: auth.ProjectSnapshotForAnalysis(snapshots[host.ID], proj),
			Findings: byHost[host.ID],
		}
		if input.Snapshot != nil && proj.CanReadRuntime {
			input.RuntimeEvents = events[host.ID]
		}
		inputs = append(inputs, input)
	}
	buildFilter := filter
	buildFilter.Limit = 0
	response := analyzer.BuildAttackPaths(p.WorkspaceID, inputs, buildFilter, s.graphOptions())
	if projected := auth.ProjectAttackPathsResponse(&response, proj); projected != nil {
		response = *projected
	}
	if filter.Limit > 0 && len(response.Paths) > filter.Limit {
		response.Paths = response.Paths[:filter.Limit]
	}
	if s.metrics != nil {
		for _, path := range response.Paths {
			if path.Reachability != nil {
				s.metrics.IncReachability(string(path.Reachability.State))
			}
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleHostRiskGraph(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !p.HasPermission(models.PermFindingsRead) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	ctx := r.Context()
	proj := auth.HostDetailProjectionFor(p)
	hostID := r.PathValue("id")
	host, err := s.store.GetHost(ctx, p.WorkspaceID, hostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}

	input := analyzer.GraphHostInput{Host: *host}
	snap, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
	if err == nil {
		input.Snapshot = auth.ProjectSnapshotForAnalysis(snap, proj)
	} else if !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "unable to load snapshot")
		return
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{HostID: host.ID})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list findings")
		return
	}
	s.enrichFindings(findings)
	input.Findings = auth.FilterFindings(findings, proj)
	if proj.CanReadRuntime {
		input.RuntimeEvents = s.queryRecentRuntimeEvents(ctx, p.WorkspaceID, host.ID, 24*time.Hour)
	}

	explanation := analyzer.BuildHostRiskExplanation(input, s.graphOptions())
	if proj.CanReadFindings {
		if projected := auth.ProjectHostRiskExplanation(&explanation, proj); projected != nil {
			explanation = *projected
		}
	}
	if s.metrics != nil {
		for _, path := range explanation.AttackPaths {
			if path.Reachability != nil {
				s.metrics.IncReachability(string(path.Reachability.State))
			}
		}
	}
	writeJSON(w, http.StatusOK, explanation)
}
