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
	filter := analyzer.AttackPathFilter{
		HostID:   hostFilter,
		Tags:     tagFilter,
		Severity: severity,
		Limit:    limit,
	}
	if len(hosts) == 0 {
		writeJSON(w, http.StatusOK, analyzer.BuildAttackPaths(p.WorkspaceID, nil, filter, s.graphOptions()))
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
	byHost := make(map[string][]models.Finding, len(hosts))
	for _, finding := range findings {
		byHost[finding.HostID] = append(byHost[finding.HostID], finding)
	}
	events := make(map[string][]models.RuntimeEvent)
	for _, event := range s.queryRecentRuntimeEvents(ctx, p.WorkspaceID, hostID, 24*time.Hour) {
		events[event.HostID] = append(events[event.HostID], event)
	}
	inputs := make([]analyzer.GraphHostInput, 0, len(hosts))
	for _, host := range hosts {
		input := analyzer.GraphHostInput{Host: host, Snapshot: snapshots[host.ID], Findings: byHost[host.ID]}
		if input.Snapshot != nil {
			input.RuntimeEvents = events[host.ID]
		}
		inputs = append(inputs, input)
	}
	response := analyzer.BuildAttackPaths(p.WorkspaceID, inputs, filter, s.graphOptions())
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleHostRiskGraph(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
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
		input.Snapshot = snap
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
	input.Findings = findings
	input.RuntimeEvents = s.queryRecentRuntimeEvents(ctx, p.WorkspaceID, host.ID, 24*time.Hour)

	writeJSON(w, http.StatusOK, analyzer.BuildHostRiskExplanation(input, s.graphOptions()))
}
