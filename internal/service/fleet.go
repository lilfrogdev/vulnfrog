package service

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type FleetService struct{ opts Options }
type AttackSurfaceFilter struct {
	HostID      string
	Severity    models.Severity
	Query       string
	RequireHost bool
}

func hostIDs(hosts []models.Host) []string {
	ids := make([]string, len(hosts))
	for i, h := range hosts {
		ids[i] = h.ID
	}
	return ids
}

func (s *FleetService) evidenceInput(ctx context.Context, workspaceID string, hosts []models.Host, ids []string, now time.Time) EvidenceInput {
	in := EvidenceInput{Now: now, StaleThreshold: s.opts.StaleSnapshotThreshold, Hosts: hosts}
	in.JobStats, _ = s.opts.Store.AnalysisJobStats(ctx, workspaceID, ids, now)
	if s.opts.AnalysisPending != nil {
		n := s.opts.AnalysisPending(workspaceID, ids)
		in.AnalysisPendingOverride = &n
	}
	in.Outbox, _ = s.opts.Store.DeliveryOutboxStats(ctx, workspaceID)
	if reporter, ok := s.opts.LogStore.(logstore.UploadBacklogReporter); ok {
		in.LogUploadPending, in.LogUploadFailed = reporter.UploadBacklog()
	}
	if s.opts.AdvisoryHealth != nil {
		in.Advisory = s.opts.AdvisoryHealth()
	}
	if in.Advisory.Status == "" {
		switch {
		case s.opts.AirgapMode:
			in.Advisory.Status = models.AdvisoryStatusAirgap
		case s.opts.DisableOSVNetwork:
			in.Advisory.Status = models.AdvisoryStatusDisabled
		}
	}
	if s.opts.RuntimeOverseer != nil {
		in.RuntimeOverseer = s.opts.RuntimeOverseer.SnapshotWorkspace(workspaceID, hosts, now)
	}
	return in
}

func (s *FleetService) GetEvidenceHealth(ctx context.Context, workspaceID string) (models.EvidenceConfidence, error) {
	hosts, err := s.opts.Store.ListHosts(ctx, workspaceID)
	if err != nil {
		return models.EvidenceConfidence{}, err
	}
	in := s.evidenceInput(ctx, workspaceID, hosts, nil, s.opts.Now())
	in.Summaries, in.Snapshots, err = s.loadSummaries(ctx, workspaceID, hosts, nil, false)
	if err != nil {
		return models.EvidenceConfidence{}, err
	}
	return ComputeEvidenceConfidence(in), nil
}

func summarizeHosts(hosts []models.Host, tags map[string]string) models.FleetOverview {
	o := models.FleetOverview{Hosts: make([]models.Host, 0, len(hosts)), TopToxicFindings: []models.Finding{}, RecentDrift: []models.DriftEvent{}}
	total, scored := 0, 0
	for _, h := range hosts {
		if !models.MatchHostTags(h.Tags, tags) {
			continue
		}
		if h.AwaitingFirstSnapshot() {
			h.PostureScore = 0
			if h.Status == models.HostStatusOffline {
				o.OfflineHosts++
			} else {
				h.Status = models.HostStatusAwaitingFirstSnapshot
				o.AwaitingFirstSnapshot++
			}
		} else {
			total += h.PostureScore
			scored++
			switch h.Status {
			case models.HostStatusOnline:
				o.OnlineHosts++
			case models.HostStatusOffline:
				o.OfflineHosts++
			}
		}
		o.Hosts = append(o.Hosts, h)
	}
	o.HostCount = len(o.Hosts)
	if o.HostCount == 0 {
		o.PostureScore = 100
	} else if scored > 0 {
		o.PostureScore = total / scored
	}
	return o
}

func (s *FleetService) GetOverview(ctx context.Context, workspaceID string, principal *auth.Principal, tags map[string]string) (models.FleetOverview, error) {
	return s.GetOverviewWithOptions(ctx, workspaceID, principal, OverviewOptions{Tags: tags})
}

type OverviewOptions struct {
	Tags       map[string]string
	DriftLimit *int
}

func OtherWorkspaces(ctx context.Context, st store.Store, workspaceID string, principal *auth.Principal) ([]models.WorkspaceHint, error) {
	if st == nil || principal == nil || !principal.AllWorkspaces || principal.UserID == "" {
		return nil, nil
	}
	list, err := st.ListUserWorkspaces(ctx, principal.UserID)
	if err != nil {
		return nil, err
	}
	var hints []models.WorkspaceHint
	for _, ws := range list {
		if ws.ID == workspaceID {
			continue
		}
		effPerms := models.IntersectPermissions(ws.Permissions, principal.TokenPermissions)
		if !slices.Contains(effPerms, models.PermHostsRead) {
			continue
		}
		hints = append(hints, models.WorkspaceHint{ID: ws.ID, Name: ws.Name, HostCount: ws.HostCount})
	}
	if len(hints) == 0 {
		return nil, nil
	}
	return hints, nil
}

func (s *FleetService) GetOverviewWithOptions(ctx context.Context, workspaceID string, principal *auth.Principal, opts OverviewOptions) (models.FleetOverview, error) {
	p := auth.HostDetailProjectionFor(principal)
	hosts, err := s.opts.Store.ListHosts(ctx, workspaceID)
	if err != nil {
		return models.FleetOverview{}, err
	}
	o := summarizeHosts(hosts, opts.Tags)
	var ids []string
	if len(opts.Tags) > 0 {
		ids = hostIDs(o.Hosts)
	}
	now := s.opts.Now()
	in := s.evidenceInput(ctx, workspaceID, o.Hosts, ids, now)
	o.AnalysisPending = in.JobStats.Pending + in.JobStats.Running
	if in.AnalysisPendingOverride != nil {
		o.AnalysisPending = max(o.AnalysisPending, *in.AnalysisPendingOverride)
	}
	if p.CanReadFindings {
		if len(opts.Tags) == 0 || len(ids) > 0 {
			filter := store.FindingFilter{Status: models.FindingStatusOpen, Categories: auth.VisibleFindingCategories(p), Tags: opts.Tags}
			if len(opts.Tags) > 0 {
				filter.HostIDs = ids
			}
			overview, err := s.opts.Store.GetFleetFindingOverview(ctx, workspaceID, filter, 8)
			if err != nil {
				return models.FleetOverview{}, err
			}
			o.FindingCounts = overview.Counts
			o.ToxicComboCount = overview.ToxicComboCount
			o.TopToxicFindings = auth.FilterFindings(overview.TopToxicFindings, p)
			policy, err := loadWorkspacePolicy(ctx, s.opts.Store, workspaceID)
			if err != nil {
				return models.FleetOverview{}, err
			}
			analyzer.EnrichFindingsComplianceWithPolicy(o.TopToxicFindings, policy, now, s.opts.IsKEV)
		}
	}
	if p.CanReadSnapshot {
		in.Summaries, in.Snapshots, err = s.loadSummaries(ctx, workspaceID, o.Hosts, ids, false)
		if err != nil {
			return models.FleetOverview{}, err
		}
		for _, h := range o.Hosts {
			o.ExposedPortCount += in.Summaries[h.ID].ExposedPortCount
			snap := in.Snapshots[h.ID]
			if snap == nil {
				continue
			}
			for _, e := range analyzer.ComputeAttackSurface(h, *snap, nil) {
				if e.Public && e.FirewallStatus != analyzer.FirewallStatusBlocked {
					o.ExposedPortCount++
				}
			}
		}
	}
	driftLimit := 15
	if opts.DriftLimit != nil {
		driftLimit = *opts.DriftLimit
		if driftLimit < 0 {
			driftLimit = 0
		}
		if driftLimit > 50 {
			driftLimit = 50
		}
	}
	if p.CanReadDrift && driftLimit > 0 {
		var rows []models.DriftEvent
		if len(opts.Tags) == 0 {
			rows, err = s.opts.Store.ListDriftEvents(ctx, workspaceID, "", driftLimit)
		} else if len(ids) > 0 {
			rows, err = s.opts.Store.ListDriftEventsByHosts(ctx, workspaceID, ids, driftLimit)
		}
		if err != nil {
			return models.FleetOverview{}, err
		}
		o.RecentDrift = auth.FilterDrift(rows, p)
		if len(o.RecentDrift) > driftLimit {
			o.RecentDrift = o.RecentDrift[:driftLimit]
		}
	}
	if p.CanReadSnapshot {
		if p.CanReadRuntime {
			for i := range o.Hosts {
				if st, ok := in.RuntimeOverseer[o.Hosts[i].ID]; ok {
					stCopy := st
					o.Hosts[i].RuntimeOverseer = &stCopy
				}
			}
		}
		conf := ComputeEvidenceConfidence(in)
		o.EvidenceConfidence = &conf
	}
	o.OtherWorkspaces, err = OtherWorkspaces(ctx, s.opts.Store, workspaceID, principal)
	if err != nil {
		return models.FleetOverview{}, err
	}
	return o, nil
}

func (s *FleetService) loadSummaries(ctx context.Context, workspaceID string, hosts []models.Host, ids []string, needSurface bool) (map[string]store.HostSnapshotSummary, map[string]*models.Snapshot, error) {
	summaries, err := s.opts.Store.GetHostSnapshotSummaries(ctx, workspaceID, ids, needSurface)
	if err != nil {
		return nil, nil, err
	}
	var missing []string
	snaps := make(map[string]*models.Snapshot)
	for _, h := range hosts {
		if h.AwaitingFirstSnapshot() {
			continue
		}
		summary, ok := summaries[h.ID]
		if ok && !needSurface {
			continue
		}
		if summary.SurfaceJSON != "" {
			var projection struct {
				models.SnapshotFacts
				CreatedAt time.Time `json:"created_at"`
			}
			if err := json.Unmarshal([]byte(summary.SurfaceJSON), &projection); err != nil {
				return nil, nil, err
			}
			if !projection.CreatedAt.IsZero() {
				snaps[h.ID] = &models.Snapshot{HostID: h.ID, WorkspaceID: workspaceID, CollectedAt: summary.LatestCollectedAt, CreatedAt: projection.CreatedAt, Facts: projection.SnapshotFacts}
				continue
			}
		}
		missing = append(missing, h.ID)
	}
	if len(missing) > 0 {
		full, err := s.opts.Store.GetLatestSnapshots(ctx, workspaceID, missing)
		if err != nil {
			return nil, nil, err
		}
		for id, snap := range full {
			snaps[id] = snap
		}
	}
	return summaries, snaps, nil
}

func (s *FleetService) GetAttackSurface(ctx context.Context, workspaceID string, principal *auth.Principal, filter AttackSurfaceFilter) ([]models.AttackSurfaceEntry, error) {
	p := auth.HostDetailProjectionFor(principal)
	entries := []models.AttackSurfaceEntry{}
	if !p.CanReadSnapshot && !(filter.RequireHost && filter.HostID != "") {
		return entries, nil
	}
	var hosts []models.Host
	if filter.HostID != "" {
		host, err := s.opts.Store.GetHost(ctx, workspaceID, filter.HostID)
		if !filter.RequireHost && errors.Is(err, store.ErrNotFound) {
			return entries, nil
		}
		if err != nil {
			return nil, err
		}
		if !p.CanReadSnapshot {
			return entries, nil
		}
		hosts = []models.Host{*host}
	} else {
		var err error
		hosts, err = s.opts.Store.ListHosts(ctx, workspaceID)
		if err != nil {
			return nil, err
		}
	}
	var ids []string
	if filter.HostID != "" {
		ids = hostIDs(hosts)
	}
	_, snaps, err := s.loadSummaries(ctx, workspaceID, hosts, ids, true)
	if err != nil {
		return nil, err
	}
	var rows []models.Finding
	if p.CanReadFindings {
		rows, err = s.opts.Store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: filter.HostID, Categories: auth.VisibleFindingCategories(p)})
		if err != nil {
			return nil, err
		}
	}
	byHost := make(map[string][]models.Finding)
	for _, f := range auth.FilterFindings(rows, p) {
		byHost[f.HostID] = append(byHost[f.HostID], f)
	}
	query := strings.ToLower(strings.TrimSpace(filter.Query))
	severity := strings.TrimSpace(string(filter.Severity))
	for _, h := range hosts {
		snap := snaps[h.ID]
		if snap == nil {
			continue
		}
		for _, e := range analyzer.ComputeAttackSurface(h, *snap, byHost[h.ID]) {
			if severity != "" && !strings.EqualFold(severity, string(e.ExposureRisk)) {
				continue
			}
			if query == "" || surfaceMatches(e, query) {
				entries = append(entries, e)
			}
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.Toxic != b.Toxic {
			return a.Toxic
		}
		if x, y := models.SeverityRank(a.ExposureRisk), models.SeverityRank(b.ExposureRisk); x != y {
			return x > y
		}
		if a.Public != b.Public {
			return a.Public
		}
		return a.Port < b.Port
	})
	return entries, nil
}

func surfaceMatches(e models.AttackSurfaceEntry, query string) bool {
	for _, v := range []string{e.HostID, e.Hostname, e.Process, e.ContainerName, e.ContainerImage, e.BindAddress, strconv.Itoa(e.Port), e.Summary} {
		if strings.Contains(strings.ToLower(v), query) {
			return true
		}
	}
	return false
}
