package service

import (
	"context"
	"errors"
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
		case s.opts.DemoMode || s.opts.DisableOSVNetwork:
			in.Advisory.Status = models.AdvisoryStatusDisabled
		}
	}
	return in
}

func (s *FleetService) GetEvidenceHealth(ctx context.Context, workspaceID string) (models.EvidenceConfidence, error) {
	hosts, err := s.opts.Store.ListHosts(ctx, workspaceID)
	if err != nil {
		return models.EvidenceConfidence{}, err
	}
	var ids []string
	snaps, err := s.opts.Store.GetLatestSnapshots(ctx, workspaceID, ids)
	if err != nil {
		return models.EvidenceConfidence{}, err
	}
	in := s.evidenceInput(ctx, workspaceID, hosts, ids, s.opts.Now())
	in.Snapshots = snaps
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
	p := auth.HostDetailProjectionFor(principal)
	hosts, err := s.opts.Store.ListHosts(ctx, workspaceID)
	if err != nil {
		return models.FleetOverview{}, err
	}
	o := summarizeHosts(hosts, tags)
	o.DemoMode = s.opts.DemoMode
	var ids []string
	if len(tags) > 0 {
		ids = hostIDs(o.Hosts)
	}
	now := s.opts.Now()
	in := s.evidenceInput(ctx, workspaceID, o.Hosts, ids, now)
	o.AnalysisPending = in.JobStats.Pending + in.JobStats.Running
	if in.AnalysisPendingOverride != nil {
		o.AnalysisPending = max(o.AnalysisPending, *in.AnalysisPendingOverride)
	}
	if p.CanReadFindings {
		rows, err := s.opts.Store.ListFindings(ctx, workspaceID, store.FindingFilter{Status: models.FindingStatusOpen, Tags: tags})
		if err != nil {
			return models.FleetOverview{}, err
		}
		summarizeFindings(&o, auth.FilterFindings(rows, p))
		analyzer.EnrichFindingsCompliance(o.TopToxicFindings, now, s.opts.IsKEV)
	}
	if p.CanReadSnapshot {
		in.Snapshots, err = s.opts.Store.GetLatestSnapshots(ctx, workspaceID, ids)
		if err != nil {
			return models.FleetOverview{}, err
		}
		for _, h := range o.Hosts {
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
	if p.CanReadDrift {
		rows, err := s.opts.Store.ListDriftEvents(ctx, workspaceID, "", 15)
		if err != nil {
			return models.FleetOverview{}, err
		}
		if len(tags) > 0 {
			selected := make(map[string]bool, len(ids))
			for _, id := range ids {
				selected[id] = true
			}
			filtered := make([]models.DriftEvent, 0, len(rows))
			for _, row := range rows {
				if selected[row.HostID] {
					filtered = append(filtered, row)
				}
			}
			rows = filtered
		}
		o.RecentDrift = auth.FilterDrift(rows, p)
	}
	if p.CanReadSnapshot {
		conf := ComputeEvidenceConfidence(in)
		o.EvidenceConfidence = &conf
	}
	return o, nil
}

func summarizeFindings(o *models.FleetOverview, open []models.Finding) {
	o.FindingCounts = analyzer.CountOpenFindings(open)
	top := o.TopToxicFindings
	for _, f := range open {
		if f.Category == models.CategoryToxicCombo {
			o.ToxicComboCount++
		} else if models.SeverityRank(f.Severity) < models.SeverityRank(models.SeverityHigh) {
			continue
		}
		top = append(top, f)
	}
	sort.SliceStable(top, func(i, j int) bool {
		a, b := top[i], top[j]
		at, bt := a.Category == models.CategoryToxicCombo, b.Category == models.CategoryToxicCombo
		if at != bt {
			return at
		}
		if x, y := models.SeverityRank(a.Severity), models.SeverityRank(b.Severity); x != y {
			return x > y
		}
		return a.LastSeenAt.After(b.LastSeenAt)
	})
	o.TopToxicFindings = top[:min(len(top), 8)]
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
	snaps, err := s.opts.Store.GetLatestSnapshots(ctx, workspaceID, ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.opts.Store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: filter.HostID})
	if err != nil {
		return nil, err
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
