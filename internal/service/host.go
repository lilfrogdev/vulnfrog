package service

import (
	"context"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type HostService struct{ opts Options }
type HostDetailOptions struct {
	IncludePreviousSnapshot bool
	DriftLimit              int
	ExcludeResolvedFindings bool
	FindingLimit            int
}
type HostDetail struct {
	Host                             models.Host
	Projection                       auth.HostDetailProjection
	LatestSnapshot, PreviousSnapshot *models.Snapshot
	Findings                         []models.Finding
	FindingsCapped                   bool
	AttackSurface                    []models.AttackSurfaceEntry
	Drift                            []models.DriftEvent
}

func (s *HostService) GetHostDetail(ctx context.Context, workspaceID, hostID string, principal *auth.Principal) (*HostDetail, error) {
	return s.GetHostDetailWithOptions(ctx, workspaceID, hostID, principal, HostDetailOptions{IncludePreviousSnapshot: true, DriftLimit: 50})
}

func (s *HostService) GetHostDetailWithOptions(ctx context.Context, workspaceID, hostID string, principal *auth.Principal, opts HostDetailOptions) (*HostDetail, error) {
	host, err := s.opts.Store.GetHost(ctx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	p := auth.HostDetailProjectionFor(principal)
	d := &HostDetail{Host: *host, Projection: p}
	if p.CanReadSnapshot {
		if p.CanReadRuntime && s.opts.RuntimeOverseer != nil {
			if st, ok := s.opts.RuntimeOverseer.EvaluateHost(workspaceID, hostID, host.Status, s.opts.Now()); ok {
				stCopy := st
				d.Host.RuntimeOverseer = &stCopy
			}
		}
		snapLimit := 1
		if opts.IncludePreviousSnapshot {
			snapLimit = 2
		}
		snaps, err := s.opts.Store.ListHostSnapshots(ctx, workspaceID, hostID, snapLimit)
		if err != nil {
			return nil, err
		}
		if len(snaps) > 0 {
			d.LatestSnapshot = auth.ProjectSnapshot(&snaps[0], p)
		}
		if opts.IncludePreviousSnapshot && len(snaps) > 1 {
			d.PreviousSnapshot = auth.ProjectSnapshot(&snaps[1], p)
		}
	}
	if p.CanReadFindings {
		findings := FindingService{s.opts}
		filter := store.FindingFilter{HostID: hostID}
		if opts.ExcludeResolvedFindings {
			filter.ExcludeStatus = models.FindingStatusResolved
		}
		if opts.FindingLimit > 0 {
			filter.Limit = opts.FindingLimit + 1
		}
		d.Findings, err = findings.ListFindings(ctx, workspaceID, principal, filter)
		if err != nil {
			return nil, err
		}
		if opts.FindingLimit > 0 && len(d.Findings) > opts.FindingLimit {
			d.Findings = d.Findings[:opts.FindingLimit]
			d.FindingsCapped = true
		}
	}
	if p.CanReadAttackSurface {
		d.AttackSurface = []models.AttackSurfaceEntry{}
		if d.LatestSnapshot != nil {
			if surface := analyzer.ComputeAttackSurface(*host, *d.LatestSnapshot, d.Findings); surface != nil {
				d.AttackSurface = surface
			}
		}
	}
	if p.CanReadDrift {
		driftLimit := opts.DriftLimit
		if driftLimit <= 0 {
			driftLimit = 50
		}
		d.Drift, err = s.drift(ctx, workspaceID, hostID, p, driftLimit)
		if err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (s *HostService) GetHostDrift(ctx context.Context, workspaceID, hostID string, principal *auth.Principal, limit int) ([]models.DriftEvent, error) {
	if _, err := s.opts.Store.GetHost(ctx, workspaceID, hostID); err != nil {
		return nil, err
	}
	p := auth.HostDetailProjectionFor(principal)
	if !p.CanReadDrift {
		return []models.DriftEvent{}, nil
	}
	if limit <= 0 {
		limit = 50
	}
	return s.drift(ctx, workspaceID, hostID, p, limit)
}

func (s *HostService) drift(ctx context.Context, workspaceID, hostID string, p auth.HostDetailProjection, limit int) ([]models.DriftEvent, error) {
	rows, err := s.opts.Store.ListDriftEvents(ctx, workspaceID, hostID, limit)
	if err != nil {
		return nil, err
	}
	return auth.FilterDrift(rows, p), nil
}
