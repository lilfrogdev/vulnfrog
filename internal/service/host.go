package service

import (
	"context"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type HostService struct{ opts Options }
type HostDetail struct {
	Host                             models.Host
	Projection                       auth.HostDetailProjection
	LatestSnapshot, PreviousSnapshot *models.Snapshot
	Findings                         []models.Finding
	AttackSurface                    []models.AttackSurfaceEntry
	Drift                            []models.DriftEvent
}

func (s *HostService) GetHostDetail(ctx context.Context, workspaceID, hostID string, principal *auth.Principal) (*HostDetail, error) {
	host, err := s.opts.Store.GetHost(ctx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	p := auth.HostDetailProjectionFor(principal)
	d := &HostDetail{Host: *host, Projection: p}
	if p.CanReadSnapshot {
		snaps, err := s.opts.Store.ListHostSnapshots(ctx, workspaceID, hostID, 2)
		if err != nil {
			return nil, err
		}
		if len(snaps) > 0 {
			d.LatestSnapshot = auth.ProjectSnapshot(&snaps[0], p)
		}
		if len(snaps) > 1 {
			d.PreviousSnapshot = auth.ProjectSnapshot(&snaps[1], p)
		}
	}
	if p.CanReadFindings {
		findings := FindingService{s.opts}
		d.Findings, err = findings.ListFindings(ctx, workspaceID, principal, store.FindingFilter{HostID: hostID})
		if err != nil {
			return nil, err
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
		d.Drift, err = s.drift(ctx, workspaceID, hostID, p, 50)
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
