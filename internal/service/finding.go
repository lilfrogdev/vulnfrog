package service

import (
	"context"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type FindingService struct{ opts Options }

func (s *FindingService) ListFindings(ctx context.Context, workspaceID string, principal *auth.Principal, filter store.FindingFilter) ([]models.Finding, error) {
	p := auth.HostDetailProjectionFor(principal)
	if !p.CanReadFindings {
		return []models.Finding{}, nil
	}
	if filter.Limit < 0 {
		filter.Limit = 2000
	} else {
		filter.Limit = min(filter.Limit, 2000)
	}
	limit := filter.Limit
	filter.Categories = auth.VisibleFindingCategories(p)
	rows, err := s.opts.Store.ListFindings(ctx, workspaceID, filter)
	if err != nil {
		return nil, err
	}
	visible := auth.FilterFindings(rows, p)
	if limit > 0 && len(visible) > limit {
		visible = visible[:limit]
	}
	policy, err := loadWorkspacePolicy(ctx, s.opts.Store, workspaceID)
	if err != nil {
		return nil, err
	}
	analyzer.EnrichFindingsComplianceWithPolicy(visible, policy, s.opts.Now(), s.opts.IsKEV)
	return visible, nil
}

func (s *FindingService) GetFinding(ctx context.Context, workspaceID, findingID string, principal *auth.Principal) (*models.Finding, error) {
	p := auth.HostDetailProjectionFor(principal)
	if !p.CanReadFindings {
		return nil, auth.ErrForbidden
	}
	f, err := s.opts.Store.GetFinding(ctx, workspaceID, findingID)
	if err != nil {
		return nil, err
	}
	visible := auth.FilterFindings([]models.Finding{*f}, p)
	if len(visible) == 0 {
		return nil, auth.ErrForbidden
	}
	policy, err := loadWorkspacePolicy(ctx, s.opts.Store, workspaceID)
	if err != nil {
		return nil, err
	}
	analyzer.EnrichFindingsComplianceWithPolicy(visible, policy, s.opts.Now(), s.opts.IsKEV)
	return &visible[0], nil
}
