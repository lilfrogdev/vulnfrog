package store

import (
	"context"
	"errors"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type ActiveCaseFindingGroup struct {
	Case     models.Case
	Findings []models.Finding
}

type ActiveCaseLookupError struct {
	FindingID string
	Err       error
}

type ActiveCaseFindingResolution struct {
	Groups       []ActiveCaseFindingGroup
	Unassociated []models.Finding
	Failed       []models.Finding
	LookupErrors []ActiveCaseLookupError
}

func partitionFindingsByActiveCase(findings []models.Finding, activeByFinding map[string]models.Case, failedByFinding map[string]error, skip func(models.Finding) bool) ActiveCaseFindingResolution {
	index := make(map[string]int, len(activeByFinding))
	res := ActiveCaseFindingResolution{
		Unassociated: make([]models.Finding, 0, len(findings)),
	}
	for _, f := range findings {
		if skip != nil && skip(f) {
			res.Unassociated = append(res.Unassociated, f)
			continue
		}
		if err, failed := failedByFinding[f.ID]; failed {
			res.Failed = append(res.Failed, f)
			res.LookupErrors = append(res.LookupErrors, ActiveCaseLookupError{FindingID: f.ID, Err: err})
			continue
		}
		c, ok := activeByFinding[f.ID]
		if !ok || c.State == models.CaseStateClosed || c.ClosedMs != nil || c.DetachedMs != nil {
			res.Unassociated = append(res.Unassociated, f)
			continue
		}
		if idx, exists := index[c.ID]; exists {
			res.Groups[idx].Findings = append(res.Groups[idx].Findings, f)
			continue
		}
		index[c.ID] = len(res.Groups)
		res.Groups = append(res.Groups, ActiveCaseFindingGroup{
			Case:     c,
			Findings: []models.Finding{f},
		})
	}
	return res
}

// ResolveActiveCaseFindingGroups batch-loads active cases and falls back per finding on batch errors to isolate failures.
func ResolveActiveCaseFindingGroups(ctx context.Context, st Store, workspaceID string, findings []models.Finding, skip func(models.Finding) bool) ActiveCaseFindingResolution {
	if len(findings) == 0 {
		return ActiveCaseFindingResolution{}
	}
	ids := make([]string, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, f := range findings {
		if f.ID == "" || (skip != nil && skip(f)) {
			continue
		}
		if _, ok := seen[f.ID]; ok {
			continue
		}
		seen[f.ID] = struct{}{}
		ids = append(ids, f.ID)
	}
	if len(ids) == 0 {
		out := make([]models.Finding, len(findings))
		copy(out, findings)
		return ActiveCaseFindingResolution{Unassociated: out}
	}
	activeByFinding, err := st.GetActiveCasesForFindings(ctx, workspaceID, ids)
	if err == nil {
		return partitionFindingsByActiveCase(findings, activeByFinding, nil, skip)
	}
	activeByFinding = make(map[string]models.Case, len(ids))
	failedByFinding := make(map[string]error)
	for _, id := range ids {
		if ctxErr := ctx.Err(); ctxErr != nil {
			failedByFinding[id] = ctxErr
			continue
		}
		c, cerr := st.GetActiveCaseForFinding(ctx, workspaceID, id)
		if cerr == nil && c != nil {
			activeByFinding[id] = *c
			continue
		}
		if cerr != nil && !errors.Is(cerr, ErrNotFound) {
			failedByFinding[id] = cerr
		}
	}
	return partitionFindingsByActiveCase(findings, activeByFinding, failedByFinding, skip)
}
