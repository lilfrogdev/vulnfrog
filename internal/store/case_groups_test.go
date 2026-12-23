package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type activeCaseFallbackStore struct {
	store.Store
	batchErr   error
	perFinding map[string]*models.Case
	perErr     map[string]error
	singleHits []string
}

func (s *activeCaseFallbackStore) GetActiveCasesForFindings(context.Context, string, []string) (map[string]models.Case, error) {
	return nil, s.batchErr
}

func (s *activeCaseFallbackStore) GetActiveCaseForFinding(_ context.Context, _ string, findingID string) (*models.Case, error) {
	s.singleHits = append(s.singleHits, findingID)
	if err, ok := s.perErr[findingID]; ok {
		return nil, err
	}
	if c, ok := s.perFinding[findingID]; ok {
		return c, nil
	}
	return nil, store.ErrNotFound
}

func TestResolveActiveCaseFindingGroupsIsolatesBatchFailures(t *testing.T) {
	errBoom := errors.New("db busy")
	st := &activeCaseFallbackStore{
		batchErr: errBoom,
		perFinding: map[string]*models.Case{
			"f_case": {ID: "case_1", State: models.CaseStateOpen},
		},
		perErr: map[string]error{
			"f_fail": errBoom,
		},
	}
	findings := []models.Finding{
		{ID: "f_skip"},
		{ID: "f_case"},
		{ID: "f_fail"},
		{ID: "f_plain"},
	}
	skip := func(f models.Finding) bool { return f.ID == "f_skip" }

	res := store.ResolveActiveCaseFindingGroups(context.Background(), st, "ws_1", findings, skip)

	if len(res.Groups) != 1 || res.Groups[0].Case.ID != "case_1" || len(res.Groups[0].Findings) != 1 || res.Groups[0].Findings[0].ID != "f_case" {
		t.Fatalf("unexpected groups: %+v", res.Groups)
	}
	if len(res.Unassociated) != 2 || res.Unassociated[0].ID != "f_skip" || res.Unassociated[1].ID != "f_plain" {
		t.Fatalf("unexpected unassociated: %+v", res.Unassociated)
	}
	if len(res.Failed) != 1 || res.Failed[0].ID != "f_fail" {
		t.Fatalf("unexpected failed: %+v", res.Failed)
	}
	if len(res.LookupErrors) != 1 || res.LookupErrors[0].FindingID != "f_fail" || !errors.Is(res.LookupErrors[0].Err, errBoom) {
		t.Fatalf("unexpected lookup errors: %+v", res.LookupErrors)
	}
	if len(st.singleHits) != 3 {
		t.Fatalf("expected 3 fallback lookups (excluding skipped), got %v", st.singleHits)
	}
}
