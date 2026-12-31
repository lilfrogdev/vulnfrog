package cases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const projTestWS = "ws_proj_test"

type projTestStore struct {
	store.Store
	calls           map[string]int
	totalCalls      int
	lastCaseIDs     []string
	lastChangeIDs   []string
	lastFindingIDs  []string
	lastCategoryIDs []string
	cases           map[string]models.Case
	links           map[string][]models.CaseFinding
	findings        map[string]models.Finding
	changes         map[string]models.CaseChange
	failMethod      string
	failErr         error
}

func (s *projTestStore) record(method string) error {
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[method]++
	s.totalCalls++
	if s.failMethod == method {
		return s.failErr
	}
	return nil
}

func (s *projTestStore) resetCalls() {
	s.calls = map[string]int{}
	s.totalCalls = 0
	s.lastCaseIDs = nil
	s.lastChangeIDs = nil
	s.lastFindingIDs = nil
	s.lastCategoryIDs = nil
}

func (s *projTestStore) GetCase(_ context.Context, workspaceID, caseID string) (*models.Case, error) {
	if err := s.record("GetCase"); err != nil {
		return nil, err
	}
	c, ok := s.cases[caseID]
	if !ok || c.WorkspaceID != workspaceID {
		return nil, store.ErrNotFound
	}
	cp := c
	return &cp, nil
}

func (s *projTestStore) GetFinding(_ context.Context, workspaceID, findingID string) (*models.Finding, error) {
	if err := s.record("GetFinding"); err != nil {
		return nil, err
	}
	f, ok := s.findings[findingID]
	if !ok || f.WorkspaceID != workspaceID {
		return nil, store.ErrNotFound
	}
	cp := f
	return &cp, nil
}

func (s *projTestStore) GetFindingsByIDs(_ context.Context, workspaceID string, findingIDs []string) (map[string]models.Finding, error) {
	if err := s.record("GetFindingsByIDs"); err != nil {
		return nil, err
	}
	s.lastFindingIDs = append([]string(nil), findingIDs...)
	out := map[string]models.Finding{}
	seen := map[string]struct{}{}
	for _, raw := range findingIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		if f, ok := s.findings[id]; ok && f.WorkspaceID == workspaceID {
			out[id] = f
		}
	}
	return out, nil
}

func (s *projTestStore) ListCaseFindings(_ context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error) {
	if err := s.record("ListCaseFindings"); err != nil {
		return nil, err
	}
	out := []models.CaseFinding{}
	for _, link := range s.links[caseID] {
		if link.WorkspaceID != workspaceID {
			continue
		}
		if activeOnly && !link.Active {
			continue
		}
		out = append(out, link)
	}
	return out, nil
}

func (s *projTestStore) ListCaseFindingsByCaseIDs(_ context.Context, workspaceID string, caseIDs []string, activeOnly bool) (map[string][]models.CaseFinding, error) {
	if err := s.record("ListCaseFindingsByCaseIDs"); err != nil {
		return nil, err
	}
	s.lastCaseIDs = append([]string(nil), caseIDs...)
	normalized := make([]string, 0, len(caseIDs))
	seen := map[string]struct{}{}
	for _, raw := range caseIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
	}
	out := map[string][]models.CaseFinding{}
	for _, caseID := range normalized {
		for _, link := range s.links[caseID] {
			if link.WorkspaceID != workspaceID {
				continue
			}
			if activeOnly && !link.Active {
				continue
			}
			out[caseID] = append(out[caseID], link)
		}
	}
	return out, nil
}

func (s *projTestStore) ListCaseFindingCategories(_ context.Context, workspaceID string, caseIDs []string) (map[string][]store.CaseFindingCategory, error) {
	if err := s.record("ListCaseFindingCategories"); err != nil {
		return nil, err
	}
	s.lastCategoryIDs = append([]string(nil), caseIDs...)
	normalized := make([]string, 0, len(caseIDs))
	seen := map[string]struct{}{}
	for _, raw := range caseIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
	}
	out := map[string][]store.CaseFindingCategory{}
	for _, caseID := range normalized {
		for _, link := range s.links[caseID] {
			if link.WorkspaceID != workspaceID {
				continue
			}
			row := store.CaseFindingCategory{
				CaseID:       caseID,
				FindingID:    link.FindingID,
				Active:       link.Active,
				LinkCategory: link.Category,
			}
			if f, ok := s.findings[link.FindingID]; ok && f.WorkspaceID == workspaceID {
				row.FindingExists = true
				row.FindingCategory = f.Category
			}
			out[caseID] = append(out[caseID], row)
		}
	}
	return out, nil
}

func (s *projTestStore) ListCaseChanges(_ context.Context, workspaceID, caseID string) ([]models.CaseChange, error) {
	if err := s.record("ListCaseChanges"); err != nil {
		return nil, err
	}
	out := []models.CaseChange{}
	for _, ch := range s.changes {
		if ch.WorkspaceID == workspaceID && ch.CaseID == caseID {
			out = append(out, ch)
		}
	}
	return out, nil
}

func (s *projTestStore) GetCaseChange(_ context.Context, workspaceID, changeID string) (*models.CaseChange, error) {
	if err := s.record("GetCaseChange"); err != nil {
		return nil, err
	}
	ch, ok := s.changes[changeID]
	if !ok || ch.WorkspaceID != workspaceID {
		return nil, store.ErrNotFound
	}
	cp := ch
	return &cp, nil
}

func (s *projTestStore) GetCaseChangesByIDs(_ context.Context, workspaceID string, changeIDs []string) (map[string]models.CaseChange, error) {
	if err := s.record("GetCaseChangesByIDs"); err != nil {
		return nil, err
	}
	s.lastChangeIDs = append([]string(nil), changeIDs...)
	out := map[string]models.CaseChange{}
	seen := map[string]struct{}{}
	for _, raw := range changeIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		if ch, ok := s.changes[id]; ok && ch.WorkspaceID == workspaceID {
			out[ch.ID] = ch
		}
	}
	return out, nil
}

func projTestPrincipal(perms ...string) *auth.Principal {
	return &auth.Principal{
		Kind:        auth.PrincipalUser,
		ID:          "user_proj_test",
		WorkspaceID: projTestWS,
		Permissions: perms,
	}
}

func projTestFrozenSetJSON(preds ...models.FrozenPredicate) string {
	raw, _ := json.Marshal(models.FrozenPredicateSet{Version: 1, Predicates: preds})
	return string(raw)
}

func projTestPayloadJSON(ids ...string) string {
	preds := make([]proof.PredicateResult, 0, len(ids))
	for _, id := range ids {
		preds = append(preds, proof.PredicateResult{ID: id})
	}
	raw, _ := json.Marshal(proof.Payload{Predicates: preds})
	return string(raw)
}

func projTestClosureJSON(category models.FindingCategory) string {
	raw, _ := json.Marshal([]models.CaseProofClosureFinding{{
		FindingID: "fnd_closure",
		RuleID:    "rule_closure",
		Category:  category,
	}})
	return string(raw)
}

func newProjectionFixture() (*projTestStore, []models.Case) {
	st := &projTestStore{
		cases:    map[string]models.Case{},
		links:    map[string][]models.CaseFinding{},
		findings: map[string]models.Finding{},
		changes:  map[string]models.CaseChange{},
	}
	caseList := make([]models.Case, 0, 50)
	for i := 0; i < 50; i++ {
		caseID := fmt.Sprintf("case_%02d", i)
		c := models.Case{
			WorkspaceID:        projTestWS,
			ID:                 caseID,
			HostID:             fmt.Sprintf("host_%02d", i),
			State:              models.CaseStateOpen,
			Severity:           models.SeverityLow,
			ActiveFindingCount: 5,
		}
		if i == 0 {
			c.ActiveChangeID = "chg_hidden"
		}
		if i == 1 {
			c.ActiveChangeID = "chg_visible"
		}
		st.cases[caseID] = c
		caseList = append(caseList, c)
		for j := 0; j < 5; j++ {
			fid := fmt.Sprintf("fnd_%02d_%d", i, j)
			active := j < 4
			linkCategory := models.CategoryCVE
			findingCategory := models.CategoryCVE
			if i == 0 && j == 0 {
				linkCategory = models.CategoryRuntime
				findingCategory = models.CategoryRuntime
			}
			if i == 1 && j == 4 {
				linkCategory = models.CategoryRuntime
				findingCategory = models.CategoryRuntime
			}
			link := models.CaseFinding{
				WorkspaceID: projTestWS,
				CaseID:      caseID,
				FindingID:   fid,
				Fingerprint: "fp_" + fid,
				RuleID:      "rule_" + fid,
				Category:    linkCategory,
				Active:      active,
			}
			st.links[caseID] = append(st.links[caseID], link)
			if i == 2 && j == 2 {
				continue
			}
			severity := models.SeverityMedium
			if j == 0 {
				severity = models.SeverityHigh
			}
			if i == 0 && j == 0 {
				severity = models.SeverityCritical
			}
			st.findings[fid] = models.Finding{
				ID:          fid,
				WorkspaceID: projTestWS,
				HostID:      c.HostID,
				Fingerprint: link.Fingerprint,
				RuleID:      link.RuleID,
				Category:    findingCategory,
				Severity:    severity,
				Status:      models.FindingStatusOpen,
				Title:       "finding " + fid,
			}
		}
	}
	st.changes["chg_hidden"] = models.CaseChange{
		WorkspaceID:    projTestWS,
		ID:             "chg_hidden",
		CaseID:         "case_00",
		PredicatesJSON: projTestFrozenSetJSON(models.FrozenPredicate{ID: "p_hidden", FindingID: "fnd_00_0", RuleID: "rule_fnd_00_0"}),
	}
	st.changes["chg_extra"] = models.CaseChange{
		WorkspaceID:    projTestWS,
		ID:             "chg_extra",
		CaseID:         "case_00",
		PredicatesJSON: projTestFrozenSetJSON(models.FrozenPredicate{ID: "p_extra", FindingID: "fnd_00_1", RuleID: "rule_fnd_00_1"}),
	}
	st.changes["chg_visible"] = models.CaseChange{
		WorkspaceID:    projTestWS,
		ID:             "chg_visible",
		CaseID:         "case_01",
		PredicatesJSON: projTestFrozenSetJSON(models.FrozenPredicate{ID: "p_visible", FindingID: "fnd_01_0", RuleID: "rule_fnd_01_0"}),
	}
	return st, caseList
}

func TestProjectionBatchCasesForPrincipal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, caseList := newProjectionFixture()
	p := projTestPrincipal(models.PermFindingsRead)

	batch, err := ProjectCasesForPrincipal(ctx, st, p, caseList)
	if err != nil {
		t.Fatalf("ProjectCasesForPrincipal: %v", err)
	}
	if st.totalCalls != 3 {
		t.Fatalf("total store calls = %d, want 3 (%v)", st.totalCalls, st.calls)
	}
	wantCalls := map[string]int{
		"ListCaseFindingsByCaseIDs": 1,
		"GetFindingsByIDs":          1,
		"GetCaseChangesByIDs":       1,
	}
	if !reflect.DeepEqual(st.calls, wantCalls) {
		t.Fatalf("store calls = %v, want %v", st.calls, wantCalls)
	}
	if !reflect.DeepEqual(st.lastChangeIDs, []string{"chg_hidden", "chg_visible"}) {
		t.Fatalf("change IDs = %v, want only active changes", st.lastChangeIDs)
	}
	if len(st.lastCaseIDs) != 50 {
		t.Fatalf("case IDs count = %d, want 50", len(st.lastCaseIDs))
	}
	if len(st.lastFindingIDs) != 250 {
		t.Fatalf("finding IDs count = %d, want 250", len(st.lastFindingIDs))
	}
	if len(batch) != 50 {
		t.Fatalf("batch len = %d, want 50", len(batch))
	}

	c0 := batch[0]
	if !c0.Visible || c0.AllMembersVisible || c0.Case.ActiveChangeID != "" {
		t.Fatalf("case_00 projection = visible:%v allVisible:%v activeChange:%q", c0.Visible, c0.AllMembersVisible, c0.Case.ActiveChangeID)
	}
	if c0.Case.ActiveFindingCount != 3 || c0.Case.Severity != models.SeverityMedium || len(c0.VisibleActive) != 3 || len(c0.VisibleHistorical) != 1 {
		t.Fatalf("case_00 counts = active:%d severity:%s visibleActive:%d visibleHistorical:%d", c0.Case.ActiveFindingCount, c0.Case.Severity, len(c0.VisibleActive), len(c0.VisibleHistorical))
	}
	c1 := batch[1]
	if !c1.Visible || c1.AllMembersVisible || c1.Case.ActiveChangeID != "chg_visible" {
		t.Fatalf("case_01 projection = visible:%v allVisible:%v activeChange:%q", c1.Visible, c1.AllMembersVisible, c1.Case.ActiveChangeID)
	}
	if c1.Case.ActiveFindingCount != 4 || c1.Case.Severity != models.SeverityHigh || len(c1.VisibleActive) != 4 || len(c1.VisibleHistorical) != 0 {
		t.Fatalf("case_01 counts = active:%d severity:%s visibleActive:%d visibleHistorical:%d", c1.Case.ActiveFindingCount, c1.Case.Severity, len(c1.VisibleActive), len(c1.VisibleHistorical))
	}
	c2 := batch[2]
	if !c2.Visible || !c2.AllMembersVisible || c2.Case.ActiveFindingCount != 4 {
		t.Fatalf("case_02 projection = visible:%v allVisible:%v active:%d", c2.Visible, c2.AllMembersVisible, c2.Case.ActiveFindingCount)
	}
	if _, ok := c2.VisibleFindingIDs["fnd_02_2"]; !ok {
		t.Fatal("case_02 missing finding fallback not in VisibleFindingIDs")
	}
	foundFallback := false
	for _, f := range c2.VisibleActive {
		if f.ID != "fnd_02_2" {
			continue
		}
		foundFallback = true
		if f.WorkspaceID != projTestWS || f.HostID != "host_02" || f.Fingerprint != "fp_fnd_02_2" ||
			f.RuleID != "rule_fnd_02_2" || f.Category != models.CategoryCVE || f.Severity != "" {
			t.Fatalf("fallback finding = %+v", f)
		}
	}
	if !foundFallback {
		t.Fatal("case_02 missing finding fallback not in VisibleActive")
	}
	c3 := batch[3]
	if !c3.Visible || !c3.AllMembersVisible || c3.Case.ActiveFindingCount != 4 || c3.Case.Severity != models.SeverityHigh {
		t.Fatalf("case_03 projection = visible:%v allVisible:%v active:%d severity:%s", c3.Visible, c3.AllMembersVisible, c3.Case.ActiveFindingCount, c3.Case.Severity)
	}

	st.resetCalls()
	for i, c := range caseList {
		single, err := ProjectCaseForPrincipal(ctx, st, p, c)
		if err != nil {
			t.Fatalf("ProjectCaseForPrincipal(%s): %v", c.ID, err)
		}
		if !reflect.DeepEqual(batch[i], single) {
			t.Fatalf("case %s batch mismatch:\nbatch=%+v\nsingle=%+v", c.ID, batch[i], single)
		}
	}
}

func TestProjectionEmptyCasePermissions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := &projTestStore{
		cases:    map[string]models.Case{},
		links:    map[string][]models.CaseFinding{},
		findings: map[string]models.Finding{},
		changes:  map[string]models.CaseChange{},
	}
	c := models.Case{
		WorkspaceID:        projTestWS,
		ID:                 "case_empty",
		HostID:             "host_empty",
		Severity:           models.SeverityHigh,
		ActiveFindingCount: 2,
		ActiveChangeID:     "chg_1",
	}
	st.cases[c.ID] = c

	pExport := projTestPrincipal(models.PermComplianceExport)
	got, err := ProjectCaseForPrincipal(ctx, st, pExport, c)
	if err != nil {
		t.Fatalf("ProjectCaseForPrincipal export: %v", err)
	}
	if !got.Visible || !got.AllMembersVisible || got.VisibleFindingIDs == nil || len(got.VisibleFindingIDs) != 0 || !reflect.DeepEqual(got.Case, c) {
		t.Fatalf("export empty case projection = %+v", got)
	}

	st.resetCalls()
	batch, err := ProjectCasesForPrincipal(ctx, st, pExport, []models.Case{c})
	if err != nil {
		t.Fatalf("ProjectCasesForPrincipal export: %v", err)
	}
	if len(batch) != 1 || !reflect.DeepEqual(batch[0], got) {
		t.Fatalf("batch empty case = %+v, want %+v", batch, got)
	}
	if st.totalCalls != 1 || st.calls["ListCaseFindingsByCaseIDs"] != 1 || st.calls["GetFindingsByIDs"] != 0 {
		t.Fatalf("empty case store calls = %v (total %d)", st.calls, st.totalCalls)
	}

	pRead := projTestPrincipal(models.PermFindingsRead)
	gotRead, err := ProjectCaseForPrincipal(ctx, st, pRead, c)
	if err != nil {
		t.Fatalf("ProjectCaseForPrincipal read: %v", err)
	}
	if !gotRead.Visible || !gotRead.AllMembersVisible {
		t.Fatalf("read empty case projection = %+v", gotRead)
	}

	pNone := projTestPrincipal()
	gotNone, err := ProjectCaseForPrincipal(ctx, st, pNone, c)
	if err != nil {
		t.Fatalf("ProjectCaseForPrincipal none: %v", err)
	}
	if !reflect.DeepEqual(gotNone, ProjectedCase{}) {
		t.Fatalf("no-permission empty case projection = %+v, want zero", gotNone)
	}

	gotNilStore, err := ProjectCaseForPrincipal(ctx, nil, pRead, c)
	if err != nil || !reflect.DeepEqual(gotNilStore, ProjectedCase{}) {
		t.Fatalf("nil store projection = %+v, %v", gotNilStore, err)
	}
	gotNilPrincipal, err := ProjectCaseForPrincipal(ctx, st, nil, c)
	if err != nil || !reflect.DeepEqual(gotNilPrincipal, ProjectedCase{}) {
		t.Fatalf("nil principal projection = %+v, %v", gotNilPrincipal, err)
	}
	batchNil, err := ProjectCasesForPrincipal(ctx, nil, pRead, []models.Case{c})
	if err != nil || len(batchNil) != 1 || !reflect.DeepEqual(batchNil[0], ProjectedCase{}) {
		t.Fatalf("nil store batch = %+v, %v", batchNil, err)
	}
	batchEmpty, err := ProjectCasesForPrincipal(ctx, st, pRead, nil)
	if err != nil || len(batchEmpty) != 0 {
		t.Fatalf("empty batch = %+v, %v", batchEmpty, err)
	}
}

func TestProjectionCaseTokenBinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	caseA := models.Case{WorkspaceID: projTestWS, ID: "case_a", HostID: "host_a", ActiveFindingCount: 9}
	caseB := models.Case{WorkspaceID: projTestWS, ID: "case_b", HostID: "host_b"}
	st := &projTestStore{
		cases: map[string]models.Case{
			caseA.ID: caseA,
			caseB.ID: caseB,
		},
		links: map[string][]models.CaseFinding{
			caseA.ID: {
				{WorkspaceID: projTestWS, CaseID: caseA.ID, FindingID: "fnd_a_active", Fingerprint: "fp_a1", RuleID: "rule_a1", Category: models.CategoryCVE, Active: true},
				{WorkspaceID: projTestWS, CaseID: caseA.ID, FindingID: "fnd_a_missing", Fingerprint: "fp_a2", RuleID: "rule_a2", Category: models.CategoryCVE, Active: true},
				{WorkspaceID: projTestWS, CaseID: caseA.ID, FindingID: "  ", Fingerprint: "fp_blank", RuleID: "rule_blank", Category: models.CategoryCVE, Active: true},
				{WorkspaceID: projTestWS, CaseID: caseA.ID, FindingID: "fnd_a_hist", Fingerprint: "fp_a3", RuleID: "rule_a3", Category: models.CategoryRuntime, Active: false},
			},
			caseB.ID: {
				{WorkspaceID: projTestWS, CaseID: caseB.ID, FindingID: "fnd_b_active", Fingerprint: "fp_b1", RuleID: "rule_b1", Category: models.CategoryCVE, Active: true},
			},
		},
		findings: map[string]models.Finding{
			"fnd_a_active": {ID: "fnd_a_active", WorkspaceID: projTestWS, HostID: "host_a", Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen},
			"fnd_a_hist":   {ID: "fnd_a_hist", WorkspaceID: projTestWS, HostID: "host_a", Category: models.CategoryRuntime, Severity: models.SeverityMedium, Status: models.FindingStatusOpen},
			"fnd_b_active": {ID: "fnd_b_active", WorkspaceID: projTestWS, HostID: "host_b", Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen},
		},
		changes: map[string]models.CaseChange{},
	}
	pToken := &auth.Principal{
		Kind:        auth.PrincipalAgent,
		ID:          "agent_proj_test",
		WorkspaceID: projTestWS,
		CaseBinding: &models.CaseBinding{WorkspaceID: projTestWS, CaseID: caseA.ID},
	}

	batch, err := ProjectCasesForPrincipal(ctx, st, pToken, []models.Case{caseA, caseB})
	if err != nil {
		t.Fatalf("ProjectCasesForPrincipal token: %v", err)
	}
	if st.totalCalls != 2 || st.calls["ListCaseFindingsByCaseIDs"] != 1 || st.calls["GetFindingsByIDs"] != 1 {
		t.Fatalf("token store calls = %v (total %d)", st.calls, st.totalCalls)
	}
	if !reflect.DeepEqual(st.lastCaseIDs, []string{caseA.ID}) {
		t.Fatalf("token case IDs = %v, want [%s]", st.lastCaseIDs, caseA.ID)
	}
	if len(batch) != 2 {
		t.Fatalf("token batch len = %d, want 2", len(batch))
	}
	gotA := batch[0]
	if !gotA.Visible || !gotA.AllMembersVisible || gotA.Case.ActiveFindingCount != 1 {
		t.Fatalf("case_a token projection = visible:%v allVisible:%v activeCount:%d", gotA.Visible, gotA.AllMembersVisible, gotA.Case.ActiveFindingCount)
	}
	if len(gotA.VisibleActive) != 1 || gotA.VisibleActive[0].ID != "fnd_a_active" {
		t.Fatalf("case_a token visible active = %+v", gotA.VisibleActive)
	}
	if len(gotA.VisibleHistorical) != 1 || gotA.VisibleHistorical[0].ID != "fnd_a_hist" {
		t.Fatalf("case_a token visible historical = %+v", gotA.VisibleHistorical)
	}
	if len(gotA.VisibleFindingIDs) != 3 {
		t.Fatalf("case_a token visible IDs = %v, want 3", gotA.VisibleFindingIDs)
	}
	for _, id := range []string{"fnd_a_active", "fnd_a_missing", "fnd_a_hist"} {
		if _, ok := gotA.VisibleFindingIDs[id]; !ok {
			t.Fatalf("case_a token visible IDs missing %s", id)
		}
	}
	if !reflect.DeepEqual(batch[1], ProjectedCase{}) {
		t.Fatalf("case_b token projection = %+v, want zero", batch[1])
	}

	st.resetCalls()
	singleA, err := ProjectCaseForPrincipal(ctx, st, pToken, caseA)
	if err != nil {
		t.Fatalf("ProjectCaseForPrincipal token case_a: %v", err)
	}
	if !reflect.DeepEqual(gotA, singleA) {
		t.Fatalf("token single mismatch:\nbatch=%+v\nsingle=%+v", gotA, singleA)
	}

	st.resetCalls()
	singleB, err := ProjectCaseForPrincipal(ctx, st, pToken, caseB)
	if err != nil {
		t.Fatalf("ProjectCaseForPrincipal token case_b: %v", err)
	}
	if !reflect.DeepEqual(singleB, ProjectedCase{}) || st.totalCalls != 0 {
		t.Fatalf("mismatched token = %+v calls %v (total %d)", singleB, st.calls, st.totalCalls)
	}

	st.resetCalls()
	noMatch, err := ProjectCasesForPrincipal(ctx, st, pToken, []models.Case{caseB})
	if err != nil || len(noMatch) != 1 || !reflect.DeepEqual(noMatch[0], ProjectedCase{}) || st.totalCalls != 0 {
		t.Fatalf("no-match token batch = %+v, %v calls %v", noMatch, err, st.calls)
	}
}

func TestProjectionVisibleCaseIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, caseList := newProjectionFixture()

	setCaseCategory := func(caseIdx int, linkCategory, findingCategory models.FindingCategory, active func(int) bool) {
		caseID := fmt.Sprintf("case_%02d", caseIdx)
		links := st.links[caseID]
		for j := range links {
			if active != nil {
				links[j].Active = active(j)
			}
			links[j].Category = linkCategory
			if f, ok := st.findings[links[j].FindingID]; ok {
				f.Category = findingCategory
				st.findings[links[j].FindingID] = f
			}
		}
		st.links[caseID] = links
	}
	setCaseCategory(4, models.CategoryCVE, models.CategoryRuntime, nil)
	setCaseCategory(5, models.CategoryRuntime, models.CategoryCVE, nil)
	setCaseCategory(6, models.CategoryCVE, models.CategoryRuntime, nil)
	links6 := st.links["case_06"]
	for _, link := range links6 {
		delete(st.findings, link.FindingID)
	}
	setCaseCategory(7, models.CategoryRuntime, models.CategoryCVE, nil)
	links7 := st.links["case_07"]
	for _, link := range links7 {
		delete(st.findings, link.FindingID)
	}
	setCaseCategory(8, models.CategoryCVE, models.CategoryCVE, func(int) bool { return false })
	setCaseCategory(9, models.CategoryRuntime, models.CategoryRuntime, func(int) bool { return false })
	setCaseCategory(10, models.CategoryCVE, models.CategoryCVE, func(j int) bool { return j < 4 })
	links10 := st.links["case_10"]
	for j := range links10 {
		if j < 4 {
			links10[j].Category = models.CategoryRuntime
			if f, ok := st.findings[links10[j].FindingID]; ok {
				f.Category = models.CategoryRuntime
				st.findings[links10[j].FindingID] = f
			}
		}
	}

	pRead := projTestPrincipal(models.PermFindingsRead)
	got, err := VisibleCaseIDsForPrincipal(ctx, st, pRead, caseList)
	if err != nil {
		t.Fatalf("VisibleCaseIDsForPrincipal: %v", err)
	}
	if st.totalCalls != 1 || st.calls["ListCaseFindingCategories"] != 1 || len(st.calls) != 1 {
		t.Fatalf("visible store calls = %v (total %d), want 1 ListCaseFindingCategories", st.calls, st.totalCalls)
	}
	if len(st.lastCategoryIDs) != 50 {
		t.Fatalf("category case IDs count = %d, want 50", len(st.lastCategoryIDs))
	}
	hidden := map[string]bool{
		"case_04": true,
		"case_07": true,
		"case_09": true,
		"case_10": true,
	}
	for _, c := range caseList {
		want := !hidden[c.ID]
		if got[c.ID] != want {
			t.Fatalf("VisibleCaseIDsForPrincipal[%s] = %v, want %v", c.ID, got[c.ID], want)
		}
	}

	st.resetCalls()
	for _, c := range caseList {
		proj, err := ProjectCaseForPrincipal(ctx, st, pRead, c)
		if err != nil {
			t.Fatalf("ProjectCaseForPrincipal(%s): %v", c.ID, err)
		}
		if got[c.ID] != proj.Visible {
			t.Fatalf("case %s visibility mismatch: list=%v projection=%v", c.ID, got[c.ID], proj.Visible)
		}
	}

	st.resetCalls()
	gotExport, err := VisibleCaseIDsForPrincipal(ctx, st, projTestPrincipal(models.PermComplianceExport), caseList)
	if err != nil {
		t.Fatalf("VisibleCaseIDsForPrincipal export-only: %v", err)
	}
	if len(gotExport) != 0 {
		t.Fatalf("export-only visible cases without findings:read = %v, want empty", gotExport)
	}
	if st.totalCalls != 1 || st.calls["ListCaseFindingCategories"] != 1 {
		t.Fatalf("export-only calls = %v (total %d)", st.calls, st.totalCalls)
	}
}

func TestProjectionVisibleCaseIDsEmptyAndToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	emptyCase := models.Case{WorkspaceID: projTestWS, ID: "case_empty", HostID: "host_empty"}
	st := &projTestStore{
		cases:    map[string]models.Case{emptyCase.ID: emptyCase},
		links:    map[string][]models.CaseFinding{},
		findings: map[string]models.Finding{},
		changes:  map[string]models.CaseChange{},
	}
	caseList := []models.Case{emptyCase}
	pExport := projTestPrincipal(models.PermComplianceExport)

	got, err := VisibleCaseIDsForPrincipal(ctx, st, pExport, caseList)
	if err != nil {
		t.Fatalf("VisibleCaseIDsForPrincipal empty export: %v", err)
	}
	if !got[emptyCase.ID] || st.totalCalls != 1 || st.calls["ListCaseFindingCategories"] != 1 {
		t.Fatalf("empty export visible = %v calls %v", got, st.calls)
	}

	st.resetCalls()
	gotNone, err := VisibleCaseIDsForPrincipal(ctx, st, projTestPrincipal(), caseList)
	if err != nil {
		t.Fatalf("VisibleCaseIDsForPrincipal empty none: %v", err)
	}
	if gotNone[emptyCase.ID] {
		t.Fatalf("empty case visible without permissions: %v", gotNone)
	}

	st.resetCalls()
	gotNilStore, err := VisibleCaseIDsForPrincipal(ctx, nil, pExport, caseList)
	if err != nil || len(gotNilStore) != 0 {
		t.Fatalf("nil store visible = %v, %v", gotNilStore, err)
	}
	gotNilPrincipal, err := VisibleCaseIDsForPrincipal(ctx, st, nil, caseList)
	if err != nil || len(gotNilPrincipal) != 0 {
		t.Fatalf("nil principal visible = %v, %v", gotNilPrincipal, err)
	}
	gotEmpty, err := VisibleCaseIDsForPrincipal(ctx, st, pExport, nil)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty list visible = %v, %v", gotEmpty, err)
	}
	if st.totalCalls != 0 {
		t.Fatalf("nil/empty visible calls = %v, want 0", st.calls)
	}

	st.resetCalls()
	pToken := &auth.Principal{
		Kind:        auth.PrincipalAgent,
		WorkspaceID: projTestWS,
		CaseBinding: &models.CaseBinding{WorkspaceID: projTestWS, CaseID: emptyCase.ID},
	}
	gotToken, err := VisibleCaseIDsForPrincipal(ctx, st, pToken, caseList)
	if err != nil {
		t.Fatalf("VisibleCaseIDsForPrincipal token: %v", err)
	}
	if !gotToken[emptyCase.ID] || st.totalCalls != 0 {
		t.Fatalf("token visible = %v calls %v (total %d)", gotToken, st.calls, st.totalCalls)
	}
}

func TestProjectionLoadProjectedCase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, _ := newProjectionFixture()
	pRead := projTestPrincipal(models.PermFindingsRead)

	zero, visible, err := LoadProjectedCase(ctx, nil, pRead, "case_00")
	if err != nil || visible || !reflect.DeepEqual(zero, ProjectedCase{}) {
		t.Fatalf("nil store LoadProjectedCase = %+v, %v, %v", zero, visible, err)
	}
	zero, visible, err = LoadProjectedCase(ctx, st, nil, "case_00")
	if err != nil || visible || !reflect.DeepEqual(zero, ProjectedCase{}) || st.totalCalls != 0 {
		t.Fatalf("nil principal LoadProjectedCase = %+v, %v, %v calls %v", zero, visible, err, st.calls)
	}

	zero, visible, err = LoadProjectedCase(ctx, st, pRead, "missing_case")
	if err != nil || visible || !reflect.DeepEqual(zero, ProjectedCase{}) {
		t.Fatalf("missing LoadProjectedCase = %+v, %v, %v", zero, visible, err)
	}
	if st.totalCalls != 1 || st.calls["GetCase"] != 1 {
		t.Fatalf("missing LoadProjectedCase calls = %v", st.calls)
	}

	st.resetCalls()
	projected, visible, err := LoadProjectedCase(ctx, st, pRead, "case_00")
	if err != nil || !visible || projected.Case.ID != "case_00" || !projected.Visible {
		t.Fatalf("LoadProjectedCase case_00 = %+v, %v, %v", projected, visible, err)
	}
	if st.calls["GetCase"] != 1 || st.calls["ListCaseFindingsByCaseIDs"] != 1 || st.calls["GetFindingsByIDs"] != 1 || st.calls["GetCaseChangesByIDs"] != 1 {
		t.Fatalf("LoadProjectedCase calls = %v", st.calls)
	}

	hiddenCase := models.Case{WorkspaceID: projTestWS, ID: "case_hidden", HostID: "host_hidden"}
	st.cases[hiddenCase.ID] = hiddenCase
	st.links[hiddenCase.ID] = []models.CaseFinding{{
		WorkspaceID: projTestWS,
		CaseID:      hiddenCase.ID,
		FindingID:   "fnd_hidden_only",
		Fingerprint: "fp_hidden",
		RuleID:      "rule_hidden",
		Category:    models.CategoryRuntime,
		Active:      true,
	}}
	st.findings["fnd_hidden_only"] = models.Finding{
		ID:          "fnd_hidden_only",
		WorkspaceID: projTestWS,
		HostID:      hiddenCase.HostID,
		Category:    models.CategoryRuntime,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
	}
	hidden, visible, err := LoadProjectedCase(ctx, st, pRead, hiddenCase.ID)
	if err != nil || visible || hidden.Visible || !reflect.DeepEqual(hidden, ProjectedCase{}) {
		t.Fatalf("hidden LoadProjectedCase = %+v, %v, %v", hidden, visible, err)
	}

	st.resetCalls()
	st.failMethod = "GetCase"
	st.failErr = errors.New("get case boom")
	_, visible, err = LoadProjectedCase(ctx, st, pRead, "case_00")
	if err == nil || !strings.Contains(err.Error(), "get case boom") || visible {
		t.Fatalf("GetCase error = %v visible=%v", err, visible)
	}

	st.resetCalls()
	st.failMethod = "ListCaseFindingsByCaseIDs"
	st.failErr = errors.New("links boom")
	_, visible, err = LoadProjectedCase(ctx, st, pRead, "case_00")
	if err == nil || !strings.Contains(err.Error(), "links boom") || visible {
		t.Fatalf("projection error = %v visible=%v", err, visible)
	}
	st.failMethod = ""
	st.failErr = nil
}

func TestProjectionAuthorizedProofs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := &projTestStore{
		cases: map[string]models.Case{
			"case_a": {WorkspaceID: projTestWS, ID: "case_a", HostID: "host_a"},
			"case_b": {WorkspaceID: projTestWS, ID: "case_b", HostID: "host_b"},
		},
		links: map[string][]models.CaseFinding{
			"case_a": {
				{WorkspaceID: projTestWS, CaseID: "case_a", FindingID: "fnd_a1", Fingerprint: "fp_a1", RuleID: "rule_a1", Category: models.CategoryCVE, Active: true},
				{WorkspaceID: projTestWS, CaseID: "case_a", FindingID: "fnd_a2", Fingerprint: "fp_a2", RuleID: "rule_a2", Category: models.CategoryRuntime, Active: true},
			},
			"case_b": {
				{WorkspaceID: projTestWS, CaseID: "case_b", FindingID: "fnd_b1", Fingerprint: "fp_b1", RuleID: "rule_b1", Category: models.CategoryCVE, Active: true},
			},
		},
		findings: map[string]models.Finding{
			"fnd_a1":               {ID: "fnd_a1", WorkspaceID: projTestWS, HostID: "host_a", Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen},
			"fnd_a2":               {ID: "fnd_a2", WorkspaceID: projTestWS, HostID: "host_a", Category: models.CategoryRuntime, Severity: models.SeverityHigh, Status: models.FindingStatusOpen},
			"fnd_b1":               {ID: "fnd_b1", WorkspaceID: projTestWS, HostID: "host_b", Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen},
			"fnd_fallback_ok":      {ID: "fnd_fallback_ok", WorkspaceID: projTestWS, HostID: "host_a", Category: models.CategoryCVE, Severity: models.SeverityMedium, Status: models.FindingStatusOpen},
			"fnd_fallback_runtime": {ID: "fnd_fallback_runtime", WorkspaceID: projTestWS, HostID: "host_a", Category: models.CategoryRuntime, Severity: models.SeverityMedium, Status: models.FindingStatusOpen},
		},
		changes: map[string]models.CaseChange{
			"chg_a": {
				WorkspaceID: projTestWS,
				ID:          "chg_a",
				CaseID:      "case_a",
				PredicatesJSON: projTestFrozenSetJSON(
					models.FrozenPredicate{ID: "p_ok", FindingID: "fnd_a1", RuleID: "rule_a1"},
					models.FrozenPredicate{ID: "p_hidden", FindingID: "fnd_a2", RuleID: "rule_a2"},
					models.FrozenPredicate{ID: "p_fallback", FindingID: "fnd_fallback_ok", RuleID: "rule_fallback"},
					models.FrozenPredicate{ID: "p_fallback_hidden", FindingID: "fnd_fallback_runtime", RuleID: "rule_fallback_runtime"},
					models.FrozenPredicate{ID: "p_fallback_missing", FindingID: "fnd_absent", RuleID: "rule_absent"},
				),
			},
			"chg_b": {
				WorkspaceID:    projTestWS,
				ID:             "chg_b",
				CaseID:         "case_b",
				PredicatesJSON: projTestFrozenSetJSON(models.FrozenPredicate{ID: "p_b", FindingID: "fnd_b1", RuleID: "rule_b1"}),
			},
			"chg_invalid": {
				WorkspaceID:    projTestWS,
				ID:             "chg_invalid",
				CaseID:         "case_b",
				PredicatesJSON: "not json",
			},
		},
	}
	proofs := []models.CaseProof{
		{ID: "proof_a1", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_ok")},
		{ID: "proof_b1", CaseID: "case_b", ChangeID: "chg_b", PayloadJSON: projTestPayloadJSON("p_b")},
		{ID: "proof_a2", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_ok"), ClosureFindingsJSON: projTestClosureJSON(models.CategoryCVE)},
		{ID: "proof_fallback", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_fallback")},
		{ID: "proof_closure_hidden", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_ok"), ClosureFindingsJSON: projTestClosureJSON(models.CategoryRuntime)},
		{ID: "proof_hidden_pred", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_hidden")},
		{ID: "proof_fallback_hidden", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_fallback_hidden")},
		{ID: "proof_fallback_missing", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_fallback_missing")},
		{ID: "proof_missing_pred", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON("p_not_in_change")},
		{ID: "proof_invalid_payload", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: "{"},
		{ID: "proof_empty_preds", CaseID: "case_a", ChangeID: "chg_a", PayloadJSON: projTestPayloadJSON()},
		{ID: "proof_missing_change", CaseID: "case_a", ChangeID: "chg_absent", PayloadJSON: projTestPayloadJSON("p_ok")},
		{ID: "proof_missing_change_closure", CaseID: "case_a", ChangeID: "chg_absent", PayloadJSON: projTestPayloadJSON("p_ok"), ClosureFindingsJSON: projTestClosureJSON(models.CategoryCVE)},
		{ID: "proof_invalid_change", CaseID: "case_b", ChangeID: "chg_invalid", PayloadJSON: projTestPayloadJSON("p_b")},
	}

	pAuth := projTestPrincipal(models.PermComplianceExport, models.PermFindingsRead)
	got, err := AuthorizedProofs(ctx, st, pAuth, proofs)
	if err != nil {
		t.Fatalf("AuthorizedProofs: %v", err)
	}
	if st.totalCalls != 3 {
		t.Fatalf("AuthorizedProofs store calls = %v (total %d), want 3", st.calls, st.totalCalls)
	}
	wantCalls := map[string]int{
		"GetCaseChangesByIDs":       1,
		"ListCaseFindingsByCaseIDs": 1,
		"GetFindingsByIDs":          1,
	}
	if !reflect.DeepEqual(st.calls, wantCalls) {
		t.Fatalf("AuthorizedProofs calls = %v, want %v", st.calls, wantCalls)
	}
	if !reflect.DeepEqual(st.lastFindingIDs, []string{"fnd_fallback_ok", "fnd_fallback_runtime", "fnd_absent"}) {
		t.Fatalf("AuthorizedProofs fallback IDs = %v", st.lastFindingIDs)
	}

	expectedIDs := []string{
		"proof_a1",
		"proof_b1",
		"proof_a2",
		"proof_fallback",
		"proof_missing_change_closure",
	}
	gotIDs := make([]string, 0, len(got))
	for _, pr := range got {
		gotIDs = append(gotIDs, pr.ID)
	}
	if !reflect.DeepEqual(gotIDs, expectedIDs) {
		t.Fatalf("AuthorizedProofs IDs = %v, want %v", gotIDs, expectedIDs)
	}

	manual := make([]models.CaseProof, 0, len(proofs))
	for _, pr := range proofs {
		ok, err := ProofAuthorizedForPrincipal(ctx, st, pAuth, pr, nil)
		if err != nil {
			t.Fatalf("ProofAuthorizedForPrincipal(%s): %v", pr.ID, err)
		}
		if ok {
			manual = append(manual, pr)
		}
	}
	manualIDs := make([]string, 0, len(manual))
	for _, pr := range manual {
		manualIDs = append(manualIDs, pr.ID)
	}
	if !reflect.DeepEqual(gotIDs, manualIDs) {
		t.Fatalf("AuthorizedProofs = %v, ProofAuthorizedForPrincipal = %v", gotIDs, manualIDs)
	}

	st.resetCalls()
	noExport, err := AuthorizedProofs(ctx, st, projTestPrincipal(models.PermFindingsRead), proofs)
	if err != nil || len(noExport) != 0 || st.totalCalls != 0 {
		t.Fatalf("AuthorizedProofs without export = %v, %v calls %v", noExport, err, st.calls)
	}
	pToken := &auth.Principal{Kind: auth.PrincipalAgent, WorkspaceID: projTestWS, CaseBinding: &models.CaseBinding{CaseID: "case_a"}}
	tokenProofs, err := AuthorizedProofs(ctx, st, pToken, proofs)
	if err != nil || len(tokenProofs) != 0 || st.totalCalls != 0 {
		t.Fatalf("AuthorizedProofs token = %v, %v calls %v", tokenProofs, err, st.calls)
	}
	nilStoreProofs, err := AuthorizedProofs(ctx, nil, pAuth, proofs)
	if err != nil || len(nilStoreProofs) != 0 {
		t.Fatalf("AuthorizedProofs nil store = %v, %v", nilStoreProofs, err)
	}
	nilPrincipalProofs, err := AuthorizedProofs(ctx, st, nil, proofs)
	if err != nil || len(nilPrincipalProofs) != 0 || st.totalCalls != 0 {
		t.Fatalf("AuthorizedProofs nil principal = %v, %v calls %v", nilPrincipalProofs, err, st.calls)
	}

	errorCases := []struct {
		name   string
		method string
		err    string
		proofs []models.CaseProof
	}{
		{name: "changes", method: "GetCaseChangesByIDs", err: "changes boom", proofs: []models.CaseProof{proofs[0]}},
		{name: "links", method: "ListCaseFindingsByCaseIDs", err: "links boom", proofs: []models.CaseProof{proofs[0]}},
		{name: "fallback findings", method: "GetFindingsByIDs", err: "findings boom", proofs: []models.CaseProof{proofs[3]}},
	}
	for _, tc := range errorCases {
		st.resetCalls()
		st.failMethod = tc.method
		st.failErr = errors.New(tc.err)
		_, err := AuthorizedProofs(ctx, st, pAuth, tc.proofs)
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Fatalf("AuthorizedProofs %s error = %v", tc.name, err)
		}
	}
	st.failMethod = ""
	st.failErr = nil
}

func TestProjectionEmptyFindingCategoryDoesNotFallBackToLinkCategory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := models.Case{WorkspaceID: projTestWS, ID: "case_empty_cat", HostID: "host_empty_cat"}
	link := models.CaseFinding{
		WorkspaceID: projTestWS, CaseID: c.ID, FindingID: "fnd_empty_cat",
		Fingerprint: "fp_empty_cat", RuleID: "rule_empty_cat",
		Category: models.CategoryCVE, Active: true,
	}
	st := &projTestStore{
		cases: map[string]models.Case{c.ID: c},
		links: map[string][]models.CaseFinding{c.ID: {link}},
		findings: map[string]models.Finding{
			link.FindingID: {
				ID:          link.FindingID,
				WorkspaceID: projTestWS,
				HostID:      c.HostID,
				Fingerprint: link.Fingerprint,
				RuleID:      link.RuleID,
				Category:    "",
				Severity:    models.SeverityHigh,
				Status:      models.FindingStatusOpen,
			},
		},
		changes: map[string]models.CaseChange{},
	}
	p := projTestPrincipal(models.PermFindingsRead)

	projected, err := ProjectCaseForPrincipal(ctx, st, p, c)
	if err != nil {
		t.Fatalf("ProjectCaseForPrincipal: %v", err)
	}
	if projected.Visible {
		t.Fatalf("existing finding with empty category was visible: %+v", projected)
	}

	rows, err := st.ListCaseFindingCategories(ctx, projTestWS, []string{c.ID})
	if err != nil {
		t.Fatalf("ListCaseFindingCategories: %v", err)
	}
	if len(rows[c.ID]) != 1 || !rows[c.ID][0].FindingExists ||
		rows[c.ID][0].FindingCategory != "" || rows[c.ID][0].LinkCategory != models.CategoryCVE {
		t.Fatalf("category rows = %+v, want existing finding with empty category and CVE link", rows[c.ID])
	}

	visible, err := VisibleCaseIDsForPrincipal(ctx, st, p, []models.Case{c})
	if err != nil {
		t.Fatalf("VisibleCaseIDsForPrincipal: %v", err)
	}
	if visible[c.ID] {
		t.Fatalf("existing finding with empty category leaked in VisibleCaseIDsForPrincipal: %v", visible)
	}
}
