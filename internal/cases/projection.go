package cases

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type ProjectedCase struct {
	Case              models.Case
	Visible           bool
	AllMembersVisible bool
	VisibleActive     []models.Finding
	VisibleHistorical []models.Finding
	VisibleFindingIDs map[string]struct{}
}

func ProjectCaseForPrincipal(ctx context.Context, st store.Store, p *auth.Principal, c models.Case) (ProjectedCase, error) {
	projected, err := ProjectCasesForPrincipal(ctx, st, p, []models.Case{c})
	if err != nil {
		return ProjectedCase{}, err
	}
	if len(projected) == 0 {
		return ProjectedCase{}, nil
	}
	return projected[0], nil
}

func ProjectCasesForPrincipal(ctx context.Context, st store.Store, p *auth.Principal, caseList []models.Case) ([]ProjectedCase, error) {
	out := make([]ProjectedCase, len(caseList))
	if st == nil || p == nil || len(caseList) == 0 {
		return out, nil
	}
	if p.IsCaseToken() {
		boundIdx := make([]int, 0, len(caseList))
		boundIDs := make([]string, 0, len(caseList))
		seenCase := make(map[string]struct{}, len(caseList))
		for i, c := range caseList {
			if p.CaseBinding == nil || p.CaseBinding.CaseID != c.ID {
				continue
			}
			boundIdx = append(boundIdx, i)
			if _, ok := seenCase[c.ID]; !ok {
				seenCase[c.ID] = struct{}{}
				boundIDs = append(boundIDs, c.ID)
			}
		}
		if len(boundIdx) == 0 {
			return out, nil
		}
		linksByCase, err := st.ListCaseFindingsByCaseIDs(ctx, p.WorkspaceID, boundIDs, false)
		if err != nil {
			return nil, err
		}
		findingIDs := collectLinkFindingIDs(boundIDs, linksByCase)
		findingsByID := map[string]models.Finding{}
		if len(findingIDs) > 0 {
			findingsByID, err = st.GetFindingsByIDs(ctx, p.WorkspaceID, findingIDs)
			if err != nil {
				return nil, err
			}
		}
		for _, idx := range boundIdx {
			c := caseList[idx]
			out[idx] = projectBoundCaseTokenFromLoaded(c, linksByCase[c.ID], findingsByID)
		}
		return out, nil
	}

	caseIDs := make([]string, 0, len(caseList))
	seenCase := make(map[string]struct{}, len(caseList))
	for _, c := range caseList {
		if _, ok := seenCase[c.ID]; ok {
			continue
		}
		seenCase[c.ID] = struct{}{}
		caseIDs = append(caseIDs, c.ID)
	}
	linksByCase := map[string][]models.CaseFinding{}
	var err error
	if len(caseIDs) > 0 {
		linksByCase, err = st.ListCaseFindingsByCaseIDs(ctx, p.WorkspaceID, caseIDs, false)
		if err != nil {
			return nil, err
		}
	}
	findingIDs := collectLinkFindingIDs(caseIDs, linksByCase)
	findingsByID := map[string]models.Finding{}
	if len(findingIDs) > 0 {
		findingsByID, err = st.GetFindingsByIDs(ctx, p.WorkspaceID, findingIDs)
		if err != nil {
			return nil, err
		}
	}
	proj := auth.HostDetailProjectionFor(p)
	needChange := make([]int, 0)
	changeIDs := make([]string, 0)
	seenChange := make(map[string]struct{})
	for i, c := range caseList {
		projected, checkChange := projectCaseFromLoaded(p, proj, c, linksByCase[c.ID], findingsByID)
		out[i] = projected
		if !checkChange {
			continue
		}
		needChange = append(needChange, i)
		changeID := projected.Case.ActiveChangeID
		if _, ok := seenChange[changeID]; !ok {
			seenChange[changeID] = struct{}{}
			changeIDs = append(changeIDs, changeID)
		}
	}
	if len(changeIDs) == 0 {
		return out, nil
	}
	changesByID, err := st.GetCaseChangesByIDs(ctx, p.WorkspaceID, changeIDs)
	if err != nil {
		return nil, err
	}
	for _, i := range needChange {
		projected := out[i]
		activeChangeID := projected.Case.ActiveChangeID
		ch, ok := changesByID[activeChangeID]
		if !ok || ch.CaseID != projected.Case.ID {
			projected.Case.ActiveChangeID = ""
			out[i] = projected
			continue
		}
		_, visibleChangeIDs := FilterChangesForPrincipal([]models.CaseChange{ch}, projected.VisibleFindingIDs, false)
		if _, ok := visibleChangeIDs[activeChangeID]; !ok {
			projected.Case.ActiveChangeID = ""
		}
		out[i] = projected
	}
	return out, nil
}

func collectLinkFindingIDs(caseIDs []string, linksByCase map[string][]models.CaseFinding) []string {
	ids := make([]string, 0)
	seen := make(map[string]struct{})
	for _, caseID := range caseIDs {
		for _, link := range linksByCase[caseID] {
			fid := strings.TrimSpace(link.FindingID)
			if fid == "" {
				continue
			}
			if _, ok := seen[fid]; ok {
				continue
			}
			seen[fid] = struct{}{}
			ids = append(ids, fid)
		}
	}
	return ids
}

func projectCaseFromLoaded(p *auth.Principal, proj auth.HostDetailProjection, c models.Case, links []models.CaseFinding, findingsByID map[string]models.Finding) (ProjectedCase, bool) {
	if p == nil {
		return ProjectedCase{}, false
	}
	if len(links) == 0 {
		if !p.HasPermission(models.PermFindingsRead) && !p.HasPermission(models.PermComplianceExport) {
			return ProjectedCase{}, false
		}
		return ProjectedCase{
			Case:              c,
			Visible:           true,
			AllMembersVisible: true,
			VisibleFindingIDs: map[string]struct{}{},
		}, false
	}

	visibleActive := make([]models.Finding, 0, len(links))
	visibleHistorical := make([]models.Finding, 0, len(links))
	visibleIDs := make(map[string]struct{}, len(links))
	totalActive := 0
	allVisible := true
	seen := make(map[string]struct{}, len(links))

	for _, link := range links {
		fid := strings.TrimSpace(link.FindingID)
		if fid == "" {
			continue
		}
		if _, dup := seen[fid]; dup {
			continue
		}
		seen[fid] = struct{}{}
		if link.Active {
			totalActive++
		}
		candidate := models.Finding{
			ID:          fid,
			WorkspaceID: p.WorkspaceID,
			HostID:      c.HostID,
			Fingerprint: link.Fingerprint,
			RuleID:      link.RuleID,
			Category:    link.Category,
		}
		if finding, ok := findingsByID[fid]; ok {
			candidate = finding
		}
		if len(auth.FilterFindings([]models.Finding{candidate}, proj)) == 0 {
			allVisible = false
			continue
		}
		visibleIDs[fid] = struct{}{}
		if link.Active {
			visibleActive = append(visibleActive, candidate)
		} else {
			visibleHistorical = append(visibleHistorical, candidate)
		}
	}

	var visible bool
	if totalActive > 0 {
		visible = len(visibleActive) > 0
	} else {
		visible = len(visibleHistorical) > 0
	}
	if !visible {
		return ProjectedCase{}, false
	}

	projected := c
	if totalActive > 0 {
		projected.Severity = maxFindingsSeverity(visibleActive)
		projected.ActiveFindingCount = len(visibleActive)
	} else {
		projected.Severity = maxFindingsSeverity(visibleHistorical)
		projected.ActiveFindingCount = 0
	}

	needChangeCheck := !allVisible && projected.ActiveChangeID != ""
	return ProjectedCase{
		Case:              projected,
		Visible:           true,
		AllMembersVisible: allVisible,
		VisibleActive:     visibleActive,
		VisibleHistorical: visibleHistorical,
		VisibleFindingIDs: visibleIDs,
	}, needChangeCheck
}

func projectBoundCaseTokenFromLoaded(c models.Case, links []models.CaseFinding, findingsByID map[string]models.Finding) ProjectedCase {
	active := make([]models.Finding, 0, len(links))
	historical := make([]models.Finding, 0, len(links))
	ids := make(map[string]struct{}, len(links))
	for _, link := range links {
		fid := strings.TrimSpace(link.FindingID)
		if fid == "" {
			continue
		}
		ids[fid] = struct{}{}
		finding, ok := findingsByID[fid]
		if !ok {
			continue
		}
		if link.Active {
			active = append(active, finding)
		} else {
			historical = append(historical, finding)
		}
	}
	projected := c
	projected.ActiveFindingCount = len(active)
	return ProjectedCase{
		Case:              projected,
		Visible:           true,
		AllMembersVisible: true,
		VisibleActive:     active,
		VisibleHistorical: historical,
		VisibleFindingIDs: ids,
	}
}

func LoadProjectedCase(ctx context.Context, st store.Store, p *auth.Principal, caseID string) (ProjectedCase, bool, error) {
	if st == nil || p == nil {
		return ProjectedCase{}, false, nil
	}
	c, err := st.GetCase(ctx, p.WorkspaceID, caseID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ProjectedCase{}, false, nil
		}
		return ProjectedCase{}, false, err
	}
	if c == nil {
		return ProjectedCase{}, false, nil
	}
	projected, err := ProjectCaseForPrincipal(ctx, st, p, *c)
	if err != nil {
		return ProjectedCase{}, false, err
	}
	return projected, projected.Visible, nil
}

func VisibleCaseIDsForPrincipal(ctx context.Context, st store.Store, p *auth.Principal, caseList []models.Case) (map[string]bool, error) {
	out := make(map[string]bool)
	if st == nil || p == nil || len(caseList) == 0 {
		return out, nil
	}
	if p.IsCaseToken() {
		for _, c := range caseList {
			if p.CaseBinding != nil && p.CaseBinding.CaseID == c.ID {
				out[c.ID] = true
			}
		}
		return out, nil
	}
	caseIDs := make([]string, len(caseList))
	for i, c := range caseList {
		caseIDs[i] = c.ID
	}
	rowsByCase, err := st.ListCaseFindingCategories(ctx, p.WorkspaceID, caseIDs)
	if err != nil {
		return nil, err
	}
	proj := auth.HostDetailProjectionFor(p)
	for _, c := range caseList {
		rows := rowsByCase[c.ID]
		if len(rows) == 0 {
			if p.HasPermission(models.PermFindingsRead) || p.HasPermission(models.PermComplianceExport) {
				out[c.ID] = true
			}
			continue
		}
		seen := make(map[string]struct{}, len(rows))
		totalActive := 0
		visibleActive := 0
		visibleHistorical := 0
		for _, row := range rows {
			fid := strings.TrimSpace(row.FindingID)
			if fid == "" {
				continue
			}
			if _, dup := seen[fid]; dup {
				continue
			}
			seen[fid] = struct{}{}
			if row.Active {
				totalActive++
			}
			category := row.FindingCategory
			if !row.FindingExists {
				category = row.LinkCategory
			}
			if !auth.FindingCategoryVisible(category, proj) {
				continue
			}
			if row.Active {
				visibleActive++
			} else {
				visibleHistorical++
			}
		}
		if (totalActive > 0 && visibleActive > 0) || (totalActive == 0 && visibleHistorical > 0) {
			out[c.ID] = true
		}
	}
	return out, nil
}

func FilterChangesForPrincipal(changes []models.CaseChange, visibleFindingIDs map[string]struct{}, allMembersVisible bool) ([]models.CaseChange, map[string]struct{}) {
	out := make([]models.CaseChange, 0, len(changes))
	visibleChangeIDs := make(map[string]struct{}, len(changes))
	for _, ch := range changes {
		if allMembersVisible || strings.TrimSpace(ch.PredicatesJSON) == "" {
			out = append(out, ch)
			visibleChangeIDs[ch.ID] = struct{}{}
			continue
		}
		var set models.FrozenPredicateSet
		if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
			continue
		}
		kept := make([]models.FrozenPredicate, 0, len(set.Predicates))
		for _, pred := range set.Predicates {
			fid := strings.TrimSpace(pred.FindingID)
			if fid == "" {
				continue
			}
			if _, ok := visibleFindingIDs[fid]; ok {
				kept = append(kept, pred)
			}
		}
		if len(set.Predicates) > 0 && len(kept) == 0 {
			continue
		}
		set.Predicates = kept
		raw, err := json.Marshal(set)
		if err != nil {
			continue
		}
		copyCh := ch
		copyCh.PredicatesJSON = string(raw)
		out = append(out, copyCh)
		visibleChangeIDs[copyCh.ID] = struct{}{}
	}
	return out, visibleChangeIDs
}

func ProofClosureFindings(pr models.CaseProof) ([]models.CaseProofClosureFinding, bool) {
	raw := strings.TrimSpace(pr.ClosureFindingsJSON)
	if raw == "" || raw == "[]" {
		return nil, false
	}
	var out []models.CaseProofClosureFinding
	if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out) == 0 {
		return nil, false
	}
	return out, true
}

func ProofAuthorizedForPrincipal(ctx context.Context, st store.Store, p *auth.Principal, pr models.CaseProof, ch *models.CaseChange) (bool, error) {
	if st == nil || p == nil || p.IsCaseToken() {
		return false, nil
	}
	if !p.HasPermission(models.PermComplianceExport) || !p.HasPermission(models.PermFindingsRead) {
		return false, nil
	}
	proj := auth.HostDetailProjectionFor(p)

	checkedAny := false
	if closures, ok := ProofClosureFindings(pr); ok {
		for _, cf := range closures {
			checkedAny = true
			probe := models.Finding{
				ID:       cf.FindingID,
				RuleID:   cf.RuleID,
				Category: cf.Category,
			}
			if len(auth.FilterFindings([]models.Finding{probe}, proj)) == 0 {
				return false, nil
			}
		}
	}

	var payload proof.Payload
	if err := json.Unmarshal([]byte(pr.PayloadJSON), &payload); err != nil || len(payload.Predicates) == 0 {
		return false, nil
	}
	if ch == nil && pr.ChangeID != "" {
		loaded, err := st.GetCaseChange(ctx, p.WorkspaceID, pr.ChangeID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
		ch = loaded
	}
	links, err := st.ListCaseFindings(ctx, p.WorkspaceID, pr.CaseID, false)
	if err != nil {
		return false, err
	}
	linkByID := make(map[string]models.CaseFinding, len(links))
	for _, l := range links {
		linkByID[l.FindingID] = l
	}
	if ch != nil && strings.TrimSpace(ch.PredicatesJSON) != "" {
		var set models.FrozenPredicateSet
		if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
			return false, nil
		}
		predByID := make(map[string]models.FrozenPredicate, len(set.Predicates))
		for _, pred := range set.Predicates {
			predByID[pred.ID] = pred
		}
		for _, pred := range payload.Predicates {
			frozen, ok := predByID[pred.ID]
			if !ok {
				return false, nil
			}
			fid := strings.TrimSpace(frozen.FindingID)
			if fid == "" {
				continue
			}
			checkedAny = true
			probe := models.Finding{ID: fid, RuleID: frozen.RuleID}
			if link, ok := linkByID[fid]; ok {
				probe.Category = link.Category
				if probe.RuleID == "" {
					probe.RuleID = link.RuleID
				}
			} else if f, ferr := st.GetFinding(ctx, p.WorkspaceID, fid); ferr == nil && f != nil {
				probe = *f
			} else if ferr != nil && !errors.Is(ferr, store.ErrNotFound) {
				return false, ferr
			} else {
				return false, nil
			}
			if len(auth.FilterFindings([]models.Finding{probe}, proj)) == 0 {
				return false, nil
			}
		}
	}
	return checkedAny, nil
}

func AuthorizedProofs(ctx context.Context, st store.Store, p *auth.Principal, proofs []models.CaseProof) ([]models.CaseProof, error) {
	out := make([]models.CaseProof, 0, len(proofs))
	if st == nil || p == nil || p.IsCaseToken() {
		return out, nil
	}
	if !p.HasPermission(models.PermComplianceExport) || !p.HasPermission(models.PermFindingsRead) {
		return out, nil
	}
	proj := auth.HostDetailProjectionFor(p)

	type pendingProof struct {
		pr         models.CaseProof
		payload    proof.Payload
		checkedAny bool
	}
	pending := make([]pendingProof, 0, len(proofs))
	for _, pr := range proofs {
		checkedAny := false
		denied := false
		if closures, ok := ProofClosureFindings(pr); ok {
			for _, cf := range closures {
				checkedAny = true
				probe := models.Finding{
					ID:       cf.FindingID,
					RuleID:   cf.RuleID,
					Category: cf.Category,
				}
				if len(auth.FilterFindings([]models.Finding{probe}, proj)) == 0 {
					denied = true
					break
				}
			}
		}
		if denied {
			continue
		}
		var payload proof.Payload
		if err := json.Unmarshal([]byte(pr.PayloadJSON), &payload); err != nil || len(payload.Predicates) == 0 {
			continue
		}
		pending = append(pending, pendingProof{pr: pr, payload: payload, checkedAny: checkedAny})
	}
	if len(pending) == 0 {
		return out, nil
	}

	changeIDs := make([]string, 0)
	seenChange := make(map[string]struct{})
	caseIDs := make([]string, 0)
	seenCase := make(map[string]struct{})
	for _, pp := range pending {
		if pp.pr.ChangeID != "" {
			if _, ok := seenChange[pp.pr.ChangeID]; !ok {
				seenChange[pp.pr.ChangeID] = struct{}{}
				changeIDs = append(changeIDs, pp.pr.ChangeID)
			}
		}
		if _, ok := seenCase[pp.pr.CaseID]; !ok {
			seenCase[pp.pr.CaseID] = struct{}{}
			caseIDs = append(caseIDs, pp.pr.CaseID)
		}
	}
	changesByID := map[string]models.CaseChange{}
	var err error
	if len(changeIDs) > 0 {
		changesByID, err = st.GetCaseChangesByIDs(ctx, p.WorkspaceID, changeIDs)
		if err != nil {
			return nil, err
		}
	}
	linksByCase, err := st.ListCaseFindingsByCaseIDs(ctx, p.WorkspaceID, caseIDs, false)
	if err != nil {
		return nil, err
	}

	linkMaps := make(map[string]map[string]models.CaseFinding, len(caseIDs))
	linkMap := func(caseID string) map[string]models.CaseFinding {
		if cached, ok := linkMaps[caseID]; ok {
			return cached
		}
		m := make(map[string]models.CaseFinding, len(linksByCase[caseID]))
		for _, l := range linksByCase[caseID] {
			m[l.FindingID] = l
		}
		linkMaps[caseID] = m
		return m
	}

	missingFindingIDs := make([]string, 0)
	seenMissing := make(map[string]struct{})
	for _, pp := range pending {
		ch := lookupProofChange(changesByID, pp.pr.ChangeID)
		if ch == nil || strings.TrimSpace(ch.PredicatesJSON) == "" {
			continue
		}
		var set models.FrozenPredicateSet
		if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
			continue
		}
		predByID := make(map[string]models.FrozenPredicate, len(set.Predicates))
		for _, pred := range set.Predicates {
			predByID[pred.ID] = pred
		}
		links := linkMap(pp.pr.CaseID)
		for _, pred := range pp.payload.Predicates {
			frozen, ok := predByID[pred.ID]
			if !ok {
				break
			}
			fid := strings.TrimSpace(frozen.FindingID)
			if fid == "" {
				continue
			}
			if _, ok := links[fid]; ok {
				continue
			}
			if _, ok := seenMissing[fid]; ok {
				continue
			}
			seenMissing[fid] = struct{}{}
			missingFindingIDs = append(missingFindingIDs, fid)
		}
	}
	findingsByID := map[string]models.Finding{}
	if len(missingFindingIDs) > 0 {
		findingsByID, err = st.GetFindingsByIDs(ctx, p.WorkspaceID, missingFindingIDs)
		if err != nil {
			return nil, err
		}
	}

	for _, pp := range pending {
		ch := lookupProofChange(changesByID, pp.pr.ChangeID)
		authorized := pp.checkedAny
		denied := false
		if ch != nil && strings.TrimSpace(ch.PredicatesJSON) != "" {
			var set models.FrozenPredicateSet
			if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
				continue
			}
			predByID := make(map[string]models.FrozenPredicate, len(set.Predicates))
			for _, pred := range set.Predicates {
				predByID[pred.ID] = pred
			}
			links := linkMap(pp.pr.CaseID)
			for _, pred := range pp.payload.Predicates {
				frozen, ok := predByID[pred.ID]
				if !ok {
					denied = true
					break
				}
				fid := strings.TrimSpace(frozen.FindingID)
				if fid == "" {
					continue
				}
				authorized = true
				probe := models.Finding{ID: fid, RuleID: frozen.RuleID}
				if link, ok := links[fid]; ok {
					probe.Category = link.Category
					if probe.RuleID == "" {
						probe.RuleID = link.RuleID
					}
				} else if f, ok := findingsByID[fid]; ok {
					probe = f
				} else {
					denied = true
					break
				}
				if len(auth.FilterFindings([]models.Finding{probe}, proj)) == 0 {
					denied = true
					break
				}
			}
		}
		if denied || !authorized {
			continue
		}
		out = append(out, pp.pr)
	}
	return out, nil
}

func lookupProofChange(changesByID map[string]models.CaseChange, changeID string) *models.CaseChange {
	if changeID == "" {
		return nil
	}
	loaded, ok := changesByID[changeID]
	if !ok {
		return nil
	}
	cp := loaded
	return &cp
}

func BuildProofEnvelope(ctx context.Context, st store.Store, workspaceID string, p models.CaseProof) (proof.OfflineEnvelope, error) {
	var receipt *proof.GovernanceReceipt
	if st != nil && p.GovernanceEventID != "" {
		entry, err := st.GetGovernanceChainEntryByEventID(ctx, workspaceID, p.GovernanceEventID)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				return proof.OfflineEnvelope{}, err
			}
		} else if entry != nil {
			receipt = &proof.GovernanceReceipt{
				PrevHash:         hex.EncodeToString(entry.PrevHash),
				EventTimeMs:      entry.EventTimeMs,
				AuditPayloadHash: hex.EncodeToString(entry.PayloadHash),
			}
		}
	}
	return proof.NewOfflineEnvelope(
		p.SigningKeyID,
		p.PayloadJSON,
		p.PayloadHashHex,
		p.SignatureB64,
		p.GovernanceSeq,
		p.GovernanceEntryHex,
		receipt,
	), nil
}

func maxFindingsSeverity(findings []models.Finding) models.Severity {
	severity := models.SeverityInfo
	maxRank := 0
	for _, f := range findings {
		if rank := models.SeverityRank(f.Severity); rank > maxRank {
			maxRank = rank
			severity = f.Severity
		}
	}
	return severity
}
