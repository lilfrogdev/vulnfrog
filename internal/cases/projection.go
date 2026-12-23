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
	if st == nil || p == nil {
		return ProjectedCase{}, nil
	}
	if p.IsCaseToken() {
		if p.CaseBinding == nil || p.CaseBinding.CaseID != c.ID {
			return ProjectedCase{}, nil
		}
		return projectBoundCaseToken(ctx, st, p.WorkspaceID, c)
	}
	links, err := st.ListCaseFindings(ctx, p.WorkspaceID, c.ID, false)
	if err != nil {
		return ProjectedCase{}, err
	}
	if len(links) == 0 {
		if !p.HasPermission(models.PermFindingsRead) && !p.HasPermission(models.PermComplianceExport) {
			return ProjectedCase{}, nil
		}
		return ProjectedCase{
			Case:              c,
			Visible:           true,
			AllMembersVisible: true,
			VisibleFindingIDs: map[string]struct{}{},
		}, nil
	}

	proj := auth.HostDetailProjectionFor(p)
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
		finding, err := st.GetFinding(ctx, p.WorkspaceID, fid)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return ProjectedCase{}, err
		}
		candidate := models.Finding{
			ID:          fid,
			WorkspaceID: p.WorkspaceID,
			HostID:      c.HostID,
			Fingerprint: link.Fingerprint,
			RuleID:      link.RuleID,
			Category:    link.Category,
		}
		if finding != nil {
			candidate = *finding
		}
		if len(auth.FilterFindings([]models.Finding{candidate}, proj)) == 0 {
			allVisible = false
			continue
		}
		visibleIDs[fid] = struct{}{}
		if link.Active {
			if finding != nil {
				visibleActive = append(visibleActive, *finding)
			} else {
				visibleActive = append(visibleActive, candidate)
			}
		} else if finding != nil {
			visibleHistorical = append(visibleHistorical, *finding)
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
		return ProjectedCase{}, nil
	}

	projected := c
	if totalActive > 0 {
		projected.Severity = maxFindingsSeverity(visibleActive)
		projected.ActiveFindingCount = len(visibleActive)
	} else {
		projected.Severity = maxFindingsSeverity(visibleHistorical)
		projected.ActiveFindingCount = 0
	}

	if !allVisible && projected.ActiveChangeID != "" {
		changes, err := st.ListCaseChanges(ctx, p.WorkspaceID, c.ID)
		if err != nil {
			return ProjectedCase{}, err
		}
		_, visibleChangeIDs := FilterChangesForPrincipal(changes, visibleIDs, false)
		if _, ok := visibleChangeIDs[projected.ActiveChangeID]; !ok {
			projected.ActiveChangeID = ""
		}
	}

	return ProjectedCase{
		Case:              projected,
		Visible:           true,
		AllMembersVisible: allVisible,
		VisibleActive:     visibleActive,
		VisibleHistorical: visibleHistorical,
		VisibleFindingIDs: visibleIDs,
	}, nil
}

func projectBoundCaseToken(ctx context.Context, st store.Store, workspaceID string, c models.Case) (ProjectedCase, error) {
	links, err := st.ListCaseFindings(ctx, workspaceID, c.ID, false)
	if err != nil {
		return ProjectedCase{}, err
	}
	active := make([]models.Finding, 0, len(links))
	historical := make([]models.Finding, 0, len(links))
	ids := make(map[string]struct{}, len(links))
	for _, link := range links {
		fid := strings.TrimSpace(link.FindingID)
		if fid == "" {
			continue
		}
		ids[fid] = struct{}{}
		finding, err := st.GetFinding(ctx, workspaceID, fid)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return ProjectedCase{}, err
		}
		if finding == nil {
			continue
		}
		if link.Active {
			active = append(active, *finding)
		} else {
			historical = append(historical, *finding)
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
	}, nil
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
