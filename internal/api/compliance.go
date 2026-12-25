package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) loadComplianceContext(ctx context.Context, workspaceID string, tagFilter map[string]string) ([]models.Host, map[string]*models.Snapshot, []models.Finding, models.Policy, error) {
	hosts, err := s.store.ListHosts(ctx, workspaceID)
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	hosts = filterHostsByTags(hosts, tagFilter)
	latest, err := s.latestSnapshotProjections(ctx, workspaceID, hosts, store.SnapshotProjectionCompliance)
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	var findings []models.Finding
	if len(tagFilter) == 0 || len(hosts) > 0 {
		filter := store.FindingFilter{Tags: tagFilter}
		if len(tagFilter) > 0 {
			filter.HostIDs = make([]string, len(hosts))
			for i := range hosts {
				filter.HostIDs[i] = hosts[i].ID
			}
		}
		findings, err = s.store.ListFindings(ctx, workspaceID, filter)
		if err != nil {
			return nil, nil, nil, models.Policy{}, err
		}
	}
	loaded, err := s.loadWorkspacePolicy(ctx, workspaceID)
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	return hosts, latest, findings, *loaded, nil
}

type complianceSummaryResponse struct {
	models.ComplianceSummary
	SLASchedule models.SLAPolicy `json:"sla_schedule"`
	CustomSLAs  bool             `json:"custom_slas,omitempty"`
}

func (s *Server) handleComplianceSummary(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	hosts, latest, findings, policy, err := s.loadComplianceContext(r.Context(), p.WorkspaceID, tagFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	summary := compliance.BuildSummary(hosts, latest, findings, policy, time.Now().UTC(), s.isKEV)
	writeJSON(w, http.StatusOK, complianceSummaryResponse{ComplianceSummary: summary, SLASchedule: notification.EffectiveSLAPolicy(&policy), CustomSLAs: notification.HasCustomSLAPolicy(&policy)})
}

func parsePOAMColumns(r *http.Request) ([]string, error) {
	values := r.URL.Query()["columns"]
	if len(values) == 0 {
		return nil, nil
	}
	columns := make([]string, 0, len(values))
	for _, value := range values {
		columns = append(columns, strings.Split(value, ",")...)
	}
	return compliance.ValidatePOAMColumns(columns)
}

func (s *Server) handleCompliancePOAMCSV(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	includeVerified := includeVerifiedFlag(r)
	if includeVerified && !requireVerifiedClosurePermissions(w, p) {
		return
	}
	columns, err := parsePOAMColumns(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	policy, err := s.loadWorkspacePolicy(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	hosts, err := s.store.ListHosts(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	hosts = filterHostsByTags(hosts, tagFilter)
	findings, err := s.store.ListFindings(r.Context(), p.WorkspaceID, store.FindingFilter{Tags: tagFilter})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	now := time.Now().UTC()
	if includeVerified {
		findings = auth.FilterFindings(findings, auth.HostDetailProjectionFor(p))
		closures, err := s.buildComplianceClosures(r.Context(), p, hosts, policy)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load compliance data")
			return
		}
		rows := compliance.BuildPOAMRowsWithClosuresAndPolicy(hosts, findings, closures, policy, now, s.isKEV)
		var buf bytes.Buffer
		if err := compliance.RenderPOAMCSVWithClosuresAndColumns(&buf, rows, columns); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to render POA&M")
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="vulnfrog-poam.csv"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
		return
	}
	rows := compliance.BuildPOAMRowsWithPolicy(hosts, findings, policy, now, s.isKEV)
	var buf bytes.Buffer
	if err := compliance.RenderPOAMCSVWithColumns(&buf, rows, columns); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render POA&M")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vulnfrog-poam.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func includeVerifiedFlag(r *http.Request) bool {
	raw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("include_verified")))
	return raw == "true" || raw == "1"
}

func requireVerifiedClosurePermissions(w http.ResponseWriter, p *auth.Principal) bool {
	if !p.HasPermission(models.PermComplianceExport) {
		writeError(w, http.StatusForbidden, "forbidden: missing permission "+models.PermComplianceExport)
		return false
	}
	if !p.HasPermission(models.PermFindingsRead) {
		writeError(w, http.StatusForbidden, "forbidden: missing permission "+models.PermFindingsRead)
		return false
	}
	return true
}

func listAllWorkspaceVerifiedProofs(ctx context.Context, st store.Store, workspaceID string) ([]models.CaseProof, error) {
	const pageSize = 500
	out := make([]models.CaseProof, 0)
	var afterVerifiedMs int64
	afterID := ""
	for {
		page, err := st.ListWorkspaceVerifiedProofsPage(ctx, workspaceID, afterVerifiedMs, afterID, pageSize)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			return out, nil
		}
		out = append(out, page...)
		last := page[len(page)-1]
		afterVerifiedMs = last.VerifiedMs
		afterID = last.ID
	}
}

func BuildComplianceClosures(ctx context.Context, st store.Store, p *auth.Principal, hosts []models.Host, policy *models.Policy, isKEV func(string) bool) ([]compliance.VerifiedClosure, error) {
	proofs, err := listAllWorkspaceVerifiedProofs(ctx, st, p.WorkspaceID)
	if err != nil {
		return nil, err
	}
	if len(proofs) == 0 {
		return nil, nil
	}
	hostByID := make(map[string]models.Host, len(hosts))
	for _, host := range hosts {
		hostByID[host.ID] = host
	}
	proj := auth.HostDetailProjectionFor(p)
	caseCache := map[string]*models.Case{}
	changeCache := map[string]*models.CaseChange{}
	findingCache := map[string]*models.Finding{}
	now := time.Now().UTC()
	out := make([]compliance.VerifiedClosure, 0, len(proofs))
	appendClosure := func(c models.Case, host models.Host, hostname string, pr models.CaseProof, ch *models.CaseChange, f models.Finding, verifiedAt time.Time) {
		enriched := []models.Finding{f}
		analyzer.EnrichFindingsComplianceWithPolicy(enriched, policy, now, isKEV)
		ef := enriched[0]
		var slaDueAt *time.Time
		if ef.SLADueAt != nil {
			due := ef.SLADueAt.UTC()
			slaDueAt = &due
		}
		if strings.TrimSpace(hostname) == "" {
			hostname = host.Hostname
		}
		out = append(out, compliance.VerifiedClosure{
			CaseID:              c.ID,
			HostID:              c.HostID,
			Hostname:            hostname,
			FindingID:           ef.ID,
			Fingerprint:         ef.Fingerprint,
			RuleID:              ef.RuleID,
			Category:            ef.Category,
			Title:               ef.Title,
			Description:         ef.Description,
			Severity:            ef.Severity,
			CVEIDs:              append([]string(nil), ef.CVEIDs...),
			Controls:            append([]string(nil), ef.Controls...),
			KEV:                 ef.KEV,
			FirstSeenAt:         ef.FirstSeenAt,
			SLADueAt:            slaDueAt,
			Remediation:         ef.Remediation,
			ChangeID:            pr.ChangeID,
			RepositoryRef:       ch.RepositoryRef,
			ChangeRef:           ch.ChangeRef,
			CommitDigest:        ch.CommitDigest,
			ArtifactDigest:      ch.ArtifactDigest,
			VerifiedAt:          verifiedAt,
			ProofID:             pr.ID,
			ProofPayloadHash:    "sha256:" + pr.PayloadHashHex,
			SigningKeyID:        pr.SigningKeyID,
			GovernanceEventID:   pr.GovernanceEventID,
			GovernanceSeq:       pr.GovernanceSeq,
			GovernanceEntryHash: pr.GovernanceEntryHex,
		})
	}
	for _, pr := range proofs {
		var ch *models.CaseChange
		if cached, ok := changeCache[pr.ChangeID]; ok {
			ch = cached
		} else {
			loaded, err := st.GetCaseChange(ctx, p.WorkspaceID, pr.ChangeID)
			if err == nil {
				ch = loaded
			} else if !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			changeCache[pr.ChangeID] = ch
		}
		if ch == nil || ch.CaseID != pr.CaseID || ch.ID != pr.ChangeID {
			continue
		}
		authorized, err := cases.ProofAuthorizedForPrincipal(ctx, st, p, pr, ch)
		if err != nil {
			return nil, err
		}
		if !authorized {
			continue
		}
		c, ok := caseCache[pr.CaseID]
		if !ok {
			loaded, err := st.GetCase(ctx, p.WorkspaceID, pr.CaseID)
			if errors.Is(err, store.ErrNotFound) {
				caseCache[pr.CaseID] = nil
				continue
			}
			if err != nil {
				return nil, err
			}
			c = loaded
			caseCache[pr.CaseID] = c
		}
		if c == nil {
			continue
		}
		host, ok := hostByID[c.HostID]
		if !ok {
			continue
		}
		verifiedAt := time.UnixMilli(pr.VerifiedMs).UTC()
		if pr.VerifiedMs <= 0 {
			verifiedAt = time.UnixMilli(c.UpdatedMs).UTC()
		}
		if closureFindings, ok := cases.ProofClosureFindings(pr); ok {
			for _, cf := range closureFindings {
				if strings.TrimSpace(cf.FindingID) == "" {
					continue
				}
				hostID := cf.HostID
				if hostID == "" {
					hostID = c.HostID
				}
				if hostID != c.HostID {
					continue
				}
				f := models.Finding{
					ID:          cf.FindingID,
					WorkspaceID: p.WorkspaceID,
					HostID:      hostID,
					Hostname:    cf.Hostname,
					Fingerprint: cf.Fingerprint,
					RuleID:      cf.RuleID,
					Category:    cf.Category,
					Title:       cf.Title,
					Severity:    cf.Severity,
					CVEIDs:      append([]string(nil), cf.CVEs...),
					FirstSeenAt: cf.FirstSeenAt,
					LastSeenAt:  cf.FirstSeenAt,
					Status:      models.FindingStatusResolved,
				}
				if len(auth.FilterFindings([]models.Finding{f}, proj)) == 0 {
					continue
				}
				appendClosure(*c, host, cf.Hostname, pr, ch, f, verifiedAt)
			}
			continue
		}
		findingIDs := proofClosureFindingIDs(pr, ch)
		if len(findingIDs) == 0 {
			continue
		}
		for _, findingID := range findingIDs {
			f := findingCache[findingID]
			if f == nil {
				loaded, err := st.GetFinding(ctx, p.WorkspaceID, findingID)
				if errors.Is(err, store.ErrNotFound) {
					findingCache[findingID] = nil
					continue
				}
				if err != nil {
					return nil, err
				}
				f = loaded
				findingCache[findingID] = f
			}
			if f == nil || f.WorkspaceID != p.WorkspaceID || f.HostID != c.HostID {
				continue
			}
			if len(auth.FilterFindings([]models.Finding{*f}, proj)) == 0 {
				continue
			}
			appendClosure(*c, host, "", pr, ch, *f, verifiedAt)
		}
	}
	return out, nil
}

func (s *Server) buildComplianceClosures(ctx context.Context, p *auth.Principal, hosts []models.Host, policy *models.Policy) ([]compliance.VerifiedClosure, error) {
	return BuildComplianceClosures(ctx, s.store, p, hosts, policy, s.isKEV)
}

// proofClosureFindingIDs derives closure members from signed proof predicates matched against frozen change predicates.
func proofClosureFindingIDs(pr models.CaseProof, ch *models.CaseChange) []string {
	if ch == nil || ch.ID == "" || pr.ChangeID == "" || ch.ID != pr.ChangeID || ch.CaseID != pr.CaseID {
		return nil
	}
	var payload proof.Payload
	if err := json.Unmarshal([]byte(pr.PayloadJSON), &payload); err != nil {
		return nil
	}
	if payload.ChangeID != pr.ChangeID || payload.CaseID != pr.CaseID || payload.WorkspaceID != pr.WorkspaceID || payload.Result != "passed" {
		return nil
	}
	if payload.MemberHash != "sha256:"+hex.EncodeToString(pr.MemberHash) {
		return nil
	}
	if len(ch.BaselineMemberHash) == 32 && hex.EncodeToString(ch.BaselineMemberHash) != hex.EncodeToString(pr.MemberHash) {
		return nil
	}
	if strings.TrimSpace(ch.PredicatesJSON) == "" {
		return nil
	}
	var set models.FrozenPredicateSet
	if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
		return nil
	}
	byID := make(map[string]models.FrozenPredicate, len(set.Predicates))
	for _, pred := range set.Predicates {
		byID[pred.ID] = pred
	}
	seen := make(map[string]struct{}, len(payload.Predicates))
	out := make([]string, 0, len(payload.Predicates))
	for _, pred := range payload.Predicates {
		frozen, ok := byID[pred.ID]
		if !ok {
			continue
		}
		if frozen.Family != "" && pred.Family != "" && frozen.Family != pred.Family {
			continue
		}
		findingID := strings.TrimSpace(frozen.FindingID)
		if findingID == "" {
			continue
		}
		if _, dup := seen[findingID]; dup {
			continue
		}
		seen[findingID] = struct{}{}
		out = append(out, findingID)
	}
	return out
}

func (s *Server) handleComplianceOSCAL(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
		return
	}
	includeVerified := includeVerifiedFlag(r)
	if includeVerified && !requireVerifiedClosurePermissions(w, p) {
		return
	}
	hosts, latest, findings, policy, err := s.loadComplianceContext(r.Context(), p.WorkspaceID, tagFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load compliance data")
		return
	}
	now := time.Now().UTC()
	var data []byte
	if includeVerified {
		findings = auth.FilterFindings(findings, auth.HostDetailProjectionFor(p))
		closures, err := s.buildComplianceClosures(r.Context(), p, hosts, &policy)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load compliance data")
			return
		}
		data, err = compliance.BuildOSCALAssessmentResultsWithClosures(hosts, latest, findings, closures, policy, now, s.isKEV)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to render OSCAL")
			return
		}
	} else {
		data, err = compliance.BuildOSCALAssessmentResults(hosts, latest, findings, policy, now, s.isKEV)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to render OSCAL")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="vulnfrog-oscal-assessment-results.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
