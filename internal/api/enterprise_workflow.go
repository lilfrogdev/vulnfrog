package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/vex"
)

var enterpriseOCSFTypes = []string{"finding", "case", "runtime", "compliance"}

func (s *Server) registerEnterpriseWorkflowRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/export/ocsf", s.withPerm(models.PermComplianceExport, s.handleExportOCSF))

	mux.HandleFunc("GET /api/v1/risk-acceptances", s.withPerm(models.PermFindingsRead, s.handleListRiskAcceptances))
	mux.HandleFunc("POST /api/v1/risk-acceptances", s.withPerm(models.PermFindingsSuppress, s.handleCreateRiskAcceptance))
	mux.HandleFunc("POST /api/v1/risk-acceptances/{id}/revoke", s.withPerm(models.PermFindingsSuppress, s.handleRevokeRiskAcceptance))
	mux.HandleFunc("GET /api/v1/vex/openvex.json", s.withPerm(models.PermComplianceExport, s.handleExportOpenVEX))
	mux.HandleFunc("POST /api/v1/vex/import", s.withPerm(models.PermFindingsSuppress, s.handleImportOpenVEX))
}

func (s *Server) appendGovernanceAuditEvent(ctx context.Context, event models.SecurityLogEvent, now time.Time) {
	if s.store == nil {
		return
	}
	if now.IsZero() {
		now = s.currentTime()
	}
	event.Timestamp = now
	var normEvent models.SecurityLogEvent
	params, err := s.prepareHostTokenGovernanceAudit(event, now, &normEvent)
	if err != nil {
		log.Printf("audit: prepare governance event failed: %v", err)
		return
	}
	res, err := s.store.AppendGovernanceAudit(ctx, params)
	if err != nil {
		log.Printf("audit: append governance event failed: %v", err)
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, normEvent, res)
}

func mapEnterpriseStoreError(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict")
	case errors.Is(err, store.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, store.ErrBusy):
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "database is busy")
	default:
		writeError(w, http.StatusInternalServerError, fallback)
	}
}

func parseOCSFTypes(raw []string) ([]string, error) {
	requested := make([]string, 0, len(raw))
	seen := make(map[string]struct{})
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			value := strings.ToLower(strings.TrimSpace(part))
			if value == "" {
				continue
			}
			valid := false
			for _, candidate := range enterpriseOCSFTypes {
				if value == candidate {
					valid = true
					break
				}
			}
			if !valid {
				return nil, fmt.Errorf("unsupported export type %q", value)
			}
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			requested = append(requested, value)
		}
	}
	if len(requested) == 0 {
		return append([]string(nil), enterpriseOCSFTypes...), nil
	}
	return requested, nil
}

func requestedOCSFTypesFromQuery(r *http.Request) ([]string, error) {
	query := r.URL.Query()
	raw := append([]string(nil), query["types"]...)
	raw = append(raw, query["type"]...)
	return parseOCSFTypes(raw)
}

func requireOCSFTypesReadPermissions(w http.ResponseWriter, p *auth.Principal, types []string) bool {
	for _, kind := range types {
		perm := ""
		switch kind {
		case "finding", "case":
			perm = models.PermFindingsRead
		case "runtime":
			perm = models.PermRuntimeRead
		case "compliance":
			perm = models.PermComplianceRead
		}
		if perm != "" && !p.HasPermission(perm) {
			writeError(w, http.StatusForbidden, "forbidden: missing permission "+perm)
			return false
		}
	}
	return true
}

func (s *Server) listAllCasesForExport(ctx context.Context, workspaceID string) ([]models.Case, error) {
	out := make([]models.Case, 0)
	cursor := ""
	for page := 0; page < 10000; page++ {
		items, err := s.store.ListCases(ctx, workspaceID, store.CaseFilter{Cursor: cursor, Limit: 100})
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if len(items) < 100 {
			return out, nil
		}
		cursor = items[len(items)-1].ID
	}
	return out, errors.New("case export pagination did not terminate")
}

const (
	runtimeExportPageSize  = 2000
	runtimeExportMaxEvents = 10000
)

func (s *Server) runtimeEventsForExport(ctx context.Context, workspaceID string) ([]models.RuntimeEvent, bool, bool, error) {
	if s.logStore == nil {
		return nil, false, false, nil
	}
	out := make([]models.RuntimeEvent, 0, runtimeExportPageSize)
	truncated := false
	partial := false
	cursor := ""
	for {
		limit := runtimeExportPageSize
		if remaining := runtimeExportMaxEvents - len(out); remaining < limit {
			limit = remaining
		}
		if limit <= 0 {
			truncated = true
			break
		}
		res, err := s.logStore.Query(ctx, workspaceID, models.LogQuery{Source: "ebpf", Limit: limit, Cursor: cursor})
		if err != nil {
			return nil, false, false, err
		}
		if res.Partial {
			partial = true
		}
		for _, logEvent := range res.Events {
			if len(out) >= runtimeExportMaxEvents {
				truncated = true
				break
			}
			out = append(out, ebpf.LogEventToRuntimeEvent(logEvent))
		}
		if len(out) >= runtimeExportMaxEvents && res.NextCursor != "" {
			truncated = true
			break
		}
		if res.NextCursor == "" {
			if res.Truncated {
				truncated = true
			}
			break
		}
		if res.NextCursor == cursor {
			return nil, false, false, errors.New("runtime export pagination cursor did not advance")
		}
		cursor = res.NextCursor
	}
	return out, truncated, partial, nil
}

func (s *Server) buildOCSFEvents(ctx context.Context, p *auth.Principal, types []string, now time.Time) ([]ocsf.Event, bool, bool, error) {
	proj := auth.HostDetailProjectionFor(p)
	want := make(map[string]bool, len(types))
	for _, kind := range types {
		want[kind] = true
	}
	events := make([]ocsf.Event, 0)
	truncated := false
	partial := false
	if want["finding"] && proj.CanReadFindings {
		findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{})
		if err != nil {
			return nil, false, false, err
		}
		visible := auth.FilterFindings(findings, proj)
		for _, finding := range visible {
			events = append(events, ocsf.MapFinding(finding, p.WorkspaceID, now))
		}
	}
	if want["case"] && proj.CanReadFindings {
		allCases, err := s.listAllCasesForExport(ctx, p.WorkspaceID)
		if err != nil {
			return nil, false, false, err
		}
		projected, err := cases.ProjectCasesForPrincipal(ctx, s.store, p, allCases)
		if err != nil {
			return nil, false, false, err
		}
		for _, pc := range projected {
			if !pc.Visible {
				continue
			}
			c := pc.Case
			proofs, err := s.store.ListCaseProofs(ctx, p.WorkspaceID, c.ID)
			if err != nil {
				return nil, false, false, err
			}
			authorized, err := cases.AuthorizedProofs(ctx, s.store, p, proofs)
			if err != nil {
				return nil, false, false, err
			}
			var proof *models.CaseProof
			if len(authorized) > 0 {
				first := authorized[0]
				proof = &first
			}
			events = append(events, ocsf.MapCase(c, proof, p.WorkspaceID))
		}
	}
	if want["runtime"] && proj.CanReadRuntime {
		runtimeEvents, runtimeTruncated, runtimePartial, err := s.runtimeEventsForExport(ctx, p.WorkspaceID)
		if err != nil {
			return nil, false, false, err
		}
		truncated = truncated || runtimeTruncated
		partial = partial || runtimePartial
		for _, re := range runtimeEvents {
			events = append(events, ocsf.MapRuntimeEvent(re, p.WorkspaceID))
		}
	}
	if want["compliance"] && proj.CanReadCompliance {
		hosts, latest, findings, policy, err := s.loadComplianceContext(ctx, p.WorkspaceID, nil)
		if err != nil {
			return nil, false, false, err
		}
		findings = auth.FilterFindings(findings, proj)
		summary := compliance.BuildSummary(hosts, latest, findings, policy, now, s.isKEV)
		for _, assessment := range summary.ControlAssessments {
			events = append(events, ocsf.MapComplianceControl(assessment, p.WorkspaceID, now))
		}
	}
	for _, ev := range events {
		if err := ocsf.ValidateEvent(ev); err != nil {
			return nil, false, false, err
		}
	}
	return events, truncated, partial, nil
}

func (s *Server) handleExportOCSF(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	types, err := requestedOCSFTypesFromQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !requireOCSFTypesReadPermissions(w, p, types) {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format != "" && format != "json" && format != "ndjson" {
		writeError(w, http.StatusBadRequest, "invalid format")
		return
	}
	now := s.currentTime()
	events, truncated, partial, err := s.buildOCSFEvents(r.Context(), p, types, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to build OCSF export")
		return
	}
	rawEvents := make([]json.RawMessage, 0, len(events))
	for _, ev := range events {
		raw, err := ocsf.MarshalDeterministic(ev)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to encode OCSF export")
			return
		}
		rawEvents = append(rawEvents, json.RawMessage(raw))
	}
	partial = partial || truncated
	if format == "ndjson" {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		if partial {
			w.Header().Set("X-Vulnfrog-Partial", "true")
		}
		if truncated {
			w.Header().Set("X-Vulnfrog-Truncated", "true")
		}
		w.WriteHeader(http.StatusOK)
		for _, line := range rawEvents {
			_, _ = w.Write(append([]byte(line), '\n'))
		}
		return
	}
	resp := map[string]any{"version": ocsf.OCSFVersion, "events": rawEvents}
	if partial {
		resp["partial"] = true
	}
	if truncated {
		resp["truncated"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListRiskAcceptances(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	now := s.currentTime()
	if _, err := s.store.ExpireStaleRiskAcceptances(r.Context(), now); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to expire risk acceptances")
		return
	}
	acceptances, err := s.store.ListRiskAcceptances(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list risk acceptances")
		return
	}
	out := make([]models.RiskAcceptance, 0, len(acceptances))
	for _, ra := range acceptances {
		ra.Status = vex.EffectiveStatus(ra, now)
		out = append(out, ra)
	}
	writeJSON(w, http.StatusOK, map[string]any{"risk_acceptances": out})
}

func (s *Server) handleCreateRiskAcceptance(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		TargetType        models.RiskAcceptanceTargetType `json:"target_type"`
		TargetValue       string                          `json:"target_value"`
		HostID            string                          `json:"host_id"`
		Owner             string                          `json:"owner"`
		JustificationCode string                          `json:"justification_code"`
		Justification     string                          `json:"justification"`
		VEXStatus         string                          `json:"vex_status"`
		ImpactStatement   string                          `json:"impact_statement"`
		ExpiresAt         time.Time                       `json:"expires_at"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	now := s.currentTime()
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	approverID := strings.TrimSpace(p.UserID)
	if approverID == "" {
		approverID = strings.TrimSpace(p.ID)
	}
	ra := models.RiskAcceptance{
		ID:                id.New("ra"),
		WorkspaceID:       p.WorkspaceID,
		TargetType:        models.RiskAcceptanceTargetType(strings.ToLower(strings.TrimSpace(string(req.TargetType)))),
		TargetValue:       strings.TrimSpace(req.TargetValue),
		HostID:            strings.TrimSpace(req.HostID),
		Owner:             strings.TrimSpace(req.Owner),
		ApproverID:        approverID,
		ApproverEmail:     strings.TrimSpace(p.Email),
		JustificationCode: strings.TrimSpace(req.JustificationCode),
		Justification:     strings.TrimSpace(req.Justification),
		VEXStatus:         strings.ToLower(strings.TrimSpace(req.VEXStatus)),
		ImpactStatement:   strings.TrimSpace(req.ImpactStatement),
		Status:            models.RiskAcceptanceStatusActive,
		ExpiresAt:         req.ExpiresAt.UTC(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := vex.ValidateRiskAcceptance(ra, policy, now); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load findings")
		return
	}
	visibleFindings := auth.FilterFindings(findings, auth.HostDetailProjectionFor(p))
	coverages := vex.BuildCoveragesForFindings(p.WorkspaceID, ra.ID, ra, visibleFindings)
	if len(coverages) == 0 {
		writeError(w, http.StatusBadRequest, "no matching findings in this workspace")
		return
	}
	event := s.buildAuditEvent(p.WorkspaceID, p, "risk_acceptance.created", "risk_acceptance", ra.ID, "success", "created risk acceptance", false)
	event.Timestamp = now
	event.Fields["target_type"] = string(ra.TargetType)
	event.Fields["target_value"] = ra.TargetValue
	event.Fields["vex_status"] = ra.VEXStatus
	event.Fields["expires_at"] = ra.ExpiresAt.Format(time.RFC3339)
	var normEvent models.SecurityLogEvent
	auditParams, err := s.prepareHostTokenGovernanceAudit(event, now, &normEvent)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to prepare audit event")
		return
	}
	res, err := s.store.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: ra,
		Coverages:  coverages,
		Now:        now,
		Audit:      &auditParams,
	})
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to create risk acceptance")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, normEvent, res.AuditResult)
	writeJSON(w, http.StatusCreated, res.Acceptance)
}

func (s *Server) handleRevokeRiskAcceptance(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	acceptanceID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	reason, err := validateBoundedReason("reason", req.Reason, 1024)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	now := s.currentTime()
	revokedBy := strings.TrimSpace(p.UserID)
	if revokedBy == "" {
		revokedBy = strings.TrimSpace(p.ID)
	}
	event := s.buildAuditEvent(p.WorkspaceID, p, "risk_acceptance.revoked", "risk_acceptance", acceptanceID, "success", "revoked risk acceptance", false)
	event.Timestamp = now
	event.Fields["revoked_by"] = revokedBy
	var normEvent models.SecurityLogEvent
	auditParams, err := s.prepareHostTokenGovernanceAudit(event, now, &normEvent)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to prepare audit event")
		return
	}
	res, err := s.store.RevokeRiskAcceptanceAtomic(ctx, store.RiskAcceptanceRevokeParams{
		WorkspaceID:  p.WorkspaceID,
		AcceptanceID: acceptanceID,
		RevokedBy:    revokedBy,
		RevokeReason: reason,
		Now:          now,
		Audit:        &auditParams,
	})
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to revoke risk acceptance")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, normEvent, res.AuditResult)
	writeJSON(w, http.StatusOK, res.Acceptance)
}

func (s *Server) handleExportOpenVEX(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !p.HasPermission(models.PermFindingsRead) {
		writeError(w, http.StatusForbidden, "forbidden: missing permission "+models.PermFindingsRead)
		return
	}
	ctx := r.Context()
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load findings")
		return
	}
	visibleFindings := auth.FilterFindings(findings, auth.HostDetailProjectionFor(p))
	acceptances, err := s.store.ListRiskAcceptances(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load risk acceptances")
		return
	}
	visibleFP := make(map[string]struct{}, len(visibleFindings))
	visibleHostFP := make(map[string]struct{}, len(visibleFindings))
	for _, f := range visibleFindings {
		fp := strings.TrimSpace(f.Fingerprint)
		if fp == "" {
			continue
		}
		visibleFP[fp] = struct{}{}
		visibleHostFP[strings.TrimSpace(f.HostID)+"\x00"+fp] = struct{}{}
	}
	coverageVisible := func(cov models.RiskAcceptanceCoverage) bool {
		fp := strings.TrimSpace(cov.Fingerprint)
		if fp == "" {
			return false
		}
		hostID := strings.TrimSpace(cov.HostID)
		if _, ok := visibleHostFP[hostID+"\x00"+fp]; ok {
			return true
		}
		if hostID == "" {
			_, ok := visibleFP[fp]
			return ok
		}
		return false
	}
	allCoverages, err := s.store.ListWorkspaceRiskAcceptanceCoverages(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load risk acceptance coverages")
		return
	}
	byAcceptance := make(map[string][]models.RiskAcceptanceCoverage)
	for _, cov := range allCoverages {
		if !coverageVisible(cov) {
			continue
		}
		acceptanceID := strings.TrimSpace(cov.AcceptanceID)
		if acceptanceID == "" {
			continue
		}
		byAcceptance[acceptanceID] = append(byAcceptance[acceptanceID], cov)
	}
	coverages := make([]models.RiskAcceptanceCoverage, 0)
	visibleAcceptances := make([]models.RiskAcceptance, 0, len(acceptances))
	for _, ra := range acceptances {
		list := byAcceptance[strings.TrimSpace(ra.ID)]
		if len(list) == 0 {
			continue
		}
		visibleAcceptances = append(visibleAcceptances, ra)
		coverages = append(coverages, list...)
	}
	proofs, err := vex.LoadAllVerifiedProofs(ctx, s.store, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load verified proofs")
		return
	}
	proofs, err = cases.AuthorizedProofs(ctx, s.store, p, proofs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to authorize verified proofs")
		return
	}
	doc, err := vex.GenerateOpenVEX(vex.GenerateOptions{
		Context:         ctx,
		WorkspaceID:     p.WorkspaceID,
		BaseURL:         s.effectiveBaseURL(r),
		Author:          "Vulnfrog",
		Now:             s.currentTime(),
		Policy:          policy,
		Findings:        visibleFindings,
		RiskAcceptances: visibleAcceptances,
		Proofs:          proofs,
		Coverages:       coverages,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no statements generated") {
			writeError(w, http.StatusNotFound, "no VEX statements available")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to generate OpenVEX")
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleImportOpenVEX(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Owner     string          `json:"owner"`
		ExpiresAt time.Time       `json:"expires_at"`
		Document  json.RawMessage `json:"document"`
	}
	if err := decodeBody(w, r, &req, vex.MaxOpenVEXBytes+(1<<20)); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Document) == 0 {
		writeError(w, http.StatusBadRequest, "document is required")
		return
	}
	ctx := r.Context()
	now := s.currentTime()
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load findings")
		return
	}
	proj := auth.HostDetailProjectionFor(p)
	visibleFindings := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		if auth.FindingCategoryVisible(f.Category, proj) {
			visibleFindings = append(visibleFindings, f)
		}
	}
	approverID := strings.TrimSpace(p.UserID)
	if approverID == "" {
		approverID = strings.TrimSpace(p.ID)
	}
	res, err := vex.ImportOpenVEX(ctx, s.store, vex.ImportOptions{
		WorkspaceID:      p.WorkspaceID,
		Owner:            strings.TrimSpace(req.Owner),
		ApproverID:       approverID,
		ApproverEmail:    strings.TrimSpace(p.Email),
		ExpiresAt:        req.ExpiresAt.UTC(),
		Policy:           policy,
		Now:              now,
		Findings:         nonNil(visibleFindings),
		FindingsProvided: true,
		Actor:            principalActor(p),
		ActorID:          approverID,
		Document:         req.Document,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"imported":         res.Imported,
		"risk_acceptances": nonNil(res.Acceptances),
	})
}
