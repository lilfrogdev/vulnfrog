package api

import (
	"bytes"
	"context"

	"net/http"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) loadComplianceContext(ctx context.Context, workspaceID string, tagFilter map[string]string) ([]models.Host, map[string]*models.Snapshot, []models.Finding, models.Policy, error) {
	hosts, err := s.store.ListHosts(ctx, workspaceID)
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	hosts = filterHostsByTags(hosts, tagFilter)
	latest, err := s.latestSnapshots(ctx, workspaceID, hosts)
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{Tags: tagFilter})
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	loaded, err := s.loadWorkspacePolicy(ctx, workspaceID)
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	return hosts, latest, findings, *loaded, nil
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
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleCompliancePOAMCSV(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tagFilter, err := parseTagFilterQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tag filter")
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
	rows := compliance.BuildPOAMRows(hosts, findings, time.Now().UTC(), s.isKEV)
	var buf bytes.Buffer
	if err := compliance.RenderPOAMCSV(&buf, rows); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render POA&M")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vulnfrog-poam.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleComplianceOSCAL(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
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
	now := time.Now().UTC()
	data, err := compliance.BuildOSCALAssessmentResults(hosts, latest, findings, policy, now, s.isKEV)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render OSCAL")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="vulnfrog-oscal-assessment-results.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
