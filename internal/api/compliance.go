package api

import (
	"bytes"
	"context"
	"errors"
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
	latest := make(map[string]*models.Snapshot, len(hosts))
	for _, host := range hosts {
		snap, err := s.store.GetLatestSnapshot(ctx, workspaceID, host.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, nil, models.Policy{}, err
		}
		latest[host.ID] = snap
	}
	findings, err := s.store.ListFindings(ctx, workspaceID, store.FindingFilter{Tags: tagFilter})
	if err != nil {
		return nil, nil, nil, models.Policy{}, err
	}
	policy := models.DefaultPolicy(workspaceID)
	if stored, err := s.store.GetPolicy(ctx, workspaceID); err == nil {
		policy = *stored
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, nil, nil, models.Policy{}, err
	}
	return hosts, latest, findings, policy, nil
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
	hosts, _, findings, _, err := s.loadComplianceContext(r.Context(), p.WorkspaceID, tagFilter)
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
	s.enrichFindings(findings)
	summary := compliance.BuildSummary(hosts, latest, findings, policy, now, s.isKEV)
	data, err := compliance.RenderOSCALAssessmentResults(summary, hosts, findings, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render OSCAL")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="vulnfrog-oscal-assessment-results.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
