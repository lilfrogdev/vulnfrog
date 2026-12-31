package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) registerEBPFBaselineRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/ebpf/baselines", s.withPerm(models.PermHostsRead, s.handleListEBPFBaselines))
	mux.HandleFunc("GET /api/v1/ebpf/baselines/{id}", s.withPerm(models.PermHostsRead, s.handleGetEBPFBaseline))
	mux.HandleFunc("POST /api/v1/ebpf/baselines/{id}/promote", s.withPerm(models.PermCompliancePolicy, s.handlePromoteEBPFBaseline))
	mux.HandleFunc("POST /api/v1/ebpf/baselines/{id}/freeze", s.withPerm(models.PermCompliancePolicy, s.handleFreezeEBPFBaseline))
	mux.HandleFunc("DELETE /api/v1/ebpf/baselines/{id}", s.withPerm(models.PermCompliancePolicy, s.handleDeleteEBPFBaseline))
}

func (s *Server) requireEBPFBaselines(w http.ResponseWriter) bool {
	if s.ebpfBaselines == nil {
		writeError(w, http.StatusServiceUnavailable, "ebpf baseline service unavailable")
		return false
	}
	return true
}

func (s *Server) handleListEBPFBaselines(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !s.requireEBPFBaselines(w) {
		return
	}
	query := r.URL.Query()
	filter := store.EBPFBaselineFilter{HostID: strings.TrimSpace(query.Get("host_id"))}
	if raw := strings.TrimSpace(query.Get("status")); raw != "" {
		status := models.EBPFBaselineStatus(raw)
		if !models.ValidEBPFBaselineStatus(status) {
			writeError(w, http.StatusBadRequest, "invalid status")
			return
		}
		filter.Status = status
	}
	limit, ok := parseLimitParam(r, 100, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	filter.Limit = limit
	list, err := s.ebpfBaselines.List(r.Context(), p.WorkspaceID, filter)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to list ebpf baselines")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"baselines": nonNil(list)})
}

func (s *Server) handleGetEBPFBaseline(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !s.requireEBPFBaselines(w) {
		return
	}
	baselineID := strings.TrimSpace(r.PathValue("id"))
	if baselineID == "" {
		writeError(w, http.StatusBadRequest, "baseline id is required")
		return
	}
	baseline, err := s.ebpfBaselines.Get(r.Context(), p.WorkspaceID, baselineID)
	if err != nil {
		writeEBPFBaselineStoreError(w, err, "", "unable to load baseline")
		return
	}
	if baseline == nil {
		writeError(w, http.StatusNotFound, "baseline not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"baseline": baseline})
}

func (s *Server) handlePromoteEBPFBaseline(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.handleEBPFBaselineTransition(w, r, p, "promote")
}

func (s *Server) handleFreezeEBPFBaseline(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.handleEBPFBaselineTransition(w, r, p, "freeze")
}

func (s *Server) handleEBPFBaselineTransition(w http.ResponseWriter, r *http.Request, p *auth.Principal, action string) {
	if !s.requireEBPFBaselines(w) {
		return
	}
	baselineID := strings.TrimSpace(r.PathValue("id"))
	if baselineID == "" {
		writeError(w, http.StatusBadRequest, "baseline id is required")
		return
	}
	ctx := r.Context()
	unlock := s.routeConfigLocks.Lock("ebpf-baseline:" + baselineID)
	var captured models.SecurityLogEvent
	now := s.currentTime()
	actor := ebpfBaselineActor(p)
	buildAudit := func(b models.EBPFBaseline, at time.Time) (store.GovernanceAuditAppendParams, error) {
		auditAction := "ebpf_baseline." + action
		message := "Promoted eBPF baseline"
		if action == "freeze" {
			message = "Froze eBPF baseline"
		}
		event := s.ebpfBaselineAuditEvent(p, auditAction, message, b, at)
		return s.prepareHostTokenGovernanceAudit(event, at, &captured)
	}
	var res *store.UpdateEBPFBaselineStatusResult
	var err error
	if action == "promote" {
		res, err = s.ebpfBaselines.Promote(ctx, p.WorkspaceID, baselineID, actor, now, buildAudit)
	} else {
		res, err = s.ebpfBaselines.Freeze(ctx, p.WorkspaceID, baselineID, actor, now, buildAudit)
	}
	unlock()
	if err != nil {
		conflict := "baseline cannot be promoted"
		fallback := "unable to promote baseline"
		if action == "freeze" {
			conflict = "baseline cannot be frozen"
			fallback = "unable to freeze baseline"
		}
		writeEBPFBaselineStoreError(w, err, conflict, fallback)
		return
	}
	if res == nil {
		writeError(w, http.StatusInternalServerError, "unable to update baseline")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, captured, res.AuditResult)
	writeJSON(w, http.StatusOK, map[string]any{"baseline": res.Baseline})
}

func (s *Server) handleDeleteEBPFBaseline(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !s.requireEBPFBaselines(w) {
		return
	}
	baselineID := strings.TrimSpace(r.PathValue("id"))
	if baselineID == "" {
		writeError(w, http.StatusBadRequest, "baseline id is required")
		return
	}
	ctx := r.Context()
	unlock := s.routeConfigLocks.Lock("ebpf-baseline:" + baselineID)
	var captured models.SecurityLogEvent
	res, err := s.ebpfBaselines.Delete(ctx, p.WorkspaceID, baselineID, s.currentTime(), func(b models.EBPFBaseline, at time.Time) (store.GovernanceAuditAppendParams, error) {
		event := s.ebpfBaselineAuditEvent(p, "ebpf_baseline.delete", "Deleted eBPF baseline", b, at)
		return s.prepareHostTokenGovernanceAudit(event, at, &captured)
	})
	unlock()
	if err != nil {
		writeEBPFBaselineStoreError(w, err, "baseline cannot be deleted", "unable to delete baseline")
		return
	}
	if res == nil {
		writeError(w, http.StatusInternalServerError, "unable to delete baseline")
		return
	}
	s.deliverGovernanceAuditRecorded(ctx, captured, res.AuditResult)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": baselineID})
}

func ebpfBaselineActor(p *auth.Principal) string {
	if actor := strings.TrimSpace(callerPrincipalID(p)); actor != "" {
		return actor
	}
	if p == nil {
		return ""
	}
	return firstNonEmpty(strings.TrimSpace(p.Email), strings.TrimSpace(p.Name), strings.TrimSpace(p.ID))
}

func (s *Server) ebpfBaselineAuditEvent(p *auth.Principal, action, message string, b models.EBPFBaseline, at time.Time) models.SecurityLogEvent {
	event := s.buildAuditEvent(p.WorkspaceID, p, action, "ebpf_baseline", b.ID, "success", message, false)
	event.Timestamp = at
	event.HostID = b.HostID
	event.Fields["baseline_id"] = b.ID
	event.Fields["host_id"] = b.HostID
	event.Fields["workspace_id"] = p.WorkspaceID
	event.Fields["status"] = string(b.Status)
	if b.WorkloadKey != "" {
		event.Fields["workload_key"] = b.WorkloadKey
	}
	return event
}

func writeEBPFBaselineStoreError(w http.ResponseWriter, err error, conflictMessage, fallback string) {
	switch {
	case errors.Is(err, store.ErrInvalidTransition):
		if conflictMessage == "" {
			conflictMessage = "invalid baseline transition"
		}
		writeError(w, http.StatusConflict, conflictMessage)
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "baseline not found")
	default:
		mapEnterpriseStoreError(w, err, fallback)
	}
}

func baselineDeviationTarget(res ebpf.BaselineEvalResult, evt models.RuntimeEvent) string {
	parts := []string{res.WorkloadKey, res.DeviationKind, strings.TrimSpace(evt.Comm), strings.TrimSpace(evt.Exe)}
	if res.DeviationKind == "egress" {
		parts = append(parts, strings.TrimSpace(evt.DestIP), strconv.FormatUint(uint64(evt.DestPort), 10))
	}
	return strings.Join(parts, "|")
}

func runtimeBaselineDeviationFinding(workspaceID string, host models.Host, evt models.RuntimeEvent, res ebpf.BaselineEvalResult, now time.Time, meta runtimeEventMeta) models.Finding {
	match := *res.Deviation
	match.Severity = models.SeverityMedium
	if res.DeviationEscalated {
		match.Severity = models.SeverityHigh
	}
	finding := runtimeFindingWithMeta(workspaceID, host, evt, match, now, meta)
	finding.Fingerprint = analyzer.Fingerprint(host.ID, ebpf.RuleBaselineDeviation, baselineDeviationTarget(res, evt))
	if finding.Evidence == nil {
		finding.Evidence = map[string]any{}
	}
	for key, value := range res.DeviationEvidence {
		finding.Evidence[key] = value
	}
	scrubEvidenceSecrets(finding.Evidence)
	boundRuntimeEvidence(finding.Evidence)
	finding.Title = secret.ScrubSecrets(finding.Title)
	finding.Description = truncateRuntimeField(secret.ScrubSecrets(finding.Description))
	finding.Service = truncateRuntimeBytes(secret.ScrubSecrets(finding.Service), maxRuntimeShortBytes)
	return finding
}

func runtimeBaselineDeviationEvent(workspaceID string, host models.Host, sourceEventID string, evt models.RuntimeEvent, res ebpf.BaselineEvalResult) models.RuntimeEvent {
	out := evt
	out.ID = deterministicSyntheticID(workspaceID, host.ID, sourceEventID, ebpf.RuleBaselineDeviation)
	out.WorkspaceID = workspaceID
	out.HostID = host.ID
	out.Hostname = host.Hostname
	if res.Deviation != nil {
		out.RuleID = res.Deviation.RuleID
		out.RuleTitle = res.Deviation.Title
		out.MITRETechnique = res.Deviation.MITRETechnique
		out.Severity = models.SeverityMedium
		if res.DeviationEscalated {
			out.Severity = models.SeverityHigh
		}
	}
	return out
}

func filterSuppressedBehavioralAlerts(alerts []ebpf.BehavioralAlert, suppressedRuleIDs []string) []ebpf.BehavioralAlert {
	if len(alerts) == 0 || len(suppressedRuleIDs) == 0 {
		return alerts
	}
	suppressed := make(map[string]struct{}, len(suppressedRuleIDs))
	for _, ruleID := range suppressedRuleIDs {
		if normalized := strings.ToLower(strings.TrimSpace(ruleID)); normalized != "" {
			suppressed[normalized] = struct{}{}
		}
	}
	kept := make([]ebpf.BehavioralAlert, 0, len(alerts))
	for _, alert := range alerts {
		if !ebpf.IsNonSuppressibleRule(alert.Match.RuleID, alert.Match.Severity) {
			if _, drop := suppressed[strings.ToLower(strings.TrimSpace(alert.Match.RuleID))]; drop {
				continue
			}
		}
		kept = append(kept, alert)
	}
	return kept
}
