package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/ticketing"
	"github.com/lilfrogdev/vulnfrog/internal/vex"
)

var enterpriseOCSFTypes = []string{"finding", "case", "runtime", "compliance"}

func (s *Server) registerEnterpriseWorkflowRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/export/siem/sinks", s.withPerm(models.PermAlertsRead, s.handleListSIEMSinks))
	mux.HandleFunc("POST /api/v1/export/siem/sinks", s.withPerm(models.PermAlertsWrite, s.handleCreateSIEMSink))
	mux.HandleFunc("PUT /api/v1/export/siem/sinks/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateSIEMSink))
	mux.HandleFunc("DELETE /api/v1/export/siem/sinks/{id}", s.withPerm(models.PermAlertsWrite, s.handleDeleteSIEMSink))
	mux.HandleFunc("POST /api/v1/export/siem/dispatch", s.withPerm(models.PermAlertsWrite, s.handleDispatchSIEM))
	mux.HandleFunc("GET /api/v1/export/ocsf", s.withPerm(models.PermComplianceExport, s.handleExportOCSF))

	mux.HandleFunc("GET /api/v1/tickets/integrations", s.withPerm(models.PermAlertsRead, s.handleListTicketIntegrations))
	mux.HandleFunc("POST /api/v1/tickets/integrations", s.withPerm(models.PermAlertsWrite, s.handleCreateTicketIntegration))
	mux.HandleFunc("PUT /api/v1/tickets/integrations/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateTicketIntegration))
	mux.HandleFunc("DELETE /api/v1/tickets/integrations/{id}", s.withPerm(models.PermAlertsWrite, s.handleDeleteTicketIntegration))
	mux.HandleFunc("GET /api/v1/tickets", s.withPerm(models.PermAlertsRead, s.handleListTickets))
	mux.HandleFunc("POST /api/v1/tickets/sync", s.withPerm(models.PermAlertsWrite, s.handleSyncTicket))
	mux.HandleFunc("POST /api/v1/tickets/{id}/pull", s.withPerm(models.PermAlertsWrite, s.handlePullTicket))
	mux.HandleFunc("POST /api/v1/cases/{id}/tickets/sync-proof", s.withPerm(models.PermAlertsWrite, s.handleSyncCaseProofTickets))

	mux.HandleFunc("GET /api/v1/chatops/integrations", s.withPerm(models.PermAlertsRead, s.handleListChatOpsIntegrations))
	mux.HandleFunc("POST /api/v1/chatops/integrations", s.withPerm(models.PermWorkspaceManage, s.handleCreateChatOpsIntegration))
	mux.HandleFunc("PUT /api/v1/chatops/integrations/{id}", s.withPerm(models.PermWorkspaceManage, s.handleUpdateChatOpsIntegration))
	mux.HandleFunc("DELETE /api/v1/chatops/integrations/{id}", s.withPerm(models.PermWorkspaceManage, s.handleDeleteChatOpsIntegration))
	mux.HandleFunc("GET /api/v1/chatops/integrations/{id}/users", s.withPerm(models.PermMembersRead, s.handleListChatOpsUserLinks))
	mux.HandleFunc("POST /api/v1/chatops/integrations/{id}/users", s.withPerm(models.PermMembersManage, s.handleCreateChatOpsUserLink))
	mux.HandleFunc("DELETE /api/v1/chatops/integrations/{id}/users/{external_user_id}", s.withPerm(models.PermMembersManage, s.handleDeleteChatOpsUserLink))
	mux.HandleFunc("POST /api/v1/chatops/{provider}/{integration_id}/actions", s.handleChatOpsAction)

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

func maskedSIEMSink(sink models.SIEMExportSink) models.SIEMExportSink {
	sink.Config = ocsf.MaskSinkConfig(sink.Kind, sink.Config)
	sink.EventTypes = nonNil(sink.EventTypes)
	return sink
}

type siemSinkRequest struct {
	Name        string              `json:"name"`
	Kind        models.SIEMSinkKind `json:"kind"`
	Enabled     *bool               `json:"enabled"`
	MinSeverity models.Severity     `json:"min_severity"`
	EventTypes  []string            `json:"event_types"`
	Config      map[string]string   `json:"config"`
}

func normalizeSIEMEventTypes(types []string) []string {
	if types == nil {
		return []string{}
	}
	out := make([]string, 0, len(types))
	seen := make(map[string]struct{}, len(types))
	for _, raw := range types {
		value := strings.ToLower(strings.TrimSpace(raw))
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func (s *Server) handleListSIEMSinks(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	sinks, err := s.store.ListSIEMSinks(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list SIEM sinks")
		return
	}
	out := make([]models.SIEMExportSink, 0, len(sinks))
	for _, sink := range sinks {
		out = append(out, maskedSIEMSink(sink))
	}
	writeJSON(w, http.StatusOK, map[string]any{"sinks": out})
}

func (s *Server) handleCreateSIEMSink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req siemSinkRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	kind := models.SIEMSinkKind(strings.ToLower(strings.TrimSpace(string(req.Kind))))
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	minSeverity := models.Severity(strings.ToLower(strings.TrimSpace(string(req.MinSeverity))))
	if minSeverity == "" {
		minSeverity = models.SeverityLow
	}
	if !validSeverity(minSeverity) {
		writeError(w, http.StatusBadRequest, "invalid min_severity")
		return
	}
	if err := ocsf.ValidateSinkConfig(kind, req.Config); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.currentTime()
	sink := models.SIEMExportSink{
		ID:          id.New("siem"),
		WorkspaceID: p.WorkspaceID,
		Name:        name,
		Kind:        kind,
		Enabled:     enabled,
		MinSeverity: minSeverity,
		EventTypes:  normalizeSIEMEventTypes(req.EventTypes),
		Config:      cloneStringMap(req.Config),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.store.UpsertSIEMSink(r.Context(), sink); err != nil {
		mapEnterpriseStoreError(w, err, "unable to create SIEM sink")
		return
	}
	writeJSON(w, http.StatusCreated, maskedSIEMSink(sink))
}

func (s *Server) handleUpdateSIEMSink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	sinkID := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetSIEMSink(r.Context(), p.WorkspaceID, sinkID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load SIEM sink")
		return
	}
	var req siemSinkRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	kind := existing.Kind
	if strings.TrimSpace(string(req.Kind)) != "" {
		kind = models.SIEMSinkKind(strings.ToLower(strings.TrimSpace(string(req.Kind))))
	}
	minSeverity := existing.MinSeverity
	if strings.TrimSpace(string(req.MinSeverity)) != "" {
		minSeverity = models.Severity(strings.ToLower(strings.TrimSpace(string(req.MinSeverity))))
	}
	if !validSeverity(minSeverity) {
		writeError(w, http.StatusBadRequest, "invalid min_severity")
		return
	}
	merged, err := ocsf.MergeSinkConfig(kind, existing.Config, req.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := ocsf.ValidateSinkConfig(kind, merged); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := existing.Name
	if strings.TrimSpace(req.Name) != "" {
		name = strings.TrimSpace(req.Name)
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	eventTypes := existing.EventTypes
	if req.EventTypes != nil {
		eventTypes = req.EventTypes
	}
	updated := *existing
	updated.Name = name
	updated.Kind = kind
	updated.Enabled = enabled
	updated.MinSeverity = minSeverity
	updated.EventTypes = normalizeSIEMEventTypes(eventTypes)
	updated.Config = merged
	updated.UpdatedAt = s.currentTime()
	if err := s.store.UpsertSIEMSink(r.Context(), updated); err != nil {
		mapEnterpriseStoreError(w, err, "unable to update SIEM sink")
		return
	}
	writeJSON(w, http.StatusOK, maskedSIEMSink(updated))
}

func (s *Server) handleDeleteSIEMSink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	sinkID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteSIEMSink(r.Context(), p.WorkspaceID, sinkID); err != nil {
		mapEnterpriseStoreError(w, err, "unable to delete SIEM sink")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": sinkID})
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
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

func (s *Server) handleDispatchSIEM(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Types  []string `json:"types"`
		SinkID string   `json:"sink_id"`
	}
	if err := decodeOptionalBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	types, err := parseOCSFTypes(req.Types)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !requireOCSFTypesReadPermissions(w, p, types) {
		return
	}
	var sinks []models.SIEMExportSink
	sinkID := strings.TrimSpace(req.SinkID)
	if sinkID != "" {
		sink, err := s.store.GetSIEMSink(r.Context(), p.WorkspaceID, sinkID)
		if err != nil {
			mapEnterpriseStoreError(w, err, "unable to load SIEM sink")
			return
		}
		sinks = []models.SIEMExportSink{*sink}
	} else {
		sinks, err = s.store.ListSIEMSinks(r.Context(), p.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list SIEM sinks")
			return
		}
	}
	now := s.currentTime()
	events, truncated, partial, err := s.buildOCSFEvents(r.Context(), p, types, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to build OCSF events")
		return
	}
	enqueued, err := ocsf.EnqueueEvents(r.Context(), s.store, p.WorkspaceID, sinks, events, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to enqueue SIEM events")
		return
	}
	if enqueued > 0 {
		s.wakeDeliveryOutboxWorkers()
	}
	resp := map[string]any{"enqueued": enqueued, "events": len(events)}
	if truncated || partial {
		resp["partial"] = true
	}
	if truncated {
		resp["truncated"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func decodeRawBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return io.ReadAll(r.Body)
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

func maskedTicketIntegration(integ models.TicketIntegration) models.TicketIntegration {
	integ.Config = ticketing.MaskIntegrationConfig(integ.Provider, integ.Config)
	return integ
}

type ticketIntegrationRequest struct {
	Name     string                `json:"name"`
	Provider models.TicketProvider `json:"provider"`
	Enabled  *bool                 `json:"enabled"`
	Config   map[string]string     `json:"config"`
}

func (s *Server) handleListTicketIntegrations(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrations, err := s.store.ListTicketIntegrations(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list ticket integrations")
		return
	}
	out := make([]models.TicketIntegration, 0, len(integrations))
	for _, integ := range integrations {
		out = append(out, maskedTicketIntegration(integ))
	}
	writeJSON(w, http.StatusOK, map[string]any{"integrations": out})
}

func (s *Server) handleCreateTicketIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req ticketIntegrationRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	provider := models.TicketProvider(strings.ToLower(strings.TrimSpace(string(req.Provider))))
	if err := ticketing.ValidateIntegrationConfig(provider, req.Config); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := s.currentTime()
	integ := models.TicketIntegration{
		ID:          id.New("tki"),
		WorkspaceID: p.WorkspaceID,
		Name:        name,
		Provider:    provider,
		Enabled:     enabled,
		Config:      cloneStringMap(req.Config),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.store.UpsertTicketIntegration(r.Context(), integ); err != nil {
		mapEnterpriseStoreError(w, err, "unable to create ticket integration")
		return
	}
	writeJSON(w, http.StatusCreated, maskedTicketIntegration(integ))
}

func (s *Server) handleUpdateTicketIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetTicketIntegration(r.Context(), p.WorkspaceID, integrationID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load ticket integration")
		return
	}
	var req ticketIntegrationRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(string(req.Provider)) != "" {
		provider := models.TicketProvider(strings.ToLower(strings.TrimSpace(string(req.Provider))))
		if provider != existing.Provider {
			writeError(w, http.StatusBadRequest, "ticket provider is immutable")
			return
		}
	}
	provider := existing.Provider
	merged, err := ticketing.MergeIntegrationConfigForProvider(existing.Provider, existing.Provider, existing.Config, req.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	destChanged := ticketing.DestinationChanged(existing.Provider, existing.Provider, existing.Config, merged)
	if err := ticketing.ValidateIntegrationConfig(provider, merged); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := existing.Name
	if strings.TrimSpace(req.Name) != "" {
		name = strings.TrimSpace(req.Name)
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	updated := *existing
	updated.Name = name
	updated.Provider = provider
	updated.Enabled = enabled
	updated.Config = merged
	updated.UpdatedAt = s.currentTime()
	if err := s.store.UpdateTicketIntegrationAtomic(r.Context(), updated, &existing.UpdatedAt, destChanged); err != nil {
		switch {
		case errors.Is(err, store.ErrInUse):
			writeError(w, http.StatusConflict, "cannot change ticket integration destination while active ticket links exist")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "ticket integration was modified concurrently")
		default:
			mapEnterpriseStoreError(w, err, "unable to update ticket integration")
		}
		return
	}
	writeJSON(w, http.StatusOK, maskedTicketIntegration(updated))
}

func (s *Server) handleDeleteTicketIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteTicketIntegration(r.Context(), p.WorkspaceID, integrationID); err != nil {
		mapEnterpriseStoreError(w, err, "unable to delete ticket integration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": integrationID})
}

func (s *Server) handleListTickets(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := strings.TrimSpace(r.URL.Query().Get("integration_id"))
	links, err := s.store.ListTicketLinks(r.Context(), p.WorkspaceID, integrationID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list tickets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tickets": nonNil(links)})
}

func writeTicketServiceError(w http.ResponseWriter, err error, fallback string) {
	if err == nil {
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "ticket not found")
	case errors.Is(err, store.ErrTicketReservationPending), errors.Is(err, store.ErrTicketStaleAttempt), errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "ticket sync conflict")
	default:
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "not found"):
			writeError(w, http.StatusNotFound, "ticket not found")
		case strings.Contains(msg, "disabled"), strings.Contains(msg, "required"), strings.Contains(msg, "unsupported"), strings.Contains(msg, "invalid"):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusBadGateway, fallback)
		}
	}
}

func (s *Server) handleSyncTicket(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		IntegrationID string `json:"integration_id"`
		EntityType    string `json:"entity_type"`
		EntityID      string `json:"entity_id"`
		OwnerTag      string `json:"owner_tag"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	integrationID := strings.TrimSpace(req.IntegrationID)
	if integrationID == "" {
		writeError(w, http.StatusBadRequest, "integration_id is required")
		return
	}
	integ, err := s.store.GetTicketIntegration(ctx, p.WorkspaceID, integrationID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load ticket integration")
		return
	}
	if !integ.Enabled {
		writeError(w, http.StatusBadRequest, "ticket integration is disabled")
		return
	}
	entityType := strings.ToLower(strings.TrimSpace(req.EntityType))
	entityID := strings.TrimSpace(req.EntityID)
	if entityID == "" {
		writeError(w, http.StatusBadRequest, "entity_id is required")
		return
	}
	baseURL := strings.TrimRight(s.effectiveBaseURL(r), "/")
	syncReq := ticketing.SyncTicketRequest{
		IntegrationID: integrationID,
		EntityType:    entityType,
		EntityID:      entityID,
		OwnerTag:      strings.TrimSpace(req.OwnerTag),
	}
	switch entityType {
	case "finding":
		finding, err := s.store.GetFinding(ctx, p.WorkspaceID, entityID)
		if err != nil {
			mapEnterpriseStoreError(w, err, "unable to load finding")
			return
		}
		if len(auth.FilterFindings([]models.Finding{*finding}, auth.HostDetailProjectionFor(p))) == 0 {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		syncReq.Finding = finding
		syncReq.ExternalURL = baseURL + "/findings/" + finding.ID
	case "case":
		caseProj, visible, err := cases.LoadProjectedCase(ctx, s.store, p, entityID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load case")
			return
		}
		if !visible {
			writeError(w, http.StatusNotFound, "case not found")
			return
		}
		c := caseProj.Case
		syncReq.Case = &c
		syncReq.ExternalURL = baseURL + "/cases/" + c.ID
	default:
		writeError(w, http.StatusBadRequest, "unsupported entity_type")
		return
	}
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	link, created, err := ticketing.SyncTicket(ctx, s.store, p.WorkspaceID, syncReq, policy, s.currentTime())
	if err != nil {
		writeTicketServiceError(w, err, "unable to sync ticket")
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"ticket": link, "created": created})
}

func (s *Server) handlePullTicket(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	linkID := strings.TrimSpace(r.PathValue("id"))
	link, err := ticketing.PullTicketStatus(r.Context(), s.store, p.WorkspaceID, linkID, s.currentTime())
	if err != nil {
		writeTicketServiceError(w, err, "unable to pull ticket")
		return
	}
	writeJSON(w, http.StatusOK, link)
}

func (s *Server) handleSyncCaseProofTickets(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	caseID := strings.TrimSpace(r.PathValue("id"))
	caseProj, visible, err := cases.LoadProjectedCase(ctx, s.store, p, caseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	}
	if !visible {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}
	proofs, err := s.store.ListCaseProofs(ctx, p.WorkspaceID, caseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case proofs")
		return
	}
	if len(proofs) == 0 {
		writeError(w, http.StatusBadRequest, "case has no verified proof")
		return
	}
	closed, err := ticketing.CloseTicketsForProof(ctx, s.store, p.WorkspaceID, caseProj.Case, proofs[0], s.currentTime())
	if err != nil {
		writeTicketServiceError(w, err, "unable to close tickets for proof")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"closed": closed, "case_id": caseID})
}

func sanitizeChatOpsIntegration(integ models.ChatOpsIntegration) models.ChatOpsIntegration {
	if integ.SigningSecret != "" {
		integ.SigningSecretConfigured = true
		integ.SigningSecretMasked = secret.Mask(integ.SigningSecret, 8)
	}
	integ.SigningSecret = ""
	return integ
}

func isMaskedSecretInput(value string) bool {
	return value == secret.Masked || strings.HasPrefix(value, secret.MaskedPrefix)
}

func (s *Server) handleListChatOpsIntegrations(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrations, err := s.store.ListChatOpsIntegrations(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list ChatOps integrations")
		return
	}
	out := make([]models.ChatOpsIntegration, 0, len(integrations))
	for _, integ := range integrations {
		out = append(out, sanitizeChatOpsIntegration(integ))
	}
	writeJSON(w, http.StatusOK, map[string]any{"integrations": out})
}

func (s *Server) handleCreateChatOpsIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name             string                 `json:"name"`
		Provider         models.ChatOpsProvider `json:"provider"`
		Enabled          *bool                  `json:"enabled"`
		ExternalTenantID string                 `json:"external_tenant_id"`
		SigningSecret    string                 `json:"signing_secret"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	provider := models.ChatOpsProvider(strings.ToLower(strings.TrimSpace(string(req.Provider))))
	tenantID := strings.TrimSpace(req.ExternalTenantID)
	secretStr := strings.TrimSpace(req.SigningSecret)
	if err := ticketing.ValidateChatOpsConfig(provider, tenantID, secretStr); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := s.currentTime()
	integ := models.ChatOpsIntegration{
		ID:               id.New("cho"),
		WorkspaceID:      p.WorkspaceID,
		Name:             name,
		Provider:         provider,
		Enabled:          enabled,
		ExternalTenantID: tenantID,
		SigningSecret:    secretStr,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.store.UpsertChatOpsIntegration(r.Context(), integ); err != nil {
		mapEnterpriseStoreError(w, err, "unable to create ChatOps integration")
		return
	}
	integ.SigningSecretConfigured = true
	integ.SigningSecretMasked = secret.Mask(secretStr, 8)
	writeJSON(w, http.StatusCreated, sanitizeChatOpsIntegration(integ))
}

func (s *Server) handleUpdateChatOpsIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.store.GetChatOpsIntegration(r.Context(), p.WorkspaceID, integrationID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load ChatOps integration")
		return
	}
	var req struct {
		Name             string                 `json:"name"`
		Provider         models.ChatOpsProvider `json:"provider"`
		Enabled          *bool                  `json:"enabled"`
		ExternalTenantID string                 `json:"external_tenant_id"`
		SigningSecret    string                 `json:"signing_secret"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Provider != "" {
		provider := models.ChatOpsProvider(strings.ToLower(strings.TrimSpace(string(req.Provider))))
		if provider != existing.Provider {
			writeError(w, http.StatusBadRequest, "chatops provider is immutable")
			return
		}
	}
	name := existing.Name
	if strings.TrimSpace(req.Name) != "" {
		name = strings.TrimSpace(req.Name)
	}
	tenantID := existing.ExternalTenantID
	if strings.TrimSpace(req.ExternalTenantID) != "" {
		tenantID = strings.TrimSpace(req.ExternalTenantID)
	}
	tenantChanged := tenantID != existing.ExternalTenantID
	submittedSecret := strings.TrimSpace(req.SigningSecret)
	newSecret := existing.SigningSecret
	secretChanged := false
	switch {
	case submittedSecret == "":
		if tenantChanged {
			writeError(w, http.StatusBadRequest, "fresh unmasked signing_secret is required when external_tenant_id changes")
			return
		}
	case isMaskedSecretInput(submittedSecret):
		if tenantChanged || !secret.IsMasked(submittedSecret, existing.SigningSecret, 8) {
			writeError(w, http.StatusBadRequest, "signing_secret cannot be masked or transferred")
			return
		}
	case submittedSecret != existing.SigningSecret:
		newSecret = submittedSecret
		secretChanged = true
	}
	if tenantChanged || secretChanged {
		if isMaskedSecretInput(submittedSecret) || submittedSecret == "" {
			writeError(w, http.StatusBadRequest, "fresh unmasked signing_secret is required")
			return
		}
		if err := ticketing.ValidateChatOpsConfig(existing.Provider, tenantID, newSecret); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if submittedSecret != "" {
		if err := ticketing.ValidateChatOpsConfig(existing.Provider, tenantID, newSecret); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	updated := *existing
	updated.Name = name
	updated.Enabled = enabled
	updated.ExternalTenantID = tenantID
	updated.SigningSecret = newSecret
	updated.UpdatedAt = s.currentTime()
	params := store.ChatOpsIntegrationUpdateParams{
		Integration:       updated,
		ExpectedUpdatedAt: &existing.UpdatedAt,
		ClearLinks:        tenantChanged || secretChanged,
	}
	if err := s.store.UpdateChatOpsIntegrationAtomic(r.Context(), params); err != nil {
		mapEnterpriseStoreError(w, err, "unable to update ChatOps integration")
		return
	}
	writeJSON(w, http.StatusOK, sanitizeChatOpsIntegration(updated))
}

func (s *Server) handleDeleteChatOpsIntegration(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteChatOpsIntegration(r.Context(), p.WorkspaceID, integrationID); err != nil {
		mapEnterpriseStoreError(w, err, "unable to delete ChatOps integration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": integrationID})
}

func (s *Server) handleListChatOpsUserLinks(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.store.GetChatOpsIntegration(r.Context(), p.WorkspaceID, integrationID); err != nil {
		mapEnterpriseStoreError(w, err, "unable to load ChatOps integration")
		return
	}
	links, err := s.store.ListChatOpsUserLinks(r.Context(), p.WorkspaceID, integrationID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list ChatOps user links")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": nonNil(links)})
}

func (s *Server) handleCreateChatOpsUserLink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	integrationID := strings.TrimSpace(r.PathValue("id"))
	integ, err := s.store.GetChatOpsIntegration(ctx, p.WorkspaceID, integrationID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load ChatOps integration")
		return
	}
	var req struct {
		ExternalUserID string `json:"external_user_id"`
		UserID         string `json:"user_id"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	externalUserID := strings.TrimSpace(req.ExternalUserID)
	userID := strings.TrimSpace(req.UserID)
	if externalUserID == "" || userID == "" {
		writeError(w, http.StatusBadRequest, "external_user_id and user_id are required")
		return
	}
	member, err := s.store.GetWorkspaceMember(ctx, p.WorkspaceID, userID)
	if err != nil || member == nil {
		writeError(w, http.StatusBadRequest, "user is not a workspace member")
		return
	}
	if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, p.WorkspaceID, userID, member.Email); derr != nil {
		writeError(w, http.StatusInternalServerError, "unable to verify user status")
		return
	} else if denied {
		writeError(w, http.StatusBadRequest, "user is not a workspace member")
		return
	}
	link := models.ChatOpsUserLink{
		WorkspaceID:      p.WorkspaceID,
		IntegrationID:    integrationID,
		Provider:         integ.Provider,
		ExternalTenantID: integ.ExternalTenantID,
		ExternalUserID:   externalUserID,
		UserID:           userID,
		CreatedAt:        s.currentTime(),
	}
	if err := s.store.UpsertChatOpsUserLink(ctx, link); err != nil {
		mapEnterpriseStoreError(w, err, "unable to save ChatOps user link")
		return
	}
	writeJSON(w, http.StatusCreated, link)
}

func (s *Server) handleDeleteChatOpsUserLink(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	integrationID := strings.TrimSpace(r.PathValue("id"))
	externalUserID := strings.TrimSpace(r.PathValue("external_user_id"))
	if err := s.store.DeleteChatOpsUserLink(r.Context(), p.WorkspaceID, integrationID, externalUserID); err != nil {
		mapEnterpriseStoreError(w, err, "unable to delete ChatOps user link")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleChatOpsAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	provider := models.ChatOpsProvider(strings.ToLower(strings.TrimSpace(r.PathValue("provider"))))
	integrationID := strings.TrimSpace(r.PathValue("integration_id"))
	if provider != models.ChatOpsProviderSlack && provider != models.ChatOpsProviderTeams {
		writeError(w, http.StatusNotFound, "unsupported chatops provider")
		return
	}
	integ, err := s.store.GetChatOpsIntegrationByIDGlobal(ctx, integrationID)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to load ChatOps integration")
		return
	}
	if integ.Provider != provider {
		writeError(w, http.StatusNotFound, "chatops integration not found")
		return
	}
	if !integ.Enabled {
		writeError(w, http.StatusForbidden, "chatops integration is disabled")
		return
	}
	rawBody, err := readChatOpsActionBody(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	now := s.currentTime()
	var action *ticketing.ChatOpsAction
	switch provider {
	case models.ChatOpsProviderSlack:
		action, err = ticketing.VerifySlackAction(r.Header, rawBody, integ.SigningSecret, integ.ExternalTenantID, now)
	case models.ChatOpsProviderTeams:
		action, err = ticketing.VerifyTeamsAction(r.Header, rawBody, integ.SigningSecret, integ.ExternalTenantID, now)
	}
	if err != nil || action == nil {
		writeError(w, http.StatusUnauthorized, "invalid chatops signature")
		return
	}
	link, err := s.store.GetChatOpsUserLink(ctx, integ.WorkspaceID, integ.ID, action.ExternalUserID)
	if err != nil || link == nil {
		writeError(w, http.StatusForbidden, "chatops user is not linked")
		return
	}
	if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, integ.WorkspaceID, link.UserID, ""); derr != nil {
		writeError(w, http.StatusInternalServerError, "unable to verify user status")
		return
	} else if denied {
		writeError(w, http.StatusForbidden, "chatops user is disabled")
		return
	}
	member, err := s.store.GetWorkspaceMember(ctx, integ.WorkspaceID, link.UserID)
	if err != nil || member == nil {
		writeError(w, http.StatusForbidden, "chatops user is not a workspace member")
		return
	}
	if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, integ.WorkspaceID, link.UserID, member.Email); derr != nil {
		writeError(w, http.StatusInternalServerError, "unable to verify user status")
		return
	} else if denied {
		writeError(w, http.StatusForbidden, "chatops user is disabled")
		return
	}
	if !hasPermission(member.Permissions, models.PermFindingsSuppress) {
		writeError(w, http.StatusForbidden, "forbidden: missing permission "+models.PermFindingsSuppress)
		return
	}
	claimed, err := s.store.ClaimChatOpsReplayKey(ctx, store.ChatOpsReplayClaimParams{
		WorkspaceID:   integ.WorkspaceID,
		IntegrationID: integ.ID,
		Provider:      integ.Provider,
		ReplayKey:     action.ReplayKey,
		ExpiresAt:     now.Add(15 * time.Minute),
		Now:           now,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to record chatops action")
		return
	}
	if !claimed {
		writeError(w, http.StatusConflict, "replay detected")
		return
	}
	actorP := &auth.Principal{
		Kind:        auth.PrincipalUser,
		ID:          link.UserID,
		UserID:      link.UserID,
		WorkspaceID: integ.WorkspaceID,
		Email:       member.Email,
		Role:        member.RoleName,
		Permissions: append([]string(nil), member.Permissions...),
		Scopes:      models.ScopesFromPermissions(member.Permissions),
	}
	actorP.IndexPermissions()
	authCheck := &store.ChatOpsAuthCheck{
		IntegrationID:    integ.ID,
		Provider:         integ.Provider,
		ExternalTenantID: integ.ExternalTenantID,
		ExternalUserID:   action.ExternalUserID,
		UserID:           link.UserID,
		RequiredPerm:     models.PermFindingsSuppress,
	}
	buildAuditEvent := func(resourceType, resourceID string) models.SecurityLogEvent {
		event := s.buildAuditEvent(integ.WorkspaceID, actorP, "chatops.action."+action.Action, resourceType, resourceID, "success", fmt.Sprintf("executed ChatOps %s via %s", action.Action, integ.Provider), false)
		event.Timestamp = now
		event.Fields["provider"] = string(integ.Provider)
		event.Fields["integration_id"] = integ.ID
		event.Fields["external_tenant_id"] = integ.ExternalTenantID
		event.Fields["external_user_id"] = action.ExternalUserID
		return event
	}
	var target string
	switch action.Action {
	case "acknowledge":
		if strings.TrimSpace(action.CaseID) == "" {
			writeError(w, http.StatusBadRequest, "case_id is required")
			return
		}
		caseProj, visible, err := cases.LoadProjectedCase(ctx, s.store, actorP, action.CaseID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load case")
			return
		}
		if !visible {
			writeError(w, http.StatusNotFound, "case not found")
			return
		}
		c := caseProj.Case
		host := models.Host{ID: c.HostID, WorkspaceID: integ.WorkspaceID, Hostname: c.Hostname}
		if c.HostID != "" {
			loaded, herr := s.store.GetHost(ctx, integ.WorkspaceID, c.HostID)
			if herr != nil && !errors.Is(herr, store.ErrNotFound) {
				writeError(w, http.StatusInternalServerError, "unable to load host")
				return
			}
			if herr == nil && loaded != nil {
				host = *loaded
			}
		}
		configured := s.configuredBaseURL()
		event := buildAuditEvent("case", c.ID)
		var normEvent models.SecurityLogEvent
		auditParams, err := s.prepareHostTokenGovernanceAudit(event, now, &normEvent)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to prepare audit event")
			return
		}
		_, auditRes, err := s.store.AcknowledgeCaseWithAuditAtomic(ctx, store.ChatOpsAcknowledgeParams{
			WorkspaceID: integ.WorkspaceID,
			CaseID:      c.ID,
			Actor:       link.UserID,
			Reason:      action.Reason,
			Now:         now,
			AuthCheck:   authCheck,
			OutboxItems: alerts.BuildCaseAcknowledgeOutboxItems(integ.WorkspaceID, host, c, configured, now),
			BuildChannelOutboxItem: func(liveCase models.Case, channelID string) *models.DeliveryOutboxItem {
				return alerts.BuildCaseChannelOutboxItem(integ.WorkspaceID, host, liveCase, channelID, alerts.CaseAlertActionAcknowledge, configured, now)
			},
			Audit: auditParams,
		})
		if err != nil {
			writeCaseLifecycleError(w, err)
			return
		}
		s.wakeDeliveryOutboxWorkers()
		s.deliverGovernanceAuditRecorded(ctx, normEvent, auditRes)
		target = c.ID
	case "suppress":
		fingerprint := strings.TrimSpace(action.Fingerprint)
		if fingerprint == "" {
			writeError(w, http.StatusBadRequest, "fingerprint is required")
			return
		}
		policy, err := s.loadWorkspacePolicy(ctx, integ.WorkspaceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load policy")
			return
		}
		if err := notification.ValidateSuppressionRequest(policy, action.Reason, action.ExpiresHours); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var expiresAt *time.Time
		if action.ExpiresHours > 0 {
			expires := now.Add(time.Duration(action.ExpiresHours) * time.Hour)
			expiresAt = &expires
		}
		createdBy := member.Email
		if createdBy == "" {
			createdBy = link.UserID
		}
		sup := models.Suppression{
			ID:          id.New("sup"),
			WorkspaceID: integ.WorkspaceID,
			Fingerprint: fingerprint,
			Reason:      action.Reason,
			CreatedBy:   createdBy,
			ExpiresAt:   expiresAt,
			CreatedAt:   now,
		}
		event := buildAuditEvent("finding", fingerprint)
		var normEvent models.SecurityLogEvent
		auditParams, err := s.prepareHostTokenGovernanceAudit(event, now, &normEvent)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to prepare audit event")
			return
		}
		auditRes, err := s.store.UpsertSuppressionWithAuditAtomic(ctx, store.SuppressionWithAuditParams{
			Suppression: sup,
			AuthCheck:   authCheck,
			Audit:       auditParams,
		})
		if err != nil {
			mapEnterpriseStoreError(w, err, "unable to save suppression")
			return
		}
		if err := s.recalculateFindingHosts(ctx, integ.WorkspaceID, fingerprint, ""); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to recalculate host posture")
			return
		}
		s.deliverGovernanceAuditRecorded(ctx, normEvent, auditRes)
		target = fingerprint
	default:
		writeError(w, http.StatusBadRequest, "unsupported chatops action")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": action.Action, "target": target})
}

func readChatOpsActionBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("missing request body")
	}
	raw, err := decodeRawBoundedBody(w, r, defaultBodyLimit)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("empty request body")
	}
	return raw, nil
}

func hasPermission(perms []string, target string) bool {
	for _, perm := range perms {
		if perm == target {
			return true
		}
	}
	return false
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

func ticketSyncOutboxItem(workspaceID string, host models.Host, c models.Case, now time.Time) models.DeliveryOutboxItem {
	payload, _ := json.Marshal(ticketing.TicketSyncOutboxPayload{CaseID: c.ID, Action: "close_verified", HostID: host.ID})
	return models.DeliveryOutboxItem{
		WorkspaceID:   workspaceID,
		Kind:          models.DeliveryKindTicketSync,
		DedupeKey:     "ticket_sync:verified:" + c.ID + ":" + strconv.Itoa(c.Episode),
		PayloadJSON:   string(payload),
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
}

func sha256HexString(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
