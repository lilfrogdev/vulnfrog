package api

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) handleListMaintenanceWindows(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	raw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("include_cancelled")))
	includeCancelled := raw == "true" || raw == "1"
	windows, err := s.store.ListMaintenanceWindows(r.Context(), p.WorkspaceID, includeCancelled)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list maintenance windows")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"maintenance_windows": nonNil(windows)})
}

func (s *Server) handleCreateMaintenanceWindow(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Scope    string            `json:"scope"`
		HostID   string            `json:"host_id"`
		Selector map[string]string `json:"selector"`
		StartsAt *time.Time        `json:"starts_at"`
		StartsMs int64             `json:"starts_ms"`
		EndsAt   *time.Time        `json:"ends_at"`
		EndsMs   int64             `json:"ends_ms"`
		Reason   string            `json:"reason"`
	}
	if err := decodeStrictBoundedJSON(w, r, &req, caseActionBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	scope := models.MaintenanceWindowScope(strings.ToLower(strings.TrimSpace(req.Scope)))
	if !models.ValidMaintenanceWindowScope(scope) {
		writeError(w, http.StatusBadRequest, "invalid scope")
		return
	}
	startsMs := req.StartsMs
	if startsMs == 0 && req.StartsAt != nil && !req.StartsAt.IsZero() {
		startsMs = req.StartsAt.UTC().UnixMilli()
	}
	endsMs := req.EndsMs
	if endsMs == 0 && req.EndsAt != nil && !req.EndsAt.IsZero() {
		endsMs = req.EndsAt.UTC().UnixMilli()
	}
	if startsMs <= 0 || endsMs <= startsMs {
		writeError(w, http.StatusBadRequest, "invalid time range")
		return
	}
	if endsMs-startsMs > models.MaxMaintenanceWindowDuration.Milliseconds() {
		writeError(w, http.StatusBadRequest, "maintenance window exceeds 30 days")
		return
	}
	reason, err := validateBoundedReason("reason", req.Reason, 512)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hostID := strings.TrimSpace(req.HostID)
	ctx := r.Context()
	var selector map[string]string
	switch scope {
	case models.MaintenanceScopeWorkspace:
		if hostID != "" || len(req.Selector) > 0 {
			writeError(w, http.StatusBadRequest, "workspace scope does not accept host_id or selector")
			return
		}
	case models.MaintenanceScopeHost:
		if hostID == "" {
			writeError(w, http.StatusBadRequest, "host_id is required for host scope")
			return
		}
		if len(req.Selector) > 0 {
			writeError(w, http.StatusBadRequest, "host scope does not accept selector")
			return
		}
		if host, err := s.store.GetHost(ctx, p.WorkspaceID, hostID); err != nil || host == nil {
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusInternalServerError, "unable to load host")
				return
			}
			writeError(w, http.StatusBadRequest, "host not found")
			return
		}
	case models.MaintenanceScopeTags:
		if hostID != "" {
			writeError(w, http.StatusBadRequest, "tags scope does not accept host_id")
			return
		}
		if len(req.Selector) == 0 {
			writeError(w, http.StatusBadRequest, "selector is required for tags scope")
			return
		}
		if err := models.ValidateHostTags(req.Selector); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		selector = req.Selector
	}
	now := time.Now().UTC()
	window := models.MaintenanceWindow{
		WorkspaceID: p.WorkspaceID,
		ID:          newMaintenanceWindowID(),
		Scope:       scope,
		HostID:      hostID,
		Selector:    selector,
		StartsMs:    startsMs,
		EndsMs:      endsMs,
		Reason:      reason,
		CreatedBy:   principalActor(p),
		CreatedMs:   now.UnixMilli(),
		Version:     1,
	}
	if err := s.store.CreateMaintenanceWindow(ctx, window); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "maintenance_window.create", "maintenance_window", window.ID, "success", "created maintenance window")
	writeJSON(w, http.StatusCreated, map[string]any{"maintenance_window": window})
}

func (s *Server) handleDeleteMaintenanceWindow(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	windowID := strings.TrimSpace(r.PathValue("id"))
	ctx := r.Context()
	now := time.Now().UTC()
	if err := s.store.CancelMaintenanceWindow(ctx, p.WorkspaceID, windowID, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "maintenance window not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to cancel maintenance window")
		return
	}
	for _, kind := range []string{models.DeliveryKindCaseOpened, models.DeliveryKindCaseWebhook, models.DeliveryKindWebhook} {
		if err := s.store.WakeDeferredDeliveriesByKind(ctx, p.WorkspaceID, kind, now); err != nil {
			log.Printf("api: wake deferred %s deliveries: %v", kind, err)
		}
	}
	s.wakeDeliveryOutboxWorkers()
	s.recordAudit(ctx, p.WorkspaceID, p, "maintenance_window.cancel", "maintenance_window", windowID, "success", "cancelled maintenance window")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
