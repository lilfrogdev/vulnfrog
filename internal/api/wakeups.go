package api

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

func (s *Server) defaultAlertSeverity(ctx context.Context, workspaceID string) (models.Severity, error) {
	policy, err := s.store.GetPolicy(ctx, workspaceID)
	if errors.Is(err, store.ErrNotFound) {
		return models.SeverityHigh, nil
	}
	if err != nil {
		return "", err
	}
	return policy.EffectiveDefaultAlertSeverity(), nil
}

func (s *Server) handleListWakeups(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := s.store.ListAgentWakeups(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list wakeups")
		return
	}
	masked := make([]models.AgentWakeup, 0, len(list))
	for _, wk := range list {
		masked = append(masked, wakeups.MaskWakeupSecrets(wk))
	}
	writeJSON(w, http.StatusOK, map[string]any{"wakeups": nonNil(masked)})
}

type wakeupRequest struct {
	routeOptionsPatch
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	TargetType      string            `json:"target_type"`
	Enabled         *bool             `json:"enabled"`
	MinSeverity     string            `json:"min_severity"`
	Events          []string          `json:"events"`
	CooldownMinutes *int              `json:"cooldown_minutes"`
	MaxPerHour      *int              `json:"max_per_hour"`
	IncludeMCPToken *bool             `json:"include_mcp_token"`
	RepeatMode      *string           `json:"repeat_mode"`
	Config          map[string]string `json:"config"`
}

func applyWakeupRequest(existing *models.AgentWakeup, req wakeupRequest, workspaceID string, now time.Time) models.AgentWakeup {
	wakeup := models.AgentWakeup{ID: req.ID, WorkspaceID: workspaceID, Enabled: true, CooldownMinutes: wakeups.DefaultCooldownMinutes, MaxPerHour: wakeups.DefaultMaxPerHour, CreatedAt: now, Config: req.Config}
	if existing != nil {
		wakeup = *existing
		wakeup.WorkspaceID = workspaceID
	}
	setIfNonZero(&wakeup.Name, req.Name)
	setIfNonZero(&wakeup.TargetType, models.WakeupTargetType(req.TargetType))
	setIfNonZero(&wakeup.MinSeverity, models.Severity(req.MinSeverity))
	if req.Events != nil {
		wakeup.Events = req.Events
	}
	setIfSet(&wakeup.Enabled, req.Enabled)
	setIfSet(&wakeup.CooldownMinutes, req.CooldownMinutes)
	setIfSet(&wakeup.MaxPerHour, req.MaxPerHour)
	setIfSet(&wakeup.IncludeMCPToken, req.IncludeMCPToken)
	setIfSet(&wakeup.RepeatMode, req.RepeatMode)
	if req.Config != nil && existing != nil {
		wakeup.Config = wakeups.MergeMaskedWakeupConfig(req.Config, existing.Config)
	}
	wakeup.RouteOptions = req.routeOptionsPatch.applyTo(wakeup.RouteOptions)
	wakeup.ClearRouteOptions = false
	wakeup.UpdatedAt = now
	return wakeup
}

func wakeupRoutingChanged(existing, updated models.AgentWakeup) bool {
	return updated.Enabled && (!existing.Enabled || updated.MinSeverity != existing.MinSeverity || !maps.Equal(updated.HostTags, existing.HostTags) || !slices.Equal(updated.Categories, existing.Categories) || !slices.Equal(updated.Events, existing.Events))
}

func (s *Server) handleUpsertWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.saveWakeup(w, r, p, "")
}

func (s *Server) handleUpdateWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.saveWakeup(w, r, p, r.PathValue("id"))
}

func (s *Server) saveWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal, pathID string) {
	ctx := r.Context()
	var existing *models.AgentWakeup
	if pathID != "" {
		defer s.routeConfigLocks.Lock("wakeup:" + p.WorkspaceID + ":" + pathID)()
		loaded, err := s.store.GetAgentWakeup(ctx, p.WorkspaceID, pathID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "wakeup not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load wakeup")
			return
		}
		existing = loaded
	}
	var req wakeupRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if pathID != "" && strings.TrimSpace(req.ID) != "" && strings.TrimSpace(req.ID) != pathID {
		writeError(w, http.StatusBadRequest, "id mismatch")
		return
	}
	if pathID == "" && strings.TrimSpace(req.ID) != "" {
		reqID := strings.TrimSpace(req.ID)
		defer s.routeConfigLocks.Lock("wakeup:" + p.WorkspaceID + ":" + reqID)()
		loaded, err := s.store.GetAgentWakeup(ctx, p.WorkspaceID, reqID)
		if err == nil {
			existing = loaded
		} else if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load wakeup")
			return
		}
	}
	wakeup := applyWakeupRequest(existing, req, p.WorkspaceID, time.Now().UTC())
	if wakeup.ID == "" {
		wakeup.ID = id.New("wkp")
	}
	if (existing != nil && existing.IncludeMCPToken && !auth.CanDelegateWakeupMCPToken(p)) || auth.ApplyWakeupDelegation(&wakeup, p) != nil {
		writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		return
	}
	severity, err := s.defaultAlertSeverity(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	if err := errors.Join(wakeups.ValidateWakeupWithDefault(&wakeup, severity), notification.ValidateWakeupRouteOptions(wakeup.TargetType, &wakeup.RouteOptions)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if existing != nil {
		wakeup.ClearRouteOptions = !wakeup.RouteOptions.HasUpdate() && existing.RouteOptions.HasUpdate()
	}
	needsRecheck := existing != nil && wakeupRoutingChanged(*existing, wakeup)
	if needsRecheck {
		if err := s.stageRouteRecheckSweep(ctx, p.WorkspaceID, "", "wakeup", wakeup.ID, "wakeup_route", wakeupRouteSig(wakeup)); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to schedule route recheck")
			return
		}
	}
	if err := s.store.UpsertAgentWakeupIfAuthorized(ctx, wakeup, auth.CanDelegateWakeupMCPToken(p)); err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "wakeup id belongs to another workspace")
		default:
			writeError(w, http.StatusInternalServerError, "unable to save wakeup")
		}
		return
	}
	if needsRecheck {
		s.wakeDeliveryOutboxWorkers()
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "wakeup.upsert", "wakeup", wakeup.ID, "success", "saved agent wakeup")
	status := http.StatusOK
	if existing == nil {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"wakeup": wakeups.MaskWakeupSecrets(wakeup)})
}

func (s *Server) handleDeleteWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	wakeupID := r.PathValue("id")
	defer s.routeConfigLocks.Lock("wakeup:" + p.WorkspaceID + ":" + wakeupID)()
	err := s.store.DeleteAgentWakeup(r.Context(), p.WorkspaceID, wakeupID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "wakeup not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete wakeup")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "wakeup.delete", "wakeup", wakeupID, "success", "deleted agent wakeup")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func permissionsCover(have, need []string) bool {
	set := make(map[string]struct{}, len(have))
	for _, perm := range have {
		set[perm] = struct{}{}
	}
	for _, perm := range need {
		if _, ok := set[perm]; !ok {
			return false
		}
	}
	return true
}

func (s *Server) wakeupDelegatorActive(ctx context.Context, workspaceID string, w models.AgentWakeup) bool {
	required := append(models.ReadOnlyPermissions(), models.PermAlertsWrite)
	if len(w.DelegatedPerms) > 0 && !permissionsCover(w.DelegatedPerms, models.ReadOnlyPermissions()) {
		return false
	}
	switch w.DelegatedByType {
	case models.WakeupDelegatorSession, models.WakeupDelegatorOAuth:
		member, err := s.store.GetWorkspaceMember(ctx, workspaceID, w.DelegatedByUserID)
		if err != nil || member == nil {
			return false
		}
		return permissionsCover(member.Permissions, required) && permissionsCover(member.Permissions, w.DelegatedPerms)
	case models.WakeupDelegatorAPIKey:
		keys, err := s.store.ListAPIKeys(ctx, workspaceID)
		if err != nil {
			return false
		}
		now := time.Now().UTC()
		for _, k := range keys {
			if k.ID != w.DelegatedByKeyID {
				continue
			}
			if k.ExpiresAt != nil && !k.ExpiresAt.After(now) {
				return false
			}
			perms := models.PermissionsForScopes(k.Scopes)
			return permissionsCover(perms, required) && permissionsCover(perms, w.DelegatedPerms)
		}
		return false
	default:
		return false
	}
}

func (s *Server) handleTestWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	wakeup, err := s.store.GetAgentWakeup(r.Context(), p.WorkspaceID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "wakeup not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load wakeup")
		return
	}
	if wakeup.IncludeMCPToken && !auth.CanDelegateWakeupMCPToken(p) {
		writeError(w, http.StatusForbidden, "forbidden: testing an include_mcp_token wakeup requires alerts:write and all workspace read permissions")
		return
	}
	if wakeup.IncludeMCPToken && !s.wakeupDelegatorActive(r.Context(), p.WorkspaceID, *wakeup) {
		s.recordAudit(r.Context(), p.WorkspaceID, p, "wakeup.test", "wakeup", wakeup.ID, "failure", "wakeup delegation denied")
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "wakeup delegation denied"})
		return
	}
	if s.wakeups == nil {
		s.recordAudit(r.Context(), p.WorkspaceID, p, "wakeup.test", "wakeup", wakeup.ID, "failure", "wakeup dispatcher is not configured")
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "wakeup dispatcher is not configured"})
		return
	}
	ev, err := s.wakeups.TestWakeup(r.Context(), p.WorkspaceID, *wakeup, s.configuredBaseURL())
	if err != nil {
		s.recordAudit(r.Context(), p.WorkspaceID, p, "wakeup.test", "wakeup", wakeup.ID, "failure", "wakeup test dispatch failed")
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "event": ev, "error": err.Error()})
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "wakeup.test", "wakeup", wakeup.ID, "success", "dispatched wakeup test")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "event": ev})
}

func (s *Server) handleListWakeupEvents(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	limit, ok := parseLimitParam(r, 100, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	events, err := s.store.ListWakeupEvents(r.Context(), p.WorkspaceID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list wakeup events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": nonNil(events)})
}
