package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

func (s *Server) defaultAlertSeverity(ctx context.Context, workspaceID string) models.Severity {
	if policy, err := s.store.GetPolicy(ctx, workspaceID); err == nil && policy != nil {
		return policy.EffectiveDefaultAlertSeverity()
	}
	return models.SeverityHigh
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

func (s *Server) handleUpsertWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req wakeupRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()
	wakeup := models.AgentWakeup{
		ID:              req.ID,
		WorkspaceID:     p.WorkspaceID,
		Name:            req.Name,
		TargetType:      models.WakeupTargetType(req.TargetType),
		Enabled:         true,
		MinSeverity:     models.Severity(req.MinSeverity),
		Events:          req.Events,
		CooldownMinutes: wakeups.DefaultCooldownMinutes,
		MaxPerHour:      wakeups.DefaultMaxPerHour,
		IncludeMCPToken: req.IncludeMCPToken != nil && *req.IncludeMCPToken,
		Config:          req.Config,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if req.Enabled != nil {
		wakeup.Enabled = *req.Enabled
	}
	if req.CooldownMinutes != nil {
		wakeup.CooldownMinutes = *req.CooldownMinutes
	}
	if req.MaxPerHour != nil {
		wakeup.MaxPerHour = *req.MaxPerHour
	}
	if req.RepeatMode != nil {
		wakeup.RepeatMode = *req.RepeatMode
	}

	created := true
	var existing *models.AgentWakeup
	if wakeup.ID != "" {
		loaded, err := s.store.GetAgentWakeup(ctx, p.WorkspaceID, wakeup.ID)
		if err == nil {
			existing = loaded
			created = false
			wakeup.CreatedAt = existing.CreatedAt
			wakeup.Config = wakeups.MergeMaskedWakeupConfig(req.Config, existing.Config)
			if strings.TrimSpace(req.MinSeverity) == "" && strings.TrimSpace(string(existing.MinSeverity)) != "" {
				wakeup.MinSeverity = existing.MinSeverity
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load wakeup")
			return
		}
	}
	if wakeup.ID == "" {
		wakeup.ID = id.New("wkp")
	}
	if (existing != nil && existing.IncludeMCPToken) || wakeup.IncludeMCPToken {
		if !auth.CanDelegateWakeupMCPToken(p) {
			writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
			return
		}
	}
	if err := auth.ApplyWakeupDelegation(&wakeup, p); err != nil {
		writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		return
	}

	if err := wakeups.ValidateWakeupWithDefault(&wakeup, s.defaultAlertSeverity(ctx, p.WorkspaceID)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpsertAgentWakeupIfAuthorized(ctx, wakeup, auth.CanDelegateWakeupMCPToken(p)); err != nil {
		if errors.Is(err, store.ErrForbidden) {
			writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "wakeup id belongs to another workspace")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to save wakeup")
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "wakeup.upsert", "wakeup", wakeup.ID, "success", "saved agent wakeup")

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"wakeup": wakeups.MaskWakeupSecrets(wakeup)})
}

func (s *Server) handleUpdateWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	existing, err := s.store.GetAgentWakeup(ctx, p.WorkspaceID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "wakeup not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load wakeup")
		return
	}

	var req wakeupRequest
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	updated := *existing
	if req.Name != "" {
		updated.Name = req.Name
	}
	if req.TargetType != "" {
		updated.TargetType = models.WakeupTargetType(req.TargetType)
	}
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}
	if req.MinSeverity != "" {
		updated.MinSeverity = models.Severity(req.MinSeverity)
	}
	if req.Events != nil {
		updated.Events = req.Events
	}
	if req.CooldownMinutes != nil {
		updated.CooldownMinutes = *req.CooldownMinutes
	}
	if req.MaxPerHour != nil {
		updated.MaxPerHour = *req.MaxPerHour
	}
	if req.IncludeMCPToken != nil {
		updated.IncludeMCPToken = *req.IncludeMCPToken
	}
	if req.RepeatMode != nil {
		updated.RepeatMode = *req.RepeatMode
	}
	if req.Config != nil {
		updated.Config = wakeups.MergeMaskedWakeupConfig(req.Config, existing.Config)
	}
	updated.UpdatedAt = time.Now().UTC()
	if existing.IncludeMCPToken || updated.IncludeMCPToken {
		if !auth.CanDelegateWakeupMCPToken(p) {
			writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
			return
		}
	}
	if err := auth.ApplyWakeupDelegation(&updated, p); err != nil {
		writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		return
	}

	if err := wakeups.ValidateWakeupWithDefault(&updated, s.defaultAlertSeverity(ctx, p.WorkspaceID)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpsertAgentWakeupIfAuthorized(ctx, updated, auth.CanDelegateWakeupMCPToken(p)); err != nil {
		if errors.Is(err, store.ErrForbidden) {
			writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "wakeup id belongs to another workspace")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to save wakeup")
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "wakeup.upsert", "wakeup", updated.ID, "success", "updated agent wakeup")
	writeJSON(w, http.StatusOK, map[string]any{"wakeup": wakeups.MaskWakeupSecrets(updated)})
}

func (s *Server) handleDeleteWakeup(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	wakeupID := r.PathValue("id")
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
