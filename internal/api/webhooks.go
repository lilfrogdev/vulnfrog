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
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

func (s *Server) registerWebhookRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/webhooks", s.withPerm(models.PermAlertsRead, s.handleListWebhooks))
	mux.HandleFunc("POST /api/v1/webhooks", s.withPerm(models.PermAlertsWrite, s.handleCreateWebhook))
	mux.HandleFunc("GET /api/v1/webhooks/deliveries", s.withPerm(models.PermAlertsRead, s.handleListWorkspaceWebhookDeliveries))
	mux.HandleFunc("GET /api/v1/webhooks/{id}", s.withPerm(models.PermAlertsRead, s.handleGetWebhook))
	mux.HandleFunc("PUT /api/v1/webhooks/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateWebhook))
	mux.HandleFunc("PATCH /api/v1/webhooks/{id}", s.withPerm(models.PermAlertsWrite, s.handleUpdateWebhook))
	mux.HandleFunc("DELETE /api/v1/webhooks/{id}", s.withPerm(models.PermAlertsWrite, s.handleDeleteWebhook))
	mux.HandleFunc("POST /api/v1/webhooks/{id}/test", s.withPerm(models.PermAlertsWrite, s.handleTestWebhook))
	mux.HandleFunc("GET /api/v1/webhooks/{id}/deliveries", s.withPerm(models.PermAlertsRead, s.handleListWebhookDeliveries))
}

func (s *Server) recordGovernanceAudit(ctx context.Context, workspaceID string, p *auth.Principal, action, resourceType, resourceID, outcome, message string) {
	now := s.currentTime()
	event := s.buildAuditEvent(workspaceID, p, action, resourceType, resourceID, outcome, message, false)
	s.appendGovernanceAuditEvent(ctx, event, now)
}

type webhookRequest struct {
	routeOptionsPatch
	ID                    string                            `json:"id"`
	Name                  string                            `json:"name"`
	URL                   string                            `json:"url"`
	Enabled               *bool                             `json:"enabled"`
	PayloadFormat         string                            `json:"payload_format"`
	SigningSecret         *string                           `json:"signing_secret"`
	GenerateSigningSecret bool                              `json:"generate_signing_secret,omitempty"`
	BearerToken           *string                           `json:"bearer_token,omitempty"`
	Headers               map[string]string                 `json:"headers"`
	MinSeverity           string                            `json:"min_severity"`
	Events                []string                          `json:"events"`
	CooldownMinutes       *int                              `json:"cooldown_minutes"`
	MaxPerHour            *int                              `json:"max_per_hour"`
	RepeatMode            *string                           `json:"repeat_mode"`
	IncludeMCPToken       *bool                             `json:"include_mcp_token"`
	PromptTemplate        *string                           `json:"prompt_template"`
	RouteOptions          *optionalField[routeOptionsPatch] `json:"route_options"`
}

func applyWebhookRequest(existing *models.Webhook, req webhookRequest, workspaceID string, now time.Time) (models.Webhook, error) {
	wh := models.Webhook{
		ID:              strings.TrimSpace(req.ID),
		WorkspaceID:     workspaceID,
		Enabled:         true,
		PayloadFormat:   models.WebhookFormatNative,
		CooldownMinutes: webhooks.DefaultCooldownMinutes,
		MaxPerHour:      webhooks.DefaultMaxPerHour,
		RepeatMode:      models.WebhookRepeatCooldown,
		CreatedAt:       now,
	}
	if existing != nil {
		wh = *existing
		wh.WorkspaceID = workspaceID
	}
	setIfNonZero(&wh.Name, req.Name)
	setIfNonZero(&wh.URL, req.URL)
	setIfNonZero(&wh.PayloadFormat, models.WebhookPayloadFormat(req.PayloadFormat))
	setIfNonZero(&wh.MinSeverity, models.Severity(req.MinSeverity))
	if req.Events != nil {
		wh.Events = req.Events
	}
	setIfSet(&wh.Enabled, req.Enabled)
	setIfSet(&wh.CooldownMinutes, req.CooldownMinutes)
	setIfSet(&wh.MaxPerHour, req.MaxPerHour)
	setIfSet(&wh.RepeatMode, req.RepeatMode)
	setIfSet(&wh.IncludeMCPToken, req.IncludeMCPToken)
	setIfSet(&wh.PromptTemplate, req.PromptTemplate)
	if err := webhooks.ApplyCredentials(&wh, existing, req.SigningSecret, req.GenerateSigningSecret, req.Headers, req.BearerToken); err != nil {
		return models.Webhook{}, err
	}
	if req.RouteOptions != nil && req.RouteOptions.Set {
		if req.RouteOptions.Null {
			wh.RouteOptions = models.NotificationRouteOptions{}
		} else {
			wh.RouteOptions = req.RouteOptions.Value.applyTo(wh.RouteOptions)
		}
	}
	wh.RouteOptions = req.routeOptionsPatch.applyTo(wh.RouteOptions)
	wh.ClearRouteOptions = false
	wh.UpdatedAt = now
	return wh, nil
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := s.store.ListWebhooks(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list webhooks")
		return
	}
	masked := make([]models.Webhook, 0, len(list))
	for _, wh := range list {
		masked = append(masked, webhooks.MaskWebhookSecrets(wh))
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": nonNil(masked)})
}

func (s *Server) handleGetWebhook(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	wh, err := s.store.GetWebhook(r.Context(), p.WorkspaceID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load webhook")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhook": webhooks.MaskWebhookSecrets(*wh)})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.saveWebhook(w, r, p, "")
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	s.saveWebhook(w, r, p, strings.TrimSpace(r.PathValue("id")))
}

func (s *Server) saveWebhook(w http.ResponseWriter, r *http.Request, p *auth.Principal, pathID string) {
	ctx := r.Context()
	var existing *models.Webhook
	if pathID != "" {
		lockKey := "webhook:" + p.WorkspaceID + ":" + pathID
		defer LockRouteConfig(lockKey)()
		defer s.routeConfigLocks.Lock(lockKey)()
		loaded, err := s.store.GetWebhook(ctx, p.WorkspaceID, pathID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load webhook")
			return
		}
		existing = loaded
	}

	var req webhookRequest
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
		lockKey := "webhook:" + p.WorkspaceID + ":" + reqID
		defer LockRouteConfig(lockKey)()
		defer s.routeConfigLocks.Lock(lockKey)()
		loaded, err := s.store.GetWebhook(ctx, p.WorkspaceID, reqID)
		if err == nil {
			existing = loaded
		} else if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load webhook")
			return
		}
	}

	wh, err := applyWebhookRequest(existing, req, p.WorkspaceID, s.currentTime())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if wh.ID == "" {
		wh.ID = id.New("whk")
	}
	if (existing != nil && existing.IncludeMCPToken && !auth.CanDelegateWebhookMCPToken(p)) || auth.ApplyWebhookDelegation(&wh, p) != nil {
		writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		return
	}
	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	if req.GenerateSigningSecret {
		wh.SigningSecret, err = webhooks.GenerateSigningSecret()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to generate signing secret")
			return
		}
		wh.SigningSecretConfigured = true
	}
	if err := webhooks.ValidateWebhookWithDefault(&wh, policy.EffectiveDefaultAlertSeverity()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if existing != nil {
		wh.ClearRouteOptions = !wh.RouteOptions.HasUpdate() && existing.RouteOptions.HasUpdate()
	}
	if err := s.store.UpsertWebhookIfAuthorized(ctx, wh, auth.CanDelegateWebhookMCPToken(p)); err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden: include_mcp_token requires alerts:write and all workspace read permissions")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "webhook name or id conflict")
		default:
			writeError(w, http.StatusInternalServerError, "unable to save webhook")
		}
		return
	}

	action := "webhook.create"
	msg := "created webhook"
	status := http.StatusCreated
	if existing != nil {
		action = "webhook.update"
		msg = "updated webhook"
		if req.GenerateSigningSecret {
			msg = "updated webhook (rotated signing secret)"
		}
		status = http.StatusOK
	}
	s.recordGovernanceAudit(ctx, p.WorkspaceID, p, action, "webhook", wh.ID, "success", msg)
	result := map[string]any{"webhook": webhooks.MaskWebhookSecrets(wh)}
	if req.GenerateSigningSecret {
		w.Header().Set("Cache-Control", "no-store")
		result["generated_signing_secret"] = wh.SigningSecret
	}
	writeJSON(w, status, result)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	webhookID := strings.TrimSpace(r.PathValue("id"))
	lockKey := "webhook:" + p.WorkspaceID + ":" + webhookID
	defer LockRouteConfig(lockKey)()
	defer s.routeConfigLocks.Lock(lockKey)()
	existing, err := s.store.GetWebhook(ctx, p.WorkspaceID, webhookID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load webhook")
		return
	}
	if existing.IncludeMCPToken && !auth.CanDelegateWebhookMCPToken(p) {
		writeError(w, http.StatusForbidden, "forbidden: deleting an include_mcp_token webhook requires alerts:write and all workspace read permissions")
		return
	}
	if err := s.store.DeleteWebhook(ctx, p.WorkspaceID, webhookID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to delete webhook")
		return
	}
	s.recordGovernanceAudit(ctx, p.WorkspaceID, p, "webhook.delete", "webhook", webhookID, "success", "deleted webhook")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": webhookID})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	webhookID := strings.TrimSpace(r.PathValue("id"))
	wh, err := s.store.GetWebhook(ctx, p.WorkspaceID, webhookID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load webhook")
		return
	}
	if wh.IncludeMCPToken && !auth.CanDelegateWebhookMCPToken(p) {
		writeError(w, http.StatusForbidden, "forbidden: testing an include_mcp_token webhook requires alerts:write and all workspace read permissions")
		return
	}
	if s.webhooks == nil {
		s.recordGovernanceAudit(ctx, p.WorkspaceID, p, "webhook.test", "webhook", wh.ID, "failure", "webhook dispatcher is not configured")
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "webhook dispatcher is not configured"})
		return
	}
	deliv, err := s.webhooks.SendTest(ctx, p.WorkspaceID, *wh, s.configuredBaseURL())
	if err != nil {
		s.recordGovernanceAudit(ctx, p.WorkspaceID, p, "webhook.test", "webhook", wh.ID, "failure", "webhook test dispatch failed")
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "delivery": deliv, "error": err.Error()})
		return
	}
	s.recordGovernanceAudit(ctx, p.WorkspaceID, p, "webhook.test", "webhook", wh.ID, "success", "dispatched webhook test")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "delivery": deliv})
}

func (s *Server) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	webhookID := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.store.GetWebhook(ctx, p.WorkspaceID, webhookID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load webhook")
		return
	}
	limit, ok := parseLimitParam(r, 50, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	deliveries, err := s.store.ListWebhookDeliveries(ctx, p.WorkspaceID, webhookID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list webhook deliveries")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": nonNil(deliveries)})
}

func (s *Server) handleListWorkspaceWebhookDeliveries(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	limit, ok := parseLimitParam(r, 50, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	webhookID := strings.TrimSpace(r.URL.Query().Get("webhook_id"))
	deliveries, err := s.store.ListWebhookDeliveries(r.Context(), p.WorkspaceID, webhookID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list webhook deliveries")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": nonNil(deliveries)})
}
