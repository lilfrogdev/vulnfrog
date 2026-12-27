package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// buildAuditEvent constructs one REST audit event; callers must never pass secrets.
func (s *Server) buildAuditEvent(workspaceID string, p *auth.Principal, action, resourceType, resourceID, outcome, message string, redactActorDisplay bool) models.SecurityLogEvent {
	actor := "system"
	actorType := "system"
	actorID := ""
	clientID := ""
	if p != nil {
		actorType = string(p.Kind)
		switch {
		case strings.TrimSpace(p.Email) != "":
			actor = p.Email
		case strings.TrimSpace(p.Name) != "":
			actor = p.Name
		case strings.TrimSpace(p.ClientID) != "":
			actor = p.ClientID
		case strings.TrimSpace(p.ID) != "":
			actor = p.ID
		}
		if p.Kind == auth.PrincipalAPIKey {
			actorID = p.ID
		} else {
			actorID = p.UserID
			if actorID == "" {
				actorID = p.ID
			}
		}
		clientID = p.ClientID
	}
	if redactActorDisplay {
		switch {
		case strings.TrimSpace(actorID) != "":
			actor = actorID
		case strings.TrimSpace(clientID) != "":
			actor = clientID
		default:
			actor = "system"
		}
	}

	fields := map[string]string{
		"actor_type":    actorType,
		"actor_id":      actorID,
		"transport":     "rest",
		"resource_type": resourceType,
		"resource_id":   resourceID,
		"outcome":       outcome,
	}
	if clientID != "" {
		fields["client_id"] = clientID
	}

	return models.SecurityLogEvent{
		ID:          id.New("aud"),
		WorkspaceID: workspaceID,
		Hostname:    "server",
		Timestamp:   time.Now().UTC(),
		Source:      "audit",
		Category:    action,
		Severity:    models.SeverityInfo,
		Actor:       actor,
		Process:     "rest",
		Message:     message,
		Fields:      fields,
	}
}

// recordAudit appends one REST audit event; callers must never pass secrets.
func (s *Server) recordAudit(ctx context.Context, workspaceID string, p *auth.Principal, action, resourceType, resourceID, outcome, message string) {
	if s.logStore == nil {
		return
	}
	event := s.buildAuditEvent(workspaceID, p, action, resourceType, resourceID, outcome, message, false)
	s.appendAudit(ctx, event)
}

// recordSSOAudit appends one OIDC SSO audit event; callers must never pass secrets.
func (s *Server) recordSSOAudit(ctx context.Context, workspaceID, action, outcome, email, userID, role, issuer, subject, reason string, provisioned bool) {
	if s.logStore == nil {
		return
	}
	severity := models.SeverityInfo
	actor := strings.TrimSpace(email)
	actorType := "user"
	if actor == "" {
		actor = "anonymous"
		actorType = "anonymous"
	}
	if action == "auth.sso.denied" || outcome == "denied" || outcome == "failure" {
		severity = models.SeverityMedium
	}
	fields := map[string]string{
		"actor_type": actorType,
		"actor_id":   userID,
		"transport":  "oidc",
		"outcome":    outcome,
		"issuer":     issuer,
	}
	if strings.TrimSpace(email) != "" {
		fields["email"] = email
	}
	if strings.TrimSpace(role) != "" {
		fields["role"] = role
	}
	if strings.TrimSpace(subject) != "" {
		fields["subject"] = subject
	}
	if strings.TrimSpace(reason) != "" {
		fields["reason"] = collectors.ScrubSecrets(reason)
	}
	if provisioned {
		fields["provisioned"] = "true"
	}
	message := "OIDC SSO login succeeded"
	if action == "auth.sso.denied" {
		message = "OIDC SSO login denied"
		if strings.TrimSpace(reason) != "" {
			message += ": " + reason
		}
	}
	event := models.SecurityLogEvent{
		ID:          id.New("aud"),
		WorkspaceID: workspaceID,
		Hostname:    "server",
		Timestamp:   time.Now().UTC(),
		Source:      "audit",
		Category:    action,
		Severity:    severity,
		Actor:       actor,
		Process:     "oidc",
		Message:     message,
		Fields:      fields,
	}
	s.appendAudit(ctx, event)
}

func (s *Server) auditService() *audit.Service {
	if s.services != nil && s.services.Audit != nil {
		return s.services.Audit
	}
	return audit.NewService(audit.ServiceOptions{
		Store:         s.store,
		LogStore:      s.logStore,
		LeaseDuration: s.outboxLeaseDuration,
		RetryBackoff:  s.outboxRetryBackoff,
		OnOutboxWake:  s.wakeDeliveryOutboxWorkers,
	})
}

func (s *Server) appendAudit(ctx context.Context, event models.SecurityLogEvent) {
	if _, err := s.auditService().Record(ctx, event); err != nil {
		log.Printf("audit: record failed for %s: %v", event.ID, collectors.ScrubSecrets(err.Error()))
	}
}

func (s *Server) deliverAuditOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	return s.auditService().DeliverOutboxItem(ctx, item)
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	_, hasCheckpoint := query["checkpoint"]
	_, hasSeq := query["checkpoint_seq"]
	_, hasHash := query["checkpoint_hash"]
	if hasCheckpoint && (hasSeq || hasHash) {
		writeError(w, http.StatusBadRequest, "invalid checkpoint")
		return
	}
	var cp *models.AuditCheckpoint
	switch {
	case hasCheckpoint:
		parsed, err := audit.ParseCheckpoint(query.Get("checkpoint"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid checkpoint")
			return
		}
		cp = &parsed
	case hasSeq || hasHash:
		if !hasSeq || !hasHash {
			writeError(w, http.StatusBadRequest, "invalid checkpoint")
			return
		}
		parsed, err := audit.ParseCheckpoint(strings.TrimSpace(query.Get("checkpoint_seq")) + ":" + strings.TrimSpace(query.Get("checkpoint_hash")))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid checkpoint")
			return
		}
		cp = &parsed
	}
	res, err := s.auditService().Verify(r.Context(), p.WorkspaceID, audit.VerifyOptions{Checkpoint: cp})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to verify audit log")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleQueryAudit(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if s.logStore == nil {
		writeJSON(w, http.StatusOK, models.LogQueryResult{
			Events: []models.SecurityLogEvent{},
			Total:  0,
			Stats:  models.LogStoreStats{Driver: "none"},
		})
		return
	}

	query := r.URL.Query()
	q := models.LogQuery{
		Cursor:   query.Get("cursor"),
		Category: strings.TrimSpace(query.Get("action")),
		Actor:    strings.TrimSpace(query.Get("actor")),
		Query:    strings.TrimSpace(query.Get("q")),
		Source:   "audit",
	}
	if raw := strings.TrimSpace(query.Get("since")); raw != "" {
		since, err := parseLogSince(raw, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since")
			return
		}
		q.Since = since
	}
	limit, ok := parseLimitParam(r, 100, 500)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	q.Limit = limit

	res, err := s.logStore.Query(r.Context(), p.WorkspaceID, q)
	if errors.Is(err, logstore.ErrInvalidCursor) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to query audit log")
		return
	}
	res.Events = nonNil(res.Events)
	writeJSON(w, http.StatusOK, res)
}
