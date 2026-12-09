package api

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// recordAudit appends one REST audit event; callers must never pass secrets.
func (s *Server) recordAudit(ctx context.Context, workspaceID string, p *auth.Principal, action, resourceType, resourceID, outcome, message string) {
	if s.logStore == nil {
		return
	}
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
		actorID = p.UserID
		if actorID == "" {
			actorID = p.ID
		}
		clientID = p.ClientID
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

	event := models.SecurityLogEvent{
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
	if err := s.logStore.Append(ctx, workspaceID, []models.SecurityLogEvent{event}); err != nil {
		log.Printf("audit: append %s failed: %v", action, err)
	}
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
		fields["reason"] = reason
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
	if err := s.logStore.Append(ctx, workspaceID, []models.SecurityLogEvent{event}); err != nil {
		log.Printf("audit: append %s failed: %v", action, err)
	}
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
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to query audit log")
		return
	}
	res.Events = nonNil(res.Events)
	writeJSON(w, http.StatusOK, res)
}
