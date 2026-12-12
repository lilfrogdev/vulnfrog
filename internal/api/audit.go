package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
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

type auditOutboxPayload struct {
	ID        string            `json:"id"`
	Timestamp time.Time         `json:"timestamp"`
	Category  string            `json:"category"`
	Severity  models.Severity   `json:"severity"`
	Actor     string            `json:"actor"`
	Process   string            `json:"process"`
	Message   string            `json:"message"`
	Fields    map[string]string `json:"fields,omitempty"`
}

func scrubAuditFields(fields map[string]string) map[string]string {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		out[k] = collectors.ScrubSecrets(v)
	}
	return out
}

func (s *Server) appendAudit(ctx context.Context, event models.SecurityLogEvent) {
	event.Message = collectors.ScrubSecrets(event.Message)
	event.Fields = scrubAuditFields(event.Fields)
	err := s.logStore.Append(ctx, event.WorkspaceID, []models.SecurityLogEvent{event})
	if err == nil {
		return
	}
	if s.store == nil {
		log.Printf("audit: append failed for %s", event.ID)
		return
	}
	lastError := collectors.ScrubSecrets(err.Error())
	data, err := json.Marshal(auditOutboxPayload{
		ID:        event.ID,
		Timestamp: event.Timestamp,
		Category:  event.Category,
		Severity:  event.Severity,
		Actor:     event.Actor,
		Process:   event.Process,
		Message:   event.Message,
		Fields:    event.Fields,
	})
	if err == nil {
		save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err = s.store.EnqueueDelivery(save, models.DeliveryOutboxItem{
			WorkspaceID:   event.WorkspaceID,
			Kind:          models.DeliveryKindAudit,
			DedupeKey:     "audit:" + event.ID,
			PayloadJSON:   string(data),
			Attempts:      1,
			NextAttemptAt: time.Now().UTC().Add(5 * time.Second),
			LastError:     lastError,
		})
	}
	if err != nil {
		log.Printf("audit: enqueue failed for %s", event.ID)
		return
	}
	s.wakeDeliveryOutboxWorkers()
}

func (s *Server) deliverAuditOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	if s.logStore == nil {
		return errors.New("audit store unavailable")
	}
	var p auditOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
		return err
	}
	event := models.SecurityLogEvent{
		ID:          p.ID,
		WorkspaceID: item.WorkspaceID,
		Hostname:    "server",
		Timestamp:   p.Timestamp,
		Source:      "audit",
		Category:    p.Category,
		Severity:    p.Severity,
		Actor:       p.Actor,
		Process:     p.Process,
		Message:     collectors.ScrubSecrets(p.Message),
		Fields:      scrubAuditFields(p.Fields),
	}
	return s.logStore.Append(ctx, item.WorkspaceID, []models.SecurityLogEvent{event})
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
