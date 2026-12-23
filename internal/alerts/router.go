package alerts

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type AlertPayload struct {
	WorkspaceID    string                 `json:"workspace_id"`
	HostID         string                 `json:"host_id"`
	Hostname       string                 `json:"hostname"`
	Fingerprint    string                 `json:"fingerprint"`
	Title          string                 `json:"title"`
	Description    string                 `json:"description"`
	Remediation    string                 `json:"remediation,omitempty"`
	URL            string                 `json:"url,omitempty"`
	Severity       models.Severity        `json:"severity"`
	Category       models.FindingCategory `json:"category,omitempty"`
	ToxicFactors   []string               `json:"toxic_factors,omitempty"`
	RuleID         string                 `json:"rule_id,omitempty"`
	Controls       []string               `json:"controls,omitempty"`
	RemediationCmd string                 `json:"remediation_cmd,omitempty"`
	SentAt         time.Time              `json:"sent_at"`
}

type Router struct {
	st            store.Store
	httpClient    *http.Client
	smtpSend      smtpSendFunc
	tlsMinVersion uint16
	now           func() time.Time
}

func NewRouter(st store.Store, httpClient *http.Client) *Router {
	return NewRouterWithTLS(st, httpClient, tls.VersionTLS12)
}

func NewRouterWithTLS(st store.Store, httpClient *http.Client, tlsMinVersion uint16) *Router {
	if tlsMinVersion < tls.VersionTLS12 {
		tlsMinVersion = tls.VersionTLS12
	}
	if httpClient == nil {
		httpClient = netutil.DefaultWebhookEgressPolicy().Client(10*time.Second, netutil.ClientTLSConfigWithMinVersion(tlsMinVersion))
	}
	return &Router{
		st:            st,
		httpClient:    httpClient,
		tlsMinVersion: tlsMinVersion,
		now:           time.Now,
	}
}

func (r *Router) DispatchFindings(ctx context.Context, workspaceID string, host models.Host, findings []models.Finding, policy models.Policy, baseURL string) []models.AlertEvent {
	channels, err := r.st.ListAlertChannels(ctx, workspaceID)
	if err != nil {
		return nil
	}
	var events []models.AlertEvent
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		for _, f := range findings {
			if f.Status != models.FindingStatusOpen {
				continue
			}
			payload := findingAlert(workspaceID, host, f, baseURL, r.now())
			if ev := r.dispatch(ctx, ch, host, payload, policy); ev != nil {
				events = append(events, *ev)
			}
		}
	}
	return events
}

func (r *Router) DispatchHostOffline(ctx context.Context, workspaceID string, host models.Host, policy models.Policy, baseURL string) []models.AlertEvent {
	channels, err := r.st.ListAlertChannels(ctx, workspaceID)
	if err != nil {
		return nil
	}
	hostname := host.Hostname
	if hostname == "" {
		hostname = host.ID
	}
	payload := AlertPayload{
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    hostname,
		Fingerprint: "host-offline:" + host.ID,
		Title:       "Host offline: " + hostname,
		Description: fmt.Sprintf("%s has stopped sending heartbeats.", hostname),
		Remediation: "Check that the host is powered on and the Vulnfrog agent is running.",
		URL:         joinURL(baseURL, "/hosts/"+host.ID),
		Severity:    models.SeverityHigh,
		SentAt:      r.now(),
	}
	var events []models.AlertEvent
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if ev := r.dispatch(ctx, ch, host, payload, policy); ev != nil {
			events = append(events, *ev)
		}
	}
	return events
}

func (r *Router) TestChannel(ctx context.Context, workspaceID string, ch models.AlertChannel, baseURL string) error {
	payload := AlertPayload{
		WorkspaceID: workspaceID,
		Hostname:    "vulnfrog-test",
		Fingerprint: "test:" + ch.ID,
		Title:       "Vulnfrog test notification",
		Description: "This is a test notification from Vulnfrog. If you can read this, the channel is configured correctly.",
		Remediation: "No action required.",
		URL:         joinURL(baseURL, "/settings/alerts"),
		Severity:    models.SeverityInfo,
		Category:    models.CategoryExposure,
		RuleID:      "test-alert",
		SentAt:      r.now(),
	}
	payload = scrubAlertPayload(payload)
	event := models.AlertEvent{
		ID:          id.New("alert"),
		WorkspaceID: workspaceID,
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		Hostname:    payload.Hostname,
		Fingerprint: payload.Fingerprint,
		Severity:    payload.Severity,
		Title:       payload.Title,
		SentAt:      payload.SentAt,
	}
	n, err := r.notifierFor(ch)
	if err == nil {
		err = n.Notify(ctx, payload)
	}
	if err != nil {
		event.Status = "failed"
		event.Error = collectors.ScrubSecrets(err.Error())
	} else {
		event.Status = "sent"
	}
	_ = r.st.CreateAlertEvent(ctx, event)
	return err
}

func (r *Router) dispatch(ctx context.Context, ch models.AlertChannel, host models.Host, payload AlertPayload, policy models.Policy) *models.AlertEvent {
	payload = scrubAlertPayload(payload)
	threshold := ch.MinSeverity
	if threshold == "" {
		switch {
		case models.ValidAlertSeverity(policy.DefaultAlertSeverity):
			threshold = policy.DefaultAlertSeverity
		case policy.MinAlertSeverity != "":
			threshold = policy.MinAlertSeverity
		default:
			threshold = models.SeverityHigh
		}
	}
	if models.SeverityRank(payload.Severity) < models.SeverityRank(threshold) {
		return nil
	}
	now := r.now()
	lastSent, err := r.st.GetLastAlertSentAt(ctx, payload.WorkspaceID, ch.ID, payload.Fingerprint)
	if err == nil && lastSent != nil && policy.AlertCooldownMinutes > 0 {
		if now.Sub(*lastSent) < time.Duration(policy.AlertCooldownMinutes)*time.Minute {
			return nil
		}
	}
	event := r.sendAlert(ctx, ch, host.ID, payload, now)
	if event.Status == "failed" {
		data, err := json.Marshal(AlertOutboxPayload{ChannelID: ch.ID, HostID: host.ID, Payload: payload})
		if err == nil {
			window := time.Duration(max(1, policy.AlertCooldownMinutes)) * time.Minute
			key := fmt.Sprintf("alert:%s:%s:%s:%d", ch.ID, payload.Fingerprint, host.ID, now.Truncate(window).Unix())
			save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, err = r.st.EnqueueDelivery(save, models.DeliveryOutboxItem{
				WorkspaceID:   payload.WorkspaceID,
				Kind:          models.DeliveryKindAlert,
				DedupeKey:     key,
				PayloadJSON:   string(data),
				Attempts:      1,
				NextAttemptAt: now.Add(5 * time.Second),
				LastError:     event.Error,
			})
		}
		if err != nil {
			log.Printf("alert: enqueue failed for %s", event.ID)
		}
	}
	return &event
}

type AlertOutboxPayload struct {
	ChannelID string       `json:"channel_id"`
	HostID    string       `json:"host_id"`
	Payload   AlertPayload `json:"payload"`
}

func (r *Router) DeliverOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	var p AlertOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
		return err
	}
	ch, err := r.st.GetAlertChannel(ctx, item.WorkspaceID, p.ChannelID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !ch.Enabled {
		return nil
	}
	p.Payload.WorkspaceID = item.WorkspaceID
	event := r.sendAlert(ctx, *ch, p.HostID, scrubAlertPayload(p.Payload), r.now())
	if event.Status == "failed" {
		return errors.New(event.Error)
	}
	return nil
}

func (r *Router) sendAlert(ctx context.Context, ch models.AlertChannel, hostID string, payload AlertPayload, now time.Time) models.AlertEvent {
	event := models.AlertEvent{
		ID:          id.New("alert"),
		WorkspaceID: payload.WorkspaceID,
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		HostID:      hostID,
		Hostname:    payload.Hostname,
		Fingerprint: payload.Fingerprint,
		Severity:    payload.Severity,
		Title:       payload.Title,
		SentAt:      now,
	}
	n, err := r.notifierFor(ch)
	if err != nil {
		event.Status = "failed"
		event.Error = collectors.ScrubSecrets(err.Error())
	} else if err := n.Notify(ctx, payload); err != nil {
		event.Status = "failed"
		event.Error = collectors.ScrubSecrets(err.Error())
	} else {
		event.Status = "sent"
	}
	_ = r.st.CreateAlertEvent(ctx, event)
	return event
}

func findingAlert(workspaceID string, host models.Host, f models.Finding, baseURL string, sentAt time.Time) AlertPayload {
	hostname := f.Hostname
	if hostname == "" {
		hostname = host.Hostname
	}
	return AlertPayload{
		WorkspaceID:    workspaceID,
		HostID:         host.ID,
		Hostname:       hostname,
		Fingerprint:    f.Fingerprint,
		Title:          f.Title,
		Description:    f.Description,
		Remediation:    f.Remediation,
		URL:            joinURL(baseURL, "/findings/"+f.ID),
		Severity:       f.Severity,
		Category:       f.Category,
		ToxicFactors:   f.ToxicFactors,
		RuleID:         f.RuleID,
		Controls:       f.Controls,
		RemediationCmd: f.RemediationCmd,
		SentAt:         sentAt,
	}
}

func joinURL(base, path string) string {
	if base == "" {
		return ""
	}
	return strings.TrimRight(base, "/") + path
}

// scrubAlertPayload removes secret-like material from untrusted finding fields.
func scrubAlertPayload(p AlertPayload) AlertPayload {
	p.Title = collectors.ScrubSecrets(p.Title)
	p.Description = collectors.ScrubSecrets(p.Description)
	p.Remediation = collectors.ScrubSecrets(p.Remediation)
	p.RemediationCmd = collectors.ScrubSecrets(p.RemediationCmd)
	p.URL = secret.SanitizeURLSecrets(p.URL)
	if p.ToxicFactors != nil {
		factors := make([]string, len(p.ToxicFactors))
		for i, factor := range p.ToxicFactors {
			factors[i] = collectors.ScrubSecrets(factor)
		}
		p.ToxicFactors = factors
	}
	return p
}
