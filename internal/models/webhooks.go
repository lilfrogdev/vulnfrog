package models

import "time"

type NotificationRouteOptions = RouteOptions

type WebhookPayloadFormat string

const (
	WebhookFormatNative  WebhookPayloadFormat = "native"
	WebhookFormatCompact WebhookPayloadFormat = "compact"
	WebhookFormatOCSF    WebhookPayloadFormat = "ocsf"
)

const (
	DeliveryKindWebhook     = "webhook"
	DeliveryKindCaseWebhook = "case_webhook"
)

const (
	WebhookRepeatCooldown = "cooldown"
	WebhookRepeatOnce     = "once"
)

const (
	WebhookDelegatorSession     = "session"
	WebhookDelegatorAPIKey      = "api_key"
	WebhookDelegatorOAuth       = "oauth"
	WebhookDelegatorDeclarative = "declarative"
)

const (
	WebhookEventCaseOpened       = "case.opened"
	WebhookEventCaseAcknowledged = "case.acknowledged"
	WebhookEventCaseVerified     = "case.verified"
	WebhookEventCaseResolved     = "case.resolved"
	WebhookEventCaseReopened     = "case.reopened"
	WebhookEventFindingCritical  = "finding.critical"
	WebhookEventFindingHigh      = "finding.high"
	WebhookEventRuntimeAlert     = "runtime.alert"
	WebhookEventFIMChanged       = "fim.changed"
	WebhookEventAttackPathOpened = "attack_path.opened"
	WebhookEventCVEKEV           = "cve.kev"
	WebhookEventTest             = "webhook.test"
)

const (
	WebhookDeliveryStatusSent                = "sent"
	WebhookDeliveryStatusFailed              = "failed"
	WebhookDeliveryStatusCooldownSkipped     = "cooldown_skipped"
	WebhookDeliveryStatusOnceSkipped         = "once_skipped"
	WebhookDeliveryStatusRateLimited         = "rate_limited"
	WebhookDeliveryStatusStormPaused         = "storm_paused"
	WebhookDeliveryStatusMaintenanceDeferred = "maintenance_deferred"
)

type Webhook struct {
	ID                      string                   `json:"id"`
	WorkspaceID             string                   `json:"workspace_id"`
	Name                    string                   `json:"name"`
	URL                     string                   `json:"url"`
	Enabled                 bool                     `json:"enabled"`
	PayloadFormat           WebhookPayloadFormat     `json:"payload_format"`
	SigningSecret           string                   `json:"-"`
	SigningSecretConfigured bool                     `json:"signing_secret_configured"`
	SigningSecretMasked     string                   `json:"signing_secret_masked,omitempty"`
	Headers                 map[string]string        `json:"headers,omitempty"`
	MinSeverity             Severity                 `json:"min_severity"`
	Events                  []string                 `json:"events"`
	CooldownMinutes         int                      `json:"cooldown_minutes"`
	MaxPerHour              int                      `json:"max_per_hour"`
	RepeatMode              string                   `json:"repeat_mode"`
	IncludeMCPToken         bool                     `json:"include_mcp_token"`
	PromptTemplate          string                   `json:"prompt_template,omitempty"`
	RouteOptions            NotificationRouteOptions `json:"route_options,omitempty"`
	ClearRouteOptions       bool                     `json:"-"`
	DelegatedByUserID       string                   `json:"-"`
	DelegatedByType         string                   `json:"-"`
	DelegatedByKeyID        string                   `json:"-"`
	DelegatedPerms          []string                 `json:"-"`
	CreatedAt               time.Time                `json:"created_at"`
	UpdatedAt               time.Time                `json:"updated_at"`
}

type WebhookDelivery struct {
	ID            string               `json:"id"`
	WorkspaceID   string               `json:"workspace_id"`
	WebhookID     string               `json:"webhook_id"`
	WebhookName   string               `json:"webhook_name,omitempty"`
	EventType     string               `json:"event_type"`
	PayloadFormat WebhookPayloadFormat `json:"payload_format"`
	CaseID        string               `json:"case_id,omitempty"`
	HostID        string               `json:"host_id,omitempty"`
	Hostname      string               `json:"hostname,omitempty"`
	Fingerprint   string               `json:"fingerprint,omitempty"`
	Severity      Severity             `json:"severity,omitempty"`
	Title         string               `json:"title,omitempty"`
	Status        string               `json:"status"`
	HTTPStatus    int                  `json:"http_status,omitempty"`
	Error         string               `json:"error,omitempty"`
	SentAt        time.Time            `json:"sent_at"`
}
