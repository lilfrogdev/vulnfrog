package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

const declarativeWebhookSentinel = "vfdeclmasked-"

type WebhookRequest struct {
	ID                    string                    `json:"id,omitempty"`
	Name                  string                    `json:"name,omitempty"`
	URL                   string                    `json:"url,omitempty"`
	Enabled               *bool                     `json:"enabled,omitempty"`
	PayloadFormat         string                    `json:"payload_format,omitempty"`
	SigningSecret         *string                   `json:"signing_secret,omitempty"`
	GenerateSigningSecret bool                      `json:"generate_signing_secret,omitempty"`
	BearerToken           *string                   `json:"bearer_token,omitempty"`
	Headers               map[string]string         `json:"headers,omitempty"`
	MinSeverity           string                    `json:"min_severity,omitempty"`
	Events                *[]string                 `json:"events,omitempty"`
	CooldownMinutes       *int                      `json:"cooldown_minutes,omitempty"`
	MaxPerHour            *int                      `json:"max_per_hour,omitempty"`
	RepeatMode            string                    `json:"repeat_mode,omitempty"`
	IncludeMCPToken       *bool                     `json:"include_mcp_token,omitempty"`
	PromptTemplate        *string                   `json:"prompt_template,omitempty"`
	HostTags              *map[string]string        `json:"host_tags,omitempty"`
	Categories            *[]models.FindingCategory `json:"categories,omitempty"`
	TimeoutSeconds        *int                      `json:"timeout_seconds,omitempty"`
	PayloadMode           *string                   `json:"payload_mode,omitempty"`
}

type WebhookMutationResult struct {
	Webhook                models.Webhook `json:"webhook"`
	GeneratedSigningSecret string         `json:"generated_signing_secret,omitempty"`
}

type WebhookTestResponse struct {
	OK       bool                    `json:"ok"`
	Delivery *models.WebhookDelivery `json:"delivery,omitempty"`
	Error    string                  `json:"error,omitempty"`
}

type EventQuery struct {
	AfterID     string
	Limit       int
	Kinds       []string
	HostID      string
	MinSeverity string
	Format      string
}

type EventsResponse struct {
	Format      string            `json:"format"`
	Events      []json.RawMessage `json:"events"`
	NextAfterID string            `json:"next_after_id"`
	HasMore     bool              `json:"has_more"`
}

func (c *hubClient) ListWebhooks(ctx context.Context) ([]models.Webhook, error) {
	return getListParams[models.Webhook](c, ctx, "/api/v1/webhooks", "webhooks", nil)
}

func (c *hubClient) GetWebhook(ctx context.Context, id string) (models.Webhook, error) {
	return doKeyed[models.Webhook](c, ctx, http.MethodGet, "/api/v1/webhooks/"+url.PathEscape(id), "webhook", nil)
}

func (c *hubClient) CreateWebhook(ctx context.Context, req WebhookRequest) (models.Webhook, error) {
	res, err := c.CreateWebhookWithResult(ctx, req)
	return res.Webhook, err
}

func (c *hubClient) UpdateWebhook(ctx context.Context, id string, req WebhookRequest) (models.Webhook, error) {
	res, err := c.UpdateWebhookWithResult(ctx, id, req)
	return res.Webhook, err
}

func (c *hubClient) CreateWebhookWithResult(ctx context.Context, req WebhookRequest) (WebhookMutationResult, error) {
	return c.mutateWebhook(ctx, http.MethodPost, "/api/v1/webhooks", req)
}

func (c *hubClient) UpdateWebhookWithResult(ctx context.Context, id string, req WebhookRequest) (WebhookMutationResult, error) {
	return c.mutateWebhook(ctx, http.MethodPut, "/api/v1/webhooks/"+url.PathEscape(id), req)
}

func (c *hubClient) mutateWebhook(ctx context.Context, method, path string, req WebhookRequest) (WebhookMutationResult, error) {
	res, err := doSDK[WebhookRequest, WebhookMutationResult](c, ctx, method, path, nil, &req)
	if err != nil {
		return WebhookMutationResult{}, err
	}
	if !req.GenerateSigningSecret {
		res.GeneratedSigningSecret = ""
	}
	return res, nil
}

func (c *hubClient) DeleteWebhook(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/webhooks/"+url.PathEscape(id))
}

func (c *hubClient) TestWebhook(ctx context.Context, id string) (WebhookTestResponse, error) {
	return postInto[WebhookTestResponse](c, ctx, "/api/v1/webhooks/"+url.PathEscape(id)+"/test", struct{}{})
}

func (c *hubClient) ListWebhookDeliveries(ctx context.Context, webhookID string, limit int) ([]models.WebhookDelivery, error) {
	params := url.Values{}
	setPositiveInt(params, "limit", limit)
	if id := strings.TrimSpace(webhookID); id != "" {
		return getListParams[models.WebhookDelivery](c, ctx, "/api/v1/webhooks/"+url.PathEscape(id)+"/deliveries", "deliveries", params)
	}
	return getListParams[models.WebhookDelivery](c, ctx, "/api/v1/webhooks/deliveries", "deliveries", params)
}

func (c *hubClient) UpsertWebhook(ctx context.Context, wh models.Webhook) (models.Webhook, error) {
	req := WebhookRequest{
		ID:            wh.ID,
		Name:          wh.Name,
		URL:           wh.URL,
		Enabled:       addr(wh.Enabled),
		PayloadFormat: string(wh.PayloadFormat),
		MinSeverity:   string(wh.MinSeverity),
		RepeatMode:    wh.RepeatMode,
	}
	if wh.SigningSecret != "" && !strings.HasPrefix(wh.SigningSecret, declarativeWebhookSentinel) {
		req.SigningSecret = addr(wh.SigningSecret)
	}
	if wh.Headers != nil {
		headers := make(map[string]string, len(wh.Headers))
		for k, v := range wh.Headers {
			if masked, ok := unmaskDeclarativeHeader(v); ok {
				v = masked
			}
			headers[k] = v
		}
		req.Headers = headers
	}
	events := append([]string{}, wh.Events...)
	req.Events = &events
	req.CooldownMinutes = addr(wh.CooldownMinutes)
	req.MaxPerHour = addr(wh.MaxPerHour)
	req.IncludeMCPToken = addr(wh.IncludeMCPToken)
	req.PromptTemplate = addr(wh.PromptTemplate)
	if wh.RouteOptions.HostTags != nil {
		req.HostTags = addr(wh.RouteOptions.HostTags)
	}
	if wh.RouteOptions.Categories != nil {
		req.Categories = addr(wh.RouteOptions.Categories)
	}
	if wh.RouteOptions.TimeoutSeconds != nil {
		req.TimeoutSeconds = addr(*wh.RouteOptions.TimeoutSeconds)
	}
	if wh.RouteOptions.PayloadMode != "" {
		req.PayloadMode = addr(wh.RouteOptions.PayloadMode)
	}
	return doKeyed[models.Webhook](c, ctx, http.MethodPost, "/api/v1/webhooks", "webhook", req)
}

func declarativeExistingWebhook(wh models.Webhook) models.Webhook {
	if wh.SigningSecretConfigured {
		mask := wh.SigningSecretMasked
		if mask == "" {
			mask = "********"
		}
		wh.SigningSecret = declarativeWebhookSentinel + mask
	}
	wh.SigningSecretMasked = ""
	if len(wh.Headers) > 0 {
		headers := make(map[string]string, len(wh.Headers))
		for k, v := range wh.Headers {
			if webhooks.IsSensitiveHeader(k) && strings.HasPrefix(v, "****") {
				v = declarativeWebhookSentinel + v
			}
			headers[k] = v
		}
		wh.Headers = headers
	}
	return wh
}

func unmaskDeclarativeHeader(v string) (string, bool) {
	if !strings.HasPrefix(v, declarativeWebhookSentinel) {
		return v, false
	}
	return strings.TrimPrefix(v, declarativeWebhookSentinel), true
}

func webhookEqualForDeclarative(a, b models.Webhook) bool {
	normalize := func(w models.Webhook) models.Webhook {
		w.ID, w.WorkspaceID = "", ""
		w.CreatedAt, w.UpdatedAt = time.Time{}, time.Time{}
		w.DelegatedByUserID, w.DelegatedByType, w.DelegatedByKeyID, w.DelegatedPerms = "", "", "", nil
		w.SigningSecretMasked, w.ClearRouteOptions = "", false
		if len(w.Headers) == 0 {
			w.Headers = nil
		}
		if len(w.Events) == 0 {
			w.Events = nil
		}
		if len(w.RouteOptions.HostTags) == 0 {
			w.RouteOptions.HostTags = nil
		}
		if len(w.RouteOptions.Categories) == 0 {
			w.RouteOptions.Categories = nil
		}
		return w
	}
	return reflect.DeepEqual(normalize(a), normalize(b))
}

func (c *hubClient) QueryEvents(ctx context.Context, q EventQuery) (EventsResponse, error) {
	params := url.Values{}
	setQueryParam(params, "after_id", q.AfterID)
	if q.Limit > 0 {
		params.Set("limit", strconv.Itoa(q.Limit))
	}
	if len(q.Kinds) > 0 {
		params.Set("kind", strings.Join(q.Kinds, ","))
	}
	setQueryParam(params, "host_id", q.HostID)
	setQueryParam(params, "min_severity", q.MinSeverity)
	setQueryParam(params, "format", q.Format)
	data, err := c.do(ctx, http.MethodGet, "/api/v1/events", params, nil, "")
	if err != nil {
		return EventsResponse{}, err
	}
	var out EventsResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return EventsResponse{}, err
	}
	if out.Events == nil {
		out.Events = []json.RawMessage{}
	}
	return out, nil
}
