package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

func TestWebhooksAPICRUDRBACMaskingTestAuditAndOutbox(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()

	// Verify cut SAML routes return 404.
	resp := env.request(http.MethodGet, "/api/v1/saml/providers", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodGet, "/auth/saml/sp_1/metadata", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	var (
		mu         sync.Mutex
		gotHeaders http.Header
		gotBody    []byte
		hits       atomic.Int32
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotHeaders = r.Header.Clone()
		gotBody = body
		mu.Unlock()
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)

	signingSecret := "0123456789abcdef_api_signing_secret"
	var createResp struct {
		Webhook models.Webhook `json:"webhook"`
	}
	resp, rawCreate := env.rawRequest(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name":             "Primary SOAR",
		"url":              receiver.URL + "/events",
		"enabled":          true,
		"payload_format":   "native",
		"signing_secret":   signingSecret,
		"headers":          map[string]string{"Authorization": "Bearer secret-api-token-9999", "X-Team": "secops"},
		"min_severity":     "high",
		"events":           []string{"case.opened", "finding.critical"},
		"cooldown_minutes": 15,
		"max_per_hour":     20,
		"repeat_mode":      "cooldown",
		"route_options":    map[string]any{"host_tags": map[string]string{"env": "prod"}},
	}, "")
	requireStatus(t, resp, http.StatusCreated)
	if strings.Contains(string(rawCreate), signingSecret) || strings.Contains(string(rawCreate), "secret-api-token-9999") {
		t.Fatalf("create webhook leaked raw secret: %s", rawCreate)
	}
	if err := json.Unmarshal(rawCreate, &createResp); err != nil {
		t.Fatalf("decode create webhook: %v", err)
	}
	wh := createResp.Webhook
	if !strings.HasPrefix(wh.ID, "whk_") || !wh.SigningSecretConfigured || !strings.HasPrefix(wh.SigningSecretMasked, "****") {
		t.Fatalf("unexpected created webhook: %+v", wh)
	}
	if wh.Headers["X-Team"] != "secops" || !strings.HasPrefix(wh.Headers["Authorization"], "****") {
		t.Fatalf("unexpected masked headers: %+v", wh.Headers)
	}
	if wh.RouteOptions.HostTags["env"] != "prod" {
		t.Fatalf("route_options not saved: %+v", wh.RouteOptions)
	}

	// GET single and list return masked secrets only.
	var getResp struct {
		Webhook models.Webhook `json:"webhook"`
	}
	resp, rawGet := env.rawRequest(http.MethodGet, "/api/v1/webhooks/"+wh.ID, nil, "")
	requireStatus(t, resp, http.StatusOK)
	if strings.Contains(string(rawGet), signingSecret) || strings.Contains(string(rawGet), "secret-api-token-9999") {
		t.Fatalf("get webhook leaked raw secret: %s", rawGet)
	}
	if err := json.Unmarshal(rawGet, &getResp); err != nil || getResp.Webhook.ID != wh.ID {
		t.Fatalf("get webhook = %+v err=%v", getResp, err)
	}

	var listResp struct {
		Webhooks []models.Webhook `json:"webhooks"`
	}
	resp = env.request(http.MethodGet, "/api/v1/webhooks", nil, "", &listResp)
	requireStatus(t, resp, http.StatusOK)
	if len(listResp.Webhooks) != 1 || listResp.Webhooks[0].ID != wh.ID {
		t.Fatalf("list webhooks = %+v", listResp.Webhooks)
	}

	// RBAC: alerts:read cannot write; alerts:write without all read perms cannot enable include_mcp_token.
	_, readOnlyKey := createTestAPIKey(t, env, "whk-read", []string{models.PermAlertsRead})
	resp = env.request(http.MethodGet, "/api/v1/webhooks", nil, readOnlyKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{"name": "Denied", "url": receiver.URL}, readOnlyKey, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodDelete, "/api/v1/webhooks/"+wh.ID, nil, readOnlyKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	_, writeOnlyKey := createTestAPIKey(t, env, "whk-write-only", []string{models.PermAlertsWrite})
	resp = env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name":              "Denied Token Hook",
		"url":               "https://hooks.example.com/agent",
		"include_mcp_token": true,
	}, writeOnlyKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	// Non-HTTPS URL with include_mcp_token is rejected even for owner.
	resp = env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name":              "Insecure Token Hook",
		"url":               "http://hooks.example.com/agent",
		"include_mcp_token": true,
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	// PATCH preserves masked secret and updates payload_format.
	var patchResp struct {
		Webhook models.Webhook `json:"webhook"`
	}
	resp = env.request(http.MethodPatch, "/api/v1/webhooks/"+wh.ID, map[string]any{
		"payload_format": "ocsf",
		"signing_secret": wh.SigningSecretMasked,
		"headers":        map[string]string{"Authorization": wh.Headers["Authorization"], "X-Team": "ir"},
	}, "", &patchResp)
	requireStatus(t, resp, http.StatusOK)
	if patchResp.Webhook.PayloadFormat != models.WebhookFormatOCSF || patchResp.Webhook.Headers["X-Team"] != "ir" {
		t.Fatalf("patched webhook = %+v", patchResp.Webhook)
	}

	// Test delivery dispatches real signed POST and records delivery history.
	var testResp struct {
		OK       bool                   `json:"ok"`
		Delivery models.WebhookDelivery `json:"delivery"`
		Error    string                 `json:"error"`
	}
	resp = env.request(http.MethodPost, "/api/v1/webhooks/"+wh.ID+"/test", nil, "", &testResp)
	requireStatus(t, resp, http.StatusOK)
	if !testResp.OK || testResp.Delivery.Status != models.WebhookDeliveryStatusSent || testResp.Delivery.HTTPStatus != http.StatusOK {
		t.Fatalf("test webhook = %+v", testResp)
	}
	mu.Lock()
	if gotHeaders.Get(webhooks.HeaderEvent) != models.WebhookEventTest {
		t.Fatalf("event header = %q, want webhook.test", gotHeaders.Get(webhooks.HeaderEvent))
	}
	if gotHeaders.Get("Authorization") != "Bearer secret-api-token-9999" {
		t.Fatalf("preserved Authorization header = %q", gotHeaders.Get("Authorization"))
	}
	if err := webhooks.VerifySignature(signingSecret, gotHeaders.Get(webhooks.HeaderTimestamp), gotBody, gotHeaders.Get(webhooks.HeaderSignature), time.Now().UTC(), 5*time.Minute); err != nil {
		t.Fatalf("HMAC verification on test webhook failed: %v", err)
	}
	mu.Unlock()

	// Deliveries endpoints (per-webhook and workspace-wide).
	var delivResp struct {
		Deliveries []models.WebhookDelivery `json:"deliveries"`
	}
	resp = env.request(http.MethodGet, "/api/v1/webhooks/"+wh.ID+"/deliveries", nil, "", &delivResp)
	requireStatus(t, resp, http.StatusOK)
	if len(delivResp.Deliveries) != 1 || delivResp.Deliveries[0].WebhookID != wh.ID {
		t.Fatalf("per-webhook deliveries = %+v", delivResp.Deliveries)
	}
	resp = env.request(http.MethodGet, "/api/v1/webhooks/deliveries", nil, "", &delivResp)
	requireStatus(t, resp, http.StatusOK)
	if len(delivResp.Deliveries) != 1 {
		t.Fatalf("workspace deliveries = %+v", delivResp.Deliveries)
	}

	// Outbox DeliveryKindWebhook dispatches through Server.ProcessDeliveryOutboxOnce.
	outboxHost := models.Host{
		ID:             "hst_outbox_prod",
		WorkspaceID:    models.DefaultWorkspaceID,
		Hostname:       "prod-outbox-1",
		OS:             "linux",
		Tags:           map[string]string{"env": "prod"},
		AgentTokenHash: "houtbox_prod",
	}
	if err := env.store.UpsertHost(ctx, outboxHost); err != nil {
		t.Fatalf("UpsertHost outbox: %v", err)
	}
	outboxPayload, _ := json.Marshal(webhooks.WebhookOutboxPayload{
		WebhookID:   wh.ID,
		DeliveryID:  "wdl_outbox_1",
		EventType:   models.WebhookEventFindingCritical,
		HostID:      outboxHost.ID,
		Fingerprint: "fp_outbox_1",
		Severity:    models.SeverityCritical,
		Title:       "Outbox critical alert",
	})
	if _, err := env.store.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		WorkspaceID:   models.DefaultWorkspaceID,
		Kind:          models.DeliveryKindWebhook,
		DedupeKey:     "webhook:test:outbox:1",
		PayloadJSON:   string(outboxPayload),
		MaxAttempts:   3,
		NextAttemptAt: time.Now().UTC().Add(-time.Second),
	}); err != nil {
		t.Fatalf("EnqueueDelivery: %v", err)
	}
	beforeHits := hits.Load()
	if processed := env.apiServer.ProcessDeliveryOutboxOnce(ctx); processed != 1 {
		t.Fatalf("ProcessDeliveryOutboxOnce = %d, want 1", processed)
	}
	if hits.Load() != beforeHits+1 {
		t.Fatalf("outbox webhook hits = %d, want %d", hits.Load(), beforeHits+1)
	}

	// Cross-workspace isolation: second workspace cannot read or delete default workspace's webhook.
	var createdWS struct {
		Workspace models.Workspace `json:"workspace"`
	}
	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Isolated", "slug": "isolated"}, "", &createdWS)
	requireStatus(t, resp, http.StatusCreated)
	if createdWS.Workspace.ID == "" {
		t.Fatalf("expected created workspace id, got %+v", createdWS)
	}
	resp = env.request(http.MethodGet, "/api/v1/webhooks/"+wh.ID+"?workspace="+createdWS.Workspace.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodDelete, "/api/v1/webhooks/"+wh.ID+"?workspace="+createdWS.Workspace.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	// Delete webhook and verify governance audit chain recorded create, update, test, delete.
	resp = env.request(http.MethodDelete, "/api/v1/webhooks/"+wh.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/webhooks/"+wh.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	snap, err := env.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("GetGovernanceChainSnapshot: %v", err)
	}
	if snap.HeadSeq < 4 {
		t.Fatalf("governance chain head_seq = %d, want >= 4 for create/update/test/delete", snap.HeadSeq)
	}
}

func TestWebhooksAPIAirgapModeBlocksTestDelivery(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)

	srv := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		BaseURL:            "http://hub.test",
		AirgapMode:         true,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	env := &testEnv{t: t, server: ts, client: &http.Client{}, store: st, auth: a, serverStore: st, apiServer: srv}
	env.setupAdmin()
	_, adminKey := createTestAPIKey(t, env, "airgap-admin", []string{models.PermAlertsRead, models.PermAlertsWrite})

	var created struct {
		Webhook models.Webhook `json:"webhook"`
	}
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "Airgap Hook",
		"url":  receiver.URL,
	}, adminKey, &created)
	requireStatus(t, resp, http.StatusCreated)

	var testResp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	resp = env.request(http.MethodPost, "/api/v1/webhooks/"+created.Webhook.ID+"/test", nil, adminKey, &testResp)
	requireStatus(t, resp, http.StatusOK)
	if testResp.OK || !strings.Contains(testResp.Error, "airgap_mode") {
		t.Fatalf("airgap test webhook = %+v, want airgap block", testResp)
	}
	if hits.Load() != 0 {
		t.Fatalf("airgap test dialed webhook %d times, want 0", hits.Load())
	}
}
