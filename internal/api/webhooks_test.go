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

func TestWebhooksAPIGeneratedSigningSecretAndBearerToken(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	t.Cleanup(func() { _ = env.logStore.Close() })
	env.setupAdmin()
	type delivery struct {
		headers http.Header
		body    []byte
	}
	received := make(chan delivery, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		received <- delivery{r.Header.Clone(), body}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)

	const path = "/api/v1/webhooks"
	const firstToken, nextToken = "private-first-1234", "private-next-5678"
	generate := func(method, target string, args map[string]any, status int) (models.Webhook, string) {
		t.Helper()
		args["generate_signing_secret"] = true
		resp, raw := env.rawRequest(method, target, args, "")
		requireStatus(t, resp, status)
		var res struct {
			Webhook   models.Webhook `json:"webhook"`
			Generated string         `json:"generated_signing_secret"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || len(res.Generated) != 64 || strings.Count(string(raw), res.Generated) != 1 {
			t.Fatal("expected a single generated signing secret and no-store")
		}
		if !res.Webhook.SigningSecretConfigured || res.Webhook.SigningSecretMasked != "****"+res.Generated[60:] ||
			strings.Contains(string(raw), firstToken) || strings.Contains(string(raw), nextToken) {
			t.Fatal("mutation did not mask webhook credentials")
		}
		return res.Webhook, res.Generated
	}
	wh, first := generate(http.MethodPost, path, map[string]any{
		"name": "signed", "url": receiver.URL + "/hook?token=private-query",
		"bearer_token": firstToken, "headers": map[string]string{"X-Team": "ops"},
	}, http.StatusCreated)
	if wh.Headers["Authorization"] != "****1234" || wh.URL != receiver.URL+"/hook?token=REDACTED" {
		t.Fatal("create did not mask authorization or URL")
	}
	target := path + "/" + wh.ID
	checkDelivery := func(key, authHeader, team string) {
		t.Helper()
		var result struct {
			OK bool `json:"ok"`
		}
		resp := env.request(http.MethodPost, target+"/test", nil, "", &result)
		requireStatus(t, resp, http.StatusOK)
		if !result.OK {
			t.Fatal("webhook test delivery failed")
		}
		got := <-received
		if got.headers.Get("Authorization") != authHeader || got.headers.Get("X-Team") != team {
			t.Fatal("unexpected credentials or team on delivery")
		}
		if err := webhooks.VerifySignature(key, got.headers.Get(webhooks.HeaderTimestamp), got.body, got.headers.Get(webhooks.HeaderSignature), time.Now(), 0); err != nil {
			t.Fatal(err)
		}
	}
	checkDelivery(first, "Bearer "+firstToken, "ops")
	rotated, second := generate(http.MethodPatch, target, map[string]any{
		"url": " " + wh.URL + " ", "bearer_token": " bEaReR\t " + nextToken + " ",
	}, http.StatusOK)
	if second == first || rotated.Headers["Authorization"] != "****5678" {
		t.Fatal("rotation did not replace signing and bearer credentials")
	}
	checkDelivery(second, "Bearer "+nextToken, "ops")
	checkMasked := func(raw []byte) {
		t.Helper()
		for _, value := range []string{"generated_signing_secret", first, second, firstToken, nextToken, "private-query"} {
			if strings.Contains(string(raw), value) {
				t.Fatal("read, update or audit exposed credentials")
			}
		}
	}
	for _, endpoint := range []string{target, path, "/api/v1/audit"} {
		resp, raw := env.rawRequest(http.MethodGet, endpoint, nil, "")
		requireStatus(t, resp, http.StatusOK)
		checkMasked(raw)
		if endpoint == "/api/v1/audit" && (!strings.Contains(string(raw), "created webhook") ||
			!strings.Contains(string(raw), "updated webhook (rotated signing secret)")) {
			t.Fatal("missing webhook creation or rotation audit entry")
		}
	}
	update := func(args map[string]any) {
		t.Helper()
		resp, raw := env.rawRequest(http.MethodPatch, target, args, "")
		requireStatus(t, resp, http.StatusOK)
		checkMasked(raw)
	}
	update(map[string]any{"bearer_token": " \t"})
	checkDelivery(second, "", "ops")
	update(map[string]any{"bearer_token": firstToken})
	update(map[string]any{"enabled": true})
	checkDelivery(second, "Bearer "+firstToken, "ops")
	update(map[string]any{"headers": map[string]string{}, "bearer_token": nextToken})
	checkDelivery(second, "Bearer "+nextToken, "")
	update(map[string]any{"url": receiver.URL + "/changed"})
	checkDelivery(second, "", "")
}

func TestWebhooksAPICredentialFailures(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, reader := createTestAPIKey(t, env, "webhook-reader", []string{models.PermAlertsRead})
	_, writer := createTestAPIKey(t, env, "webhook-writer", []string{models.PermAlertsWrite})
	const path = "/api/v1/webhooks"
	const url = "https://hooks.example.com/"
	const supplied = "user-supplied-secret-1234"
	var created struct {
		Webhook models.Webhook `json:"webhook"`
	}
	resp := env.request(http.MethodPost, path, map[string]any{
		"name": "existing", "url": url, "include_mcp_token": true, "signing_secret": supplied,
	}, "", &created)
	requireStatus(t, resp, http.StatusCreated)
	storedHook, err := env.store.GetWebhook(t.Context(), models.DefaultWorkspaceID, created.Webhook.ID)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	caseID := seedCaseForLinksTest(t, env, models.DefaultWorkspaceID)
	storedCase, err := env.store.GetCase(t.Context(), models.DefaultWorkspaceID, caseID)
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	caseToken, _, err := env.auth.MintCaseWebhookMCPToken(t.Context(), models.DefaultWorkspaceID, *storedHook, storedCase.ID, storedCase.Version, "", models.WebhookEventCaseOpened, "https://hub.test/mcp", time.Minute)
	if err != nil {
		t.Fatalf("MintCaseWebhookMCPToken: %v", err)
	}
	for i, tc := range []struct {
		args   map[string]any
		key    string
		status int
		want   string
	}{
		{map[string]any{"signing_secret": ""}, "", 400, "webhook: signing_secret and generate_signing_secret cannot both be set"},
		{map[string]any{"signing_secret": supplied}, "", 400, "signing_secret and generate_signing_secret"},
		{map[string]any{"bearer_token": "", "headers": map[string]string{" aUtHoRiZaTiOn ": supplied}}, "", 400, "webhook: bearer_token and Authorization header cannot both be set"},
		{map[string]any{"bearer_token": "Bearer ****1234"}, "", 400, "masked"},
		{map[string]any{"bearer_token": supplied + "\n"}, "", 400, "bearer_token"},
		{map[string]any{"min_severity": "invalid"}, "", 400, "min_severity"},
		{map[string]any{}, reader, 403, ""},
		{map[string]any{}, caseToken, 403, ""},
		{map[string]any{"include_mcp_token": true}, writer, 403, "forbidden"},
		{map[string]any{"id": created.Webhook.ID, "include_mcp_token": false}, writer, 403, "forbidden"},
		{map[string]any{"name": "existing"}, "", 409, "conflict"},
	} {
		if tc.args["name"] == nil {
			tc.args["name"] = "invalid"
		}
		tc.args["url"] = url
		tc.args["generate_signing_secret"] = true
		resp, raw := env.rawRequest(http.MethodPost, path, tc.args, tc.key)
		requireStatus(t, resp, tc.status)
		if !strings.Contains(string(raw), tc.want) || strings.Contains(string(raw), "generated_signing_secret") || strings.Contains(string(raw), supplied) {
			t.Errorf("unexpected or sensitive response for failure case %d", i)
		}
	}
	list, err := env.store.ListWebhooks(t.Context(), models.DefaultWorkspaceID)
	if err != nil || len(list) != 1 || list[0].SigningSecret != supplied || !list[0].IncludeMCPToken {
		t.Fatalf("failed requests changed stored credentials: %v", err)
	}
}
