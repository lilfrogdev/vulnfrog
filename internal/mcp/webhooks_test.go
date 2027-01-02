package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

func mustCallTool(t *testing.T, s *Server, token, name string, args map[string]any) map[string]any {
	t.Helper()
	result, text, isErr := callTool(t, s, token, name, args)
	if isErr {
		t.Fatalf("%s failed: %s", name, text)
	}
	return result
}

func expectToolError(t *testing.T, s *Server, token, name string, args map[string]any, want string) {
	t.Helper()
	if _, text, isErr := callTool(t, s, token, name, args); !isErr || !strings.Contains(text, want) {
		t.Fatalf("%s error = %q, isError = %v, want %q", name, text, isErr, want)
	}
}

func TestRemovedToolsAreUnknown(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "operator", auth.ScopeRead, auth.ScopeWrite)
	for _, name := range []string{
		"list_alert_channels", "upsert_alert_channel", "list_wakeups", "upsert_wakeup",
		"delete_wakeup", "test_wakeup", "create_enrollment_token",
	} {
		params := map[string]any{"name": name, "arguments": map[string]any{}}
		evExpectError(t, rpc(t, s, token, "tools/call", params), -32602, "Unknown tool: "+name)
		evExpectError(t, evRequest(t, s, token, "tools/call", params, evModernHeaders("tools/call", name)), -32602, "Unknown tool: "+name)
	}
}

func TestWebhookSecretsAndDestinationChanges(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	writer := createKey(t, a, "writer", models.PermAlertsWrite)
	reader := createKey(t, a, "reader", models.PermAlertsRead)
	ts, received, headers := newWebhookTargetWithHeaders(t, s)
	const signingSecret = "signing-secret-for-test-4321"
	const authorization = "Bearer private-credential-9876"
	const querySecret = "private-url-token"
	originalURL := ts.URL + "/first?token=" + querySecret
	checkMasked := func(wh map[string]any) {
		t.Helper()
		raw, err := json.Marshal(wh)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{signingSecret, authorization, querySecret} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("webhook response exposed a secret")
			}
		}
		if wh["url"] != ts.URL+"/first?token=REDACTED" || wh["signing_secret"] != nil ||
			wh["signing_secret_configured"] != true || wh["signing_secret_masked"] != "****4321" {
			t.Fatal("signing secret or URL was not masked correctly")
		}
		h := asMap(t, wh["headers"])
		if h["Authorization"] != "****9876" || h["X-Team"] != "ops" {
			t.Fatal("unexpected sensitive or public header value")
		}
	}
	created := mustCallTool(t, s, writer, "upsert_webhook", map[string]any{
		"name": "SOC", "url": originalURL, "signing_secret": signingSecret,
		"headers": map[string]string{"Authorization": authorization, "X-Team": "ops"},
	})
	wh := asMap(t, created["webhook"])
	checkMasked(wh)
	id := wh["id"].(string)
	if id == "" || wh["enabled"] != true || wh["min_severity"] != "high" || wh["payload_format"] != "native" ||
		wh["cooldown_minutes"] != float64(30) || wh["max_per_hour"] != float64(10) || wh["repeat_mode"] != "cooldown" ||
		!slices.Equal(asStrings(t, wh["events"]), webhooks.DefaultEvents()) {
		t.Fatal("unexpected webhook defaults")
	}
	list := asSlice(t, mustCallTool(t, s, reader, "list_webhooks", nil)["webhooks"])
	if len(list) != 1 {
		t.Fatalf("listed %d webhooks, want 1", len(list))
	}
	checkMasked(asMap(t, list[0]))
	updated := mustCallTool(t, s, writer, "upsert_webhook", map[string]any{
		"id": id, "name": "SOC v2", "url": " " + wh["url"].(string) + " ", "headers": wh["headers"],
		"signing_secret": " " + wh["signing_secret_masked"].(string) + " ",
	})
	checkMasked(asMap(t, updated["webhook"]))
	stored, err := st.GetWebhook(t.Context(), models.DefaultWorkspaceID, id)
	if err != nil || stored.URL != originalURL || stored.SigningSecret != signingSecret || stored.Headers["Authorization"] != authorization {
		t.Fatalf("masked update lost credentials: %v", err)
	}
	changedURL := ts.URL + "/second"
	expectToolError(t, s, writer, "upsert_webhook", map[string]any{
		"id": id, "url": changedURL, "headers": wh["headers"],
	}, "masked")
	stored, err = st.GetWebhook(t.Context(), models.DefaultWorkspaceID, id)
	if err != nil || stored.URL != originalURL || stored.Headers["Authorization"] != authorization {
		t.Fatalf("rejected update changed the stored destination or credentials: %v", err)
	}
	mustCallTool(t, s, writer, "upsert_webhook", map[string]any{"id": id, "url": changedURL})
	stored, err = st.GetWebhook(t.Context(), models.DefaultWorkspaceID, id)
	if err != nil || stored.URL != changedURL || len(stored.Headers) != 0 {
		t.Fatalf("old headers survived a destination change: %v", err)
	}
	if result := mustCallTool(t, s, writer, "test_webhook", map[string]any{"id": id}); result["ok"] != true {
		t.Fatalf("delivery failed: %v", result)
	}
	<-received
	if sent := <-headers; sent.Get("Authorization") != "" || sent.Get("X-Team") != "" {
		t.Fatal("old headers were delivered to the new URL")
	}
	mustCallTool(t, s, writer, "upsert_webhook", map[string]any{
		"id": id, "url": ts.URL + "/third", "headers": map[string]string{"X-Team": "triage"}, "signing_secret": "",
	})
	stored, err = st.GetWebhook(t.Context(), models.DefaultWorkspaceID, id)
	if err != nil || stored.SigningSecret != "" || len(stored.Headers) != 1 || stored.Headers["X-Team"] != "triage" {
		t.Fatalf("explicit header replacement or secret clearing failed: %v", err)
	}
}

func TestWebhookRoutingAndValidation(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	writer := createKey(t, a, "writer", models.PermAlertsWrite)
	const url = "https://hooks.example.com/triage"
	for _, tc := range []struct {
		field string
		value any
		want  string
	}{
		{"name", " ", "name is required"},
		{"url", "", "url is required"},
		{"url", "http://169.254.169.254/latest/meta-data/", "not allowed"},
		{"url", "https://example.com/%zz?token=hidden", "invalid destination URL"},
		{"signing_secret", "short", "at least 16 bytes"},
		{"headers", map[string]string{webhooks.HeaderMCPToken: "spoof"}, "reserved"},
		{"payload_format", "other", "invalid payload_format"},
		{"min_severity", "urgent", "invalid min_severity"},
		{"events", []string{"unknown"}, "invalid event"},
		{"cooldown_minutes", -1, "cooldown_minutes"},
		{"max_per_hour", -1, "max_per_hour"},
		{"prompt_template", "{{evidence}}", "untrusted placeholder"},
		{"route_options", map[string]any{"categories": []string{"bogus"}}, "unknown finding category"},
		{"route_options", map[string]any{"timeout_seconds": -1}, "timeout_seconds"},
		{"route_options", map[string]any{"payload_mode": "unknown"}, "invalid payload_mode"},
	} {
		args := map[string]any{"name": "invalid", "url": url}
		args[tc.field] = tc.value
		expectToolError(t, s, writer, "upsert_webhook", args, tc.want)
	}
	if list, err := st.ListWebhooks(t.Context(), models.DefaultWorkspaceID); err != nil || len(list) != 0 {
		t.Fatalf("invalid webhook persisted: count=%d err=%v", len(list), err)
	}
	const prompt = "Review {{case_id}} via {{resource_uri}}"
	created := mustCallTool(t, s, writer, "upsert_webhook", map[string]any{
		"name": "routed", "url": url, "enabled": false, "payload_format": "compact",
		"min_severity": "critical", "events": []string{"case.opened", "cve.kev", "case.opened"},
		"cooldown_minutes": 7, "max_per_hour": 3, "repeat_mode": "once", "prompt_template": prompt,
		"route_options": map[string]any{
			"host_tags": map[string]string{"env": "prod"}, "categories": []string{"cve"},
			"timeout_seconds": 9, "payload_mode": "compact",
		},
	})
	id := asMap(t, created["webhook"])["id"].(string)
	result := mustCallTool(t, s, writer, "upsert_webhook", map[string]any{
		"id": id, "name": "routed v2", "route_options": map[string]any{"timeout_seconds": nil},
	})
	wh := asMap(t, result["webhook"])
	route := asMap(t, wh["route_options"])
	if wh["enabled"] != false || wh["payload_format"] != "compact" || wh["min_severity"] != "critical" ||
		wh["repeat_mode"] != "once" || wh["cooldown_minutes"] != float64(7) || wh["max_per_hour"] != float64(3) ||
		wh["prompt_template"] != prompt || !slices.Equal(asStrings(t, wh["events"]), []string{"case.opened", "cve.kev"}) ||
		route["timeout_seconds"] != nil || route["payload_mode"] != "compact" || asMap(t, route["host_tags"])["env"] != "prod" ||
		!slices.Equal(asStrings(t, route["categories"]), []string{"cve"}) {
		t.Fatalf("partial update changed unrelated fields: %v", wh)
	}
	mustCallTool(t, s, writer, "upsert_webhook", map[string]any{
		"id": id, "enabled": true, "payload_format": "ocsf", "cooldown_minutes": 0, "max_per_hour": 0,
		"prompt_template": "", "route_options": nil,
	})
	stored, err := st.GetWebhook(t.Context(), models.DefaultWorkspaceID, id)
	if err != nil || !stored.Enabled || stored.RouteOptions.HasUpdate() || stored.PayloadFormat != models.WebhookFormatOCSF ||
		stored.CooldownMinutes != 0 || stored.MaxPerHour != 0 || stored.PromptTemplate != "" {
		t.Fatalf("webhook settings not cleared: %v, %v", stored, err)
	}
}

func TestWebhookDelegationAndRBAC(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ts, received, _ := newWebhookTargetWithHeaders(t, s)
	ctx := t.Context()
	ws := models.DefaultWorkspaceID
	writer := createKey(t, a, "writer", models.PermAlertsWrite)
	reader := createKey(t, a, "reader", models.PermAlertsRead)
	delegator, token, err := a.CreateAPIKey(ctx, ws, "delegator", append(models.ReadOnlyPermissions(), models.PermAlertsWrite), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"list_webhooks", "list_webhook_deliveries"} {
		expectToolError(t, s, writer, tool, nil, models.PermAlertsRead)
	}
	for _, tool := range []string{"upsert_webhook", "test_webhook", "delete_webhook"} {
		expectToolError(t, s, reader, tool, map[string]any{"id": "denied"}, models.PermAlertsWrite)
	}
	for _, tool := range []string{"test_webhook", "delete_webhook"} {
		expectToolError(t, s, writer, tool, map[string]any{"id": " "}, "id is required")
	}
	expectToolError(t, s, writer, "upsert_webhook", map[string]any{
		"name": "blocked", "url": ts.URL, "include_mcp_token": true,
	}, "forbidden")
	expectToolError(t, s, token, "upsert_webhook", map[string]any{
		"name": "insecure", "url": "http://hooks.example.com", "include_mcp_token": true,
	}, "HTTPS")
	plain := mustCallTool(t, s, writer, "upsert_webhook", map[string]any{"name": "plain", "url": ts.URL})
	id := asMap(t, plain["webhook"])["id"].(string)
	expectToolError(t, s, writer, "upsert_webhook", map[string]any{"id": id, "include_mcp_token": true}, "forbidden")
	mustCallTool(t, s, token, "upsert_webhook", map[string]any{
		"id": id, "include_mcp_token": true, "delegated_by_type": "declarative",
		"delegated_by_key_id": "spoof", "delegated_by_user_id": "spoof",
	})
	expectToolError(t, s, token, "upsert_webhook", map[string]any{"id": id, "url": "http://hooks.example.com"}, "HTTPS")
	const declarativeID = "whk_declarative"
	if err := st.UpsertWebhook(ctx, models.Webhook{
		ID: declarativeID, WorkspaceID: ws, Name: "declarative", URL: ts.URL,
		Enabled: true, IncludeMCPToken: true, DelegatedByType: models.WebhookDelegatorDeclarative,
		DelegatedPerms: models.ReadOnlyPermissions(),
	}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{id, declarativeID} {
		expectToolError(t, s, writer, "upsert_webhook", map[string]any{"id": target, "name": "unauthorized"}, "forbidden")
		expectToolError(t, s, writer, "upsert_webhook", map[string]any{"id": target, "include_mcp_token": false}, "forbidden")
		expectToolError(t, s, writer, "test_webhook", map[string]any{"id": target}, "forbidden")
		expectToolError(t, s, writer, "delete_webhook", map[string]any{"id": target}, "forbidden")
	}
	if len(received) != 0 {
		t.Fatal("unauthorized test delivered a webhook")
	}
	stored, err := st.GetWebhook(ctx, ws, id)
	if err != nil || !stored.IncludeMCPToken || stored.Name != "plain" || stored.URL != ts.URL ||
		stored.DelegatedByType != models.WebhookDelegatorAPIKey || stored.DelegatedByKeyID != delegator.ID || stored.DelegatedByUserID != "" {
		t.Fatalf("unauthorized change or spoofed delegation: %v, %v", stored, err)
	}
	mustCallTool(t, s, token, "upsert_webhook", map[string]any{"id": declarativeID, "name": "updated"})
	stored, err = st.GetWebhook(ctx, ws, declarativeID)
	if err != nil || !stored.IncludeMCPToken || stored.DelegatedByType != models.WebhookDelegatorAPIKey || stored.DelegatedByKeyID != delegator.ID {
		t.Fatalf("edit did not rebind delegation: %v, %v", stored, err)
	}
	mustCallTool(t, s, token, "delete_webhook", map[string]any{"id": declarativeID})
	mustCallTool(t, s, token, "upsert_webhook", map[string]any{"id": id, "include_mcp_token": false})
	stored, err = st.GetWebhook(ctx, ws, id)
	if err != nil || stored.IncludeMCPToken || stored.DelegatedByType != "" || stored.DelegatedByKeyID != "" || len(stored.DelegatedPerms) != 0 {
		t.Fatalf("disabling delegation did not clear provenance: %v, %v", stored, err)
	}
	mustCallTool(t, s, writer, "delete_webhook", map[string]any{"id": id})
	if list, err := st.ListWebhooks(ctx, ws); err != nil || len(list) != 0 {
		t.Fatalf("unexpected webhooks after deletes: %v, %v", list, err)
	}
}

type unexpectedTokenMinter struct{ t *testing.T }

func (m unexpectedTokenMinter) MintCaseWebhookMCPToken(context.Context, string, models.Webhook, string, int64, string, string, string, time.Duration) (string, time.Time, error) {
	m.t.Error("test delivery attempted to mint an MCP token")
	return "", time.Time{}, errors.New("unexpected mint")
}

func TestWebhookTestDeliveryAndGovernanceAudit(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	s, st, a := newTestServerWithLogStore(t, ls)
	ts, received, headers := newWebhookTargetWithHeaders(t, s)
	s.webhooks = nil
	writer := createKey(t, a, "operator", append(models.ReadOnlyPermissions(), models.PermAlertsWrite)...)
	const signingSecret = "signing-secret-for-audit-4321"
	const privateHeader = "Bearer private-api-key-1234"
	created := mustCallTool(t, s, writer, "upsert_webhook", map[string]any{
		"name": "delivery", "url": ts.URL, "include_mcp_token": true,
		"signing_secret": signingSecret, "headers": map[string]string{"Authorization": privateHeader},
	})
	id := asMap(t, created["webhook"])["id"].(string)
	target := map[string]any{"id": id}
	expectToolError(t, s, writer, "test_webhook", target, "dispatcher is not configured")
	if list := asSlice(t, mustCallTool(t, s, writer, "list_webhook_deliveries", nil)["deliveries"]); len(list) != 0 {
		t.Fatalf("missing dispatcher recorded deliveries: %v", list)
	}
	s.Close()
	dispatcher := webhooks.NewDispatcher(st, unexpectedTokenMinter{t}, ts.Client())
	s = NewServer(Options{Store: st, Auth: a, Webhooks: dispatcher, BaseURL: s.baseURL, LogStore: ls})
	t.Cleanup(s.Close)
	mustCallTool(t, s, writer, "upsert_webhook", map[string]any{"id": id, "name": "updated"})
	result := mustCallTool(t, s, writer, "test_webhook", target)
	delivery := asMap(t, result["delivery"])
	if result["ok"] != true || delivery["webhook_id"] != id || delivery["status"] != models.WebhookDeliveryStatusSent ||
		delivery["event_type"] != models.WebhookEventTest || delivery["http_status"] != float64(http.StatusOK) {
		t.Fatalf("test delivery = %v", result)
	}
	payload, sent := <-received, <-headers
	if sent.Get(webhooks.HeaderMCPToken) != "" || sent.Get(webhooks.HeaderSignature) == "" || sent.Get("Authorization") != privateHeader ||
		sent.Get(webhooks.HeaderEvent) != models.WebhookEventTest || sent.Get(webhooks.HeaderDeliveryID) != delivery["id"] ||
		payload["delivery_id"] != delivery["id"] || payload["base_url"] != s.baseURL || payload["token_expires_at"] != nil {
		t.Fatal("unexpected headers or body on signed test delivery")
	}
	dispatcher.SetAirgapMode(true)
	failure := mustCallTool(t, s, writer, "test_webhook", target)
	if failure["ok"] != false || asMap(t, failure["delivery"])["status"] != models.WebhookDeliveryStatusFailed || len(received) != 0 {
		t.Fatalf("airgap delivery result = %v", failure)
	}
	list := asSlice(t, mustCallTool(t, s, writer, "list_webhook_deliveries", map[string]any{"webhook_id": id})["deliveries"])
	if len(list) != 2 || asMap(t, list[1])["id"] != delivery["id"] || asMap(t, list[0])["status"] != models.WebhookDeliveryStatusFailed {
		t.Fatalf("delivery history = %v", list)
	}
	deleted := mustCallTool(t, s, writer, "delete_webhook", target)
	if deleted["ok"] != true || deleted["id"] != id {
		t.Fatalf("delete result = %v", deleted)
	}
	if _, err := st.GetWebhook(t.Context(), models.DefaultWorkspaceID, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get deleted webhook: %v", err)
	}
	audit, text, isErr := callTool(t, s, writer, "query_audit_log", map[string]any{})
	if isErr {
		t.Fatal(text)
	}
	if strings.Contains(text, signingSecret) || strings.Contains(text, privateHeader) {
		t.Fatal("webhook audit log contains credentials")
	}
	want := map[string]int{
		"webhook.create:success": 1, "webhook.update:success": 1, "webhook.delete:success": 1,
		"webhook.test:success": 1, "webhook.test:failure": 2,
	}
	for _, raw := range asSlice(t, audit["events"]) {
		event := asMap(t, raw)
		fields := asMap(t, event["fields"])
		if fields["resource_id"] != id || fields["resource_type"] != "webhook" || fields["transport"] != "mcp" || event["actor"] != "operator" {
			t.Fatalf("wrong audit metadata: %v", event)
		}
		if _, err := st.GetGovernanceChainEntryByEventID(t.Context(), models.DefaultWorkspaceID, event["id"].(string)); err != nil {
			t.Fatalf("missing governance chain entry: %v", err)
		}
		want[fmt.Sprint(event["category"], ":", fields["outcome"])]--
	}
	for key, remaining := range want {
		if remaining != 0 {
			t.Errorf("audit count mismatch for %s: delta %d", key, remaining)
		}
	}
}

func TestWebhookWorkspaceIsolationAndDeliveryLimits(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ts, received, _ := newWebhookTargetWithHeaders(t, s)
	ctx := t.Context()
	const otherWS = "ws_webhook_other"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	perms := []string{models.PermAlertsRead, models.PermAlertsWrite}
	local := createKey(t, a, "local", perms...)
	_, other, err := a.CreateAPIKey(ctx, otherWS, "other", perms, nil)
	if err != nil {
		t.Fatal(err)
	}
	create := func(key, name string) string {
		t.Helper()
		result := mustCallTool(t, s, key, "upsert_webhook", map[string]any{"name": name, "url": ts.URL})
		return asMap(t, result["webhook"])["id"].(string)
	}
	localID, secondID, otherID := create(local, "local"), create(local, "second"), create(other, "other")
	for _, name := range []string{"upsert_webhook", "test_webhook", "delete_webhook"} {
		expectToolError(t, s, local, name, map[string]any{"id": otherID, "name": "overwritten", "url": ts.URL}, "not found")
	}
	for _, name := range []string{"list_webhooks", "upsert_webhook", "test_webhook", "delete_webhook", "list_webhook_deliveries"} {
		expectToolError(t, s, local, name, map[string]any{"workspace": otherWS, "id": otherID}, "unauthorized workspace")
	}
	if len(received) != 0 {
		t.Fatal("cross-workspace test delivered a webhook")
	}
	list := asSlice(t, mustCallTool(t, s, other, "list_webhooks", nil)["webhooks"])
	if len(list) != 1 || asMap(t, list[0])["id"] != otherID || asMap(t, list[0])["name"] != "other" {
		t.Fatalf("unexpected webhooks in second workspace: %v", list)
	}
	now := time.Now().UTC()
	for i := range 103 {
		workspace, id := models.DefaultWorkspaceID, localID
		if i == 101 {
			id = secondID
		} else if i == 102 {
			workspace, id = otherWS, otherID
		}
		if err := st.CreateWebhookDelivery(ctx, models.WebhookDelivery{
			ID: fmt.Sprintf("wdl_%d", i), WorkspaceID: workspace, WebhookID: id,
			Status: models.WebhookDeliveryStatusSent, EventType: models.WebhookEventCaseOpened,
			SentAt: now.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		args  map[string]any
		count int
		first int
	}{
		{nil, 50, 101},
		{map[string]any{"limit": 101}, 100, 101},
		{map[string]any{"webhook_id": localID, "limit": 3}, 3, 100},
		{map[string]any{"webhook_id": secondID}, 1, 101},
		{map[string]any{"webhook_id": otherID}, 0, 0},
	} {
		deliveries := asSlice(t, mustCallTool(t, s, local, "list_webhook_deliveries", tc.args)["deliveries"])
		if len(deliveries) != tc.count {
			t.Fatalf("list_webhook_deliveries(%v) count = %d, want %d", tc.args, len(deliveries), tc.count)
		}
		for i, raw := range deliveries {
			d := asMap(t, raw)
			if d["workspace_id"] != models.DefaultWorkspaceID || d["id"] != fmt.Sprintf("wdl_%d", tc.first-i) {
				t.Fatalf("unexpected delivery for %v at %d: %v", tc.args, i, d)
			}
		}
	}
}

func TestWebhookAuthSchema(t *testing.T) {
	t.Parallel()
	s, _, _ := newTestServer(t)
	tools := s.toolList()
	if len(tools) != 48 {
		t.Fatalf("got %d built-in tools, want 48", len(tools))
	}
	for _, tool := range tools {
		if tool["name"] != "upsert_webhook" {
			continue
		}
		for _, field := range []string{"X-Vulnfrog-Signature", "generate_signing_secret", "signing_secret", "bearer_token", "headers.Authorization", "generated_signing_secret"} {
			if !strings.Contains(tool["description"].(string), field) {
				t.Errorf("upsert_webhook description missing %s", field)
			}
		}
		props := asMap(t, asMap(t, tool["inputSchema"])["properties"])
		for _, tc := range []struct{ field, kind, hint string }{
			{"generate_signing_secret", "boolean", "256-bit"},
			{"generate_signing_secret", "boolean", "X-Vulnfrog-Signature"},
			{"generate_signing_secret", "boolean", "only once"},
			{"signing_secret", "string", "X-Vulnfrog-Signature"},
			{"signing_secret", "string", "generate_signing_secret"},
			{"bearer_token", "string", "Authorization: Bearer"},
			{"bearer_token", "string", "same-URL"},
			{"headers", "object", "masked"},
			{"headers", "object", "same-URL"},
		} {
			prop := asMap(t, props[tc.field])
			if prop["type"] != tc.kind || !strings.Contains(prop["description"].(string), tc.hint) {
				t.Errorf("unexpected schema for %s: %v", tc.field, prop)
			}
		}
		return
	}
	t.Fatal("missing upsert_webhook")
}

func TestWebhookGeneratedSigningSecretAndBearerToken(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	s, st, a := newTestServerWithLogStore(t, ls)
	writer := createKey(t, a, "operator", append(models.ReadOnlyPermissions(), models.PermAlertsWrite)...)
	type delivery struct {
		headers http.Header
		body    []byte
	}
	received := make(chan delivery, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		received <- delivery{r.Header.Clone(), body}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)
	s.webhooks = webhooks.NewDispatcher(st, a, ts.Client())
	const firstToken, nextToken = "private-mcp-first-1234", "private-mcp-next-5678"
	var keys []string
	upsert := func(args map[string]any) map[string]any {
		t.Helper()
		result, text, failed := callTool(t, s, writer, "upsert_webhook", args)
		if failed || strings.Contains(text, firstToken) || strings.Contains(text, nextToken) {
			t.Fatal("upsert failed or exposed a bearer token")
		}
		wh := asMap(t, result["webhook"])
		if args["generate_signing_secret"] == true {
			key, _ := result["generated_signing_secret"].(string)
			if len(key) != 64 || slices.Contains(keys, key) || strings.Count(text, key) != 1 ||
				wh["signing_secret_configured"] != true || wh["signing_secret_masked"] != "****"+key[60:] {
				t.Fatal("expected a new signing secret once and a masked webhook")
			}
			keys = append(keys, key)
		} else if len(result) != 1 || strings.Contains(text, "generated_signing_secret") {
			t.Fatal("ordinary update returned a generated signing secret")
		}
		return wh
	}
	wh := upsert(map[string]any{
		"name": "agent", "url": ts.URL, "generate_signing_secret": true,
		"bearer_token": firstToken, "headers": map[string]string{"X-Team": "ops"},
	})
	id := wh["id"].(string)
	if asMap(t, wh["headers"])["Authorization"] != "****1234" {
		t.Fatal("unexpected Authorization mask")
	}
	checkDelivery := func(authHeader, team string) {
		t.Helper()
		if result := mustCallTool(t, s, writer, "test_webhook", map[string]any{"id": id}); result["ok"] != true {
			t.Fatal("webhook test failed")
		}
		got := <-received
		if got.headers.Get("Authorization") != authHeader || got.headers.Get("X-Team") != team {
			t.Fatal("unexpected Authorization or X-Team on delivery")
		}
		if err := webhooks.VerifySignature(keys[len(keys)-1], got.headers.Get(webhooks.HeaderTimestamp), got.body, got.headers.Get(webhooks.HeaderSignature), time.Now(), 0); err != nil {
			t.Fatal(err)
		}
	}
	checkDelivery("Bearer "+firstToken, "ops")
	upsert(map[string]any{"id": id, "bearer_token": "bearer  " + nextToken})
	upsert(map[string]any{"id": id, "enabled": true})
	upsert(map[string]any{"id": id, "generate_signing_secret": true})
	checkDelivery("Bearer "+nextToken, "ops")
	for _, tool := range []string{"list_webhooks", "query_audit_log"} {
		_, text, failed := callTool(t, s, writer, tool, map[string]any{})
		if failed || strings.Contains(text, "generated_signing_secret") || strings.Contains(text, keys[0]) ||
			strings.Contains(text, keys[1]) || strings.Contains(text, firstToken) || strings.Contains(text, nextToken) {
			t.Fatalf("%s failed or exposed credentials", tool)
		}
		if tool == "query_audit_log" && (!strings.Contains(text, "updated webhook (rotated signing secret)") ||
			!strings.Contains(text, "created webhook")) {
			t.Fatal("missing webhook creation or rotation audit entry")
		}
	}
	upsert(map[string]any{"id": id, "bearer_token": ""})
	checkDelivery("", "ops")
	upsert(map[string]any{"id": id, "headers": map[string]string{}})
	checkDelivery("", "")
	upsert(map[string]any{"id": id, "bearer_token": nextToken, "headers": map[string]string{"X-Team": "ops"}})
	upsert(map[string]any{"id": id, "url": ts.URL + "/new"})
	checkDelivery("", "")
}

func TestWebhookCredentialFailures(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	reader := createKey(t, a, "reader", models.PermAlertsRead)
	writer := createKey(t, a, "writer", models.PermAlertsWrite)
	owner := createKey(t, a, "owner", append(models.ReadOnlyPermissions(), models.PermAlertsWrite)...)
	const url = "https://hooks.example.com/"
	const supplied = "supplied-secret-value-9876"
	created := mustCallTool(t, s, owner, "upsert_webhook", map[string]any{
		"name": "original", "url": url, "include_mcp_token": true, "signing_secret": supplied,
	})
	id := asMap(t, created["webhook"])["id"].(string)
	seedCaseResourceFixture(t, st, models.DefaultWorkspaceID, "hst_mcp_case", "cas_mcp_1", "fnd_1", models.CategoryExposure)
	storedHook, err := st.GetWebhook(t.Context(), models.DefaultWorkspaceID, id)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	caseToken, _, err := a.MintCaseWebhookMCPToken(t.Context(), models.DefaultWorkspaceID, *storedHook, "cas_mcp_1", 1, "fnd_1", models.WebhookEventCaseOpened, "https://vulnfrog.test/mcp", time.Minute)
	if err != nil {
		t.Fatalf("MintCaseWebhookMCPToken: %v", err)
	}
	for i, tc := range []struct {
		args      map[string]any
		key, want string
	}{
		{map[string]any{"signing_secret": supplied}, writer, "signing_secret and generate_signing_secret cannot both be set"},
		{map[string]any{"signing_secret": ""}, writer, "signing_secret and generate_signing_secret cannot both be set"},
		{map[string]any{"bearer_token": supplied, "headers": map[string]string{" auTHorization ": "value"}}, writer, "bearer_token and Authorization header cannot both be set"},
		{map[string]any{"bearer_token": "Bearer ****9876"}, writer, "masked"},
		{map[string]any{"bearer_token": supplied + "\n"}, writer, "bearer_token"},
		{map[string]any{"min_severity": "unknown"}, writer, "min_severity"},
		{map[string]any{"name": "original"}, writer, "conflict"},
		{map[string]any{}, reader, models.PermAlertsWrite},
		{map[string]any{"include_mcp_token": true}, writer, "forbidden"},
		{map[string]any{"id": id, "include_mcp_token": false}, writer, "forbidden"},
	} {
		tc.args["generate_signing_secret"] = true
		if tc.args["name"] == nil {
			tc.args["name"] = "invalid"
		}
		tc.args["url"] = url
		result, text, failed := callTool(t, s, tc.key, "upsert_webhook", tc.args)
		if !failed || result != nil || !strings.Contains(text, tc.want) || strings.Contains(text, "generated_signing_secret") || strings.Contains(text, supplied) {
			t.Errorf("unexpected or sensitive error in case %d", i)
		}
	}
	caseResp := rpc(t, s, caseToken, "tools/call", map[string]any{
		"name":      "upsert_webhook",
		"arguments": map[string]any{"name": "case-denied", "url": url, "generate_signing_secret": true},
	})
	evExpectError(t, caseResp, errCodeForbidden, caseTokenForbiddenMessage)
	if strings.Contains(caseResp.Body.String(), "generated_signing_secret") {
		t.Fatal("case-scoped rejection exposed generated secret")
	}
	list, err := st.ListWebhooks(t.Context(), models.DefaultWorkspaceID)
	if err != nil || len(list) != 1 || list[0].SigningSecret != supplied || !list[0].IncludeMCPToken {
		t.Fatalf("failed requests changed stored credentials: %v", err)
	}
}
