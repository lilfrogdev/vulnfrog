package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func newTestServer(t *testing.T) (*Server, store.Store, *auth.LocalAdminAuth) {
	t.Helper()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	s := NewServer(Options{
		Store:   st,
		Auth:    a,
		BaseURL: "https://vulnfrog.test",
	})
	return s, st, a
}

func createKey(t *testing.T, a *auth.LocalAdminAuth, name string, scopes ...string) string {
	t.Helper()
	_, raw, err := a.CreateAPIKey(context.Background(), models.DefaultWorkspaceID, name, scopes, nil)
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	return raw
}

func seedHost(t *testing.T, st store.Store) (models.Host, models.Finding) {
	t.Helper()
	ctx := context.Background()
	workspaceID := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)

	host := models.Host{
		ID:              "hst_test",
		WorkspaceID:     workspaceID,
		Hostname:        "web-1",
		Status:          models.HostStatusOnline,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed host: %v", err)
	}

	previous := models.Snapshot{
		ID:          "snap_previous",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		CollectedAt: now.Add(-time.Hour),
		Facts:       models.SnapshotFacts{Host: models.HostMetadata{Hostname: host.Hostname}},
	}
	latest := models.Snapshot{
		ID:          "snap_latest",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: host.Hostname, OS: "linux"},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, Process: "redis-server", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		},
	}
	for _, snap := range []models.Snapshot{previous, latest} {
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("seed snapshot: %v", err)
		}
	}

	findings, err := st.ReplaceHostFindings(ctx, workspaceID, host.ID, []models.Finding{{
		ID:          "fnd_test",
		Fingerprint: "fp-test",
		RuleID:      analyzer.RuleExposureSensitive,
		Category:    models.CategoryExposure,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Redis exposed",
		Description: "Redis is publicly exposed.",
		Remediation: "Bind Redis to localhost.",
		Port:        6379,
		Service:     "redis-server",
	}}, now)
	if err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	finding := findings[0]

	if err := st.CreateDriftEvents(ctx, []models.DriftEvent{{
		ID:          "drift_test",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		Kind:        "port_opened",
		Severity:    models.SeverityHigh,
		Title:       "Port 6379 opened",
		Detail:      "A new public listener appeared.",
		CreatedAt:   now,
	}}); err != nil {
		t.Fatalf("seed drift: %v", err)
	}

	counts := analyzer.CountOpenFindings(findings)
	host.LatestSnapshotID = latest.ID
	host.LastSnapshotAt = &latest.CollectedAt
	host.FindingCounts = counts
	host.PostureScore = analyzer.ComputePostureScore(counts)
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update seeded host: %v", err)
	}
	return host, finding
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcErrorBody   `json:"error"`
}

type rpcErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func do(t *testing.T, s *Server, method, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/mcp", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func rpc(t *testing.T, s *Server, token, method string, params any) *httptest.ResponseRecorder {
	t.Helper()
	payload := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal rpc request: %v", err)
	}
	return do(t, s, http.MethodPost, token, body)
}

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) rpcEnvelope {
	t.Helper()
	var env rpcEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode rpc response %q: %v", rec.Body.String(), err)
	}
	return env
}

func callTool(t *testing.T, s *Server, token, name string, args any) (map[string]any, string, bool) {
	t.Helper()
	rec := rpc(t, s, token, "tools/call", map[string]any{"name": name, "arguments": args})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call %s status = %d, body %s", name, rec.Code, rec.Body.String())
	}
	env := decodeEnvelope(t, rec)
	if env.Error != nil {
		t.Fatalf("tools/call %s rpc error: %+v", name, env.Error)
	}

	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("decode tool result: %v", err)
	}
	if len(out.Content) != 1 || out.Content[0].Type != "text" {
		t.Fatalf("tools/call %s returned unexpected content: %+v", name, out.Content)
	}
	text := out.Content[0].Text
	if out.IsError {
		return nil, text, true
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("decode tool text for %s: %v\n%s", name, err, text)
	}
	return decoded, text, false
}

func asMap(t *testing.T, value any) map[string]any {
	t.Helper()
	m, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected object, got %T", value)
	}
	return m
}

func asSlice(t *testing.T, value any) []any {
	t.Helper()
	s, ok := value.([]any)
	if !ok {
		t.Fatalf("expected array, got %T", value)
	}
	return s
}

func TestRejectsUnauthenticatedAndAgentTokens(t *testing.T) {
	s, st, a := newTestServer(t)

	if rec := rpc(t, s, "", "initialize", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	rawAgent := "agent-raw-token"
	now := time.Now().UTC()
	if err := st.UpsertHost(context.Background(), models.Host{
		ID:             "hst_agent",
		WorkspaceID:    models.DefaultWorkspaceID,
		Hostname:       "agent-host",
		AgentTokenHash: a.HashToken(rawAgent),
		Status:         models.HostStatusOnline,
		CreatedAt:      now,
	}); err != nil {
		t.Fatalf("seed agent host: %v", err)
	}
	if rec := rpc(t, s, rawAgent, "initialize", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent token status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestInitializeAndToolsList(t *testing.T) {
	s, _, a := newTestServer(t)
	token := createKey(t, a, "read", auth.ScopeRead)

	rec := rpc(t, s, token, "initialize", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d, body %s", rec.Code, rec.Body.String())
	}
	env := decodeEnvelope(t, rec)
	if env.Error != nil {
		t.Fatalf("initialize error: %+v", env.Error)
	}
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools struct {
				ListChanged bool `json:"listChanged"`
			} `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(env.Result, &init); err != nil {
		t.Fatalf("decode initialize: %v", err)
	}
	if init.ProtocolVersion != "2025-03-26" {
		t.Errorf("protocolVersion = %q", init.ProtocolVersion)
	}
	if init.Capabilities.Tools.ListChanged {
		t.Error("tools.listChanged = true, want false")
	}
	if init.ServerInfo.Name != "vulnfrog" {
		t.Errorf("serverInfo.name = %q", init.ServerInfo.Name)
	}

	rec = rpc(t, s, token, "tools/list", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list status = %d, body %s", rec.Code, rec.Body.String())
	}
	env = decodeEnvelope(t, rec)
	if env.Error != nil {
		t.Fatalf("tools/list error: %+v", env.Error)
	}
	var listing struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &listing); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}

	want := map[string]bool{
		"list_hosts":              true,
		"get_host_detail":         true,
		"get_attack_surface":      true,
		"list_findings":           true,
		"get_host_drift":          true,
		"create_enrollment_token": true,
		"suppress_finding":        true,
		"unsuppress_finding":      true,
		"list_alert_channels":     true,
		"upsert_alert_channel":    true,
		"get_policy":              true,
		"update_policy":           true,
	}
	if len(listing.Tools) != len(want) {
		t.Fatalf("tool count = %d, want %d", len(listing.Tools), len(want))
	}
	for _, tool := range listing.Tools {
		if !want[tool.Name] {
			t.Errorf("unexpected tool %q", tool.Name)
		}
		if tool.Description == "" {
			t.Errorf("tool %q has empty description", tool.Name)
		}
		if tool.InputSchema["type"] != "object" {
			t.Errorf("tool %q inputSchema.type = %v", tool.Name, tool.InputSchema["type"])
		}
		delete(want, tool.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing tools: %v", want)
	}
}

func TestReadTools(t *testing.T) {
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	token := createKey(t, a, "read", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "list_hosts", map[string]any{})
	if isErr {
		t.Fatalf("list_hosts error: %s", text)
	}
	hosts := asSlice(t, result["hosts"])
	if len(hosts) != 1 {
		t.Fatalf("list_hosts count = %d, want 1", len(hosts))
	}
	if got := asMap(t, hosts[0])["id"]; got != host.ID {
		t.Errorf("list_hosts host id = %v, want %s", got, host.ID)
	}

	result, text, isErr = callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("get_host_detail error: %s", text)
	}
	if got := asMap(t, result["host"])["id"]; got != host.ID {
		t.Errorf("detail host id = %v, want %s", got, host.ID)
	}
	if got := asMap(t, result["latest_snapshot"])["id"]; got != "snap_latest" {
		t.Errorf("latest snapshot id = %v", got)
	}
	if got := asMap(t, result["previous_snapshot"])["id"]; got != "snap_previous" {
		t.Errorf("previous snapshot id = %v", got)
	}
	if len(asSlice(t, result["findings"])) != 1 {
		t.Errorf("detail findings count = %d, want 1", len(asSlice(t, result["findings"])))
	}
	if len(asSlice(t, result["attack_surface"])) == 0 {
		t.Error("detail attack_surface is empty")
	}
	if len(asSlice(t, result["drift"])) != 1 {
		t.Errorf("detail drift count = %d, want 1", len(asSlice(t, result["drift"])))
	}

	result, text, isErr = callTool(t, s, token, "get_attack_surface", map[string]any{
		"host_id":  host.ID,
		"severity": "critical",
		"query":    "redis",
	})
	if isErr {
		t.Fatalf("get_attack_surface error: %s", text)
	}
	if entries := asSlice(t, result["entries"]); len(entries) != 1 {
		t.Errorf("attack surface entries = %d, want 1", len(entries))
	}

	result, text, isErr = callTool(t, s, token, "list_findings", map[string]any{
		"host_id":  host.ID,
		"severity": "critical",
		"status":   "open",
		"category": "exposure",
		"query":    "redis",
		"limit":    10,
	})
	if isErr {
		t.Fatalf("list_findings error: %s", text)
	}
	if findings := asSlice(t, result["findings"]); len(findings) != 1 {
		t.Errorf("list_findings count = %d, want 1", len(findings))
	}

	result, text, isErr = callTool(t, s, token, "get_host_drift", map[string]any{"host_id": host.ID, "limit": 10})
	if isErr {
		t.Fatalf("get_host_drift error: %s", text)
	}
	if drift := asSlice(t, result["drift"]); len(drift) != 1 {
		t.Errorf("drift count = %d, want 1", len(drift))
	}

	_, text, isErr = callTool(t, s, token, "get_host_drift", map[string]any{"host_id": "hst_missing"})
	if !isErr {
		t.Fatal("get_host_drift for a missing host succeeded")
	}
	if !strings.Contains(text, "not found") {
		t.Errorf("get_host_drift missing host error = %q", text)
	}

	result, text, isErr = callTool(t, s, token, "list_alert_channels", map[string]any{})
	if isErr {
		t.Fatalf("list_alert_channels error: %s", text)
	}
	if channels := asSlice(t, result["channels"]); len(channels) != 0 {
		t.Errorf("alert channel count = %d, want 0", len(channels))
	}

	result, text, isErr = callTool(t, s, token, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("get_policy error: %s", text)
	}
	if got := asMap(t, result["policy"])["min_alert_severity"]; got != "high" {
		t.Errorf("policy min_alert_severity = %v, want high", got)
	}
}

func TestReadOnlyKeyCannotWrite(t *testing.T) {
	s, st, a := newTestServer(t)
	host, finding := seedHost(t, st)
	token := createKey(t, a, "read-only", auth.ScopeRead)

	_, text, isErr := callTool(t, s, token, "suppress_finding", map[string]any{
		"fingerprint": finding.Fingerprint,
		"reason":      "accepted risk",
		"host_id":     host.ID,
	})
	if !isErr {
		t.Fatal("suppress_finding with read-only key succeeded")
	}
	if !strings.Contains(text, "forbidden: missing write scope") {
		t.Errorf("suppress_finding error = %q", text)
	}

	_, text, isErr = callTool(t, s, token, "create_enrollment_token", map[string]any{"label": "nope"})
	if !isErr {
		t.Fatal("create_enrollment_token with read-only key succeeded")
	}
	if !strings.Contains(text, "forbidden: missing write scope") {
		t.Errorf("create_enrollment_token error = %q", text)
	}
}

func TestWriteTools(t *testing.T) {
	s, st, a := newTestServer(t)
	ctx := context.Background()
	host, finding := seedHost(t, st)
	token := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, token, "create_enrollment_token", map[string]any{
		"label":     "vps-1",
		"ttl_hours": 2,
	})
	if isErr {
		t.Fatalf("create_enrollment_token error: %s", text)
	}
	rawToken, _ := result["raw_token"].(string)
	if !strings.HasPrefix(rawToken, "vfe_") {
		t.Errorf("raw_token = %q, want vfe_ prefix", rawToken)
	}
	install, _ := result["install_command"].(string)
	if !strings.Contains(install, rawToken) || !strings.Contains(install, "https://vulnfrog.test") {
		t.Errorf("install_command = %q", install)
	}
	if result["hub_url"] != "https://vulnfrog.test" {
		t.Errorf("hub_url = %v", result["hub_url"])
	}
	tokens, err := st.ListEnrollmentTokens(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(tokens) != 1 || tokens[0].Label != "vps-1" {
		t.Fatalf("stored enrollment tokens = %+v", tokens)
	}
	if remaining := time.Until(tokens[0].ExpiresAt); remaining < 90*time.Minute || remaining > 3*time.Hour {
		t.Errorf("token lifetime = %v, want about 2h", remaining)
	}

	result, text, isErr = callTool(t, s, token, "suppress_finding", map[string]any{
		"fingerprint":   finding.Fingerprint,
		"reason":        "compensating control",
		"host_id":       host.ID,
		"expires_hours": 24,
	})
	if isErr {
		t.Fatalf("suppress_finding error: %s", text)
	}
	if asMap(t, result["suppression"])["fingerprint"] != finding.Fingerprint {
		t.Errorf("suppression fingerprint = %v", asMap(t, result["suppression"])["fingerprint"])
	}
	suppressed, err := st.GetFindingByFingerprint(ctx, models.DefaultWorkspaceID, finding.Fingerprint)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if suppressed.Status != models.FindingStatusSuppressed {
		t.Errorf("finding status = %q, want suppressed", suppressed.Status)
	}
	updated, err := st.GetHost(ctx, models.DefaultWorkspaceID, host.ID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	if updated.FindingCounts.Critical != 0 || updated.PostureScore != 100 {
		t.Errorf("after suppress counts = %+v score = %d", updated.FindingCounts, updated.PostureScore)
	}

	_, text, isErr = callTool(t, s, token, "unsuppress_finding", map[string]any{"fingerprint": finding.Fingerprint})
	if isErr {
		t.Fatalf("unsuppress_finding error: %s", text)
	}
	reopened, err := st.GetFindingByFingerprint(ctx, models.DefaultWorkspaceID, finding.Fingerprint)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if reopened.Status != models.FindingStatusOpen {
		t.Errorf("finding status = %q, want open", reopened.Status)
	}
	updated, err = st.GetHost(ctx, models.DefaultWorkspaceID, host.ID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	if updated.FindingCounts.Critical != 1 || updated.PostureScore != 78 {
		t.Errorf("after unsuppress counts = %+v score = %d", updated.FindingCounts, updated.PostureScore)
	}

	result, text, isErr = callTool(t, s, token, "upsert_alert_channel", map[string]any{
		"name":         "Ops webhook",
		"type":         "webhook",
		"enabled":      true,
		"min_severity": "high",
		"config":       map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("upsert_alert_channel error: %s", text)
	}
	channel := asMap(t, result["channel"])
	if channel["type"] != "webhook" || channel["enabled"] != true || channel["name"] != "Ops webhook" {
		t.Errorf("channel = %+v", channel)
	}
	channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list alert channels: %v", err)
	}
	if len(channels) != 1 || channels[0].Type != models.AlertChannelWebhook {
		t.Fatalf("stored channels = %+v", channels)
	}

	result, text, isErr = callTool(t, s, token, "update_policy", map[string]any{
		"min_alert_severity": "critical",
		"cert_warn_days":     30,
		"enable_osv":         false,
	})
	if isErr {
		t.Fatalf("update_policy error: %s", text)
	}
	policy := asMap(t, result["policy"])
	if policy["min_alert_severity"] != "critical" {
		t.Errorf("policy min_alert_severity = %v", policy["min_alert_severity"])
	}
	if policy["cert_warn_days"] != float64(30) {
		t.Errorf("policy cert_warn_days = %v", policy["cert_warn_days"])
	}
	if policy["enable_osv"] != false {
		t.Errorf("policy enable_osv = %v", policy["enable_osv"])
	}
	stored, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if stored.MinAlertSeverity != models.SeverityCritical || stored.CertWarnDays != 30 || stored.EnableOSV {
		t.Errorf("stored policy = %+v", stored)
	}
}

func TestProtocolBehaviors(t *testing.T) {
	s, _, a := newTestServer(t)
	token := createKey(t, a, "read", auth.ScopeRead)

	rec := do(t, s, http.MethodGet, token, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
	if allow := rec.Header().Get("Allow"); allow != "POST, DELETE" {
		t.Errorf("GET Allow = %q", allow)
	}

	rec = do(t, s, http.MethodDelete, token, nil)
	if rec.Code != http.StatusOK {
		t.Errorf("DELETE status = %d, want %d", rec.Code, http.StatusOK)
	}
	var deleted map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &deleted); err != nil || !deleted["ok"] {
		t.Errorf("DELETE body = %s", rec.Body.String())
	}

	rec = do(t, s, http.MethodPost, token, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if rec.Code != http.StatusAccepted {
		t.Errorf("notification status = %d, want %d", rec.Code, http.StatusAccepted)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("notification body = %q, want empty", rec.Body.String())
	}

	env := decodeEnvelope(t, rpc(t, s, token, "ping", nil))
	if env.Error != nil || string(env.Result) != "{}" {
		t.Errorf("ping result = %s error = %+v", env.Result, env.Error)
	}

	env = decodeEnvelope(t, rpc(t, s, token, "does/not/exist", nil))
	if env.Error == nil || env.Error.Code != -32601 {
		t.Errorf("unknown method error = %+v", env.Error)
	}

	rec = do(t, s, http.MethodPost, token, []byte(`{"jsonrpc":`))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("invalid json status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	env = decodeEnvelope(t, rec)
	if env.Error == nil || env.Error.Code != -32700 {
		t.Errorf("invalid json error = %+v", env.Error)
	}
}
