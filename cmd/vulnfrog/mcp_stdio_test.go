package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type mcpHarness struct {
	app        *cliApp
	out        bytes.Buffer
	errOut     bytes.Buffer
	configPath string
}

func newMCPHarness(t *testing.T) *mcpHarness {
	t.Helper()
	return newMCPHarnessAt(t, filepath.Join(t.TempDir(), "config.yaml"))
}

func newMCPHarnessAt(t *testing.T, configPath string) *mcpHarness {
	t.Helper()
	t.Setenv("VULNFROG_URL", "")
	t.Setenv("VULNFROG_API_KEY", "")
	t.Setenv("VULNFROG_WORKSPACE", "")
	h := &mcpHarness{configPath: configPath}
	h.app = newApp(&h.out, &h.errOut)
	h.app.configPath = configPath
	return h
}

func (h *mcpHarness) run(input string) int {
	h.out.Reset()
	h.errOut.Reset()
	h.app.stdin = strings.NewReader(input)
	return h.app.cmdMCP(nil, globalFlags{})
}

func mcpOutputLines(t *testing.T, out string) []map[string]any {
	t.Helper()
	lines := make([]map[string]any, 0)
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		var env map[string]any
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("stdout line is not valid JSON: %q (%v)", line, err)
		}
		if env["jsonrpc"] != "2.0" {
			t.Fatalf("stdout line is not JSON-RPC 2.0: %q", line)
		}
		lines = append(lines, env)
	}
	return lines
}

func testMCPConfig(t *testing.T, path, serverURL, access, refresh string) {
	t.Helper()
	cfg := CLIConfig{
		ServerURL:      serverURL,
		AccessToken:    access,
		RefreshToken:   refresh,
		TokenExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}
	if err := saveConfigFile(path, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
}

func TestMCPStdioRoundTrip(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var sessionByMethod []string
	initializeSeen := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer access-1" {
			t.Errorf("Authorization = %q, want Bearer access-1", got)
		}
		if got := r.Header.Get("X-Workspace-ID"); got != "ws-1" {
			t.Errorf("X-Workspace-ID = %q, want ws-1", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		if accept := r.Header.Get("Accept"); !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
			t.Errorf("Accept = %q", accept)
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Errorf("decode body: %v", err)
		}

		mu.Lock()
		methods = append(methods, env.Method)
		sessionByMethod = append(sessionByMethod, r.Header.Get("Mcp-Session-Id"))
		priorInit := initializeSeen
		if env.Method == "initialize" {
			initializeSeen = true
		}
		mu.Unlock()

		if priorInit && env.Method != "initialize" && r.Header.Get("Mcp-Session-Id") != "sess-abc" {
			t.Errorf("missing session id on %s", env.Method)
		}

		switch env.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-abc")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"test"}}}`)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[]}}\n\n")
		case "tools/call":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"ok"}]}}`)
		default:
			t.Errorf("unexpected method %q", env.Method)
		}
	}))
	defer srv.Close()

	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL:   srv.URL,
		AccessToken: "access-1",
		Workspace:   "ws-1",
	}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
	}, "\n") + "\n"

	if code := h.run(input); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}

	lines := mcpOutputLines(t, h.out.String())
	if len(lines) != 3 {
		t.Fatalf("stdout lines = %d, want 3 (202 must emit nothing):\n%s", len(lines), h.out.String())
	}
	for i, wantID := range []float64{1, 3, 4} {
		if got := lines[i]["id"]; got != wantID {
			t.Fatalf("response %d id = %v, want %v", i, got, wantID)
		}
		if lines[i]["error"] != nil {
			t.Fatalf("response %d has unexpected error: %v", i, lines[i]["error"])
		}
	}
	resObj, ok := lines[1]["result"].(map[string]any)
	if !ok || resObj["tools"] == nil {
		t.Fatalf("SSE tools/list result missing tools: %v", lines[1])
	}

	mu.Lock()
	defer mu.Unlock()
	wantMethods := []string{"initialize", "notifications/initialized", "tools/list", "tools/call"}
	if strings.Join(methods, ",") != strings.Join(wantMethods, ",") {
		t.Fatalf("methods = %v, want %v", methods, wantMethods)
	}
	for i, method := range methods {
		if method == "initialize" {
			continue
		}
		if sessionByMethod[i] != "sess-abc" {
			t.Fatalf("session id on %s = %q, want sess-abc", method, sessionByMethod[i])
		}
	}
}

func TestMCPStdioLargeMessage(t *testing.T) {
	big := strings.Repeat("a", 200<<10)
	var received int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		received = len(body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"received":%d}}`, len(body))
	}))
	defer srv.Close()

	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"blob": big},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if len(payload) <= 128<<10 {
		t.Fatalf("test payload = %d bytes, want > 128 KiB", len(payload))
	}

	if code := h.run(string(payload) + "\n"); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}
	if received != len(payload) {
		t.Fatalf("server received %d bytes, want %d", received, len(payload))
	}
	lines := mcpOutputLines(t, h.out.String())
	if len(lines) != 1 {
		t.Fatalf("stdout lines = %d, want 1", len(lines))
	}
	result, ok := lines[0]["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result object: %v", lines[0])
	}
	got, ok := result["received"].(float64)
	if !ok || int(got) != len(payload) {
		t.Fatalf("response received = %v, want %d", result["received"], len(payload))
	}
}

type mcpOAuthServer struct {
	*httptest.Server
	mu          sync.Mutex
	tokenCalls  int
	mcpCalls    int
	lastRefresh string
}

func newMCPOAuthServer(t *testing.T, refreshDelay time.Duration) *mcpOAuthServer {
	t.Helper()
	s := &mcpOAuthServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			body, _ := io.ReadAll(r.Body)
			var form map[string]string
			_ = json.Unmarshal(body, &form)
			if got := form["grant_type"]; got != "refresh_token" {
				t.Errorf("grant_type = %q, want refresh_token", got)
			}
			s.mu.Lock()
			s.tokenCalls++
			s.lastRefresh = form["refresh_token"]
			s.mu.Unlock()
			if refreshDelay > 0 {
				time.Sleep(refreshDelay)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)
		case "/mcp":
			s.mu.Lock()
			s.mcpCalls++
			s.mu.Unlock()
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("Authorization") != "Bearer new-access" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_token"}`)
				return
			}
			var env struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(body, &env)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, string(env.ID))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Server.Close)
	return s
}

func TestMCPStdioOAuthRefreshAndConcurrentLock(t *testing.T) {
	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n"

	t.Run("single", func(t *testing.T) {
		srv := newMCPOAuthServer(t, 0)
		h := newMCPHarness(t)
		testMCPConfig(t, h.configPath, srv.URL, "old-access", "old-refresh")

		if code := h.run(input); code != 0 {
			t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
		}
		lines := mcpOutputLines(t, h.out.String())
		if len(lines) != 1 || lines[0]["error"] != nil {
			t.Fatalf("unexpected stdout: %s", h.out.String())
		}

		srv.mu.Lock()
		tokenCalls, mcpCalls, lastRefresh := srv.tokenCalls, srv.mcpCalls, srv.lastRefresh
		srv.mu.Unlock()
		if tokenCalls != 1 {
			t.Fatalf("/oauth/token calls = %d, want 1", tokenCalls)
		}
		if mcpCalls != 2 {
			t.Fatalf("/mcp calls = %d, want 2 (401 then retry)", mcpCalls)
		}
		if lastRefresh != "old-refresh" {
			t.Fatalf("refresh_token = %q, want old-refresh", lastRefresh)
		}

		cfg, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if cfg.AccessToken != "new-access" || cfg.RefreshToken != "new-refresh" {
			t.Fatalf("config tokens = %q/%q, want new-access/new-refresh", cfg.AccessToken, cfg.RefreshToken)
		}
		info, err := os.Stat(h.configPath)
		if err != nil {
			t.Fatalf("stat config: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("config mode = %04o, want 0600", perm)
		}
		if _, err := os.Stat(h.configPath + ".lock"); err == nil {
			t.Fatalf("lock file was not cleaned up")
		}
	})

	t.Run("concurrent", func(t *testing.T) {
		srv := newMCPOAuthServer(t, 50*time.Millisecond)
		sharedPath := filepath.Join(t.TempDir(), "config.yaml")
		testMCPConfig(t, sharedPath, srv.URL, "old-access", "old-refresh")

		harnesses := []*mcpHarness{
			newMCPHarnessAt(t, sharedPath),
			newMCPHarnessAt(t, sharedPath),
		}
		codes := make([]int, len(harnesses))
		var wg sync.WaitGroup
		for i, h := range harnesses {
			wg.Add(1)
			go func(i int, h *mcpHarness) {
				defer wg.Done()
				codes[i] = h.run(input)
			}(i, h)
		}
		wg.Wait()

		for i, code := range codes {
			if code != 0 {
				t.Fatalf("client %d exit code = %d, want 0 (stderr: %s)", i, code, harnesses[i].errOut.String())
			}
			lines := mcpOutputLines(t, harnesses[i].out.String())
			if len(lines) != 1 || lines[0]["error"] != nil {
				t.Fatalf("client %d unexpected stdout: %s", i, harnesses[i].out.String())
			}
		}

		srv.mu.Lock()
		tokenCalls, mcpCalls := srv.tokenCalls, srv.mcpCalls
		srv.mu.Unlock()
		if tokenCalls != 1 {
			t.Fatalf("/oauth/token calls = %d, want exactly 1", tokenCalls)
		}
		if mcpCalls != 4 {
			t.Fatalf("/mcp calls = %d, want 4 (both clients 401 then retry)", mcpCalls)
		}

		cfg, err := loadConfigFile(sharedPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if cfg.AccessToken != "new-access" || cfg.RefreshToken != "new-refresh" {
			t.Fatalf("config tokens = %q/%q, want new-access/new-refresh", cfg.AccessToken, cfg.RefreshToken)
		}
	})
}

func TestMCPStdioUnauthenticatedReturnsJSONRPCError(t *testing.T) {
	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: "http://127.0.0.1:1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
	}, "\n") + "\n"

	if code := h.run(input); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}

	lines := mcpOutputLines(t, h.out.String())
	if len(lines) != 2 {
		t.Fatalf("stdout lines = %d, want 2 (notification must emit nothing):\n%s", len(lines), h.out.String())
	}
	for i, wantID := range []float64{1, 2} {
		if lines[i]["id"] != wantID {
			t.Fatalf("response %d id = %v, want %v", i, lines[i]["id"], wantID)
		}
		errObj, ok := lines[i]["error"].(map[string]any)
		if !ok {
			t.Fatalf("response %d is missing a JSON-RPC error: %v", i, lines[i])
		}
		if got := int(errObj["code"].(float64)); got != -32001 {
			t.Fatalf("response %d error code = %d, want -32001", i, got)
		}
		msg, _ := errObj["message"].(string)
		if !strings.Contains(msg, "Vulnfrog authentication required. Run 'vulnfrog login ") {
			t.Fatalf("response %d message not actionable: %q", i, msg)
		}
	}

	if !strings.Contains(h.errOut.String(), "authentication required") {
		t.Fatalf("notification diagnostic missing from stderr: %q", h.errOut.String())
	}
}

func TestMCPStdioProactiveRefresh(t *testing.T) {
	srv := newMCPOAuthServer(t, 0)
	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL:      srv.URL,
		AccessToken:    "old-access",
		RefreshToken:   "old-refresh",
		TokenExpiresAt: time.Now().UTC().Add(30 * time.Second).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n"
	if code := h.run(input); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}
	lines := mcpOutputLines(t, h.out.String())
	if len(lines) != 1 || lines[0]["error"] != nil {
		t.Fatalf("unexpected stdout: %s", h.out.String())
	}
	srv.mu.Lock()
	tokenCalls, mcpCalls := srv.tokenCalls, srv.mcpCalls
	srv.mu.Unlock()
	if tokenCalls != 1 || mcpCalls != 1 {
		t.Fatalf("tokenCalls=%d mcpCalls=%d, want 1/1 (proactive refresh before /mcp)", tokenCalls, mcpCalls)
	}
}

func TestMCPStdioAdoptsRotatedRefreshTokenWhenDiskAccessExpired(t *testing.T) {
	srv := newMCPOAuthServer(t, 0)
	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL:      srv.URL,
		AccessToken:    "old-access",
		RefreshToken:   "old-refresh",
		TokenExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("save initial config: %v", err)
	}

	c := newHubClientFromConfig(CLIConfig{
		ServerURL:      srv.URL,
		AccessToken:    "old-access",
		RefreshToken:   "old-refresh",
		TokenExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}, h.configPath, nil)

	// Simulate another process having already rotated tokens, whose access token later expired.
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL:      srv.URL,
		AccessToken:    "mid-access-expired",
		RefreshToken:   "mid-refresh",
		TokenExpiresAt: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("save rotated config: %v", err)
	}

	if err := c.refreshTokens(t.Context()); err != nil {
		t.Fatalf("refreshTokens: %v", err)
	}
	srv.mu.Lock()
	lastRefresh := srv.lastRefresh
	srv.mu.Unlock()
	if lastRefresh != "mid-refresh" {
		t.Fatalf("refresh_token sent = %q, want mid-refresh (must never reuse old-refresh)", lastRefresh)
	}
}

func TestWithConfigLockOwnershipAndStaleEviction(t *testing.T) {
	t.Parallel()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	lockPath := cfgPath + ".lock"

	// Stale lock file is evicted and replaced cleanly.
	if err := os.WriteFile(lockPath, []byte("stale-owner\n"), 0o600); err != nil {
		t.Fatalf("seed stale lock: %v", err)
	}
	oldTime := time.Now().Add(-(configLockStaleAge + time.Minute))
	if err := os.Chtimes(lockPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes stale lock: %v", err)
	}
	ran := false
	if err := withConfigLock(cfgPath, func() error {
		ran = true
		return nil
	}); err != nil {
		t.Fatalf("withConfigLock after stale eviction: %v", err)
	}
	if !ran {
		t.Fatalf("lock callback did not run")
	}
	if _, err := os.Stat(lockPath); err == nil {
		t.Fatalf("lock file was not removed after callback")
	}

	// If another owner replaces the lock mid-flight, original holder must not remove the new lock.
	const newOwner = "new-owner-nonce\n"
	if err := withConfigLock(cfgPath, func() error {
		return os.WriteFile(lockPath, []byte(newOwner), 0o600)
	}); err != nil {
		t.Fatalf("withConfigLock ownership test: %v", err)
	}
	got, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("new owner's lock should remain: %v", err)
	}
	if string(got) != newOwner {
		t.Fatalf("lock content = %q, want %q", string(got), newOwner)
	}
	_ = os.Remove(lockPath)
}

func TestMCPStdioReloadsDiskCredentialsAfterNonRefreshable401(t *testing.T) {
	t.Parallel()
	srv := newMCPOAuthServer(t, 0)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(cfgPath, CLIConfig{
		ServerURL: srv.URL,
		APIKey:    "revoked-api-key",
	}); err != nil {
		t.Fatalf("seed stale config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	client := newHubClientFromConfig(CLIConfig{ServerURL: srv.URL, APIKey: "revoked-api-key"}, cfgPath, srv.Client())
	app := &cliApp{stdout: &stdout, stderr: &stderr, httpClient: srv.Client()}

	sessionID := ""
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	app.handleMCPLine(t.Context(), client, false, &sessionID, req)
	first := strings.TrimSpace(stdout.String())
	if !strings.Contains(first, "-32001") {
		t.Fatalf("first response = %s, want -32001 auth required", first)
	}
	stdout.Reset()

	// Simulate user running `vulnfrog login` while the stdio bridge stays alive.
	if err := saveConfigFile(cfgPath, CLIConfig{
		ServerURL:      srv.URL,
		AccessToken:    "new-access",
		RefreshToken:   "new-refresh",
		TokenExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("write fresh oauth config: %v", err)
	}

	app.handleMCPLine(t.Context(), client, false, &sessionID, req)
	second := strings.TrimSpace(stdout.String())
	if !strings.Contains(second, `"ok":true`) {
		t.Fatalf("second response after disk reload = %s, want ok:true", second)
	}
}

func TestMCPResourcesModernHeaderForwarding(t *testing.T) {
	srv, recorded := newHeaderRecordingMCPServer(t)
	h := newMCPHarness(t)
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, AccessToken: "access-1"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/templates/list","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"vulnfrog://cases/case_1"}}`,
	}, "\n") + "\n"
	if code := h.run(input); code != 0 {
		t.Fatalf("cmdMCP exit code = %d, want 0 (stderr: %s)", code, h.errOut.String())
	}
	got := recorded()
	want := []recordedMCPHeaders{
		{Method: "server/discover", ProtocolVersion: "2026-07-28", McpMethod: "server/discover"},
		{Method: "resources/list", ProtocolVersion: "2026-07-28", McpMethod: "resources/list"},
		{Method: "resources/templates/list", ProtocolVersion: "2026-07-28", McpMethod: "resources/templates/list"},
		{Method: "resources/read", ProtocolVersion: "2026-07-28", McpMethod: "resources/read", McpName: "vulnfrog://cases/case_1"},
	}
	if len(got) != len(want) {
		t.Fatalf("requests = %d, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("request %d headers = %+v, want %+v", i, got[i], want[i])
		}
	}
}
