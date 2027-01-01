package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type onboardingHarness struct {
	app        *cliApp
	out        bytes.Buffer
	errOut     bytes.Buffer
	configPath string
}

func newOnboardingHarness(t *testing.T) *onboardingHarness {
	t.Helper()
	for _, key := range []string{
		"VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_WORKSPACE",
		"VULNFROG_DB_PATH", "VULNFROG_SESSION_SECRET", "VULNFROG_BASE_URL", "VULNFROG_LISTEN_ADDR", "VULNFROG_LOG_RETENTION_DAYS",
	} {
		t.Setenv(key, "")
	}
	h := &onboardingHarness{configPath: filepath.Join(t.TempDir(), "config.yaml")}
	h.app = newApp(&h.out, &h.errOut)
	h.app.configPath = h.configPath
	return h
}

func (h *onboardingHarness) run(args ...string) (int, string, string) {
	h.out.Reset()
	h.errOut.Reset()
	code := h.app.run(args)
	return code, h.out.String(), h.errOut.String()
}

func requireOnboardingFile(t *testing.T, path string, perm os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != perm {
		t.Fatalf("%s mode = %04o, want %04o", path, got, perm)
	}
}

func requireOnboardingContains(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("output missing %q\n--- output ---\n%s", want, got)
	}
}

func requireOnboardingNotContains(t *testing.T, got, want string) {
	t.Helper()
	if strings.Contains(got, want) {
		t.Fatalf("output unexpectedly contains %q\n--- output ---\n%s", want, got)
	}
}

func setupSessionSecret(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "session_secret:") {
			secret := strings.TrimSpace(strings.TrimPrefix(line, "session_secret:"))
			return strings.Trim(secret, `"'`)
		}
	}
	t.Fatalf("no session_secret in %s\n%s", path, data)
	return ""
}

func requireHexSecret(t *testing.T, secret string) {
	t.Helper()
	if len(secret) != 64 {
		t.Fatalf("session_secret length = %d, want 64 hex chars", len(secret))
	}
	if _, err := hex.DecodeString(secret); err != nil {
		t.Fatalf("session_secret is not hex: %v", err)
	}
}

func TestSetupNonInteractiveRemote(t *testing.T) {
	h := newOnboardingHarness(t)
	dir := filepath.Join(t.TempDir(), "deploy")

	code, out, errOut := h.run("setup", "--non-interactive", "--mode", "remote",
		"--dir", dir, "--base-url", "https://frog.example.com", "--email", "ops@example.com")
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut)
	}

	serverYAML := filepath.Join(dir, "server.yaml")
	requireOnboardingFile(t, serverYAML, 0o600)
	requireOnboardingFile(t, filepath.Join(dir, "docker-compose.yml"), 0o644)
	requireOnboardingFile(t, filepath.Join(dir, "vulnfrog-server.service"), 0o644)
	caddyPath := filepath.Join(dir, "Caddyfile")
	requireOnboardingFile(t, caddyPath, 0o644)
	requireHexSecret(t, setupSessionSecret(t, serverYAML))

	serverBytes, err := os.ReadFile(serverYAML)
	if err != nil {
		t.Fatalf("read %s: %v", serverYAML, err)
	}
	requireOnboardingContains(t, string(serverBytes), "listen_addr: 127.0.0.1:8080")
	caddyBytes, err := os.ReadFile(caddyPath)
	if err != nil {
		t.Fatalf("read %s: %v", caddyPath, err)
	}
	requireOnboardingContains(t, string(caddyBytes), "frog.example.com {")
	requireOnboardingContains(t, string(caddyBytes), "reverse_proxy 127.0.0.1:8080")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".db") || strings.HasSuffix(entry.Name(), ".db-wal") {
			t.Fatalf("remote setup created a local database: %s", entry.Name())
		}
	}

	requireOnboardingContains(t, out, "useradd --system")
	requireOnboardingContains(t, out, "install -o root -g vulnfrog -m 0640")
	requireOnboardingContains(t, out, "/usr/local/bin/vulnfrog server init --config /etc/vulnfrog/server.yaml")
	requireOnboardingContains(t, out, "vulnfrog login https://frog.example.com")
	requireOnboardingContains(t, out, "vulnfrog mcp-config --write")
	requireOnboardingContains(t, out, "[server]")
	requireOnboardingContains(t, out, "[laptop]")
	requireOnboardingContains(t, out, "tailscale serve --bg 8080")
	requireOnboardingContains(t, out, "Caddy")
	requireOnboardingContains(t, out, "curl https://frog.example.com/api/v1/health")

	// Removing server.yaml alone must not overwrite .env/compose without --force.
	if err := os.Remove(serverYAML); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.run("setup", "--non-interactive", "--mode", "remote", "--dir", dir); code == 0 {
		t.Fatal("setup overwrote existing remote files without --force")
	}
	if code, _, errOut := h.run("setup", "--non-interactive", "--mode", "remote", "--dir", dir, "--force"); code != 0 {
		t.Fatalf("setup --force failed: code=%d stderr=%s", code, errOut)
	}
}

func TestSetupNonInteractiveDocker(t *testing.T) {
	h := newOnboardingHarness(t)
	dir := filepath.Join(t.TempDir(), "docker")

	code, out, errOut := h.run("setup", "--non-interactive", "--mode", "docker", "--dir", dir)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut)
	}
	requireOnboardingContains(t, out, "chown -R 65532:65532 data server.yaml")
	requireOnboardingContains(t, out, "[server]")
	requireOnboardingContains(t, out, "[laptop]")
	requireOnboardingContains(t, out, "tailscale serve --bg 8080")
	requireOnboardingContains(t, out, "curl http://127.0.0.1:8080/api/v1/health")

	serverYAML := filepath.Join(dir, "server.yaml")
	requireOnboardingFile(t, serverYAML, 0o600)
	requireOnboardingFile(t, filepath.Join(dir, "docker-compose.yml"), 0o644)
	envPath := filepath.Join(dir, ".env")
	requireOnboardingFile(t, envPath, 0o600)

	secret := setupSessionSecret(t, serverYAML)
	requireHexSecret(t, secret)
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read .env: %v", err)
	}
	requireOnboardingContains(t, string(envData), "VULNFROG_SESSION_SECRET="+secret)

	if _, err := os.Stat(filepath.Join(dir, "vulnfrog.db")); !os.IsNotExist(err) {
		t.Fatalf("docker setup must not create a local database (err = %v)", err)
	}
}

func TestSetupNonInteractiveLocal(t *testing.T) {
	h := newOnboardingHarness(t)
	dir := filepath.Join(t.TempDir(), "local")

	code, out, errOut := h.run("setup", "--non-interactive", "--mode", "local",
		"--dir", dir, "--email", "admin@example.com", "--systemd")
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut)
	}

	serverYAML := filepath.Join(dir, "server.yaml")
	requireOnboardingFile(t, serverYAML, 0o600)
	requireHexSecret(t, setupSessionSecret(t, serverYAML))
	dbPath := filepath.Join(dir, "vulnfrog.db")
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("local setup did not initialize the SQLite database: %v", err)
	}
	if info.Size() == 0 {
		t.Fatalf("local database is empty")
	}
	unitPath := filepath.Join(dir, "vulnfrog-server.service")
	requireOnboardingFile(t, unitPath, 0o644)
	unitBytes, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	requireOnboardingContains(t, string(unitBytes), "User=")
	serverBytes, err := os.ReadFile(serverYAML)
	if err != nil {
		t.Fatal(err)
	}
	absDB, _ := filepath.Abs(dbPath)
	requireOnboardingContains(t, string(serverBytes), absDB)

	requireOnboardingContains(t, out, "created admin admin@example.com")
	requireOnboardingContains(t, out, "api key created")
	requireOnboardingContains(t, out, "vfk_")
	requireOnboardingContains(t, out, "[server]")
	requireOnboardingContains(t, out, "[laptop]")
	requireOnboardingContains(t, out, "tailscale serve --bg 8080")
	requireOnboardingContains(t, out, "curl http://127.0.0.1:8080/api/v1/health")
	requireOnboardingContains(t, out, "vulnfrog login http://127.0.0.1:8080")
	requireOnboardingContains(t, out, "vulnfrog doctor")
}

func TestSetupDefaultAlertSeverity(t *testing.T) {
	h := newOnboardingHarness(t)
	dir := filepath.Join(t.TempDir(), "severity")
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "vulnfrog.db", sqlite.Open)

	code, out, errOut := h.run("setup", "--non-interactive", "--mode", "local",
		"--dir", dir, "--db", dbPath, "--email", "admin@example.com", "--alert-severity", "critical")
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut)
	}
	requireOnboardingContains(t, out, "Default alert severity: critical")

	serverYAML := filepath.Join(dir, "server.yaml")
	cfg, err := config.LoadHubConfig(serverYAML)
	if err != nil {
		t.Fatalf("load rendered server.yaml: %v", err)
	}
	if len(cfg.Declarative.Workspaces) != 1 {
		t.Fatalf("declarative workspaces = %d, want 1", len(cfg.Declarative.Workspaces))
	}
	ws := cfg.Declarative.Workspaces[0]
	if ws.ID != models.DefaultWorkspaceID || ws.Policy == nil || ws.Policy.DefaultAlertSeverity == nil {
		t.Fatalf("declarative workspace = %+v", ws)
	}
	if got := *ws.Policy.DefaultAlertSeverity; got != string(models.SeverityCritical) {
		t.Fatalf("declarative default_alert_severity = %q, want critical", got)
	}

	policy, err := st.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if policy.DefaultAlertSeverity != models.SeverityCritical {
		t.Fatalf("database default_alert_severity = %q, want critical", policy.DefaultAlertSeverity)
	}

	hBad := newOnboardingHarness(t)
	code, _, errOut = hBad.run("setup", "--non-interactive", "--dir", filepath.Join(t.TempDir(), "bad"),
		"--alert-severity", "info")
	if code != 2 {
		t.Fatalf("invalid --alert-severity exit = %d, want 2", code)
	}
	requireOnboardingContains(t, errOut, "invalid --alert-severity")
}

func TestSetupInteractiveAlertSeverity(t *testing.T) {
	h := newOnboardingHarness(t)
	dir := filepath.Join(t.TempDir(), "wizard")
	h.app.stdin = strings.NewReader("\n\n" + dir + "\n\nlow\n90\n\n")

	code, out, errOut := h.run("setup")
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut)
	}
	requireOnboardingContains(t, out, "Default alert severity: low")

	cfg, err := config.LoadHubConfig(filepath.Join(dir, "server.yaml"))
	if err != nil {
		t.Fatalf("load rendered server.yaml: %v", err)
	}
	if cfg.LogStore.RetentionDays != 90 {
		t.Fatalf("interactive log retention = %d, want 90", cfg.LogStore.RetentionDays)
	}
	if len(cfg.Declarative.Workspaces) != 1 || cfg.Declarative.Workspaces[0].Policy == nil ||
		cfg.Declarative.Workspaces[0].Policy.DefaultAlertSeverity == nil ||
		*cfg.Declarative.Workspaces[0].Policy.DefaultAlertSeverity != string(models.SeverityLow) {
		t.Fatalf("declarative policy did not capture the interactive severity: %+v", cfg.Declarative)
	}
}

func TestSetupLogRetentionDays(t *testing.T) {
	cases := []struct {
		name        string
		flag        string
		wantDays    int
		wantSummary string
	}{
		{name: "default", wantDays: 30, wantSummary: "Log retention: 30 days"},
		{name: "unlimited", flag: "0", wantDays: 0, wantSummary: "Log retention: unlimited (keep forever)"},
		{name: "ninety", flag: "90", wantDays: 90, wantSummary: "Log retention: 90 days"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newOnboardingHarness(t)
			dir := filepath.Join(t.TempDir(), "retention")
			dbPath := cliTestDBTemplate.CloneFile(t, "vulnfrog.db")
			args := []string{"setup", "--non-interactive", "--mode", "local", "--dir", dir, "--db", dbPath, "--email", "admin@example.com"}
			if tc.flag != "" {
				args = append(args, "--log-retention-days", tc.flag)
			}
			code, out, errOut := h.run(args...)
			if code != 0 {
				t.Fatalf("exit = %d, stderr = %s", code, errOut)
			}
			requireOnboardingContains(t, out, tc.wantSummary)

			cfg, err := config.LoadHubConfig(filepath.Join(dir, "server.yaml"))
			if err != nil {
				t.Fatalf("load rendered server.yaml: %v", err)
			}
			if cfg.LogStore.RetentionDays != tc.wantDays {
				t.Fatalf("log retention = %d, want %d", cfg.LogStore.RetentionDays, tc.wantDays)
			}
		})
	}

	h := newOnboardingHarness(t)
	code, _, errOut := h.run("setup", "--non-interactive", "--dir", filepath.Join(t.TempDir(), "negative"),
		"--email", "admin@example.com", "--log-retention-days", "-1")
	if code != 2 {
		t.Fatalf("negative --log-retention-days exit = %d, want 2", code)
	}
	requireOnboardingContains(t, errOut, "invalid --log-retention-days")
}

func newDoctorTestServer(t *testing.T, retentionDays int) (*httptest.Server, *http.Client) {
	t.Helper()
	return newDoctorTestServerWithMCP(t, retentionDays, nil)
}

func newDoctorTestServerWithMCP(t *testing.T, retentionDays int, mcpHandler http.HandlerFunc) (*httptest.Server, *http.Client) {
	t.Helper()
	return newDoctorTestServerWithHealth(t, retentionDays, mcpHandler, nil)
}

func newDoctorTestServerWithHealth(t *testing.T, retentionDays int, mcpHandler http.HandlerFunc, health *HealthResponse) (*httptest.Server, *http.Client) {
	t.Helper()
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Limit", "240")
		w.Header().Set("X-RateLimit-Remaining", "239")
		w.Header().Set("X-RateLimit-Reset", "1700000000")
		payload := HealthResponse{
			Status:           "ok",
			Version:          "0.10.3",
			Mode:             "production",
			LogDriver:        "parquet",
			LogRetentionDays: &retentionDays,
			FIPSBuild:        true,
		}
		if health != nil {
			payload = *health
			if payload.Status == "" {
				payload.Status = "ok"
			}
			if payload.Version == "" {
				payload.Version = "0.10.3"
			}
			if payload.Mode == "" {
				payload.Mode = "production"
			}
			if payload.LogDriver == "" {
				payload.LogDriver = "parquet"
			}
			if payload.LogRetentionDays == nil {
				payload.LogRetentionDays = &retentionDays
			}
		}
		writeJSON(w, payload)
	})
	mux.HandleFunc("/api/v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"principal": map[string]any{
			"kind":         "api_key",
			"id":           "key_1",
			"workspace_id": models.DefaultWorkspaceID,
			"role":         "owner",
			"permissions":  []string{"hosts:read", "findings:read"},
		}})
	})
	mux.HandleFunc("/api/v1/overview", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, models.FleetOverview{
			HostCount:    2,
			OnlineHosts:  1,
			OfflineHosts: 1,
			Hosts: []models.Host{
				{Hostname: "alpha", AgentVersion: "0.10.3", Status: models.HostStatusOnline},
				{Hostname: "beta", AgentVersion: "0.9.0", Status: models.HostStatusOffline},
			},
		})
	})
	mux.HandleFunc("/api/v1/runtime/summary", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, models.RuntimeSummaryResponse{TotalHosts: 2, ActiveSensors: 1, LogDriver: "parquet"})
	})
	if mcpHandler == nil {
		mcpHandler = func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"protocolVersion": "2025-03-26",
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "vulnfrog", "version": "0.11.3"},
				},
			})
		}
	}
	mux.HandleFunc("/mcp", mcpHandler)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = netutil.ServerTLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tlsConfig := netutil.ClientTLSConfig()
	tlsConfig.InsecureSkipVerify = true
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}
	return srv, client
}

func TestDoctorAndBundle(t *testing.T) {
	srv, client := newDoctorTestServer(t, 30)
	h := newOnboardingHarness(t)
	h.app.httpClient = client

	const (
		rawKey  = "vfk_super_secret_api_key_value"
		access  = "oauth-access-token-secret-value"
		refresh = "oauth-refresh-token-secret-value"
	)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL:    srv.URL,
		APIKey:       rawKey,
		AccessToken:  access,
		RefreshToken: refresh,
		Workspace:    models.DefaultWorkspaceID,
	}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	code, out, errOut := h.run("doctor")
	if code != 0 {
		t.Fatalf("doctor exit = %d, stderr = %s", code, errOut)
	}
	for _, want := range []string{"TLS 1.3", "PQC=true", "239", "retention: 30d", "authenticated as api_key", "vulnfrog-agent upgrade", "MCP Endpoint (/mcp)", "protocol 2025-03-26"} {
		requireOnboardingContains(t, out, want)
	}

	code, bundleText, errOut := h.run("doctor", "--bundle")
	if code != 0 {
		t.Fatalf("bundle exit = %d, stderr = %s", code, errOut)
	}
	requireOnboardingContains(t, bundleText, doctorBundleNotice)
	requireOnboardingContains(t, bundleText, "TLS 1.3")
	requireOnboardingContains(t, bundleText, "PQC=true")
	requireOnboardingContains(t, bundleText, "log_retention: 30d")
	requireOnboardingContains(t, bundleText, "limit=240 remaining=239 reset=1700000000")
	requireOnboardingContains(t, bundleText, "drifted")
	requireOnboardingContains(t, bundleText, "## MCP")
	requireOnboardingContains(t, bundleText, "protocol: 2025-03-26")
	for _, secret := range []string{rawKey, access, refresh} {
		requireOnboardingNotContains(t, bundleText, secret)
	}

	code, bundleJSON, errOut := h.run("doctor", "--bundle", "--json")
	if code != 0 {
		t.Fatalf("bundle json exit = %d, stderr = %s", code, errOut)
	}
	if !json.Valid([]byte(strings.TrimSpace(bundleJSON))) {
		t.Fatalf("bundle --json is not valid JSON:\n%s", bundleJSON)
	}
	for _, secret := range []string{rawKey, access, refresh} {
		requireOnboardingNotContains(t, bundleJSON, secret)
	}
	requireOnboardingContains(t, bundleJSON, `"pqc": true`)
	requireOnboardingContains(t, bundleJSON, `"log_retention_days": 30`)
	requireOnboardingContains(t, bundleJSON, `"protocol_version": "2025-03-26"`)
	var bundle doctorBundle
	if err := json.Unmarshal([]byte(strings.TrimSpace(bundleJSON)), &bundle); err != nil {
		t.Fatalf("decode bundle json: %v", err)
	}
	if len(bundle.Checks) != 5 {
		t.Fatalf("bundle checks = %d, want 5", len(bundle.Checks))
	}
	if bundle.MCP == nil || !bundle.MCP.Ready {
		t.Fatalf("bundle MCP info = %+v, want ready", bundle.MCP)
	}

	unlimitedSrv, unlimitedClient := newDoctorTestServer(t, 0)
	hUnlimited := newOnboardingHarness(t)
	hUnlimited.app.httpClient = unlimitedClient
	if err := saveConfigFile(hUnlimited.configPath, CLIConfig{ServerURL: unlimitedSrv.URL, APIKey: rawKey}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	code, unlimitedOut, errOut := hUnlimited.run("doctor")
	if code != 0 {
		t.Fatalf("unlimited doctor exit = %d, stderr = %s", code, errOut)
	}
	requireOnboardingContains(t, unlimitedOut, "retention: unlimited")

	// Credentials embedded in invalid or unreachable server URLs must not leak into bundle output.
	hBad := newOnboardingHarness(t)
	if err := saveConfigFile(hBad.configPath, CLIConfig{ServerURL: "ftp://alice:s3cr3tpass@example.com"}); err != nil {
		t.Fatal(err)
	}
	code, badBundle, _ := hBad.run("doctor", "--bundle")
	if code != 0 {
		t.Fatalf("bundle exit = %d, want 0", code)
	}
	requireOnboardingNotContains(t, badBundle, "s3cr3tpass")
	requireOnboardingNotContains(t, badBundle, "alice")
	code, badJSON, _ := hBad.run("doctor", "--json")
	if code != 1 {
		t.Fatalf("doctor --json with invalid URL exit = %d, want 1", code)
	}
	if !json.Valid([]byte(strings.TrimSpace(badJSON))) {
		t.Fatalf("doctor --json invalid JSON:\n%s", badJSON)
	}
	requireOnboardingNotContains(t, badJSON, "s3cr3tpass")
}

func TestDoctorPropagatesFIPSState(t *testing.T) {
	tru := true
	srv, client := newDoctorTestServerWithHealth(t, 30, nil, &HealthResponse{
		FIPSBuild:         true,
		FIPSEnabled:       &tru,
		FIPSEnforced:      &tru,
		FIPSModuleVersion: "v1.0.0",
	})
	h := newOnboardingHarness(t)
	h.app.httpClient = client
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, APIKey: "vfk_test"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	code, out, errOut := h.run("doctor")
	if code != 0 {
		t.Fatalf("doctor exit = %d, stderr = %s", code, errOut)
	}
	for _, want := range []string{"fips_build: true", "fips_enabled: true", "fips_enforced: true", "fips_module_version: v1.0.0"} {
		requireOnboardingContains(t, out, want)
	}

	code, bundleText, errOut := h.run("doctor", "--bundle")
	if code != 0 {
		t.Fatalf("bundle exit = %d, stderr = %s", code, errOut)
	}
	for _, want := range []string{"- fips_enabled: true", "- fips_enforced: true", "- fips_module_version: v1.0.0"} {
		requireOnboardingContains(t, bundleText, want)
	}

	code, bundleJSON, errOut := h.run("doctor", "--json")
	if code != 0 {
		t.Fatalf("doctor --json exit = %d, stderr = %s", code, errOut)
	}
	var bundle doctorBundle
	if err := json.Unmarshal([]byte(strings.TrimSpace(bundleJSON)), &bundle); err != nil {
		t.Fatalf("decode bundle json: %v", err)
	}
	if bundle.Server == nil || bundle.Server.FIPSEnabled == nil || !*bundle.Server.FIPSEnabled {
		t.Fatalf("bundle server fips_enabled = %+v, want true", bundle.Server)
	}
	if bundle.Server.FIPSEnforced == nil || !*bundle.Server.FIPSEnforced {
		t.Fatalf("bundle server fips_enforced = %+v, want true", bundle.Server)
	}
	if bundle.Server.FIPSModuleVersion != "v1.0.0" {
		t.Fatalf("bundle server fips_module_version = %q, want v1.0.0", bundle.Server.FIPSModuleVersion)
	}
	if bundle.CLI.FIPSEnabled != version.FIPSEnabled() || bundle.CLI.FIPSEnforced != version.FIPSEnforced() || bundle.CLI.FIPSModuleVersion != version.FIPSModuleVersion() {
		t.Fatalf("bundle cli fips fields = %+v, want enabled=%t enforced=%t module=%q",
			bundle.CLI, version.FIPSEnabled(), version.FIPSEnforced(), version.FIPSModuleVersion())
	}
}

func TestDoctorMCPCheckFailure(t *testing.T) {
	srv, client := newDoctorTestServerWithMCP(t, 30, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"error":   map[string]any{"code": -32603, "message": "initialize exploded"},
		})
	})
	h := newOnboardingHarness(t)
	h.app.httpClient = client
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, APIKey: "vfk_test"}); err != nil {
		t.Fatalf("save config: %v", err)
	}

	code, out, errOut := h.run("doctor")
	if code != 1 {
		t.Fatalf("doctor exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	requireOnboardingContains(t, out, "MCP Endpoint (/mcp)")
	requireOnboardingContains(t, out, "[FAIL]")
	requireOnboardingContains(t, out, "JSON-RPC error")

	code, bundleJSON, _ := h.run("doctor", "--bundle", "--json")
	if code != 0 {
		t.Fatalf("bundle json exit = %d, want 0", code)
	}
	requireOnboardingContains(t, bundleJSON, `"mcp"`)
	requireOnboardingContains(t, bundleJSON, `"ready": false`)
}

func TestSetupCaddyfileCustomListenPortAndIPv6(t *testing.T) {
	if got := setupCaddyfile("https://frog.example.com:8443", "127.0.0.1:9090"); !strings.Contains(got, "frog.example.com:8443 {") || !strings.Contains(got, "reverse_proxy 127.0.0.1:9090") {
		t.Fatalf("unexpected Caddyfile for custom port:\n%s", got)
	}
	if got := setupCaddyfile("https://[::1]:8443", ":9090"); !strings.Contains(got, "[::1]:8443 {") || !strings.Contains(got, "reverse_proxy 127.0.0.1:9090") {
		t.Fatalf("unexpected Caddyfile for IPv6:\n%s", got)
	}
	if got := remoteComposeFile("https://frog.example.com", "127.0.0.1:9090", 30); !strings.Contains(got, `"127.0.0.1:9090:8080"`) {
		t.Fatalf("remote compose did not honor custom listen port:\n%s", got)
	}
	h := newOnboardingHarness(t)
	dir := filepath.Join(t.TempDir(), "local-single-card")
	code, out, errOut := h.run("setup", "--non-interactive", "--mode", "local", "--dir", dir, "--email", "ops@example.com", "--listen", "127.0.0.1:9090")
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut)
	}
	if n := strings.Count(out, "Credentials & Next-Steps Card"); n != 1 {
		t.Fatalf("Credentials & Next-Steps Card printed %d times, want 1", n)
	}
	requireOnboardingContains(t, out, "tailscale serve --bg 9090")
}

func TestDoctorMCPSSEWithNotification(t *testing.T) {
	srv, client := newDoctorTestServerWithMCP(t, 30, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\",\"serverInfo\":{\"name\":\"vulnfrog\",\"version\":\"0.11.3\"}}}\n\n"))
	})
	h := newOnboardingHarness(t)
	h.app.httpClient = client
	if err := saveConfigFile(h.configPath, CLIConfig{ServerURL: srv.URL, APIKey: "vfk_test"}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	code, out, errOut := h.run("doctor")
	if code != 0 {
		t.Fatalf("doctor SSE exit = %d, stderr = %s\n%s", code, errOut, out)
	}
	requireOnboardingContains(t, out, "ready (vulnfrog 0.11.3, protocol 2025-03-26)")
}

func TestCompletionScripts(t *testing.T) {
	h := newOnboardingHarness(t)
	for _, shell := range []string{"bash", "zsh", "fish"} {
		code, out, errOut := h.run("completion", shell)
		if code != 0 {
			t.Fatalf("%s completion exit = %d, stderr = %s", shell, code, errOut)
		}
		_, out2, _ := h.run("completion", shell)
		if out != out2 {
			t.Fatalf("%s completion output is nondeterministic", shell)
		}
		if strings.TrimSpace(out) == "" {
			t.Fatalf("%s completion is empty", shell)
		}
		for _, want := range []string{"vulnfrog", "server", "doctor", "completion", "mcp", "mcp-config", "unsuppress", "enroll", "approve", "oscal", "paths", "advisories"} {
			requireOnboardingContains(t, out, want)
		}
		switch shell {
		case "bash":
			if !strings.Contains(out, " scan ") {
				t.Fatalf("bash completion missing standalone scan entry:\n%s", out)
			}
		case "zsh":
			requireOnboardingContains(t, out, "'scan:")
		case "fish":
			requireOnboardingContains(t, out, "-a 'scan'")
		}
		enrollLine := ""
		for _, line := range strings.Split(out, "\n") {
			switch shell {
			case "bash":
				if strings.Contains(line, "enroll) COMPREPLY=") {
					enrollLine = line
				}
			case "zsh":
				if strings.Contains(line, "enroll) _values") {
					enrollLine = line
				}
			case "fish":
				if strings.Contains(line, "__fish_seen_subcommand_from enroll") {
					enrollLine = line
				}
			}
		}
		if enrollLine == "" {
			t.Fatalf("%s completion missing enroll subcommand entry", shell)
		}
		enrollTokens := strings.Fields(strings.NewReplacer("'", " ", "\"", " ", "(", " ", ")", " ", "[", " ", "]", " ", "{", " ", "}", " ", ";", " ").Replace(enrollLine))
		if !slices.Contains(enrollTokens, "ssh") {
			t.Fatalf("%s completion enroll subcommands missing ssh: %s", shell, enrollLine)
		}
	}
	for cmd, wantFlags := range map[string][]string{
		"enroll":     {"--enable-ebpf", "--disable-ebpf"},
		"enroll ssh": {"--enable-ebpf", "--disable-ebpf"},
		"setup":      {"--agent-enable-ebpf", "--agent-disable-ebpf"},
	} {
		flags := completionFlagsFor(cmd)
		for _, want := range wantFlags {
			if !slices.Contains(flags, want) {
				t.Fatalf("%s completion flags missing %s: %v", cmd, want, flags)
			}
		}
	}
	if code, _, _ := h.run("completion", "powershell"); code != 2 {
		t.Fatalf("invalid shell exit = %d, want 2", code)
	}
	if code, _, _ := h.run("completion"); code != 2 {
		t.Fatalf("missing shell exit = %d, want 2", code)
	}
}

func TestSetupDeployEnrollAndMCPFlagValidation(t *testing.T) {
	h := newOnboardingHarness(t)
	bad := [][]string{
		{"setup", "--enroll", "ops@web-1"},
		{"setup", "--mcp-auto"},
		{"setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--dry-run", "--base-url", "https://frog.example.com", "--mcp-auto", "--no-mcp"},
		{"setup", "--deploy", "root@frog.example.com", "--dry-run", "--enroll", "bad-target"},
		{"setup", "--deploy", "root@frog.example.com", "--dry-run", "--tls", "none", "--base-url", "http://frog.example.com", "--enroll", "ops@web-1"},
		{"setup", "--deploy", "root@frog.example.com", "--dry-run", "--tls", "none", "--base-url", "https://127.0.0.1", "--enroll", "ops@web-1"},
		{"setup", "--deploy", "root@frog.example.com", "--dry-run", "--tls", "caddy", "--base-url", "https://frog.example.com", "--enroll", "ops@web-1"},
		{"setup", "--deploy", "root@host", "--ssh-port=0", "--dry-run"},
	}
	for _, args := range bad {
		code, _, errOut := h.run(args...)
		if code != 2 {
			t.Fatalf("%v exit = %d, want 2 (stderr=%s)", args, code, errOut)
		}
	}
	_, _, errOut := h.run("setup", "--enroll", "ops@web-1")
	requireOnboardingContains(t, errOut, "--enroll and --mcp-auto require --deploy")
	_, _, errOut = h.run("setup", "--mcp-auto", "--no-mcp")
	requireOnboardingContains(t, errOut, "--mcp-auto and --no-mcp cannot be combined")

	code, out, errOut := h.run("setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--dry-run", "--skip-agent-install", "--enroll", "ops@web-1", "--enroll", "ops@db-1", "--no-mcp")
	if code != 0 {
		t.Fatalf("enroll dry-run exit = %d, stderr=%s", code, errOut)
	}
	requireOnboardingContains(t, out, "local agent installation: skipped (--skip-agent-install)")
	requireOnboardingContains(t, out, "enroll remote host ops@web-1")
	requireOnboardingContains(t, out, "enroll remote host ops@db-1")
	requireOnboardingNotContains(t, out, "vfe_")
	requireOnboardingNotContains(t, out, "vfk_")

	dir := filepath.Join(t.TempDir(), "no-mcp-local")
	code, _, errOut = h.run("setup", "--no-mcp", "--non-interactive", "--mode", "local", "--dir", dir, "--email", "ops@example.com")
	if code != 0 {
		t.Fatalf("--no-mcp non-deploy setup exit = %d, stderr=%s", code, errOut)
	}
}
