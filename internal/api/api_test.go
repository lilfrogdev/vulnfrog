package api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

var apiTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) {
	return sqlite.Open(path)
})

var prehashedAdminPassword = sync.OnceValues(func() (string, error) {
	return auth.HashPassword("supersecret")
})

type testEnv struct {
	t      *testing.T
	server *httptest.Server
	client *http.Client
	store  *sqlite.SQLiteStore

	auth        *auth.LocalAdminAuth
	serverStore store.Store
	apiServer   *api.Server
}

type userJSON struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	WorkspaceID string `json:"workspace_id"`
	Role        string `json:"role"`
}

func newTestEnv(t *testing.T, mcpHandlers ...http.Handler) *testEnv {
	t.Helper()
	return newTestEnvWithAnalyzer(t, analyzer.New(nil), mcpHandlers...)
}

func newTestEnvWithAnalyzer(t *testing.T, an *analyzer.Analyzer, mcpHandlers ...http.Handler) *testEnv {
	t.Helper()
	return newTestEnvWithAnalyzerAndTriage(t, an, nil, mcpHandlers...)
}

func newTestEnvWithAnalyzerAndTriage(t *testing.T, an *analyzer.Analyzer, triage *analyzer.TriageEngine, mcpHandlers ...http.Handler) *testEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	var mcpHandler http.Handler
	if len(mcpHandlers) > 0 {
		mcpHandler = mcpHandlers[0]
	}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           an,
		Triage:             triage,
		Alerts:             alerts.NewRouter(st, nil),
		BaseURL:            "http://hub.test",
		MCPHandler:         mcpHandler,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &testEnv{
		t:           t,
		server:      ts,
		client:      &http.Client{Jar: jar},
		store:       st,
		auth:        a,
		serverStore: st,
		apiServer:   server,
	}
}

func (e *testEnv) rawRequest(method, path string, body any, token string) (*http.Response, []byte) {
	e.t.Helper()
	return e.rawRequestWithClient(e.client, method, path, body, token)
}

func (e *testEnv) rawRequestWithClient(client *http.Client, method, path string, body any, token string) (*http.Response, []byte) {
	e.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			e.t.Fatalf("encode %s %s: %v", method, path, err)
		}
	}
	return e.requestRawWithClient(client, method, path, raw, token, nil)
}

func (e *testEnv) requestRawWithClient(client *http.Client, method, path string, body []byte, token string, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		e.t.Fatalf("build %s %s: %v", method, path, err)
	}
	if body != nil && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("request %s %s: %v", method, path, err)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		resp.Body.Close()
		e.t.Fatalf("read %s %s: %v", method, path, err)
	}
	resp.Body.Close()
	return resp, raw
}

func (e *testEnv) doJSON(method, path string, body any, token string, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			e.t.Fatalf("encode %s %s: %v", method, path, err)
		}
	}
	return e.requestRawWithClient(e.client, method, path, raw, token, headers)
}

func (e *testEnv) rawRequestHeaders(method, path string, body []byte, headers map[string]string) *http.Response {
	e.t.Helper()
	resp, _ := e.requestRawWithClient(e.client, method, path, body, "", headers)
	return resp
}

func (e *testEnv) request(method, path string, body any, token string, out any) *http.Response {
	e.t.Helper()
	resp, raw := e.rawRequest(method, path, body, token)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("decode %s %s: %v: %s", method, path, err, string(raw))
		}
	}
	return resp
}

func requireStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("%s %s: got status %d, want %d", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, want)
	}
}

func seedAdminUser(t *testing.T) models.User {
	t.Helper()
	hash, err := prehashedAdminPassword()
	if err != nil {
		t.Fatalf("hash admin password: %v", err)
	}
	return models.User{
		ID:           id.New("usr"),
		WorkspaceID:  models.DefaultWorkspaceID,
		Email:        "admin@example.com",
		PasswordHash: hash,
		Role:         models.SystemRoleAdmin,
		AuthProvider: "local",
		CreatedAt:    time.Now().UTC(),
	}
}

func (e *testEnv) setupAdmin() {
	e.t.Helper()
	if e.auth == nil {
		e.setupAdminViaHTTP()
		return
	}
	user := seedAdminUser(e.t)
	ctx := context.Background()
	if err := e.store.BootstrapInitialAdmin(ctx, models.DefaultWorkspaceID, user); err != nil {
		e.t.Fatalf("bootstrap initial admin: %v", err)
	}
	token, err := e.auth.CreateSessionTokenContext(ctx, user)
	if err != nil {
		e.t.Fatalf("create admin session: %v", err)
	}
	rec := httptest.NewRecorder()
	e.auth.SetSessionCookie(rec, token)
	if e.client.Jar == nil {
		jar, err := cookiejar.New(nil)
		if err != nil {
			e.t.Fatalf("create cookie jar: %v", err)
		}
		e.client.Jar = jar
	}
	u, err := url.Parse(e.server.URL)
	if err != nil {
		e.t.Fatalf("parse server URL: %v", err)
	}
	e.client.Jar.SetCookies(u, rec.Result().Cookies())
}

func (e *testEnv) setupAdminViaHTTP() {
	e.t.Helper()
	var out struct {
		User userJSON `json:"user"`
	}
	resp := e.request(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"email":    "admin@example.com",
		"password": "supersecret",
	}, "", &out)
	requireStatus(e.t, resp, http.StatusCreated)
	if out.User.Email != "admin@example.com" {
		e.t.Fatalf("setup returned email %q", out.User.Email)
	}
	if out.User.Role != "admin" {
		e.t.Fatalf("setup returned role %q", out.User.Role)
	}
}

func TestAuthSetupLoginAndAPIKeyScopes(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)

	var health struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	resp := env.request(http.MethodGet, "/api/v1/health", nil, "", &health)
	requireStatus(t, resp, http.StatusOK)
	if health.Status != "ok" || health.Version == "" {
		t.Fatalf("unexpected health response: %+v", health)
	}
	_, raw := env.rawRequest(http.MethodGet, "/api/v1/health", nil, "")
	var healthRaw map[string]any
	if err := json.Unmarshal(raw, &healthRaw); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if _, ok := healthRaw["demo_mode"]; ok {
		t.Fatal("health response unexpectedly exposed demo_mode")
	}

	var status struct {
		NeedsSetup    bool      `json:"needs_setup"`
		Authenticated bool      `json:"authenticated"`
		BaseURL       string    `json:"base_url"`
		Version       string    `json:"version"`
		User          *userJSON `json:"user"`
	}
	resp = env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if !status.NeedsSetup || status.Authenticated {
		t.Fatalf("unexpected pre-setup auth status: %+v", status)
	}
	_, raw = env.rawRequest(http.MethodGet, "/api/v1/auth/status", nil, "")
	var statusRaw map[string]any
	if err := json.Unmarshal(raw, &statusRaw); err != nil {
		t.Fatalf("decode auth status: %v", err)
	}
	if _, ok := statusRaw["demo_mode"]; ok {
		t.Fatal("auth status response unexpectedly exposed demo_mode")
	}

	env.setupAdminViaHTTP()

	resp = env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if status.NeedsSetup || !status.Authenticated || status.BaseURL != "http://hub.test" {
		t.Fatalf("unexpected post-setup auth status: %+v", status)
	}
	if status.User == nil || status.User.Email != "admin@example.com" || status.User.Role != "admin" {
		t.Fatalf("unexpected auth status user: %+v", status.User)
	}

	resp = env.request(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"email":    "other@example.com",
		"password": "supersecret",
	}, "", nil)
	requireStatus(t, resp, http.StatusConflict)

	resp = env.request(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "admin@example.com",
		"password": "wrong-password",
	}, "", nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if !policyResp.Policy.EnableOSV {
		t.Fatalf("expected default policy to enable OSV: %+v", policyResp.Policy)
	}
	defaultCooldown := policyResp.Policy.AlertCooldownMinutes

	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"enable_osv": false}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.EnableOSV {
		t.Fatalf("expected enable_osv=false to persist: %+v", policyResp.Policy)
	}
	if policyResp.Policy.AlertCooldownMinutes != defaultCooldown {
		t.Fatalf("partial policy update reset unrelated fields: %+v", policyResp.Policy)
	}

	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"alert_cooldown_minutes": 5}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.EnableOSV || policyResp.Policy.AlertCooldownMinutes != 5 {
		t.Fatalf("unexpected merged policy: %+v", policyResp.Policy)
	}

	for _, field := range []string{"alert_cooldown_minutes", "cert_warn_days", "cert_high_days", "heartbeat_offline_mins"} {
		resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{field: -1}, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"cert_warn_days": 0, "cert_high_days": 0}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.CertWarnDays != 0 || policyResp.Policy.CertHighDays != 0 {
		t.Fatalf("zero policy thresholds were rejected: %+v", policyResp.Policy)
	}

	var channelResp struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "ops",
		"type":         "webhook",
		"enabled":      true,
		"min_severity": "high",
		"config":       map[string]string{"url": "https://example.com/hook"},
	}, "", &channelResp)
	requireStatus(t, resp, http.StatusOK)
	if channelResp.Channel.ID == "" || channelResp.Channel.Name != "ops" {
		t.Fatalf("unexpected alert channel: %+v", channelResp.Channel)
	}
	channelID := channelResp.Channel.ID

	var channels struct {
		Channels []models.AlertChannel `json:"channels"`
	}
	resp = env.request(http.MethodGet, "/api/v1/alert-channels", nil, "", &channels)
	requireStatus(t, resp, http.StatusOK)
	if len(channels.Channels) != 1 {
		t.Fatalf("expected 1 alert channel, got %d", len(channels.Channels))
	}

	resp = env.request(http.MethodDelete, "/api/v1/alert-channels/"+channelID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	var keyResp struct {
		APIKey models.APIKey `json:"api_key"`
		RawKey string        `json:"raw_key"`
	}
	resp = env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "read-only",
		"scopes": []string{"read"},
	}, "", &keyResp)
	requireStatus(t, resp, http.StatusCreated)
	if keyResp.RawKey == "" || keyResp.APIKey.ID == "" {
		t.Fatalf("unexpected API key response: %+v", keyResp)
	}
	readKey := keyResp.RawKey

	var hostsResp struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, readKey, &hostsResp)
	requireStatus(t, resp, http.StatusOK)
	if hostsResp.Hosts == nil {
		t.Fatal("hosts must decode as [] rather than null")
	}

	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/hosts", nil, "")
	requireStatus(t, resp, http.StatusUnauthorized)

	resp = env.request(http.MethodPost, "/api/v1/findings/suppress", map[string]any{
		"fingerprint": "anything",
		"reason":      "test",
	}, readKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.request(http.MethodDelete, "/api/v1/hosts/hst_missing", nil, readKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.request(http.MethodPost, "/api/v1/auth/logout", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if status.Authenticated {
		t.Fatal("expected logout to clear the session cookie")
	}

	resp = env.request(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "admin@example.com",
		"password": "supersecret",
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if !status.Authenticated {
		t.Fatal("expected login to establish a session cookie")
	}
}

func TestIngestSnapshotAndReportingRoundTrip(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	var tokenResp struct {
		Token          models.EnrollmentToken `json:"token"`
		RawToken       string                 `json:"raw_token"`
		InstallCommand string                 `json:"install_command"`
		ServerURL      string                 `json:"server_url"`
	}
	resp := env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label":     "prod",
		"ttl_hours": 24,
	}, "", &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	if tokenResp.RawToken == "" || tokenResp.ServerURL != "http://hub.test" {
		t.Fatalf("unexpected enrollment token response: %+v", tokenResp)
	}
	if !tokenResp.Token.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("enrollment token already expired: %+v", tokenResp.Token)
	}
	if !strings.Contains(tokenResp.InstallCommand, tokenResp.RawToken) || !strings.Contains(tokenResp.InstallCommand, "http://hub.test") {
		t.Fatalf("unexpected install command: %q", tokenResp.InstallCommand)
	}

	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": "vfe_not-a-real-token",
		"hostname":         "prod-1",
	}, "", nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	var enrollResp struct {
		HostID      string `json:"host_id"`
		AgentToken  string `json:"agent_token"`
		WorkspaceID string `json:"workspace_id"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         "prod-1",
		"os":               "linux",
		"distro":           "ubuntu",
		"distro_version":   "24.04",
		"kernel":           "6.8",
		"arch":             "amd64",
		"agent_version":    "0.1.0",
		"ips":              []string{"10.0.0.5"},
		"tags":             map[string]string{"env": "prod"},
	}, "", &enrollResp)
	requireStatus(t, resp, http.StatusOK)
	if enrollResp.HostID == "" || enrollResp.AgentToken == "" || enrollResp.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("unexpected enroll response: %+v", enrollResp)
	}
	agentToken := enrollResp.AgentToken
	hostID := enrollResp.HostID

	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         "prod-2",
	}, "", nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	var heartbeat struct {
		OK     bool   `json:"ok"`
		HostID string `json:"host_id"`
		Status string `json:"status"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{
		"agent_version":  "0.1.1",
		"uptime_seconds": 120,
	}, agentToken, &heartbeat)
	requireStatus(t, resp, http.StatusOK)
	if !heartbeat.OK || heartbeat.HostID != hostID || heartbeat.Status != string(models.HostStatusAwaitingFirstSnapshot) {
		t.Fatalf("unexpected heartbeat response: %+v", heartbeat)
	}

	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp = env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "writer",
		"scopes": []string{"read", "write"},
	}, "", &keyResp)
	requireStatus(t, resp, http.StatusCreated)
	writeKey := keyResp.RawKey

	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{}, writeKey, nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, agentToken, nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	facts := testSnapshotFacts()
	var snapResp struct {
		SnapshotID    string                `json:"snapshot_id"`
		HostID        string                `json:"host_id"`
		PostureScore  int                   `json:"posture_score"`
		FindingCounts models.SeverityCounts `json:"finding_counts"`
		DriftCount    int                   `json:"drift_count"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at": time.Now().UTC().Add(-time.Minute),
		"facts":        facts,
		"tags":         map[string]string{"env": "prod", "tier": "web"},
	}, agentToken, &snapResp)
	requireStatus(t, resp, http.StatusOK)
	if snapResp.SnapshotID == "" || snapResp.HostID != hostID {
		t.Fatalf("unexpected snapshot response: %+v", snapResp)
	}
	if snapResp.PostureScore >= 100 || snapResp.FindingCounts.Critical == 0 {
		t.Fatalf("expected risky findings from snapshot: %+v", snapResp)
	}
	if snapResp.DriftCount != 0 {
		t.Fatalf("first snapshot must not report drift, got %d", snapResp.DriftCount)
	}

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.HostCount != 1 || overview.OnlineHosts != 1 || overview.OfflineHosts != 0 {
		t.Fatalf("unexpected host counts: %+v", overview)
	}
	if overview.ExposedPortCount < 1 || overview.ToxicComboCount < 1 {
		t.Fatalf("unexpected exposure counts: %+v", overview)
	}
	if len(overview.TopToxicFindings) == 0 || overview.TopToxicFindings[0].Category != models.CategoryToxicCombo {
		t.Fatalf("expected toxic findings first: %+v", overview.TopToxicFindings)
	}
	if overview.RecentDrift == nil || overview.Hosts == nil || overview.TopToxicFindings == nil {
		t.Fatal("overview slices must decode as [] rather than null")
	}

	var hosts struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts", nil, "", &hosts)
	requireStatus(t, resp, http.StatusOK)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].ID != hostID {
		t.Fatalf("unexpected hosts response: %+v", hosts.Hosts)
	}
	if hosts.Hosts[0].PostureScore != snapResp.PostureScore {
		t.Fatalf("host posture %d does not match snapshot response %d", hosts.Hosts[0].PostureScore, snapResp.PostureScore)
	}
	if hosts.Hosts[0].Tags["env"] != "prod" || hosts.Hosts[0].Tags["tier"] != "web" {
		t.Fatalf("snapshot tags were not merged onto host: %+v", hosts.Hosts[0].Tags)
	}

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.ID != hostID || detail.LatestSnapshot == nil {
		t.Fatalf("unexpected host detail: %+v", detail)
	}
	if detail.PreviousSnapshot != nil || len(detail.Findings) == 0 || len(detail.AttackSurface) == 0 {
		t.Fatalf("unexpected host detail payload: %+v", detail)
	}
	if detail.Drift == nil {
		t.Fatal("host detail drift must decode as [] rather than null")
	}

	resp = env.request(http.MethodGet, "/api/v1/hosts/hst_missing", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	var surface struct {
		Entries []models.AttackSurfaceEntry `json:"entries"`
	}
	resp = env.request(http.MethodGet, "/api/v1/attack-surface", nil, "", &surface)
	requireStatus(t, resp, http.StatusOK)
	if len(surface.Entries) == 0 {
		t.Fatal("expected attack surface entries")
	}
	resp = env.request(http.MethodGet, "/api/v1/attack-surface?severity=critical", nil, "", &surface)
	requireStatus(t, resp, http.StatusOK)
	if len(surface.Entries) == 0 {
		t.Fatal("expected critical attack surface entries")
	}
	for _, entry := range surface.Entries {
		if entry.ExposureRisk != models.SeverityCritical {
			t.Fatalf("severity filter leaked %s entry", entry.ExposureRisk)
		}
	}
	resp = env.request(http.MethodGet, "/api/v1/attack-surface?q=postgres", nil, "", &surface)
	requireStatus(t, resp, http.StatusOK)
	if len(surface.Entries) == 0 {
		t.Fatal("expected q=postgres to match the exposed database port")
	}
	for _, entry := range surface.Entries {
		if entry.Port != 5432 {
			t.Fatalf("unexpected q=postgres match: %+v", entry)
		}
	}

	var findings struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?severity=critical&status=open", nil, "", &findings)
	requireStatus(t, resp, http.StatusOK)
	if len(findings.Findings) == 0 {
		t.Fatal("expected critical open findings")
	}
	for _, finding := range findings.Findings {
		if finding.Severity != models.SeverityCritical || finding.Status != models.FindingStatusOpen {
			t.Fatalf("findings filter leaked %+v", finding)
		}
	}

	target := findings.Findings[0]
	beforeCounts := detail.Host.FindingCounts
	beforeCritical := beforeCounts.Critical
	beforeFindings := append([]models.Finding(nil), detail.Findings...)
	beforeScore := detail.Host.PostureScore

	resp = env.request(http.MethodPost, "/api/v1/findings/suppress", map[string]any{
		"fingerprint": target.Fingerprint,
		"reason":      "accepted risk",
	}, writeKey, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodGet, "/api/v1/findings?status=suppressed", nil, "", &findings)
	requireStatus(t, resp, http.StatusOK)
	if !containsFingerprint(findings.Findings, target.Fingerprint) {
		t.Fatalf("suppressed finding %s not returned", target.Fingerprint)
	}

	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.FindingCounts.Critical != beforeCritical-1 {
		t.Fatalf("suppression did not decrement critical count: before=%d after=%d", beforeCritical, detail.Host.FindingCounts.Critical)
	}
	if detail.Host.PostureScore != analyzer.ComputePostureScore(detail.Findings) {
		t.Fatalf("suppression did not recalculate posture: counts=%+v score=%d", detail.Host.FindingCounts, detail.Host.PostureScore)
	}
	if beforeScore != analyzer.ComputePostureScore(beforeFindings) {
		t.Fatalf("initial posture score was not derived from findings: %+v score=%d", beforeCounts, beforeScore)
	}

	resp = env.request(http.MethodPost, "/api/v1/findings/unsuppress", map[string]any{
		"fingerprint": target.Fingerprint,
	}, writeKey, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.FindingCounts.Critical != beforeCritical || detail.Host.PostureScore != beforeScore {
		t.Fatalf("unsuppress did not restore posture: counts=%+v score=%d", detail.Host.FindingCounts, detail.Host.PostureScore)
	}

	changed := facts
	changed.Ports = []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "app", Public: true},
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at": time.Now().UTC(),
		"facts":        changed,
	}, agentToken, &snapResp)
	requireStatus(t, resp, http.StatusOK)
	if snapResp.DriftCount == 0 {
		t.Fatal("expected drift from changed ports")
	}

	var drift struct {
		Drift []models.DriftEvent `json:"drift"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID+"/drift", nil, "", &drift)
	requireStatus(t, resp, http.StatusOK)
	if len(drift.Drift) == 0 {
		t.Fatal("expected host drift events")
	}

	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if len(overview.RecentDrift) == 0 {
		t.Fatal("expected recent drift on overview")
	}

	resp = env.request(http.MethodGet, "/api/v1/alert-events", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodDelete, "/api/v1/hosts/"+hostID, nil, writeKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
}

func TestHeadlessRootDiscoveryAndJSONNotFound(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)

	var discovery struct {
		Name              string            `json:"name"`
		Version           string            `json:"version"`
		Mode              string            `json:"mode"`
		FIPSBuild         bool              `json:"fips_build"`
		FIPSEnabled       bool              `json:"fips_enabled"`
		FIPSEnforced      bool              `json:"fips_enforced"`
		FIPSModuleVersion string            `json:"fips_module_version"`
		Endpoints         map[string]string `json:"endpoints"`
		Docs              string            `json:"docs"`
	}
	resp := env.request(http.MethodGet, "/", nil, "", &discovery)
	requireStatus(t, resp, http.StatusOK)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("root content type = %q, want application/json", ct)
	}
	if discovery.Name != "vulnfrog-server" || discovery.Mode != "headless" || discovery.Version == "" {
		t.Fatalf("unexpected discovery document: %+v", discovery)
	}
	for _, key := range []string{"health", "api", "mcp", "install"} {
		if discovery.Endpoints[key] == "" {
			t.Fatalf("discovery missing endpoint %q: %+v", key, discovery.Endpoints)
		}
	}
	if discovery.Docs == "" {
		t.Fatal("discovery missing docs link")
	}
	if discovery.FIPSBuild != version.IsFIPS() {
		t.Fatalf("fips_build = %t, want %t", discovery.FIPSBuild, version.IsFIPS())
	}
	if discovery.FIPSEnabled != version.FIPSEnabled() {
		t.Fatalf("fips_enabled = %t, want %t", discovery.FIPSEnabled, version.FIPSEnabled())
	}
	if discovery.FIPSEnforced != version.FIPSEnforced() {
		t.Fatalf("fips_enforced = %t, want %t", discovery.FIPSEnforced, version.FIPSEnforced())
	}
	if discovery.FIPSModuleVersion != version.FIPSModuleVersion() {
		t.Fatalf("fips_module_version = %q, want %q", discovery.FIPSModuleVersion, version.FIPSModuleVersion())
	}

	_, getBody := env.rawRequest(http.MethodGet, "/", nil, "")
	headResp, headBody := env.rawRequest(http.MethodHead, "/", nil, "")
	requireStatus(t, headResp, http.StatusOK)
	if ct := headResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("HEAD / content type = %q, want application/json", ct)
	}
	if len(headBody) != 0 {
		t.Fatalf("HEAD / returned %d body bytes: %s", len(headBody), headBody)
	}
	if got, want := headResp.Header.Get("Content-Length"), strconv.Itoa(len(getBody)); got != want {
		t.Fatalf("HEAD / content length = %q, want %q (GET body %d bytes)", got, want, len(getBody))
	}

	var health struct {
		Mode string `json:"mode"`
	}
	resp = env.request(http.MethodGet, "/api/v1/health", nil, "", &health)
	requireStatus(t, resp, http.StatusOK)
	if health.Mode != "headless" {
		t.Fatalf("health mode = %q, want headless", health.Mode)
	}

	for _, path := range []string{"/hosts/some-route", "/settings/alerts", "/api/v1/does-not-exist"} {
		resp, body := env.rawRequest(http.MethodGet, path, nil, "")
		requireStatus(t, resp, http.StatusNotFound)
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("%s content type = %q, want application/json", path, ct)
		}
		if strings.TrimSpace(string(body)) != `{"error":"not found"}` {
			t.Fatalf("%s body = %s, want JSON not-found error", path, body)
		}
	}
}

func TestMCPMountRouting(t *testing.T) {
	t.Parallel()
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"path":"` + r.URL.Path + `"}`))
	})
	env := newTestEnv(t, mcpHandler)

	resp, body := env.rawRequest(http.MethodPost, "/mcp", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(body), `"path":"/mcp"`) {
		t.Fatalf("unexpected /mcp response: %s", body)
	}

	resp, body = env.rawRequest(http.MethodPost, "/mcp/session", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(body), `"path":"/mcp/session"`) {
		t.Fatalf("unexpected /mcp/session response: %s", body)
	}
}

type conflictEnrollmentStore struct {
	store.Store
}

func (s conflictEnrollmentStore) MarkEnrollmentTokenUsed(context.Context, string, string, string, time.Time) error {
	return store.ErrConflict
}

func TestEnrollRollsBackHostWhenTokenAlreadyUsed(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	rawToken, hash, prefix, err := a.GenerateToken("vfe")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	now := time.Now().UTC()
	if err := st.CreateEnrollmentToken(context.Background(), models.EnrollmentToken{
		ID:          id.New("enr"),
		WorkspaceID: models.DefaultWorkspaceID,
		TokenHash:   hash,
		TokenPrefix: prefix,
		ExpiresAt:   now.Add(time.Hour),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create enrollment token: %v", err)
	}

	server := api.NewServer(api.Options{
		Store:    conflictEnrollmentStore{st},
		Auth:     a,
		Analyzer: analyzer.New(nil),
		Alerts:   alerts.NewRouter(st, nil),
		BaseURL:  "http://hub.test",
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	body, err := json.Marshal(map[string]any{"enrollment_token": rawToken, "hostname": "prod-1"})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest/enroll", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("enroll request: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("enroll status = %d, want %d: %s", resp.StatusCode, http.StatusUnauthorized, raw)
	}
	if !strings.Contains(string(raw), "enrollment token already used") {
		t.Fatalf("unexpected enroll error: %s", raw)
	}

	hosts, err := st.ListHosts(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("conflicting enrollment left %d host(s) behind", len(hosts))
	}
}

func TestInstallScriptEndpoint(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)

	server := api.NewServer(api.Options{
		Store:            st,
		Auth:             a,
		Analyzer:         analyzer.New(nil),
		Alerts:           alerts.NewRouter(st, nil),
		BaseURL:          "https://hub.example.com/",
		AgentDownloadURL: "https://dl.example.com/vulnfrog/",
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/install.sh")
	if err != nil {
		t.Fatalf("install request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read install script: %v", err)
	}
	requireStatus(t, resp, http.StatusOK)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/x-shellscript") {
		t.Fatalf("unexpected content type: %q", ct)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected cache control: %q", resp.Header.Get("Cache-Control"))
	}
	for _, want := range []string{
		"DEFAULT_SERVER_URL='https://hub.example.com'",
		"DEFAULT_DOWNLOAD_BASE='https://dl.example.com/vulnfrog'",
		"--enroll",
		"--enroll-stdin",
		"--pair",
		"--server",
		"server_url:",
		"--tag",
		"--enable-logs",
		"--enable-ebpf",
		"--fim-path",
		"--sha256",
		"--checksums-url",
		"--skip-checksum",
		"SHA256SUMS",
		"sensors.conf",
		"CAP_BPF",
		"CAP_PERFMON",
		"VULNFROG_ENROLL_TOKEN",
		"StateDirectory=vulnfrog-agent",
		"enrollment_token",
		"${DOWNLOAD_BASE}/vulnfrog-agent-linux-${ARCH}",
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("install script missing %q:\n%s", want, body)
		}
	}

	if _, err := os.Stat("/bin/sh"); err == nil {
		scriptPath := t.TempDir() + "/install.sh"
		if err := os.WriteFile(scriptPath, body, 0o700); err != nil {
			t.Fatalf("write script: %v", err)
		}
		if out, err := exec.Command("/bin/sh", "-n", scriptPath).CombinedOutput(); err != nil {
			t.Fatalf("install script failed sh -n: %v\n%s", err, out)
		}
	}

	derived := api.NewServer(api.Options{Store: st, Auth: a, Analyzer: analyzer.New(nil)})
	dts := httptest.NewServer(derived.Handler())
	t.Cleanup(dts.Close)
	req, err := http.NewRequest(http.MethodGet, dts.URL+"/install.sh", nil)
	if err != nil {
		t.Fatalf("build derived request: %v", err)
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	dresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("derived install request: %v", err)
	}
	dbody, err := io.ReadAll(dresp.Body)
	dresp.Body.Close()
	if err != nil {
		t.Fatalf("read derived install script: %v", err)
	}
	requireStatus(t, dresp, http.StatusOK)
	wantUntrusted := "DEFAULT_SERVER_URL='" + dts.URL + "'"
	if !strings.Contains(string(dbody), wantUntrusted) {
		t.Fatalf("untrusted X-Forwarded-Proto should be ignored; want %q in script", wantUntrusted)
	}

	trustedDerived := api.NewServer(api.Options{
		Store:          st,
		Auth:           a,
		Analyzer:       analyzer.New(nil),
		TrustedProxies: []string{"loopback"},
	})
	tts := httptest.NewServer(trustedDerived.Handler())
	t.Cleanup(tts.Close)
	treq, err := http.NewRequest(http.MethodGet, tts.URL+"/install.sh", nil)
	if err != nil {
		t.Fatalf("build trusted derived request: %v", err)
	}
	treq.Header.Set("X-Forwarded-Proto", "https")
	tresp, err := http.DefaultClient.Do(treq)
	if err != nil {
		t.Fatalf("trusted derived install request: %v", err)
	}
	tbody, err := io.ReadAll(tresp.Body)
	tresp.Body.Close()
	if err != nil {
		t.Fatalf("read trusted derived install script: %v", err)
	}
	requireStatus(t, tresp, http.StatusOK)
	wantServer := "DEFAULT_SERVER_URL='https://" + strings.TrimPrefix(tts.URL, "http://") + "'"
	if !strings.Contains(string(tbody), wantServer) {
		t.Fatalf("trusted derived server URL %q missing from script", wantServer)
	}
}

func TestEnrollmentTokenInstallCommand(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	var out struct {
		RawToken       string                 `json:"raw_token"`
		InstallCommand string                 `json:"install_command"`
		PairCommand    string                 `json:"pair_command"`
		Token          models.EnrollmentToken `json:"token"`
	}
	resp := env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "prod"}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	httpCurl := "curl -fsSL --proto '=http,https' --proto-redir '=https' 'http://hub.test/install.sh'"
	want := "export VULNFROG_ENROLL_TOKEN='" + out.RawToken + "' && " + httpCurl + " | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh"
	if out.InstallCommand != want {
		t.Fatalf("install command = %q, want %q", out.InstallCommand, want)
	}
	if wantPair := httpCurl + " | sudo sh -s -- --pair --workspace 'ws_default'"; out.PairCommand != wantPair {
		t.Fatalf("pair command = %q, want %q", out.PairCommand, wantPair)
	}
	if strings.Contains(out.InstallCommand, "--enroll") {
		t.Fatalf("install command still leaks the token via --enroll: %q", out.InstallCommand)
	}
	ttl := out.Token.ExpiresAt.Sub(out.Token.CreatedAt)
	if ttl < 14*time.Minute+50*time.Second || ttl > 15*time.Minute+10*time.Second {
		t.Fatalf("default ttl = %s, want ~15m", ttl)
	}

	resp = env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "too-long", "ttl_hours": 169}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "too-long", "ttl_minutes": 10081}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "week", "ttl_hours": 168}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	ttl = out.Token.ExpiresAt.Sub(out.Token.CreatedAt)
	if ttl < 167*time.Hour+59*time.Minute || ttl > 168*time.Hour+time.Minute {
		t.Fatalf("max ttl = %s, want ~168h", ttl)
	}
}

func TestEnrollmentTokenInstallCommandHTTPS(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "https://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: st, apiServer: server}
	env.setupAdmin()

	var out struct {
		RawToken       string                 `json:"raw_token"`
		InstallCommand string                 `json:"install_command"`
		PairCommand    string                 `json:"pair_command"`
		Token          models.EnrollmentToken `json:"token"`
	}
	resp := env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "prod"}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	httpsCurl := "curl -fsSL --proto '=https' --proto-redir '=https' 'https://hub.test/install.sh'"
	want := "export VULNFROG_ENROLL_TOKEN='" + out.RawToken + "' && " + httpsCurl + " | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh"
	if out.InstallCommand != want {
		t.Fatalf("install command = %q, want %q", out.InstallCommand, want)
	}
	if wantPair := httpsCurl + " | sudo sh -s -- --pair --workspace 'ws_default'"; out.PairCommand != wantPair {
		t.Fatalf("pair command = %q, want %q", out.PairCommand, wantPair)
	}
}

func TestEnrollmentTokenInstallCommandRejectsRemotePlaintextHTTP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		baseURL    string
		allowHTTP  bool
		wantStatus int
	}{
		{name: "remote http rejected", baseURL: "http://remote.example.com", allowHTTP: false, wantStatus: http.StatusBadRequest},
		{name: "https allowed", baseURL: "https://hub.test", allowHTTP: false, wantStatus: http.StatusCreated},
		{name: "loopback http allowed", baseURL: "http://127.0.0.1:8080", allowHTTP: false, wantStatus: http.StatusCreated},
		{name: "explicit allow http", baseURL: "http://remote.example.com", allowHTTP: true, wantStatus: http.StatusCreated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
			a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
			user := seedAdminUser(t)
			if err := st.BootstrapInitialAdmin(context.Background(), models.DefaultWorkspaceID, user); err != nil {
				t.Fatalf("setup admin: %v", err)
			}
			_, rawKey, err := a.CreateAPIKey(context.Background(), models.DefaultWorkspaceID, "test", []string{auth.ScopeAdmin}, nil)
			if err != nil {
				t.Fatalf("create api key: %v", err)
			}
			server := api.NewServer(api.Options{
				Store:              st,
				Auth:               a,
				Analyzer:           analyzer.New(nil),
				BaseURL:            tc.baseURL,
				DisableRateLimit:   true,
				AllowHTTPBootstrap: tc.allowHTTP,
			})
			ts := httptest.NewServer(server.Handler())
			t.Cleanup(ts.Close)
			env := &testEnv{t: t, server: ts, client: &http.Client{}, store: st, auth: a, serverStore: st, apiServer: server}

			resp := env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "prod"}, rawKey, nil)
			requireStatus(t, resp, tc.wantStatus)
			if tc.wantStatus == http.StatusBadRequest {
				tokens, err := st.ListEnrollmentTokens(context.Background(), models.DefaultWorkspaceID)
				if err != nil {
					t.Fatalf("list enrollment tokens: %v", err)
				}
				if len(tokens) != 0 {
					t.Fatalf("rejected request created %d enrollment token(s)", len(tokens))
				}
			}
		})
	}
}

func TestFastSnapshotCarryForward(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	facts := testRichFacts()
	var first struct {
		PostureScore  int                   `json:"posture_score"`
		FindingCounts models.SeverityCounts `json:"finding_counts"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         facts,
		"snapshot_mode": models.SnapshotModeFull,
	}, agentToken, &first)
	requireStatus(t, resp, http.StatusOK)
	if first.FindingCounts.Critical == 0 {
		t.Fatalf("expected critical findings from full snapshot: %+v", first.FindingCounts)
	}

	fast := testRichFacts()
	fast.Packages = nil
	fast.TLSCerts = nil
	fast.ContainerPackages = nil
	var second struct {
		PostureScore  int                   `json:"posture_score"`
		FindingCounts models.SeverityCounts `json:"finding_counts"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         fast,
		"snapshot_mode": models.SnapshotModeFast,
	}, agentToken, &second)
	requireStatus(t, resp, http.StatusOK)
	if second.FindingCounts != first.FindingCounts || second.PostureScore != first.PostureScore {
		t.Fatalf("fast snapshot changed findings: first=%+v/%d second=%+v/%d",
			first.FindingCounts, first.PostureScore, second.FindingCounts, second.PostureScore)
	}

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.LatestSnapshot == nil {
		t.Fatal("missing latest snapshot")
	}
	latest := detail.LatestSnapshot.Facts
	if len(latest.Packages) != len(facts.Packages) ||
		len(latest.TLSCerts) != len(facts.TLSCerts) ||
		len(latest.ContainerPackages) != len(facts.ContainerPackages) {
		t.Fatalf("fast snapshot did not carry inventory: packages=%d certs=%d container_packages=%d",
			len(latest.Packages), len(latest.TLSCerts), len(latest.ContainerPackages))
	}
	if latest.SnapshotMode != models.SnapshotModeFast {
		t.Fatalf("snapshot mode = %q, want fast", latest.SnapshotMode)
	}

	var inv struct {
		Items []models.InventoryPackage `json:"items"`
		Total int                       `json:"total"`
	}
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=packages", nil, "", &inv)
	requireStatus(t, resp, http.StatusOK)
	if inv.Total != len(facts.Packages)+len(facts.ContainerPackages) {
		t.Fatalf("inventory total = %d, want %d", inv.Total, len(facts.Packages)+len(facts.ContainerPackages))
	}
}

func TestFullSnapshotCarriesForwardOnFailedCollectors(t *testing.T) {
	t.Parallel()
	osv := staticOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID: "CVE-2024-1111", Summary: "openssl issue", Severity: models.SeverityCritical, Fixed: "3.0.2",
		}},
	}
	env := newTestEnvWithAnalyzer(t, analyzer.New(osv))
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	now := time.Now().UTC()
	facts := testRichFacts()
	facts.TLSCerts = []models.TLSCertInfo{{
		Source:        "file",
		Target:        "/etc/ssl/prod.pem",
		Subject:       "CN=prod-1",
		NotAfter:      now.Add(12 * 24 * time.Hour),
		DaysRemaining: 12,
	}}

	var first struct {
		PostureScore  int                   `json:"posture_score"`
		FindingCounts models.SeverityCounts `json:"finding_counts"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         facts,
		"snapshot_mode": models.SnapshotModeFull,
	}, agentToken, &first)
	requireStatus(t, resp, http.StatusOK)
	if first.FindingCounts.Critical == 0 {
		t.Fatalf("expected critical findings from full snapshot: %+v", first.FindingCounts)
	}

	broken := testRichFacts()
	broken.Packages = nil
	broken.TLSCerts = nil
	broken.ContainerPackages = nil
	broken.Collectors = []models.CollectorStatus{
		{Name: "packages", OK: false, Error: "timeout"},
		{Name: "tls", OK: false, Error: "timeout"},
		{Name: "container_packages", OK: false, Error: "timeout"},
	}
	var second struct {
		PostureScore  int                   `json:"posture_score"`
		FindingCounts models.SeverityCounts `json:"finding_counts"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         broken,
		"snapshot_mode": models.SnapshotModeFull,
	}, agentToken, &second)
	requireStatus(t, resp, http.StatusOK)
	if second.FindingCounts != first.FindingCounts || second.PostureScore != first.PostureScore {
		t.Fatalf("failed-collector snapshot changed findings: first=%+v/%d second=%+v/%d",
			first.FindingCounts, first.PostureScore, second.FindingCounts, second.PostureScore)
	}

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.LatestSnapshot == nil {
		t.Fatal("missing latest snapshot")
	}
	latest := detail.LatestSnapshot.Facts
	if len(latest.Packages) != len(facts.Packages) {
		t.Fatalf("carried packages = %d, want %d", len(latest.Packages), len(facts.Packages))
	}
	if len(latest.ContainerPackages) != len(facts.ContainerPackages) {
		t.Fatalf("carried container packages = %d, want %d", len(latest.ContainerPackages), len(facts.ContainerPackages))
	}
	if len(latest.TLSCerts) != len(facts.TLSCerts) {
		t.Fatalf("carried TLS certs = %d, want %d", len(latest.TLSCerts), len(facts.TLSCerts))
	}
	cert := latest.TLSCerts[0]
	if cert.DaysRemaining < 11 || cert.DaysRemaining > 12 {
		t.Fatalf("carried TLS days_remaining = %d, want refreshed 11-12", cert.DaysRemaining)
	}
	if cert.Expired {
		t.Fatal("carried TLS cert unexpectedly expired")
	}

	cvePreserved := false
	for _, finding := range detail.Findings {
		if finding.RuleID == analyzer.RuleCVEPackage {
			cvePreserved = true
			break
		}
	}
	if !cvePreserved {
		t.Fatalf("cve-pkg finding not preserved after failed packages collector: %+v", detail.Findings)
	}

	var inv struct {
		Total int `json:"total"`
	}
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=packages", nil, "", &inv)
	requireStatus(t, resp, http.StatusOK)
	if inv.Total != len(facts.Packages)+len(facts.ContainerPackages) {
		t.Fatalf("inventory total = %d, want %d", inv.Total, len(facts.Packages)+len(facts.ContainerPackages))
	}
}

func TestInventoryEndpoints(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	facts := testRichFacts()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	type inventoryResponse struct {
		Type  string `json:"type"`
		Items []struct {
			Name    string `json:"name"`
			HostID  string `json:"host_id"`
			Public  bool   `json:"public"`
			Unit    string `json:"unit_name"`
			Version string `json:"version"`
		} `json:"items"`
		Total int `json:"total"`
	}

	var pkgs inventoryResponse
	resp = env.request(http.MethodGet, "/api/v1/inventory", nil, "", &pkgs)
	requireStatus(t, resp, http.StatusOK)
	if pkgs.Type != "packages" || pkgs.Total != len(facts.Packages)+len(facts.ContainerPackages) {
		t.Fatalf("unexpected default inventory: %+v", pkgs)
	}

	pkgs = inventoryResponse{}
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=packages&q=openssh&host_id="+hostID, nil, "", &pkgs)
	requireStatus(t, resp, http.StatusOK)
	if pkgs.Total != 1 || pkgs.Items[0].Name != "openssh-server" {
		t.Fatalf("unexpected package query result: %+v", pkgs)
	}

	pkgs = inventoryResponse{}
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=packages&host_id=hst_other", nil, "", &pkgs)
	requireStatus(t, resp, http.StatusOK)
	if pkgs.Total != 0 || pkgs.Items == nil {
		t.Fatalf("expected empty non-nil package list, got %+v", pkgs)
	}

	var containers inventoryResponse
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=containers&q=nginx&public_only=true", nil, "", &containers)
	requireStatus(t, resp, http.StatusOK)
	if containers.Total != 1 || !containers.Items[0].Public {
		t.Fatalf("unexpected container query result: %+v", containers)
	}

	var services inventoryResponse
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=services&q=sshd&public_only=1", nil, "", &services)
	requireStatus(t, resp, http.StatusOK)
	if services.Total != 1 || services.Items[0].Unit != "sshd" {
		t.Fatalf("unexpected service query result: %+v", services)
	}

	resp = env.request(http.MethodGet, "/api/v1/inventory?type=bogus", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=packages&limit=-1", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/inventory?type=packages&limit=1", nil, "", &pkgs)
	requireStatus(t, resp, http.StatusOK)
	if pkgs.Total != 1 {
		t.Fatalf("limit was not applied: %+v", pkgs)
	}
}

func TestTriageEndpoint(t *testing.T) {
	t.Parallel()
	env := newTestEnvWithAnalyzerAndTriage(t, analyzer.New(nil), analyzer.NewTriageEngine(analyzer.TriageOptions{
		StaticAdvisories: map[string]models.TriageAdvisory{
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
		},
		OfflineOnly: true,
	}))
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": testRichFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var cve models.TriageResponse
	resp = env.request(http.MethodPost, "/api/v1/triage", map[string]any{"cve_id": "CVE-2024-6387"}, "", &cve)
	requireStatus(t, resp, http.StatusOK)
	if cve.Mode != "cve" || cve.Advisory == nil || cve.Advisory.ID != "CVE-2024-6387" {
		t.Fatalf("unexpected CVE triage response: %+v", cve)
	}
	if len(cve.Hosts) != 1 || cve.Hosts[0].HostID != hostID || cve.Hosts[0].Verdict != models.VerdictExploitableNow {
		t.Fatalf("unexpected CVE host verdict: %+v", cve.Hosts)
	}
	if cve.Summary.TotalHosts != 1 || cve.Summary.ExploitableNow != 1 {
		t.Fatalf("unexpected CVE summary: %+v", cve.Summary)
	}

	for _, body := range []map[string]any{
		{"package": "openssh-server"},
		{"service": "sshd"},
		{"port": 22},
	} {
		var out models.TriageResponse
		resp = env.request(http.MethodPost, "/api/v1/triage", body, "", &out)
		requireStatus(t, resp, http.StatusOK)
		if out.Mode != "zero_day" || len(out.Hosts) != 1 || out.Hosts[0].Verdict != models.VerdictExploitableNow {
			t.Fatalf("unexpected zero-day triage for %+v: %+v", body, out)
		}
	}

	resp = env.request(http.MethodPost, "/api/v1/triage", map[string]any{}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestTrendsEndpoint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	var snap struct {
		PostureScore int `json:"posture_score"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": testRichFacts()}, agentToken, &snap)
	requireStatus(t, resp, http.StatusOK)

	type trendsResponse struct {
		Range  string                `json:"range"`
		Points []models.PosturePoint `json:"points"`
	}
	for _, rng := range []string{"7d", "30d", "90d"} {
		var trends trendsResponse
		resp = env.request(http.MethodGet, "/api/v1/trends?range="+rng, nil, "", &trends)
		requireStatus(t, resp, http.StatusOK)
		if trends.Range != rng || len(trends.Points) == 0 {
			t.Fatalf("unexpected %s trends: %+v", rng, trends)
		}
		point := trends.Points[len(trends.Points)-1]
		if point.PostureScore != snap.PostureScore || point.HostsTotal != 1 || point.HostsOnline != 1 {
			t.Fatalf("unexpected posture point: %+v", point)
		}
		if point.CriticalCount == 0 || point.ToxicCount == 0 {
			t.Fatalf("posture point missing open finding counts: %+v", point)
		}
	}

	var trends trendsResponse
	resp = env.request(http.MethodGet, "/api/v1/trends", nil, "", &trends)
	requireStatus(t, resp, http.StatusOK)
	if trends.Range != "30d" {
		t.Fatalf("default range = %q, want 30d", trends.Range)
	}
	resp = env.request(http.MethodGet, "/api/v1/trends?range=1d", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func containsFingerprint(findings []models.Finding, fingerprint string) bool {
	for _, finding := range findings {
		if finding.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}

func testSnapshotFacts() models.SnapshotFacts {
	return models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname:      "prod-1",
			OS:            "linux",
			Distro:        "ubuntu",
			DistroVersion: "24.04",
			Kernel:        "6.8",
			Arch:          "amd64",
			UptimeSeconds: 3600,
			IPs:           []string{"10.0.0.5"},
			AgentVersion:  "0.1.0",
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
		},
		Firewall: models.FirewallPosture{
			Backend:        "none",
			Active:         false,
			DefaultInbound: "allow",
			Rules:          []models.FirewallRule{},
		},
		SSH: models.SSHConfig{
			Present:                true,
			Port:                   22,
			PermitRootLogin:        "yes",
			PasswordAuthentication: "yes",
			PubkeyAuthentication:   "yes",
			PermitEmptyPasswords:   "no",
			MaxAuthTries:           6,
		},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{
					ID:            "c1",
					Name:          "web",
					Image:         "nginx:latest",
					State:         "running",
					User:          "root",
					RunningAsRoot: true,
					Privileged:    true,
					HostNetwork:   true,
					Ports: []models.DockerPortBinding{
						{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"},
					},
				},
			},
		},
		Packages: []models.PackageInfo{},
		TLSCerts: []models.TLSCertInfo{},
	}
}

func (e *testEnv) enrollNamedHost(hostname string) (string, string) {
	e.t.Helper()
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := e.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": hostname}, "", &tokenResp)
	requireStatus(e.t, resp, http.StatusCreated)

	var enrollResp struct {
		HostID     string `json:"host_id"`
		AgentToken string `json:"agent_token"`
	}
	resp = e.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         hostname,
		"os":               "linux",
		"distro":           "ubuntu",
		"distro_version":   "24.04",
		"kernel":           "6.8",
		"arch":             "amd64",
		"agent_version":    "0.1.0",
		"ips":              []string{"10.0.0.5"},
	}, "", &enrollResp)
	requireStatus(e.t, resp, http.StatusOK)
	if enrollResp.HostID == "" || enrollResp.AgentToken == "" {
		e.t.Fatalf("unexpected enroll response: %+v", enrollResp)
	}
	return enrollResp.HostID, enrollResp.AgentToken
}

func (e *testEnv) enrollHost() (string, string) {
	e.t.Helper()
	return e.enrollNamedHost("prod-1")
}

func testRichFacts() models.SnapshotFacts {
	facts := testSnapshotFacts()
	facts.Packages = []models.PackageInfo{
		{Name: "openssh-server", Version: "1:9.0p1-1ubuntu8", Ecosystem: "Ubuntu", Manager: "apt"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"},
	}
	facts.ContainerPackages = []models.ContainerPackageInfo{
		{ContainerID: "c1", ContainerName: "web", Image: "nginx:latest", Name: "openssl", Version: "1.0.0", Ecosystem: "Debian", Manager: "dpkg"},
	}
	now := time.Now().UTC()
	facts.TLSCerts = []models.TLSCertInfo{
		{
			Source:        "file",
			Target:        "/etc/ssl/prod.pem",
			Subject:       "CN=prod-1",
			Issuer:        "CN=test-ca",
			NotBefore:     now.Add(-90 * 24 * time.Hour),
			NotAfter:      now.Add(-24 * time.Hour),
			DaysRemaining: -1,
			Expired:       true,
		},
	}
	return facts
}

type staticOSV map[string][]analyzer.Vulnerability

func (s staticOSV) QueryBatch(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return s, nil
}

func TestAuthEndpointsRejectCSRFSimpleRequests(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	credentials := []byte(`{"email":"admin@example.com","password":"supersecret"}`)

	resp := env.rawRequestHeaders(http.MethodPost, "/api/v1/auth/setup", credentials, map[string]string{
		"Content-Type": "text/plain",
	})
	requireStatus(t, resp, http.StatusUnsupportedMediaType)

	resp = env.rawRequestHeaders(http.MethodPost, "/api/v1/auth/setup", credentials, map[string]string{
		"Content-Type":   "application/json",
		"Sec-Fetch-Site": "same-site",
	})
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.rawRequestHeaders(http.MethodPost, "/api/v1/auth/setup", credentials, map[string]string{
		"Content-Type":   "application/json",
		"Sec-Fetch-Site": "cross-site",
	})
	requireStatus(t, resp, http.StatusForbidden)

	// The rejected requests must not have created the admin account.
	env.setupAdminViaHTTP()

	resp = env.rawRequestHeaders(http.MethodPost, "/api/v1/auth/login", credentials, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	requireStatus(t, resp, http.StatusUnsupportedMediaType)

	resp = env.rawRequestHeaders(http.MethodPost, "/api/v1/auth/login", credentials, map[string]string{
		"Content-Type":   "application/json",
		"Sec-Fetch-Site": "cross-site",
	})
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.rawRequestHeaders(http.MethodPost, "/api/v1/auth/login", credentials, map[string]string{
		"Content-Type":   "application/json",
		"Sec-Fetch-Site": "same-site",
	})
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.request(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "admin@example.com",
		"password": "supersecret",
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
}

func TestIngestSnapshotRejectsOversizedPackageLists(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": models.SnapshotFacts{Packages: make([]models.PackageInfo, 10001)},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)

	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": models.SnapshotFacts{ContainerPackages: make([]models.ContainerPackageInfo, 10001)},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusRequestEntityTooLarge)
}

func TestAlertChannelRejectsSSRFURLsAtWrite(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	targets := []string{
		"http://169.254.169.254/latest/meta-data",
		"http://[::ffff:169.254.169.254]/latest/meta-data",
		"http://metadata.google.internal/computeMetadata/v1",
		"http://0.0.0.0/",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			resp := env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
				"name":    "ssrf",
				"type":    "webhook",
				"enabled": true,
				"config":  map[string]string{"url": target},
			}, "", nil)
			requireStatus(t, resp, http.StatusBadRequest)
		})
	}
}

func TestLogRetentionDaysExposure(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		configured int
		want       int
	}{
		{"positive", 30, 30},
		{"unlimited", 0, 0},
		{"negative clamps to unlimited", -5, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

			srv := api.NewServer(api.Options{
				Store:            st,
				Auth:             auth.NewLocalAdminAuth(st, "test-session-secret", false),
				BaseURL:          "http://hub.test",
				LogRetentionDays: tc.configured,
				DisableRateLimit: true,
			})
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			fetch := func(path string) int {
				resp, err := http.Get(ts.URL + path)
				if err != nil {
					t.Fatalf("get %s: %v", path, err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("get %s status = %d, want %d", path, resp.StatusCode, http.StatusOK)
				}
				var body struct {
					LogRetentionDays int `json:"log_retention_days"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
					t.Fatalf("decode %s: %v", path, err)
				}
				return body.LogRetentionDays
			}
			for _, path := range []string{"/api/v1/health", "/"} {
				if got := fetch(path); got != tc.want {
					t.Fatalf("%s log_retention_days = %d, want %d", path, got, tc.want)
				}
			}
		})
	}
}

func newBootstrapTestEnv(t *testing.T, allowHTTPBootstrap bool) *testEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: allowHTTPBootstrap,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	return &testEnv{t: t, server: ts, client: &http.Client{}, store: st}
}

type authStatusJSON struct {
	NeedsSetup           bool `json:"needs_setup"`
	Initialized          bool `json:"initialized"`
	HTTPBootstrapEnabled bool `json:"http_bootstrap_enabled"`
}

func TestHTTPBootstrapClosedByDefault(t *testing.T) {
	t.Parallel()
	env := newBootstrapTestEnv(t, false)

	var status authStatusJSON
	resp := env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if !status.NeedsSetup || status.Initialized || status.HTTPBootstrapEnabled {
		t.Fatalf("unexpected default auth status: %+v", status)
	}

	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"email":    "admin@example.com",
		"password": "supersecret",
	}, "")
	requireStatus(t, resp, http.StatusForbidden)
	if !strings.Contains(string(raw), "vulnfrog server init") {
		t.Fatalf("setup error missing local init guidance: %s", raw)
	}

	users, err := env.store.CountUsers(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("count users: %v", err)
	}
	if users != 0 {
		t.Fatalf("disabled HTTP bootstrap created %d user(s)", users)
	}
}

func TestHTTPBootstrapEnabledAllowsSetup(t *testing.T) {
	t.Parallel()
	env := newBootstrapTestEnv(t, true)

	var status authStatusJSON
	resp := env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if !status.NeedsSetup || status.Initialized || !status.HTTPBootstrapEnabled {
		t.Fatalf("unexpected pre-setup auth status: %+v", status)
	}

	resp = env.request(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"email":    "admin@example.com",
		"password": "supersecret",
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if status.NeedsSetup || !status.Initialized || !status.HTTPBootstrapEnabled {
		t.Fatalf("unexpected post-setup auth status: %+v", status)
	}
}

func sessionCookieFromLogin(t *testing.T, env *testEnv) string {
	t.Helper()
	resp, _ := env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    "admin@example.com",
		"password": "supersecret",
	}, "")
	requireStatus(t, resp, http.StatusOK)
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			return c.Value
		}
	}
	t.Fatalf("login response missing %s cookie", auth.SessionCookieName)
	return ""
}

func requestWithSessionCookie(t *testing.T, env *testEnv, method, path, cookie string, out any) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, env.server.URL+path, nil)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request %s %s: %v", method, path, err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s %s: %v: %s", method, path, err, raw)
		}
	}
	return resp
}

func TestLogoutRevokesServerSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	cookie := sessionCookieFromLogin(t, env)
	resp := requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", cookie, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = requestWithSessionCookie(t, env, http.MethodPost, "/api/v1/auth/logout", cookie, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", cookie, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestReloginRevokesReplacedSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	oldCookie := sessionCookieFromLogin(t, env)
	body, err := json.Marshal(map[string]string{"email": "admin@example.com", "password": "supersecret"})
	if err != nil {
		t.Fatalf("encode login: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/login", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build login: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: oldCookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	requireStatus(t, resp, http.StatusOK)
	var newCookie string
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookieName {
			newCookie = c.Value
		}
	}
	if newCookie == "" || newCookie == oldCookie {
		t.Fatalf("login did not issue a new session cookie")
	}

	resp = requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", oldCookie, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp = requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", newCookie, nil)
	requireStatus(t, resp, http.StatusOK)
}

func TestInviteAcceptRejectsCrossOriginSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	rawToken := env.createInvite(t, models.DefaultWorkspaceID, "cross@example.com", models.SystemRoleMember)
	cookie := sessionCookieFromLogin(t, env)
	body, err := json.Marshal(map[string]string{"token": rawToken, "password": "invitepass123"})
	if err != nil {
		t.Fatalf("encode invite accept: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/invites/accept", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build invite accept: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("invite accept: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	requireStatus(t, resp, http.StatusForbidden)
	if _, err := env.store.GetUserByEmailGlobal(context.Background(), "cross@example.com"); err == nil {
		t.Fatal("cross-origin invite accept created a user")
	}
}

func TestPasswordChangeRevokesActiveSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	cookie := sessionCookieFromLogin(t, env)
	var me struct {
		Principal struct {
			UserID string `json:"user_id"`
		} `json:"principal"`
	}
	resp := requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", cookie, &me)
	requireStatus(t, resp, http.StatusOK)
	if me.Principal.UserID == "" {
		t.Fatal("auth/me did not return user_id")
	}

	a := auth.NewLocalAdminAuth(env.store, "test-session-secret", false)
	if err := a.ChangeUserPassword(context.Background(), me.Principal.UserID, "newpassword123"); err != nil {
		t.Fatalf("ChangeUserPassword: %v", err)
	}

	resp = requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", cookie, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestLegacySidlessSessionCookieRejected(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	user, err := env.store.GetUserByEmail(context.Background(), models.DefaultWorkspaceID, "admin@example.com")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"sid":   "",
		"uid":   user.ID,
		"wid":   models.DefaultWorkspaceID,
		"email": "admin@example.com",
		"role":  "admin",
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	mac := hmac.New(sha256.New, []byte("test-session-secret"))
	mac.Write(payload)
	token := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	resp := requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", token, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
}

func createTestAPIKey(t *testing.T, env *testEnv, name string, scopes []string) (string, string) {
	t.Helper()
	var out struct {
		APIKey models.APIKey `json:"api_key"`
		RawKey string        `json:"raw_key"`
	}
	resp := env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   name,
		"scopes": scopes,
	}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.APIKey.ID == "" || out.RawKey == "" {
		t.Fatalf("unexpected API key response: %+v", out)
	}
	return out.APIKey.ID, out.RawKey
}

func wakeupRequestForTest(name string, includeMCPToken bool, url string) map[string]any {
	return map[string]any{
		"name":              name,
		"target_type":       "agent_webhook",
		"min_severity":      "info",
		"events":            []string{"finding_opened"},
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": includeMCPToken,
		"config":            map[string]string{"url": url},
	}
}

func TestWakeupIncludeMCPTokenAuthorization(t *testing.T) {
	t.Parallel()
	env, _ := newPairingWakeupEnv(t)
	env.setupAdmin()
	srv, rec := newRequestRecorder(t)

	_, alertsWriteKey := createTestAPIKey(t, env, "alerts-writer", []string{models.PermAlertsWrite})

	var created wakeupResponse
	resp := env.request(http.MethodPost, "/api/v1/wakeups", wakeupRequestForTest("plain", false, srv.URL), alertsWriteKey, &created)
	requireStatus(t, resp, http.StatusCreated)
	plainID := created.Wakeup.ID

	var testResult struct {
		OK bool `json:"ok"`
	}
	resp = env.request(http.MethodPost, "/api/v1/wakeups/"+plainID+"/test", nil, alertsWriteKey, &testResult)
	requireStatus(t, resp, http.StatusOK)
	if !testResult.OK {
		t.Fatal("alerts:write caller should be able to test a non-token wakeup")
	}
	if len(rec.all()) != 1 {
		t.Fatalf("non-token wakeup test deliveries = %d, want 1", len(rec.all()))
	}

	resp = env.request(http.MethodPatch, "/api/v1/wakeups/"+plainID, map[string]any{"name": "plain-renamed"}, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPut, "/api/v1/wakeups/"+plainID, wakeupRequestForTest("plain-put", false, srv.URL), alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusOK)
	upsertBody := wakeupRequestForTest("plain-upsert", false, srv.URL)
	upsertBody["id"] = plainID
	resp = env.request(http.MethodPost, "/api/v1/wakeups", upsertBody, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodDelete, "/api/v1/wakeups/"+plainID, nil, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodPost, "/api/v1/wakeups", wakeupRequestForTest("token-create", true, srv.URL), alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.request(http.MethodPost, "/api/v1/wakeups", wakeupRequestForTest("plain2", false, srv.URL), alertsWriteKey, &created)
	requireStatus(t, resp, http.StatusCreated)
	plain2ID := created.Wakeup.ID

	for _, method := range []string{http.MethodPatch, http.MethodPut} {
		resp = env.request(method, "/api/v1/wakeups/"+plain2ID, map[string]any{
			"name":              "escalated",
			"include_mcp_token": true,
		}, alertsWriteKey, nil)
		requireStatus(t, resp, http.StatusForbidden)
	}
	escalateUpsert := wakeupRequestForTest("escalated-upsert", true, srv.URL)
	escalateUpsert["id"] = plain2ID
	resp = env.request(http.MethodPost, "/api/v1/wakeups", escalateUpsert, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	var adminWakeup wakeupResponse
	resp = env.request(http.MethodPost, "/api/v1/wakeups", wakeupRequestForTest("admin-token", true, srv.URL), "", &adminWakeup)
	requireStatus(t, resp, http.StatusCreated)
	adminWakeupID := adminWakeup.Wakeup.ID

	for _, method := range []string{http.MethodPatch, http.MethodPut} {
		resp = env.request(method, "/api/v1/wakeups/"+adminWakeupID, map[string]any{
			"name":   "hijacked",
			"config": map[string]string{"url": srv.URL},
		}, alertsWriteKey, nil)
		requireStatus(t, resp, http.StatusForbidden)
	}
	hijackUpsert := wakeupRequestForTest("hijacked-upsert", true, srv.URL)
	hijackUpsert["id"] = adminWakeupID
	resp = env.request(http.MethodPost, "/api/v1/wakeups", hijackUpsert, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodPatch, "/api/v1/wakeups/"+adminWakeupID, map[string]any{"include_mcp_token": false}, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodPost, "/api/v1/wakeups/"+adminWakeupID+"/test", nil, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	if len(rec.all()) != 1 {
		t.Fatalf("forbidden requests triggered %d extra deliveries", len(rec.all())-1)
	}
	stored, err := env.store.GetAgentWakeup(context.Background(), models.DefaultWorkspaceID, adminWakeupID)
	if err != nil {
		t.Fatalf("load stored wakeup: %v", err)
	}
	if stored.Name != "admin-token" || !stored.IncludeMCPToken {
		t.Fatalf("forbidden update mutated wakeup: %+v", stored)
	}

	resp = env.request(http.MethodPost, "/api/v1/wakeups/"+adminWakeupID+"/test", nil, "", &testResult)
	requireStatus(t, resp, http.StatusOK)
	if !testResult.OK {
		t.Fatal("authorized principal should be able to test include_mcp_token wakeup")
	}
	reqs := rec.all()
	if len(reqs) != 2 {
		t.Fatalf("deliveries = %d, want 2", len(reqs))
	}
	payload := decodeBodyMap(t, reqs[1].body)
	mcp, ok := payload["mcp"].(map[string]any)
	if !ok {
		t.Fatalf("wakeup payload missing mcp section: %+v", payload)
	}
	if _, hasToken := mcp["token"]; hasToken {
		t.Fatalf("unbound test wakeup must not include mcp token: %+v", mcp)
	}
	if got := reqs[1].header.Get("X-Vulnfrog-MCP-Token"); got != "" {
		t.Fatalf("unbound test wakeup sent mcp token header %q", got)
	}
}

func TestWakeupMCPTokenDelegationFailsClosed(t *testing.T) {
	t.Parallel()
	env, _ := newPairingWakeupEnv(t)
	env.setupAdmin()
	srv, rec := newRequestRecorder(t)

	delegatorPerms := append(models.ReadOnlyPermissions(), models.PermAlertsWrite)
	role := env.createRole(t, models.DefaultWorkspaceID, "wakeup-delegator", delegatorPerms)
	userClient, userID := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "delegator@example.com", role.Name)

	var userWakeup wakeupResponse
	resp := env.wsRequest(userClient, http.MethodPost, "/api/v1/wakeups", wakeupRequestForTest("user-token", true, srv.URL), "", "", &userWakeup)
	requireStatus(t, resp, http.StatusCreated)
	userWakeupID := userWakeup.Wakeup.ID
	stored, err := env.store.GetAgentWakeup(context.Background(), models.DefaultWorkspaceID, userWakeupID)
	if err != nil {
		t.Fatalf("load user wakeup: %v", err)
	}
	if stored.DelegatedByType != models.WakeupDelegatorSession || stored.DelegatedByUserID != userID {
		t.Fatalf("unexpected user delegation provenance: %+v", stored)
	}

	var testResult struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	resp = env.request(http.MethodPost, "/api/v1/wakeups/"+userWakeupID+"/test", nil, "", &testResult)
	requireStatus(t, resp, http.StatusOK)
	if !testResult.OK || len(rec.all()) != 1 {
		t.Fatalf("authorized user delegation test failed: %+v deliveries=%d", testResult, len(rec.all()))
	}

	resp = env.request(http.MethodDelete, "/api/v1/members/"+userID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/wakeups/"+userWakeupID+"/test", nil, "", &testResult)
	requireStatus(t, resp, http.StatusOK)
	if testResult.OK || len(rec.all()) != 1 || !strings.Contains(strings.ToLower(testResult.Error), "delegation denied") {
		t.Fatalf("removed delegator did not fail closed: %+v deliveries=%d", testResult, len(rec.all()))
	}

	keyScopes := append([]string{models.PermAlertsWrite}, models.ReadOnlyPermissions()...)
	keyID, keyRaw := createTestAPIKey(t, env, "delegator-key", keyScopes)
	var keyWakeup wakeupResponse
	resp = env.request(http.MethodPost, "/api/v1/wakeups", wakeupRequestForTest("key-token", true, srv.URL), keyRaw, &keyWakeup)
	requireStatus(t, resp, http.StatusCreated)
	keyWakeupID := keyWakeup.Wakeup.ID
	stored, err = env.store.GetAgentWakeup(context.Background(), models.DefaultWorkspaceID, keyWakeupID)
	if err != nil {
		t.Fatalf("load key wakeup: %v", err)
	}
	if stored.DelegatedByType != models.WakeupDelegatorAPIKey || stored.DelegatedByKeyID != keyID {
		t.Fatalf("unexpected api key delegation provenance: %+v", stored)
	}

	resp = env.request(http.MethodPost, "/api/v1/wakeups/"+keyWakeupID+"/test", nil, "", &testResult)
	requireStatus(t, resp, http.StatusOK)
	if !testResult.OK || len(rec.all()) != 2 {
		t.Fatalf("authorized api key delegation test failed: %+v deliveries=%d", testResult, len(rec.all()))
	}

	resp = env.request(http.MethodDelete, "/api/v1/api-keys/"+keyID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/wakeups/"+keyWakeupID+"/test", nil, "", &testResult)
	requireStatus(t, resp, http.StatusOK)
	if testResult.OK || len(rec.all()) != 2 || !strings.Contains(strings.ToLower(testResult.Error), "delegation denied") {
		t.Fatalf("deleted delegating key did not fail closed: %+v deliveries=%d", testResult, len(rec.all()))
	}
}

func TestCrossOriginRejectsCookieBackedMutations(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	cookie := sessionCookieFromLogin(t, env)

	crossOriginRequest := func(method, path string, body string, secFetchSite string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, env.server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("build %s %s: %v", method, path, err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", secFetchSite)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request %s %s: %v", method, path, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	for _, site := range []string{"same-site", "cross-site"} {
		resp := crossOriginRequest(http.MethodPost, "/api/v1/auth/logout", "", site)
		requireStatus(t, resp, http.StatusForbidden)
		resp = requestWithSessionCookie(t, env, http.MethodGet, "/api/v1/auth/me", cookie, nil)
		requireStatus(t, resp, http.StatusOK)
	}

	srv, _ := newRequestRecorder(t)
	body := `{"name":"cross-origin","target_type":"agent_webhook","min_severity":"info","events":["finding_opened"],"config":{"url":"` + srv.URL + `"}}`
	resp := crossOriginRequest(http.MethodPost, "/api/v1/wakeups", body, "same-site")
	requireStatus(t, resp, http.StatusForbidden)
}

func TestWakeupRESTIgnoresSpoofedProvenance(t *testing.T) {
	t.Parallel()
	env, _ := newPairingWakeupEnv(t)
	env.setupAdmin()
	srv, _ := newRequestRecorder(t)
	_, alertsWriteKey := createTestAPIKey(t, env, "alerts-writer", []string{models.PermAlertsWrite})

	spoofed := wakeupRequestForTest("spoofed", true, srv.URL)
	spoofed["delegated_by_type"] = models.WakeupDelegatorDeclarative
	spoofed["delegated_perms"] = models.ReadOnlyPermissions()
	resp := env.request(http.MethodPost, "/api/v1/wakeups", spoofed, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	adminWakeupBody := wakeupRequestForTest("admin-spoofed", true, srv.URL)
	adminWakeupBody["delegated_by_type"] = models.WakeupDelegatorDeclarative
	adminWakeupBody["delegated_perms"] = models.ReadOnlyPermissions()
	var created wakeupResponse
	resp = env.request(http.MethodPost, "/api/v1/wakeups", adminWakeupBody, "", &created)
	requireStatus(t, resp, http.StatusCreated)

	admin, err := env.store.GetUserByEmail(context.Background(), models.DefaultWorkspaceID, "admin@example.com")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	stored, err := env.store.GetAgentWakeup(context.Background(), models.DefaultWorkspaceID, created.Wakeup.ID)
	if err != nil {
		t.Fatalf("load stored wakeup: %v", err)
	}
	if stored.DelegatedByType != models.WakeupDelegatorSession || stored.DelegatedByUserID != admin.ID {
		t.Fatalf("spoofed provenance stored: %+v", stored)
	}
}

func TestDeclarativeWakeupEditRequiresTokenAuthorizationAndOverwritesProvenance(t *testing.T) {
	t.Parallel()
	env, _ := newPairingWakeupEnv(t)
	env.setupAdmin()
	srv, _ := newRequestRecorder(t)
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Minute)
	wk := models.AgentWakeup{
		ID:              "wkp_declarative",
		WorkspaceID:     models.DefaultWorkspaceID,
		Name:            "declarative-openclaw",
		TargetType:      models.WakeupTargetAgentWebhook,
		Enabled:         true,
		MinSeverity:     models.SeverityInfo,
		Events:          []string{models.WakeupEventFindingOpened},
		CooldownMinutes: 0,
		MaxPerHour:      0,
		IncludeMCPToken: true,
		RepeatMode:      models.WakeupRepeatCooldown,
		Config:          map[string]string{"url": srv.URL},
		CreatedAt:       now,
		UpdatedAt:       now,
		DelegatedByType: models.WakeupDelegatorDeclarative,
		DelegatedPerms:  models.ReadOnlyPermissions(),
	}
	if err := env.store.UpsertAgentWakeup(ctx, wk); err != nil {
		t.Fatalf("seed declarative wakeup: %v", err)
	}

	_, alertsWriteKey := createTestAPIKey(t, env, "alerts-writer", []string{models.PermAlertsWrite})
	for _, method := range []string{http.MethodPatch, http.MethodPut} {
		resp := env.request(method, "/api/v1/wakeups/"+wk.ID, map[string]any{"name": "hijacked"}, alertsWriteKey, nil)
		requireStatus(t, resp, http.StatusForbidden)
	}

	resp := env.request(http.MethodPatch, "/api/v1/wakeups/"+wk.ID, map[string]any{"name": "renamed"}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	admin, err := env.store.GetUserByEmail(ctx, models.DefaultWorkspaceID, "admin@example.com")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	stored, err := env.store.GetAgentWakeup(ctx, models.DefaultWorkspaceID, wk.ID)
	if err != nil {
		t.Fatalf("load stored wakeup: %v", err)
	}
	if stored.Name != "renamed" || !stored.IncludeMCPToken {
		t.Fatalf("unexpected stored wakeup: %+v", stored)
	}
	if stored.DelegatedByType != models.WakeupDelegatorSession || stored.DelegatedByUserID != admin.ID {
		t.Fatalf("declarative provenance not overwritten: %+v", stored)
	}
}

func (e *testEnv) processOutboxUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	processOutboxUntil(t, e.apiServer, timeout, cond)
}

func processOutboxUntil(t *testing.T, server *api.Server, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if server.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
			continue
		}
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("outbox delivery condition not met before timeout")
		}
		time.Sleep(15 * time.Millisecond)
	}
}
