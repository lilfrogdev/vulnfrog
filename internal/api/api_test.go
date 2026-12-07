package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type testEnv struct {
	t      *testing.T
	server *httptest.Server
	client *http.Client
	store  *sqlite.SQLiteStore
}

type userJSON struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	WorkspaceID string `json:"workspace_id"`
	Role        string `json:"role"`
}

func newTestEnv(t *testing.T, webFS fs.FS, mcpHandlers ...http.Handler) *testEnv {
	t.Helper()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var mcpHandler http.Handler
	if len(mcpHandlers) > 0 {
		mcpHandler = mcpHandlers[0]
	}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:      st,
		Auth:       a,
		Analyzer:   analyzer.New(nil),
		Alerts:     alerts.NewRouter(st, nil),
		BaseURL:    "http://hub.test",
		MCPHandler: mcpHandler,
		WebFS:      webFS,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &testEnv{
		t:      t,
		server: ts,
		client: &http.Client{Jar: jar},
		store:  st,
	}
}

func (e *testEnv) rawRequest(method, path string, body any, token string) (*http.Response, []byte) {
	e.t.Helper()
	return e.rawRequestWithClient(e.client, method, path, body, token)
}

func (e *testEnv) rawRequestWithClient(client *http.Client, method, path string, body any, token string) (*http.Response, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("encode %s %s: %v", method, path, err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		e.t.Fatalf("build %s %s: %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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

func (e *testEnv) setupAdmin() {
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
	env := newTestEnv(t, nil)

	var health struct {
		Status   string `json:"status"`
		Version  string `json:"version"`
		DemoMode bool   `json:"demo_mode"`
	}
	resp := env.request(http.MethodGet, "/api/v1/health", nil, "", &health)
	requireStatus(t, resp, http.StatusOK)
	if health.Status != "ok" || health.Version == "" {
		t.Fatalf("unexpected health response: %+v", health)
	}

	var status struct {
		NeedsSetup    bool      `json:"needs_setup"`
		Authenticated bool      `json:"authenticated"`
		DemoMode      bool      `json:"demo_mode"`
		BaseURL       string    `json:"base_url"`
		Version       string    `json:"version"`
		User          *userJSON `json:"user"`
	}
	resp = env.request(http.MethodGet, "/api/v1/auth/status", nil, "", &status)
	requireStatus(t, resp, http.StatusOK)
	if !status.NeedsSetup || status.Authenticated {
		t.Fatalf("unexpected pre-setup auth status: %+v", status)
	}

	env.setupAdmin()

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
	env := newTestEnv(t, nil)
	env.setupAdmin()

	var tokenResp struct {
		Token          models.EnrollmentToken `json:"token"`
		RawToken       string                 `json:"raw_token"`
		InstallCommand string                 `json:"install_command"`
		HubURL         string                 `json:"hub_url"`
	}
	resp := env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label":     "prod",
		"ttl_hours": 24,
	}, "", &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	if tokenResp.RawToken == "" || tokenResp.HubURL != "http://hub.test" {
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
	if !heartbeat.OK || heartbeat.HostID != hostID || heartbeat.Status != "online" {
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
	if detail.Host.PostureScore != analyzer.ComputePostureScore(detail.Host.FindingCounts) {
		t.Fatalf("suppression did not recalculate posture: counts=%+v score=%d", detail.Host.FindingCounts, detail.Host.PostureScore)
	}
	if beforeScore != analyzer.ComputePostureScore(beforeCounts) {
		t.Fatalf("initial posture score was not derived from counts: %+v score=%d", beforeCounts, beforeScore)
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

func TestSPAFallbackAndAPI404(t *testing.T) {
	webFS := fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("<html>vulnfrog app</html>")},
		"assets/app.js": &fstest.MapFile{Data: []byte("console.log('app')")},
	}
	env := newTestEnv(t, webFS)

	resp, body := env.rawRequest(http.MethodGet, "/", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(body), "vulnfrog app") {
		t.Fatalf("unexpected index body: %s", body)
	}

	resp, body = env.rawRequest(http.MethodGet, "/hosts/some-route", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(body), "vulnfrog app") {
		t.Fatalf("SPA route did not fall back to index: %s", body)
	}

	resp, body = env.rawRequest(http.MethodGet, "/assets/app.js", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(body), "console.log") {
		t.Fatalf("static asset was not served: %s", body)
	}

	resp, body = env.rawRequest(http.MethodGet, "/api/v1/does-not-exist", nil, "")
	requireStatus(t, resp, http.StatusNotFound)
	if !strings.Contains(string(body), `"error":"not found"`) {
		t.Fatalf("unknown API route must return JSON 404, got: %s", body)
	}
}

func TestMCPMountAndSPAFallback(t *testing.T) {
	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>vulnfrog app</html>")},
	}
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"path":"` + r.URL.Path + `"}`))
	})
	env := newTestEnv(t, webFS, mcpHandler)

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

	resp, body = env.rawRequest(http.MethodGet, "/settings/alerts", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(body), "vulnfrog app") {
		t.Fatalf("SPA route should still fall back to index: %s", body)
	}
}

type conflictEnrollmentStore struct {
	store.Store
}

func (s conflictEnrollmentStore) MarkEnrollmentTokenUsed(context.Context, string, string, string, time.Time) error {
	return store.ErrConflict
}

func TestEnrollRollsBackHostWhenTokenAlreadyUsed(t *testing.T) {
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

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
