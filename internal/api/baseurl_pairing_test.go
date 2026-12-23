package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

func serveTestRequest(t *testing.T, h http.Handler, method, path, host, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://example.invalid"+path, nil)
	req.Host = host
	req.RemoteAddr = remoteAddr
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func installScriptServerURL(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("install.sh status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	for line := range strings.SplitSeq(rec.Body.String(), "\n") {
		if value, ok := strings.CutPrefix(line, "DEFAULT_SERVER_URL="); ok {
			return value
		}
	}
	t.Fatalf("install.sh missing DEFAULT_SERVER_URL:\n%s", rec.Body.String())
	return ""
}

func oauthIssuerFromResponse(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth metadata status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode oauth metadata: %v: %s", err, rec.Body.String())
	}
	return doc.Issuer
}

func assertBaseURLOnEndpoints(t *testing.T, h http.Handler, host, remoteAddr string, headers map[string]string, wantBase string) {
	t.Helper()
	install := serveTestRequest(t, h, http.MethodGet, "/install.sh", host, remoteAddr, headers)
	if got := installScriptServerURL(t, install); got != "'"+wantBase+"'" {
		t.Fatalf("/install.sh server URL = %s, want '%s'", got, wantBase)
	}
	oauth := serveTestRequest(t, h, http.MethodGet, "/.well-known/oauth-authorization-server", host, remoteAddr, headers)
	if got := oauthIssuerFromResponse(t, oauth); got != wantBase {
		t.Fatalf("/.well-known/oauth-authorization-server issuer = %q, want %q", got, wantBase)
	}
}

func TestTrustedProxyRejectsSpoofedForwardedProto(t *testing.T) {
	cases := []struct {
		name   string
		opts   Options
		remote string
	}{
		{
			name:   "rate limit disabled and no trusted proxies",
			opts:   Options{DisableRateLimit: true, DisableAnalysisWorkers: true},
			remote: "203.0.113.9:5000",
		},
		{
			name:   "rate limit disabled and other trusted subnet",
			opts:   Options{DisableRateLimit: true, DisableAnalysisWorkers: true, TrustedProxies: []string{"10.0.0.0/8"}},
			remote: "203.0.113.9:5000",
		},
		{
			name:   "rate limit enabled and no trusted proxies",
			opts:   Options{DisableAnalysisWorkers: true, RateLimit: &RateLimitConfig{Enabled: true}},
			remote: "203.0.113.9:5000",
		},
		{
			name:   "rate limit enabled and other trusted subnet",
			opts:   Options{DisableAnalysisWorkers: true, TrustedProxies: []string{"10.0.0.0/8"}, RateLimit: &RateLimitConfig{Enabled: true}},
			remote: "203.0.113.9:5000",
		},
		{
			name:   "rate limit config trusted subnet only",
			opts:   Options{DisableAnalysisWorkers: true, RateLimit: &RateLimitConfig{Enabled: true, TrustedProxies: []string{"10.0.0.0/8"}}},
			remote: "203.0.113.9:5000",
		},
		{
			name:   "invalid trusted proxy config fails closed",
			opts:   Options{DisableRateLimit: true, DisableAnalysisWorkers: true, TrustedProxies: []string{"10.0.0.0/8", "not-a-proxy"}},
			remote: "10.0.0.1:5000",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := NewServer(tc.opts)
			assertBaseURLOnEndpoints(t, server.Handler(), "internal.local", tc.remote, map[string]string{
				"X-Forwarded-Proto": "https",
			}, "http://internal.local")
		})
	}
}

func TestTrustedProxyHonorsForwardedProtoFromTrustedPeer(t *testing.T) {
	cases := []struct {
		name string
		opts Options
	}{
		{
			name: "rate limit disabled",
			opts: Options{DisableRateLimit: true, DisableAnalysisWorkers: true, TrustedProxies: []string{"10.0.0.0/8"}},
		},
		{
			name: "rate limit config disabled",
			opts: Options{DisableAnalysisWorkers: true, TrustedProxies: []string{"10.0.0.0/8"}, RateLimit: &RateLimitConfig{Enabled: false}},
		},
		{
			name: "rate limit enabled",
			opts: Options{DisableAnalysisWorkers: true, TrustedProxies: []string{"10.0.0.0/8"}, RateLimit: &RateLimitConfig{Enabled: true}},
		},
		{
			name: "rate limit config trusted proxies only",
			opts: Options{DisableAnalysisWorkers: true, RateLimit: &RateLimitConfig{Enabled: false, TrustedProxies: []string{"10.0.0.0/8"}}},
		},
		{
			name: "explicit trusted proxies override rate limit config",
			opts: Options{
				DisableAnalysisWorkers: true,
				TrustedProxies:         []string{"10.0.0.0/8"},
				RateLimit:              &RateLimitConfig{Enabled: true, TrustedProxies: []string{"192.168.0.0/16"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := NewServer(tc.opts)
			if len(server.trustedProxies) == 0 {
				t.Fatal("trusted proxies were not parsed")
			}
			if server.rateLimiter != nil && !slices.Equal(server.rateLimiter.trustedProxies, server.trustedProxies) {
				t.Fatalf("rate limiter trusted proxies = %v, want %v", server.rateLimiter.trustedProxies, server.trustedProxies)
			}
			assertBaseURLOnEndpoints(t, server.Handler(), "internal.local", "10.0.0.1:5000", map[string]string{
				"X-Forwarded-Proto": "https",
			}, "https://internal.local")
		})
	}
}

func TestEffectiveBaseURLPublicURLPrecedenceAndFallback(t *testing.T) {
	server := NewServer(Options{
		PublicURL:              " https://public.example.com/ ",
		BaseURL:                "https://hub.example.com/",
		TrustedProxies:         []string{"10.0.0.0/8"},
		DisableAnalysisWorkers: true,
	})
	assertBaseURLOnEndpoints(t, server.Handler(), "internal.local", "10.0.0.1:5000", map[string]string{
		"X-Forwarded-Proto": "http",
	}, "https://public.example.com")

	for _, publicURL := range []string{
		"ftp://public.example.com",
		"https://user:pass@public.example.com",
		"https://public.example.com/path?query=1",
		"https://public.example.com/#frag",
		"https://public.example.com/bad path",
		"https://",
	} {
		t.Run("invalid public url "+publicURL, func(t *testing.T) {
			server := NewServer(Options{
				PublicURL:              publicURL,
				BaseURL:                "https://hub.example.com/",
				DisableRateLimit:       true,
				DisableAnalysisWorkers: true,
			})
			assertBaseURLOnEndpoints(t, server.Handler(), "internal.local", "203.0.113.9:5000", nil, "https://hub.example.com")
		})
	}

	t.Run("base url fallback without public url", func(t *testing.T) {
		server := NewServer(Options{
			BaseURL:                "https://hub.example.com/",
			DisableRateLimit:       true,
			DisableAnalysisWorkers: true,
		})
		assertBaseURLOnEndpoints(t, server.Handler(), "internal.local", "203.0.113.9:5000", map[string]string{
			"X-Forwarded-Proto": "https",
		}, "https://hub.example.com")
	})

	t.Run("request host fallback without configured url", func(t *testing.T) {
		server := NewServer(Options{DisableRateLimit: true, DisableAnalysisWorkers: true})
		assertBaseURLOnEndpoints(t, server.Handler(), "internal.local", "203.0.113.9:5000", nil, "http://internal.local")
	})

	t.Run("unsafe request host falls back to localhost", func(t *testing.T) {
		server := NewServer(Options{DisableRateLimit: true, DisableAnalysisWorkers: true})
		assertBaseURLOnEndpoints(t, server.Handler(), "evil.example/path", "203.0.113.9:5000", nil, "http://localhost")
	})

	t.Run("tls request fallback uses https", func(t *testing.T) {
		server := NewServer(Options{DisableRateLimit: true, DisableAnalysisWorkers: true})
		req := httptest.NewRequest(http.MethodGet, "https://internal.local/install.sh", nil)
		req.RemoteAddr = "203.0.113.9:5000"
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		if got := installScriptServerURL(t, rec); got != "'https://internal.local'" {
			t.Fatalf("/install.sh server URL = %s, want 'https://internal.local'", got)
		}
	})
}

func TestEffectiveBaseURLPublicURLPrecedenceAcrossEndpoints(t *testing.T) {
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	ctx := context.Background()
	if _, err := a.SetupAdmin(ctx, models.DefaultWorkspaceID, "admin@example.com", "supersecret"); err != nil {
		t.Fatalf("setup admin: %v", err)
	}
	_, rawKey, err := a.CreateAPIKey(ctx, models.DefaultWorkspaceID, "test", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	server := NewServer(Options{
		Store:                  st,
		Auth:                   a,
		PublicURL:              "https://public.example.com/",
		BaseURL:                "https://hub.example.com/",
		DisableRateLimit:       true,
		DisableAnalysisWorkers: true,
	})
	h := server.Handler()
	const want = "https://public.example.com"

	assertBaseURLOnEndpoints(t, h, "internal.local", "203.0.113.9:5000", nil, want)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	req.Host = "internal.local"
	req.RemoteAddr = "203.0.113.9:5000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("auth status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var status struct {
		BaseURL string `json:"base_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode auth status: %v", err)
	}
	if status.BaseURL != want {
		t.Fatalf("auth status base_url = %q, want %q", status.BaseURL, want)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/enrollment-tokens", strings.NewReader(`{"label":"prod"}`))
	req.Host = "internal.local"
	req.RemoteAddr = "203.0.113.9:5000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rawKey)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("enrollment-tokens = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var tokenResp struct {
		ServerURL      string `json:"server_url"`
		InstallCommand string `json:"install_command"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("decode enrollment token: %v", err)
	}
	if tokenResp.ServerURL != want {
		t.Fatalf("enrollment server_url = %q, want %q", tokenResp.ServerURL, want)
	}
	if !strings.Contains(tokenResp.InstallCommand, "'"+want+"/install.sh'") {
		t.Fatalf("enrollment install_command = %q, want public URL", tokenResp.InstallCommand)
	}
}

func TestSanitizeRequestHost(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"evil.com';id;#", "localhost"},
		{"foo$(whoami):8080", "localhost"},
		{"bad.example:99999", "localhost"},
		{"host with space", "localhost"},
		{"evil.example/path", "localhost"},
		{"user@evil.example", "localhost"},
		{"[fe80::1%25eth0]:8080", "localhost"},
		{"[::1", "localhost"},
		{"127.0.0.1:0", "localhost"},
		{"203.0.113.5", "203.0.113.5"},
		{"203.0.113.5:8080", "203.0.113.5:8080"},
		{"[::1]:8080", "[::1]:8080"},
		{"[::1]", "[::1]"},
		{"hub.example.com:8443", "hub.example.com:8443"},
		{"hub.example.com", "hub.example.com"},
		{"", "localhost"},
	}
	for _, tc := range cases {
		if got := sanitizeRequestHost(&http.Request{Host: tc.host}); got != tc.want {
			t.Errorf("sanitizeRequestHost(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestEffectiveBaseURLNormalization(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"https://example.com/", "https://example.com"},
		{" https://example.com/base/ ", "https://example.com/base"},
		{"HTTP://example.com", "http://example.com"},
		{"ftp://example.com", ""},
		{"https://user@example.com", ""},
		{"https://example.com?x=1", ""},
		{"https://example.com#frag", ""},
		{"https://example.com/a b", ""},
		{"https://example.com/a\nb", ""},
		{"//example.com", ""},
	}
	for _, tc := range cases {
		if got := normalizeConfiguredBaseURL(tc.raw); got != tc.want {
			t.Errorf("normalizeConfiguredBaseURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestPairingCapacityQuotaAndRecovery(t *testing.T) {
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := NewServer(Options{
		Store:                  st,
		Auth:                   a,
		DisableRateLimit:       true,
		DisableAnalysisWorkers: true,
	})
	h := server.Handler()

	ctx := t.Context()
	expires := time.Now().UTC().Add(time.Hour)
	for i := 0; i < store.MaxPendingPairingsPerWorkspace; i++ {
		now := time.Now().UTC()
		if err := st.CreateHostPairing(ctx, models.HostPairing{
			ID:          fmt.Sprintf("pair_cap_seed_%d", i),
			PairingCode: fmt.Sprintf("CAP%05d", i),
			SecretHash:  fmt.Sprintf("cap-secret-hash-%d", i),
			Hostname:    "seed-host",
			Status:      models.PairingStatusPending,
			WorkspaceID: models.DefaultWorkspaceID,
			ExpiresAt:   expires,
			CreatedAt:   now,
			UpdatedAt:   now,
		}); err != nil {
			t.Fatalf("seed pairing %d: %v", i, err)
		}
	}

	startPair := func() *httptest.ResponseRecorder {
		body := strings.NewReader(`{"hostname":"cap-host","workspace_id":"` + models.DefaultWorkspaceID + `"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/pair/start", body)
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.9:5000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	limited := startPair()
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("pair/start at capacity status = %d, want 429: %s", limited.Code, limited.Body.String())
	}
	if got := limited.Header().Get("Retry-After"); got != "60" {
		t.Fatalf("Retry-After = %q, want 60", got)
	}
	if body := limited.Body.String(); !strings.Contains(body, "too many pending host pairings") {
		t.Fatalf("capacity error body = %q", body)
	}

	if err := st.PruneExpiredHostPairings(ctx, expires.Add(time.Minute)); err != nil {
		t.Fatalf("prune expired pairings: %v", err)
	}

	recovered := startPair()
	if recovered.Code != http.StatusCreated {
		t.Fatalf("pair/start after expiry status = %d, want 201: %s", recovered.Code, recovered.Body.String())
	}
}

type countingWakeupMinter struct {
	inner  wakeups.TokenMinter
	calls  atomic.Int32
	minted atomic.Int32
}

func (m *countingWakeupMinter) MintWakeupMCPToken(ctx context.Context, workspaceID string, wakeup models.AgentWakeup, ttl time.Duration) (string, time.Time, error) {
	m.calls.Add(1)
	token, expiresAt, err := m.inner.MintWakeupMCPToken(ctx, workspaceID, wakeup, ttl)
	if err == nil && token != "" {
		m.minted.Add(1)
	}
	return token, expiresAt, err
}

func setupWakeupAPITestEnv(t *testing.T) (*auth.LocalAdminAuth, *sqlite.SQLiteStore, string, *models.User) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	const ws = "ws_deleg"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Delegation"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := st.EnsureSystemRoles(ctx, ws); err != nil {
		t.Fatalf("EnsureSystemRoles: %v", err)
	}
	user, err := a.CreateUserWithPassword(ctx, ws, "delegator@example.com", "supersecret", models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	adminRole, err := st.GetWorkspaceRoleByName(ctx, ws, models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, ws, user.ID, adminRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}
	return a, st, ws, user
}

func apiDelegatedWakeup(ws, userID, rawURL string) models.AgentWakeup {
	return models.AgentWakeup{
		ID:                "wk_deleg",
		WorkspaceID:       ws,
		Name:              "Primary gateway",
		TargetType:        models.WakeupTargetAgentWebhook,
		Enabled:           true,
		MinSeverity:       models.SeverityHigh,
		Events:            wakeups.DefaultEvents(),
		IncludeMCPToken:   true,
		DelegatedByType:   models.WakeupDelegatorSession,
		DelegatedByUserID: userID,
		DelegatedPerms:    models.ReadOnlyPermissions(),
		Config:            map[string]string{"url": rawURL},
	}
}

func apiWakeupTestHost(ws string) models.Host {
	return models.Host{ID: "host_1", WorkspaceID: ws, Hostname: "web-1", OS: "linux"}
}

func apiWakeupTestFinding(ws string) models.Finding {
	return models.Finding{
		ID:          "fnd_1",
		WorkspaceID: ws,
		HostID:      "host_1",
		Hostname:    "web-1",
		Fingerprint: "fp-1",
		RuleID:      "rule.exec",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "Exposure",
	}
}

func TestPublicURLPrecedenceForTokenBearingWakeups(t *testing.T) {
	ctx := context.Background()
	requests := make(chan []byte, 2)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(target.Close)

	a, st, ws, user := setupWakeupAPITestEnv(t)
	if err := st.UpsertAgentWakeup(ctx, apiDelegatedWakeup(ws, user.ID, target.URL)); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
	}
	minter := &countingWakeupMinter{inner: a}
	d := wakeups.NewDispatcher(st, minter, target.Client())
	server := NewServer(Options{
		Store:                  st,
		Auth:                   a,
		Wakeups:                d,
		PublicURL:              "https://public.example.com/",
		BaseURL:                "https://base.example.com",
		DisableRateLimit:       true,
		DisableAnalysisWorkers: true,
		DisableOutboxWorkers:   true,
	})
	server.dispatchWakeupsAsync(ws, apiWakeupTestHost(ws), []models.Finding{apiWakeupTestFinding(ws)}, "http://request-host.invalid")
	server.WaitBackground()

	var body []byte
	select {
	case body = <-requests:
	default:
		t.Fatal("expected a delivered wakeup request")
	}
	var payload struct {
		MCP struct {
			URL   string `json:"url"`
			Token string `json:"token"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode wakeup payload: %v", err)
	}
	if payload.MCP.URL != "https://public.example.com/mcp" {
		t.Fatalf("mcp.url = %q, want public url", payload.MCP.URL)
	}
	if payload.MCP.Token == "" || minter.minted.Load() != 1 {
		t.Fatalf("token = %q minted = %d, want one minted token", payload.MCP.Token, minter.minted.Load())
	}
	if strings.Contains(string(body), "base.example.com") || strings.Contains(string(body), "request-host.invalid") {
		t.Fatalf("payload used non-public base url: %s", body)
	}
}

func TestTokenBearingWakeupFailsClosedWithoutConfiguredBaseURL(t *testing.T) {
	ctx := context.Background()
	requests := make(chan struct{}, 2)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- struct{}{}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(target.Close)

	a, st, ws, user := setupWakeupAPITestEnv(t)
	if err := st.UpsertAgentWakeup(ctx, apiDelegatedWakeup(ws, user.ID, target.URL)); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
	}
	minter := &countingWakeupMinter{inner: a}
	d := wakeups.NewDispatcher(st, minter, target.Client())
	server := NewServer(Options{
		Store:                  st,
		Auth:                   a,
		Wakeups:                d,
		DisableRateLimit:       true,
		DisableAnalysisWorkers: true,
		DisableOutboxWorkers:   true,
	})
	if server.configuredBaseURL() != "" {
		t.Fatalf("configuredBaseURL = %q, want empty", server.configuredBaseURL())
	}
	server.dispatchWakeupsAsync(ws, apiWakeupTestHost(ws), []models.Finding{apiWakeupTestFinding(ws)}, "http://request-host.invalid")
	server.WaitBackground()

	select {
	case <-requests:
		t.Fatal("token-bearing wakeup sent a request without a configured base URL")
	default:
	}
	if minter.calls.Load() != 0 || minter.minted.Load() != 0 {
		t.Fatalf("minter calls=%d minted=%d, want 0/0", minter.calls.Load(), minter.minted.Load())
	}
	events, err := st.ListWakeupEvents(ctx, ws, 10)
	if err != nil {
		t.Fatalf("ListWakeupEvents: %v", err)
	}
	if len(events) != 1 || events[0].Status != "failed" || !strings.Contains(events[0].Error, "trusted server base URL is required") {
		t.Fatalf("wakeup events = %+v, want one failed event with trusted base URL error", events)
	}
	outbox, err := st.ClaimPendingDeliveries(ctx, time.Now().UTC().Add(time.Hour), time.Minute, 10)
	if err != nil {
		t.Fatalf("ClaimPendingDeliveries: %v", err)
	}
	if len(outbox) != 0 {
		t.Fatalf("outbox len = %d, want 0 for delegation denial", len(outbox))
	}
}
