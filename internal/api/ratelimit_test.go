package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestLimiter(t *testing.T, cfg RateLimitConfig, clock *fakeClock) *rateLimiter {
	t.Helper()
	if cfg.MaxBuckets == 0 {
		cfg.MaxBuckets = 64
	}
	limiter := newRateLimiter(cfg)
	if clock != nil {
		limiter.now = clock.Now
	}
	return limiter
}

func tierTestConfig() RateLimitConfig {
	tier := RateLimitTier{PerMinute: 1, Burst: 1}
	return RateLimitConfig{
		Enabled:    true,
		MaxBuckets: 128,
		Auth:       tier,
		Pairing:    tier,
		Public:     tier,
		Agent:      tier,
		API:        tier,
	}
}

func TestRateLimitTiersRejectAndAdvertiseHeaders(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()}
	limiter := newTestLimiter(t, tierTestConfig(), clock)
	handler := (&Server{rateLimiter: limiter}).rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name   string
		method string
		path   string
	}{
		{"auth", http.MethodPost, "/api/v1/auth/login"},
		{"pairing", http.MethodPost, "/api/v1/agents/pair/start"},
		{"public", http.MethodGet, "/api/v1/health"},
		{"agent", http.MethodPost, "/api/v1/ingest/heartbeat"},
		{"api", http.MethodGet, "/api/v1/hosts"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.RemoteAddr = "203.0.113.9:5000"
			handler.ServeHTTP(first, req)
			if first.Code != http.StatusOK {
				t.Fatalf("first %s status = %d, want 200", tc.name, first.Code)
			}
			if got := first.Header().Get("X-RateLimit-Limit"); got != "1" {
				t.Fatalf("%s limit header = %q, want 1", tc.name, got)
			}
			if got := first.Header().Get("X-RateLimit-Remaining"); got != "0" {
				t.Fatalf("%s remaining header = %q, want 0", tc.name, got)
			}

			second := httptest.NewRecorder()
			req = httptest.NewRequest(tc.method, tc.path, nil)
			req.RemoteAddr = "203.0.113.9:5000"
			handler.ServeHTTP(second, req)
			if second.Code != http.StatusTooManyRequests {
				t.Fatalf("second %s status = %d, want 429", tc.name, second.Code)
			}
			if got := second.Header().Get("Retry-After"); got == "" {
				t.Fatalf("%s missing Retry-After", tc.name)
			}
			if got := second.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
				t.Fatalf("%s content-type = %q", tc.name, got)
			}
			if body := second.Body.String(); !strings.Contains(body, `"error":"rate limit exceeded"`) {
				t.Fatalf("%s body = %q", tc.name, body)
			}
			if got := second.Header().Get("X-RateLimit-Limit"); got != "1" {
				t.Fatalf("%s rejected limit header = %q, want 1", tc.name, got)
			}
			if got := second.Header().Get("X-RateLimit-Remaining"); got != "0" {
				t.Fatalf("%s rejected remaining header = %q, want 0", tc.name, got)
			}
		})
	}
}

func TestRateLimitIgnoresSpoofedForwardedForFromUntrustedPeer(t *testing.T) {
	limiter := newTestLimiter(t, tierTestConfig(), &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()})
	handler := (&Server{rateLimiter: limiter}).rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	do := func(remote, forwarded string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-For", forwarded)
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do("203.0.113.9:5000", "1.1.1.1"); code != http.StatusOK {
		t.Fatalf("first spoofed request status = %d, want 200", code)
	}
	if code := do("203.0.113.9:5000", "2.2.2.2"); code != http.StatusTooManyRequests {
		t.Fatalf("second spoofed request status = %d, want 429 (same real IP bucket)", code)
	}

	trusted := tierTestConfig()
	trusted.TrustedProxies = []string{"10.0.0.0/8"}
	trustedLimiter := newTestLimiter(t, trusted, &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()})
	trustedHandler := (&Server{rateLimiter: trustedLimiter}).rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	doTrusted := func(forwarded string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:5000"
		req.Header.Set("X-Forwarded-For", forwarded)
		trustedHandler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := doTrusted("198.51.100.7, 10.0.0.2"); code != http.StatusOK {
		t.Fatalf("trusted first request status = %d, want 200", code)
	}
	if code := doTrusted("198.51.100.8, 10.0.0.2"); code != http.StatusOK {
		t.Fatalf("trusted distinct client status = %d, want 200", code)
	}
	if code := doTrusted("198.51.100.7, 10.0.0.2"); code != http.StatusTooManyRequests {
		t.Fatalf("trusted repeat client status = %d, want 429", code)
	}
}

func TestRateLimitBucketMapIsBounded(t *testing.T) {
	cfg := tierTestConfig()
	cfg.MaxBuckets = 8
	limiter := newTestLimiter(t, cfg, &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()})
	handler := (&Server{rateLimiter: limiter}).rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 500; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:5000", i/250, i%250)
		handler.ServeHTTP(rec, req)
		if len(limiter.buckets) > cfg.MaxBuckets {
			t.Fatalf("bucket map grew to %d after %d keys, max %d", len(limiter.buckets), i+1, cfg.MaxBuckets)
		}
	}
}

func TestRateLimitTokensRefillOverTime(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()}
	cfg := tierTestConfig()
	cfg.Auth = RateLimitTier{PerMinute: 60, Burst: 1}
	limiter := newTestLimiter(t, cfg, clock)
	handler := (&Server{rateLimiter: limiter}).rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	do := func() int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = "203.0.113.9:5000"
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do(); code != http.StatusOK {
		t.Fatalf("initial status = %d, want 200", code)
	}
	if code := do(); code != http.StatusTooManyRequests {
		t.Fatalf("exhausted status = %d, want 429", code)
	}
	clock.Advance(500 * time.Millisecond)
	if code := do(); code != http.StatusTooManyRequests {
		t.Fatalf("partial refill status = %d, want 429", code)
	}
	clock.Advance(600 * time.Millisecond)
	if code := do(); code != http.StatusOK {
		t.Fatalf("refilled status = %d, want 200", code)
	}
}

func TestHandlerAppliesRateLimitMiddleware(t *testing.T) {
	cfg := tierTestConfig()
	cfg.Public = RateLimitTier{PerMinute: 1, Burst: 1}
	server := &Server{rateLimiter: newTestLimiter(t, cfg, &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()})}
	handler := server.Handler()

	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if first.Code != http.StatusOK {
		t.Fatalf("first health status = %d, want 200", first.Code)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second health status = %d, want 429", second.Code)
	}
}

func TestRateLimitForgedCredentialsCannotBypassIPLimit(t *testing.T) {
	limiter := newTestLimiter(t, tierTestConfig(), &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()})
	limiter.principalKey = func(*http.Request) string { return "" }
	handler := (&Server{rateLimiter: limiter}).rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 50; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
		req.RemoteAddr = "203.0.113.9:5000"
		if i%2 == 0 {
			req.Header.Set("Authorization", fmt.Sprintf("Bearer rand-%d", i))
		} else {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: fmt.Sprintf("rand-%d", i)})
		}
		handler.ServeHTTP(rec, req)
		if i > 0 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("forged credential request %d status = %d, want 429", i, rec.Code)
		}
		if len(limiter.buckets) > 1 {
			t.Fatalf("forged credentials created %d buckets, want 1 (per-IP only)", len(limiter.buckets))
		}
	}
	if len(limiter.buckets) != 1 {
		t.Fatalf("bucket count = %d, want 1", len(limiter.buckets))
	}
}

func TestRateLimitVerifiedPrincipalsGetIndependentBuckets(t *testing.T) {
	limiter := newTestLimiter(t, tierTestConfig(), &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()})
	limiter.principalKey = func(r *http.Request) string {
		switch bearerValue(r) {
		case "principal-a", "principal-b":
			return "usr:" + bearerValue(r)
		default:
			return ""
		}
	}
	handler := (&Server{rateLimiter: limiter}).rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	do := func(token string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
		req.RemoteAddr = "203.0.113.9:5000"
		req.Header.Set("Authorization", "Bearer "+token)
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do("principal-a"); code != http.StatusOK {
		t.Fatalf("principal A first status = %d, want 200", code)
	}
	if code := do("principal-a"); code != http.StatusTooManyRequests {
		t.Fatalf("principal A repeat status = %d, want 429", code)
	}
	if code := do("principal-b"); code != http.StatusOK {
		t.Fatalf("principal B status = %d, want 200 (independent bucket)", code)
	}
	if code := do("forged"); code != http.StatusOK {
		t.Fatalf("forged token status = %d, want 200 (falls back to per-IP bucket)", code)
	}
	if code := do("forged"); code != http.StatusTooManyRequests {
		t.Fatalf("forged token repeat status = %d, want 429", code)
	}
}

func TestClassifyRateLimitTierCoversRoutes(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodPost, "/api/v1/auth/login", "auth"},
		{http.MethodPost, "/api/v1/auth/setup", "auth"},
		{http.MethodPost, "/oauth/authorize", "auth"},
		{http.MethodPost, "/oauth/token", "auth"},
		{http.MethodPost, "/oauth/register", "auth"},
		{http.MethodPost, "/oauth/device", "auth"},
		{http.MethodPost, "/oauth/device/verify", "auth"},
		{http.MethodPost, "/oauth/device/approve", "auth"},
		{http.MethodPost, "/api/v1/invites/accept", "auth"},
		{http.MethodPost, "/invite/abc", "auth"},
		{http.MethodPost, "/api/v1/agents/pair/start", "pairing"},
		{http.MethodPost, "/api/v1/agents/pair/poll", "pairing"},
		{http.MethodPost, "/api/v1/ingest/enroll", "pairing"},
		{http.MethodGet, "/", "public"},
		{http.MethodGet, "/api/v1/health", "public"},
		{http.MethodGet, "/api/v1/ready", "public"},
		{http.MethodGet, "/api/v1/auth/status", "public"},
		{http.MethodGet, "/install.sh", "public"},
		{http.MethodGet, "/.well-known/oauth-authorization-server", "public"},
		{http.MethodGet, "/oauth/authorize", "public"},
		{http.MethodGet, "/oauth/device", "public"},
		{http.MethodGet, "/invite/abc", "public"},
		{http.MethodPost, "/api/v1/ingest/heartbeat", "agent"},
		{http.MethodPost, "/api/v1/ingest/snapshot", "agent"},
		{http.MethodPost, "/api/v1/agent/logs", "agent"},
		{http.MethodPost, "/api/v1/agent/runtime", "agent"},
		{http.MethodGet, "/api/v1/hosts", "api"},
		{http.MethodPost, "/mcp", "api"},
		{http.MethodPost, "/mcp/", "api"},
		{http.MethodPost, "/oauth/revoke", "api"},
		{http.MethodGet, "/unknown", "api"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if got := classifyRateLimitTier(req); got != tc.want {
			t.Errorf("%s %s tier = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}
}
