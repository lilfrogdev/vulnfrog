package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/mcp"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type haWireClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *haWireClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *haWireClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type haWireLease struct {
	workspaceID string
	principalID string
	streamID    string
}

type haWireStore struct {
	store.Store

	mu          sync.Mutex
	allowErr    error
	acquireErr  error
	renewErr    error
	claimErr    error
	bucketKeys  map[string]int
	acquires    []haWireLease
	lastScope   string
	nonceHash   string
	allowCalls  atomic.Int64
	acquireCall atomic.Int64
	releaseCall atomic.Int64
	renewCall   atomic.Int64
	pruneCall   atomic.Int64
	claimCall   atomic.Int64
	renewCh     chan struct{}
	releaseCh   chan struct{}
	pruneCh     chan struct{}
}

func newHAWireStore(base store.Store) *haWireStore {
	return &haWireStore{
		Store:      base,
		bucketKeys: make(map[string]int),
		renewCh:    make(chan struct{}, 64),
		releaseCh:  make(chan struct{}, 64),
		pruneCh:    make(chan struct{}, 8),
	}
}

func (s *haWireStore) setAllowErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowErr = err
}

func (s *haWireStore) setAcquireErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acquireErr = err
}

func (s *haWireStore) setRenewErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewErr = err
}

func (s *haWireStore) setClaimErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claimErr = err
}

func (s *haWireStore) hasBucketKey(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bucketKeys[key] > 0
}

func (s *haWireStore) leaseAcquires() []haWireLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]haWireLease(nil), s.acquires...)
}

func (s *haWireStore) lastClaimDetails() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastScope, s.nonceHash
}

func (s *haWireStore) AllowRateLimit(ctx context.Context, bucketKey string, limit int, window time.Duration, now time.Time) (bool, int, time.Time, error) {
	s.allowCalls.Add(1)
	s.mu.Lock()
	s.bucketKeys[bucketKey]++
	err := s.allowErr
	s.mu.Unlock()
	if err != nil {
		return false, 0, time.Time{}, err
	}
	return s.Store.AllowRateLimit(ctx, bucketKey, limit, window, now)
}

func (s *haWireStore) AcquireStreamLease(ctx context.Context, workspaceID, principalID, streamID string, maxStreams int, ttl time.Duration, now time.Time) (bool, error) {
	s.acquireCall.Add(1)
	s.mu.Lock()
	err := s.acquireErr
	s.acquires = append(s.acquires, haWireLease{workspaceID: workspaceID, principalID: principalID, streamID: streamID})
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	return s.Store.AcquireStreamLease(ctx, workspaceID, principalID, streamID, maxStreams, ttl, now)
}

func (s *haWireStore) RenewStreamLease(ctx context.Context, workspaceID, principalID, streamID string, ttl time.Duration, now time.Time) (bool, error) {
	s.renewCall.Add(1)
	s.mu.Lock()
	err := s.renewErr
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	renewed, renewErr := s.Store.RenewStreamLease(ctx, workspaceID, principalID, streamID, ttl, now)
	if renewErr == nil && renewed {
		select {
		case s.renewCh <- struct{}{}:
		default:
		}
	}
	return renewed, renewErr
}

func (s *haWireStore) ReleaseStreamLease(ctx context.Context, workspaceID, principalID, streamID string) error {
	err := s.Store.ReleaseStreamLease(ctx, workspaceID, principalID, streamID)
	s.releaseCall.Add(1)
	select {
	case s.releaseCh <- struct{}{}:
	default:
	}
	return err
}

func (s *haWireStore) ClaimReplayNonce(ctx context.Context, scope, nonceHash string, expiresAt, now time.Time) (bool, error) {
	s.claimCall.Add(1)
	s.mu.Lock()
	s.lastScope = scope
	s.nonceHash = nonceHash
	err := s.claimErr
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	return s.Store.ClaimReplayNonce(ctx, scope, nonceHash, expiresAt, now)
}

func (s *haWireStore) PruneExpiredHAState(ctx context.Context, now time.Time) error {
	s.pruneCall.Add(1)
	select {
	case s.pruneCh <- struct{}{}:
	default:
	}
	return s.Store.PruneExpiredHAState(ctx, now)
}

func openHAWireSQLite(t *testing.T) *sqlite.SQLiteStore {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ha.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.EnsureWorkspace(context.Background(), models.Workspace{ID: models.DefaultWorkspaceID, Name: "Default"}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	return st
}

func newHARateLimitServer(t *testing.T, st store.Store, clock *haWireClock, cfg api.RateLimitConfig) (http.Handler, *auth.LocalAdminAuth) {
	t.Helper()
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	srv := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		Now:                    clock.Now,
		RateLimit:              &cfg,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	return srv.HAHandler(api.HAOptions{Enabled: true, Now: clock.Now}), a
}

func haWireAPIKey(t *testing.T, a *auth.LocalAdminAuth, name string) (*models.APIKey, string) {
	t.Helper()
	key, raw, err := a.CreateAPIKey(context.Background(), models.DefaultWorkspaceID, name, []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	return key, raw
}

func waitHAWireSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func newHAMCPReplica(t *testing.T, st store.Store, clock *haWireClock, opts api.HAOptions) (*httptest.Server, *auth.LocalAdminAuth) {
	t.Helper()
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	mcpSrv := mcp.NewServer(mcp.Options{
		Store:   st,
		Auth:    a,
		Triage:  analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true}),
		BaseURL: "https://vulnfrog.test",
	})
	t.Cleanup(mcpSrv.Close)
	apiSrv := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		MCPHandler:             mcpSrv,
		Now:                    clock.Now,
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	opts.Enabled = true
	opts.Now = clock.Now
	ts := httptest.NewServer(apiSrv.HAHandler(opts))
	t.Cleanup(ts.Close)
	return ts, a
}

func haWireStreamRequest(ctx context.Context, baseURL, token, id string) (*http.Request, error) {
	body := `{"jsonrpc":"2.0","id":"` + id + `","method":"events/stream","params":{"name":"runtime.detected","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/mcp", strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "events/stream")
	req.Header.Set("Mcp-Name", "runtime.detected")
	return req, nil
}

func haWireStreamBody(t *testing.T, id string, args map[string]any) string {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "events/stream",
		"params": map[string]any{
			"name":      "runtime.detected",
			"arguments": args,
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal stream body: %v", err)
	}
	return string(raw)
}

func newHAMCPMiddlewareServer(t *testing.T, st store.Store, clock *haWireClock) (*api.Server, *auth.LocalAdminAuth) {
	t.Helper()
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	srv := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		Now:                    clock.Now,
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	return srv, a
}

func openHAWireStream(t *testing.T, client *http.Client, baseURL, token, id string) (*http.Response, *bufio.Reader, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := haWireStreamRequest(ctx, baseURL, token, id)
	if err != nil {
		cancel()
		t.Fatalf("build stream request %s: %v", id, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("open stream %s: %v", id, err)
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		t.Fatalf("stream %s status = %d, want 200; body=%s", id, resp.StatusCode, string(raw))
	}
	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil {
		resp.Body.Close()
		cancel()
		t.Fatalf("read stream %s first frame: %v", id, err)
	}
	if !strings.HasPrefix(line, "data: ") {
		resp.Body.Close()
		cancel()
		t.Fatalf("stream %s first frame = %q, want SSE data frame", id, line)
	}
	return resp, reader, cancel
}

func TestHACrossReplicaRateLimit(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	tier := api.RateLimitTier{PerMinute: 2, Burst: 10}
	cfg := api.RateLimitConfig{
		Enabled: true,
		Auth:    tier,
		Pairing: tier,
		Public:  tier,
		Agent:   tier,
		API:     tier,
	}
	handlerA, _ := newHARateLimitServer(t, wrapped, clock, cfg)
	handlerB, _ := newHARateLimitServer(t, wrapped, clock, cfg)

	do := func(h http.Handler) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.RemoteAddr = "203.0.113.10:5000"
		h.ServeHTTP(rec, req)
		return rec
	}

	first := do(handlerA)
	if first.Code != http.StatusOK {
		t.Fatalf("replica A first status = %d, want 200; body=%s", first.Code, first.Body.String())
	}
	if got := first.Header().Get("X-RateLimit-Limit"); got != "2" {
		t.Fatalf("first X-RateLimit-Limit = %q, want 2", got)
	}
	if got := first.Header().Get("X-RateLimit-Remaining"); got != "1" {
		t.Fatalf("first X-RateLimit-Remaining = %q, want 1", got)
	}
	second := do(handlerB)
	if second.Code != http.StatusOK {
		t.Fatalf("replica B second status = %d, want 200; body=%s", second.Code, second.Body.String())
	}
	if got := second.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("second X-RateLimit-Remaining = %q, want 0", got)
	}
	third := do(handlerB)
	if third.Code != http.StatusTooManyRequests {
		t.Fatalf("replica B third status = %d, want 429; body=%s", third.Code, third.Body.String())
	}
	if third.Header().Get("Retry-After") == "" {
		t.Fatal("429 response missing Retry-After header")
	}
	if got := third.Header().Get("X-RateLimit-Limit"); got != "2" {
		t.Fatalf("429 X-RateLimit-Limit = %q, want 2", got)
	}
	if got := third.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("429 X-RateLimit-Remaining = %q, want 0", got)
	}
	if !strings.Contains(third.Body.String(), `"error":"rate limit exceeded"`) {
		t.Fatalf("429 body = %q", third.Body.String())
	}

	clock.Advance(61 * time.Second)
	postResetFirst := do(handlerA)
	if postResetFirst.Code != http.StatusOK {
		t.Fatalf("post-reset replica A status = %d, want 200; body=%s", postResetFirst.Code, postResetFirst.Body.String())
	}
	if got := postResetFirst.Header().Get("X-RateLimit-Remaining"); got != "1" {
		t.Fatalf("post-reset first X-RateLimit-Remaining = %q, want 1", got)
	}
	postResetSecond := do(handlerB)
	if postResetSecond.Code != http.StatusOK {
		t.Fatalf("post-reset replica B status = %d, want 200; body=%s", postResetSecond.Code, postResetSecond.Body.String())
	}
	if got := postResetSecond.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("post-reset second X-RateLimit-Remaining = %q, want 0", got)
	}
	fifth := do(handlerA)
	if fifth.Code != http.StatusTooManyRequests {
		t.Fatalf("post-reset third request status = %d, want 429; body=%s", fifth.Code, fifth.Body.String())
	}
	if got := fifth.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("post-reset 429 X-RateLimit-Remaining = %q, want 0", got)
	}
}

func TestHARateLimitSkipsLocalLimiterBurst(t *testing.T) {
	t.Run("explicit tier", func(t *testing.T) {
		clock := &haWireClock{now: time.Date(2026, 12, 31, 12, 10, 0, 0, time.UTC)}
		wrapped := newHAWireStore(openHAWireSQLite(t))
		tier := api.RateLimitTier{PerMinute: 5, Burst: 1}
		cfg := api.RateLimitConfig{
			Enabled: true,
			Auth:    tier,
			Pairing: tier,
			Public:  tier,
			Agent:   tier,
			API:     tier,
		}
		handler, _ := newHARateLimitServer(t, wrapped, clock, cfg)
		do := func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
			req.RemoteAddr = "203.0.113.11:5000"
			handler.ServeHTTP(rec, req)
			return rec
		}
		for i := 0; i < 5; i++ {
			rec := do()
			if rec.Code != http.StatusOK {
				t.Fatalf("request %d status = %d, want 200; body=%s", i+1, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("X-RateLimit-Limit"); got != "5" {
				t.Fatalf("request %d X-RateLimit-Limit = %q, want 5", i+1, got)
			}
			wantRemaining := strconv.Itoa(4 - i)
			if got := rec.Header().Get("X-RateLimit-Remaining"); got != wantRemaining {
				t.Fatalf("request %d X-RateLimit-Remaining = %q, want %s", i+1, got, wantRemaining)
			}
		}
		sixth := do()
		if sixth.Code != http.StatusTooManyRequests {
			t.Fatalf("sixth request status = %d, want 429; body=%s", sixth.Code, sixth.Body.String())
		}
		if got := sixth.Header().Get("X-RateLimit-Remaining"); got != "0" {
			t.Fatalf("sixth X-RateLimit-Remaining = %q, want 0", got)
		}
	})

	t.Run("default config", func(t *testing.T) {
		clock := &haWireClock{now: time.Date(2026, 12, 31, 12, 20, 0, 0, time.UTC)}
		wrapped := newHAWireStore(openHAWireSQLite(t))
		handler, _ := newHARateLimitServer(t, wrapped, clock, api.DefaultRateLimitConfig())
		do := func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
			req.RemoteAddr = "203.0.113.12:5000"
			handler.ServeHTTP(rec, req)
			return rec
		}
		for i := 0; i < 45; i++ {
			rec := do()
			if rec.Code != http.StatusOK {
				t.Fatalf("request %d status = %d, want 200; body=%s", i+1, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("X-RateLimit-Limit"); got != "120" {
				t.Fatalf("request %d X-RateLimit-Limit = %q, want 120", i+1, got)
			}
			wantRemaining := strconv.Itoa(119 - i)
			if got := rec.Header().Get("X-RateLimit-Remaining"); got != wantRemaining {
				t.Fatalf("request %d X-RateLimit-Remaining = %q, want %s", i+1, got, wantRemaining)
			}
		}
	})
}

func TestHACrossReplicaRateLimitVerifiedPrincipalAndNATCeiling(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 12, 30, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	cfg := api.RateLimitConfig{
		Enabled: true,
		API:     api.RateLimitTier{PerMinute: 2, Burst: 10},
	}
	a := auth.NewLocalAdminAuth(wrapped, "test-session-secret", false)
	srvA := api.NewServer(api.Options{
		Store:                  wrapped,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		Now:                    clock.Now,
		RateLimit:              &cfg,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	srvB := api.NewServer(api.Options{
		Store:                  wrapped,
		Auth:                   auth.NewLocalAdminAuth(wrapped, "test-session-secret", false),
		Analyzer:               analyzer.New(nil),
		Now:                    clock.Now,
		RateLimit:              &cfg,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mwA := srvA.HARateLimitMiddleware(next, api.HAOptions{Enabled: true, Now: clock.Now})
	mwB := srvB.HARateLimitMiddleware(next, api.HAOptions{Enabled: true, Now: clock.Now})

	keyA, rawA := haWireAPIKey(t, a, "principal-a")
	do := func(h http.Handler, token string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
		req.RemoteAddr = "203.0.113.20:5000"
		req.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := do(mwA, rawA); rec.Code != http.StatusOK {
		t.Fatalf("principal A first status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(mwB, rawA); rec.Code != http.StatusOK {
		t.Fatalf("principal A second status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	denied := do(mwA, rawA)
	if denied.Code != http.StatusTooManyRequests {
		t.Fatalf("principal A third status = %d, want 429; body=%s", denied.Code, denied.Body.String())
	}
	if got := denied.Header().Get("X-RateLimit-Limit"); got != "2" {
		t.Fatalf("principal 429 limit header = %q, want 2", got)
	}
	if !wrapped.hasBucketKey("rl:api|nat:203.0.113.20") {
		t.Fatal("missing NAT bucket key in HA rate limit store")
	}
	if !wrapped.hasBucketKey("rl:api|p:usr:" + keyA.ID) {
		t.Fatalf("missing principal bucket key rl:api|p:usr:%s", keyA.ID)
	}

	tokens := []string{rawA}
	for _, name := range []string{"nat-a", "nat-b", "nat-c", "nat-d"} {
		_, raw := haWireAPIKey(t, a, name)
		tokens = append(tokens, raw)
	}
	requests := []struct {
		h     http.Handler
		token string
	}{
		{mwA, tokens[1]},
		{mwB, tokens[1]},
		{mwA, tokens[2]},
		{mwB, tokens[2]},
		{mwA, tokens[3]},
	}
	for i, tc := range requests {
		if rec := do(tc.h, tc.token); rec.Code != http.StatusOK {
			t.Fatalf("NAT request %d status = %d, want 200; body=%s", i, rec.Code, rec.Body.String())
		}
	}
	natDenied := do(mwB, tokens[4])
	if natDenied.Code != http.StatusTooManyRequests {
		t.Fatalf("NAT ceiling status = %d, want 429; body=%s", natDenied.Code, natDenied.Body.String())
	}
	if got := natDenied.Header().Get("X-RateLimit-Limit"); got != "8" {
		t.Fatalf("NAT ceiling limit header = %q, want 8", got)
	}
	if got := natDenied.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("NAT ceiling remaining header = %q, want 0", got)
	}
}

func TestHACrossReplicaMCPStreamLeaseQuota(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	opts := api.HAOptions{
		Enabled:                true,
		MaxStreamsPerPrincipal: 2,
		StreamLeaseTTL:         300 * time.Millisecond,
		StreamRenewInterval:    30 * time.Millisecond,
	}
	tsA, authA := newHAMCPReplica(t, wrapped, clock, opts)
	tsB, _ := newHAMCPReplica(t, wrapped, clock, opts)
	_, token := haWireAPIKey(t, authA, "stream-quota")

	resp1, _, cancel1 := openHAWireStream(t, tsA.Client(), tsA.URL, token, "stream-1")
	resp2, _, cancel2 := openHAWireStream(t, tsA.Client(), tsA.URL, token, "stream-2")

	ctx, cancel3 := context.WithCancel(context.Background())
	req3, err := haWireStreamRequest(ctx, tsB.URL, token, "stream-3")
	if err != nil {
		t.Fatalf("build replica B stream request: %v", err)
	}
	resp3, err := tsB.Client().Do(req3)
	if err != nil {
		cancel3()
		t.Fatalf("replica B stream request: %v", err)
	}
	raw3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	cancel3()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("replica B third stream status = %d, want 429; body=%s", resp3.StatusCode, string(raw3))
	}
	if got := resp3.Header.Get("Retry-After"); got != "5" {
		t.Fatalf("replica B 429 Retry-After = %q, want 5", got)
	}
	var streamErr struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw3, &streamErr); err != nil {
		t.Fatalf("decode replica B 429 body %q: %v", string(raw3), err)
	}
	if streamErr.Error.Code != -32029 {
		t.Fatalf("replica B 429 error code = %d, want -32029", streamErr.Error.Code)
	}

	cancel1()
	resp1.Body.Close()
	waitHAWireSignal(t, wrapped.releaseCh, "stream-1 release")
	if got := wrapped.releaseCall.Load(); got < 1 {
		t.Fatalf("release call count = %d, want at least 1", got)
	}

	resp4, _, cancel4 := openHAWireStream(t, tsB.Client(), tsB.URL, token, "stream-4")
	cancel4()
	resp4.Body.Close()
	cancel2()
	resp2.Body.Close()
	waitHAWireSignal(t, wrapped.releaseCh, "stream-2 cleanup release")
	waitHAWireSignal(t, wrapped.releaseCh, "stream-4 cleanup release")
}

func TestHAMCPStreamLeaseRenewalKeepsStreamAlive(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 13, 30, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	opts := api.HAOptions{
		Enabled:                true,
		MaxStreamsPerPrincipal: 1,
		StreamLeaseTTL:         300 * time.Millisecond,
		StreamRenewInterval:    20 * time.Millisecond,
	}
	tsA, authA := newHAMCPReplica(t, wrapped, clock, opts)
	tsB, _ := newHAMCPReplica(t, wrapped, clock, opts)
	_, token := haWireAPIKey(t, authA, "stream-renew")

	resp, _, cancel := openHAWireStream(t, tsA.Client(), tsA.URL, token, "renew-1")
	waitHAWireSignal(t, wrapped.renewCh, "first lease renewal")
	waitHAWireSignal(t, wrapped.renewCh, "second lease renewal")
	if got := wrapped.releaseCall.Load(); got != 0 {
		t.Fatalf("release call count = %d, want 0 while stream is renewed", got)
	}

	ctx, cancelB := context.WithCancel(context.Background())
	reqB, err := haWireStreamRequest(ctx, tsB.URL, token, "renew-2")
	if err != nil {
		t.Fatalf("build replica B stream request: %v", err)
	}
	respB, err := tsB.Client().Do(reqB)
	if err != nil {
		cancelB()
		t.Fatalf("replica B stream request: %v", err)
	}
	_, _ = io.Copy(io.Discard, respB.Body)
	respB.Body.Close()
	cancelB()
	if respB.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("replica B stream status = %d, want 429 while lease renewed", respB.StatusCode)
	}

	cancel()
	resp.Body.Close()
	waitHAWireSignal(t, wrapped.releaseCh, "renewed stream release")

	resp2, _, cancel2 := openHAWireStream(t, tsB.Client(), tsB.URL, token, "renew-3")
	cancel2()
	resp2.Body.Close()
	waitHAWireSignal(t, wrapped.releaseCh, "reopened stream release")
}

func TestHAMCPStreamLeaseRenewalFailureCancelsStream(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	wrapped.setRenewErr(errors.New("injected renew failure"))
	opts := api.HAOptions{
		Enabled:                true,
		MaxStreamsPerPrincipal: 1,
		StreamLeaseTTL:         300 * time.Millisecond,
		StreamRenewInterval:    20 * time.Millisecond,
	}
	tsA, authA := newHAMCPReplica(t, wrapped, clock, opts)
	_, token := haWireAPIKey(t, authA, "stream-renew-fail")

	resp, reader, cancel := openHAWireStream(t, tsA.Client(), tsA.URL, token, "fail-1")
	endCh := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(io.Discard, reader)
		endCh <- copyErr
	}()
	waitHAWireSignal(t, wrapped.releaseCh, "failed-renewal stream release")
	select {
	case copyErr := <-endCh:
		if copyErr != nil {
			t.Fatalf("cancelled stream read error = %v, want nil EOF", copyErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled stream EOF")
	}
	if got := wrapped.releaseCall.Load(); got < 1 {
		t.Fatalf("release call count = %d, want at least 1", got)
	}
	if got := wrapped.renewCall.Load(); got < 1 {
		t.Fatalf("renew call count = %d, want at least 1", got)
	}
	cancel()
	resp.Body.Close()
}

func TestHACrossReplicaReplayNonce(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 14, 30, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	newServer := func() *api.Server {
		return api.NewServer(api.Options{
			Store:                  wrapped,
			Auth:                   auth.NewLocalAdminAuth(wrapped, "test-session-secret", false),
			Analyzer:               analyzer.New(nil),
			Now:                    clock.Now,
			DisableRateLimit:       true,
			DisableOutboxWorkers:   true,
			DisableAnalysisWorkers: true,
		})
	}
	srvA := newServer()
	srvB := newServer()
	ctx := context.Background()
	rawNonce := "raw-replay-nonce-value"
	ttl := 2 * time.Minute

	claimed, err := srvA.ClaimHAReplayNonce(ctx, "oauth-state", rawNonce, ttl)
	if err != nil || !claimed {
		t.Fatalf("replica A claim = %v, %v; want true, nil", claimed, err)
	}
	scope, hash := wrapped.lastClaimDetails()
	if scope != "oauth-state" {
		t.Fatalf("claim scope = %q, want oauth-state", scope)
	}
	sum := sha256.Sum256([]byte(rawNonce))
	wantHash := hex.EncodeToString(sum[:])
	if hash != wantHash {
		t.Fatalf("claim nonce hash = %q, want %q", hash, wantHash)
	}
	if hash == rawNonce || strings.Contains(hash, rawNonce) {
		t.Fatal("raw nonce was passed to the store instead of its hash")
	}

	claimed, err = srvB.ClaimHAReplayNonce(ctx, "oauth-state", rawNonce, ttl)
	if err != nil || claimed {
		t.Fatalf("replica B replay claim = %v, %v; want false, nil", claimed, err)
	}

	clock.Advance(ttl + time.Second)
	claimed, err = srvB.ClaimHAReplayNonce(ctx, "oauth-state", rawNonce, ttl)
	if err != nil || !claimed {
		t.Fatalf("replica B post-TTL claim = %v, %v; want true, nil", claimed, err)
	}

	if claimed, err := srvA.ClaimHAReplayNonce(ctx, " ", rawNonce, ttl); claimed || err == nil {
		t.Fatalf("blank scope claim = %v, %v; want false, error", claimed, err)
	}
	if claimed, err := srvA.ClaimHAReplayNonce(ctx, "oauth-state", " ", ttl); claimed || err == nil {
		t.Fatalf("blank nonce claim = %v, %v; want false, error", claimed, err)
	}
	if claimed, err := srvA.ClaimHAReplayNonce(ctx, "oauth-state", rawNonce, 0); claimed || err == nil {
		t.Fatalf("zero ttl claim = %v, %v; want false, error", claimed, err)
	}
	wrapped.setClaimErr(errors.New("injected claim failure"))
	if claimed, err := srvA.ClaimHAReplayNonce(ctx, "oauth-state", "another-nonce", ttl); claimed || err == nil {
		t.Fatalf("store error claim = %v, %v; want false, error", claimed, err)
	}
	wrapped.setClaimErr(nil)

	noStore := api.NewServer(api.Options{DisableRateLimit: true, DisableOutboxWorkers: true, DisableAnalysisWorkers: true})
	if claimed, err := noStore.ClaimHAReplayNonce(ctx, "oauth-state", rawNonce, ttl); claimed || err == nil {
		t.Fatalf("nil store claim = %v, %v; want false, error", claimed, err)
	}
}

func TestHAFailClosedOnStoreErrors(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	cfg := api.RateLimitConfig{
		Enabled: true,
		Public:  api.RateLimitTier{PerMinute: 2, Burst: 10},
	}
	wrapped.setAllowErr(errors.New("injected rate limit outage"))
	rateHandler, _ := newHARateLimitServer(t, wrapped, clock, cfg)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.RemoteAddr = "203.0.113.30:5000"
	rateHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("rate limit store error status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"error":"rate limit store unavailable"`) {
		t.Fatalf("rate limit store error body = %q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "injected") {
		t.Fatalf("rate limit error body leaked store error: %q", rec.Body.String())
	}

	wrapped.setAllowErr(nil)
	wrapped.setAcquireErr(errors.New("injected lease outage"))
	opts := api.HAOptions{Enabled: true, MaxStreamsPerPrincipal: 1, StreamLeaseTTL: time.Second, StreamRenewInterval: 100 * time.Millisecond}
	ts, a := newHAMCPReplica(t, wrapped, clock, opts)
	_, token := haWireAPIKey(t, a, "fail-closed-stream")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	streamReq, err := haWireStreamRequest(ctx, ts.URL, token, "fail-closed-1")
	if err != nil {
		t.Fatalf("build stream request: %v", err)
	}
	resp, err := ts.Client().Do(streamReq)
	if err != nil {
		t.Fatalf("stream acquire error request: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stream store error status = %d, want 503; body=%s", resp.StatusCode, string(raw))
	}
	if !strings.Contains(string(raw), "Event stream coordination unavailable") {
		t.Fatalf("stream store error body = %q", string(raw))
	}
	if strings.Contains(string(raw), "injected") {
		t.Fatalf("stream store error body leaked store error: %q", string(raw))
	}
}

func TestHADisabledModePassthrough(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 15, 30, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	a := auth.NewLocalAdminAuth(wrapped, "test-session-secret", false)
	cfg := api.RateLimitConfig{
		Enabled: true,
		Public:  api.RateLimitTier{PerMinute: 1, Burst: 1},
	}
	srv := api.NewServer(api.Options{
		Store:                  wrapped,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		Now:                    clock.Now,
		RateLimit:              &cfg,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	disabled := srv.HAHandler(api.HAOptions{Enabled: false, Now: clock.Now})
	do := func(h http.Handler) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.RemoteAddr = "203.0.113.40:5000"
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := do(disabled); rec.Code != http.StatusOK {
		t.Fatalf("disabled HA first status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(disabled); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("disabled HA second status = %d, want 429 from single-node limiter; body=%s", rec.Code, rec.Body.String())
	}
	if got := wrapped.allowCalls.Load(); got != 0 {
		t.Fatalf("disabled HA allow calls = %d, want 0", got)
	}
	if got := wrapped.acquireCall.Load(); got != 0 {
		t.Fatalf("disabled HA acquire calls = %d, want 0", got)
	}

	noStore := api.NewServer(api.Options{DisableRateLimit: true, DisableOutboxWorkers: true, DisableAnalysisWorkers: true})
	fallback := noStore.HAHandler(api.HAOptions{Enabled: true, Now: clock.Now})
	if rec := do(fallback); rec.Code != http.StatusOK {
		t.Fatalf("nil store HA fallback status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestHAMCPStreamMiddlewarePassesThroughNonStreamBodies(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	payload := `{"jsonrpc":"2.0","id":"req-1","method":"tools/list"}`
	var received string
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		received = string(raw)
		w.WriteHeader(http.StatusOK)
	})
	srv := api.NewServer(api.Options{
		Store:                  wrapped,
		Auth:                   auth.NewLocalAdminAuth(wrapped, "test-session-secret", false),
		Analyzer:               analyzer.New(nil),
		MCPHandler:             mcpHandler,
		Now:                    clock.Now,
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	h := srv.HAHandler(api.HAOptions{Enabled: true, Now: clock.Now})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("non-stream status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if received != payload {
		t.Fatalf("downstream body = %q, want %q", received, payload)
	}
	if got := wrapped.acquireCall.Load(); got != 0 {
		t.Fatalf("non-stream acquire calls = %d, want 0", got)
	}
}

func TestHAMCPStreamMiddlewarePathWorkspaceAndCanonicalSubject(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 13, 10, 0, 0, time.UTC)}
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	ctx := context.Background()
	srv, a := newHAMCPMiddlewareServer(t, wrapped, clock)
	user, err := a.SetupAdmin(ctx, models.DefaultWorkspaceID, "admin@example.com", "admin-password-123")
	if err != nil {
		t.Fatalf("setup admin: %v", err)
	}
	key1, raw1, err := a.CreateAPIKeyForUser(ctx, models.DefaultWorkspaceID, user.ID, "subject-key-1", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatalf("create first API key: %v", err)
	}
	key2, raw2, err := a.CreateAPIKeyForUser(ctx, models.DefaultWorkspaceID, user.ID, "subject-key-2", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatalf("create second API key: %v", err)
	}
	var nextCalls atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	mw := srv.HAMCPStreamMiddleware(next, api.HAOptions{Enabled: true, Now: clock.Now})
	do := func(target, body, token, session string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if session != "" {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session})
		}
		mw.ServeHTTP(rec, req)
		return rec
	}

	if rec := do("/mcp/events", haWireStreamBody(t, "sub-1", nil), raw1, ""); rec.Code != http.StatusOK {
		t.Fatalf("subpath stream status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	wantSubject := "user:" + user.ID
	acquires := wrapped.leaseAcquires()
	if len(acquires) != 1 {
		t.Fatalf("subpath lease acquires = %d, want 1", len(acquires))
	}
	if acquires[0].workspaceID != models.DefaultWorkspaceID || acquires[0].principalID != wantSubject {
		t.Fatalf("subpath lease = %+v, want workspace %s subject %s", acquires[0], models.DefaultWorkspaceID, wantSubject)
	}
	if acquires[0].principalID == "api_key:"+key1.ID {
		t.Fatalf("lease subject used API key ID %s instead of canonical user subject", key1.ID)
	}

	if rec := do("/mcp", haWireStreamBody(t, "sub-2", nil), raw2, ""); rec.Code != http.StatusOK {
		t.Fatalf("second token stream status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	acquires = wrapped.leaseAcquires()
	if len(acquires) != 2 {
		t.Fatalf("second token lease acquires = %d, want 2", len(acquires))
	}
	if acquires[1].workspaceID != models.DefaultWorkspaceID || acquires[1].principalID != wantSubject {
		t.Fatalf("second token lease = %+v, want workspace %s subject %s", acquires[1], models.DefaultWorkspaceID, wantSubject)
	}
	if acquires[0].principalID != acquires[1].principalID {
		t.Fatalf("canonical subjects differ across tokens: %q vs %q", acquires[0].principalID, acquires[1].principalID)
	}
	if acquires[1].principalID == "api_key:"+key2.ID {
		t.Fatalf("second lease subject used API key ID %s instead of canonical user subject", key2.ID)
	}

	if err := base.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other", Name: "Other", CreatedAt: clock.Now()}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	if err := base.EnsureSystemRoles(ctx, "ws_other"); err != nil {
		t.Fatalf("ensure other workspace roles: %v", err)
	}
	role, err := base.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleAdmin)
	if err != nil || role == nil {
		t.Fatalf("load other workspace admin role: %v", err)
	}
	if err := base.UpsertWorkspaceMember(ctx, "ws_other", user.ID, role.ID); err != nil {
		t.Fatalf("add user to other workspace: %v", err)
	}
	_, sessionToken, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "admin-password-123")
	if err != nil {
		t.Fatalf("login admin session: %v", err)
	}

	if rec := do("/mcp/events", haWireStreamBody(t, "ws-1", map[string]any{"workspace": "ws_other"}), "", sessionToken); rec.Code != http.StatusOK {
		t.Fatalf("workspace argument stream status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	acquires = wrapped.leaseAcquires()
	if len(acquires) != 3 {
		t.Fatalf("workspace argument lease acquires = %d, want 3", len(acquires))
	}
	if acquires[2].workspaceID != "ws_other" || acquires[2].principalID != wantSubject {
		t.Fatalf("workspace argument lease = %+v, want workspace ws_other subject %s", acquires[2], wantSubject)
	}

	if rec := do("/mcp/events", haWireStreamBody(t, "ws-3", map[string]any{"workspace": "ws_other"}), raw1, ""); rec.Code != http.StatusOK {
		t.Fatalf("forbidden workspace pass-through status = %d, want 200 from next; body=%s", rec.Code, rec.Body.String())
	}
	if got := len(wrapped.leaseAcquires()); got != 3 {
		t.Fatalf("forbidden workspace acquired leases = %d, want 3", got)
	}
	if got := nextCalls.Load(); got != 4 {
		t.Fatalf("next calls = %d, want 4", got)
	}
}

type haWireErrReader struct{}

func (haWireErrReader) Read([]byte) (int, error) {
	return 0, errors.New("injected body read failure")
}

func TestHAMCPStreamMiddlewareFailsClosedOnBodyErrors(t *testing.T) {
	clock := &haWireClock{now: time.Date(2026, 12, 31, 13, 20, 0, 0, time.UTC)}
	wrapped := newHAWireStore(openHAWireSQLite(t))
	srv, _ := newHAMCPMiddlewareServer(t, wrapped, clock)
	var nextCalls atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	mw := srv.HAMCPStreamMiddleware(next, api.HAOptions{Enabled: true, Now: clock.Now})
	check := func(t *testing.T, req *http.Request) {
		t.Helper()
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body error status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
		var payload struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Error   struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode body error response %q: %v", rec.Body.String(), err)
		}
		if payload.Error.Code != -32700 || payload.Error.Message != "Parse error" {
			t.Fatalf("body error payload = %+v, want parse error -32700", payload)
		}
		if strings.Contains(rec.Body.String(), "injected") {
			t.Fatalf("body error response leaked read error: %q", rec.Body.String())
		}
	}
	t.Run("read error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/mcp", haWireErrReader{})
		req.Header.Set("Content-Type", "application/json")
		check(t, req)
	})
	t.Run("oversized body", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":"big","method":"events/stream","params":{"name":"runtime.detected","arguments":{}}}` + strings.Repeat(" ", (1<<20)+1)
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		check(t, req)
	})
	if got := nextCalls.Load(); got != 0 {
		t.Fatalf("next calls after body errors = %d, want 0", got)
	}
	if got := len(wrapped.leaseAcquires()); got != 0 {
		t.Fatalf("leases acquired after body errors = %d, want 0", got)
	}
}

type haWireCountingTransport struct {
	base       http.RoundTripper
	tokenCalls *atomic.Int64
}

func (t haWireCountingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL != nil && req.URL.Path == "/token" {
		t.tokenCalls.Add(1)
	}
	return t.base.RoundTrip(req)
}

func TestHAOIDCReplayMiddlewareRejectsCrossReplicaReplay(t *testing.T) {
	clock := &haWireClock{now: time.Now().UTC()}
	wrapped := newHAWireStore(openHAWireSQLite(t))
	idp := newOIDCMockIdP(t, oidcTestClientID)
	var tokenCalls atomic.Int64
	idpClient := idp.httpClient()
	httpClient := &http.Client{
		Timeout:   idpClient.Timeout,
		Transport: haWireCountingTransport{base: idpClient.Transport, tokenCalls: &tokenCalls},
	}
	oidcConfig := auth.OIDCConfig{
		DisplayName:       "Acme SSO",
		IssuerURL:         idp.srv.URL,
		ClientID:          oidcTestClientID,
		ClientSecret:      oidcTestClientSecret,
		DefaultRole:       "member",
		AutoProvision:     true,
		AllowInsecureHTTP: true,
		HTTPClient:        httpClient,
	}
	newReplica := func() *httptest.Server {
		oidcClient, err := auth.NewOIDCClient(oidcConfig)
		if err != nil {
			t.Fatalf("create OIDC client: %v", err)
		}
		srv := api.NewServer(api.Options{
			Store:                  wrapped,
			Auth:                   auth.NewLocalAdminAuth(wrapped, "test-session-secret", false),
			Analyzer:               analyzer.New(nil),
			OIDC:                   oidcClient,
			Now:                    clock.Now,
			DisableRateLimit:       true,
			DisableOutboxWorkers:   true,
			DisableAnalysisWorkers: true,
		})
		ts := httptest.NewServer(srv.HAHandler(api.HAOptions{Enabled: true, Now: clock.Now}))
		t.Cleanup(ts.Close)
		return ts
	}
	replicaA := newReplica()
	replicaB := newReplica()
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	loginResp, loginBody := oauthGet(t, noRedirect, replicaA.URL+"/auth/oidc/login?return_to=%2Fafter-login")
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("oidc login status = %d, want 302; body=%s", loginResp.StatusCode, loginBody)
	}
	authURL := loginResp.Header.Get("Location")
	txCookie := ""
	for _, cookie := range loginResp.Cookies() {
		if cookie.Name == "vf_oidc_tx" {
			txCookie = cookie.Value
		}
	}
	if txCookie == "" {
		t.Fatal("oidc login did not set vf_oidc_tx cookie")
	}

	authorizeResp, authorizeBody := oauthGet(t, idp.browserClient(), authURL)
	if authorizeResp.StatusCode != http.StatusFound {
		t.Fatalf("idp authorize status = %d, want 302; body=%s", authorizeResp.StatusCode, authorizeBody)
	}
	callbackURL := authorizeResp.Header.Get("Location")
	if !strings.HasPrefix(callbackURL, replicaA.URL+"/auth/oidc/callback?") {
		t.Fatalf("idp callback URL = %q, want replica A callback", callbackURL)
	}

	callbackRespA, callbackBodyA := oidcRequestWithCookie(t, noRedirect, callbackURL, txCookie)
	if callbackRespA.StatusCode != http.StatusFound {
		t.Fatalf("replica A callback status = %d, want 302; body=%s", callbackRespA.StatusCode, callbackBodyA)
	}
	if got := oidcTestLocationPath(t, callbackRespA.Header.Get("Location")); got != "/after-login" {
		t.Fatalf("replica A callback location = %q, want /after-login", got)
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("token endpoint calls after replica A = %d, want 1", got)
	}

	replicaBCallback := replicaB.URL + strings.TrimPrefix(callbackURL, replicaA.URL)
	callbackRespB, callbackBodyB := oidcRequestWithCookie(t, noRedirect, replicaBCallback, txCookie)
	if callbackRespB.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replica B replay status = %d, want 401; body=%s", callbackRespB.StatusCode, callbackBodyB)
	}
	if !strings.Contains(callbackBodyB, "The sign-in request could not be verified. Start again.") {
		t.Fatalf("replica B replay body = %q, want replay rejection message", callbackBodyB)
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("token endpoint calls after replica B replay = %d, want 1", got)
	}
	clearedCookie := false
	for _, cookie := range callbackRespB.Cookies() {
		if cookie.Name == "vf_oidc_tx" && (cookie.MaxAge < 0 || cookie.Value == "") {
			clearedCookie = true
		}
	}
	if !clearedCookie {
		t.Fatal("replica B replay did not clear vf_oidc_tx cookie")
	}
	headReq, err := http.NewRequest(http.MethodHead, replicaBCallback, nil)
	if err != nil {
		t.Fatalf("new HEAD callback request: %v", err)
	}
	headReq.AddCookie(&http.Cookie{Name: "vf_oidc_tx", Value: txCookie})
	headResp, err := noRedirect.Do(headReq)
	if err != nil {
		t.Fatalf("replica B HEAD replay request: %v", err)
	}
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replica B HEAD replay status = %d, want 401", headResp.StatusCode)
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("token endpoint calls after replica B HEAD replay = %d, want 1", got)
	}

	if got := wrapped.claimCall.Load(); got < 3 {
		t.Fatalf("replay nonce claim calls = %d, want at least 3", got)
	}
	scope, _ := wrapped.lastClaimDetails()
	if scope != "oidc_tx" {
		t.Fatalf("replay nonce scope = %q, want oidc_tx", scope)
	}
}

func TestHARunStatePruner(t *testing.T) {
	base := openHAWireSQLite(t)
	wrapped := newHAWireStore(base)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		api.RunHAStatePruner(ctx, wrapped, time.Millisecond)
		close(done)
	}()
	waitHAWireSignal(t, wrapped.pruneCh, "HA state prune tick")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for HA state pruner to stop")
	}
	if got := wrapped.pruneCall.Load(); got < 1 {
		t.Fatalf("prune call count = %d, want at least 1", got)
	}
}
