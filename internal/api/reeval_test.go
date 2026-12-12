package api_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

func newAdvisoryLoopServer(t *testing.T, baseURL string, client *http.Client, opts api.Options) (*api.Server, *testEnv) {
	t.Helper()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	osvClient := analyzer.NewOSVClient(baseURL, client)
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		OSV:         osvClient,
		HTTPClient:  client,
		KEVURL:      baseURL + "/kev.json",
		EPSSBaseURL: baseURL + "/epss",
	})
	opts.Store = st
	opts.Auth = a
	opts.Analyzer = analyzer.New(osvClient)
	opts.Triage = triage
	opts.Alerts = alerts.NewRouter(st, nil)
	opts.Wakeups = wakeups.NewDispatcher(st, a, nil)
	opts.BaseURL = "http://hub.test"
	opts.DisableRateLimit = true
	opts.OSVClient = osvClient
	opts.AllowHTTPBootstrap = true
	server := api.NewServer(opts)

	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return server, &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st}
}

func TestRunAdvisoryReevalLoopStartupWarmup(t *testing.T) {
	fx := newAdvisoryFixture(t)
	fx.setVulns("openssl", advisoryVuln("CVE-2026-1001"))

	var kevCalls, osvCalls, epssCalls atomic.Int64
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			kevCalls.Add(1)
		case "/v1/querybatch":
			osvCalls.Add(1)
		case "/epss":
			epssCalls.Add(1)
		}
		fx.handle(w, r)
	}))
	t.Cleanup(feed.Close)

	srv, env := newAdvisoryLoopServer(t, feed.URL, feed.Client(), api.Options{AdvisoryRefreshInterval: time.Hour})
	env.setupAdmin()
	_, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	// Ignore feed traffic caused by ingest; only the startup pass should be observed.
	kevCalls.Store(0)
	osvCalls.Store(0)
	epssCalls.Store(0)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		srv.RunAdvisoryReevalLoop(ctx)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if kevCalls.Load() > 0 && osvCalls.Load() > 0 && epssCalls.Load() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if kevCalls.Load() == 0 {
		t.Fatal("startup warmup did not refresh KEV within 2s")
	}
	if osvCalls.Load() == 0 {
		t.Fatal("startup warmup did not refresh OSV within 2s")
	}
	if epssCalls.Load() == 0 {
		t.Fatal("startup warmup did not query EPSS within 2s")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("advisory loop did not exit after context cancellation")
	}
}

func TestRunAdvisoryReevalLoopSkipsWarmupOfflineModes(t *testing.T) {
	cases := []struct {
		name string
		opts api.Options
	}{
		{name: "demo", opts: api.Options{DemoMode: true}},
		{name: "airgap", opts: api.Options{AirgapMode: true}},
		{name: "osv-network-disabled", opts: api.Options{DisableOSVNetwork: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				http.NotFound(w, r)
			}))
			t.Cleanup(feed.Close)

			tc.opts.AdvisoryRefreshInterval = time.Hour
			srv, env := newAdvisoryLoopServer(t, feed.URL, feed.Client(), tc.opts)
			env.setupAdmin()
			_, agentToken := env.enrollHost()
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)
			calls.Store(0)

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				srv.RunAdvisoryReevalLoop(ctx)
				close(done)
			}()

			time.Sleep(300 * time.Millisecond)
			if got := calls.Load(); got != 0 {
				t.Fatalf("startup warmup made %d outbound call(s) in %s mode", got, tc.name)
			}

			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("advisory loop did not exit after context cancellation")
			}
		})
	}
}
