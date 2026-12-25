package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

func newAdvisoryLoopServer(t *testing.T, baseURL string, client *http.Client, opts api.Options) (*api.Server, *testEnv) {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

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
	return server, &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
}

func TestRunAdvisoryReevalLoopStartupWarmup(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	cases := []struct {
		name string
		opts api.Options
	}{
		{name: "airgap", opts: api.Options{AirgapMode: true}},
		{name: "osv-network-disabled", opts: api.Options{DisableOSVNetwork: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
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

type offlineBundleServer struct {
	srv       *api.Server
	env       *testEnv
	osv       *analyzer.OSVClient
	feedCalls *atomic.Int64
}

func newOfflineBundleServer(t *testing.T, opts api.Options, offlineTriage bool) *offlineBundleServer {
	t.Helper()
	return newOfflineBundleServerWithStore(t, opts, offlineTriage, nil)
}

func newOfflineBundleServerWithStore(t *testing.T, opts api.Options, offlineTriage bool, wrap func(store.Store) store.Store) *offlineBundleServer {
	t.Helper()
	var feedCalls atomic.Int64
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feedCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i := range results {
				results[i] = map[string]any{"vulns": []any{}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/epss":
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(feed.Close)

	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	osvClient := analyzer.NewOSVClient(feed.URL, feed.Client())
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		OSV:         osvClient,
		HTTPClient:  feed.Client(),
		KEVURL:      feed.URL + "/kev.json",
		EPSSBaseURL: feed.URL + "/epss",
		OfflineOnly: offlineTriage,
	})
	if wrap != nil {
		opts.Store = wrap(st)
	} else {
		opts.Store = st
	}
	opts.Auth = a
	opts.Analyzer = analyzer.New(osvClient)
	opts.Triage = triage
	opts.Alerts = alerts.NewRouter(st, nil)
	opts.Wakeups = wakeups.NewDispatcher(st, a, nil)
	opts.BaseURL = "http://hub.test"
	opts.DisableRateLimit = true
	opts.OSVClient = osvClient
	opts.AllowHTTPBootstrap = true
	opts.DisableAnalysisWorkers = true
	server := api.NewServer(opts)

	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &offlineBundleServer{
		srv:       server,
		env:       &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a},
		osv:       osvClient,
		feedCalls: &feedCalls,
	}
}

func newBundleSigningKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	privPEM, _, _, err := analyzer.GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("generate bundle key: %v", err)
	}
	priv, err := analyzer.ParseBundlePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("parse bundle private key: %v", err)
	}
	return priv
}

func testOfflineBundleBytes(t *testing.T, advisories ...map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"generated_at": "2026-01-01T00:00:00Z",
		"advisories":   advisories,
		"kev_cves":     map[string]string{},
		"epss_scores":  map[string]any{},
	})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	return raw
}

func testOfflineBundleAdvisory(id, summary string) map[string]any {
	return map[string]any{
		"id":       id,
		"summary":  summary,
		"severity": "high",
		"affected_packages": []map[string]any{
			{"name": "openssl", "ecosystem": "Ubuntu:24.04", "introduced": "1.0.0", "fixed": "3.0.2"},
		},
	}
}

func writeSignedOfflineBundle(t *testing.T, priv *ecdsa.PrivateKey, bundlePath string, data []byte) []byte {
	t.Helper()
	return writeSignedOfflineBundleAt(t, priv, bundlePath, data, time.Now().UTC())
}

func writeSignedOfflineBundleAt(t *testing.T, priv *ecdsa.PrivateKey, bundlePath string, data []byte, signedAt time.Time) []byte {
	t.Helper()
	if err := os.WriteFile(bundlePath, data, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	sig, _, err := analyzer.SignOfflineBundleBytes(data, priv, signedAt)
	if err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	if err := os.WriteFile(analyzer.DefaultBundleSignaturePath(bundlePath), sig, 0o600); err != nil {
		t.Fatalf("write bundle signature: %v", err)
	}
	return sig
}

func offlineBundleHealth(t *testing.T, env *testEnv) map[string]any {
	t.Helper()
	var health map[string]any
	resp := env.request(http.MethodGet, "/api/v1/health", nil, "", &health)
	requireStatus(t, resp, http.StatusOK)
	return health
}

func assertHealthField(t *testing.T, health map[string]any, key string, want any) {
	t.Helper()
	if got := health[key]; got != want {
		t.Fatalf("health[%q] = %v (%T), want %v (%T)", key, got, got, want, want)
	}
}

func TestOfflineBundleSignedHotReloadRotationAirgap(t *testing.T) {
	t.Parallel()
	priv := newBundleSigningKey(t)
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	v1 := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundle(t, priv, bundlePath, v1)

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &priv.PublicKey,
	}, true)
	env := srv.env
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	srv.feedCalls.Store(0)
	var first models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &first)
	requireStatus(t, resp, http.StatusOK)
	if !first.OfflineBundleUsed {
		t.Fatal("initial refresh did not use offline bundle")
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after initial load = %+v, want airgap", adv)
	}
	if got := srv.feedCalls.Load(); got != 0 {
		t.Fatalf("initial airgap refresh made %d outbound call(s)", got)
	}
	if findingsHaveCVE(t, env, hostID, "CVE-2026-0002") {
		t.Fatal("findings unexpectedly included CVE-2026-0002 before bundle rotation")
	}

	v2 := testOfflineBundleBytes(t,
		testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"),
		testOfflineBundleAdvisory("CVE-2026-0002", "second vulnerability summary"),
	)
	writeSignedOfflineBundle(t, priv, bundlePath, v2)

	srv.feedCalls.Store(0)
	var second models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &second)
	requireStatus(t, resp, http.StatusOK)
	if !second.OfflineBundleUsed {
		t.Fatalf("rotation refresh result = %+v, want offline bundle used", second)
	}
	if got := srv.feedCalls.Load(); got != 0 {
		t.Fatalf("rotation refresh made %d outbound call(s)", got)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after rotation = %+v, want airgap", adv)
	}

	var triageResp models.TriageResponse
	resp = env.request(http.MethodPost, "/api/v1/triage", map[string]any{"cve_id": "CVE-2026-0002"}, "", &triageResp)
	requireStatus(t, resp, http.StatusOK)
	if triageResp.Advisory == nil || triageResp.Advisory.ID != "CVE-2026-0002" {
		t.Fatalf("triage after rotation = %+v", triageResp.Advisory)
	}
	if !findingsHaveCVE(t, env, hostID, "CVE-2026-0002") {
		t.Fatal("findings after rotation did not include CVE-2026-0002")
	}
}

func findingsHaveCVE(t *testing.T, env *testEnv, hostID, cveID string) bool {
	t.Helper()
	findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	for _, finding := range findings {
		for _, cve := range finding.CVEIDs {
			if strings.EqualFold(cve, cveID) {
				return true
			}
		}
	}
	return false
}

func TestOfflineBundleFailedReloadRetainsVerifiedBundleAndDegrades(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		airgap      bool
		offlineOnly bool
	}{
		{name: "airgap", airgap: true, offlineOnly: true},
		{name: "non-airgap-with-pubkey", airgap: false, offlineOnly: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			priv := newBundleSigningKey(t)
			dir := t.TempDir()
			bundlePath := filepath.Join(dir, "bundle.json")
			sigPath := analyzer.DefaultBundleSignaturePath(bundlePath)
			v1 := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
			v1Sig := writeSignedOfflineBundle(t, priv, bundlePath, v1)

			srv := newOfflineBundleServer(t, api.Options{
				AirgapMode:          tc.airgap,
				OfflineBundlePath:   bundlePath,
				OfflineBundlePubKey: &priv.PublicKey,
			}, tc.offlineOnly)
			env := srv.env
			env.setupAdmin()
			_, agentToken := env.enrollHost()
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)

			resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
			requireStatus(t, resp, http.StatusOK)
			if adv := srv.srv.AdvisoryHealth(); adv.Status == models.AdvisoryStatusDegraded {
				t.Fatalf("AdvisoryHealth after valid load = %+v, want not degraded", adv)
			}

			tampered := bytes.ReplaceAll(v1, []byte("first vulnerability summary"), []byte("other vulnerability summary"))
			if len(tampered) != len(v1) || bytes.Equal(tampered, v1) {
				t.Fatalf("tampered bundle must be a same-size content change")
			}
			if err := os.WriteFile(bundlePath, tampered, 0o600); err != nil {
				t.Fatalf("write tampered bundle: %v", err)
			}

			srv.feedCalls.Store(0)
			if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err == nil {
				t.Fatal("ReevaluateWorkspace with tampered bundle succeeded, want error")
			}
			if got := srv.feedCalls.Load(); got != 0 {
				t.Fatalf("tampered reload made %d outbound call(s)", got)
			}
			if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
				t.Fatalf("AdvisoryHealth after tampered reload = %+v, want degraded with error", adv)
			}
			assertRetainedAdvisory(t, srv, "CVE-2026-0001", "first vulnerability summary")

			if err := os.WriteFile(bundlePath, v1, 0o600); err != nil {
				t.Fatalf("restore bundle content: %v", err)
			}
			if err := os.Remove(sigPath); err != nil {
				t.Fatalf("remove signature: %v", err)
			}
			srv.feedCalls.Store(0)
			resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
			requireStatus(t, resp, http.StatusInternalServerError)
			if got := srv.feedCalls.Load(); got != 0 {
				t.Fatalf("missing signature reload made %d outbound call(s)", got)
			}
			if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
				t.Fatalf("AdvisoryHealth after missing signature = %+v, want degraded with error", adv)
			}
			assertRetainedAdvisory(t, srv, "CVE-2026-0001", "first vulnerability summary")

			if err := os.WriteFile(sigPath, v1Sig, 0o600); err != nil {
				t.Fatalf("restore signature: %v", err)
			}
			srv.feedCalls.Store(0)
			resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
			requireStatus(t, resp, http.StatusOK)
			adv := srv.srv.AdvisoryHealth()
			if adv.Status == models.AdvisoryStatusDegraded || adv.LastError != "" {
				t.Fatalf("AdvisoryHealth after restore = %+v, want degraded cleared", adv)
			}
			if tc.airgap {
				if adv.Status != models.AdvisoryStatusAirgap {
					t.Fatalf("AdvisoryHealth after airgap restore = %+v, want airgap", adv)
				}
				if got := srv.feedCalls.Load(); got != 0 {
					t.Fatalf("airgap restore made %d outbound call(s)", got)
				}
			}
		})
	}
}

func assertRetainedAdvisory(t *testing.T, srv *offlineBundleServer, cveID, wantSummary string) {
	t.Helper()
	var triageResp models.TriageResponse
	resp := srv.env.request(http.MethodPost, "/api/v1/triage", map[string]any{"cve_id": cveID}, "", &triageResp)
	requireStatus(t, resp, http.StatusOK)
	if triageResp.Advisory == nil || triageResp.Advisory.ID != cveID || triageResp.Advisory.Summary != wantSummary {
		t.Fatalf("triage advisory = %+v, want retained %s with summary %q", triageResp.Advisory, cveID, wantSummary)
	}
	advisory, err := srv.osv.GetAdvisory(context.Background(), cveID)
	if err != nil {
		t.Fatalf("OSV GetAdvisory after failed reload: %v", err)
	}
	if advisory == nil || advisory.Summary != wantSummary {
		t.Fatalf("OSV advisory = %+v, want retained summary %q", advisory, wantSummary)
	}
}

func TestOfflineBundleAirgapWithoutPublicKeyFailsClosed(t *testing.T) {
	t.Parallel()
	priv := newBundleSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	writeSignedOfflineBundle(t, priv, bundlePath, testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary")))

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:        true,
		OfflineBundlePath: bundlePath,
	}, true)
	env := srv.env
	env.setupAdmin()
	_, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	srv.feedCalls.Store(0)
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err == nil {
		t.Fatal("ReevaluateWorkspace without public key succeeded, want fail-closed error")
	}
	if got := srv.feedCalls.Load(); got != 0 {
		t.Fatalf("airgap reload without public key made %d outbound call(s)", got)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
		t.Fatalf("AdvisoryHealth without public key = %+v, want degraded with error", adv)
	}

	srv.feedCalls.Store(0)
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, resp, http.StatusInternalServerError)
	if got := srv.feedCalls.Load(); got != 0 {
		t.Fatalf("refresh without public key made %d outbound call(s)", got)
	}
}

type gatedHostsStore struct {
	store.Store
	workspaceID string
	entered     chan struct{}
	release     chan struct{}
	once        sync.Once
}

func (g *gatedHostsStore) ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error) {
	if workspaceID == g.workspaceID {
		g.once.Do(func() { close(g.entered) })
		select {
		case <-g.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return g.Store.ListHostsPage(ctx, workspaceID, afterHostID, limit)
}

func TestConcurrentRefreshDoesNotEraseBundleDegradedHealth(t *testing.T) {
	t.Parallel()
	priv := newBundleSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	v1 := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundle(t, priv, bundlePath, v1)

	const slowWorkspace = "ws-slow-refresh"
	var gated *gatedHostsStore
	srv := newOfflineBundleServerWithStore(t, api.Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &priv.PublicKey,
	}, true, func(st store.Store) store.Store {
		gated = &gatedHostsStore{
			Store:       st,
			workspaceID: slowWorkspace,
			entered:     make(chan struct{}),
			release:     make(chan struct{}),
		}
		return gated
	})
	env := srv.env
	env.setupAdmin()
	if err := env.store.EnsureWorkspace(context.Background(), models.Workspace{ID: slowWorkspace, Name: "Slow Refresh"}); err != nil {
		t.Fatalf("ensure slow workspace: %v", err)
	}

	aDone := make(chan error, 1)
	go func() {
		_, err := srv.srv.ReevaluateWorkspace(context.Background(), slowWorkspace)
		aDone <- err
	}()
	select {
	case <-gated.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("slow workspace refresh did not reach host re-evaluation")
	}

	tampered := bytes.ReplaceAll(v1, []byte("first vulnerability summary"), []byte("other vulnerability summary"))
	if len(tampered) != len(v1) || bytes.Equal(tampered, v1) {
		t.Fatal("tampered bundle must be a same-size content change")
	}
	if err := os.WriteFile(bundlePath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered bundle: %v", err)
	}
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err == nil {
		t.Fatal("refresh with tampered bundle succeeded, want error")
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
		t.Fatalf("AdvisoryHealth after tampered reload = %+v, want degraded with error", adv)
	}

	close(gated.release)
	select {
	case err := <-aDone:
		if err != nil {
			t.Fatalf("slow workspace refresh finished with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow workspace refresh did not finish")
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
		t.Fatalf("AdvisoryHealth after earlier refresh finished = %+v, want degraded preserved", adv)
	}

	writeSignedOfflineBundle(t, priv, bundlePath, v1)
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("refresh after restoring valid signed bundle: %v", err)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after valid bundle verification = %+v, want airgap cleared", adv)
	}
}

func TestFailedBundleReloadDoesNotStampAdvisoryDegraded(t *testing.T) {
	t.Parallel()
	priv := newBundleSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	v1 := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundle(t, priv, bundlePath, v1)

	const workspaceA = "ws-bundle-a"
	const workspaceB = "ws-bundle-b"
	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &priv.PublicKey,
	}, true)
	env := srv.env
	env.setupAdmin()
	for _, id := range []string{workspaceA, workspaceB} {
		if err := env.store.EnsureWorkspace(context.Background(), models.Workspace{ID: id, Name: id}); err != nil {
			t.Fatalf("ensure workspace %s: %v", id, err)
		}
	}

	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), workspaceA); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after valid load = %+v, want airgap", adv)
	}

	tampered := bytes.ReplaceAll(v1, []byte("first vulnerability summary"), []byte("other vulnerability summary"))
	if len(tampered) != len(v1) || bytes.Equal(tampered, v1) {
		t.Fatal("tampered bundle must be a same-size content change")
	}
	if err := os.WriteFile(bundlePath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered bundle: %v", err)
	}
	if _, err := srv.srv.ReevaluateAllWorkspaces(context.Background()); err == nil {
		t.Fatal("ReevaluateAllWorkspaces with tampered bundle succeeded, want error")
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
		t.Fatalf("AdvisoryHealth after tampered reload = %+v, want degraded with error", adv)
	}

	writeSignedOfflineBundle(t, priv, bundlePath, v1)
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), workspaceB); err != nil {
		t.Fatalf("refresh in workspace B after repair: %v", err)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after workspace B recovery = %+v, want airgap cleared", adv)
	}

	if err := os.WriteFile(bundlePath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered bundle: %v", err)
	}
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), workspaceA); err == nil {
		t.Fatal("ReevaluateWorkspace in workspace A with tampered bundle succeeded, want error")
	}
	writeSignedOfflineBundle(t, priv, bundlePath, v1)
	if _, err := srv.srv.ReevaluateAllWorkspaces(context.Background()); err != nil {
		t.Fatalf("ReevaluateAllWorkspaces after repair: %v", err)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after full recovery = %+v, want airgap cleared", adv)
	}
}

func TestOfflineBundleUnchangedSkipsReparseAndCatchesDeletedSig(t *testing.T) {
	t.Parallel()
	priv := newBundleSigningKey(t)
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	sigPath := analyzer.DefaultBundleSignaturePath(bundlePath)
	bundleData := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	sig := writeSignedOfflineBundle(t, priv, bundlePath, bundleData)

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &priv.PublicKey,
	}, true)
	env := srv.env
	env.setupAdmin()
	_, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var first models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &first)
	requireStatus(t, resp, http.StatusOK)
	if !first.OfflineBundleUsed {
		t.Fatal("initial refresh did not use offline bundle")
	}

	srv.feedCalls.Store(0)
	var unchanged models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &unchanged)
	requireStatus(t, resp, http.StatusOK)
	if !unchanged.OfflineBundleUsed {
		t.Fatal("unchanged refresh did not report offline bundle used")
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after unchanged refresh = %+v, want airgap", adv)
	}
	if got := srv.feedCalls.Load(); got != 0 {
		t.Fatalf("unchanged signed refresh made %d outbound call(s)", got)
	}

	if err := os.Remove(sigPath); err != nil {
		t.Fatalf("remove signature: %v", err)
	}
	srv.feedCalls.Store(0)
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, resp, http.StatusInternalServerError)
	if got := srv.feedCalls.Load(); got != 0 {
		t.Fatalf("deleted signature refresh made %d outbound call(s)", got)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
		t.Fatalf("AdvisoryHealth after deleted signature = %+v, want degraded", adv)
	}

	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		t.Fatalf("restore signature: %v", err)
	}
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap {
		t.Fatalf("AdvisoryHealth after signature restore = %+v, want airgap", adv)
	}
}

func TestOfflineBundleKeyringRotationLiveReload(t *testing.T) {
	t.Parallel()
	keyA := newBundleSigningKey(t)
	keyB := newBundleSigningKey(t)
	keyring, err := analyzer.NewBundleKeyring(&keyA.PublicKey, &keyB.PublicKey)
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}
	keyIDA, err := analyzer.BundleKeyID(&keyA.PublicKey)
	if err != nil {
		t.Fatalf("key A id: %v", err)
	}
	keyIDB, err := analyzer.BundleKeyID(&keyB.PublicKey)
	if err != nil {
		t.Fatalf("key B id: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAtA := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	signedAtB := signedAtA.Add(2 * time.Hour)
	const maxAge = 24 * time.Hour
	now := signedAtA.Add(30 * time.Minute)
	v1 := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundleAt(t, keyA, bundlePath, v1, signedAtA)

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:           true,
		OfflineBundlePath:    bundlePath,
		OfflineBundleKeyring: keyring,
		OfflineBundleMaxAge:  maxAge,
		Now:                  func() time.Time { return now },
	}, true)
	env := srv.env
	env.setupAdmin()

	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	health := offlineBundleHealth(t, env)
	assertHealthField(t, health, "offline_bundle_verified", true)
	assertHealthField(t, health, "offline_bundle_key_id", keyIDA)
	assertHealthField(t, health, "offline_bundle_signed_at", signedAtA.Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expires_at", signedAtA.Add(maxAge).Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expired", false)

	v2 := testOfflineBundleBytes(t,
		testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"),
		testOfflineBundleAdvisory("CVE-2026-0002", "second vulnerability summary"),
	)
	writeSignedOfflineBundleAt(t, keyB, bundlePath, v2, signedAtB)
	now = signedAtB.Add(15 * time.Minute)
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("rotation refresh: %v", err)
	}
	health = offlineBundleHealth(t, env)
	assertHealthField(t, health, "offline_bundle_verified", true)
	assertHealthField(t, health, "offline_bundle_key_id", keyIDB)
	assertHealthField(t, health, "offline_bundle_signed_at", signedAtB.Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expires_at", signedAtB.Add(maxAge).Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expired", false)
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after rotation = %+v, want airgap", adv)
	}
	assertRetainedAdvisory(t, srv, "CVE-2026-0002", "second vulnerability summary")
}

func TestOfflineBundleSameDigestResignRefreshesMetadata(t *testing.T) {
	t.Parallel()
	keyA := newBundleSigningKey(t)
	keyB := newBundleSigningKey(t)
	keyring, err := analyzer.NewBundleKeyring(&keyA.PublicKey, &keyB.PublicKey)
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}
	keyIDB, err := analyzer.BundleKeyID(&keyB.PublicKey)
	if err != nil {
		t.Fatalf("key B id: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAtA := time.Date(2026, 4, 1, 8, 0, 0, 0, time.UTC)
	signedAtB := signedAtA.Add(2 * time.Hour)
	const maxAge = 6 * time.Hour
	now := signedAtA.Add(time.Hour)
	bundleData := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundleAt(t, keyA, bundlePath, bundleData, signedAtA)

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:           true,
		OfflineBundlePath:    bundlePath,
		OfflineBundleKeyring: keyring,
		OfflineBundleMaxAge:  maxAge,
		Now:                  func() time.Time { return now },
	}, true)
	env := srv.env
	env.setupAdmin()
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}

	now = signedAtB.Add(5 * time.Minute)
	writeSignedOfflineBundleAt(t, keyB, bundlePath, bundleData, signedAtB)
	res, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("same-digest refresh: %v", err)
	}
	if !res.OfflineBundleUsed {
		t.Fatalf("same-digest refresh result = %+v, want offline bundle used", res)
	}
	health := offlineBundleHealth(t, env)
	assertHealthField(t, health, "offline_bundle_verified", true)
	assertHealthField(t, health, "offline_bundle_key_id", keyIDB)
	assertHealthField(t, health, "offline_bundle_signed_at", signedAtB.Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expires_at", signedAtB.Add(maxAge).Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expired", false)

	now = signedAtA.Add(maxAge + time.Hour)
	health = offlineBundleHealth(t, env)
	assertHealthField(t, health, "offline_bundle_expired", false)
	assertHealthField(t, health, "offline_bundle_signed_at", signedAtB.Format(time.RFC3339))
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after original expiry = %+v, want airgap", adv)
	}
}

func TestOfflineBundleExpiredReloadWithUnchangedDigestPreservesRetained(t *testing.T) {
	t.Parallel()
	key := newBundleSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	const maxAge = 2 * time.Hour
	now := signedAt.Add(30 * time.Minute)
	bundleData := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundleAt(t, key, bundlePath, bundleData, signedAt)

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &key.PublicKey,
		OfflineBundleMaxAge: maxAge,
		Now:                 func() time.Time { return now },
	}, true)
	env := srv.env
	env.setupAdmin()
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}

	writeSignedOfflineBundleAt(t, key, bundlePath, bundleData, signedAt.Add(-3*time.Hour))
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err == nil {
		t.Fatal("reload with expired signature succeeded, want error")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("reload error = %v, want expiry failure", err)
	}
	health := offlineBundleHealth(t, env)
	assertHealthField(t, health, "offline_bundle_verified", true)
	assertHealthField(t, health, "offline_bundle_signed_at", signedAt.Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expires_at", signedAt.Add(maxAge).Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expired", false)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusDegraded)
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
		t.Fatalf("AdvisoryHealth after failed reload = %+v, want degraded with error", adv)
	}
	assertRetainedAdvisory(t, srv, "CVE-2026-0001", "first vulnerability summary")

	writeSignedOfflineBundleAt(t, key, bundlePath, bundleData, signedAt)
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("restore refresh: %v", err)
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after restore = %+v, want airgap", adv)
	}
}

func TestOfflineBundleExpiryDegradesHealthAndReloadRecovers(t *testing.T) {
	t.Parallel()
	key := newBundleSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	now := signedAt.Add(10 * time.Minute)
	v1 := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundleAt(t, key, bundlePath, v1, signedAt)

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &key.PublicKey,
		OfflineBundleMaxAge: maxAge,
		Now:                 func() time.Time { return now },
	}, true)
	env := srv.env
	env.setupAdmin()
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	health := offlineBundleHealth(t, env)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusAirgap)
	assertHealthField(t, health, "offline_bundle_expired", false)

	now = signedAt.Add(maxAge + time.Minute)
	adv := srv.srv.AdvisoryHealth()
	if adv.Status != models.AdvisoryStatusDegraded || !strings.Contains(adv.LastError, "expired") {
		t.Fatalf("AdvisoryHealth with expired bundle = %+v, want degraded expiry", adv)
	}
	health = offlineBundleHealth(t, env)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusDegraded)
	assertHealthField(t, health, "offline_bundle_expired", true)
	assertHealthField(t, health, "offline_bundle_verified", true)
	assertHealthField(t, health, "offline_bundle_signed_at", signedAt.Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expires_at", signedAt.Add(maxAge).Format(time.RFC3339))

	freshAt := now
	v2 := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0002", "second vulnerability summary"))
	writeSignedOfflineBundleAt(t, key, bundlePath, v2, freshAt)
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("fresh refresh: %v", err)
	}
	adv = srv.srv.AdvisoryHealth()
	if adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after recovery = %+v, want airgap", adv)
	}
	health = offlineBundleHealth(t, env)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusAirgap)
	assertHealthField(t, health, "offline_bundle_expired", false)
	assertHealthField(t, health, "offline_bundle_verified", true)
	assertHealthField(t, health, "offline_bundle_signed_at", freshAt.Format(time.RFC3339))
	assertHealthField(t, health, "offline_bundle_expires_at", freshAt.Add(maxAge).Format(time.RFC3339))
	assertRetainedAdvisory(t, srv, "CVE-2026-0002", "second vulnerability summary")
}

func TestOfflineBundleExpiryDegradesHealthWithDisabledOSVNetwork(t *testing.T) {
	t.Parallel()
	key := newBundleSigningKey(t)
	signedAt := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	now := signedAt.Add(15 * time.Minute)

	srv := newOfflineBundleServer(t, api.Options{
		DisableOSVNetwork:     true,
		OfflineBundlePath:     filepath.Join(t.TempDir(), "bundle.json"),
		OfflineBundlePubKey:   &key.PublicKey,
		OfflineBundleMaxAge:   maxAge,
		OfflineBundleSHA256:   "sha256:static",
		OfflineBundleVerified: true,
		OfflineBundleSignedAt: signedAt,
		Now:                   func() time.Time { return now },
	}, true)
	env := srv.env
	env.setupAdmin()

	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusFresh {
		t.Fatalf("AdvisoryHealth before expiry = %+v, want fresh", adv)
	}
	health := offlineBundleHealth(t, env)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusFresh)
	assertHealthField(t, health, "offline_bundle_expired", false)

	now = signedAt.Add(maxAge + time.Minute)
	adv := srv.srv.AdvisoryHealth()
	if adv.Status != models.AdvisoryStatusDegraded || !strings.Contains(adv.LastError, "expired") {
		t.Fatalf("AdvisoryHealth with expired bundle = %+v, want degraded expiry", adv)
	}
	health = offlineBundleHealth(t, env)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusDegraded)
	assertHealthField(t, health, "offline_bundle_expired", true)
	assertHealthField(t, health, "offline_bundle_verified", true)
}

func TestEvaluateHealthUsesConsistentBundleSnapshot(t *testing.T) {
	t.Parallel()
	key := newBundleSigningKey(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	bundleData := testOfflineBundleBytes(t, testOfflineBundleAdvisory("CVE-2026-0001", "first vulnerability summary"))
	writeSignedOfflineBundleAt(t, key, bundlePath, bundleData, signedAt)

	var (
		mu    sync.Mutex
		nowFn = func() time.Time { return signedAt.Add(10 * time.Minute) }
	)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return nowFn()
	}
	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &key.PublicKey,
		OfflineBundleMaxAge: maxAge,
		Now:                 getNow,
	}, true)
	env := srv.env
	env.setupAdmin()
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}

	var calls atomic.Int64
	arm := func(firstPreExpiry bool) {
		calls.Store(0)
		mu.Lock()
		defer mu.Unlock()
		if firstPreExpiry {
			nowFn = func() time.Time {
				if calls.Add(1) == 1 {
					return signedAt.Add(10 * time.Minute)
				}
				return signedAt.Add(maxAge + time.Minute)
			}
			return
		}
		nowFn = func() time.Time {
			calls.Add(1)
			return signedAt.Add(maxAge + time.Minute)
		}
	}

	arm(true)
	health := offlineBundleHealth(t, env)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusAirgap)
	assertHealthField(t, health, "offline_bundle_expired", false)

	arm(false)
	health = offlineBundleHealth(t, env)
	assertHealthField(t, health, "advisory_status", models.AdvisoryStatusDegraded)
	assertHealthField(t, health, "offline_bundle_expired", true)
}

func TestOfflineBundlePathOnlyKeyringPinnedAtServerInit(t *testing.T) {
	t.Parallel()
	privAPEM, pubAPEM, _, err := analyzer.GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("GenerateBundleKeyPair A: %v", err)
	}
	privA, err := analyzer.ParseBundlePrivateKeyPEM(privAPEM)
	if err != nil {
		t.Fatalf("ParseBundlePrivateKeyPEM A: %v", err)
	}
	privBPEM, pubBPEM, _, err := analyzer.GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("GenerateBundleKeyPair B: %v", err)
	}
	privB, err := analyzer.ParseBundlePrivateKeyPEM(privBPEM)
	if err != nil {
		t.Fatalf("ParseBundlePrivateKeyPEM B: %v", err)
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "bundle.pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(keyPath, pubAPEM, 0o600); err != nil {
		t.Fatalf("write key A: %v", err)
	}
	writeSignedOfflineBundle(t, privA, bundlePath, []byte(`{"advisories":[],"kev_cves":["CVE-2026-8001"]}`))

	srv := newOfflineBundleServer(t, api.Options{
		AirgapMode:              true,
		DisableOSVNetwork:       true,
		OfflineBundlePath:       bundlePath,
		OfflineBundlePubKeyPath: keyPath,
	}, true)
	srv.env.setupAdmin()
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}

	// Mutating the key file on disk must not replace the startup-pinned keyring.
	if err := os.WriteFile(keyPath, pubBPEM, 0o600); err != nil {
		t.Fatalf("overwrite key file with B: %v", err)
	}
	writeSignedOfflineBundle(t, privB, bundlePath, []byte(`{"advisories":[],"kev_cves":["CVE-2026-8002"]}`))
	if _, err := srv.srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err == nil {
		t.Fatalf("expected refresh signed by unpinned key B to fail")
	}
	if adv := srv.srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded {
		t.Fatalf("AdvisoryHealth after unpinned key reload = %+v, want degraded", adv)
	}
}
