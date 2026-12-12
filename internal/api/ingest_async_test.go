package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type gatedOSV struct {
	started     chan struct{}
	release     chan struct{}
	startedOnce sync.Once
	releaseOnce sync.Once
}

func newGatedOSV() *gatedOSV {
	return &gatedOSV{started: make(chan struct{}), release: make(chan struct{})}
}

func (g *gatedOSV) QueryBatch(ctx context.Context, _ []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	g.startedOnce.Do(func() { close(g.started) })
	select {
	case <-g.release:
		return map[string][]analyzer.Vulnerability{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *gatedOSV) close() {
	g.releaseOnce.Do(func() { close(g.release) })
}

// firstQueryGate blocks only the first OSV query so a second snapshot can finish first.
type firstQueryGate struct {
	started     chan struct{}
	release     chan struct{}
	startedOnce sync.Once
	releaseOnce sync.Once
	mu          sync.Mutex
	calls       int
}

func newFirstQueryGate() *firstQueryGate {
	return &firstQueryGate{started: make(chan struct{}), release: make(chan struct{})}
}

func (g *firstQueryGate) QueryBatch(ctx context.Context, _ []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	g.mu.Lock()
	g.calls++
	first := g.calls == 1
	g.mu.Unlock()
	if !first {
		return map[string][]analyzer.Vulnerability{}, nil
	}
	g.startedOnce.Do(func() { close(g.started) })
	select {
	case <-g.release:
		return map[string][]analyzer.Vulnerability{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *firstQueryGate) close() {
	g.releaseOnce.Do(func() { close(g.release) })
}

func newAsyncTestEnv(t *testing.T, an *analyzer.Analyzer) (*testEnv, *api.Server) {
	t.Helper()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           an,
		BaseURL:            "http://hub.test",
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
		t:      t,
		server: ts,
		client: &http.Client{Jar: jar},
		store:  st,
	}, server
}

func asyncSnapshotFacts() models.SnapshotFacts {
	facts := testSnapshotFacts()
	facts.Packages = []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"},
	}
	return facts
}

func cleanAsyncSnapshotFacts() models.SnapshotFacts {
	facts := testSnapshotFacts()
	facts.Ports = nil
	facts.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}}
	facts.SSH = models.SSHConfig{Present: false}
	facts.Docker = models.DockerPosture{}
	facts.Packages = nil
	facts.ContainerPackages = nil
	facts.TLSCerts = nil
	return facts
}

func TestAsyncSnapshotStaleAnalysisDoesNotOverwriteNewer(t *testing.T) {
	gate := newFirstQueryGate()
	env, server := newAsyncTestEnv(t, analyzer.New(gate))
	t.Cleanup(gate.close)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	var stale struct {
		SnapshotID string `json:"snapshot_id"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{
		"facts": asyncSnapshotFacts(),
	}, agentToken, &stale)
	requireStatus(t, resp, http.StatusAccepted)

	select {
	case <-gate.started:
	case <-time.After(5 * time.Second):
		t.Fatal("stale snapshot analysis never reached the gated OSV query")
	}

	var fresh struct {
		SnapshotID string `json:"snapshot_id"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{
		"facts": cleanAsyncSnapshotFacts(),
	}, agentToken, &fresh)
	requireStatus(t, resp, http.StatusAccepted)
	if stale.SnapshotID == "" || fresh.SnapshotID == "" || stale.SnapshotID == fresh.SnapshotID {
		t.Fatalf("unexpected snapshot ids: stale=%q fresh=%q", stale.SnapshotID, fresh.SnapshotID)
	}

	deadline := time.Now().Add(10 * time.Second)
	for server.HostAnalysisStatus(models.DefaultWorkspaceID, hostID) != "complete" {
		if time.Now().After(deadline) {
			t.Fatalf("newer snapshot analysis did not complete; status = %q", server.HostAnalysisStatus(models.DefaultWorkspaceID, hostID))
		}
		time.Sleep(10 * time.Millisecond)
	}

	gate.close()
	server.WaitBackground()

	host, err := env.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host: %v", err)
	}
	if host.LatestSnapshotID != fresh.SnapshotID {
		t.Fatalf("latest snapshot = %q, want newer %q", host.LatestSnapshotID, fresh.SnapshotID)
	}
	if host.PostureScore != 100 {
		t.Fatalf("posture score = %d, want 100 after stale analysis was discarded", host.PostureScore)
	}
	findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("stale snapshot persisted %d findings, want 0", len(findings))
	}
}

func TestAsyncSnapshotIngestTracksPendingAnalysis(t *testing.T) {
	gate := newGatedOSV()
	env, server := newAsyncTestEnv(t, analyzer.New(gate))
	t.Cleanup(gate.close)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	var accepted struct {
		Status         string `json:"status"`
		SnapshotID     string `json:"snapshot_id"`
		HostID         string `json:"host_id"`
		AnalysisStatus string `json:"analysis_status"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{
		"facts": asyncSnapshotFacts(),
		"tags":  map[string]string{"env": "prod"},
	}, agentToken, &accepted)
	requireStatus(t, resp, http.StatusAccepted)
	if accepted.Status != "accepted" || accepted.SnapshotID == "" || accepted.HostID != hostID || accepted.AnalysisStatus != "pending" {
		t.Fatalf("unexpected async response: %+v", accepted)
	}
	if got := server.HostAnalysisStatus(models.DefaultWorkspaceID, hostID); got != "pending" {
		t.Fatalf("host analysis status = %q, want pending", got)
	}

	select {
	case <-gate.started:
	case <-time.After(5 * time.Second):
		t.Fatal("async analysis never reached the gated OSV query")
	}

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.AnalysisPending != 1 {
		t.Fatalf("analysis_pending = %d, want 1", overview.AnalysisPending)
	}

	resp = env.request(http.MethodGet, "/api/v1/overview?tag=env=prod", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.AnalysisPending != 1 {
		t.Fatalf("filtered analysis_pending = %d, want 1", overview.AnalysisPending)
	}

	overview = models.FleetOverview{}
	resp = env.request(http.MethodGet, "/api/v1/overview?tag=env=dev", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.AnalysisPending != 0 {
		t.Fatalf("non-matching analysis_pending = %d, want 0", overview.AnalysisPending)
	}

	drained := make(chan struct{})
	go func() {
		server.WaitBackground()
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("WaitBackground returned while async analysis was still in flight")
	case <-time.After(100 * time.Millisecond):
	}

	gate.close()
	select {
	case <-drained:
	case <-time.After(10 * time.Second):
		t.Fatal("WaitBackground did not drain async analysis")
	}

	if got := server.HostAnalysisStatus(models.DefaultWorkspaceID, hostID); got != "complete" {
		t.Fatalf("host analysis status = %q, want complete", got)
	}
	host, err := env.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host: %v", err)
	}
	if host.LatestSnapshotID != accepted.SnapshotID {
		t.Fatalf("latest snapshot = %q, want %q", host.LatestSnapshotID, accepted.SnapshotID)
	}
	if host.PostureScore >= 100 {
		t.Fatalf("posture score = %d, want findings to lower it", host.PostureScore)
	}
	findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("async analysis persisted no findings")
	}

	overview = models.FleetOverview{}
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.AnalysisPending != 0 {
		t.Fatalf("analysis_pending after drain = %d, want 0", overview.AnalysisPending)
	}
}

func TestSnapshotIngestWithoutAsyncStaysSynchronous(t *testing.T) {
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	var out struct {
		SnapshotID    string                `json:"snapshot_id"`
		HostID        string                `json:"host_id"`
		PostureScore  int                   `json:"posture_score"`
		FindingCounts models.SeverityCounts `json:"finding_counts"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": asyncSnapshotFacts(),
	}, agentToken, &out)
	requireStatus(t, resp, http.StatusOK)
	if out.SnapshotID == "" || out.HostID != hostID {
		t.Fatalf("unexpected sync response: %+v", out)
	}
	if out.PostureScore >= 100 {
		t.Fatalf("posture score = %d, want findings to lower it", out.PostureScore)
	}
	counts := out.FindingCounts
	if counts.Critical+counts.High+counts.Medium+counts.Low+counts.Info == 0 {
		t.Fatalf("empty finding counts: %+v", counts)
	}
}

func TestHealthExposesTLSMode(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", "off"},
		{"ACME", "acme"},
		{" manual ", "manual"},
	}
	for _, tc := range cases {
		server := api.NewServer(api.Options{TLSMode: tc.raw, DisableRateLimit: true})
		ts := httptest.NewServer(server.Handler())
		t.Cleanup(ts.Close)

		var health struct {
			TLSMode string `json:"tls_mode"`
		}
		resp, err := http.Get(ts.URL + "/api/v1/health")
		if err != nil {
			t.Fatalf("health request: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("health status = %d, want 200", resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
			resp.Body.Close()
			t.Fatalf("decode health: %v", err)
		}
		resp.Body.Close()
		if health.TLSMode != tc.want {
			t.Fatalf("tls_mode for %q = %q, want %q", tc.raw, health.TLSMode, tc.want)
		}
	}
}

func TestAsyncSnapshotQueueBoundsAndCoalescesPerHost(t *testing.T) {
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	var calls atomic.Int32
	an := analyzer.New(&blockingOSVQuerier{
		started: started,
		release: release,
		calls:   &calls,
	})
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "queue.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	authSvc := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               authSvc,
		Analyzer:           an,
		DisableRateLimit:   true,
		AsyncMaxWorkers:    1,
		AsyncMaxPending:    1,
		AllowHTTPBootstrap: true,
	})
	t.Cleanup(func() {
		unblock()
		server.WaitBackgroundTimeout(5 * time.Second)
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{t: t, store: st, server: ts, client: &http.Client{Jar: jar}}
	env.setupAdmin()
	_, tok1 := env.enrollHost()
	_, tok2 := env.enrollHost()
	_, tok3 := env.enrollHost()

	facts := asyncSnapshotFacts()
	facts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.1", Ecosystem: "Debian"}}

	// Host 1 occupies the single worker.
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": facts}, tok1, nil)
	requireStatus(t, resp, http.StatusAccepted)
	<-started

	// Host 2 occupies the single pending slot.
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": facts}, tok2, nil)
	requireStatus(t, resp, http.StatusAccepted)

	// Another snapshot from Host 2 coalesces in-place (still 202, does not fail admission).
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": facts}, tok2, nil)
	requireStatus(t, resp, http.StatusAccepted)

	// Host 3 hits the pending limit and gets 503 + Retry-After before 202.
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": facts}, tok3, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)
	if resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 503 backpressure")
	}

	// Unblock worker and verify Host 2's coalesced snapshots ran only once (2 total OSV queries: Host 1 + Host 2).
	unblock()
	if !server.WaitBackgroundTimeout(5 * time.Second) {
		t.Fatal("background analysis did not drain")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("OSV query calls = %d, want 2 (Host 2's superseded snapshot must be coalesced)", got)
	}
}

type blockingOSVQuerier struct {
	started chan struct{}
	release chan struct{}
	calls   *atomic.Int32
}

func (b *blockingOSVQuerier) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	b.calls.Add(1)
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return map[string][]analyzer.Vulnerability{}, nil
}
