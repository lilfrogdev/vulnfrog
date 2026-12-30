package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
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
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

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
		auth:   a,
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
	now := time.Now().UTC()
	facts := testSnapshotFacts()
	facts.Ports = nil
	facts.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}}
	facts.SSH = models.SSHConfig{Present: false}
	facts.Docker = models.DockerPosture{}
	facts.Packages = nil
	facts.ContainerPackages = nil
	facts.TLSCerts = nil
	facts.CollectorReports = map[string]models.CollectorReport{
		"host":               {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		"ports":              {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		"firewall":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		"ssh":                {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		"tls":                {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
	}
	return facts
}

func TestAsyncSnapshotStaleAnalysisDoesNotOverwriteNewer(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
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
	env := &testEnv{t: t, store: st, server: ts, client: &http.Client{Jar: jar}, auth: authSvc}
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

func openFindingsByRule(t *testing.T, st store.Store, hostID, ruleID string) []models.Finding {
	t.Helper()
	findings, err := st.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{
		HostID: hostID,
		Status: models.FindingStatusOpen,
	})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	out := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			out = append(out, finding)
		}
	}
	return out
}

func TestCollectorUnavailablePreservesPackageCVEFindings(t *testing.T) {
	t.Parallel()
	osv := staticOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID: "CVE-2024-1111", Summary: "openssl issue", Severity: models.SeverityCritical, Fixed: "3.0.2",
		}},
	}
	env := newTestEnvWithAnalyzer(t, analyzer.New(osv))
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()
	ctx := context.Background()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": asyncSnapshotFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if got := openFindingsByRule(t, env.store, hostID, analyzer.RuleCVEPackage); len(got) != 1 {
		t.Fatalf("open CVE findings after first snapshot = %d, want 1", len(got))
	}

	unavailable := testSnapshotFacts()
	unavailable.Packages = nil
	unavailable.CollectorReports = map[string]models.CollectorReport{
		"packages": {Status: models.CollectorStatusUnavailable, Authoritative: false},
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": unavailable}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if got := openFindingsByRule(t, env.store, hostID, analyzer.RuleCVEPackage); len(got) != 1 {
		t.Fatalf("CVE finding was resolved by an unavailable packages collector: %d open", len(got))
	}
	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.LatestSnapshot == nil || len(detail.LatestSnapshot.Facts.Packages) != 1 {
		t.Fatalf("package inventory was not preserved: %+v", detail.LatestSnapshot)
	}
	if _, ok := detail.LatestSnapshot.Facts.CollectorReports["packages"]; !ok {
		t.Fatal("collector report was dropped from the preserved snapshot")
	}

	complete := testSnapshotFacts()
	complete.Packages = nil
	complete.CollectorReports = map[string]models.CollectorReport{
		"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: time.Now().UTC()},
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": complete}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if got := openFindingsByRule(t, env.store, hostID, analyzer.RuleCVEPackage); len(got) != 0 {
		t.Fatalf("CVE finding survived an authoritative empty package inventory: %d open", len(got))
	}
	all, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	resolved := false
	for _, finding := range all {
		if finding.RuleID == analyzer.RuleCVEPackage && finding.Status == models.FindingStatusResolved {
			resolved = true
		}
	}
	if !resolved {
		t.Fatal("CVE finding was not marked resolved after the collector became authoritative")
	}
}

func TestDurableAnalysisJobRestartRecovery(t *testing.T) {
	t.Parallel()
	osv := staticOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID: "CVE-2024-2222", Summary: "openssl issue", Severity: models.SeverityCritical, Fixed: "3.0.2",
		}},
	}

	st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "restart.db", sqlite.Open)
	auth1 := auth.NewLocalAdminAuth(st1, "test-session-secret", false)
	srv1 := api.NewServer(api.Options{
		Store:                  st1,
		Auth:                   auth1,
		Analyzer:               analyzer.New(osv),
		DisableRateLimit:       true,
		DisableAnalysisWorkers: true,
		AllowHTTPBootstrap:     true,
	})
	ts1 := httptest.NewServer(srv1.Handler())
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env1 := &testEnv{t: t, store: st1, server: ts1, client: &http.Client{Jar: jar}, auth: auth1}
	env1.setupAdmin()
	hostID, agentToken := env1.enrollHost()

	var accepted struct {
		SnapshotID string `json:"snapshot_id"`
	}
	resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": asyncSnapshotFacts()}, agentToken, &accepted)
	requireStatus(t, resp, http.StatusAccepted)
	if accepted.SnapshotID == "" {
		t.Fatal("async ingest returned no snapshot id")
	}
	if got := srv1.AnalysisPendingCount(models.DefaultWorkspaceID, nil); got != 1 {
		t.Fatalf("pending jobs before restart = %d, want 1", got)
	}
	// Simulate a crash mid-analysis by leaving the job leased in running state before closing the DB.
	if _, err := st1.LeaseAnalysisJob(context.Background(), time.Now().UTC(), 2*time.Minute); err != nil {
		t.Fatalf("lease job before simulated crash: %v", err)
	}
	ts1.Close()
	if err := st1.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}

	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	auth2 := auth.NewLocalAdminAuth(st2, "test-session-secret", false)
	srv2 := api.NewServer(api.Options{
		Store:              st2,
		Auth:               auth2,
		Analyzer:           analyzer.New(osv),
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	t.Cleanup(func() { srv2.WaitBackgroundTimeout(5 * time.Second) })

	deadline := time.Now().Add(10 * time.Second)
	for {
		if srv2.AnalysisPendingCount(models.DefaultWorkspaceID, nil) == 0 && srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID) == "complete" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recovered job did not complete: pending=%d status=%q",
				srv2.AnalysisPendingCount(models.DefaultWorkspaceID, nil),
				srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID))
		}
		time.Sleep(10 * time.Millisecond)
	}

	host, err := st2.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load restored host: %v", err)
	}
	if host.LatestSnapshotID != accepted.SnapshotID {
		t.Fatalf("latest snapshot = %q, want %q", host.LatestSnapshotID, accepted.SnapshotID)
	}
	if host.PostureScore >= 100 {
		t.Fatalf("posture score = %d, want recovered findings to lower it", host.PostureScore)
	}
	if got := openFindingsByRule(t, st2, hostID, analyzer.RuleCVEPackage); len(got) != 1 {
		t.Fatalf("open CVE findings after recovery = %d, want 1", len(got))
	}
}

type countingOSV struct {
	calls *atomic.Int32
	vulns map[string][]analyzer.Vulnerability
}

func (c *countingOSV) QueryBatch(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	c.calls.Add(1)
	return c.vulns, nil
}

func TestCoalescedAsyncAnalysisPreservesDriftAndFIMTransitions(t *testing.T) {
	t.Parallel()
	logStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = logStore.Close() })
	var calls atomic.Int32
	counting := &countingOSV{
		calls: &calls,
		vulns: map[string][]analyzer.Vulnerability{
			"openssl@3.0.0": []analyzer.Vulnerability{{ID: "CVE-2024-3333", Summary: "openssl issue", Severity: models.SeverityCritical, Fixed: "3.0.2"}},
		},
	}

	st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "coalesce.db", sqlite.Open)
	auth1 := auth.NewLocalAdminAuth(st1, "test-session-secret", false)
	srv1 := api.NewServer(api.Options{
		Store:                  st1,
		Auth:                   auth1,
		Analyzer:               analyzer.New(nil),
		LogStore:               logStore,
		DisableRateLimit:       true,
		DisableAnalysisWorkers: true,
		AllowHTTPBootstrap:     true,
	})
	ts1 := httptest.NewServer(srv1.Handler())
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env1 := &testEnv{t: t, store: st1, server: ts1, client: &http.Client{Jar: jar}, auth: auth1}
	env1.setupAdmin()
	hostID, agentToken := env1.enrollHost()

	fimEntry := func(sha string) []models.FIMEntry {
		return []models.FIMEntry{{
			Path: "/etc/ssh/sshd_config", Exists: true, SHA256: sha, Mode: "0600", UID: 0, GID: 0, Size: 1024,
			ModTime: time.Now().UTC(),
		}}
	}
	fimNow := time.Now().UTC()
	base := asyncSnapshotFacts()
	base.FIM = fimEntry("aaaa")
	base.CollectorReports = map[string]models.CollectorReport{
		"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: fimNow.Add(-time.Minute)},
	}

	changed := asyncSnapshotFacts()
	changed.Ports = append(changed.Ports, models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9090, Process: "demo", Public: true})
	changed.FIM = fimEntry("bbbb")
	changed.CollectorReports = map[string]models.CollectorReport{
		"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: fimNow},
	}

	for _, facts := range []models.SnapshotFacts{base, changed, changed} {
		resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": facts}, agentToken, nil)
		requireStatus(t, resp, http.StatusAccepted)
	}
	if got := srv1.AnalysisPendingCount(models.DefaultWorkspaceID, nil); got != 1 {
		t.Fatalf("coalesced pending jobs = %d, want 1", got)
	}
	ts1.Close()
	if err := st1.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}

	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	auth2 := auth.NewLocalAdminAuth(st2, "test-session-secret", false)
	srv2 := api.NewServer(api.Options{
		Store:              st2,
		Auth:               auth2,
		Analyzer:           analyzer.New(counting),
		LogStore:           logStore,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	t.Cleanup(func() { srv2.WaitBackgroundTimeout(5 * time.Second) })

	deadline := time.Now().Add(10 * time.Second)
	for {
		if srv2.AnalysisPendingCount(models.DefaultWorkspaceID, nil) == 0 && srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID) == "complete" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("coalesced job did not complete: pending=%d status=%q",
				srv2.AnalysisPendingCount(models.DefaultWorkspaceID, nil),
				srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID))
		}
		time.Sleep(10 * time.Millisecond)
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("OSV query calls = %d, want 1 for the coalesced snapshots", got)
	}

	drift, err := st2.ListDriftEvents(context.Background(), models.DefaultWorkspaceID, hostID, 100)
	if err != nil {
		t.Fatalf("list drift events: %v", err)
	}
	var portAdded, fimModified int
	for _, event := range drift {
		switch event.Kind {
		case "port_added":
			if port, ok := event.Metadata["port"].(float64); ok && int(port) == 9090 {
				portAdded++
			}
		case "fim_modified":
			fimModified++
		}
	}
	if portAdded != 1 || fimModified != 1 {
		t.Fatalf("drift events count mismatch: port_added=%d fim_modified=%d (want 1 each) events=%+v", portAdded, fimModified, drift)
	}

	logResult, err := logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{HostID: hostID, Source: "fim", Limit: 100})
	if err != nil {
		t.Fatalf("query FIM logs: %v", err)
	}
	if logResult.Total != 1 {
		t.Fatalf("FIM transition log count = %d, want 1", logResult.Total)
	}

	if got := openFindingsByRule(t, st2, hostID, analyzer.RuleFIMCriticalFileChanged); len(got) != 1 {
		t.Fatalf("FIM transition finding was not preserved: %d open", len(got))
	}
}

type policyErrorStore struct {
	store.Store
	err error
}

func (p policyErrorStore) GetPolicy(context.Context, string) (*models.Policy, error) {
	return nil, p.err
}

func TestPolicyStorageErrorsFailExplicitly(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	logStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = logStore.Close() })

	storageErr := errors.New("disk I/O error")
	wrapped := policyErrorStore{Store: st, err: storageErr}
	authSvc := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              wrapped,
		Auth:               authSvc,
		Analyzer:           analyzer.New(nil),
		LogStore:           logStore,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	t.Cleanup(func() { server.WaitBackgroundTimeout(5 * time.Second) })
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{t: t, store: st, server: ts, client: &http.Client{Jar: jar}, auth: authSvc}
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": asyncSnapshotFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusInternalServerError)

	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{runtimeBenignEvent()},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusInternalServerError)

	if _, err := server.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); !errors.Is(err, storageErr) {
		t.Fatalf("ReevaluateWorkspace error = %v, want %v", err, storageErr)
	}

	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": asyncSnapshotFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusAccepted)

	deadline := time.Now().Add(10 * time.Second)
	for {
		job, err := st.GetHostAnalysisJob(context.Background(), models.DefaultWorkspaceID, hostID)
		if err == nil && job.LastError != "" {
			if job.Status == models.AnalysisJobStatusCompleted {
				t.Fatalf("job silently succeeded with default policy: %+v", job)
			}
			if !strings.Contains(job.LastError, storageErr.Error()) {
				t.Fatalf("job error = %q, want %q", job.LastError, storageErr.Error())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("analysis job did not record the policy storage error: %+v", job)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
