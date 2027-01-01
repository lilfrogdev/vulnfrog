package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func TestHealthLivenessVsReadyProbe(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	srv := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		DisableAnalysisWorkers: true,
		AsyncMaxPending:        1,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	check := func(path string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return resp.StatusCode, body
	}

	code, readyBody := check("/api/v1/ready")
	if code != http.StatusOK || readyBody["ready"] != true || readyBody["status"] != "ready" {
		t.Fatalf("/api/v1/ready healthy = %d %+v", code, readyBody)
	}
	if _, leaked := readyBody["host_count"]; leaked {
		t.Fatalf("/api/v1/ready must not expose host counts unauthenticated: %+v", readyBody)
	}

	code, healthBody := check("/api/v1/health")
	if code != http.StatusOK || healthBody["status"] != "ok" || healthBody["ready"] != true || healthBody["evidence_level"] != models.EvidenceLevelHigh {
		t.Fatalf("/api/v1/health healthy = %d %+v", code, healthBody)
	}

	// Saturate async queue (AsyncMaxPending == 1) -> /ready returns 503 while /health stays 200.
	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.UpsertHost(ctx, models.Host{ID: "h_sat", WorkspaceID: models.DefaultWorkspaceID, Hostname: "sat-1", CreatedAt: now}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if _, _, err := st.AcceptSnapshotAtomic(ctx, models.DefaultWorkspaceID, models.Host{ID: "h_sat", Hostname: "sat-1"}, models.Snapshot{ID: "s_sat", CreatedAt: now, CollectedAt: now}, nil, nil, true, "", 1); err != nil {
		t.Fatalf("accept snapshot: %v", err)
	}
	code, readyBody = check("/api/v1/ready")
	if code != http.StatusServiceUnavailable || readyBody["ready"] != false || readyBody["status"] != "not_ready" {
		t.Fatalf("/api/v1/ready saturated = %d %+v, want 503", code, readyBody)
	}
	code, healthBody = check("/api/v1/health")
	if code != http.StatusOK || healthBody["ready"] != false || healthBody["evidence_level"] != models.EvidenceLevelLow {
		t.Fatalf("/api/v1/health saturated = %d %+v, want 200 with ready=false", code, healthBody)
	}

	// Shutdown marks /ready 503 with "server shutting down" while /health stays 200.
	srv.MarkShuttingDown()
	code, readyBody = check("/api/v1/ready")
	if code != http.StatusServiceUnavailable || readyBody["ready"] != false {
		t.Fatalf("/api/v1/ready shutting down = %d %+v, want 503", code, readyBody)
	}

	// Close DB -> /ready returns 503 while /health stays 200 liveness.
	_ = st.Close()
	code, readyBody = check("/api/v1/ready")
	if code != http.StatusServiceUnavailable || readyBody["ready"] != false {
		t.Fatalf("/api/v1/ready db closed = %d %+v, want 503", code, readyBody)
	}
	code, healthBody = check("/api/v1/health")
	if code != http.StatusOK || healthBody["ready"] != false {
		t.Fatalf("/api/v1/health db closed = %d %+v, want 200", code, healthBody)
	}
}

func TestOverviewEvidenceConfidenceCollectorGapAndRuntimeDrops(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, token1 := env.enrollHost()
	_, token2 := env.enrollHost()

	// Host 1: complete collectors.
	facts1 := reevalFacts()
	facts1.CollectorReports = map[string]models.CollectorReport{
		"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts1}, token1, nil)
	requireStatus(t, resp, http.StatusOK)

	// Host 2: unavailable packages collector + runtime dropped events.
	facts2 := reevalFacts()
	facts2.CollectorReports = map[string]models.CollectorReport{
		"packages": {Status: models.CollectorStatusUnavailable, Authoritative: false, Error: "dpkg locked"},
	}
	facts2.RuntimeSensor = &models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, EventsDropped: 5, DeliveryDropped: 2}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts2}, token2, nil)
	requireStatus(t, resp, http.StatusOK)

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.EvidenceConfidence == nil {
		t.Fatal("overview missing evidence_confidence")
	}
	ec := overview.EvidenceConfidence
	if ec.Level != models.EvidenceLevelDegraded || ec.ObservedHosts != 2 || ec.TotalHosts != 2 || ec.CollectorGaps != 1 || ec.RuntimeCaptureDropped != 5 || ec.RuntimeDeliveryDropped != 2 {
		t.Fatalf("evidence_confidence = %+v", ec)
	}
}

func TestOverviewAndHostDetailRuntimeOverseerEndToEnd(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	stalledSince := now.Add(-40 * time.Minute)
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	srv := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableAnalysisWorkers: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: st, apiServer: srv}
	env.setupAdmin()
	host1ID, token1 := env.enrollNamedHost("stalled-host")
	host2ID, token2 := env.enrollNamedHost("healthy-host")

	stampFacts := func(facts models.SnapshotFacts, at time.Time) models.SnapshotFacts {
		for name, rep := range facts.CollectorReports {
			rep.CollectedAt = at
			facts.CollectorReports[name] = rep
		}
		return facts
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_uptime_seconds": 100}, token1, nil)
	requireStatus(t, resp, http.StatusOK)
	facts1 := stampFacts(reevalFacts(), stalledSince)
	facts1.RuntimeSensor = &models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, EventsCaptured: 10}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": stalledSince, "facts": facts1}, token1, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_uptime_seconds": 150}, token1, nil)
	requireStatus(t, resp, http.StatusOK)

	facts2 := stampFacts(reevalFacts(), now)
	facts2.RuntimeSensor = &models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, EventsCaptured: 5}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts2}, token2, nil)
	requireStatus(t, resp, http.StatusOK)

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.EvidenceConfidence == nil {
		t.Fatal("overview missing evidence_confidence")
	}
	ec := overview.EvidenceConfidence
	if ec.RuntimeStalledHosts != 1 || ec.Level != models.EvidenceLevelDegraded || !strings.Contains(strings.Join(ec.Reasons, "; "), "1 host has stalled runtime sensor") {
		t.Fatalf("evidence_confidence = %+v, want one stalled host degraded", ec)
	}
	hosts := map[string]models.Host{}
	for _, h := range overview.Hosts {
		hosts[h.ID] = h
	}
	if hosts[host1ID].RuntimeOverseer == nil || !hosts[host1ID].RuntimeOverseer.RuntimeStalled {
		t.Fatalf("overview host1 runtime_overseer = %+v, want stalled", hosts[host1ID].RuntimeOverseer)
	}
	if hosts[host2ID].RuntimeOverseer == nil || hosts[host2ID].RuntimeOverseer.RuntimeStalled {
		t.Fatalf("overview host2 runtime_overseer = %+v, want active healthy", hosts[host2ID].RuntimeOverseer)
	}

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+host1ID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.RuntimeOverseer == nil || !detail.RuntimeOverseer.RuntimeStalled {
		t.Fatalf("host detail runtime_overseer = %+v, want stalled", detail.RuntimeOverseer)
	}
	if detail.Host.RuntimeOverseer == nil || !detail.Host.RuntimeOverseer.RuntimeStalled {
		t.Fatalf("host detail nested runtime_overseer = %+v, want stalled", detail.Host.RuntimeOverseer)
	}

	hostsReadKey := env.createScopedKey(t, "hosts-read-only", []string{models.PermHostsRead})
	resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/overview", nil, hostsReadKey)
	requireStatus(t, resp, http.StatusOK)
	var restricted models.FleetOverview
	if err := json.Unmarshal(raw, &restricted); err != nil {
		t.Fatalf("decode restricted overview: %v", err)
	}
	if restricted.EvidenceConfidence != nil || strings.Contains(string(raw), "runtime_overseer") {
		t.Fatalf("hosts-only overview leaked runtime overseer data: %s", raw)
	}
	for _, h := range restricted.Hosts {
		if h.RuntimeOverseer != nil {
			t.Fatalf("hosts-only overview host leaked runtime_overseer: %+v", h)
		}
	}
	resp, raw = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/hosts/"+host1ID, nil, hostsReadKey)
	requireStatus(t, resp, http.StatusOK)
	requireJSONKeysPresent(t, raw, "host")
	requireJSONKeysAbsent(t, raw, "runtime_overseer", "latest_snapshot", "previous_snapshot")
	if strings.Contains(string(raw), "runtime_overseer") {
		t.Fatalf("hosts-only host detail leaked nested runtime_overseer: %s", raw)
	}

	// Snapshot-read caller without runtime:read must not receive raw runtime_overseer counters.
	noRuntimeKey := env.createScopedKey(t, "snap-no-runtime", []string{models.PermHostsRead, models.PermFindingsRead})
	resp, raw = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/hosts/"+host1ID, nil, noRuntimeKey)
	requireStatus(t, resp, http.StatusOK)
	if strings.Contains(string(raw), "runtime_overseer") {
		t.Fatalf("non-runtime caller received runtime_overseer counters: %s", raw)
	}

	// Fast snapshot carrying forward runtime sensor must not clear sustained drops.
	now = now.Add(time.Minute)
	dropFacts := testSnapshotFacts()
	dropFacts.RuntimeSensor = &models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, EventsCaptured: 25, EventsDropped: 150}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": now, "facts": dropFacts}, token2, nil)
	requireStatus(t, resp, http.StatusOK)
	now = now.Add(time.Minute)
	fastNoSensor := testSnapshotFacts()
	fastNoSensor.RuntimeSensor = nil
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at":  now,
		"snapshot_mode": models.SnapshotModeFast,
		"facts":         fastNoSensor,
	}, token2, nil)
	requireStatus(t, resp, http.StatusOK)
	var detailAfterCarry api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+host2ID, nil, "", &detailAfterCarry)
	requireStatus(t, resp, http.StatusOK)
	if detailAfterCarry.RuntimeOverseer == nil || !detailAfterCarry.RuntimeOverseer.RuntimeSustainedDrops {
		t.Fatalf("carried-forward fast snapshot cleared sustained drops: %+v", detailAfterCarry.RuntimeOverseer)
	}
}

func TestRuntimeOverseerSharedWithInjectedServices(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})
	srv := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Services:           svcs,
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
		Now:                func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()
	hostID, token := env.enrollHost()
	facts := testSnapshotFacts()
	facts.RuntimeSensor = &models.RuntimeSensorStatus{Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, EventsCaptured: 5}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": now, "facts": facts}, token, nil)
	requireStatus(t, resp, http.StatusOK)

	now = now.Add(40 * time.Minute)
	var ov models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &ov)
	requireStatus(t, resp, http.StatusOK)
	if ov.EvidenceConfidence == nil || ov.EvidenceConfidence.RuntimeStalledHosts != 1 {
		t.Fatalf("injected Services did not share overseer state: %+v", ov.EvidenceConfidence)
	}
	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.RuntimeOverseer == nil || !detail.RuntimeOverseer.RuntimeStalled {
		t.Fatalf("injected Services host detail missing stalled overseer: %+v", detail.RuntimeOverseer)
	}
}

func TestOverviewEvidenceConfidenceRecoversAfterRuntimeDrops(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})
	srv := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Services:               svcs,
		Analyzer:               analyzer.New(nil),
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableAnalysisWorkers: true,
		Now:                    func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()
	_, token := env.enrollHost()

	hasDropReason := func(ec *models.EvidenceConfidence) bool {
		if ec == nil {
			return false
		}
		for _, reason := range ec.Reasons {
			if reason == "runtime telemetry dropped events" {
				return true
			}
		}
		return false
	}

	dropFacts := testSnapshotFacts()
	dropFacts.RuntimeSensor = &models.RuntimeSensorStatus{
		Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF,
		EventsCaptured: 100, EventsDropped: 150,
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": now, "facts": dropFacts}, token, nil)
	requireStatus(t, resp, http.StatusOK)

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.EvidenceConfidence == nil || overview.EvidenceConfidence.Level == models.EvidenceLevelHigh || !hasDropReason(overview.EvidenceConfidence) {
		t.Fatalf("initial evidence_confidence = %+v, want degraded with runtime drops", overview.EvidenceConfidence)
	}

	for _, captured := range []int64{160, 220} {
		now = now.Add(time.Minute)
		cleanFacts := testSnapshotFacts()
		cleanFacts.RuntimeSensor = &models.RuntimeSensorStatus{
			Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF,
			EventsCaptured: captured, EventsDropped: 150,
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": now, "facts": cleanFacts}, token, nil)
		requireStatus(t, resp, http.StatusOK)
	}

	overview = models.FleetOverview{}
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.EvidenceConfidence == nil || overview.EvidenceConfidence.Level != models.EvidenceLevelHigh || hasDropReason(overview.EvidenceConfidence) {
		t.Fatalf("recovered evidence_confidence = %+v, want high without runtime drops", overview.EvidenceConfidence)
	}
}

func TestReevaluateWorkspacePagedAndContextCanceled(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	fx.setVulns("openssl", advisoryVuln("CVE-2024-5555"))
	fx.setEPSS("CVE-2024-5555", 0.35)

	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	osv := analyzer.NewOSVClient(fx.server.URL, fx.server.Client())
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		OSV:         osv,
		HTTPClient:  fx.server.Client(),
		KEVURL:      fx.server.URL + "/kev.json",
		EPSSBaseURL: fx.server.URL + "/epss",
	})
	srv := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(osv),
		Triage:                 triage,
		OSVClient:              osv,
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		AdvisoryReevalPageSize: 2,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()

	// Enroll 5 hosts (spans 3 pages at pageSize=2) sharing the same packages.
	for i := 0; i < 5; i++ {
		_, agentToken := env.enrollHost()
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
	}

	epssBefore := fx.epssCallCount()
	res, err := srv.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("paged ReevaluateWorkspace: %v", err)
	}
	if res.HostsEvaluated != 5 {
		t.Fatalf("HostsEvaluated = %d, want 5", res.HostsEvaluated)
	}
	// Shared CVE across all 3 pages must be cached in epssCache after page 1.
	if got := fx.epssCallCount() - epssBefore; got != 1 {
		t.Fatalf("EPSS calls across 3 pages = %d, want 1", got)
	}
	if adv := srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusFresh || adv.LastRefreshAt == nil {
		t.Fatalf("AdvisoryHealth after refresh = %+v, want fresh with timestamp", adv)
	}

	// Pre-canceled context returns promptly and must not poison global AdvisoryHealth.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := srv.ReevaluateWorkspace(canceled, models.DefaultWorkspaceID); err == nil {
		t.Fatal("expected context cancellation error")
	}
	if adv := srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusFresh {
		t.Fatalf("AdvisoryHealth after canceled refresh = %+v, want fresh", adv)
	}

	// An OSV failure in ws_default must not be cleared by a subsequent empty workspace succeeding.
	if err := st.EnsureWorkspace(context.Background(), models.Workspace{ID: "ws_zz_empty", Name: "Empty", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create second workspace: %v", err)
	}
	fx.mu.Lock()
	fx.osvFail = true
	fx.mu.Unlock()
	if _, err := srv.ReevaluateAllWorkspaces(context.Background()); err != nil {
		t.Fatalf("ReevaluateAllWorkspaces: %v", err)
	}
	if adv := srv.AdvisoryHealth(); adv.Status != models.AdvisoryStatusDegraded || adv.LastError == "" {
		t.Fatalf("AdvisoryHealth after mixed multi-workspace refresh = %+v, want degraded with error", adv)
	}
}
