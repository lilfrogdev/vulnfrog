package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

func TestAttackPathsAndHostRiskGraphAPI(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": testSnapshotFacts(),
		"tags":  map[string]string{"env": "prod"},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var paths models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &paths)
	requireStatus(t, resp, http.StatusOK)
	if paths.WorkspaceID == "" || paths.TotalHosts != 1 || paths.TotalPaths == 0 || len(paths.Paths) == 0 {
		t.Fatalf("attack paths = %+v", paths)
	}
	if paths.Paths[0].HostID != hostID {
		t.Fatalf("path host = %q, want %q", paths.Paths[0].HostID, hostID)
	}

	var critical models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?severity=critical", nil, "", &critical)
	requireStatus(t, resp, http.StatusOK)
	if len(critical.Paths) == 0 {
		t.Fatal("expected critical attack paths")
	}
	for _, path := range critical.Paths {
		if path.Severity != models.SeverityCritical {
			t.Fatalf("severity filter leaked %q", path.Severity)
		}
	}

	var byHost models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?host_id="+hostID, nil, "", &byHost)
	requireStatus(t, resp, http.StatusOK)
	if byHost.TotalHosts != 1 || byHost.TotalPaths == 0 {
		t.Fatalf("host filter result = %+v", byHost)
	}

	var missing models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?host_id=hst_missing", nil, "", &missing)
	requireStatus(t, resp, http.StatusOK)
	if missing.TotalHosts != 0 || missing.TotalPaths != 0 {
		t.Fatalf("missing host filter result = %+v", missing)
	}

	var tagged models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?tag=env%3Dprod", nil, "", &tagged)
	requireStatus(t, resp, http.StatusOK)
	if tagged.TotalHosts != 1 || tagged.TotalPaths == 0 {
		t.Fatalf("matching tag filter result = %+v", tagged)
	}
	var untagged models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?tag=env%3Dstaging", nil, "", &untagged)
	requireStatus(t, resp, http.StatusOK)
	if untagged.TotalHosts != 0 {
		t.Fatalf("non-matching tag filter result = %+v", untagged)
	}

	var limited models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?limit=1", nil, "", &limited)
	requireStatus(t, resp, http.StatusOK)
	if len(limited.Paths) > 1 {
		t.Fatalf("limit not applied: %d paths", len(limited.Paths))
	}

	resp = env.request(http.MethodGet, "/api/v1/attack-paths?severity=bogus", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?limit=bogus", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?tag=bad%20key=x", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var risk models.HostRiskExplanation
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID+"/risk-graph", nil, "", &risk)
	requireStatus(t, resp, http.StatusOK)
	if risk.HostID != hostID || len(risk.AttackPaths) == 0 || risk.RiskLevel == "" || risk.Summary == "" {
		t.Fatalf("risk graph = %+v", risk)
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts/hst_missing/risk-graph", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp = env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "read-only",
		"scopes": []string{"read"},
	}, "", &keyResp)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodGet, "/api/v1/attack-paths", nil, keyResp.RawKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID+"/risk-graph", nil, keyResp.RawKey, nil)
	requireStatus(t, resp, http.StatusOK)
}

type advisoryFixture struct {
	mu             sync.Mutex
	vulns          map[string][]map[string]any
	kev            map[string]string
	kevETag        string
	epss           map[string]float64
	osvCalls       int
	osvFail        bool
	kevNotModified int
	epssCalls      int
	server         *httptest.Server
}

func newAdvisoryFixture(t *testing.T) *advisoryFixture {
	t.Helper()
	fx := &advisoryFixture{
		vulns:   make(map[string][]map[string]any),
		kev:     make(map[string]string),
		epss:    make(map[string]float64),
		kevETag: `"kev-v1"`,
	}
	fx.server = httptest.NewServer(http.HandlerFunc(fx.handle))
	t.Cleanup(fx.server.Close)
	return fx
}

func advisoryVuln(id string) map[string]any {
	return map[string]any{
		"id":      id,
		"summary": "remote code execution vulnerability",
		"severity": []map[string]string{
			{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
	}
}

func (fx *advisoryFixture) setVulns(pkg string, vulns ...map[string]any) {
	fx.mu.Lock()
	fx.vulns[pkg] = vulns
	fx.mu.Unlock()
}

func (fx *advisoryFixture) promote(cveID, etag string) {
	fx.mu.Lock()
	fx.kev[cveID] = "2026-01-01"
	fx.kevETag = etag
	fx.mu.Unlock()
}

func (fx *advisoryFixture) setEPSS(cveID string, score float64) {
	fx.mu.Lock()
	fx.epss[cveID] = score
	fx.mu.Unlock()
}

func (fx *advisoryFixture) setOSVFail(fail bool) {
	fx.mu.Lock()
	fx.osvFail = fail
	fx.mu.Unlock()
}

func (fx *advisoryFixture) epssCallCount() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.epssCalls
}

func (fx *advisoryFixture) stats() (kevNotModified int) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.kevNotModified
}

func (fx *advisoryFixture) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/querybatch":
		fx.mu.Lock()
		if fx.osvFail {
			fx.mu.Unlock()
			http.Error(w, "osv unavailable", http.StatusInternalServerError)
			return
		}
		fx.mu.Unlock()
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fx.mu.Lock()
		fx.osvCalls++
		results := make([]map[string]any, 0, len(req.Queries))
		for _, query := range req.Queries {
			results = append(results, map[string]any{"vulns": fx.vulns[query.Package.Name]})
		}
		fx.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})

	case "/kev.json":
		fx.mu.Lock()
		if match := r.Header.Get("If-None-Match"); match != "" && match == fx.kevETag {
			fx.kevNotModified++
			fx.mu.Unlock()
			w.WriteHeader(http.StatusNotModified)
			return
		}
		vulns := make([]map[string]string, 0, len(fx.kev))
		for cveID, dateAdded := range fx.kev {
			vulns = append(vulns, map[string]string{"cveID": cveID, "dateAdded": dateAdded})
		}
		etag := fx.kevETag
		fx.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", etag)
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": vulns})

	case "/epss":
		fx.mu.Lock()
		fx.epssCalls++
		cves := strings.Split(r.URL.Query().Get("cve"), ",")
		data := make([]map[string]string, 0, len(cves))
		for _, cve := range cves {
			score, ok := fx.epss[strings.ToUpper(strings.TrimSpace(cve))]
			if !ok {
				continue
			}
			data = append(data, map[string]string{
				"cve":        strings.ToUpper(strings.TrimSpace(cve)),
				"epss":       fmt.Sprintf("%.2f", score),
				"percentile": "0.95",
			})
		}
		fx.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})

	default:
		http.NotFound(w, r)
	}
}

type reevalEnv struct {
	*testEnv
	osv *analyzer.OSVClient
	srv *api.Server
}

func newAdvisoryReevalEnv(t *testing.T, fx *advisoryFixture) *reevalEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	osvClient := analyzer.NewOSVClient(fx.server.URL, fx.server.Client())
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		OSV:         osvClient,
		HTTPClient:  fx.server.Client(),
		KEVURL:      fx.server.URL + "/kev.json",
		EPSSBaseURL: fx.server.URL + "/epss",
	})
	dispatcher := wakeups.NewDispatcher(st, a, nil)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(osvClient),
		Triage:             triage,
		Alerts:             alerts.NewRouter(st, nil),
		Wakeups:            dispatcher,
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		OSVClient:          osvClient,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
		t.Fatalf("set canonical base URL: %v", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &reevalEnv{
		testEnv: &testEnv{
			t:      t,
			server: ts,
			client: &http.Client{Jar: jar},
			store:  st,
			auth:   a,
		},
		osv: osvClient,
		srv: server,
	}
}

func reevalFacts() models.SnapshotFacts {
	now := time.Now().UTC()
	return models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname:      "reeval-1",
			OS:            "linux",
			Distro:        "ubuntu",
			DistroVersion: "24.04",
			Kernel:        "6.8",
			Arch:          "amd64",
		},
		Ports:    []models.ListeningSocket{},
		Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}},
		SSH:      models.SSHConfig{Present: false},
		Docker:   models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"},
			{Name: "bash", Version: "5.2", Ecosystem: "Ubuntu", Manager: "apt"},
		},
		TLSCerts: []models.TLSCertInfo{},
		CollectorReports: map[string]models.CollectorReport{
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"ssh":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"docker":   {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"tls":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		},
	}
}

func TestProactiveAdvisoryReevalEndToEnd(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	fx.setVulns("openssl", advisoryVuln("CVE-2024-1111"))
	fx.setVulns("bash")
	fx.setEPSS("CVE-2024-1111", 0.05)
	fx.setEPSS("CVE-2024-2222", 0.05)

	env := newAdvisoryReevalEnv(t, fx)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	var ingest struct {
		PostureScore int `json:"posture_score"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, &ingest)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"alert_cooldown_minutes": 0}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	alertSrv, alertRec := newRequestRecorder(t)
	wakeSrv, wakeRec := newRequestRecorder(t)

	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "reeval-alerts",
		"type":         "webhook",
		"enabled":      true,
		"min_severity": "low",
		"config":       map[string]string{"url": alertSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":             "reeval-wakeups",
		"target_type":      "agent_webhook",
		"min_severity":     "low",
		"cooldown_minutes": 0,
		"max_per_hour":     0,
		"repeat_mode":      "once",
		"config":           map[string]string{"url": wakeSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	fx.setVulns("bash", advisoryVuln("CVE-2024-2222"))
	fx.promote("CVE-2024-1111", `"kev-v2"`)
	fx.setEPSS("CVE-2024-1111", 0.45)

	var first models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &first)
	requireStatus(t, resp, http.StatusOK)
	if first.HostsEvaluated != 1 || first.NewFindings < 1 || first.KEVPromotions < 1 || first.EPSSSpikes < 1 {
		t.Fatalf("first refresh result = %+v", first)
	}
	processOutboxUntil(t, env.srv, 8*time.Second, func() bool {
		if len(alertRec.all()) == 0 {
			return false
		}
		sawKEV, sawOpened := false, false
		for _, req := range wakeRec.all() {
			switch decodeBodyMap(t, req.body)["event"] {
			case models.WakeupEventKEVPromoted:
				sawKEV = true
			case models.WakeupEventFindingOpened:
				sawOpened = true
			}
		}
		return sawKEV && sawOpened
	})
	if first.PackagesQueried < 2 {
		t.Fatalf("packages queried = %d, want at least 2", first.PackagesQueried)
	}

	var detail struct {
		Host models.Host `json:"host"`
	}
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.PostureScore >= ingest.PostureScore {
		t.Fatalf("posture score = %d, want below %d", detail.Host.PostureScore, ingest.PostureScore)
	}

	if len(alertRec.all()) == 0 {
		t.Fatal("alert webhook received no notifications after refresh")
	}
	sawKEVPromotion, sawEPSSSpike, sawFindingOpened := false, false, false
	for _, req := range wakeRec.all() {
		payload := decodeBodyMap(t, req.body)
		switch payload["event"] {
		case models.WakeupEventKEVPromoted:
			sawKEVPromotion = true
		case models.WakeupEventEPSSSpike:
			sawEPSSSpike = true
		case models.WakeupEventFindingOpened:
			sawFindingOpened = true
		}
	}
	if !sawKEVPromotion || !sawFindingOpened {
		t.Fatalf("wakeup events kev=%t epss=%t opened=%t", sawKEVPromotion, sawEPSSSpike, sawFindingOpened)
	}

	alertsBefore := len(alertRec.all())
	wakeupsBefore := len(wakeRec.all())
	kevNotModifiedBefore := fx.stats()

	var second models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &second)
	requireStatus(t, resp, http.StatusOK)
	if second.NewFindings != 0 || second.KEVPromotions != 0 || second.EPSSSpikes != 0 {
		t.Fatalf("unchanged refresh re-fired notifications: %+v", second)
	}
	if second.KEVModified {
		t.Fatal("unchanged KEV feed reported modified")
	}
	if got := len(alertRec.all()); got != alertsBefore {
		t.Fatalf("alert webhook duplicated on unchanged refresh: %d -> %d", alertsBefore, got)
	}
	if got := len(wakeRec.all()); got != wakeupsBefore {
		t.Fatalf("wakeup webhook duplicated on unchanged refresh: %d -> %d", wakeupsBefore, got)
	}
	if fx.stats() <= kevNotModifiedBefore {
		t.Fatal("KEV feed did not return 304 on unchanged refresh")
	}
}

func TestAdvisoriesRefreshAirgapWithoutBundleMakesNoNetworkCalls(t *testing.T) {
	t.Parallel()
	srv, rec := newRequestRecorder(t)

	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	osvClient := analyzer.NewOSVClient(srv.URL, srv.Client())
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		OSV:         osvClient,
		HTTPClient:  srv.Client(),
		KEVURL:      srv.URL + "/kev.json",
		EPSSBaseURL: srv.URL + "/epss",
		OfflineOnly: true,
	})
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(osvClient),
		Triage:             triage,
		AirgapMode:         true,
		DisableRateLimit:   true,
		OSVClient:          osvClient,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	ctx := context.Background()
	now := time.Now().UTC()
	curated := models.Finding{
		ID:          "fnd_curated",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Fingerprint: "fp-curated",
		RuleID:      "cve-openssl-curated",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Curated finding",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{curated}, now); err != nil {
		t.Fatalf("seed curated finding: %v", err)
	}
	requestsBefore := len(rec.all())

	var result models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)
	if result.SkippedReason != "airgap mode without offline bundle" {
		t.Fatalf("skipped reason = %q", result.SkippedReason)
	}
	if reqs := len(rec.all()) - requestsBefore; reqs != 0 {
		t.Fatalf("airgap refresh made %d outbound request(s)", reqs)
	}

	findings, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	found := false
	for _, finding := range findings {
		if finding.Fingerprint != curated.Fingerprint {
			continue
		}
		found = true
		if finding.Status != models.FindingStatusOpen {
			t.Fatalf("airgap refresh changed curated finding status to %q", finding.Status)
		}
		if finding.Title != curated.Title {
			t.Fatalf("airgap refresh rewrote curated finding title to %q", finding.Title)
		}
	}
	if !found {
		t.Fatal("airgap refresh removed the curated finding")
	}
}

func findOpenFinding(t *testing.T, env *testEnv, hostID string, match func(models.Finding) bool) (models.Finding, bool) {
	t.Helper()
	findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	for _, finding := range findings {
		if finding.Status == models.FindingStatusOpen && match(finding) {
			return finding, true
		}
	}
	return models.Finding{}, false
}

func TestAdvisoryRefreshPreservesOpenFIMFindings(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	env := newAdvisoryReevalEnv(t, fx)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	ctx := context.Background()
	now := time.Now().UTC()
	fim := models.Finding{
		ID:          "fnd_fim_1",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Fingerprint: "fp-fim-sudoers",
		RuleID:      analyzer.RuleFIMCriticalFileChanged,
		Category:    models.CategoryFIM,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Monitored file modified: /etc/sudoers",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{fim}, now); err != nil {
		t.Fatalf("seed FIM finding: %v", err)
	}

	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	finding, ok := findOpenFinding(t, env.testEnv, hostID, func(f models.Finding) bool {
		return f.Fingerprint == fim.Fingerprint
	})
	if !ok {
		t.Fatal("advisory refresh silently resolved the open FIM finding")
	}
	if finding.Category != models.CategoryFIM || finding.RuleID != analyzer.RuleFIMCriticalFileChanged {
		t.Fatalf("carried FIM finding = %+v", finding)
	}
}

func TestAdvisoryRefreshPreservesCVEFindingsOnOSVOutage(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	fx.setVulns("openssl", advisoryVuln("CVE-2024-3333"))
	fx.setEPSS("CVE-2024-3333", 0.30)

	env := newAdvisoryReevalEnv(t, fx)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	before, ok := findOpenFinding(t, env.testEnv, hostID, func(f models.Finding) bool {
		for _, cve := range f.CVEIDs {
			if strings.EqualFold(cve, "CVE-2024-3333") {
				return true
			}
		}
		return false
	})
	if !ok {
		t.Fatal("ingest did not create the CVE finding")
	}

	fx.setOSVFail(true)
	env.osv.ClearCache()

	var result models.AdvisoryRefreshResult
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &result)
	requireStatus(t, resp, http.StatusOK)

	after, ok := findOpenFinding(t, env.testEnv, hostID, func(f models.Finding) bool {
		return f.Fingerprint == before.Fingerprint
	})
	if !ok {
		t.Fatal("OSV outage resolved an open CVE finding")
	}
	if after.Status != models.FindingStatusOpen {
		t.Fatalf("CVE finding status after outage = %q", after.Status)
	}
}

func TestAdvisoryRefreshBatchesEPSSPerWorkspace(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	fx.setVulns("openssl", advisoryVuln("CVE-2024-4444"))
	fx.setEPSS("CVE-2024-4444", 0.40)

	env := newAdvisoryReevalEnv(t, fx)
	env.setupAdmin()

	for i := 0; i < 2; i++ {
		_, agentToken := env.enrollHost()
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
	}

	before := fx.epssCallCount()
	resp := env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if got := fx.epssCallCount() - before; got != 1 {
		t.Fatalf("EPSS batch requests = %d, want 1 for the whole workspace", got)
	}
}

func TestAdvisoriesRefreshRBAC(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	env := newAdvisoryReevalEnv(t, fx)
	env.setupAdmin()

	adminResp := env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, adminResp, http.StatusOK)

	memberClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "member@example.com", models.SystemRoleMember)
	resp, _ := env.rawRequestWithClient(memberClient, http.MethodPost, "/api/v1/advisories/refresh", nil, "")
	requireStatus(t, resp, http.StatusForbidden)

	viewerClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "viewer@example.com", models.SystemRoleViewer)
	resp, _ = env.rawRequestWithClient(viewerClient, http.MethodPost, "/api/v1/advisories/refresh", nil, "")
	requireStatus(t, resp, http.StatusForbidden)
}

func TestAlertAndWakeupSeverityPreservedOnUpdateByID(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	var createdChannel struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp := env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "critical-hook",
		"type":         "webhook",
		"enabled":      true,
		"min_severity": "critical",
		"config":       map[string]string{"url": "https://example.com/hook"},
	}, "", &createdChannel)
	requireStatus(t, resp, http.StatusOK)
	if createdChannel.Channel.MinSeverity != models.SeverityCritical {
		t.Fatalf("created channel severity = %q", createdChannel.Channel.MinSeverity)
	}

	var updatedChannel struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"id":      createdChannel.Channel.ID,
		"name":    "critical-hook",
		"type":    "webhook",
		"enabled": true,
		"config":  map[string]string{"url": "https://example.com/hook"},
	}, "", &updatedChannel)
	requireStatus(t, resp, http.StatusOK)
	if updatedChannel.Channel.MinSeverity != models.SeverityCritical {
		t.Fatalf("update without min_severity clobbered channel severity to %q", updatedChannel.Channel.MinSeverity)
	}

	var createdWakeup wakeupResponse
	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":         "critical-wakeup",
		"target_type":  "agent_webhook",
		"min_severity": "critical",
		"config":       map[string]string{"url": "https://agent.example.com/wakeup"},
	}, "", &createdWakeup)
	requireStatus(t, resp, http.StatusCreated)

	var updatedWakeup wakeupResponse
	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"id":          createdWakeup.Wakeup.ID,
		"name":        "critical-wakeup",
		"target_type": "agent_webhook",
		"config":      map[string]string{"url": "https://agent.example.com/wakeup"},
	}, "", &updatedWakeup)
	requireStatus(t, resp, http.StatusOK)
	if updatedWakeup.Wakeup.MinSeverity != models.SeverityCritical {
		t.Fatalf("update without min_severity clobbered wakeup severity to %q", updatedWakeup.Wakeup.MinSeverity)
	}
}

func TestPolicyDefaultAlertSeverityAndInheritance(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"default_alert_severity": "critical",
	}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.DefaultAlertSeverity != models.SeverityCritical {
		t.Fatalf("default_alert_severity = %q", policyResp.Policy.DefaultAlertSeverity)
	}
	resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.DefaultAlertSeverity != models.SeverityCritical {
		t.Fatalf("GET policy default_alert_severity = %q", policyResp.Policy.DefaultAlertSeverity)
	}

	for _, invalid := range []string{"info", "bogus"} {
		resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
			"default_alert_severity": invalid,
		}, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}

	var inherited struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":    "inherited",
		"type":    "webhook",
		"enabled": true,
		"config":  map[string]string{"url": "https://example.com/hook"},
	}, "", &inherited)
	requireStatus(t, resp, http.StatusOK)
	if inherited.Channel.MinSeverity != models.SeverityCritical {
		t.Fatalf("inherited channel min_severity = %q", inherited.Channel.MinSeverity)
	}

	var explicit struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "explicit",
		"type":         "webhook",
		"enabled":      true,
		"min_severity": "medium",
		"config":       map[string]string{"url": "https://example.com/hook"},
	}, "", &explicit)
	requireStatus(t, resp, http.StatusOK)
	if explicit.Channel.MinSeverity != models.SeverityMedium {
		t.Fatalf("explicit channel min_severity = %q", explicit.Channel.MinSeverity)
	}

	var inheritedWakeup wakeupResponse
	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":        "inherited wakeup",
		"target_type": "agent_webhook",
		"config":      map[string]string{"url": "https://agent.example.com/wakeup"},
	}, "", &inheritedWakeup)
	requireStatus(t, resp, http.StatusCreated)
	if inheritedWakeup.Wakeup.MinSeverity != models.SeverityCritical {
		t.Fatalf("inherited wakeup min_severity = %q", inheritedWakeup.Wakeup.MinSeverity)
	}

	var explicitWakeup wakeupResponse
	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":         "explicit wakeup",
		"target_type":  "agent_webhook",
		"min_severity": "low",
		"config":       map[string]string{"url": "https://agent.example.com/wakeup"},
	}, "", &explicitWakeup)
	requireStatus(t, resp, http.StatusCreated)
	if explicitWakeup.Wakeup.MinSeverity != models.SeverityLow {
		t.Fatalf("explicit wakeup min_severity = %q", explicitWakeup.Wakeup.MinSeverity)
	}

	legacy := models.DefaultPolicy(models.DefaultWorkspaceID)
	legacy.DefaultAlertSeverity = ""
	if err := env.store.UpsertPolicy(t.Context(), legacy); err != nil {
		t.Fatalf("store legacy policy: %v", err)
	}
	resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.DefaultAlertSeverity != models.SeverityHigh {
		t.Fatalf("legacy policy fallback = %q", policyResp.Policy.DefaultAlertSeverity)
	}

	var legacyChannel struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":    "legacy-inherited",
		"type":    "webhook",
		"enabled": true,
		"config":  map[string]string{"url": "https://example.com/legacy"},
	}, "", &legacyChannel)
	requireStatus(t, resp, http.StatusOK)
	if legacyChannel.Channel.MinSeverity != models.SeverityHigh {
		t.Fatalf("legacy policy did not fall back to high for new channels: %q", legacyChannel.Channel.MinSeverity)
	}
}

func TestAdvisoriesRefreshPreservesDisableOSVNetworkOnBundleReload(t *testing.T) {
	t.Parallel()
	var osvCalls atomic.Int32
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer osvSrv.Close()

	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	bundleJSON := `{"packages":{"Debian:openssl@3.0.11-1~deb12u1":[{"id":"CVE-2024-9001","aliases":["CVE-2024-9001"],"summary":"offline vuln","severity":"HIGH"}]}}`
	if err := os.WriteFile(bundlePath, []byte(bundleJSON), 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	bundle, err := analyzer.LoadOfflineBundle(bundlePath)
	if err != nil {
		t.Fatalf("load bundle: %v", err)
	}

	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	authenticator := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	osvClient := analyzer.NewOSVClient(osvSrv.URL, osvSrv.Client())
	osvClient.SetOfflineBundle(bundle, true)
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineBundle: bundle, OfflineOnly: true})
	srv := api.NewServer(api.Options{
		Store:              st,
		Auth:               authenticator,
		Analyzer:           analyzer.New(osvClient),
		Triage:             triage,
		OSVClient:          osvClient,
		DisableOSVNetwork:  true,
		OfflineBundlePath:  bundlePath,
		BaseURL:            "http://localhost",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: authenticator}
	env.setupAdmin()
	_, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var refreshResp struct {
		OfflineBundleUsed bool `json:"offline_bundle_used"`
	}
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", &refreshResp)
	requireStatus(t, resp, http.StatusOK)
	if !refreshResp.OfflineBundleUsed {
		t.Fatalf("expected offline bundle reload to be used")
	}
	if osvCalls.Load() != 0 {
		t.Fatalf("expected 0 outbound OSV HTTP calls with DisableOSVNetwork=true, got %d", osvCalls.Load())
	}
}

func TestAdvisoriesRefreshSerializedWithConcurrentIngest(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	fx.setVulns("openssl", advisoryVuln("CVE-2024-7777"))
	env := newAdvisoryReevalEnv(t, fx)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var wg sync.WaitGroup
	var lastSnapID string
	var mu sync.Mutex
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			_ = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			var ingResp struct {
				SnapshotID string `json:"snapshot_id"`
			}
			r := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, &ingResp)
			if r.StatusCode == http.StatusOK {
				mu.Lock()
				lastSnapID = ingResp.SnapshotID
				mu.Unlock()
			}
		}
	}()
	wg.Wait()

	host, err := env.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	if lastSnapID != "" && host.LatestSnapshotID != lastSnapID {
		t.Fatalf("LatestSnapshotID regressed: got %q, want %q", host.LatestSnapshotID, lastSnapID)
	}
}

func TestAttackPathsBatchedRuntimePreservesPerHostCoverage(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	a := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	srv := api.NewServer(api.Options{
		Store:              st,
		LogStore:           ls,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()

	noisyHost, noisyTok := env.enrollHost()
	quietHost, quietTok := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": testSnapshotFacts(),
		"tags":  map[string]string{"role": "noisy"},
	}, noisyTok, nil)
	requireStatus(t, resp, http.StatusOK)

	quietFacts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "quiet-01", OS: "linux", Distro: "ubuntu", Arch: "amd64"},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
		},
		SSH: models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": quietFacts,
		"tags":  map[string]string{"role": "quiet"},
	}, quietTok, nil)
	requireStatus(t, resp, http.StatusOK)

	now := time.Now().UTC()
	batch := make([]models.SecurityLogEvent, 0, 2052)
	// Older runtime signal on quietHost (past both the old 500 cap and page 1's 2000 limit).
	batch = append(batch, models.SecurityLogEvent{
		ID:        "evt-quiet-ssh",
		HostID:    quietHost,
		Hostname:  "quiet-01",
		Timestamp: now.Add(-2 * time.Hour),
		Source:    "ebpf",
		Category:  "process_exec",
		Severity:  models.SeverityHigh,
		Process:   "sshd",
		Message:   "SSH brute force",
		Fields: map[string]string{
			"rule_id":         analyzer.RuleLogsSSHBruteforce,
			"rule_title":      "SSH brute force",
			"mitre_technique": "T1110",
			"comm":            "sshd",
		},
	})
	// 2050 newer events on noisyHost spanning multiple pages.
	for i := 0; i < 2050; i++ {
		batch = append(batch, models.SecurityLogEvent{
			ID:        fmt.Sprintf("evt-noisy-%04d", i),
			HostID:    noisyHost,
			Hostname:  "noisy-01",
			Timestamp: now.Add(-time.Duration(2050-i) * time.Second),
			Source:    "ebpf",
			Category:  "process_exec",
			Severity:  models.SeverityLow,
			Process:   "cron",
			Message:   "routine exec",
			Fields:    map[string]string{"comm": "cron"},
		})
	}
	if err := ls.Append(context.Background(), models.DefaultWorkspaceID, batch); err != nil {
		t.Fatalf("append ebpf logs: %v", err)
	}

	var allPaths models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &allPaths)
	requireStatus(t, resp, http.StatusOK)

	foundQuietRuntime := false
	for _, path := range allPaths.Paths {
		if path.HostID == quietHost && (path.Kind == "internet_runtime_chain" || path.Kind == "active_intrusion_chain") {
			foundQuietRuntime = true
			break
		}
	}
	if !foundQuietRuntime {
		t.Fatalf("expected runtime attack path for quietHost despite 550 newer events on noisyHost; got %+v", allPaths.Paths)
	}

	// Tag-filtered request excluding noisyHost must also preserve quietHost runtime coverage.
	var taggedPaths models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths?tag=role%3Dquiet", nil, "", &taggedPaths)
	requireStatus(t, resp, http.StatusOK)
	foundQuietTagged := false
	for _, path := range taggedPaths.Paths {
		if path.HostID == quietHost && (path.Kind == "internet_runtime_chain" || path.Kind == "active_intrusion_chain") {
			foundQuietTagged = true
			break
		}
	}
	if !foundQuietTagged {
		t.Fatalf("expected tag-filtered runtime attack path for quietHost; got %+v", taggedPaths.Paths)
	}
}
