package api_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func TestIngestHeartbeatAgentUptimeZeroOverwritesAndOmittedPreserves(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	host := func() models.Host {
		t.Helper()
		var out struct {
			Hosts []models.Host `json:"hosts"`
		}
		resp := env.request(http.MethodGet, "/api/v1/hosts", nil, "", &out)
		requireStatus(t, resp, http.StatusOK)
		for _, h := range out.Hosts {
			if h.ID == hostID {
				return h
			}
		}
		t.Fatalf("host %s not found in %+v", hostID, out.Hosts)
		return models.Host{}
	}
	heartbeat := func(body map[string]any) {
		t.Helper()
		resp := env.request(http.MethodPost, "/api/v1/ingest/heartbeat", body, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
	}

	heartbeat(map[string]any{"agent_version": "0.1.1", "agent_uptime_seconds": 4200})
	if got := host().AgentUptimeSeconds; got != 4200 {
		t.Fatalf("agent_uptime_seconds = %d, want 4200", got)
	}

	heartbeat(map[string]any{"agent_version": "0.1.1", "agent_uptime_seconds": 0})
	if got := host().AgentUptimeSeconds; got != 0 {
		t.Fatalf("agent_uptime_seconds after explicit 0 = %d, want 0", got)
	}

	heartbeat(map[string]any{"agent_version": "0.1.2", "agent_uptime_seconds": 77})
	heartbeat(map[string]any{"agent_version": "0.1.3"})
	got := host()
	if got.AgentUptimeSeconds != 77 {
		t.Fatalf("agent_uptime_seconds after omitted field = %d, want 77", got.AgentUptimeSeconds)
	}
	if got.AgentVersion != "0.1.3" {
		t.Fatalf("agent_version = %q, want 0.1.3", got.AgentVersion)
	}
}

func openSnapshotEvidenceServer(t *testing.T, st *sqlite.SQLiteStore, triage *analyzer.TriageEngine, osv analyzer.OSVQuerier) (*api.Server, *testEnv, func()) {
	t.Helper()
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	srv := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(osv),
		Triage:             triage,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(srv.Handler())
	jar, err := cookiejar.New(nil)
	if err != nil {
		ts.Close()
		_ = st.Close()
		t.Fatalf("create cookie jar: %v", err)
	}
	closed := false
	closeAll := func() {
		if closed {
			return
		}
		closed = true
		ts.Close()
		_ = st.Close()
	}
	return srv, &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}, closeAll
}

func TestSnapshotIngestPreservesPriorAdvisoryEvidenceAcrossColdCache(t *testing.T) {
	t.Parallel()
	facts := cleanAsyncSnapshotFacts()
	facts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt"}}

	cases := []struct {
		name         string
		mode         string
		secondCVE    string
		wantPreserve bool
		wantScore    int
	}{
		{name: "sync-preserves-unchanged-cve", mode: "sync", secondCVE: "CVE-2024-1111", wantPreserve: true, wantScore: 97},
		{name: "async-preserves-unchanged-cve", mode: "async", secondCVE: "CVE-2024-1111", wantPreserve: true, wantScore: 97},
		{name: "sync-drops-changed-cve", mode: "sync", secondCVE: "CVE-2024-2222", wantPreserve: false, wantScore: 99},
		{name: "async-drops-changed-cve", mode: "async", secondCVE: "CVE-2024-2222", wantPreserve: false, wantScore: 99},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "state.db", sqlite.Open)
			firstOSV := staticOSV{"openssl@3.0.0": []analyzer.Vulnerability{{
				ID: "CVE-2024-1111", Summary: "openssl issue", Severity: models.SeverityCritical,
			}}}
			warmTriage := analyzer.NewTriageEngine(analyzer.TriageOptions{
				OfflineOnly: true,
				StaticAdvisories: map[string]models.TriageAdvisory{
					"CVE-2024-1111": {ID: "CVE-2024-1111", KEV: true, EPSSScore: 0.85, EPSSPercentile: 0.95},
				},
			})
			_, env1, close1 := openSnapshotEvidenceServer(t, st1, warmTriage, firstOSV)
			defer close1()
			env1.setupAdmin()
			hostID, agentToken := env1.enrollHost()

			var first struct {
				PostureScore int `json:"posture_score"`
			}
			resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, agentToken, &first)
			requireStatus(t, resp, http.StatusOK)
			if first.PostureScore != 97 {
				t.Fatalf("warm ingest posture = %d, want 97", first.PostureScore)
			}
			close1()

			coldTriage := analyzer.NewTriageEngine(analyzer.TriageOptions{
				OfflineOnly:      true,
				StaticAdvisories: map[string]models.TriageAdvisory{},
			})
			secondOSV := staticOSV{"openssl@3.0.0": []analyzer.Vulnerability{{
				ID: tc.secondCVE, Summary: "openssl issue", Severity: models.SeverityCritical,
			}}}
			st2, err := sqlite.Open(dbPath)
			if err != nil {
				t.Fatalf("reopen sqlite: %v", err)
			}
			srv2, env2, close2 := openSnapshotEvidenceServer(t, st2, coldTriage, secondOSV)
			defer func() {
				_ = srv2.WaitBackgroundTimeout(5 * time.Second)
				close2()
			}()

			path := "/api/v1/ingest/snapshot"
			if tc.mode == "async" {
				path += "?async=1"
			}
			resp = env2.request(http.MethodPost, path, map[string]any{"facts": facts}, agentToken, nil)
			if tc.mode == "async" {
				requireStatus(t, resp, http.StatusAccepted)
				deadline := time.Now().Add(10 * time.Second)
				for srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID) != "complete" {
					if time.Now().After(deadline) {
						t.Fatalf("async analysis did not complete; status = %q", srv2.HostAnalysisStatus(models.DefaultWorkspaceID, hostID))
					}
					time.Sleep(10 * time.Millisecond)
				}
			} else {
				requireStatus(t, resp, http.StatusOK)
			}

			open, err := env2.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{
				HostID: hostID,
				Status: models.FindingStatusOpen,
			})
			if err != nil {
				t.Fatalf("list findings: %v", err)
			}
			if len(open) != 1 {
				t.Fatalf("open findings = %d, want 1: %+v", len(open), open)
			}
			finding := open[0]
			if len(finding.CVEIDs) != 1 || finding.CVEIDs[0] != tc.secondCVE {
				t.Fatalf("finding CVEIDs = %v, want [%s]", finding.CVEIDs, tc.secondCVE)
			}
			kevEvidence, hasKEV := finding.Evidence["kev"].(bool)
			epssScore, _ := finding.Evidence["epss_score"].(float64)
			if tc.wantPreserve {
				if !hasKEV || !kevEvidence {
					t.Fatalf("prior KEV not preserved: evidence=%+v", finding.Evidence)
				}
				if epssScore < 0.849 || epssScore > 0.851 {
					t.Fatalf("prior EPSS not preserved: evidence=%+v", finding.Evidence)
				}
			} else {
				if hasKEV || kevEvidence {
					t.Fatalf("stale KEV carried onto new CVE: evidence=%+v", finding.Evidence)
				}
				if epssScore != 0 {
					t.Fatalf("stale EPSS carried onto new CVE: evidence=%+v", finding.Evidence)
				}
			}
			host, err := env2.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
			if err != nil {
				t.Fatalf("load host: %v", err)
			}
			if host.PostureScore != tc.wantScore {
				t.Fatalf("posture score = %d, want %d", host.PostureScore, tc.wantScore)
			}
		})
	}
}

func TestSnapshotIngestToxicPublicServiceDropsStaleAdvisoryOnCVEChange(t *testing.T) {
	t.Parallel()
	collected := time.Now().UTC()
	facts := cleanAsyncSnapshotFacts()
	facts.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 443, Process: "nginx", PID: 100, Public: true}}
	facts.Firewall = models.FirewallPosture{Backend: "ufw", Active: false}
	facts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu", Manager: "apt", Arch: "amd64"}}
	facts.LoadedLibraries = []models.LoadedLibrary{{
		PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "3.0.0", Architecture: "amd64", Provenance: "dpkg_owner",
	}}
	facts.CollectorReports = map[string]models.CollectorReport{
		"host":             {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: collected},
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: collected},
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: collected},
		"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: collected},
		"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: collected},
	}

	cases := []struct {
		name         string
		secondCVE    string
		wantPreserve bool
	}{
		{name: "unchanged-cve-preserves", secondCVE: "CVE-2024-1111", wantPreserve: true},
		{name: "changed-cve-drops-stale", secondCVE: "CVE-2024-2222", wantPreserve: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "state.db", sqlite.Open)
			firstOSV := staticOSV{"openssl@3.0.0": []analyzer.Vulnerability{{
				ID: "CVE-2024-1111", Summary: "openssl issue", Severity: models.SeverityCritical,
			}}}
			warmTriage := analyzer.NewTriageEngine(analyzer.TriageOptions{
				OfflineOnly: true,
				StaticAdvisories: map[string]models.TriageAdvisory{
					"CVE-2024-1111": {ID: "CVE-2024-1111", KEV: true, EPSSScore: 0.85, EPSSPercentile: 0.95},
				},
			})
			_, env1, close1 := openSnapshotEvidenceServer(t, st1, warmTriage, firstOSV)
			defer close1()
			env1.setupAdmin()
			hostID, agentToken := env1.enrollHost()

			resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)
			close1()

			coldTriage := analyzer.NewTriageEngine(analyzer.TriageOptions{
				OfflineOnly:      true,
				StaticAdvisories: map[string]models.TriageAdvisory{},
			})
			secondOSV := staticOSV{"openssl@3.0.0": []analyzer.Vulnerability{{
				ID: tc.secondCVE, Summary: "openssl issue", Severity: models.SeverityCritical,
			}}}
			st2, err := sqlite.Open(dbPath)
			if err != nil {
				t.Fatalf("reopen sqlite: %v", err)
			}
			srv2, env2, close2 := openSnapshotEvidenceServer(t, st2, coldTriage, secondOSV)
			defer func() {
				_ = srv2.WaitBackgroundTimeout(5 * time.Second)
				close2()
			}()

			resp = env2.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)

			open, err := env2.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{
				HostID: hostID,
				Status: models.FindingStatusOpen,
			})
			if err != nil {
				t.Fatalf("list findings: %v", err)
			}
			var toxic *models.Finding
			for i := range open {
				if open[i].RuleID == analyzer.RuleToxicPublicService {
					toxic = &open[i]
					break
				}
			}
			if toxic == nil {
				t.Fatalf("toxic public service finding missing: %+v", open)
			}
			if len(toxic.CVEIDs) != 1 || toxic.CVEIDs[0] != tc.secondCVE {
				t.Fatalf("toxic finding CVEIDs = %v, want [%s]", toxic.CVEIDs, tc.secondCVE)
			}
			kevEvidence, hasKEV := toxic.Evidence["kev"].(bool)
			epssScore, _ := toxic.Evidence["epss_score"].(float64)
			if tc.wantPreserve {
				if !hasKEV || !kevEvidence {
					t.Fatalf("prior KEV not preserved: evidence=%+v", toxic.Evidence)
				}
				if epssScore < 0.849 || epssScore > 0.851 {
					t.Fatalf("prior EPSS not preserved: evidence=%+v", toxic.Evidence)
				}
			} else {
				if hasKEV || kevEvidence {
					t.Fatalf("stale KEV carried onto changed CVE: evidence=%+v", toxic.Evidence)
				}
				if epssScore != 0 {
					t.Fatalf("stale EPSS carried onto changed CVE: evidence=%+v", toxic.Evidence)
				}
			}
		})
	}
}
