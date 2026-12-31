package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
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

type lifecycleLogStore struct {
	mu        sync.Mutex
	events    []models.SecurityLogEvent
	queries   []models.LogQuery
	partial   bool
	truncated bool
}

func (l *lifecycleLogStore) Driver() string { return "memory" }

func (l *lifecycleLogStore) Append(_ context.Context, _ string, events []models.SecurityLogEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, events...)
	return nil
}

func (l *lifecycleLogStore) Query(_ context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queries = append(l.queries, q)
	matched := make([]models.SecurityLogEvent, 0)
	for _, ev := range l.events {
		if ev.WorkspaceID != "" && ev.WorkspaceID != workspaceID {
			continue
		}
		if q.HostID != "" && ev.HostID != q.HostID {
			continue
		}
		if q.Source != "" && ev.Source != q.Source {
			continue
		}
		if q.Category != "" && ev.Category != q.Category {
			continue
		}
		if q.Actor != "" && ev.Actor != q.Actor {
			continue
		}
		if !q.Since.IsZero() && ev.Timestamp.Before(q.Since) {
			continue
		}
		matched = append(matched, ev)
	}
	return models.LogQueryResult{
		Events:        matched,
		Total:         len(matched),
		ReturnedCount: len(matched),
		MatchedCount:  len(matched),
		Partial:       l.partial,
		Truncated:     l.truncated,
		Stats:         models.LogStoreStats{Driver: "memory"},
	}, nil
}

func (l *lifecycleLogStore) Stats(context.Context, string) (models.LogStoreStats, error) {
	return models.LogStoreStats{Driver: "memory"}, nil
}

func (l *lifecycleLogStore) Prune(context.Context, int) (int, error) { return 0, nil }
func (l *lifecycleLogStore) Close() error                            { return nil }

func (l *lifecycleLogStore) recentQueries() []models.LogQuery {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]models.LogQuery(nil), l.queries...)
}

func newFindingLifecycleEnv(t *testing.T, ls logstore.LogStore) (*testEnv, *api.Server) {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		LogStore:           ls,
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
	env := &testEnv{
		t:      t,
		server: ts,
		client: &http.Client{Jar: jar},
		store:  st,
		auth:   a,
	}
	env.setupAdmin()
	return env, server
}

func sshClosedSnapshotFacts() models.SnapshotFacts {
	now := time.Now().UTC().Truncate(time.Second)
	completeFam := true
	rep := models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		StartedAt:       now.Add(-5 * time.Second),
		CollectedAt:     now,
		Authoritative:   true,
		CoverageVersion: models.CurrentCoverageVersion,
	}
	portsRep := rep
	portsRep.PortsCompleteFamilies = &completeFam
	return models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname: "prod-1", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04",
			Kernel: "6.8", Arch: "amd64", IPs: []string{"10.0.0.5"},
		},
		Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny"},
		SSH:      models.SSHConfig{Present: false},
		CollectorReports: map[string]models.CollectorReport{
			"ports":    portsRep,
			"firewall": rep,
			"ssh":      rep,
		},
	}
}

func sshBlockedSnapshotFacts() models.SnapshotFacts {
	facts := sshClosedSnapshotFacts()
	facts.SSH = models.SSHConfig{Present: true, Port: 22}
	facts.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}}
	return facts
}

func sshTailscaleRestrictedSnapshotFacts() models.SnapshotFacts {
	facts := sshBlockedSnapshotFacts()
	facts.Firewall.Rules = []models.FirewallRule{
		{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "tailscale0"},
	}
	return facts
}

func sshExposedSnapshotFacts() models.SnapshotFacts {
	facts := sshBlockedSnapshotFacts()
	facts.Firewall = models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "allow"}
	return facts
}

func seedRecentSSHFailedLog(t *testing.T, ls *lifecycleLogStore, hostID string, now time.Time, srcIP string) {
	t.Helper()
	if err := ls.Append(context.Background(), models.DefaultWorkspaceID, []models.SecurityLogEvent{{
		ID:          "log_recent_ssh_failed_" + srcIP,
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "prod-1",
		Timestamp:   now.Add(-time.Hour),
		Source:      "auth",
		Category:    "ssh_failed",
		Severity:    models.SeverityMedium,
		Actor:       "root",
		SrcIP:       srcIP,
		Message:     "Failed password for root",
	}}); err != nil {
		t.Fatalf("seed log event: %v", err)
	}
}

func seedStaleBruteforceFinding(t *testing.T, st *sqlite.SQLiteStore, hostID, srcIP string, lastSeen time.Time) models.Finding {
	t.Helper()
	persisted, err := st.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{{
		Hostname:    "prod-1",
		Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleLogsSSHBruteforce, srcIP),
		RuleID:      analyzer.RuleLogsSSHBruteforce,
		Category:    models.CategoryLogs,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "SSH brute-force burst from " + srcIP,
		Description: "Repeated failed SSH logins.",
		Evidence:    map[string]any{"src_ip": srcIP, "failed_count": 25},
		Service:     "ssh",
		Port:        22,
	}}, lastSeen)
	if err != nil {
		t.Fatalf("seed stale bruteforce finding: %v", err)
	}
	if len(persisted) != 1 {
		t.Fatalf("seeded findings = %d, want 1", len(persisted))
	}
	return persisted[0]
}

func setHostPostureForFindings(t *testing.T, st *sqlite.SQLiteStore, hostID string, findings []models.Finding) int {
	t.Helper()
	score := analyzer.ComputePostureScore(findings)
	if err := st.RecalculateHostPosture(context.Background(), models.DefaultWorkspaceID, hostID, score, analyzer.CountOpenFindings(findings)); err != nil {
		t.Fatalf("set host posture: %v", err)
	}
	return score
}

func TestAutoResolveStaleSSHBruteforceOnSyncAndAsyncSnapshots(t *testing.T) {
	t.Parallel()
	for _, async := range []bool{false, true} {
		name := "sync"
		if async {
			name = "async"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ls := &lifecycleLogStore{}
			env, server := newFindingLifecycleEnv(t, ls)
			hostID, agentToken := env.enrollHost()
			now := time.Now().UTC()
			finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.9", now.Add(-48*time.Hour))
			initial := []models.Finding{{Category: models.CategoryLogs, Severity: models.SeverityHigh, Status: models.FindingStatusOpen}}
			initialScore := setHostPostureForFindings(t, env.store, hostID, initial)
			if initialScore == 100 {
				t.Fatalf("initial posture score = %d, expected penalty from open finding", initialScore)
			}

			path := "/api/v1/ingest/snapshot"
			if async {
				path += "?async=1"
			}
			var ingest struct {
				PostureScore  int                   `json:"posture_score"`
				FindingCounts models.SeverityCounts `json:"finding_counts"`
			}
			resp := env.request(http.MethodPost, path, map[string]any{"facts": sshClosedSnapshotFacts()}, agentToken, &ingest)
			if async {
				requireStatus(t, resp, http.StatusAccepted)
				server.WaitBackground()
			} else {
				requireStatus(t, resp, http.StatusOK)
				if ingest.PostureScore != 100 || ingest.FindingCounts != (models.SeverityCounts{}) {
					t.Fatalf("sync response posture=%d counts=%+v, want 100/empty", ingest.PostureScore, ingest.FindingCounts)
				}
			}

			got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
			if err != nil {
				t.Fatalf("load finding: %v", err)
			}
			if got.Status != models.FindingStatusResolved || got.ResolvedAt == nil {
				t.Fatalf("stale finding was not auto-resolved: %+v", got)
			}
			host, err := env.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
			if err != nil {
				t.Fatalf("load host: %v", err)
			}
			if host.PostureScore != 100 || host.FindingCounts != (models.SeverityCounts{}) {
				t.Fatalf("host posture=%d counts=%+v, want 100/empty", host.PostureScore, host.FindingCounts)
			}
		})
	}
}

func TestAutoResolveStaleSSHBruteforceFailsClosedWithoutLogStore(t *testing.T) {
	t.Parallel()
	env, _ := newFindingLifecycleEnv(t, nil)
	hostID, agentToken := env.enrollHost()
	now := time.Now().UTC()
	finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.9", now.Add(-48*time.Hour))
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": sshClosedSnapshotFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
	if err != nil {
		t.Fatalf("load finding: %v", err)
	}
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("finding resolved without log store: %+v", got)
	}
}

func TestAutoResolveStaleSSHBruteforceBlockedAndRestrictedVariants(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		facts func() models.SnapshotFacts
	}{
		{name: "ssh blocked by firewall", facts: sshBlockedSnapshotFacts},
		{name: "ssh restricted to tailscale", facts: sshTailscaleRestrictedSnapshotFacts},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ls := &lifecycleLogStore{}
			env, _ := newFindingLifecycleEnv(t, ls)
			hostID, agentToken := env.enrollHost()
			now := time.Now().UTC()
			finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.10", now.Add(-30*time.Hour))
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": tc.facts()}, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)
			got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
			if err != nil {
				t.Fatalf("load finding: %v", err)
			}
			if got.Status != models.FindingStatusResolved || got.ResolvedAt == nil {
				t.Fatalf("stale finding under %s was not resolved: %+v", tc.name, got)
			}
		})
	}
}

func TestAutoResolveStaleSSHBruteforceSafetyGates(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	cases := []struct {
		name        string
		age         time.Duration
		facts       func() models.SnapshotFacts
		collectedAt func(time.Time) time.Time
		partial     bool
		truncated   bool
		seedLogs    func(t *testing.T, ls *lifecycleLogStore, hostID string, now time.Time)
	}{
		{
			name:  "ssh still publicly exposed",
			age:   48 * time.Hour,
			facts: sshExposedSnapshotFacts,
		},
		{
			name:  "bruteforce seen less than 24h ago",
			age:   1 * time.Hour,
			facts: sshClosedSnapshotFacts,
		},
		{
			name:  "recent ssh_failed log for same source IP",
			age:   48 * time.Hour,
			facts: sshClosedSnapshotFacts,
			seedLogs: func(t *testing.T, ls *lifecycleLogStore, hostID string, now time.Time) {
				t.Helper()
				seedRecentSSHFailedLog(t, ls, hostID, now, "203.0.113.9")
			},
		},
		{
			name:  "recent ssh_failed log for different source IP",
			age:   48 * time.Hour,
			facts: sshClosedSnapshotFacts,
			seedLogs: func(t *testing.T, ls *lifecycleLogStore, hostID string, now time.Time) {
				t.Helper()
				seedRecentSSHFailedLog(t, ls, hostID, now, "198.51.100.77")
			},
		},
		{
			name:  "recent ssh_failed log with empty source IP",
			age:   48 * time.Hour,
			facts: sshClosedSnapshotFacts,
			seedLogs: func(t *testing.T, ls *lifecycleLogStore, hostID string, now time.Time) {
				t.Helper()
				seedRecentSSHFailedLog(t, ls, hostID, now, "")
			},
		},
		{
			name: "non-authoritative ports collector",
			age:  48 * time.Hour,
			facts: func() models.SnapshotFacts {
				f := sshClosedSnapshotFacts()
				f.CollectorReports = map[string]models.CollectorReport{"ports": {Status: models.CollectorStatusPartial}}
				return f
			},
		},
		{
			name: "non-authoritative firewall collector",
			age:  48 * time.Hour,
			facts: func() models.SnapshotFacts {
				f := sshClosedSnapshotFacts()
				f.CollectorReports = map[string]models.CollectorReport{"firewall": {Status: models.CollectorStatusUnavailable}}
				return f
			},
		},
		{
			name: "non-authoritative ssh collector",
			age:  48 * time.Hour,
			facts: func() models.SnapshotFacts {
				f := sshClosedSnapshotFacts()
				f.CollectorReports = map[string]models.CollectorReport{"ssh": {Status: models.CollectorStatusPartial}}
				return f
			},
		},
		{
			name:        "snapshot collected before finding last seen",
			age:         48 * time.Hour,
			facts:       sshClosedSnapshotFacts,
			collectedAt: func(now time.Time) time.Time { return now.Add(-72 * time.Hour) },
		},
		{
			name:      "partial log query fails safe",
			age:       48 * time.Hour,
			facts:     sshClosedSnapshotFacts,
			partial:   true,
			truncated: false,
		},
		{
			name:      "truncated log query fails safe",
			age:       48 * time.Hour,
			facts:     sshClosedSnapshotFacts,
			partial:   false,
			truncated: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ls := &lifecycleLogStore{partial: tc.partial, truncated: tc.truncated}
			env, _ := newFindingLifecycleEnv(t, ls)
			hostID, agentToken := env.enrollHost()
			finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.9", now.Add(-tc.age))
			setHostPostureForFindings(t, env.store, hostID, []models.Finding{{Category: models.CategoryLogs, Severity: models.SeverityHigh, Status: models.FindingStatusOpen}})
			if tc.seedLogs != nil {
				tc.seedLogs(t, ls, hostID, now)
			}
			body := map[string]any{"facts": tc.facts()}
			if tc.collectedAt != nil {
				body["collected_at"] = tc.collectedAt(now)
			}
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)
			got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
			if err != nil {
				t.Fatalf("load finding: %v", err)
			}
			if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
				t.Fatalf("finding should remain open but was %s (resolved_at=%v)", got.Status, got.ResolvedAt)
			}
			if strings.HasPrefix(tc.name, "recent ssh_failed log") {
				queries := ls.recentQueries()
				found := false
				for _, q := range queries {
					if q.Category == "ssh_failed" && q.HostID == hostID && q.Limit == 1 {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected ssh_failed log query with limit 1, got %+v", queries)
				}
			}
		})
	}
}

func TestReconcileCompliancePolicyPreservesLogsAndRuntimeFindings(t *testing.T) {
	t.Parallel()
	ls := &lifecycleLogStore{}
	env, _ := newFindingLifecycleEnv(t, ls)
	hostID, agentToken := env.enrollHost()
	posture := testCompliancePosture()
	facts := sshClosedSnapshotFacts()
	facts.Compliance = &posture
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	ctx := context.Background()
	seededAt := time.Now().UTC().Add(-2 * time.Hour)
	persisted, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{
		{ID: "fnd_logs_open_keep", Fingerprint: "fp-logs-open-keep", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "Open logs finding"},
		{ID: "fnd_logs_resolved_keep", Fingerprint: "fp-logs-resolved-keep", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "Resolved logs finding"},
		{ID: "fnd_runtime_resolved_keep", Fingerprint: "fp-runtime-resolved-keep", RuleID: "runtime.reverse_shell", Category: models.CategoryRuntime, Severity: models.SeverityCritical, Title: "Resolved runtime finding"},
	}, seededAt)
	if err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	if len(persisted) != 3 {
		t.Fatalf("seeded findings = %d, want 3", len(persisted))
	}
	for _, id := range []string{"fnd_logs_resolved_keep", "fnd_runtime_resolved_keep"} {
		resp := env.request(http.MethodPost, "/api/v1/findings/"+id+"/resolve", nil, "", nil)
		requireStatus(t, resp, http.StatusOK)
	}

	tracked := []string{"fnd_logs_open_keep", "fnd_logs_resolved_keep", "fnd_runtime_resolved_keep"}
	before := make(map[string]models.Finding, len(tracked))
	for _, id := range tracked {
		f, err := env.store.GetFinding(ctx, models.DefaultWorkspaceID, id)
		if err != nil {
			t.Fatalf("load seeded finding %s: %v", id, err)
		}
		before[id] = *f
	}
	if !before["fnd_logs_open_keep"].LastSeenAt.Equal(seededAt) {
		t.Fatalf("open logs last_seen_at = %s, want seeded %s", before["fnd_logs_open_keep"].LastSeenAt, seededAt)
	}

	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"compliance_baseline": models.BaselineFedRAMPHigh,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	all, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings after policy update: %v", err)
	}
	after := make(map[string]models.Finding, len(all))
	complianceCount := 0
	for _, f := range all {
		after[f.ID] = f
		if f.Category == models.CategoryCompliance {
			complianceCount++
		}
	}
	if complianceCount == 0 {
		t.Fatal("expected compliance findings to be reconciled by policy update")
	}

	openLogs := after["fnd_logs_open_keep"]
	if openLogs.Status != models.FindingStatusOpen || !openLogs.LastSeenAt.Equal(before["fnd_logs_open_keep"].LastSeenAt) {
		t.Fatalf("open logs finding changed during reconcile: before=%+v after=%+v", before["fnd_logs_open_keep"], openLogs)
	}
	for _, id := range []string{"fnd_logs_resolved_keep", "fnd_runtime_resolved_keep"} {
		got, want := after[id], before[id]
		if want.Status != models.FindingStatusResolved || got.Status != models.FindingStatusResolved {
			t.Fatalf("%s status before=%s after=%s, want resolved", id, want.Status, got.Status)
		}
		if want.ResolvedAt == nil || got.ResolvedAt == nil || !got.ResolvedAt.Equal(*want.ResolvedAt) {
			t.Fatalf("%s resolved_at changed: before=%v after=%v", id, want.ResolvedAt, got.ResolvedAt)
		}
	}
}

func TestResolveFindingEndpoint(t *testing.T) {
	t.Parallel()
	ls := &lifecycleLogStore{}
	env, _ := newFindingLifecycleEnv(t, ls)
	hostID, _ := env.enrollHost()
	now := time.Now().UTC()

	persisted, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{
		{ID: "fnd_logs_resolve", Fingerprint: "fp-logs-resolve", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "SSH brute-force burst from 203.0.113.9", Evidence: map[string]any{"src_ip": "203.0.113.9"}},
		{ID: "fnd_runtime_resolve", Fingerprint: "fp-runtime-resolve", RuleID: "runtime.reverse_shell", Category: models.CategoryRuntime, Severity: models.SeverityCritical, Title: "Reverse shell detected"},
		{ID: "fnd_exposure_resolve", Fingerprint: "fp-exposure-resolve", RuleID: analyzer.RuleExposureSensitive, Category: models.CategoryExposure, Severity: models.SeverityCritical, Title: "Sensitive service port exposed"},
	}, now)
	if err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	setHostPostureForFindings(t, env.store, hostID, persisted)

	t.Run("rejects posture finding", func(t *testing.T) {
		resp, raw := env.rawRequest(http.MethodPost, "/api/v1/findings/fnd_exposure_resolve/resolve", nil, "")
		requireStatus(t, resp, http.StatusBadRequest)
		if !strings.Contains(string(raw), "only event-driven findings") {
			t.Fatalf("error = %s", raw)
		}
		f, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, "fnd_exposure_resolve")
		if err != nil {
			t.Fatalf("load posture finding: %v", err)
		}
		if f.Status != models.FindingStatusOpen {
			t.Fatalf("posture finding status = %s, want open", f.Status)
		}
	})

	t.Run("requires findings suppress permission", func(t *testing.T) {
		env.createRole(t, models.DefaultWorkspaceID, "resolve-no-suppress", []string{models.PermFindingsRead, models.PermLogsRead, models.PermRuntimeRead})
		client, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "no-suppress@example.com", "resolve-no-suppress")
		resp, raw := env.rawRequestWithClient(client, http.MethodPost, "/api/v1/findings/fnd_logs_resolve/resolve", nil, "")
		requireStatus(t, resp, http.StatusForbidden)
		if !strings.Contains(string(raw), models.PermFindingsSuppress) {
			t.Fatalf("error = %s, want missing %s", raw, models.PermFindingsSuppress)
		}
	})

	t.Run("enforces category visibility and resolves runtime", func(t *testing.T) {
		env.createRole(t, models.DefaultWorkspaceID, "resolve-runtime", []string{models.PermFindingsRead, models.PermFindingsSuppress, models.PermRuntimeRead})
		client, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "runtime-resolver@example.com", "resolve-runtime")
		resp, _ := env.rawRequestWithClient(client, http.MethodPost, "/api/v1/findings/fnd_logs_resolve/resolve", nil, "")
		requireStatus(t, resp, http.StatusForbidden)

		var out struct {
			OK      bool           `json:"ok"`
			Finding models.Finding `json:"finding"`
			Host    *models.Host   `json:"host"`
		}
		resp, raw := env.rawRequestWithClient(client, http.MethodPost, "/api/v1/findings/fnd_runtime_resolve/resolve", nil, "")
		requireStatus(t, resp, http.StatusOK)
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode resolve response: %v: %s", err, raw)
		}
		if !out.OK || out.Finding.ID != "fnd_runtime_resolve" || out.Finding.Status != models.FindingStatusResolved || out.Finding.ResolvedAt == nil {
			t.Fatalf("resolve response = %+v", out)
		}
		if out.Host != nil {
			t.Fatalf("resolver without hosts:read received host payload: %+v", out.Host)
		}
		open, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
		if err != nil {
			t.Fatalf("list open: %v", err)
		}
		host, err := env.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
		if err != nil {
			t.Fatalf("load host: %v", err)
		}
		if host.PostureScore != analyzer.ComputePostureScore(open) || host.FindingCounts != analyzer.CountOpenFindings(open) {
			t.Fatalf("host posture = %+v, want score %d counts %+v", host, analyzer.ComputePostureScore(open), analyzer.CountOpenFindings(open))
		}
	})

	t.Run("enforces logs visibility and resolves logs", func(t *testing.T) {
		env.createRole(t, models.DefaultWorkspaceID, "resolve-logs", []string{models.PermFindingsRead, models.PermFindingsSuppress, models.PermLogsRead})
		client, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "logs-resolver@example.com", "resolve-logs")
		resp, _ := env.rawRequestWithClient(client, http.MethodPost, "/api/v1/findings/fnd_runtime_resolve/resolve", nil, "")
		requireStatus(t, resp, http.StatusForbidden)

		var out struct {
			OK      bool           `json:"ok"`
			Finding models.Finding `json:"finding"`
			Host    *models.Host   `json:"host"`
		}
		resp, raw := env.rawRequestWithClient(client, http.MethodPost, "/api/v1/findings/fnd_logs_resolve/resolve", nil, "")
		requireStatus(t, resp, http.StatusOK)
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode resolve response: %v: %s", err, raw)
		}
		if !out.OK || out.Finding.Status != models.FindingStatusResolved || out.Finding.ResolvedAt == nil {
			t.Fatalf("resolve response = %+v", out)
		}
		if out.Host != nil {
			t.Fatalf("resolver without hosts:read received host payload: %+v", out.Host)
		}
		open, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
		if err != nil {
			t.Fatalf("list open: %v", err)
		}
		host, err := env.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
		if err != nil {
			t.Fatalf("load host: %v", err)
		}
		if host.PostureScore != analyzer.ComputePostureScore(open) || host.FindingCounts != analyzer.CountOpenFindings(open) {
			t.Fatalf("host posture = %+v, want score %d counts %+v", host, analyzer.ComputePostureScore(open), analyzer.CountOpenFindings(open))
		}
	})

	t.Run("returns updated host when caller can read hosts", func(t *testing.T) {
		if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{
			{ID: "fnd_logs_hostread_resolve", Fingerprint: "fp-logs-hostread-resolve", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "SSH brute-force burst from 198.51.100.7"},
		}, now); err != nil {
			t.Fatalf("seed hostread finding: %v", err)
		}
		env.createRole(t, models.DefaultWorkspaceID, "resolve-hosts-read", []string{models.PermFindingsRead, models.PermFindingsSuppress, models.PermLogsRead, models.PermHostsRead})
		client, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "hosts-reader@example.com", "resolve-hosts-read")

		var out struct {
			OK      bool           `json:"ok"`
			Finding models.Finding `json:"finding"`
			Host    *models.Host   `json:"host"`
		}
		resp, raw := env.rawRequestWithClient(client, http.MethodPost, "/api/v1/findings/fnd_logs_hostread_resolve/resolve", nil, "")
		requireStatus(t, resp, http.StatusOK)
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode resolve response: %v: %s", err, raw)
		}
		if !out.OK || out.Finding.Status != models.FindingStatusResolved || out.Host == nil {
			t.Fatalf("resolve response = %+v", out)
		}
		open, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
		if err != nil {
			t.Fatalf("list open: %v", err)
		}
		if out.Host.PostureScore != analyzer.ComputePostureScore(open) || out.Host.FindingCounts != analyzer.CountOpenFindings(open) {
			t.Fatalf("host posture = %+v, want score %d counts %+v", out.Host, analyzer.ComputePostureScore(open), analyzer.CountOpenFindings(open))
		}
	})

	t.Run("writes audit event for resolves", func(t *testing.T) {
		const auditFindingID = "fnd_audit_resolve"
		if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{
			{ID: auditFindingID, Fingerprint: "fp-audit-resolve", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "Audit target brute force"},
		}, now); err != nil {
			t.Fatalf("seed audit finding: %v", err)
		}
		resp := env.request(http.MethodPost, "/api/v1/findings/"+auditFindingID+"/resolve", nil, "", nil)
		requireStatus(t, resp, http.StatusOK)

		var audit models.LogQueryResult
		resp = env.request(http.MethodGet, "/api/v1/audit?action=finding.resolve", nil, "", &audit)
		requireStatus(t, resp, http.StatusOK)
		seen := map[string]bool{}
		for _, ev := range audit.Events {
			if ev.Category == "finding.resolve" {
				seen[ev.Fields["resource_id"]] = true
			}
		}
		if !seen[auditFindingID] {
			t.Fatalf("audit events missing resolve resource %s: %+v", auditFindingID, audit.Events)
		}
	})

	t.Run("unknown and cross-workspace finding return 404", func(t *testing.T) {
		resp := env.request(http.MethodPost, "/api/v1/findings/fnd_does_not_exist/resolve", nil, "", nil)
		requireStatus(t, resp, http.StatusNotFound)

		ctx := context.Background()
		if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other_findings", Name: "Other"}); err != nil {
			t.Fatalf("ensure other workspace: %v", err)
		}
		if err := env.store.UpsertHost(ctx, models.Host{ID: "hst_other_findings", WorkspaceID: "ws_other_findings", Hostname: "other", Status: models.HostStatusOnline}); err != nil {
			t.Fatalf("upsert other host: %v", err)
		}
		if _, err := env.store.UpsertFindings(ctx, "ws_other_findings", "hst_other_findings", []models.Finding{{
			ID: "fnd_other_ws_logs", Fingerprint: "fp-other-ws", RuleID: analyzer.RuleLogsSSHBruteforce,
			Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "Other workspace brute force",
		}}, now); err != nil {
			t.Fatalf("upsert other finding: %v", err)
		}
		resp = env.request(http.MethodPost, "/api/v1/findings/fnd_other_ws_logs/resolve", nil, "", nil)
		requireStatus(t, resp, http.StatusNotFound)
	})
}

func TestAutoResolveDeferredAfterWorkspaceMove(t *testing.T) {
	t.Parallel()
	ls := &lifecycleLogStore{}
	env, _ := newFindingLifecycleEnv(t, ls)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	staleAt := now.Add(-48 * time.Hour)

	hostID, agentToken := env.enrollHost()
	supFP := analyzer.Fingerprint(hostID, analyzer.RuleLogsSSHBruteforce, "203.0.113.89")
	if err := env.store.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_moved_ssh", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID,
		Fingerprint: supFP, Reason: "temp", CreatedBy: "tester", CreatedAt: staleAt,
	}); err != nil {
		t.Fatalf("seed suppression: %v", err)
	}
	seeded, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{
		{
			ID:          "fnd_moved_ssh",
			Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleLogsSSHBruteforce, "203.0.113.88"),
			RuleID:      analyzer.RuleLogsSSHBruteforce,
			Category:    models.CategoryLogs,
			Severity:    models.SeverityHigh,
			Title:       "SSH brute-force burst from 203.0.113.88",
			Evidence:    map[string]any{"src_ip": "203.0.113.88", "failed_count": 25},
			Service:     "ssh",
			Port:        22,
		},
		{
			ID:          "fnd_moved_ssh_sup",
			Fingerprint: supFP,
			RuleID:      analyzer.RuleLogsSSHBruteforce,
			Category:    models.CategoryLogs,
			Severity:    models.SeverityHigh,
			Title:       "SSH brute-force burst from 203.0.113.89",
			Evidence:    map[string]any{"src_ip": "203.0.113.89", "failed_count": 25},
			Service:     "ssh",
			Port:        22,
		},
	}, staleAt)
	if err != nil || len(seeded) != 2 {
		t.Fatalf("seed ssh findings: %v (%d)", err, len(seeded))
	}

	hostBeforeMove, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host before move: %v", err)
	}
	pendingSnap := models.Snapshot{
		ID: "snp_moved_pending", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID,
		CollectedAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Minute), Facts: sshClosedSnapshotFacts(),
	}
	if _, job, err := env.store.AcceptSnapshotAtomic(ctx, models.DefaultWorkspaceID, *hostBeforeMove, pendingSnap, nil, nil, true, "http://hub.test", 10); err != nil || job == nil {
		t.Fatalf("enqueue pending job: %v", err)
	}
	leasedJob, err := env.store.LeaseAnalysisJob(ctx, now, time.Minute)
	if err != nil {
		t.Fatalf("lease running job: %v", err)
	}

	const dstWS = "ws_moved_ssh"
	if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: dstWS, Name: "Moved SSH", CreatedAt: now}); err != nil {
		t.Fatalf("ensure dst workspace: %v", err)
	}
	if err := env.store.MoveHost(ctx, models.DefaultWorkspaceID, dstWS, hostID); err != nil {
		t.Fatalf("move host: %v", err)
	}

	movedHost, err := env.store.GetHost(ctx, dstWS, hostID)
	if err != nil {
		t.Fatalf("load moved host: %v", err)
	}
	movedJob, err := env.store.GetHostAnalysisJob(ctx, dstWS, hostID)
	if err != nil {
		t.Fatalf("load moved job: %v", err)
	}
	if movedJob.ID == leasedJob.ID || movedJob.Status != models.AnalysisJobStatusPending || movedJob.HostRevision != movedHost.Revision {
		t.Fatalf("moved running job = %+v, want fresh pending job at revision %d (old id %s)", movedJob, movedHost.Revision, leasedJob.ID)
	}
	if err := env.store.CompleteAnalysisJob(ctx, leasedJob.ID, leasedJob.SnapshotID, leasedJob.LeaseToken, now); err != nil {
		t.Fatalf("stale complete call: %v", err)
	}
	afterStaleComplete, err := env.store.GetHostAnalysisJob(ctx, dstWS, hostID)
	if err != nil || afterStaleComplete.Status != models.AnalysisJobStatusPending {
		t.Fatalf("stale worker completed moved job: %+v (%v)", afterStaleComplete, err)
	}

	if err := env.store.DeleteSuppressionByFingerprint(ctx, dstWS, supFP); err != nil {
		t.Fatalf("unsuppress moved finding: %v", err)
	}

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at": now,
		"facts":        sshClosedSnapshotFacts(),
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	for _, id := range []string{"fnd_moved_ssh", "fnd_moved_ssh_sup"} {
		got, err := env.store.GetFinding(ctx, dstWS, id)
		if err != nil {
			t.Fatalf("get moved finding %s: %v", id, err)
		}
		if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
			t.Fatalf("moved finding %s was prematurely auto-resolved before 24h destination coverage: %+v", id, got)
		}
		if !got.LastSeenAt.Equal(staleAt) {
			t.Fatalf("moved finding %s last_seen_at = %v, want preserved %v", id, got.LastSeenAt, staleAt)
		}
		if raw, _ := got.Evidence["workspace_moved_at"].(string); raw == "" {
			t.Fatalf("moved finding %s missing workspace_moved_at evidence: %+v", id, got.Evidence)
		}
	}
}

func TestAutoResolveSkipsDelayedOlderSnapshotAfterNewerExposedSnapshot(t *testing.T) {
	t.Parallel()
	ls := &lifecycleLogStore{}
	env, _ := newFindingLifecycleEnv(t, ls)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	staleAt := now.Add(-48 * time.Hour)

	hostID, agentToken := env.enrollHost()
	seeded, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{{
		ID:          "fnd_delayed_snap_ssh",
		Fingerprint: analyzer.Fingerprint(hostID, analyzer.RuleLogsSSHBruteforce, "203.0.113.90"),
		RuleID:      analyzer.RuleLogsSSHBruteforce,
		Category:    models.CategoryLogs,
		Severity:    models.SeverityHigh,
		Title:       "SSH brute-force burst from 203.0.113.90",
		Evidence:    map[string]any{"src_ip": "203.0.113.90", "failed_count": 25},
		Service:     "ssh",
		Port:        22,
	}}, staleAt)
	if err != nil || len(seeded) != 1 {
		t.Fatalf("seed ssh finding: %v", err)
	}

	// Ingest newer snapshot with SSH exposed first.
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at": now,
		"facts":        sshExposedSnapshotFacts(),
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	// Delayed older snapshot showing SSH closed must NOT auto-resolve the finding.
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at": now.Add(-10 * time.Minute),
		"facts":        sshClosedSnapshotFacts(),
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	got, err := env.store.GetFinding(ctx, models.DefaultWorkspaceID, seeded[0].ID)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if got.Status != models.FindingStatusOpen || got.ResolvedAt != nil {
		t.Fatalf("delayed older snapshot resolved finding despite newer exposed snapshot: %+v", got)
	}
}
