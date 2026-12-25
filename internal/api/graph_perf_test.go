package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sort"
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

func newGraphPerfEnv(t *testing.T, base *sqlite.SQLiteStore, wrapped store.Store, ls logstore.LogStore) *testEnv {
	t.Helper()
	a := auth.NewLocalAdminAuth(base, "test-session-secret", false)
	srv := api.NewServer(api.Options{
		Store:              wrapped,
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
	return &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: base, auth: a}
}

func ingestTaggedGraphHost(t *testing.T, env *testEnv, name, envTag string) string {
	t.Helper()
	hostID, tok := env.enrollNamedHost(name)
	facts := testSnapshotFacts()
	facts.Host.Hostname = name
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": facts,
		"tags":  map[string]string{"env": envTag},
	}, tok, nil)
	requireStatus(t, resp, http.StatusOK)
	return hostID
}

type tagFilterStore struct {
	store.Store
	mu       sync.Mutex
	filters  []store.FindingFilter
	returned map[string]struct{}
	hook     func()
	hooked   bool
}

func (s *tagFilterStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	s.mu.Lock()
	cp := filter
	if filter.Tags != nil {
		cp.Tags = make(map[string]string, len(filter.Tags))
		for k, v := range filter.Tags {
			cp.Tags[k] = v
		}
	}
	s.filters = append(s.filters, cp)
	hook := s.hook
	run := hook != nil && !s.hooked
	if run {
		s.hooked = true
	}
	s.mu.Unlock()
	if run {
		hook()
	}
	findings, err := s.Store.ListFindings(ctx, workspaceID, filter)
	if err == nil {
		s.mu.Lock()
		if s.returned == nil {
			s.returned = map[string]struct{}{}
		}
		for _, f := range findings {
			s.returned[f.HostID] = struct{}{}
		}
		s.mu.Unlock()
	}
	return findings, err
}

func (s *tagFilterStore) reset() {
	s.mu.Lock()
	s.filters = nil
	s.returned = nil
	s.hook = nil
	s.hooked = false
	s.mu.Unlock()
}

func (s *tagFilterStore) recorded() ([]store.FindingFilter, map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.FindingFilter(nil), s.filters...), copyStringSet(s.returned)
}

func copyStringSet(in map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for k := range in {
		out[k] = struct{}{}
	}
	return out
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func openGraphPerfSQLite(t *testing.T) *sqlite.SQLiteStore {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	return st
}

func TestAttackPathsTagFilterMultiHostFindings(t *testing.T) {
	t.Parallel()
	t.Run("passes host ids and tags", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		wrapped := &tagFilterStore{Store: st}
		env := newGraphPerfEnv(t, st, wrapped, nil)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "prod-a", "prod")
		hostB := ingestTaggedGraphHost(t, env, "prod-b", "prod")
		hostC := ingestTaggedGraphHost(t, env, "stage-c", "staging")

		wrapped.reset()
		var resp models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths?tag=env%3Dprod", nil, "", &resp)
		requireStatus(t, r, http.StatusOK)

		filters, returned := wrapped.recorded()
		if len(filters) != 1 {
			t.Fatalf("ListFindings calls = %d, want 1", len(filters))
		}
		filter := filters[0]
		if filter.Status != models.FindingStatusOpen || filter.HostID != "" {
			t.Fatalf("unexpected finding filter: %+v", filter)
		}
		wantHosts := sortedStrings([]string{hostA, hostB})
		if got := sortedStrings(filter.HostIDs); strings.Join(got, ",") != strings.Join(wantHosts, ",") {
			t.Fatalf("HostIDs = %v, want %v", got, wantHosts)
		}
		if len(filter.Tags) != 1 || filter.Tags["env"] != "prod" {
			t.Fatalf("Tags = %v, want env=prod", filter.Tags)
		}
		if _, ok := returned[hostC]; ok {
			t.Fatalf("staging host findings returned: %v", returned)
		}
		if _, ok := returned[hostA]; !ok {
			t.Fatalf("host A findings missing: %v", returned)
		}
		if _, ok := returned[hostB]; !ok {
			t.Fatalf("host B findings missing: %v", returned)
		}
		if resp.TotalHosts != 2 || resp.AffectedHosts != 2 || resp.TotalPaths == 0 {
			t.Fatalf("response totals = %+v", resp)
		}
		perHost := map[string]int{}
		for _, path := range resp.Paths {
			if path.HostID == hostC {
				t.Fatalf("staging host path leaked: %+v", path)
			}
			perHost[path.HostID]++
		}
		if perHost[hostA] == 0 || perHost[hostB] == 0 {
			t.Fatalf("missing host paths: %v", perHost)
		}
	})

	t.Run("mid-request retag excludes retagged host findings", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		wrapped := &tagFilterStore{Store: st}
		env := newGraphPerfEnv(t, st, wrapped, nil)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "prod-a", "prod")
		hostB := ingestTaggedGraphHost(t, env, "prod-b", "prod")
		_ = ingestTaggedGraphHost(t, env, "stage-c", "staging")

		ctx := context.Background()
		findingsA, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostA, Status: models.FindingStatusOpen})
		if err != nil || len(findingsA) == 0 {
			t.Fatalf("host A findings = %d, err %v", len(findingsA), err)
		}
		findingsB, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostB, Status: models.FindingStatusOpen})
		if err != nil || len(findingsB) == 0 {
			t.Fatalf("host B findings = %d, err %v", len(findingsB), err)
		}
		findingIDsB := map[string]struct{}{}
		for _, f := range findingsB {
			findingIDsB[f.ID] = struct{}{}
		}
		findingIDsA := map[string]struct{}{}
		for _, f := range findingsA {
			findingIDsA[f.ID] = struct{}{}
		}

		wrapped.reset()
		wrapped.hook = func() {
			if _, err := st.UpdateHostTags(ctx, models.DefaultWorkspaceID, hostB, map[string]string{"env": "staging"}, nil, time.Now().UTC()); err != nil {
				t.Errorf("retag host B: %v", err)
			}
		}

		var resp models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths?tag=env%3Dprod", nil, "", &resp)
		requireStatus(t, r, http.StatusOK)

		tagsAfter, err := st.GetHostTags(ctx, models.DefaultWorkspaceID, hostB)
		if err != nil || tagsAfter["env"] != "staging" {
			t.Fatalf("host B tags after hook = %v, err %v", tagsAfter, err)
		}
		filters, returned := wrapped.recorded()
		if len(filters) != 1 {
			t.Fatalf("ListFindings calls = %d, want 1", len(filters))
		}
		if len(filters[0].Tags) != 1 || filters[0].Tags["env"] != "prod" {
			t.Fatalf("Tags = %v, want env=prod", filters[0].Tags)
		}
		if len(filters[0].HostIDs) != 2 {
			t.Fatalf("HostIDs = %v, want both prod hosts", filters[0].HostIDs)
		}
		if _, ok := returned[hostB]; ok {
			t.Fatalf("retagged host B findings returned: %v", returned)
		}
		if _, ok := returned[hostA]; !ok {
			t.Fatalf("host A findings missing: %v", returned)
		}

		sawAHostPath := false
		for _, path := range resp.Paths {
			for _, fid := range path.FindingIDs {
				if _, ok := findingIDsB[fid]; ok {
					t.Fatalf("retagged host B finding in path: %+v", path)
				}
			}
			if path.HostID == hostB && len(path.FindingIDs) > 0 {
				t.Fatalf("finding-backed path for retagged host B: %+v", path)
			}
			if path.HostID == hostA && len(path.FindingIDs) > 0 {
				for _, fid := range path.FindingIDs {
					if _, ok := findingIDsA[fid]; ok {
						sawAHostPath = true
					}
				}
			}
		}
		if !sawAHostPath {
			t.Fatalf("missing finding-backed path for host A: %+v", resp.Paths)
		}
	})

	t.Run("projection for restricted key", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		env := newGraphPerfEnv(t, st, st, nil)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "prod-a", "prod")
		_ = ingestTaggedGraphHost(t, env, "prod-b", "prod")

		ctx := context.Background()
		host, err := st.GetHost(ctx, models.DefaultWorkspaceID, hostA)
		if err != nil {
			t.Fatalf("get host: %v", err)
		}
		now := time.Now().UTC()
		extra := []models.Finding{
			{
				ID: "fnd_perm_runtime", WorkspaceID: models.DefaultWorkspaceID, HostID: hostA,
				SnapshotID: host.LatestSnapshotID, Fingerprint: "fp-perm-runtime",
				RuleID: analyzer.RuleRuntimeCanaryAccess, Category: models.CategoryRuntime,
				Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
				Title: "Canary access", FirstSeenAt: now, LastSeenAt: now,
			},
			{
				ID: "fnd_perm_compliance", WorkspaceID: models.DefaultWorkspaceID, HostID: hostA,
				SnapshotID: host.LatestSnapshotID, Fingerprint: "fp-perm-compliance",
				RuleID: "auditd-inactive", Category: models.CategoryCompliance,
				Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
				Title: "Auditd inactive", FirstSeenAt: now, LastSeenAt: now,
			},
		}
		if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, hostA, extra, now); err != nil {
			t.Fatalf("seed extra findings: %v", err)
		}

		var admin models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths?tag=env%3Dprod", nil, "", &admin)
		requireStatus(t, r, http.StatusOK)
		sawAdminRuntime := false
		for _, path := range admin.Paths {
			if path.Kind == models.AttackPathActiveIntrusion {
				for _, fid := range path.FindingIDs {
					if fid == "fnd_perm_runtime" {
						sawAdminRuntime = true
					}
				}
			}
		}
		if !sawAdminRuntime {
			t.Fatalf("admin response missing runtime finding path: %+v", admin.Paths)
		}

		key := env.createScopedKey(t, "findings-only", []string{models.PermFindingsRead})
		var restricted models.AttackPathsResponse
		r = env.request(http.MethodGet, "/api/v1/attack-paths?tag=env%3Dprod", nil, key, &restricted)
		requireStatus(t, r, http.StatusOK)
		if restricted.TotalHosts != 2 || restricted.TotalPaths == 0 || len(restricted.Paths) == 0 {
			t.Fatalf("restricted response = %+v", restricted)
		}
		for _, path := range restricted.Paths {
			if path.Kind == models.AttackPathActiveIntrusion || path.Kind == models.AttackPathInternetRuntime {
				t.Fatalf("runtime path leaked to restricted key: %+v", path)
			}
			for _, fid := range path.FindingIDs {
				if fid == "fnd_perm_runtime" || fid == "fnd_perm_compliance" {
					t.Fatalf("restricted finding %q leaked in path", fid)
				}
			}
			if path.Reachability != nil {
				if path.Reachability.HighestStage == models.ReachabilityStageRuntimeSignal {
					t.Fatalf("runtime reachability leaked: %+v", path.Reachability)
				}
				if len(path.Reachability.EvidenceHashes) != 0 {
					t.Fatalf("reachability hashes leaked: %+v", path.Reachability)
				}
				for _, reason := range path.Reachability.Reasons {
					if strings.Contains(strings.ToLower(reason), "runtime") {
						t.Fatalf("runtime reason leaked: %q", reason)
					}
				}
			}
		}
	})
}

type graphMockLogStore struct {
	mu      sync.Mutex
	events  []models.SecurityLogEvent
	queries []models.LogQuery
}

func (m *graphMockLogStore) Driver() string { return "mock" }

func (m *graphMockLogStore) Append(_ context.Context, _ string, events []models.SecurityLogEvent) error {
	m.mu.Lock()
	m.events = append(m.events, events...)
	m.mu.Unlock()
	return nil
}

func (m *graphMockLogStore) Query(_ context.Context, _ string, q models.LogQuery) (models.LogQueryResult, error) {
	m.mu.Lock()
	m.queries = append(m.queries, q)
	events := append([]models.SecurityLogEvent(nil), m.events...)
	m.mu.Unlock()
	matched := make([]models.SecurityLogEvent, 0)
	for _, ev := range events {
		if q.Source != "" && ev.Source != q.Source {
			continue
		}
		if q.HostID != "" && ev.HostID != q.HostID {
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
		Stats:         models.LogStoreStats{Driver: "mock"},
	}, nil
}

func (m *graphMockLogStore) Stats(context.Context, string) (models.LogStoreStats, error) {
	return models.LogStoreStats{Driver: "mock"}, nil
}

func (m *graphMockLogStore) Prune(context.Context, int) (int, error) { return 0, nil }
func (m *graphMockLogStore) Close() error                            { return nil }

func (m *graphMockLogStore) snapshot() ([]models.LogQuery, []models.SecurityLogEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]models.LogQuery(nil), m.queries...), append([]models.SecurityLogEvent(nil), m.events...)
}

type graphMultiHostLogStore struct {
	*graphMockLogStore
	mu           sync.Mutex
	multiCalls   int
	multiQueries []logstore.MultiHostRuntimeQuery
	hook         func(call int, q logstore.MultiHostRuntimeQuery) (logstore.MultiHostRuntimeResult, bool, error)
}

func (m *graphMultiHostLogStore) QueryRuntimeByHosts(_ context.Context, _ string, q logstore.MultiHostRuntimeQuery) (logstore.MultiHostRuntimeResult, error) {
	m.mu.Lock()
	m.multiCalls++
	call := m.multiCalls
	m.multiQueries = append(m.multiQueries, q)
	hook := m.hook
	m.mu.Unlock()
	if hook != nil {
		if res, handled, err := hook(call, q); handled {
			return res, err
		}
	}
	want := make(map[string]struct{}, len(q.HostIDs))
	for _, hid := range q.HostIDs {
		want[hid] = struct{}{}
	}
	_, events := m.snapshot()
	out := make(map[string][]models.SecurityLogEvent, len(q.HostIDs))
	for _, ev := range events {
		if _, ok := want[ev.HostID]; !ok {
			continue
		}
		if !q.Since.IsZero() && ev.Timestamp.Before(q.Since) {
			continue
		}
		if q.PerHostLimit > 0 && len(out[ev.HostID]) >= q.PerHostLimit {
			continue
		}
		out[ev.HostID] = append(out[ev.HostID], ev)
	}
	return logstore.MultiHostRuntimeResult{Events: out}, nil
}

func (m *graphMultiHostLogStore) multi() (int, []logstore.MultiHostRuntimeQuery) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.multiCalls, append([]logstore.MultiHostRuntimeQuery(nil), m.multiQueries...)
}

func runtimeLogEvent(id, hostID, source string, now time.Time) models.SecurityLogEvent {
	return models.SecurityLogEvent{
		ID:        id,
		HostID:    hostID,
		Timestamp: now.Add(-time.Minute),
		Source:    source,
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
	}
}

func runtimePathHosts(paths []models.AttackPath) map[string]bool {
	out := map[string]bool{}
	for _, path := range paths {
		if path.Kind == models.AttackPathInternetRuntime || path.Kind == models.AttackPathActiveIntrusion {
			out[path.HostID] = true
		}
	}
	return out
}

func TestAttackPathsMultiHostRuntimeDispatch(t *testing.T) {
	t.Parallel()
	t.Run("uses multi-host querier once", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		base := &graphMockLogStore{}
		ls := &graphMultiHostLogStore{graphMockLogStore: base}
		env := newGraphPerfEnv(t, st, st, ls)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "runtime-a", "prod")
		hostB := ingestTaggedGraphHost(t, env, "runtime-b", "prod")
		now := time.Now().UTC()
		base.Append(context.Background(), models.DefaultWorkspaceID, []models.SecurityLogEvent{
			runtimeLogEvent("evt-a", hostA, "ebpf", now),
			runtimeLogEvent("evt-b", hostB, "ebpf", now),
			runtimeLogEvent("evt-auth", hostB, "auth", now),
		})

		var resp models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &resp)
		requireStatus(t, r, http.StatusOK)

		calls, multiQueries := ls.multi()
		if calls != 1 || len(multiQueries) != 1 {
			t.Fatalf("QueryRuntimeByHosts calls = %d, queries = %d, want 1", calls, len(multiQueries))
		}
		if queries, _ := base.snapshot(); len(queries) != 0 {
			t.Fatalf("Query calls = %d, want 0", len(queries))
		}
		q := multiQueries[0]
		wantHosts := sortedStrings([]string{hostA, hostB})
		if got := sortedStrings(q.HostIDs); strings.Join(got, ",") != strings.Join(wantHosts, ",") {
			t.Fatalf("HostIDs = %v, want %v", got, wantHosts)
		}
		if q.PerHostLimit != 500 {
			t.Fatalf("PerHostLimit = %d, want 500", q.PerHostLimit)
		}
		if q.MaxScanRows != 500_000 {
			t.Fatalf("MaxScanRows = %d, want 500000", q.MaxScanRows)
		}
		if q.Since.IsZero() || q.Since.After(time.Now().UTC()) || q.Since.Before(time.Now().UTC().Add(-25*time.Hour)) {
			t.Fatalf("Since = %v", q.Since)
		}
		hostsWithRuntime := runtimePathHosts(resp.Paths)
		if !hostsWithRuntime[hostA] || !hostsWithRuntime[hostB] || len(hostsWithRuntime) != 2 {
			t.Fatalf("runtime path hosts = %v, want %s and %s", hostsWithRuntime, hostA, hostB)
		}
	})

	t.Run("preserves multi-host coverage past 50000 non-ebpf rows", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		ls, err := logstore.NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatalf("open parquet: %v", err)
		}
		t.Cleanup(func() { _ = ls.Close() })
		env := newGraphPerfEnv(t, st, st, ls)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "deep-a", "prod")
		hostB := ingestTaggedGraphHost(t, env, "deep-b", "prod")
		now := time.Now().UTC()

		const noiseCount = 50_050
		batch := make([]models.SecurityLogEvent, 0, noiseCount+2)
		evtA := runtimeLogEvent("evt-deep-a", hostA, "ebpf", now)
		evtA.Timestamp = now.Add(-2 * time.Hour)
		evtB := runtimeLogEvent("evt-deep-b", hostB, "ebpf", now)
		evtB.Timestamp = now.Add(-2*time.Hour - time.Second)
		batch = append(batch, evtA, evtB)
		for i := 0; i < noiseCount; i++ {
			batch = append(batch, models.SecurityLogEvent{
				ID:        fmt.Sprintf("noise-%05d", i),
				HostID:    hostA,
				Timestamp: now.Add(-time.Duration(noiseCount-i) * time.Millisecond),
				Source:    "sshd",
				Category:  "auth",
				Severity:  models.SeverityLow,
				Message:   "noise",
			})
		}
		if err := ls.Append(context.Background(), models.DefaultWorkspaceID, batch); err != nil {
			t.Fatalf("append logs: %v", err)
		}

		var resp models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &resp)
		requireStatus(t, r, http.StatusOK)
		hostsWithRuntime := runtimePathHosts(resp.Paths)
		if !hostsWithRuntime[hostA] || !hostsWithRuntime[hostB] {
			t.Fatalf("runtime path hosts = %v, want %s and %s beyond 50000 non-ebpf rows", hostsWithRuntime, hostA, hostB)
		}
	})

	t.Run("falls back to Query without multi-host support", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		ls := &graphMockLogStore{}
		env := newGraphPerfEnv(t, st, st, ls)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "fallback-a", "prod")
		hostB := ingestTaggedGraphHost(t, env, "fallback-b", "prod")
		now := time.Now().UTC()
		ls.Append(context.Background(), models.DefaultWorkspaceID, []models.SecurityLogEvent{
			runtimeLogEvent("evt-a", hostA, "ebpf", now),
			runtimeLogEvent("evt-b", hostB, "ebpf", now),
		})

		var resp models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &resp)
		requireStatus(t, r, http.StatusOK)

		queries, _ := ls.snapshot()
		if len(queries) == 0 {
			t.Fatal("expected fallback Query calls")
		}
		for _, q := range queries {
			if q.Source != "ebpf" {
				t.Fatalf("fallback query Source = %q, want ebpf", q.Source)
			}
		}
		hostsWithRuntime := runtimePathHosts(resp.Paths)
		if !hostsWithRuntime[hostA] || !hostsWithRuntime[hostB] || len(hostsWithRuntime) != 2 {
			t.Fatalf("runtime path hosts = %v, want %s and %s", hostsWithRuntime, hostA, hostB)
		}
	})

	t.Run("truncated multi-host scan continues from NextCursor for starved hosts", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		base := &graphMockLogStore{}
		ls := &graphMultiHostLogStore{graphMockLogStore: base}
		env := newGraphPerfEnv(t, st, st, ls)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "starved-cur-a", "prod")
		hostB := ingestTaggedGraphHost(t, env, "starved-cur-b", "prod")
		now := time.Now().UTC()
		evtA := runtimeLogEvent("evt-cur-a", hostA, "ebpf", now)
		evtB := runtimeLogEvent("evt-cur-b", hostB, "ebpf", now.Add(-2*time.Hour))
		cursor := logstore.EncodeCursor(now.Add(-time.Hour), "boundary-1")
		ls.hook = func(call int, q logstore.MultiHostRuntimeQuery) (logstore.MultiHostRuntimeResult, bool, error) {
			if call == 1 {
				return logstore.MultiHostRuntimeResult{
					Events:     map[string][]models.SecurityLogEvent{hostA: {evtA}},
					Truncated:  true,
					NextCursor: cursor,
				}, true, nil
			}
			return logstore.MultiHostRuntimeResult{
				Events: map[string][]models.SecurityLogEvent{hostB: {evtB}},
			}, true, nil
		}

		var resp models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &resp)
		requireStatus(t, r, http.StatusOK)

		calls, multiQueries := ls.multi()
		if calls != 2 || len(multiQueries) != 2 {
			t.Fatalf("QueryRuntimeByHosts calls = %d, want 2", calls)
		}
		if multiQueries[1].Cursor != cursor || len(multiQueries[1].HostIDs) != 1 || multiQueries[1].HostIDs[0] != hostB || multiQueries[1].MaxScanRows != 50_000 {
			t.Fatalf("continuation query = %+v, want cursor=%q host=[%s] maxScan=50000", multiQueries[1], cursor, hostB)
		}
		if queries, _ := base.snapshot(); len(queries) != 0 {
			t.Fatalf("unexpected fallback Query calls = %d", len(queries))
		}
		hostsWithRuntime := runtimePathHosts(resp.Paths)
		if !hostsWithRuntime[hostA] || !hostsWithRuntime[hostB] {
			t.Fatalf("runtime path hosts = %v, want %s and %s", hostsWithRuntime, hostA, hostB)
		}
	})

	t.Run("truncated multi-host scan without cursor falls back to per-host Query only for empty hosts", func(t *testing.T) {
		t.Parallel()
		st := openGraphPerfSQLite(t)
		base := &graphMockLogStore{}
		ls := &graphMultiHostLogStore{graphMockLogStore: base}
		env := newGraphPerfEnv(t, st, st, ls)
		env.setupAdmin()

		hostA := ingestTaggedGraphHost(t, env, "starved-fb-a", "prod")
		hostB := ingestTaggedGraphHost(t, env, "starved-fb-b", "prod")
		now := time.Now().UTC()
		evtA := runtimeLogEvent("evt-fb-a", hostA, "ebpf", now)
		evtB := runtimeLogEvent("evt-fb-b", hostB, "ebpf", now.Add(-2*time.Hour))
		base.Append(context.Background(), models.DefaultWorkspaceID, []models.SecurityLogEvent{evtA, evtB})
		ls.hook = func(call int, q logstore.MultiHostRuntimeQuery) (logstore.MultiHostRuntimeResult, bool, error) {
			return logstore.MultiHostRuntimeResult{
				Events:    map[string][]models.SecurityLogEvent{hostA: {evtA}},
				Truncated: true,
			}, true, nil
		}

		var resp models.AttackPathsResponse
		r := env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &resp)
		requireStatus(t, r, http.StatusOK)

		queries, _ := base.snapshot()
		if len(queries) != 1 || queries[0].HostID != hostB || queries[0].Source != "ebpf" {
			t.Fatalf("fallback queries = %+v, want single ebpf query for %s", queries, hostB)
		}
		hostsWithRuntime := runtimePathHosts(resp.Paths)
		if !hostsWithRuntime[hostA] || !hostsWithRuntime[hostB] {
			t.Fatalf("runtime path hosts = %v, want %s and %s", hostsWithRuntime, hostA, hostB)
		}
	})
}
