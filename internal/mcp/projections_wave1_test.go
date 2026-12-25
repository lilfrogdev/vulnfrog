package mcp

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type wave1MCPStore struct {
	store.Store
	mu                  sync.Mutex
	projectionKinds     []store.SnapshotProjectionKind
	projectionHostIDs   [][]string
	legacySnapshotCalls int
	findingFilters      []store.FindingFilter
	beforeFindings      func()
}

func (c *wave1MCPStore) GetLatestSnapshotProjections(ctx context.Context, workspaceID string, hostIDs []string, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	c.mu.Lock()
	c.projectionKinds = append(c.projectionKinds, kind)
	c.projectionHostIDs = append(c.projectionHostIDs, append([]string(nil), hostIDs...))
	c.mu.Unlock()
	return c.Store.GetLatestSnapshotProjections(ctx, workspaceID, hostIDs, kind)
}

func (c *wave1MCPStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.mu.Lock()
	c.legacySnapshotCalls++
	c.mu.Unlock()
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (c *wave1MCPStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	copied := filter
	copied.HostIDs = append([]string(nil), filter.HostIDs...)
	copied.Categories = append([]models.FindingCategory(nil), filter.Categories...)
	if filter.Tags != nil {
		copied.Tags = make(map[string]string, len(filter.Tags))
		for k, v := range filter.Tags {
			copied.Tags[k] = v
		}
	}
	c.mu.Lock()
	c.findingFilters = append(c.findingFilters, copied)
	hook := c.beforeFindings
	c.beforeFindings = nil
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	return c.Store.ListFindings(ctx, workspaceID, filter)
}

func (c *wave1MCPStore) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.projectionKinds = nil
	c.projectionHostIDs = nil
	c.legacySnapshotCalls = 0
	c.findingFilters = nil
	c.beforeFindings = nil
}

func (c *wave1MCPStore) projections() ([]store.SnapshotProjectionKind, [][]string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kinds := append([]store.SnapshotProjectionKind(nil), c.projectionKinds...)
	hostIDs := make([][]string, len(c.projectionHostIDs))
	for i := range c.projectionHostIDs {
		hostIDs[i] = append([]string(nil), c.projectionHostIDs[i]...)
	}
	return kinds, hostIDs, c.legacySnapshotCalls
}

func (c *wave1MCPStore) lastFindingFilter() store.FindingFilter {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.findingFilters) == 0 {
		return store.FindingFilter{}
	}
	return c.findingFilters[len(c.findingFilters)-1]
}

func (c *wave1MCPStore) findingFilterCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.findingFilters)
}

func newWave1MCPTestServer(t *testing.T) (*Server, *sqlite.SQLiteStore, *auth.LocalAdminAuth, *wave1MCPStore) {
	t.Helper()
	st := testdb.OpenMemory(t, mcpTestTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	wrapped := &wave1MCPStore{Store: st}
	s := NewServer(Options{
		Store: wrapped,
		Auth:  a,
		Triage: analyzer.NewTriageEngine(analyzer.TriageOptions{
			StaticAdvisories: mcpTestStaticAdvisories(),
			OfflineOnly:      true,
		}),
		BaseURL: "https://vulnfrog.test",
	})
	return s, st, a, wrapped
}

func seedWave1ProcessHosts(t *testing.T, st store.Store, count int) {
	t.Helper()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("hst_proc_%02d", i)
		hostname := fmt.Sprintf("proc-host-%02d", i)
		processes := []models.ProcessInfo{{
			PID: 1000 + i, PPID: 1, User: "root",
			Comm: fmt.Sprintf("svc-%02d-a", i), Args: fmt.Sprintf("--worker=%02d", i),
		}}
		if i == 0 {
			processes = []models.ProcessInfo{{PID: 100, PPID: 1, User: "root", Comm: "svc-00-a", Args: "--host=00"}}
		}
		if i == 1 {
			processes = []models.ProcessInfo{
				{PID: 200, PPID: 1, User: "root", Comm: "svc-01-a", Args: "--host=01"},
				{PID: 201, PPID: 200, User: "redis", Comm: "svc-01-b", Args: "--child=01"},
			}
		}
		host := models.Host{
			ID: id, WorkspaceID: ws, Hostname: hostname, OS: "linux",
			Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
		}
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("upsert process host %s: %v", id, err)
		}
		snap := models.Snapshot{
			ID: "snap_" + id, WorkspaceID: ws, HostID: id, CollectedAt: now, CreatedAt: now,
			Facts: models.SnapshotFacts{
				Host:      models.HostMetadata{Hostname: hostname, OS: "linux"},
				Processes: processes,
			},
		}
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("create process snapshot %s: %v", id, err)
		}
		host.LatestSnapshotID = snap.ID
		host.LastSnapshotAt = &snap.CollectedAt
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("update process host %s: %v", id, err)
		}
	}
}

func requireStringSliceEqual(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s = %v, want %v", label, got, want)
		}
	}
}

func TestWave1SearchProcessesBatchesAndEarlyStops(t *testing.T) {
	t.Parallel()
	s, st, a, counted := newWave1MCPTestServer(t)
	seedWave1ProcessHosts(t, st, 25)
	ctx := context.Background()
	allHosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	if len(allHosts) != 25 {
		t.Fatalf("seeded hosts = %d, want 25", len(allHosts))
	}
	token := createKey(t, a, "wave1-process-reader", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "search_inventory", map[string]any{
		"type":  "processes",
		"limit": 2,
	})
	if isErr {
		t.Fatalf("search_inventory processes limit=2 error: %s", text)
	}
	items := asSlice(t, result["items"])
	if len(items) != 2 || result["total"] != float64(2) {
		t.Fatalf("limit=2 process result = %+v, want 2 items", result)
	}
	first, second := asMap(t, items[0]), asMap(t, items[1])
	if first["host_id"] != allHosts[0].ID || first["hostname"] != allHosts[0].Hostname ||
		first["pid"] != float64(100) || first["comm"] != "svc-00-a" {
		t.Fatalf("first process = %+v, want host %s pid 100 first", first, allHosts[0].ID)
	}
	if second["host_id"] != allHosts[1].ID || second["hostname"] != allHosts[1].Hostname ||
		second["pid"] != float64(200) || second["ppid"] != float64(1) ||
		second["user"] != "root" || second["comm"] != "svc-01-a" || second["args"] != "--host=01" {
		t.Fatalf("second process = %+v, want host %s pid 200 first", second, allHosts[1].ID)
	}
	for _, key := range []string{"host_id", "hostname", "pid", "ppid", "user", "comm", "args"} {
		if _, ok := first[key]; !ok {
			t.Fatalf("process item missing %q: %+v", key, first)
		}
	}
	kinds, batches, legacy := counted.projections()
	if len(kinds) != 1 || kinds[0] != store.SnapshotProjectionProcesses {
		t.Fatalf("projection kinds = %v, want [%s]", kinds, store.SnapshotProjectionProcesses)
	}
	if len(batches) != 1 || len(batches[0]) != processSearchHostBatchSize {
		t.Fatalf("projection host batches = %v, want one batch of %d", batches, processSearchHostBatchSize)
	}
	wantBatch := make([]string, 0, processSearchHostBatchSize)
	for _, host := range allHosts[:processSearchHostBatchSize] {
		wantBatch = append(wantBatch, host.ID)
	}
	requireStringSliceEqual(t, "first process batch host IDs", batches[0], wantBatch)
	if legacy != 0 {
		t.Fatalf("legacy GetLatestSnapshots calls = %d, want 0", legacy)
	}

	counted.reset()
	result, text, isErr = callTool(t, s, token, "search_inventory", map[string]any{
		"type":  "processes",
		"limit": 3,
	})
	if isErr {
		t.Fatalf("search_inventory processes limit=3 error: %s", text)
	}
	items = asSlice(t, result["items"])
	if len(items) != 3 {
		t.Fatalf("limit=3 process count = %d, want 3", len(items))
	}
	if got := asMap(t, items[2]); got["host_id"] != allHosts[1].ID || got["pid"] != float64(201) || got["comm"] != "svc-01-b" {
		t.Fatalf("third process = %+v, want second process of host %s", got, allHosts[1].ID)
	}
	kinds, batches, _ = counted.projections()
	if len(kinds) != 1 || kinds[0] != store.SnapshotProjectionProcesses || len(batches) != 1 || len(batches[0]) != processSearchHostBatchSize {
		t.Fatalf("limit=3 projections kinds=%v batches=%v, want one processes batch of %d", kinds, batches, processSearchHostBatchSize)
	}
}

func TestWave1SearchProcessesHostnameFallback(t *testing.T) {
	t.Parallel()
	s, st, a, _ := newWave1MCPTestServer(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{
		ID: "hst_proc_fallback", WorkspaceID: ws, Hostname: "", OS: "linux",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert fallback host: %v", err)
	}
	snap := models.Snapshot{
		ID: "snap_fallback", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:      models.HostMetadata{Hostname: "snapshot-hostname", OS: "linux"},
			Processes: []models.ProcessInfo{{PID: 42, PPID: 1, User: "root", Comm: "fallback-proc"}},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("create fallback snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update fallback host: %v", err)
	}
	token := createKey(t, a, "wave1-fallback-reader", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "search_inventory", map[string]any{
		"type":    "processes",
		"host_id": host.ID,
		"query":   "snapshot-hostname",
	})
	if isErr {
		t.Fatalf("search_inventory fallback error: %s", text)
	}
	items := asSlice(t, result["items"])
	if len(items) != 1 {
		t.Fatalf("fallback process count = %d, want 1", len(items))
	}
	item := asMap(t, items[0])
	if item["hostname"] != "snapshot-hostname" || item["host_id"] != host.ID || item["comm"] != "fallback-proc" {
		t.Fatalf("fallback process = %+v", item)
	}
}

func TestWave1GetAttackPathsTagFilterUsesHostIDs(t *testing.T) {
	t.Parallel()
	s, st, a, counted := newWave1MCPTestServer(t)
	prod := seedGraphHost(t, st, "hst_wave1_prod", "wave1-prod", map[string]string{"env": "prod"}, true)
	dev := seedGraphHost(t, st, "hst_wave1_dev", "wave1-dev", map[string]string{"env": "dev"}, true)
	seedGraphCVEFinding(t, st, prod.ID, "fnd_wave1_prod", models.SeverityCritical, "CVE-2024-3094")
	seedGraphCVEFinding(t, st, dev.ID, "fnd_wave1_dev", models.SeverityHigh, "CVE-2024-9999")
	token := createKey(t, a, "wave1-findings-reader", models.PermFindingsRead)

	counted.reset()
	result, text, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{
		"tags": map[string]string{"env": "prod"},
	})
	if isErr {
		t.Fatalf("get_attack_paths tag filter error: %s", text)
	}
	if result["total_hosts"] != float64(1) {
		t.Fatalf("tag-filtered total_hosts = %v, want 1", result["total_hosts"])
	}
	for _, raw := range asSlice(t, result["paths"]) {
		if got := asMap(t, raw)["host_id"]; got != prod.ID {
			t.Fatalf("tag-filtered path host = %v, want %s", got, prod.ID)
		}
	}
	if calls := counted.findingFilterCalls(); calls != 1 {
		t.Fatalf("get_attack_paths ListFindings calls = %d, want 1", calls)
	}
	filter := counted.lastFindingFilter()
	requireStringSliceEqual(t, "get_attack_paths ListFindings HostIDs", filter.HostIDs, []string{prod.ID})
	if filter.HostID != "" || filter.Tags["env"] != "prod" {
		t.Fatalf("get_attack_paths ListFindings filter = %+v, want HostIDs [%s] and Tags env=prod", filter, prod.ID)
	}
	if len(asSlice(t, result["paths"])) == 0 {
		t.Fatalf("baseline get_attack_paths unexpectedly returned no paths")
	}

	counted.reset()
	counted.mu.Lock()
	counted.beforeFindings = func() {
		_, _ = st.SetHostTags(context.Background(), models.DefaultWorkspaceID, prod.ID, map[string]string{"env": "dev"}, time.Now().UTC())
	}
	counted.mu.Unlock()
	retagged, text, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{
		"tags": map[string]string{"env": "prod"},
	})
	if isErr {
		t.Fatalf("get_attack_paths retagged error: %s", text)
	}
	if paths := asSlice(t, retagged["paths"]); len(paths) != 0 {
		t.Fatalf("retagged host findings leaked into get_attack_paths: %+v", paths)
	}
}

func TestWave1MCPSnapshotProjections(t *testing.T) {
	t.Parallel()
	s, st, a, counted := newWave1MCPTestServer(t)
	host := seedProjectionHost(t, st)
	token := createKey(t, a, "wave1-reader", auth.ScopeRead)

	assertProjection := func(label string, kind store.SnapshotProjectionKind) {
		t.Helper()
		kinds, batches, legacy := counted.projections()
		if len(kinds) != 1 || kinds[0] != kind {
			t.Fatalf("%s projection kinds = %v, want [%s]", label, kinds, kind)
		}
		if len(batches) != 1 {
			t.Fatalf("%s projection batches = %v, want one", label, batches)
		}
		requireStringSliceEqual(t, label+" projection host IDs", batches[0], []string{host.ID})
		if legacy != 0 {
			t.Fatalf("%s legacy GetLatestSnapshots calls = %d, want 0", label, legacy)
		}
	}

	counted.reset()
	runtimeSummary, text, isErr := callTool(t, s, token, "get_runtime_summary", map[string]any{})
	if isErr {
		t.Fatalf("get_runtime_summary error: %s", text)
	}
	if runtimeSummary["total_hosts"] != float64(1) || runtimeSummary["active_sensors"] != float64(1) {
		t.Fatalf("get_runtime_summary = %+v, want 1 active host", runtimeSummary)
	}
	hosts := asSlice(t, runtimeSummary["hosts"])
	sensor := asMap(t, asMap(t, hosts[0])["sensor"])
	if sensor["active"] != true || sensor["mode"] != "detect" {
		t.Fatalf("get_runtime_summary sensor = %+v, want active detect", sensor)
	}
	assertProjection("get_runtime_summary", store.SnapshotProjectionRuntime)

	counted.reset()
	fimStatus, text, isErr := callTool(t, s, token, "get_fim_status", map[string]any{})
	if isErr {
		t.Fatalf("get_fim_status error: %s", text)
	}
	entries := asSlice(t, fimStatus["entries"])
	if len(entries) != 1 || asMap(t, entries[0])["path"] != "/etc/passwd" {
		t.Fatalf("get_fim_status entries = %+v, want /etc/passwd", entries)
	}
	assertProjection("get_fim_status", store.SnapshotProjectionFIM)

	counted.reset()
	complianceSummary, text, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if isErr {
		t.Fatalf("get_compliance_summary error: %s", text)
	}
	if complianceSummary["total_hosts"] != float64(1) {
		t.Fatalf("get_compliance_summary total_hosts = %v, want 1", complianceSummary["total_hosts"])
	}
	assertProjection("get_compliance_summary", store.SnapshotProjectionCompliance)

	counted.reset()
	cryptoPosture, text, isErr := callTool(t, s, token, "get_crypto_posture", map[string]any{})
	if isErr {
		t.Fatalf("get_crypto_posture error: %s", text)
	}
	cryptoHosts := asSlice(t, cryptoPosture["hosts"])
	if len(cryptoHosts) != 1 || asMap(t, cryptoHosts[0])["host_id"] != host.ID || asMap(t, cryptoHosts[0])["fips_enabled"] != true {
		t.Fatalf("get_crypto_posture hosts = %+v, want host %s with fips enabled", cryptoHosts, host.ID)
	}
	assertProjection("get_crypto_posture", store.SnapshotProjectionCrypto)
}

// Preserve snapshot call accounting for existing compliance tag filter tests.
func (c *complianceReadCountingStore) GetLatestSnapshotProjections(ctx context.Context, workspaceID string, hostIDs []string, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	c.snapshotCalls++
	return c.Store.GetLatestSnapshotProjections(ctx, workspaceID, hostIDs, kind)
}
