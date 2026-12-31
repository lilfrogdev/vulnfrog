package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type wave1APIStore struct {
	store.Store
	inner *sqlite.SQLiteStore

	mu                  sync.Mutex
	projectionCalls     map[store.SnapshotProjectionKind]int
	projectionHostSizes []int
	legacySnapshots     int
	queueDepthCalls     int
	failNextQueueDepth  bool
	findingFilters      []store.FindingFilter
	overviewFilters     []store.FindingFilter
	beforeFindings      func()
	beforeOverview      func()
}

func newWave1APIStore(inner *sqlite.SQLiteStore) *wave1APIStore {
	return &wave1APIStore{
		Store:           inner,
		inner:           inner,
		projectionCalls: map[store.SnapshotProjectionKind]int{},
	}
}

func (c *wave1APIStore) GetLatestSnapshotProjections(ctx context.Context, workspaceID string, hostIDs []string, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	c.mu.Lock()
	c.projectionCalls[kind]++
	c.projectionHostSizes = append(c.projectionHostSizes, len(hostIDs))
	c.mu.Unlock()
	return c.Store.GetLatestSnapshotProjections(ctx, workspaceID, hostIDs, kind)
}

func (c *wave1APIStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.mu.Lock()
	c.legacySnapshots++
	c.mu.Unlock()
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (c *wave1APIStore) CountPendingDeliveriesByKind(ctx context.Context) (map[string]int, error) {
	c.mu.Lock()
	c.queueDepthCalls++
	fail := c.failNextQueueDepth
	c.failNextQueueDepth = false
	c.mu.Unlock()
	if fail {
		return nil, fmt.Errorf("injected queue depth failure")
	}
	return c.inner.CountPendingDeliveriesByKind(ctx)
}

func (c *wave1APIStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	copied := cloneFindingFilter(filter)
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

func (c *wave1APIStore) GetFleetFindingOverview(ctx context.Context, workspaceID string, filter store.FindingFilter, topLimit int) (store.FleetFindingOverview, error) {
	copied := cloneFindingFilter(filter)
	c.mu.Lock()
	c.overviewFilters = append(c.overviewFilters, copied)
	hook := c.beforeOverview
	c.beforeOverview = nil
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	return c.Store.GetFleetFindingOverview(ctx, workspaceID, filter, topLimit)
}

func cloneFindingFilter(filter store.FindingFilter) store.FindingFilter {
	copied := filter
	copied.HostIDs = append([]string(nil), filter.HostIDs...)
	copied.Categories = append([]models.FindingCategory(nil), filter.Categories...)
	if filter.Tags != nil {
		copied.Tags = make(map[string]string, len(filter.Tags))
		for k, v := range filter.Tags {
			copied.Tags[k] = v
		}
	}
	return copied
}

func (c *wave1APIStore) lastOverviewFilter() store.FindingFilter {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.overviewFilters) == 0 {
		return store.FindingFilter{}
	}
	return c.overviewFilters[len(c.overviewFilters)-1]
}

func (c *wave1APIStore) resetCounts() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.projectionCalls = map[store.SnapshotProjectionKind]int{}
	c.projectionHostSizes = nil
	c.legacySnapshots = 0
	c.queueDepthCalls = 0
	c.findingFilters = nil
	c.overviewFilters = nil
	c.beforeFindings = nil
	c.beforeOverview = nil
}

func (c *wave1APIStore) projections() (map[store.SnapshotProjectionKind]int, []int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kinds := make(map[store.SnapshotProjectionKind]int, len(c.projectionCalls))
	for kind, count := range c.projectionCalls {
		kinds[kind] = count
	}
	return kinds, append([]int(nil), c.projectionHostSizes...), c.legacySnapshots
}

func (c *wave1APIStore) queueCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.queueDepthCalls
}

func (c *wave1APIStore) lastFindingFilter() store.FindingFilter {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.findingFilters) == 0 {
		return store.FindingFilter{}
	}
	return c.findingFilters[len(c.findingFilters)-1]
}

func (c *wave1APIStore) findingFilterCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.findingFilters)
}

func newWave1APITestEnv(t *testing.T, configure ...func(*api.Options)) (*testEnv, *wave1APIStore, *sqlite.SQLiteStore) {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	wrapped := newWave1APIStore(st)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	opts := api.Options{
		Store:                  wrapped,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableAnalysisWorkers: true,
		DisableOutboxWorkers:   true,
	}
	for _, fn := range configure {
		if fn != nil {
			fn(&opts)
		}
	}
	server := api.NewServer(opts)
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &testEnv{
		t:           t,
		server:      ts,
		client:      &http.Client{Jar: jar},
		store:       st,
		auth:        a,
		serverStore: wrapped,
		apiServer:   server,
	}, wrapped, st
}

func seedWave1Outbox(t *testing.T, st *sqlite.SQLiteStore, count int) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < count; i++ {
		ok, err := st.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
			ID:            fmt.Sprintf("dlv_wave1_%02d", i),
			WorkspaceID:   models.DefaultWorkspaceID,
			Kind:          models.DeliveryKindWebhook,
			DedupeKey:     fmt.Sprintf("wave1:%02d", i),
			PayloadJSON:   `{}`,
			MaxAttempts:   1,
			NextAttemptAt: now.Add(-time.Minute),
		})
		if err != nil || !ok {
			t.Fatalf("enqueue outbox item %d: ok=%v err=%v", i, ok, err)
		}
	}
}

func TestWave1OutboxQueueMetricsDebounce(t *testing.T) {
	t.Parallel()
	t.Run("full batches debounce then idle drain refreshes", func(t *testing.T) {
		t.Parallel()
		fixedNow := time.Now().UTC().Truncate(time.Second)
		reg := metrics.NewRegistry()
		env, counted, st := newWave1APITestEnv(t, func(o *api.Options) {
			o.Metrics = reg
			o.OutboxMaxWorkers = 2
			o.Now = func() time.Time { return fixedNow }
		})
		seedWave1Outbox(t, st, 12)
		ctx := context.Background()

		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
			t.Fatalf("first batch processed = %d, want 2", n)
		}
		if calls := counted.queueCalls(); calls != 1 {
			t.Fatalf("queue depth calls after first batch = %d, want 1", calls)
		}
		if got := metricSample(t, reg, `vulnfrog_delivery_queue_depth{kind="alert"}`); got != 10 {
			t.Fatalf("queue depth metric after first batch = %v, want 10", got)
		}
		for i := 0; i < 4; i++ {
			if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
				t.Fatalf("backlog batch %d processed = %d, want 2", i+2, n)
			}
		}
		if calls := counted.queueCalls(); calls != 1 {
			t.Fatalf("queue depth calls during debounced drain = %d, want 1", calls)
		}
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
			t.Fatalf("final full batch processed = %d, want 2", n)
		}
		if calls := counted.queueCalls(); calls != 1 {
			t.Fatalf("queue depth calls after full batches = %d, want 1", calls)
		}
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 0 {
			t.Fatalf("idle drain processed = %d, want 0", n)
		}
		if calls := counted.queueCalls(); calls != 2 {
			t.Fatalf("queue depth calls after idle drain = %d, want 2", calls)
		}
		if got := metricSample(t, reg, `vulnfrog_delivery_queue_depth{kind="alert"}`); got != 0 {
			t.Fatalf("queue depth metric after drain = %v, want 0", got)
		}
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 0 {
			t.Fatalf("repeated idle poll processed = %d, want 0", n)
		}
		if calls := counted.queueCalls(); calls != 2 {
			t.Fatalf("repeated idle poll refreshed redundantly: calls = %d, want 2", calls)
		}
		fixedNow = fixedNow.Add(-2 * time.Second)
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 0 {
			t.Fatalf("backward clock poll processed = %d, want 0", n)
		}
		if calls := counted.queueCalls(); calls != 3 {
			t.Fatalf("backward clock movement did not refresh: calls = %d, want 3", calls)
		}
	})

	t.Run("partial final batch refreshes immediately", func(t *testing.T) {
		t.Parallel()
		fixedNow := time.Now().UTC().Truncate(time.Second)
		reg := metrics.NewRegistry()
		env, counted, st := newWave1APITestEnv(t, func(o *api.Options) {
			o.Metrics = reg
			o.OutboxMaxWorkers = 2
			o.Now = func() time.Time { return fixedNow }
		})
		seedWave1Outbox(t, st, 5)
		ctx := context.Background()

		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
			t.Fatalf("first batch processed = %d, want 2", n)
		}
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
			t.Fatalf("second batch processed = %d, want 2", n)
		}
		if calls := counted.queueCalls(); calls != 1 {
			t.Fatalf("queue depth calls before drain completion = %d, want 1", calls)
		}
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 1 {
			t.Fatalf("partial final batch processed = %d, want 1", n)
		}
		if calls := counted.queueCalls(); calls != 2 {
			t.Fatalf("queue depth calls after partial final batch = %d, want 2", calls)
		}
		if got := metricSample(t, reg, `vulnfrog_delivery_queue_depth{kind="alert"}`); got != 0 {
			t.Fatalf("queue depth metric after drain = %v, want 0", got)
		}
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 0 {
			t.Fatalf("post-partial empty poll processed = %d, want 0", n)
		}
		if calls := counted.queueCalls(); calls != 2 {
			t.Fatalf("post-partial empty poll refreshed redundantly: calls = %d, want 2", calls)
		}
	})

	t.Run("failed drain refresh retries on next poll", func(t *testing.T) {
		t.Parallel()
		fixedNow := time.Now().UTC().Truncate(time.Second)
		reg := metrics.NewRegistry()
		env, counted, st := newWave1APITestEnv(t, func(o *api.Options) {
			o.Metrics = reg
			o.OutboxMaxWorkers = 2
			o.Now = func() time.Time { return fixedNow }
		})
		seedWave1Outbox(t, st, 3)
		ctx := context.Background()

		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
			t.Fatalf("first batch processed = %d, want 2", n)
		}
		if got := metricSample(t, reg, `vulnfrog_delivery_queue_depth{kind="alert"}`); got != 1 {
			t.Fatalf("queue depth after first batch = %v, want 1", got)
		}
		counted.mu.Lock()
		counted.failNextQueueDepth = true
		counted.mu.Unlock()
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 1 {
			t.Fatalf("final partial batch processed = %d, want 1", n)
		}
		if calls := counted.queueCalls(); calls != 2 {
			t.Fatalf("queue depth calls after failed drain refresh = %d, want 2", calls)
		}
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 0 {
			t.Fatalf("retry empty poll processed = %d, want 0", n)
		}
		if calls := counted.queueCalls(); calls != 3 {
			t.Fatalf("failed drain refresh did not retry on next poll: calls = %d, want 3", calls)
		}
		if got := metricSample(t, reg, `vulnfrog_delivery_queue_depth{kind="alert"}`); got != 0 {
			t.Fatalf("queue depth after retried drain refresh = %v, want 0", got)
		}
	})

	t.Run("refresh resumes after min interval", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC().Truncate(time.Second)
		reg := metrics.NewRegistry()
		env, counted, st := newWave1APITestEnv(t, func(o *api.Options) {
			o.Metrics = reg
			o.OutboxMaxWorkers = 2
			o.Now = func() time.Time { return now }
		})
		seedWave1Outbox(t, st, 4)
		ctx := context.Background()

		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
			t.Fatalf("first batch processed = %d, want 2", n)
		}
		if calls := counted.queueCalls(); calls != 1 {
			t.Fatalf("queue depth calls after first batch = %d, want 1", calls)
		}
		now = now.Add(6 * time.Second)
		if n := env.apiServer.ProcessDeliveryOutboxOnce(ctx); n != 2 {
			t.Fatalf("second batch processed = %d, want 2", n)
		}
		if calls := counted.queueCalls(); calls != 2 {
			t.Fatalf("queue depth calls after interval expiry = %d, want 2", calls)
		}
	})
}

func TestWave1RESTSnapshotProjections(t *testing.T) {
	t.Parallel()
	env, counted, st := newWave1APITestEnv(t)
	env.setupAdmin()
	hostID := seedRBACHost(t, st)

	t.Run("runtime summary", func(t *testing.T) {
		counted.resetCounts()
		var summary models.RuntimeSummaryResponse
		resp := env.request(http.MethodGet, "/api/v1/runtime/summary", nil, "", &summary)
		requireStatus(t, resp, http.StatusOK)
		if summary.TotalHosts != 1 || summary.ActiveSensors != 1 || len(summary.Hosts) != 1 {
			t.Fatalf("runtime summary = %+v, want 1 active host", summary)
		}
		if summary.Hosts[0].HostID != hostID || summary.Hosts[0].Sensor.Mode != models.RuntimeModeCoreEBPF {
			t.Fatalf("runtime host summary = %+v", summary.Hosts[0])
		}
		requireWave1Projection(t, counted, store.SnapshotProjectionRuntime, 1)
	})

	t.Run("fim status", func(t *testing.T) {
		counted.resetCounts()
		var fim models.FIMStatusResponse
		resp := env.request(http.MethodGet, "/api/v1/fim", nil, "", &fim)
		requireStatus(t, resp, http.StatusOK)
		if fim.Summary.TotalHosts != 1 || fim.Summary.MonitoredFiles != 1 || len(fim.Entries) != 1 {
			t.Fatalf("fim status = %+v", fim)
		}
		if fim.Entries[0].HostID != hostID || fim.Entries[0].Path != "/etc/passwd" {
			t.Fatalf("fim entry = %+v", fim.Entries[0])
		}
		requireWave1Projection(t, counted, store.SnapshotProjectionFIM, 1)
	})

	t.Run("compliance summary", func(t *testing.T) {
		counted.resetCounts()
		var summary models.ComplianceSummary
		resp := env.request(http.MethodGet, "/api/v1/compliance/summary", nil, "", &summary)
		requireStatus(t, resp, http.StatusOK)
		if summary.TotalHosts != 1 || len(summary.HostMatrix) != 1 || summary.HostMatrix[0].HostID != hostID {
			t.Fatalf("compliance summary = %+v", summary)
		}
		if !summary.HostMatrix[0].FIPSEnabled || !summary.HostMatrix[0].Collected {
			t.Fatalf("compliance host row = %+v", summary.HostMatrix[0])
		}
		requireWave1Projection(t, counted, store.SnapshotProjectionCompliance, 1)
	})

	t.Run("compliance oscal", func(t *testing.T) {
		counted.resetCounts()
		resp, raw := env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json", nil, "")
		requireStatus(t, resp, http.StatusOK)
		var doc struct {
			AssessmentResults struct {
				UUID string `json:"uuid"`
			} `json:"assessment-results"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("decode oscal: %v: %s", err, raw)
		}
		if doc.AssessmentResults.UUID == "" {
			t.Fatalf("oscal response missing assessment-results uuid: %s", raw)
		}
		requireWave1Projection(t, counted, store.SnapshotProjectionCompliance, 1)
	})

	t.Run("crypto posture", func(t *testing.T) {
		counted.resetCounts()
		var posture models.CryptoPostureResponse
		resp := env.request(http.MethodGet, "/api/v1/crypto", nil, "", &posture)
		requireStatus(t, resp, http.StatusOK)
		if len(posture.Hosts) != 1 || posture.Hosts[0].HostID != hostID || !posture.Hosts[0].FIPSEnabled {
			t.Fatalf("crypto posture = %+v", posture)
		}
		requireWave1Projection(t, counted, store.SnapshotProjectionCrypto, 1)
	})

	t.Run("compliance tag filter pushes host ids and keeps tag predicate", func(t *testing.T) {
		counted.resetCounts()
		var summary models.ComplianceSummary
		resp := env.request(http.MethodGet, "/api/v1/compliance/summary?tag=env=prod", nil, "", &summary)
		requireStatus(t, resp, http.StatusOK)
		if summary.TotalHosts != 1 {
			t.Fatalf("tagged compliance summary total_hosts = %d, want 1", summary.TotalHosts)
		}
		requireWave1Projection(t, counted, store.SnapshotProjectionCompliance, 1)
		filter := counted.lastFindingFilter()
		if len(filter.HostIDs) != 1 || filter.HostIDs[0] != hostID || filter.Tags["env"] != "prod" {
			t.Fatalf("tagged compliance ListFindings filter = %+v, want HostIDs [%s] and Tags env=prod", filter, hostID)
		}
	})

	t.Run("retagged host excluded from compliance and overview findings", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC()
		if _, err := st.SetHostTags(ctx, models.DefaultWorkspaceID, hostID, map[string]string{"env": "prod"}, now); err != nil {
			t.Fatalf("seed prod tag: %v", err)
		}
		t.Cleanup(func() {
			_, _ = st.SetHostTags(ctx, models.DefaultWorkspaceID, hostID, map[string]string{"env": "prod"}, time.Now().UTC())
		})
		var baselineOV models.FleetOverview
		resp := env.request(http.MethodGet, "/api/v1/overview?tag=env=prod", nil, "", &baselineOV)
		requireStatus(t, resp, http.StatusOK)
		if baselineOV.FindingCounts.Critical+baselineOV.FindingCounts.High == 0 {
			t.Fatalf("baseline overview unexpectedly has zero critical/high findings: %+v", baselineOV.FindingCounts)
		}

		counted.resetCounts()
		counted.mu.Lock()
		counted.beforeOverview = func() {
			_, _ = st.SetHostTags(ctx, models.DefaultWorkspaceID, hostID, map[string]string{"env": "dev"}, time.Now().UTC())
		}
		counted.mu.Unlock()
		var ov models.FleetOverview
		resp = env.request(http.MethodGet, "/api/v1/overview?tag=env=prod", nil, "", &ov)
		requireStatus(t, resp, http.StatusOK)
		ovFilter := counted.lastOverviewFilter()
		if len(ovFilter.HostIDs) != 1 || ovFilter.HostIDs[0] != hostID || ovFilter.Tags["env"] != "prod" {
			t.Fatalf("tagged overview filter = %+v, want HostIDs [%s] and Tags env=prod", ovFilter, hostID)
		}
		if ov.FindingCounts.Critical != 0 || ov.FindingCounts.High != 0 || len(ov.TopToxicFindings) != 0 {
			t.Fatalf("retagged host findings leaked into overview: counts=%+v top=%+v", ov.FindingCounts, ov.TopToxicFindings)
		}

		if _, err := st.SetHostTags(ctx, models.DefaultWorkspaceID, hostID, map[string]string{"env": "prod"}, time.Now().UTC()); err != nil {
			t.Fatalf("restore prod tag: %v", err)
		}
		var baselineSummary models.ComplianceSummary
		resp = env.request(http.MethodGet, "/api/v1/compliance/summary?tag=env=prod", nil, "", &baselineSummary)
		requireStatus(t, resp, http.StatusOK)
		if len(baselineSummary.HostMatrix) != 1 || baselineSummary.HostMatrix[0].OpenFindings == 0 {
			t.Fatalf("baseline compliance summary unexpectedly has zero open findings: %+v", baselineSummary.HostMatrix)
		}

		counted.resetCounts()
		counted.mu.Lock()
		counted.beforeFindings = func() {
			_, _ = st.SetHostTags(ctx, models.DefaultWorkspaceID, hostID, map[string]string{"env": "dev"}, time.Now().UTC())
		}
		counted.mu.Unlock()
		var summary models.ComplianceSummary
		resp = env.request(http.MethodGet, "/api/v1/compliance/summary?tag=env=prod", nil, "", &summary)
		requireStatus(t, resp, http.StatusOK)
		if len(summary.HostMatrix) != 1 || summary.HostMatrix[0].OpenFindings != 0 {
			t.Fatalf("retagged host findings leaked into compliance summary: %+v", summary.HostMatrix)
		}
	})

	t.Run("compliance zero-match tag skips findings", func(t *testing.T) {
		counted.resetCounts()
		var summary models.ComplianceSummary
		resp := env.request(http.MethodGet, "/api/v1/compliance/summary?tag=env=staging", nil, "", &summary)
		requireStatus(t, resp, http.StatusOK)
		if summary.TotalHosts != 0 {
			t.Fatalf("zero-match tagged compliance summary total_hosts = %d, want 0", summary.TotalHosts)
		}
		if got := counted.findingFilterCount(); got != 0 {
			t.Fatalf("zero-match tagged compliance ListFindings calls = %d, want 0", got)
		}
		kinds, sizes, legacy := counted.projections()
		if kinds[store.SnapshotProjectionCompliance] != 0 || len(sizes) != 0 || legacy != 0 {
			t.Fatalf("zero-match tagged compliance queried snapshots: kinds=%v sizes=%v legacy=%d", kinds, sizes, legacy)
		}
	})
}

func requireWave1Projection(t *testing.T, counted *wave1APIStore, kind store.SnapshotProjectionKind, wantHosts int) {
	t.Helper()
	kinds, sizes, legacy := counted.projections()
	if kinds[kind] != 1 || len(kinds) != 1 {
		t.Fatalf("snapshot projection calls = %v, want exactly one %q", kinds, kind)
	}
	if len(sizes) != 1 || sizes[0] != wantHosts {
		t.Fatalf("snapshot projection host batch sizes = %v, want [%d]", sizes, wantHosts)
	}
	if legacy != 0 {
		t.Fatalf("legacy GetLatestSnapshots calls = %d, want 0", legacy)
	}
}
