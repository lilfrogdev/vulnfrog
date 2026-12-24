package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type countingStore struct {
	store.Store
	mu                 sync.Mutex
	listFindingsCalls  int
	listSnapshotsCalls int
	listDriftCalls     int
}

func (c *countingStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	c.mu.Lock()
	c.listFindingsCalls++
	c.mu.Unlock()
	return c.Store.ListFindings(ctx, workspaceID, filter)
}

func (c *countingStore) ListHostSnapshots(ctx context.Context, workspaceID, hostID string, limit int) ([]models.Snapshot, error) {
	c.mu.Lock()
	c.listSnapshotsCalls++
	c.mu.Unlock()
	return c.Store.ListHostSnapshots(ctx, workspaceID, hostID, limit)
}

func (c *countingStore) GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error) {
	c.mu.Lock()
	c.listSnapshotsCalls++
	c.mu.Unlock()
	return c.Store.GetLatestSnapshot(ctx, workspaceID, hostID)
}

func (c *countingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.mu.Lock()
	c.listSnapshotsCalls++
	c.mu.Unlock()
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (c *countingStore) GetLatestSnapshotProjections(ctx context.Context, workspaceID string, hostIDs []string, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	c.mu.Lock()
	c.listSnapshotsCalls++
	c.mu.Unlock()
	return c.Store.GetLatestSnapshotProjections(ctx, workspaceID, hostIDs, kind)
}

func (c *countingStore) ListDriftEvents(ctx context.Context, workspaceID, hostID string, limit int) ([]models.DriftEvent, error) {
	c.mu.Lock()
	c.listDriftCalls++
	c.mu.Unlock()
	return c.Store.ListDriftEvents(ctx, workspaceID, hostID, limit)
}

func (c *countingStore) ListDriftEventsByHosts(ctx context.Context, workspaceID string, hostIDs []string, limit int) ([]models.DriftEvent, error) {
	c.mu.Lock()
	c.listDriftCalls++
	c.mu.Unlock()
	return c.Store.ListDriftEventsByHosts(ctx, workspaceID, hostIDs, limit)
}

func (c *countingStore) resetCounts() {
	c.mu.Lock()
	c.listFindingsCalls = 0
	c.listSnapshotsCalls = 0
	c.listDriftCalls = 0
	c.mu.Unlock()
}

func (c *countingStore) counts() (findings, snapshots, drift int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.listFindingsCalls, c.listSnapshotsCalls, c.listDriftCalls
}

func newRBACTestEnv(t *testing.T) (*testEnv, *countingStore, *sqlite.SQLiteStore) {
	t.Helper()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	counted := &countingStore{Store: st}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              counted,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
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
	return &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st}, counted, st
}

func rbacFinding(hostID, id string, category models.FindingCategory, title, fingerprint string, now time.Time) models.Finding {
	return models.Finding{
		ID:          id,
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "db-01",
		Fingerprint: fingerprint,
		Category:    category,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       title,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
}

func seedRBACHost(t *testing.T, st *sqlite.SQLiteStore) string {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	hostID := "hst_rbac"
	if err := st.UpsertHost(ctx, models.Host{
		ID:          hostID,
		WorkspaceID: models.DefaultWorkspaceID,
		Hostname:    "db-01",
		OS:          "linux",
		Status:      models.HostStatusOnline,
		Tags:        map[string]string{"env": "prod"},
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID:          "snap_rbac",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		CollectedAt: now,
		CreatedAt:   now,
		Facts: models.SnapshotFacts{
			Host:       models.HostMetadata{Hostname: "db-01"},
			Ports:      []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Public: true}},
			Compliance: &models.CompliancePosture{FIPSEnabled: true},
			FIM:        []models.FIMEntry{{Path: "/etc/passwd", Exists: true}},
			RuntimeSensor: &models.RuntimeSensorStatus{
				Enabled: true,
				Active:  true,
				Mode:    models.RuntimeModeCoreEBPF,
			},
		},
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}

	findings := []models.Finding{
		rbacFinding(hostID, "fnd_ssh", models.CategorySSH, "SSH root login allowed", "fp-ssh", now),
		rbacFinding(hostID, "fnd_cve", models.CategoryCVE, "Vulnerable openssl", "fp-cve", now),
		rbacFinding(hostID, "fnd_exposure", models.CategoryExposure, "Public SSH port", "fp-exposure", now),
		rbacFinding(hostID, "fnd_compliance", models.CategoryCompliance, "Auditd inactive", "fp-compliance", now),
		rbacFinding(hostID, "fnd_fim", models.CategoryFIM, "Integrity drift", "fp-fim", now),
		rbacFinding(hostID, "fnd_runtime", models.CategoryRuntime, "Reverse shell", "fp-runtime", now),
	}
	for i := range findings {
		findings[i].SnapshotID = "snap_rbac"
	}
	if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, findings, now); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}
	if err := st.CreateDriftEvents(ctx, []models.DriftEvent{{
		ID:          "drf_rbac",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "db-01",
		Kind:        "package_added",
		Severity:    models.SeverityLow,
		Title:       "Package added",
		CreatedAt:   now,
	}}); err != nil {
		t.Fatalf("create drift: %v", err)
	}
	return hostID
}

func requireJSONKeysAbsent(t *testing.T, raw []byte, keys ...string) {
	t.Helper()
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode response: %v: %s", err, raw)
	}
	for _, key := range keys {
		if _, ok := payload[key]; ok {
			t.Fatalf("response leaked %q for restricted caller: %s", key, raw)
		}
	}
}

func requireJSONKeysPresent(t *testing.T, raw []byte, keys ...string) {
	t.Helper()
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode response: %v: %s", err, raw)
	}
	for _, key := range keys {
		if _, ok := payload[key]; !ok {
			t.Fatalf("response missing %q: %s", key, raw)
		}
	}
}

func (e *testEnv) createScopedKey(t *testing.T, name string, scopes []string) string {
	t.Helper()
	var out struct {
		RawKey string `json:"raw_key"`
	}
	resp := e.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   name,
		"scopes": scopes,
	}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.RawKey == "" {
		t.Fatal("API key response has no raw key")
	}
	return out.RawKey
}

func TestHostDetailRBACHostsReadOnly(t *testing.T) {
	env, counted, st := newRBACTestEnv(t)
	env.setupAdmin()
	hostID := seedRBACHost(t, st)

	env.createRole(t, models.DefaultWorkspaceID, "host-reader", []string{models.PermHostsRead})
	readerClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "reader@example.com", "host-reader", "supersecret")
	hostsReadKey := env.createScopedKey(t, "hosts-read-only", []string{models.PermHostsRead})

	cases := []struct {
		name   string
		client *http.Client
		token  string
	}{
		{name: "custom role", client: readerClient},
		{name: "scoped api key", client: &http.Client{}, token: hostsReadKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counted.resetCounts()
			resp, raw := env.rawRequestWithClient(tc.client, http.MethodGet, "/api/v1/hosts/"+hostID, nil, tc.token)
			requireStatus(t, resp, http.StatusOK)
			requireJSONKeysAbsent(t, raw, "findings", "drift", "attack_surface", "latest_snapshot", "previous_snapshot")
			requireJSONKeysPresent(t, raw, "host")

			var payload struct {
				Host models.Host `json:"host"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatalf("decode host detail: %v", err)
			}
			if payload.Host.Hostname != "db-01" || payload.Host.Tags["env"] != "prod" {
				t.Fatalf("host metadata/tags missing: %+v", payload.Host)
			}

			findings, snapshots, drift := counted.counts()
			if findings != 0 || snapshots != 0 || drift != 0 {
				t.Fatalf("restricted caller queried hidden data: findings=%d snapshots=%d drift=%d", findings, snapshots, drift)
			}
		})
	}

	t.Run("overview", func(t *testing.T) {
		counted.resetCounts()
		resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/overview", nil, hostsReadKey)
		requireStatus(t, resp, http.StatusOK)
		var overview models.FleetOverview
		if err := json.Unmarshal(raw, &overview); err != nil {
			t.Fatalf("decode overview: %v", err)
		}
		if overview.FindingCounts != (models.SeverityCounts{}) || overview.ToxicComboCount != 0 ||
			len(overview.TopToxicFindings) != 0 || len(overview.RecentDrift) != 0 || overview.ExposedPortCount != 0 {
			t.Fatalf("overview leaked hidden data: %+v", overview)
		}
		findings, snapshots, drift := counted.counts()
		if findings != 0 || snapshots != 0 || drift != 0 {
			t.Fatalf("overview queried hidden data: findings=%d snapshots=%d drift=%d", findings, snapshots, drift)
		}
	})

	t.Run("attack surface and host drift", func(t *testing.T) {
		counted.resetCounts()
		resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/attack-surface", nil, hostsReadKey)
		requireStatus(t, resp, http.StatusOK)
		var surf struct {
			Entries []models.AttackSurfaceEntry `json:"entries"`
		}
		if err := json.Unmarshal(raw, &surf); err != nil {
			t.Fatalf("decode attack surface: %v", err)
		}
		if len(surf.Entries) != 0 {
			t.Fatalf("attack surface leaked entries: %+v", surf.Entries)
		}
		resp, raw = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/hosts/"+hostID+"/drift", nil, hostsReadKey)
		requireStatus(t, resp, http.StatusOK)
		var driftResp struct {
			Drift []models.DriftEvent `json:"drift"`
		}
		if err := json.Unmarshal(raw, &driftResp); err != nil {
			t.Fatalf("decode host drift: %v", err)
		}
		if len(driftResp.Drift) != 0 {
			t.Fatalf("host drift leaked events: %+v", driftResp.Drift)
		}
		findings, snapshots, drift := counted.counts()
		if findings != 0 || snapshots != 0 || drift != 0 {
			t.Fatalf("attack-surface/drift queried hidden data: findings=%d snapshots=%d drift=%d", findings, snapshots, drift)
		}
	})
}

func TestHostDetailRBACHostsAndFindingsRead(t *testing.T) {
	env, _, st := newRBACTestEnv(t)
	env.setupAdmin()
	hostID := seedRBACHost(t, st)
	key := env.createScopedKey(t, "hosts-findings-read", []string{models.PermHostsRead, models.PermFindingsRead})

	resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/hosts/"+hostID, nil, key)
	requireStatus(t, resp, http.StatusOK)
	requireJSONKeysPresent(t, raw, "host", "latest_snapshot", "findings", "attack_surface", "drift")

	var detail api.HostDetailResponse
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("decode host detail: %v", err)
	}
	visible := map[models.FindingCategory]bool{}
	for _, finding := range detail.Findings {
		visible[finding.Category] = true
	}
	for _, want := range []models.FindingCategory{models.CategorySSH, models.CategoryCVE, models.CategoryExposure} {
		if !visible[want] {
			t.Fatalf("expected %s finding, got %+v", want, detail.Findings)
		}
	}
	for _, hidden := range []models.FindingCategory{models.CategoryCompliance, models.CategoryFIM, models.CategoryRuntime} {
		if visible[hidden] {
			t.Fatalf("%s finding leaked to hosts+findings reader: %+v", hidden, detail.Findings)
		}
	}
	if detail.LatestSnapshot == nil || detail.LatestSnapshot.Facts.Compliance != nil ||
		detail.LatestSnapshot.Facts.FIM != nil || detail.LatestSnapshot.Facts.RuntimeSensor != nil {
		t.Fatalf("snapshot facts were not scrubbed: %+v", detail.LatestSnapshot)
	}
	if detail.AttackSurface == nil || len(detail.AttackSurface) == 0 {
		t.Fatalf("attack surface missing: %+v", detail.AttackSurface)
	}
	if detail.Drift == nil || len(detail.Drift) == 0 {
		t.Fatalf("drift missing: %+v", detail.Drift)
	}
}

func TestHostDetailRBACViewerSeesEverything(t *testing.T) {
	env, _, st := newRBACTestEnv(t)
	env.setupAdmin()
	hostID := seedRBACHost(t, st)
	viewerClient, _ := env.createWorkspaceUser(t, models.DefaultWorkspaceID, "viewer@example.com", models.SystemRoleViewer, "supersecret")

	resp, raw := env.rawRequestWithClient(viewerClient, http.MethodGet, "/api/v1/hosts/"+hostID, nil, "")
	requireStatus(t, resp, http.StatusOK)
	requireJSONKeysPresent(t, raw, "host", "latest_snapshot", "findings", "attack_surface", "drift")

	var detail api.HostDetailResponse
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("decode host detail: %v", err)
	}
	visible := map[models.FindingCategory]bool{}
	for _, finding := range detail.Findings {
		visible[finding.Category] = true
	}
	for _, want := range []models.FindingCategory{models.CategoryCompliance, models.CategoryFIM, models.CategoryRuntime} {
		if !visible[want] {
			t.Fatalf("viewer missing %s finding: %+v", want, detail.Findings)
		}
	}
	if detail.LatestSnapshot == nil || detail.LatestSnapshot.Facts.Compliance == nil ||
		detail.LatestSnapshot.Facts.FIM == nil || detail.LatestSnapshot.Facts.RuntimeSensor == nil {
		t.Fatalf("viewer snapshot facts were scrubbed: %+v", detail.LatestSnapshot)
	}
}
