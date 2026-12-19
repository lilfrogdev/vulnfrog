package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/demo"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/mcp"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func BenchmarkFleetServiceGetOverview(b *testing.B) {
	ctx := context.Background()
	st, err := sqlite.Open("file:" + b.TempDir() + "/fleet.db")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	authenticator := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	if _, err := demo.Seed(ctx, st, authenticator); err != nil {
		b.Fatal(err)
	}
	fleet := service.New(service.Options{Store: st, DemoMode: true}).Fleet
	principal := &auth.Principal{WorkspaceID: models.DefaultWorkspaceID, Permissions: []string{models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead, models.PermRuntimeRead, models.PermFIMRead}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := fleet.GetOverview(ctx, principal.WorkspaceID, principal, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func callMCPToolJSON(t *testing.T, handler http.Handler, token, name string, args map[string]any) []byte {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		t.Fatalf("marshal mcp request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mcp %s HTTP %d: %s", name, rec.Code, rec.Body.String())
	}
	var rpc struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rpc); err != nil {
		t.Fatalf("decode mcp rpc %s: %v", name, err)
	}
	if rpc.Error != nil {
		t.Fatalf("mcp %s rpc error %d: %s", name, rpc.Error.Code, rpc.Error.Message)
	}
	if rpc.Result.IsError || len(rpc.Result.Content) == 0 {
		t.Fatalf("mcp %s tool error: %+v", name, rpc.Result)
	}
	return []byte(rpc.Result.Content[0].Text)
}

func getRESTJSON(t *testing.T, handler http.Handler, token, path string) []byte {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s HTTP %d: %s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

func TestRESTAndMCPParityDemoOverviewSurfaceHostDetailAndRBAC(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	authenticator := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	seedRes, err := demo.Seed(ctx, st, authenticator, ls)
	if err != nil {
		t.Fatalf("demo seed: %v", err)
	}
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		DemoFixtures: analyzer.DefaultDemoAdvisories(),
		OfflineOnly:  true,
	})

	var apiSrv *api.Server
	mcpSrv := mcp.NewServer(mcp.Options{
		Store:             st,
		LogStore:          ls,
		Auth:              authenticator,
		Triage:            triage,
		BaseURL:           "http://127.0.0.1:8080",
		DemoMode:          true,
		DisableOSVNetwork: true,
		AdvisoryHealth: func() service.AdvisoryHealth {
			return apiSrv.AdvisoryHealth()
		},
	})
	apiSrv = api.NewServer(api.Options{
		Store:             st,
		LogStore:          ls,
		Auth:              authenticator,
		Analyzer:          analyzer.New(nil),
		Triage:            triage,
		BaseURL:           "http://127.0.0.1:8080",
		DemoMode:          true,
		DisableOSVNetwork: true,
		MCPHandler:        mcpSrv,
		DisableRateLimit:  true,
	})
	handler := apiSrv.Handler()

	// Overview parity including demo_mode and evidence_confidence.
	var restOverview, mcpOverview models.FleetOverview
	if err := json.Unmarshal(getRESTJSON(t, handler, seedRes.DemoAPIKey, "/api/v1/overview"), &restOverview); err != nil {
		t.Fatalf("decode rest overview: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, seedRes.DemoAPIKey, "get_fleet_overview", nil), &mcpOverview); err != nil {
		t.Fatalf("decode mcp overview: %v", err)
	}
	if !restOverview.DemoMode || !mcpOverview.DemoMode {
		t.Fatalf("demo_mode parity failed: rest=%t mcp=%t", restOverview.DemoMode, mcpOverview.DemoMode)
	}
	if restOverview.EvidenceConfidence == nil || mcpOverview.EvidenceConfidence == nil {
		t.Fatalf("evidence_confidence missing: rest=%v mcp=%v", restOverview.EvidenceConfidence, mcpOverview.EvidenceConfidence)
	}
	if restOverview.EvidenceConfidence.Level != models.EvidenceLevelHigh {
		t.Fatalf("demo evidence confidence level = %q, want high (%+v)", restOverview.EvidenceConfidence.Level, restOverview.EvidenceConfidence)
	}
	if !reflect.DeepEqual(restOverview, mcpOverview) {
		t.Fatalf("REST vs MCP overview mismatch:\nREST=%+v\nMCP=%+v", restOverview, mcpOverview)
	}

	// Attack surface parity (entries & ordering).
	var restSurf, mcpSurf struct {
		Entries []models.AttackSurfaceEntry `json:"entries"`
	}
	if err := json.Unmarshal(getRESTJSON(t, handler, seedRes.DemoAPIKey, "/api/v1/attack-surface"), &restSurf); err != nil {
		t.Fatalf("decode rest surface: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, seedRes.DemoAPIKey, "get_attack_surface", nil), &mcpSurf); err != nil {
		t.Fatalf("decode mcp surface: %v", err)
	}
	if len(restSurf.Entries) == 0 || !reflect.DeepEqual(restSurf.Entries, mcpSurf.Entries) {
		t.Fatalf("REST vs MCP attack surface mismatch: rest=%d mcp=%d", len(restSurf.Entries), len(mcpSurf.Entries))
	}

	// Host detail & drift parity.
	hostID := restOverview.Hosts[0].ID
	var restDetail, mcpDetail api.HostDetailResponse
	if err := json.Unmarshal(getRESTJSON(t, handler, seedRes.DemoAPIKey, "/api/v1/hosts/"+hostID), &restDetail); err != nil {
		t.Fatalf("decode rest host detail: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, seedRes.DemoAPIKey, "get_host_detail", map[string]any{"host_id": hostID}), &mcpDetail); err != nil {
		t.Fatalf("decode mcp host detail: %v", err)
	}
	if !reflect.DeepEqual(restDetail, mcpDetail) {
		t.Fatalf("REST vs MCP host detail mismatch for %s", hostID)
	}

	// Findings parity with narrow RBAC (hosts:read + findings:read, without compliance/fim/runtime).
	_, restrictedKey, err := authenticator.CreateAPIKey(ctx, models.DefaultWorkspaceID, "narrow-findings", []string{models.PermHostsRead, models.PermFindingsRead}, nil)
	if err != nil {
		t.Fatalf("create scoped key: %v", err)
	}
	var restFindings, mcpFindings struct {
		Findings []models.Finding `json:"findings"`
	}
	if err := json.Unmarshal(getRESTJSON(t, handler, restrictedKey, "/api/v1/findings?limit=5"), &restFindings); err != nil {
		t.Fatalf("decode rest findings: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, restrictedKey, "list_findings", map[string]any{"limit": 5}), &mcpFindings); err != nil {
		t.Fatalf("decode mcp findings: %v", err)
	}
	if len(restFindings.Findings) != 5 || !reflect.DeepEqual(restFindings.Findings, mcpFindings.Findings) {
		t.Fatalf("REST vs MCP restricted findings mismatch: rest=%d mcp=%d", len(restFindings.Findings), len(mcpFindings.Findings))
	}
	for _, f := range restFindings.Findings {
		if f.Category == models.CategoryCompliance || f.Category == models.CategoryFIM || f.Category == models.CategoryRuntime || f.Category == models.CategoryLogs {
			t.Fatalf("restricted findings leaked category %q", f.Category)
		}
	}

	// Hosts-only RBAC parity on overview & host detail.
	_, hostsOnlyKey, err := authenticator.CreateAPIKey(ctx, models.DefaultWorkspaceID, "hosts-only", []string{models.PermHostsRead}, nil)
	if err != nil {
		t.Fatalf("create hosts-only key: %v", err)
	}
	var restHostOnlyOv, mcpHostOnlyOv models.FleetOverview
	if err := json.Unmarshal(getRESTJSON(t, handler, hostsOnlyKey, "/api/v1/overview"), &restHostOnlyOv); err != nil {
		t.Fatalf("decode rest hosts-only overview: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, hostsOnlyKey, "get_fleet_overview", nil), &mcpHostOnlyOv); err != nil {
		t.Fatalf("decode mcp hosts-only overview: %v", err)
	}
	if !reflect.DeepEqual(restHostOnlyOv, mcpHostOnlyOv) {
		t.Fatalf("REST vs MCP hosts-only overview mismatch:\nREST=%+v\nMCP=%+v", restHostOnlyOv, mcpHostOnlyOv)
	}
	if restHostOnlyOv.ExposedPortCount != 0 || len(restHostOnlyOv.TopToxicFindings) != 0 || len(restHostOnlyOv.RecentDrift) != 0 {
		t.Fatalf("hosts-only overview leaked protected sections: %+v", restHostOnlyOv)
	}
	if restHostOnlyOv.EvidenceConfidence != nil || mcpHostOnlyOv.EvidenceConfidence != nil {
		t.Fatalf("hosts-only overview must omit snapshot-dependent evidence_confidence: rest=%+v mcp=%+v", restHostOnlyOv.EvidenceConfidence, mcpHostOnlyOv.EvidenceConfidence)
	}
}

func TestComputeEvidenceConfidenceLevelsAndSignals(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-5 * time.Minute)
	stale := now.Add(-2 * time.Hour)

	empty := service.ComputeEvidenceConfidence(service.EvidenceInput{Now: now})
	if empty.Level != models.EvidenceLevelInsufficient || len(empty.Reasons) == 0 {
		t.Fatalf("empty fleet confidence = %+v, want insufficient", empty)
	}

	awaiting := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:   now,
		Hosts: []models.Host{{ID: "h1", Status: models.HostStatusAwaitingFirstSnapshot}},
	})
	if awaiting.Level != models.EvidenceLevelInsufficient || awaiting.AwaitingFirstSnapshot != 1 || awaiting.ObservedHosts != 0 {
		t.Fatalf("awaiting fleet confidence = %+v", awaiting)
	}

	healthy := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:   now,
		Hosts: []models.Host{{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &recent}},
		Snapshots: map[string]*models.Snapshot{"h1": {
			ID: "s1", CollectedAt: recent,
			Facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
					"docker":   {Status: models.CollectorStatusUnsupported, Authoritative: false},
				},
			},
		}},
		Advisory: service.AdvisoryHealth{Status: models.AdvisoryStatusAirgap},
	})
	if healthy.Level != models.EvidenceLevelHigh || len(healthy.Reasons) != 0 {
		t.Fatalf("healthy airgap confidence = %+v, want high", healthy)
	}

	degraded := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now: now,
		Hosts: []models.Host{
			{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &recent},
			{ID: "h2", LatestSnapshotID: "s2", LastSnapshotAt: &recent},
		},
		Snapshots: map[string]*models.Snapshot{
			"h1": {ID: "s1", CollectedAt: recent, Facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusUnavailable},
				},
				RuntimeSensor: &models.RuntimeSensorStatus{EventsDropped: 3, DeliveryDropped: 2},
			}},
			"h2": {ID: "s2", CollectedAt: recent},
		},
		JobStats: models.AnalysisJobStats{Pending: 2, OldestPendingSeconds: 45},
		Advisory: service.AdvisoryHealth{Status: models.AdvisoryStatusFresh},
	})
	if degraded.CollectorGaps != 1 || degraded.RuntimeCaptureDropped != 3 || degraded.RuntimeDeliveryDropped != 2 || degraded.AnalysisPending != 2 {
		t.Fatalf("degraded signals = %+v", degraded)
	}
	if degraded.Level != models.EvidenceLevelLow {
		t.Fatalf("3 degraded signals level = %q, want low (%+v)", degraded.Level, degraded.Reasons)
	}

	singleGap := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now: now,
		Hosts: []models.Host{
			{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &stale},
			{ID: "h2", LatestSnapshotID: "s2", LastSnapshotAt: &recent},
		},
		Advisory: service.AdvisoryHealth{Status: models.AdvisoryStatusFresh},
	})
	if singleGap.Level != models.EvidenceLevelDegraded || singleGap.StaleHosts != 1 {
		t.Fatalf("single stale host confidence = %+v, want degraded", singleGap)
	}

	failedJob := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:      now,
		Hosts:    []models.Host{{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &recent}},
		JobStats: models.AnalysisJobStats{Failed: 1},
	})
	if failedJob.Level != models.EvidenceLevelLow {
		t.Fatalf("failed job confidence = %+v, want low", failedJob)
	}

	if got := service.ComputePipelineEvidenceLevel(false, models.AnalysisJobStats{}, models.AdvisoryStatusFresh, 0, 0); got != models.EvidenceLevelLow {
		t.Fatalf("unready pipeline level = %q, want low", got)
	}
	if got := service.ComputePipelineEvidenceLevel(true, models.AnalysisJobStats{Pending: 1}, models.AdvisoryStatusFresh, 0, 0); got != models.EvidenceLevelDegraded {
		t.Fatalf("pending pipeline level = %q, want degraded", got)
	}
	if got := service.ComputePipelineEvidenceLevel(true, models.AnalysisJobStats{}, models.AdvisoryStatusFresh, 0, 0); got != models.EvidenceLevelHigh {
		t.Fatalf("healthy pipeline level = %q, want high", got)
	}
}

func TestFindingServiceGetFindingEnforcesCategoryRBAC(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	if err := st.UpsertHost(ctx, models.Host{ID: "h1", WorkspaceID: models.DefaultWorkspaceID, Hostname: "srv-1", Status: models.HostStatusOnline, CreatedAt: now}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, "h1", []models.Finding{
		{ID: "f_fim", Fingerprint: "fp_fim", Category: models.CategoryFIM, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "FIM change"},
		{ID: "f_cve", Fingerprint: "fp_cve", Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "CVE"},
	}, now); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}

	svcs := service.New(service.Options{Store: st})
	narrow := &auth.Principal{WorkspaceID: models.DefaultWorkspaceID, Permissions: []string{models.PermFindingsRead}}
	if _, err := svcs.Finding.GetFinding(ctx, models.DefaultWorkspaceID, "f_fim", narrow); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("GetFinding FIM with findings:read only = %v, want ErrForbidden", err)
	}
	got, err := svcs.Finding.GetFinding(ctx, models.DefaultWorkspaceID, "f_cve", narrow)
	if err != nil || got.ID != "f_cve" {
		t.Fatalf("GetFinding CVE = %+v, %v", got, err)
	}
}

type snapshotCountingStore struct {
	store.Store
	latestSnapshotCalls int
}

func (c *snapshotCountingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.latestSnapshotCalls++
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func TestFindingServiceSQLRBACLimitPushdownAndSummaryFastPath(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	const ws = models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{ID: "h1", WorkspaceID: ws, Hostname: "web-1", Status: models.HostStatusOnline, LatestSnapshotID: "snap1", LastSnapshotAt: &now, CreatedAt: now}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID:          "snap1",
		WorkspaceID: ws,
		HostID:      "h1",
		CollectedAt: now,
		CreatedAt:   now,
		Facts: models.SnapshotFacts{
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true, Process: "nginx"}},
		},
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	if _, err := st.UpsertFindings(ctx, ws, "h1", []models.Finding{
		{ID: "f_fim_crit", Fingerprint: "fp_fim", Category: models.CategoryFIM, Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "FIM critical"},
		{ID: "f_cve_med", Fingerprint: "fp_cve", Category: models.CategoryCVE, Severity: models.SeverityMedium, Status: models.FindingStatusOpen, Title: "CVE medium"},
	}, now); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}

	wrapped := &snapshotCountingStore{Store: st}
	svcs := service.New(service.Options{Store: wrapped, Now: func() time.Time { return now }})

	// Narrow principal with Limit=1 must still receive the allowed CVE even though FIM has higher severity.
	narrow := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermFindingsRead}}
	items, err := svcs.Finding.ListFindings(ctx, ws, narrow, store.FindingFilter{Status: models.FindingStatusOpen, Limit: 1})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(items) != 1 || items[0].ID != "f_cve_med" {
		t.Fatalf("SQL RBAC pushdown with Limit=1 returned %+v, want [f_cve_med]", items)
	}

	// Overview and AttackSurface must serve from compact host summaries without reading snapshots.facts_json.
	admin := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead, models.PermRuntimeRead, models.PermFIMRead}}
	ov, err := svcs.Fleet.GetOverview(ctx, ws, admin, nil)
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	if ov.ExposedPortCount != 1 || wrapped.latestSnapshotCalls != 0 {
		t.Fatalf("GetOverview exposed=%d latestSnapshotCalls=%d, want 1 and 0", ov.ExposedPortCount, wrapped.latestSnapshotCalls)
	}
	surface, err := svcs.Fleet.GetAttackSurface(ctx, ws, admin, service.AttackSurfaceFilter{})
	if err != nil {
		t.Fatalf("GetAttackSurface: %v", err)
	}
	if len(surface) != 1 || surface[0].Port != 443 || wrapped.latestSnapshotCalls != 0 {
		t.Fatalf("GetAttackSurface len=%d latestSnapshotCalls=%d, want 1 and 0", len(surface), wrapped.latestSnapshotCalls)
	}
}

func TestOtherWorkspacesVisibilityHintsAndTokenIntersection(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()

	for _, ws := range []models.Workspace{
		{ID: "ws_other", Name: "Other", CreatedAt: now},
		{ID: "ws_locked", Name: "Locked", CreatedAt: now},
		{ID: "ws_secret", Name: "Secret", CreatedAt: now},
	} {
		if err := st.EnsureWorkspace(ctx, ws); err != nil {
			t.Fatalf("ensure workspace %s: %v", ws.ID, err)
		}
	}
	for i := range 2 {
		if err := st.UpsertHost(ctx, models.Host{
			ID: "hst_other_" + string(rune('a'+i)), WorkspaceID: "ws_other", Hostname: "other-" + string(rune('a'+i)), Status: models.HostStatusOnline, CreatedAt: now,
		}); err != nil {
			t.Fatalf("seed other host: %v", err)
		}
	}
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_secret", WorkspaceID: "ws_secret", Hostname: "secret-1", Status: models.HostStatusOnline, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed secret host: %v", err)
	}

	if err := st.CreateUser(ctx, models.User{
		ID: "usr_hint", WorkspaceID: models.DefaultWorkspaceID, Email: "hint@example.com", Role: models.SystemRoleMember,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	memberRole, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleMember)
	if err != nil {
		t.Fatalf("get member role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, "usr_hint", memberRole.ID); err != nil {
		t.Fatalf("add default member: %v", err)
	}
	viewerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("get viewer role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_other", "usr_hint", viewerRole.ID); err != nil {
		t.Fatalf("add other viewer: %v", err)
	}
	if err := st.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		ID: "rol_findings_only", WorkspaceID: "ws_locked", Name: "findings-only", Permissions: []string{models.PermFindingsRead},
	}); err != nil {
		t.Fatalf("create restricted role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_locked", "usr_hint", "rol_findings_only"); err != nil {
		t.Fatalf("add locked member: %v", err)
	}

	p := &auth.Principal{
		UserID:        "usr_hint",
		WorkspaceID:   models.DefaultWorkspaceID,
		AllWorkspaces: true,
		Permissions:   models.AllPermissions(),
	}
	p.IndexPermissions()
	hints, err := service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, p)
	if err != nil {
		t.Fatalf("OtherWorkspaces: %v", err)
	}
	if len(hints) != 1 || hints[0].ID != "ws_other" || hints[0].Name != "Other" || hints[0].HostCount != 2 {
		t.Fatalf("hints = %+v, want only ws_other with 2 hosts", hints)
	}

	// Token downscope to hosts:read still excludes the role without hosts:read.
	pHostsOnly := *p
	pHostsOnly.TokenPermissions = []string{models.PermHostsRead}
	hints, err = service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, &pHostsOnly)
	if err != nil || len(hints) != 1 || hints[0].ID != "ws_other" {
		t.Fatalf("hosts:read downscoped hints = %+v, %v", hints, err)
	}

	// Token permissions without hosts:read intersect every workspace role to empty.
	pFindingsOnly := *p
	pFindingsOnly.TokenPermissions = []string{models.PermFindingsRead}
	hints, err = service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, &pFindingsOnly)
	if err != nil || hints != nil {
		t.Fatalf("findings-only downscoped hints = %+v, %v, want nil", hints, err)
	}

	// Non-multi-workspace principals and missing user IDs never enumerate workspaces.
	apiKey := *p
	apiKey.AllWorkspaces = false
	for _, principal := range []*auth.Principal{&apiKey, nil, {WorkspaceID: models.DefaultWorkspaceID, AllWorkspaces: true, Permissions: models.AllPermissions()}} {
		hints, err = service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, principal)
		if err != nil || hints != nil {
			t.Fatalf("principal %+v hints = %+v, %v, want nil", principal, hints, err)
		}
	}
}

func TestGetOverviewWithOptionsTaggedDriftNotDropped(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	for _, host := range []models.Host{
		{ID: "hst_tagged", WorkspaceID: ws, Hostname: "tagged-1", OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline, Tags: map[string]string{"env": "prod"}, LastHeartbeatAt: now, CreatedAt: now},
		{ID: "hst_untagged", WorkspaceID: ws, Hostname: "untagged-1", OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now},
	} {
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("seed host %s: %v", host.ID, err)
		}
	}
	events := make([]models.DriftEvent, 0, 72)
	for i := range 70 {
		events = append(events, models.DriftEvent{
			ID: "drift_untagged_" + string(rune('a'+i%26)) + string(rune('0'+i/26)), WorkspaceID: ws,
			HostID: "hst_untagged", Hostname: "untagged-1", Kind: "package_changed", Severity: models.SeverityLow,
			Title: "Package changed", Detail: "detail", CreatedAt: now.Add(-time.Duration(i) * time.Second),
		})
	}
	for i := range 2 {
		events = append(events, models.DriftEvent{
			ID: "drift_tagged_" + string(rune('a'+i)), WorkspaceID: ws,
			HostID: "hst_tagged", Hostname: "tagged-1", Kind: "package_changed", Severity: models.SeverityHigh,
			Title: "Tagged drift", Detail: "detail", CreatedAt: now.Add(-time.Duration(i+2) * time.Hour),
		})
	}
	if err := st.CreateDriftEvents(ctx, events); err != nil {
		t.Fatalf("seed drift: %v", err)
	}
	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})
	limit := 5
	ov, err := svcs.Fleet.GetOverviewWithOptions(ctx, ws, p, service.OverviewOptions{
		Tags:       map[string]string{"env": "prod"},
		DriftLimit: &limit,
	})
	if err != nil {
		t.Fatalf("GetOverviewWithOptions: %v", err)
	}
	if len(ov.RecentDrift) != 2 {
		t.Fatalf("tagged recent_drift = %d, want 2", len(ov.RecentDrift))
	}
	for _, d := range ov.RecentDrift {
		if d.HostID != "hst_tagged" {
			t.Errorf("tagged recent_drift host = %s, want hst_tagged", d.HostID)
		}
	}
}

func TestGetHostDetailWithOptionsExcludesResolvedAndBoundsFindings(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_opts", WorkspaceID: ws, Hostname: "opts-1", Status: models.HostStatusOnline,
		LatestSnapshotID: "snap_opts", LastHeartbeatAt: now, LastSnapshotAt: &now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_opts", WorkspaceID: ws, HostID: "hst_opts", CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:  models.HostMetadata{Hostname: "opts-1", OS: "linux", Distro: "Ubuntu"},
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}},
		},
	}); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	findings := []models.Finding{
		{ID: "fnd_opts_resolved", Fingerprint: "fp-opts-resolved", RuleID: "exposure.test", Category: models.CategoryExposure, Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Port: 443, Title: "Resolved"},
		{ID: "fnd_opts_high", Fingerprint: "fp-opts-high", RuleID: "exposure.test", Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Port: 443, Title: "High"},
		{ID: "fnd_opts_low", Fingerprint: "fp-opts-low", RuleID: "exposure.test", Category: models.CategoryExposure, Severity: models.SeverityLow, Status: models.FindingStatusOpen, Port: 443, Title: "Low"},
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, "hst_opts", findings, now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	if _, _, err := st.ResolveFinding(ctx, ws, "fnd_opts_resolved", now.Add(time.Minute)); err != nil {
		t.Fatalf("resolve finding: %v", err)
	}
	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})
	detail, err := svcs.Host.GetHostDetailWithOptions(ctx, ws, "hst_opts", p, service.HostDetailOptions{
		ExcludeResolvedFindings: true,
		FindingLimit:            1,
	})
	if err != nil {
		t.Fatalf("GetHostDetailWithOptions: %v", err)
	}
	if len(detail.Findings) != 1 || detail.Findings[0].ID != "fnd_opts_high" {
		t.Fatalf("findings = %+v, want only fnd_opts_high", detail.Findings)
	}
	if len(detail.AttackSurface) != 1 {
		t.Fatalf("attack surface = %+v, want 1 entry", detail.AttackSurface)
	}
	ids := detail.AttackSurface[0].FindingIDs
	if len(ids) != 1 || ids[0] != "fnd_opts_high" {
		t.Errorf("attack surface finding_ids = %v, want [fnd_opts_high]", ids)
	}
}

func TestGetOverviewWithOptionsDriftLimits(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_drift", WorkspaceID: ws, Hostname: "drift-1", Status: models.HostStatusOnline,
		LatestSnapshotID: "snap_drift", LastHeartbeatAt: now, LastSnapshotAt: &now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	events := make([]models.DriftEvent, 0, 12)
	for i := range 12 {
		events = append(events, models.DriftEvent{
			ID: "drift_" + string(rune('a'+i)), WorkspaceID: ws, HostID: "hst_drift", Hostname: "drift-1",
			Kind: "package_changed", Severity: models.SeverityLow, Title: "Package changed", Detail: "detail", CreatedAt: now.Add(-time.Duration(i) * time.Minute),
		})
	}
	if err := st.CreateDriftEvents(ctx, events); err != nil {
		t.Fatalf("seed drift: %v", err)
	}
	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})

	zero, three, negative := 0, 3, -2
	for _, tc := range []struct {
		name string
		opts service.OverviewOptions
		want int
	}{
		{"explicit zero", service.OverviewOptions{DriftLimit: &zero}, 0},
		{"negative treated as zero", service.OverviewOptions{DriftLimit: &negative}, 0},
		{"capped compact limit", service.OverviewOptions{DriftLimit: &three}, 3},
		{"default limit", service.OverviewOptions{}, 12},
	} {
		ov, err := svcs.Fleet.GetOverviewWithOptions(ctx, ws, p, tc.opts)
		if err != nil {
			t.Fatalf("%s: GetOverviewWithOptions: %v", tc.name, err)
		}
		if len(ov.RecentDrift) != tc.want {
			t.Errorf("%s: recent_drift len = %d, want %d", tc.name, len(ov.RecentDrift), tc.want)
		}
	}
}
