package api_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func seedEventTestSignals(t *testing.T, st *sqlite.SQLiteStore, ws string, now time.Time) (string, string) {
	t.Helper()
	ctx := context.Background()
	hostA := models.Host{ID: "hst_ev_a_" + ws, WorkspaceID: ws, Hostname: "ev-a", OS: "linux", AgentTokenHash: "hev_a_" + ws}
	hostB := models.Host{ID: "hst_ev_b_" + ws, WorkspaceID: ws, Hostname: "ev-b", OS: "linux", AgentTokenHash: "hev_b_" + ws}
	if err := st.UpsertHost(ctx, hostA); err != nil {
		t.Fatalf("UpsertHost A: %v", err)
	}
	if err := st.UpsertHost(ctx, hostB); err != nil {
		t.Fatalf("UpsertHost B: %v", err)
	}

	findingsA := []models.Finding{
		{
			ID: "fnd_ev_rt_" + ws, WorkspaceID: ws, HostID: hostA.ID, Hostname: hostA.Hostname,
			Fingerprint: "fp_ev_rt_" + ws, RuleID: "runtime-reverse-shell", Category: models.CategoryRuntime,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Reverse shell detected",
			FirstSeenAt: now, LastSeenAt: now,
		},
		{
			ID: "fnd_ev_fim_" + ws, WorkspaceID: ws, HostID: hostA.ID, Hostname: hostA.Hostname,
			Fingerprint: "fp_ev_fim_" + ws, RuleID: "fim-critical-file-changed", Category: models.CategoryFIM,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Critical file changed",
			FirstSeenAt: now, LastSeenAt: now,
		},
		{
			ID: "fnd_ev_kev_" + ws, WorkspaceID: ws, HostID: hostA.ID, Hostname: hostA.Hostname,
			Fingerprint: "fp_ev_kev_" + ws, RuleID: "cve-pkg", Category: models.CategoryCVE,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "KEV OpenSSL CVE",
			CVEIDs: []string{"CVE-2026-4242"}, KEV: true, FirstSeenAt: now, LastSeenAt: now,
		},
	}
	if _, err := st.UpsertFindings(ctx, ws, hostA.ID, findingsA, now); err != nil {
		t.Fatalf("UpsertFindings A: %v", err)
	}

	findingsB := []models.Finding{
		{
			ID: "fnd_ev_ap_" + ws, WorkspaceID: ws, HostID: hostB.ID, Hostname: hostB.Hostname,
			Fingerprint: "fp_ev_ap_" + ws, RuleID: "toxic-public-ssh-root-password", Category: models.CategoryToxicCombo,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Public SSH attack path",
			FirstSeenAt: now, LastSeenAt: now,
		},
		{
			ID: "fnd_ev_crit_" + ws, WorkspaceID: ws, HostID: hostB.ID, Hostname: hostB.Hostname,
			Fingerprint: "fp_ev_crit_" + ws, RuleID: "exp-public-port", Category: models.CategoryExposure,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Exposed database port",
			FirstSeenAt: now, LastSeenAt: now,
		},
	}
	if _, err := st.UpsertFindings(ctx, ws, hostB.ID, findingsB, now); err != nil {
		t.Fatalf("UpsertFindings B: %v", err)
	}
	return hostA.ID, hostB.ID
}

func TestEventsAPIPermissionsCursorsFiltersOCSFAndAirgap(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "events.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	srv := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		BaseURL:            "http://hub.test",
		AirgapMode:         true,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	env := &testEnv{t: t, server: ts, client: &http.Client{}, store: st, auth: a, serverStore: st, apiServer: srv}
	env.setupAdmin()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	hostAID, hostBID := seedEventTestSignals(t, st, models.DefaultWorkspaceID, now)

	// Seed a second workspace to verify strict workspace isolation.
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other_ev", Name: "Other Events", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	seedEventTestSignals(t, st, "ws_other_ev", now)

	// 1. Caller with only findings:read sees non-runtime/non-fim events and is denied runtime/fim kinds.
	_, findingsOnlyKey := createTestAPIKey(t, env, "ev-findings-only", []string{models.PermFindingsRead})
	var nativeResp struct {
		Format      string `json:"format"`
		NextAfterID string `json:"next_after_id"`
		HasMore     bool   `json:"has_more"`
		Events      []struct {
			ID        string `json:"id"`
			Cursor    string `json:"cursor"`
			Kind      string `json:"kind"`
			HostID    string `json:"host_id"`
			FindingID string `json:"finding_id"`
			Severity  string `json:"severity"`
		} `json:"events"`
	}
	resp := env.request(http.MethodGet, "/api/v1/events", nil, findingsOnlyKey, &nativeResp)
	requireStatus(t, resp, http.StatusOK)
	if nativeResp.Format != "native" || len(nativeResp.Events) != 3 {
		t.Fatalf("findings-only events = %+v, want 3 (cve.kev, attack_path.opened, finding.critical)", nativeResp)
	}
	for _, ev := range nativeResp.Events {
		if ev.Kind == store.SignalKindRuntimeDetected || ev.Kind == store.SignalKindFIMChanged {
			t.Fatalf("findings-only caller received gated event kind: %+v", ev)
		}
	}

	// Explicit gated kinds fail closed with 403.
	resp = env.request(http.MethodGet, "/api/v1/events?kind=runtime.detected", nil, findingsOnlyKey, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodGet, "/api/v1/events?kind=fim.changed", nil, findingsOnlyKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	// 2. Caller with findings:read + runtime:read + fim:read gets all 5 workspace signals with pagination.
	_, fullKey := createTestAPIKey(t, env, "ev-full", []string{models.PermFindingsRead, models.PermRuntimeRead, models.PermFIMRead})
	resp = env.request(http.MethodGet, "/api/v1/events?limit=2", nil, fullKey, &nativeResp)
	requireStatus(t, resp, http.StatusOK)
	if len(nativeResp.Events) != 2 || !nativeResp.HasMore || nativeResp.NextAfterID == "" {
		t.Fatalf("page 1 = %+v", nativeResp)
	}
	firstEventID := nativeResp.Events[0].ID

	// Resume via numeric cursor.
	var page2 struct {
		NextAfterID string `json:"next_after_id"`
		HasMore     bool   `json:"has_more"`
		Events      []struct {
			ID string `json:"id"`
		} `json:"events"`
	}
	resp = env.request(http.MethodGet, "/api/v1/events?limit=10&after_id="+nativeResp.NextAfterID, nil, fullKey, &page2)
	requireStatus(t, resp, http.StatusOK)
	if len(page2.Events) != 3 || page2.HasMore {
		t.Fatalf("page 2 = %+v, want 3 remaining events", page2)
	}

	// Resume via event_id string cursor + multi-kind + host_id + min_severity filter.
	var filtered struct {
		Events []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"events"`
	}
	resp = env.request(http.MethodGet, "/api/v1/events?after_id="+firstEventID+"&kind=cve.kev,fim.changed&host_id="+hostAID+"&min_severity=critical", nil, fullKey, &filtered)
	requireStatus(t, resp, http.StatusOK)
	if len(filtered.Events) != 1 || filtered.Events[0].Kind != store.SignalKindCVEKEV {
		t.Fatalf("filtered events = %+v, want 1 cve.kev event", filtered.Events)
	}

	// Invalid query params return 400.
	for _, bad := range []string{
		"/api/v1/events?format=xml",
		"/api/v1/events?kind=unknown.kind",
		"/api/v1/events?min_severity=bogus",
		"/api/v1/events?limit=0",
		"/api/v1/events?after_id=evt_nonexistent",
	} {
		resp = env.request(http.MethodGet, bad, nil, fullKey, nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}

	// 3. format=ocsf produces valid OCSF v1.3.0 events for BOTH live and pruned findings.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `DELETE FROM findings WHERE workspace_id = ? AND host_id = ?`, models.DefaultWorkspaceID, hostBID); err != nil {
		rawDB.Close()
		t.Fatalf("prune host B findings: %v", err)
	}
	rawDB.Close()
	var ocsfResp struct {
		Format string       `json:"format"`
		Events []ocsf.Event `json:"events"`
	}
	resp = env.request(http.MethodGet, "/api/v1/events?format=ocsf", nil, fullKey, &ocsfResp)
	requireStatus(t, resp, http.StatusOK)
	if ocsfResp.Format != "ocsf" || len(ocsfResp.Events) != 5 {
		t.Fatalf("ocsf events count = %d format=%q, want 5 ocsf", len(ocsfResp.Events), ocsfResp.Format)
	}
	for i, ev := range ocsfResp.Events {
		if err := ocsf.ValidateEvent(ev); err != nil {
			t.Fatalf("ocsf event[%d] failed validation: %v", i, err)
		}
		if ev.Metadata.Version != ocsf.OCSFVersion {
			t.Fatalf("ocsf event[%d] version = %q, want %q", i, ev.Metadata.Version, ocsf.OCSFVersion)
		}
	}
}
