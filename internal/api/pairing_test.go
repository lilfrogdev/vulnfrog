package api_test

import (
	"bytes"
	"encoding/json"
	"io"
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
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func newPairingEnv(t *testing.T) (*testEnv, *api.Server) {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	logStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open log store: %v", err)
	}

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		LogStore:           logStore,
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
	return &testEnv{
		t:      t,
		server: ts,
		client: &http.Client{Jar: jar},
		store:  st,
		auth:   a,
	}, server
}

type pairStartResponse struct {
	PairingID       string    `json:"pairing_id"`
	PairingCode     string    `json:"pairing_code"`
	PollSecret      string    `json:"poll_secret"`
	ExpiresAt       time.Time `json:"expires_at"`
	IntervalSeconds int       `json:"interval_seconds"`
}

type pairPollResponse struct {
	Status          string `json:"status"`
	IntervalSeconds int    `json:"interval_seconds"`
	HostID          string `json:"host_id"`
	WorkspaceID     string `json:"workspace_id"`
	AgentToken      string `json:"agent_token"`
}

func startPairing(t *testing.T, env *testEnv, hostname string) pairStartResponse {
	t.Helper()
	var out pairStartResponse
	resp := env.request(http.MethodPost, "/api/v1/agents/pair/start", map[string]any{
		"hostname":       hostname,
		"os":             "linux",
		"distro":         "ubuntu",
		"distro_version": "24.04",
		"kernel":         "6.8",
		"arch":           "amd64",
		"ips":            []string{"10.10.0.7"},
		"agent_version":  "0.8.0",
		"tags":           map[string]string{"env": "prod"},
	}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.PairingID == "" || out.PollSecret == "" {
		t.Fatalf("pair start response missing credentials: %+v", out)
	}
	if !strings.HasPrefix(out.PairingCode, "PAIR-") || len(out.PairingCode) != 9 {
		t.Fatalf("pairing code = %q, want PAIR-XXXX", out.PairingCode)
	}
	if out.IntervalSeconds != 5 {
		t.Fatalf("interval_seconds = %d, want 5", out.IntervalSeconds)
	}
	return out
}

func pollPairing(t *testing.T, env *testEnv, id, secret string, out any) *http.Response {
	t.Helper()
	return env.request(http.MethodPost, "/api/v1/agents/pair/poll", map[string]any{
		"pairing_id":  id,
		"poll_secret": secret,
	}, "", out)
}

func startPairingWithWorkspace(t *testing.T, env *testEnv, hostname, workspaceID string) pairStartResponse {
	t.Helper()
	var out pairStartResponse
	resp := env.request(http.MethodPost, "/api/v1/agents/pair/start", map[string]any{
		"hostname":     hostname,
		"workspace_id": workspaceID,
	}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.PairingID == "" || out.PollSecret == "" {
		t.Fatalf("pair start response missing credentials: %+v", out)
	}
	return out
}

func TestHostPairingEndToEnd(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()
	wsID := env.createWorkspace(t, "Pairing Team", "pairing-team")

	start := startPairingWithWorkspace(t, env, "pair-host", wsID)

	var pending pairPollResponse
	resp := pollPairing(t, env, start.PairingID, start.PollSecret, &pending)
	requireStatus(t, resp, http.StatusAccepted)
	if pending.Status != "pending" {
		t.Fatalf("pending poll status = %q", pending.Status)
	}

	var list struct {
		Pairings []models.HostPairing `json:"pairings"`
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/pairings", nil, "", wsID, &list)
	requireStatus(t, resp, http.StatusOK)
	found := false
	for _, p := range list.Pairings {
		if p.ID == start.PairingID {
			found = true
		}
	}
	if !found {
		t.Fatalf("pending pairing missing from list: %+v", list.Pairings)
	}

	var approved struct {
		Pairing models.HostPairing `json:"pairing"`
	}
	resp = env.request(http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/approve", map[string]any{
		"workspace_id": wsID,
	}, "", &approved)
	requireStatus(t, resp, http.StatusOK)
	if approved.Pairing.Status != models.PairingStatusApproved || approved.Pairing.WorkspaceID != wsID {
		t.Fatalf("approved pairing = %+v", approved.Pairing)
	}
	if approved.Pairing.ApprovedBy == "" {
		t.Fatal("approved pairing has no approver")
	}

	var granted pairPollResponse
	resp = pollPairing(t, env, start.PairingID, start.PollSecret, &granted)
	requireStatus(t, resp, http.StatusOK)
	if granted.Status != "approved" || granted.WorkspaceID != wsID {
		t.Fatalf("approved poll = %+v", granted)
	}
	if !strings.HasPrefix(granted.AgentToken, "vfa_") {
		t.Fatalf("agent token = %q, want vfa_ prefix", granted.AgentToken)
	}

	var consumed map[string]string
	resp = pollPairing(t, env, start.PairingID, start.PollSecret, &consumed)
	requireStatus(t, resp, http.StatusGone)
	if consumed["status"] != "consumed" {
		t.Fatalf("second poll = %+v", consumed)
	}

	// The issued token authenticates the new agent and maps to the approved workspace.
	var heartbeat struct {
		OK     bool   `json:"ok"`
		HostID string `json:"host_id"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.8.0"}, granted.AgentToken, &heartbeat)
	requireStatus(t, resp, http.StatusOK)
	if !heartbeat.OK || heartbeat.HostID != granted.HostID {
		t.Fatalf("heartbeat = %+v", heartbeat)
	}

	var hosts struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/hosts", nil, "", wsID, &hosts)
	requireStatus(t, resp, http.StatusOK)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].ID != granted.HostID {
		t.Fatalf("workspace hosts = %+v", hosts.Hosts)
	}
	if hosts.Hosts[0].Hostname != "pair-host" {
		t.Fatalf("paired hostname = %q", hosts.Hosts[0].Hostname)
	}
}

func TestHostPairingRejectionAndPollSecret(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()

	start := startPairing(t, env, "reject-host")
	var rejected map[string]string
	resp := pollPairing(t, env, start.PairingID, "wrong-secret", &rejected)
	requireStatus(t, resp, http.StatusUnauthorized)
	if rejected["error"] != "invalid pairing credentials" {
		t.Fatalf("wrong secret response = %+v", rejected)
	}

	var pairing struct {
		Pairing models.HostPairing `json:"pairing"`
	}
	resp = env.request(http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/reject", nil, "", &pairing)
	requireStatus(t, resp, http.StatusOK)
	if pairing.Pairing.Status != models.PairingStatusRejected {
		t.Fatalf("rejected pairing = %+v", pairing.Pairing)
	}

	resp = pollPairing(t, env, start.PairingID, start.PollSecret, &rejected)
	requireStatus(t, resp, http.StatusForbidden)
	if rejected["status"] != "rejected" {
		t.Fatalf("rejected poll = %+v", rejected)
	}
}

func TestPairingAuthorization(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Pair A", "pair-a")
	wsB := env.createWorkspace(t, "Pair B", "pair-b")

	otherAdmin, _ := env.seedWorkspaceUser(t, wsB, "pair-admin@example.com", "admin")
	viewer, _ := env.seedWorkspaceUser(t, wsB, "pair-viewer@example.com", "viewer")

	start := startPairingWithWorkspace(t, env, "cross-host", wsB)

	// Cross-workspace approval is rejected for a principal that is not a member of the target workspace.
	resp := env.wsRequest(otherAdmin, http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/approve", map[string]any{
		"workspace_id": wsA,
	}, "", wsB, nil)
	requireStatus(t, resp, http.StatusForbidden)

	// Listing pairings requires hosts:enroll.
	resp = env.wsRequest(viewer, http.MethodGet, "/api/v1/pairings", nil, "", wsB, nil)
	requireStatus(t, resp, http.StatusForbidden)

	var owned struct {
		Pairing models.HostPairing `json:"pairing"`
	}
	resp = env.wsRequest(otherAdmin, http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/approve", map[string]any{
		"workspace_id": wsB,
	}, "", wsB, &owned)
	requireStatus(t, resp, http.StatusOK)
	if owned.Pairing.WorkspaceID != wsB {
		t.Fatalf("approved workspace = %q, want %q", owned.Pairing.WorkspaceID, wsB)
	}
}

func TestPairingListIsolatesFinishedPairingsByWorkspace(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Pair Iso A", "pair-iso-a")
	wsB := env.createWorkspace(t, "Pair Iso B", "pair-iso-b")

	adminA, _ := env.seedWorkspaceUser(t, wsA, "pair-iso-a@example.com", "admin")
	adminB, _ := env.seedWorkspaceUser(t, wsB, "pair-iso-b@example.com", "admin")

	startA := startPairingWithWorkspace(t, env, "iso-host-a", wsA)
	resp := env.wsRequest(adminA, http.MethodPost, "/api/v1/pairings/"+startA.PairingCode+"/approve", map[string]any{
		"workspace_id": wsA,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	startB := startPairingWithWorkspace(t, env, "iso-host-b", wsB)
	resp = env.wsRequest(adminB, http.MethodPost, "/api/v1/pairings/"+startB.PairingCode+"/approve", map[string]any{
		"workspace_id": wsB,
	}, "", wsB, nil)
	requireStatus(t, resp, http.StatusOK)

	var listedA struct {
		Pairings []models.HostPairing `json:"pairings"`
	}
	resp = env.wsRequest(adminA, http.MethodGet, "/api/v1/pairings?status=all", nil, "", wsA, &listedA)
	requireStatus(t, resp, http.StatusOK)
	if len(listedA.Pairings) != 1 || listedA.Pairings[0].ID != startA.PairingID || listedA.Pairings[0].WorkspaceID != wsA {
		t.Fatalf("workspace A pairings = %+v", listedA.Pairings)
	}

	var listedB struct {
		Pairings []models.HostPairing `json:"pairings"`
	}
	resp = env.wsRequest(adminB, http.MethodGet, "/api/v1/pairings?status=all", nil, "", wsB, &listedB)
	requireStatus(t, resp, http.StatusOK)
	if len(listedB.Pairings) != 1 || listedB.Pairings[0].ID != startB.PairingID || listedB.Pairings[0].WorkspaceID != wsB {
		t.Fatalf("workspace B pairings = %+v", listedB.Pairings)
	}
}

func TestPairStartWorkspaceValidation(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()

	for _, ws := range []string{"bad workspace", "bad\nworkspace", strings.Repeat("w", 129), "ws_missing"} {
		resp, raw := env.rawRequest(http.MethodPost, "/api/v1/agents/pair/start", map[string]any{
			"hostname":     "h",
			"workspace_id": ws,
		}, "")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("workspace %q status = %d, want 400", ws, resp.StatusCode)
		}
		var out map[string]string
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode error body: %v: %s", err, raw)
		}
		if out["error"] != "invalid workspace" {
			t.Fatalf("workspace %q error = %q, want invalid workspace", ws, out["error"])
		}
	}
}

func TestPairStartAutoBindsSingleWorkspace(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()

	start := startPairing(t, env, "auto-host")
	paired, err := env.store.GetHostPairing(t.Context(), start.PairingID)
	if err != nil {
		t.Fatalf("load auto-bound pairing: %v", err)
	}
	if paired.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("auto-bound workspace = %q, want %q", paired.WorkspaceID, models.DefaultWorkspaceID)
	}

	wsSecond := env.createWorkspace(t, "Second", "second")
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/agents/pair/start", map[string]any{"hostname": "h"}, "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("pair start without workspace in multi-workspace hub status = %d, want 400", resp.StatusCode)
	}
	var errBody map[string]string
	if err := json.Unmarshal(raw, &errBody); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if errBody["error"] != "invalid workspace" {
		t.Fatalf("multi-workspace error = %q", errBody["error"])
	}

	adminSecond, _ := env.seedWorkspaceUser(t, wsSecond, "second-admin@example.com", "admin")
	for _, action := range []string{"approve", "reject"} {
		var out map[string]string
		resp = env.wsRequest(adminSecond, http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/"+action, nil, "", wsSecond, &out)
		requireStatus(t, resp, http.StatusNotFound)
		if out["error"] != "pairing not found" {
			t.Fatalf("second workspace %s error = %q", action, out["error"])
		}
	}

	var rejected struct {
		Pairing models.HostPairing `json:"pairing"`
	}
	resp = env.request(http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/reject", nil, "", &rejected)
	requireStatus(t, resp, http.StatusOK)
	if rejected.Pairing.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("rejected pairing workspace = %q, want default", rejected.Pairing.WorkspaceID)
	}
}

func TestPairingWorkspaceIsolationNoOracle(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Iso A", "iso-a")
	wsB := env.createWorkspace(t, "Iso B", "iso-b")
	adminA, _ := env.seedWorkspaceUser(t, wsA, "iso-a@example.com", "admin")
	adminB, _ := env.seedWorkspaceUser(t, wsB, "iso-b@example.com", "admin")

	now := time.Now().UTC()
	seeded := []models.HostPairing{
		{ID: "pair_unbound", PairingCode: "UNBD-0001", SecretHash: "s-unbound", Status: models.PairingStatusPending, ExpiresAt: now.Add(time.Hour), CreatedAt: now},
		{ID: "pair_a_pending", PairingCode: "AAAA-0001", SecretHash: "s-a-pending", Status: models.PairingStatusPending, WorkspaceID: wsA, ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(time.Minute)},
		{ID: "pair_a_expired", PairingCode: "AAAA-0002", SecretHash: "s-a-expired", Status: models.PairingStatusPending, WorkspaceID: wsA, ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Minute)},
		{ID: "pair_a_approved", PairingCode: "AAAA-0003", SecretHash: "s-a-approved", Status: models.PairingStatusApproved, WorkspaceID: wsA, ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-2 * time.Minute)},
	}
	for _, p := range seeded {
		if err := env.store.CreateHostPairing(t.Context(), p); err != nil {
			t.Fatalf("seed pairing %s: %v", p.ID, err)
		}
	}

	for _, tc := range []struct {
		label  string
		client *http.Client
		wsID   string
		want   []string
	}{
		{"A pending", adminA, wsA, []string{"pair_a_pending"}},
		{"B pending", adminB, wsB, nil},
	} {
		var list struct {
			Pairings []models.HostPairing `json:"pairings"`
		}
		resp := env.wsRequest(tc.client, http.MethodGet, "/api/v1/pairings", nil, "", tc.wsID, &list)
		requireStatus(t, resp, http.StatusOK)
		if len(list.Pairings) != len(tc.want) {
			t.Fatalf("%s pairings = %+v, want %v", tc.label, list.Pairings, tc.want)
		}
		for i, want := range tc.want {
			if list.Pairings[i].ID != want {
				t.Fatalf("%s pairing[%d] = %q, want %q", tc.label, i, list.Pairings[i].ID, want)
			}
		}
	}
	var allB struct {
		Pairings []models.HostPairing `json:"pairings"`
	}
	resp := env.wsRequest(adminB, http.MethodGet, "/api/v1/pairings?status=all", nil, "", wsB, &allB)
	requireStatus(t, resp, http.StatusOK)
	if len(allB.Pairings) != 0 {
		t.Fatalf("B all pairings = %+v, want none", allB.Pairings)
	}

	hiddenCodes := []string{"UNBD-0001", "AAAA-0001", "AAAA-0002", "AAAA-0003"}
	for _, client := range []*http.Client{adminB} {
		for _, code := range hiddenCodes {
			for _, action := range []string{"approve", "reject"} {
				var out map[string]string
				resp := env.wsRequest(client, http.MethodPost, "/api/v1/pairings/"+code+"/"+action, nil, "", wsB, &out)
				requireStatus(t, resp, http.StatusNotFound)
				if out["error"] != "pairing not found" {
					t.Fatalf("B %s %s error = %q, want pairing not found", action, code, out["error"])
				}
			}
		}
	}
	for _, action := range []string{"approve", "reject"} {
		var out map[string]string
		resp := env.wsRequest(adminA, http.MethodPost, "/api/v1/pairings/UNBD-0001/"+action, nil, "", wsA, &out)
		requireStatus(t, resp, http.StatusNotFound)
		if out["error"] != "pairing not found" {
			t.Fatalf("A %s unbound error = %q, want pairing not found", action, out["error"])
		}
	}

	unbound, err := env.store.GetHostPairing(t.Context(), "pair_unbound")
	if err != nil || unbound.Status != models.PairingStatusPending || unbound.WorkspaceID != "" {
		t.Fatalf("unbound pairing changed = %+v, %v", unbound, err)
	}
	expired, err := env.store.GetHostPairing(t.Context(), "pair_a_expired")
	if err != nil || expired.Status != models.PairingStatusPending {
		t.Fatalf("expired pairing changed = %+v, %v", expired, err)
	}
	approved, err := env.store.GetHostPairing(t.Context(), "pair_a_approved")
	if err != nil || approved.Status != models.PairingStatusApproved || approved.WorkspaceID != wsA {
		t.Fatalf("approved pairing changed = %+v, %v", approved, err)
	}
}

func TestConcurrentPairingApproveRace(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()
	start := startPairing(t, env, "race-host")

	const workers = 6
	statuses := make(chan int, workers)
	gate := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/pairings/"+start.PairingCode+"/approve", strings.NewReader(`{}`))
			if err != nil {
				statuses <- -1
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := env.client.Do(req)
			if err != nil {
				statuses <- -1
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	close(gate)
	wg.Wait()
	close(statuses)

	ok, conflict := 0, 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			ok++
		case http.StatusConflict:
			conflict++
		default:
			t.Fatalf("unexpected approve status %d", status)
		}
	}
	if ok != 1 || conflict != workers-1 {
		t.Fatalf("approve race ok=%d conflict=%d, want 1/%d", ok, conflict, workers-1)
	}
	stored, err := env.store.GetHostPairing(t.Context(), start.PairingID)
	if err != nil || stored.Status != models.PairingStatusApproved || stored.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("stored pairing after race = %+v, %v", stored, err)
	}
}

func TestWorkspaceBoundPairingIsolationAndSingleConsume(t *testing.T) {
	t.Parallel()
	env, _ := newPairingEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Bound A", "bound-a")
	wsB := env.createWorkspace(t, "Bound B", "bound-b")
	adminA, _ := env.seedWorkspaceUser(t, wsA, "bound-a@example.com", "admin")
	adminB, _ := env.seedWorkspaceUser(t, wsB, "bound-b@example.com", "admin")

	start := startPairingWithWorkspace(t, env, "bound-host", wsA)

	var listA struct {
		Pairings []models.HostPairing `json:"pairings"`
	}
	resp := env.wsRequest(adminA, http.MethodGet, "/api/v1/pairings", nil, "", wsA, &listA)
	requireStatus(t, resp, http.StatusOK)
	found := false
	for _, pairing := range listA.Pairings {
		if pairing.ID == start.PairingID {
			found = true
		}
	}
	if !found {
		t.Fatalf("workspace A cannot see its bound pairing: %+v", listA.Pairings)
	}

	var listB struct {
		Pairings []models.HostPairing `json:"pairings"`
	}
	resp = env.wsRequest(adminB, http.MethodGet, "/api/v1/pairings", nil, "", wsB, &listB)
	requireStatus(t, resp, http.StatusOK)
	for _, pairing := range listB.Pairings {
		if pairing.ID == start.PairingID {
			t.Fatalf("workspace B can see workspace A's bound pairing")
		}
	}

	resp = env.wsRequest(adminB, http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/approve", map[string]any{
		"workspace_id": wsB,
	}, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)

	resp = env.wsRequest(adminB, http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/reject", nil, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)

	resp = env.wsRequest(adminA, http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/approve", map[string]any{
		"workspace_id": wsA,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	body, err := json.Marshal(map[string]string{"pairing_id": start.PairingID, "poll_secret": start.PollSecret})
	if err != nil {
		t.Fatalf("encode poll: %v", err)
	}
	begin := make(chan struct{})
	statuses := make(chan int, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			resp, err := http.Post(env.server.URL+"/api/v1/agents/pair/poll", "application/json", bytes.NewReader(body))
			if err != nil {
				statuses <- 0
				return
			}
			resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	close(begin)
	wg.Wait()
	close(statuses)

	successes := 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			successes++
		case http.StatusGone:
		default:
			t.Errorf("concurrent poll status = %d, want 200 or 410", status)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent polls delivered the agent token %d times, want exactly 1", successes)
	}
}
