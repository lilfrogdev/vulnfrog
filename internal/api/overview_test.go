package api_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOverviewCountsAwaitingFirstSnapshotHosts(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	enrolledID, _ := env.enrollHost()

	start := startPairing(t, env, "pair-host")
	resp := env.request(http.MethodPost, "/api/v1/pairings/"+start.PairingCode+"/approve", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	var granted pairPollResponse
	resp = pollPairing(t, env, start.PairingID, start.PollSecret, &granted)
	requireStatus(t, resp, http.StatusOK)
	if granted.HostID == "" {
		t.Fatal("paired host poll returned no host id")
	}

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.AwaitingFirstSnapshot != 2 {
		t.Fatalf("awaiting_first_snapshot = %d, want 2", overview.AwaitingFirstSnapshot)
	}
	if overview.PostureScore != 0 {
		t.Fatalf("posture_score = %d, want 0", overview.PostureScore)
	}
	if overview.OnlineHosts != 0 || overview.OfflineHosts != 0 {
		t.Fatalf("online=%d offline=%d, want 0/0", overview.OnlineHosts, overview.OfflineHosts)
	}

	hosts := make(map[string]models.Host, len(overview.Hosts))
	for _, host := range overview.Hosts {
		hosts[host.ID] = host
	}
	for _, hostID := range []string{enrolledID, granted.HostID} {
		host, ok := hosts[hostID]
		if !ok {
			t.Fatalf("host %s missing from overview", hostID)
		}
		if host.Status != models.HostStatusAwaitingFirstSnapshot {
			t.Fatalf("host %s status = %q, want %q", hostID, host.Status, models.HostStatusAwaitingFirstSnapshot)
		}
		if host.PostureScore != 0 {
			t.Fatalf("host %s posture = %d, want 0", hostID, host.PostureScore)
		}
	}
}

func TestOverviewPostureIgnoresAwaitingFirstSnapshotHosts(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	scannedID, scannedToken := env.enrollHost()

	var scanned struct {
		PostureScore int `json:"posture_score"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": testSnapshotFacts()}, scannedToken, &scanned)
	requireStatus(t, resp, http.StatusOK)
	if scanned.PostureScore >= 100 {
		t.Fatalf("scanned posture = %d, want below 100", scanned.PostureScore)
	}

	unscannedID, unscannedToken := env.enrollHost()

	var overview models.FleetOverview
	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.AwaitingFirstSnapshot != 1 {
		t.Fatalf("awaiting_first_snapshot = %d, want 1", overview.AwaitingFirstSnapshot)
	}
	if overview.OnlineHosts != 1 {
		t.Fatalf("online_hosts = %d, want 1", overview.OnlineHosts)
	}
	if overview.PostureScore != scanned.PostureScore {
		t.Fatalf("posture_score = %d, want scanned host score %d", overview.PostureScore, scanned.PostureScore)
	}
	hosts := make(map[string]models.Host, len(overview.Hosts))
	for _, host := range overview.Hosts {
		hosts[host.ID] = host
	}
	if hosts[unscannedID].Status != models.HostStatusAwaitingFirstSnapshot || hosts[unscannedID].PostureScore != 0 {
		t.Fatalf("unscanned host = %+v", hosts[unscannedID])
	}
	if hosts[scannedID].Status != models.HostStatusOnline || hosts[scannedID].PostureScore != scanned.PostureScore {
		t.Fatalf("scanned host = %+v", hosts[scannedID])
	}

	var clean struct {
		PostureScore int `json:"posture_score"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, unscannedToken, &clean)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.AwaitingFirstSnapshot != 0 {
		t.Fatalf("awaiting_first_snapshot = %d after snapshot, want 0", overview.AwaitingFirstSnapshot)
	}
	if overview.OnlineHosts != 2 {
		t.Fatalf("online_hosts = %d after snapshot, want 2", overview.OnlineHosts)
	}
	want := (scanned.PostureScore + clean.PostureScore) / 2
	if overview.PostureScore != want {
		t.Fatalf("posture_score = %d, want %d", overview.PostureScore, want)
	}
}

func TestOverviewOfflineUnscannedHostNotDoubleCounted(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, _ := env.enrollHost()
	if err := env.store.UpdateHostHeartbeat(context.Background(), models.DefaultWorkspaceID, hostID, time.Now().UTC().Add(-time.Hour), models.HostStatusOffline); err != nil {
		t.Fatalf("mark host offline: %v", err)
	}

	var overview models.FleetOverview
	resp := env.request(http.MethodGet, "/api/v1/overview", nil, "", &overview)
	requireStatus(t, resp, http.StatusOK)
	if overview.HostCount != 1 || overview.OfflineHosts != 1 || overview.AwaitingFirstSnapshot != 0 || overview.OnlineHosts != 0 {
		t.Fatalf("counts = total:%d online:%d offline:%d awaiting:%d", overview.HostCount, overview.OnlineHosts, overview.OfflineHosts, overview.AwaitingFirstSnapshot)
	}
	if overview.PostureScore != 0 {
		t.Fatalf("posture_score = %d, want 0", overview.PostureScore)
	}
}

func TestIngestSnapshotGzipAndTooLarge(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	raw, err := json.Marshal(map[string]any{"facts": reevalFacts()})
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/ingest/snapshot", bytes.NewReader(gzBuf.Bytes()))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+agentToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("gzip snapshot request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("gzip snapshot status = %d, want 200", resp.StatusCode)
	}

	// Gzip bomb exceeding the 4 MiB decompressed snapshot limit must return 413.
	var bombBuf bytes.Buffer
	bw := gzip.NewWriter(&bombBuf)
	zeros := make([]byte, 5<<20)
	if _, err := bw.Write(zeros); err != nil {
		t.Fatalf("write bomb: %v", err)
	}
	if err := bw.Close(); err != nil {
		t.Fatalf("close bomb: %v", err)
	}
	bombReq, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/ingest/snapshot", bytes.NewReader(bombBuf.Bytes()))
	if err != nil {
		t.Fatalf("new bomb request: %v", err)
	}
	bombReq.Header.Set("Authorization", "Bearer "+agentToken)
	bombReq.Header.Set("Content-Type", "application/json")
	bombReq.Header.Set("Content-Encoding", "gzip")
	bombResp, err := env.client.Do(bombReq)
	if err != nil {
		t.Fatalf("bomb request: %v", err)
	}
	bombResp.Body.Close()
	if bombResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("gzip bomb status = %d, want 413", bombResp.StatusCode)
	}
}
