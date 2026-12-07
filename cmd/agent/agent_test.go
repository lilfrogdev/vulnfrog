package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type capturedRequest struct {
	method string
	path   string
	header http.Header
	body   []byte
}

func captureServer(t *testing.T, status int, response any) (*httptest.Server, <-chan capturedRequest) {
	t.Helper()
	requests := make(chan capturedRequest, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		requests <- capturedRequest{
			method: r.Method,
			path:   r.URL.Path,
			header: r.Header.Clone(),
			body:   raw,
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if response != nil {
			if err := json.NewEncoder(w).Encode(response); err != nil {
				t.Errorf("encode response: %v", err)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, requests
}

func TestClientEnroll(t *testing.T) {
	want := EnrollResponse{HostID: "host-1", AgentToken: "agent-token-1", WorkspaceID: "ws-1"}
	srv, requests := captureServer(t, http.StatusOK, want)
	client := NewClient(srv.URL, "", false)

	req := EnrollRequest{
		EnrollmentToken: "enroll-1",
		Hostname:        "web-01",
		OS:              "linux",
		Distro:          "debian",
		DistroVersion:   "12",
		Kernel:          "6.1.0",
		Arch:            "amd64",
		AgentVersion:    "0.1.0",
		IPs:             []string{"10.0.0.5"},
		Tags:            map[string]string{"env": "prod"},
	}
	got, err := client.Enroll(context.Background(), req)
	if err != nil {
		t.Fatalf("Enroll() error = %v", err)
	}
	if got != want {
		t.Fatalf("Enroll() = %+v, want %+v", got, want)
	}

	captured := <-requests
	if captured.method != http.MethodPost {
		t.Errorf("method = %s, want POST", captured.method)
	}
	if captured.path != "/api/v1/ingest/enroll" {
		t.Errorf("path = %s, want /api/v1/ingest/enroll", captured.path)
	}
	if ct := captured.header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if auth := captured.header.Get("Authorization"); auth != "" {
		t.Errorf("Authorization = %q, want empty", auth)
	}

	var sent EnrollRequest
	if err := json.Unmarshal(captured.body, &sent); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if !reflect.DeepEqual(sent, req) {
		t.Fatalf("sent request = %+v, want %+v", sent, req)
	}
}

func TestClientHeartbeat(t *testing.T) {
	want := HeartbeatResponse{OK: true, HostID: "host-1", Status: "online"}
	srv, requests := captureServer(t, http.StatusOK, want)
	client := NewClient(srv.URL, "secret-token", false)

	req := HeartbeatRequest{AgentVersion: "0.1.0", UptimeSeconds: 42}
	got, err := client.Heartbeat(context.Background(), req)
	if err != nil {
		t.Fatalf("Heartbeat() error = %v", err)
	}
	if got != want {
		t.Fatalf("Heartbeat() = %+v, want %+v", got, want)
	}

	captured := <-requests
	if captured.path != "/api/v1/ingest/heartbeat" {
		t.Errorf("path = %s, want /api/v1/ingest/heartbeat", captured.path)
	}
	if auth := captured.header.Get("Authorization"); auth != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want Bearer secret-token", auth)
	}
	var sent HeartbeatRequest
	if err := json.Unmarshal(captured.body, &sent); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if sent != req {
		t.Fatalf("sent request = %+v, want %+v", sent, req)
	}
}

func TestClientSubmitSnapshot(t *testing.T) {
	collectedAt := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	want := SnapshotResponse{
		SnapshotID:    "snap-1",
		HostID:        "host-1",
		PostureScore:  80,
		FindingCounts: models.SeverityCounts{Critical: 1, High: 2, Medium: 3, Low: 4, Info: 5},
		DriftCount:    2,
	}
	srv, requests := captureServer(t, http.StatusOK, want)
	client := NewClient(srv.URL, "secret-token", false)

	req := SnapshotRequest{
		CollectedAt: collectedAt,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "web-01", OS: "linux"},
			Ports:    []models.ListeningSocket{{Port: 22, Protocol: "tcp"}},
			Packages: []models.PackageInfo{},
		},
		Tags: map[string]string{"env": "prod"},
	}
	got, err := client.SubmitSnapshot(context.Background(), req)
	if err != nil {
		t.Fatalf("SubmitSnapshot() error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SubmitSnapshot() = %+v, want %+v", got, want)
	}

	captured := <-requests
	if captured.path != "/api/v1/ingest/snapshot" {
		t.Errorf("path = %s, want /api/v1/ingest/snapshot", captured.path)
	}
	if auth := captured.header.Get("Authorization"); auth != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want Bearer secret-token", auth)
	}
	var sent SnapshotRequest
	if err := json.Unmarshal(captured.body, &sent); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if !sent.CollectedAt.Equal(req.CollectedAt) {
		t.Errorf("CollectedAt = %v, want %v", sent.CollectedAt, req.CollectedAt)
	}
	if !reflect.DeepEqual(sent.Facts, req.Facts) {
		t.Errorf("Facts = %+v, want %+v", sent.Facts, req.Facts)
	}
	if !reflect.DeepEqual(sent.Tags, req.Tags) {
		t.Errorf("Tags = %+v, want %+v", sent.Tags, req.Tags)
	}
}

func TestClientErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		call   func(*Client) error
	}{
		{
			name:   "enroll 401",
			status: http.StatusUnauthorized,
			call: func(c *Client) error {
				_, err := c.Enroll(context.Background(), EnrollRequest{})
				return err
			},
		},
		{
			name:   "heartbeat 401",
			status: http.StatusUnauthorized,
			call: func(c *Client) error {
				_, err := c.Heartbeat(context.Background(), HeartbeatRequest{})
				return err
			},
		},
		{
			name:   "heartbeat 500",
			status: http.StatusInternalServerError,
			call: func(c *Client) error {
				_, err := c.Heartbeat(context.Background(), HeartbeatRequest{})
				return err
			},
		},
		{
			name:   "snapshot 401",
			status: http.StatusUnauthorized,
			call: func(c *Client) error {
				_, err := c.SubmitSnapshot(context.Background(), SnapshotRequest{})
				return err
			},
		},
		{
			name:   "snapshot 500",
			status: http.StatusInternalServerError,
			call: func(c *Client) error {
				_, err := c.SubmitSnapshot(context.Background(), SnapshotRequest{})
				return err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := captureServer(t, tc.status, map[string]string{"error": "boom"})
			err := tc.call(NewClient(srv.URL, "secret-token", false))
			if err == nil {
				t.Fatal("error = nil, want failure")
			}
			if !strings.Contains(err.Error(), strconv.Itoa(tc.status)) {
				t.Errorf("error = %q, want status %d", err, tc.status)
			}
			if !strings.Contains(err.Error(), "boom") {
				t.Errorf("error = %q, want response body", err)
			}
		})
	}
}

func TestClientRequiresToken(t *testing.T) {
	client := NewClient("http://127.0.0.1:1", "", false)
	if _, err := client.Heartbeat(context.Background(), HeartbeatRequest{}); err == nil {
		t.Fatal("Heartbeat() error = nil, want missing token error")
	}
	if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{}); err == nil {
		t.Fatal("SubmitSnapshot() error = nil, want missing token error")
	}
}

func TestAgentTokenStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "agent.token")
	if err := saveAgentToken(path, "token-123"); err != nil {
		t.Fatalf("saveAgentToken() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("token file mode = %o, want 600", perm)
	}

	got, err := loadAgentToken(path)
	if err != nil {
		t.Fatalf("loadAgentToken() error = %v", err)
	}
	if got != "token-123" {
		t.Errorf("loadAgentToken() = %q, want token-123", got)
	}
}

func TestLoadAgentTokenMissing(t *testing.T) {
	got, err := loadAgentToken(filepath.Join(t.TempDir(), "missing.token"))
	if err != nil {
		t.Fatalf("loadAgentToken() error = %v", err)
	}
	if got != "" {
		t.Errorf("loadAgentToken() = %q, want empty", got)
	}
}

func TestWithRetryDoesNotRetry4xx(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "secret-token", false)
	err := withRetry(context.Background(), func() error {
		_, err := client.Heartbeat(context.Background(), HeartbeatRequest{})
		return err
	})
	if err == nil {
		t.Fatal("withRetry() error = nil, want 4xx failure")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("server calls = %d, want 1 (no 4xx retries)", got)
	}
	var statusErr *apiStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("error = %v, want *apiStatusError with status 401", err)
	}
	if isRetryable(err) {
		t.Error("isRetryable(4xx) = true, want false")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestShouldRunFullInventory(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	hour := time.Hour

	cases := []struct {
		name     string
		lastFull time.Time
		interval time.Duration
		prevHash string
		currHash string
		want     bool
	}{
		{"never scanned", time.Time{}, hour, "", "hash-a", true},
		{"interval elapsed", now.Add(-hour), hour, "hash-a", "hash-a", true},
		{"interval not elapsed", now.Add(-time.Minute), hour, "hash-a", "hash-a", false},
		{"package database changed", now.Add(-time.Minute), hour, "hash-a", "hash-b", true},
		{"package database appeared", now.Add(-time.Minute), hour, "", "hash-a", true},
		{"package database missing", now.Add(-time.Minute), hour, "hash-a", "", false},
		{"both missing", now.Add(-time.Minute), hour, "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRunFullInventory(now, tc.lastFull, tc.interval, tc.prevHash, tc.currHash); got != tc.want {
				t.Fatalf("shouldRunFullInventory() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSnapshotRequestJSONModeAndHash(t *testing.T) {
	req := SnapshotRequest{
		CollectedAt:   time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		Facts:         models.SnapshotFacts{Host: models.HostMetadata{Hostname: "web-01"}},
		Tags:          map[string]string{"env": "prod"},
		SnapshotMode:  models.SnapshotModeFast,
		InventoryHash: "0123456789abcdef01234567",
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"snapshot_mode":"fast"`) {
		t.Errorf("json missing snapshot_mode: %s", raw)
	}
	if !strings.Contains(string(raw), `"inventory_hash":"0123456789abcdef01234567"`) {
		t.Errorf("json missing inventory_hash: %s", raw)
	}

	var decoded SnapshotRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.SnapshotMode != models.SnapshotModeFast || decoded.InventoryHash != req.InventoryHash {
		t.Fatalf("decoded mode/hash = %q/%q, want %q/%q",
			decoded.SnapshotMode, decoded.InventoryHash, req.SnapshotMode, req.InventoryHash)
	}

	empty, err := json.Marshal(SnapshotRequest{})
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	if strings.Contains(string(empty), "snapshot_mode") || strings.Contains(string(empty), "inventory_hash") {
		t.Errorf("omitempty fields leaked: %s", empty)
	}
}

func TestNewClientHandlesNonTransportDefault(t *testing.T) {
	original := http.DefaultTransport
	http.DefaultTransport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("stub transport")
	})
	t.Cleanup(func() { http.DefaultTransport = original })

	client := NewClient("http://example.test", "token", true)
	transport, ok := client.HTTP.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.HTTP.Transport)
	}
	if transport.TLSClientConfig == nil || !transport.TLSClientConfig.InsecureSkipVerify {
		t.Error("insecure TLS config not applied to cloned transport")
	}
}
