//go:build !windows

package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestDaemonSIGHUPTriggersFullSnapshotAndCoalesces(t *testing.T) {
	origCollect := collectFactsFn
	t.Cleanup(func() { collectFactsFn = origCollect })

	var mu sync.Mutex
	calls := 0
	entered := make(chan int, 8)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		entered <- n
		if n >= 2 {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return models.SnapshotFacts{SnapshotMode: mode, Host: models.HostMetadata{Hostname: "web-1"}}
	}

	snaps := make(chan string, 8)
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
			snaps <- req.SnapshotMode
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

	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithClient(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}))
	}()
	var stopOnce sync.Once
	var exitCode int
	stop := func() int {
		stopOnce.Do(func() {
			unblock()
			cancel()
			exitCode = <-done
		})
		return exitCode
	}
	defer func() { _ = stop() }()

	waitSnap := func(what string) string {
		t.Helper()
		select {
		case mode := <-snaps:
			return mode
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s snapshot", what)
			return ""
		}
	}
	waitEntered := func(want int, what string) {
		t.Helper()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		for {
			select {
			case n := <-entered:
				if n == want {
					return
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for %s collection #%d", what, want)
			}
		}
	}

	if mode := waitSnap("initial"); mode != models.SnapshotModeFull {
		t.Fatalf("initial snapshot mode = %q, want full", mode)
	}
	select {
	case mode := <-snaps:
		t.Fatalf("unexpected snapshot before SIGHUP: mode=%q", mode)
	case <-time.After(100 * time.Millisecond):
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}
	waitEntered(2, "SIGHUP")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send buffered SIGHUP: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send coalesced SIGHUP: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	unblock()

	if mode := waitSnap("triggered"); mode != models.SnapshotModeFull {
		t.Fatalf("triggered snapshot mode = %q, want full", mode)
	}
	if mode := waitSnap("coalesced"); mode != models.SnapshotModeFull {
		t.Fatalf("coalesced snapshot mode = %q, want full", mode)
	}
	select {
	case mode := <-snaps:
		t.Fatalf("extra snapshot after coalesced SIGHUPs: mode=%q", mode)
	case <-time.After(200 * time.Millisecond):
	}
	if code := stop(); code != 0 {
		t.Fatalf("runDaemonWithClient exit = %d, want 0", code)
	}
}
