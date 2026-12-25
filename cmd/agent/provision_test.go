package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestRunFastIntervalAliasAndConflict(t *testing.T) {
	fs, rv := newRunFlagSet()
	if err := fs.Parse([]string{"--fast-interval", "30s"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := rv.validate(fs); err != nil {
		t.Fatalf("validate: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	rv.apply(fs, &cfg)
	if cfg.Interval != 30*time.Second {
		t.Fatalf("Interval = %s, want 30s", cfg.Interval)
	}

	fs, rv = newRunFlagSet()
	if err := fs.Parse([]string{"--interval", "45s", "--fast-interval", "45s"}); err != nil {
		t.Fatalf("parse matching alias: %v", err)
	}
	if err := rv.validate(fs); err != nil {
		t.Fatalf("validate matching alias: %v", err)
	}
	cfg = config.DefaultAgentConfig()
	rv.apply(fs, &cfg)
	if cfg.Interval != 45*time.Second {
		t.Fatalf("Interval = %s, want 45s", cfg.Interval)
	}

	code, _, stderr := captureCLIOutput(t, func() int {
		return runCLI([]string{"run", "--interval", "10s", "--fast-interval", "20s"})
	})
	if code != 2 || !strings.Contains(stderr, "conflict") {
		t.Fatalf("conflicting intervals exit=%d stderr=%q, want exit 2 conflict error", code, stderr)
	}
	for _, args := range [][]string{
		{"run", "--interval", "0s"},
		{"run", "--fast-interval", "-1s"},
	} {
		code, _, stderr := captureCLIOutput(t, func() int {
			return runCLI(args)
		})
		if code != 2 || !strings.Contains(stderr, "greater than zero") {
			t.Fatalf("args %v exit=%d stderr=%q, want exit 2 zero interval error", args, code, stderr)
		}
	}
}

func TestRunRejectsNonPositiveDurationFlags(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--inventory-interval", "0s"},
		{"run", "--heartbeat", "0s"},
		{"run", "--logs-interval", "-5s"},
		{"run", "--runtime-interval", "0s"},
	} {
		code, _, stderr := captureCLIOutput(t, func() int { return runCLI(args) })
		if code != 2 || !strings.Contains(stderr, "greater than zero") {
			t.Fatalf("args %v exit=%d stderr=%q, want exit 2 duration error", args, code, stderr)
		}
	}
}

func TestRunLogAndTLSFlagsApply(t *testing.T) {
	t.Parallel()
	fs, rv := newRunFlagSet()
	if err := fs.Parse([]string{
		"--log-path", "auth=/var/log/custom-auth.log",
		"--log-path", "audit=/var/log/custom-audit.log",
		"--log-path", "firewall=/var/log/custom-fw.log",
		"--journald-fallback=false",
		"--log-max-bytes", "65536",
		"--log-max-events", "42",
		"--tls-paths", "/etc/ssl/custom-a.pem,/etc/ssl/custom-b.pem",
		"--use-default-tls-paths=false",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := rv.validate(fs); err != nil {
		t.Fatalf("validate: %v", err)
	}
	cfg := config.DefaultAgentConfig()
	rv.apply(fs, &cfg)
	if got, want := cfg.AuthLogPaths, []string{"/var/log/custom-auth.log"}; !slices.Equal(got, want) {
		t.Errorf("AuthLogPaths = %v, want %v", got, want)
	}
	if got, want := cfg.AuditLogPaths, []string{"/var/log/custom-audit.log"}; !slices.Equal(got, want) {
		t.Errorf("AuditLogPaths = %v, want %v", got, want)
	}
	if got, want := cfg.FirewallLogPaths, []string{"/var/log/custom-fw.log"}; !slices.Equal(got, want) {
		t.Errorf("FirewallLogPaths = %v, want %v", got, want)
	}
	if cfg.JournaldFallback {
		t.Error("JournaldFallback = true, want false")
	}
	if cfg.LogMaxBytes != 65536 || cfg.LogMaxEvents != 42 {
		t.Errorf("log limits = (%d, %d), want (65536, 42)", cfg.LogMaxBytes, cfg.LogMaxEvents)
	}
	if cfg.UseDefaultTLSPaths {
		t.Error("UseDefaultTLSPaths = true, want false")
	}
	wantTLS := []string{"/etc/ssl/custom-a.pem", "/etc/ssl/custom-b.pem"}
	if !cfg.HasExplicitTLSPaths() || !slices.Equal(cfg.TLSPaths, wantTLS) {
		t.Errorf("TLSPaths = %v explicit=%t, want %v explicit", cfg.TLSPaths, cfg.HasExplicitTLSPaths(), wantTLS)
	}

	fs, rv = newRunFlagSet()
	if err := fs.Parse([]string{"--use-default-tls-paths=false"}); err != nil {
		t.Fatalf("parse opt-out: %v", err)
	}
	if err := rv.validate(fs); err != nil {
		t.Fatalf("validate opt-out: %v", err)
	}
	cfg = config.DefaultAgentConfig()
	rv.apply(fs, &cfg)
	if cfg.UseDefaultTLSPaths || cfg.TLSPaths != nil {
		t.Fatalf("TLS opt-out = (%t, %v), want (false, nil)", cfg.UseDefaultTLSPaths, cfg.TLSPaths)
	}

	fs, rv = newRunFlagSet()
	if err := fs.Parse([]string{"--log-path", "auth=/var/log/only-auth.log"}); err != nil {
		t.Fatalf("parse partial log path: %v", err)
	}
	if err := rv.validate(fs); err != nil {
		t.Fatalf("validate partial log path: %v", err)
	}
	cfg = config.DefaultAgentConfig()
	cfg.AuditLogPaths = []string{"/var/log/keep-audit.log"}
	cfg.JournaldFallback = false
	rv.apply(fs, &cfg)
	if got, want := cfg.AuthLogPaths, []string{"/var/log/only-auth.log"}; !slices.Equal(got, want) {
		t.Errorf("AuthLogPaths = %v, want %v", got, want)
	}
	if got, want := cfg.AuditLogPaths, []string{"/var/log/keep-audit.log"}; !slices.Equal(got, want) {
		t.Errorf("AuditLogPaths = %v, want config value %v", got, want)
	}
	if cfg.FirewallLogPaths != nil || cfg.JournaldFallback {
		t.Errorf("unset flags changed config: firewall=%v journald=%t", cfg.FirewallLogPaths, cfg.JournaldFallback)
	}

	for _, args := range [][]string{
		{"--log-max-bytes", "4096", "--log-max-events", "1"},
		{"--log-max-bytes", "1048576", "--log-max-events", "500"},
	} {
		fs, rv = newRunFlagSet()
		if err := fs.Parse(args); err != nil {
			t.Fatalf("parse bounds %v: %v", args, err)
		}
		if err := rv.validate(fs); err != nil {
			t.Fatalf("validate bounds %v: %v", args, err)
		}
	}
}

func TestAgentCLIValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		cmd     string
		args    []string
		wantErr string
	}{
		{"log path bad kind", "run", []string{"--log-path", "bogus=/var/log/x"}, "invalid log path kind"},
		{"log path missing separator", "run", []string{"--log-path", "/var/log/x"}, "expected kind"},
		{"log path relative", "run", []string{"--log-path", "auth=relative/auth.log"}, "absolute POSIX path"},
		{"log path NUL", "run", []string{"--log-path", "auth=/var/log/bad\x00.log"}, "control characters"},
		{"log path control", "run", []string{"--log-path", "auth=/var/log/bad\n.log"}, "control characters"},
		{"log path traversal", "run", []string{"--log-path", "auth=/var/log/../etc/passwd"}, "'..'"},
		{"log max bytes low", "run", []string{"--log-max-bytes", "4095"}, "out of range"},
		{"log max bytes high", "run", []string{"--log-max-bytes", "1048577"}, "out of range"},
		{"log max events low", "run", []string{"--log-max-events", "0"}, "out of range"},
		{"log max events high", "run", []string{"--log-max-events", "501"}, "out of range"},
		{"log cursor relative", "run", []string{"--log-cursor", "var/log/cursor.json"}, "absolute POSIX path"},
		{"log cursor root", "run", []string{"--log-cursor", "/"}, "other than /"},
		{"fim path relative", "run", []string{"--fim-path", "etc/app.conf"}, "absolute POSIX path"},
		{"fim path NUL", "run", []string{"--fim-paths", "/etc/a\x00.conf"}, "control characters"},
		{"canary relative", "run", []string{"--canary-path", "etc/canary"}, "absolute POSIX path"},
		{"canary root", "run", []string{"--canary-path", "/"}, "other than /"},
		{"docker socket relative", "run", []string{"--docker-socket", "var/run/docker.sock"}, "absolute POSIX path"},
		{"podman socket relative", "run", []string{"--podman-socket", "run/podman.sock"}, "absolute POSIX path"},
		{"tls paths relative", "run", []string{"--tls-paths", "etc/ssl/cert.pem"}, "absolute POSIX path"},
		{"tls endpoint bad port", "run", []string{"--tls-endpoints", "example.com:99999"}, "port must be 1-65535"},
		{"scan fim path relative", "scan", []string{"--fim-path", "etc/app.conf"}, "absolute POSIX path"},
		{"scan canary relative", "scan", []string{"--canary-path", "etc/canary"}, "absolute POSIX path"},
		{"scan tls paths relative", "scan", []string{"--tls-paths", "etc/ssl/cert.pem"}, "absolute POSIX path"},
		{"scan tls endpoint bad port", "scan", []string{"--tls-endpoints", "example.com:99999"}, "port must be 1-65535"},
		{"scan docker socket relative", "scan", []string{"--docker-socket", "var/run/docker.sock"}, "absolute POSIX path"},
		{"scan podman socket relative", "scan", []string{"--podman-socket", "run/podman.sock"}, "absolute POSIX path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{tc.cmd}, tc.args...)
			code, _, stderr := captureCLIOutput(t, func() int {
				return runCLI(args)
			})
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("stderr = %q, want %q", stderr, tc.wantErr)
			}
		})
	}
}

func TestNodePostureClearsLogTLSAndCanaryFields(t *testing.T) {
	t.Parallel()
	cfg := config.DefaultAgentConfig()
	cfg.LogsEnabled = true
	cfg.RetainProcessArgs = true
	cfg.FIMPaths = []string{"/etc/fim"}
	cfg.TLSEndpoints = []string{"example.com:443"}
	cfg.TLSPaths = []string{"/etc/ssl/cert.pem"}
	cfg.CanaryPaths = []string{"/etc/canary"}
	cfg.AuthLogPaths = []string{"/var/log/auth.log"}
	cfg.AuditLogPaths = []string{"/var/log/audit.log"}
	cfg.FirewallLogPaths = []string{"/var/log/firewall.log"}
	cfg.JournaldFallback = true
	cfg.UseDefaultTLSPaths = true
	applyNodePosture(&cfg)
	if cfg.LogsEnabled || cfg.RetainProcessArgs || cfg.JournaldFallback || cfg.UseDefaultTLSPaths {
		t.Fatalf("node posture bool fields not cleared: %+v", cfg)
	}
	if cfg.FIMPaths != nil || cfg.TLSEndpoints != nil || cfg.TLSPaths != nil || cfg.CanaryPaths != nil {
		t.Fatalf("node posture probe/its fields not cleared: fim=%v endpoints=%v tls=%v canary=%v", cfg.FIMPaths, cfg.TLSEndpoints, cfg.TLSPaths, cfg.CanaryPaths)
	}
	if cfg.AuthLogPaths != nil || cfg.AuditLogPaths != nil || cfg.FirewallLogPaths != nil {
		t.Fatalf("node posture log paths not cleared: auth=%v audit=%v firewall=%v", cfg.AuthLogPaths, cfg.AuditLogPaths, cfg.FirewallLogPaths)
	}

	fs, rv := newRunFlagSet()
	if err := fs.Parse([]string{
		"--node-posture",
		"--node-name", "edge-01",
		"--host-root", "/host",
		"--enable-logs",
		"--log-path", "auth=/var/log/auth.log",
		"--journald-fallback=true",
		"--use-default-tls-paths=true",
		"--canary-path", "/etc/canary",
		"--tls-paths", "/etc/ssl/cert.pem",
		"--tls-endpoints", "example.com:443",
		"--fim-path", "/etc/app.conf",
	}); err != nil {
		t.Fatalf("parse node posture: %v", err)
	}
	if err := rv.validate(fs); err != nil {
		t.Fatalf("validate node posture: %v", err)
	}
	cfg = config.DefaultAgentConfig()
	cfg.CanaryPaths = []string{"/etc/from-config"}
	cfg.AuthLogPaths = []string{"/var/log/from-config.log"}
	rv.apply(fs, &cfg)
	if !cfg.NodePosture {
		t.Fatal("NodePosture = false, want true")
	}
	if cfg.LogsEnabled || cfg.JournaldFallback || cfg.UseDefaultTLSPaths || cfg.TLSPaths != nil || cfg.TLSEndpoints != nil || cfg.CanaryPaths != nil || cfg.FIMPaths != nil || cfg.AuthLogPaths != nil || cfg.AuditLogPaths != nil || cfg.FirewallLogPaths != nil {
		t.Fatalf("node posture flags not cleared: %+v", cfg)
	}
}

func TestCollectFactsWiresUseDefaultTLSPaths(t *testing.T) {
	orig := collectAllFn
	t.Cleanup(func() { collectAllFn = orig })
	var got collectors.Options
	collectAllFn = func(ctx context.Context, opts collectors.Options) models.SnapshotFacts {
		got = opts
		return models.SnapshotFacts{SnapshotMode: opts.Mode}
	}
	cfg := config.DefaultAgentConfig()
	cfg.TLSPaths = nil
	for _, want := range []bool{true, false} {
		cfg.UseDefaultTLSPaths = want
		got = collectors.Options{}
		collectFacts(context.Background(), cfg, models.SnapshotModeFull, nil)
		if got.UseDefaultTLSPaths == nil || *got.UseDefaultTLSPaths != want {
			t.Fatalf("UseDefaultTLSPaths = %v, want pointer to %t", got.UseDefaultTLSPaths, want)
		}
		if got.TLSPaths != nil {
			t.Fatalf("TLSPaths = %v, want nil", got.TLSPaths)
		}
	}
	cfg.NodePosture = true
	cfg.UseDefaultTLSPaths = true
	got = collectors.Options{}
	collectFacts(context.Background(), cfg, models.SnapshotModeFull, nil)
	if got.UseDefaultTLSPaths == nil || *got.UseDefaultTLSPaths {
		t.Fatalf("node posture UseDefaultTLSPaths = %v, want false", got.UseDefaultTLSPaths)
	}
}

func TestRunDaemonLogLoopWiresCollectorOptions(t *testing.T) {
	origCollect := collectFactsFn
	t.Cleanup(func() { collectFactsFn = origCollect })
	collectFactsFn = func(ctx context.Context, cfg config.AgentConfig, mode string, sensor *ebpf.Sensor) models.SnapshotFacts {
		return models.SnapshotFacts{SnapshotMode: mode}
	}

	dir := t.TempDir()
	authPath := filepath.Join(dir, "custom-auth.log")
	if err := os.WriteFile(authPath, []byte(testAuthLine+testAuthLine), 0o600); err != nil {
		t.Fatalf("write auth log: %v", err)
	}
	cursorPath := filepath.Join(dir, "custom.cursor.json")
	logsCh := make(chan LogsRequest, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case snapshotPath:
			_ = json.NewEncoder(w).Encode(SnapshotResponse{SnapshotID: "snap_1", PostureScore: 100})
		case "/api/v1/ingest/heartbeat":
			_ = json.NewEncoder(w).Encode(HeartbeatResponse{OK: true})
		case logsPath:
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Errorf("gzip.NewReader: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Errorf("read logs body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var req LogsRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Errorf("decode logs body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			logsCh <- req
			_ = json.NewEncoder(w).Encode(LogsResponse{Accepted: len(req.Events)})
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
	cfg.InventoryInterval = time.Hour
	cfg.LogsEnabled = true
	cfg.LogsInterval = 20 * time.Millisecond
	cfg.AuthLogPaths = []string{authPath}
	cfg.AuditLogPaths = []string{filepath.Join(dir, "missing-audit.log")}
	cfg.FirewallLogPaths = []string{filepath.Join(dir, "missing-firewall.log")}
	cfg.JournaldFallback = false
	cfg.LogMaxBytes = config.MinLogMaxBytes
	cfg.LogMaxEvents = 1
	cfg.LogCursorFile = cursorPath
	cfg.EBPFEnabled = false

	done := make(chan int, 1)
	go func() {
		done <- runDaemonWithClient(ctx, cfg, NewClient(srv.URL, "agent-tok", false), ebpf.NewSensor(ebpf.SensorOptions{}))
	}()
	var stopOnce sync.Once
	stop := func() int {
		var code int
		stopOnce.Do(func() {
			cancel()
			code = <-done
		})
		return code
	}
	defer func() { _ = stop() }()

	select {
	case req := <-logsCh:
		if len(req.Events) != 1 {
			t.Fatalf("shipped %d events, want 1 from custom auth log with max events 1", len(req.Events))
		}
		if req.Events[0].Source != "auth" || !strings.Contains(req.Events[0].Message, "Failed password") {
			t.Fatalf("shipped event = %+v, want auth ssh failure", req.Events[0])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for daemon log shipment")
	}

	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(cursorPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cursor file %s not written", cursorPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code := stop(); code != 0 {
		t.Fatalf("daemon exit = %d, want 0", code)
	}
}

func TestRunRejectsCursorMatchingStateFile(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "agent.token")
	for _, cursor := range []string{
		stateFile,
		filepath.Join(dir, ".", "agent.token"),
		stateFile + ".pending",
	} {
		if code := runCLI([]string{"run", "--state-file", stateFile, "--log-cursor", cursor}); code != 2 {
			t.Fatalf("runCLI(--log-cursor %q) = %d, want 2", cursor, code)
		}
	}
}

func TestRunRejectsRelativeStateFileWithEquivalentAbsoluteCursor(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, cursor := range []string{
		filepath.Join(cwd, "agent.token"),
		filepath.Join(cwd, "agent.token.pending"),
	} {
		if code := runCLI([]string{"run", "--state-file", "./agent.token", "--log-cursor", cursor}); code != 2 {
			t.Fatalf("runCLI(--log-cursor %q) = %d, want 2", cursor, code)
		}
	}
}
