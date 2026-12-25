package api

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
)

const (
	preservationConfigYAML = "server_url: \"https://custom.example.com\"\ninterval: 7m\ntls_min_version: \"1.3\"\nfim_paths:\n  - \"/custom/fim\"\n"
	preservationUnit       = "[Unit]\nDescription=Custom unit\n[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n"
	preservationSensors    = "[Service]\nEnvironment=CUSTOM_SENSORS=1\n"
)

func presvPtr[T any](value T) *T { return &value }

func newPreservationHarness(t *testing.T) *installHarness {
	t.Helper()
	h := newInstallHarness(t)
	raw, err := os.ReadFile(h.scriptPath)
	if err != nil {
		t.Fatalf("read harness script: %v", err)
	}
	patched := strings.ReplaceAll(string(raw), "[ -d /etc/systemd/system ]", "[ -d \"$CONFIG_DIR\" ]")
	if patched == string(raw) {
		t.Fatal("harness script missing systemd directory guard")
	}
	if err := os.WriteFile(h.scriptPath, []byte(patched), 0o700); err != nil {
		t.Fatalf("rewrite harness script: %v", err)
	}
	return h
}

func newPreservationTestHarness(t *testing.T) *installHarness {
	t.Helper()
	h := newPreservationHarness(t)
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatalf("curl is required for installer tests: %v", err)
	}
	if err := os.Symlink(curl, filepath.Join(h.toolDir, "curl")); err != nil && !os.IsExist(err) {
		t.Fatalf("symlink curl into tool dir: %v", err)
	}
	return h
}

func newPreservationAgentServer(t *testing.T, binary []byte) (string, string) {
	t.Helper()
	tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS":
			fmt.Fprint(w, installChecksums(binary))
		case "/" + testInstallAgentName:
			_, _ = w.Write(binary)
		default:
			http.NotFound(w, r)
		}
	}))
	return tlsSrv.URL, writeTLSCert(t, tlsSrv)
}

func writePreservationFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func assertPreservationFile(t *testing.T, path, want string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(raw) != want {
		t.Fatalf("%s changed:\nwant %q\ngot  %q", path, want, string(raw))
	}
}

func seedExistingPreservationHost(t *testing.T, h *installHarness) []byte {
	t.Helper()
	h.precreateToken()
	writePreservationFile(t, h.configFile, preservationConfigYAML, 0o600)
	writePreservationFile(t, h.unitPath, preservationUnit, 0o644)
	writePreservationFile(t, h.sensorsUnit, preservationSensors, 0o644)
	oldBinary := []byte("#!/bin/sh\necho old-agent\n")
	writePreservationFile(t, h.binPath, string(oldBinary), 0o755)
	return oldBinary
}

func TestInstallScriptSyntaxAndNewHelp(t *testing.T) {
	t.Parallel()
	h := newInstallHarness(t)
	if out, err := exec.Command("/bin/sh", "-n", h.scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("rendered install script failed sh -n: %v\n%s", err, out)
	}
	out, err := exec.Command("/bin/sh", h.scriptPath, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("rendered install script --help failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"--fast-interval",
		"--heartbeat",
		"--log-path",
		"--log-cursor",
		"--journald-fallback",
		"--log-max-bytes",
		"--log-max-events",
		"--runtime-interval",
		"--tls-paths",
		"--tls-endpoints",
		"--use-default-tls-paths",
		"--docker-socket",
		"--podman-socket",
		"--retain-process-args",
		"--tls-min-version",
		"--replace-agent-config",
		"--reconfigure",
	} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("install --help missing %q:\n%s", want, out)
		}
	}
}

func TestInstallScriptPreservesExistingOnUpgradeAndRerun(t *testing.T) {
	t.Parallel()
	newBinary := []byte("#!/bin/sh\necho new-agent\n")
	for _, tc := range []struct {
		name string
		args func(url string) []string
	}{
		{"upgrade", func(url string) []string { return []string{"--download-url", url, "--upgrade"} }},
		{"bare rerun", func(url string) []string { return []string{"--download-url", url} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationHarness(t)
			seedExistingPreservationHost(t, h)
			url, caFile := newPreservationAgentServer(t, newBinary)
			out, err := h.run(tc.args(url), "", caFile)
			if err != nil {
				t.Fatalf("reinstall failed: %v\n%s", err, out)
			}
			assertPreservationFile(t, h.configFile, preservationConfigYAML)
			assertPreservationFile(t, h.unitPath, preservationUnit)
			assertPreservationFile(t, h.sensorsUnit, preservationSensors)
			assertPreservationFile(t, h.tokenFile, "test-token\n")
			assertPreservationFile(t, h.binPath, string(newBinary))
			if strings.Contains(out, "preserving existing") {
				t.Fatalf("unexpected preservation notice without config flags:\n%s", out)
			}
			if _, err := os.Stat(h.configFile + ".bak"); err == nil {
				t.Fatal("reinstall without --replace-agent-config created agent.yaml.bak")
			}
		})
	}

	t.Run("config flags without replace preserve and warn", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		out, err := h.run([]string{"--download-url", url, "--fim-path", "/etc/other", "--enable-ebpf"}, "", caFile)
		if err != nil {
			t.Fatalf("reinstall with config flags failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile, preservationConfigYAML)
		assertPreservationFile(t, h.unitPath, preservationUnit)
		assertPreservationFile(t, h.sensorsUnit, preservationSensors)
		assertPreservationFile(t, h.tokenFile, "test-token\n")
		wantNotice := fmt.Sprintf("vulnfrog-install: preserving existing %s (pass --replace-agent-config to rewrite)", h.configFile)
		if !strings.Contains(out, wantNotice) {
			t.Fatalf("missing preservation notice %q:\n%s", wantNotice, out)
		}
	})
}

func TestInstallScriptReplaceAgentConfigBacksUpAndPreservesTLS13(t *testing.T) {
	t.Parallel()
	newBinary := []byte("#!/bin/sh\necho new-agent\n")

	t.Run("rewrites config unit and dropin", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		out, err := h.run([]string{
			"--download-url", url,
			"--replace-agent-config",
			"--enable-ebpf",
			"--fim-path", "/etc/new-fim",
			"--tag", "env=prod",
		}, "", caFile)
		if err != nil {
			t.Fatalf("replace install failed: %v\n%s", err, out)
		}
		backup := h.configFile + ".bak"
		assertPreservationFile(t, backup, preservationConfigYAML)
		info, err := os.Stat(backup)
		if err != nil {
			t.Fatalf("stat backup: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %o, want 600", info.Mode().Perm())
		}
		raw, err := os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read replaced config: %v", err)
		}
		cfg, err := config.ParseAgentConfigBytes(raw)
		if err != nil {
			t.Fatalf("parse replaced config: %v\n%s", err, raw)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Fatalf("tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
		}
		if !reflect.DeepEqual(cfg.FIMPaths, []string{"/etc/new-fim"}) {
			t.Fatalf("fim_paths = %v, want [/etc/new-fim]", cfg.FIMPaths)
		}
		if !reflect.DeepEqual(cfg.Tags, map[string]string{"env": "prod"}) {
			t.Fatalf("tags = %v, want env=prod", cfg.Tags)
		}
		if !cfg.EBPFEnabled {
			t.Fatal("ebpf_enabled = false, want true")
		}
		assertPreservationFile(t, h.tokenFile, "test-token\n")
		unitRaw, err := os.ReadFile(h.unitPath)
		if err != nil {
			t.Fatalf("read unit: %v", err)
		}
		if string(unitRaw) == preservationUnit || !strings.Contains(string(unitRaw), "Description=Vulnfrog agent") {
			t.Fatalf("unit was not rewritten:\n%s", unitRaw)
		}
		sensorsRaw, err := os.ReadFile(h.sensorsUnit)
		if err != nil {
			t.Fatalf("read sensors dropin: %v", err)
		}
		if string(sensorsRaw) == preservationSensors || !strings.Contains(string(sensorsRaw), "CAP_BPF") {
			t.Fatalf("sensors dropin was not rewritten:\n%s", sensorsRaw)
		}
	})

	t.Run("reconfigure alias removes dropin when ebpf disabled", func(t *testing.T) {
		t.Parallel()
		h := newPreservationHarness(t)
		seedExistingPreservationHost(t, h)
		url, caFile := newPreservationAgentServer(t, newBinary)
		out, err := h.run([]string{"--download-url", url, "--reconfigure"}, "", caFile)
		if err != nil {
			t.Fatalf("reconfigure failed: %v\n%s", err, out)
		}
		assertPreservationFile(t, h.configFile+".bak", preservationConfigYAML)
		if _, err := os.Stat(h.sensorsUnit); !os.IsNotExist(err) {
			t.Fatalf("sensors dropin still exists after replace without --enable-ebpf: %v", err)
		}
		raw, err := os.ReadFile(h.configFile)
		if err != nil {
			t.Fatalf("read replaced config: %v", err)
		}
		cfg, err := config.ParseAgentConfigBytes(raw)
		if err != nil {
			t.Fatalf("parse replaced config: %v\n%s", err, raw)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Fatalf("tls_min_version = %q, want preserved 1.3", cfg.TLSMinVersion)
		}
		assertPreservationFile(t, h.tokenFile, "test-token\n")
	})
}

func TestInstallScriptFreshInstallAllProvisioningFlags(t *testing.T) {
	t.Parallel()
	h := newPreservationHarness(t)
	h.precreateToken()
	binary := []byte("#!/bin/sh\necho fresh-agent\n")
	url, caFile := newPreservationAgentServer(t, binary)
	cursor := filepath.Join(h.stateDir, "logs.cursor")
	out, err := h.run([]string{
		"--download-url", url,
		"--fast-interval", "45s",
		"--inventory-interval=15m",
		"--heartbeat", "30s",
		"--enable-logs",
		"--enable-ebpf",
		"--tag=env=prod",
		"--tag", "role=web",
		"--fim-path", "/etc/vulnfrog/fim",
		"--canary-path=/etc/vulnfrog/canary.txt",
		"--log-path", "auth=/var/log/auth.log",
		"--log-path=audit=/var/log/audit/audit.log",
		"--log-path", "firewall=/var/log/firewall.log",
		"--logs-interval=20s",
		"--log-cursor", h.stateDir + "//./logs.cursor",
		"--journald-fallback=false",
		"--log-max-bytes=65536",
		"--log-max-events", "100",
		"--runtime-interval", "15s",
		"--tls-paths", "/etc/ssl/certs/*.pem",
		"--tls-endpoints=tls.example.com:443",
		"--use-default-tls-paths", "false",
		"--docker-socket", "/run/docker.sock",
		"--podman-socket=/run/podman/podman.sock",
		"--retain-process-args=true",
		"--agent-tls-min-version", "1.3",
	}, "", caFile)
	if err != nil {
		t.Fatalf("fresh install with all flags failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read fresh config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(raw)
	if err != nil {
		t.Fatalf("parse fresh config: %v\n%s", err, raw)
	}
	if cfg.Interval != 45*time.Second || cfg.InventoryInterval != 15*time.Minute || cfg.Heartbeat != 30*time.Second {
		t.Fatalf("durations = %s/%s/%s, want 45s/15m/30s", cfg.Interval, cfg.InventoryInterval, cfg.Heartbeat)
	}
	if !cfg.LogsEnabled || !cfg.EBPFEnabled || !cfg.RetainProcessArgs {
		t.Fatalf("bool sensor flags = logs:%v ebpf:%v retain:%v, want true/true/true", cfg.LogsEnabled, cfg.EBPFEnabled, cfg.RetainProcessArgs)
	}
	if cfg.TLSMinVersion != "1.3" {
		t.Fatalf("tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
	}
	if !reflect.DeepEqual(cfg.Tags, map[string]string{"env": "prod", "role": "web"}) {
		t.Fatalf("tags = %v", cfg.Tags)
	}
	if !reflect.DeepEqual(cfg.FIMPaths, []string{"/etc/vulnfrog/fim"}) {
		t.Fatalf("fim_paths = %v", cfg.FIMPaths)
	}
	if !reflect.DeepEqual(cfg.CanaryPaths, []string{"/etc/vulnfrog/canary.txt"}) {
		t.Fatalf("canary_paths = %v", cfg.CanaryPaths)
	}
	if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) ||
		!reflect.DeepEqual(cfg.AuditLogPaths, []string{"/var/log/audit/audit.log"}) ||
		!reflect.DeepEqual(cfg.FirewallLogPaths, []string{"/var/log/firewall.log"}) {
		t.Fatalf("log paths = auth:%v audit:%v firewall:%v", cfg.AuthLogPaths, cfg.AuditLogPaths, cfg.FirewallLogPaths)
	}
	if cfg.LogsInterval != 20*time.Second || cfg.LogCursorFile != cursor || cfg.JournaldFallback || cfg.LogMaxBytes != 65536 || cfg.LogMaxEvents != 100 || cfg.RuntimeInterval != 15*time.Second {
		t.Fatalf("log settings = interval:%s cursor:%s journald:%v maxBytes:%d maxEvents:%d runtime:%s", cfg.LogsInterval, cfg.LogCursorFile, cfg.JournaldFallback, cfg.LogMaxBytes, cfg.LogMaxEvents, cfg.RuntimeInterval)
	}
	if !reflect.DeepEqual(cfg.TLSPaths, []string{"/etc/ssl/certs/*.pem"}) || !reflect.DeepEqual(cfg.TLSEndpoints, []string{"tls.example.com:443"}) || cfg.UseDefaultTLSPaths {
		t.Fatalf("tls settings = paths:%v endpoints:%v default:%v", cfg.TLSPaths, cfg.TLSEndpoints, cfg.UseDefaultTLSPaths)
	}
	if cfg.DockerSocket != "/run/docker.sock" || cfg.PodmanSocket != "/run/podman/podman.sock" {
		t.Fatalf("sockets = docker:%q podman:%q", cfg.DockerSocket, cfg.PodmanSocket)
	}
	sensorsRaw, err := os.ReadFile(h.sensorsUnit)
	if err != nil {
		t.Fatalf("read sensors dropin: %v", err)
	}
	if !strings.Contains(string(sensorsRaw), "CAP_BPF") || !strings.Contains(string(sensorsRaw), "VULNFROG_ENABLE_LOGS=true") {
		t.Fatalf("sensors dropin missing eBPF/log settings:\n%s", sensorsRaw)
	}
}

func TestInstallScriptRejectsInvalidProvisioningFlags(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"invalid log path kind", []string{"--log-path", "syslog=/var/log/syslog"}, "--log-path kind"},
		{"invalid log path format", []string{"--log-path", "auth"}, "--log-path requires"},
		{"relative log path", []string{"--log-path", "auth=var/log/auth.log"}, "--log-path must be an absolute path"},
		{"root log path", []string{"--log-path", "auth=/"}, "--log-path must not be /"},
		{"glob log path", []string{"--log-path", "auth=/var/log/*.log"}, "--log-path must not contain globs"},
		{"dotdot log path", []string{"--log-path", "auth=/var/log/../etc/x"}, ".."},
		{"log max bytes low", []string{"--log-max-bytes", "4095"}, "--log-max-bytes"},
		{"log max bytes high", []string{"--log-max-bytes", "1048577"}, "--log-max-bytes"},
		{"log max bytes non-integer", []string{"--log-max-bytes", "64k"}, "--log-max-bytes"},
		{"log max events low", []string{"--log-max-events", "0"}, "--log-max-events"},
		{"log max events high", []string{"--log-max-events", "501"}, "--log-max-events"},
		{"log max events non-integer", []string{"--log-max-events", "ten"}, "--log-max-events"},
		{"cursor outside state dir", []string{"--log-cursor", "/var/lib/other/logs.cursor"}, "--log-cursor must be inside"},
		{"cursor state dir itself", []string{"--log-cursor", "@STATE@/"}, "--log-cursor must be inside"},
		{"cursor reserved token", []string{"--log-cursor", "@TOKEN@"}, "--log-cursor must not be the agent token path"},
		{"cursor reserved pending token", []string{"--log-cursor", "@TOKEN@.pending"}, "--log-cursor must not be the pending token path"},
		{"cursor normalized dot token", []string{"--log-cursor", "@STATE@/./agent.token"}, "--log-cursor must not be the agent token path"},
		{"cursor normalized double slash token", []string{"--log-cursor", "@STATE@//agent.token"}, "--log-cursor must not be the agent token path"},
		{"cursor normalized pending token", []string{"--log-cursor", "@STATE@/./agent.token.pending"}, "--log-cursor must not be the pending token path"},
		{"cursor with dotdot", []string{"--log-cursor", "@STATE@/sub/../agent.token"}, ".."},
		{"invalid tls min version", []string{"--tls-min-version", "1.1"}, "1.2 or 1.3"},
		{"invalid tls min version equals form", []string{"--tls-min-version=1.4"}, "1.2 or 1.3"},
		{"invalid agent tls min version", []string{"--agent-tls-min-version", "2.0"}, "1.2 or 1.3"},
		{"relative docker socket", []string{"--docker-socket", "run/docker.sock"}, "absolute path"},
		{"root podman socket", []string{"--podman-socket", "/"}, "must not be /"},
		{"tls endpoint whitespace", []string{"--tls-endpoints", "tls.example.com:443 bad"}, "whitespace"},
		{"tls endpoint port high", []string{"--tls-endpoints", "example.com:65536"}, "port"},
		{"tls endpoint port zero", []string{"--tls-endpoints", "example.com:0"}, "port"},
		{"tls endpoint invalid ipv6", []string{"--tls-endpoints", "[gg::1]"}, "IPv6"},
		{"relative tls path", []string{"--tls-paths", "etc/ssl/*.pem"}, "absolute path"},
		{"invalid heartbeat duration", []string{"--heartbeat", "bad"}, "--heartbeat"},
		{"zero interval duration", []string{"--interval", "0s"}, "--interval"},
		{"zero fractional interval duration", []string{"--interval", "0.1ns"}, "--interval"},
		{"overflow inventory duration", []string{"--inventory-interval", "3000000h"}, "--inventory-interval"},
		{"negative interval duration", []string{"--interval", "-1s"}, "--interval"},
		{"zero fast interval duration", []string{"--fast-interval", "0m"}, "--fast-interval"},
		{"negative inventory duration", []string{"--inventory-interval", "-5m"}, "--inventory-interval"},
		{"invalid logs duration", []string{"--logs-interval", "abc"}, "--logs-interval"},
		{"zero runtime duration", []string{"--runtime-interval", "0s"}, "--runtime-interval"},
		{"conflicting interval aliases", []string{"--interval", "1m", "--fast-interval", "2m"}, "conflict"},
		{"relative fim path", []string{"--fim-path", "relative.conf"}, "--fim-path must be an absolute path"},
		{"relative canary path", []string{"--canary-path", "traps/file"}, "--canary-path must be an absolute path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newInstallHarness(t)
			h.precreateToken()
			args := []string{"--download-url", "https://dl.example.com"}
			for _, arg := range tc.args {
				arg = strings.ReplaceAll(arg, "@TOKEN@", h.tokenFile)
				arg = strings.ReplaceAll(arg, "@STATE@", h.stateDir)
				args = append(args, arg)
			}
			out, err := h.run(args, "", "")
			assertInstallFailed(t, out, err, h.binPath, tc.want)
		})
	}
}

func TestInstallScriptAcceptsGoDurationEdgeCases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		args  []string
		check func(config.AgentConfig) bool
	}{
		{"leading dot seconds", []string{"--heartbeat", ".5s"}, func(cfg config.AgentConfig) bool { return cfg.Heartbeat == 500*time.Millisecond }},
		{"leading plus seconds", []string{"--logs-interval", "+1s"}, func(cfg config.AgentConfig) bool { return cfg.LogsInterval == time.Second }},
		{"microseconds", []string{"--runtime-interval", "1µs"}, func(cfg config.AgentConfig) bool { return cfg.RuntimeInterval == time.Microsecond }},
		{"equivalent interval aliases", []string{"--interval", "60s", "--fast-interval", "1m"}, func(cfg config.AgentConfig) bool { return cfg.Interval == time.Minute }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			h.precreateToken()
			url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho duration-agent\n"))
			out, err := h.run(append([]string{"--download-url", url}, tc.args...), "", caFile)
			if err != nil {
				t.Fatalf("install with duration flags failed: %v\n%s", err, out)
			}
			raw, err := os.ReadFile(h.configFile)
			if err != nil {
				t.Fatalf("read config: %v", err)
			}
			cfg, err := config.ParseAgentConfigBytes(raw)
			if err != nil {
				t.Fatalf("parse config: %v\n%s", err, raw)
			}
			if !tc.check(cfg) {
				t.Fatalf("duration flags not preserved: heartbeat=%s logs=%s runtime=%s interval=%s", cfg.Heartbeat, cfg.LogsInterval, cfg.RuntimeInterval, cfg.Interval)
			}
		})
	}
}

func TestInstallScriptFlagsDeterministicAndValidated(t *testing.T) {
	t.Parallel()
	spec := config.AgentProvisionSpec{
		EnableLogs:         presvPtr(true),
		EnableEBPF:         presvPtr(true),
		TLSMinVersion:      presvPtr("1.3"),
		Interval:           presvPtr(5 * time.Minute),
		InventoryInterval:  presvPtr(60 * time.Minute),
		Heartbeat:          presvPtr(30 * time.Second),
		LogsInterval:       presvPtr(15 * time.Second),
		LogCursorFile:      presvPtr("/var/lib/vulnfrog-agent/logs.cursor"),
		JournaldFallback:   presvPtr(false),
		LogMaxBytes:        presvPtr(int64(65536)),
		LogMaxEvents:       presvPtr(100),
		RuntimeInterval:    presvPtr(10 * time.Second),
		UseDefaultTLSPaths: presvPtr(false),
		DockerSocket:       presvPtr("/run/docker.sock"),
		PodmanSocket:       presvPtr("/run/podman/podman.sock"),
		RetainProcessArgs:  presvPtr(true),
		Tags:               map[string]string{"role": "web", "env": "prod", "tier": ""},
		FIMPaths:           presvPtr([]string{"/etc/fim"}),
		CanaryPaths:        presvPtr([]string{"/etc/canary"}),
		AuthLogPaths:       presvPtr([]string{"/var/log/auth.log"}),
		AuditLogPaths:      presvPtr([]string{"/var/log/audit.log"}),
		FirewallLogPaths:   presvPtr([]string{"/var/log/firewall.log"}),
		TLSPaths:           presvPtr([]string{"/etc/ssl/certs/*.pem"}),
		TLSEndpoints:       presvPtr([]string{"tls.example.com:443"}),
		ReplaceConfig:      true,
	}
	got, err := InstallScriptFlags(spec)
	if err != nil {
		t.Fatalf("InstallScriptFlags: %v", err)
	}
	want := []string{
		"--enable-logs",
		"--enable-ebpf",
		"--agent-tls-min-version '1.3'",
		"--interval '5m'",
		"--inventory-interval '60m'",
		"--heartbeat '30s'",
		"--logs-interval '15s'",
		"--log-cursor '/var/lib/vulnfrog-agent/logs.cursor'",
		"--journald-fallback='false'",
		"--log-max-bytes '65536'",
		"--log-max-events '100'",
		"--runtime-interval '10s'",
		"--use-default-tls-paths='false'",
		"--docker-socket '/run/docker.sock'",
		"--podman-socket '/run/podman/podman.sock'",
		"--retain-process-args='true'",
		"--tag 'env=prod'",
		"--tag 'role=web'",
		"--tag 'tier'",
		"--fim-path '/etc/fim'",
		"--canary-path '/etc/canary'",
		"--log-path 'auth=/var/log/auth.log'",
		"--log-path 'audit=/var/log/audit.log'",
		"--log-path 'firewall=/var/log/firewall.log'",
		"--tls-paths '/etc/ssl/certs/*.pem'",
		"--tls-endpoints 'tls.example.com:443'",
		"--replace-agent-config",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("InstallScriptFlags mismatch:\nwant %#v\ngot  %#v", want, got)
	}
	again, err := InstallScriptFlags(spec)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("InstallScriptFlags not deterministic: err=%v again=%#v", err, again)
	}
	if _, err := InstallScriptFlags(config.AgentProvisionSpec{LogCursorFile: presvPtr("/tmp/outside.cursor")}); err == nil {
		t.Fatal("InstallScriptFlags accepted log cursor outside managed state dir")
	}
	if _, err := InstallScriptFlags(config.AgentProvisionSpec{LogMaxBytes: presvPtr(int64(1))}); err == nil {
		t.Fatal("InstallScriptFlags accepted out-of-range log_max_bytes")
	}
	if _, err := InstallScriptFlags(config.AgentProvisionSpec{TLSMinVersion: presvPtr("1.1")}); err == nil {
		t.Fatal("InstallScriptFlags accepted invalid tls_min_version")
	}
}

type preservationPath struct {
	name string
	path func(*installHarness) string
}

var preservationPaths = []preservationPath{
	{"system", func(h *installHarness) string { return h.normalPath() }},
	{"restricted", func(h *installHarness) string { return h.restrictedPath() }},
}

func installScriptFlagArgs(t *testing.T, fragments []string) []string {
	t.Helper()
	var args []string
	for _, fragment := range fragments {
		var word strings.Builder
		started := false
		flush := func() {
			if started {
				args = append(args, word.String())
				word.Reset()
				started = false
			}
		}
		for i := 0; i < len(fragment); i++ {
			c := fragment[i]
			if c == '\'' {
				started = true
				for i++; i < len(fragment); i++ {
					if fragment[i] == '\'' {
						if i+3 < len(fragment) && fragment[i+1] == '\\' && fragment[i+2] == '\'' && fragment[i+3] == '\'' {
							word.WriteByte('\'')
							i += 3
							continue
						}
						break
					}
					word.WriteByte(fragment[i])
				}
				continue
			}
			if c == ' ' {
				flush()
				continue
			}
			started = true
			word.WriteByte(c)
		}
		flush()
	}
	return args
}

func runReplaceInstall(t *testing.T, h *installHarness, path string, extra ...string) (string, error) {
	t.Helper()
	url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho replacement-agent\n"))
	args := append([]string{"--download-url", url, "--replace-agent-config"}, extra...)
	return h.run(args, path, caFile)
}

func TestInstallScriptReplaceDetectsTLS13Forms(t *testing.T) {
	t.Parallel()
	configs := []struct {
		name, yaml string
	}{
		{"flow quoted", "server_url: \"https://custom.example.com\"\nagent: {tls_min_version: \"1.3\"}\n"},
		{"flow numeric", "server_url: \"https://custom.example.com\"\nagent: {tls_min_version: 1.3}\n"},
		{"quoted key", "server_url: \"https://custom.example.com\"\n\"tls_min_version\": \"1.3\"\n"},
		{"single quoted key", "server_url: \"https://custom.example.com\"\n'tls_min_version': '1.3'\n"},
		{"root flow mapping", "{server_url: \"https://custom.example.com\", tls_min_version: \"1.3\"}\n"},
		{"nested agent block", "server_url: \"https://custom.example.com\"\nagent:\n  tls_min_version: \"1.3\"\n"},
		{"multiline flow quoted", "server_url: \"https://custom.example.com\"\nagent: {\n  tls_min_version: \"1.3\"\n}\n"},
		{"multiline flow standalone", "agent: {\n  tls_min_version: \"1.3\"\n}\n"},
		{"multiline flow numeric", "agent: {\n  tls_min_version: 1.3\n}\n"},
	}
	for _, cfgCase := range configs {
		for _, pathCase := range preservationPaths {
			t.Run(cfgCase.name+"-"+pathCase.name, func(t *testing.T) {
				t.Parallel()
				h := newPreservationTestHarness(t)
				seedExistingPreservationHost(t, h)
				writePreservationFile(t, h.configFile, cfgCase.yaml, 0o600)
				out, err := runReplaceInstall(t, h, pathCase.path(h))
				if err != nil {
					t.Fatalf("replace install failed: %v\n%s", err, out)
				}
				assertPreservationFile(t, h.configFile+".bak", cfgCase.yaml)
				raw, err := os.ReadFile(h.configFile)
				if err != nil {
					t.Fatalf("read replaced config: %v", err)
				}
				cfg, err := config.ParseAgentConfigBytes(raw)
				if err != nil {
					t.Fatalf("parse replaced config: %v\n%s", err, raw)
				}
				if cfg.TLSMinVersion != "1.3" {
					t.Fatalf("tls_min_version = %q, want 1.3\n%s", cfg.TLSMinVersion, raw)
				}
			})
		}
	}
}

func TestInstallScriptReplaceTLSDetectionFailsClosed(t *testing.T) {
	t.Parallel()
	invalid := []struct {
		name, yaml string
	}{
		{"unrecognized value", "server_url: \"https://custom.example.com\"\ntls_min_version: \"1.4\"\n"},
		{"unterminated quote", "server_url: \"https://custom.example.com\"\ntls_min_version: \"1.3\n"},
	}
	for _, cfgCase := range invalid {
		for _, pathCase := range preservationPaths {
			t.Run(cfgCase.name+"-"+pathCase.name, func(t *testing.T) {
				t.Parallel()
				h := newPreservationTestHarness(t)
				seedExistingPreservationHost(t, h)
				writePreservationFile(t, h.configFile, cfgCase.yaml, 0o600)
				out, err := runReplaceInstall(t, h, pathCase.path(h))
				if err == nil {
					t.Fatalf("expected replace to fail closed\n%s", out)
				}
				if !strings.Contains(out, "unable to determine existing tls_min_version") {
					t.Fatalf("missing fail-closed error:\n%s", out)
				}
				assertPreservationFile(t, h.configFile, cfgCase.yaml)
				if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
					t.Fatalf("failed replace created backup: %v", err)
				}

				explicit := newPreservationTestHarness(t)
				seedExistingPreservationHost(t, explicit)
				writePreservationFile(t, explicit.configFile, cfgCase.yaml, 0o600)
				out, err = runReplaceInstall(t, explicit, pathCase.path(explicit), "--tls-min-version", "1.3")
				if err != nil {
					t.Fatalf("explicit --tls-min-version failed: %v\n%s", err, out)
				}
				raw, err := os.ReadFile(explicit.configFile)
				if err != nil {
					t.Fatalf("read explicit config: %v", err)
				}
				cfg, err := config.ParseAgentConfigBytes(raw)
				if err != nil {
					t.Fatalf("parse explicit config: %v\n%s", err, raw)
				}
				if cfg.TLSMinVersion != "1.3" {
					t.Fatalf("explicit tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
				}
			})
		}
	}
}

func TestInstallScriptReplaceTLSDetectionFailsClosedOnMergeFallback(t *testing.T) {
	t.Parallel()
	mergeYAML := "server_url: \"https://custom.example.com\"\ndefaults: &d\n  tls_min_version: \"1.3\"\nagent:\n  <<: *d\n"
	h := newPreservationTestHarness(t)
	seedExistingPreservationHost(t, h)
	writePreservationFile(t, h.configFile, mergeYAML, 0o600)
	out, err := runReplaceInstall(t, h, h.restrictedPath())
	if err == nil || !strings.Contains(out, "unable to determine existing tls_min_version") {
		t.Fatalf("expected merge fallback to fail closed: err=%v\n%s", err, out)
	}
	assertPreservationFile(t, h.configFile, mergeYAML)
	if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("failed merge replace created backup: %v", err)
	}

	explicit := newPreservationTestHarness(t)
	seedExistingPreservationHost(t, explicit)
	writePreservationFile(t, explicit.configFile, mergeYAML, 0o600)
	out, err = runReplaceInstall(t, explicit, explicit.restrictedPath(), "--tls-min-version", "1.3")
	if err != nil {
		t.Fatalf("explicit --tls-min-version on merge config failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(explicit.configFile)
	if err != nil {
		t.Fatalf("read explicit config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(raw)
	if err != nil {
		t.Fatalf("parse explicit config: %v\n%s", err, raw)
	}
	if cfg.TLSMinVersion != "1.3" {
		t.Fatalf("explicit tls_min_version = %q, want 1.3", cfg.TLSMinVersion)
	}
}

func TestInstallScriptReplaceTLSDetectionFailsClosedOnUnsupportedAWKYAML(t *testing.T) {
	t.Parallel()
	invalid := []struct {
		name, yaml string
	}{
		{"unbalanced flow mapping", "agent: {\n  server_url: \"https://hub.example\"\n"},
		{"unbalanced flow sequence", "server_url: \"https://custom.example.com\"\nagent: [\n  tls_min_version: \"1.3\"\n"},
		{"mismatched flow delimiters", "agent: {tls_min_version: 1.3, custom: [1, 2}]\n"},
		{"escaped unicode key", "\"\\u0074ls_min_version\": \"1.3\"\n"},
	}
	for _, cfgCase := range invalid {
		t.Run(cfgCase.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			seedExistingPreservationHost(t, h)
			writePreservationFile(t, h.configFile, cfgCase.yaml, 0o600)
			out, err := runReplaceInstall(t, h, h.restrictedPath())
			if err == nil || !strings.Contains(out, "unable to determine existing tls_min_version") {
				t.Fatalf("expected AWK fallback to fail closed: err=%v\n%s", err, out)
			}
			assertPreservationFile(t, h.configFile, cfgCase.yaml)
			if _, err := os.Stat(h.configFile + ".bak"); !os.IsNotExist(err) {
				t.Fatalf("failed replace created backup: %v", err)
			}
		})
	}
}

func TestInstallScriptPreserveRestoresSensorsDropinAfterUninstall(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		config      string
		wantSensors bool
		wantLogs    bool
	}{
		{"restores ebpf with logs", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: true\n", true, true},
		{"restores ebpf without logs", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: false\n", true, false},
		{"leaves sensors absent when ebpf disabled", "server_url: \"https://custom.example.com\"\nebpf_enabled: false\nlogs_enabled: true\n", false, false},
		{"restores flow style sensors", "agent: {ebpf_enabled: true, logs_enabled: true}\n", true, true},
		{"restores flow runtime sensor", "server_url: \"https://custom.example.com\"\nruntime: {enabled: true}\n", true, false},
		{"restores nested runtime sensor", "server_url: \"https://custom.example.com\"\nruntime:\n  enabled: true\n", true, false},
		{"nested logs disables flat logs", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: true\nlogs:\n  enabled: false\n", true, false},
		{"nested runtime disables flat ebpf", "server_url: \"https://custom.example.com\"\nebpf_enabled: true\nlogs_enabled: true\nruntime:\n  enabled: false\n", false, false},
		{"multiline flow runtime sensor", "agent: {\n  runtime: {\n    enabled: true\n  },\n  logs: {\n    enabled: true\n  }\n}\n", true, true},
		{"unrelated tags mapping ignored", "server_url: \"https://custom.example.com\"\ntags:\n  ebpf_enabled: true\n  runtime:\n    enabled: true\n", false, false},
		{"unrelated flow tags mapping ignored", "server_url: \"https://custom.example.com\"\ntags: { ebpf_enabled: true, runtime: { enabled: true } }\n", false, false},
		{"indentless sequence under agent ignored", "agent:\n  custom:\n  - name: abc\n    ebpf_enabled: true\n", false, false},
		{"indentless sequence preserves sibling sensor", "agent:\n  custom:\n  - name: abc\n    runtime:\n      enabled: false\n  ebpf_enabled: true\n  logs_enabled: true\n", true, true},
	}
	for _, tc := range cases {
		for _, pathCase := range preservationPaths {
			t.Run(tc.name+"-"+pathCase.name, func(t *testing.T) {
				t.Parallel()
				h := newPreservationTestHarness(t)
				h.precreateToken()
				writePreservationFile(t, h.configFile, tc.config, 0o600)
				writePreservationFile(t, h.unitPath, preservationUnit, 0o644)
				writePreservationFile(t, h.sensorsUnit, preservationSensors, 0o644)
				out, err := h.run([]string{"--uninstall"}, "", "")
				if err != nil {
					t.Fatalf("uninstall failed: %v\n%s", err, out)
				}
				for _, path := range []string{h.unitPath, h.sensorsUnit} {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatalf("%s still exists after uninstall: %v", path, err)
					}
				}
				url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho restored-agent\n"))
				out, err = h.run([]string{"--download-url", url}, pathCase.path(h), caFile)
				if err != nil {
					t.Fatalf("preserve reinstall failed: %v\n%s", err, out)
				}
				assertPreservationFile(t, h.configFile, tc.config)
				assertPreservationFile(t, h.tokenFile, "test-token\n")
				if _, err := os.Stat(h.unitPath); err != nil {
					t.Fatalf("unit not restored: %v", err)
				}
				if !tc.wantSensors {
					if _, err := os.Stat(h.sensorsUnit); !os.IsNotExist(err) {
						t.Fatalf("sensors dropin created while ebpf disabled: %v", err)
					}
					return
				}
				raw, err := os.ReadFile(h.sensorsUnit)
				if err != nil {
					t.Fatalf("sensors dropin not restored: %v", err)
				}
				for _, want := range []string{"CAP_BPF", "VULNFROG_ENABLE_EBPF=true"} {
					if !strings.Contains(string(raw), want) {
						t.Fatalf("restored sensors dropin missing %q:\n%s", want, raw)
					}
				}
				if gotLogs := strings.Contains(string(raw), "VULNFROG_ENABLE_LOGS=true"); gotLogs != tc.wantLogs {
					t.Fatalf("restored sensors logs env = %v, want %v:\n%s", gotLogs, tc.wantLogs, raw)
				}
			})
		}
	}
}

func TestInstallScriptPreserveRestoresSensorsDropinWithPythonYAML(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		config      string
		wantSensors bool
		wantLogs    bool
	}{
		{"restores flow style sensors", "{\"agent\": {\"ebpf_enabled\": true, \"logs_enabled\": true}}\n", true, true},
		{"restores nested runtime sensor", "{\"runtime\": {\"enabled\": true}}\n", true, false},
		{"nested runtime disables flat ebpf", "{\"ebpf_enabled\": true, \"logs_enabled\": true, \"runtime\": {\"enabled\": false}}\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newPreservationTestHarness(t)
			h.precreateToken()
			writePreservationFile(t, h.configFile, tc.config, 0o600)
			writePreservationFile(t, h.unitPath, preservationUnit, 0o644)
			writePreservationFile(t, h.sensorsUnit, preservationSensors, 0o644)
			out, err := h.run([]string{"--uninstall"}, "", "")
			if err != nil {
				t.Fatalf("uninstall failed: %v\n%s", err, out)
			}
			pythonDir := filepath.Join(t.TempDir(), "python")
			writePythonYAMLShim(t, pythonDir)
			path := h.shimDir + string(os.PathListSeparator) + pythonDir + string(os.PathListSeparator) + h.toolDir
			url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho python-restored-agent\n"))
			out, err = h.run([]string{"--download-url", url}, path, caFile)
			if err != nil {
				t.Fatalf("preserve reinstall with python yaml failed: %v\n%s", err, out)
			}
			assertPreservationFile(t, h.configFile, tc.config)
			if !tc.wantSensors {
				if _, err := os.Stat(h.sensorsUnit); !os.IsNotExist(err) {
					t.Fatalf("sensors dropin created while ebpf disabled: %v", err)
				}
				return
			}
			raw, err := os.ReadFile(h.sensorsUnit)
			if err != nil {
				t.Fatalf("sensors dropin not restored: %v", err)
			}
			for _, want := range []string{"CAP_BPF", "VULNFROG_ENABLE_EBPF=true"} {
				if !strings.Contains(string(raw), want) {
					t.Fatalf("restored sensors dropin missing %q:\n%s", want, raw)
				}
			}
			if gotLogs := strings.Contains(string(raw), "VULNFROG_ENABLE_LOGS=true"); gotLogs != tc.wantLogs {
				t.Fatalf("restored sensors logs env = %v, want %v:\n%s", gotLogs, tc.wantLogs, raw)
			}
		})
	}
}

func writePythonYAMLShim(t *testing.T, dir string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for installer Python YAML path")
	}
	modDir := filepath.Join(dir, "pylib")
	writePreservationFile(t, filepath.Join(modDir, "yaml.py"), "import json\n\ndef safe_load(f):\n    return json.load(f)\n", 0o644)
	writeTestExec(t, filepath.Join(dir, "python3"), fmt.Sprintf("#!/bin/sh\nPYTHONPATH=%s exec %s \"$@\"\n", shQuoteTest(modDir), shQuoteTest(python)))
}

func TestInstallScriptFlagsRoundTripThroughInstaller(t *testing.T) {
	t.Parallel()
	spec := config.AgentProvisionSpec{
		EnableLogs:         presvPtr(true),
		EnableEBPF:         presvPtr(true),
		TLSMinVersion:      presvPtr("1.3"),
		Interval:           presvPtr(5 * time.Minute),
		InventoryInterval:  presvPtr(60 * time.Minute),
		Heartbeat:          presvPtr(30 * time.Second),
		LogsInterval:       presvPtr(15 * time.Second),
		JournaldFallback:   presvPtr(false),
		LogMaxBytes:        presvPtr(int64(65536)),
		LogMaxEvents:       presvPtr(100),
		RuntimeInterval:    presvPtr(1500 * time.Millisecond),
		UseDefaultTLSPaths: presvPtr(false),
		DockerSocket:       presvPtr("/run/docker.sock"),
		PodmanSocket:       presvPtr("/run/podman/podman.sock"),
		RetainProcessArgs:  presvPtr(true),
		Tags:               map[string]string{"env": "prod", "role": "web", "tier": ""},
		FIMPaths:           presvPtr([]string{"/etc/nginx/nginx.conf", "/etc/systemd/system/app.service"}),
		CanaryPaths:        presvPtr([]string{"/etc/vulnfrog/canary.txt"}),
		AuthLogPaths:       presvPtr([]string{"/var/log/auth.log"}),
		AuditLogPaths:      presvPtr([]string{"/var/log/audit/audit.log"}),
		FirewallLogPaths:   presvPtr([]string{"/var/log/firewall.log"}),
		TLSPaths:           presvPtr([]string{"/etc/ssl/certs/*.pem"}),
		TLSEndpoints:       presvPtr([]string{"tls.example.com:443", "[2001:db8::1]:443"}),
		ReplaceConfig:      true,
	}
	flags, err := InstallScriptFlags(spec)
	if err != nil {
		t.Fatalf("InstallScriptFlags: %v", err)
	}
	args := installScriptFlagArgs(t, flags)
	h := newPreservationTestHarness(t)
	h.precreateToken()
	url, caFile := newPreservationAgentServer(t, []byte("#!/bin/sh\necho round-trip-agent\n"))
	args = append(args, "--download-url", url)
	out, err := h.run(args, "", caFile)
	if err != nil {
		t.Fatalf("round-trip install failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(h.configFile)
	if err != nil {
		t.Fatalf("read round-trip config: %v", err)
	}
	cfg, err := config.ParseAgentConfigBytes(raw)
	if err != nil {
		t.Fatalf("parse round-trip config: %v\n%s", err, raw)
	}
	if cfg.TLSMinVersion != *spec.TLSMinVersion || cfg.Interval != *spec.Interval || cfg.InventoryInterval != *spec.InventoryInterval || cfg.Heartbeat != *spec.Heartbeat || cfg.LogsInterval != *spec.LogsInterval || cfg.RuntimeInterval != *spec.RuntimeInterval {
		t.Fatalf("round-trip durations/tls = %s/%s/%s/%s/%s/%s", cfg.TLSMinVersion, cfg.Interval, cfg.InventoryInterval, cfg.Heartbeat, cfg.LogsInterval, cfg.RuntimeInterval)
	}
	if cfg.LogsEnabled != *spec.EnableLogs || cfg.EBPFEnabled != *spec.EnableEBPF || cfg.RetainProcessArgs != *spec.RetainProcessArgs || cfg.JournaldFallback != *spec.JournaldFallback || cfg.UseDefaultTLSPaths != *spec.UseDefaultTLSPaths {
		t.Fatalf("round-trip bools = logs:%v ebpf:%v retain:%v journald:%v defaultTLS:%v", cfg.LogsEnabled, cfg.EBPFEnabled, cfg.RetainProcessArgs, cfg.JournaldFallback, cfg.UseDefaultTLSPaths)
	}
	if cfg.LogMaxBytes != *spec.LogMaxBytes || cfg.LogMaxEvents != *spec.LogMaxEvents || cfg.DockerSocket != *spec.DockerSocket || cfg.PodmanSocket != *spec.PodmanSocket {
		t.Fatalf("round-trip limits/sockets = maxBytes:%d maxEvents:%d docker:%s podman:%s", cfg.LogMaxBytes, cfg.LogMaxEvents, cfg.DockerSocket, cfg.PodmanSocket)
	}
	if !reflect.DeepEqual(cfg.Tags, spec.Tags) || !reflect.DeepEqual(cfg.FIMPaths, *spec.FIMPaths) || !reflect.DeepEqual(cfg.CanaryPaths, *spec.CanaryPaths) || !reflect.DeepEqual(cfg.AuthLogPaths, *spec.AuthLogPaths) || !reflect.DeepEqual(cfg.AuditLogPaths, *spec.AuditLogPaths) || !reflect.DeepEqual(cfg.FirewallLogPaths, *spec.FirewallLogPaths) || !reflect.DeepEqual(cfg.TLSPaths, *spec.TLSPaths) || !reflect.DeepEqual(cfg.TLSEndpoints, *spec.TLSEndpoints) {
		t.Fatalf("round-trip lists = tags:%v fim:%v canary:%v auth:%v audit:%v firewall:%v tlsPaths:%v tlsEndpoints:%v", cfg.Tags, cfg.FIMPaths, cfg.CanaryPaths, cfg.AuthLogPaths, cfg.AuditLogPaths, cfg.FirewallLogPaths, cfg.TLSPaths, cfg.TLSEndpoints)
	}
}
