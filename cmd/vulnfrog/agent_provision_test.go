package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lilfrogdev/vulnfrog/internal/config"
)

func TestAgentProvisionEBPFFlags(t *testing.T) {
	h := newOnboardingHarness(t)
	clearDeployTLSEnv(t)
	for _, cmd := range []struct {
		args            []string
		prefix, on, off string
	}{
		{[]string{"enroll", "command", "--url", "https://hub.example.com"}, "", "--enable-ebpf", "--disable-ebpf"},
		{[]string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "root@web-1"}, "", "ebpf: true", "ebpf: false"},
		{[]string{"setup", "--deploy", "root@web-1", "--dry-run", "--tls", "none", "--base-url", "https://hub.example.com", "--install-agent"}, "agent-", "enable-ebpf=true", "enable-ebpf=false"},
	} {
		enable, disable := "--"+cmd.prefix+"enable-ebpf", "--"+cmd.prefix+"disable-ebpf"
		for _, flags := range [][]string{
			{enable, disable}, {enable + "=false", disable + "=false"},
			{enable + "=false", enable}, {enable, enable + "=false"},
			{disable, disable + "=false"}, {disable + "=false", disable},
		} {
			args := append(cmd.args, flags...)
			code, _, stderr := h.run(args...)
			if code != 2 || !strings.Contains(stderr, enable+" conflicts with "+disable) {
				t.Errorf("%v: expected conflict, got %d: %s", args, code, stderr)
			}
		}
		for _, tc := range []struct {
			flags []string
			want  string
		}{
			{[]string{disable}, cmd.off},
			{[]string{disable + "=false"}, cmd.on},
			{[]string{enable + "=false", disable}, cmd.off},
			{[]string{enable, disable + "=false"}, cmd.on},
			{[]string{disable, enable + "=false"}, cmd.off},
			{[]string{enable, enable}, cmd.on},
			{[]string{disable, disable}, cmd.off},
		} {
			args := append(cmd.args, tc.flags...)
			code, out, stderr := h.run(args...)
			if code != 0 || !strings.Contains(out, tc.want) {
				t.Errorf("%v: expected %q, got %d: %s%s", args, tc.want, code, out, stderr)
			}
		}
	}
}

func TestAgentProvisionFlagsBuildSpec(t *testing.T) {
	t.Parallel()
	fs := flag.NewFlagSet("provision", flag.ContinueOnError)
	f := bindAgentProvisionFlags(fs, "agent-")
	args := []string{
		"--agent-tag", "env=prod", "--agent-tag", "tier=web",
		"--agent-enable-logs", "--agent-enable-ebpf",
		"--agent-canary-path", "/etc/passwd,/etc/hosts",
		"--agent-fim-path", "/etc/ssh",
		"--agent-log-path", "auth=/var/log/auth.log",
		"--agent-log-path", "audit=/var/log/audit.log",
		"--agent-fast-interval", "2m",
		"--agent-inventory-interval", "30m",
		"--agent-heartbeat", "30s",
		"--agent-logs-interval", "15s",
		"--agent-log-cursor", "/var/lib/vulnfrog-agent/cursor.json",
		"--agent-journald-fallback=false",
		"--agent-log-max-bytes", "8192",
		"--agent-log-max-events", "42",
		"--agent-runtime-interval", "10s",
		"--agent-tls-paths", "/etc/ssl/cert.pem,/etc/ssl/ca.pem",
		"--agent-tls-endpoints", "hub.example.com:443,example.com",
		"--agent-use-default-tls-paths=false",
		"--agent-docker-socket", "/run/docker.sock",
		"--agent-podman-socket", "/run/podman.sock",
		"--agent-retain-process-args",
		"--replace-agent-config",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	s, any, err := f.buildSpec(fs)
	if err != nil {
		t.Fatalf("buildSpec: %v", err)
	}
	if !any || !s.ReplaceConfig {
		t.Fatalf("any=%v replace=%v, want true/true", any, s.ReplaceConfig)
	}
	if s.Tags["env"] != "prod" || s.Tags["tier"] != "web" {
		t.Fatalf("tags = %+v", s.Tags)
	}
	if s.EnableLogs == nil || !*s.EnableLogs || s.EnableEBPF == nil || !*s.EnableEBPF {
		t.Fatalf("bool flags not set: logs=%v ebpf=%v", s.EnableLogs, s.EnableEBPF)
	}
	if len(*s.CanaryPaths) != 2 || len(*s.FIMPaths) != 1 || len(*s.TLSPaths) != 2 || len(*s.TLSEndpoints) != 2 {
		t.Fatalf("list paths not parsed: canary=%v fim=%v tls=%v endpoints=%v", s.CanaryPaths, s.FIMPaths, s.TLSPaths, s.TLSEndpoints)
	}
	if len(*s.AuthLogPaths) != 1 || (*s.AuthLogPaths)[0] != "/var/log/auth.log" || len(*s.AuditLogPaths) != 1 || (*s.AuditLogPaths)[0] != "/var/log/audit.log" || s.FirewallLogPaths != nil {
		t.Fatalf("log paths = auth:%v audit:%v firewall:%v", s.AuthLogPaths, s.AuditLogPaths, s.FirewallLogPaths)
	}
	if s.Interval == nil || *s.Interval != 2*time.Minute || s.InventoryInterval == nil || s.Heartbeat == nil || s.LogsInterval == nil || s.RuntimeInterval == nil {
		t.Fatalf("durations not parsed: %+v", s)
	}
	if s.LogCursorFile == nil || *s.LogCursorFile != "/var/lib/vulnfrog-agent/cursor.json" {
		t.Fatalf("log cursor = %v", s.LogCursorFile)
	}
	if s.JournaldFallback == nil || *s.JournaldFallback || s.UseDefaultTLSPaths == nil || *s.UseDefaultTLSPaths {
		t.Fatalf("false bool overrides lost: journald=%v defaults=%v", s.JournaldFallback, s.UseDefaultTLSPaths)
	}
	if s.LogMaxBytes == nil || *s.LogMaxBytes != 8192 || s.LogMaxEvents == nil || *s.LogMaxEvents != 42 {
		t.Fatalf("log limits = %v/%v", s.LogMaxBytes, s.LogMaxEvents)
	}
	if s.DockerSocket == nil || *s.DockerSocket != "/run/docker.sock" || s.PodmanSocket == nil || *s.PodmanSocket != "/run/podman.sock" || s.RetainProcessArgs == nil || !*s.RetainProcessArgs {
		t.Fatalf("socket/process flags = %v %v %v", s.DockerSocket, s.PodmanSocket, s.RetainProcessArgs)
	}

	conflict := flag.NewFlagSet("conflict", flag.ContinueOnError)
	cf := bindAgentProvisionFlags(conflict, "")
	if err := conflict.Parse([]string{"--interval", "1m", "--fast-interval", "2m"}); err != nil {
		t.Fatalf("parse conflict flags: %v", err)
	}
	if _, _, err := cf.buildSpec(conflict); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("interval conflict error = %v", err)
	}
	same := flag.NewFlagSet("same", flag.ContinueOnError)
	sf := bindAgentProvisionFlags(same, "")
	if err := same.Parse([]string{"--interval", "1m", "--fast-interval", "1m"}); err != nil {
		t.Fatalf("parse same flags: %v", err)
	}
	if spec, _, err := sf.buildSpec(same); err != nil || spec.Interval == nil || *spec.Interval != time.Minute {
		t.Fatalf("same interval alias failed: spec=%+v err=%v", spec, err)
	}

	escape := flag.NewFlagSet("escape", flag.ContinueOnError)
	ef := bindAgentProvisionFlags(escape, "")
	if err := escape.Parse([]string{"--log-cursor", "/etc/passwd"}); err != nil {
		t.Fatalf("parse cursor flags: %v", err)
	}
	if _, _, err := ef.buildSpec(escape); err == nil || !strings.Contains(err.Error(), config.ManagedAgentStateDir) {
		t.Fatalf("cursor escape error = %v", err)
	}
}

func TestMergeDeployServerYAML(t *testing.T) {
	t.Parallel()
	existing := `# operator header
server:
  listen_addr: 127.0.0.1:8080
  base_url: https://frog.example.com
  db_path: /var/lib/vulnfrog/vulnfrog.db
  session_secret: "__VF_MASKED_SESSION_SECRET__"
  cookie_secure: true
  custom_flag: keep-me
  log_store:
    driver: parquet
    retention_days: 30
    custom_log_key: keep-log
  oauth:
    provider: custom
  tls:
    mode: acme
    custom_tls_key: keep-tls
declarative:
  workspaces:
    - id: ws_default
      name: Old Default
      policy:
        default_alert_severity: low
      custom_ws_key: keep-ws
    - id: ops
      name: Ops
  custom_decl_key: keep-decl
custom_top_key: keep-top
`
	opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", LogRetentionDays: 0, LogRetentionDaysSet: true}
	profile := buildDeployProfileFromProbeState(opts, "amd64", false, "", true, true, deployProbeState{ConfigExists: true})
	fresh, err := renderDeployServerYAML(profile, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("render fresh server yaml: %v", err)
	}
	if !strings.Contains(fresh, "retention_days: 0") {
		t.Fatalf("fresh vps-web retention 0 not rendered:\n%s", fresh)
	}
	merged, err := mergeDeployServerYAML([]byte(existing), []byte(fresh), "acme")
	if err != nil {
		t.Fatalf("merge server yaml: %v", err)
	}
	text := string(merged)
	for _, want := range []string{
		"# operator header", "custom_flag: keep-me", "custom_log_key: keep-log",
		"oauth:", "provider: custom", "custom_tls_key: keep-tls",
		"custom_ws_key: keep-ws", "id: ops", "name: Ops", "custom_decl_key: keep-decl",
		"custom_top_key: keep-top", "retention_days: 0", "default_alert_severity: high",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("merged server yaml missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "__VF_MASKED_SESSION_SECRET__") {
		t.Fatalf("merged server yaml kept masked placeholder:\n%s", text)
	}
	var doc deployServerYAML
	if err := yaml.Unmarshal(merged, &doc); err != nil {
		t.Fatalf("parse merged server yaml: %v\n%s", err, text)
	}
	if doc.Server.LogStore.RetentionDays != 0 || doc.Server.LogStore.Driver != "parquet" {
		t.Fatalf("merged log_store = %+v", doc.Server.LogStore)
	}
	if len(doc.Declarative.Workspaces) != 2 {
		t.Fatalf("merged workspaces = %+v", doc.Declarative.Workspaces)
	}
	emptyMerged, err := mergeDeployServerYAML([]byte("  \n"), []byte(fresh), "acme")
	if err != nil || string(emptyMerged) != string(fresh) {
		t.Fatalf("empty existing merge changed fresh config: err=%v", err)
	}
}

type localScriptRunner struct {
	replace map[string]string
	pathEnv string
}

func (r localScriptRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	script := args[len(args)-1]
	for old, newValue := range r.replace {
		script = strings.ReplaceAll(script, old, newValue)
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	if r.pathEnv != "" {
		cmd.Env = append(os.Environ(), "PATH="+r.pathEnv)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	return out.String(), errOut.String(), err
}

func TestReadRemoteConfigFileMasksSessionSecret(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	const secret = "real_session_secret_must_not_cross_ssh_stdout"
	if err := os.WriteFile(path, []byte("server:\n  session_secret: \""+secret+"\"\n  custom: keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	remote := &deployExec{
		ctx:    context.Background(),
		opts:   deployOptions{Target: "root@host"},
		deps:   deployDeps{Runner: localScriptRunner{replace: map[string]string{deployRemoteConfig: path}}},
		out:    io.Discard,
		errOut: io.Discard,
	}
	masked, err := readRemoteConfigFile(remote, deployRemoteConfig, "read existing server config", true)
	if err != nil {
		t.Fatalf("read masked config: %v", err)
	}
	if strings.Contains(string(masked), secret) || !strings.Contains(string(masked), maskedSessionSecretValue) || !strings.Contains(string(masked), "custom: keep") {
		t.Fatalf("masked config unexpected:\n%s", masked)
	}
	raw, err := readRemoteConfigFile(remote, deployRemoteConfig, "read existing agent config", false)
	if err != nil {
		t.Fatalf("read raw config: %v", err)
	}
	if !strings.Contains(string(raw), secret) {
		t.Fatalf("unmasked config missing secret:\n%s", raw)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := readRemoteConfigFile(remote, deployRemoteConfig, "read existing server config", true); err == nil {
		t.Fatalf("missing remote config did not fail closed")
	}
}

const provisionExistingProbe = "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=web-1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_SERVER_URL=https://hub.example.com\nVF_AGENT_CONFIG=1\nVF_AGENT_UNIT=1\nVF_AGENT_TLS_MIN=1.3\n"

const provisionExistingAgentYAML = `# operator header
server_url: https://hub.example.com
interval: 5m
inventory_interval: 60m
tls_min_version: "1.3"
logs_enabled: true
ebpf_enabled: true
custom_operator_key: keep-me
logs:
  enabled: true
  interval: 60s
  custom_logs_key: keep-logs
`

func newProvisionAgentRunner(existingAgent string) *mockDeployRunner {
	runner := &mockDeployRunner{probe: provisionExistingProbe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, existingAgent, "", nil
		}
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/server.yaml") {
			return true, "", "", nil
		}
		return false, "", "", nil
	}
	return runner
}

func runProvisionEnrollHost(t *testing.T, opts enrollSSHOptions, runner *mockDeployRunner) enrollSSHHostResult {
	t.Helper()
	hub := newEnrollSSHTestServer(t, nil)
	deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 128))}
	return enrollSSHHost(context.Background(), opts, "root@web-1", deps, hub.client(), io.Discard, io.Discard)
}

func TestEnrollSSHUpgradeWithoutConfigFlagsPreservesAgentConfig(t *testing.T) {
	t.Parallel()
	runner := newProvisionAgentRunner(provisionExistingAgentYAML)
	opts := enrollSSHOptions{
		Targets:        []string{"root@web-1"},
		ServerURL:      "https://hub.example.com",
		Upgrade:        true,
		NoWait:         true,
		Provision:      config.AgentProvisionSpec{},
		provisionBound: true,
	}
	res := runProvisionEnrollHost(t, opts, runner)
	if res.Error != "" || !res.Upgraded || !res.AlreadyEnrolled || res.State != "upgraded" {
		t.Fatalf("unexpected preserve upgrade result: %+v", res)
	}
	if len(runner.scpFiles) != 0 {
		t.Fatalf("binary-only upgrade uploaded files: %v", runner.scpFiles)
	}
	calls := runner.snapshot()
	if deployFindText(calls, "install -o root -g root -m 0600") >= 0 || deployFindText(calls, "/etc/vulnfrog/agent.yaml.bak") >= 0 {
		t.Fatalf("binary-only upgrade ran config install script: %+v", calls)
	}
	if deployFindText(calls, "vulnfrog-agent-linux-amd64") < 0 {
		t.Fatalf("binary-only upgrade did not refresh agent binary")
	}
	if deployFindText(calls, "systemctl restart vulnfrog-agent") < 0 {
		t.Fatalf("binary-only upgrade did not restart agent service")
	}
	if deployFindText(calls, "vulnfrog-agent.service.d/sensors.conf") >= 0 {
		t.Fatalf("binary-only upgrade touched sensors drop-in")
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("binary-only upgrade reran enrollment")
	}
}

func TestEnrollSSHConfigOverridesMergeAndSensorSafety(t *testing.T) {
	t.Parallel()
	role := map[string]string{"role": "web"}
	opts := enrollSSHOptions{
		Targets:        []string{"root@web-1"},
		ServerURL:      "https://hub.example.com",
		NoWait:         true,
		Provision:      config.AgentProvisionSpec{Tags: role},
		provisionBound: true,
	}
	runner := newProvisionAgentRunner(provisionExistingAgentYAML)
	res := runProvisionEnrollHost(t, opts, runner)
	if res.Error != "" {
		t.Fatalf("merge enroll failed: %s", res.Error)
	}
	merged := string(runner.scpFiles["agent.yaml"])
	for _, want := range []string{"custom_operator_key: keep-me", "custom_logs_key: keep-logs", "# operator header"} {
		if !strings.Contains(merged, want) {
			t.Fatalf("merged agent.yaml missing %q:\n%s", want, merged)
		}
	}
	if _, ok := runner.scpFiles["vulnfrog-agent.service"]; ok {
		t.Fatalf("existing unit was overwritten")
	}
	if _, ok := runner.scpFiles["sensors.conf"]; ok {
		t.Fatalf("sensors drop-in uploaded without enable-ebpf flag")
	}
	cfg, err := config.ParseAgentConfigBytes([]byte(merged))
	if err != nil {
		t.Fatalf("parse merged agent.yaml: %v\n%s", err, merged)
	}
	if cfg.TLSMinVersion != "1.3" || cfg.Tags["role"] != "web" || !cfg.EBPFEnabled || !cfg.LogsEnabled {
		t.Fatalf("merged agent config unexpected: tls=%q tags=%v ebpf=%v logs=%v", cfg.TLSMinVersion, cfg.Tags, cfg.EBPFEnabled, cfg.LogsEnabled)
	}
	calls := runner.snapshot()
	installIdx := deployFindText(calls, "mv -f /etc/vulnfrog/agent.yaml.tmp")
	if installIdx < 0 {
		t.Fatalf("missing agent config install")
	}
	installScript := calls[installIdx].Args[len(calls[installIdx].Args)-1]
	for _, want := range []string{
		"install -o root -g root -m 0600 /etc/vulnfrog/agent.yaml /etc/vulnfrog/agent.yaml.bak",
		"/etc/vulnfrog/agent.yaml.tmp", "mv -f /etc/vulnfrog/agent.yaml.tmp /etc/vulnfrog/agent.yaml",
	} {
		if !strings.Contains(installScript, want) {
			t.Fatalf("merge install script missing %q:\n%s", want, installScript)
		}
	}
	if strings.Contains(installScript, "vulnfrog-agent.service.d/sensors.conf") {
		t.Fatalf("merge without enable-ebpf flag touched sensors drop-in:\n%s", installScript)
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("existing token enrollment reran")
	}

	t.Run("enable-ebpf false removes stale drop-in", func(t *testing.T) {
		t.Parallel()
		ebpf := false
		subOpts := opts
		subOpts.Provision = config.AgentProvisionSpec{Tags: role, EnableEBPF: &ebpf}
		subRunner := newProvisionAgentRunner(provisionExistingAgentYAML)
		subRes := runProvisionEnrollHost(t, subOpts, subRunner)
		if subRes.Error != "" {
			t.Fatalf("merge enable-ebpf false failed: %s", subRes.Error)
		}
		subCalls := subRunner.snapshot()
		for _, name := range []string{"sensors.conf", "ebpf.conf"} {
			if deployFindText(subCalls, "rm -f "+agentSensorsDropInDir+"/"+name) < 0 {
				t.Fatalf("enable-ebpf=false did not remove stale %s", name)
			}
		}
		if _, ok := subRunner.scpFiles["sensors.conf"]; ok {
			t.Fatalf("enable-ebpf=false uploaded sensors.conf")
		}
		if got := string(subRunner.scpFiles["posture-only.conf"]); got != renderAgentPostureOnlyDropIn() {
			t.Fatalf("enable-ebpf=false did not upload posture-only.conf: %q", got)
		}
	})
}

func TestEnrollSSHConfigOverridesRefuseTLSDowngrade(t *testing.T) {
	t.Parallel()
	tls12 := "1.2"
	opts := enrollSSHOptions{
		Targets:        []string{"root@web-1"},
		ServerURL:      "https://hub.example.com",
		NoWait:         true,
		Provision:      config.AgentProvisionSpec{TLSMinVersion: &tls12},
		provisionBound: true,
	}
	for _, tc := range []struct {
		name   string
		runner *mockDeployRunner
	}{
		{"probed tls 1.3", newProvisionAgentRunner(provisionExistingAgentYAML)},
		{"existing yaml tls 1.3", func() *mockDeployRunner {
			probe := strings.Replace(provisionExistingProbe, "VF_AGENT_TLS_MIN=1.3\n", "", 1)
			runner := newProvisionAgentRunner(provisionExistingAgentYAML)
			runner.probe = probe
			return runner
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runProvisionEnrollHost(t, opts, tc.runner)
			if res.State != "failed" || !strings.Contains(res.Error, "refusing to downgrade existing agent tls_min_version from 1.3 to 1.2") {
				t.Fatalf("downgrade result = %+v", res)
			}
			if len(tc.runner.scpFiles) != 0 {
				t.Fatalf("downgrade upload files: %v", tc.runner.scpFiles)
			}
		})
	}
}

func TestEnrollSSHReplaceConfigPreservesTokenAndTLS13(t *testing.T) {
	t.Parallel()
	opts := enrollSSHOptions{
		Targets:        []string{"root@web-1"},
		ServerURL:      "https://hub.example.com",
		NoWait:         true,
		Provision:      config.AgentProvisionSpec{ReplaceConfig: true},
		provisionBound: true,
	}
	runner := newProvisionAgentRunner(provisionExistingAgentYAML)
	res := runProvisionEnrollHost(t, opts, runner)
	if res.Error != "" || !res.AlreadyEnrolled {
		t.Fatalf("replace config result = %+v", res)
	}
	replaced := string(runner.scpFiles["agent.yaml"])
	if replaced == "" {
		t.Fatalf("replace did not upload agent.yaml")
	}
	if strings.Contains(replaced, "custom_operator_key") || strings.Contains(replaced, "custom_logs_key") {
		t.Fatalf("replace kept custom keys:\n%s", replaced)
	}
	cfg, err := config.ParseAgentConfigBytes([]byte(replaced))
	if err != nil {
		t.Fatalf("parse replaced agent.yaml: %v\n%s", err, replaced)
	}
	if cfg.TLSMinVersion != "1.3" {
		t.Fatalf("replace downgraded tls_min_version to %q", cfg.TLSMinVersion)
	}
	if _, ok := runner.scpFiles["vulnfrog-agent.service"]; !ok {
		t.Fatalf("replace did not install agent unit")
	}
	calls := runner.snapshot()
	idx := deployFindText(calls, "mv -f /etc/vulnfrog/agent.yaml.tmp")
	if idx < 0 {
		t.Fatalf("missing replace install")
	}
	script := calls[idx].Args[len(calls[idx].Args)-1]
	for _, want := range []string{"/etc/vulnfrog/agent.yaml.bak", "/etc/vulnfrog/agent.yaml.tmp", "mv -f /etc/vulnfrog/agent.yaml.tmp /etc/vulnfrog/agent.yaml"} {
		if !strings.Contains(script, want) {
			t.Fatalf("replace install script missing %q:\n%s", want, script)
		}
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("replace config reran enrollment with existing token")
	}
}

func TestEnrollSSHReplaceConfigPreservesDropInMasks(t *testing.T) {
	t.Parallel()
	tools := enrollSSHToolBin(t, "sh", "test", "install", "flock", "sha256sum", "awk", "rm", "mv")
	disabled := false
	for _, tc := range []struct {
		name    string
		enabled *bool
		target  string
	}{
		{"enabled masks", nil, "/dev/null"},
		{"enabled regular links", nil, "operator.conf"},
		{"disabled masks", &disabled, "/dev/null"},
		{"disabled dangling links", &disabled, "missing.conf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := newProvisionAgentRunner(provisionExistingAgentYAML)
			res := runProvisionEnrollHost(t, enrollSSHOptions{
				ServerURL: "https://hub.example.com", NoWait: true, provisionBound: true,
				Provision: config.AgentProvisionSpec{ReplaceConfig: true, Tags: map[string]string{"env": "prod"}, EnableEBPF: tc.enabled},
			}, runner)
			if res.Error != "" {
				t.Fatal(res.Error)
			}
			calls := runner.snapshot()
			idx := deployFindText(calls, "mv -f /etc/vulnfrog/agent.yaml.tmp")
			if idx < 0 {
				t.Fatal("missing replacement script")
			}
			script := calls[idx].Args[len(calls[idx].Args)-1]
			stageArg, _, ok := strings.Cut(script, ";")
			if !ok || !strings.HasPrefix(stageArg, "stage='/tmp/vulnfrog-agent-enroll-") {
				t.Fatalf("unexpected staging directory: %q", stageArg)
			}
			root := t.TempDir()
			stage := filepath.Join(root, "stage")
			dir := filepath.Join(root, agentSensorsDropInDir)
			cfg := filepath.Join(root, deployRemoteAgentConfig)
			for _, path := range []string{stage, dir, filepath.Dir(cfg)} {
				if err := os.MkdirAll(path, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(cfg, []byte(provisionExistingAgentYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, data := range runner.scpFiles {
				if err := os.WriteFile(filepath.Join(stage, name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			names := []string{"sensors.conf", "ebpf.conf"}
			if tc.enabled == nil {
				names = append(names, "posture-only.conf")
			}
			if err := os.WriteFile(filepath.Join(dir, "operator.conf"), []byte("custom\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, name := range names {
				if err := os.Symlink(tc.target, filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			// Run the actual staged command with unprivileged install in a temporary root.
			script = strings.NewReplacer(
				strings.Trim(strings.TrimPrefix(stageArg, "stage="), "'"), stage,
				"/etc/", root+"/etc/", "/var/lib/", root+"/var/lib/",
				"sudo ", "", "-o root -g root ", "",
			).Replace(script)
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = []string{"PATH=" + tools}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("install: %v\n%s", err, out)
			}
			for _, name := range names {
				if got, err := os.Readlink(filepath.Join(dir, name)); err != nil || got != tc.target {
					t.Errorf("lost %s link: %q, %v", name, got, err)
				}
			}
			raw, err := os.ReadFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := config.ParseAgentConfigBytes(raw)
			if err != nil || got.Tags["env"] != "prod" || got.EBPFEnabled != (tc.enabled == nil) {
				t.Fatalf("unexpected replacement: %v\n%s", err, raw)
			}
		})
	}
}

func TestEnrollSSHDryRunDescribesConfigModes(t *testing.T) {
	enrollSSHClearEnv(t, "VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_AGENT_TLS_MIN_VERSION")
	newDryRun := func(t *testing.T) (*cliApp, *bytes.Buffer, *bytes.Buffer) {
		t.Helper()
		var out, errOut bytes.Buffer
		app := newApp(&out, &errOut)
		app.configPath = filepath.Join(t.TempDir(), "config.yaml")
		return app, &out, &errOut
	}
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"binary only", []string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "--upgrade", "root@web-1"}, []string{"binary-only config-preserving upgrade", "preserve existing agent.yaml"}},
		{"surgical merge", []string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "--tag", "env=prod", "--interval", "2m", "root@web-1"}, []string{"surgical validated YAML merge with backup", "backup", "tag=env=prod", "interval=2m0s"}},
		{"full replacement", []string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "--replace-agent-config", "root@web-1"}, []string{"full replacement", "agent.yaml.bak", "preserves agent token"}},
		{"preserve default", []string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "root@web-1"}, []string{"preserve existing config when present", "provisioning: none", "ebpf: true"}},
		{"posture only", []string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "--disable-ebpf", "root@web-1"}, []string{"ebpf: false", "surgical validated YAML merge"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, out, errOut := newDryRun(t)
			if code := app.run(tc.args); code != 0 {
				t.Fatalf("dry-run exit = %d stderr=%s", code, errOut.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("dry-run output missing %q:\n%s", want, out.String())
				}
			}
		})
	}
	t.Run("conflicting interval flags rejected", func(t *testing.T) {
		app, _, errOut := newDryRun(t)
		code := app.run([]string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "--interval", "1m", "--fast-interval", "2m", "root@web-1"})
		if code != 2 || !strings.Contains(errOut.String(), "conflict") {
			t.Fatalf("code=%d stderr=%s", code, errOut.String())
		}
	})
	t.Run("cursor escape rejected", func(t *testing.T) {
		app, _, errOut := newDryRun(t)
		code := app.run([]string{"enroll", "ssh", "--url", "https://hub.example.com", "--dry-run", "--log-cursor", "/etc/passwd", "root@web-1"})
		if code != 2 || !strings.Contains(errOut.String(), config.ManagedAgentStateDir) {
			t.Fatalf("code=%d stderr=%s", code, errOut.String())
		}
	})
}

const provisionExistingServerYAML = `# custom operator config
server:
  listen_addr: 127.0.0.1:8080
  base_url: https://frog.example.com
  db_path: /var/lib/vulnfrog/vulnfrog.db
  session_secret: "__VF_MASKED_SESSION_SECRET__"
  cookie_secure: true
  custom_flag: keep-me
  log_store:
    driver: parquet
    retention_days: 30
    custom_log_key: keep-log
  oauth:
    provider: custom
  tls:
    mode: acme
    custom_tls_key: keep-tls
declarative:
  workspaces:
    - id: ws_default
      name: Old Default
      policy:
        default_alert_severity: low
      custom_ws_key: keep-ws
    - id: ops
      name: Ops
  custom_decl_key: keep-decl
custom_top_key: keep-top
`

const provisionDeployExistingProbe = "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_BINARY_TLS_MIN=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\nVF_AGENT_UNIT=1\nVF_AGENT_SERVER_URL=https://frog.example.com\nVF_AGENT_TLS_MIN=1.3\n"

func TestDeployRerunPreservesServerKeysSecretAndAgentConfig(t *testing.T) {
	runner := &mockDeployRunner{probe: provisionDeployExistingProbe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/server.yaml") {
			return true, provisionExistingServerYAML, "", nil
		}
		return false, "", "", nil
	}
	deps, configPath := baseDeployDeps(t, runner)
	clearDeployTLSEnv(t)
	opts := deployOptions{
		Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme",
		BaseURL: "https://frog.example.com", Email: "ops@example.com", SkipAgentMirror: true, NoMCP: true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut.String())
	}
	merged := string(runner.scpFiles["server.yaml"])
	for _, want := range []string{
		"# custom operator config", "custom_flag: keep-me", "custom_log_key: keep-log",
		"provider: custom", "custom_tls_key: keep-tls", "custom_ws_key: keep-ws",
		"id: ops", "custom_decl_key: keep-decl", "custom_top_key: keep-top",
		"retention_days: 30", "default_alert_severity: high",
	} {
		if !strings.Contains(merged, want) {
			t.Fatalf("rerun server.yaml missing %q:\n%s", want, merged)
		}
	}
	if strings.Contains(merged, maskedSessionSecretValue) {
		t.Fatalf("uploaded server.yaml retained masked placeholder:\n%s", merged)
	}
	var serverDoc deployServerYAML
	if err := yaml.Unmarshal([]byte(merged), &serverDoc); err != nil || len(serverDoc.Server.SessionSecret) != 64 {
		t.Fatalf("uploaded server secret len=%d err=%v", len(serverDoc.Server.SessionSecret), err)
	}
	if _, ok := runner.scpFiles["agent.yaml"]; ok {
		t.Fatalf("rerun without agent config flags rewrote agent.yaml")
	}
	if _, ok := runner.scpFiles["vulnfrog-agent.service"]; ok {
		t.Fatalf("rerun without agent config flags rewrote vulnfrog-agent.service")
	}
	if _, ok := runner.scpFiles["sensors.conf"]; ok {
		t.Fatalf("rerun without agent config flags rewrote sensors.conf")
	}
	calls := runner.snapshot()
	if deployFindText(calls, "LANG=C LC_ALL=C $SUDO awk -v mode=extract") < 0 {
		t.Fatalf("rerun did not preserve session_secret on host")
	}
	if deployFindText(calls, "systemctl restart vulnfrog-agent") < 0 {
		t.Fatalf("rerun did not restart agent service")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("rerun unexpectedly wrote CLI config: %v", err)
	}
}

func TestDeployAgentExplicitOverridesMergeAndSensorSafety(t *testing.T) {
	t.Parallel()
	baseProbe := strings.Replace(provisionDeployExistingProbe, "https://frog.example.com", "https://vps.example.com", -1)
	newRunner := func() *mockDeployRunner {
		runner := &mockDeployRunner{probe: baseProbe}
		runner.runHook = func(name, text string) (bool, string, string, error) {
			if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
				return true, provisionExistingAgentYAML, "", nil
			}
			if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/server.yaml") {
				return true, "", "", nil
			}
			return false, "", "", nil
		}
		return runner
	}
	newOpts := func(spec config.AgentProvisionSpec) deployOptions {
		return deployOptions{
			Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
			Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true, NoMCP: true,
			AgentProvision: spec,
		}
	}
	run := func(t *testing.T, opts deployOptions, runner *mockDeployRunner) (int, string, string) {
		t.Helper()
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		code := runDeploy(context.Background(), opts, deps, &out, &errOut)
		return code, out.String(), errOut.String()
	}

	t.Run("explicit tag merges existing config and preserves sensors", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		code, _, errOut := run(t, newOpts(config.AgentProvisionSpec{Tags: map[string]string{"role": "db"}}), runner)
		if code != 0 {
			t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut)
		}
		merged := string(runner.scpFiles["agent.yaml"])
		for _, want := range []string{"custom_operator_key: keep-me", "custom_logs_key: keep-logs", "# operator header"} {
			if !strings.Contains(merged, want) {
				t.Fatalf("merged agent.yaml missing %q:\n%s", want, merged)
			}
		}
		cfg, err := config.ParseAgentConfigBytes([]byte(merged))
		if err != nil {
			t.Fatalf("parse merged agent yaml: %v\n%s", err, merged)
		}
		if cfg.TLSMinVersion != "1.3" || cfg.Tags["role"] != "db" {
			t.Fatalf("merged agent config tls=%q tags=%v", cfg.TLSMinVersion, cfg.Tags)
		}
		if _, ok := runner.scpFiles["vulnfrog-agent.service"]; ok {
			t.Fatalf("existing agent unit overwritten")
		}
		if _, ok := runner.scpFiles["sensors.conf"]; ok {
			t.Fatalf("sensors drop-in uploaded without enable-ebpf flag")
		}
		calls := runner.snapshot()
		idx := deployFindText(calls, "mv -f /etc/vulnfrog/agent.yaml.tmp")
		if idx < 0 {
			t.Fatalf("missing agent config install")
		}
		script := calls[idx].Args[len(calls[idx].Args)-1]
		for _, want := range []string{"/etc/vulnfrog/agent.yaml.bak", "/etc/vulnfrog/agent.yaml.tmp", "mv -f /etc/vulnfrog/agent.yaml.tmp /etc/vulnfrog/agent.yaml"} {
			if !strings.Contains(script, want) {
				t.Fatalf("deploy merge install script missing %q:\n%s", want, script)
			}
		}
		if strings.Contains(script, "vulnfrog-agent.service.d/sensors.conf") {
			t.Fatalf("deploy merge touched sensors drop-in:\n%s", script)
		}
	})

	t.Run("enable-ebpf false removes stale drop-in", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		ebpf := false
		code, _, errOut := run(t, newOpts(config.AgentProvisionSpec{EnableEBPF: &ebpf}), runner)
		if code != 0 {
			t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut)
		}
		calls := runner.snapshot()
		for _, name := range []string{"sensors.conf", "ebpf.conf"} {
			if deployFindText(calls, "rm -f "+agentSensorsDropInDir+"/"+name) < 0 {
				t.Fatalf("enable-ebpf=false did not remove stale %s", name)
			}
		}
		if _, ok := runner.scpFiles["sensors.conf"]; ok {
			t.Fatalf("enable-ebpf=false uploaded sensors.conf")
		}
		if got := string(runner.scpFiles["posture-only.conf"]); got != renderAgentPostureOnlyDropIn() {
			t.Fatalf("enable-ebpf=false did not upload posture-only.conf: %q", got)
		}
	})

	t.Run("replace agent config renders fresh and preserves tls 1.3 from probe", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		code, _, errOut := run(t, newOpts(config.AgentProvisionSpec{ReplaceConfig: true}), runner)
		if code != 0 {
			t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut)
		}
		replaced := string(runner.scpFiles["agent.yaml"])
		if replaced == "" || strings.Contains(replaced, "custom_operator_key") {
			t.Fatalf("replace config output unexpected:\n%s", replaced)
		}
		cfg, err := config.ParseAgentConfigBytes([]byte(replaced))
		if err != nil || cfg.TLSMinVersion != "1.3" {
			t.Fatalf("replace config tls=%q err=%v\n%s", cfg.TLSMinVersion, err, replaced)
		}
		if _, ok := runner.scpFiles["vulnfrog-agent.service"]; !ok {
			t.Fatalf("replace did not install unit")
		}
		calls := runner.snapshot()
		if deployFindText(calls, "agent.yaml.bak") < 0 {
			t.Fatalf("replace did not back up agent.yaml")
		}
	})

	t.Run("explicit agent tls 1.2 allowed only as explicit override", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		opts := newOpts(config.AgentProvisionSpec{})
		opts.AgentTLSMinVersion = "1.2"
		code, _, errOut := run(t, opts, runner)
		if code != 0 {
			t.Fatalf("explicit agent tls override failed: exit=%d stderr=%s", code, errOut)
		}
		cfg, err := config.ParseAgentConfigBytes(runner.scpFiles["agent.yaml"])
		if err != nil || cfg.TLSMinVersion != "1.2" {
			t.Fatalf("explicit override tls=%q err=%v", cfg.TLSMinVersion, err)
		}
	})
}

func maskRemoteServerConfigWithPath(t *testing.T, path, pathEnv string) ([]byte, error) {
	t.Helper()
	remote := &deployExec{
		ctx:    context.Background(),
		opts:   deployOptions{Target: "root@host"},
		deps:   deployDeps{Runner: localScriptRunner{replace: map[string]string{deployRemoteConfig: path}, pathEnv: pathEnv}},
		out:    io.Discard,
		errOut: io.Discard,
	}
	return readRemoteConfigFile(remote, deployRemoteConfig, "read existing server config", true)
}

func maskRemoteServerConfigForTest(t *testing.T, path string) []byte {
	t.Helper()
	masked, err := maskRemoteServerConfigWithPath(t, path, "")
	if err != nil {
		t.Fatalf("read masked config: %v", err)
	}
	return masked
}

func TestReadRemoteConfigFileMasksAllSessionSecretForms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, yaml, secret string
		keepCustom         bool
	}{
		{"single line quoted key and value", "# comment\nserver:\n  listen_addr: 127.0.0.1:8080\n  \"session_secret\": 'single_secret_value'\n  custom_flag: keep-me\n", "single_secret_value", true},
		{"single quoted key and value", "server:\n  'session_secret': 'topsecret'\n  custom_flag: keep-me\n", "topsecret", true},
		{"single quoted key exact snippet", "server:\n  'session_secret': 'topsecret'\n", "topsecret", false},
		{"block scalar literal", "# comment\nserver:\n  listen_addr: 127.0.0.1:8080\n  session_secret: |\n    block_secret_line_one\n    block_secret_line_two\n\n  custom_flag: keep-me\n", "block_secret_line_one", true},
		{"block scalar folded", "server:\n  session_secret: >-\n    folded_secret_line_one\n    folded_secret_line_two\n  custom_flag: keep-me\n", "folded_secret_line_one", true},
		{"flow mapping", "# comment\nserver: {listen_addr: \"127.0.0.1:8080\", session_secret: \"flow_secret_value\", custom_flag: keep-me}\n", "flow_secret_value", true},
		{"flow mapping single quoted key", "server: {'session_secret': 'topsecret', listen_addr: ':8080', custom_flag: keep-me}\n", "topsecret", true},
		{"flow mapping exact snippet", "server: {session_secret: \"topsecret\", listen_addr: \":8080\"}\n", "topsecret", false},
	}
	modes := []struct{ name, pathEnv string }{{"awk fallback", deployMockToolBin(t, "awk", "cat")}}
	if testHasPyYAML() {
		modes = append(modes, struct{ name, pathEnv string }{"pyyaml", os.Getenv("PATH")})
	}
	for _, mode := range modes {
		for _, tc := range cases {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				path := filepath.Join(dir, "server.yaml")
				if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
					t.Fatal(err)
				}
				masked, err := maskRemoteServerConfigWithPath(t, path, mode.pathEnv)
				if err != nil {
					t.Fatalf("read masked config: %v", err)
				}
				text := string(masked)
				for _, leak := range []string{tc.secret, "_one", "_two"} {
					if strings.Contains(text, leak) {
						t.Fatalf("masked config leaked %q:\n%s", leak, text)
					}
				}
				var doc map[string]map[string]any
				if err := yaml.Unmarshal(masked, &doc); err != nil {
					t.Fatalf("masked config is not valid YAML: %v\n%s", err, text)
				}
				srv := doc["server"]
				if srv["session_secret"] != maskedSessionSecretValue || (tc.keepCustom && srv["custom_flag"] != "keep-me") {
					t.Fatalf("masked config unexpected: %+v\n%s", srv, text)
				}
			})
		}
	}
}

func TestReadRemoteConfigFileRejectsMultilineFlowSecretOnAWKFallback(t *testing.T) {
	t.Parallel()
	toolBin := deployMockToolBin(t, "awk", "cat")
	for _, tc := range []struct{ name, yaml string }{
		{"secret on continuation line", "server: {listen_addr: \":8080\",\n  session_secret: \"topsecret\"}\n"},
		{"secret before newline", "server: {session_secret: \"topsecret\",\n  listen_addr: \":8080\"}\n"},
		{"nested multiline flow", "server: {tls: {mode: off,\n  min_version: \"1.3\"},\n  session_secret: \"topsecret\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "server.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			masked, err := maskRemoteServerConfigWithPath(t, path, toolBin)
			if err == nil {
				t.Fatalf("multiline flow secret was not rejected on AWK fallback:\n%s", masked)
			}
			if len(masked) != 0 && strings.Contains(string(masked), "topsecret") {
				t.Fatalf("failed masking leaked secret:\n%s", masked)
			}
		})
	}
}

func TestServerConfigMaskingMergePreserveEndToEnd(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("POSIX shell required")
	}
	const secret = "real_session_secret_keep_9f8e7d6c5b4a"
	existingYAML := `# operator header
server:
  listen_addr: 127.0.0.1:8080
  base_url: https://frog.example.com
  db_path: /var/lib/vulnfrog/vulnfrog.db
  session_secret: '` + secret + `'
  cookie_secure: true
  custom_flag: keep-me
  tls:
    mode: acme
    custom_tls_key: keep-tls
custom_top_key: keep-top
`
	dir := t.TempDir()
	existingPath := filepath.Join(dir, "existing.yaml")
	if err := os.WriteFile(existingPath, []byte(existingYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	masked, err := maskRemoteServerConfigWithPath(t, existingPath, deployMockToolBin(t, "awk", "cat"))
	if err != nil {
		t.Fatalf("read masked config: %v", err)
	}
	if strings.Contains(string(masked), secret) {
		t.Fatalf("masking leaked session secret:\n%s", masked)
	}
	opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", LogRetentionDays: 0, LogRetentionDaysSet: true}
	profile := buildDeployProfileFromProbeState(opts, "amd64", false, "", true, true, deployProbeState{ConfigExists: true})
	fresh, err := renderDeployServerYAML(profile, strings.Repeat("cd", 32))
	if err != nil {
		t.Fatalf("render fresh server yaml: %v", err)
	}
	merged, err := mergeDeployServerYAML(masked, []byte(fresh), profile.TLSMode)
	if err != nil {
		t.Fatalf("merge masked server yaml: %v", err)
	}
	if strings.Contains(string(merged), secret) {
		t.Fatalf("merged server yaml leaked session secret before preserve:\n%s", merged)
	}
	for _, want := range []string{"custom_flag: keep-me", "custom_tls_key: keep-tls", "custom_top_key: keep-top"} {
		if !strings.Contains(string(merged), want) {
			t.Fatalf("merged server yaml missing %q:\n%s", want, merged)
		}
	}
	runPreserve := func(t *testing.T, pathEnv string, wantComments bool) {
		t.Helper()
		stagedPath := filepath.Join(dir, "staged.yaml")
		if err := os.WriteFile(stagedPath, merged, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runPreserveSessionSecretScript(t, existingPath, stagedPath, pathEnv); err != nil {
			t.Fatalf("preserve session secret script failed: %v\n%s", err, out)
		}
		got, err := os.ReadFile(stagedPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(got)
		if !strings.Contains(text, secret) || strings.Contains(text, maskedSessionSecretValue) {
			t.Fatalf("preserved config did not restore exact session_secret:\n%s", text)
		}
		for _, want := range []string{"custom_flag: keep-me", "custom_tls_key: keep-tls", "custom_top_key: keep-top"} {
			if !strings.Contains(text, want) {
				t.Fatalf("preserved config missing %q:\n%s", want, text)
			}
		}
		if wantComments && !strings.Contains(text, "# operator header") {
			t.Fatalf("preserved config lost comments:\n%s", text)
		}
	}
	t.Run("awk pipeline", func(t *testing.T) {
		runPreserve(t, deployPreserveToolBin(t), true)
	})
	t.Run("PyYAML pipeline when available", func(t *testing.T) {
		if !testHasPyYAML() {
			t.Skip("python3 with PyYAML not available")
		}
		runPreserve(t, os.Getenv("PATH"), false)
	})
}

func TestMergeDeployServerYAMLResetsTLSOnExternalModes(t *testing.T) {
	t.Parallel()
	existing := `# operator header
server:
  listen_addr: 127.0.0.1:8080
  base_url: https://frog.example.com
  db_path: /var/lib/vulnfrog/vulnfrog.db
  session_secret: "__VF_MASKED_SESSION_SECRET__"
  cookie_secure: true
  custom_flag: keep-me
  tls:
    mode: acme
    domains:
      - frog.example.com
    email: ops@example.com
    cache_dir: /var/lib/vulnfrog/acme-certs
    http_listen_addr: ":80"
    min_version: "1.3"
    outbound_min_version: "1.3"
    custom_tls_key: keep-tls
custom_top_key: keep-top
`
	for _, mode := range []string{"caddy", "tailscale", "none"} {
		t.Run("acme to "+mode, func(t *testing.T) {
			t.Parallel()
			opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: mode, BaseURL: "https://frog.example.com", Email: "ops@example.com"}
			profile := buildDeployProfile(opts, "amd64", false, "", true, false)
			fresh, err := renderDeployServerYAML(profile, strings.Repeat("cd", 32))
			if err != nil {
				t.Fatalf("render fresh server yaml: %v", err)
			}
			merged, err := mergeDeployServerYAML([]byte(existing), []byte(fresh), profile.TLSMode)
			if err != nil {
				t.Fatalf("merge server yaml: %v", err)
			}
			text := string(merged)
			for _, gone := range []string{"domains:", "email:", "cache_dir:", "http_listen_addr:"} {
				if strings.Contains(text, gone) {
					t.Fatalf("merged server yaml retained ACME key %q:\n%s", gone, text)
				}
			}
			for _, want := range []string{"custom_flag: keep-me", "custom_tls_key: keep-tls", "custom_top_key: keep-top"} {
				if !strings.Contains(text, want) {
					t.Fatalf("merged server yaml missing %q:\n%s", want, text)
				}
			}
			var doc deployServerYAML
			if err := yaml.Unmarshal(merged, &doc); err != nil {
				t.Fatalf("parse merged server yaml: %v\n%s", err, text)
			}
			if doc.Server.TLS == nil || doc.Server.TLS.Mode != "off" || doc.Server.TLS.MinVersion != "1.3" || doc.Server.TLS.OutboundMinVersion != "1.3" {
				t.Fatalf("merged server tls = %+v, want mode off with preserved min versions", doc.Server.TLS)
			}
		})
	}
	t.Run("fresh tls minimums update acme config", func(t *testing.T) {
		t.Parallel()
		opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://frog.example.com", Email: "ops@example.com", TLSMinVersion: "1.2", TLSOutboundMinVersion: "1.3"}
		profile := buildDeployProfile(opts, "amd64", false, "", true, false)
		fresh, err := renderDeployServerYAML(profile, strings.Repeat("cd", 32))
		if err != nil {
			t.Fatalf("render fresh server yaml: %v", err)
		}
		merged, err := mergeDeployServerYAML([]byte(existing), []byte(fresh), profile.TLSMode)
		if err != nil {
			t.Fatalf("merge server yaml: %v", err)
		}
		var doc deployServerYAML
		if err := yaml.Unmarshal(merged, &doc); err != nil {
			t.Fatalf("parse merged server yaml: %v", err)
		}
		if doc.Server.TLS == nil || doc.Server.TLS.Mode != "off" || doc.Server.TLS.MinVersion != "1.2" || doc.Server.TLS.OutboundMinVersion != "1.3" {
			t.Fatalf("merged server tls = %+v, want fresh min 1.2 and outbound 1.3", doc.Server.TLS)
		}
	})
}

func TestMergeDeployServerYAMLOffModePreservedThroughLoadHubConfig(t *testing.T) {
	t.Parallel()
	const secret = "real_session_secret_keep_9f8e7d6c"
	cases := []struct{ name, existing string }{
		{"updates existing acme mode", "# header\nserver:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /var/lib/vulnfrog/vulnfrog.db\n  session_secret: '" + secret + "'\n  tls:\n    mode: acme\n    domains:\n      - frog.example.com\n"},
		{"inserts missing mode", "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /var/lib/vulnfrog/vulnfrog.db\n  session_secret: " + secret + "\n  tls:\n    min_version: \"1.3\"\n"},
	}
	opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://frog.example.com", Email: "ops@example.com", TLSMinVersion: "1.3"}
	profile := buildDeployProfile(opts, "amd64", false, "", true, false)
	fresh, err := renderDeployServerYAML(profile, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("render fresh server yaml: %v", err)
	}
	if !strings.Contains(fresh, `mode: "off"`) {
		t.Fatalf("fresh server yaml did not double-quote mode off:\n%s", fresh)
	}
	modes := []struct{ name, pathEnv string }{{"awk fallback", deployPreserveToolBin(t)}}
	if testHasPyYAML() {
		modes = append(modes, struct{ name, pathEnv string }{"pyyaml", os.Getenv("PATH")})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			merged, err := mergeDeployServerYAML([]byte(tc.existing), []byte(fresh), profile.TLSMode)
			if err != nil {
				t.Fatalf("merge server yaml: %v", err)
			}
			if !strings.Contains(string(merged), `mode: "off"`) {
				t.Fatalf("merged server yaml did not double-quote mode off:\n%s", merged)
			}
			for _, mode := range modes {
				t.Run(mode.name, func(t *testing.T) {
					t.Parallel()
					dir := t.TempDir()
					existingPath := filepath.Join(dir, "existing.yaml")
					stagedPath := filepath.Join(dir, "staged.yaml")
					if err := os.WriteFile(existingPath, []byte(tc.existing), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(stagedPath, merged, 0o600); err != nil {
						t.Fatal(err)
					}
					if out, err := runPreserveSessionSecretScript(t, existingPath, stagedPath, mode.pathEnv); err != nil {
						t.Fatalf("preserve session secret failed: %v\n%s", err, out)
					}
					finalYAML, err := os.ReadFile(stagedPath)
					if err != nil {
						t.Fatal(err)
					}
					rawDoc := struct {
						Server struct {
							TLS struct {
								Mode any `yaml:"mode"`
							} `yaml:"tls"`
						} `yaml:"server"`
					}{}
					if err := yaml.Unmarshal(finalYAML, &rawDoc); err != nil {
						t.Fatal(err)
					}
					if rawDoc.Server.TLS.Mode != "off" {
						t.Fatalf("preserved tls mode = %#v, want string off:\n%s", rawDoc.Server.TLS.Mode, finalYAML)
					}
					cfg, err := config.LoadHubConfig(stagedPath)
					if err != nil {
						t.Fatalf("LoadHubConfig failed: %v\n%s", err, finalYAML)
					}
					if cfg.TLS.Mode != "off" || cfg.TLS.MinVersion != "1.3" || cfg.SessionSecret != secret {
						t.Fatalf("loaded hub config unexpected: tls=%+v secret_match=%v", cfg.TLS, cfg.SessionSecret == secret)
					}
				})
			}
		})
	}
}

func TestEnrollSSHPreserveRestoresMissingUnitAndSensors(t *testing.T) {
	t.Parallel()
	probe := strings.Replace(provisionExistingProbe, "VF_AGENT_UNIT=1\n", "VF_AGENT_UNIT=0\n", 1)
	runner := &mockDeployRunner{probe: probe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, provisionExistingAgentYAML, "", nil
		}
		return false, "", "", nil
	}
	opts := enrollSSHOptions{Targets: []string{"root@web-1"}, ServerURL: "https://hub.example.com", NoWait: true, provisionBound: true}
	res := runProvisionEnrollHost(t, opts, runner)
	if res.Error != "" || !res.AlreadyEnrolled || res.State != "updated" {
		t.Fatalf("preserve unit restore result = %+v", res)
	}
	if _, ok := runner.scpFiles["agent.yaml"]; ok {
		t.Fatalf("unit restore rewrote existing agent.yaml")
	}
	if _, ok := runner.scpFiles["vulnfrog-agent.service"]; !ok {
		t.Fatalf("unit restore did not install vulnfrog-agent.service")
	}
	sensors, ok := runner.scpFiles["sensors.conf"]
	if !ok || !strings.Contains(string(sensors), "VULNFROG_ENABLE_EBPF=true") {
		t.Fatalf("unit restore sensors.conf = %q ok=%v", sensors, ok)
	}
	calls := runner.snapshot()
	if deployFindText(calls, "cat /etc/vulnfrog/agent.yaml") < 0 {
		t.Fatalf("unit restore did not read existing agent.yaml")
	}
	if deployFindText(calls, "agent.yaml.bak") >= 0 || deployFindText(calls, "/etc/vulnfrog/agent.yaml.tmp") >= 0 {
		t.Fatalf("unit restore backed up or replaced agent.yaml: %+v", calls)
	}
	if deployFindText(calls, "vulnfrog-agent.service.d/sensors.conf") < 0 {
		t.Fatalf("unit restore did not install sensors.conf")
	}
	if idx := deployFindText(calls, "vulnfrog-agent.service.d/sensors.conf"); !strings.Contains(calls[idx].Args[len(calls[idx].Args)-1], "if ! sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf && ! sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/sensors.conf && ! sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/ebpf.conf; then") {
		t.Fatalf("unit restore sensors install not guarded:\n%s", calls[idx].Args[len(calls[idx].Args)-1])
	}
	if got := countAgentConfigCatCalls(calls); got != 1 {
		t.Fatalf("unit restore read existing agent.yaml %d times, want 1", got)
	}
	if deployFindText(calls, "vulnfrog-agent-linux-amd64") >= 0 {
		t.Fatalf("unit restore reinstalled existing agent binary")
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("unit restore reran enrollment with existing token")
	}
}

func TestEnrollSSHRestoresPostureOnlyUnit(t *testing.T) {
	t.Parallel()
	existing := strings.Replace(provisionExistingAgentYAML, "ebpf_enabled: true", "runtime: {enabled: false}", 1)
	for _, tags := range []map[string]string{nil, {"env": "prod"}} {
		runner := newProvisionAgentRunner(existing)
		runner.probe = strings.Replace(provisionExistingProbe, "VF_AGENT_UNIT=1\n", "VF_AGENT_UNIT=0\n", 1)
		opts := enrollSSHOptions{Targets: []string{"root@web-1"}, ServerURL: "https://hub.example.com", NoWait: true, Tags: tags}
		if res := runProvisionEnrollHost(t, opts, runner); res.Error != "" || !res.AlreadyEnrolled {
			t.Fatalf("unit restore with tags %v: %+v", tags, res)
		}
		if string(runner.scpFiles["posture-only.conf"]) != renderAgentPostureOnlyDropIn() || len(runner.scpFiles["sensors.conf"]) != 0 || len(runner.scpFiles["vulnfrog-agent.service"]) == 0 {
			t.Fatalf("missing posture-only unit or unexpected sensor upload with tags %v", tags)
		}
		if deployFindText(runner.snapshot(), "if ! sudo test -f "+agentSensorsDropInDir+"/posture-only.conf && ! sudo test -f "+agentSensorsDropInDir+"/sensors.conf && ! sudo test -f "+agentSensorsDropInDir+"/ebpf.conf; then") < 0 {
			t.Fatalf("unit restore did not preserve existing drop-ins symmetrically with tags %v", tags)
		}
		if deployFindText(runner.snapshot(), "rm -f "+agentSensorsDropInDir+"/sensors.conf") >= 0 {
			t.Fatalf("preserve-mode unit restore must not delete existing sensor drop-ins")
		}
	}
	for _, spec := range []agentInstallSpec{
		{ManageSensors: true, EBPFEnabled: false, PreserveSensors: true, SkipConfig: true, SkipUnit: true},
		{ManageSensors: true, EBPFEnabled: true, PreserveSensors: true, SkipConfig: true, SkipUnit: true},
		{ManageSensors: true, EBPFEnabled: true, RefreshSensorsOnly: true, SkipConfig: true, SkipUnit: true},
		{ManageSensors: true, EBPFEnabled: true, PreserveSensors: true, RefreshSensorsOnly: true, SkipConfig: true, SkipUnit: true},
	} {
		script := agentInstallScript("/tmp/vf-stage", spec)
		for _, sh := range []string{"sh", "bash"} {
			cmd := exec.Command(sh, "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s -n failed for spec %+v: %v\n%s", sh, spec, err, out)
			}
		}
	}

	t.Run("logs-only merge preserves posture-only drop-in", func(t *testing.T) {
		t.Parallel()
		for _, logs := range []bool{true, false} {
			runner := newProvisionAgentRunner("server_url: https://hub.example.com\ntls_min_version: \"1.3\"\n")
			opts := enrollSSHOptions{
				Targets:        []string{"root@web-1"},
				ServerURL:      "https://hub.example.com",
				NoWait:         true,
				Provision:      config.AgentProvisionSpec{EnableLogs: &logs},
				provisionBound: true,
			}
			if res := runProvisionEnrollHost(t, opts, runner); res.Error != "" {
				t.Fatalf("logs=%t merge failed: %s", logs, res.Error)
			}
			calls := runner.snapshot()
			if deployFindText(calls, "rm -f /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf") >= 0 {
				t.Fatalf("logs=%t merge attempted to remove posture-only.conf", logs)
			}
			if deployFindText(calls, "if sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/sensors.conf && ! sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf; then") < 0 {
				t.Fatalf("logs=%t merge did not guard sensors.conf refresh", logs)
			}
		}
	})
}

func TestEnrollSSHMergeWithTagRestoresMissingUnitAndSensors(t *testing.T) {
	t.Parallel()
	probe := strings.Replace(provisionExistingProbe, "VF_AGENT_UNIT=1\n", "VF_AGENT_UNIT=0\n", 1)
	runner := &mockDeployRunner{probe: probe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, provisionExistingAgentYAML, "", nil
		}
		return false, "", "", nil
	}
	opts := enrollSSHOptions{
		Targets:        []string{"root@web-1"},
		ServerURL:      "https://hub.example.com",
		NoWait:         true,
		Provision:      config.AgentProvisionSpec{Tags: map[string]string{"env": "prod"}},
		provisionBound: true,
	}
	res := runProvisionEnrollHost(t, opts, runner)
	if res.Error != "" || !res.AlreadyEnrolled || res.State != "updated" {
		t.Fatalf("tag-only merge unit restore result = %+v", res)
	}
	merged, ok := runner.scpFiles["agent.yaml"]
	if !ok || !strings.Contains(string(merged), "custom_operator_key: keep-me") {
		t.Fatalf("tag-only merge did not upload merged agent.yaml: %q", merged)
	}
	cfg, err := config.ParseAgentConfigBytes(merged)
	if err != nil || cfg.Tags["env"] != "prod" || !cfg.EBPFEnabled {
		t.Fatalf("merged agent config unexpected: cfg=%+v err=%v", cfg, err)
	}
	if _, ok := runner.scpFiles["vulnfrog-agent.service"]; !ok {
		t.Fatalf("tag-only merge did not restore missing vulnfrog-agent.service")
	}
	sensors, ok := runner.scpFiles["sensors.conf"]
	if !ok || !strings.Contains(string(sensors), "VULNFROG_ENABLE_EBPF=true") {
		t.Fatalf("tag-only merge did not restore sensors.conf: %q ok=%v", sensors, ok)
	}
	calls := runner.snapshot()
	if idx := deployFindText(calls, "vulnfrog-agent.service.d/sensors.conf"); idx < 0 || !strings.Contains(calls[idx].Args[len(calls[idx].Args)-1], "if ! sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf && ! sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/sensors.conf && ! sudo test -f /etc/systemd/system/vulnfrog-agent.service.d/ebpf.conf; then") {
		t.Fatalf("tag-only merge sensors install not guarded: %+v", calls)
	}
	if got := countAgentConfigCatCalls(calls); got != 1 {
		t.Fatalf("tag-only merge read existing agent.yaml %d times, want 1", got)
	}
}

func countAgentConfigCatCalls(calls []deployCall) int {
	n := 0
	for _, c := range calls {
		text := deployCallText(c)
		if !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			n++
		}
	}
	return n
}

func TestDeployRerunRestoresMissingAgentUnitAndSensors(t *testing.T) {
	probe := strings.Replace(provisionDeployExistingProbe, "VF_AGENT_UNIT=1\n", "VF_AGENT_UNIT=0\n", 1)
	runner := &mockDeployRunner{probe: probe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/server.yaml") {
			return true, provisionExistingServerYAML, "", nil
		}
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, provisionExistingAgentYAML, "", nil
		}
		return false, "", "", nil
	}
	deps, _ := baseDeployDeps(t, runner)
	clearDeployTLSEnv(t)
	opts := deployOptions{
		Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme",
		BaseURL: "https://frog.example.com", Email: "ops@example.com", SkipAgentMirror: true, NoMCP: true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut.String())
	}
	if _, ok := runner.scpFiles["agent.yaml"]; ok {
		t.Fatalf("deploy rerun rewrote existing agent.yaml")
	}
	if _, ok := runner.scpFiles["vulnfrog-agent.service"]; !ok {
		t.Fatalf("deploy rerun did not restore missing agent unit")
	}
	if _, ok := runner.scpFiles["sensors.conf"]; !ok {
		t.Fatalf("deploy rerun did not restore sensors.conf for ebpf_enabled agent")
	}
}

func TestDeployTagOnlyPreservesOperatorServerURL(t *testing.T) {
	baseProbe := strings.Replace(provisionDeployExistingProbe, "https://frog.example.com", "https://vps.example.com", -1)
	runner := &mockDeployRunner{probe: baseProbe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, provisionExistingAgentYAML, "", nil
		}
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/server.yaml") {
			return true, "", "", nil
		}
		return false, "", "", nil
	}
	deps, _ := baseDeployDeps(t, runner)
	clearDeployTLSEnv(t)
	opts := deployOptions{
		Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
		Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true, NoMCP: true,
		AgentProvision: config.AgentProvisionSpec{Tags: map[string]string{"env": "prod"}},
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut.String())
	}
	merged := runner.scpFiles["agent.yaml"]
	cfg, err := config.ParseAgentConfigBytes(merged)
	if err != nil {
		t.Fatalf("parse merged agent yaml: %v\n%s", err, merged)
	}
	if cfg.ServerURL != "https://hub.example.com" || cfg.Tags["env"] != "prod" {
		t.Fatalf("tag-only deploy agent config = server_url %q tags %v", cfg.ServerURL, cfg.Tags)
	}
}

func TestEnrollSSHRejectsExistingConfigWithoutTokenForWrongHub(t *testing.T) {
	t.Parallel()
	hub := newEnrollSSHTestServer(t, nil)
	probe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=web-1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=1\nVF_AGENT_UNIT=1\nVF_AGENT_SERVER_URL=https://other-hub.example.com\nVF_AGENT_TLS_MIN=1.3\n"
	run := func(opts enrollSSHOptions, runner *mockDeployRunner) enrollSSHHostResult {
		deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 128))}
		return enrollSSHHost(context.Background(), opts, "root@web-1", deps, hub.client(), io.Discard, io.Discard)
	}
	opts := enrollSSHOptions{Targets: []string{"root@web-1"}, ServerURL: "https://hub.example.com", NoWait: true, provisionBound: true}
	newRunner := func(yamlBody string) *mockDeployRunner {
		r := &mockDeployRunner{probe: probe}
		r.runHook = func(name, text string) (bool, string, string, error) {
			if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
				return true, yamlBody, "", nil
			}
			return false, "", "", nil
		}
		return r
	}
	runner := newRunner("server_url: https://other-hub.example.com\ntls_min_version: \"1.3\"\n")
	res := run(opts, runner)
	if res.State != "failed" || !strings.Contains(res.Error, "--replace-agent-config") || !strings.Contains(res.Error, "other-hub.example.com") {
		t.Fatalf("wrong-Hub config result = %+v", res)
	}
	if len(runner.scpFiles) != 0 || len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("wrong-Hub config mutated host: scp=%v stdin=%v", runner.scpFiles, runner.stdinSnapshot())
	}
	emptyRunner := newRunner("")
	if res := run(opts, emptyRunner); res.State != "failed" || !strings.Contains(res.Error, "empty") || len(emptyRunner.scpFiles) != 0 {
		t.Fatalf("empty config without token should fail closed without mutating host: %+v", res)
	}
	replaceRunner := newRunner("server_url: https://other-hub.example.com\ntls_min_version: \"1.3\"\n")
	replaceOpts := opts
	replaceOpts.Provision = config.AgentProvisionSpec{ReplaceConfig: true}
	if res := run(replaceOpts, replaceRunner); res.Error != "" {
		t.Fatalf("replace-agent-config retarget failed: %+v", res)
	}
	cfg, err := config.ParseAgentConfigBytes(replaceRunner.scpFiles["agent.yaml"])
	if err != nil || cfg.ServerURL != "https://hub.example.com" {
		t.Fatalf("replace-agent-config agent.yaml server_url=%q err=%v", cfg.ServerURL, err)
	}
}

func TestEnrollSSHPreflightsCredentialsForExistingConfigWithoutToken(t *testing.T) {
	t.Parallel()
	probe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=web-1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=1\nVF_AGENT_UNIT=1\nVF_AGENT_SERVER_URL=https://hub.example.com\n"
	runner := &mockDeployRunner{probe: probe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, "server_url: https://hub.example.com\n", "", nil
		}
		return false, "", "", nil
	}
	opts := enrollSSHOptions{
		Targets:        []string{"root@web-1"},
		ServerURL:      "https://hub.example.com",
		NoWait:         true,
		provisionBound: true,
		Provision:      config.AgentProvisionSpec{Tags: map[string]string{"env": "prod"}},
	}
	deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 128))}
	res := enrollSSHHost(context.Background(), opts, "root@web-1", deps, nil, io.Discard, io.Discard)
	if res.State != "failed" || !strings.Contains(res.Error, "Hub credentials are required") {
		t.Fatalf("missing credentials result = %+v", res)
	}
	if len(runner.scpFiles) != 0 || len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("missing credentials modified host before failing: scp=%v stdin=%v", runner.scpFiles, runner.stdinSnapshot())
	}
}

func TestDeployRejectsMergeIntoEmptyExistingAgentConfigWithToken(t *testing.T) {
	clearDeployTLSEnv(t)
	runner := &mockDeployRunner{probe: provisionDeployExistingProbe}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/server.yaml") {
			return true, provisionExistingServerYAML, "", nil
		}
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, "", "", nil
		}
		return false, "", "", nil
	}
	deps, _ := baseDeployDeps(t, runner)
	opts := deployOptions{
		Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://frog.example.com",
		Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true, NoMCP: true,
		AgentProvision: config.AgentProvisionSpec{Tags: map[string]string{"env": "prod"}},
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "empty existing agent config") {
		t.Fatalf("deploy merge into empty config code=%d stderr=%s", code, errOut.String())
	}
	if _, ok := runner.scpFiles["agent.yaml"]; ok {
		t.Fatalf("deploy overwrote empty agent.yaml during merge without --replace-agent-config")
	}
}

func TestDeployRejectsExistingAgentConfigWithoutTokenForWrongHub(t *testing.T) {
	baseProbe := strings.Replace(provisionDeployExistingProbe, "VF_AGENT_TOKEN=1\n", "VF_AGENT_TOKEN=0\n", 1)
	baseProbe = strings.Replace(baseProbe, "VF_AGENT_SERVER_URL=https://frog.example.com", "VF_AGENT_SERVER_URL=https://other-hub.example.com", 1)
	newRunner := func() *mockDeployRunner {
		runner := &mockDeployRunner{probe: baseProbe}
		runner.runHook = func(name, text string) (bool, string, string, error) {
			if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
				return true, "server_url: https://other-hub.example.com\ninterval: 5m\nlogs_enabled: true\n", "", nil
			}
			return false, "", "", nil
		}
		return runner
	}
	run := func(opts deployOptions, runner *mockDeployRunner) (int, string) {
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		code := runDeploy(context.Background(), opts, deps, &out, &errOut)
		return code, errOut.String()
	}
	opts := deployOptions{
		Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
		Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true, NoMCP: true,
	}
	clearDeployTLSEnv(t)
	runner := newRunner()
	code, errOut := run(opts, runner)
	if code != 1 || !strings.Contains(errOut, "--replace-agent-config") || !strings.Contains(errOut, "other-hub.example.com") {
		t.Fatalf("wrong-Hub deploy code=%d stderr=%s", code, errOut)
	}
	if _, ok := runner.scpFiles["agent.yaml"]; ok {
		t.Fatalf("wrong-Hub deploy uploaded agent.yaml")
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("wrong-Hub deploy ran enrollment")
	}
	replaceOpts := opts
	replaceOpts.AgentProvision = config.AgentProvisionSpec{ReplaceConfig: true}
	replaceRunner := newRunner()
	if code, errOut := run(replaceOpts, replaceRunner); code != 0 {
		t.Fatalf("replace-agent-config deploy code=%d stderr=%s", code, errOut)
	}
	cfg, err := config.ParseAgentConfigBytes(replaceRunner.scpFiles["agent.yaml"])
	if err != nil || cfg.ServerURL != "https://vps.example.com" {
		t.Fatalf("replace-agent-config deploy agent.yaml server_url=%q err=%v", cfg.ServerURL, err)
	}
}

func TestSetupDeployDryRunReflectsAgentProvisioningAndEnroll(t *testing.T) {
	h := newOnboardingHarness(t)
	clearDeployTLSEnv(t)
	code, out, errOut := h.run("setup", "--deploy", "root@frog.example.com", "--profile", "vps-web",
		"--base-url", "https://frog.example.com", "--dry-run", "--agent-tag", "env=prod",
		"--agent-fast-interval", "90s", "--replace-agent-config", "--enroll", "ops@edge-1")
	if code != 0 {
		t.Fatalf("setup --deploy --dry-run exit = %d stderr=%s", code, errOut)
	}
	var localLine, enrollLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "render and upload agent config /etc/vulnfrog/agent.yaml") {
			localLine = line
		}
		if strings.Contains(line, "enroll remote host ops@edge-1") {
			enrollLine = line
		}
	}
	if localLine == "" || enrollLine == "" {
		t.Fatalf("dry-run output missing local or enroll plan step:\n%s", out)
	}
	for _, want := range []string{"replace-agent-config", "interval=1m30s", "tag=env=prod"} {
		if !strings.Contains(localLine, want) {
			t.Fatalf("local agent plan step missing %q:\n%s", want, localLine)
		}
		if !strings.Contains(enrollLine, want) {
			t.Fatalf("remote enroll plan step missing %q:\n%s", want, enrollLine)
		}
	}
	if !strings.Contains(enrollLine, "--replace-agent-config") {
		t.Fatalf("remote enroll plan step missing --replace-agent-config:\n%s", enrollLine)
	}
}

func TestSetupDeployDryRunReportsTLSOnlyOverrideOnLocalAndEnroll(t *testing.T) {
	h := newOnboardingHarness(t)
	clearDeployTLSEnv(t)
	code, out, errOut := h.run("setup", "--deploy", "root@frog.example.com", "--profile", "vps-web",
		"--base-url", "https://frog.example.com", "--dry-run", "--agent-tls-min-version", "1.3",
		"--enroll", "ops@edge-1")
	if code != 0 {
		t.Fatalf("setup --deploy --dry-run exit = %d stderr=%s", code, errOut)
	}
	var localLine, enrollLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "render and upload agent config /etc/vulnfrog/agent.yaml") {
			localLine = line
		}
		if strings.Contains(line, "enroll remote host ops@edge-1") {
			enrollLine = line
		}
	}
	if localLine == "" || enrollLine == "" {
		t.Fatalf("dry-run output missing local or enroll plan step:\n%s", out)
	}
	for _, line := range []string{localLine, enrollLine} {
		for _, want := range []string{"agent config mode: surgical merge", "agent-tls-min-version=1.3"} {
			if !strings.Contains(line, want) {
				t.Fatalf("dry-run plan step missing %q:\n%s", want, line)
			}
		}
		if strings.Contains(line, "provisioning: none") {
			t.Fatalf("dry-run plan step reported provisioning: none:\n%s", line)
		}
	}
	if !strings.Contains(enrollLine, "--agent-tls-min-version 1.3") {
		t.Fatalf("remote enroll plan step missing TLS flag:\n%s", enrollLine)
	}
}

func TestSetupDeployVpsWebRetentionZeroAndAgentFlagsParity(t *testing.T) {
	clearDeployTLSEnv(t)
	t.Run("retention 0 preserved and omitted defaults to 30", func(t *testing.T) {
		h := newOnboardingHarness(t)
		clearDeployTLSEnv(t)
		base := []string{"setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--dry-run"}
		code, out, errOut := h.run(append(append([]string{}, base...), "--log-retention-days=0")...)
		if code != 0 || !strings.Contains(out, "retention_days=0") || strings.Contains(out, "retention_days=30") {
			t.Fatalf("retention 0 dry-run code=%d err=%s out=%s", code, errOut, out)
		}
		code, out, errOut = h.run(base...)
		if code != 0 || !strings.Contains(out, "retention_days=30") {
			t.Fatalf("default retention dry-run code=%d err=%s out=%s", code, errOut, out)
		}
		zeroOpts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", LogRetentionDays: 0, LogRetentionDaysSet: true}
		zeroProfile := buildDeployProfileFromProbeState(zeroOpts, "amd64", false, "", true, true, deployProbeState{})
		if zeroProfile.Retention != 0 {
			t.Fatalf("vps-web explicit retention 0 became %d", zeroProfile.Retention)
		}
		zeroYAML, err := renderDeployServerYAML(zeroProfile, strings.Repeat("cd", 32))
		if err != nil || !strings.Contains(zeroYAML, "retention_days: 0") {
			t.Fatalf("retention 0 yaml err=%v:\n%s", err, zeroYAML)
		}
		defaultOpts := zeroOpts
		defaultOpts.LogRetentionDaysSet = false
		if got := buildDeployProfileFromProbeState(defaultOpts, "amd64", false, "", true, true, deployProbeState{}).Retention; got != 30 {
			t.Fatalf("vps-web omitted retention = %d, want 30", got)
		}
	})

	t.Run("flags rejected without deploy and conflicting flags rejected", func(t *testing.T) {
		h := newOnboardingHarness(t)
		clearDeployTLSEnv(t)
		if code, _, _ := h.run("setup", "--agent-tag", "env=prod"); code != 2 {
			t.Fatalf("setup --agent-tag without --deploy exit = %d, want 2", code)
		}
		if code, _, _ := h.run("setup", "--replace-agent-config"); code != 2 {
			t.Fatalf("setup --replace-agent-config without --deploy exit = %d, want 2", code)
		}
		base := []string{"setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--dry-run"}
		code, _, errOut := h.run(append(append([]string{}, base...), "--agent-interval", "1m", "--agent-fast-interval", "2m")...)
		if code != 2 || !strings.Contains(errOut, "conflict") {
			t.Fatalf("conflicting agent interval flags code=%d err=%s", code, errOut)
		}
		code, _, errOut = h.run(append(append([]string{}, base...), "--agent-log-cursor", "/etc/passwd")...)
		if code != 2 || !strings.Contains(errOut, config.ManagedAgentStateDir) {
			t.Fatalf("agent cursor escape code=%d err=%s", code, errOut)
		}
	})

	t.Run("flags reach local agent and enroll targets", func(t *testing.T) {
		if _, err := exec.LookPath("sh"); err != nil {
			t.Skip("POSIX shell required")
		}
		h := newOnboardingHarness(t)
		clearDeployTLSEnv(t)
		captureDir := t.TempDir()
		fakeBin := t.TempDir()
		deployWriteExecutable(t, filepath.Join(fakeBin, "ssh"), `#!/bin/sh
target=""
script=""
seen=0
for arg in "$@"; do
  if [ "$seen" = "1" ]; then
    if [ -z "$target" ]; then target="$arg"; else script="$arg"; fi
    continue
  fi
  if [ "$arg" = "--" ]; then seen=1; fi
done
case "$script" in
  *"VF_OS="*)
    if [ "$target" = "ops@edge-1" ]; then
      printf 'VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=edge-1\nVF_TAILSCALE=0\nVF_BINARY=0\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\nVF_AGENT_UNIT=0\n'
    else
      printf 'VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\nVF_AGENT_UNIT=0\n'
    fi
    exit 0
    ;;
  *"server init"*)
    printf 'api key created\n  key:      vfk_deploy_key\n'
    exit 0
    ;;
  *"--enroll-stdin"*)
    cat >/dev/null 2>&1 || true
    printf 'Enrolled host hst_edge in workspace ws_default\n'
    exit 0
    ;;
esac
cat >/dev/null 2>&1 || true
exit 0
`)
		deployWriteExecutable(t, filepath.Join(fakeBin, "scp"), `#!/bin/sh
while [ $# -gt 2 ]; do shift; done
local_file="$1"
remote="$2"
target="${remote%%:*}"
base="${remote##*/}"
safe=$(printf '%s' "$target" | tr '@:' '__')
mkdir -p "$VF_SCP_CAPTURE"
cp "$local_file" "$VF_SCP_CAPTURE/${safe}_${base}"
`)
		t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("VF_SCP_CAPTURE", captureDir)
		transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
			if path == "/api/v1/enrollment-tokens" {
				return http.StatusCreated, `{"raw_token":"vfe_remote_token"}`
			}
			return http.StatusOK, `{}`
		}}
		h.app.httpClient = &http.Client{Transport: transport}
		h.app.sleep = func(time.Duration) {}
		code, out, errOut := h.run("setup", "--deploy", "root@frog.example.com", "--profile", "vps-web",
			"--base-url", "https://frog.example.com", "--skip-agent-mirror", "--enroll", "ops@edge-1", "--no-mcp",
			"--agent-tag", "env=prod", "--agent-interval", "2m", "--agent-enable-logs", "--agent-fim-path", "/etc/ssh",
			"--agent-log-path", "auth=/var/log/auth.log")
		if code != 0 {
			t.Fatalf("setup --deploy exit = %d stderr=%s out=%s", code, errOut, out)
		}
		for _, name := range []string{"root_frog.example.com_agent.yaml", "ops_edge-1_agent.yaml"} {
			data, err := os.ReadFile(filepath.Join(captureDir, name))
			if err != nil {
				t.Fatalf("missing captured %s: %v", name, err)
			}
			text := string(data)
			for _, want := range []string{"interval: 2m", "logs_enabled: true", "env: prod", "/etc/ssh", "/var/log/auth.log"} {
				if !strings.Contains(text, want) {
					t.Fatalf("%s missing %q:\n%s", name, want, text)
				}
			}
			cfg, err := config.ParseAgentConfigBytes(data)
			if err != nil || cfg.Interval != 2*time.Minute || !cfg.LogsEnabled || cfg.Tags["env"] != "prod" {
				t.Fatalf("%s parsed config unexpected: cfg=%+v err=%v", name, cfg, err)
			}
		}
	})
}

func TestReadRemoteConfigFileMasksRootBlockScalarOnAWKFallback(t *testing.T) {
	t.Parallel()
	toolBin := deployMockToolBin(t, "awk", "cat")
	for _, tc := range []struct{ name, yaml, leak string }{
		{"root literal block", "session_secret: |\n  root_secret_one\n  root_secret_two\ncustom_flag: keep-me\n", "root_secret_one"},
		{"root folded block", "session_secret: >-\n  root_secret_one\ncustom_flag: keep-me\n", "root_secret_one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "server.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			masked, err := maskRemoteServerConfigWithPath(t, path, toolBin)
			if err != nil {
				t.Fatalf("root block masking failed: %v", err)
			}
			text := string(masked)
			for _, leak := range []string{tc.leak, "root_secret_two"} {
				if strings.Contains(text, leak) {
					t.Fatalf("root block mask leaked %q:\n%s", leak, text)
				}
			}
			var doc map[string]any
			if err := yaml.Unmarshal(masked, &doc); err != nil {
				t.Fatalf("masked root block YAML invalid: %v\n%s", err, text)
			}
			if doc["session_secret"] != maskedSessionSecretValue || doc["custom_flag"] != "keep-me" {
				t.Fatalf("masked root block unexpected: %+v\n%s", doc, text)
			}
		})
	}
}

func TestReadRemoteConfigFileRejectsUnbalancedFlowOnAWKFallback(t *testing.T) {
	t.Parallel()
	toolBin := deployMockToolBin(t, "awk", "cat")
	for _, tc := range []struct{ name, yaml string }{
		{"unclosed flow with secret", "server: { session_secret: \"topsecret\"\n"},
		{"unclosed flow without secret", "server: {listen_addr: \":8080\"\n"},
		{"extra closing brace", "server:\n  listen_addr: \":8080\"\n}\n"},
		{"unterminated quoted scalar", "server:\n  session_secret: \"topsecret\n"},
		{"plain continuation after empty value", "server:\n  session_secret:\n    topsecret\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "server.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			masked, err := maskRemoteServerConfigWithPath(t, path, toolBin)
			if err == nil {
				t.Fatalf("unbalanced config was not rejected on AWK fallback:\n%s", masked)
			}
			if strings.Contains(string(masked), "topsecret") {
				t.Fatalf("failed masking leaked secret:\n%s", masked)
			}
		})
	}
}

func TestEnrollSSHVerifiesWrappedAgentYAMLOrigin(t *testing.T) {
	t.Parallel()
	hub := newEnrollSSHTestServer(t, nil)
	for _, tc := range []struct {
		name, agentYAML, want string
	}{
		{"wrapped agent mapping wins over top-level key", "# top-level target https://hub.example.com\nserver_url: https://hub.example.com\nagent:\n  server_url: https://other.example.com\n  tls_min_version: \"1.3\"\n", "already enrolled with https://other.example.com"},
		{"malformed agent YAML fails closed", "agent: [unterminated\n", "parse existing /etc/vulnfrog/agent.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &mockDeployRunner{probe: provisionExistingProbe}
			runner.runHook = func(name, text string) (bool, string, string, error) {
				if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
					return true, tc.agentYAML, "", nil
				}
				return false, "", "", nil
			}
			deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 128))}
			opts := enrollSSHOptions{Targets: []string{"root@web-1"}, ServerURL: "https://hub.example.com", NoWait: true, provisionBound: true}
			res := enrollSSHHost(context.Background(), opts, "root@web-1", deps, hub.client(), io.Discard, io.Discard)
			if res.State != "failed" || !strings.Contains(res.Error, tc.want) {
				t.Fatalf("wrapped agent origin result = %+v, want %q", res, tc.want)
			}
			if len(runner.scpFiles) != 0 || len(runner.stdinSnapshot()) != 0 {
				t.Fatalf("failed origin verification mutated host: scp=%v stdin=%d", runner.scpFiles, len(runner.stdinSnapshot()))
			}
		})
	}
}

func TestAgentInstallScriptPreserveSensorsGuard(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, precreate bool) string {
		t.Helper()
		root := t.TempDir()
		dropInDir := filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d")
		const custom = "[Service]\nEnvironment=CUSTOM_KEEP=true\n"
		if precreate {
			if err := os.MkdirAll(dropInDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dropInDir, "sensors.conf"), []byte(custom), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		stage := filepath.Join(root, "stage")
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage, "sensors.conf"), []byte("[Service]\nEnvironment=NEW_SENSORS=true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		spec := agentInstallSpec{ManageSensors: true, EBPFEnabled: true, PreserveSensors: true, SkipConfig: true, SkipUnit: true}
		script := agentInstallScript(stage, spec)
		replacer := strings.NewReplacer(
			"/etc/vulnfrog", filepath.Join(root, "etc", "vulnfrog"),
			"/var/lib/vulnfrog-agent", filepath.Join(root, "var", "lib", "vulnfrog-agent"),
			"/etc/systemd/system", filepath.Join(root, "etc", "systemd", "system"),
		)
		script = replacer.Replace(script)
		mockBin := filepath.Join(root, "mockbin")
		if err := os.MkdirAll(mockBin, 0o755); err != nil {
			t.Fatal(err)
		}
		deployWriteExecutable(t, filepath.Join(mockBin, "sudo"), "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then shift; fi\nexec \"$@\"\n")
		deployWriteExecutable(t, filepath.Join(mockBin, "install"), `#!/bin/sh
mode=""
dir=0
src=""
dst=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-g) shift 2 ;;
    -m) mode="$2"; shift 2 ;;
    -d) dir=1; shift ;;
    -*) shift ;;
    *) if [ -z "$src" ]; then src="$1"; else dst="$1"; fi; shift ;;
  esac
done
if [ "$dir" = "1" ]; then mkdir -p "$src" && chmod "$mode" "$src"; exit 0; fi
cat "$src" > "$dst" && chmod "$mode" "$dst"
`)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + mockBin + ":" + os.Getenv("PATH")}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("install script failed: %v\n%s", err, out)
		}
		got, err := os.ReadFile(filepath.Join(dropInDir, "sensors.conf"))
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}
	t.Run("existing custom drop-in preserved", func(t *testing.T) {
		t.Parallel()
		if got := run(t, true); !strings.Contains(got, "CUSTOM_KEEP=true") || strings.Contains(got, "NEW_SENSORS") {
			t.Fatalf("existing custom sensors.conf overwritten: %q", got)
		}
	})
	t.Run("missing drop-in restored", func(t *testing.T) {
		t.Parallel()
		if got := run(t, false); !strings.Contains(got, "NEW_SENSORS=true") {
			t.Fatalf("missing sensors.conf not restored: %q", got)
		}
	})
}

func TestDeployExplicitTLS12OverridesExistingServerTLS13(t *testing.T) {
	clearDeployTLSEnv(t)
	runner := &mockDeployRunner{probe: deployProbeTLS13Fixture}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/server.yaml") {
			existing := strings.Replace(provisionExistingServerYAML, "  tls:\n    mode: acme\n", "  tls:\n    mode: acme\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n", 1)
			return true, existing, "", nil
		}
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, provisionExistingAgentYAML, "", nil
		}
		return false, "", "", nil
	}
	deps, _ := baseDeployDeps(t, runner)
	opts := deployOptions{
		Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
		Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true, NoMCP: true,
		TLSMinVersion: "1.2", TLSOutboundMinVersion: "1.2",
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut.String())
	}
	serverYAML := runner.scpFiles["server.yaml"]
	var doc deployServerYAML
	if err := yaml.Unmarshal(serverYAML, &doc); err != nil {
		t.Fatalf("parse uploaded server yaml: %v\n%s", err, serverYAML)
	}
	if doc.Server.TLS == nil || doc.Server.TLS.Mode != "off" || doc.Server.TLS.MinVersion != "1.2" || doc.Server.TLS.OutboundMinVersion != "1.2" {
		t.Fatalf("explicit TLS 1.2 did not override existing 1.3: tls=%+v\n%s", doc.Server.TLS, serverYAML)
	}
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, serverYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadHubConfig(path)
	if err != nil {
		t.Fatalf("LoadHubConfig rejected merged server yaml: %v\n%s", err, serverYAML)
	}
	if cfg.TLS.Mode != "off" || cfg.TLS.MinVersion != "1.2" || cfg.TLS.OutboundMinVersion != "1.2" {
		t.Fatalf("LoadHubConfig TLS = %+v, want off 1.2/1.2", cfg.TLS)
	}
}

func testECDSAKeyPEM(t *testing.T, curve elliptic.Curve) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal ECDSA public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), key
}

var testRSAPubKeyPEMCached = sync.OnceValues(func() (string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
})

func testRSAPubKeyPEM(t *testing.T) string {
	t.Helper()
	pemText, err := testRSAPubKeyPEMCached()
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return pemText
}

func testEd25519PubKeyPEM(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal Ed25519 public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testSignReleaseSums(t *testing.T, key *ecdsa.PrivateKey, sums []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(sums)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign release sums: %v", err)
	}
	return sig
}

func agentYAMLBlockScalar(key, value string) string {
	var b strings.Builder
	b.WriteString(key + ": |\n")
	for _, line := range strings.Split(strings.TrimRight(value, "\n"), "\n") {
		b.WriteString("  " + line + "\n")
	}
	return b.String()
}

func agentBinaryInstallScript(t *testing.T, runner *mockDeployRunner) string {
	t.Helper()
	for _, call := range runner.snapshot() {
		if call.Name != "ssh" || len(call.Args) == 0 {
			continue
		}
		script := call.Args[len(call.Args)-1]
		if strings.Contains(script, "VULNFROG_AGENT_INSTALL") {
			return script
		}
	}
	t.Fatalf("no agent binary install script found in calls: %+v", runner.snapshot())
	return ""
}

func newTestProvisionRemote(runner deployRunner) *deployExec {
	return &deployExec{
		ctx:    context.Background(),
		opts:   deployOptions{Target: "root@web-1", SSHPort: 22},
		deps:   deployDeps{Runner: runner},
		out:    io.Discard,
		errOut: io.Discard,
	}
}

func boolRef(v bool) *bool { return &v }

func TestEnrollSSHPreservesStoredUpgradePinAcrossModes(t *testing.T) {
	t.Parallel()
	pinPEM, _ := testECDSAKeyPEM(t, elliptic.P256())
	existing := provisionExistingAgentYAML + agentYAMLBlockScalar("upgrade_pubkey", pinPEM)
	cases := []struct {
		name string
		opts enrollSSHOptions
	}{
		{"flagless upgrade", enrollSSHOptions{Upgrade: true}},
		{"merge", enrollSSHOptions{Upgrade: true, Provision: config.AgentProvisionSpec{Tags: map[string]string{"role": "web"}}}},
		{"replace", enrollSSHOptions{Upgrade: true, Provision: config.AgentProvisionSpec{ReplaceConfig: true}}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := newProvisionAgentRunner(existing)
			opts := tc.opts
			opts.Targets = []string{"root@web-1"}
			opts.ServerURL = "https://hub.example.com"
			opts.NoWait = true
			opts.provisionBound = true
			res := runProvisionEnrollHost(t, opts, runner)
			if res.Error != "" {
				t.Fatalf("enroll failed: %s", res.Error)
			}
			script := agentBinaryInstallScript(t, runner)
			for _, want := range []string{
				"verify_ecdsa SHA256SUMS SHA256SUMS.sig",
				"verify_ecdsa hub.SHA256SUMS hub.SHA256SUMS.sig",
				"openssl pkey -pubin",
				"Public-Key: (256 bit)",
				`"$hub_base/agent/SHA256SUMS.sig"`,
			} {
				if !strings.Contains(script, want) {
					t.Fatalf("binary install script missing %q:\n%s", want, script)
				}
			}
			for _, reject := range []string{"cosign", "verify_cosign"} {
				if strings.Contains(script, reject) {
					t.Fatalf("binary install script substituted Cosign (%q):\n%s", reject, script)
				}
			}
		})
	}
}

func TestEnrollSSHRequiresCosignWhenDisablingOrReplacingAutoUpgrade(t *testing.T) {
	t.Parallel()
	existing := provisionExistingAgentYAML + "auto_upgrade: true\n"
	cases := []struct {
		name string
		opts enrollSSHOptions
	}{
		{"preserve upgrade", enrollSSHOptions{Upgrade: true}},
		{"merge disable", enrollSSHOptions{Upgrade: true, Provision: config.AgentProvisionSpec{AutoUpgrade: boolRef(false)}}},
		{"replace", enrollSSHOptions{Upgrade: true, Provision: config.AgentProvisionSpec{ReplaceConfig: true}}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := newProvisionAgentRunner(existing)
			opts := tc.opts
			opts.Targets = []string{"root@web-1"}
			opts.ServerURL = "https://hub.example.com"
			opts.NoWait = true
			opts.provisionBound = true
			res := runProvisionEnrollHost(t, opts, runner)
			if res.Error != "" {
				t.Fatalf("enroll failed: %s", res.Error)
			}
			script := agentBinaryInstallScript(t, runner)
			if !strings.Contains(script, "verify_cosign hub.SHA256SUMS hub.SHA256SUMS.sigstore.json") {
				t.Fatalf("binary install script did not mandate Cosign verification:\n%s", script)
			}
			if strings.Contains(script, "if command -v cosign >/dev/null 2>&1; then verify_cosign") {
				t.Fatalf("binary install script treated Cosign as optional:\n%s", script)
			}
			if strings.Contains(script, "verify_ecdsa") {
				t.Fatalf("binary install script unexpectedly used ECDSA:\n%s", script)
			}
		})
	}
}

func TestEnrollSSHRemoteEnvUpgradePubKeyFailsClosed(t *testing.T) {
	pinPEM, _ := testECDSAKeyPEM(t, elliptic.P256())
	t.Setenv("VULNFROG_TEST_RELEASE_PUBKEY", pinPEM)
	existing := provisionExistingAgentYAML + "upgrade_pubkey: \"${VULNFROG_TEST_RELEASE_PUBKEY}\"\n"
	cases := []struct {
		name string
		opts enrollSSHOptions
	}{
		{"flagless upgrade", enrollSSHOptions{Upgrade: true}},
		{"merge", enrollSSHOptions{Provision: config.AgentProvisionSpec{Tags: map[string]string{"role": "web"}}}},
		{"replace", enrollSSHOptions{Provision: config.AgentProvisionSpec{ReplaceConfig: true}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newProvisionAgentRunner(existing)
			opts := tc.opts
			opts.Targets = []string{"root@web-1"}
			opts.ServerURL = "https://hub.example.com"
			opts.NoWait = true
			opts.provisionBound = true
			res := runProvisionEnrollHost(t, opts, runner)
			if res.State != "failed" || !strings.Contains(res.Error, "environment variable expansion") {
				t.Fatalf("remote env upgrade_pubkey result = %+v", res)
			}
			if len(runner.scpFiles) != 0 || len(runner.stdinSnapshot()) != 0 {
				t.Fatalf("remote env upgrade_pubkey mutated host: scp=%v stdin=%d", runner.scpFiles, len(runner.stdinSnapshot()))
			}
			if deployFindText(runner.snapshot(), "VULNFROG_AGENT_INSTALL") >= 0 {
				t.Fatalf("remote env upgrade_pubkey installed binary")
			}
		})
	}
}

func TestReadRemoteAgentConfigIfExistsDistinguishesAbsentAndFailures(t *testing.T) {
	t.Parallel()
	sudoOK := `#!/bin/sh
if [ "$1" = "-n" ]; then shift; fi
if [ "$1" = "true" ]; then exit 0; fi
if [ "$1" = "test" ]; then
  shift
  if [ "$1" = "!" ] && [ "$2" = "-e" ]; then shift 2; [ ! -e "$1" ]; exit $?; fi
  if [ "$1" = "-e" ]; then shift; [ -e "$1" ]; exit $?; fi
  exit 1
fi
if [ "$1" = "cat" ]; then shift; cat "$1"; exit $?; fi
exit 0
`
	makeRemote := func(sudoScript string) *deployExec {
		dir := t.TempDir()
		if err := writeExecutableFile(filepath.Join(dir, "sudo"), []byte(sudoScript)); err != nil {
			t.Fatal(err)
		}
		return &deployExec{
			ctx:    context.Background(),
			opts:   deployOptions{Target: "root@host"},
			deps:   deployDeps{Runner: localScriptRunner{pathEnv: dir + string(os.PathListSeparator) + os.Getenv("PATH")}},
			out:    io.Discard,
			errOut: io.Discard,
		}
	}
	t.Run("confirmed absent returns nil", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "agent.yaml")
		raw, err := readRemoteAgentConfigIfExists(makeRemote(sudoOK), path, "read existing agent config")
		if err != nil || len(raw) != 0 {
			t.Fatalf("absent read raw=%q err=%v", raw, err)
		}
	})
	t.Run("unreadable existing path fails closed", func(t *testing.T) {
		t.Parallel()
		path := t.TempDir()
		if _, err := readRemoteAgentConfigIfExists(makeRemote(sudoOK), path, "read existing agent config"); err == nil {
			t.Fatalf("unreadable config path did not fail closed")
		}
	})
	t.Run("sudo unavailable fails closed", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "agent.yaml")
		_, err := readRemoteAgentConfigIfExists(makeRemote("#!/bin/sh\nexit 1\n"), path, "read existing agent config")
		if err == nil || !strings.Contains(err.Error(), "passwordless sudo is unavailable") {
			t.Fatalf("sudo failure err = %v", err)
		}
	})
}

func TestAgentProvisionPreserveAcceptsConfirmedAbsentConfig(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, remoteAgentConfigAbsentMarker + "\n", "", nil
		}
		return false, "", "", nil
	}
	action, err := applyAgentProvisionPlan(agentProvisionPlan{
		Mode: agentProvisionPreserve, Remote: newTestProvisionRemote(runner), Rand: bytes.NewReader(make([]byte, 256)),
		StagePrefix: "/tmp/vulnfrog-test-", Arch: "amd64", ServerURL: "https://hub.example.com", InstallBinary: true,
	})
	if err != nil || action != timerPreserve {
		t.Fatalf("preserve with absent config action=%v err=%v", action, err)
	}
	if deployFindText(runner.snapshot(), "VULNFROG_AGENT_INSTALL") < 0 {
		t.Fatalf("preserve with absent config did not install binary")
	}
}

func TestAgentProvisionTimerTransitions(t *testing.T) {
	t.Parallel()
	baseExisting := []byte("server_url: https://hub.example.com\n")
	enabledExisting := []byte("server_url: https://hub.example.com\nauto_upgrade: true\n")
	cases := []struct {
		name            string
		mode            agentProvisionMode
		spec            config.AgentProvisionSpec
		existing        []byte
		want            autoUpgradeTimerAction
		wantEnableTimer bool
	}{
		{"fresh default", agentProvisionFresh, config.AgentProvisionSpec{}, nil, timerPreserve, false},
		{"fresh auto on", agentProvisionFresh, config.AgentProvisionSpec{AutoUpgrade: boolRef(true)}, nil, timerEnable, true},
		{"preserve auto on", agentProvisionPreserve, config.AgentProvisionSpec{}, enabledExisting, timerPreserve, false},
		{"merge auto on", agentProvisionMerge, config.AgentProvisionSpec{AutoUpgrade: boolRef(true)}, baseExisting, timerEnable, true},
		{"merge auto off", agentProvisionMerge, config.AgentProvisionSpec{AutoUpgrade: boolRef(false)}, enabledExisting, timerDisable, false},
		{"merge no auto preserves", agentProvisionMerge, config.AgentProvisionSpec{Tags: map[string]string{"role": "web"}}, enabledExisting, timerPreserve, false},
		{"replace auto off", agentProvisionReplace, config.AgentProvisionSpec{}, enabledExisting, timerDisable, false},
		{"replace auto on", agentProvisionReplace, config.AgentProvisionSpec{AutoUpgrade: boolRef(true)}, baseExisting, timerEnable, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &mockDeployRunner{}
			action, err := applyAgentProvisionPlan(agentProvisionPlan{
				Mode: tc.mode, Remote: newTestProvisionRemote(runner), Rand: bytes.NewReader(make([]byte, 256)),
				StagePrefix: "/tmp/vulnfrog-test-", Arch: "amd64", ServerURL: "https://hub.example.com",
				Spec: tc.spec, Existing: tc.existing, UnitExists: true, InstallBinary: true,
			})
			if err != nil {
				t.Fatalf("apply plan: %v", err)
			}
			if action != tc.want {
				t.Fatalf("timer action = %v, want %v", action, tc.want)
			}
			calls := runner.snapshot()
			_, haveTimerUnit := runner.scpFiles["vulnfrog-agent-upgrade.timer"]
			if haveTimerUnit != tc.wantEnableTimer {
				t.Fatalf("uploaded timer unit = %v, want %v", haveTimerUnit, tc.wantEnableTimer)
			}
			hasDisable := deployFindText(calls, "systemctl disable --now vulnfrog-agent-upgrade.timer") >= 0
			if hasDisable != (tc.want == timerDisable) {
				t.Fatalf("disable timer call = %v for action %v", hasDisable, tc.want)
			}
		})
	}
}

func TestAgentProvisionAutoUpgradeProbeFailureRemediation(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{failSubstr: "upgrade --help", failErr: errors.New("exit status 1")}
	_, err := applyAgentProvisionPlan(agentProvisionPlan{
		Mode: agentProvisionMerge, Remote: newTestProvisionRemote(runner), Rand: bytes.NewReader(make([]byte, 256)),
		StagePrefix: "/tmp/vulnfrog-test-", Arch: "amd64", ServerURL: "https://hub.example.com",
		Spec:     config.AgentProvisionSpec{AutoUpgrade: boolRef(true)},
		Existing: []byte("server_url: https://hub.example.com\n"), UnitExists: true, InstallBinary: false,
	})
	if err == nil {
		t.Fatalf("expected auto-upgrade probe failure")
	}
	for _, want := range []string{
		"predates --auto support",
		"sudo vulnfrog-agent upgrade --restart",
		"vulnfrog enroll ssh --upgrade <user@host>",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("probe failure error missing %q: %v", want, err)
		}
	}
	calls := runner.snapshot()
	if deployFindText(calls, "upgrade --help") < 0 || deployFindText(calls, "--?auto") < 0 {
		t.Fatalf("probe did not test --auto/-auto compatibility: %+v", calls)
	}
}
