package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type deployCall struct {
	Name string
	Args []string
}

type deployStdinCall struct {
	Name  string
	Args  []string
	Stdin string
}

type mockDeployRunner struct {
	mu           sync.Mutex
	calls        []deployCall
	stdinCalls   []deployStdinCall
	probe        string
	initOut      string
	initErr      error
	enrollOut    string
	enrollStderr string
	enrollErr    error
	failSubstr   string
	failErr      error
	failStderr   string
	scpFiles     map[string][]byte
	runHook      func(name, text string) (handled bool, stdout, stderr string, err error)
	stdinHook    func(stdin, name, text string) (handled bool, stdout, stderr string, err error)
}

func (m *mockDeployRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	m.mu.Lock()
	m.calls = append(m.calls, deployCall{Name: name, Args: append([]string(nil), args...)})
	if name == "scp" && len(args) >= 2 {
		localPath := args[len(args)-2]
		if data, err := os.ReadFile(localPath); err == nil {
			if m.scpFiles == nil {
				m.scpFiles = map[string][]byte{}
			}
			m.scpFiles[filepath.Base(localPath)] = data
		}
	}
	runHook := m.runHook
	m.mu.Unlock()
	text := name + " " + strings.Join(args, " ")
	if runHook != nil {
		if handled, stdout, stderr, err := runHook(name, text); handled {
			return stdout, stderr, err
		}
	}
	if m.failSubstr != "" && strings.Contains(text, m.failSubstr) {
		return "", m.failStderr, m.failErr
	}
	switch {
	case name == "ssh" && strings.Contains(text, "VF_OS="):
		return m.probe, "", nil
	case name == "ssh" && strings.Contains(text, "server init"):
		return m.initOut, "", m.initErr
	case name == "ssh" && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml"):
		v := parseDeployProbe(m.probe)
		if v["VF_AGENT_TOKEN"] == "1" || v["VF_AGENT_CONFIG"] == "1" || strings.TrimSpace(v["VF_AGENT_SERVER_URL"]) != "" {
			var b strings.Builder
			fmt.Fprintf(&b, "server_url: %q\n", stringOr(v["VF_AGENT_SERVER_URL"], "https://frog.example.com"))
			if tls := strings.TrimSpace(v["VF_AGENT_TLS_MIN"]); tls != "" {
				fmt.Fprintf(&b, "tls_min_version: %q\n", tls)
			}
			return b.String(), "", nil
		}
	}
	return "", "", nil
}

func (m *mockDeployRunner) RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (string, string, error) {
	data, _ := io.ReadAll(stdin)
	text := name + " " + strings.Join(args, " ")
	m.mu.Lock()
	m.stdinCalls = append(m.stdinCalls, deployStdinCall{Name: name, Args: append([]string(nil), args...), Stdin: string(data)})
	m.calls = append(m.calls, deployCall{Name: name, Args: append([]string(nil), args...)})
	out := m.enrollOut
	stderr := m.enrollStderr
	err := m.enrollErr
	stdinHook := m.stdinHook
	m.mu.Unlock()
	if stdinHook != nil {
		if handled, stdout, hookStderr, hookErr := stdinHook(string(data), name, text); handled {
			return stdout, hookStderr, hookErr
		}
	}
	return out, stderr, err
}

func (m *mockDeployRunner) snapshot() []deployCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]deployCall(nil), m.calls...)
}

func (m *mockDeployRunner) stdinSnapshot() []deployStdinCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]deployStdinCall(nil), m.stdinCalls...)
}

type deployStubTransport struct {
	status int
}

func (t deployStubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status := t.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(`{}`)),
		Request:    req,
	}, nil
}

type deployErrorTransport struct{}

func (deployErrorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unreachable from laptop")
}

func baseDeployDepsWithConfig(t *testing.T, runner deployRunner, configPath string) deployDeps {
	t.Helper()
	return deployDeps{
		Runner:             runner,
		Health:             &http.Client{Transport: deployStubTransport{}},
		Sleep:              func(time.Duration) {},
		ConfigPath:         configPath,
		SaveConfig:         saveConfigFile,
		LocalAgentBinaries: func() map[string]string { return nil },
		LocalBinary:        func(string, string) string { return "" },
	}
}

func baseDeployDeps(t *testing.T, runner deployRunner) (deployDeps, string) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	return baseDeployDepsWithConfig(t, runner, configPath), configPath
}

func deployBootstrapFiles(t *testing.T, configPath string, want int) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(configPath), "vps-web-bootstrap-*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != want {
		t.Fatalf("bootstrap credentials files = %v, want %d", matches, want)
	}
	return matches
}

func deployReadBootstrapFile(t *testing.T, path string, want ...string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("bootstrap credentials file missing: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("bootstrap credentials file mode = %04o, want 0600", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		if !strings.Contains(string(data), w) {
			t.Fatalf("bootstrap credentials file missing %q:\n%s", w, data)
		}
	}
	return string(data)
}

func deployPreserveToolBin(t *testing.T) string {
	t.Helper()
	return deployMockToolBin(t, "awk", "install", "rm", "cat", "shasum", "sha256sum")
}

func runPreserveSessionSecretScript(t *testing.T, existingPath, stagedPath, pathEnv string) ([]byte, error) {
	t.Helper()
	script := renderPreserveSessionSecretScript(existingPath, stagedPath)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + pathEnv}
	return cmd.CombinedOutput()
}

func writePreserveSessionSecretPair(t *testing.T, existingYAML, stagedYAML string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	existingPath := filepath.Join(dir, "existing.yaml")
	stagedPath := filepath.Join(dir, "staged.yaml")
	if err := os.WriteFile(existingPath, []byte(existingYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedPath, []byte(stagedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return existingPath, stagedPath
}

func deployCallText(call deployCall) string {
	return call.Name + " " + strings.Join(call.Args, " ")
}

func deployFindText(calls []deployCall, sub string) int {
	for i, call := range calls {
		if strings.Contains(deployCallText(call), sub) {
			return i
		}
	}
	return -1
}

func deployFindSCP(calls []deployCall, suffix string) int {
	for i, call := range calls {
		if call.Name != "scp" || len(call.Args) == 0 {
			continue
		}
		if strings.HasSuffix(call.Args[len(call.Args)-2], suffix) {
			return i
		}
	}
	return -1
}

func clearDeployTLSEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"VULNFROG_TLS_MIN_VERSION",
		"VULNFROG_TLS_OUTBOUND_MIN_VERSION",
		"VULNFROG_AGENT_TLS_MIN_VERSION",
		"VULNFROG_CLIENT_TLS_MIN_VERSION",
		"VULNFROG_OFFLINE_BUNDLE_MAX_AGE",
	} {
		unsetTestEnv(t, key)
	}
}

func TestSetupDeployTLSVersionFlags(t *testing.T) {
	h := newOnboardingHarness(t)
	clearDeployTLSEnv(t)
	baseArgs := []string{"setup", "--deploy", "root@vps.example.com", "--dry-run", "--tls", "none", "--base-url", "https://vps.example.com", "--install-agent"}

	t.Run("flags override env and reach deploy plan", func(t *testing.T) {
		t.Setenv("VULNFROG_TLS_MIN_VERSION", "1.2")
		t.Setenv("VULNFROG_TLS_OUTBOUND_MIN_VERSION", "1.3")
		t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", "1.3")
		args := append(append([]string{}, baseArgs...), "--tls-min-version", "1.3", "--tls-outbound-min-version", "1.2", "--agent-tls-min-version", "1.2")
		code, out, errOut := h.run(args...)
		if code != 0 {
			t.Fatalf("setup --deploy exit = %d, stderr=%s", code, errOut)
		}
		for _, want := range []string{
			"tls_min_version=1.3",
			"tls_outbound_min_version=1.2",
			"agent config /etc/vulnfrog/agent.yaml (mode 0600 root:root, tls_min_version=1.2)",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("dry-run output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("env fallback reaches deploy plan", func(t *testing.T) {
		t.Setenv("VULNFROG_TLS_MIN_VERSION", "1.3")
		t.Setenv("VULNFROG_TLS_OUTBOUND_MIN_VERSION", "1.3")
		t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", "1.2")
		code, out, errOut := h.run(baseArgs...)
		if code != 0 {
			t.Fatalf("setup --deploy exit = %d, stderr=%s", code, errOut)
		}
		for _, want := range []string{
			"tls_min_version=1.3",
			"tls_outbound_min_version=1.3",
			"agent config /etc/vulnfrog/agent.yaml (mode 0600 root:root, tls_min_version=1.2)",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("dry-run output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("invalid flag and env values rejected", func(t *testing.T) {
		clearDeployTLSEnv(t)
		badFlags := [][]string{
			{"--tls-min-version", "1.1"},
			{"--tls-min-version="},
			{"--tls-outbound-min-version", "1.0"},
			{"--tls-outbound-min-version="},
			{"--agent-tls-min-version", "1.1"},
			{"--agent-tls-min-version="},
		}
		for _, flagArgs := range badFlags {
			args := append(append([]string{}, baseArgs...), flagArgs...)
			code, _, _ := h.run(args...)
			if code != 2 {
				t.Fatalf("setup --deploy %v exit = %d, want 2", flagArgs, code)
			}
		}
		for _, tc := range []struct {
			env   string
			value string
		}{
			{"VULNFROG_TLS_MIN_VERSION", "1.1"},
			{"VULNFROG_TLS_OUTBOUND_MIN_VERSION", "1.0"},
			{"VULNFROG_AGENT_TLS_MIN_VERSION", "1.1"},
		} {
			t.Setenv(tc.env, tc.value)
			code, _, _ := h.run(baseArgs...)
			if code != 2 {
				t.Fatalf("setup --deploy with %s=%s exit = %d, want 2", tc.env, tc.value, code)
			}
			unsetTestEnv(t, tc.env)
		}
	})

	t.Run("explicit empty TLS env values rejected", func(t *testing.T) {
		clearDeployTLSEnv(t)
		cases := []struct {
			env  string
			flag string
		}{
			{"VULNFROG_TLS_MIN_VERSION", "--tls-min-version"},
			{"VULNFROG_TLS_OUTBOUND_MIN_VERSION", "--tls-outbound-min-version"},
			{"VULNFROG_AGENT_TLS_MIN_VERSION", "--agent-tls-min-version"},
		}
		for _, tc := range cases {
			t.Setenv(tc.env, "")
			code, _, errOut := h.run(baseArgs...)
			if code != 2 || !strings.Contains(errOut, tc.env) {
				t.Fatalf("%s=%q code=%d stderr=%s", tc.env, "", code, errOut)
			}
			args := append(append([]string{}, baseArgs...), tc.flag, "1.3")
			code, _, errOut = h.run(args...)
			if code != 2 || !strings.Contains(errOut, tc.env) {
				t.Fatalf("%s=%q with valid %s code=%d stderr=%s", tc.env, "", tc.flag, code, errOut)
			}
			unsetTestEnv(t, tc.env)
		}
	})

	t.Run("tls version flags require deploy", func(t *testing.T) {
		clearDeployTLSEnv(t)
		for _, flagArgs := range [][]string{
			{"--tls-min-version", "1.3"},
			{"--tls-outbound-min-version", "1.3"},
			{"--agent-tls-min-version", "1.3"},
		} {
			args := append([]string{"setup"}, flagArgs...)
			code, _, _ := h.run(args...)
			if code != 2 {
				t.Fatalf("setup %v without --deploy exit = %d, want 2", flagArgs, code)
			}
		}
	})

	t.Run("invalid client tls min version rejected", func(t *testing.T) {
		clearDeployTLSEnv(t)
		args := append(append([]string{}, baseArgs...), "--client-tls-min-version", "1.1")
		code, _, errOut := h.run(args...)
		if code == 0 || !strings.Contains(errOut, "invalid TLS min version") {
			t.Fatalf("invalid client TLS flag code=%d stderr=%s", code, errOut)
		}
		t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", "1.1")
		code, _, errOut = h.run(baseArgs...)
		if code == 0 || !strings.Contains(errOut, "invalid TLS min version") {
			t.Fatalf("invalid client TLS env code=%d stderr=%s", code, errOut)
		}
	})
}

func TestDeployTLSMinVersionYAMLAndHealthClient(t *testing.T) {
	clearDeployTLSEnv(t)

	t.Run("profile and server YAML render inbound, outbound, and agent TLS", func(t *testing.T) {
		opts := deployOptions{
			Target:                "root@frog.example.com",
			SSHPort:               22,
			TLS:                   "acme",
			BaseURL:               "https://frog.example.com",
			Email:                 "ops@example.com",
			TLSMinVersion:         "1.3",
			TLSOutboundMinVersion: "1.2",
		}
		profile := buildDeployProfile(opts, "amd64", false, "", true, false)
		if profile.TLSMinVersion != "1.3" || profile.TLSOutboundMinVersion != "1.2" || profile.AgentTLSMinVersion != "1.2" {
			t.Fatalf("profile TLS versions = inbound %q outbound %q agent %q", profile.TLSMinVersion, profile.TLSOutboundMinVersion, profile.AgentTLSMinVersion)
		}
		yamlText, err := renderDeployServerYAML(profile, strings.Repeat("ab", 32))
		if err != nil {
			t.Fatalf("render server yaml: %v", err)
		}
		var doc deployServerYAML
		if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
			t.Fatalf("parse server yaml: %v\n%s", err, yamlText)
		}
		if doc.Server.TLS == nil || doc.Server.TLS.Mode != "acme" || doc.Server.TLS.MinVersion != "1.3" || doc.Server.TLS.OutboundMinVersion != "1.2" {
			t.Fatalf("server tls = %+v", doc.Server.TLS)
		}
		agentYAML, err := renderDeployAgentYAML(profile)
		if err != nil {
			t.Fatalf("render agent yaml: %v", err)
		}
		var agentDoc deployAgentYAML
		if err := yaml.Unmarshal([]byte(agentYAML), &agentDoc); err != nil {
			t.Fatalf("parse agent yaml: %v\n%s", err, agentYAML)
		}
		if agentDoc.TLSMinVersion != "1.2" {
			t.Fatalf("agent tls_min_version = %q, want 1.2", agentDoc.TLSMinVersion)
		}
		if !agentDoc.EBPFEnabled {
			t.Fatalf("deploy did not enable eBPF by default:\n%s", agentYAML)
		}

		opts.TLSMinVersion = "1.3"
		opts.AgentTLSMinVersion = "1.2"
		profile = buildDeployProfile(opts, "amd64", false, "", true, false)
		if profile.AgentTLSMinVersion != "1.2" {
			t.Fatalf("explicit agent tls_min_version = %q, want 1.2", profile.AgentTLSMinVersion)
		}

		opts.TLSMinVersion = ""
		opts.AgentTLSMinVersion = ""
		profile = buildDeployProfile(opts, "amd64", false, "", true, false)
		if profile.TLSMinVersion != "1.2" || profile.TLSOutboundMinVersion != "1.2" || profile.AgentTLSMinVersion != "1.2" {
			t.Fatalf("default TLS versions = inbound %q outbound %q agent %q", profile.TLSMinVersion, profile.TLSOutboundMinVersion, profile.AgentTLSMinVersion)
		}
	})

	t.Run("mode off renders custom outbound min version cleanly", func(t *testing.T) {
		opts := deployOptions{
			Target:                "root@vps.example.com",
			SSHPort:               22,
			TLS:                   "none",
			BaseURL:               "http://vps.example.com",
			Email:                 "ops@example.com",
			TLSOutboundMinVersion: "1.3",
		}
		profile := buildDeployProfile(opts, "amd64", false, "", true, false)
		yamlText, err := renderDeployServerYAML(profile, strings.Repeat("ab", 32))
		if err != nil {
			t.Fatalf("render server yaml: %v", err)
		}
		for _, unwanted := range []string{"domains:", "email:", "cache_dir:", "http_listen_addr:"} {
			if strings.Contains(yamlText, unwanted) {
				t.Fatalf("mode off TLS section unexpectedly contains %q:\n%s", unwanted, yamlText)
			}
		}
		var doc deployServerYAML
		if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
			t.Fatalf("parse server yaml: %v\n%s", err, yamlText)
		}
		if doc.Server.TLS == nil || doc.Server.TLS.Mode != "off" || doc.Server.TLS.MinVersion != "1.2" || doc.Server.TLS.OutboundMinVersion != "1.3" {
			t.Fatalf("server tls = %+v", doc.Server.TLS)
		}

		defaults := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com"}
		defaultProfile := buildDeployProfile(defaults, "amd64", false, "", true, false)
		defaultYAML, err := renderDeployServerYAML(defaultProfile, strings.Repeat("ab", 32))
		if err != nil {
			t.Fatalf("render default server yaml: %v", err)
		}
		var defaultDoc deployServerYAML
		if err := yaml.Unmarshal([]byte(defaultYAML), &defaultDoc); err != nil {
			t.Fatalf("parse default server yaml: %v", err)
		}
		if defaultDoc.Server.TLS != nil {
			t.Fatalf("default mode off tls section = %+v, want nil", defaultDoc.Server.TLS)
		}
	})

	t.Run("validation rejects malformed TLS versions", func(t *testing.T) {
		base := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com"}
		for _, tc := range []struct {
			name string
			set  func(*deployOptions)
		}{
			{"inbound", func(o *deployOptions) { o.TLSMinVersion = "1.1" }},
			{"outbound", func(o *deployOptions) { o.TLSOutboundMinVersion = "1.0" }},
			{"agent", func(o *deployOptions) { o.AgentTLSMinVersion = "TLS1.3" }},
		} {
			opts := base
			tc.set(&opts)
			if err := validateDeployOptions(opts); err == nil {
				t.Fatalf("%s: validateDeployOptions accepted invalid TLS version", tc.name)
			}
		}
	})

	t.Run("runDeploy uploads propagated server and agent YAML", func(t *testing.T) {
		runner := &mockDeployRunner{
			probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_BINARY_TLS_MIN=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		opts := deployOptions{
			Target:                "root@vps.example.com",
			SSHPort:               22,
			TLS:                   "none",
			BaseURL:               "https://vps.example.com",
			Email:                 "ops@example.com",
			InstallAgent:          true,
			SkipAgentMirror:       true,
			TLSMinVersion:         "1.3",
			TLSOutboundMinVersion: "1.2",
			AgentTLSMinVersion:    "1.2",
		}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		serverYAML := string(runner.scpFiles["server.yaml"])
		var serverDoc deployServerYAML
		if err := yaml.Unmarshal([]byte(serverYAML), &serverDoc); err != nil {
			t.Fatalf("parse uploaded server yaml: %v\n%s", err, serverYAML)
		}
		if serverDoc.Server.TLS == nil || serverDoc.Server.TLS.MinVersion != "1.3" || serverDoc.Server.TLS.OutboundMinVersion != "1.2" {
			t.Fatalf("uploaded server tls = %+v", serverDoc.Server.TLS)
		}
		agentYAML := string(runner.scpFiles["agent.yaml"])
		var agentDoc deployAgentYAML
		if err := yaml.Unmarshal([]byte(agentYAML), &agentDoc); err != nil {
			t.Fatalf("parse uploaded agent yaml: %v\n%s", err, agentYAML)
		}
		if agentDoc.TLSMinVersion != "1.2" {
			t.Fatalf("uploaded agent tls_min_version = %q, want 1.2", agentDoc.TLSMinVersion)
		}
	})

	t.Run("nil health dependency uses deploy client TLS min version", func(t *testing.T) {
		srv := startVersionLockedTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
		newRunner := func() *mockDeployRunner {
			return &mockDeployRunner{
				probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n",
			}
		}
		baseOpts := deployOptions{
			Target:          "root@vps.example.com",
			SSHPort:         22,
			TLS:             "none",
			BaseURL:         srv.URL,
			Listen:          "0.0.0.0:8080",
			Email:           "ops@example.com",
			SkipAgentMirror: true,
		}

		deps13, _ := baseDeployDeps(t, newRunner())
		deps13.Health = nil
		opts13 := baseOpts
		opts13.ClientTLSMinVersion = tls.VersionTLS13
		var out13, err13 bytes.Buffer
		if code := runDeploy(context.Background(), opts13, deps13, &out13, &err13); code != 1 {
			t.Fatalf("TLS 1.3 health client exit = %d, want 1 (stderr=%s)", code, err13.String())
		}
		if !strings.Contains(err13.String(), "protocol version") {
			t.Fatalf("TLS 1.3 health client stderr missing protocol version error: %s", err13.String())
		}

		deps12, _ := baseDeployDeps(t, newRunner())
		deps12.Health = nil
		opts12 := baseOpts
		opts12.ClientTLSMinVersion = tls.VersionTLS12
		var out12, err12 bytes.Buffer
		if code := runDeploy(context.Background(), opts12, deps12, &out12, &err12); code != 1 {
			t.Fatalf("TLS 1.2 health client exit = %d, want 1 (stderr=%s)", code, err12.String())
		}
		if strings.Contains(err12.String(), "protocol version") || !strings.Contains(err12.String(), "certificate") {
			t.Fatalf("TLS 1.2 health client stderr = %s, want certificate verification error", err12.String())
		}
	})
}

func TestDeployExternalTLSTerminationNote(t *testing.T) {
	h := newOnboardingHarness(t)
	clearDeployTLSEnv(t)
	tc := []struct {
		mode string
		want string
	}{
		{"caddy", "Caddy manages external HTTPS TLS termination independently while the VulnFrog server listens on plaintext HTTP on loopback (127.0.0.1:8080); server.tls.min_version is inactive behind Caddy"},
		{"tailscale", "Tailscale manages external HTTPS TLS termination independently while the VulnFrog server listens on plaintext HTTP on loopback (127.0.0.1:8080); server.tls.min_version is inactive behind Tailscale"},
	}
	for _, item := range tc {
		t.Run(item.mode, func(t *testing.T) {
			code, out, errOut := h.run("setup", "--deploy", "root@vps.example.com", "--tls", item.mode, "--dry-run")
			if code != 0 {
				t.Fatalf("setup --deploy --dry-run exit = %d, stderr=%s", code, errOut)
			}
			if !strings.Contains(out, item.want) {
				t.Fatalf("dry-run output missing %q:\n%s", item.want, out)
			}
			var summary bytes.Buffer
			printDeploySummary(&summary, deployResult{BaseURL: "https://vps.example.com", TLSMode: item.mode}, false, false, "/tmp/config.yaml")
			if !strings.Contains(summary.String(), item.want) {
				t.Fatalf("deploy summary missing %q:\n%s", item.want, summary.String())
			}
		})
	}
}

func TestDeployValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts deployOptions
	}{
		{"option injection", deployOptions{Target: "-oProxyCommand=foo@host"}},
		{"semicolon", deployOptions{Target: "user@host;id"}},
		{"subshell", deployOptions{Target: "user@host $(whoami)"}},
		{"backtick", deployOptions{Target: "user@host`id`"}},
		{"whitespace", deployOptions{Target: "user@ho st"}},
		{"missing at", deployOptions{Target: "userhost"}},
		{"empty user", deployOptions{Target: "@host"}},
		{"empty host", deployOptions{Target: "user@"}},
		{"host leading dash", deployOptions{Target: "user@-host"}},
		{"port too high", deployOptions{Target: "user@host", SSHPort: 70000}},
		{"port negative", deployOptions{Target: "user@host", SSHPort: -1}},
		{"invalid tls", deployOptions{Target: "user@host", SSHPort: 22, TLS: "bogus"}},
		{"acme requires base url", deployOptions{Target: "user@host", SSHPort: 22, TLS: "acme"}},
		{"acme ip literal", deployOptions{Target: "user@host", SSHPort: 22, TLS: "acme", BaseURL: "https://1.2.3.4"}},
		{"acme localhost", deployOptions{Target: "user@host", SSHPort: 22, TLS: "acme", BaseURL: "https://localhost"}},
		{"acme no dot", deployOptions{Target: "user@host", SSHPort: 22, TLS: "acme", BaseURL: "https://vps"}},
		{"acme wildcard", deployOptions{Target: "user@host", SSHPort: 22, TLS: "acme", BaseURL: "https://*.example.com"}},
		{"acme http", deployOptions{Target: "user@host", SSHPort: 22, TLS: "acme", BaseURL: "http://frog.example.com"}},
		{"identity leading dash", deployOptions{Target: "user@host", SSHPort: 22, SSHIdentity: "-oProxyCommand=x"}},
		{"bad email", deployOptions{Target: "user@host", SSHPort: 22, Email: "a b@example.com"}},
		{"listen missing port", deployOptions{Target: "user@host", SSHPort: 22, Listen: "127.0.0.1"}},
		{"listen port zero", deployOptions{Target: "user@host", SSHPort: 22, Listen: "127.0.0.1:0"}},
		{"listen port too high", deployOptions{Target: "user@host", SSHPort: 22, Listen: "127.0.0.1:70000"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.opts.SSHPort == 0 {
				tt.opts.SSHPort = 22
			}
			runner := &mockDeployRunner{}
			deps, _ := baseDeployDeps(t, runner)
			var out, errOut bytes.Buffer
			code := runDeploy(context.Background(), tt.opts, deps, &out, &errOut)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%s)", code, errOut.String())
			}
			if calls := runner.snapshot(); len(calls) != 0 {
				t.Fatalf("validation ran %d remote commands", len(calls))
			}
		})
	}
}

func TestDeployFreshOrderAndCredentials(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=x86_64\nVF_TAILSCALE=0\nVF_BINARY=0\nVF_DB=0\n",
		initOut: "api key created\n  key:      vfk_testkey123\n",
	}
	deps, configPath := baseDeployDeps(t, runner)

	var out, errOut bytes.Buffer
	opts := deployOptions{
		Target:           "root@vps.example.com",
		SSHPort:          22,
		TLS:              "none",
		BaseURL:          "http://vps.example.com",
		Email:            "ops@example.com",
		LogRetentionDays: 30,
	}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}

	calls := runner.snapshot()
	order := []struct {
		label string
		index int
	}{
		{"probe", deployFindText(calls, "VF_OS=")},
		{"stage", deployFindText(calls, "install -d -m 0700")},
		{"install binary", deployFindText(calls, "install.sh | sudo sh")},
		{"upload config", deployFindSCP(calls, "server.yaml")},
		{"upload unit", deployFindSCP(calls, "vulnfrog-server.service")},
		{"install config", deployFindText(calls, "install -o root -g vulnfrog -m 0640")},
		{"init", deployFindText(calls, "server init")},
		{"systemctl", deployFindText(calls, "systemctl")},
	}
	last := -1
	for _, step := range order {
		if step.index < 0 {
			t.Fatalf("missing %s step\ncalls: %+v", step.label, calls)
		}
		if step.index <= last {
			t.Fatalf("%s step ran out of order (index %d after %d)", step.label, step.index, last)
		}
		last = step.index
	}

	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("saved config: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("config mode = %04o, want 0600", got)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), "server_url: http://vps.example.com") || !strings.Contains(string(data), "api_key: vfk_testkey123") {
		t.Fatalf("config missing credentials:\n%s", data)
	}
	for _, want := range []string{"vulnfrog doctor", "vulnfrog mcp-config --write", "http://vps.example.com/mcp"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing %q:\n%s", want, out.String())
		}
	}
}

func TestDeployPreservesSavedTLSMinVersion(t *testing.T) {
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=0\nVF_DB=0\n",
		initOut: "api key created\n  key:      vfk_deploy_tls13\n",
	}
	deps, configPath := baseDeployDeps(t, runner)
	clearDeployTLSEnv(t)
	if err := saveConfigFile(configPath, CLIConfig{
		ServerURL:     "https://old.example.com",
		APIKey:        "old-key",
		TLSMinVersion: "1.3",
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	var out, errOut bytes.Buffer
	opts := deployOptions{
		Target:  "root@vps.example.com",
		SSHPort: 22,
		TLS:     "none",
		BaseURL: "http://vps.example.com",
		Email:   "ops@example.com",
	}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	saved, err := loadConfigFile(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.TLSMinVersion != "1.3" {
		t.Fatalf("saved tls_min_version = %q, want preserved 1.3", saved.TLSMinVersion)
	}
	if saved.APIKey != "vfk_deploy_tls13" || saved.ServerURL != "http://vps.example.com" {
		t.Fatalf("saved deploy credentials = %+v", saved)
	}
}

func TestDeployDryRunDeferredPairingIncludesConfig(t *testing.T) {
	clearDeployTLSEnv(t)
	cases := []struct {
		name string
		opts deployOptions
		want string
	}{
		{
			name: "caddy",
			opts: deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "caddy", BaseURL: "https://frog.example.com", Email: "ops@example.com", InstallAgent: true, DryRun: true},
			want: "vulnfrog-agent pair --config /etc/vulnfrog/agent.yaml --server https://frog.example.com",
		},
		{
			name: "loopback",
			opts: deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://127.0.0.1:8080", Email: "ops@example.com", InstallAgent: true, DryRun: true},
			want: "vulnfrog-agent pair --config /etc/vulnfrog/agent.yaml --server http://127.0.0.1:8080",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockDeployRunner{}
			deps, _ := baseDeployDeps(t, runner)
			deps.SaveConfig = func(string, CLIConfig) error {
				t.Fatal("dry-run wrote CLI credentials")
				return nil
			}
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), tc.opts, deps, &out, &errOut); code != 0 {
				t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
			}
			requireContains(t, out.String(), tc.want)
			requireContains(t, out.String(), "tls_min_version=1.2")
		})
	}
}

func TestDeployIdempotentSkipsInit(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=aarch64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
		initOut: "key: vfk_shouldnotbeused\n",
	}
	deps, configPath := baseDeployDeps(t, runner)

	var out, errOut bytes.Buffer
	opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com"}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}

	calls := runner.snapshot()
	if idx := deployFindText(calls, "server init"); idx >= 0 {
		t.Fatalf("server init ran on an initialized database (call %d)", idx)
	}
	if idx := deployFindText(calls, "install.sh | sudo sh"); idx >= 0 {
		t.Fatalf("binary install ran when %s already exists", deployRemoteBinary)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("config file should not be written on re-deploy (err=%v)", err)
	}
	if want := "vulnfrog login http://vps.example.com"; !strings.Contains(out.String(), want) {
		t.Fatalf("output missing %q:\n%s", want, out.String())
	}
}

func TestDeployRenderACME(t *testing.T) {
	t.Parallel()
	opts := deployOptions{
		Target:  "root@frog.example.com",
		SSHPort: 22,
		TLS:     "acme",
		BaseURL: "https://frog.example.com",
		Email:   "ops@example.com",
	}
	profile := buildDeployProfile(opts, "amd64", false, "", true, false)
	yamlText, err := renderDeployServerYAML(profile, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("render server yaml: %v", err)
	}
	var doc deployServerYAML
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		t.Fatalf("parse server yaml: %v\n%s", err, yamlText)
	}
	server := doc.Server
	if server.ListenAddr != ":443" {
		t.Fatalf("listen_addr = %q, want :443", server.ListenAddr)
	}
	if !server.CookieSecure {
		t.Fatal("cookie_secure = false, want true")
	}
	if server.TLS == nil {
		t.Fatalf("server.tls section missing:\n%s", yamlText)
	}
	if server.TLS.Mode != "acme" || server.TLS.CacheDir != deployRemoteACMEDir || server.TLS.HTTPListenAddr != ":80" {
		t.Fatalf("unexpected tls section: %+v", *server.TLS)
	}
	if server.TLS.Email != "ops@example.com" {
		t.Fatalf("tls email = %q", server.TLS.Email)
	}
	if len(server.TLS.Domains) != 1 || server.TLS.Domains[0] != "frog.example.com" {
		t.Fatalf("tls domains = %v", server.TLS.Domains)
	}

	unit := renderDeployServiceUnit(profile)
	for _, want := range []string{
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"ReadWritePaths=/var/lib/vulnfrog /var/lib/vulnfrog/acme-certs",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}
}

func TestDeployTailscaleAutoDetection(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=arm64\nVF_TAILSCALE=1\nVF_TAILSCALE_DNS=vps.tailnet.ts.net.\nVF_BINARY=1\nVF_DB=0\n",
		initOut: "api key created\n  key:      vfk_tailscale\n",
	}
	deps, configPath := baseDeployDeps(t, runner)

	var out, errOut bytes.Buffer
	opts := deployOptions{Target: "root@vps", SSHPort: 22, Email: "ops@example.com"}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	calls := runner.snapshot()
	if idx := deployFindText(calls, "tailscale serve --bg 8080"); idx < 0 {
		t.Fatalf("missing tailscale serve step\ncalls: %+v", calls)
	}
	if !strings.Contains(out.String(), "https://vps.tailnet.ts.net") {
		t.Fatalf("output missing derived base URL:\n%s", out.String())
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), "server_url: https://vps.tailnet.ts.net") {
		t.Fatalf("config missing derived base URL:\n%s", data)
	}
}

func TestDeployDryRunPlan(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		opts    deployOptions
		want    []string
		notWant []string
	}{
		{
			name: "acme",
			opts: deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", DryRun: true},
			want: []string{
				"ssh -p 22 -o BatchMode=yes",
				"scp -P 22 -o BatchMode=yes",
				"root@vps.example.com",
				"AmbientCapabilities=CAP_NET_BIND_SERVICE",
				"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
				"server init",
				"systemctl",
				"GET https://frog.example.com/api/v1/health",
				"vulnfrog mcp-config --write",
			},
			notWant: []string{"tailscale serve"},
		},
		{
			name: "tailscale",
			opts: deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "tailscale", DryRun: true},
			want: []string{
				"tailscale serve --bg 8080",
				"GET http://vps.example.com:8080/api/v1/health",
			},
		},
		{
			name: "caddy",
			opts: deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "caddy", DryRun: true},
			want: []string{
				"upload Caddyfile",
				"/etc/vulnfrog/Caddyfile",
				"sudo caddy run --config /etc/vulnfrog/Caddyfile",
				"caddy reverse-proxy --from https://vps.example.com",
				"https://vps.example.com",
				"127.0.0.1:8080/api/v1/health",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runner := &mockDeployRunner{}
			deps, configPath := baseDeployDeps(t, runner)
			deps.SaveConfig = func(string, CLIConfig) error {
				t.Fatal("dry-run wrote CLI credentials")
				return nil
			}
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), tt.opts, deps, &out, &errOut); code != 0 {
				t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
			}
			if calls := runner.snapshot(); len(calls) != 0 {
				t.Fatalf("dry-run executed %d runner commands: %+v", len(calls), calls)
			}
			if _, err := os.Stat(configPath); !os.IsNotExist(err) {
				t.Fatalf("dry-run wrote a config file (err=%v)", err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("dry-run plan missing %q:\n%s", want, out.String())
				}
			}
			for _, notWant := range tt.notWant {
				if strings.Contains(out.String(), notWant) && notWant != "" {
					t.Fatalf("dry-run plan unexpectedly contains %q:\n%s", notWant, out.String())
				}
			}
		})
	}
}

func TestDeployLoopbackHealthCheckOverSSH(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
	}
	deps, _ := baseDeployDeps(t, runner)
	deps.Health = &http.Client{Transport: deployErrorTransport{}}

	var out, errOut bytes.Buffer
	opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com:8080", Email: "ops@example.com"}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}

	calls := runner.snapshot()
	idx := deployFindText(calls, "127.0.0.1:8080/api/v1/health")
	if idx < 0 {
		t.Fatalf("missing remote loopback health check\ncalls: %+v", calls)
	}
	if calls[idx].Name != "ssh" {
		t.Fatalf("loopback health check ran via %q, want ssh", calls[idx].Name)
	}
	if text := deployCallText(calls[idx]); !strings.Contains(text, "curl -g -sS") || !strings.Contains(text, "%{http_code}") {
		t.Fatalf("loopback health check missing status probe: %s", text)
	}
}

func TestDeployCaddyUploadsConfigAndGuidance(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
	}
	deps, _ := baseDeployDeps(t, runner)

	var out, errOut bytes.Buffer
	opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "caddy", Email: "ops@example.com"}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}

	calls := runner.snapshot()
	if idx := deployFindSCP(calls, "Caddyfile"); idx < 0 {
		t.Fatalf("missing Caddyfile upload\ncalls: %+v", calls)
	}
	idx := deployFindText(calls, "/etc/vulnfrog/Caddyfile")
	if idx < 0 {
		t.Fatalf("missing Caddyfile install\ncalls: %+v", calls)
	}
	installText := deployCallText(calls[idx])
	if !strings.Contains(installText, "-m 0644") || !strings.Contains(installText, "-o root -g root") {
		t.Fatalf("Caddyfile install has wrong ownership/mode: %s", installText)
	}
	for _, want := range []string{"sudo caddy run --config /etc/vulnfrog/Caddyfile", "caddy reverse-proxy --from https://vps.example.com"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing caddy guidance %q:\n%s", want, out.String())
		}
	}
}

func TestDeployPostInitFailureKeepsCredentials(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\n",
		initOut: "created admin ops@example.com\n  password: s3cretpass\n\napi key created\n  key:      vfk_bootstrap\n",
	}
	deps, configPath := baseDeployDeps(t, runner)
	deps.Health = &http.Client{Transport: deployStubTransport{status: http.StatusInternalServerError}}

	var out, errOut bytes.Buffer
	opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com", Listen: "0.0.0.0:8080"}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code == 0 {
		t.Fatalf("runDeploy succeeded despite failing health check\nout=%s", out.String())
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("minted API key was not saved: %v", err)
	}
	if !strings.Contains(string(data), "api_key: vfk_bootstrap") {
		t.Fatalf("saved config missing minted key:\n%s", data)
	}
	if !strings.Contains(out.String(), "password: s3cretpass") {
		t.Fatalf("generated admin password was not printed:\n%s", out.String())
	}
	if !strings.Contains(errOut.String(), "vfk_bootstrap") {
		t.Fatalf("recovery note missing minted key:\n%s", errOut.String())
	}
	if !strings.Contains(errOut.String(), "vulnfrog login --url http://vps.example.com --key vfk_bootstrap") {
		t.Fatalf("recovery note missing login command:\n%s", errOut.String())
	}
}

func TestSetupDeployFlagValidation(t *testing.T) {
	h := newOnboardingHarness(t)

	code, out, errOut := h.run("setup", "--deploy", "root@vps.example.com", "--dry-run", "--tls", "none", "--base-url", "http://vps.example.com")
	if code != 0 {
		t.Fatalf("setup --deploy --dry-run exit = %d, stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "dry run") || !strings.Contains(out, "vulnfrog mcp-config --write") {
		t.Fatalf("dry-run output unexpected:\n%s", out)
	}

	bad := [][]string{
		{"setup", "--deploy", "root@vps.example.com", "--tls", "bogus"},
		{"setup", "--deploy", "user@host;id", "--dry-run"},
		{"setup", "--deploy", "user@host $(whoami)", "--dry-run"},
		{"setup", "--deploy", "root@vps.example.com", "--dry-run", "--tls", "acme", "--base-url", "https://1.2.3.4"},
		{"setup", "--deploy", "root@vps.example.com", "--dry-run", "--listen", "127.0.0.1"},
		{"setup", "--deploy", "root@vps.example.com", "--dry-run", "--listen", "127.0.0.1:70000"},
		{"setup", "--dry-run"},
	}
	for _, args := range bad {
		code, _, _ := h.run(args...)
		if code != 2 {
			t.Fatalf("%v exit = %d, want 2", args, code)
		}
	}

	code, _, _ = h.run("setup", "--skip-agent-mirror")
	if code != 2 {
		t.Fatalf("setup --skip-agent-mirror without --deploy exit = %d, want 2", code)
	}
}

type failingAgentMirrorRunner struct {
	mockDeployRunner
}

func (f *failingAgentMirrorRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	text := name + " " + strings.Join(args, " ")
	if name == "ssh" && strings.Contains(text, "flock -x") && strings.Contains(text, "SHA256SUMS") {
		f.mu.Lock()
		f.calls = append(f.calls, deployCall{Name: name, Args: append([]string(nil), args...)})
		f.mu.Unlock()
		return "", "curl: (6) Could not resolve host: github.com", errors.New("exit status 6")
	}
	return f.mockDeployRunner.Run(ctx, name, args...)
}

func TestDeployAgentBinMirrorLocalUploadAndYAML(t *testing.T) {
	t.Parallel()
	opts := deployOptions{
		Target:  "root@vps.example.com",
		SSHPort: 22,
		TLS:     "none",
		BaseURL: "http://vps.example.com",
		Email:   "ops@example.com",
	}
	profile := buildDeployProfile(opts, "amd64", false, "", true, false)
	yamlText, err := renderDeployServerYAML(profile, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("render server yaml: %v", err)
	}
	var doc deployServerYAML
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		t.Fatalf("parse server yaml: %v", err)
	}
	if doc.Server.AgentBinaryDir != deployRemoteAgentBinDir {
		t.Fatalf("agent_binary_dir = %q, want %q", doc.Server.AgentBinaryDir, deployRemoteAgentBinDir)
	}

	binDir := t.TempDir()
	amd64Path := filepath.Join(binDir, "vulnfrog-agent-linux-amd64")
	arm64Path := filepath.Join(binDir, "vulnfrog-agent-linux-arm64")
	if err := os.WriteFile(amd64Path, []byte("amd64-elf"), 0o755); err != nil {
		t.Fatalf("write amd64 fixture: %v", err)
	}
	if err := os.WriteFile(arm64Path, []byte("arm64-elf"), 0o755); err != nil {
		t.Fatalf("write arm64 fixture: %v", err)
	}

	runner := &mockDeployRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
	}
	deps, _ := baseDeployDeps(t, runner)
	deps.LocalAgentBinaries = func() map[string]string {
		return map[string]string{
			"vulnfrog-agent-linux-amd64": amd64Path,
			"vulnfrog-agent-linux-arm64": arm64Path,
		}
	}

	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}

	calls := runner.snapshot()
	if deployFindSCP(calls, "vulnfrog-agent-linux-amd64") < 0 {
		t.Fatalf("missing amd64 agent upload\ncalls: %+v", calls)
	}
	if deployFindSCP(calls, "vulnfrog-agent-linux-arm64") < 0 {
		t.Fatalf("missing arm64 agent upload\ncalls: %+v", calls)
	}
	if deployFindSCP(calls, "SHA256SUMS") < 0 {
		t.Fatalf("missing SHA256SUMS upload\ncalls: %+v", calls)
	}
	if deployFindText(calls, "sudo install -d -o root -g vulnfrog -m 0750 /var/lib/vulnfrog/agent-bin") < 0 {
		t.Fatalf("missing agent-bin directory creation with root:vulnfrog 0750\ncalls: %+v", calls)
	}
	installIdx := deployFindText(calls, "for asset in vulnfrog-agent-linux-amd64 vulnfrog-agent-linux-arm64; do install -o root -g vulnfrog -m 0644")
	if installIdx < 0 {
		t.Fatalf("missing agent-bin install step\ncalls: %+v", calls)
	}
	installScript := deployCallText(calls[installIdx])
	for _, want := range []string{
		"flock -x 9", "/var/lib/vulnfrog/agent-bin/mirror.lock", "command -v flock",
		`test ! -L "$mirror_dir"`, `test ! -L "$lock_file"`,
		`install -d -o root -g vulnfrog -m 0750 "$mirror_dir"`,
		`install -o root -g vulnfrog -m 0644 "$stage_dir/SHA256SUMS" "$mirror_dir/SHA256SUMS"`,
		`rm -f "$mirror_dir/current.json" "$mirror_dir/SHA256SUMS.sig" "$mirror_dir/SHA256SUMS.sigstore.json"`,
	} {
		if !strings.Contains(installScript, want) {
			t.Fatalf("local agent mirror install script missing %q:\n%s", want, installScript)
		}
	}
	wantSums := fmt.Sprintf("%x  vulnfrog-agent-linux-amd64\n%x  vulnfrog-agent-linux-arm64\n",
		sha256.Sum256([]byte("amd64-elf")), sha256.Sum256([]byte("arm64-elf")))
	if got := string(runner.scpFiles["SHA256SUMS"]); got != wantSums {
		t.Fatalf("uploaded SHA256SUMS = %q, want %q", got, wantSums)
	}
}

func TestDeployAgentBinMirrorRemoteFallbackNonFatalAndSkip(t *testing.T) {
	t.Parallel()
	t.Run("unrecognized local keys fall through to GitHub fallback", func(t *testing.T) {
		t.Parallel()
		runner := &mockDeployRunner{
			probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.LocalAgentBinaries = func() map[string]string {
			return map[string]string{"unexpected-asset": "/nonexistent"}
		}
		var out, errOut bytes.Buffer
		opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com"}
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		calls := runner.snapshot()
		fallbackIdx := deployFindText(calls, "verify.sums")
		if fallbackIdx < 0 {
			t.Fatalf("expected fallback to GitHub Releases when no recognized local agent assets exist")
		}
		fallbackScript := deployCallText(calls[fallbackIdx])
		for _, want := range []string{
			"flock -x", "/var/lib/vulnfrog/agent-bin/mirror.lock", "command -v flock",
			`-o SHA256SUMS`, ">> verify.sums", "SHA256SUMS.sigstore.json", "SHA256SUMS.sig",
			`rm -f "$mirror_dir/current.json"`, `rm -f "$mirror_dir/SHA256SUMS.sig"`, `rm -f "$mirror_dir/SHA256SUMS.sigstore.json"`,
		} {
			if !strings.Contains(fallbackScript, want) {
				t.Fatalf("GitHub mirror fallback script missing %q:\n%s", want, fallbackScript)
			}
		}
		if strings.Contains(fallbackScript, ">> SHA256SUMS") {
			t.Fatalf("GitHub mirror fallback rewrote raw SHA256SUMS:\n%s", fallbackScript)
		}
	})

	t.Run("remote mirror failure warns without failing deploy", func(t *testing.T) {
		t.Parallel()
		runner := &failingAgentMirrorRunner{
			mockDeployRunner: mockDeployRunner{
				probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
			},
		}
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com"}
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy failed on offline agent mirror: code=%d stderr=%s", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "warning: could not mirror agent binaries") {
			t.Fatalf("expected non-fatal warning on stderr, got: %q", errOut.String())
		}
	})

	t.Run("skip-agent-mirror suppresses mirror in live and dry-run", func(t *testing.T) {
		t.Parallel()
		runner := &mockDeployRunner{
			probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.LocalAgentBinaries = func() map[string]string {
			return map[string]string{"vulnfrog-agent-linux-amd64": "/tmp/should-not-upload"}
		}
		opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com", SkipAgentMirror: true}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		calls := runner.snapshot()
		if deployFindText(calls, "release.sums") >= 0 || deployFindSCP(calls, "vulnfrog-agent-linux-amd64") >= 0 {
			t.Fatalf("agent mirror ran despite --skip-agent-mirror")
		}

		opts.DryRun = true
		out.Reset()
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("dry-run exit = %d", code)
		}
		if !strings.Contains(out.String(), "skipped (--skip-agent-mirror)") {
			t.Fatalf("dry-run output missing skip note:\n%s", out.String())
		}
	})

	t.Run("partial local upload preserves untouched architecture checksum", func(t *testing.T) {
		t.Parallel()
		binDir := t.TempDir()
		amd64Path := filepath.Join(binDir, "vulnfrog-agent-linux-amd64")
		if err := os.WriteFile(amd64Path, []byte("amd64-elf"), 0o755); err != nil {
			t.Fatalf("write amd64 fixture: %v", err)
		}
		runner := &mockDeployRunner{
			probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.LocalAgentBinaries = func() map[string]string {
			return map[string]string{"vulnfrog-agent-linux-amd64": amd64Path}
		}
		opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com"}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		calls := runner.snapshot()
		idx := deployFindText(calls, "for asset in vulnfrog-agent-linux-amd64; do install -o root -g vulnfrog -m 0644")
		if idx < 0 {
			t.Fatalf("missing partial agent-bin install step\ncalls: %+v", calls)
		}
		installCmd := strings.Join(calls[idx].Args, " ")
		if !strings.Contains(installCmd, "for asset in vulnfrog-agent-linux-arm64;") || !strings.Contains(installCmd, `"$src_dir/SHA256SUMS"`) || !strings.Contains(installCmd, `>> "$stage_dir/final.SHA256SUMS"`) {
			t.Fatalf("partial install missing checksum preservation for untouched arm64 binary:\n%s", installCmd)
		}
		if strings.Index(installCmd, "flock -x 9") > strings.Index(installCmd, "current.json") {
			t.Fatalf("partial install reads current.json before acquiring mirror.lock:\n%s", installCmd)
		}
	})
}

type deployRouteTransport struct {
	mu       sync.Mutex
	requests []string
	handler  func(method, path, auth string, body []byte) (int, string)
}

func (t *deployRouteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body.Close()
	}
	t.mu.Lock()
	t.requests = append(t.requests, req.Method+" "+req.URL.Path)
	t.mu.Unlock()
	status, respBody := http.StatusOK, `{}`
	if t.handler != nil {
		status, respBody = t.handler(req.Method, req.URL.Path, req.Header.Get("Authorization"), body)
	}
	if respBody == "" {
		respBody = "{}"
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(respBody)),
		Request:    req,
	}, nil
}

func (t *deployRouteTransport) requestSnapshot() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.requests...)
}

func TestDeployVpsWebValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts deployOptions
	}{
		{"tls none", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "none", BaseURL: "https://frog.example.com"}},
		{"http base url", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme", BaseURL: "http://frog.example.com"}},
		{"ip literal", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme", BaseURL: "https://1.2.3.4"}},
		{"localhost", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme", BaseURL: "https://localhost"}},
		{"wildcard", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme", BaseURL: "https://*.example.com"}},
		{"missing base url", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme"}},
		{"tailscale http base url", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "tailscale", BaseURL: "http://vps.tailnet.ts.net"}},
		{"unknown profile", deployOptions{Target: "root@vps.example.com", Profile: "bogus", TLS: "none", BaseURL: "http://vps.example.com"}},
		{"invalid alert severity", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", AlertSeverity: "info"}},
		{"negative retention", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", LogRetentionDays: -1}},
		{"install and skip agent", deployOptions{Target: "root@vps.example.com", Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", InstallAgent: true, SkipAgentInstall: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := tt.opts
			opts.SSHPort = 22
			runner := &mockDeployRunner{}
			deps, _ := baseDeployDeps(t, runner)
			var out, errOut bytes.Buffer
			code := runDeploy(context.Background(), opts, deps, &out, &errOut)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%s)", code, errOut.String())
			}
			if calls := runner.snapshot(); len(calls) != 0 {
				t.Fatalf("validation ran %d remote commands", len(calls))
			}
		})
	}
}

func TestSetupDeployVpsWebFlagValidationAndHandoff(t *testing.T) {
	h := newOnboardingHarness(t)
	bad := [][]string{
		{"setup", "--deploy", "root@frog.example.com", "--profile", "bogus", "--dry-run", "--base-url", "https://frog.example.com"},
		{"setup", "--profile", "vps-web", "--dry-run", "--base-url", "https://frog.example.com"},
		{"setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--dry-run", "--install-agent", "--skip-agent-install"},
		{"setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--dry-run", "--tls", "none"},
		{"setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--dry-run", "--alert-severity", "bogus"},
		{"setup", "--install-agent"},
		{"setup", "--skip-agent-install"},
	}
	for _, args := range bad {
		code, _, _ := h.run(args...)
		if code != 2 {
			t.Fatalf("%v exit = %d, want 2", args, code)
		}
	}

	code, out, errOut := h.run("setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--alert-severity", "critical", "--dry-run")
	if code != 0 {
		t.Fatalf("vps-web dry-run exit = %d, stderr=%s", code, errOut)
	}
	for _, want := range []string{"profile: vps-web", "alert severity: critical", "tls: acme", "log retention: 30 days (parquet)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("vps-web dry-run missing %q:\n%s", want, out)
		}
	}
}

func TestDeployVpsWebServerYAML(t *testing.T) {
	t.Parallel()
	opts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		TLS:              "acme",
		Profile:          "vps-web",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		AlertSeverity:    "high",
		LogRetentionDays: 14,
	}
	profile := buildDeployProfile(opts, "amd64", false, "", true, false)
	secret := strings.Repeat("ab", 32)
	yamlText, err := renderDeployServerYAML(profile, secret)
	if err != nil {
		t.Fatalf("render server yaml: %v", err)
	}
	for _, want := range []string{"allow_http_bootstrap: false", "cookie_secure: true", "driver: parquet", "retention_days: 14"} {
		if !strings.Contains(yamlText, want) {
			t.Fatalf("server yaml missing %q:\n%s", want, yamlText)
		}
	}
	var doc deployServerYAML
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		t.Fatalf("parse server yaml: %v", err)
	}
	if doc.Server.AllowHTTPBootstrap == nil || *doc.Server.AllowHTTPBootstrap {
		t.Fatalf("allow_http_bootstrap = %v, want false", doc.Server.AllowHTTPBootstrap)
	}
	if !doc.Server.CookieSecure {
		t.Fatal("cookie_secure = false, want true")
	}
	if doc.Server.LogStore.Driver != "parquet" || doc.Server.LogStore.RetentionDays != 14 {
		t.Fatalf("log_store = %+v", doc.Server.LogStore)
	}
	if doc.Server.TLS == nil || doc.Server.TLS.Mode != "acme" || doc.Server.TLS.Domains[0] != "frog.example.com" {
		t.Fatalf("tls section = %+v", doc.Server.TLS)
	}
	if doc.Declarative == nil || len(doc.Declarative.Workspaces) != 1 {
		t.Fatalf("declarative = %+v", doc.Declarative)
	}
	ws := doc.Declarative.Workspaces[0]
	if ws.ID != models.DefaultWorkspaceID || ws.Name != "Default" || ws.Policy == nil || ws.Policy.DefaultAlertSeverity != "high" {
		t.Fatalf("declarative workspace = %+v", ws)
	}

	defaults := deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", Profile: "vps-web", BaseURL: "https://frog.example.com"}
	defaultProfile := buildDeployProfile(defaults, "amd64", false, "", true, false)
	if defaultProfile.Retention != 30 || defaultProfile.AlertSeverity != "high" || !defaultProfile.InstallAgent {
		t.Fatalf("vps-web defaults = retention %d severity %q installAgent %t", defaultProfile.Retention, defaultProfile.AlertSeverity, defaultProfile.InstallAgent)
	}

	legacy := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", AlertSeverity: "critical"}
	legacyProfile := buildDeployProfile(legacy, "amd64", false, "", true, false)
	legacyYAML, err := renderDeployServerYAML(legacyProfile, secret)
	if err != nil {
		t.Fatalf("render legacy yaml: %v", err)
	}
	var legacyDoc deployServerYAML
	if err := yaml.Unmarshal([]byte(legacyYAML), &legacyDoc); err != nil {
		t.Fatalf("parse legacy yaml: %v", err)
	}
	if legacyDoc.Server.AllowHTTPBootstrap != nil {
		t.Fatalf("legacy allow_http_bootstrap should be omitted, got %v", *legacyDoc.Server.AllowHTTPBootstrap)
	}
	if legacyDoc.Declarative == nil || len(legacyDoc.Declarative.Workspaces) != 1 || legacyDoc.Declarative.Workspaces[0].Policy.DefaultAlertSeverity != "critical" {
		t.Fatalf("legacy declarative severity lost: %+v", legacyDoc.Declarative)
	}
}

func TestDeployVpsWebFullFlow(t *testing.T) {
	t.Parallel()
	assertNoFirewall := func(t *testing.T, calls []deployCall) {
		t.Helper()
		for _, call := range calls {
			text := strings.ToLower(deployCallText(call))
			for _, forbidden := range []string{"ufw", "iptables", "nftables", "firewall-cmd", "firewalld"} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("deploy ran firewall command %q: %s", forbidden, deployCallText(call))
				}
			}
		}
	}

	t.Run("pending first snapshot", func(t *testing.T) {
		t.Parallel()
		runner := &mockDeployRunner{
			probe:     "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
			initOut:   "api key created\n  key:      vfk_vpskey\n",
			enrollOut: "Enrolled host hst_enrolled in workspace ws_default\n",
		}
		transport := &deployRouteTransport{}
		rawToken := "vfe_raw_secret_token_123"
		transport.handler = func(method, path, auth string, body []byte) (int, string) {
			switch {
			case method == http.MethodPost && path == "/api/v1/enrollment-tokens":
				if auth != "Bearer vfk_vpskey" {
					t.Errorf("enrollment auth = %q", auth)
				}
				var req map[string]any
				if err := json.Unmarshal(body, &req); err != nil {
					t.Errorf("enrollment body: %v", err)
				}
				if req["label"] != "vps-web-local-agent" || req["ttl_minutes"] != float64(15) {
					t.Errorf("enrollment request = %+v", req)
				}
				return http.StatusCreated, `{"raw_token":"` + rawToken + `"}`
			case method == http.MethodGet && path == "/api/v1/hosts/hst_enrolled":
				return http.StatusOK, `{"host":{"id":"hst_enrolled"},"latest_snapshot":null}`
			}
			return http.StatusOK, `{}`
		}
		deps, configPath := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: transport}
		opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com"}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		calls := runner.snapshot()
		order := []struct {
			label string
			index int
		}{
			{"probe", deployFindText(calls, "VF_OS=")},
			{"upload server config", deployFindSCP(calls, "server.yaml")},
			{"install server config", deployFindText(calls, "install -o root -g vulnfrog -m 0640")},
			{"init", deployFindText(calls, "server init")},
			{"enable server", deployFindText(calls, "enable --now vulnfrog-server")},
			{"install local agent", deployFindText(calls, "install -o root -g root -m 0600")},
			{"enroll via stdin", deployFindText(calls, "--enroll-stdin")},
			{"enable agent", deployFindText(calls, "enable --now vulnfrog-agent")},
		}
		last := -1
		for _, step := range order {
			if step.index < 0 {
				t.Fatalf("missing %s step\ncalls: %+v", step.label, calls)
			}
			if step.index <= last {
				t.Fatalf("%s step ran out of order (index %d after %d)", step.label, step.index, last)
			}
			last = step.index
		}
		if deployFindSCP(calls, "agent.yaml") < 0 || deployFindSCP(calls, "vulnfrog-agent.service") < 0 {
			t.Fatalf("missing agent config/unit upload\ncalls: %+v", calls)
		}
		if deployFindText(calls, "vulnfrog-agent-linux-amd64") < 0 || deployFindText(calls, "/usr/local/bin/vulnfrog-agent") < 0 {
			t.Fatalf("missing verified agent binary install\ncalls: %+v", calls)
		}
		if deployFindText(calls, "-m 0750 /var/lib/vulnfrog-agent") < 0 || deployFindText(calls, "-m 0600") < 0 || deployFindText(calls, "-m 0644") < 0 {
			t.Fatalf("missing agent directory/config/unit mode install\ncalls: %+v", calls)
		}
		assertNoFirewall(t, calls)

		stdinCalls := runner.stdinSnapshot()
		if len(stdinCalls) != 1 {
			t.Fatalf("stdin calls = %d, want 1", len(stdinCalls))
		}
		if strings.TrimSpace(stdinCalls[0].Stdin) != rawToken {
			t.Fatalf("stdin token mismatch: %q", stdinCalls[0].Stdin)
		}
		if !strings.Contains(strings.Join(stdinCalls[0].Args, " "), "--enroll-stdin") {
			t.Fatalf("enroll command missing --enroll-stdin: %v", stdinCalls[0].Args)
		}
		for _, call := range calls {
			if strings.Contains(deployCallText(call), rawToken) {
				t.Fatalf("raw enrollment token leaked into argv: %s", deployCallText(call))
			}
		}
		for _, sc := range stdinCalls {
			if strings.Contains(sc.Name+" "+strings.Join(sc.Args, " "), rawToken) {
				t.Fatalf("raw enrollment token leaked into stdin argv")
			}
		}

		agentYAML := string(runner.scpFiles["agent.yaml"])
		for _, want := range []string{"server_url: https://frog.example.com", "interval: 5m", "inventory_interval: 60m", "logs_enabled: false", "ebpf_enabled: true", "retain_process_args: false"} {
			if !strings.Contains(agentYAML, want) {
				t.Fatalf("agent.yaml missing %q:\n%s", want, agentYAML)
			}
		}
		agentUnit := string(runner.scpFiles["vulnfrog-agent.service"])
		requireContains(t, agentUnit, "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\nAmbientCapabilities=\n")
		requireNotContains(t, agentUnit, "CAP_SYS_ADMIN")
		requireNotContains(t, agentUnit, "CAP_SYS_PTRACE")
		if !strings.Contains(agentUnit, "ExecStart=/usr/local/bin/vulnfrog-agent run --config /etc/vulnfrog/agent.yaml --state-file /var/lib/vulnfrog-agent/agent.token") {
			t.Fatalf("agent unit ExecStart unexpected:\n%s", agentUnit)
		}
		serverYAML := string(runner.scpFiles["server.yaml"])
		for _, want := range []string{"allow_http_bootstrap: false", "cookie_secure: true", "driver: parquet", "retention_days: 30", "default_alert_severity: high"} {
			if !strings.Contains(serverYAML, want) {
				t.Fatalf("server.yaml missing %q:\n%s", want, serverYAML)
			}
		}

		requests := transport.requestSnapshot()
		if !containsString(requests, "POST /api/v1/enrollment-tokens") || !containsString(requests, "GET /api/v1/ready") || !containsString(requests, "GET /api/v1/hosts/hst_enrolled") {
			t.Fatalf("unexpected HTTP requests: %v", requests)
		}
		if deployFindText(calls, "api/v1/ready") >= 0 {
			t.Fatalf("acme readiness should use public base URL over HTTP, not SSH")
		}
		if _, err := os.Stat(configPath); err != nil {
			t.Fatalf("expected CLI credentials saved: %v", err)
		}
		for _, want := range []string{"server readiness: ready", "first authoritative snapshot: pending", "local agent: installed"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("summary missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("first snapshot observed", func(t *testing.T) {
		t.Parallel()
		runner := &mockDeployRunner{
			probe:     "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
			initOut:   "api key created\n  key:      vfk_vpskey\n",
			enrollOut: "Enrolled host hst_enrolled in workspace ws_default\n",
		}
		transport := &deployRouteTransport{}
		transport.handler = func(method, path, auth string, body []byte) (int, string) {
			switch path {
			case "/api/v1/enrollment-tokens":
				return http.StatusCreated, `{"raw_token":"vfe_observed_token"}`
			case "/api/v1/hosts/hst_enrolled":
				return http.StatusOK, `{"host":{"id":"hst_enrolled"},"latest_snapshot":{"id":"snp_first","facts":{"collector_reports":{"packages":{"status":"complete","authoritative":true}}}}}`
			}
			return http.StatusOK, `{}`
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: transport}
		opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", JSON: true}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		var result deployResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("decode deploy result: %v\n%s", err, out.String())
		}
		if result.Profile != "vps-web" || result.AlertSeverity != "high" || !result.ServerReady || !result.AgentInstalled || !result.AgentEnrolled || !result.FirstSnapshotObserved {
			t.Fatalf("unexpected result: %+v", result)
		}
		if result.EnrolledHostID != "hst_enrolled" || result.FirstSnapshotStatus != "observed" {
			t.Fatalf("unexpected snapshot tracking: %+v", result)
		}
	})
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestDeployVpsWebIdempotentRerun(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=arm64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n",
		initOut: "key: vfk_should_not_be_used\n",
	}
	deps, configPath := baseDeployDeps(t, runner)
	opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com"}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	calls := runner.snapshot()
	if idx := deployFindText(calls, "server init"); idx >= 0 {
		t.Fatalf("server init ran on an initialized database (call %d)", idx)
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("re-enrollment ran despite existing agent token")
	}
	preserveIdx := deployFindText(calls, "LANG=C LC_ALL=C $SUDO awk -v mode=extract")
	if preserveIdx < 0 {
		t.Fatalf("missing session_secret preservation script\ncalls: %+v", calls)
	}
	preserveText := deployCallText(calls[preserveIdx])
	if !strings.Contains(preserveText, "session_secret") || !strings.Contains(preserveText, "/etc/vulnfrog/server.yaml") {
		t.Fatalf("session_secret preservation script unexpected: %s", preserveText)
	}
	if strings.Contains(deployCallText(calls[preserveIdx]), "linux/amd64") || strings.Contains(preserveText, "vfk_") {
		t.Fatalf("unexpected value in preservation script: %s", preserveText)
	}
	if deployFindText(calls, "enable --now vulnfrog-agent") < 0 {
		t.Fatalf("agent service not restarted on rerun")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("config should not be written on rerun (err=%v)", err)
	}
	var serverDoc deployServerYAML
	if err := yaml.Unmarshal(runner.scpFiles["server.yaml"], &serverDoc); err != nil {
		t.Fatalf("parse uploaded server yaml: %v", err)
	}
	secret := serverDoc.Server.SessionSecret
	if len(secret) != 64 {
		t.Fatalf("uploaded session_secret length = %d", len(secret))
	}
	for _, call := range calls {
		if strings.Contains(deployCallText(call), secret) {
			t.Fatalf("session_secret leaked into ssh/scp argv")
		}
	}
	if !strings.Contains(out.String(), "first authoritative snapshot: unverified") {
		t.Fatalf("rerun summary should mark snapshot unverified without host id:\n%s", out.String())
	}
}

func TestDeployVpsWebDryRunDeterministicAndRedacted(t *testing.T) {
	t.Parallel()
	opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", AlertSeverity: "high", DryRun: true}
	run := func(o deployOptions) (string, deployResult, *mockDeployRunner) {
		runner := &mockDeployRunner{}
		deps, configPath := baseDeployDeps(t, runner)
		deps.SaveConfig = func(string, CLIConfig) error {
			t.Fatal("dry-run wrote CLI credentials")
			return nil
		}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), o, deps, &out, &errOut); code != 0 {
			t.Fatalf("dry-run exit = %d, stderr=%s", code, errOut.String())
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("dry-run executed runner commands: %+v", runner.snapshot())
		}
		if _, err := os.Stat(configPath); !os.IsNotExist(err) {
			t.Fatalf("dry-run wrote config file")
		}
		var result deployResult
		if o.JSON {
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatalf("decode dry-run json: %v\n%s", err, out.String())
			}
		}
		return out.String(), result, runner
	}

	out1, _, _ := run(opts)
	out2, _, _ := run(opts)
	if out1 != out2 {
		t.Fatalf("dry-run output is not deterministic:\n--- run 1 ---\n%s\n--- run 2 ---\n%s", out1, out2)
	}
	for _, want := range []string{
		"profile: vps-web",
		"tls: acme",
		"base URL: https://frog.example.com",
		"alert severity: high",
		"log retention: 30 days (parquet)",
		"session_secret",
		"no firewall modifications",
		"<redacted>",
		"vulnfrog-agent-linux-<arch>",
		"--enroll-stdin",
		"/api/v1/ready",
		"first authoritative snapshot",
		"allow_http_bootstrap=false",
		"cookie_secure=true",
	} {
		if !strings.Contains(out1, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, out1)
		}
	}
	for _, notWant := range []string{"vfe_", "vfk_", "ufw ", "iptables "} {
		if strings.Contains(out1, notWant) {
			t.Fatalf("dry-run output unexpectedly contains %q:\n%s", notWant, out1)
		}
	}

	jsonOpts := opts
	jsonOpts.JSON = true
	json1, result, _ := run(jsonOpts)
	json2, _, _ := run(jsonOpts)
	if json1 != json2 {
		t.Fatalf("JSON dry-run output is not deterministic")
	}
	if !result.DryRun || result.Profile != "vps-web" || result.AlertSeverity != "high" || len(result.Steps) == 0 {
		t.Fatalf("unexpected JSON dry-run result: %+v", result)
	}
	for _, want := range []string{"session_secret", "no firewall modifications", "<redacted>", "/api/v1/ready", "first authoritative snapshot"} {
		found := false
		for _, step := range result.Steps {
			if strings.Contains(step, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("JSON dry-run steps missing %q: %+v", want, result.Steps)
		}
	}
}

func deployWriteExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := writeExecutableFile(path, []byte(content)); err != nil {
		t.Fatalf("write executable %s: %v", path, err)
	}
}

func deployMockToolBin(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		real, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if err := os.Symlink(real, filepath.Join(dir, name)); err != nil {
			t.Fatalf("symlink %s: %v", name, err)
		}
	}
	return dir
}

const deployMockSudoScript = `#!/bin/sh
if [ "$1" = "-n" ]; then
  shift
fi
if [ "$1" = "install" ]; then
  shift
  mode=0755
  src=""
  dst=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -o|-g) shift 2 ;;
      -m) mode="$2"; shift 2 ;;
      -*) shift ;;
      *) if [ -z "$src" ]; then src="$1"; else dst="$1"; fi; shift ;;
    esac
  done
  exec install -m "$mode" "$src" "$dst"
fi
if [ "$1" = "chown" ] || [ "$1" = "chmod" ]; then
  exit 0
fi
exec "$@"
`

const deployMockInstallScript = `#!/bin/sh
mode=0755
src=""
dst=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-g) shift 2 ;;
    -m) mode="$2"; shift 2 ;;
    -*) shift ;;
    *) if [ -z "$src" ]; then src="$1"; else dst="$1"; fi; shift ;;
  esac
done
cat "$src" > "$dst"
chmod "$mode" "$dst"
`

const deployMockCurlScript = `#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --proto|--proto-redir|--max-time|--connect-timeout|--max-filesize) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
name=${url##*/}
if [ -z "$out" ] || [ ! -f "$FIXTURE_DIR/$name" ]; then
  echo "curl: simulated failure for $name" >&2
  exit 22
fi
exec cp "$FIXTURE_DIR/$name" "$out"
`

func TestDeployAgentBinaryInstallScriptVerification(t *testing.T) {
	t.Parallel()
	script := renderDeployAgentBinaryInstallScript("amd64")
	for _, want := range []string{
		"set -eu",
		"sudo -n sh -s --",
		"mktemp -d",
		"chown root:root",
		"chmod 0700",
		"curl --proto '=https' --proto-redir '=https'",
		"SHA256SUMS.sigstore.json",
		"cosign verify-blob",
		"sha256sum -c",
		"shasum -a 256 -c",
		"install -o root -g root -m 0755",
		deployRemoteAgentBinary,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("agent install script missing %q:\n%s", want, script)
		}
	}
	for _, forbidden := range []string{"sudo mktemp", "sudo chown", "sudo chmod", "sudo install", "sudo mv"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("agent install script runs unprivileged %q:\n%s", forbidden, script)
		}
	}
	if idx := strings.Index(script, "sudo -n sh -s --"); idx < 0 {
		t.Fatalf("agent install script missing single privileged invocation:\n%s", script)
	} else {
		before := script[:idx]
		for _, early := range []string{"cd ", "curl ", "chown ", "chmod ", "mktemp", "install "} {
			if strings.Contains(before, early) {
				t.Fatalf("agent install script runs %q outside sudo:\n%s", early, script)
			}
		}
	}
	if strings.Contains(script, deployRemoteAgentBinDir) {
		t.Fatalf("root agent install must not trust %s:\n%s", deployRemoteAgentBinDir, script)
	}

	payload := []byte("verified-agent-binary")
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	cases := []struct {
		name     string
		sums     string
		wantFail bool
	}{
		{"missing checksum entry", fmt.Sprintf("%x  vulnfrog-agent-linux-arm64\n", sha256.Sum256([]byte("arm"))), true},
		{"malformed checksum", "not-a-valid-checksum  vulnfrog-agent-linux-amd64\n", true},
		{"duplicate checksum entry", fmt.Sprintf("%s  vulnfrog-agent-linux-amd64\n%s  vulnfrog-agent-linux-amd64\n", digest, digest), true},
		{"mismatched digest", fmt.Sprintf("%x  vulnfrog-agent-linux-amd64\n", sha256.Sum256([]byte("other"))), true},
		{"valid release", fmt.Sprintf("%s  vulnfrog-agent-linux-amd64\n", digest), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			mockBin := filepath.Join(root, "mockbin")
			fixtureDir := filepath.Join(root, "fixture")
			if err := os.MkdirAll(mockBin, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(fixtureDir, 0o755); err != nil {
				t.Fatal(err)
			}
			deployWriteExecutable(t, filepath.Join(mockBin, "sudo"), deployMockSudoScript)
			deployWriteExecutable(t, filepath.Join(mockBin, "curl"), deployMockCurlScript)
			deployWriteExecutable(t, filepath.Join(mockBin, "install"), deployMockInstallScript)
			deployWriteExecutable(t, filepath.Join(mockBin, "chown"), "#!/bin/sh\nexit 0\n")
			if err := os.WriteFile(filepath.Join(fixtureDir, "SHA256SUMS"), []byte(tc.sums), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fixtureDir, "vulnfrog-agent-linux-amd64"), payload, 0o755); err != nil {
				t.Fatal(err)
			}
			toolBin := deployMockToolBin(t, "sh", "awk", "mktemp", "rm", "mv", "install", "cp", "shasum", "sha256sum", "chmod", "cat", "mkdir", "flock", "wc", "tr")
			target := filepath.Join(root, "vulnfrog-agent")
			runScript := strings.ReplaceAll(script, "/var/lib/vulnfrog-agent-upgrade", filepath.Join(root, "upgrade-state"))
			cmd := exec.Command("sh", "-c", runScript)
			cmd.Env = []string{
				"PATH=" + mockBin + ":" + toolBin,
				"FIXTURE_DIR=" + fixtureDir,
				"VULNFROG_AGENT_INSTALL_PATH=" + target,
			}
			out, err := cmd.CombinedOutput()
			if tc.wantFail {
				if err == nil {
					t.Fatalf("expected script failure, output:\n%s", out)
				}
				if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
					t.Fatalf("target %s installed despite verification failure (stat err=%v)\n%s", target, statErr, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected script failure: %v\n%s", err, out)
			}
			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("read installed target: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("installed target content = %q, want %q", got, payload)
			}
		})
	}
}

func TestPreserveSessionSecretScriptExecutable(t *testing.T) {
	t.Parallel()
	oldOpts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		Profile:          "vps-web",
		TLS:              "acme",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		AlertSeverity:    "low",
		LogRetentionDays: 90,
	}
	newOpts := oldOpts
	newOpts.AlertSeverity = "critical"
	newOpts.LogRetentionDays = 14
	oldProfile := buildDeployProfile(oldOpts, "amd64", false, "", true, false)
	newProfile := buildDeployProfile(newOpts, "amd64", false, "", true, false)
	toolBin := deployPreserveToolBin(t)
	runScript := func(existingPath, stagedPath string) ([]byte, error) {
		return runPreserveSessionSecretScript(t, existingPath, stagedPath, toolBin)
	}
	assertUpdatedConfig := func(t *testing.T, stagedPath, wantSecret string) {
		t.Helper()
		raw, err := os.ReadFile(stagedPath)
		if err != nil {
			t.Fatalf("read staged config: %v", err)
		}
		cfg, err := config.LoadHubConfig(stagedPath)
		if err != nil {
			t.Fatalf("parse updated config as HubConfig: %v\n%s", err, raw)
		}
		if cfg.SessionSecret != wantSecret {
			t.Fatalf("session_secret = %q, want %q\n%s", cfg.SessionSecret, wantSecret, raw)
		}
		if cfg.AllowHTTPBootstrap {
			t.Fatalf("allow_http_bootstrap = true, want false\n%s", raw)
		}
		if cfg.LogStore.Driver != "parquet" || cfg.LogStore.RetentionDays != 14 {
			t.Fatalf("log_store = %+v\n%s", cfg.LogStore, raw)
		}
		if cfg.TLS.Mode != "acme" || len(cfg.TLS.Domains) != 1 || cfg.TLS.Domains[0] != "frog.example.com" {
			t.Fatalf("tls = %+v\n%s", cfg.TLS, raw)
		}
		if len(cfg.Declarative.Workspaces) != 1 || cfg.Declarative.Workspaces[0].Policy == nil || cfg.Declarative.Workspaces[0].Policy.DefaultAlertSeverity == nil || *cfg.Declarative.Workspaces[0].Policy.DefaultAlertSeverity != "critical" {
			t.Fatalf("declarative = %+v\n%s", cfg.Declarative, raw)
		}
		if !strings.Contains(string(raw), "  session_secret: '") {
			t.Fatalf("session_secret not written as single-quoted 2-space scalar:\n%s", raw)
		}
	}

	secrets := []struct {
		name   string
		secret string
	}{
		{"hex", strings.Repeat("ab", 32)},
		{"quotes and special chars", "old'secret\"with\\slash #hash: space"},
		{"plain special chars", "plain-secret-$pecial/+=chars"},
	}
	for _, tc := range secrets {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			existingYAML, err := renderDeployServerYAML(oldProfile, tc.secret)
			if err != nil {
				t.Fatal(err)
			}
			stagedYAML, err := renderDeployServerYAML(newProfile, strings.Repeat("cd", 32))
			if err != nil {
				t.Fatal(err)
			}
			existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
			if out, err := runScript(existingPath, stagedPath); err != nil {
				t.Fatalf("preserve script failed: %v\n%s", err, out)
			}
			assertUpdatedConfig(t, stagedPath, tc.secret)
		})
	}

	t.Run("single quoted existing scalar", func(t *testing.T) {
		t.Parallel()
		existingYAML := "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: 'abc''def'\n  cookie_secure: true\n  log_store:\n    retention_days: 30\n"
		stagedYAML, err := renderDeployServerYAML(newProfile, strings.Repeat("ef", 32))
		if err != nil {
			t.Fatal(err)
		}
		existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
		if out, err := runScript(existingPath, stagedPath); err != nil {
			t.Fatalf("preserve script failed: %v\n%s", err, out)
		}
		assertUpdatedConfig(t, stagedPath, "abc'def")
	})

	t.Run("missing session_secret fails closed", func(t *testing.T) {
		t.Parallel()
		existingYAML := "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n"
		stagedYAML, err := renderDeployServerYAML(newProfile, strings.Repeat("ef", 32))
		if err != nil {
			t.Fatal(err)
		}
		existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
		if out, err := runScript(existingPath, stagedPath); err == nil {
			t.Fatalf("expected preserve script failure for missing secret:\n%s", out)
		}
		got, err := os.ReadFile(stagedPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != stagedYAML {
			t.Fatalf("staged config was overwritten on failure:\n%s", got)
		}
	})

	t.Run("malformed multiline session_secret fails closed", func(t *testing.T) {
		t.Parallel()
		existingYAML := "server:\n  listen_addr: 127.0.0.1:8080\n  session_secret: |-\n    line1\n    line2\n"
		stagedYAML, err := renderDeployServerYAML(newProfile, strings.Repeat("ef", 32))
		if err != nil {
			t.Fatal(err)
		}
		existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
		if out, err := runScript(existingPath, stagedPath); err == nil {
			t.Fatalf("expected preserve script failure for multiline secret:\n%s", out)
		}
		got, err := os.ReadFile(stagedPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != stagedYAML {
			t.Fatalf("staged config was overwritten on failure:\n%s", got)
		}
	})
}

func deployAssertNoSecrets(t *testing.T, stdout, stderr string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(stdout, secret) {
			t.Fatalf("secret leaked to stdout: %q\nstdout:\n%s\nstderr:\n%s", secret, stdout, stderr)
		}
		if strings.Contains(stderr, secret) {
			t.Fatalf("secret leaked to stderr: %q\nstdout:\n%s\nstderr:\n%s", secret, stdout, stderr)
		}
	}
}

func TestDeployVpsWebNeverPrintsSecrets(t *testing.T) {
	t.Parallel()
	const adminPassword = "s3cretAdmin!Pass"
	const apiKey = "vfk_vps_secret_key_987"
	initOut := "created admin ops@example.com\n  password: " + adminPassword + "\n\napi key created\n  key:      " + apiKey + "\n"

	makeDeps := func(t *testing.T, runner deployRunner, healthStatus int) (deployDeps, string) {
		t.Helper()
		deps, configPath := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
			return healthStatus, `{}`
		}}}
		return deps, configPath
	}
	opts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		Profile:          "vps-web",
		TLS:              "acme",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		SkipAgentInstall: true,
	}
	newRunner := func() *mockDeployRunner {
		return &mockDeployRunner{
			probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n",
			initOut: initOut,
		}
	}
	assertBootstrap := func(t *testing.T, configPath string) string {
		t.Helper()
		path := deployBootstrapFiles(t, configPath, 1)[0]
		deployReadBootstrapFile(t, path, adminPassword, apiKey)
		return path
	}

	t.Run("success output", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		deps, configPath := makeDeps(t, runner, http.StatusOK)
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		deployAssertNoSecrets(t, out.String(), errOut.String(), adminPassword, apiKey)
		bootstrapPath := assertBootstrap(t, configPath)
		if !strings.Contains(out.String(), "Bootstrap admin credentials saved to "+bootstrapPath+" (0600); record and delete this file.") {
			t.Fatalf("success output missing bootstrap file notice:\n%s", out.String())
		}
	})

	t.Run("json output", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		deps, configPath := makeDeps(t, runner, http.StatusOK)
		jsonOpts := opts
		jsonOpts.JSON = true
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), jsonOpts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		deployAssertNoSecrets(t, out.String(), errOut.String(), adminPassword, apiKey)
		bootstrapPath := assertBootstrap(t, configPath)
		var result deployResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("decode JSON output: %v\n%s", err, out.String())
		}
		if result.BootstrapCredentialsFile != bootstrapPath {
			t.Fatalf("bootstrap_credentials_file = %q, want %q", result.BootstrapCredentialsFile, bootstrapPath)
		}
	})

	t.Run("post-init failure", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		deps, configPath := makeDeps(t, runner, http.StatusInternalServerError)
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code == 0 {
			t.Fatalf("runDeploy succeeded despite readiness failure")
		}
		deployAssertNoSecrets(t, out.String(), errOut.String(), adminPassword, apiKey)
		bootstrapPath := assertBootstrap(t, configPath)
		if !strings.Contains(errOut.String(), "API key already saved to "+configPath+" (0600).") {
			t.Fatalf("post-init failure missing saved-key notice:\n%s", errOut.String())
		}
		if !strings.Contains(errOut.String(), "Bootstrap admin credentials saved to "+bootstrapPath) {
			t.Fatalf("post-init failure missing bootstrap file notice:\n%s", errOut.String())
		}
	})

	t.Run("save config failure", func(t *testing.T) {
		t.Parallel()
		runner := newRunner()
		deps, configPath := makeDeps(t, runner, http.StatusOK)
		deps.SaveConfig = func(string, CLIConfig) error { return errors.New("disk full") }
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 1 {
			t.Fatalf("runDeploy exit = %d, want 1", code)
		}
		deployAssertNoSecrets(t, out.String(), errOut.String(), adminPassword, apiKey)
		assertBootstrap(t, configPath)
	})
}

func TestDeployFreshCaddyDefersAgentEnrollment(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
		initOut: "api key created\n  key:      vfk_caddykey\n",
	}
	deps, _ := baseDeployDeps(t, runner)
	deps.Health = &http.Client{Transport: deployErrorTransport{}}
	opts := deployOptions{
		Target:          "root@frog.example.com",
		SSHPort:         22,
		Profile:         "vps-web",
		TLS:             "caddy",
		BaseURL:         "https://frog.example.com",
		Email:           "ops@example.com",
		SkipAgentMirror: true,
		JSON:            true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	var result deployResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode deploy result: %v\n%s", err, out.String())
	}
	if !result.AgentInstalled || result.AgentEnrolled || result.EnrolledHostID != "" || result.FirstSnapshotStatus != "unverified" {
		t.Fatalf("unexpected caddy agent result: %+v", result)
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("caddy deploy attempted enrollment via stdin: %+v", runner.stdinSnapshot())
	}
	calls := runner.snapshot()
	if deployFindText(calls, "enable --now vulnfrog-agent") >= 0 || deployFindText(calls, "restart vulnfrog-agent") >= 0 {
		t.Fatalf("caddy deploy started unenrolled agent service\ncalls: %+v", calls)
	}
	if deployFindText(calls, "vulnfrog-agent-linux-amd64") < 0 || deployFindText(calls, "/etc/vulnfrog/agent.yaml") < 0 {
		t.Fatalf("caddy deploy did not install agent binary/config\ncalls: %+v", calls)
	}
	joined := strings.Join(result.NextSteps, "\n")
	for _, want := range []string{"sudo caddy run --config /etc/vulnfrog/Caddyfile", "vulnfrog-agent pair --config /etc/vulnfrog/agent.yaml --server https://frog.example.com", "systemctl enable --now vulnfrog-agent"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("caddy next steps missing %q:\n%s", want, joined)
		}
	}
}

const deployMockStatusCurlScript = `#!/bin/sh
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    --max-time|-o|-w) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  *"/api/v1/ready") status="${MOCK_READY_STATUS:-000}" ;;
  *"/api/v1/health") status="${MOCK_HEALTH_STATUS:-000}" ;;
  *) status=000 ;;
esac
if [ "$status" = "000" ]; then
  exit 7
fi
printf '%s' "$status"
`

func TestDeployRemoteReadinessProbeScript(t *testing.T) {
	t.Parallel()
	mockBin := t.TempDir()
	deployWriteExecutable(t, filepath.Join(mockBin, "curl"), deployMockStatusCurlScript)
	primary := "http://127.0.0.1:8080/api/v1/ready"
	fallback := "http://127.0.0.1:8080/api/v1/health"
	script := renderDeployRemoteProbeScript(primary, fallback)
	toolBin := deployMockToolBin(t, "true")
	cases := []struct {
		name      string
		ready     string
		health    string
		wantReady bool
	}{
		{"ready 200", "200", "000", true},
		{"ready 404 falls back to health 200", "404", "200", true},
		{"ready 503 does not fall back", "503", "200", false},
		{"ready 500 does not fall back", "500", "200", false},
		{"ready connection error does not fall back", "000", "200", false},
		{"ready 404 health 503 fails", "404", "503", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = []string{
				"PATH=" + mockBin + ":" + toolBin,
				"MOCK_READY_STATUS=" + tc.ready,
				"MOCK_HEALTH_STATUS=" + tc.health,
			}
			out, err := cmd.CombinedOutput()
			if tc.wantReady && err != nil {
				t.Fatalf("expected ready, got %v\n%s", err, out)
			}
			if !tc.wantReady && err == nil {
				t.Fatalf("expected not ready, got success\n%s", out)
			}
		})
	}
}

func TestWaitForDeployReadyRequiresReady200(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		readyStatus   int
		healthStatus  int
		wantErr       bool
		wantHealthHit bool
	}{
		{"ready 200", http.StatusOK, http.StatusOK, false, false},
		{"ready 404 falls back to health 200", http.StatusNotFound, http.StatusOK, false, true},
		{"ready 503 does not fall back", http.StatusServiceUnavailable, http.StatusOK, true, false},
		{"ready 500 does not fall back", http.StatusInternalServerError, http.StatusOK, true, false},
		{"ready 404 health 503 fails", http.StatusNotFound, http.StatusServiceUnavailable, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
				if path == "/api/v1/ready" {
					return tc.readyStatus, `{}`
				}
				if path == "/api/v1/health" {
					return tc.healthStatus, `{}`
				}
				return http.StatusNotFound, `{}`
			}}
			deps := deployDeps{
				Health: &http.Client{Transport: transport},
				Sleep:  func(time.Duration) {},
			}
			err := waitForDeployReady(context.Background(), deps, "https://frog.example.com")
			if tc.wantErr && err == nil {
				t.Fatalf("expected readiness error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected readiness error: %v", err)
			}
			healthHit := false
			for _, req := range transport.requestSnapshot() {
				if req == "GET /api/v1/health" {
					healthHit = true
				}
			}
			if healthHit != tc.wantHealthHit {
				t.Fatalf("health fallback hit = %v, want %v (requests=%v)", healthHit, tc.wantHealthHit, transport.requestSnapshot())
			}
		})
	}
}

func TestObserveDeployFirstSnapshotUsesEnrolledHost(t *testing.T) {
	t.Parallel()
	baseURL := "https://frog.example.com"
	apiKey := "vfk_observe_key"
	hostID := "hst_enrolled"
	cases := []struct {
		name         string
		baseURL      string
		status       int
		body         string
		wantObserved bool
		wantStatus   string
		wantRequests int
	}{
		{
			name:         "authoritative complete collector report",
			status:       http.StatusOK,
			body:         `{"host":{"id":"hst_enrolled"},"latest_snapshot":{"id":"snp_first","facts":{"collector_reports":{"packages":{"status":"complete","authoritative":true}}}}}`,
			wantObserved: true,
			wantStatus:   "observed",
			wantRequests: 1,
		},
		{
			name:         "non-authoritative partial snapshot",
			status:       http.StatusOK,
			body:         `{"host":{"id":"hst_enrolled"},"latest_snapshot":{"id":"snp_first","facts":{"collector_reports":{"packages":{"status":"partial","authoritative":false}}}}}`,
			wantObserved: false,
			wantStatus:   "received_unverified",
			wantRequests: 1,
		},
		{
			name:         "snapshot with empty collector reports",
			status:       http.StatusOK,
			body:         `{"host":{"id":"hst_enrolled"},"latest_snapshot":{"id":"snp_first","facts":{}}}`,
			wantObserved: false,
			wantStatus:   "received_unverified",
			wantRequests: 1,
		},
		{
			name:         "latest snapshot null",
			status:       http.StatusOK,
			body:         `{"host":{"id":"hst_enrolled"},"latest_snapshot":null}`,
			wantObserved: false,
			wantStatus:   "pending",
			wantRequests: 1,
		},
		{
			name:         "latest snapshot empty id",
			status:       http.StatusOK,
			body:         `{"host":{"id":"hst_enrolled"},"latest_snapshot":{"id":""}}`,
			wantObserved: false,
			wantStatus:   "pending",
			wantRequests: 1,
		},
		{
			name:         "host missing",
			status:       http.StatusNotFound,
			body:         `{"error":"not found"}`,
			wantObserved: false,
			wantStatus:   "unverified",
			wantRequests: 1,
		},
		{
			name:         "server error",
			status:       http.StatusInternalServerError,
			body:         `{}`,
			wantObserved: false,
			wantStatus:   "unverified",
			wantRequests: 1,
		},
		{
			name:         "plaintext remote http refused",
			baseURL:      "http://frog.example.com",
			status:       http.StatusOK,
			body:         `{"host":{"id":"hst_enrolled"},"latest_snapshot":{"id":"snp_first","facts":{"collector_reports":{"packages":{"status":"complete","authoritative":true}}}}}`,
			wantObserved: false,
			wantStatus:   "unverified",
			wantRequests: 0,
		},
		{
			name:         "loopback http refused",
			baseURL:      "http://127.0.0.1:8080",
			status:       http.StatusOK,
			body:         `{"host":{"id":"hst_enrolled"},"latest_snapshot":{"id":"snp_first","facts":{"collector_reports":{"packages":{"status":"complete","authoritative":true}}}}}`,
			wantObserved: false,
			wantStatus:   "unverified",
			wantRequests: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
				if path != "/api/v1/hosts/"+hostID {
					t.Errorf("unexpected path = %q", path)
				}
				if auth != "Bearer "+apiKey {
					t.Errorf("authorization header = %q", auth)
				}
				return tc.status, tc.body
			}}
			deps := deployDeps{Health: &http.Client{Transport: transport}}
			url := tc.baseURL
			if url == "" {
				url = baseURL
			}
			observed, status := observeDeployFirstSnapshot(context.Background(), deps, url, apiKey, hostID)
			if observed != tc.wantObserved || status != tc.wantStatus {
				t.Fatalf("observe = (%v, %q), want (%v, %q)", observed, status, tc.wantObserved, tc.wantStatus)
			}
			if got := len(transport.requestSnapshot()); got != tc.wantRequests {
				t.Fatalf("requests = %d, want %d", got, tc.wantRequests)
			}
		})
	}
}

func TestDeployValidationCanonicalURLAndLoopbackListen(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		opts deployOptions
	}{
		{"userinfo", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://user:pass@frog.example.com"}},
		{"query", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://frog.example.com?token=1"}},
		{"fragment", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://frog.example.com#frag"}},
		{"caddy public listen", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "caddy", BaseURL: "https://frog.example.com", Listen: "0.0.0.0:8080"}},
		{"caddy wildcard listen", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "caddy", BaseURL: "https://frog.example.com", Listen: ":8080"}},
		{"tailscale public listen", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "tailscale", BaseURL: "https://vps.tailnet.ts.net", Listen: "0.0.0.0:8080"}},
		{"omitted tls public https non-443 port", deployOptions{Target: "root@frog.example.com", SSHPort: 22, BaseURL: "https://frog.example.com:8443"}},
		{"non-root path with tls none", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://frog.example.com/vulnfrog"}},
		{"non-root path with omitted tls", deployOptions{Target: "root@frog.example.com", SSHPort: 22, BaseURL: "https://frog.example.com/vulnfrog"}},
		{"non-root path on http", deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com/vulnfrog"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := validateDeployOptions(tc.opts); err == nil {
				t.Fatalf("validateDeployOptions accepted %+v", tc.opts)
			}
			runner := &mockDeployRunner{}
			deps, _ := baseDeployDeps(t, runner)
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), tc.opts, deps, &out, &errOut); code != 2 {
				t.Fatalf("runDeploy exit = %d, want 2", code)
			}
			if len(runner.snapshot()) != 0 {
				t.Fatalf("validation ran remote commands: %+v", runner.snapshot())
			}
		})
	}
	if err := validateDeployOptions(deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "caddy", BaseURL: "https://frog.example.com", Listen: "127.0.0.1:8080"}); err != nil {
		t.Fatalf("loopback caddy listen rejected: %v", err)
	}
}

func TestDeployCredentialURLRejectsPlaintextAndLoopback(t *testing.T) {
	t.Parallel()
	if err := validateDeployCredentialBaseURL("http://frog.example.com"); err == nil {
		t.Fatalf("expected plaintext remote HTTP credential refusal")
	}
	if _, err := validateEnrollSSHServerURL("http://frog.example.com"); err == nil {
		t.Fatalf("expected enroll ssh to reject plaintext remote HTTP")
	}
	if !isLoopbackBaseURL("http://127.0.0.1:8080") {
		t.Fatalf("expected 127.0.0.1 to be loopback")
	}
	if !isLoopbackBaseURL("https://localhost:8443") {
		t.Fatalf("expected localhost to be loopback")
	}
	if _, err := validateEnrollSSHServerURL("http://127.0.0.1:8080"); err == nil {
		t.Fatalf("expected enroll ssh to reject loopback base URL")
	}
	if _, err := validateEnrollSSHServerURL("https://127.0.0.1:8443"); err == nil {
		t.Fatalf("expected enroll ssh to reject loopback HTTPS base URL")
	}
	if err := validateDeployCredentialBaseURL("https://frog.example.com"); err != nil {
		t.Fatalf("valid HTTPS base URL rejected: %v", err)
	}
	trimmed, err := validateEnrollSSHServerURL("https://frog.example.com")
	if err != nil {
		t.Fatalf("valid HTTPS enroll server URL rejected: %v", err)
	}
	if trimmed != "https://frog.example.com" {
		t.Fatalf("trimmed enroll server URL = %q", trimmed)
	}
}

func deployProbeWithPaths(t *testing.T, binPath, tokenPath, statOut string) map[string]string {
	t.Helper()
	mockBin := t.TempDir()
	deployWriteExecutable(t, filepath.Join(mockBin, "sudo"), "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then shift; fi\nexec \"$@\"\n")
	deployWriteExecutable(t, filepath.Join(mockBin, "stat"), "#!/bin/sh\nprintf '%s\\n' \"$VF_MOCK_STAT\"\n")
	script := deployProbeScript()
	script = strings.ReplaceAll(script, deployRemoteAgentBinary, binPath)
	script = strings.ReplaceAll(script, deployRemoteAgentToken, tokenPath)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + mockBin + ":/usr/bin:/bin:/usr/sbin:/sbin", "VF_MOCK_STAT=" + statOut}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe script failed: %v\n%s", err, out)
	}
	return parseDeployProbe(string(out))
}

func TestDeployProbeValidatesAgentBinaryAndToken(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	binary := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(binary, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(dir, "agent.token")
	if err := os.WriteFile(token, []byte("vfa_live_token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		setup      func(t *testing.T) (string, string)
		statOut    string
		wantBinary string
		wantToken  string
	}{
		{
			name: "valid root owned non-writable binary and non-empty token",
			setup: func(t *testing.T) (string, string) {
				return binary, token
			},
			statOut:    "0 755",
			wantBinary: "1",
			wantToken:  "1",
		},
		{
			name: "symlink binary rejected",
			setup: func(t *testing.T) (string, string) {
				link := filepath.Join(t.TempDir(), "agent-link")
				if err := os.Symlink(binary, link); err != nil {
					t.Fatal(err)
				}
				return link, token
			},
			statOut:    "0 755",
			wantBinary: "0",
			wantToken:  "1",
		},
		{
			name: "non-root owner rejected",
			setup: func(t *testing.T) (string, string) {
				return binary, token
			},
			statOut:    "501 755",
			wantBinary: "0",
			wantToken:  "1",
		},
		{
			name: "group-writable rejected",
			setup: func(t *testing.T) (string, string) {
				return binary, token
			},
			statOut:    "0 775",
			wantBinary: "0",
			wantToken:  "1",
		},
		{
			name: "world-writable rejected",
			setup: func(t *testing.T) (string, string) {
				return binary, token
			},
			statOut:    "0 757",
			wantBinary: "0",
			wantToken:  "1",
		},
		{
			name: "non-executable binary rejected",
			setup: func(t *testing.T) (string, string) {
				path := filepath.Join(t.TempDir(), "agent-noexec")
				if err := os.WriteFile(path, []byte("agent"), 0o644); err != nil {
					t.Fatal(err)
				}
				return path, token
			},
			statOut:    "0 755",
			wantBinary: "0",
			wantToken:  "1",
		},
		{
			name: "empty token rejected",
			setup: func(t *testing.T) (string, string) {
				path := filepath.Join(t.TempDir(), "agent.token")
				if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
					t.Fatal(err)
				}
				return binary, path
			},
			statOut:    "0 755",
			wantBinary: "1",
			wantToken:  "0",
		},
		{
			name: "whitespace-only token rejected",
			setup: func(t *testing.T) (string, string) {
				path := filepath.Join(t.TempDir(), "agent.token")
				if err := os.WriteFile(path, []byte(" \t\n\r\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return binary, path
			},
			statOut:    "0 755",
			wantBinary: "1",
			wantToken:  "0",
		},
		{
			name: "symlink token rejected",
			setup: func(t *testing.T) (string, string) {
				link := filepath.Join(t.TempDir(), "token-link")
				if err := os.Symlink(token, link); err != nil {
					t.Fatal(err)
				}
				return binary, link
			},
			statOut:    "0 755",
			wantBinary: "1",
			wantToken:  "0",
		},
		{
			name: "missing token rejected",
			setup: func(t *testing.T) (string, string) {
				return binary, filepath.Join(t.TempDir(), "missing.token")
			},
			statOut:    "0 755",
			wantBinary: "1",
			wantToken:  "0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			binPath, tokenPath := tc.setup(t)
			values := deployProbeWithPaths(t, binPath, tokenPath, tc.statOut)
			if got := values["VF_AGENT_BINARY"]; got != tc.wantBinary {
				t.Fatalf("VF_AGENT_BINARY = %q, want %q", got, tc.wantBinary)
			}
			if got := values["VF_AGENT_TOKEN"]; got != tc.wantToken {
				t.Fatalf("VF_AGENT_TOKEN = %q, want %q", got, tc.wantToken)
			}
		})
	}
}

func TestDeployPreserveSessionSecretStrictFallbackAndPyYAML(t *testing.T) {
	t.Parallel()
	newOpts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		Profile:          "vps-web",
		TLS:              "acme",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		AlertSeverity:    "critical",
		LogRetentionDays: 14,
	}
	newProfile := buildDeployProfile(newOpts, "amd64", false, "", true, false)
	toolBin := deployPreserveToolBin(t)
	hasPyYAML := testHasPyYAML()
	runScript := func(existingPath, stagedPath, pathEnv string) ([]byte, error) {
		return runPreserveSessionSecretScript(t, existingPath, stagedPath, pathEnv)
	}
	stagedYAML, err := renderDeployServerYAML(newProfile, strings.Repeat("ef", 32))
	if err != nil {
		t.Fatal(err)
	}
	writePair := func(t *testing.T, existingYAML string) (string, string, string) {
		t.Helper()
		existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
		return existingPath, stagedPath, stagedYAML
	}
	standardYAML := "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: plainhex123\n  cookie_secure: true\n  log_store:\n    retention_days: 30\n"
	t.Run("fallback accepts standard plain scalar", func(t *testing.T) {
		t.Parallel()
		existingPath, stagedPath, _ := writePair(t, standardYAML)
		if out, err := runScript(existingPath, stagedPath, toolBin); err != nil {
			t.Fatalf("fallback failed for standard scalar: %v\n%s", err, out)
		}
		cfg, err := config.LoadHubConfig(stagedPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SessionSecret != "plainhex123" {
			t.Fatalf("session_secret = %q, want plainhex123", cfg.SessionSecret)
		}
	})
	unsupported := []struct {
		name       string
		existing   string
		wantSecret string
	}{
		{
			name:       "plain scalar with inline comment",
			existing:   "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: myhex123 # rotate later\n  cookie_secure: true\n",
			wantSecret: "myhex123",
		},
		{
			name:       "explicit str tag",
			existing:   "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: !!str myhex123\n  cookie_secure: true\n",
			wantSecret: "myhex123",
		},
		{
			name:       "multiline plain scalar continuation",
			existing:   "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: myhex123\n    continued\n  cookie_secure: true\n",
			wantSecret: "myhex123 continued",
		},
	}
	for _, tc := range unsupported {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			existingPath, stagedPath, stagedYAML := writePair(t, tc.existing)
			if out, err := runScript(existingPath, stagedPath, toolBin); err == nil {
				t.Fatalf("fallback unexpectedly accepted unsupported syntax:\n%s", out)
			}
			gotStaged, err := os.ReadFile(stagedPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotStaged) != stagedYAML {
				t.Fatalf("fallback overwrote staged config on failure:\n%s", gotStaged)
			}
			gotExisting, err := os.ReadFile(existingPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotExisting) != tc.existing {
				t.Fatalf("fallback modified existing config:\n%s", gotExisting)
			}
			if !hasPyYAML {
				return
			}
			existingPath2, stagedPath2, _ := writePair(t, tc.existing)
			fullPath := toolBin + ":" + os.Getenv("PATH")
			if out, err := runScript(existingPath2, stagedPath2, fullPath); err != nil {
				t.Fatalf("PyYAML path failed for supported YAML: %v\n%s", err, out)
			}
			cfg, err := config.LoadHubConfig(stagedPath2)
			if err != nil {
				t.Fatalf("parse updated config: %v", err)
			}
			if cfg.SessionSecret != tc.wantSecret {
				t.Fatalf("session_secret = %q, want %q", cfg.SessionSecret, tc.wantSecret)
			}
		})
	}
}

func TestDeployInstallAgentRefusesPlaintextRemoteHTTP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		probe string
	}{
		{"fresh install", "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n"},
		{"existing agent token rerun", "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &mockDeployRunner{probe: tc.probe}
			deps, _ := baseDeployDeps(t, runner)
			opts := deployOptions{
				Target:       "ops@vps.example.com",
				SSHPort:      22,
				TLS:          "none",
				BaseURL:      "http://vps.example.com",
				InstallAgent: true,
				Email:        "ops@example.com",
			}
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 2 {
				t.Fatalf("exit code = %d, want 2 (stdout=%s stderr=%s)", code, out.String(), errOut.String())
			}
			if calls := runner.snapshot(); len(calls) != 0 {
				t.Fatalf("plaintext agent deploy ran remote commands: %+v", calls)
			}
			if runner.scpFiles != nil {
				if _, ok := runner.scpFiles["agent.yaml"]; ok {
					t.Fatalf("plaintext agent deploy uploaded agent config")
				}
			}
			if len(runner.stdinSnapshot()) != 0 {
				t.Fatalf("plaintext agent deploy enrolled via stdin")
			}
		})
	}
	t.Run("derived plaintext base URL with existing token", func(t *testing.T) {
		t.Parallel()
		runner := &mockDeployRunner{probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n"}
		deps, _ := baseDeployDeps(t, runner)
		opts := deployOptions{Target: "ops@vps.example.com", SSHPort: 22, TLS: "none", InstallAgent: true, Email: "ops@example.com"}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 2 {
			t.Fatalf("exit code = %d, want 2 (stdout=%s stderr=%s)", code, out.String(), errOut.String())
		}
		if calls := runner.snapshot(); len(calls) != 1 || !strings.Contains(deployCallText(calls[0]), "VF_OS=") {
			t.Fatalf("derived plaintext deploy should stop after probe, calls: %+v", calls)
		}
		if runner.scpFiles != nil {
			t.Fatalf("derived plaintext deploy uploaded files: %v", runner.scpFiles)
		}
		if len(runner.stdinSnapshot()) != 0 {
			t.Fatalf("derived plaintext deploy enrolled via stdin")
		}
	})
	if err := validateDeployOptions(deployOptions{Target: "ops@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://127.0.0.1:8080", InstallAgent: true}); err != nil {
		t.Fatalf("loopback http with --install-agent rejected: %v", err)
	}
	if err := validateDeployOptions(deployOptions{Target: "ops@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com", InstallAgent: true}); err != nil {
		t.Fatalf("https with --install-agent rejected: %v", err)
	}
}

func TestDeploySanitizesCredentialErrors(t *testing.T) {
	t.Parallel()
	const adminPassword = "s3cretAdmin!Pass"
	const apiKey = "vfk_super_secret_key_42"
	const rawToken = "vfe_super_secret_token_42"
	opts := deployOptions{
		Target:  "root@frog.example.com",
		SSHPort: 22,
		Profile: "vps-web",
		TLS:     "acme",
		BaseURL: "https://frog.example.com",
		Email:   "ops@example.com",
	}

	t.Run("enrollment token API error echoes secrets", func(t *testing.T) {
		t.Parallel()
		for _, jsonMode := range []bool{false, true} {
			runner := &mockDeployRunner{
				probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
				initOut: "created admin ops@example.com\n  password: " + adminPassword + "\n\napi key created\n  key:      " + apiKey + "\n",
			}
			deps, _ := baseDeployDeps(t, runner)
			deps.Health = &http.Client{Transport: &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
				if path == "/api/v1/enrollment-tokens" {
					return http.StatusInternalServerError, `{"error":"rejected api key ` + apiKey + ` for admin ` + adminPassword + `"}`
				}
				return http.StatusOK, `{}`
			}}}
			o := opts
			o.JSON = jsonMode
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), o, deps, &out, &errOut); code == 0 {
				t.Fatalf("runDeploy succeeded despite enrollment token failure")
			}
			deployAssertNoSecrets(t, out.String(), errOut.String(), apiKey, adminPassword)
			if strings.Contains(out.String(), "vfe_") || strings.Contains(errOut.String(), "vfe_") {
				t.Fatalf("token pattern leaked in output:\nstdout=%s\nstderr=%s", out.String(), errOut.String())
			}
		}
	})

	t.Run("SSH enroll stderr echoes raw token", func(t *testing.T) {
		t.Parallel()
		for _, jsonMode := range []bool{false, true} {
			runner := &mockDeployRunner{
				probe:        "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
				initOut:      "created admin ops@example.com\n  password: " + adminPassword + "\n\napi key created\n  key:      " + apiKey + "\n",
				enrollErr:    errors.New("exit status 1"),
				enrollStderr: "fatal: enrollment failed for token " + rawToken + " key " + apiKey + "\n",
			}
			deps, _ := baseDeployDeps(t, runner)
			deps.Health = &http.Client{Transport: &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
				if path == "/api/v1/enrollment-tokens" {
					return http.StatusCreated, `{"raw_token":"` + rawToken + `"}`
				}
				return http.StatusOK, `{}`
			}}}
			o := opts
			o.JSON = jsonMode
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), o, deps, &out, &errOut); code == 0 {
				t.Fatalf("runDeploy succeeded despite enroll failure")
			}
			deployAssertNoSecrets(t, out.String(), errOut.String(), rawToken, apiKey, adminPassword)
			if strings.Contains(out.String(), "vfe_") || strings.Contains(errOut.String(), "vfe_") {
				t.Fatalf("token pattern leaked in output:\nstdout=%s\nstderr=%s", out.String(), errOut.String())
			}
			if deployFindText(runner.snapshot(), "enable --now vulnfrog-agent") >= 0 || deployFindText(runner.snapshot(), "restart vulnfrog-agent") >= 0 {
				t.Fatalf("failed enrollment still started vulnfrog-agent service")
			}
		}
	})
}

func TestDeployPartialInitPersistsBootstrapCredentials(t *testing.T) {
	t.Parallel()
	const adminPassword = "partialAdminPass!42"
	runner := &mockDeployRunner{
		probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n",
		initOut: "created admin ops@example.com\n  password: " + adminPassword + "\n",
		initErr: errors.New("exit status 1"),
	}
	deps, configPath := baseDeployDeps(t, runner)
	opts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		Profile:          "vps-web",
		TLS:              "acme",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		SkipAgentInstall: true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 1 {
		t.Fatalf("runDeploy exit = %d, want 1 (stderr=%s)", code, errOut.String())
	}
	deployAssertNoSecrets(t, out.String(), errOut.String(), adminPassword)
	matches := deployBootstrapFiles(t, configPath, 1)
	deployReadBootstrapFile(t, matches[0], adminPassword)
}

func TestDeployBootstrapFilesNeverOverwrite(t *testing.T) {
	t.Parallel()
	runnerFor := func(password, apiKey string) *mockDeployRunner {
		return &mockDeployRunner{
			probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n",
			initOut: "created admin ops@example.com\n  password: " + password + "\n\napi key created\n  key:      " + apiKey + "\n",
		}
	}
	opts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		Profile:          "vps-web",
		TLS:              "acme",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		SkipAgentInstall: true,
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	runOnce := func(runner *mockDeployRunner) {
		deps := baseDeployDepsWithConfig(t, runner, configPath)
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
	}
	runOnce(runnerFor("firstPass!1", "vfk_first_key"))
	runOnce(runnerFor("secondPass!2", "vfk_second_key"))
	matches := deployBootstrapFiles(t, configPath, 2)
	if matches[0] == matches[1] {
		t.Fatalf("bootstrap filenames collided: %v", matches)
	}
	contents := map[string]string{}
	for _, path := range matches {
		contents[path] = deployReadBootstrapFile(t, path)
	}
	foundFirst, foundSecond := false, false
	for _, data := range contents {
		if strings.Contains(data, "firstPass!1") && strings.Contains(data, "vfk_first_key") {
			foundFirst = true
		}
		if strings.Contains(data, "secondPass!2") && strings.Contains(data, "vfk_second_key") {
			foundSecond = true
		}
	}
	if !foundFirst || !foundSecond {
		t.Fatalf("bootstrap files lost credentials: %v", contents)
	}
}

func TestDeployProbeEmptyTokenDoesNotSkipEnrollment(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	binary := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(binary, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(dir, "agent.token")
	if err := os.WriteFile(token, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	values := deployProbeWithPaths(t, binary, token, "0 755")
	if values["VF_AGENT_TOKEN"] != "0" {
		t.Fatalf("empty agent.token reported VF_AGENT_TOKEN=%q", values["VF_AGENT_TOKEN"])
	}
	probe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=" + values["VF_AGENT_TOKEN"] + "\nVF_AGENT_CONFIG=0\n"
	t.Run("enrolls when token file is empty", func(t *testing.T) {
		t.Parallel()
		runner := &mockDeployRunner{
			probe:     probe,
			initOut:   "api key created\n  key:      vfk_enroll_key\n",
			enrollOut: "Enrolled host hst_empty_token in workspace ws_default\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
			if path == "/api/v1/enrollment-tokens" {
				return http.StatusCreated, `{"raw_token":"vfe_enroll_token"}`
			}
			return http.StatusOK, `{"hosts":[]}`
		}}}
		opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com"}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		if len(runner.stdinSnapshot()) != 1 {
			t.Fatalf("empty token skipped enrollment: stdin calls = %d", len(runner.stdinSnapshot()))
		}
		if deployFindText(runner.snapshot(), "test ! -L "+deployRemoteAgentToken) < 0 {
			t.Fatalf("missing post-enroll token verification")
		}
		if deployFindText(runner.snapshot(), "enable --now vulnfrog-agent") < 0 {
			t.Fatalf("enrolled agent service was not started")
		}
	})
	t.Run("does not start service when post-enroll token verification fails", func(t *testing.T) {
		t.Parallel()
		runner := &mockDeployRunner{
			probe:      probe,
			initOut:    "api key created\n  key:      vfk_enroll_key\n",
			enrollOut:  "Enrolled host hst_empty_token in workspace ws_default\n",
			failSubstr: "test ! -L " + deployRemoteAgentToken,
			failErr:    errors.New("exit status 1"),
			failStderr: "agent.token is missing or invalid\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
			if path == "/api/v1/enrollment-tokens" {
				return http.StatusCreated, `{"raw_token":"vfe_enroll_token"}`
			}
			return http.StatusOK, `{}`
		}}}
		opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com"}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code == 0 {
			t.Fatalf("runDeploy succeeded despite failed post-enroll token verification")
		}
		if deployFindText(runner.snapshot(), "enable --now vulnfrog-agent") >= 0 || deployFindText(runner.snapshot(), "restart vulnfrog-agent") >= 0 {
			t.Fatalf("failed post-enroll verification still started vulnfrog-agent service")
		}
	})
	t.Run("does not start service when empty token and no api key", func(t *testing.T) {
		t.Parallel()
		probeNoInit := strings.Replace(probe, "VF_DB=0\nVF_CONFIG=0", "VF_DB=1\nVF_CONFIG=1", 1)
		runner := &mockDeployRunner{probe: probeNoInit}
		deps, _ := baseDeployDeps(t, runner)
		opts := deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com"}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		if deployFindText(runner.snapshot(), "enable --now vulnfrog-agent") >= 0 || deployFindText(runner.snapshot(), "restart vulnfrog-agent") >= 0 {
			t.Fatalf("empty agent.token started an unenrolled service")
		}
		if !strings.Contains(out.String(), "sudo /usr/local/bin/vulnfrog-agent pair") {
			t.Fatalf("missing pairing next steps:\n%s", out.String())
		}
	})
}

func TestDeployReadinessCanonicalURLACMEAndIPv6Loopback(t *testing.T) {
	t.Parallel()
	invalid := []deployOptions{
		{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog.example.com?"},
		{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog..example.com"},
		{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://.frog.example.com"},
		{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog.example.com."},
		{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://-frog.example.com"},
		{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog-.example.com"},
		{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog.example.com:8443"},
	}
	for _, opts := range invalid {
		if err := validateDeployOptions(opts); err == nil {
			t.Fatalf("validateDeployOptions accepted invalid URL %q", opts.BaseURL)
		}
		runner := &mockDeployRunner{}
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 2 {
			t.Fatalf("runDeploy exit = %d for %q, want 2", code, opts.BaseURL)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("invalid URL ran remote commands: %+v", runner.snapshot())
		}
	}
	if err := validateDeployOptions(deployOptions{Target: "root@frog.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog.example.com:443"}); err != nil {
		t.Fatalf("explicit ACME port 443 rejected: %v", err)
	}
	if got := deployRemoteProbeURL("[::1]:8080", "/api/v1/ready"); got != "http://[::1]:8080/api/v1/ready" {
		t.Fatalf("IPv6 readiness URL = %q", got)
	}
	if got := deployRemoteHealthURL("[::1]:8080"); got != "http://[::1]:8080/api/v1/health" {
		t.Fatalf("IPv6 health URL = %q", got)
	}
	script := renderDeployRemoteProbeScript("http://[::1]:8080/api/v1/ready", "")
	if !strings.Contains(script, "curl -g ") || !strings.Contains(script, "http://[::1]:8080/api/v1/ready") {
		t.Fatalf("IPv6 probe script missing curl -g or IPv6 URL:\n%s", script)
	}
}

type deployRedirectTransport struct {
	mu       sync.Mutex
	paths    []string
	fromPath string
	toPath   string
}

func (t *deployRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	t.paths = append(t.paths, req.URL.Path)
	t.mu.Unlock()
	status := http.StatusNotFound
	header := make(http.Header)
	body := "{}"
	switch req.URL.Path {
	case t.fromPath:
		status = http.StatusFound
		header.Set("Location", t.toPath)
		body = ""
	case t.toPath:
		status = http.StatusOK
		body = "{}"
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func TestDeployReadinessDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		fromPath string
		toPath   string
		wait     func(context.Context, deployDeps, string) error
	}{
		{"ready redirect", "/api/v1/ready", "/api/v1/ready-ok", waitForDeployReady},
		{"health redirect", "/api/v1/health", "/api/v1/health-ok", waitForDeployHealth},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			transport := &deployRedirectTransport{fromPath: tc.fromPath, toPath: tc.toPath}
			client := &http.Client{Transport: transport}
			deps := deployDeps{Health: client, Sleep: func(time.Duration) {}}
			if err := tc.wait(context.Background(), deps, "https://frog.example.com"); err == nil {
				t.Fatalf("redirect was treated as HTTP 200 readiness")
			}
			for _, path := range transport.paths {
				if path == tc.toPath {
					t.Fatalf("readiness client followed redirect to %s (paths=%v)", tc.toPath, transport.paths)
				}
			}
			if client.CheckRedirect != nil {
				t.Fatalf("readiness probe mutated caller's HTTP client CheckRedirect")
			}
		})
	}
}

func TestDeployDryRunNonProfileInstallAgentIncludesSteps(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{}
	deps, configPath := baseDeployDeps(t, runner)
	opts := deployOptions{
		Target:       "root@frog.example.com",
		SSHPort:      22,
		TLS:          "acme",
		BaseURL:      "https://frog.example.com",
		InstallAgent: true,
		DryRun:       true,
		JSON:         true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("dry-run exit = %d, stderr=%s", code, errOut.String())
	}
	var result deployResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode dry-run json: %v\n%s", err, out.String())
	}
	joined := strings.Join(result.Steps, "\n")
	for _, want := range []string{"install local agent binary", "--enroll-stdin", "/etc/vulnfrog/agent.yaml"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("dry-run steps missing %q:\n%s", want, joined)
		}
	}
	if len(runner.snapshot()) != 0 {
		t.Fatalf("dry-run executed remote commands: %+v", runner.snapshot())
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote config file")
	}
}

type deployForbiddenTransport struct {
	t *testing.T
}

func (tr deployForbiddenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.t.Fatalf("operator-local HTTP client must not be called for remote loopback URL: %s %s", req.Method, req.URL)
	return nil, errors.New("unreachable")
}

func TestDeployRemoteLoopbackNeverContactsOperatorLocalHTTP(t *testing.T) {
	t.Parallel()
	for _, baseURL := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		t.Run(baseURL, func(t *testing.T) {
			t.Parallel()
			const adminPassword = "loopbackAdminPass!1"
			const apiKey = "vfk_loopback_secret_key"
			runner := &mockDeployRunner{
				probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
				initOut: "created admin ops@example.com\n  password: " + adminPassword + "\n\napi key created\n  key:      " + apiKey + "\n",
			}
			deps, configPath := baseDeployDeps(t, runner)
			deps.Health = &http.Client{Transport: deployForbiddenTransport{t: t}}
			opts := deployOptions{
				Target:          "root@vps.example.com",
				SSHPort:         22,
				TLS:             "none",
				BaseURL:         baseURL,
				Email:           "ops@example.com",
				InstallAgent:    true,
				SkipAgentMirror: true,
				JSON:            true,
			}
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
				t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
			}
			deployAssertNoSecrets(t, out.String(), errOut.String(), adminPassword, apiKey)
			if len(runner.stdinSnapshot()) != 0 {
				t.Fatalf("remote loopback deploy attempted enrollment via stdin: %+v", runner.stdinSnapshot())
			}
			calls := runner.snapshot()
			if deployFindText(calls, "enable --now vulnfrog-agent") >= 0 || deployFindText(calls, "restart vulnfrog-agent") >= 0 {
				t.Fatalf("remote loopback deploy started unenrolled agent service\ncalls: %+v", calls)
			}
			if deployFindText(calls, "vulnfrog-agent-linux-amd64") < 0 || deployFindText(calls, "/etc/vulnfrog/agent.yaml") < 0 {
				t.Fatalf("remote loopback deploy did not install agent binary/config\ncalls: %+v", calls)
			}
			var result deployResult
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatalf("decode deploy result: %v\n%s", err, out.String())
			}
			if result.APIKeySaved || !result.AgentInstalled || result.AgentEnrolled || result.EnrolledHostID != "" || result.FirstSnapshotStatus != "unverified" || result.FirstSnapshotObserved {
				t.Fatalf("unexpected loopback agent result: %+v", result)
			}
			if _, err := os.Stat(configPath); !os.IsNotExist(err) {
				t.Fatalf("remote loopback deploy wrote operator CLI config at %s (err=%v)", configPath, err)
			}
			joined := strings.Join(result.NextSteps, "\n")
			for _, want := range []string{"pair --config /etc/vulnfrog/agent.yaml --server " + baseURL, "systemctl enable --now vulnfrog-agent"} {
				if !strings.Contains(joined, want) {
					t.Fatalf("loopback next steps missing %q:\n%s", want, joined)
				}
			}
			matches := deployBootstrapFiles(t, configPath, 1)
			deployReadBootstrapFile(t, matches[0], adminPassword, apiKey)
		})
	}
}

func TestDeployInstallAgentBootstrapProtected(t *testing.T) {
	t.Parallel()
	const adminPassword = "standaloneAdmin!Pass"
	const apiKey = "vfk_standalone_secret_key"
	initOut := "created admin ops@example.com\n  password: " + adminPassword + "\n\napi key created\n  key:      " + apiKey + "\n"
	cases := []struct {
		name       string
		json       bool
		failEnroll bool
	}{
		{"success text", false, false},
		{"success json", true, false},
		{"enrollment failure text", false, true},
		{"enrollment failure json", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &mockDeployRunner{
				probe:     "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
				initOut:   initOut,
				enrollOut: "Enrolled host hst_standalone in workspace ws_default\n",
			}
			if tc.failEnroll {
				runner.enrollErr = errors.New("exit status 1")
				runner.enrollStderr = "enrollment failed\n"
			}
			transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
				switch path {
				case "/api/v1/enrollment-tokens":
					return http.StatusCreated, `{"raw_token":"vfe_standalone_token"}`
				case "/api/v1/hosts/hst_standalone":
					return http.StatusOK, `{"host":{"id":"hst_standalone"},"latest_snapshot":null}`
				}
				return http.StatusOK, `{}`
			}}
			deps, configPath := baseDeployDeps(t, runner)
			deps.Health = &http.Client{Transport: transport}
			opts := deployOptions{
				Target:          "root@vps.example.com",
				SSHPort:         22,
				TLS:             "none",
				BaseURL:         "https://vps.example.com",
				Email:           "ops@example.com",
				InstallAgent:    true,
				SkipAgentMirror: true,
				JSON:            tc.json,
			}
			var out, errOut bytes.Buffer
			code := runDeploy(context.Background(), opts, deps, &out, &errOut)
			if tc.failEnroll {
				if code == 0 {
					t.Fatalf("runDeploy succeeded despite enrollment failure")
				}
			} else if code != 0 {
				t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
			}
			deployAssertNoSecrets(t, out.String(), errOut.String(), adminPassword, apiKey)
			matches := deployBootstrapFiles(t, configPath, 1)
			deployReadBootstrapFile(t, matches[0], adminPassword, apiKey)
			if tc.json && !tc.failEnroll {
				var result deployResult
				if err := json.Unmarshal(out.Bytes(), &result); err != nil {
					t.Fatalf("decode JSON output: %v\n%s", err, out.String())
				}
				if result.BootstrapCredentialsFile != matches[0] {
					t.Fatalf("bootstrap_credentials_file = %q, want %q", result.BootstrapCredentialsFile, matches[0])
				}
			}
		})
	}
}

type deployProbeRunOptions struct {
	extraBins          map[string]string
	includeSystem      bool
	deployOpts         *deployOptions
	shellFallbackMocks bool
}

func runDeployProbeWithConfigPaths(t *testing.T, serverConfig, agentConfig, binary, agentBinary string, opts deployProbeRunOptions) (map[string]string, string, string, error) {
	t.Helper()
	script := deployProbeScript()
	if opts.deployOpts != nil {
		script = deployProbeScriptForOptions(*opts.deployOpts)
	}
	pathEnv := "/usr/bin:/bin:/usr/sbin:/sbin"
	if opts.shellFallbackMocks && len(opts.extraBins) == 0 && !opts.includeSystem {
		script = "sudo() { if [ \"$1\" = \"-n\" ]; then shift; fi; \"$@\"; }\npython3() { return 1; }\nstat() { printf '0 755\\n'; }\n" + script
	} else {
		mockBin := t.TempDir()
		deployWriteExecutable(t, filepath.Join(mockBin, "sudo"), "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then shift; fi\nexec \"$@\"\n")
		deployWriteExecutable(t, filepath.Join(mockBin, "stat"), "#!/bin/sh\nprintf '0 755\\n'\n")
		for name, content := range opts.extraBins {
			deployWriteExecutable(t, filepath.Join(mockBin, name), content)
		}
		pathEnv = mockBin + ":/usr/bin:/bin:/usr/sbin:/sbin"
		if opts.includeSystem {
			pathEnv = mockBin + ":" + os.Getenv("PATH")
		}
	}
	script = strings.ReplaceAll(script, deployRemoteAgentBinary, agentBinary)
	script = strings.ReplaceAll(script, deployRemoteBinary, binary)
	script = strings.ReplaceAll(script, deployRemoteAgentToken, filepath.Join(t.TempDir(), "agent.token"))
	script = strings.ReplaceAll(script, deployRemoteDB, filepath.Join(t.TempDir(), "vulnfrog.db"))
	script = strings.ReplaceAll(script, deployRemoteAgentConfig, agentConfig)
	script = strings.ReplaceAll(script, deployRemoteConfig, serverConfig)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + pathEnv}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return parseDeployProbe(stdout.String()), stdout.String(), stderr.String(), err
}

func deployProbeWithConfigPaths(t *testing.T, serverConfig, agentConfig, binary, agentBinary string) (map[string]string, string) {
	t.Helper()
	values, stdout, stderr, err := runDeployProbeWithConfigPaths(t, serverConfig, agentConfig, binary, agentBinary, deployProbeRunOptions{})
	if err != nil {
		t.Fatalf("probe script failed: %v\n%s%s", err, stdout, stderr)
	}
	return values, stdout + stderr
}

func runDeployProbeWithYAML(t *testing.T, serverYAML, agentYAML string, opts deployProbeRunOptions) (map[string]string, string, string, error) {
	t.Helper()
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "missing-server.yaml")
	agentPath := filepath.Join(dir, "missing-agent.yaml")
	if serverYAML != "" {
		serverPath = filepath.Join(dir, "server.yaml")
		if err := os.WriteFile(serverPath, []byte(serverYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if agentYAML != "" {
		agentPath = filepath.Join(dir, "agent.yaml")
		if err := os.WriteFile(agentPath, []byte(agentYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return runDeployProbeWithConfigPaths(t, serverPath, agentPath,
		filepath.Join(dir, "missing-vulnfrog"), filepath.Join(dir, "missing-vulnfrog-agent"), opts)
}

func runDeployProbeFallback(t *testing.T, serverYAML, agentYAML string) (map[string]string, string, string, error) {
	t.Helper()
	return runDeployProbeWithYAML(t, serverYAML, agentYAML, deployProbeRunOptions{shellFallbackMocks: true})
}

func deployProbeFixtureWithTLS(values map[string]string) string {
	var b strings.Builder
	b.WriteString("VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_BINARY_TLS_MIN=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n")
	for _, key := range []string{"VF_SERVER_TLS_MIN", "VF_SERVER_TLS_OUTBOUND_MIN", "VF_AGENT_TLS_MIN"} {
		if v := values[key]; v != "" {
			b.WriteString(key + "=" + v + "\n")
		}
	}
	return b.String()
}

func TestDeployRejectsOldServerBinaryForTLS13(t *testing.T) {
	clearDeployTLSEnv(t)
	oldProbe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n"
	baseOpts := deployOptions{
		Target:          "root@vps.example.com",
		SSHPort:         22,
		TLS:             "none",
		BaseURL:         "https://vps.example.com",
		Email:           "ops@example.com",
		SkipAgentMirror: true,
	}

	for _, tc := range []struct {
		name string
		set  func(*deployOptions)
	}{
		{"inbound tls 1.3", func(o *deployOptions) { o.TLSMinVersion = "1.3" }},
		{"outbound tls 1.3", func(o *deployOptions) { o.TLSOutboundMinVersion = "1.3" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOpts
			tc.set(&opts)
			runner := &mockDeployRunner{probe: oldProbe}
			deps, _ := baseDeployDeps(t, runner)
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 1 {
				t.Fatalf("runDeploy exit = %d, want 1 (stderr=%s)", code, errOut.String())
			}
			for _, want := range []string{
				"predates TLS minimum-version enforcement",
				"--tls-min-version",
				"--tls-outbound-min-version",
				"sudo vulnfrog upgrade",
				deployRemoteBinary,
			} {
				if !strings.Contains(errOut.String(), want) {
					t.Fatalf("stderr missing %q:\n%s", want, errOut.String())
				}
			}
			calls := runner.snapshot()
			if len(calls) != 1 || !strings.Contains(deployCallText(calls[0]), "VF_OS=") {
				t.Fatalf("failed deploy should stop after probe, calls: %+v", calls)
			}
			if len(runner.scpFiles) != 0 {
				t.Fatalf("failed deploy uploaded files: %v", runner.scpFiles)
			}
		})
	}

	t.Run("supported binary deploys tls 1.3", func(t *testing.T) {
		opts := baseOpts
		opts.TLSMinVersion = "1.3"
		runner := &mockDeployRunner{probe: oldProbe + "VF_BINARY_TLS_MIN=1\n"}
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		var doc deployServerYAML
		if err := yaml.Unmarshal(runner.scpFiles["server.yaml"], &doc); err != nil {
			t.Fatalf("parse uploaded server yaml: %v", err)
		}
		if doc.Server.TLS == nil || doc.Server.TLS.MinVersion != "1.3" {
			t.Fatalf("uploaded server tls = %+v, want min_version 1.3", doc.Server.TLS)
		}
	})

	t.Run("default tls 1.2 accepts old binary", func(t *testing.T) {
		runner := &mockDeployRunner{probe: oldProbe}
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), baseOpts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
	})
}

func TestDeployRejectsOldAgentBinaryForAgentTLS13(t *testing.T) {
	clearDeployTLSEnv(t)
	oldProbe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_BINARY_TLS_MIN=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_BINARY_TLS_MIN=0\nVF_AGENT_CONFIG=1\n"
	cases := []struct {
		name  string
		opts  deployOptions
		probe string
	}{
		{
			name: "install agent",
			opts: deployOptions{
				Target:             "root@vps.example.com",
				SSHPort:            22,
				TLS:                "none",
				BaseURL:            "https://vps.example.com",
				Email:              "ops@example.com",
				InstallAgent:       true,
				SkipAgentMirror:    true,
				AgentTLSMinVersion: "1.3",
			},
			probe: oldProbe,
		},
		{
			name: "vps-web with omitted support flag",
			opts: deployOptions{
				Target:             "root@frog.example.com",
				SSHPort:            22,
				Profile:            "vps-web",
				TLS:                "acme",
				BaseURL:            "https://frog.example.com",
				Email:              "ops@example.com",
				SkipAgentMirror:    true,
				AgentTLSMinVersion: "1.3",
			},
			probe: strings.Replace(oldProbe, "VF_AGENT_BINARY_TLS_MIN=0\n", "", 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockDeployRunner{probe: tc.probe}
			deps, _ := baseDeployDeps(t, runner)
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), tc.opts, deps, &out, &errOut); code != 1 {
				t.Fatalf("runDeploy exit = %d, want 1 (stderr=%s)", code, errOut.String())
			}
			for _, want := range []string{
				"predates TLS minimum-version enforcement",
				"--tls-min-version",
				"sudo vulnfrog-agent upgrade",
				deployRemoteAgentBinary,
			} {
				if !strings.Contains(errOut.String(), want) {
					t.Fatalf("stderr missing %q:\n%s", want, errOut.String())
				}
			}
			calls := runner.snapshot()
			if len(calls) != 1 || !strings.Contains(deployCallText(calls[0]), "VF_OS=") {
				t.Fatalf("failed deploy should stop after probe, calls: %+v", calls)
			}
			if len(runner.scpFiles) != 0 {
				t.Fatalf("failed deploy uploaded files: %v", runner.scpFiles)
			}
		})
	}

	t.Run("supported binary deploys agent tls 1.3", func(t *testing.T) {
		opts := deployOptions{
			Target:             "root@vps.example.com",
			SSHPort:            22,
			TLS:                "none",
			BaseURL:            "https://vps.example.com",
			Email:              "ops@example.com",
			InstallAgent:       true,
			SkipAgentMirror:    true,
			AgentTLSMinVersion: "1.3",
		}
		runner := &mockDeployRunner{probe: strings.Replace(oldProbe, "VF_AGENT_BINARY_TLS_MIN=0", "VF_AGENT_BINARY_TLS_MIN=1", 1)}
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		var doc deployAgentYAML
		if err := yaml.Unmarshal(runner.scpFiles["agent.yaml"], &doc); err != nil {
			t.Fatalf("parse uploaded agent yaml: %v", err)
		}
		if doc.TLSMinVersion != "1.3" {
			t.Fatalf("uploaded agent tls_min_version = %q, want 1.3", doc.TLSMinVersion)
		}
	})
}

const deployProbeTLS13Fixture = "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_BINARY_TLS_MIN=1\nVF_DB=1\nVF_CONFIG=1\nVF_SERVER_TLS_MIN=1.3\nVF_SERVER_TLS_OUTBOUND_MIN=1.3\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_TLS_MIN=1.3\nVF_AGENT_CONFIG=1\n"

func TestDeployRedeployPreservesRemoteTLSMinimums(t *testing.T) {
	clearDeployTLSEnv(t)
	opts := deployOptions{
		Target:          "root@vps.example.com",
		SSHPort:         22,
		TLS:             "none",
		BaseURL:         "https://vps.example.com",
		Email:           "ops@example.com",
		InstallAgent:    true,
		SkipAgentMirror: true,
	}
	runner := &mockDeployRunner{probe: deployProbeTLS13Fixture}
	deps, _ := baseDeployDeps(t, runner)
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	var serverDoc deployServerYAML
	if err := yaml.Unmarshal(runner.scpFiles["server.yaml"], &serverDoc); err != nil {
		t.Fatalf("parse uploaded server yaml: %v", err)
	}
	if serverDoc.Server.TLS == nil || serverDoc.Server.TLS.MinVersion != "1.3" || serverDoc.Server.TLS.OutboundMinVersion != "1.3" {
		t.Fatalf("uploaded server tls = %+v, want min_version and outbound_min_version 1.3", serverDoc.Server.TLS)
	}
	if _, ok := runner.scpFiles["agent.yaml"]; ok {
		t.Fatalf("rerun without agent config flags rewrote agent.yaml; existing TLS 1.3 config should be preserved")
	}
}

func TestDeployExplicitTLSMinimumOverridesProbedValues(t *testing.T) {
	clearDeployTLSEnv(t)
	opts := deployOptions{
		Target:                "root@frog.example.com",
		SSHPort:               22,
		TLS:                   "acme",
		BaseURL:               "https://frog.example.com",
		Email:                 "ops@example.com",
		InstallAgent:          true,
		SkipAgentMirror:       true,
		TLSMinVersion:         "1.2",
		TLSOutboundMinVersion: "1.2",
		AgentTLSMinVersion:    "1.2",
	}
	runner := &mockDeployRunner{probe: deployProbeTLS13Fixture}
	deps, _ := baseDeployDeps(t, runner)
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	serverYAML := string(runner.scpFiles["server.yaml"])
	var serverDoc deployServerYAML
	if err := yaml.Unmarshal([]byte(serverYAML), &serverDoc); err != nil {
		t.Fatalf("parse uploaded server yaml: %v", err)
	}
	if serverDoc.Server.TLS == nil || serverDoc.Server.TLS.MinVersion != "1.2" || serverDoc.Server.TLS.OutboundMinVersion != "1.2" {
		t.Fatalf("uploaded server tls = %+v, want min_version and outbound_min_version 1.2", serverDoc.Server.TLS)
	}
	agentYAML := string(runner.scpFiles["agent.yaml"])
	var agentDoc deployAgentYAML
	if err := yaml.Unmarshal([]byte(agentYAML), &agentDoc); err != nil {
		t.Fatalf("parse uploaded agent yaml: %v", err)
	}
	if agentDoc.TLSMinVersion != "1.2" {
		t.Fatalf("uploaded agent tls_min_version = %q, want 1.2", agentDoc.TLSMinVersion)
	}
	if strings.Contains(serverYAML, "1.3") || strings.Contains(agentYAML, "1.3") {
		t.Fatalf("explicit 1.2 override preserved probed 1.3:\n%s\n%s", serverYAML, agentYAML)
	}
}

func TestDeployProbeExtractsExistingTLSMinimums(t *testing.T) {
	t.Parallel()
	const secret = "super_secret_session_hex_9f8e7d6c"
	cases := []struct {
		name       string
		serverYAML string
		agentYAML  string
		want       map[string]string
	}{
		{
			name:       "quoted values under server tls and agent wrapper",
			serverYAML: "server:\n  listen_addr: \"127.0.0.1:8080\"\n  session_secret: '" + secret + "'\n  tls:\n    mode: \"acme\"\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n",
			agentYAML:  "agent:\n  server_url: https://frog.example.com\n  tls_min_version: \"1.3\"\n",
			want: map[string]string{
				"VF_SERVER_TLS_MIN":          "1.3",
				"VF_SERVER_TLS_OUTBOUND_MIN": "1.3",
				"VF_AGENT_TLS_MIN":           "1.3",
			},
		},
		{
			name:       "unquoted and single quoted scalars and flat agent config",
			serverYAML: "server:\n  session_secret: " + secret + "\n  tls:\n    min_version: 1.3\n    outbound_min_version: '1.3' # keep 1.3\n",
			agentYAML:  "server_url: https://frog.example.com\ntls_min_version: '1.3'\n",
			want: map[string]string{
				"VF_SERVER_TLS_MIN":          "1.3",
				"VF_SERVER_TLS_OUTBOUND_MIN": "1.3",
				"VF_AGENT_TLS_MIN":           "1.3",
			},
		},
		{
			name:       "missing tls settings yield no probe values",
			serverYAML: "server:\n  session_secret: " + secret + "\n",
			agentYAML:  "agent:\n  server_url: https://frog.example.com\n",
			want:       map[string]string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			serverPath := filepath.Join(dir, "server.yaml")
			agentPath := filepath.Join(dir, "agent.yaml")
			if err := os.WriteFile(serverPath, []byte(tc.serverYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(agentPath, []byte(tc.agentYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			values, raw := deployProbeWithConfigPaths(t,
				serverPath,
				agentPath,
				filepath.Join(dir, "missing-vulnfrog"),
				filepath.Join(dir, "missing-vulnfrog-agent"),
			)
			if strings.Contains(raw, secret) || strings.Contains(raw, "session_secret") {
				t.Fatalf("probe output leaked session_secret:\n%s", raw)
			}
			for _, key := range []string{"VF_SERVER_TLS_MIN", "VF_SERVER_TLS_OUTBOUND_MIN", "VF_AGENT_TLS_MIN"} {
				if got, want := values[key], tc.want[key]; got != want {
					t.Fatalf("%s = %q, want %q\nprobe output:\n%s", key, got, want, raw)
				}
			}
		})
	}
}

func TestDeployProbeFallbackBlockYAMLAndFlowRejection(t *testing.T) {
	const secret = "brace_secret_{not_leaked}_9f8e"
	runProbe := func(t *testing.T, serverYAML, agentYAML string) (map[string]string, string, string, error) {
		t.Helper()
		return runDeployProbeFallback(t, serverYAML, agentYAML)
	}
	t.Run("block config with braces in quoted secret and flat tls", func(t *testing.T) {
		t.Parallel()
		serverYAML := "session_secret: \"abc{def}ghi\"\nlisten_addr: 127.0.0.1:8080\ntls:\n  mode: acme\n  min_version: \"1.3\"\n  outbound_min_version: \"1.3\"\n"
		agentYAML := "tls_min_version: \"1.3\"\nagent:\n  server_url: https://frog.example.com\n"
		values, stdout, stderr, err := runProbe(t, serverYAML, agentYAML)
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" {
			t.Fatalf("server tls probe = %+v", values)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want empty for agent mapping without nested tls_min_version", got)
		}
		if strings.Contains(stdout+stderr, "abc{def}ghi") || strings.Contains(stdout+stderr, "session_secret") {
			t.Fatalf("probe output leaked session_secret:\n%s%s", stdout, stderr)
		}
	})
	t.Run("server mapping does not fall back to top-level tls", func(t *testing.T) {
		t.Parallel()
		serverYAML := "server:\n  session_secret: \"" + secret + "\"\ntls:\n  min_version: \"1.3\"\n  outbound_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runProbe(t, serverYAML, "server_url: https://frog.example.com\n")
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "" {
			t.Fatalf("top-level tls leaked through server mapping: %+v", values)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("probe output leaked session_secret:\n%s%s", stdout, stderr)
		}
	})
	t.Run("server and agent mappings prefer nested values", func(t *testing.T) {
		t.Parallel()
		serverYAML := "server:\n  session_secret: \"" + secret + "\"\n  tls:\n    min_version: \"1.2\"\n    outbound_min_version: \"1.3\"\ntls:\n  min_version: \"1.3\"\n  outbound_min_version: \"1.2\"\n"
		agentYAML := "agent:\n  server_url: https://frog.example.com\n  tls_min_version: \"1.2\"\ntls_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runProbe(t, serverYAML, agentYAML)
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.2" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" {
			t.Fatalf("server tls probe = %+v, want nested 1.2 and 1.3", values)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "1.2" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want nested 1.2", got)
		}
	})
	t.Run("null wrappers fall back to top level", func(t *testing.T) {
		t.Parallel()
		serverYAML := "server: null\nsession_secret: \"" + secret + "\"\ntls:\n  min_version: \"1.3\"\n  outbound_min_version: \"1.3\"\n"
		agentYAML := "agent: ~\ntls_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runProbe(t, serverYAML, agentYAML)
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" || values["VF_AGENT_TLS_MIN"] != "1.3" {
			t.Fatalf("null wrapper probe values = %+v", values)
		}
	})
	t.Run("probeDeploy surfaces probe failure", func(t *testing.T) {
		clearDeployTLSEnv(t)
		runner := &mockDeployRunner{
			failSubstr: "VF_OS=",
			failErr:    errors.New("exit status 1"),
			failStderr: "probe remote server.yaml: flow-style or unsupported YAML requires python3 with PyYAML\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		_, err := probeDeploy(context.Background(), deployOptions{
			Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com", Email: "ops@example.com",
		}, deps)
		if err == nil || !strings.Contains(err.Error(), "PyYAML") {
			t.Fatalf("probeDeploy error = %v, want PyYAML guidance", err)
		}
	})
	t.Run("flow style rejected without PyYAML", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name       string
			serverYAML string
			agentYAML  string
			wantLabel  string
		}{
			{
				name:       "root server flow",
				serverYAML: "server: {listen_addr: \"127.0.0.1:8080\", session_secret: \"" + secret + "\", tls: {mode: acme, min_version: \"1.3\", outbound_min_version: \"1.3\"}}\n",
				agentYAML:  "agent:\n  server_url: https://frog.example.com\n",
				wantLabel:  "server.yaml",
			},
			{
				name:       "server tls flow",
				serverYAML: "server:\n  session_secret: \"" + secret + "\"\n  tls: {mode: acme, min_version: \"1.3\", outbound_min_version: \"1.3\"}\n",
				agentYAML:  "server_url: https://frog.example.com\n",
				wantLabel:  "server.yaml",
			},
			{
				name:       "flat tls flow",
				serverYAML: "session_secret: \"" + secret + "\"\ntls: {mode: acme, min_version: \"1.3\"}\n",
				agentYAML:  "server_url: https://frog.example.com\n",
				wantLabel:  "server.yaml",
			},
			{
				name:       "root flow mapping",
				serverYAML: "{server: {session_secret: \"" + secret + "\", tls: {min_version: \"1.3\"}}}\n",
				agentYAML:  "server_url: https://frog.example.com\n",
				wantLabel:  "server.yaml",
			},
			{
				name:       "tls anchor",
				serverYAML: "server:\n  session_secret: \"" + secret + "\"\n  tls: &tls\n    min_version: \"1.3\"\n",
				agentYAML:  "server_url: https://frog.example.com\n",
				wantLabel:  "server.yaml",
			},
			{
				name:       "min_version flow",
				serverYAML: "server:\n  session_secret: \"" + secret + "\"\n  tls:\n    min_version: {bad: \"1.3\"}\n",
				agentYAML:  "server_url: https://frog.example.com\n",
				wantLabel:  "server.yaml",
			},
			{
				name:       "agent flow wrapper",
				serverYAML: "server:\n  session_secret: \"" + secret + "\"\n",
				agentYAML:  "agent: {server_url: https://frog.example.com}\n",
				wantLabel:  "agent.yaml",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				values, stdout, stderr, err := runProbe(t, tc.serverYAML, tc.agentYAML)
				if err == nil {
					t.Fatalf("flow-style probe unexpectedly succeeded: %+v\n%s%s", values, stdout, stderr)
				}
				if !strings.Contains(stderr, "probe remote "+tc.wantLabel) || !strings.Contains(stderr, "PyYAML") {
					t.Fatalf("stderr missing clear PyYAML guidance:\nstderr=%q\nstdout=%q\nvalues=%+v", stderr, stdout, values)
				}
				if strings.Contains(stdout, "VF_SERVER_TLS_MIN") || strings.Contains(stdout, "VF_AGENT_TLS_MIN") {
					t.Fatalf("failed probe emitted partial TLS values:\n%s", stdout)
				}
				if strings.Contains(stdout+stderr, secret) || strings.Contains(stdout+stderr, "session_secret") {
					t.Fatalf("failed probe leaked session_secret:\n%s%s", stdout, stderr)
				}
			})
		}
	})
}

func TestDeployAgentConfigPrecedenceDefaultTLSMin(t *testing.T) {
	clearDeployTLSEnv(t)
	const secret = "agent_precedence_secret_9f8e"
	serverYAML := "server:\n  session_secret: \"" + secret + "\"\n"
	agentYAML := "tls_min_version: \"1.3\"\nagent:\n  server_url: https://frog.example.com\n"
	values, stdout, stderr, err := runDeployProbeFallback(t, serverYAML, agentYAML)
	if err != nil {
		t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
	}
	if got := values["VF_AGENT_TLS_MIN"]; got != "" {
		t.Fatalf("VF_AGENT_TLS_MIN = %q, want empty when agent mapping lacks tls_min_version", got)
	}
	if strings.Contains(stdout+stderr, secret) {
		t.Fatalf("probe output leaked secret:\n%s%s", stdout, stderr)
	}
	profile := buildDeployProfileFromProbeState(deployOptions{
		Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
		Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true,
	}, "amd64", false, "", true, true, deployProbeState{
		ConfigExists: true, AgentBinaryExists: true, AgentTokenExists: true,
		AgentTLSMin: values["VF_AGENT_TLS_MIN"],
	})
	if profile.AgentTLSMinVersion != "1.2" {
		t.Fatalf("profile.AgentTLSMinVersion = %q, want default 1.2", profile.AgentTLSMinVersion)
	}
	runner := &mockDeployRunner{probe: deployProbeFixtureWithTLS(values)}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && !strings.Contains(text, "VF_OS=") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, agentYAML, "", nil
		}
		return false, "", "", nil
	}
	deps, _ := baseDeployDeps(t, runner)
	var out, errOut bytes.Buffer
	opts := deployOptions{
		Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
		Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true,
		AgentProvision: config.AgentProvisionSpec{Tags: map[string]string{"env": "prod"}},
	}
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	cfg, err := config.ParseAgentConfigBytes(runner.scpFiles["agent.yaml"])
	if err != nil {
		t.Fatalf("parse uploaded agent yaml: %v", err)
	}
	if cfg.TLSMinVersion != "1.2" {
		t.Fatalf("uploaded agent tls_min_version = %q, want 1.2", cfg.TLSMinVersion)
	}
}

func TestDeployProbeFlowStyleWithPyYAML(t *testing.T) {
	hasPyYAML := testHasPyYAML()
	t.Run("real PyYAML preserves flow style TLS minimums across redeploy", func(t *testing.T) {
		if !hasPyYAML {
			t.Skip("python3 with PyYAML not available")
		}
		clearDeployTLSEnv(t)
		const secret = "flow_secret_{not_leaked}_9f8e"
		runProbe := func(t *testing.T, serverYAML, agentYAML string) (map[string]string, string, string, error) {
			t.Helper()
			return runDeployProbeWithYAML(t, serverYAML, agentYAML, deployProbeRunOptions{includeSystem: true})
		}
		values, stdout, stderr, err := runProbe(t,
			"server: {listen_addr: \"127.0.0.1:8080\", session_secret: \""+secret+"\", tls: {mode: acme, min_version: \"1.3\", outbound_min_version: \"1.3\"}}\n",
			"agent: {server_url: https://frog.example.com, tls_min_version: \"1.3\"}\n")
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" || values["VF_AGENT_TLS_MIN"] != "1.3" {
			t.Fatalf("root flow probe values = %+v", values)
		}
		if strings.Contains(stdout+stderr, secret) || strings.Contains(stdout+stderr, "session_secret") {
			t.Fatalf("probe output leaked secret:\n%s%s", stdout, stderr)
		}
		runner := &mockDeployRunner{probe: deployProbeFixtureWithTLS(values)}
		deps, _ := baseDeployDeps(t, runner)
		var out, errOut bytes.Buffer
		opts := deployOptions{
			Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
			Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true,
		}
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
		}
		var serverDoc deployServerYAML
		if err := yaml.Unmarshal(runner.scpFiles["server.yaml"], &serverDoc); err != nil {
			t.Fatalf("parse uploaded server yaml: %v", err)
		}
		if serverDoc.Server.TLS == nil || serverDoc.Server.TLS.MinVersion != "1.3" || serverDoc.Server.TLS.OutboundMinVersion != "1.3" {
			t.Fatalf("uploaded server tls = %+v, want min_version and outbound_min_version 1.3", serverDoc.Server.TLS)
		}
		if _, uploaded := runner.scpFiles["agent.yaml"]; uploaded {
			t.Fatalf("no-override redeploy uploaded agent.yaml; existing config should be preserved")
		}
		overrideOpts := opts
		overrideOpts.AgentProvision = config.AgentProvisionSpec{Tags: map[string]string{"env": "prod"}}
		overrideRunner := &mockDeployRunner{probe: runner.probe}
		overrideRunner.runHook = func(name, text string) (bool, string, string, error) {
			if name == "ssh" && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
				return true, "server_url: https://vps.example.com\ntls_min_version: \"1.3\"\n", "", nil
			}
			return false, "", "", nil
		}
		overrideDeps, _ := baseDeployDeps(t, overrideRunner)
		var overrideOut, overrideErr bytes.Buffer
		if code := runDeploy(context.Background(), overrideOpts, overrideDeps, &overrideOut, &overrideErr); code != 0 {
			t.Fatalf("override runDeploy exit = %d, stderr=%s", code, overrideErr.String())
		}
		var agentDoc deployAgentYAML
		if err := yaml.Unmarshal(overrideRunner.scpFiles["agent.yaml"], &agentDoc); err != nil {
			t.Fatalf("parse uploaded merged agent yaml: %v", err)
		}
		if agentDoc.TLSMinVersion != "1.3" {
			t.Fatalf("uploaded merged agent tls_min_version = %q, want 1.3", agentDoc.TLSMinVersion)
		}
		mergedAgentCfg, mergeErr := config.ParseAgentConfigBytes(overrideRunner.scpFiles["agent.yaml"])
		if mergeErr != nil || mergedAgentCfg.TLSMinVersion != "1.3" || mergedAgentCfg.Tags["env"] != "prod" {
			t.Fatalf("merged agent config unexpected: cfg=%+v err=%v", mergedAgentCfg, mergeErr)
		}

		values, stdout, stderr, err = runProbe(t,
			"server:\n  session_secret: \""+secret+"\"\n  tls: {mode: acme, min_version: \"1.3\", outbound_min_version: \"1.3\"}\n",
			"server_url: https://frog.example.com\ntls_min_version: 1.3\n")
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" || values["VF_AGENT_TLS_MIN"] != "1.3" {
			t.Fatalf("block server flow tls probe values = %+v", values)
		}

		values, stdout, stderr, err = runProbe(t,
			"session_secret: \""+secret+"\"\ntls: {mode: acme, min_version: 1.3, outbound_min_version: 1.3}\n",
			"tls_min_version: \"1.3\"\nagent: {server_url: https://frog.example.com}\n")
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" {
			t.Fatalf("flat flow tls probe values = %+v", values)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want empty when flow agent mapping lacks tls_min_version", got)
		}
		profile := buildDeployProfileFromProbeState(deployOptions{
			Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "https://vps.example.com",
			Email: "ops@example.com", InstallAgent: true,
		}, "amd64", false, "", true, true, deployProbeState{
			ConfigExists: true, AgentBinaryExists: true, AgentTokenExists: true,
			AgentTLSMin: values["VF_AGENT_TLS_MIN"],
		})
		if profile.AgentTLSMinVersion != "1.2" {
			t.Fatalf("profile.AgentTLSMinVersion = %q, want default 1.2", profile.AgentTLSMinVersion)
		}

		_, stdout, stderr, err = runProbe(t,
			"server: {session_secret: \""+secret+"\", tls: [unterminated}\n",
			"agent: {server_url: https://frog.example.com}\n")
		if err == nil {
			t.Fatalf("invalid YAML probe unexpectedly succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "probe remote server.yaml: invalid YAML (") {
			t.Fatalf("stderr missing invalid YAML message:\n%s", stderr)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("invalid YAML error leaked secret:\n%s%s", stdout, stderr)
		}
	})

	t.Run("python yaml path handles nested precedence and scalar types", func(t *testing.T) {
		t.Parallel()
		realPython, err := exec.LookPath("python3")
		if err != nil {
			t.Skip("python3 not available")
		}
		shimDir := t.TempDir()
		shim := "import json\ndef safe_load(text):\n    return json.loads(text)\n"
		if err := os.WriteFile(filepath.Join(shimDir, "yaml.py"), []byte(shim), 0o644); err != nil {
			t.Fatal(err)
		}
		wrapper := "#!/bin/sh\nif [ \"$1\" = \"-c\" ] && [ \"$2\" = \"import yaml\" ]; then exit 0; fi\nexport PYTHONPATH=" + posixQuote(shimDir) + "\nexec " + posixQuote(realPython) + " \"$@\"\n"
		runProbe := func(t *testing.T, serverJSON, agentJSON string) (map[string]string, string, string, error) {
			t.Helper()
			return runDeployProbeWithYAML(t, serverJSON, agentJSON, deployProbeRunOptions{extraBins: map[string]string{"python3": wrapper}})
		}
		const secret = "json_secret_{not_leaked}_9f8e"
		values, stdout, stderr, err := runProbe(t,
			`{"server": {"session_secret": "`+secret+`", "tls": {"mode": "acme", "min_version": "1.3", "outbound_min_version": 1.3}}}`,
			`{"tls_min_version": "1.3", "agent": {"server_url": "https://frog.example.com"}}`)
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" {
			t.Fatalf("server probe values = %+v", values)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want empty for agent wrapper without tls_min_version", got)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("probe output leaked secret:\n%s%s", stdout, stderr)
		}
		values, stdout, stderr, err = runProbe(t,
			`{"server": {"tls": {"min_version": true, "outbound_min_version": "1.2"}}}`,
			`{"tls_min_version": 1.3}`)
		if err != nil {
			t.Fatalf("probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.2" {
			t.Fatalf("bool and outbound probe values = %+v", values)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "1.3" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want 1.3 for numeric scalar", got)
		}
		_, stdout, stderr, err = runProbe(t,
			`{"server": {"session_secret": "`+secret+`", "tls": {`,
			`{"server_url": "https://frog.example.com"}`)
		if err == nil {
			t.Fatalf("invalid JSON probe unexpectedly succeeded:\n%s%s", stdout, stderr)
		}
		if !strings.Contains(stderr, "probe remote server.yaml: invalid YAML") {
			t.Fatalf("stderr missing invalid YAML message:\n%s", stderr)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("invalid YAML error leaked secret:\n%s%s", stdout, stderr)
		}
	})
}

func TestDeployProbeRejectsUnreadableExistingConfig(t *testing.T) {
	t.Parallel()
	const configYAML = "server:\n  tls:\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n"
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yaml")
	agentPath := filepath.Join(dir, "agent.yaml")
	for _, path := range []string{serverPath, agentPath} {
		if err := os.WriteFile(path, []byte(configYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o000); err != nil {
			t.Fatal(err)
		}
		p := path
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	}
	if _, err := os.ReadFile(serverPath); !errors.Is(err, os.ErrPermission) {
		t.Skipf("unreadable config did not return permission error: %v", err)
	}
	missingServer := filepath.Join(dir, "missing-server.yaml")
	cases := []struct {
		name      string
		server    string
		agent     string
		wantLabel string
	}{
		{"server config", serverPath, agentPath, "server.yaml"},
		{"agent config", missingServer, agentPath, "agent.yaml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values, stdout, stderr, err := runDeployProbeWithConfigPaths(t, tc.server, tc.agent,
				filepath.Join(dir, "missing-vulnfrog"), filepath.Join(dir, "missing-vulnfrog-agent"),
				deployProbeRunOptions{extraBins: map[string]string{"sudo": "#!/bin/sh\nexit 1\n"}})
			if err == nil {
				t.Fatalf("probe with unreadable %s unexpectedly succeeded:\n%s%s", tc.wantLabel, stdout, stderr)
			}
			if !strings.Contains(stderr, "probe remote "+tc.wantLabel+": unreadable") {
				t.Fatalf("stderr missing actionable unreadable error:\nstderr=%q\nstdout=%q", stderr, stdout)
			}
			if strings.Contains(stderr, "python3") || strings.Contains(stderr, "PyYAML") {
				t.Fatalf("unreadable config failed after YAML parsing:\n%s", stderr)
			}
			for _, key := range []string{"VF_SERVER_TLS_MIN", "VF_SERVER_TLS_OUTBOUND_MIN", "VF_AGENT_TLS_MIN"} {
				if got := values[key]; got != "" {
					t.Fatalf("%s = %q, want absent when config is unreadable", key, got)
				}
			}
		})
	}
}

func TestDeployProbeAwkFallbackBlockConfigs(t *testing.T) {
	t.Parallel()
	runProbe := func(t *testing.T, serverYAML, agentYAML string) (map[string]string, string, string, error) {
		t.Helper()
		return runDeployProbeFallback(t, serverYAML, agentYAML)
	}
	t.Run("repository example yaml", func(t *testing.T) {
		t.Parallel()
		examplePath, err := filepath.Abs(filepath.Join("..", "..", "vulnfrog.example.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		values, stdout, stderr, err := runDeployProbeWithConfigPaths(t, examplePath, examplePath,
			filepath.Join(t.TempDir(), "missing-vulnfrog"), filepath.Join(t.TempDir(), "missing-vulnfrog-agent"),
			deployProbeRunOptions{extraBins: map[string]string{"python3": "#!/bin/sh\nexit 1\n"}})
		if err != nil {
			t.Fatalf("example yaml rejected by awk fallback: %v\n%s%s", err, stdout, stderr)
		}
		if strings.Contains(stderr, "PyYAML") || strings.Contains(stderr, "unsupported") {
			t.Fatalf("example yaml emitted unsupported YAML error:\n%s", stderr)
		}
		for _, key := range []string{"VF_SERVER_TLS_MIN", "VF_SERVER_TLS_OUTBOUND_MIN", "VF_AGENT_TLS_MIN"} {
			if got := values[key]; got != "" {
				t.Fatalf("%s = %q, want empty for example yaml", key, got)
			}
		}
	})
	t.Run("block server yaml with flow list under tls", func(t *testing.T) {
		t.Parallel()
		serverYAML := "server:\n  tls:\n    domains: []\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runProbe(t, serverYAML, "")
		if err != nil {
			t.Fatalf("block server probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" {
			t.Fatalf("block server probe values = %+v", values)
		}
	})
	t.Run("block agent yaml with flow lists and mapping", func(t *testing.T) {
		t.Parallel()
		agentYAML := "agent:\n  tls_paths: []\n  tls_endpoints: []\n  tags: {}\n  tls_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runProbe(t, "", agentYAML)
		if err != nil {
			t.Fatalf("block agent probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "1.3" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want 1.3", got)
		}
	})
	t.Run("flat agent yaml with flow lists and mapping", func(t *testing.T) {
		t.Parallel()
		agentYAML := "tls_paths: []\ntls_endpoints: []\ntags: {}\ntls_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runProbe(t, "", agentYAML)
		if err != nil {
			t.Fatalf("flat agent probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "1.3" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want 1.3", got)
		}
	})
}

func TestDeployProbeAwkQuotedKeysAndTLSMinScalars(t *testing.T) {
	t.Parallel()
	runProbe := func(t *testing.T, serverYAML, agentYAML string) (map[string]string, string, string, error) {
		t.Helper()
		return runDeployProbeFallback(t, serverYAML, agentYAML)
	}
	t.Run("quoted keys and trimmed quoted scalars", func(t *testing.T) {
		t.Parallel()
		values, stdout, stderr, err := runProbe(t,
			"\"server\":\n  'tls':\n    \"min_version\": \" 1.3 \"\n    \"outbound_min_version\": \"\"\n",
			"'agent':\n  \"tls_min_version\": ' 1.3 '\n")
		if err != nil {
			t.Fatalf("quoted-key probe failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" {
			t.Fatalf("VF_SERVER_TLS_MIN = %q, want 1.3", values["VF_SERVER_TLS_MIN"])
		}
		if got := values["VF_SERVER_TLS_OUTBOUND_MIN"]; got != "" {
			t.Fatalf("VF_SERVER_TLS_OUTBOUND_MIN = %q, want empty for quoted empty scalar", got)
		}
		if got := values["VF_AGENT_TLS_MIN"]; got != "1.3" {
			t.Fatalf("VF_AGENT_TLS_MIN = %q, want 1.3", got)
		}
	})
	t.Run("unset scalar forms are not errors", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{"empty", ""},
			{"double quoted empty", `""`},
			{"single quoted empty", "''"},
			{"null", "null"},
			{"tilde", "~"},
			{"comment", "# none"},
			{"quoted null", `"null"`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				serverYAML := "server:\n  tls:\n    min_version: " + tc.raw + "\n    outbound_min_version: " + tc.raw + "\n"
				agentYAML := "tls_min_version: " + tc.raw + "\n"
				values, stdout, stderr, err := runProbe(t, serverYAML, agentYAML)
				if err != nil {
					t.Fatalf("unset scalar probe failed: %v\n%s%s", err, stdout, stderr)
				}
				for _, key := range []string{"VF_SERVER_TLS_MIN", "VF_SERVER_TLS_OUTBOUND_MIN", "VF_AGENT_TLS_MIN"} {
					if got := values[key]; got != "" {
						t.Fatalf("%s = %q, want empty for %q", key, got, tc.raw)
					}
				}
			})
		}
	})
	t.Run("malformed quoted and unsupported scalar values rejected", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			raw  string
		}{
			{"unterminated double quote", `"1.3`},
			{"unterminated single quote", "'1.3"},
			{"trailing token after quote", `"1.3" extra`},
			{"invalid escape", `"1\.3"`},
			{"flow mapping", `{bad: "1.3"}`},
			{"flow sequence", `[1.3]`},
			{"anchor", "&a 1.3"},
			{"alias", "*alias"},
			{"tag", "!str 1.3"},
			{"literal block scalar", "|"},
			{"folded block scalar", ">"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				serverYAML := "server:\n  tls:\n    min_version: " + tc.raw + "\n"
				values, stdout, stderr, err := runProbe(t, serverYAML, "")
				if err == nil {
					t.Fatalf("unsupported scalar %q unexpectedly succeeded: %+v\n%s%s", tc.raw, values, stdout, stderr)
				}
				if !strings.Contains(stderr, "probe remote server.yaml") || !strings.Contains(stderr, "PyYAML") {
					t.Fatalf("stderr missing PyYAML guidance:\nstderr=%q\nstdout=%q", stderr, stdout)
				}
			})
		}
	})
	t.Run("document-start inline flow and explicit keys rejected", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name       string
			serverYAML string
			agentYAML  string
			wantLabel  string
		}{
			{"server doc-start flow", "--- {server: {tls: {min_version: \"1.3\"}}}\n", "", "server.yaml"},
			{"agent doc-start flow", "", "--- {agent: {tls_min_version: \"1.3\"}}\n", "agent.yaml"},
			{"server explicit key", "? server\n: {tls: {min_version: \"1.3\"}}\n", "", "server.yaml"},
			{"agent explicit key", "", "? agent\n: {tls_min_version: \"1.3\"}\n", "agent.yaml"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				values, stdout, stderr, err := runProbe(t, tc.serverYAML, tc.agentYAML)
				if err == nil {
					t.Fatalf("expected error for %s, got values=%+v\n%s%s", tc.name, values, stdout, stderr)
				}
				if !strings.Contains(stderr, "probe remote "+tc.wantLabel) || !strings.Contains(stderr, "PyYAML") {
					t.Fatalf("stderr missing PyYAML guidance:\nstderr=%q\nstdout=%q", stderr, stdout)
				}
			})
		}
		values, stdout, stderr, err := runProbe(t, "---  \nserver:\n  tls:\n    min_version: \"1.3\"\n", "---  # doc\ntls_min_version: \"1.3\"\n")
		if err != nil {
			t.Fatalf("plain doc-start marker failed: %v\n%s%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_AGENT_TLS_MIN"] != "1.3" {
			t.Fatalf("doc-start marker probe values = %+v", values)
		}
	})
}

func TestDeployProbeDetectsBinaryTLSMinSupport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yaml")
	agentPath := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(serverPath, []byte("server:\n  listen_addr: 127.0.0.1:8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentPath, []byte("agent:\n  server_url: https://frog.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	supportedServer := filepath.Join(dir, "vulnfrog-supported")
	deployWriteExecutable(t, supportedServer, "#!/bin/sh\nif [ \"$1\" = \"serve\" ] && [ \"$2\" = \"--help\" ]; then printf '  -tls-min-version string\\n  -tls-outbound-min-version string\\n'; exit 0; fi\nexit 1\n")
	supportedServerDoubleDash := filepath.Join(dir, "vulnfrog-supported-double")
	deployWriteExecutable(t, supportedServerDoubleDash, "#!/bin/sh\nif [ \"$1\" = \"serve\" ] && [ \"$2\" = \"--help\" ]; then printf '  --tls-min-version string\\n  --tls-outbound-min-version string\\n'; exit 0; fi\nexit 1\n")
	oldServer := filepath.Join(dir, "vulnfrog-old")
	deployWriteExecutable(t, oldServer, "#!/bin/sh\nif [ \"$1\" = \"serve\" ] && [ \"$2\" = \"--help\" ]; then printf 'legacy help\\n'; exit 0; fi\nexit 1\n")
	supportedAgent := filepath.Join(dir, "vulnfrog-agent-supported")
	deployWriteExecutable(t, supportedAgent, "#!/bin/sh\nif [ \"$1\" = \"run\" ] && [ \"$2\" = \"--help\" ]; then printf '  -tls-min-version string\\n'; exit 0; fi\nexit 1\n")
	supportedAgentDoubleDash := filepath.Join(dir, "vulnfrog-agent-supported-double")
	deployWriteExecutable(t, supportedAgentDoubleDash, "#!/bin/sh\nif [ \"$1\" = \"run\" ] && [ \"$2\" = \"--help\" ]; then printf '  --tls-min-version string\\n'; exit 0; fi\nexit 1\n")
	oldAgent := filepath.Join(dir, "vulnfrog-agent-old")
	deployWriteExecutable(t, oldAgent, "#!/bin/sh\nif [ \"$1\" = \"run\" ] && [ \"$2\" = \"--help\" ]; then printf 'legacy help\\n'; exit 0; fi\nexit 1\n")

	for _, tc := range []struct {
		name       string
		binary     string
		agent      string
		wantServer string
		wantAgent  string
	}{
		{"supported go flag single-dash", supportedServer, supportedAgent, "1", "1"},
		{"supported double-dash", supportedServerDoubleDash, supportedAgentDoubleDash, "1", "1"},
		{"older binaries", oldServer, oldAgent, "0", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values, _ := deployProbeWithConfigPaths(t, serverPath, agentPath, tc.binary, tc.agent)
			if values["VF_BINARY"] != "1" || values["VF_AGENT_BINARY"] != "1" {
				t.Fatalf("binary probe values = %+v", values)
			}
			if values["VF_BINARY_TLS_MIN"] != tc.wantServer {
				t.Fatalf("VF_BINARY_TLS_MIN = %q, want %q", values["VF_BINARY_TLS_MIN"], tc.wantServer)
			}
			if values["VF_AGENT_BINARY_TLS_MIN"] != tc.wantAgent {
				t.Fatalf("VF_AGENT_BINARY_TLS_MIN = %q, want %q", values["VF_AGENT_BINARY_TLS_MIN"], tc.wantAgent)
			}
		})
	}
}

func TestSystemdUnitParityWithCheckedInFiles(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		path string
		got  string
	}{
		{"server", filepath.Join("..", "..", "deploy", "systemd", "vulnfrog-server.service"), remoteSystemdUnit()},
		{"agent", filepath.Join("..", "..", "deploy", "systemd", "vulnfrog-agent.service"), renderDeployAgentServiceUnit()},
		{"packaged agent", filepath.Join("..", "..", "packaging", "nfpm", "vulnfrog-agent.service"), strings.Replace(renderDeployAgentServiceUnit(), "/usr/local/bin/", "/usr/bin/", 1)},
		{"agent posture only", filepath.Join("..", "..", "deploy", "systemd", "vulnfrog-agent-posture-only.conf"), renderAgentPostureOnlyDropIn()},
		{"agent upgrade service", filepath.Join("..", "..", "deploy", "systemd", "vulnfrog-agent-upgrade.service"), renderAgentUpgradeServiceUnit()},
		{"agent upgrade timer", filepath.Join("..", "..", "deploy", "systemd", "vulnfrog-agent-upgrade.timer"), renderAgentUpgradeTimerUnit()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatalf("read %s: %v", tc.path, err)
			}
			if tc.got != string(want) {
				t.Fatalf("%s unit mismatch:\n--- got ---\n%s\n--- want ---\n%s", tc.name, tc.got, want)
			}
		})
	}
}

func deployStageFromCalls(t *testing.T, calls []deployCall, prefix string) string {
	t.Helper()
	const marker = "install -d -m 0700 '"
	for _, call := range calls {
		text := deployCallText(call)
		idx := strings.Index(text, marker)
		if idx < 0 {
			continue
		}
		rest := text[idx+len(marker):]
		end := strings.Index(rest, "'")
		if end < 0 {
			continue
		}
		stage := rest[:end]
		if strings.HasPrefix(stage, prefix) {
			return stage
		}
	}
	t.Fatalf("missing staging directory creation for %s\ncalls: %+v", prefix, calls)
	return ""
}

func deployAssertStageCleaned(t *testing.T, calls []deployCall, stage string) {
	t.Helper()
	want := "rm -rf " + posixQuote(stage)
	for _, call := range calls {
		if call.Name == "ssh" && strings.Contains(deployCallText(call), want) {
			return
		}
	}
	t.Fatalf("staging directory %s was not cleaned up\ncalls: %+v", stage, calls)
}

func TestDeployRemoteStagingCleanupOnFailure(t *testing.T) {
	t.Parallel()
	serverProbe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n"
	agentProbe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n"
	serverOpts := deployOptions{
		Target:          "root@vps.example.com",
		SSHPort:         22,
		TLS:             "none",
		BaseURL:         "http://vps.example.com",
		Email:           "ops@example.com",
		SkipAgentMirror: true,
	}
	agentOpts := deployOptions{
		Target:          "root@vps.example.com",
		SSHPort:         22,
		TLS:             "none",
		BaseURL:         "https://vps.example.com",
		Email:           "ops@example.com",
		InstallAgent:    true,
		SkipAgentMirror: true,
	}
	cases := []struct {
		name       string
		opts       deployOptions
		probe      string
		failSubstr string
		stagePref  string
	}{
		{"server scp upload failure", serverOpts, serverProbe, "scp ", "/tmp/vulnfrog-deploy-"},
		{"server prepare failure", serverOpts, serverProbe, "useradd --system", "/tmp/vulnfrog-deploy-"},
		{"agent scp upload failure", agentOpts, agentProbe, "vulnfrog-agent-stage-", "/tmp/vulnfrog-agent-deploy-"},
		{"agent binary install failure", agentOpts, agentProbe, "VULNFROG_AGENT_INSTALL", "/tmp/vulnfrog-agent-deploy-"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &mockDeployRunner{
				probe:      tc.probe,
				failSubstr: tc.failSubstr,
				failErr:    errors.New("exit status 1"),
				failStderr: "simulated failure\n",
			}
			deps, _ := baseDeployDeps(t, runner)
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), tc.opts, deps, &out, &errOut); code == 0 {
				t.Fatalf("runDeploy succeeded despite simulated failure")
			}
			calls := runner.snapshot()
			stage := deployStageFromCalls(t, calls, tc.stagePref)
			deployAssertStageCleaned(t, calls, stage)
		})
	}
}

func TestDeployDryRunPreservesSessionSecretBeforeInstall(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		opts deployOptions
	}{
		{"acme", deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", DryRun: true}},
		{"tailscale", deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "tailscale", DryRun: true}},
		{"caddy", deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "caddy", DryRun: true}},
		{"none", deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com", DryRun: true}},
		{"vps-web", deployOptions{Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "acme", BaseURL: "https://frog.example.com", Email: "ops@example.com", DryRun: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &mockDeployRunner{}
			deps, _ := baseDeployDeps(t, runner)
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), tc.opts, deps, &out, &errOut); code != 0 {
				t.Fatalf("dry-run exit = %d, stderr=%s", code, errOut.String())
			}
			plan := out.String()
			preserveIdx := strings.Index(plan, "preserve existing session_secret from /etc/vulnfrog/server.yaml")
			installIdx := strings.Index(plan, "install config and unit:")
			if preserveIdx < 0 || installIdx < 0 || preserveIdx > installIdx {
				t.Fatalf("dry-run plan must list session_secret preservation before config install:\n%s", plan)
			}
		})
	}
}

func TestDeployProbeAwkFallbackRejectsIndentedFlowAndMultilineTLS(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		serverYAML string
		agentYAML  string
		wantLabel  string
	}{
		{"indented root tls flow mapping", "tls:\n    {min_version: \"1.3\"}\n", "", "server.yaml"},
		{"indented server tls flow mapping", "server:\n  tls:\n    {min_version: \"1.3\"}\n", "", "server.yaml"},
		{"indented agent flow mapping", "", "agent:\n  {tls_min_version: \"1.3\"}\n", "agent.yaml"},
		{"multiline root tls min_version", "tls:\n  min_version:\n    \"1.3\"\n", "", "server.yaml"},
		{"multiline nested server tls min_version", "server:\n  tls:\n    min_version:\n      \"1.3\"\n", "", "server.yaml"},
		{"multiline flat agent tls_min_version", "", "tls_min_version:\n  \"1.3\"\n", "agent.yaml"},
		{"multiline nested agent tls_min_version", "", "agent:\n  tls_min_version:\n    \"1.3\"\n", "agent.yaml"},
		{"leading root indentation server", "  server:\n    tls:\n      min_version: \"1.3\"\n", "", "server.yaml"},
		{"leading root indentation agent", "", "  tls_min_version: \"1.3\"\n", "agent.yaml"},
		{"doc marker with comment then indented server", "--- # config\n  server:\n    tls:\n      min_version: \"1.3\"\n", "", "server.yaml"},
		{"doc marker with trailing spaces then indented agent", "", "---  \n  tls_min_version: \"1.3\"\n", "agent.yaml"},
		{"yaml directive before indented server", "%YAML 1.1\n---\n  server:\n    tls:\n      min_version: \"1.3\"\n", "", "server.yaml"},
		{"yaml directive before indented agent", "", "%YAML 1.1\n---\n  tls_min_version: \"1.3\"\n", "agent.yaml"},
		{"multi document server yaml", "server:\n  tls:\n    min_version: \"1.3\"\n---\nserver:\n  tls:\n    min_version: \"1.2\"\n", "", "server.yaml"},
		{"multi document agent yaml", "", "tls_min_version: \"1.3\"\n---\ntls_min_version: \"1.2\"\n", "agent.yaml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values, stdout, stderr, err := runDeployProbeFallback(t, tc.serverYAML, tc.agentYAML)
			if err == nil {
				t.Fatalf("unsupported YAML unexpectedly succeeded: %+v\n%s%s", values, stdout, stderr)
			}
			if !strings.Contains(stderr, "probe remote "+tc.wantLabel) || !strings.Contains(stderr, "PyYAML") {
				t.Fatalf("stderr missing PyYAML guidance:\nstderr=%q\nstdout=%q", stderr, stdout)
			}
			if strings.Contains(stdout, "VF_SERVER_TLS_MIN") || strings.Contains(stdout, "VF_AGENT_TLS_MIN") {
				t.Fatalf("failed probe emitted partial TLS values:\n%s", stdout)
			}
		})
	}
}

func TestDeployProbeAwkFallbackAcceptsIndentlessSequencesAndUTF8BOM(t *testing.T) {
	t.Parallel()
	t.Run("indentless sequences alongside TLS 1.3", func(t *testing.T) {
		t.Parallel()
		serverYAML := "server:\n  domains:\n  - frog.example.com # scope: primary\n  - backup.example.com\n  tls:\n    acme_domains:\n    - frog.example.com # role: main\n    - backup.example.com\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n"
		agentYAML := "agent:\n  tls_paths:\n  - /etc/ssl # scope: primary\n  - /etc/pki\n  tls_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runDeployProbeFallback(t, serverYAML, agentYAML)
		if err != nil {
			t.Fatalf("valid indentless sequences rejected: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_SERVER_TLS_OUTBOUND_MIN"] != "1.3" || values["VF_AGENT_TLS_MIN"] != "1.3" {
			t.Fatalf("unexpected extracted TLS values: %+v", values)
		}
	})
	t.Run("next-line flow lists under non-tls fields alongside TLS 1.3", func(t *testing.T) {
		t.Parallel()
		serverYAML := "server:\n  domains:\n    [\"frog.example.com\"]\n  tls:\n    min_version: \"1.3\"\n"
		agentYAML := "agent:\n  tls_paths:\n    [\"/etc/ssl\"]\n  tls_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runDeployProbeFallback(t, serverYAML, agentYAML)
		if err != nil {
			t.Fatalf("next-line flow list under non-tls field rejected: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_AGENT_TLS_MIN"] != "1.3" {
			t.Fatalf("unexpected extracted TLS values: %+v", values)
		}
	})
	t.Run("utf8 bom extracts TLS 1.3", func(t *testing.T) {
		t.Parallel()
		const bom = "\xef\xbb\xbf"
		serverYAML := bom + "server:\n  tls:\n    min_version: \"1.3\"\n"
		agentYAML := bom + "tls_min_version: \"1.3\"\n"
		values, stdout, stderr, err := runDeployProbeFallback(t, serverYAML, agentYAML)
		if err != nil {
			t.Fatalf("UTF-8 BOM config failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" || values["VF_AGENT_TLS_MIN"] != "1.3" {
			t.Fatalf("unexpected BOM TLS values: %+v", values)
		}
	})
}

func TestPreserveSessionSecretAwkRejectsNullAndMalformedPlainScalars(t *testing.T) {
	t.Parallel()
	newOpts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		Profile:          "vps-web",
		TLS:              "acme",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		AlertSeverity:    "critical",
		LogRetentionDays: 14,
	}
	newProfile := buildDeployProfile(newOpts, "amd64", false, "", true, false)
	toolBin := deployPreserveToolBin(t)
	stagedYAML, err := renderDeployServerYAML(newProfile, strings.Repeat("ef", 32))
	if err != nil {
		t.Fatal(err)
	}
	malformedSecrets := []struct {
		name     string
		existing string
		value    string
		wantErr  string
	}{
		{"null", "'null'", "null", "null session_secret is not supported"},
		{"tilde", "'~'", "~", "null session_secret is not supported"},
		{"colon space", "'token: invalid'", "token: invalid", "unsupported plain session_secret syntax"},
		{"trailing colon", "'token:'", "token:", "unsupported plain session_secret syntax"},
	}
	for _, tc := range malformedSecrets {
		t.Run("extract "+tc.name, func(t *testing.T) {
			t.Parallel()
			existingYAML := "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: " + tc.value + "\n  cookie_secure: true\n"
			existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
			out, err := runPreserveSessionSecretScript(t, existingPath, stagedPath, toolBin)
			if err == nil {
				t.Fatalf("fallback extract unexpectedly accepted %q:\n%s", tc.value, out)
			}
			if !strings.Contains(string(out), tc.wantErr) {
				t.Fatalf("extract error = %q, want %q", string(out), tc.wantErr)
			}
			got, err := os.ReadFile(stagedPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != stagedYAML {
				t.Fatalf("staged config overwritten on failed extract:\n%s", got)
			}
		})
		t.Run("verify "+tc.name, func(t *testing.T) {
			t.Parallel()
			existingYAML := "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: " + tc.existing + "\n  cookie_secure: true\n"
			stagedMalformed := "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: " + tc.value + "\n  cookie_secure: true\n"
			existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedMalformed)
			awkBin, err := exec.LookPath("awk")
			if err != nil {
				t.Skip("awk not available")
			}
			cmd := exec.Command(awkBin, "-v", "mode=verify", preserveSecretAwkHelpers+preserveSecretAwkMain, existingPath, stagedPath)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("awk verify unexpectedly accepted %q:\n%s", tc.value, out)
			}
			if !strings.Contains(string(out), tc.wantErr) {
				t.Fatalf("verify error = %q, want %q", string(out), tc.wantErr)
			}
		})
	}
	t.Run("quoted and plain colons still accepted", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			value  string
			secret string
		}{
			{"single quoted colon space", "'token: ok'", "token: ok"},
			{"double quoted colon space", "\"token: ok\"", "token: ok"},
			{"plain colon without space", "abc:def", "abc:def"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				existingYAML := "server:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: " + tc.value + "\n  cookie_secure: true\n"
				existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
				if out, err := runPreserveSessionSecretScript(t, existingPath, stagedPath, toolBin); err != nil {
					t.Fatalf("fallback failed for %s: %v\n%s", tc.name, err, out)
				}
				cfg, err := config.LoadHubConfig(stagedPath)
				if err != nil {
					t.Fatal(err)
				}
				if cfg.SessionSecret != tc.secret {
					t.Fatalf("session_secret = %q, want %q", cfg.SessionSecret, tc.secret)
				}
			})
		}
	})
	t.Run("bom prefixed existing config preserves secret", func(t *testing.T) {
		t.Parallel()
		existingYAML := "\xef\xbb\xbfserver:\n  listen_addr: 127.0.0.1:8080\n  base_url: https://frog.example.com\n  db_path: /tmp/db\n  session_secret: bomsecret123\n  cookie_secure: true\n"
		existingPath, stagedPath := writePreserveSessionSecretPair(t, existingYAML, stagedYAML)
		if out, err := runPreserveSessionSecretScript(t, existingPath, stagedPath, toolBin); err != nil {
			t.Fatalf("BOM-prefixed preserve failed: %v\n%s", err, out)
		}
		cfg, err := config.LoadHubConfig(stagedPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SessionSecret != "bomsecret123" {
			t.Fatalf("session_secret = %q, want bomsecret123", cfg.SessionSecret)
		}
	})
}

type deployStageRunner struct {
	mu    sync.Mutex
	calls []deployCall
	onRun func(ctx context.Context, text string) error
}

func (r *deployStageRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	text := name + " " + strings.Join(args, " ")
	r.mu.Lock()
	r.calls = append(r.calls, deployCall{Name: name, Args: append([]string(nil), args...)})
	r.mu.Unlock()
	if r.onRun != nil {
		if err := r.onRun(ctx, text); err != nil {
			return "", "simulated failure", err
		}
	}
	return "", "", nil
}

func TestWithRemoteStageCleanupOwnership(t *testing.T) {
	t.Parallel()
	baseOpts := deployOptions{Target: "root@vps.example.com", SSHPort: 22}
	t.Run("cleanup runs with uncanceled context when fn cancels ctx", func(t *testing.T) {
		t.Parallel()
		runner := &deployStageRunner{}
		var cleanupCtxErr error
		var cleanupCmd string
		cleanupCalls := 0
		runner.onRun = func(ctx context.Context, text string) error {
			if strings.Contains(text, "rm -rf ") {
				cleanupCalls++
				cleanupCtxErr = ctx.Err()
				cleanupCmd = text
			}
			return nil
		}
		deps := deployDeps{Runner: runner}
		var out bytes.Buffer
		ctx, cancel := context.WithCancel(context.Background())
		remote := &deployExec{ctx: ctx, opts: baseOpts, deps: deps, out: &out}
		var stageGot string
		err := withRemoteStage(remote, strings.NewReader(strings.Repeat("a", 8)), "/tmp/vulnfrog-deploy-", "create staging directory", func(stage *remoteStage) error {
			stageGot = stage.Dir
			cancel()
			return nil
		})
		if err != nil {
			t.Fatalf("withRemoteStage error = %v", err)
		}
		if cleanupCalls != 1 {
			t.Fatalf("cleanup calls = %d, want 1", cleanupCalls)
		}
		if cleanupCtxErr != nil {
			t.Fatalf("cleanup ran with canceled context: %v", cleanupCtxErr)
		}
		if !strings.Contains(cleanupCmd, "rm -rf "+posixQuote(stageGot)) {
			t.Fatalf("cleanup command = %q, want rm -rf stage", cleanupCmd)
		}
	})
	t.Run("cleanup failure warns without aborting successful install", func(t *testing.T) {
		t.Parallel()
		runner := &deployStageRunner{onRun: func(ctx context.Context, text string) error {
			if strings.Contains(text, "rm -rf ") {
				return errors.New("exit status 1")
			}
			return nil
		}}
		var warnOut bytes.Buffer
		remote := &deployExec{ctx: context.Background(), opts: baseOpts, deps: deployDeps{Runner: runner}, out: &bytes.Buffer{}, errOut: &warnOut}
		err := withRemoteStage(remote, strings.NewReader(strings.Repeat("b", 8)), "/tmp/vulnfrog-deploy-", "create staging directory", func(stage *remoteStage) error {
			return nil
		})
		if err != nil {
			t.Fatalf("withRemoteStage error = %v, want nil on cleanup-only failure", err)
		}
		if !strings.Contains(warnOut.String(), "warning: failed to clean up remote staging directory") {
			t.Fatalf("stderr = %q, want cleanup warning", warnOut.String())
		}
	})
	t.Run("cleanup failure warns while preserving primary error", func(t *testing.T) {
		t.Parallel()
		runner := &deployStageRunner{onRun: func(ctx context.Context, text string) error {
			if strings.Contains(text, "rm -rf ") {
				return errors.New("exit status 1")
			}
			return nil
		}}
		var warnOut bytes.Buffer
		remote := &deployExec{ctx: context.Background(), opts: baseOpts, deps: deployDeps{Runner: runner}, out: &bytes.Buffer{}, errOut: &warnOut}
		primary := errors.New("primary failure")
		err := withRemoteStage(remote, strings.NewReader(strings.Repeat("c", 8)), "/tmp/vulnfrog-deploy-", "create staging directory", func(stage *remoteStage) error {
			return primary
		})
		if !errors.Is(err, primary) {
			t.Fatalf("withRemoteStage error = %v, want primary failure", err)
		}
		if !strings.Contains(warnOut.String(), "warning: failed to clean up remote staging directory") {
			t.Fatalf("stderr = %q, want cleanup warning", warnOut.String())
		}
	})
	t.Run("mark cleaned skips fallback cleanup on success", func(t *testing.T) {
		t.Parallel()
		cleanupCalls := 0
		runner := &deployStageRunner{onRun: func(ctx context.Context, text string) error {
			if strings.Contains(text, "rm -rf ") {
				cleanupCalls++
			}
			return nil
		}}
		remote := &deployExec{ctx: context.Background(), opts: baseOpts, deps: deployDeps{Runner: runner}, out: &bytes.Buffer{}}
		err := withRemoteStage(remote, strings.NewReader(strings.Repeat("d", 8)), "/tmp/vulnfrog-deploy-", "create staging directory", func(stage *remoteStage) error {
			stage.MarkCleaned()
			return nil
		})
		if err != nil {
			t.Fatalf("withRemoteStage error = %v", err)
		}
		if cleanupCalls != 0 {
			t.Fatalf("cleanup calls = %d, want 0 after remote trap marked cleaned", cleanupCalls)
		}
	})
}

func TestDeployStagingDirectoryCleanedExactlyOnce(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe:     "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
		initOut:   "created admin ops@example.com\n  password: s3cretAdmin!Pass\n\napi key created\n  key:      vfk_stage_key\n",
		enrollOut: "Enrolled host hst_stage in workspace ws_default\n",
	}
	transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
		switch path {
		case "/api/v1/enrollment-tokens":
			return http.StatusCreated, `{"raw_token":"vfe_stage_token"}`
		case "/api/v1/hosts/hst_stage":
			return http.StatusOK, `{"host":{"id":"hst_stage"},"latest_snapshot":null}`
		}
		return http.StatusOK, `{}`
	}}
	deps, _ := baseDeployDeps(t, runner)
	deps.Health = &http.Client{Transport: transport}
	opts := deployOptions{
		Target:          "root@vps.example.com",
		SSHPort:         22,
		TLS:             "none",
		BaseURL:         "https://vps.example.com",
		Email:           "ops@example.com",
		InstallAgent:    true,
		SkipAgentMirror: true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	calls := runner.snapshot()
	for _, prefix := range []string{"/tmp/vulnfrog-deploy-", "/tmp/vulnfrog-agent-deploy-"} {
		stage := deployStageFromCalls(t, calls, prefix)
		wantTrap := "stage=" + posixQuote(stage) + `; trap 'rm -rf "$stage"' 0; trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM;`
		wantFallback := "rm -rf " + posixQuote(stage)
		trapCount := 0
		fallbackCount := 0
		for _, call := range calls {
			text := deployCallText(call)
			trapCount += strings.Count(text, wantTrap)
			fallbackCount += strings.Count(text, wantFallback)
		}
		if trapCount != 1 {
			t.Fatalf("remote exit trap for %s appeared %d times, want 1\ncalls: %+v", stage, trapCount, calls)
		}
		if fallbackCount != 0 {
			t.Fatalf("fallback rm -rf for %s ran %d times on happy path, want 0\ncalls: %+v", stage, fallbackCount, calls)
		}
	}
}

func TestRetryDeployProbeBackoffCapsAtFourSeconds(t *testing.T) {
	t.Parallel()
	var sleeps []time.Duration
	err := retryDeployProbe(context.Background(), func(d time.Duration) {
		sleeps = append(sleeps, d)
	}, 6, func() (bool, error) {
		return false, errors.New("not ready")
	})
	if err == nil {
		t.Fatal("retryDeployProbe unexpectedly succeeded")
	}
	want := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 4 * time.Second}
	if len(sleeps) != len(want) {
		t.Fatalf("sleeps = %v, want %v", sleeps, want)
	}
	for i := range want {
		if sleeps[i] != want[i] {
			t.Fatalf("sleep[%d] = %v, want %v (all: %v)", i, sleeps[i], want[i], sleeps)
		}
	}

	var total time.Duration
	_ = retryDeployProbe(context.Background(), func(d time.Duration) {
		total += d
	}, deployHealthTries, func() (bool, error) {
		return false, errors.New("503")
	})
	if wantTotal := 67500 * time.Millisecond; total != wantTotal {
		t.Fatalf("total wait budget across %d attempts = %v, want %v", deployHealthTries, total, wantTotal)
	}
}

func TestDeployProbeAwkFallbackYAMLVersionDirective(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		serverYAML string
		agentYAML  string
		wantServer string
		wantAgent  string
	}{
		{
			name:       "YAML 1.1 before doc marker",
			serverYAML: "%YAML 1.1\n---\nserver:\n  tls:\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n",
			agentYAML:  "%YAML 1.1\n---\ntls_min_version: \"1.3\"\n",
			wantServer: "1.3",
			wantAgent:  "1.3",
		},
		{
			name:       "YAML 1.2 with comment before doc marker",
			serverYAML: "%YAML 1.2 # config\n---\ntls:\n  min_version: \"1.3\"\n",
			agentYAML:  "%YAML 1.2 # agent\n---\nagent:\n  tls_min_version: \"1.3\"\n",
			wantServer: "1.3",
			wantAgent:  "1.3",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values, stdout, stderr, err := runDeployProbeFallback(t, tc.serverYAML, tc.agentYAML)
			if err != nil {
				t.Fatalf("valid %%YAML directive rejected: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
			}
			if values["VF_SERVER_TLS_MIN"] != tc.wantServer || values["VF_AGENT_TLS_MIN"] != tc.wantAgent {
				t.Fatalf("values = %+v, want server=%q agent=%q", values, tc.wantServer, tc.wantAgent)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		serverYAML string
		agentYAML  string
	}{
		{"unsupported TAG directive", "%TAG !e! tag:example.com,2000:app/\n---\nserver:\n  tls:\n    min_version: \"1.3\"\n", ""},
		{"unsupported YAML 1.3", "%YAML 1.3\n---\nserver:\n  tls:\n    min_version: \"1.3\"\n", ""},
		{"duplicate YAML directive", "%YAML 1.1\n%YAML 1.1\n---\nserver:\n  tls:\n    min_version: \"1.3\"\n", ""},
		{"YAML directive without doc marker", "%YAML 1.1\nserver:\n  tls:\n    min_version: \"1.3\"\n", ""},
		{"YAML directive after doc marker", "---\n%YAML 1.1\nserver:\n  tls:\n    min_version: \"1.3\"\n", ""},
		{"YAML directive comment without whitespace", "%YAML 1.2#notacomment\n---\nserver:\n  tls:\n    min_version: \"1.3\"\n", ""},
		{"leading doc start marker without whitespace (server)", "---#foo\nserver:\n  tls:\n    min_version: \"1.3\"\n", ""},
		{"leading doc start marker without whitespace (agent)", "", "---#foo\ntls_min_version: \"1.3\"\n"},
		{"leading doc end marker without whitespace (server)", "...#foo\n", ""},
		{"leading doc end marker without whitespace (agent)", "", "...#foo\n"},
		{"trailing doc start marker without whitespace (server)", "server:\n  tls:\n    min_version: \"1.3\"\n---#foo\n", ""},
		{"trailing doc start marker without whitespace (agent)", "", "tls_min_version: \"1.3\"\n---#foo\n"},
		{"trailing doc end marker without whitespace (server)", "server:\n  tls:\n    min_version: \"1.3\"\n...#foo\n", ""},
		{"trailing doc end marker without whitespace (agent)", "", "tls_min_version: \"1.3\"\n...#foo\n"},
		{"dangling YAML directive at EOF", "", "%YAML 1.1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, stdout, stderr, err := runDeployProbeFallback(t, tc.serverYAML, tc.agentYAML); err == nil {
				t.Fatalf("invalid directive unexpectedly succeeded\nstdout=%s\nstderr=%s", stdout, stderr)
			}
		})
	}
}

func TestDeployProbeSkipsUnusedYAMLProbes(t *testing.T) {
	t.Parallel()
	noPyYAML := map[string]string{"python3": "#!/bin/sh\nexit 1\n"}
	multilineServer := "server:\n  tls:\n    min_version:\n      \"1.3\"\n"
	multilineAgent := "agent:\n  tls_min_version:\n    \"1.3\"\n"

	t.Run("server-only deploy ignores multiline agent.yaml", func(t *testing.T) {
		t.Parallel()
		opts := deployOptions{Profile: "vps-web", SkipAgentInstall: true}
		values, stdout, stderr, err := runDeployProbeWithYAML(t, "server:\n  tls:\n    min_version: \"1.3\"\n", multilineAgent, deployProbeRunOptions{
			extraBins:  noPyYAML,
			deployOpts: &opts,
		})
		if err != nil {
			t.Fatalf("server-only probe blocked by agent.yaml: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
		if values["VF_SERVER_TLS_MIN"] != "1.3" {
			t.Fatalf("VF_SERVER_TLS_MIN = %q, want 1.3", values["VF_SERVER_TLS_MIN"])
		}
	})
	t.Run("explicit agent TLS flag bypasses agent.yaml probe", func(t *testing.T) {
		t.Parallel()
		opts := deployOptions{InstallAgent: true, AgentTLSMinVersion: "1.3"}
		if _, stdout, stderr, err := runDeployProbeWithYAML(t, "", multilineAgent, deployProbeRunOptions{
			extraBins:  noPyYAML,
			deployOpts: &opts,
		}); err != nil {
			t.Fatalf("explicit --agent-tls-min-version did not bypass agent.yaml probe: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
	})
	t.Run("explicit server TLS flags bypass server.yaml probe", func(t *testing.T) {
		t.Parallel()
		opts := deployOptions{TLSMinVersion: "1.3", TLSOutboundMinVersion: "1.3"}
		if _, stdout, stderr, err := runDeployProbeWithYAML(t, multilineServer, "", deployProbeRunOptions{
			extraBins:  noPyYAML,
			deployOpts: &opts,
		}); err != nil {
			t.Fatalf("explicit server TLS flags did not bypass server.yaml probe: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
	})
}

func TestPreserveSessionSecretAwkUsesDirectSudoWithoutShell(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.yaml")
	staged := filepath.Join(dir, "staged.yaml")
	const oldSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const newSecret = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	if err := os.WriteFile(existing, []byte("server:\n  session_secret: '"+oldSecret+"'\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(existing, 0o600) })
	if err := os.WriteFile(staged, []byte("server:\n  session_secret: '"+newSecret+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := renderPreserveSessionSecretScript(existing, staged)
	if strings.Contains(script, "$SUDO sh") || strings.Contains(script, "sudo sh") {
		t.Fatalf("preserve script must not require privileged shell:\n%s", script)
	}
	mockBin := t.TempDir()
	deployWriteExecutable(t, filepath.Join(mockBin, "python3"), "#!/bin/sh\nexit 1\n")
	// Simulate a sudoers rule allowing only direct awk (rejecting sh -c) while checking C locale.
	sudoLog := filepath.Join(dir, "sudo.log")
	mockSudo := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" != \"awk\" ]; then echo \"denied: $1\" >&2; exit 1; fi\nprintf '%%s %%s\\n' \"$1\" \"$LC_ALL\" >> %s\nchmod 0600 %s\nexec \"$@\"\n", posixQuote(sudoLog), posixQuote(existing))
	deployWriteExecutable(t, filepath.Join(mockBin, "sudo"), mockSudo)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + mockBin + ":/usr/bin:/bin:/usr/sbin:/sbin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("preserve script failed without sudo sh: %v\n%s", err, out)
	}
	gotStaged, err := os.ReadFile(staged)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotStaged), oldSecret) || strings.Contains(string(gotStaged), newSecret) {
		t.Fatalf("staged config did not preserve secret:\n%s", gotStaged)
	}
	if os.Geteuid() != 0 {
		logData, err := os.ReadFile(sudoLog)
		if err != nil {
			t.Fatalf("read sudo log: %v", err)
		}
		if !strings.Contains(string(logData), "awk C") {
			t.Fatalf("expected direct sudo awk with LC_ALL=C, got:\n%s", logData)
		}
	}
}

func TestDeployLocalHostRiskBriefFromObservedSnapshot(t *testing.T) {
	t.Parallel()
	const apiKey = "vfk_local_brief_key"
	const hostID = "hst_local_brief"
	detailJSON := `{
  "host": {"id":"hst_local_brief","hostname":"vps-web","posture_score":42,"finding_counts":{"critical":1,"high":1,"medium":1,"low":1}},
  "latest_snapshot": {"id":"snp_first","facts":{"collector_reports":{"packages":{"status":"complete","authoritative":true}}}},
  "findings": [
    {"id":"f1","rule_id":"CVE-2026-0001","severity":"critical","status":"open","title":"Critical kernel CVE","kev":true},
    {"id":"f2","severity":"high","status":"open","title":"High SSH exposure"},
    {"id":"f3","severity":"medium","status":"open","title":"Medium log permissions"},
    {"id":"f4","severity":"low","status":"open","title":"Low unused package"},
    {"id":"f5","severity":"critical","status":"resolved","title":"Resolved old issue"}
  ],
  "attack_surface": [
    {"host_id":"hst_local_brief","protocol":"tcp","bind_address":"0.0.0.0","port":22,"process":"sshd","public":true,"exposure_risk":"high","toxic":true,"summary":"SSH exposed"}
  ]
}`
	transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
		switch path {
		case "/api/v1/enrollment-tokens":
			return http.StatusCreated, `{"raw_token":"vfe_local_brief_token"}`
		case "/api/v1/hosts/" + hostID:
			if auth != "Bearer "+apiKey {
				t.Errorf("host detail auth = %q", auth)
			}
			return http.StatusOK, detailJSON
		}
		return http.StatusOK, `{}`
	}}
	runner := &mockDeployRunner{
		probe:     "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
		initOut:   "api key created\n  key:      " + apiKey + "\n",
		enrollOut: "Enrolled host " + hostID + " in workspace ws_default\n",
	}
	deps, _ := baseDeployDeps(t, runner)
	deps.Health = &http.Client{Transport: transport}
	opts := deployOptions{
		Target:  "root@frog.example.com",
		SSHPort: 22,
		Profile: "vps-web",
		TLS:     "acme",
		BaseURL: "https://frog.example.com",
		Email:   "ops@example.com",
		NoMCP:   true,
		JSON:    true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	var result deployResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode deploy result: %v\n%s", err, out.String())
	}
	if !result.FirstSnapshotObserved || result.FirstSnapshotStatus != "observed" {
		t.Fatalf("snapshot tracking = observed %v status %q", result.FirstSnapshotObserved, result.FirstSnapshotStatus)
	}
	if result.HostBrief == nil {
		t.Fatalf("deploy result missing host_brief: %s", out.String())
	}
	if result.HostBrief.PostureScore != 42 || result.HostBrief.OpenFindings != 4 {
		t.Fatalf("host brief posture/open = %d/%d, want 42/4", result.HostBrief.PostureScore, result.HostBrief.OpenFindings)
	}
	if len(result.HostBrief.TopRisks) != 3 {
		t.Fatalf("top risks = %d, want 3: %+v", len(result.HostBrief.TopRisks), result.HostBrief.TopRisks)
	}
	if result.HostBrief.TopRisks[0].Title != "Critical kernel CVE" || !result.HostBrief.TopRisks[0].KEV {
		t.Fatalf("top risk = %+v, want critical KEV finding", result.HostBrief.TopRisks[0])
	}

	var summary bytes.Buffer
	printDeploySummary(&summary, result, false, false, "/tmp/config.yaml")
	for _, want := range []string{"Local host risk brief", "posture 42/100", "Critical kernel CVE", "High SSH exposure", "Medium log permissions"} {
		if !strings.Contains(summary.String(), want) {
			t.Fatalf("summary missing %q:\n%s", want, summary.String())
		}
	}
	if strings.Contains(summary.String(), "Resolved old issue") {
		t.Fatalf("resolved finding printed in risk brief:\n%s", summary.String())
	}
}

func TestDeployOpportunisticMCPClients(t *testing.T) {
	t.Parallel()
	type mcpRun struct {
		code     int
		stdout   string
		stderr   string
		result   deployResult
		writes   map[string]string
		calls    int
		detected int
	}
	run := func(t *testing.T, configure func(*deployOptions, *deployDeps)) mcpRun {
		t.Helper()
		runner := &mockDeployRunner{probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n"}
		deps, _ := baseDeployDeps(t, runner)
		var got mcpRun
		got.writes = map[string]string{}
		deps.DetectedMCPClients = func() []string {
			got.detected++
			return []string{"claude", "codex"}
		}
		deps.WriteMCPClient = func(name, baseURL string) (string, error) {
			got.calls++
			got.writes[name] = baseURL
			if name == "codex" {
				return "", errors.New("permission denied")
			}
			return "/home/ops/.config/" + name + "/mcp.json", nil
		}
		opts := deployOptions{
			Target:           "root@frog.example.com",
			SSHPort:          22,
			Profile:          "vps-web",
			TLS:              "acme",
			BaseURL:          "https://frog.example.com",
			Email:            "ops@example.com",
			SkipAgentInstall: true,
			SkipAgentMirror:  true,
		}
		if configure != nil {
			configure(&opts, &deps)
		}
		var out, errOut bytes.Buffer
		got.code = runDeploy(context.Background(), opts, deps, &out, &errOut)
		got.stdout = out.String()
		got.stderr = errOut.String()
		if opts.JSON && got.code == 0 {
			if err := json.Unmarshal(out.Bytes(), &got.result); err != nil {
				t.Fatalf("decode deploy JSON: %v\n%s", err, out.String())
			}
		}
		return got
	}

	t.Run("mcp-auto writes detected clients and keeps write errors non-fatal", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.MCPAuto = true
			o.JSON = true
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if got.calls != 2 || got.writes["claude"] != "https://frog.example.com" || got.writes["codex"] != "https://frog.example.com" {
			t.Fatalf("writes = %+v", got.writes)
		}
		if got.result.DetectedMCPClients == nil || len(*got.result.DetectedMCPClients) != 2 || (*got.result.DetectedMCPClients)[0] != "claude" || len(got.result.ConfiguredMCPClients) != 1 || got.result.ConfiguredMCPClients[0] != "claude" {
			t.Fatalf("MCP result = %+v", got.result)
		}
		if len(got.result.MCPConfigWarnings) != 1 || !strings.Contains(got.result.MCPConfigWarnings[0], "codex: permission denied") {
			t.Fatalf("MCP warnings = %+v", got.result.MCPConfigWarnings)
		}
	})

	t.Run("mcp-auto summary reports configured clients and warnings", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) { o.MCPAuto = true })
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		for _, want := range []string{"Configured local MCP clients: claude", "MCP config warning: codex: permission denied"} {
			if !strings.Contains(got.stdout, want) {
				t.Fatalf("summary missing %q:\n%s", want, got.stdout)
			}
		}
	})

	t.Run("no-mcp skips detection and writes nothing", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.NoMCP = true
			o.JSON = true
			d.DetectedMCPClients = func() []string {
				t.Fatal("--no-mcp called DetectedMCPClients")
				return nil
			}
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if got.calls != 0 || strings.Contains(got.stdout, "local MCP clients") {
			t.Fatalf("no-mcp wrote or printed MCP output: calls=%d out=%s", got.calls, got.stdout)
		}
		if strings.Contains(got.stdout, "detected_mcp_clients") {
			t.Fatalf("no-mcp JSON unexpectedly includes detected_mcp_clients:\n%s", got.stdout)
		}
	})

	t.Run("mcp-auto and no-mcp rejected with exit 2", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.MCPAuto = true
			o.NoMCP = true
		})
		if got.code != 2 {
			t.Fatalf("exit = %d, want 2", got.code)
		}
	})

	t.Run("interactive prompt wires on yes and empty enter", func(t *testing.T) {
		t.Parallel()
		for _, input := range []string{"y\n", "\n"} {
			got := run(t, func(o *deployOptions, d *deployDeps) {
				o.IsInteractive = true
				o.Stdin = strings.NewReader(input)
			})
			if got.code != 0 {
				t.Fatalf("input %q exit = %d, stderr=%s", input, got.code, got.stderr)
			}
			if !strings.Contains(got.stdout, "Detected local AI clients: claude, codex. Connect them to https://frog.example.com? [Y/n]") {
				t.Fatalf("input %q missing prompt:\n%s", input, got.stdout)
			}
			if got.calls != 2 || got.writes["claude"] != "https://frog.example.com" || got.writes["codex"] != "https://frog.example.com" {
				t.Fatalf("input %q writes = %+v", input, got.writes)
			}
			if !strings.Contains(got.stdout, "Configured local MCP clients: claude") {
				t.Fatalf("input %q missing configured summary:\n%s", input, got.stdout)
			}
		}
	})

	t.Run("interactive prompt skips on decline", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.IsInteractive = true
			o.Stdin = strings.NewReader("n\n")
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if !strings.Contains(got.stdout, "Detected local AI clients: claude, codex.") || got.calls != 0 {
			t.Fatalf("decline still wrote MCP config: calls=%d\n%s", got.calls, got.stdout)
		}
		if strings.Contains(got.stdout, "Configured local MCP clients") {
			t.Fatalf("declined prompt printed configured clients:\n%s", got.stdout)
		}
	})

	t.Run("zero detected clients skips silently without prompting", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.IsInteractive = true
			o.Stdin = strings.NewReader("y\n")
			d.DetectedMCPClients = func() []string { return nil }
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if got.calls != 0 || strings.Contains(got.stdout, "Detected local AI clients") {
			t.Fatalf("zero clients prompted or wrote: calls=%d\n%s", got.calls, got.stdout)
		}
	})

	t.Run("non-TTY never prompts or writes", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.Stdin = strings.NewReader("y\n")
			o.JSON = true
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if got.calls != 0 || strings.Contains(got.stdout, "Detected local AI clients") {
			t.Fatalf("non-TTY prompted or wrote: calls=%d out=%s", got.calls, got.stdout)
		}
		if got.result.DetectedMCPClients == nil || len(*got.result.DetectedMCPClients) != 2 || (*got.result.DetectedMCPClients)[0] != "claude" {
			t.Fatalf("JSON detected_mcp_clients = %+v", got.result.DetectedMCPClients)
		}
	})

	t.Run("json includes empty detected_mcp_clients when detection ran", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.JSON = true
			d.DetectedMCPClients = func() []string { return nil }
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if !strings.Contains(got.stdout, `"detected_mcp_clients": []`) {
			t.Fatalf("JSON missing empty detected_mcp_clients:\n%s", got.stdout)
		}
		if got.result.DetectedMCPClients == nil || len(*got.result.DetectedMCPClients) != 0 {
			t.Fatalf("detected_mcp_clients = %+v, want empty non-nil slice", got.result.DetectedMCPClients)
		}
	})

	t.Run("non-interactive never prompts or writes even when interactive", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.IsInteractive = true
			o.NonInteractive = true
			o.Stdin = strings.NewReader("y\n")
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if got.calls != 0 || strings.Contains(got.stdout, "Detected local AI clients") {
			t.Fatalf("non-interactive prompted or wrote: calls=%d out=%s", got.calls, got.stdout)
		}
	})

	t.Run("json without mcp-auto never prompts or writes and includes detected clients", func(t *testing.T) {
		t.Parallel()
		got := run(t, func(o *deployOptions, d *deployDeps) {
			o.IsInteractive = true
			o.JSON = true
			o.Stdin = strings.NewReader("y\n")
		})
		if got.code != 0 {
			t.Fatalf("exit = %d, stderr=%s", got.code, got.stderr)
		}
		if got.calls != 0 || strings.Contains(got.stdout, "Detected local AI clients") {
			t.Fatalf("JSON prompt leaked into stdout or wrote: calls=%d out=%s", got.calls, got.stdout)
		}
		if got.result.DetectedMCPClients == nil || len(*got.result.DetectedMCPClients) != 2 || len(got.result.ConfiguredMCPClients) != 0 {
			t.Fatalf("JSON MCP result = %+v", got.result)
		}
	})
}

func TestDeployRemoteEnrollTargets(t *testing.T) {
	t.Parallel()
	const apiKey = "vfk_deploy_key"
	const rawToken = "vfe_remote_token"
	detailFor := func(hostID, hostname string, posture int, titles ...string) string {
		findings := make([]map[string]any, 0, len(titles))
		for i, title := range titles {
			severity := []string{"critical", "high", "medium"}[i]
			findings = append(findings, map[string]any{
				"id": fmt.Sprintf("f_%s_%d", hostID, i), "rule_id": fmt.Sprintf("VF-TEST-%d", i), "severity": severity, "status": "open", "title": title,
			})
		}
		doc := map[string]any{
			"host":            map[string]any{"id": hostID, "hostname": hostname, "posture_score": posture, "finding_counts": map[string]any{"critical": 1, "high": 1, "medium": 1, "low": 0}},
			"latest_snapshot": map[string]any{"id": "snp_" + hostID, "facts": map[string]any{"collector_reports": map[string]any{"packages": map[string]any{"status": "complete", "authoritative": true}}}},
			"findings":        findings,
			"attack_surface":  []map[string]any{{"host_id": hostID, "protocol": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "public": true, "exposure_risk": "high", "toxic": true}},
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	run := func(t *testing.T, jsonOut bool, targets []string, failTarget string) (int, string, string, deployResult, *mockDeployRunner, *deployRouteTransport) {
		t.Helper()
		runner := &mockDeployRunner{
			probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
			initOut: "api key created\n  key:      " + apiKey + "\n",
		}
		runner.stdinHook = func(stdin, name, text string) (bool, string, string, error) {
			switch {
			case failTarget != "" && strings.Contains(text, failTarget):
				return true, "", "enrollment failed on " + failTarget, errors.New("exit status 1")
			case strings.Contains(text, "ops@web-1"):
				return true, "Enrolled host hst_web in workspace ws_default\n", "", nil
			case strings.Contains(text, "ops@db-1"):
				return true, "Enrolled host hst_db in workspace ws_default\n", "", nil
			}
			return false, "", "", nil
		}
		transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
			switch {
			case method == http.MethodPost && path == "/api/v1/enrollment-tokens":
				if auth != "Bearer "+apiKey {
					t.Errorf("enrollment token auth = %q", auth)
				}
				return http.StatusCreated, `{"raw_token":"` + rawToken + `"}`
			case method == http.MethodGet && path == "/api/v1/hosts/hst_web":
				if auth != "Bearer "+apiKey {
					t.Errorf("web host detail auth = %q", auth)
				}
				return http.StatusOK, detailFor("hst_web", "web-1", 61, "Web kernel CVE", "Web exposed SSH", "Web weak TLS")
			case method == http.MethodGet && path == "/api/v1/hosts/hst_db":
				if auth != "Bearer "+apiKey {
					t.Errorf("db host detail auth = %q", auth)
				}
				return http.StatusOK, detailFor("hst_db", "db-1", 37, "DB weak auth", "DB exposed port", "DB old package")
			}
			return http.StatusOK, `{}`
		}}
		deps, _ := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: transport}
		opts := deployOptions{
			Target:           "root@frog.example.com",
			SSHPort:          22,
			Profile:          "vps-web",
			TLS:              "acme",
			BaseURL:          "https://frog.example.com",
			Email:            "ops@example.com",
			SkipAgentInstall: true,
			SkipAgentMirror:  true,
			EnrollTargets:    targets,
			NoMCP:            true,
			JSON:             jsonOut,
		}
		var out, errOut bytes.Buffer
		code := runDeploy(context.Background(), opts, deps, &out, &errOut)
		var result deployResult
		if jsonOut && code <= 1 && strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatalf("decode deploy JSON: %v\n%s", err, out.String())
			}
		}
		return code, out.String(), errOut.String(), result, runner, transport
	}

	t.Run("skip local agent and enroll both hosts with posture and top risks", func(t *testing.T) {
		t.Parallel()
		for _, jsonOut := range []bool{true, false} {
			code, out, errOut, result, runner, transport := run(t, jsonOut, []string{"ops@web-1", "ops@db-1"}, "")
			if code != 0 {
				t.Fatalf("json=%v exit = %d, stderr=%s", jsonOut, code, errOut)
			}
			stdinCalls := runner.stdinSnapshot()
			if len(stdinCalls) != 2 {
				t.Fatalf("json=%v stdin calls = %d, want 2\ncalls=%+v", jsonOut, len(stdinCalls), stdinCalls)
			}
			for _, sc := range stdinCalls {
				if strings.TrimSpace(sc.Stdin) != rawToken {
					t.Fatalf("json=%v enrollment stdin = %q, want %q", jsonOut, sc.Stdin, rawToken)
				}
			}
			texts := []string{deployCallText(deployCall{Name: stdinCalls[0].Name, Args: stdinCalls[0].Args}), deployCallText(deployCall{Name: stdinCalls[1].Name, Args: stdinCalls[1].Args})}
			joined := strings.Join(texts, "\n")
			for _, target := range []string{"ops@web-1", "ops@db-1"} {
				if !strings.Contains(joined, target) {
					t.Fatalf("json=%v enrollment stdin missing target %s:\n%s", jsonOut, target, joined)
				}
			}
			requests := transport.requestSnapshot()
			if len(requests) == 0 {
				t.Fatalf("json=%v Hub was not contacted", jsonOut)
			}
			if jsonOut {
				if result.AgentInstalled || result.AgentEnrolled || len(result.RemoteEnrollments) != 2 {
					t.Fatalf("deploy result = %+v", result)
				}
				byTarget := map[string]enrollSSHHostResult{}
				for _, enrollment := range result.RemoteEnrollments {
					byTarget[enrollment.Target] = enrollment
				}
				for target, want := range map[string]struct {
					hostID  string
					posture int
					titles  []string
				}{
					"ops@web-1": {hostID: "hst_web", posture: 61, titles: []string{"Web kernel CVE", "Web exposed SSH", "Web weak TLS"}},
					"ops@db-1":  {hostID: "hst_db", posture: 37, titles: []string{"DB weak auth", "DB exposed port", "DB old package"}},
				} {
					enrollment, ok := byTarget[target]
					if !ok || !enrollment.Enrolled || enrollment.HostID != want.hostID || enrollment.Error != "" {
						t.Fatalf("enrollment for %s = %+v", target, enrollment)
					}
					if enrollment.HostBrief == nil || enrollment.HostBrief.PostureScore != want.posture || enrollment.HostBrief.OpenFindings != 3 || len(enrollment.HostBrief.TopRisks) != 3 {
						t.Fatalf("host brief for %s = %+v", target, enrollment.HostBrief)
					}
					for i, title := range want.titles {
						if enrollment.HostBrief.TopRisks[i].Title != title {
							t.Fatalf("host brief for %s top risk %d = %q, want %q", target, i, enrollment.HostBrief.TopRisks[i].Title, title)
						}
					}
				}
			} else {
				for _, want := range []string{"Remote host enrollments:", "ops@web-1: enrolled", "ops@db-1: enrolled", "posture 61/100", "posture 37/100", "Web kernel CVE", "Web exposed SSH", "Web weak TLS", "DB weak auth", "DB exposed port", "DB old package"} {
					if !strings.Contains(out, want) {
						t.Fatalf("summary missing %q:\n%s", want, out)
					}
				}
			}
		}
	})

	t.Run("partial failure returns exit 1 after enrolling healthy host", func(t *testing.T) {
		t.Parallel()
		code, _, errOut, result, runner, _ := run(t, true, []string{"ops@bad-1", "ops@web-1"}, "ops@bad-1")
		if code != 1 {
			t.Fatalf("exit = %d, want 1, stderr=%s", code, errOut)
		}
		if len(result.RemoteEnrollments) != 2 {
			t.Fatalf("remote enrollments = %+v", result.RemoteEnrollments)
		}
		if result.RemoteEnrollments[0].Target != "ops@bad-1" || result.RemoteEnrollments[0].Error == "" {
			t.Fatalf("bad enrollment = %+v", result.RemoteEnrollments[0])
		}
		healthy := result.RemoteEnrollments[1]
		if healthy.Target != "ops@web-1" || !healthy.Enrolled || healthy.HostBrief == nil || healthy.HostBrief.PostureScore != 61 {
			t.Fatalf("healthy enrollment = %+v", healthy)
		}
		if len(runner.stdinSnapshot()) != 2 {
			t.Fatalf("stdin calls = %d, want 2", len(runner.stdinSnapshot()))
		}
		var summary bytes.Buffer
		printDeploySummary(&summary, result, false, false, "/tmp/config.yaml")
		for _, want := range []string{"ops@bad-1: failed:", "ops@web-1: enrolled", "Web kernel CVE"} {
			if !strings.Contains(summary.String(), want) {
				t.Fatalf("summary missing %q:\n%s", want, summary.String())
			}
		}
	})
}

func TestDeployRemoteEnrollPreservesExistingTLSMinVersion(t *testing.T) {
	clearDeployTLSEnv(t)
	const deployProbe = "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n"
	const edgeProbe = "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=edge-1\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_SERVER_URL=https://frog.example.com\nVF_AGENT_TLS_MIN=1.3\nVF_AGENT_CONFIG=1\n"
	runner := &mockDeployRunner{}
	runner.runHook = func(name, text string) (bool, string, string, error) {
		if name == "ssh" && strings.Contains(text, "VF_OS=") {
			if strings.Contains(text, "ops@edge-1") {
				return true, edgeProbe, "", nil
			}
			return true, deployProbe, "", nil
		}
		if name == "ssh" && strings.Contains(text, "ops@edge-1") && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
			return true, "server_url: https://frog.example.com\ntls_min_version: \"1.3\"\n", "", nil
		}
		return false, "", "", nil
	}
	deps, _ := baseDeployDeps(t, runner)
	deps.Health = &http.Client{Transport: deployStubTransport{}}
	deps.ExistingConfig = &CLIConfig{ServerURL: "https://frog.example.com", APIKey: "vfk_key"}
	opts := deployOptions{
		Target:           "root@frog.example.com",
		SSHPort:          22,
		Profile:          "vps-web",
		TLS:              "acme",
		BaseURL:          "https://frog.example.com",
		Email:            "ops@example.com",
		SkipAgentInstall: true,
		SkipAgentMirror:  true,
		EnrollTargets:    []string{"ops@edge-1"},
		NoMCP:            true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	if _, ok := runner.scpFiles["agent.yaml"]; ok {
		t.Fatalf("remote enroll without config flags rewrote existing agent.yaml; TLS 1.3 config should be preserved")
	}
}

func TestDeployEnrollHubOriginPolicy(t *testing.T) {
	t.Parallel()
	profile := deployProfile{BaseURL: "https://frog.example.com", TLSMode: "acme"}
	t.Run("rejects credentials saved for another origin", func(t *testing.T) {
		t.Parallel()
		transport := &deployRouteTransport{handler: func(method, path, auth string, body []byte) (int, string) {
			t.Errorf("unexpected Hub request %s %s auth=%q", method, path, auth)
			return http.StatusOK, `{}`
		}}
		deps := deployDeps{
			Health:         &http.Client{Transport: transport},
			ConfigPath:     filepath.Join(t.TempDir(), "config.yaml"),
			ExistingConfig: &CLIConfig{ServerURL: "https://other.example.com", APIKey: "vfk_other_key", Workspace: "ws_other"},
		}
		hub, blocked := deployEnrollHub(profile, "", deps, 0)
		if hub != nil {
			t.Fatalf("deployEnrollHub reused credentials from another origin")
		}
		if !strings.Contains(blocked, "no Hub credentials available for https://frog.example.com") {
			t.Fatalf("blocked = %q", blocked)
		}
		if len(transport.requestSnapshot()) != 0 {
			t.Fatalf("credentials sent to wrong origin: %v", transport.requestSnapshot())
		}
	})
	t.Run("reuses same-origin credentials and workspace", func(t *testing.T) {
		t.Parallel()
		deps := deployDeps{
			Health:         &http.Client{Transport: deployStubTransport{}},
			ConfigPath:     filepath.Join(t.TempDir(), "config.yaml"),
			ExistingConfig: &CLIConfig{ServerURL: "https://frog.example.com", APIKey: "vfk_frog_key", Workspace: "ws_frog"},
		}
		hub, blocked := deployEnrollHub(profile, "", deps, 0)
		if hub == nil || blocked != "" {
			t.Fatalf("same-origin credentials rejected: blocked=%q", blocked)
		}
		if hub.workspace != "ws_frog" {
			t.Fatalf("same-origin workspace = %q, want ws_frog", hub.workspace)
		}
	})
	t.Run("explicit key reuses credentials and clears foreign workspace", func(t *testing.T) {
		t.Parallel()
		deps := deployDeps{
			Health:         &http.Client{Transport: deployStubTransport{}},
			ConfigPath:     filepath.Join(t.TempDir(), "config.yaml"),
			ExistingConfig: &CLIConfig{ServerURL: "https://other.example.com", APIKey: "vfk_other_key", Workspace: "ws_other"},
			ExplicitKey:    true,
		}
		hub, blocked := deployEnrollHub(profile, "", deps, 0)
		if hub == nil || blocked != "" {
			t.Fatalf("explicit-key credentials rejected: blocked=%q", blocked)
		}
		if hub.workspace != "" {
			t.Fatalf("explicit-key workspace = %q, want empty", hub.workspace)
		}
		deps.ExplicitWorkspace = true
		hub, blocked = deployEnrollHub(profile, "", deps, 0)
		if hub == nil || blocked != "" {
			t.Fatalf("explicit-workspace credentials rejected: blocked=%q", blocked)
		}
		if hub.workspace != "ws_other" {
			t.Fatalf("explicit-workspace workspace = %q, want ws_other", hub.workspace)
		}
	})
}

func TestDeployDryRunEnrollCommandParses(t *testing.T) {
	clearDeployTLSEnv(t)
	cases := []struct {
		name         string
		agentTLS     string
		sshPort      int
		sshIdentity  string
		wantTLSTag   bool
		wantPort     bool
		wantIdentity string
	}{
		{name: "without explicit agent TLS", agentTLS: "", sshPort: 22, wantTLSTag: false},
		{name: "with explicit agent TLS", agentTLS: "1.3", sshPort: 22, wantTLSTag: true},
		{name: "with custom ssh port and identity", agentTLS: "", sshPort: 2222, sshIdentity: "/tmp/id_ed25519", wantTLSTag: false, wantPort: true, wantIdentity: "/tmp/id_ed25519"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockDeployRunner{}
			deps, _ := baseDeployDeps(t, runner)
			opts := deployOptions{
				Target:             "root@frog.example.com",
				SSHPort:            tc.sshPort,
				SSHIdentity:        tc.sshIdentity,
				Profile:            "vps-web",
				TLS:                "acme",
				BaseURL:            "https://frog.example.com",
				Email:              "ops@example.com",
				DryRun:             true,
				SkipAgentInstall:   true,
				EnrollTargets:      []string{"ops@edge-1"},
				NoMCP:              true,
				AgentTLSMinVersion: tc.agentTLS,
			}
			var out, errOut bytes.Buffer
			if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
				t.Fatalf("dry-run exit = %d, stderr=%s", code, errOut.String())
			}
			plan := out.String()
			if strings.Contains(plan, "--server") {
				t.Fatalf("dry-run plan uses invalid --server flag:\n%s", plan)
			}
			const prefix = "vulnfrog enroll ssh "
			idx := strings.Index(plan, prefix)
			if idx < 0 {
				t.Fatalf("dry-run plan missing enroll ssh command:\n%s", plan)
			}
			rest := plan[idx+len(prefix):]
			if end := strings.Index(rest, " (enrollment token"); end >= 0 {
				rest = rest[:end]
			}
			if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
				rest = rest[:nl]
			}
			fields := strings.Fields(rest)
			if len(fields) == 0 || fields[len(fields)-1] != "ops@edge-1" {
				t.Fatalf("enroll ssh command target must be last positional in %v", fields)
			}
			hasTLSTag := false
			hasPort := false
			hasIdentity := false
			for i, field := range fields {
				switch field {
				case "--agent-tls-min-version":
					hasTLSTag = true
					if i+1 >= len(fields) || fields[i+1] != tc.agentTLS {
						t.Fatalf("agent TLS flag value unexpected in %v", fields)
					}
				case "--ssh-port":
					hasPort = true
					if !tc.wantPort || i+1 >= len(fields) || fields[i+1] != "2222" {
						t.Fatalf("ssh port flag value unexpected in %v", fields)
					}
				case "--ssh-identity":
					hasIdentity = true
					if tc.wantIdentity == "" || i+1 >= len(fields) || fields[i+1] != tc.wantIdentity {
						t.Fatalf("ssh identity flag value unexpected in %v", fields)
					}
				}
			}
			if hasTLSTag != tc.wantTLSTag {
				t.Fatalf("enroll ssh agent TLS tag = %v, want %v (fields=%v)", hasTLSTag, tc.wantTLSTag, fields)
			}
			if hasPort != tc.wantPort {
				t.Fatalf("enroll ssh ssh port flag = %v, want %v (fields=%v)", hasPort, tc.wantPort, fields)
			}
			if hasIdentity != (tc.wantIdentity != "") {
				t.Fatalf("enroll ssh ssh identity flag = %v, want %q (fields=%v)", hasIdentity, tc.wantIdentity, fields)
			}
			cmdArgs := append([]string{"enroll", "ssh"}, fields...)
			cmdArgs = append(cmdArgs, "--dry-run")
			h := newOnboardingHarness(t)
			code, cmdOut, cmdErr := h.run(cmdArgs...)
			if code != 0 {
				t.Fatalf("parsed enroll ssh command %v exit = %d, stderr=%s", cmdArgs, code, cmdErr)
			}
			if !strings.Contains(cmdOut, "plan (dry run") {
				t.Fatalf("parsed enroll ssh output unexpected:\n%s", cmdOut)
			}
			if tc.wantPort {
				for _, want := range []string{"ssh port: 2222", "identity: " + tc.wantIdentity} {
					if !strings.Contains(cmdOut, want) {
						t.Fatalf("parsed enroll ssh plan missing %q:\n%s", want, cmdOut)
					}
				}
			}
		})
	}
}

func TestDeployEnrollRejectsPlaintextDerivedBaseURLBeforeMutation(t *testing.T) {
	clearDeployTLSEnv(t)
	runner := &mockDeployRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
	}
	deps, _ := baseDeployDeps(t, runner)
	deps.Health = &http.Client{Transport: deployStubTransport{}}
	opts := deployOptions{
		Target:        "root@frog.example.com",
		SSHPort:       22,
		TLS:           "none",
		Email:         "ops@example.com",
		EnrollTargets: []string{"ops@web-1"},
		NoMCP:         true,
	}
	var out, errOut bytes.Buffer
	code := runDeploy(context.Background(), opts, deps, &out, &errOut)
	if code != 2 {
		t.Fatalf("runDeploy exit = %d, want 2 (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "plaintext HTTP") {
		t.Fatalf("stderr missing plaintext HTTP refusal: %s", errOut.String())
	}
	calls := runner.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected only probe before rejection, got %d calls: %+v", len(calls), calls)
	}
	if !strings.Contains(deployCallText(calls[0]), "VF_OS=") {
		t.Fatalf("first call was not the probe: %+v", calls[0])
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("rejected deploy ran stdin commands: %+v", runner.stdinSnapshot())
	}
	for _, call := range calls {
		text := deployCallText(call)
		for _, forbidden := range []string{"server init", "systemctl", "scp "} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("rejected deploy mutated remote host (%s): %s", forbidden, text)
			}
		}
	}
}

func TestDeployEnrollRejectsCaddyModeBeforeRemoteCalls(t *testing.T) {
	clearDeployTLSEnv(t)
	opts := deployOptions{
		Target:        "root@frog.example.com",
		SSHPort:       22,
		TLS:           "caddy",
		BaseURL:       "https://frog.example.com",
		Email:         "ops@example.com",
		EnrollTargets: []string{"ops@web-1"},
	}
	if err := validateDeployOptions(opts); err == nil || !strings.Contains(err.Error(), "--enroll cannot be combined with --tls caddy") {
		t.Fatalf("validateDeployOptions caddy+enroll error = %v", err)
	}
	runner := &mockDeployRunner{}
	deps, _ := baseDeployDeps(t, runner)
	var out, errOut bytes.Buffer
	code := runDeploy(context.Background(), opts, deps, &out, &errOut)
	if code != 2 {
		t.Fatalf("runDeploy exit = %d, want 2 (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "--enroll cannot be combined with --tls caddy") {
		t.Fatalf("stderr missing caddy+enroll refusal: %s", errOut.String())
	}
	if len(runner.snapshot()) != 0 {
		t.Fatalf("caddy+enroll touched remote host: %+v", runner.snapshot())
	}
}

func TestDeploySummaryStdioMCPLoginNote(t *testing.T) {
	t.Parallel()
	result := deployResult{
		BaseURL:              "https://frog.example.com",
		TLSMode:              "acme",
		ConfiguredMCPClients: []string{"claude"},
	}
	var pending bytes.Buffer
	printDeploySummary(&pending, result, false, false, "/tmp/config.yaml")
	for _, want := range []string{"Configured local MCP clients: claude", "stdio MCP clients need Hub credentials", "vulnfrog login https://frog.example.com"} {
		if !strings.Contains(pending.String(), want) {
			t.Fatalf("summary missing %q:\n%s", want, pending.String())
		}
	}
	var saved bytes.Buffer
	printDeploySummary(&saved, result, true, false, "/tmp/config.yaml")
	if strings.Contains(saved.String(), "stdio MCP clients need Hub credentials") {
		t.Fatalf("saved-credentials summary printed login note:\n%s", saved.String())
	}
}

type deployEnvOverrideTransport struct {
	mu                  sync.Mutex
	enrollmentAuth      string
	enrollmentWorkspace string
}

func (t *deployEnvOverrideTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		io.Copy(io.Discard, req.Body)
		req.Body.Close()
	}
	t.mu.Lock()
	if req.Method == http.MethodPost && req.URL.Path == "/api/v1/enrollment-tokens" {
		t.enrollmentAuth = req.Header.Get("Authorization")
		t.enrollmentWorkspace = req.Header.Get("X-Workspace-ID")
	}
	t.mu.Unlock()
	status, body := http.StatusOK, `{}`
	switch {
	case req.Method == http.MethodPost && req.URL.Path == "/api/v1/enrollment-tokens":
		status, body = http.StatusCreated, `{"raw_token":"vfe_env_token"}`
	case req.Method == http.MethodGet && req.URL.Path == "/api/v1/hosts/hst_edge":
		body = `{"host":{"id":"hst_edge","hostname":"edge-1","posture_score":50},"latest_snapshot":{"id":"snp_edge","facts":{"collector_reports":{"packages":{"status":"complete","authoritative":true}}}},"findings":[]}`
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

const deployEnvOverrideSSHScript = `#!/bin/sh
target=""
script=""
seen=0
for arg in "$@"; do
  if [ "$seen" = "1" ]; then
    if [ -z "$target" ]; then
      target="$arg"
    else
      script="$arg"
    fi
    continue
  fi
  if [ "$arg" = "--" ]; then
    seen=1
  fi
done
case "$script" in
  *"VF_OS="*)
    if [ "$target" = "ops@edge-1" ]; then
      printf 'VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=edge-1\nVF_TAILSCALE=0\nVF_BINARY=0\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n'
    else
      printf 'VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\nVF_CONFIG=1\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n'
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
`

func TestSetupDeployEnvCredentialsMarkedExplicit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock requires Unix")
	}
	clearDeployTLSEnv(t)
	h := newOnboardingHarness(t)
	if err := os.WriteFile(h.configPath, []byte("server_url: https://other.example.com\napi_key: vfk_other_key\nworkspace: ws_other\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("VULNFROG_API_KEY", "vfk_env_key")
	t.Setenv("VULNFROG_WORKSPACE", "ws_env")
	fakeBin := t.TempDir()
	deployWriteExecutable(t, filepath.Join(fakeBin, "ssh"), deployEnvOverrideSSHScript)
	deployWriteExecutable(t, filepath.Join(fakeBin, "scp"), "#!/bin/sh\nexit 0\n")
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	transport := &deployEnvOverrideTransport{}
	h.app.httpClient = &http.Client{Transport: transport}
	code, out, errOut := h.run("setup", "--deploy", "root@frog.example.com", "--profile", "vps-web", "--base-url", "https://frog.example.com", "--skip-agent-install", "--skip-agent-mirror", "--enroll", "ops@edge-1", "--no-mcp")
	if code != 0 {
		t.Fatalf("setup --deploy exit = %d, stderr=%s", code, errOut)
	}
	transport.mu.Lock()
	auth, workspace := transport.enrollmentAuth, transport.enrollmentWorkspace
	transport.mu.Unlock()
	if auth != "Bearer vfk_env_key" {
		t.Fatalf("enrollment auth header = %q, want Bearer vfk_env_key", auth)
	}
	if workspace != "ws_env" {
		t.Fatalf("enrollment workspace header = %q, want ws_env", workspace)
	}
	if !strings.Contains(out, "ops@edge-1: enrolled") {
		t.Fatalf("deploy output missing remote enrollment:\n%s", out)
	}
}

type deployMirrorScriptRunner struct {
	t           *testing.T
	mirrorDir   string
	stagePath   string
	actualStage string
	binDir      string
}

func (r *deployMirrorScriptRunner) mapPaths(script string) string {
	script = strings.ReplaceAll(script, deployRemoteAgentBinDir, r.mirrorDir)
	script = strings.ReplaceAll(script, r.stagePath, r.actualStage)
	return script
}

func (r *deployMirrorScriptRunner) mapRemotePath(remotePath string) string {
	if strings.HasPrefix(remotePath, deployRemoteAgentBinDir) {
		return r.mirrorDir + strings.TrimPrefix(remotePath, deployRemoteAgentBinDir)
	}
	if strings.HasPrefix(remotePath, r.stagePath) {
		return r.actualStage + strings.TrimPrefix(remotePath, r.stagePath)
	}
	return filepath.Join(r.t.TempDir(), filepath.Base(remotePath))
}

func (r *deployMirrorScriptRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	switch name {
	case "scp":
		localPath := args[len(args)-2]
		remote := args[len(args)-1]
		idx := strings.Index(remote, ":")
		if idx < 0 {
			return "", "invalid scp target", errors.New("invalid scp target")
		}
		target := r.mapRemotePath(remote[idx+1:])
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return "", err.Error(), err
		}
		data, err := os.ReadFile(localPath)
		if err != nil {
			return "", err.Error(), err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return "", err.Error(), err
		}
		return "", "", nil
	case "ssh":
		script := r.mapPaths(args[len(args)-1])
		cmd := exec.CommandContext(ctx, "sh", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+r.binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		return out.String(), errOut.String(), err
	default:
		return "", "", nil
	}
}

func newDeployMirrorMockBin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	deployWriteExecutable(t, filepath.Join(dir, "sudo"), "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then shift; fi\nexec \"$@\"\n")
	deployWriteExecutable(t, filepath.Join(dir, "chown"), "#!/bin/sh\nexit 0\n")
	deployWriteExecutable(t, filepath.Join(dir, "install"), `#!/bin/sh
mode=0644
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
cp "$src" "$dst" && chmod "$mode" "$dst"
`)
	return dir
}

func TestUploadDeployAgentsPartialPreservesUntouchedInLockedMirror(t *testing.T) {
	t.Parallel()
	oldArm := []byte("old-arm64-elf")
	newAmd := []byte("new-amd64-elf")
	oldArmLine := fmt.Sprintf("%x  vulnfrog-agent-linux-arm64\n", sha256.Sum256(oldArm))

	runUpload := func(t *testing.T, localFile []byte, setup func(mirrorDir string)) (string, error) {
		t.Helper()
		localDir := t.TempDir()
		localAmd := filepath.Join(localDir, "vulnfrog-agent-linux-amd64")
		if err := os.WriteFile(localAmd, localFile, 0o755); err != nil {
			t.Fatal(err)
		}
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		if err := os.MkdirAll(mirrorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		setup(mirrorDir)
		stagePath := "/tmp/" + filepath.Base(localDir) + "-agents"
		runner := &deployMirrorScriptRunner{
			t: t, mirrorDir: mirrorDir, stagePath: stagePath,
			actualStage: filepath.Join(t.TempDir(), "agents-stage"),
			binDir:      newDeployMirrorMockBin(t),
		}
		remote := &deployExec{
			ctx: context.Background(), opts: deployOptions{Target: "root@host", SSHPort: 22},
			deps: deployDeps{Runner: runner}, out: io.Discard, errOut: io.Discard,
		}
		err := uploadDeployAgents(remote, map[string]string{"vulnfrog-agent-linux-amd64": localAmd}, localDir)
		return mirrorDir, err
	}

	assertMirror := func(t *testing.T, mirrorDir string, wantArm []byte) {
		t.Helper()
		gotAmd, err := os.ReadFile(filepath.Join(mirrorDir, "vulnfrog-agent-linux-amd64"))
		if err != nil || !bytes.Equal(gotAmd, newAmd) {
			t.Fatalf("flat amd64 = %q err=%v", gotAmd, err)
		}
		gotArm, err := os.ReadFile(filepath.Join(mirrorDir, "vulnfrog-agent-linux-arm64"))
		if err != nil || !bytes.Equal(gotArm, wantArm) {
			t.Fatalf("flat arm64 = %q err=%v, want %q", gotArm, err, wantArm)
		}
		rawSums, err := os.ReadFile(filepath.Join(mirrorDir, "SHA256SUMS"))
		if err != nil {
			t.Fatal(err)
		}
		sumsText := string(rawSums)
		wantAmdLine := fmt.Sprintf("%x  vulnfrog-agent-linux-amd64\n", sha256.Sum256(newAmd))
		wantArmLine := fmt.Sprintf("%x  vulnfrog-agent-linux-arm64\n", sha256.Sum256(wantArm))
		if !strings.Contains(sumsText, wantAmdLine) || !strings.Contains(sumsText, wantArmLine) {
			t.Fatalf("SHA256SUMS missing expected entries:\n%s", sumsText)
		}
		if lines := strings.Count(strings.TrimSpace(sumsText), "\n") + 1; lines != 2 {
			t.Fatalf("SHA256SUMS has %d entries, want 2:\n%s", lines, sumsText)
		}
		for _, stale := range []string{"current.json", "SHA256SUMS.sig", "SHA256SUMS.sigstore.json"} {
			if _, err := os.Stat(filepath.Join(mirrorDir, stale)); !os.IsNotExist(err) {
				t.Fatalf("stale %s was not removed: %v", stale, err)
			}
		}
		if _, err := os.Stat(filepath.Join(mirrorDir, "mirror.lock")); err != nil {
			t.Fatalf("mirror.lock missing: %v", err)
		}
	}

	t.Run("generation current.json preserves untouched architecture", func(t *testing.T) {
		t.Parallel()
		mirrorDir, err := runUpload(t, newAmd, func(mirrorDir string) {
			genDir := filepath.Join(mirrorDir, "releases", "gen-test")
			if err := os.MkdirAll(genDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(genDir, "vulnfrog-agent-linux-arm64"), oldArm, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(genDir, "SHA256SUMS"), []byte(oldArmLine), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mirrorDir, "current.json"), []byte("{\n  \"generation\": \"gen-test\"\n}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, stale := range []string{"SHA256SUMS.sig", "SHA256SUMS.sigstore.json"} {
				if err := os.WriteFile(filepath.Join(mirrorDir, stale), []byte("stale"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		})
		if err != nil {
			t.Fatalf("uploadDeployAgents: %v", err)
		}
		assertMirror(t, mirrorDir, oldArm)
	})

	t.Run("flat mirror preserves untouched architecture", func(t *testing.T) {
		t.Parallel()
		mirrorDir, err := runUpload(t, newAmd, func(mirrorDir string) {
			if err := os.WriteFile(filepath.Join(mirrorDir, "vulnfrog-agent-linux-arm64"), oldArm, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mirrorDir, "SHA256SUMS"), []byte(oldArmLine), 0o644); err != nil {
				t.Fatal(err)
			}
		})
		if err != nil {
			t.Fatalf("uploadDeployAgents: %v", err)
		}
		assertMirror(t, mirrorDir, oldArm)
	})

	t.Run("untouched checksum mismatch fails closed", func(t *testing.T) {
		t.Parallel()
		badLine := fmt.Sprintf("%x  vulnfrog-agent-linux-arm64\n", sha256.Sum256([]byte("different-arm64")))
		mirrorDir, err := runUpload(t, newAmd, func(mirrorDir string) {
			if err := os.WriteFile(filepath.Join(mirrorDir, "vulnfrog-agent-linux-arm64"), oldArm, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mirrorDir, "SHA256SUMS"), []byte(badLine), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mirrorDir, "current.json"), []byte("{\n  \"generation\": \"gen-test\"\n}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		})
		if err == nil {
			t.Fatalf("uploadDeployAgents succeeded with mismatched untouched checksum")
		}
		if _, statErr := os.Stat(filepath.Join(mirrorDir, "vulnfrog-agent-linux-amd64")); !os.IsNotExist(statErr) {
			t.Fatalf("failed upload installed amd64 binary")
		}
		if _, statErr := os.Stat(filepath.Join(mirrorDir, "current.json")); statErr != nil {
			t.Fatalf("failed upload removed current.json: %v", statErr)
		}
	})
}

func TestDeployDeferredEnrollmentNextStepsIncludeTimer(t *testing.T) {
	clearDeployTLSEnv(t)
	auto := true
	const timerStep = "enable auto-upgrade timer: sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-agent-upgrade.timer"

	t.Run("caddy defers enrollment and reports timer", func(t *testing.T) {
		runner := &mockDeployRunner{
			probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
			initOut: "api key created\n  key:      vfk_caddytimer\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: deployErrorTransport{}}
		opts := deployOptions{
			Target: "root@frog.example.com", SSHPort: 22, Profile: "vps-web", TLS: "caddy",
			BaseURL: "https://frog.example.com", Email: "ops@example.com", SkipAgentMirror: true, JSON: true,
			AgentProvision: config.AgentProvisionSpec{AutoUpgrade: &auto},
		}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut.String())
		}
		var result deployResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("decode deploy result: %v\n%s", err, out.String())
		}
		if !result.AgentInstalled || result.AgentEnrolled || len(runner.stdinSnapshot()) != 0 {
			t.Fatalf("unexpected caddy deferred result: %+v stdin=%+v", result, runner.stdinSnapshot())
		}
		joined := strings.Join(result.NextSteps, "\n")
		if !strings.Contains(joined, timerStep) || !strings.Contains(joined, "systemctl enable --now vulnfrog-agent") {
			t.Fatalf("caddy next steps missing timer or agent service:\n%s", joined)
		}
		if deployFindText(runner.snapshot(), "vulnfrog-agent-upgrade.timer") < 0 {
			t.Fatalf("caddy deploy did not install upgrade timer unit")
		}
	})

	t.Run("loopback defers enrollment and reports timer", func(t *testing.T) {
		runner := &mockDeployRunner{
			probe:   "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
			initOut: "created admin ops@example.com\n  password: loopbackTimerPass!1\n\napi key created\n  key:      vfk_looptimer\n",
		}
		deps, _ := baseDeployDeps(t, runner)
		deps.Health = &http.Client{Transport: deployForbiddenTransport{t: t}}
		opts := deployOptions{
			Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://127.0.0.1:8080",
			Email: "ops@example.com", InstallAgent: true, SkipAgentMirror: true, JSON: true,
			AgentProvision: config.AgentProvisionSpec{AutoUpgrade: &auto},
		}
		var out, errOut bytes.Buffer
		if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
			t.Fatalf("runDeploy exit = %d stderr=%s", code, errOut.String())
		}
		var result deployResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("decode deploy result: %v\n%s", err, out.String())
		}
		if !result.AgentInstalled || result.AgentEnrolled || len(runner.stdinSnapshot()) != 0 {
			t.Fatalf("unexpected loopback deferred result: %+v stdin=%+v", result, runner.stdinSnapshot())
		}
		joined := strings.Join(result.NextSteps, "\n")
		if !strings.Contains(joined, timerStep) || !strings.Contains(joined, "pair --config /etc/vulnfrog/agent.yaml --server http://127.0.0.1:8080") {
			t.Fatalf("loopback next steps missing timer or pair instruction:\n%s", joined)
		}
		if deployFindText(runner.snapshot(), "vulnfrog-agent-upgrade.timer") < 0 {
			t.Fatalf("loopback deploy did not install upgrade timer unit")
		}
	})
}

func TestDeployAgentConfigExistenceProbeFailureFailsClosed(t *testing.T) {
	t.Parallel()
	runner := &mockDeployRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=0\nVF_CONFIG=0\nVF_AGENT_BINARY=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=err\n",
	}
	deps, _ := baseDeployDeps(t, runner)
	opts := deployOptions{
		Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com",
		Email: "ops@example.com", SkipAgentMirror: true,
	}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 1 {
		t.Fatalf("runDeploy exit = %d, want 1 (stderr=%s)", code, errOut.String())
	}
	want := "cannot verify whether /etc/vulnfrog/agent.yaml exists on remote host (check sudo permissions)"
	if !strings.Contains(errOut.String(), want) {
		t.Fatalf("stderr = %q, want %q", errOut.String(), want)
	}
	calls := runner.snapshot()
	if len(calls) != 1 || !strings.Contains(deployCallText(calls[0]), "VF_OS=") {
		t.Fatalf("deploy mutated host after config probe failure: %+v", calls)
	}
}

func TestDeployAgentMirrorScriptsGuardSymlinksAndLockFile(t *testing.T) {
	t.Parallel()
	binDir := t.TempDir()
	amd64Path := filepath.Join(binDir, "vulnfrog-agent-linux-amd64")
	if err := os.WriteFile(amd64Path, []byte("amd64-elf"), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &mockDeployRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_TAILSCALE=0\nVF_BINARY=1\nVF_DB=1\n",
	}
	deps, _ := baseDeployDeps(t, runner)
	deps.LocalAgentBinaries = func() map[string]string {
		return map[string]string{"vulnfrog-agent-linux-amd64": amd64Path}
	}
	opts := deployOptions{Target: "root@vps.example.com", SSHPort: 22, TLS: "none", BaseURL: "http://vps.example.com", Email: "ops@example.com"}
	var out, errOut bytes.Buffer
	if code := runDeploy(context.Background(), opts, deps, &out, &errOut); code != 0 {
		t.Fatalf("runDeploy exit = %d, stderr=%s", code, errOut.String())
	}
	calls := runner.snapshot()
	prepareIdx := deployFindText(calls, "refusing symlink mirror dir")
	if prepareIdx < 0 {
		t.Fatalf("missing symlink mirror dir precheck\ncalls: %+v", calls)
	}
	prepareText := deployCallText(calls[prepareIdx])
	precheck := "if sudo test -L /var/lib/vulnfrog/agent-bin; then echo \"refusing symlink mirror dir\" >&2; exit 1; fi"
	install := "sudo install -d -o root -g vulnfrog -m 0750 /var/lib/vulnfrog/agent-bin"
	if !strings.Contains(prepareText, precheck) || strings.Index(prepareText, precheck) > strings.Index(prepareText, install) {
		t.Fatalf("symlink mirror dir precheck must run before directory creation:\n%s", prepareText)
	}
	if !strings.Contains(prepareText, "if sudo test -L /var/lib/vulnfrog; then") {
		t.Fatalf("missing parent data dir symlink precheck:\n%s", prepareText)
	}
	installIdx := deployFindText(calls, "for asset in vulnfrog-agent-linux-amd64; do install -o root -g vulnfrog -m 0644")
	if installIdx < 0 {
		t.Fatalf("missing agent-bin install step\ncalls: %+v", calls)
	}
	installScript := deployCallText(calls[installIdx])
	for _, want := range []string{
		`test ! -L "$parent_dir"`,
		`test -f "$lock_file"`,
		`stat -c %h "$lock_file"`,
		`exec 9>>"$lock_file"`,
		`sudo rm -rf`,
	} {
		if !strings.Contains(installScript, want) {
			t.Fatalf("local agent mirror script missing %q:\n%s", want, installScript)
		}
	}
	if strings.Contains(installScript, `exec 9>"$lock_file"`) {
		t.Fatalf("local agent mirror script truncates lock file:\n%s", installScript)
	}
}
