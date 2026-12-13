package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type deployCall struct {
	Name string
	Args []string
}

type mockDeployRunner struct {
	mu       sync.Mutex
	calls    []deployCall
	probe    string
	initOut  string
	scpFiles map[string][]byte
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
	m.mu.Unlock()
	text := name + " " + strings.Join(args, " ")
	switch {
	case name == "ssh" && strings.Contains(text, "VF_OS="):
		return m.probe, "", nil
	case name == "ssh" && strings.Contains(text, "server init"):
		return m.initOut, "", nil
	}
	return "", "", nil
}

func (m *mockDeployRunner) snapshot() []deployCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]deployCall(nil), m.calls...)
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

func baseDeployDeps(t *testing.T, runner deployRunner) (deployDeps, string) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	return deployDeps{
		Runner:             runner,
		Health:             &http.Client{Transport: deployStubTransport{}},
		Sleep:              func(time.Duration) {},
		ConfigPath:         configPath,
		SaveConfig:         saveConfigFile,
		LocalAgentBinaries: func() map[string]string { return nil },
		LocalBinary:        func(string, string) string { return "" },
	}, configPath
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

func TestDeployValidation(t *testing.T) {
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

func TestDeployIdempotentSkipsInit(t *testing.T) {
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
	if !strings.Contains(deployCallText(calls[idx]), "curl -fsS") {
		t.Fatalf("loopback health check missing curl: %s", deployCallText(calls[idx]))
	}
}

func TestDeployCaddyUploadsConfigAndGuidance(t *testing.T) {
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
	if name == "ssh" && strings.Contains(text, "/var/lib/vulnfrog/agent-bin/") && strings.Contains(text, "release.sums") {
		f.mu.Lock()
		f.calls = append(f.calls, deployCall{Name: name, Args: append([]string(nil), args...)})
		f.mu.Unlock()
		return "", "curl: (6) Could not resolve host: github.com", errors.New("exit status 6")
	}
	return f.mockDeployRunner.Run(ctx, name, args...)
}

func TestDeployAgentBinMirrorLocalUploadAndYAML(t *testing.T) {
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
	if deployFindText(calls, "sudo install -d -o vulnfrog -g vulnfrog -m 0750 /var/lib/vulnfrog/agent-bin") < 0 {
		t.Fatalf("missing agent-bin directory creation with vulnfrog:vulnfrog 0750\ncalls: %+v", calls)
	}
	if deployFindText(calls, "sudo install -o vulnfrog -g vulnfrog -m 0644 vulnfrog-agent-linux-amd64 vulnfrog-agent-linux-arm64 SHA256SUMS /var/lib/vulnfrog/agent-bin/") < 0 {
		t.Fatalf("missing agent-bin install step\ncalls: %+v", calls)
	}
	wantSums := fmt.Sprintf("%x  vulnfrog-agent-linux-amd64\n%x  vulnfrog-agent-linux-arm64\n",
		sha256.Sum256([]byte("amd64-elf")), sha256.Sum256([]byte("arm64-elf")))
	if got := string(runner.scpFiles["SHA256SUMS"]); got != wantSums {
		t.Fatalf("uploaded SHA256SUMS = %q, want %q", got, wantSums)
	}
}

func TestDeployAgentBinMirrorRemoteFallbackNonFatalAndSkip(t *testing.T) {
	t.Run("unrecognized local keys fall through to GitHub fallback", func(t *testing.T) {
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
		if deployFindText(runner.snapshot(), "release.sums") < 0 {
			t.Fatalf("expected fallback to GitHub Releases when no recognized local agent assets exist")
		}
	})

	t.Run("remote mirror failure warns without failing deploy", func(t *testing.T) {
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
		idx := deployFindText(calls, "sudo install -o vulnfrog -g vulnfrog -m 0644 vulnfrog-agent-linux-amd64 SHA256SUMS /var/lib/vulnfrog/agent-bin/")
		if idx < 0 {
			t.Fatalf("missing partial agent-bin install step\ncalls: %+v", calls)
		}
		installCmd := strings.Join(calls[idx].Args, " ")
		if !strings.Contains(installCmd, "for asset in vulnfrog-agent-linux-arm64;") || !strings.Contains(installCmd, "/var/lib/vulnfrog/agent-bin/SHA256SUMS >> SHA256SUMS") {
			t.Fatalf("partial install missing checksum preservation for untouched arm64 binary:\n%s", installCmd)
		}
	})
}
