package main

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func enrollSSHClearEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		key := key
		orig, ok := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
		t.Cleanup(func() {
			if ok {
				_ = os.Setenv(key, orig)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}

type enrollSSHCall struct {
	Name string
	Args []string
}

type enrollSSHStdinCall struct {
	Name  string
	Args  []string
	Stdin string
}

type enrollSSHMockRunner struct {
	mu          sync.Mutex
	calls       []enrollSSHCall
	stdinCalls  []enrollSSHStdinCall
	scpFiles    map[string][]byte
	probe       string
	probes      map[string]string
	enrollOut   string
	enrollOuts  map[string]string
	stdinErr    error
	stdinStderr string
	failSubstr  string
	failStderr  string
	failErr     error
}

func enrollSSHCommandTarget(args []string) string {
	if len(args) < 2 {
		return ""
	}
	return args[len(args)-2]
}

func (m *enrollSSHMockRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	m.mu.Lock()
	m.calls = append(m.calls, enrollSSHCall{Name: name, Args: append([]string(nil), args...)})
	if name == "scp" && len(args) >= 2 {
		if data, err := os.ReadFile(args[len(args)-2]); err == nil {
			if m.scpFiles == nil {
				m.scpFiles = map[string][]byte{}
			}
			m.scpFiles[filepath.Base(args[len(args)-2])] = data
		}
	}
	m.mu.Unlock()
	text := name + " " + strings.Join(args, " ")
	if m.failSubstr != "" && strings.Contains(text, m.failSubstr) {
		err := m.failErr
		if err == nil {
			err = errors.New("exit status 1")
		}
		return "", m.failStderr, err
	}
	if name == "ssh" && strings.Contains(text, "VF_OS=") {
		target := enrollSSHCommandTarget(args)
		if probe, ok := m.probes[target]; ok {
			return probe, "", nil
		}
		return m.probe, "", nil
	}
	if name == "ssh" && strings.Contains(text, "cat /etc/vulnfrog/agent.yaml") {
		probe := m.probe
		if p, ok := m.probes[enrollSSHCommandTarget(args)]; ok {
			probe = p
		}
		v := parseDeployProbe(probe)
		if u := strings.TrimSpace(v["VF_AGENT_SERVER_URL"]); u != "" {
			var b strings.Builder
			fmt.Fprintf(&b, "server_url: %q\n", u)
			if tls := strings.TrimSpace(v["VF_AGENT_TLS_MIN"]); tls != "" {
				fmt.Fprintf(&b, "tls_min_version: %q\n", tls)
			}
			return b.String(), "", nil
		}
	}
	return "", "", nil
}

func (m *enrollSSHMockRunner) RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (string, string, error) {
	data, _ := io.ReadAll(stdin)
	m.mu.Lock()
	m.stdinCalls = append(m.stdinCalls, enrollSSHStdinCall{Name: name, Args: append([]string(nil), args...), Stdin: string(data)})
	m.calls = append(m.calls, enrollSSHCall{Name: name, Args: append([]string(nil), args...)})
	out, stderr, err := m.enrollOut, m.stdinStderr, m.stdinErr
	if target := enrollSSHCommandTarget(args); target != "" {
		if v, ok := m.enrollOuts[target]; ok {
			out = v
		}
	}
	m.mu.Unlock()
	return out, stderr, err
}

func (m *enrollSSHMockRunner) callsSnapshot() []enrollSSHCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]enrollSSHCall(nil), m.calls...)
}

func (m *enrollSSHMockRunner) stdinSnapshot() []enrollSSHStdinCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]enrollSSHStdinCall(nil), m.stdinCalls...)
}

func enrollSSHCallText(call enrollSSHCall) string {
	return call.Name + " " + strings.Join(call.Args, " ")
}

func enrollSSHFindCall(calls []enrollSSHCall, name, substr string) int {
	for i, call := range calls {
		if call.Name == name && strings.Contains(enrollSSHCallText(call), substr) {
			return i
		}
	}
	return -1
}

type enrollSSHTokenRequest struct {
	Label      string `json:"label"`
	TTLMinutes int    `json:"ttl_minutes"`
}

type enrollSSHTestServer struct {
	mu            sync.Mutex
	server        *httptest.Server
	requests      []string
	tokenRequests []enrollSSHTokenRequest
	tokenRaw      string
	detail        HostDetailResponse
	detailQueue   []HostDetailResponse
	hosts         []models.Host
	findings      []models.Finding
	paths         []models.AttackPath
	totalPaths    int
	pairing       models.HostPairing
	pairings      []models.HostPairing
}

func newEnrollSSHTestServer(t *testing.T, configure func(*enrollSSHTestServer)) *enrollSSHTestServer {
	t.Helper()
	s := &enrollSSHTestServer{tokenRaw: "vfe_test_token"}
	if configure != nil {
		configure(s)
	}
	s.server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.server.Close)
	return s
}

func (s *enrollSSHTestServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/enrollment-tokens":
		var req enrollSSHTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.tokenRequests = append(s.tokenRequests, req)
		raw := s.tokenRaw
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"raw_token": raw})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/hosts":
		s.mu.Lock()
		hosts := append([]models.Host(nil), s.hosts...)
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"hosts": hosts})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/hosts/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/hosts/")
		s.mu.Lock()
		detail := s.detail
		if len(s.detailQueue) > 0 {
			detail = s.detailQueue[0]
			s.detailQueue = s.detailQueue[1:]
		}
		s.mu.Unlock()
		if strings.TrimSpace(detail.Host.ID) == "" || detail.Host.ID != id {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{}`)
			return
		}
		_ = json.NewEncoder(w).Encode(detail)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/findings":
		s.mu.Lock()
		findings := append([]models.Finding(nil), s.findings...)
		s.mu.Unlock()
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if limit, err := strconv.Atoi(raw); err == nil && limit > 0 && limit < len(findings) {
				findings = findings[:limit]
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"findings": findings})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/attack-paths":
		s.mu.Lock()
		paths := append([]models.AttackPath(nil), s.paths...)
		total := s.totalPaths
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(models.AttackPathsResponse{Paths: paths, TotalPaths: total})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/pairings":
		status := r.URL.Query().Get("status")
		s.mu.Lock()
		pairings := append([]models.HostPairing(nil), s.pairings...)
		s.mu.Unlock()
		filtered := make([]models.HostPairing, 0, len(pairings))
		for _, p := range pairings {
			if status == "" || string(p.Status) == status {
				filtered = append(filtered, p)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pairings": filtered})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/pairings/") && strings.HasSuffix(r.URL.Path, "/approve"):
		s.mu.Lock()
		pairing := s.pairing
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"pairing": pairing})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{}`)
	}
}

func (s *enrollSSHTestServer) client() *hubClient {
	return newHubClient(s.server.URL, "vfk_test_api_key", s.server.Client())
}

func (s *enrollSSHTestServer) requestSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func (s *enrollSSHTestServer) tokenSnapshot() []enrollSSHTokenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]enrollSSHTokenRequest(nil), s.tokenRequests...)
}

const (
	enrollSSHFreshProbe = "VF_OS=Linux\nVF_ARCH=x86_64\nVF_HOSTNAME=web-01\nVF_AGENT_BINARY=0\nVF_AGENT_BINARY_TLS_MIN=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n"
	enrollSSHOptsProbe  = "VF_OS=Linux\nVF_ARCH=aarch64\nVF_HOSTNAME=web-update\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_SERVER_URL=https://hub.example.com\nVF_AGENT_TLS_MIN=1.3\nVF_AGENT_CONFIG=1\n"
	enrollSSHFreshRaw   = "vfe_ssh_secret_token_123"
)

func newEnrollSSHFreshHub(t *testing.T) *enrollSSHTestServer {
	t.Helper()
	return newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
		s.tokenRaw = enrollSSHFreshRaw
		s.detail = HostDetailResponse{
			Host: models.Host{
				ID:            "hst_fresh",
				Hostname:      "web-01",
				PostureScore:  73,
				FindingCounts: models.SeverityCounts{Critical: 2, High: 1, Medium: 1, Low: 1},
			},
			LatestSnapshot: &models.Snapshot{
				ID:     "snap_fresh",
				HostID: "hst_fresh",
				Facts: models.SnapshotFacts{
					CollectorReports: map[string]models.CollectorReport{
						"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
					},
				},
			},
		}
		s.findings = []models.Finding{
			{ID: "f1", HostID: "hst_fresh", RuleID: "cve.kev", Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Public KEV exposure", KEV: true},
			{ID: "f2", HostID: "hst_fresh", RuleID: "ssh.root_login", Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Root login enabled"},
			{ID: "f3", HostID: "hst_fresh", RuleID: "tls.weak_cipher", Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Weak TLS cipher"},
			{ID: "f4", HostID: "hst_fresh", RuleID: "firewall.inactive", Severity: models.SeverityMedium, Status: models.FindingStatusOpen, Title: "Firewall inactive"},
		}
		s.paths = []models.AttackPath{
			{ID: "p1", HostID: "hst_fresh", Severity: models.SeverityCritical, Kind: "exposed_runtime_chain", Title: "Internet to runtime chain"},
		}
	})
}

func enrollSSHFreshOptions(jsonMode bool) enrollSSHOptions {
	return enrollSSHOptions{
		Targets:            []string{"root@web-01.example.com"},
		SSHPort:            2222,
		SSHIdentity:        "/root/.ssh/id_ed25519",
		Tags:               map[string]string{"env": "prod", "role": "web"},
		EnableLogs:         true,
		EnableEBPF:         true,
		AgentTLSMinVersion: "1.3",
		ServerURL:          "https://hub.example.com",
		JSON:               jsonMode,
	}
}

func TestEnrollSSHFreshHostTextAndJSON(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, jsonMode bool) (int, string, string, enrollSSHHostResult, *enrollSSHMockRunner, *enrollSSHTestServer) {
		t.Helper()
		hub := newEnrollSSHFreshHub(t)
		runner := &enrollSSHMockRunner{
			probe:     enrollSSHFreshProbe,
			enrollOut: "Enrolled host hst_fresh in workspace ws_default\n",
		}
		opts := enrollSSHFreshOptions(jsonMode)
		deps := enrollSSHDeps{
			Runner: runner,
			Sleep:  func(time.Duration) {},
			Random: bytes.NewReader(make([]byte, 32)),
		}
		var out, errOut bytes.Buffer
		var res enrollSSHHostResult
		code := 0
		if jsonMode {
			code = runEnrollSSH(context.Background(), opts, deps, hub.client(), &out, &errOut)
			if code != 0 {
				t.Fatalf("runEnrollSSH exit = %d, stdout=%s stderr=%s", code, out.String(), errOut.String())
			}
			var report struct {
				ServerURL string                `json:"server_url"`
				Hosts     []enrollSSHHostResult `json:"hosts"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatalf("decode json: %v\n%s", err, out.String())
			}
			if report.ServerURL != "https://hub.example.com" || len(report.Hosts) != 1 {
				t.Fatalf("unexpected report: %+v", report)
			}
			res = report.Hosts[0]
		} else {
			res = enrollSSHHost(context.Background(), opts, opts.Targets[0], deps, hub.client(), io.Discard, io.Discard)
			if res.Error != "" {
				t.Fatalf("direct host result error: %s", res.Error)
			}
			printHub := newEnrollSSHFreshHub(t)
			printRunner := &enrollSSHMockRunner{
				probe:     enrollSSHFreshProbe,
				enrollOut: "Enrolled host hst_fresh in workspace ws_default\n",
			}
			printDeps := enrollSSHDeps{
				Runner: printRunner,
				Sleep:  func(time.Duration) {},
				Random: bytes.NewReader(make([]byte, 32)),
			}
			code = runEnrollSSH(context.Background(), opts, printDeps, printHub.client(), &out, &errOut)
			if code != 0 {
				t.Fatalf("runEnrollSSH exit = %d, stdout=%s stderr=%s", code, out.String(), errOut.String())
			}
		}
		return code, out.String(), errOut.String(), res, runner, hub
	}

	for _, jsonMode := range []bool{false, true} {
		name := "text"
		if jsonMode {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, out, errOut, res, runner, hub := run(t, jsonMode)
			if code != 0 {
				t.Fatalf("exit = %d", code)
			}
			if res.State != "enrolled" || !res.Enrolled || res.AlreadyEnrolled || !res.Installed || res.Upgraded {
				t.Fatalf("unexpected result state: %+v", res)
			}
			if res.Target != "root@web-01.example.com" || res.HostID != "hst_fresh" || res.Hostname != "web-01" || res.Arch != "amd64" {
				t.Fatalf("unexpected host identity: %+v", res)
			}
			if !res.FirstSnapshotObserved || res.FirstSnapshotStatus != "observed" || res.HostBrief == nil {
				t.Fatalf("snapshot brief missing: %+v", res)
			}
			brief := res.HostBrief
			if brief.PostureScore != 73 || brief.OpenFindings != 5 || brief.CriticalCount != 2 || brief.HighCount != 1 || brief.MediumCount != 1 || brief.LowCount != 1 || brief.AttackPaths != 1 {
				t.Fatalf("unexpected brief: %+v", brief)
			}
			if len(brief.TopRisks) != 3 {
				t.Fatalf("top risks = %+v, want 3", brief.TopRisks)
			}
			wantTitles := []string{"Public KEV exposure", "Internet to runtime chain", "Root login enabled"}
			for i, want := range wantTitles {
				if brief.TopRisks[i].Title != want || brief.TopRisks[i].Severity != "critical" {
					t.Fatalf("top risk %d = %+v, want %q critical", i, brief.TopRisks[i], want)
				}
			}
			if !brief.TopRisks[0].KEV || brief.TopRisks[1].Kind != "attack_path" || brief.TopRisks[2].Kind != "finding" {
				t.Fatalf("top risk ordering wrong: %+v", brief.TopRisks)
			}

			tokens := hub.tokenSnapshot()
			if len(tokens) != 1 || tokens[0].Label != "ssh-enroll-web-01.example.com" || tokens[0].TTLMinutes != 15 {
				t.Fatalf("token requests = %+v", tokens)
			}
			stdinCalls := runner.stdinSnapshot()
			if len(stdinCalls) != 1 {
				t.Fatalf("stdin calls = %d, want 1", len(stdinCalls))
			}
			if strings.TrimSpace(stdinCalls[0].Stdin) != enrollSSHFreshRaw {
				t.Fatalf("stdin token = %q", stdinCalls[0].Stdin)
			}
			if !strings.Contains(strings.Join(stdinCalls[0].Args, " "), "--enroll-stdin") {
				t.Fatalf("enroll args missing --enroll-stdin: %v", stdinCalls[0].Args)
			}
			if strings.Contains(strings.Join(stdinCalls[0].Args, " "), enrollSSHFreshRaw) {
				t.Fatalf("raw token leaked into argv")
			}
			calls := runner.callsSnapshot()
			probeIdx := enrollSSHFindCall(calls, "ssh", "VF_OS=")
			if probeIdx < 0 {
				t.Fatalf("missing probe call")
			}
			probeScript := calls[probeIdx].Args[len(calls[probeIdx].Args)-1]
			if !strings.Contains(probeScript, "VF_HOSTNAME=") {
				t.Fatalf("probe missing hostname")
			}
			if strings.Contains(probeScript, "hostname -f") || !strings.Contains(probeScript, "uname -n") {
				t.Fatalf("probe hostname does not match os.Hostname convention:\n%s", probeScript)
			}
			installIdx := enrollSSHFindCall(calls, "ssh", "vulnfrog-agent-linux-amd64")
			if installIdx < 0 {
				t.Fatalf("missing binary install call")
			}
			installScript := calls[installIdx].Args[len(calls[installIdx].Args)-1]
			for _, want := range []string{
				"sudo -n sh -s --",
				"hub_base='https://hub.example.com'",
				`"$hub_base/agent/SHA256SUMS"`,
				`"$hub_base/agent/$asset"`,
				"--proto '=https' --proto-redir '=https'",
				deployReleaseDownloadBase,
				"cosign verify-blob",
				"sha256sum -c",
				"shasum -a 256 -c",
				"install -o root -g root -m 0755",
				deployRemoteAgentBinary,
			} {
				if !strings.Contains(installScript, want) {
					t.Fatalf("install script missing %q:\n%s", want, installScript)
				}
			}
			hubIdx := strings.Index(installScript, `"$hub_base/agent/SHA256SUMS"`)
			releaseIdx := strings.Index(installScript, `"$base/SHA256SUMS"`)
			if hubIdx < 0 || releaseIdx < 0 || hubIdx >= releaseIdx {
				t.Fatalf("hub-first ordering wrong in install script:\n%s", installScript)
			}
			if strings.Contains(installScript, deployRemoteAgentBinDir) {
				t.Fatalf("install script references untrusted %s", deployRemoteAgentBinDir)
			}
			if enrollSSHFindCall(calls, "ssh", deployAgentTokenCheckSnippet()) < 0 {
				t.Fatalf("missing post-enroll token verification")
			}
			if enrollSSHFindCall(calls, "ssh", "systemctl is-active --quiet vulnfrog-agent") < 0 {
				t.Fatalf("missing active service verification")
			}
			if enrollSSHFindCall(calls, "ssh", "systemctl enable --now vulnfrog-agent") < 0 || enrollSSHFindCall(calls, "ssh", "systemctl restart vulnfrog-agent") < 0 {
				t.Fatalf("missing service enable/restart")
			}
			if enrollSSHFindCall(calls, "ssh", "install -d -o root -g root -m 0750 /var/lib/vulnfrog-agent") < 0 ||
				enrollSSHFindCall(calls, "ssh", "install -o root -g root -m 0600") < 0 ||
				enrollSSHFindCall(calls, "ssh", "install -o root -g root -m 0644") < 0 ||
				enrollSSHFindCall(calls, "ssh", `trap 'rm -rf "$stage"' 0`) < 0 {
				t.Fatalf("missing atomic config/unit install or stage cleanup trap")
			}
			if enrollSSHFindCall(calls, "scp", "/agent.yaml") < 0 || enrollSSHFindCall(calls, "scp", "vulnfrog-agent.service") < 0 {
				t.Fatalf("missing agent config/unit upload")
			}
			for _, call := range calls {
				if strings.Contains(enrollSSHCallText(call), enrollSSHFreshRaw) {
					t.Fatalf("raw token leaked into argv: %s", enrollSSHCallText(call))
				}
			}

			yamlText := string(runner.scpFiles["agent.yaml"])
			var doc struct {
				ServerURL         string            `yaml:"server_url"`
				TLSMinVersion     string            `yaml:"tls_min_version"`
				Interval          string            `yaml:"interval"`
				InventoryInterval string            `yaml:"inventory_interval"`
				LogsEnabled       bool              `yaml:"logs_enabled"`
				EBPFEnabled       bool              `yaml:"ebpf_enabled"`
				RetainProcessArgs bool              `yaml:"retain_process_args"`
				Tags              map[string]string `yaml:"tags"`
			}
			if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
				t.Fatalf("parse agent.yaml: %v\n%s", err, yamlText)
			}
			if doc.ServerURL != "https://hub.example.com" || doc.TLSMinVersion != "1.3" || doc.Interval != "5m" || doc.InventoryInterval != "60m" || !doc.LogsEnabled || !doc.EBPFEnabled || doc.RetainProcessArgs {
				t.Fatalf("unexpected agent.yaml: %+v\n%s", doc, yamlText)
			}
			if doc.Tags["env"] != "prod" || doc.Tags["role"] != "web" {
				t.Fatalf("agent.yaml tags = %+v", doc.Tags)
			}
			unit := string(runner.scpFiles["vulnfrog-agent.service"])
			if !strings.Contains(unit, "ExecStart=/usr/local/bin/vulnfrog-agent run --config /etc/vulnfrog/agent.yaml --state-file /var/lib/vulnfrog-agent/agent.token") {
				t.Fatalf("unexpected agent unit:\n%s", unit)
			}

			requests := hub.requestSnapshot()
			if !containsEnrollSSHString(requests, "POST /api/v1/enrollment-tokens") ||
				!containsEnrollSSHString(requests, "GET /api/v1/hosts/hst_fresh") ||
				!containsEnrollSSHString(requests, "GET /api/v1/findings") ||
				!containsEnrollSSHString(requests, "GET /api/v1/attack-paths") {
				t.Fatalf("unexpected hub requests: %v", requests)
			}
			if jsonMode {
				if !strings.Contains(out, `"state": "enrolled"`) || !strings.Contains(out, `"top_risks"`) {
					t.Fatalf("json output missing fields:\n%s", out)
				}
			} else {
				for _, want := range []string{
					"Enrolled root@web-01.example.com",
					"posture 73/100",
					"open findings 5 (critical 2, high 1, medium 1, low 1)",
					"- [CRITICAL] Public KEV exposure (KEV)",
					"- [CRITICAL] Internet to runtime chain",
					"- [CRITICAL] Root login enabled",
				} {
					if !strings.Contains(out, want) {
						t.Fatalf("text output missing %q:\n%s", want, out)
					}
				}
			}
			for _, secret := range []string{enrollSSHFreshRaw, "vfk_test_api_key"} {
				if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
					t.Fatalf("secret %q leaked:\nstdout=%s\nstderr=%s", secret, out, errOut)
				}
			}
		})
	}
}

func containsEnrollSSHString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestEnrollSSHTokenErrorSanitized(t *testing.T) {
	t.Parallel()
	const rawToken = "vfe_super_secret_enroll_42"
	for _, jsonMode := range []bool{false, true} {
		name := "text"
		if jsonMode {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
				s.tokenRaw = rawToken
			})
			runner := &enrollSSHMockRunner{
				probe:       enrollSSHFreshProbe,
				stdinErr:    errors.New("exit status 1"),
				stdinStderr: "fatal: rejected token " + rawToken + " for key vfk_test_api_key\n",
			}
			opts := enrollSSHFreshOptions(jsonMode)
			deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 32))}
			var out, errOut bytes.Buffer
			code := runEnrollSSH(context.Background(), opts, deps, hub.client(), &out, &errOut)
			if code != 1 {
				t.Fatalf("exit = %d, want 1\nstdout=%s\nstderr=%s", code, out.String(), errOut.String())
			}
			combined := out.String() + errOut.String()
			for _, secret := range []string{rawToken, "vfk_test_api_key"} {
				if strings.Contains(combined, secret) {
					t.Fatalf("secret %q leaked:\nstdout=%s\nstderr=%s", secret, out.String(), errOut.String())
				}
			}
			if jsonMode {
				var report struct {
					Hosts []enrollSSHHostResult `json:"hosts"`
				}
				if err := json.Unmarshal(out.Bytes(), &report); err != nil {
					t.Fatalf("decode json: %v\n%s", err, out.String())
				}
				if len(report.Hosts) != 1 || report.Hosts[0].Error == "" || report.Hosts[0].State != "failed" {
					t.Fatalf("unexpected failed host result: %+v", report.Hosts)
				}
			} else if !strings.Contains(out.String(), "Failed") {
				t.Fatalf("text output missing failure: %s", out.String())
			}
			calls := runner.callsSnapshot()
			if enrollSSHFindCall(calls, "ssh", "systemctl enable --now vulnfrog-agent") >= 0 || enrollSSHFindCall(calls, "ssh", "systemctl restart vulnfrog-agent") >= 0 {
				t.Fatalf("failed enrollment started agent service")
			}
		})
	}
}

func TestEnrollSSHAlreadyEnrolledPreservesTokenAndTLS(t *testing.T) {
	t.Parallel()
	hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
		s.tokenRaw = "vfe_must_not_be_minted"
	})
	runner := &enrollSSHMockRunner{probe: enrollSSHOptsProbe}
	opts := enrollSSHOptions{
		Targets:    []string{"root@web-update.example.com"},
		Tags:       map[string]string{"role": "api"},
		EnableLogs: true,
		NoWait:     true,
		ServerURL:  "https://hub.example.com",
		JSON:       true,
	}
	deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 32))}
	var out, errOut bytes.Buffer
	code := runEnrollSSH(context.Background(), opts, deps, hub.client(), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
	}
	var report struct {
		Hosts []enrollSSHHostResult `json:"hosts"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Hosts) != 1 {
		t.Fatalf("decode existing json: %v\n%s", err, out.String())
	}
	res := report.Hosts[0]
	if res.Error != "" || !res.Enrolled || !res.AlreadyEnrolled || res.Upgraded || res.State != "updated" || !res.Installed {
		t.Fatalf("unexpected existing host result: %+v", res)
	}
	if res.Arch != "arm64" || res.Hostname != "web-update" {
		t.Fatalf("unexpected existing host identity: %+v", res)
	}
	if len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("already enrolled host ran enroll via stdin")
	}
	if len(hub.tokenSnapshot()) != 0 {
		t.Fatalf("already enrolled host minted tokens: %+v", hub.tokenSnapshot())
	}
	if len(hub.requestSnapshot()) != 0 {
		t.Fatalf("no-wait existing host made hub requests: %v", hub.requestSnapshot())
	}
	calls := runner.callsSnapshot()
	probeIdx := enrollSSHFindCall(calls, "ssh", "VF_OS=")
	if probeIdx < 0 {
		t.Fatalf("missing probe")
	}
	probeScript := calls[probeIdx].Args[len(calls[probeIdx].Args)-1]
	if !strings.Contains(probeScript, "VF_AGENT_TLS_MIN") {
		t.Fatalf("default enroll did not probe existing agent TLS min version")
	}
	if enrollSSHFindCall(calls, "ssh", "vulnfrog-agent-linux-") >= 0 {
		t.Fatalf("already enrolled host reinstalled binary without --upgrade")
	}
	if enrollSSHFindCall(calls, "ssh", "--enroll-stdin") >= 0 {
		t.Fatalf("already enrolled host reran enroll")
	}
	if enrollSSHFindCall(calls, "ssh", "systemctl restart vulnfrog-agent") < 0 ||
		enrollSSHFindCall(calls, "ssh", "systemctl is-active --quiet vulnfrog-agent") < 0 {
		t.Fatalf("already enrolled host did not restart and verify service")
	}
	yamlText := string(runner.scpFiles["agent.yaml"])
	var doc struct {
		TLSMinVersion string            `yaml:"tls_min_version"`
		LogsEnabled   bool              `yaml:"logs_enabled"`
		Tags          map[string]string `yaml:"tags"`
	}
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		t.Fatalf("parse agent.yaml: %v\n%s", err, yamlText)
	}
	if doc.TLSMinVersion != "1.3" {
		t.Fatalf("existing agent TLS 1.3 downgraded to %q\n%s", doc.TLSMinVersion, yamlText)
	}
	if !doc.LogsEnabled || doc.Tags["role"] != "api" {
		t.Fatalf("agent.yaml not refreshed: %+v\n%s", doc, yamlText)
	}
	if !strings.Contains(string(runner.scpFiles["vulnfrog-agent.service"]), "ExecStart=/usr/local/bin/vulnfrog-agent") {
		t.Fatalf("agent unit not refreshed")
	}
	if strings.Contains(out.String(), enrollSSHFreshRaw) {
		t.Fatalf("raw token leaked in output")
	}
}

func TestEnrollSSHUpgradeAndTLSGuard(t *testing.T) {
	t.Parallel()
	t.Run("upgrade refreshes binary and sets upgraded state", func(t *testing.T) {
		t.Parallel()
		hub := newEnrollSSHTestServer(t, nil)
		probe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=web-up\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=0\nVF_AGENT_TOKEN=1\nVF_AGENT_SERVER_URL=https://hub.example.com\nVF_AGENT_TLS_MIN=1.3\nVF_AGENT_CONFIG=1\n"
		runner := &enrollSSHMockRunner{probe: probe}
		opts := enrollSSHOptions{
			Targets:            []string{"root@web-up.example.com"},
			AgentTLSMinVersion: "1.3",
			Upgrade:            true,
			NoWait:             true,
			ServerURL:          "https://hub.example.com",
		}
		deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 32))}
		var out, errOut bytes.Buffer
		code := runEnrollSSH(context.Background(), opts, deps, hub.client(), &out, &errOut)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		if !strings.Contains(out.String(), "Upgraded root@web-up.example.com") || !strings.Contains(out.String(), "state=upgraded") {
			t.Fatalf("unexpected upgrade output:\n%s", out.String())
		}
		calls := runner.callsSnapshot()
		installIdx := enrollSSHFindCall(calls, "ssh", "vulnfrog-agent-linux-amd64")
		if installIdx < 0 {
			t.Fatalf("--upgrade did not refresh agent binary")
		}
		script := calls[installIdx].Args[len(calls[installIdx].Args)-1]
		if !strings.Contains(script, `"$hub_base/agent/SHA256SUMS"`) || !strings.Contains(script, deployReleaseDownloadBase) {
			t.Fatalf("upgrade script missing hub-first or release fallback:\n%s", script)
		}
		if len(runner.stdinSnapshot()) != 0 || len(hub.tokenSnapshot()) != 0 {
			t.Fatalf("upgrade minted token or reran enroll")
		}
		res := enrollSSHHost(context.Background(), opts, opts.Targets[0], deps, hub.client(), io.Discard, io.Discard)
		if !res.Upgraded || res.State != "upgraded" || !res.AlreadyEnrolled || !res.Enrolled {
			t.Fatalf("unexpected upgrade result: %+v", res)
		}
	})

	t.Run("TLS 1.3 without upgrade advises --upgrade", func(t *testing.T) {
		t.Parallel()
		hub := newEnrollSSHTestServer(t, nil)
		probe := "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=web-old\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=0\nVF_AGENT_TOKEN=1\nVF_AGENT_SERVER_URL=https://hub.example.com\nVF_AGENT_CONFIG=1\n"
		runner := &enrollSSHMockRunner{probe: probe}
		opts := enrollSSHOptions{
			Targets:            []string{"root@web-old.example.com"},
			AgentTLSMinVersion: "1.3",
			NoWait:             true,
			ServerURL:          "https://hub.example.com",
		}
		deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 32))}
		var out, errOut bytes.Buffer
		code := runEnrollSSH(context.Background(), opts, deps, hub.client(), &out, &errOut)
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "--upgrade") {
			t.Fatalf("TLS guard did not advise --upgrade:\n%s", out.String())
		}
		if len(runner.callsSnapshot()) != 1 {
			t.Fatalf("TLS guard continued after probe: %+v", runner.callsSnapshot())
		}
	})
}

func TestEnrollSSHMultiHostPartialFailure(t *testing.T) {
	t.Parallel()
	newRunner := func() *enrollSSHMockRunner {
		return &enrollSSHMockRunner{
			probes:     map[string]string{"root@good-host": enrollSSHFreshProbe},
			enrollOuts: map[string]string{"root@good-host": "Enrolled host hst_good in workspace ws_default\n"},
			failSubstr: "root@bad-host",
			failErr:    errors.New("exit status 255"),
			failStderr: "ssh: connect to host bad-host port 22: Connection refused\n",
		}
	}
	run := func(t *testing.T, jsonMode bool) (int, string, *enrollSSHMockRunner, *enrollSSHTestServer) {
		t.Helper()
		hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) { s.tokenRaw = "vfe_multi_token" })
		runner := newRunner()
		opts := enrollSSHOptions{
			Targets:   []string{"root@bad-host", "root@good-host"},
			NoWait:    true,
			ServerURL: "https://hub.example.com",
			JSON:      jsonMode,
		}
		deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 64))}
		var out, errOut bytes.Buffer
		code := runEnrollSSH(context.Background(), opts, deps, hub.client(), &out, &errOut)
		return code, out.String(), runner, hub
	}

	t.Run("text continues after failure", func(t *testing.T) {
		t.Parallel()
		code, out, runner, hub := run(t, false)
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
		if !strings.Contains(out, "Failed root@bad-host") || !strings.Contains(out, "Connection refused") {
			t.Fatalf("missing first-host failure:\n%s", out)
		}
		if !strings.Contains(out, "Enrolled root@good-host") {
			t.Fatalf("second host did not enroll after first failed:\n%s", out)
		}
		if len(runner.stdinSnapshot()) != 1 || !strings.Contains(enrollSSHCallText(runner.stdinSnapshot()[0].toCall()), "root@good-host") {
			t.Fatalf("second host enrollment did not run via stdin")
		}
		if len(hub.tokenSnapshot()) != 1 || hub.tokenSnapshot()[0].Label != "ssh-enroll-good-host" {
			t.Fatalf("unexpected token requests: %+v", hub.tokenSnapshot())
		}
	})

	t.Run("json reports both hosts", func(t *testing.T) {
		t.Parallel()
		code, out, _, _ := run(t, true)
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
		var report struct {
			ServerURL string                `json:"server_url"`
			Hosts     []enrollSSHHostResult `json:"hosts"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("decode json: %v\n%s", err, out)
		}
		if len(report.Hosts) != 2 || report.Hosts[0].Target != "root@bad-host" || report.Hosts[1].Target != "root@good-host" {
			t.Fatalf("unexpected hosts: %+v", report.Hosts)
		}
		if report.Hosts[0].Error == "" || report.Hosts[0].State != "failed" {
			t.Fatalf("first host not failed: %+v", report.Hosts[0])
		}
		if report.Hosts[1].Error != "" || !report.Hosts[1].Enrolled || report.Hosts[1].State != "enrolled" {
			t.Fatalf("second host not enrolled: %+v", report.Hosts[1])
		}
	})
}

func (c enrollSSHStdinCall) toCall() enrollSSHCall {
	return enrollSSHCall{Name: c.Name, Args: c.Args}
}

func TestEnrollSSHValidationAndLoopbackRefusal(t *testing.T) {
	for _, target := range []string{"", "userhost", "@host", "user@", "-oProxyCommand=x@host", "user@-host", "-user@host", "user@host;id", "user@host $(id)", "user@host`id`", "user@ho st", "user@host\x00"} {
		if err := validateSSHHostTarget("--enroll", target); err == nil {
			t.Fatalf("validateSSHHostTarget accepted %q", target)
		}
	}
	if err := validateSSHHostTarget("SSH", "root@web-01.example.com"); err != nil {
		t.Fatalf("valid target rejected: %v", err)
	}
	if err := validateSSHHostTarget("--enroll", ""); err == nil || err.Error() != "--enroll requires user@host" {
		t.Fatalf("empty target error = %v", err)
	}
	for _, port := range []int{0, -1, 65536} {
		if err := validateSSHConnection(port, ""); err == nil {
			t.Fatalf("validateSSHConnection accepted port %d", port)
		}
	}
	for _, port := range []int{1, 22, 65535} {
		if err := validateSSHConnection(port, "/root/.ssh/id_ed25519"); err != nil {
			t.Fatalf("validateSSHConnection rejected port %d: %v", port, err)
		}
	}
	if err := validateSSHConnection(22, "-oProxyCommand=x"); err == nil {
		t.Fatalf("identity injection accepted")
	}
	if err := validateSSHConnection(22, "key\nnext"); err == nil {
		t.Fatalf("control char identity accepted")
	}

	newApp := func(t *testing.T) (*cliApp, *bytes.Buffer, *bytes.Buffer) {
		t.Helper()
		enrollSSHClearEnv(t, "VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_AGENT_TLS_MIN_VERSION")
		var out, errOut bytes.Buffer
		app := newApp(&out, &errOut)
		app.configPath = filepath.Join(t.TempDir(), "config.yaml")
		app.sleep = func(time.Duration) {}
		return app, &out, &errOut
	}

	t.Run("CLI validation exits 2 before connecting", func(t *testing.T) {
		cases := []struct {
			name string
			args []string
			want string
		}{
			{"no target", []string{"enroll", "ssh"}, "usage: vulnfrog enroll ssh"},
			{"conflicting sensor flags", []string{"enroll", "ssh", "--enable-ebpf", "--disable-ebpf", "root@host"}, "conflict"},
			{"bad target", []string{"enroll", "ssh", "root@host;id"}, "invalid SSH target"},
			{"bad port", []string{"enroll", "ssh", "root@host", "--ssh-port", "70000"}, "--ssh-port"},
			{"zero port dry run", []string{"enroll", "ssh", "--ssh-port=0", "--dry-run", "root@host"}, "--ssh-port"},
			{"empty agent tls dry run", []string{"enroll", "ssh", "--agent-tls-min-version=", "--dry-run", "root@host"}, "agent-tls-min-version"},
			{"bad identity", []string{"enroll", "ssh", "root@host", "--ssh-identity", "-oProxyCommand=x"}, "--ssh-identity"},
			{"bad tag", []string{"enroll", "ssh", "root@host", "--tag", "bad key=1"}, "tag"},
			{"bad agent tls", []string{"enroll", "ssh", "root@host", "--agent-tls-min-version", "1.1"}, "agent-tls-min-version"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				app, _, errOut := newApp(t)
				code := app.run(tc.args)
				if code != 2 {
					t.Fatalf("exit = %d, want 2 (stderr=%s)", code, errOut.String())
				}
				if !strings.Contains(errOut.String(), tc.want) {
					t.Fatalf("stderr missing %q: %s", tc.want, errOut.String())
				}
			})
		}
	})

	t.Run("loopback refused dry-run and live", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"dry-run loopback", []string{"enroll", "ssh", "--dry-run", "--url", "http://127.0.0.1:8080", "root@host"}},
			{"dry-run localhost https", []string{"enroll", "ssh", "--dry-run", "--url", "https://localhost", "root@host"}},
			{"live loopback", []string{"enroll", "ssh", "--url", "http://127.0.0.1:8080", "--key", "vfk_test", "root@host"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				app, out, errOut := newApp(t)
				code := app.run(tc.args)
				if code != 2 {
					t.Fatalf("exit = %d, want 2 (stdout=%s stderr=%s)", code, out.String(), errOut.String())
				}
				if !strings.Contains(errOut.String(), "loopback") {
					t.Fatalf("stderr missing loopback refusal: %s", errOut.String())
				}
			})
		}
	})

	t.Run("direct run refuses loopback without executing", func(t *testing.T) {
		for _, dryRun := range []bool{true, false} {
			runner := &enrollSSHMockRunner{probe: enrollSSHFreshProbe}
			opts := enrollSSHOptions{Targets: []string{"root@host"}, ServerURL: "http://127.0.0.1:8080", DryRun: dryRun}
			var out, errOut bytes.Buffer
			code := runEnrollSSH(context.Background(), opts, enrollSSHDeps{Runner: runner}, nil, &out, &errOut)
			if code != 2 || len(runner.callsSnapshot()) != 0 {
				t.Fatalf("dryRun=%v code=%d calls=%d stderr=%s", dryRun, code, len(runner.callsSnapshot()), errOut.String())
			}
		}
	})

	t.Run("plaintext remote http refused", func(t *testing.T) {
		app, _, errOut := newApp(t)
		code := app.run([]string{"enroll", "ssh", "--dry-run", "--url", "http://hub.example.com", "root@host"})
		if code != 2 || !strings.Contains(errOut.String(), "plaintext HTTP") {
			t.Fatalf("code=%d stderr=%s", code, errOut.String())
		}
	})

	t.Run("dry-run missing server URL asks to login", func(t *testing.T) {
		app, _, errOut := newApp(t)
		code := app.run([]string{"enroll", "ssh", "--dry-run", "root@host"})
		if code != 1 || !strings.Contains(errOut.String(), "vulnfrog login") || !strings.Contains(errOut.String(), "VULNFROG_URL") {
			t.Fatalf("code=%d stderr=%s", code, errOut.String())
		}
	})

	t.Run("dry-run plan is deterministic and runs nothing", func(t *testing.T) {
		opts := enrollSSHOptions{
			Targets:    []string{"root@a.example.com", "root@b.example.com"},
			Tags:       map[string]string{"b": "2", "a": "1"},
			EnableLogs: true,
			ServerURL:  "https://hub.example.com",
			DryRun:     true,
		}
		runner := &enrollSSHMockRunner{}
		run := func(o enrollSSHOptions) (string, int) {
			var out, errOut bytes.Buffer
			code := runEnrollSSH(context.Background(), o, enrollSSHDeps{Runner: runner}, nil, &out, &errOut)
			return out.String(), code
		}
		first, code := run(opts)
		second, code2 := run(opts)
		if code != 0 || code2 != 0 || first != second {
			t.Fatalf("dry-run not deterministic or failed: code=%d/%d\n%s\n%s", code, code2, first, second)
		}
		for _, want := range []string{"dry run", "root@a.example.com", "root@b.example.com", "tags: a=1, b=2", "vulnfrog-agent.service", "/agent/SHA256SUMS", "--enroll-stdin"} {
			if !strings.Contains(first, want) {
				t.Fatalf("dry-run output missing %q:\n%s", want, first)
			}
		}
		if len(runner.callsSnapshot()) != 0 {
			t.Fatalf("dry-run executed remote commands")
		}
		jsonOpts := opts
		jsonOpts.JSON = true
		jsonOut, code := run(jsonOpts)
		if code != 0 {
			t.Fatalf("json dry-run exit = %d", code)
		}
		var report struct {
			DryRun    bool                  `json:"dry_run"`
			ServerURL string                `json:"server_url"`
			Hosts     []enrollSSHHostResult `json:"hosts"`
		}
		if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
			t.Fatalf("decode dry-run json: %v\n%s", err, jsonOut)
		}
		if !report.DryRun || report.ServerURL != "https://hub.example.com" || len(report.Hosts) != 2 || report.Hosts[0].State != "planned" {
			t.Fatalf("unexpected dry-run json: %+v", report)
		}
	})
}

func TestEnrollSSHAgentBinaryInstallScript(t *testing.T) {
	t.Parallel()
	releaseScript := renderAgentBinaryInstallScript("amd64", "")
	for _, want := range []string{
		"set -eu",
		"sudo -n sh -s --",
		"mktemp -d",
		"chown root:root",
		"chmod 0700",
		"curl --proto '=https' --proto-redir '=https'",
		deployReleaseDownloadBase,
		"SHA256SUMS.sigstore.json",
		"cosign verify-blob",
		"sha256sum -c",
		"shasum -a 256 -c",
		"install -o root -g root -m 0755",
		deployRemoteAgentBinary,
	} {
		if !strings.Contains(releaseScript, want) {
			t.Fatalf("release install script missing %q:\n%s", want, releaseScript)
		}
	}
	for _, forbidden := range []string{"/agent/SHA256SUMS", deployRemoteAgentBinDir, "sudo mktemp", "sudo chown", "sudo chmod", "sudo install", "sudo mv"} {
		if strings.Contains(releaseScript, forbidden) {
			t.Fatalf("release install script contains forbidden %q:\n%s", forbidden, releaseScript)
		}
	}
	httpScript := renderAgentBinaryInstallScript("amd64", "http://hub.example.com")
	if strings.Contains(httpScript, "/agent/SHA256SUMS") {
		t.Fatalf("non-https hub URL enabled hub download:\n%s", httpScript)
	}
	hubScript := renderAgentBinaryInstallScript("arm64", "https://hub.example.com/")
	execScript := renderAgentBinaryInstallScript("amd64", "https://hub.example.com/")
	for _, want := range []string{
		"hub_base='https://hub.example.com'",
		`"$hub_base/agent/SHA256SUMS"`,
		`"$hub_base/agent/$asset"`,
		`if [ "$verified" != "1" ]; then`,
		deployReleaseDownloadBase,
		"cosign verify-blob",
		"sha256sum -c",
		"shasum -a 256 -c",
		"vulnfrog-agent-linux-arm64",
	} {
		if !strings.Contains(hubScript, want) {
			t.Fatalf("hub install script missing %q:\n%s", want, hubScript)
		}
	}
	hubIdx := strings.Index(hubScript, `"$hub_base/agent/SHA256SUMS"`)
	releaseIdx := strings.Index(hubScript, `"$base/SHA256SUMS"`)
	if hubIdx < 0 || releaseIdx < 0 || hubIdx >= releaseIdx {
		t.Fatalf("hub-first order invalid:\n%s", hubScript)
	}
	if strings.Contains(hubScript, deployRemoteAgentBinDir) {
		t.Fatalf("hub install script references trusted dir")
	}

	payloadHub := []byte("hub-agent-binary")
	payloadRelease := []byte("release-agent-binary")
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return fmt.Sprintf("%x", sum)
	}
	writeFixture := func(t *testing.T, dir string, payload []byte, sums string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if sums != "" {
			if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if payload != nil {
			if err := os.WriteFile(filepath.Join(dir, "vulnfrog-agent-linux-amd64"), payload, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	runScript := func(t *testing.T, script, hubDir, releaseDir string) (string, string, string, error) {
		t.Helper()
		root := t.TempDir()
		mockBin := filepath.Join(root, "mockbin")
		if err := os.MkdirAll(mockBin, 0o755); err != nil {
			t.Fatal(err)
		}
		enrollSSHWriteExecutable(t, filepath.Join(mockBin, "sudo"), "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then shift; fi\nexec \"$@\"\n")
		enrollSSHWriteExecutable(t, filepath.Join(mockBin, "chown"), "#!/bin/sh\nexit 0\n")
		enrollSSHWriteExecutable(t, filepath.Join(mockBin, "install"), `#!/bin/sh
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
`)
		enrollSSHWriteExecutable(t, filepath.Join(mockBin, "curl"), `#!/bin/sh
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
if [ -n "${CURL_LOG:-}" ]; then printf '%s\n' "$url" >> "$CURL_LOG"; fi
case "$url" in
  */agent/*) src="$HUB_DIR/${url##*/}" ;;
  *) src="$RELEASE_DIR/${url##*/}" ;;
esac
if [ -z "$out" ] || [ ! -f "$src" ]; then exit 22; fi
exec cp "$src" "$out"
`)
		toolBin := enrollSSHToolBin(t, "sh", "awk", "mktemp", "rm", "mv", "install", "cp", "shasum", "sha256sum", "chmod", "cat", "mkdir", "flock", "wc", "tr")
		target := filepath.Join(root, "vulnfrog-agent")
		logPath := filepath.Join(root, "curl.log")
		runScript := strings.ReplaceAll(script, "/var/lib/vulnfrog-agent-upgrade", filepath.Join(root, "upgrade-state"))
		cmd := exec.Command("sh", "-c", runScript)
		cmd.Env = []string{
			"PATH=" + mockBin + ":" + toolBin,
			"HUB_DIR=" + hubDir,
			"RELEASE_DIR=" + releaseDir,
			"CURL_LOG=" + logPath,
			"VULNFROG_AGENT_INSTALL_PATH=" + target,
		}
		out, err := cmd.CombinedOutput()
		logData, _ := os.ReadFile(logPath)
		return string(out), string(logData), target, err
	}

	t.Run("masked posture drop-in stops binary replacement", func(t *testing.T) {
		hubDir := t.TempDir()
		writeFixture(t, hubDir, payloadHub, digest(payloadHub)+"  vulnfrog-agent-linux-amd64\n")
		mask := filepath.Join(hubDir, "posture-only.conf")
		if err := os.Symlink("/dev/null", mask); err != nil {
			t.Fatal(err)
		}
		script := renderAgentBinaryInstallScriptForSpec(agentInstallSpec{Arch: "amd64", HubBinaryBase: "https://hub.example.com", ManageSensors: true, EBPFEnabled: false})
		out, _, target, err := runScript(t, strings.ReplaceAll(script, agentSensorsDropInDir, hubDir), hubDir, t.TempDir())
		if err == nil || !strings.Contains(out, mask+" is masked or non-regular") {
			t.Fatalf("expected mask rejection, got %v\n%s", err, out)
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("binary installed despite mask: %v", err)
		}
	})

	t.Run("hub-first installs hub payload", func(t *testing.T) {
		t.Parallel()
		hubDir := t.TempDir()
		releaseDir := t.TempDir()
		writeFixture(t, hubDir, payloadHub, digest(payloadHub)+"  vulnfrog-agent-linux-amd64\n")
		writeFixture(t, releaseDir, payloadRelease, digest(payloadRelease)+"  vulnfrog-agent-linux-amd64\n")
		out, log, target, err := runScript(t, execScript, hubDir, releaseDir)
		if err != nil {
			t.Fatalf("hub install failed: %v\n%s", err, out)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || !bytes.Equal(got, payloadHub) {
			t.Fatalf("installed payload = %q, %v; want hub payload", got, readErr)
		}
		if strings.Contains(log, "releases/latest/download") {
			t.Fatalf("hub success still downloaded from release fallback:\n%s", log)
		}
		for _, want := range []string{"/agent/SHA256SUMS", "/agent/vulnfrog-agent-linux-amd64"} {
			if !strings.Contains(log, want) {
				t.Fatalf("curl log missing %q:\n%s", want, log)
			}
		}
	})

	t.Run("hub checksum mismatch fails hard without fallback", func(t *testing.T) {
		t.Parallel()
		hubDir := t.TempDir()
		releaseDir := t.TempDir()
		writeFixture(t, hubDir, payloadHub, digest([]byte("different-hub-payload"))+"  vulnfrog-agent-linux-amd64\n")
		writeFixture(t, releaseDir, payloadRelease, digest(payloadRelease)+"  vulnfrog-agent-linux-amd64\n")
		out, log, target, err := runScript(t, execScript, hubDir, releaseDir)
		if err == nil {
			t.Fatalf("hub checksum mismatch succeeded:\n%s", out)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
			t.Fatalf("target installed despite checksum mismatch (stat err=%v)\n%s", statErr, out)
		}
		if strings.Contains(log, "releases/latest/download") {
			t.Fatalf("checksum mismatch fell back to release downloads:\n%s", log)
		}
	})

	t.Run("hub missing falls back to release with strict checksum", func(t *testing.T) {
		t.Parallel()
		hubDir := t.TempDir()
		releaseDir := t.TempDir()
		writeFixture(t, releaseDir, payloadRelease, digest(payloadRelease)+"  vulnfrog-agent-linux-amd64\n")
		out, log, target, err := runScript(t, execScript, hubDir, releaseDir)
		if err != nil {
			t.Fatalf("release fallback failed: %v\n%s", err, out)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || !bytes.Equal(got, payloadRelease) {
			t.Fatalf("installed payload = %q, %v; want release payload", got, readErr)
		}
		if !strings.Contains(log, "/agent/SHA256SUMS") || !strings.Contains(log, "releases/latest/download/SHA256SUMS") {
			t.Fatalf("fallback did not try hub then release:\n%s", log)
		}
	})

	t.Run("oversized release SHA256SUMS rejected", func(t *testing.T) {
		t.Parallel()
		hubDir := t.TempDir()
		releaseDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(releaseDir, "SHA256SUMS"), bytes.Repeat([]byte("a"), 262145), 0o644); err != nil {
			t.Fatal(err)
		}
		writeFixture(t, releaseDir, payloadRelease, "")
		out, _, target, err := runScript(t, execScript, hubDir, releaseDir)
		if err == nil || !strings.Contains(out, "invalid size") {
			t.Fatalf("oversized release checksums result err=%v out=%s", err, out)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
			t.Fatalf("oversized release checksums installed target")
		}
	})

	t.Run("release fallback rejects mismatched checksum", func(t *testing.T) {
		t.Parallel()
		hubDir := t.TempDir()
		releaseDir := t.TempDir()
		writeFixture(t, releaseDir, payloadRelease, digest([]byte("different-release"))+"  vulnfrog-agent-linux-amd64\n")
		out, _, target, err := runScript(t, execScript, hubDir, releaseDir)
		if err == nil {
			t.Fatalf("release checksum mismatch succeeded:\n%s", out)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
			t.Fatalf("target installed despite release checksum mismatch")
		}
	})
}

func enrollSSHWriteExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := writeExecutableFile(path, []byte(content)); err != nil {
		t.Fatalf("write executable %s: %v", path, err)
	}
}

func enrollSSHToolBin(t *testing.T, names ...string) string {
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

func TestEnrollSSHWaitPendingBoundedAndStatusHint(t *testing.T) {
	t.Parallel()
	hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
		s.hosts = []models.Host{{ID: "hst_pending", Hostname: "edge-pending"}}
		s.detail = HostDetailResponse{Host: models.Host{ID: "hst_pending", Hostname: "edge-pending"}}
	})
	var sleeps []time.Duration
	resolveID := func(ctx context.Context) string {
		return resolveExactHostByHostname(ctx, hub.client(), "edge-pending")
	}
	observed, status, hostID, brief := waitForHostSnapshotAndBrief(context.Background(), hub.client(), "", resolveID, 15*time.Second, func(d time.Duration) {
		sleeps = append(sleeps, d)
	})
	if observed || status != "pending" || hostID != "hst_pending" || brief != nil {
		t.Fatalf("pending wait = observed:%v status:%q hostID:%q brief:%+v", observed, status, hostID, brief)
	}
	if len(sleeps) != 6 {
		t.Fatalf("sleep calls = %d, want 6", len(sleeps))
	}
	total := time.Duration(0)
	for _, d := range sleeps {
		total += d
	}
	if total != 15*time.Second {
		t.Fatalf("total wait = %v, want 15s", total)
	}
	var rendered bytes.Buffer
	printHostRiskBrief(&rendered, "  ", "Initial scan", observed, status, brief)
	if !strings.Contains(rendered.String(), "pending") || !strings.Contains(rendered.String(), "vulnfrog status") {
		t.Fatalf("pending brief output = %q", rendered.String())
	}
}

func TestEnrollApproveWaitAndNonWait(t *testing.T) {
	hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
		s.pairing = models.HostPairing{
			ID:          "pair_1",
			PairingCode: "PAIR-WAIT",
			Hostname:    "edge-wait",
			Status:      models.PairingStatusApproved,
			HostID:      "hst_wait",
			WorkspaceID: models.DefaultWorkspaceID,
		}
		s.detail = HostDetailResponse{
			Host: models.Host{
				ID:            "hst_wait",
				Hostname:      "edge-wait",
				PostureScore:  81,
				FindingCounts: models.SeverityCounts{Critical: 1, High: 2},
			},
			LatestSnapshot: &models.Snapshot{
				ID: "snap_wait",
				Facts: models.SnapshotFacts{
					CollectorReports: map[string]models.CollectorReport{
						"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
					},
				},
			},
		}
		s.findings = []models.Finding{
			{ID: "a", HostID: "hst_wait", RuleID: "r1", Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Critical edge exposure"},
			{ID: "b", HostID: "hst_wait", RuleID: "r2", Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "High edge risk B"},
			{ID: "c", HostID: "hst_wait", RuleID: "r3", Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "High edge risk A"},
			{ID: "d", HostID: "hst_wait", RuleID: "r4", Severity: models.SeverityLow, Status: models.FindingStatusOpen, Title: "Fourth risk should not print"},
		}
	})
	newTestApp := func(t *testing.T) (*cliApp, *bytes.Buffer, *bytes.Buffer, *[]time.Duration) {
		t.Helper()
		enrollSSHClearEnv(t, "VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_AGENT_TLS_MIN_VERSION")
		var out, errOut bytes.Buffer
		app := newApp(&out, &errOut)
		app.configPath = filepath.Join(t.TempDir(), "config.yaml")
		var sleeps []time.Duration
		app.sleep = func(d time.Duration) { sleeps = append(sleeps, d) }
		return app, &out, &errOut, &sleeps
	}

	t.Run("approve --wait prints posture and top 3 risks", func(t *testing.T) {
		app, out, errOut, sleeps := newTestApp(t)
		code := app.run([]string{"enroll", "approve", "PAIR-WAIT", "--wait", "--url", hub.server.URL, "--key", "vfk_app_key"})
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		text := out.String()
		for _, want := range []string{
			"Pairing approved",
			"PAIR-WAIT",
			"Initial scan: posture 81/100",
			"open findings 3 (critical 1, high 2, medium 0, low 0)",
			"- [CRITICAL] Critical edge exposure",
			"- [HIGH] High edge risk A",
			"- [HIGH] High edge risk B",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("approve --wait output missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "Fourth risk should not print") {
			t.Fatalf("approve --wait printed more than top 3 risks:\n%s", text)
		}
		if len(*sleeps) != 0 {
			t.Fatalf("observed first snapshot slept: %v", *sleeps)
		}
		requests := hub.requestSnapshot()
		if !containsEnrollSSHString(requests, "POST /api/v1/pairings/PAIR-WAIT/approve") ||
			!containsEnrollSSHString(requests, "GET /api/v1/hosts/hst_wait") {
			t.Fatalf("unexpected requests: %v", requests)
		}
	})

	t.Run("approve --wait --json includes host brief", func(t *testing.T) {
		app, out, errOut, _ := newTestApp(t)
		code := app.run([]string{"enroll", "approve", "PAIR-WAIT", "--wait", "--json", "--url", hub.server.URL, "--key", "vfk_app_key"})
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		var payload struct {
			Pairing               models.HostPairing `json:"pairing"`
			FirstSnapshotObserved bool               `json:"first_snapshot_observed"`
			FirstSnapshotStatus   string             `json:"first_snapshot_status"`
			HostBrief             *hostRiskBrief     `json:"host_brief"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("decode json: %v\n%s", err, out.String())
		}
		if !payload.FirstSnapshotObserved || payload.FirstSnapshotStatus != "observed" || payload.HostBrief == nil || payload.HostBrief.PostureScore != 81 || len(payload.HostBrief.TopRisks) != 3 {
			t.Fatalf("unexpected approve json: %+v", payload)
		}
	})

	t.Run("approve without --wait returns instantly with status hint", func(t *testing.T) {
		app, out, errOut, sleeps := newTestApp(t)
		before := len(hub.requestSnapshot())
		code := app.run([]string{"enroll", "approve", "PAIR-WAIT", "--url", hub.server.URL, "--key", "vfk_app_key"})
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		text := out.String()
		if !strings.Contains(text, "Pairing approved") || !strings.Contains(text, "Next: run 'vulnfrog status'") {
			t.Fatalf("non-wait output missing status hint:\n%s", text)
		}
		if strings.Contains(text, "Initial scan") || strings.Contains(text, "posture 81/100") {
			t.Fatalf("non-wait output waited for snapshot:\n%s", text)
		}
		if len(*sleeps) != 0 {
			t.Fatalf("non-wait approve slept: %v", *sleeps)
		}
		after := hub.requestSnapshot()
		if len(after) != before+1 || after[len(after)-1] != "POST /api/v1/pairings/PAIR-WAIT/approve" {
			t.Fatalf("non-wait approve made unexpected requests: %v", after[before:])
		}
	})
}

func TestEnrollSSHWaitBoundedByDeadlineAndCancellation(t *testing.T) {
	t.Parallel()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	client := newHubClient(slow.URL, "vfk_test_api_key", slow.Client())

	t.Run("maxWait bounds slow host detail", func(t *testing.T) {
		start := time.Now()
		observed, status, hostID, brief := waitForHostSnapshotAndBrief(context.Background(), client, "hst_slow", nil, 150*time.Millisecond, nil)
		if observed || status != "unverified" || hostID != "hst_slow" || brief != nil {
			t.Fatalf("slow wait = observed:%v status:%q hostID:%q brief:%+v", observed, status, hostID, brief)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("maxWait did not bound slow HTTP call: elapsed %v", elapsed)
		}
	})

	t.Run("context cancellation returns promptly", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		observed, _, hostID, brief := waitForHostSnapshotAndBrief(ctx, client, "hst_slow", nil, 5*time.Second, nil)
		if observed || hostID != "hst_slow" || brief != nil {
			t.Fatalf("canceled wait = observed:%v hostID:%q brief:%+v", observed, hostID, brief)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("context cancellation did not bound slow HTTP call: elapsed %v", elapsed)
		}
	})

	t.Run("real time.Sleep default honors context cancellation", func(t *testing.T) {
		hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
			s.detail = HostDetailResponse{Host: models.Host{ID: "hst_cancel_sleep", Hostname: "edge-cancel"}}
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			time.Sleep(30 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		observed, status, hostID, brief := waitForHostSnapshotAndBrief(ctx, hub.client(), "hst_cancel_sleep", nil, 5*time.Second, time.Sleep)
		elapsed := time.Since(start)
		if observed || status != "pending" || hostID != "hst_cancel_sleep" || brief != nil {
			t.Fatalf("canceled real sleep wait = observed:%v status:%q hostID:%q brief:%+v", observed, status, hostID, brief)
		}
		if elapsed >= 150*time.Millisecond {
			t.Fatalf("real time.Sleep wait did not cancel promptly: elapsed %v", elapsed)
		}
	})
}

func TestEnrollSSHInstallScriptConfigDirAndDropIn(t *testing.T) {
	t.Parallel()
	runInstall := func(t *testing.T, precreateMode os.FileMode, spec agentInstallSpec, precreateDropIn bool) (string, string) {
		t.Helper()
		root := t.TempDir()
		etcDir := filepath.Join(root, "etc")
		stateDir := filepath.Join(root, "var", "lib", "vulnfrog-agent")
		systemDir := filepath.Join(root, "etc", "systemd", "system")
		for _, dir := range []string{etcDir, filepath.Join(root, "var", "lib"), systemDir} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		configDir := filepath.Join(etcDir, "vulnfrog")
		if precreateMode != 0 {
			if err := os.Mkdir(configDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(configDir, precreateMode); err != nil {
				t.Fatal(err)
			}
		}
		if precreateDropIn {
			dropInDir := filepath.Join(systemDir, "vulnfrog-agent.service.d")
			if err := os.MkdirAll(dropInDir, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"sensors.conf", "ebpf.conf", "posture-only.conf"} {
				if err := os.WriteFile(filepath.Join(dropInDir, name), []byte("[Service]\nEnvironment=CUSTOM=true\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		stage := filepath.Join(root, "stage")
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{
			"agent.yaml":             "server_url: https://hub.example.com\n",
			"vulnfrog-agent.service": "[Unit]\nDescription=test\n",
			"sensors.conf":           renderAgentSensorsDropIn(spec.LogsEnabled),
			"posture-only.conf":      renderAgentPostureOnlyDropIn(),
		} {
			if err := os.WriteFile(filepath.Join(stage, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		upgradeStateDir := filepath.Join(root, "var", "lib", "vulnfrog-agent-upgrade")
		script := agentInstallScript(stage, spec)
		replacer := strings.NewReplacer(
			"/etc/vulnfrog", configDir,
			"/var/lib/vulnfrog-agent-upgrade", upgradeStateDir,
			"/var/lib/vulnfrog-agent", stateDir,
			"/etc/systemd/system", systemDir,
		)
		script = replacer.Replace(script)
		mockBin := filepath.Join(root, "mockbin")
		if err := os.MkdirAll(mockBin, 0o755); err != nil {
			t.Fatal(err)
		}
		enrollSSHWriteExecutable(t, filepath.Join(mockBin, "sudo"), "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then shift; fi\nexec \"$@\"\n")
		enrollSSHWriteExecutable(t, filepath.Join(mockBin, "install"), `#!/bin/sh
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
		toolBin := enrollSSHToolBin(t, "sh", "test", "mkdir", "chmod", "rm", "rmdir", "cat", "flock", "mv", "awk", "sha256sum")
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + mockBin + ":" + toolBin}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("install script failed: %v\n%s", err, out)
		}
		return root, configDir
	}

	t.Run("fresh host creates /etc/vulnfrog mode 0750 and installs drop-in", func(t *testing.T) {
		t.Parallel()
		spec := agentInstallSpec{ManageSensors: true, EBPFEnabled: true, LogsEnabled: true}
		root, configDir := runInstall(t, 0, spec, false)
		info, err := os.Stat(configDir)
		if err != nil {
			t.Fatalf("stat config dir: %v", err)
		}
		if info.Mode().Perm() != 0o750 {
			t.Fatalf("fresh /etc/vulnfrog mode = %04o, want 0750", info.Mode().Perm())
		}
		configInfo, err := os.Stat(filepath.Join(configDir, "agent.yaml"))
		if err != nil || configInfo.Mode().Perm() != 0o600 {
			t.Fatalf("agent.yaml stat = %v, err=%v", configInfo, err)
		}
		stateInfo, err := os.Stat(filepath.Join(root, "var", "lib", "vulnfrog-agent"))
		if err != nil || stateInfo.Mode().Perm() != 0o750 {
			t.Fatalf("state dir stat = %v, err=%v", stateInfo, err)
		}
		dropIn, err := os.ReadFile(filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d", "sensors.conf"))
		if err != nil {
			t.Fatalf("read installed drop-in: %v", err)
		}
		for _, want := range []string{"CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON", "Environment=VULNFROG_ENABLE_EBPF=true", "Environment=VULNFROG_ENABLE_LOGS=true"} {
			if !strings.Contains(string(dropIn), want) {
				t.Fatalf("installed drop-in missing %q:\n%s", want, dropIn)
			}
		}
	})

	t.Run("masked posture drop-in stops config and unit installation", func(t *testing.T) {
		root, configDir := runInstall(t, 0, agentInstallSpec{ManageSensors: true, EBPFEnabled: true}, false)
		dir := filepath.Join(root, agentSensorsDropInDir)
		mask := filepath.Join(dir, "posture-only.conf")
		if err := os.Symlink("/dev/null", mask); err != nil {
			t.Fatal(err)
		}
		stage := filepath.Join(root, "stage2")
		if err := os.Mkdir(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		spec := agentInstallSpec{ManageSensors: true, EBPFEnabled: false, BackupConfig: true}
		script := strings.NewReplacer("/etc/", root+"/etc/", "/var/lib/", root+"/var/lib/").Replace(agentInstallScript(stage, spec))
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + filepath.Join(root, "mockbin") + ":" + enrollSSHToolBin(t, "sh", "test", "mkdir", "chmod", "rm", "cat", "flock")}
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), mask+" is masked or non-regular") {
			t.Fatalf("expected mask rejection, got %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(configDir, "agent.yaml.bak")); !os.IsNotExist(err) {
			t.Fatalf("created backup before checking mask: %v", err)
		}
		if dest, err := os.Readlink(mask); err != nil || dest != "/dev/null" {
			t.Fatalf("lost mask: %q, %v", dest, err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "sensors.conf")); err != nil || string(got) != renderAgentSensorsDropIn(false) {
			t.Fatalf("sensors.conf changed: %q, %v", got, err)
		}
	})

	t.Run("existing /etc/vulnfrog mode is preserved", func(t *testing.T) {
		t.Parallel()
		spec := agentInstallSpec{ManageSensors: true, EBPFEnabled: false}
		root, configDir := runInstall(t, 0o755, spec, true)
		info, err := os.Stat(configDir)
		if err != nil {
			t.Fatalf("stat config dir: %v", err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("existing /etc/vulnfrog mode = %04o, want preserved 0755", info.Mode().Perm())
		}
		dropInDir := filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d")
		if _, err := os.Stat(filepath.Join(dropInDir, "sensors.conf")); !os.IsNotExist(err) {
			t.Fatalf("stale drop-in not removed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dropInDir, "ebpf.conf")); !os.IsNotExist(err) {
			t.Fatalf("stale ebpf.conf not removed: %v", err)
		}
		path := filepath.Join(dropInDir, "posture-only.conf")
		got, err := os.ReadFile(path)
		if err != nil || string(got) != renderAgentPostureOnlyDropIn() {
			t.Fatalf("posture-only.conf = %q, err = %v", got, err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("posture-only.conf permissions: %v, err = %v", info, err)
		}
	})

	t.Run("re-enable removes posture-only and ebpf overrides", func(t *testing.T) {
		root, _ := runInstall(t, 0, agentInstallSpec{ManageSensors: true, EBPFEnabled: true}, true)
		dir := filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d")
		if _, err := os.Stat(filepath.Join(dir, "posture-only.conf")); !os.IsNotExist(err) {
			t.Fatalf("stale posture-only.conf not removed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "ebpf.conf")); !os.IsNotExist(err) {
			t.Fatalf("stale ebpf.conf not removed: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "sensors.conf")); err != nil || string(got) != renderAgentSensorsDropIn(false) {
			t.Fatalf("sensors.conf = %q, err = %v", got, err)
		}
	})

	t.Run("preserve sensors keeps existing posture-only drop-in", func(t *testing.T) {
		root, _ := runInstall(t, 0, agentInstallSpec{ManageSensors: true, EBPFEnabled: true, PreserveSensors: true}, false)
		dir := filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d")
		if err := os.Remove(filepath.Join(dir, "sensors.conf")); err != nil {
			t.Fatal(err)
		}
		custom := "[Service]\nEnvironment=VULNFROG_ENABLE_EBPF=false\n"
		if err := os.WriteFile(filepath.Join(dir, "posture-only.conf"), []byte(custom), 0o644); err != nil {
			t.Fatal(err)
		}
		stage := filepath.Join(root, "stage2")
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage, "sensors.conf"), []byte(renderAgentSensorsDropIn(false)), 0o600); err != nil {
			t.Fatal(err)
		}
		script := strings.NewReplacer(
			"/etc/vulnfrog", filepath.Join(root, "etc", "vulnfrog"),
			"/var/lib/vulnfrog-agent-upgrade", filepath.Join(root, "var", "lib", "vulnfrog-agent-upgrade"),
			"/var/lib/vulnfrog-agent", filepath.Join(root, "var", "lib", "vulnfrog-agent"),
			"/etc/systemd/system", filepath.Join(root, "etc", "systemd", "system"),
		).Replace(agentInstallScript(stage, agentInstallSpec{ManageSensors: true, EBPFEnabled: true, PreserveSensors: true, SkipConfig: true, SkipUnit: true}))
		toolBin := enrollSSHToolBin(t, "sh", "test", "mkdir", "chmod", "rm", "cat", "flock", "mv", "awk", "sha256sum")
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + filepath.Join(root, "mockbin") + ":" + toolBin}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("preserve install failed: %v\n%s", err, out)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "posture-only.conf")); err != nil || string(got) != custom {
			t.Fatalf("posture-only.conf was clobbered: %q, err=%v", got, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "sensors.conf")); !os.IsNotExist(err) {
			t.Fatalf("sensors.conf was installed over posture-only.conf: %v", err)
		}
	})

	t.Run("preserve sensors with ebpf disabled keeps existing ebpf.conf", func(t *testing.T) {
		root, _ := runInstall(t, 0, agentInstallSpec{ManageSensors: true, EBPFEnabled: true}, false)
		dir := filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d")
		if err := os.Remove(filepath.Join(dir, "sensors.conf")); err != nil {
			t.Fatal(err)
		}
		custom := "[Service]\nEnvironment=VULNFROG_ENABLE_EBPF=true\n"
		if err := os.WriteFile(filepath.Join(dir, "ebpf.conf"), []byte(custom), 0o644); err != nil {
			t.Fatal(err)
		}
		stage := filepath.Join(root, "stage3")
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage, "posture-only.conf"), []byte(renderAgentPostureOnlyDropIn()), 0o600); err != nil {
			t.Fatal(err)
		}
		script := strings.NewReplacer(
			"/etc/vulnfrog", filepath.Join(root, "etc", "vulnfrog"),
			"/var/lib/vulnfrog-agent-upgrade", filepath.Join(root, "var", "lib", "vulnfrog-agent-upgrade"),
			"/var/lib/vulnfrog-agent", filepath.Join(root, "var", "lib", "vulnfrog-agent"),
			"/etc/systemd/system", filepath.Join(root, "etc", "systemd", "system"),
		).Replace(agentInstallScript(stage, agentInstallSpec{ManageSensors: true, EBPFEnabled: false, PreserveSensors: true, SkipConfig: true, SkipUnit: true}))
		toolBin := enrollSSHToolBin(t, "sh", "test", "mkdir", "chmod", "rm", "cat", "flock", "mv", "awk", "sha256sum")
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + filepath.Join(root, "mockbin") + ":" + toolBin}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("preserve posture-only install failed: %v\n%s", err, out)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "ebpf.conf")); err != nil || string(got) != custom {
			t.Fatalf("ebpf.conf was clobbered: %q, err=%v", got, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "posture-only.conf")); !os.IsNotExist(err) {
			t.Fatalf("posture-only.conf was installed over ebpf.conf: %v", err)
		}
	})

	t.Run("refresh sensors only preserves posture-only and updates existing sensors.conf", func(t *testing.T) {
		root, _ := runInstall(t, 0, agentInstallSpec{ManageSensors: true, EBPFEnabled: false}, false)
		dir := filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d")
		stage := filepath.Join(root, "stage4")
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage, "sensors.conf"), []byte(renderAgentSensorsDropIn(true)), 0o600); err != nil {
			t.Fatal(err)
		}
		repl := strings.NewReplacer(
			"/etc/vulnfrog", filepath.Join(root, "etc", "vulnfrog"),
			"/var/lib/vulnfrog-agent-upgrade", filepath.Join(root, "var", "lib", "vulnfrog-agent-upgrade"),
			"/var/lib/vulnfrog-agent", filepath.Join(root, "var", "lib", "vulnfrog-agent"),
			"/etc/systemd/system", filepath.Join(root, "etc", "systemd", "system"),
		)
		runRefresh := func() {
			t.Helper()
			script := repl.Replace(agentInstallScript(stage, agentInstallSpec{ManageSensors: true, EBPFEnabled: true, LogsEnabled: true, RefreshSensorsOnly: true, SkipConfig: true, SkipUnit: true}))
			toolBin := enrollSSHToolBin(t, "sh", "test", "mkdir", "chmod", "rm", "cat", "flock", "mv", "awk", "sha256sum")
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = []string{"PATH=" + filepath.Join(root, "mockbin") + ":" + toolBin}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("refresh sensors failed: %v\n%s", err, out)
			}
		}
		runRefresh()
		if _, err := os.Stat(filepath.Join(dir, "posture-only.conf")); err != nil {
			t.Fatalf("posture-only.conf was removed by logs-only refresh: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "sensors.conf")); !os.IsNotExist(err) {
			t.Fatalf("sensors.conf was created over posture-only.conf: %v", err)
		}
		// Now verify updating an existing sensors.conf when posture-only.conf is absent.
		if err := os.Remove(filepath.Join(dir, "posture-only.conf")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "sensors.conf"), []byte(renderAgentSensorsDropIn(false)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage, "sensors.conf"), []byte(renderAgentSensorsDropIn(true)), 0o600); err != nil {
			t.Fatal(err)
		}
		runRefresh()
		if got, err := os.ReadFile(filepath.Join(dir, "sensors.conf")); err != nil || !strings.Contains(string(got), "VULNFROG_ENABLE_LOGS=true") {
			t.Fatalf("existing sensors.conf not refreshed: %q, err=%v", got, err)
		}
	})

	t.Run("refresh sensors with preserve protects custom drop-ins and updates managed sensors.conf", func(t *testing.T) {
		root, _ := runInstall(t, 0, agentInstallSpec{ManageSensors: true, EBPFEnabled: true}, false)
		dir := filepath.Join(root, "etc", "systemd", "system", "vulnfrog-agent.service.d")
		stage := filepath.Join(root, "stage5")
		repl := strings.NewReplacer(
			"/etc/vulnfrog", filepath.Join(root, "etc", "vulnfrog"),
			"/var/lib/vulnfrog-agent-upgrade", filepath.Join(root, "var", "lib", "vulnfrog-agent-upgrade"),
			"/var/lib/vulnfrog-agent", filepath.Join(root, "var", "lib", "vulnfrog-agent"),
			"/etc/systemd/system", filepath.Join(root, "etc", "systemd", "system"),
		)
		runPreserveRefresh := func(logsEnabled bool) {
			t.Helper()
			if err := os.MkdirAll(stage, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stage, "sensors.conf"), []byte(renderAgentSensorsDropIn(logsEnabled)), 0o600); err != nil {
				t.Fatal(err)
			}
			script := repl.Replace(agentInstallScript(stage, agentInstallSpec{
				ManageSensors: true, EBPFEnabled: true, LogsEnabled: logsEnabled,
				PreserveSensors: true, RefreshSensorsOnly: true, SkipConfig: true, SkipUnit: true,
			}))
			toolBin := enrollSSHToolBin(t, "sh", "test", "mkdir", "chmod", "rm", "cat", "flock", "mv", "awk", "sha256sum")
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = []string{"PATH=" + filepath.Join(root, "mockbin") + ":" + toolBin}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("preserve refresh failed: %v\n%s", err, out)
			}
		}
		custom := "[Service]\nEnvironment=CUSTOM_KEEP=true\nEnvironment=VULNFROG_ENABLE_EBPF=false\n"
		if err := os.WriteFile(filepath.Join(dir, "sensors.conf"), []byte(custom), 0o644); err != nil {
			t.Fatal(err)
		}
		runPreserveRefresh(true)
		if got, err := os.ReadFile(filepath.Join(dir, "sensors.conf")); err != nil || string(got) != custom {
			t.Fatalf("custom sensors.conf overwritten: %q, err=%v", got, err)
		}
		extraNewline := renderAgentSensorsDropIn(false) + "\n"
		if err := os.WriteFile(filepath.Join(dir, "sensors.conf"), []byte(extraNewline), 0o644); err != nil {
			t.Fatal(err)
		}
		runPreserveRefresh(true)
		if got, err := os.ReadFile(filepath.Join(dir, "sensors.conf")); err != nil || string(got) != extraNewline {
			t.Fatalf("trailing-newline-modified sensors.conf overwritten: %q, err=%v", got, err)
		}
		ebpfCustom := "[Service]\nEnvironment=VULNFROG_ENABLE_EBPF=true\n"
		if err := os.WriteFile(filepath.Join(dir, "ebpf.conf"), []byte(ebpfCustom), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "sensors.conf"), []byte(renderAgentSensorsDropIn(true)), 0o644); err != nil {
			t.Fatal(err)
		}
		runPreserveRefresh(false)
		if got, err := os.ReadFile(filepath.Join(dir, "sensors.conf")); err != nil || string(got) != renderAgentSensorsDropIn(false) {
			t.Fatalf("managed sensors.conf not refreshed when ebpf.conf coexists: %q, err=%v", got, err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "ebpf.conf")); err != nil || string(got) != ebpfCustom {
			t.Fatalf("ebpf.conf clobbered: %q, err=%v", got, err)
		}
		if err := os.Remove(filepath.Join(dir, "sensors.conf")); err != nil {
			t.Fatal(err)
		}
		runPreserveRefresh(true)
		if _, err := os.Stat(filepath.Join(dir, "sensors.conf")); !os.IsNotExist(err) {
			t.Fatalf("sensors.conf created alongside existing ebpf.conf: %v", err)
		}
		if err := os.Remove(filepath.Join(dir, "ebpf.conf")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/null", filepath.Join(dir, "ebpf.conf")); err != nil {
			t.Fatal(err)
		}
		runPreserveRefresh(true)
		if _, err := os.Stat(filepath.Join(dir, "sensors.conf")); !os.IsNotExist(err) {
			t.Fatalf("sensors.conf created alongside ebpf.conf -> /dev/null mask: %v", err)
		}
	})
}

func TestEnrollSSHRejectsConflictingSensorOptions(t *testing.T) {
	opts := enrollSSHFreshOptions(false)
	opts.DisableEBPF = true
	if err := validateEnrollSSHOptions(&opts); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("conflicting options: %v", err)
	}
	res := enrollSSHHost(context.Background(), opts, opts.Targets[0], enrollSSHDeps{}, nil, io.Discard, io.Discard)
	if res.State != "failed" || !strings.Contains(res.Error, "conflict") {
		t.Fatalf("enrollSSHHost direct conflict: %+v", res)
	}

	disabledYAML, err := renderAgentYAML("https://hub.example.com", "1.3", false, false, nil)
	if err != nil || !strings.Contains(disabledYAML, "runtime:\n  enabled: false") || strings.Contains(disabledYAML, "ebpf_enabled:") {
		t.Fatalf("renderAgentYAML disabled: err=%v\n%s", err, disabledYAML)
	}
}

func TestEnrollSSHSensorsDropInToggle(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, ebpf, logs bool) (*enrollSSHMockRunner, []enrollSSHCall) {
		t.Helper()
		hub := newEnrollSSHFreshHub(t)
		runner := &enrollSSHMockRunner{probe: enrollSSHFreshProbe, enrollOut: "Enrolled host hst_fresh\n"}
		opts := enrollSSHFreshOptions(false)
		opts.NoWait, opts.EnableEBPF, opts.DisableEBPF, opts.EnableLogs = true, false, !ebpf, logs
		deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 32))}
		res := enrollSSHHost(context.Background(), opts, opts.Targets[0], deps, hub.client(), io.Discard, io.Discard)
		if res.Error != "" {
			t.Fatalf("enroll failed: %s", res.Error)
		}
		return runner, runner.callsSnapshot()
	}

	t.Run("ebpf enabled uploads and installs sensors drop-in", func(t *testing.T) {
		t.Parallel()
		runner, calls := run(t, true, true)
		conf := string(runner.scpFiles["sensors.conf"])
		for _, want := range []string{
			"[Service]\nCapabilityBoundingSet=\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\n",
			"Environment=VULNFROG_ENABLE_EBPF=true\n",
			"Environment=VULNFROG_ENABLE_LOGS=true\n",
		} {
			if !strings.Contains(conf, want) {
				t.Fatalf("sensors.conf missing %q:\n%s", want, conf)
			}
		}
		if enrollSSHFindCall(calls, "scp", "/sensors.conf") < 0 {
			t.Fatalf("sensors.conf was not uploaded via scp")
		}
		idx := enrollSSHFindCall(calls, "ssh", "/etc/systemd/system/vulnfrog-agent.service.d/sensors.conf")
		if idx < 0 {
			t.Fatalf("install script missing sensors drop-in install")
		}
		script := calls[idx].Args[len(calls[idx].Args)-1]
		for _, want := range []string{
			"install -d -o root -g root -m 0755 /etc/systemd/system/vulnfrog-agent.service.d",
			"install -o root -g root -m 0644",
			"/etc/systemd/system/vulnfrog-agent.service.d/sensors.conf",
		} {
			if !strings.Contains(script, want) {
				t.Fatalf("install script missing %q:\n%s", want, script)
			}
		}
	})

	t.Run("ebpf without logs omits logs environment", func(t *testing.T) {
		t.Parallel()
		runner, _ := run(t, true, false)
		conf := string(runner.scpFiles["sensors.conf"])
		if !strings.Contains(conf, "Environment=VULNFROG_ENABLE_EBPF=true") {
			t.Fatalf("sensors.conf missing ebpf env:\n%s", conf)
		}
		if strings.Contains(conf, "VULNFROG_ENABLE_LOGS") {
			t.Fatalf("sensors.conf unexpectedly enabled logs:\n%s", conf)
		}
	})

	t.Run("ebpf disabled removes stale drop-in", func(t *testing.T) {
		t.Parallel()
		runner, calls := run(t, false, false)
		if len(runner.scpFiles["sensors.conf"]) != 0 {
			t.Fatalf("sensors.conf uploaded while ebpf disabled")
		}
		if enrollSSHFindCall(calls, "scp", "/sensors.conf") >= 0 {
			t.Fatalf("sensors.conf scp called while ebpf disabled")
		}
		idx := enrollSSHFindCall(calls, "ssh", "rm -f /etc/systemd/system/vulnfrog-agent.service.d/sensors.conf")
		if idx < 0 {
			t.Fatalf("install script missing stale drop-in cleanup")
		}
		script := calls[idx].Args[len(calls[idx].Args)-1]
		requireContains(t, script, agentSensorsDropInDir+"/ebpf.conf")
		requireContains(t, script, agentSensorsDropInDir+"/posture-only.conf")
		if got := string(runner.scpFiles["posture-only.conf"]); got != renderAgentPostureOnlyDropIn() {
			t.Fatalf("unexpected posture-only.conf: %q", got)
		}
		requireContains(t, string(runner.scpFiles["agent.yaml"]), "runtime:\n  enabled: false")
		requireNotContains(t, string(runner.scpFiles["agent.yaml"]), "ebpf_enabled:")
	})
}

func TestEnrollSSHWaitAsyncAnalysisPending(t *testing.T) {
	t.Parallel()
	completeSnap := func(id string) *models.Snapshot {
		return &models.Snapshot{
			ID: id,
			Facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
				},
			},
		}
	}

	t.Run("keeps polling until analysis finishes", func(t *testing.T) {
		t.Parallel()
		hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
			s.detailQueue = []HostDetailResponse{
				{
					Host:           models.Host{ID: "hst_async", Hostname: "edge-async", Status: models.HostStatusAwaitingFirstSnapshot, LatestSnapshotID: "snap_new"},
					LatestSnapshot: completeSnap("snap_old"),
				},
				{
					Host:           models.Host{ID: "hst_async", Hostname: "edge-async", Status: models.HostStatusOnline, LatestSnapshotID: "snap_new", PostureScore: 91, FindingCounts: models.SeverityCounts{Critical: 1}},
					LatestSnapshot: completeSnap("snap_new"),
				},
			}
		})
		var sleeps []time.Duration
		observed, status, hostID, brief := waitForHostSnapshotAndBrief(context.Background(), hub.client(), "hst_async", nil, 15*time.Second, func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if !observed || status != "observed" || hostID != "hst_async" || brief == nil || brief.PostureScore != 91 {
			t.Fatalf("async wait = observed:%v status:%q hostID:%q brief:%+v", observed, status, hostID, brief)
		}
		if len(sleeps) == 0 {
			t.Fatalf("async wait did not poll after pending analysis")
		}
		detailRequests := 0
		for _, req := range hub.requestSnapshot() {
			if req == "GET /api/v1/hosts/hst_async" {
				detailRequests++
			}
		}
		if detailRequests < 2 {
			t.Fatalf("host detail requests = %d, want at least 2", detailRequests)
		}
	})

	t.Run("exhausted retries print analysis pending instead of posture", func(t *testing.T) {
		t.Parallel()
		hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
			s.detail = HostDetailResponse{
				Host:           models.Host{ID: "hst_async2", Hostname: "edge-async", Status: models.HostStatusAwaitingFirstSnapshot, LatestSnapshotID: "snap_new"},
				LatestSnapshot: completeSnap("snap_old"),
			}
		})
		observed, status, hostID, brief := waitForHostSnapshotAndBrief(context.Background(), hub.client(), "hst_async2", nil, 1500*time.Millisecond, func(time.Duration) {})
		if !observed || status != "observed" || hostID != "hst_async2" || brief != nil {
			t.Fatalf("pending analysis wait = observed:%v status:%q hostID:%q brief:%+v", observed, status, hostID, brief)
		}
		var rendered bytes.Buffer
		printHostRiskBrief(&rendered, "  ", "Risk brief", observed, status, brief)
		if !strings.Contains(rendered.String(), "snapshot observed, analysis pending") || !strings.Contains(rendered.String(), "vulnfrog status") {
			t.Fatalf("pending analysis output = %q", rendered.String())
		}
		if strings.Contains(rendered.String(), "posture 0/100") {
			t.Fatalf("pending analysis printed posture 0/100: %q", rendered.String())
		}
	})

	t.Run("online zero posture and empty counts wait for analysis commit", func(t *testing.T) {
		t.Parallel()
		hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
			s.findings = []models.Finding{
				{ID: "f1", HostID: "hst_sqlite", RuleID: "cve.kev", Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Public KEV exposure", KEV: true},
			}
			s.detailQueue = []HostDetailResponse{
				{
					Host:           models.Host{ID: "hst_sqlite", Hostname: "edge-sqlite", Status: models.HostStatusOnline, LatestSnapshotID: "snp_1", PostureScore: 0, FindingCounts: models.SeverityCounts{}},
					LatestSnapshot: completeSnap("snp_1"),
					Findings:       []models.Finding{},
				},
				{
					Host:           models.Host{ID: "hst_sqlite", Hostname: "edge-sqlite", Status: models.HostStatusOnline, LatestSnapshotID: "snp_1", PostureScore: 82, FindingCounts: models.SeverityCounts{Critical: 1}},
					LatestSnapshot: completeSnap("snp_1"),
					Findings:       []models.Finding{{ID: "f1", HostID: "hst_sqlite", RuleID: "cve.kev", Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Public KEV exposure", KEV: true}},
				},
			}
		})
		var sleeps []time.Duration
		observed, status, hostID, brief := waitForHostSnapshotAndBrief(context.Background(), hub.client(), "hst_sqlite", nil, 15*time.Second, func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if !observed || status != "observed" || hostID != "hst_sqlite" || brief == nil || brief.PostureScore != 82 || brief.OpenFindings != 1 {
			t.Fatalf("sqlite async wait = observed:%v status:%q hostID:%q brief:%+v", observed, status, hostID, brief)
		}
		if len(sleeps) == 0 {
			t.Fatalf("sqlite async wait did not poll after intermediate analysis state")
		}
		detailRequests := 0
		for _, req := range hub.requestSnapshot() {
			if req == "GET /api/v1/hosts/hst_sqlite" {
				detailRequests++
			}
		}
		if detailRequests < 2 {
			t.Fatalf("host detail requests = %d, want at least 2", detailRequests)
		}
		var rendered bytes.Buffer
		printHostRiskBrief(&rendered, "  ", "Risk brief", observed, status, brief)
		if !strings.Contains(rendered.String(), "posture 82/100") || strings.Contains(rendered.String(), "posture 0/100") {
			t.Fatalf("unexpected committed analysis output: %q", rendered.String())
		}
	})
}

func TestFetchHostRiskBriefMergesAndPreservesTotals(t *testing.T) {
	t.Parallel()
	t.Run("merges detail and list findings without duplicates", func(t *testing.T) {
		t.Parallel()
		hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
			s.findings = []models.Finding{
				{ID: "d1", Fingerprint: "fp1", HostID: "hst_merge", RuleID: "r1", Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Detail only"},
				{ID: "l2", Fingerprint: "fp2", HostID: "hst_merge", RuleID: "r2", Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "List only"},
			}
		})
		detail := HostDetailResponse{
			Host: models.Host{ID: "hst_merge", Hostname: "merge"},
			Findings: []models.Finding{
				{ID: "d1", Fingerprint: "fp1", HostID: "hst_merge", RuleID: "r1", Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Detail only"},
			},
		}
		brief := fetchHostRiskBrief(context.Background(), hub.client(), detail)
		if brief.OpenFindings != 2 {
			t.Fatalf("open findings = %d, want 2 (deduped merge): %+v", brief.OpenFindings, brief)
		}
		titles := map[string]bool{}
		for _, risk := range brief.TopRisks {
			titles[risk.Title] = true
		}
		if !titles["Detail only"] || !titles["List only"] {
			t.Fatalf("merged top risks = %+v", brief.TopRisks)
		}
	})

	t.Run("more than 20 findings and total paths above five", func(t *testing.T) {
		t.Parallel()
		hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
			for i := 1; i <= 20; i++ {
				s.findings = append(s.findings, models.Finding{
					ID: fmt.Sprintf("low-%02d", i), HostID: "hst_many", RuleID: fmt.Sprintf("r.low.%02d", i),
					Severity: models.SeverityLow, Status: models.FindingStatusOpen, Title: fmt.Sprintf("Low risk %02d", i),
				})
			}
			for i := 21; i <= 23; i++ {
				s.findings = append(s.findings, models.Finding{
					ID: fmt.Sprintf("crit-%d", i), HostID: "hst_many", RuleID: fmt.Sprintf("r.crit.%d", i),
					Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: fmt.Sprintf("Critical late %d", i),
				})
			}
			s.totalPaths = 17
			for i := 0; i < 5; i++ {
				s.paths = append(s.paths, models.AttackPath{ID: fmt.Sprintf("p%d", i), HostID: "hst_many", Severity: models.SeverityMedium, Kind: "chain", Title: fmt.Sprintf("Medium path %d", i)})
			}
		})
		detail := HostDetailResponse{Host: models.Host{ID: "hst_many", Hostname: "many", PostureScore: 50}}
		brief := fetchHostRiskBrief(context.Background(), hub.client(), detail)
		if brief.AttackPaths != 17 {
			t.Fatalf("attack paths = %d, want 17", brief.AttackPaths)
		}
		if brief.OpenFindings != 23 {
			t.Fatalf("open findings = %d, want 23", brief.OpenFindings)
		}
		if len(brief.TopRisks) != 3 {
			t.Fatalf("top risks = %+v, want 3", brief.TopRisks)
		}
		for i, want := range []string{"Critical late 21", "Critical late 22", "Critical late 23"} {
			if brief.TopRisks[i].Title != want || brief.TopRisks[i].Severity != "critical" {
				t.Fatalf("top risk %d = %+v, want %q critical", i, brief.TopRisks[i], want)
			}
		}
	})
}

func TestEnrollSSHResolveExactHostByHostname(t *testing.T) {
	t.Parallel()
	hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
		s.hosts = []models.Host{
			{ID: "hst_prefix", Hostname: "edge-wait-old"},
			{ID: "hst_exact", Hostname: "edge-wait"},
		}
	})
	if got := resolveExactHostByHostname(context.Background(), hub.client(), "edge-wait"); got != "hst_exact" {
		t.Fatalf("exact resolve = %q, want hst_exact", got)
	}
	if got := resolveExactHostByHostname(context.Background(), hub.client(), "edge"); got != "" {
		t.Fatalf("prefix resolve = %q, want empty", got)
	}
}

func TestEnrollApproveWaitResolvesConsumedPairingWithoutPrefixMatch(t *testing.T) {
	hub := newEnrollSSHTestServer(t, func(s *enrollSSHTestServer) {
		s.pairing = models.HostPairing{
			ID:          "pair_cons",
			PairingCode: "PAIR-CONS",
			Hostname:    "edge-wait",
			Status:      models.PairingStatusApproved,
		}
		s.pairings = []models.HostPairing{{
			ID:          "pair_cons",
			PairingCode: "PAIR-CONS",
			Hostname:    "edge-wait",
			Status:      models.PairingStatusConsumed,
			HostID:      "hst_real",
			WorkspaceID: models.DefaultWorkspaceID,
		}}
		s.hosts = []models.Host{{ID: "hst_prefix", Hostname: "edge-wait-other"}}
		s.detail = HostDetailResponse{
			Host: models.Host{
				ID:            "hst_real",
				Hostname:      "edge-wait",
				PostureScore:  88,
				FindingCounts: models.SeverityCounts{Critical: 1},
			},
			LatestSnapshot: &models.Snapshot{
				ID: "snap_real",
				Facts: models.SnapshotFacts{
					CollectorReports: map[string]models.CollectorReport{
						"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
					},
				},
			},
		}
	})
	enrollSSHClearEnv(t, "VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_AGENT_TLS_MIN_VERSION")
	var out, errOut bytes.Buffer
	app := newApp(&out, &errOut)
	app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	app.sleep = func(time.Duration) {}
	code := app.run([]string{"enroll", "approve", "PAIR-CONS", "--wait", "--url", hub.server.URL, "--key", "vfk_app_key"})
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
	}
	text := out.String()
	if !strings.Contains(text, "Host ID:   hst_real") {
		t.Fatalf("approve --wait did not resolve consumed pairing host:\n%s", text)
	}
	if strings.Contains(text, "hst_prefix") {
		t.Fatalf("approve --wait used prefix-matched host:\n%s", text)
	}
	if !strings.Contains(text, "Initial scan: posture 88/100") {
		t.Fatalf("approve --wait missing risk brief:\n%s", text)
	}
	requests := hub.requestSnapshot()
	if !containsEnrollSSHString(requests, "GET /api/v1/pairings") || !containsEnrollSSHString(requests, "GET /api/v1/hosts/hst_real") {
		t.Fatalf("unexpected requests: %v", requests)
	}
}

func TestEnrollSSHRejectsHubMismatchBeforeStaging(t *testing.T) {
	t.Parallel()
	hub := newEnrollSSHTestServer(t, nil)
	for _, tc := range []struct {
		name  string
		probe string
		want  string
	}{
		{
			name:  "different hub url",
			probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=edge-1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_SERVER_URL=https://other-hub.example.com\nVF_AGENT_CONFIG=1\n",
			want:  "already enrolled with https://other-hub.example.com",
		},
		{
			name:  "missing agent config or server_url",
			probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=edge-1\nVF_AGENT_BINARY=1\nVF_AGENT_BINARY_TLS_MIN=1\nVF_AGENT_TOKEN=1\nVF_AGENT_CONFIG=1\n",
			want:  "server_url could not be verified",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runner := &enrollSSHMockRunner{probe: tc.probe}
			res := enrollSSHHost(context.Background(), enrollSSHOptions{
				ServerURL: "https://hub.example.com",
				NoWait:    true,
			}, "ops@edge-1", enrollSSHDeps{
				Runner: runner,
				Sleep:  func(time.Duration) {},
			}, hub.client(), io.Discard, io.Discard)
			if res.State != "failed" || !strings.Contains(res.Error, tc.want) {
				t.Fatalf("expected error containing %q, got %+v", tc.want, res)
			}
			if len(runner.scpFiles) != 0 || res.Installed {
				t.Fatalf("expected no staging/install, scpFiles=%d installed=%t", len(runner.scpFiles), res.Installed)
			}
		})
	}
}

func TestEnrollSSHRejectsFreshHostMissingCredentialsBeforeStaging(t *testing.T) {
	t.Parallel()
	hub := newEnrollSSHTestServer(t, nil)
	runner := &enrollSSHMockRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=edge-1\nVF_AGENT_BINARY=0\nVF_AGENT_BINARY_TLS_MIN=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=0\n",
	}
	unauthClient := newHubClient("https://hub.example.com", "", hub.server.Client())
	res := enrollSSHHost(context.Background(), enrollSSHOptions{
		ServerURL: "https://hub.example.com",
		NoWait:    true,
	}, "ops@edge-1", enrollSSHDeps{
		Runner: runner,
		Sleep:  func(time.Duration) {},
	}, unauthClient, io.Discard, io.Discard)
	if res.State != "failed" || !strings.Contains(res.Error, "credentials") {
		t.Fatalf("expected missing credentials error, got %+v", res)
	}
	if len(runner.scpFiles) != 0 || res.Installed {
		t.Fatalf("expected no staging/install without credentials, scpFiles=%d installed=%t", len(runner.scpFiles), res.Installed)
	}
}

func TestWaitForHostSnapshotPreservesBriefOnEnrichmentTimeout(t *testing.T) {
	t.Parallel()
	var attackPathsCalled atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/warmup":
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/hosts/hst_1":
			_ = json.NewEncoder(w).Encode(HostDetailResponse{
				Host: models.Host{
					ID:               "hst_1",
					Hostname:         "edge-1",
					Status:           models.HostStatusOnline,
					LatestSnapshotID: "snp_1",
					PostureScore:     84,
					FindingCounts:    models.SeverityCounts{High: 1},
				},
				LatestSnapshot: &models.Snapshot{
					ID: "snp_1",
					Facts: models.SnapshotFacts{
						CollectorReports: map[string]models.CollectorReport{
							"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
						},
					},
				},
				Findings: []models.Finding{{
					ID: "f1", Status: models.FindingStatusOpen, Severity: models.SeverityHigh, Title: "Exposed SSH password auth",
				}},
			})
		case "/api/v1/findings":
			<-r.Context().Done()
		case "/api/v1/attack-paths":
			attackPathsCalled.Add(1)
			_ = json.NewEncoder(w).Encode(models.AttackPathsResponse{})
		}
	}))
	defer srv.Close()

	if resp, err := srv.Client().Get(srv.URL + "/warmup"); err != nil {
		t.Fatalf("warmup TLS connection: %v", err)
	} else {
		_ = resp.Body.Close()
	}

	client := newHubClient(srv.URL, "vfk_test", srv.Client())
	observed, status, hostID, brief := waitForHostSnapshotAndBrief(context.Background(), client, "hst_1", nil, 250*time.Millisecond, nil)
	if !observed || status != "observed" || hostID != "hst_1" {
		t.Fatalf("unexpected wait result: observed=%t status=%q hostID=%q", observed, status, hostID)
	}
	if brief == nil || brief.PostureScore != 84 || len(brief.TopRisks) != 1 || brief.TopRisks[0].Title != "Exposed SSH password auth" {
		t.Fatalf("expected detail brief preserved on enrichment timeout, got %+v", brief)
	}
	if attackPathsCalled.Load() != 0 {
		t.Fatalf("expected attack-paths skipped after context timeout, got %d calls", attackPathsCalled.Load())
	}
}

func TestEnrollSSHTagNamedAgentTLSMinVersionDoesNotFail(t *testing.T) {
	enrollSSHClearEnv(t, "VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_AGENT_TLS_MIN_VERSION")
	var out, errOut bytes.Buffer
	app := newApp(&out, &errOut)
	app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	code := app.run([]string{"enroll", "ssh", "--url", "https://hub.example.com", "--tag", "agent-tls-min-version=1.3", "--dry-run", "ops@web-1"})
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "agent-tls-min-version=1.3") {
		t.Fatalf("dry-run plan missing tag:\n%s", out.String())
	}
}

func enrollTestSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

func writeECDSATestFixture(t *testing.T, payload []byte, sums string, sig []byte) string {
	t.Helper()
	dir := t.TempDir()
	if sums != "" {
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if payload != nil {
		if err := os.WriteFile(filepath.Join(dir, "vulnfrog-agent-linux-amd64"), payload, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if sig != nil {
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), sig, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runECDSATestScript(t *testing.T, script, hubDir, releaseDir string, env map[string]string) (string, string, string, string, error) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	root := t.TempDir()
	mockBin := filepath.Join(root, "mockbin")
	if err := os.MkdirAll(mockBin, 0o755); err != nil {
		t.Fatal(err)
	}
	enrollSSHWriteExecutable(t, filepath.Join(mockBin, "sudo"), "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then shift; fi\nexec \"$@\"\n")
	enrollSSHWriteExecutable(t, filepath.Join(mockBin, "chown"), "#!/bin/sh\nexit 0\n")
	enrollSSHWriteExecutable(t, filepath.Join(mockBin, "install"), `#!/bin/sh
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
`)
	enrollSSHWriteExecutable(t, filepath.Join(mockBin, "stat"), `#!/bin/sh
target=""
for arg in "$@"; do target="$arg"; done
if [ -n "${PUB_STAT_ANCESTOR:-}" ] && [ -d "$target" ]; then printf '%s\n' "$PUB_STAT_ANCESTOR"; exit 0; fi
printf '%s\n' "${PUB_STAT:-}"
`)
	enrollSSHWriteExecutable(t, filepath.Join(mockBin, "cosign"), "#!/bin/sh\nif [ -n \"${COSIGN_LOG:-}\" ]; then printf '%s\\n' \"$*\" >> \"$COSIGN_LOG\"; fi\nexit 0\n")
	enrollSSHWriteExecutable(t, filepath.Join(mockBin, "curl"), `#!/bin/sh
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
if [ -n "${CURL_LOG:-}" ]; then printf '%s\n' "$url" >> "$CURL_LOG"; fi
case "$url" in
  */agent/*) src="$HUB_DIR/${url##*/}" ;;
  *) src="$RELEASE_DIR/${url##*/}" ;;
esac
if [ -z "$out" ] || [ ! -f "$src" ]; then exit 22; fi
exec cp "$src" "$out"
`)
	target := filepath.Join(root, "vulnfrog-agent")
	cosignLogPath := filepath.Join(root, "cosign.log")
	curlLogPath := filepath.Join(root, "curl.log")
	runScript := strings.ReplaceAll(script, "/var/lib/vulnfrog-agent-upgrade", filepath.Join(root, "upgrade-state"))
	cmd := exec.Command("sh", "-c", runScript)
	cmd.Env = []string{
		"PATH=" + mockBin + ":" + os.Getenv("PATH"),
		"HUB_DIR=" + hubDir,
		"RELEASE_DIR=" + releaseDir,
		"CURL_LOG=" + curlLogPath,
		"COSIGN_LOG=" + cosignLogPath,
		"VULNFROG_AGENT_INSTALL_PATH=" + target,
	}
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	out, runErr := cmd.CombinedOutput()
	cosignLog, _ := os.ReadFile(cosignLogPath)
	curlLog, _ := os.ReadFile(curlLogPath)
	return string(out), target, string(cosignLog), string(curlLog), runErr
}

func TestEnrollSSHECDSABinaryInstallScriptContract(t *testing.T) {
	t.Parallel()
	pinPEM, _ := testECDSAKeyPEM(t, elliptic.P256())
	script := renderAgentBinaryInstallScriptWithPolicy("amd64", "https://hub.example.com", true, pinPEM)
	for _, want := range []string{
		"verify_ecdsa",
		"openssl pkey -pubin",
		"Public-Key: (256 bit)",
		"ASN1 OID: prime256v1",
		"NIST CURVE: P-256",
		`test ! -L "$cur"`,
		"stat -c '%u %a'",
		"$((0$pub_mode & 0022))",
		"wc -c",
		"-gt 16384",
		`cp "$src" "$dir/release.pub"`,
		`chmod 0600 "$dir/release.pub"`,
		"base64 -d",
		"openssl dgst -sha256 -verify",
		"lock_dir=/var/lib/vulnfrog-agent-upgrade",
		"lock_file=/var/lib/vulnfrog-agent-upgrade/upgrade.lock",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("ECDSA install script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "VULNFROG_AGENT_UPGRADE_STATE_DIR") || strings.Contains(script, "cosign") {
		t.Fatalf("ECDSA install script contains forbidden override or cosign path:\n%s", script)
	}
}

func TestEnrollSSHECDSABinaryInstallExecution(t *testing.T) {
	t.Parallel()
	keyPEM, key := testECDSAKeyPEM(t, elliptic.P256())
	script := renderAgentBinaryInstallScriptWithPolicy("amd64", "https://hub.example.com", true, keyPEM)
	payload := []byte("ecdsa-agent-binary")
	sums := enrollTestSHA256(payload) + "  vulnfrog-agent-linux-amd64\n"
	sig := testSignReleaseSums(t, key, []byte(sums))

	t.Run("inline key raw DER hub install", func(t *testing.T) {
		t.Parallel()
		hubDir := writeECDSATestFixture(t, payload, sums, sig)
		releaseDir := t.TempDir()
		out, target, cosignLog, curlLog, err := runECDSATestScript(t, script, hubDir, releaseDir, nil)
		if err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || !bytes.Equal(got, payload) {
			t.Fatalf("installed payload = %q, %v", got, readErr)
		}
		if cosignLog != "" {
			t.Fatalf("ECDSA install invoked cosign: %s", cosignLog)
		}
		if strings.Contains(curlLog, "releases/latest/download") || !strings.Contains(curlLog, "/agent/SHA256SUMS.sig") {
			t.Fatalf("unexpected curl log:\n%s", curlLog)
		}
	})

	t.Run("inline key base64 signature succeeds", func(t *testing.T) {
		t.Parallel()
		encoded := base64.StdEncoding.EncodeToString(sig) + "\n"
		hubDir := writeECDSATestFixture(t, payload, sums, []byte(encoded))
		out, target, cosignLog, _, err := runECDSATestScript(t, script, hubDir, t.TempDir(), nil)
		if err != nil {
			t.Fatalf("base64 signature install failed: %v\n%s", err, out)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || !bytes.Equal(got, payload) || cosignLog != "" {
			t.Fatalf("base64 install target=%q err=%v cosign=%s", got, readErr, cosignLog)
		}
	})

	t.Run("unsigned hub and release fail without cosign substitution", func(t *testing.T) {
		t.Parallel()
		hubDir := writeECDSATestFixture(t, payload, sums, nil)
		releaseDir := writeECDSATestFixture(t, []byte("release-payload"), enrollTestSHA256([]byte("release-payload"))+"  vulnfrog-agent-linux-amd64\n", nil)
		out, target, cosignLog, _, err := runECDSATestScript(t, script, hubDir, releaseDir, nil)
		if err == nil {
			t.Fatalf("unsigned install succeeded:\n%s", out)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
			t.Fatalf("unsigned install wrote target: %v", statErr)
		}
		if cosignLog != "" {
			t.Fatalf("unsigned ECDSA install substituted cosign: %s", cosignLog)
		}
	})

	t.Run("bad signature fails", func(t *testing.T) {
		t.Parallel()
		_, otherKey := testECDSAKeyPEM(t, elliptic.P256())
		badSig := testSignReleaseSums(t, otherKey, []byte(sums))
		hubDir := writeECDSATestFixture(t, payload, sums, badSig)
		out, target, cosignLog, _, err := runECDSATestScript(t, script, hubDir, t.TempDir(), nil)
		if err == nil {
			t.Fatalf("bad signature install succeeded:\n%s", out)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) || cosignLog != "" {
			t.Fatalf("bad signature target stat=%v cosign=%s", statErr, cosignLog)
		}
	})

	t.Run("release fallback uses raw DER signature", func(t *testing.T) {
		t.Parallel()
		releasePayload := []byte("release-ecdsa-payload")
		releaseSums := enrollTestSHA256(releasePayload) + "  vulnfrog-agent-linux-amd64\n"
		releaseDir := writeECDSATestFixture(t, releasePayload, releaseSums, testSignReleaseSums(t, key, []byte(releaseSums)))
		out, target, cosignLog, curlLog, err := runECDSATestScript(t, script, t.TempDir(), releaseDir, nil)
		if err != nil {
			t.Fatalf("release fallback failed: %v\n%s", err, out)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || !bytes.Equal(got, releasePayload) || cosignLog != "" {
			t.Fatalf("release fallback target=%q err=%v cosign=%s", got, readErr, cosignLog)
		}
		if !strings.Contains(curlLog, "releases/latest/download/SHA256SUMS.sig") {
			t.Fatalf("release fallback curl log:\n%s", curlLog)
		}
	})

	t.Run("duplicate checksum entry rejected", func(t *testing.T) {
		t.Parallel()
		dupSums := sums + sums
		hubDir := writeECDSATestFixture(t, payload, dupSums, testSignReleaseSums(t, key, []byte(dupSums)))
		releaseDir := writeECDSATestFixture(t, payload, dupSums, testSignReleaseSums(t, key, []byte(dupSums)))
		out, target, _, _, err := runECDSATestScript(t, script, hubDir, releaseDir, nil)
		if err == nil {
			t.Fatalf("duplicate checksum install succeeded:\n%s", out)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
			t.Fatalf("duplicate checksum wrote target")
		}
	})

	t.Run("extra star marker rejected", func(t *testing.T) {
		t.Parallel()
		starSums := enrollTestSHA256(payload) + "  **vulnfrog-agent-linux-amd64\n"
		hubDir := writeECDSATestFixture(t, payload, starSums, testSignReleaseSums(t, key, []byte(starSums)))
		releaseDir := writeECDSATestFixture(t, payload, starSums, testSignReleaseSums(t, key, []byte(starSums)))
		out, target, _, _, err := runECDSATestScript(t, script, hubDir, releaseDir, nil)
		if err == nil {
			t.Fatalf("extra star checksum install succeeded:\n%s", out)
		}
		if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
			t.Fatalf("extra star checksum wrote target")
		}
	})

	t.Run("RSA, Ed25519, and P-384 keys rejected", func(t *testing.T) {
		t.Parallel()
		p384PEM, _ := testECDSAKeyPEM(t, elliptic.P384())
		for name, pemText := range map[string]string{"RSA": testRSAPubKeyPEM(t), "Ed25519": testEd25519PubKeyPEM(t), "P-384": p384PEM} {
			name, pemText := name, pemText
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				badScript := renderAgentBinaryInstallScriptWithPolicy("amd64", "https://hub.example.com", true, pemText)
				out, target, cosignLog, _, err := runECDSATestScript(t, badScript, writeECDSATestFixture(t, payload, sums, sig), t.TempDir(), nil)
				if err == nil {
					t.Fatalf("%s key install succeeded:\n%s", name, out)
				}
				if _, statErr := os.Stat(target); !os.IsNotExist(statErr) || cosignLog != "" {
					t.Fatalf("%s key target stat=%v cosign=%s", name, statErr, cosignLog)
				}
			})
		}
	})

	t.Run("path key validation", func(t *testing.T) {
		t.Parallel()
		keyPath := filepath.Join(t.TempDir(), "release.pub")
		if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		pathScript := renderAgentBinaryInstallScriptWithPolicy("amd64", "https://hub.example.com", true, keyPath)
		hubDir := writeECDSATestFixture(t, payload, sums, sig)

		out, target, cosignLog, _, err := runECDSATestScript(t, pathScript, hubDir, t.TempDir(), map[string]string{"PUB_STAT": "0 644"})
		if err != nil {
			t.Fatalf("valid path key install failed: %v\n%s", err, out)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil || !bytes.Equal(got, payload) || cosignLog != "" {
			t.Fatalf("path key target=%q err=%v cosign=%s", got, readErr, cosignLog)
		}

		for name, tc := range map[string]struct {
			stat string
			path string
		}{
			"non-root owner": {"1000 644", keyPath},
			"group writable": {"0 664", keyPath},
			"world writable": {"0 646", keyPath},
		} {
			name, tc := name, tc
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				out, target, _, _, err := runECDSATestScript(t, pathScript, hubDir, t.TempDir(), map[string]string{"PUB_STAT": tc.stat})
				if err == nil {
					t.Fatalf("%s path key install succeeded:\n%s", name, out)
				}
				if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
					t.Fatalf("%s path key wrote target", name)
				}
			})
		}

		t.Run("file symlink rejected", func(t *testing.T) {
			t.Parallel()
			linkPath := filepath.Join(t.TempDir(), "release-link.pub")
			if err := os.Symlink(keyPath, linkPath); err != nil {
				t.Fatal(err)
			}
			linkScript := renderAgentBinaryInstallScriptWithPolicy("amd64", "https://hub.example.com", true, linkPath)
			out, target, _, _, err := runECDSATestScript(t, linkScript, hubDir, t.TempDir(), map[string]string{"PUB_STAT": "0 644"})
			if err == nil || !strings.Contains(out, "symlink") {
				t.Fatalf("symlink file key result err=%v out=%s", err, out)
			}
			if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
				t.Fatalf("symlink file key wrote target")
			}
		})

		t.Run("ancestor directory symlink rejected", func(t *testing.T) {
			t.Parallel()
			realDir := t.TempDir()
			realKey := filepath.Join(realDir, "release.pub")
			if err := os.WriteFile(realKey, []byte(keyPEM), 0o600); err != nil {
				t.Fatal(err)
			}
			linkParent := filepath.Join(t.TempDir(), "linked")
			if err := os.Symlink(realDir, linkParent); err != nil {
				t.Fatal(err)
			}
			linkScript := renderAgentBinaryInstallScriptWithPolicy("amd64", "https://hub.example.com", true, filepath.Join(linkParent, "release.pub"))
			out, target, _, _, err := runECDSATestScript(t, linkScript, hubDir, t.TempDir(), map[string]string{"PUB_STAT": "0 644"})
			if err == nil || !strings.Contains(out, "symlink") {
				t.Fatalf("symlink ancestor key result err=%v out=%s", err, out)
			}
			if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
				t.Fatalf("symlink ancestor key wrote target")
			}
		})

		t.Run("ancestor directory ownership and mode rejected", func(t *testing.T) {
			t.Parallel()
			for name, stat := range map[string]string{
				"non-root ancestor":       "1000 755",
				"group writable ancestor": "0 775",
				"world writable ancestor": "0 757",
			} {
				name, stat := name, stat
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					out, target, _, _, err := runECDSATestScript(t, pathScript, hubDir, t.TempDir(), map[string]string{"PUB_STAT": "0 644", "PUB_STAT_ANCESTOR": stat})
					if err == nil || !strings.Contains(out, "path component") {
						t.Fatalf("%s key result err=%v out=%s", name, err, out)
					}
					if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
						t.Fatalf("%s key wrote target", name)
					}
				})
			}
		})

		t.Run("oversized key rejected", func(t *testing.T) {
			t.Parallel()
			bigPath := filepath.Join(t.TempDir(), "big.pub")
			if err := os.WriteFile(bigPath, bytes.Repeat([]byte("A"), 16385), 0o600); err != nil {
				t.Fatal(err)
			}
			bigScript := renderAgentBinaryInstallScriptWithPolicy("amd64", "https://hub.example.com", true, bigPath)
			out, target, _, _, err := runECDSATestScript(t, bigScript, hubDir, t.TempDir(), map[string]string{"PUB_STAT": "0 644"})
			if err == nil || !strings.Contains(out, "16384") {
				t.Fatalf("oversized key result err=%v out=%s", err, out)
			}
			if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
				t.Fatalf("oversized key wrote target")
			}
		})
	})
}

func TestEnrollSSHConfigExistenceProbeFailureFailsClosed(t *testing.T) {
	t.Parallel()
	runner := &enrollSSHMockRunner{
		probe: "VF_OS=Linux\nVF_ARCH=amd64\nVF_HOSTNAME=web-1\nVF_AGENT_BINARY=0\nVF_AGENT_BINARY_TLS_MIN=0\nVF_AGENT_TOKEN=0\nVF_AGENT_CONFIG=err\n",
	}
	hub := newEnrollSSHTestServer(t, nil)
	opts := enrollSSHOptions{Targets: []string{"root@web-1"}, ServerURL: "https://hub.example.com", NoWait: true, provisionBound: true}
	deps := enrollSSHDeps{Runner: runner, Sleep: func(time.Duration) {}, Random: bytes.NewReader(make([]byte, 64))}
	res := enrollSSHHost(context.Background(), opts, "root@web-1", deps, hub.client(), io.Discard, io.Discard)
	want := "cannot verify whether /etc/vulnfrog/agent.yaml exists on remote host (check sudo permissions)"
	if res.State != "failed" || !strings.Contains(res.Error, want) {
		t.Fatalf("config probe failure result = %+v, want error %q", res, want)
	}
	if len(runner.scpFiles) != 0 || len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("config probe failure mutated host: scp=%v stdin=%d", runner.scpFiles, len(runner.stdinSnapshot()))
	}
	if enrollSSHFindCall(runner.callsSnapshot(), "ssh", "VULNFROG_AGENT_INSTALL") >= 0 {
		t.Fatalf("config probe failure installed binary")
	}
}

func TestEnrollSSHRemoteEnvUpgradePubKeyFailsClosedWithoutWorkstationExpansion(t *testing.T) {
	t.Setenv("VULNFROG_TEST_PUB", "/tmp/leaked-workstation-key")
	existing := provisionExistingAgentYAML + "upgrade_pubkey: \"${VULNFROG_TEST_PUB}\"\n"
	runner := newProvisionAgentRunner(existing)
	opts := enrollSSHOptions{Targets: []string{"root@web-1"}, ServerURL: "https://hub.example.com", Upgrade: true, NoWait: true, provisionBound: true}
	res := runProvisionEnrollHost(t, opts, runner)
	if res.State != "failed" || !strings.Contains(res.Error, "environment variable expansion") {
		t.Fatalf("remote env upgrade_pubkey result = %+v", res)
	}
	if strings.Contains(res.Error, "leaked-workstation-key") {
		t.Fatalf("remote env upgrade_pubkey error leaked workstation value: %s", res.Error)
	}
	if len(runner.scpFiles) != 0 || len(runner.stdinSnapshot()) != 0 {
		t.Fatalf("remote env upgrade_pubkey mutated host: scp=%v stdin=%d", runner.scpFiles, len(runner.stdinSnapshot()))
	}
	if deployFindText(runner.snapshot(), "VULNFROG_AGENT_INSTALL") >= 0 {
		t.Fatalf("remote env upgrade_pubkey installed binary")
	}
}

func TestAgentInstallScriptLocksUnitAndSensorMutations(t *testing.T) {
	t.Parallel()
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cases := []struct {
		name string
		spec agentInstallSpec
	}{
		{
			name: "missing unit repair with SkipConfig",
			spec: agentInstallSpec{
				SkipConfig:           true,
				SkipUnit:             false,
				TimerAction:          timerPreserve,
				ExpectedConfigSHA256: digest,
			},
		},
		{
			name: "sensor drop-in update with SkipConfig and SkipUnit",
			spec: agentInstallSpec{
				SkipConfig:           true,
				SkipUnit:             true,
				TimerAction:          timerPreserve,
				ManageSensors:        true,
				SkipSensors:          false,
				EBPFEnabled:          true,
				ExpectedConfigSHA256: digest,
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			script := agentInstallScript("/tmp/vf-stage", tc.spec)
			for _, want := range []string{"flock -x /var/lib/vulnfrog-agent-upgrade/upgrade.lock", digest, "VULNFROG_AGENT_STAGE_LOCK"} {
				if !strings.Contains(script, want) {
					t.Fatalf("script missing %q:\n%s", want, script)
				}
			}
			for _, sh := range []string{"sh", "bash"} {
				cmd := exec.Command(sh, "-n")
				cmd.Stdin = strings.NewReader(script)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s -n failed: %v\n%s", sh, err, out)
				}
			}
		})
	}
}
