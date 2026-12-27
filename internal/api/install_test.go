package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const testInstallAgentName = "vulnfrog-agent-linux-amd64"

type installHarness struct {
	t               *testing.T
	root            string
	configDir       string
	configFile      string
	stateDir        string
	tokenFile       string
	binPath         string
	unitPath        string
	upgradeUnit     string
	upgradeTimer    string
	upgradeStateDir string
	dropinDir       string
	sensorsUnit     string
	shimDir         string
	toolDir         string
	tmpDir          string
	scriptPath      string
}

func renderInstallScript(t *testing.T) string {
	t.Helper()
	server := NewServer(Options{
		BaseURL:          "https://hub.example.com/",
		AgentDownloadURL: "https://dl.example.com/vulnfrog/",
		DisableRateLimit: true,
	})
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/install.sh")
	if err != nil {
		t.Fatalf("install request: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read install script: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("install status = %d, want 200", resp.StatusCode)
	}
	return string(body)
}

func shQuoteTest(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func newInstallHarness(t *testing.T) *installHarness {
	t.Helper()
	root := t.TempDir()
	h := &installHarness{
		t:               t,
		root:            root,
		configDir:       filepath.Join(root, "config"),
		stateDir:        filepath.Join(root, "state"),
		binPath:         filepath.Join(root, "bin", "vulnfrog-agent"),
		unitPath:        filepath.Join(root, "systemd", "vulnfrog-agent.service"),
		upgradeUnit:     filepath.Join(root, "systemd", "vulnfrog-agent-upgrade.service"),
		upgradeTimer:    filepath.Join(root, "systemd", "vulnfrog-agent-upgrade.timer"),
		upgradeStateDir: filepath.Join(root, "upgrade-state"),
		dropinDir:       filepath.Join(root, "systemd", "vulnfrog-agent.service.d"),
		shimDir:         filepath.Join(root, "shim"),
		toolDir:         filepath.Join(root, "tools"),
		tmpDir:          filepath.Join(root, "tmp"),
	}
	h.configFile = filepath.Join(h.configDir, "agent.yaml")
	h.tokenFile = filepath.Join(h.stateDir, "agent.token")
	h.sensorsUnit = filepath.Join(h.dropinDir, "sensors.conf")
	for _, dir := range []string{filepath.Join(root, "bin"), filepath.Join(root, "systemd"), h.shimDir, h.toolDir, h.tmpDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	writeTestExec(t, filepath.Join(h.shimDir, "id"), "#!/bin/sh\nif [ \"${1:-}\" = \"-u\" ]; then echo 0; exit 0; fi\necho 0\n")
	writeTestExec(t, filepath.Join(h.shimDir, "uname"), "#!/bin/sh\ncase \"${1:-}\" in -m) echo x86_64 ;; *) echo Linux ;; esac\n")
	writeTestExec(t, filepath.Join(h.shimDir, "systemctl"), "#!/bin/sh\ncase \"${1:-}\" in is-active) exit 1 ;; *) exit 0 ;; esac\n")
	populateToolDir(t, h.toolDir)

	script := renderInstallScript(t)
	repls := [][2]string{
		{"SENSORS_UNIT=/etc/systemd/system/vulnfrog-agent.service.d/sensors.conf", "SENSORS_UNIT=" + shQuoteTest(h.sensorsUnit)},
		{"DROPIN_DIR=/etc/systemd/system/vulnfrog-agent.service.d", "DROPIN_DIR=" + shQuoteTest(h.dropinDir)},
		{"UPGRADE_UNIT=/etc/systemd/system/vulnfrog-agent-upgrade.service", "UPGRADE_UNIT=" + shQuoteTest(h.upgradeUnit)},
		{"UPGRADE_TIMER=/etc/systemd/system/vulnfrog-agent-upgrade.timer", "UPGRADE_TIMER=" + shQuoteTest(h.upgradeTimer)},
		{"UPGRADE_STATE_DIR=/var/lib/vulnfrog-agent-upgrade", "UPGRADE_STATE_DIR=" + shQuoteTest(h.upgradeStateDir)},
		{"UNIT=/etc/systemd/system/vulnfrog-agent.service", "UNIT=" + shQuoteTest(h.unitPath)},
		{"CONFIG_FILE=/etc/vulnfrog/agent.yaml", "CONFIG_FILE=" + shQuoteTest(h.configFile)},
		{"CONFIG_DIR=/etc/vulnfrog", "CONFIG_DIR=" + shQuoteTest(h.configDir)},
		{"TOKEN_FILE=/var/lib/vulnfrog-agent/agent.token", "TOKEN_FILE=" + shQuoteTest(h.tokenFile)},
		{"STATE_DIR=/var/lib/vulnfrog-agent", "STATE_DIR=" + shQuoteTest(h.stateDir)},
		{"BIN=/usr/local/bin/vulnfrog-agent", "BIN=" + shQuoteTest(h.binPath)},
	}
	for _, repl := range repls {
		if !strings.Contains(script, repl[0]) {
			t.Fatalf("install script missing path assignment %q", repl[0])
		}
		script = strings.ReplaceAll(script, repl[0], repl[1])
	}
	h.scriptPath = filepath.Join(root, "install.sh")
	if err := os.WriteFile(h.scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write install script: %v", err)
	}
	return h
}

func writeTestExec(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func populateToolDir(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{
		"awk", "base64", "cat", "chmod", "cmp", "cp", "dirname", "flock", "grep", "head", "install",
		"mkdir", "mktemp", "mv", "rm", "sed", "sh", "sha256sum", "shasum", "sleep", "timeout", "tr", "uname", "wc",
	} {
		target, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		_ = os.Symlink(target, filepath.Join(dir, name))
	}
}

func (h *installHarness) precreateToken() {
	h.t.Helper()
	if err := os.MkdirAll(h.stateDir, 0o750); err != nil {
		h.t.Fatalf("mkdir state: %v", err)
	}
	if err := os.WriteFile(h.tokenFile, []byte("test-token\n"), 0o600); err != nil {
		h.t.Fatalf("write token: %v", err)
	}
}

func (h *installHarness) normalPath() string {
	return h.shimDir + string(os.PathListSeparator) + os.Getenv("PATH")
}

func (h *installHarness) restrictedPath() string {
	return h.shimDir + string(os.PathListSeparator) + h.toolDir
}

func (h *installHarness) environment(path, caFile string, extra []string) []string {
	var env []string
	for _, kv := range os.Environ() {
		key := strings.SplitN(kv, "=", 2)[0]
		switch key {
		case "PATH", "HOME", "TMPDIR", "CURL_CA_BUNDLE", "VULNFROG_WORKSPACE", "VULNFROG_ENROLL_TOKEN", "VULNFROG_ENROLLMENT_TOKEN":
			continue
		}
		env = append(env, kv)
	}
	if path == "" {
		path = h.normalPath()
	}
	env = append(env, "PATH="+path, "HOME="+h.root, "TMPDIR="+h.tmpDir)
	if caFile != "" {
		env = append(env, "CURL_CA_BUNDLE="+caFile)
	}
	env = append(env, extra...)
	return env
}

func (h *installHarness) run(args []string, path, caFile string, extraEnv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{h.scriptPath}, args...)...)
	cmd.Dir = h.root
	cmd.Env = h.environment(path, caFile, extraEnv)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		h.t.Fatalf("install script timed out\n%s", out)
	}
	return string(out), err
}

func newTestTLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func writeTLSCert(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	der := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatalf("write ca cert: %v", err)
	}
	return path
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func installChecksums(data []byte) string {
	return fmt.Sprintf("%s  %s\n", sha256Hex(data), testInstallAgentName)
}

func installChecksumsFor(t *testing.T, data []byte, name string) string {
	t.Helper()
	return fmt.Sprintf("%s  %s\n", sha256Hex(data), name)
}

func newCLIInstallDirs(t *testing.T) (root, shimDir, toolDir string) {
	t.Helper()
	root = t.TempDir()
	shimDir = filepath.Join(root, "shim")
	toolDir = filepath.Join(root, "tools")
	for _, dir := range []string{shimDir, toolDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	populateToolDir(t, toolDir)
	return root, shimDir, toolDir
}

func writeCLIUnameshim(t *testing.T, dir string) {
	t.Helper()
	writeTestExec(t, filepath.Join(dir, "uname"), "#!/bin/sh\ncase \"${1:-}\" in -s) echo Linux ;; -m) echo x86_64 ;; *) echo Linux ;; esac\n")
}

func runCLIInstall(t *testing.T, root, shimDir, toolDir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("/bin/sh", append([]string{filepath.Join("..", "..", "scripts", "install.sh")}, args...)...)
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "TMPDIR=") {
			continue
		}
		env = append(env, kv)
	}
	path := shimDir + string(os.PathListSeparator) + toolDir
	env = append(env, "PATH="+path, "HOME="+root, "TMPDIR="+root)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func assertInstallFailed(t *testing.T, out string, err error, binPath string, wantSubstr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected install failure, got success:\n%s", out)
	}
	if wantSubstr != "" && !strings.Contains(out, wantSubstr) {
		t.Fatalf("install output missing %q:\n%s", wantSubstr, out)
	}
	if _, statErr := os.Stat(binPath); statErr == nil {
		t.Fatalf("binary was installed despite failure:\n%s", out)
	}
}

func TestInstallScriptDefaultHardening(t *testing.T) {
	t.Parallel()
	script := renderInstallScript(t)
	scriptPath := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}
	if out, err := exec.Command("/bin/sh", "-n", scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("rendered install script failed sh -n: %v\n%s", err, out)
	}
	for _, want := range []string{
		"--proto '=https'",
		"--proto-redir '=https'",
		"--https-only",
		"--max-redirect",
		"refusing protocol-downgrading redirect",
		"has_unsafe_chars",
		"validate_http_url",
		"--workspace",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("install script missing hardening token %q", want)
		}
	}
}

func TestInstallScriptRejectsPlaintextHTTPMirrors(t *testing.T) {
	t.Parallel()
	good := []byte("#!/bin/sh\necho agent\n")
	sum := sha256Hex(good)

	t.Run("download-url http without sha256", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/SHA256SUMS" {
				fmt.Fprint(w, installChecksums(good))
				return
			}
			w.Write(good)
		}))
		defer httpSrv.Close()
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--server", httpSrv.URL}, "", "")
		assertInstallFailed(t, out, err, h.binPath, "must use https://")
	})

	t.Run("download-url http with skip-checksum without sha256", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(good)
		}))
		defer httpSrv.Close()
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--skip-checksum"}, "", "")
		assertInstallFailed(t, out, err, h.binPath, "--download-url must use https://")
	})

	t.Run("checksums-url http rejected with and without sha256", func(t *testing.T) {
		t.Parallel()
		for _, withSHA := range []bool{false, true} {
			h := newInstallHarness(t)
			h.precreateToken()
			args := []string{"--checksums-url", "http://mirror.test/SHA256SUMS"}
			if withSHA {
				args = append(args, "--download-url", "https://dl.example.com", "--sha256", sum)
			}
			out, err := h.run(args, "", "")
			assertInstallFailed(t, out, err, h.binPath, "--checksums-url must use https://")
		}
	})

	t.Run("non-http schemes rejected even with sha256", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"file:///etc/passwd", "ftp://mirror.test/vf", "gopher://mirror.test/vf"} {
			h := newInstallHarness(t)
			h.precreateToken()
			out, err := h.run([]string{"--download-url", bad, "--sha256", sum}, "", "")
			assertInstallFailed(t, out, err, h.binPath, "--download-url must use https://")
		}
	})

	t.Run("missing host rejected", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			url  string
			want string
		}{
			{"https://", "unsupported scheme"},
			{"https:///path", "missing a host"},
			{"http://@host", "missing a host"},
		}
		for _, tc := range cases {
			h := newInstallHarness(t)
			h.precreateToken()
			out, err := h.run([]string{"--download-url", tc.url, "--sha256", sum}, "", "")
			assertInstallFailed(t, out, err, h.binPath, tc.want)
		}
	})
}

func TestInstallScriptRejectsHTTPSDowngradeRedirects(t *testing.T) {
	t.Parallel()
	good := []byte("#!/bin/sh\necho agent\n")
	sum := sha256Hex(good)

	t.Run("binary redirect to http", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(good)
		}))
		defer httpSrv.Close()
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprintf(w, "%s  %s\n", sum, testInstallAgentName)
			case "/" + testInstallAgentName:
				http.Redirect(w, r, httpSrv.URL+"/"+testInstallAgentName, http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, "", caFile)
		assertInstallFailed(t, out, err, h.binPath, "unable to download")
	})

	t.Run("checksums redirect to http", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/SHA256SUMS" {
				fmt.Fprintf(w, "%s  %s\n", sum, testInstallAgentName)
				return
			}
			w.Write(good)
		}))
		defer httpSrv.Close()
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				http.Redirect(w, r, httpSrv.URL+"/SHA256SUMS", http.StatusFound)
			case "/" + testInstallAgentName:
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, "", caFile)
		assertInstallFailed(t, out, err, h.binPath, "unable to download checksums")
	})
}

func TestInstallScriptPinnedHTTPDownloadAndHTTPSFlow(t *testing.T) {
	t.Parallel()
	good := []byte("#!/bin/sh\necho agent\n")
	sum := sha256Hex(good)

	t.Run("http download-url with matching sha256 succeeds", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/"+testInstallAgentName {
				w.Write(good)
				return
			}
			http.NotFound(w, r)
		}))
		defer httpSrv.Close()
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--sha256", sum}, "", "")
		if err != nil {
			t.Fatalf("pinned http install failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("http download-url with wrong sha256 fails closed", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(good)
		}))
		defer httpSrv.Close()
		wrong := sha256Hex([]byte("different"))
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--sha256", wrong}, "", "")
		assertInstallFailed(t, out, err, h.binPath, "checksum mismatch")
	})

	t.Run("https download with valid SHA256SUMS succeeds", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprint(w, installChecksums(good))
			case "/" + testInstallAgentName:
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, "", caFile)
		if err != nil {
			t.Fatalf("https install failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("https download with tampered binary fails closed", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprint(w, installChecksums(good))
			case "/" + testInstallAgentName:
				w.Write([]byte("#!/bin/sh\necho tampered\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, "", caFile)
		assertInstallFailed(t, out, err, h.binPath, "checksum mismatch")
	})
}

func TestInstallScriptCurlPinnedHTTPRedirectHardening(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatalf("curl is required for pinned HTTP redirect tests: %v", err)
	}
	good := []byte("#!/bin/sh\necho curl-agent\n")
	sum := sha256Hex(good)

	t.Run("rejects https upgrade then http downgrade", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		evilHits := 0
		var tlsSrv *httptest.Server
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/" + testInstallAgentName:
				http.Redirect(w, r, tlsSrv.URL+"/hop", http.StatusFound)
			case "/evil":
				evilHits++
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		defer httpSrv.Close()
		tlsSrv = newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hop" {
				http.Redirect(w, r, httpSrv.URL+"/evil", http.StatusFound)
				return
			}
			http.NotFound(w, r)
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--sha256", sum}, "", caFile)
		assertInstallFailed(t, out, err, h.binPath, "")
		if evilHits != 0 {
			t.Fatalf("downgraded target was fetched %d time(s):\n%s", evilHits, out)
		}
	})

	t.Run("follows http upgrade to https", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		var tlsSrv *httptest.Server
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/"+testInstallAgentName {
				http.Redirect(w, r, tlsSrv.URL+"/agent", http.StatusFound)
				return
			}
			http.NotFound(w, r)
		}))
		defer httpSrv.Close()
		tlsSrv = newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agent" {
				w.Write(good)
				return
			}
			http.NotFound(w, r)
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--sha256", sum}, "", caFile)
		if err != nil {
			t.Fatalf("pinned http upgrade to https failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})
}

func TestInstallScriptWgetNormalizesRelativeDotSegments(t *testing.T) {
	t.Parallel()
	t.Run("agent installer wget", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		good := []byte("#!/bin/sh\necho wget-agent\n")
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/dir/abc/bin":
				w.Header().Set("Location", "..")
				w.WriteHeader(http.StatusFound)
			case "/dir/":
				w.Header().Set("Location", "file")
				w.WriteHeader(http.StatusFound)
			case "/dir/file":
				fmt.Fprint(w, installChecksumsFor(t, good, testInstallAgentName))
			case "/download/" + testInstallAgentName:
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--checksums-url", tlsSrv.URL + "/dir/abc/bin", "--download-url", tlsSrv.URL + "/download"}, h.restrictedPath(), caFile)
		if err != nil {
			t.Fatalf("agent installer dot-segment redirect failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("cli installer wget", func(t *testing.T) {
		t.Parallel()
		root, shimDir, toolDir := newCLIInstallDirs(t)
		good := []byte("#!/bin/sh\necho wget-cli\n")
		assetPath := filepath.Join(root, "asset")
		sumsPath := filepath.Join(root, "SHA256SUMS")
		urlsFile := filepath.Join(root, "wget-urls.txt")
		if err := os.WriteFile(assetPath, good, 0o600); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		if err := os.WriteFile(sumsPath, []byte(installChecksumsFor(t, good, "vulnfrog-linux-amd64")), 0o600); err != nil {
			t.Fatalf("write sums: %v", err)
		}
		writeCLIUnameshim(t, shimDir)
		wgetShim := "#!/bin/sh\n" +
			"if [ \"${1:-}\" = \"--help\" ]; then\n" +
			"  printf '%s\\n' 'GNU Wget 1.21 --https-only --max-redirect=NUMBER'\n" +
			"  exit 0\n" +
			"fi\n" +
			"dest=\"\"\nurl=\"\"\nhttps_only=0\nmax_redir=0\n" +
			"while [ $# -gt 0 ]; do\n" +
			"  case \"$1\" in\n" +
			"    -O) dest=$2; shift 2 ;;\n" +
			"    --) url=$2; shift 2 ;;\n" +
			"    --https-only) https_only=1; shift ;;\n" +
			"    --max-redirect=0) max_redir=1; shift ;;\n" +
			"    -q|-S|--max-redirect=*) shift ;;\n" +
			"    *) shift ;;\n" +
			"  esac\n" +
			"done\n" +
			"[ -n \"$dest\" ] && [ -n \"$url\" ] || exit 1\n" +
			"[ \"$https_only\" -eq 1 ] && [ \"$max_redir\" -eq 1 ] || exit 1\n" +
			"printf '%s\\n' \"$url\" >> " + shQuoteTest(urlsFile) + "\n" +
			"case \"$url\" in\n" +
			"  */vulnfrog-linux-amd64)\n" +
			"    printf 'HTTP/1.1 302 Found\\r\\nLocation: https://mirror.invalid/dir/abc/bin\\r\\n\\r\\n' >&2; exit 8 ;;\n" +
			"  https://mirror.invalid/dir/abc/bin)\n" +
			"    printf 'HTTP/1.1 302 Found\\r\\nLocation: ..\\r\\n\\r\\n' >&2; exit 8 ;;\n" +
			"  https://mirror.invalid/dir/)\n" +
			"    printf 'HTTP/1.1 302 Found\\r\\nLocation: file\\r\\n\\r\\n' >&2; exit 8 ;;\n" +
			"  https://mirror.invalid/dir/file)\n" +
			"    cat " + shQuoteTest(assetPath) + " > \"$dest\"; exit 0 ;;\n" +
			"  */SHA256SUMS)\n" +
			"    cat " + shQuoteTest(sumsPath) + " > \"$dest\"; exit 0 ;;\n" +
			"  *)\n" +
			"    echo \"unexpected url: $url\" >&2; exit 1 ;;\n" +
			"esac\n"
		writeTestExec(t, filepath.Join(shimDir, "wget"), wgetShim)
		out, err := runCLIInstall(t, root, shimDir, toolDir, "--version", "0.1.0", "--dir", filepath.Join(root, "install"))
		if err != nil {
			t.Fatalf("scripts/install.sh dot-segment redirect failed: %v\n%s", err, out)
		}
		urlsBytes, err := os.ReadFile(urlsFile)
		if err != nil {
			t.Fatalf("read wget urls: %v", err)
		}
		urls := string(urlsBytes)
		if !strings.Contains(urls, "https://mirror.invalid/dir/file\n") {
			t.Fatalf("relative dot-segment redirect did not resolve to /dir/file:\n%s", urls)
		}
		if strings.Contains(urls, "/dir/abc/file") {
			t.Fatalf("relative dot-segment redirect resolved to /dir/abc/file:\n%s", urls)
		}
		installed, err := os.ReadFile(filepath.Join(root, "install", "vulnfrog"))
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("fragment dot segments are not normalized as path", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		good := []byte("#!/bin/sh\necho frag-ok\n")
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/start":
				w.Header().Set("Location", "/safe/bin#frag/../test")
				w.WriteHeader(http.StatusFound)
			case "/safe/bin":
				fmt.Fprint(w, installChecksumsFor(t, good, testInstallAgentName))
			case "/download/" + testInstallAgentName:
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--checksums-url", tlsSrv.URL + "/start", "--download-url", tlsSrv.URL + "/download"}, h.restrictedPath(), caFile)
		if err != nil {
			t.Fatalf("fragment redirect failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil || string(installed) != string(good) {
			t.Fatalf("installed binary = %q, err = %v", installed, err)
		}
	})
}

func writeBusyboxWget(t *testing.T, dir string) {
	t.Helper()
	writeTestExec(t, filepath.Join(dir, "wget"), "#!/bin/sh\nif [ \"${1:-}\" = \"--help\" ]; then\n  printf '%s\\n' 'BusyBox v1.36.1 multi-call binary.' 'Usage: wget [-cqS] [--spider] [-O FILE] HOST'\n  exit 0\nfi\nexit 1\n")
}

func writeGNUWgetShim(t *testing.T, dir string) {
	t.Helper()
	realCurl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatalf("curl is required for the GNU wget shim test: %v", err)
	}
	shim := "#!/bin/sh\n" +
		"if [ \"${1:-}\" = \"--help\" ]; then\n" +
		"  printf '%s\\n' 'GNU Wget 1.21 --https-only --max-redirect=NUMBER'\n" +
		"  exit 0\n" +
		"fi\n" +
		"dest=\"\"\n" +
		"url=\"\"\n" +
		"https_only=0\n" +
		"max_redir=0\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  case \"$1\" in\n" +
		"    -O) dest=$2; shift 2 ;;\n" +
		"    --) url=$2; shift 2 ;;\n" +
		"    --max-redirect=0) max_redir=1; shift ;;\n" +
		"    --max-redirect=*) shift ;;\n" +
		"    --https-only) https_only=1; shift ;;\n" +
		"    -q|-S) shift ;;\n" +
		"    *) shift ;;\n" +
		"  esac\n" +
		"done\n" +
		"if [ -z \"$dest\" ] || [ -z \"$url\" ]; then exit 1; fi\n" +
		"if [ \"$max_redir\" -ne 1 ]; then echo 'wget shim: missing --max-redirect=0' >&2; exit 1; fi\n" +
		"case \"$url\" in\n" +
		"  https://*)\n" +
		"    if [ \"$https_only\" -ne 1 ]; then echo 'wget shim: missing --https-only' >&2; exit 1; fi\n" +
		"    ;;\n" +
		"  http://*)\n" +
		"    if [ \"$https_only\" -ne 0 ]; then echo 'wget shim: unexpected --https-only for http' >&2; exit 1; fi\n" +
		"    ;;\n" +
		"  *)\n" +
		"    echo 'wget shim: unsupported scheme' >&2; exit 1\n" +
		"    ;;\n" +
		"esac\n" +
		"hdr=$(mktemp)\n" +
		": > \"$hdr\"\n" +
		"if [ \"$dest\" = \"-\" ]; then\n" +
		"  " + shQuoteTest(realCurl) + " -sS -D \"$hdr\" \"$url\" 2>/dev/null\n" +
		"else\n" +
		"  " + shQuoteTest(realCurl) + " -sS -D \"$hdr\" -o \"$dest\" \"$url\" >/dev/null 2>&1\n" +
		"fi\n" +
		"status=$(awk 'tolower($1) ~ /^http\\// { c=$2 } END { print c }' \"$hdr\" | tr -d '\\r')\n" +
		"cat \"$hdr\" >&2\n" +
		"rm -f \"$hdr\"\n" +
		"if [ \"$status\" = \"200\" ]; then exit 0; fi\n" +
		"case \"$status\" in 301|302|303|307|308) exit 8 ;; esac\n" +
		"exit 1\n"
	writeTestExec(t, filepath.Join(dir, "wget"), shim)
}

func TestInstallScriptWgetHardening(t *testing.T) {
	t.Parallel()
	good := []byte("#!/bin/sh\necho agent\n")

	t.Run("busybox wget without https-only fails closed", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeBusyboxWget(t, h.shimDir)
		out, err := h.run([]string{"--download-url", "https://dl.example.com/vulnfrog"}, h.restrictedPath(), "")
		assertInstallFailed(t, out, err, h.binPath, "cannot enforce safe redirect limits (missing --https-only/--max-redirect)")
		if !strings.Contains(out, "--https-only") {
			t.Fatalf("busybox wget failure not actionable:\n%s", out)
		}
	})

	t.Run("gnu wget rejects https-to-http redirect", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		httpHits := 0
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHits++
			w.Write(good)
		}))
		defer httpSrv.Close()
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprint(w, installChecksums(good))
			case "/" + testInstallAgentName:
				http.Redirect(w, r, httpSrv.URL+"/"+testInstallAgentName, http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, h.restrictedPath(), caFile)
		assertInstallFailed(t, out, err, h.binPath, "refusing protocol-downgrading redirect")
		if httpHits != 0 {
			t.Fatalf("http redirect target was fetched %d time(s)", httpHits)
		}
	})

	t.Run("gnu wget follows https-to-https redirect", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprint(w, installChecksums(good))
			case "/" + testInstallAgentName:
				http.Redirect(w, r, "/real/"+testInstallAgentName, http.StatusFound)
			case "/real/" + testInstallAgentName:
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, h.restrictedPath(), caFile)
		if err != nil {
			t.Fatalf("gnu wget https redirect install failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("gnu wget resolves relative redirect against host-only URL", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		var tlsSrv *httptest.Server
		tlsSrv = newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprint(w, installChecksums(good))
			case "/" + testInstallAgentName:
				http.Redirect(w, r, tlsSrv.URL, http.StatusFound)
			case "/":
				w.Header().Set("Location", "agent")
				w.WriteHeader(http.StatusFound)
			case "/agent":
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, h.restrictedPath(), caFile)
		if err != nil {
			t.Fatalf("gnu wget host-only relative redirect failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("gnu wget resolves query-only redirect preserving path", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		var tlsSrv *httptest.Server
		tlsSrv = newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprint(w, installChecksums(good))
			case "/" + testInstallAgentName:
				http.Redirect(w, r, tlsSrv.URL+"/dir/file?old=1", http.StatusFound)
			case "/dir/file":
				switch r.URL.RawQuery {
				case "old=1":
					w.Header().Set("Location", "?token=abc")
					w.WriteHeader(http.StatusFound)
				case "token=abc":
					w.Write(good)
				default:
					http.NotFound(w, r)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, h.restrictedPath(), caFile)
		if err != nil {
			t.Fatalf("gnu wget query-only redirect failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(h.binPath)
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("pinned http wget rejects redirect to unsupported scheme", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/"+testInstallAgentName {
				http.Redirect(w, r, "ftp://evil.invalid/bin", http.StatusFound)
				return
			}
			http.NotFound(w, r)
		}))
		defer httpSrv.Close()
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--sha256", sha256Hex(good)}, h.restrictedPath(), "")
		assertInstallFailed(t, out, err, h.binPath, "refusing redirect to unsupported scheme")
	})

	t.Run("pinned http wget rejects upgrade then downgrade", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		evilHits := 0
		var tlsSrv *httptest.Server
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/" + testInstallAgentName:
				http.Redirect(w, r, tlsSrv.URL+"/hop", http.StatusFound)
			case "/evil":
				evilHits++
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		defer httpSrv.Close()
		tlsSrv = newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hop" {
				http.Redirect(w, r, httpSrv.URL+"/evil", http.StatusFound)
				return
			}
			http.NotFound(w, r)
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", httpSrv.URL, "--sha256", sha256Hex(good)}, h.restrictedPath(), caFile)
		assertInstallFailed(t, out, err, h.binPath, "refusing protocol-downgrading redirect")
		if evilHits != 0 {
			t.Fatalf("downgraded target was fetched %d time(s)", evilHits)
		}
	})

	t.Run("gnu wget without timeout fails closed", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		_ = os.Remove(filepath.Join(h.toolDir, "timeout"))
		out, err := h.run([]string{"--download-url", "https://dl.example.com/vulnfrog"}, h.restrictedPath(), "")
		assertInstallFailed(t, out, err, h.binPath, "requires timeout")
	})

	t.Run("gnu wget bounds streamed response size", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		h.precreateToken()
		writeGNUWgetShim(t, h.shimDir)
		good := []byte("#!/bin/sh\necho wget-bounded\n")
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				_, _ = w.Write([]byte(strings.Repeat("a", 400000)))
			case "/" + testInstallAgentName:
				_, _ = w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		out, err := h.run([]string{"--download-url", tlsSrv.URL}, h.restrictedPath(), caFile)
		assertInstallFailed(t, out, err, h.binPath, "download exceeded size limit")
	})
}

func TestInstallScriptWorkspacePairing(t *testing.T) {
	t.Parallel()
	runPair := func(t *testing.T, extraArgs []string, extraEnv []string) []string {
		t.Helper()
		h := newInstallHarness(t)
		argsFile := filepath.Join(h.root, "pair-args.txt")
		agentScript := "#!/bin/sh\n" +
			"printf '%s\\n' \"$@\" > " + shQuoteTest(argsFile) + "\n" +
			": > " + shQuoteTest(h.tokenFile+".pending") + "\n" +
			"exit 0\n"
		agent := []byte(agentScript)
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SHA256SUMS":
				fmt.Fprint(w, installChecksums(agent))
			case "/" + testInstallAgentName:
				w.Write(agent)
			default:
				http.NotFound(w, r)
			}
		}))
		caFile := writeTLSCert(t, tlsSrv)
		args := append([]string{"--download-url", tlsSrv.URL, "--pair"}, extraArgs...)
		out, err := h.run(args, "", caFile, extraEnv...)
		if err != nil {
			t.Fatalf("pair install failed: %v\n%s", err, out)
		}
		raw, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatalf("read pair args: %v", err)
		}
		var recorded []string
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line != "" {
				recorded = append(recorded, line)
			}
		}
		return recorded
	}

	flagValue := func(args []string, flag string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				return args[i+1]
			}
		}
		return ""
	}

	t.Run("workspace flag", func(t *testing.T) {
		t.Parallel()
		args := runPair(t, []string{"--workspace", "ws_team_a"}, nil)
		if args[0] != "pair" {
			t.Fatalf("expected pair subcommand, got %v", args)
		}
		if got := flagValue(args, "--workspace"); got != "ws_team_a" {
			t.Fatalf("pair --workspace = %q, want ws_team_a; args=%v", got, args)
		}
	})

	t.Run("workspace from environment", func(t *testing.T) {
		t.Parallel()
		args := runPair(t, nil, []string{"VULNFROG_WORKSPACE=ws_env_b"})
		if got := flagValue(args, "--workspace"); got != "ws_env_b" {
			t.Fatalf("pair --workspace = %q, want ws_env_b; args=%v", got, args)
		}
	})

	t.Run("workspace equals form", func(t *testing.T) {
		t.Parallel()
		args := runPair(t, []string{"--workspace=ws_eq_c"}, nil)
		if got := flagValue(args, "--workspace"); got != "ws_eq_c" {
			t.Fatalf("pair --workspace = %q, want ws_eq_c; args=%v", got, args)
		}
	})

	t.Run("invalid workspace values fail closed", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			args []string
			env  []string
			want string
		}{
			{"empty flag", []string{"--workspace="}, nil, "--workspace must not be empty"},
			{"whitespace", []string{"--workspace", "ws bad"}, nil, "--workspace must not contain"},
			{"control char", []string{"--workspace", "ws\tbad"}, nil, "--workspace must not contain"},
			{"too long", []string{"--workspace", strings.Repeat("a", 129)}, nil, "--workspace is too long"},
			{"env whitespace in pair mode", []string{"--pair"}, []string{"VULNFROG_WORKSPACE=ws bad"}, "--workspace must not contain"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := newInstallHarness(t)
				h.precreateToken()
				out, err := h.run(append([]string{"--download-url", "https://dl.example.com"}, tc.args...), "", "", tc.env...)
				assertInstallFailed(t, out, err, h.binPath, tc.want)
			})
		}
	})

	t.Run("inherited workspace display name ignored outside pair mode", func(t *testing.T) {
		t.Parallel()
		h := newInstallHarness(t)
		out, err := h.run([]string{"--uninstall"}, "", "", "VULNFROG_WORKSPACE=Production Team")
		if err != nil {
			t.Fatalf("uninstall failed with inherited VULNFROG_WORKSPACE display name: %v\n%s", err, out)
		}
	})
}

func TestInstallScriptCLIAndPowerShellHardening(t *testing.T) {
	t.Parallel()
	scriptBytes, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatalf("read scripts/install.sh: %v", err)
	}
	cliScript := string(scriptBytes)
	if out, err := exec.Command("/bin/sh", "-n", filepath.Join("..", "..", "scripts", "install.sh")).CombinedOutput(); err != nil {
		t.Fatalf("scripts/install.sh failed sh -n: %v\n%s", err, out)
	}
	for _, want := range []string{
		"--proto '=https'",
		"--proto-redir '=https'",
		"wget_supports_https_only",
		"--https-only",
		"--max-redirect",
		"has_unsafe_url_chars",
		"refusing protocol-downgrading redirect",
		"refusing non-https download URL",
	} {
		if !strings.Contains(cliScript, want) {
			t.Fatalf("scripts/install.sh missing hardening token %q", want)
		}
	}

	helpOut, err := exec.Command("/bin/sh", filepath.Join("..", "..", "scripts", "install.sh"), "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("scripts/install.sh --help failed: %v\n%s", err, helpOut)
	}
	if !strings.Contains(string(helpOut), "--dry-run") || !strings.Contains(string(helpOut), "--sha256") {
		t.Fatalf("scripts/install.sh --help output missing flags:\n%s", helpOut)
	}
	dryCmd := exec.Command("/bin/sh", filepath.Join("..", "..", "scripts", "install.sh"), "--dry-run")
	dryCmd.Env = append(os.Environ(), "HOME="+t.TempDir())
	dryOut, err := dryCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("scripts/install.sh --dry-run failed: %v\n%s", err, dryOut)
	}
	if !strings.Contains(string(dryOut), "dry run") || !strings.Contains(string(dryOut), "download url") {
		t.Fatalf("scripts/install.sh --dry-run output unexpected:\n%s", dryOut)
	}

	t.Run("busybox wget fail closed", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		shimDir := filepath.Join(root, "shim")
		toolDir := filepath.Join(root, "tools")
		for _, d := range []string{shimDir, toolDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
		}
		populateToolDir(t, toolDir)
		writeBusyboxWget(t, shimDir)
		cmd := exec.Command("/bin/sh", filepath.Join("..", "..", "scripts", "install.sh"), "--version", "0.1.0", "--dir", filepath.Join(root, "install"))
		var env []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "TMPDIR=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "PATH="+shimDir+string(os.PathListSeparator)+toolDir, "HOME="+root, "TMPDIR="+root)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected busybox wget failure, got success:\n%s", out)
		}
		if !strings.Contains(string(out), "cannot prevent HTTPS-to-HTTP redirect downgrades") {
			t.Fatalf("scripts/install.sh busybox wget error not actionable:\n%s", out)
		}
		if _, statErr := os.Stat(filepath.Join(root, "install", "vulnfrog")); statErr == nil {
			t.Fatal("vulnfrog was installed despite busybox wget failure")
		}
	})

	t.Run("curl passes protocol restrictions", func(t *testing.T) {
		t.Parallel()
		root, shimDir, toolDir := newCLIInstallDirs(t)
		good := []byte("#!/bin/sh\necho installed\n")
		assetPath := filepath.Join(root, "asset")
		sumsPath := filepath.Join(root, "SHA256SUMS")
		argsFile := filepath.Join(root, "curl-args.txt")
		if err := os.WriteFile(assetPath, good, 0o600); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		if err := os.WriteFile(sumsPath, []byte(installChecksumsFor(t, good, "vulnfrog-linux-amd64")), 0o600); err != nil {
			t.Fatalf("write sums: %v", err)
		}
		writeCLIUnameshim(t, shimDir)
		curlShim := "#!/bin/sh\n" +
			"printf '%s\\n' \"$@\" >> " + shQuoteTest(argsFile) + "\n" +
			"dest=\"\"\nurl=\"\"\n" +
			"while [ $# -gt 0 ]; do\n" +
			"  case \"$1\" in\n" +
			"    -o) dest=$2; shift 2 ;;\n" +
			"    --) url=$2; shift 2 ;;\n" +
			"    *) shift ;;\n" +
			"  esac\n" +
			"done\n" +
			"[ -n \"$dest\" ] && [ -n \"$url\" ] || exit 1\n" +
			"case \"$url\" in\n" +
			"  */SHA256SUMS) cat " + shQuoteTest(sumsPath) + " > \"$dest\" ;;\n" +
			"  *) cat " + shQuoteTest(assetPath) + " > \"$dest\" ;;\n" +
			"esac\n"
		writeTestExec(t, filepath.Join(shimDir, "curl"), curlShim)
		out, err := runCLIInstall(t, root, shimDir, toolDir, "--version", "0.1.0", "--dir", filepath.Join(root, "install"))
		if err != nil {
			t.Fatalf("scripts/install.sh with fake curl failed: %v\n%s", err, out)
		}
		argsBytes, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatalf("read curl args: %v", err)
		}
		recorded := string(argsBytes)
		for _, want := range []string{"--proto\n=https\n", "--proto-redir\n=https\n"} {
			if !strings.Contains(recorded, want) {
				t.Fatalf("curl invocation missing %q:\n%s", want, recorded)
			}
		}
		installed, err := os.ReadFile(filepath.Join(root, "install", "vulnfrog"))
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	t.Run("wget rejects https-to-http downgrade", func(t *testing.T) {
		t.Parallel()
		root, shimDir, toolDir := newCLIInstallDirs(t)
		writeCLIUnameshim(t, shimDir)
		wgetShim := "#!/bin/sh\n" +
			"if [ \"${1:-}\" = \"--help\" ]; then\n" +
			"  printf '%s\\n' 'GNU Wget 1.21 --https-only --max-redirect=NUMBER'\n" +
			"  exit 0\n" +
			"fi\n" +
			"dest=\"\"\nurl=\"\"\nhttps_only=0\nmax_redir=0\n" +
			"while [ $# -gt 0 ]; do\n" +
			"  case \"$1\" in\n" +
			"    -O) dest=$2; shift 2 ;;\n" +
			"    --) url=$2; shift 2 ;;\n" +
			"    --https-only) https_only=1; shift ;;\n" +
			"    --max-redirect=0) max_redir=1; shift ;;\n" +
			"    -q|-S|--max-redirect=*) shift ;;\n" +
			"    *) shift ;;\n" +
			"  esac\n" +
			"done\n" +
			"[ -n \"$dest\" ] && [ -n \"$url\" ] || exit 1\n" +
			"[ \"$https_only\" -eq 1 ] && [ \"$max_redir\" -eq 1 ] || exit 1\n" +
			"printf 'HTTP/1.1 302 Found\\r\\nLocation: http://evil.invalid/bin\\r\\n\\r\\n' >&2\n" +
			"exit 8\n"
		writeTestExec(t, filepath.Join(shimDir, "wget"), wgetShim)
		out, err := runCLIInstall(t, root, shimDir, toolDir, "--version", "0.1.0", "--dir", filepath.Join(root, "install"))
		if err == nil {
			t.Fatalf("expected downgrade failure, got success:\n%s", out)
		}
		if !strings.Contains(out, "refusing protocol-downgrading redirect") {
			t.Fatalf("scripts/install.sh downgrade error missing reason:\n%s", out)
		}
		if _, statErr := os.Stat(filepath.Join(root, "install", "vulnfrog")); statErr == nil {
			t.Fatal("vulnfrog was installed despite downgrade redirect")
		}
	})

	t.Run("wget preserves authority on relative redirect", func(t *testing.T) {
		t.Parallel()
		root, shimDir, toolDir := newCLIInstallDirs(t)
		good := []byte("#!/bin/sh\necho installed\n")
		assetPath := filepath.Join(root, "asset")
		sumsPath := filepath.Join(root, "SHA256SUMS")
		urlsFile := filepath.Join(root, "wget-urls.txt")
		if err := os.WriteFile(assetPath, good, 0o600); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		if err := os.WriteFile(sumsPath, []byte(installChecksumsFor(t, good, "vulnfrog-linux-amd64")), 0o600); err != nil {
			t.Fatalf("write sums: %v", err)
		}
		writeCLIUnameshim(t, shimDir)
		wgetShim := "#!/bin/sh\n" +
			"if [ \"${1:-}\" = \"--help\" ]; then\n" +
			"  printf '%s\\n' 'GNU Wget 1.21 --https-only --max-redirect=NUMBER'\n" +
			"  exit 0\n" +
			"fi\n" +
			"dest=\"\"\nurl=\"\"\nhttps_only=0\nmax_redir=0\n" +
			"while [ $# -gt 0 ]; do\n" +
			"  case \"$1\" in\n" +
			"    -O) dest=$2; shift 2 ;;\n" +
			"    --) url=$2; shift 2 ;;\n" +
			"    --https-only) https_only=1; shift ;;\n" +
			"    --max-redirect=0) max_redir=1; shift ;;\n" +
			"    -q|-S|--max-redirect=*) shift ;;\n" +
			"    *) shift ;;\n" +
			"  esac\n" +
			"done\n" +
			"[ -n \"$dest\" ] && [ -n \"$url\" ] || exit 1\n" +
			"[ \"$https_only\" -eq 1 ] && [ \"$max_redir\" -eq 1 ] || exit 1\n" +
			"printf '%s\\n' \"$url\" >> " + shQuoteTest(urlsFile) + "\n" +
			"case \"$url\" in\n" +
			"  https://mirror.invalid)\n" +
			"    printf 'HTTP/1.1 302 Found\\r\\nLocation: agent\\r\\n\\r\\n' >&2; exit 8 ;;\n" +
			"  https://mirror.invalid/agent)\n" +
			"    cat " + shQuoteTest(assetPath) + " > \"$dest\"; exit 0 ;;\n" +
			"  */vulnfrog-linux-amd64)\n" +
			"    printf 'HTTP/1.1 302 Found\\r\\nLocation: https://mirror.invalid\\r\\n\\r\\n' >&2; exit 8 ;;\n" +
			"  */SHA256SUMS)\n" +
			"    cat " + shQuoteTest(sumsPath) + " > \"$dest\"; exit 0 ;;\n" +
			"  *)\n" +
			"    echo \"unexpected url: $url\" >&2; exit 1 ;;\n" +
			"esac\n"
		writeTestExec(t, filepath.Join(shimDir, "wget"), wgetShim)
		out, err := runCLIInstall(t, root, shimDir, toolDir, "--version", "0.1.0", "--dir", filepath.Join(root, "install"))
		if err != nil {
			t.Fatalf("scripts/install.sh with relative redirect failed: %v\n%s", err, out)
		}
		urlsBytes, err := os.ReadFile(urlsFile)
		if err != nil {
			t.Fatalf("read wget urls: %v", err)
		}
		urls := string(urlsBytes)
		if !strings.Contains(urls, "https://mirror.invalid/agent\n") {
			t.Fatalf("relative redirect did not preserve authority:\n%s", urls)
		}
		if strings.Contains(urls, "https://agent") {
			t.Fatalf("relative redirect dropped authority:\n%s", urls)
		}
		installed, err := os.ReadFile(filepath.Join(root, "install", "vulnfrog"))
		if err != nil {
			t.Fatalf("read installed binary: %v", err)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed binary mismatch: %q", installed)
		}
	})

	psBytes, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.ps1"))
	if err != nil {
		t.Fatalf("read scripts/install.ps1: %v", err)
	}
	psScript := string(psBytes)
	for _, want := range []string{
		`-match '[\s\p{Cc}]'`,
		"function Assert-SafeUrl",
		"function Invoke-SafeDownload",
		"System.Net.Http.HttpClientHandler",
		"AllowAutoRedirect = $false",
		"ResponseHeadersRead",
		"CopyToAsync",
		"CancellationTokenSource",
		"GetAsync($CurrentUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $Cts.Token)",
		"CopyToAsync($Stream, 81920, $Cts.Token)",
		"Refusing protocol-downgrading redirect",
		"Invoke-SafeDownload $AssetUrl $TmpBin $AllowHttpBinary",
		"Invoke-SafeDownload $ResolvedChecksumsUrl $ChecksumsPath $false",
		"Invoke-SafeDownload $BundleUriBuilder.Uri.AbsoluteUri $BundlePath $false",
		"Assert-SafeUrl '-ChecksumsUrl' $ChecksumsUrl $true",
		"Assert-SafeUrl '-DownloadUrl' $DownloadUrl (-not [bool]$Sha256)",
	} {
		if !strings.Contains(psScript, want) {
			t.Fatalf("scripts/install.ps1 missing hardening token %q", want)
		}
	}

	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Log("pwsh not installed; skipping PowerShell parse/dry-run checks")
		return
	}
	psPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "install.ps1"))
	if err != nil {
		t.Fatalf("resolve install.ps1 path: %v", err)
	}
	escapedPSPath := strings.ReplaceAll(psPath, "'", "''")
	parseCmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command",
		"$tokens=$null; $errors=$null; [System.Management.Automation.Language.Parser]::ParseFile('"+escapedPSPath+"', [ref]$tokens, [ref]$errors) | Out-Null; if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }")
	if out, err := parseCmd.CombinedOutput(); err != nil {
		t.Fatalf("scripts/install.ps1 failed pwsh parse: %v\n%s", err, out)
	}
	dryRunDir := t.TempDir()
	okCmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", psPath, "-DryRun", "-NoPath", "-Dir", dryRunDir,
		"-DownloadUrl", "https://example.com/"+testInstallAgentName, "-Sha256", sha256Hex([]byte("x")))
	if out, err := okCmd.CombinedOutput(); err != nil {
		t.Fatalf("scripts/install.ps1 -DryRun valid URL failed: %v\n%s", err, out)
	}
	badCmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", psPath, "-DryRun", "-NoPath", "-Dir", dryRunDir,
		"-DownloadUrl", "http://example.com/"+testInstallAgentName)
	if out, err := badCmd.CombinedOutput(); err == nil {
		t.Fatalf("scripts/install.ps1 accepted plaintext http URL without sha256:\n%s", out)
	}

	assetName := "vulnfrog-windows-" + runtime.GOARCH + ".exe"
	t.Run("pwsh rejects unpinned http", func(t *testing.T) {
		t.Parallel()
		hits := 0
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.Write([]byte("unexpected"))
		}))
		defer httpSrv.Close()
		dir := t.TempDir()
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", psPath,
			"-DownloadUrl", httpSrv.URL+"/"+assetName, "-Dir", dir, "-NoPath")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("scripts/install.ps1 accepted unpinned http download:\n%s", out)
		}
		if hits != 0 {
			t.Fatalf("unpinned http server was contacted %d time(s):\n%s", hits, out)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "vulnfrog.exe")); statErr == nil {
			t.Fatalf("vulnfrog.exe installed despite unpinned http rejection:\n%s", out)
		}
	})

	t.Run("pwsh pinned http follows http redirect", func(t *testing.T) {
		t.Parallel()
		good := []byte("MZ fake windows binary\n")
		sum := sha256Hex(good)
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/start":
				http.Redirect(w, r, "/final", http.StatusFound)
			case "/final":
				w.Write(good)
			default:
				http.NotFound(w, r)
			}
		}))
		defer httpSrv.Close()
		dir := t.TempDir()
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", psPath,
			"-DownloadUrl", httpSrv.URL+"/start", "-Sha256", sum, "-Dir", dir, "-NoPath")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("scripts/install.ps1 pinned http redirect failed: %v\n%s", err, out)
		}
		installed, err := os.ReadFile(filepath.Join(dir, "vulnfrog.exe"))
		if err != nil {
			t.Fatalf("read installed exe: %v\n%s", err, out)
		}
		if string(installed) != string(good) {
			t.Fatalf("installed exe mismatch: %q", installed)
		}
	})

	t.Run("pwsh rejects https to http downgrade", func(t *testing.T) {
		t.Parallel()
		evilHits := 0
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			evilHits++
			w.Write([]byte("evil"))
		}))
		defer httpSrv.Close()
		tlsSrv := newTestTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpSrv.URL+"/evil.exe", http.StatusFound)
		}))
		caFile := writeTLSCert(t, tlsSrv)
		dir := t.TempDir()
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", psPath,
			"-DownloadUrl", tlsSrv.URL+"/"+assetName, "-Dir", dir, "-NoPath")
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caFile)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("scripts/install.ps1 accepted https->http downgrade:\n%s", out)
		}
		outStr := string(out)
		if strings.Contains(outStr, "SSL") || strings.Contains(outStr, "certificate") || strings.Contains(outStr, "Authentication") {
			t.Skipf("pwsh could not validate local TLS certificate: %s", outStr)
		}
		if !strings.Contains(outStr, "Refusing protocol-downgrading redirect") {
			t.Fatalf("scripts/install.ps1 downgrade failure missing reason:\n%s", outStr)
		}
		if evilHits != 0 {
			t.Fatalf("downgraded http target was fetched %d time(s):\n%s", evilHits, outStr)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "vulnfrog.exe")); statErr == nil {
			t.Fatal("vulnfrog.exe installed despite downgrade redirect")
		}
	})
}
