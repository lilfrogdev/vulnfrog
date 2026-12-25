package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func newAgentDistServer(t *testing.T, dir string) *httptest.Server {
	t.Helper()
	server := NewServer(Options{AgentBinaryDir: dir, DisableRateLimit: true})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func writeAgentFixture(t *testing.T, dir, name string, body []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestAgentBinaryDistribution(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fixtures := map[string][]byte{
		"vulnfrog-agent-linux-amd64": {0x7f, 'E', 'L', 'F', 0x01},
		"vulnfrog-agent-linux-arm64": {0x7f, 'E', 'L', 'F', 0x02},
		"SHA256SUMS":                 []byte("abc123  vulnfrog-agent-linux-amd64\n"),
	}
	for name, body := range fixtures {
		writeAgentFixture(t, dir, name, body)
	}
	ts := newAgentDistServer(t, dir)

	wantTypes := map[string]string{
		"vulnfrog-agent-linux-amd64": "application/octet-stream",
		"vulnfrog-agent-linux-arm64": "application/octet-stream",
		"SHA256SUMS":                 "text/plain; charset=utf-8",
	}
	for name, wantBody := range fixtures {
		resp, err := http.Get(ts.URL + "/agent/" + name)
		if err != nil {
			t.Fatalf("GET %s: %v", name, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", name, resp.StatusCode)
		}
		if string(body) != string(wantBody) {
			t.Fatalf("GET %s body = %q, want %q", name, body, wantBody)
		}
		if got := resp.Header.Get("Cache-Control"); got != "public, max-age=300" {
			t.Fatalf("GET %s cache control = %q", name, got)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s content type options = %q", name, got)
		}
		if got := resp.Header.Get("Content-Type"); got != wantTypes[name] {
			t.Fatalf("GET %s content type = %q, want %q", name, got, wantTypes[name])
		}

		req, err := http.NewRequest(http.MethodHead, ts.URL+"/agent/"+name, nil)
		if err != nil {
			t.Fatalf("build HEAD %s: %v", name, err)
		}
		headResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("HEAD %s: %v", name, err)
		}
		headBody, err := io.ReadAll(headResp.Body)
		headResp.Body.Close()
		if err != nil {
			t.Fatalf("read HEAD %s: %v", name, err)
		}
		if headResp.StatusCode != http.StatusOK || len(headBody) != 0 {
			t.Fatalf("HEAD %s status=%d body=%q", name, headResp.StatusCode, headBody)
		}
		if got := headResp.Header.Get("Cache-Control"); got != "public, max-age=300" {
			t.Fatalf("HEAD %s cache control = %q", name, got)
		}
		if got := headResp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("HEAD %s content type options = %q", name, got)
		}
	}
}

func TestAgentBinaryRejectsDisallowedFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeAgentFixture(t, dir, "vulnfrog", []byte("nope"))
	writeAgentFixture(t, dir, "secret.txt", []byte("nope"))
	ts := newAgentDistServer(t, dir)

	for _, path := range []string{
		"/agent/vulnfrog",
		"/agent/secret.txt",
		"/agent/..%2F..%2Fetc%2Fpasswd",
		"/agent/a/b",
	} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestAgentBinaryRejectsSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside-agent")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "vulnfrog-agent-linux-amd64")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	ts := newAgentDistServer(t, dir)

	resp, err := http.Get(ts.URL + "/agent/vulnfrog-agent-linux-amd64")
	if err != nil {
		t.Fatalf("GET symlinked agent: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET symlinked agent status = %d, want 404", resp.StatusCode)
	}
}

func TestAgentBinaryRejectsZeroByteFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeAgentFixture(t, dir, "vulnfrog-agent-linux-amd64", nil)
	ts := newAgentDistServer(t, dir)

	resp, err := http.Get(ts.URL + "/agent/vulnfrog-agent-linux-amd64")
	if err != nil {
		t.Fatalf("GET zero-byte agent: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET zero-byte agent status = %d, want 404", resp.StatusCode)
	}
}

func TestAgentBinaryRejectsDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "vulnfrog-agent-linux-amd64"), 0o755); err != nil {
		t.Fatalf("mkdir agent directory: %v", err)
	}
	ts := newAgentDistServer(t, dir)

	resp, err := http.Get(ts.URL + "/agent/vulnfrog-agent-linux-amd64")
	if err != nil {
		t.Fatalf("GET agent directory: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET agent directory status = %d, want 404", resp.StatusCode)
	}
}

func TestAgentBinaryRejectsWorldWritableFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("world-writable permission bits are POSIX-specific")
	}
	dir := t.TempDir()
	name := "vulnfrog-agent-linux-amd64"
	writeAgentFixture(t, dir, name, []byte{0x7f, 'E', 'L', 'F'})
	if err := os.Chmod(filepath.Join(dir, name), 0o666); err != nil {
		t.Fatalf("chmod world-writable: %v", err)
	}
	ts := newAgentDistServer(t, dir)

	resp, err := http.Get(ts.URL + "/agent/" + name)
	if err != nil {
		t.Fatalf("GET world-writable agent: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET world-writable agent status = %d, want 404", resp.StatusCode)
	}
}

func TestAgentBinaryRateLimitTier(t *testing.T) {
	t.Parallel()
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/agent/SHA256SUMS"}}
	if got := classifyRateLimitTier(req); got != "public" {
		t.Fatalf("tier = %q, want public", got)
	}
}

func TestInstallScriptSelfHostedAndUpgradePaths(t *testing.T) {
	t.Parallel()
	server := NewServer(Options{
		BaseURL:          "https://hub.example.com/",
		AgentDownloadURL: "https://dl.example.com/vulnfrog/",
		DisableRateLimit: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/install.sh")
	if err != nil {
		t.Fatalf("install request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read install script: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("install status = %d, want 200", resp.StatusCode)
	}

	script := string(body)
	for _, want := range []string{
		"DEFAULT_SERVER_URL='https://hub.example.com'",
		"DEFAULT_DOWNLOAD_BASE='https://dl.example.com/vulnfrog'",
		"${SERVER_URL}/agent/vulnfrog-agent-linux-${ARCH}",
		"${SERVER_URL}/agent/SHA256SUMS",
		"${DOWNLOAD_BASE}/vulnfrog-agent-linux-${ARCH}",
		"--non-blocking",
		"${TOKEN_FILE}.pending",
		"Vulnfrog agent service started; waiting in background for pairing approval.",
		"--checksums-url",
		"SHA256SUMS",
		"StateDirectory=vulnfrog-agent",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("install script missing %q", want)
		}
	}

	if strings.Contains(script, "skipping checksum verification") {
		t.Fatal("install script must fail closed instead of skipping checksum verification")
	}
	if !strings.Contains(script, `die "unable to download checksums from`) {
		t.Fatal("install script missing fail-closed checksum download guard")
	}

	if _, err := os.Stat("/bin/sh"); err == nil {
		scriptPath := filepath.Join(t.TempDir(), "install.sh")
		if err := os.WriteFile(scriptPath, body, 0o700); err != nil {
			t.Fatalf("write script: %v", err)
		}
		if out, err := exec.Command("/bin/sh", "-n", scriptPath).CombinedOutput(); err != nil {
			t.Fatalf("install script failed sh -n: %v\n%s", err, out)
		}
	}
}

func TestInstallScriptLifecycleFlagsAndCosign(t *testing.T) {
	t.Parallel()
	server := NewServer(Options{
		BaseURL:          "https://hub.example.com/",
		DisableRateLimit: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/install.sh")
	if err != nil {
		t.Fatalf("install request: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read install script: %v", err)
	}
	script := string(body)

	for _, want := range []string{
		"--upgrade",
		"--version",
		"--download-url",
		"--uninstall",
		"--purge",
		"--verify-signature",
		`STAGE_BIN="${BIN}.tmp.$$"`,
		`mv -f "$STAGE_BIN" "$BIN"`,
		`elif [ -f "$SENSORS_UNIT" ]; then`,
		`systemctl is-active --quiet vulnfrog-agent`,
		`systemctl restart vulnfrog-agent`,
		`cosign verify-blob --bundle "$BUNDLE_TMP"`,
		`https://token.actions.githubusercontent.com`,
		`^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("install script missing %q", want)
		}
	}

	if _, err := os.Stat("/bin/sh"); err == nil {
		scriptPath := filepath.Join(t.TempDir(), "install.sh")
		if err := os.WriteFile(scriptPath, body, 0o700); err != nil {
			t.Fatalf("write script: %v", err)
		}
		out, err := exec.Command("/bin/sh", scriptPath, "--help").CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh --help failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "--uninstall") || !strings.Contains(string(out), "--verify-signature") {
			t.Fatalf("install.sh --help missing lifecycle flags:\n%s", out)
		}
		if out, err := exec.Command("/bin/sh", scriptPath, "--purge").CombinedOutput(); err == nil {
			t.Fatalf("--purge without --uninstall should fail, got: %s", out)
		}
		if out, err := exec.Command("/bin/sh", scriptPath, "--verify-signature", "--skip-checksum").CombinedOutput(); err == nil {
			t.Fatalf("--verify-signature with --skip-checksum should fail, got: %s", out)
		}
	}
}
