package api

import (
	"encoding/json"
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
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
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
		`remove_managed_dropin "$SENSORS_UNIT"`,
		`remove_managed_dropin "$EBPF_UNIT"`,
		`install_sensor_dropin "$POSTURE_UNIT"`,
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

func writeAgentNestedFixture(t *testing.T, root, rel string, body []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func TestAgentVersionManifestGenerationAndSignatureServing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeAgentNestedFixture(t, dir, "current.json", []byte(`{"generation":"gen_01"}`))
	writeAgentNestedFixture(t, dir, "releases/gen_01/SHA256SUMS", []byte("abc  vulnfrog-agent-linux-amd64\n"))
	writeAgentNestedFixture(t, dir, "releases/gen_01/SHA256SUMS.sig", []byte("sig-live"))
	writeAgentNestedFixture(t, dir, "releases/gen_01/SHA256SUMS.sigstore.json", []byte(`{"bundle":true}`))
	writeAgentNestedFixture(t, dir, "releases/gen_01/agent-mirror.json", []byte(`{"version":"v0.21.0","published_at":"2026-01-02T03:04:05Z","generation":"gen_01"}`))
	writeAgentNestedFixture(t, dir, "releases/gen_01/vulnfrog-agent-linux-amd64", []byte("new-agent"))
	writeAgentNestedFixture(t, dir, "releases/old_gen/SHA256SUMS", []byte("old  vulnfrog-agent-linux-amd64\n"))
	writeAgentNestedFixture(t, dir, "releases/old_gen/vulnfrog-agent-linux-amd64", []byte("old-agent"))
	writeAgentNestedFixture(t, dir, "vulnfrog-agent-linux-amd64", []byte("root-agent"))
	writeAgentNestedFixture(t, dir, "mirror.lock", []byte("lock"))
	ts := newAgentDistServer(t, dir)

	resp, err := http.Get(ts.URL + "/agent/version")
	if err != nil {
		t.Fatalf("GET /agent/version: %v", err)
	}
	var got releaseverify.AgentVersionResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		resp.Body.Close()
		t.Fatalf("decode version: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /agent/version status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("version cache-control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("version nosniff = %q", resp.Header.Get("X-Content-Type-Options"))
	}
	if got.Version != "v0.21.0" || got.VersionSource != "manifest" || got.Generation != "gen_01" || !got.SignedECDSA || !got.SignedCosign || got.PublishedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("version response = %+v", got)
	}

	headReq, err := http.NewRequest(http.MethodHead, ts.URL+"/agent/version", nil)
	if err != nil {
		t.Fatalf("build HEAD /agent/version: %v", err)
	}
	headResp, err := http.DefaultClient.Do(headReq)
	if err != nil {
		t.Fatalf("HEAD /agent/version: %v", err)
	}
	headBody, err := io.ReadAll(headResp.Body)
	headResp.Body.Close()
	if err != nil {
		t.Fatalf("read HEAD /agent/version: %v", err)
	}
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 {
		t.Fatalf("HEAD /agent/version status=%d body=%q", headResp.StatusCode, headBody)
	}
	if headResp.Header.Get("Cache-Control") != "no-store" || headResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("HEAD /agent/version headers = %v", headResp.Header)
	}

	for _, tc := range []struct {
		path, wantBody, wantType, wantGen string
	}{
		{"/agent/vulnfrog-agent-linux-amd64", "new-agent", "application/octet-stream", "gen_01"},
		{"/agent/SHA256SUMS.sig", "sig-live", "application/octet-stream", "gen_01"},
		{"/agent/SHA256SUMS.sigstore.json", `{"bundle":true}`, "application/json", "gen_01"},
		{"/agent/vulnfrog-agent-linux-amd64?gen=old_gen", "old-agent", "application/octet-stream", "old_gen"},
	} {
		resp, err := http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != tc.wantBody {
			t.Fatalf("GET %s status=%d body=%q", tc.path, resp.StatusCode, body)
		}
		if resp.Header.Get("Content-Type") != tc.wantType {
			t.Fatalf("GET %s content-type = %q, want %q", tc.path, resp.Header.Get("Content-Type"), tc.wantType)
		}
		if resp.Header.Get("X-Vulnfrog-Mirror-Generation") != tc.wantGen {
			t.Fatalf("GET %s generation = %q, want %q", tc.path, resp.Header.Get("X-Vulnfrog-Mirror-Generation"), tc.wantGen)
		}
		if resp.Header.Get("Cache-Control") != "public, max-age=300" {
			t.Fatalf("GET %s cache-control = %q", tc.path, resp.Header.Get("Cache-Control"))
		}
	}

	for _, path := range []string{
		"/agent/current.json",
		"/agent/agent-mirror.json",
		"/agent/mirror.lock",
		"/agent/current.json?gen=gen_01",
		"/agent/vulnfrog-agent-linux-amd64?gen=../gen_01",
		"/agent/vulnfrog-agent-linux-amd64?gen=bad.id",
		"/agent/vulnfrog-agent-linux-amd64?gen=missing",
		"/agent/vulnfrog-agent-linux-amd64?gen=",
		"/agent/vulnfrog-agent-linux-amd64?gen=gen_01&gen=old_gen",
		"/agent/vulnfrog-agent-linux-amd64?gen=old_gen&gen=gen_01",
		"/agent/SHA256SUMS?gen=missing",
		"/agent/SHA256SUMS?gen=",
		"/agent/SHA256SUMS?gen=%zz",
		"/agent/SHA256SUMS?foo=%zz",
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

	// Old generation lacks a signature file; it must not fall through to the current generation.
	resp, err = http.Get(ts.URL + "/agent/SHA256SUMS.sig?gen=old_gen")
	if err != nil {
		t.Fatalf("GET old signature: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET old signature status = %d, want 404", resp.StatusCode)
	}
}

func TestAgentVersionFlatFallbackAndNotFound(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sumsBody := []byte("abc  vulnfrog-agent-linux-amd64\n")
	writeAgentFixture(t, dir, "SHA256SUMS", sumsBody)
	writeAgentFixture(t, dir, "SHA256SUMS.sig", []byte("sig"))
	stamp := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(dir, "SHA256SUMS"), stamp, stamp); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	ts := newAgentDistServer(t, dir)
	resp, err := http.Get(ts.URL + "/agent/version")
	if err != nil {
		t.Fatalf("GET /agent/version: %v", err)
	}
	var got releaseverify.AgentVersionResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		resp.Body.Close()
		t.Fatalf("decode version: %v", err)
	}
	resp.Body.Close()
	wantVersion, err := version.ParseSemver(version.Version)
	if err != nil {
		t.Fatalf("parse server version: %v", err)
	}
	if resp.StatusCode != http.StatusOK || got.Version != wantVersion.ExactTag() || got.VersionSource != "server" || got.Generation != "" || !got.SignedECDSA || got.SignedCosign || got.PublishedAt != stamp.Format(time.RFC3339) {
		t.Fatalf("flat version status=%d response=%+v", resp.StatusCode, got)
	}

	forgedDir := t.TempDir()
	writeAgentFixture(t, forgedDir, "SHA256SUMS", sumsBody)
	writeAgentFixture(t, forgedDir, "agent-mirror.json", []byte(`{"version":"v0.21.0","published_at":"2026-01-02T03:04:05Z","generation":"forged_gen"}`))
	forgedTS := newAgentDistServer(t, forgedDir)
	forgedResp, err := http.Get(forgedTS.URL + "/agent/version")
	if err != nil {
		t.Fatalf("GET forged flat /agent/version: %v", err)
	}
	var forgedGot releaseverify.AgentVersionResponse
	if err := json.NewDecoder(forgedResp.Body).Decode(&forgedGot); err != nil {
		forgedResp.Body.Close()
		t.Fatalf("decode forged flat version: %v", err)
	}
	forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusOK || forgedGot.Generation != "" || forgedGot.Version != "v0.21.0" {
		t.Fatalf("forged flat version status=%d response=%+v", forgedResp.StatusCode, forgedGot)
	}
	forgedGenResp, err := http.Get(forgedTS.URL + "/agent/SHA256SUMS?gen=forged_gen")
	if err != nil {
		t.Fatalf("GET forged flat generation: %v", err)
	}
	io.Copy(io.Discard, forgedGenResp.Body)
	forgedGenResp.Body.Close()
	if forgedGenResp.StatusCode != http.StatusNotFound {
		t.Fatalf("flat mirror served manifest generation: status=%d", forgedGenResp.StatusCode)
	}

	empty := t.TempDir()
	emptyTS := newAgentDistServer(t, empty)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req, err := http.NewRequest(method, emptyTS.URL+"/agent/version", nil)
		if err != nil {
			t.Fatalf("build %s /agent/version: %v", method, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s /agent/version: %v", method, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s empty version status = %d, want 404", method, resp.StatusCode)
		}
		if method == http.MethodHead && len(body) != 0 {
			t.Fatalf("HEAD empty version body = %q", body)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s empty version headers = %v", method, resp.Header)
		}
	}
}

func TestAgentMirrorSymlinkAndSingleDirectoryIsolation(t *testing.T) {
	t.Parallel()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	dir := t.TempDir()
	writeAgentNestedFixture(t, dir, "current.json", []byte(`{"generation":"gen_01"}`))
	writeAgentNestedFixture(t, dir, "releases/gen_01/SHA256SUMS", []byte("abc  vulnfrog-agent-linux-amd64\n"))
	if err := os.Symlink(outside, filepath.Join(dir, "releases", "gen_01", "vulnfrog-agent-linux-amd64")); err != nil {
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
		t.Fatalf("symlinked generation agent status = %d, want 404", resp.StatusCode)
	}

	symRoot := t.TempDir()
	writeAgentNestedFixture(t, symRoot, "releases/gen_01/SHA256SUMS", []byte("abc  vulnfrog-agent-linux-amd64\n"))
	writeAgentNestedFixture(t, symRoot, "releases/gen_01/vulnfrog-agent-linux-amd64", []byte("hidden"))
	if err := os.Symlink(filepath.Join(dir, "current.json"), filepath.Join(symRoot, "current.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	symTS := newAgentDistServer(t, symRoot)
	resp, err = http.Get(symTS.URL + "/agent/vulnfrog-agent-linux-amd64?gen=gen_01")
	if err != nil {
		t.Fatalf("GET symlink current agent: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("symlink current.json status = %d, want 404", resp.StatusCode)
	}

	dirA := t.TempDir()
	dirB := t.TempDir()
	writeAgentFixture(t, dirA, "SHA256SUMS", []byte("a  vulnfrog-agent-linux-amd64\n"))
	writeAgentFixture(t, dirB, "SHA256SUMS", []byte("b  vulnfrog-agent-linux-amd64\n"))
	writeAgentFixture(t, dirB, "SHA256SUMS.sig", []byte("sig"))
	writeAgentFixture(t, dirB, "vulnfrog-agent-linux-amd64", []byte("from-b"))
	sel := selectAgentMirrorFromDirs([]string{dirA, dirB})
	if sel == nil {
		t.Fatal("selectAgentMirrorFromDirs returned nil")
	}
	defer sel.Close()
	if file, _, err := openMirrorRegularFile(sel.active, "SHA256SUMS.sig"); err == nil {
		_ = file.Close()
		t.Fatal("active mirror unexpectedly resolved signature from second directory")
	}
	if file, _, err := openMirrorRegularFile(sel.active, "vulnfrog-agent-linux-amd64"); err == nil {
		_ = file.Close()
		t.Fatal("active mirror unexpectedly resolved binary from second directory")
	}
}

func TestAgentVersionRateLimitAndRouteClassification(t *testing.T) {
	t.Parallel()
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/agent/version"}}
	if got := classifyRateLimitTier(req); got != "public" {
		t.Fatalf("GET /agent/version tier = %q, want public", got)
	}
	headReq := &http.Request{Method: http.MethodHead, URL: &url.URL{Path: "/agent/version"}}
	if got := classifyRateLimitTier(headReq); got != "public" {
		t.Fatalf("HEAD /agent/version tier = %q, want public", got)
	}
	dir := t.TempDir()
	writeAgentFixture(t, dir, "SHA256SUMS", []byte("abc  vulnfrog-agent-linux-amd64\n"))
	server := NewServer(Options{
		AgentBinaryDir: dir,
		RateLimit: &RateLimitConfig{
			Enabled: true,
			Public:  RateLimitTier{PerMinute: 1, Burst: 1},
		},
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	resp, err := http.Get(ts.URL + "/agent/version")
	if err != nil {
		t.Fatalf("first GET /agent/version: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first GET /agent/version status = %d, want 200", resp.StatusCode)
	}
	resp, err = http.Get(ts.URL + "/agent/version")
	if err != nil {
		t.Fatalf("second GET /agent/version: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second GET /agent/version status = %d, want 429", resp.StatusCode)
	}
	headResp, err := http.Head(ts.URL + "/agent/version")
	if err != nil {
		t.Fatalf("HEAD limited /agent/version: %v", err)
	}
	io.Copy(io.Discard, headResp.Body)
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("HEAD limited /agent/version status = %d, want 429", headResp.StatusCode)
	}
}
