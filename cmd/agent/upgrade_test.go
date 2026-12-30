package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testAgentBinary(t *testing.T) []byte {
	t.Helper()
	var magic []byte
	switch runtime.GOOS {
	case "linux":
		magic = []byte{0x7f, 'E', 'L', 'F'}
	case "darwin":
		magic = []byte{0xcf, 0xfa, 0xed, 0xfe}
	default:
		t.Skipf("unsupported test platform %s", runtime.GOOS)
	}
	return append(magic, bytes.Repeat([]byte{0x90}, 128)...)
}

func upgradeAssetName() string {
	return fmt.Sprintf("vulnfrog-agent-%s-%s", runtime.GOOS, runtime.GOARCH)
}

func upgradeTestSums(asset string, data []byte) []byte {
	sum := sha256.Sum256(data)
	return []byte(fmt.Sprintf("%x  %s\n", sum, asset))
}

func newUpgradeTestServer(t *testing.T, asset string, binary, sums []byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(binary)
	})
	if sums != nil {
		mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(sums)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func assertNoUpgradeTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".vulnfrog-agent-upgrade-") {
			t.Fatalf("stray upgrade temp file %s", entry.Name())
		}
	}
}

func TestUpgradeDryRunStagesOutsideReadOnlyTargetDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions required")
	}
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	srv := newUpgradeTestServer(t, asset, binary, upgradeTestSums(asset, binary))

	targetDir := t.TempDir()
	target := filepath.Join(targetDir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if err := os.Chmod(targetDir, 0o555); err != nil {
		t.Fatalf("chmod target dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(targetDir, 0o755) })

	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--download-url", srv.URL, "--target", target, "--dry-run"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("dry-run in read-only dir = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dry-run: target not modified") {
		t.Fatalf("stdout = %q, want dry-run confirmation", stdout.String())
	}
	assertNoUpgradeTempFiles(t, tmpDir)
	assertNoUpgradeTempFiles(t, targetDir)
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(got) != "old binary" {
		t.Fatalf("dry-run modified target: %q", got)
	}
}

func TestUpgradeReplacesTargetAtomically(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	srv := newUpgradeTestServer(t, asset, binary, upgradeTestSums(asset, binary))

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o750); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--download-url", srv.URL, "--target", target}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatalf("target bytes = %d, want %d", len(got), len(binary))
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("target mode = %o, want 755", info.Mode().Perm())
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeChecksumMismatchLeavesTargetUntouched(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	wrong := []byte{0xde, 0xad, 0xbe, 0xef}
	srv := newUpgradeTestServer(t, asset, binary, upgradeTestSums(asset, wrong))

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	original := []byte("old binary")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--download-url", srv.URL, "--target", target}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("runUpgrade succeeded on checksum mismatch")
	}
	if !strings.Contains(stderr.String(), "checksum mismatch") {
		t.Fatalf("stderr = %q, want checksum mismatch", stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("target modified on mismatch: %q", got)
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeDirectRejectsDuplicateChecksums(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	line := strings.TrimSpace(string(upgradeTestSums(asset, binary)))
	duplicateSums := []byte(line + "\n" + line + "\n")
	var binaryHits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&binaryHits, 1)
		_, _ = w.Write(binary)
	})
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(duplicateSums)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--download-url", srv.URL, "--target", target}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("direct upgrade accepted duplicate SHA256SUMS entries")
	}
	if !strings.Contains(stderr.String(), "has 2 entries") {
		t.Fatalf("stderr = %q, want duplicate entry rejection", stderr.String())
	}
	if got := atomic.LoadInt32(&binaryHits); got != 0 {
		t.Fatalf("duplicate checksums still downloaded binary %d times", got)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(got) != "old binary" {
		t.Fatalf("target modified on duplicate checksums: %q", got)
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeRejectsInvalidBinaryMagic(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	html := []byte("<html><body>404 page not found, not an executable at all</body></html>")
	srv := newUpgradeTestServer(t, asset, html, upgradeTestSums(asset, html))

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	original := []byte("old binary")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--download-url", srv.URL, "--target", target}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("runUpgrade accepted a non-executable payload")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("target modified by invalid binary: %q", got)
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeDryRunLeavesTargetUntouched(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	srv := newUpgradeTestServer(t, asset, binary, upgradeTestSums(asset, binary))

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	original := []byte("old binary")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--download-url", srv.URL, "--target", target, "--dry-run"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("dry-run modified target: %q", got)
	}
	if !strings.Contains(stdout.String(), "sha256:") {
		t.Fatalf("dry-run output missing checksum: %s", stdout.String())
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeExplicitSHA256WithoutSumsEndpoint(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	srv := newUpgradeTestServer(t, asset, binary, nil)
	sum := sha256.Sum256(binary)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{
		"--download-url", srv.URL,
		"--target", target,
		"--sha256", fmt.Sprintf("%x", sum),
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatalf("target bytes = %d, want %d", len(got), len(binary))
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradePlaintextHTTPPolicy(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"http://127.0.0.1:8080/vulnfrog-agent-linux-amd64",
		"http://localhost:8080/vulnfrog-agent-linux-amd64",
		"http://[::1]:8080/vulnfrog-agent-linux-amd64",
	} {
		if err := validateUpgradeURL(raw, false); err != nil {
			t.Errorf("loopback URL %q rejected: %v", raw, err)
		}
	}

	public := "http://updates.example.com/vulnfrog-agent-linux-amd64"
	if err := validateUpgradeURL(public, false); err == nil {
		t.Fatal("non-loopback plaintext http accepted without --sha256")
	}
	if err := validateUpgradeURL(public, true); err != nil {
		t.Fatalf("non-loopback plaintext http rejected with --sha256: %v", err)
	}
}

func TestUpgradeRejectsPlaintextNonLoopbackDownload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--download-url", "http://updates.example.com", "--target", target}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("runUpgrade accepted a non-loopback plaintext http URL without --sha256")
	}
	if !strings.Contains(stderr.String(), "plaintext http") {
		t.Fatalf("stderr = %q, want plaintext http rejection", stderr.String())
	}
	assertNoUpgradeTempFiles(t, dir)
}

func nonLoopbackTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok || ipnet.IP.To4() == nil || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(ipnet.IP.String(), "0"))
		if err != nil {
			continue
		}
		srv := httptest.NewUnstartedServer(handler)
		srv.Listener = ln
		srv.Start()
		t.Cleanup(srv.Close)
		return srv
	}
	return nil
}

func TestUpgradeAllowsPlaintextHTTPWithDigest(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(binary)
	})
	srv := nonLoopbackTestServer(t, mux)
	if srv == nil {
		t.Skip("no non-loopback interface available")
	}
	sum := sha256.Sum256(binary)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{
		"--download-url", srv.URL,
		"--target", target,
		"--sha256", fmt.Sprintf("%x", sum),
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatalf("target bytes = %d, want %d", len(got), len(binary))
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeClientBlocksHTTPSDowngrade(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plaintext"))
	}))
	t.Cleanup(plain.Close)

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	t.Cleanup(secure.Close)

	client := upgradeHTTPClient(true, false)
	_, err := client.Get(secure.URL)
	if err == nil {
		t.Fatal("client followed an HTTPS->HTTP downgrade")
	}
	if !strings.Contains(err.Error(), "HTTPS->HTTP") {
		t.Fatalf("error = %v, want HTTPS->HTTP rejection", err)
	}
}

func TestUpgradeQueryStringDirectURL(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	sums := upgradeTestSums(asset, binary)

	mux := http.NewServeMux()
	mux.HandleFunc("/f/"+asset, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "abc" {
			t.Errorf("asset query = %q, want token=abc", r.URL.RawQuery)
		}
		_, _ = w.Write(binary)
	})
	mux.HandleFunc("/f/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "abc" {
			t.Errorf("checksums query = %q, want token=abc", r.URL.RawQuery)
		}
		_, _ = w.Write(sums)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{
		"--download-url", srv.URL + "/f/" + asset + "?token=abc",
		"--target", target,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatalf("target bytes = %d, want %d", len(got), len(binary))
	}
	assertNoUpgradeTempFiles(t, dir)
}

func newUpgradeTLSServer(t *testing.T, asset string, binary, sums []byte, hits *int32) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		_, _ = w.Write(binary)
	})
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		_, _ = w.Write(sums)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestUpgradeInsecureWithoutSHA256FailsClosed(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	var hits int32
	srv := newUpgradeTLSServer(t, asset, binary, upgradeTestSums(asset, binary), &hits)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	original := []byte("old binary")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{"--insecure", "--download-url", srv.URL, "--target", target}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("runUpgrade accepted --insecure without --sha256")
	}
	if !strings.Contains(stderr.String(), "--sha256") {
		t.Fatalf("stderr = %q, want a --sha256 requirement", stderr.String())
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("made %d network requests before failing closed", got)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("target modified on fail-closed path: %q", got)
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeInsecureWithExplicitSHA256Succeeds(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	var hits int32
	srv := newUpgradeTLSServer(t, asset, binary, nil, &hits)
	sum := sha256.Sum256(binary)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old binary"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{
		"--insecure",
		"--download-url", srv.URL,
		"--target", target,
		"--sha256", fmt.Sprintf("%x", sum),
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatalf("target bytes = %d, want %d", len(got), len(binary))
	}
	if got := atomic.LoadInt32(&hits); got == 0 {
		t.Fatal("expected the binary to be downloaded")
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestUpgradeInsecureWrongSHA256LeavesTargetUntouched(t *testing.T) {
	t.Parallel()
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	var hits int32
	srv := newUpgradeTLSServer(t, asset, binary, nil, &hits)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog-agent")
	original := []byte("old binary")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{
		"--insecure",
		"--download-url", srv.URL,
		"--target", target,
		"--sha256", strings.Repeat("0", 64),
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("runUpgrade succeeded with a wrong --sha256")
	}
	if !strings.Contains(stderr.String(), "checksum mismatch") {
		t.Fatalf("stderr = %q, want checksum mismatch", stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("target modified on mismatch: %q", got)
	}
	assertNoUpgradeTempFiles(t, dir)
}

func TestFetchChecksumsRejectsNonLoopbackPlaintextHTTP(t *testing.T) {
	t.Parallel()
	if _, err := fetchChecksums(context.Background(), http.DefaultClient, "http://updates.example.com/SHA256SUMS"); err == nil {
		t.Fatal("fetchChecksums accepted a non-loopback plaintext http URL")
	} else if !strings.Contains(err.Error(), "plaintext http") {
		t.Fatalf("error = %v, want plaintext http rejection", err)
	}
}

func stubAgentUpgradeHooks(t *testing.T) {
	t.Helper()
	origRelease := agentReleaseBaseURL
	origLookPath := agentUpgradeLookPath
	origRunCmd := agentUpgradeRunCmd
	origGOOS := agentUpgradeGOOS
	origCurrent := agentUpgradeCurrentVersion
	origNow := agentUpgradeNow
	origPoll := agentUpgradeHealthPollInterval
	origSmoke := agentUpgradeSmokeTest
	origInspect := agentUpgradeServiceInspect
	origActive := agentUpgradeSystemctlIsActive
	origRestart := agentUpgradeSystemctlRestart
	origStrict := agentUpgradeStrictPathChecks
	origOwnership := agentUpgradeEnforceOwnership
	origStateDir := defaultUpgradeStateDir
	origTarget := defaultManagedAgentTarget
	t.Cleanup(func() {
		agentReleaseBaseURL = origRelease
		agentUpgradeLookPath = origLookPath
		agentUpgradeRunCmd = origRunCmd
		agentUpgradeGOOS = origGOOS
		agentUpgradeCurrentVersion = origCurrent
		agentUpgradeNow = origNow
		agentUpgradeHealthPollInterval = origPoll
		agentUpgradeSmokeTest = origSmoke
		agentUpgradeServiceInspect = origInspect
		agentUpgradeSystemctlIsActive = origActive
		agentUpgradeSystemctlRestart = origRestart
		agentUpgradeStrictPathChecks = origStrict
		agentUpgradeEnforceOwnership = origOwnership
		defaultUpgradeStateDir = origStateDir
		defaultManagedAgentTarget = origTarget
	})
}

func TestUpgradeSelfHostedPrimaryAnd404Fallback(t *testing.T) {
	setupUpgradeTestEnv(t)
	asset := upgradeAssetName()
	selfBin := testAgentBinary(t)
	fallbackBin := append(testAgentBinary(t), 0x42)
	priv, pubPEM := newUpgradeTestKey(t)
	sums := signedUpgradeTestSums(asset, selfBin, "v0.21.0")
	sig := signUpgradeTestSums(t, priv, sums)

	t.Run("uses server /agent/ when populated", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/agent/version", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":      "v0.21.0",
				"published_at": "2020-01-01T00:00:00Z",
				"signed_ecdsa": true,
			})
		})
		mux.HandleFunc("/agent/"+asset, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(selfBin)
		})
		mux.HandleFunc("/agent/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(sums)
		})
		mux.HandleFunc("/agent/SHA256SUMS.sig", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(sig)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		body := "server_url: " + srv.URL + "\n" + inlinePubKeyYAML(pubPEM)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write agent.yaml: %v", err)
		}
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}

		agentReleaseBaseURL = func(string) string {
			t.Fatal("should not fall back to GitHub when /agent/ succeeds")
			return ""
		}

		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--config", cfgPath, "--target", target}, &stdout, &stderr); code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, selfBin) {
			t.Fatalf("target did not match self-hosted binary")
		}
	})

	t.Run("falls back to release base on /agent/ 404", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(srv.Close)
		fallbackSrv := newUpgradeTestServer(t, asset, fallbackBin, upgradeTestSums(asset, fallbackBin))
		agentReleaseBaseURL = func(string) string { return fallbackSrv.URL }

		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		if err := os.WriteFile(cfgPath, []byte("server_url: "+srv.URL+"\n"), 0o600); err != nil {
			t.Fatalf("write agent.yaml: %v", err)
		}
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}

		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--config", cfgPath, "--target", target}, &stdout, &stderr); code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, fallbackBin) {
			t.Fatalf("target did not match fallback binary")
		}
	})

	t.Run("fails closed when /agent/ binary succeeds without SHA256SUMS", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/agent/version", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "v0.21.0", "published_at": "2020-01-01T00:00:00Z"})
		})
		mux.HandleFunc("/agent/"+asset, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(selfBin)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		fallbackSrv := newUpgradeTestServer(t, asset, fallbackBin, upgradeTestSums(asset, fallbackBin))
		agentReleaseBaseURL = func(string) string { return fallbackSrv.URL }

		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		body := "server_url: " + srv.URL + "\n" + inlinePubKeyYAML(pubPEM)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write agent.yaml: %v", err)
		}
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}

		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--config", cfgPath, "--target", target}, &stdout, &stderr); code == 0 {
			t.Fatalf("expected fail-closed error when self-hosted SHA256SUMS is missing")
		}
		got, _ := os.ReadFile(target)
		if string(got) != "old" {
			t.Fatalf("target was modified on missing self-hosted SHA256SUMS: %q", got)
		}
	})

	t.Run("fails closed when /agent/ SHA256SUMS mismatches binary", func(t *testing.T) {
		wrongSums := signedUpgradeTestSums(asset, []byte("different-bytes"), "v0.21.0")
		wrongSig := signUpgradeTestSums(t, priv, wrongSums)
		mux := http.NewServeMux()
		mux.HandleFunc("/agent/version", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "v0.21.0", "published_at": "2020-01-01T00:00:00Z", "signed_ecdsa": true})
		})
		mux.HandleFunc("/agent/"+asset, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(selfBin)
		})
		mux.HandleFunc("/agent/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(wrongSums)
		})
		mux.HandleFunc("/agent/SHA256SUMS.sig", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(wrongSig)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		body := "server_url: " + srv.URL + "\n" + inlinePubKeyYAML(pubPEM)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write agent.yaml: %v", err)
		}
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}

		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--config", cfgPath, "--target", target}, &stdout, &stderr); code == 0 {
			t.Fatalf("expected checksum mismatch failure")
		}
		got, _ := os.ReadFile(target)
		if string(got) != "old" {
			t.Fatalf("target modified on self-hosted checksum mismatch: %q", got)
		}
	})
}

func TestUpgradeUnsignedHubMirrorFailsClosed(t *testing.T) {
	stubAgentUpgradeHooks(t)
	isolateUpgradeEnv(t)
	agentUpgradeCurrentVersion = "v0.20.0"
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	var binaryHits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "v0.21.0", "published_at": "2020-01-01T00:00:00Z"})
	})
	mux.HandleFunc("/agent/"+asset, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&binaryHits, 1)
		_, _ = w.Write(binary)
	})
	mux.HandleFunc("/agent/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(upgradeTestSums(asset, binary))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	agentUpgradeLookPath = func(string) (string, error) { return "", errors.New("cosign not found") }

	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(cfgPath, []byte("server_url: "+srv.URL+"\n"), 0o600); err != nil {
		t.Fatalf("write agent.yaml: %v", err)
	}
	target := filepath.Join(t.TempDir(), "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	code, _, stderr := runUpgradeCaptured("--config", cfgPath, "--target", target)
	if code == 0 {
		t.Fatal("unsigned Hub /agent/ install succeeded, want fail closed")
	}
	if atomic.LoadInt32(&binaryHits) != 0 {
		t.Fatalf("downloaded unsigned Hub binary %d times", binaryHits)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old" {
		t.Fatalf("target modified by unsigned Hub mirror: %q", got)
	}
	if !strings.Contains(stderr, "cosign") {
		t.Fatalf("stderr = %q, want cryptographic verification failure", stderr)
	}
}

func TestUpgradeExplicitHubURLRequiresAuthentication(t *testing.T) {
	t.Run("unsigned explicit hub download fails closed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.sig = nil
		hub.bundle = nil
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--download-url", srv.URL+"/agent/"+hub.asset, "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("unsigned explicit Hub download succeeded")
		}
		if !strings.Contains(stderr, "cosign") {
			t.Fatalf("stderr = %q, want cosign failure", stderr)
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("unsigned Hub binary downloaded %d times", hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified by unsigned explicit Hub download: %q", got)
		}
	})

	t.Run("explicit hub download rejects sha256 override", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured(
			"--download-url", srv.URL+"/agent/"+hub.asset,
			"--config", cfgPath,
			"--target", defaultManagedAgentTarget,
			"--sha256", sha256HexForTest(bin),
		)
		if code != 2 {
			t.Fatalf("runUpgrade = %d, want 2; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "Hub") || !strings.Contains(stderr, "sha256") {
			t.Fatalf("stderr = %q, want Hub sha256 rejection", stderr)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.sigHitCount()+hub.binaryHitCount() != 0 {
			t.Fatalf("explicit Hub sha256 override made network requests: version=%d sums=%d sig=%d binary=%d", hub.versionHitCount(), hub.sumsHitCount(), hub.sigHitCount(), hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified by explicit Hub sha256 override: %q", got)
		}
	})

	t.Run("explicit hub download rejects insecure", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured(
			"--download-url", srv.URL+"/agent/"+hub.asset,
			"--config", cfgPath,
			"--target", defaultManagedAgentTarget,
			"--insecure",
			"--sha256", sha256HexForTest(bin),
		)
		if code != 2 {
			t.Fatalf("runUpgrade = %d, want 2; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "insecure") || !strings.Contains(stderr, "Hub") {
			t.Fatalf("stderr = %q, want Hub insecure rejection", stderr)
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("explicit Hub insecure download reached binary %d times", hub.binaryHitCount())
		}
	})

	t.Run("signed explicit hub download succeeds", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--download-url", srv.URL+"/agent/"+hub.asset, "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatal("target not replaced by signed explicit Hub download")
		}
	})
}

func TestUpgradeExplicitChecksumOverridesWithHubConfig(t *testing.T) {
	t.Run("hub checksums-url rejects sha256 even with external download-url", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		var otherHits int32
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&otherHits, 1)
			_, _ = w.Write(bin)
		}))
		t.Cleanup(other.Close)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured(
			"--checksums-url", srv.URL+"/agent/SHA256SUMS",
			"--download-url", other.URL+"/"+hub.asset,
			"--config", cfgPath,
			"--target", defaultManagedAgentTarget,
			"--sha256", sha256HexForTest(bin),
		)
		if code != 2 {
			t.Fatalf("runUpgrade = %d, want 2; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "Hub") || !strings.Contains(stderr, "sha256") {
			t.Fatalf("stderr = %q, want Hub sha256 rejection", stderr)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 || atomic.LoadInt32(&otherHits) != 0 {
			t.Fatalf("rejected override made requests: hub=%d/%d/%d other=%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount(), otherHits)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified by rejected checksums override: %q", got)
		}
	})

	t.Run("hub checksums-url rejects insecure even with external download-url", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bin)
		}))
		t.Cleanup(other.Close)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured(
			"--checksums-url", srv.URL+"/agent/SHA256SUMS",
			"--download-url", other.URL+"/"+hub.asset,
			"--config", cfgPath,
			"--target", defaultManagedAgentTarget,
			"--insecure",
			"--sha256", sha256HexForTest(bin),
		)
		if code != 2 {
			t.Fatalf("runUpgrade = %d, want 2; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "Hub") || !strings.Contains(stderr, "insecure") {
			t.Fatalf("stderr = %q, want Hub insecure rejection", stderr)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 {
			t.Fatalf("rejected insecure override made hub requests: %d/%d/%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified by rejected insecure override: %q", got)
		}
	})

	t.Run("sha256 with download-url ignores hub discovery", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hubBin := append(testAgentBinary(t), 0x99)
		hub := newTestUpgradeHub(t, hubBin, "v0.21.0")
		srv := hub.start(t)
		direct := newUpgradeTestServer(t, upgradeAssetName(), bin, nil)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		sha := sha256HexForTest(bin)
		code, stdout, stderr := runUpgradeCaptured(
			"--config", cfgPath,
			"--sha256", sha,
			"--download-url", direct.URL+"/"+upgradeAssetName(),
			"--target", defaultManagedAgentTarget,
		)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 {
			t.Fatalf("hub discovery ran with explicit sha256: %d/%d/%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount())
		}
		if !strings.Contains(stdout, "verified sha256: "+sha) {
			t.Fatalf("stdout = %q, want explicit digest %s", stdout, sha)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatalf("target did not match explicit digest binary")
		}
	})

	t.Run("sha256 without download-url ignores hub discovery", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hubBin := append(testAgentBinary(t), 0x99)
		hub := newTestUpgradeHub(t, hubBin, "v0.21.0")
		srv := hub.start(t)
		direct := newUpgradeTestServer(t, upgradeAssetName(), bin, nil)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		agentReleaseBaseURL = func(string) string { return direct.URL }
		agentUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		agentUpgradeRunCmd = func(string, ...string) error { return nil }
		sha := sha256HexForTest(bin)
		code, stdout, stderr := runUpgradeCaptured(
			"--config", cfgPath,
			"--sha256", sha,
			"--target", defaultManagedAgentTarget,
		)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 {
			t.Fatalf("implicit hub discovery ran with explicit sha256: %d/%d/%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount())
		}
		if !strings.Contains(stdout, "verified sha256: "+sha) {
			t.Fatalf("stdout = %q, want explicit digest %s", stdout, sha)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatalf("target overwritten by hub discovery instead of explicit digest binary")
		}
	})

	t.Run("sha256 with hub release base rejects Hub source", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		agentReleaseBaseURL = func(string) string { return srv.URL + "/agent" }
		code, _, stderr := runUpgradeCaptured(
			"--config", cfgPath,
			"--sha256", sha256HexForTest(bin),
			"--target", defaultManagedAgentTarget,
		)
		if code != 2 {
			t.Fatalf("runUpgrade = %d, want 2; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "Hub") || !strings.Contains(stderr, "sha256") {
			t.Fatalf("stderr = %q, want Hub sha256 rejection", stderr)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 {
			t.Fatalf("rejected hub source made requests: %d/%d/%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified by rejected hub source: %q", got)
		}
	})
}

func TestUpgradeImplicitHubVersionPolicy(t *testing.T) {
	t.Run("downgrade refused before checksums", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.19.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "refusing downgrade") {
			t.Fatalf("stderr = %q, want downgrade refusal", stderr)
		}
		if hub.versionHitCount() != 1 || hub.sumsHitCount() != 0 || hub.binaryHitCount() != 0 {
			t.Fatalf("downgrade requests: version=%d sums=%d binary=%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount())
		}
	})

	t.Run("already up to date exits cleanly", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.20.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, stdout, stderr := runUpgradeCaptured("--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "already up to date") {
			t.Fatalf("stdout = %q, want up-to-date notice", stdout)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatalf("up-to-date implicit upgrade fetched checksums")
		}
	})

	t.Run("cosign uses exact tag identity", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.version = "v0.21.0+build.7"
		hub.sums = signedUpgradeTestSums(hub.asset, bin, "")
		hub.sig = nil
		hub.bundle = []byte(`{"bundle":true}`)
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		var cosignArgs string
		agentUpgradeLookPath = func(name string) (string, error) {
			if name == "cosign" {
				return "/usr/bin/cosign", nil
			}
			return "", errors.New("not found")
		}
		agentUpgradeRunCmd = func(name string, args ...string) error {
			cosignArgs = name + " " + strings.Join(args, " ")
			return nil
		}
		agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
			return "vulnfrog-agent v0.21.0+build.7\n", nil
		}
		code, _, stderr := runUpgradeCaptured("--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		wantIdentity := "https://github.com/lilfrogdev/vulnfrog/.github/workflows/release.yml@refs/tags/v0.21.0+build.7"
		if !strings.Contains(cosignArgs, "--certificate-identity "+wantIdentity) {
			t.Fatalf("cosign args = %q, want exact tag identity %q", cosignArgs, wantIdentity)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatal("target not replaced by implicit Hub cosign upgrade")
		}
	})

	t.Run("signed header mismatch fails closed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.20.5")
		hub.version = "v0.21.0"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("implicit Hub signed header mismatch accepted")
		}
		if !strings.Contains(stderr, "does not match server version") {
			t.Fatalf("stderr = %q, want signed header mismatch", stderr)
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("signed header mismatch downloaded binary %d times", hub.binaryHitCount())
		}
	})

	t.Run("padded generation rejected", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.generation = " Gen_2026-01"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("padded implicit Hub generation accepted")
		}
		if !strings.Contains(stderr, "invalid generation") {
			t.Fatalf("stderr = %q, want invalid generation error", stderr)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatal("invalid generation still fetched checksums")
		}
	})
}

func TestUpgradeCosignAndRestart(t *testing.T) {
	stubAgentUpgradeHooks(t)
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(binary)
	})
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(upgradeTestSums(asset, binary))
	})
	mux.HandleFunc("/SHA256SUMS.sigstore.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"bundle":true}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	t.Run("verify-signature missing cosign fails closed", func(t *testing.T) {
		agentUpgradeLookPath = func(string) (string, error) { return "", errors.New("not found") }
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--download-url", srv.URL, "--target", target, "--verify-signature"}, &stdout, &stderr); code == 0 {
			t.Fatalf("expected failure when cosign is missing")
		}
	})

	t.Run("verify-signature and restart run expected commands", func(t *testing.T) {
		agentUpgradeGOOS = "linux"
		var cmds []string
		agentUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		agentUpgradeRunCmd = func(name string, args ...string) error {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil
		}
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--download-url", srv.URL, "--target", target, "--verify-signature", "--restart"}, &stdout, &stderr); code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
		}
		if len(cmds) != 3 || !strings.Contains(cmds[0], "verify-blob") || cmds[1] != "systemctl is-active --quiet vulnfrog-agent" || cmds[2] != "systemctl restart vulnfrog-agent" {
			t.Fatalf("unexpected commands: %v", cmds)
		}
	})

	t.Run("restart skips gracefully on non-linux", func(t *testing.T) {
		agentUpgradeGOOS = "darwin"
		agentUpgradeRunCmd = func(name string, args ...string) error {
			t.Fatalf("unexpected restart command on darwin: %s %v", name, args)
			return nil
		}
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--download-url", srv.URL, "--target", target, "--restart"}, &stdout, &stderr); code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "restart skipped") {
			t.Fatalf("expected restart skipped notice, got: %q", stderr.String())
		}
	})

	t.Run("rejects plaintext non-loopback --checksums-url before downloading binary", func(t *testing.T) {
		var binaryHits int32
		mux := http.NewServeMux()
		mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&binaryHits, 1)
			_, _ = w.Write(binary)
		})
		hitSrv := httptest.NewServer(mux)
		t.Cleanup(hitSrv.Close)

		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--download-url", hitSrv.URL, "--checksums-url", "http://evil.example/SHA256SUMS", "--target", target}, &stdout, &stderr); code == 0 {
			t.Fatalf("expected rejection for plaintext non-loopback --checksums-url")
		}
		if atomic.LoadInt32(&binaryHits) != 0 {
			t.Fatalf("downloaded binary %d times before rejecting invalid --checksums-url", binaryHits)
		}
	})

	t.Run("dry-run skips restart", func(t *testing.T) {
		agentUpgradeRunCmd = func(name string, args ...string) error {
			t.Fatalf("unexpected command during dry-run: %s %v", name, args)
			return nil
		}
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		var stdout, stderr bytes.Buffer
		if code := runUpgrade([]string{"--download-url", srv.URL, "--target", target, "--restart", "--dry-run"}, &stdout, &stderr); code != 0 {
			t.Fatalf("dry-run = %d, stderr: %s", code, stderr.String())
		}
	})
}

func newUpgradeTLSVersionServer(t *testing.T, version uint16, handler http.Handler) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		handler.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{MinVersion: version, MaxVersion: version}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestUpgradeHTTPClientTLSDefaultsAndMinVersion(t *testing.T) {
	t.Parallel()
	defaultClient := upgradeHTTPClient(false, false)
	transport, ok := defaultClient.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatalf("default transport TLS config missing")
	}
	if transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("upgradeHTTPClient default InsecureSkipVerify = true, want false")
	}
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("upgradeHTTPClient default MinVersion = %#x, want TLS 1.2", transport.TLSClientConfig.MinVersion)
	}
	client13 := upgradeHTTPClient(true, false, tls.VersionTLS13)
	transport13, ok := client13.Transport.(*http.Transport)
	if !ok || transport13.TLSClientConfig == nil {
		t.Fatalf("TLS 1.3 transport TLS config missing")
	}
	if transport13.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("upgradeHTTPClient TLS 1.3 MinVersion = %#x, want TLS 1.3", transport13.TLSClientConfig.MinVersion)
	}
}

func TestUpgradeHTTPClientTLS13RejectsTLS12OnlyServer(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv12, hits12 := newUpgradeTLSVersionServer(t, tls.VersionTLS12, handler)
	client13 := upgradeHTTPClient(true, false, tls.VersionTLS13)
	if resp, err := client13.Get(srv12.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("TLS 1.3 upgrade client connected to a TLS 1.2-only server")
	}
	if got := atomic.LoadInt32(hits12); got != 0 {
		t.Fatalf("TLS 1.3 upgrade client reached TLS 1.2 server, hits = %d", got)
	}

	srv13, hits13 := newUpgradeTLSVersionServer(t, tls.VersionTLS13, handler)
	resp, err := client13.Get(srv13.URL)
	if err != nil {
		t.Fatalf("TLS 1.3 upgrade client failed against TLS 1.3 server: %v", err)
	}
	_ = resp.Body.Close()
	if got := atomic.LoadInt32(hits13); got != 1 {
		t.Fatalf("TLS 1.3 upgrade client hits = %d, want 1", got)
	}
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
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

func TestUpgradeTLSMinVersionPrecedence(t *testing.T) {
	type scenario struct {
		name    string
		flag    string
		env     string
		yaml    string
		allowed bool
	}
	scenarios := []scenario{
		{name: "default 1.2", allowed: true},
		{name: "yaml 1.3", yaml: "1.3", allowed: false},
		{name: "env 1.3 over yaml 1.2", env: "1.3", yaml: "1.2", allowed: false},
		{name: "flag 1.2 over env 1.3 and yaml 1.3", flag: "1.2", env: "1.3", yaml: "1.3", allowed: true},
		{name: "flag 1.3 over env 1.2 and yaml 1.2", flag: "1.3", env: "1.2", yaml: "1.2", allowed: false},
	}
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	sum := sha256.Sum256(binary)
	sha := fmt.Sprintf("%x", sum)

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
			if tc.env != "" {
				t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", tc.env)
			}
			t.Setenv("VULNFROG_SERVER_URL", "")
			cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
			body := "server_url: \"http://127.0.0.1:1\"\n"
			if tc.yaml != "" {
				body = "tls_min_version: \"" + tc.yaml + "\"\n"
			}
			if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			srv, hits := newUpgradeTLSVersionServer(t, tls.VersionTLS12, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/"+asset {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write(binary)
			}))
			args := []string{
				"--config", cfgPath,
				"--download-url", srv.URL,
				"--target", filepath.Join(t.TempDir(), "vulnfrog-agent"),
				"--dry-run",
				"--insecure",
				"--sha256", sha,
			}
			if tc.flag != "" {
				args = append(args, "--tls-min-version", tc.flag)
			}
			var stdout, stderr bytes.Buffer
			code := runUpgrade(args, &stdout, &stderr)
			gotHits := atomic.LoadInt32(hits)
			if tc.allowed {
				if code != 0 {
					t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
				}
				if gotHits != 1 {
					t.Fatalf("download hits = %d, want 1", gotHits)
				}
			} else {
				if code == 0 {
					t.Fatal("runUpgrade unexpectedly connected to TLS 1.2-only server with TLS 1.3 minimum")
				}
				if gotHits != 0 {
					t.Fatalf("download reached TLS 1.2-only server %d times", gotHits)
				}
			}
		})
	}
}

func TestUpgradeRejectsInvalidTLSMinVersion(t *testing.T) {
	for _, value := range []string{"", "1.1", "bogus"} {
		t.Run("flag/"+value, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runUpgrade([]string{"--tls-min-version", value}, &stdout, &stderr)
			if code != 2 {
				t.Fatalf("runUpgrade --tls-min-version %q exit = %d, want 2", value, code)
			}
			if !strings.Contains(stderr.String(), "invalid TLS min version") {
				t.Fatalf("stderr = %q, want invalid TLS min version", stderr.String())
			}
		})
	}
	t.Run("env", func(t *testing.T) {
		t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", "1.1")
		var stdout, stderr bytes.Buffer
		code := runUpgrade(nil, &stdout, &stderr)
		if code == 0 {
			t.Fatal("runUpgrade accepted invalid VULNFROG_AGENT_TLS_MIN_VERSION")
		}
		if !strings.Contains(stderr.String(), "invalid TLS min version") {
			t.Fatalf("stderr = %q, want invalid TLS min version", stderr.String())
		}
	})
	t.Run("env empty", func(t *testing.T) {
		t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", "")
		var stdout, stderr bytes.Buffer
		code := runUpgrade(nil, &stdout, &stderr)
		if code == 0 {
			t.Fatal("runUpgrade accepted empty VULNFROG_AGENT_TLS_MIN_VERSION")
		}
		if !strings.Contains(stderr.String(), "invalid TLS min version") {
			t.Fatalf("stderr = %q, want invalid TLS min version", stderr.String())
		}
	})
	t.Run("env empty with flag 1.3", func(t *testing.T) {
		t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", "")
		var stdout, stderr bytes.Buffer
		code := runUpgrade([]string{"--tls-min-version", "1.3"}, &stdout, &stderr)
		if code == 0 {
			t.Fatal("runUpgrade accepted empty VULNFROG_AGENT_TLS_MIN_VERSION with --tls-min-version")
		}
		if !strings.Contains(stderr.String(), "invalid TLS min version") {
			t.Fatalf("stderr = %q, want invalid TLS min version", stderr.String())
		}
	})
}

func writeUnreadableUpgradeConfig(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions required")
	}
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(cfgPath, []byte("server_url: https://updates.example.com\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.Chmod(cfgPath, 0o000); err != nil {
		t.Fatalf("chmod config: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfgPath, 0o600) })
	if _, err := os.ReadFile(cfgPath); !errors.Is(err, os.ErrPermission) {
		t.Skipf("unreadable config did not return permission error: %v", err)
	}
	return cfgPath
}

func TestUpgradeDefaultConfigPermissionHandling(t *testing.T) {
	stubAgentUpgradeHooks(t)
	unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
	unsetEnvForTest(t, "VULNFROG_SERVER_URL")
	asset := upgradeAssetName()
	binary := testAgentBinary(t)
	sum := sha256.Sum256(binary)
	sha := fmt.Sprintf("%x", sum)
	mux := http.NewServeMux()
	mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binary) })
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(upgradeTestSums(asset, binary)) })
	mux.HandleFunc("/SHA256SUMS.sigstore.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"bundle":"ok"}`)) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	agentReleaseBaseURL = func(string) string { return srv.URL }
	agentUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
	agentUpgradeRunCmd = func(string, ...string) error { return nil }
	stubConfigPath := func(t *testing.T, path string) {
		t.Helper()
		orig := defaultUpgradeConfigPath
		defaultUpgradeConfigPath = path
		t.Cleanup(func() { defaultUpgradeConfigPath = orig })
	}
	directCases := []struct {
		name string
		args []string
	}{
		{name: "explicit version", args: []string{"--version", "v0.20.0"}},
		{name: "download url", args: []string{"--download-url", srv.URL}},
		{name: "verify signature", args: []string{"--verify-signature"}},
	}

	t.Run("unreadable default config without explicit TLS minimum fails closed", func(t *testing.T) {
		cfgPath := writeUnreadableUpgradeConfig(t)
		stubConfigPath(t, cfgPath)
		for _, tc := range directCases {
			t.Run(tc.name, func(t *testing.T) {
				target := filepath.Join(t.TempDir(), "vulnfrog-agent")
				args := append(append([]string{}, tc.args...), "--target", target, "--dry-run")
				var stdout, stderr bytes.Buffer
				code := runUpgrade(args, &stdout, &stderr)
				if code != 1 {
					t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "cannot load config") {
					t.Fatalf("stderr = %q, want cannot load config", stderr.String())
				}
				if !strings.Contains(stderr.String(), "--tls-min-version") {
					t.Fatalf("stderr = %q, want --tls-min-version guidance", stderr.String())
				}
			})
		}
		t.Run("non-direct upgrade", func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "vulnfrog-agent")
			var stdout, stderr bytes.Buffer
			code := runUpgrade([]string{"--target", target, "--dry-run"}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "cannot load config") {
				t.Fatalf("stderr = %q, want cannot load config", stderr.String())
			}
			if strings.Contains(stderr.String(), "--tls-min-version") {
				t.Fatalf("stderr = %q, did not expect --tls-min-version guidance", stderr.String())
			}
		})
	})

	t.Run("unreadable default config with explicit TLS minimum succeeds and enforces TLS 1.3", func(t *testing.T) {
		for _, tlsSource := range []struct {
			name string
			flag string
			env  string
		}{
			{name: "flag", flag: "1.3"},
			{name: "env", env: "1.3"},
		} {
			t.Run(tlsSource.name, func(t *testing.T) {
				if tlsSource.env != "" {
					t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", tlsSource.env)
				}
				cfgPath := writeUnreadableUpgradeConfig(t)
				stubConfigPath(t, cfgPath)
				addTLS := func(args []string) []string {
					if tlsSource.flag != "" {
						args = append(args, "--tls-min-version", tlsSource.flag)
					}
					return args
				}
				for _, tc := range directCases {
					t.Run(tc.name, func(t *testing.T) {
						target := filepath.Join(t.TempDir(), "vulnfrog-agent")
						args := addTLS(append(append([]string{}, tc.args...), "--target", target, "--dry-run"))
						var stdout, stderr bytes.Buffer
						code := runUpgrade(args, &stdout, &stderr)
						if code != 0 {
							t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
						}
						if !strings.Contains(stdout.String(), "dry-run: target not modified") {
							t.Fatalf("stdout = %q, want dry-run confirmation", stdout.String())
						}
					})
				}

				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/"+asset {
						http.NotFound(w, r)
						return
					}
					_, _ = w.Write(binary)
				})

				t.Run("TLS 1.3 server succeeds", func(t *testing.T) {
					tlsSrv, hits := newUpgradeTLSVersionServer(t, tls.VersionTLS13, handler)
					target := filepath.Join(t.TempDir(), "vulnfrog-agent")
					args := addTLS([]string{
						"--download-url", tlsSrv.URL,
						"--insecure",
						"--sha256", sha,
						"--target", target,
						"--dry-run",
					})
					var stdout, stderr bytes.Buffer
					code := runUpgrade(args, &stdout, &stderr)
					if code != 0 {
						t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
					}
					if got := atomic.LoadInt32(hits); got != 1 {
						t.Fatalf("TLS 1.3 server hits = %d, want 1", got)
					}
				})

				t.Run("TLS 1.2 only server is rejected", func(t *testing.T) {
					tlsSrv, hits := newUpgradeTLSVersionServer(t, tls.VersionTLS12, handler)
					target := filepath.Join(t.TempDir(), "vulnfrog-agent")
					args := addTLS([]string{
						"--download-url", tlsSrv.URL,
						"--insecure",
						"--sha256", sha,
						"--target", target,
						"--dry-run",
					})
					var stdout, stderr bytes.Buffer
					code := runUpgrade(args, &stdout, &stderr)
					if code == 0 {
						t.Fatal("runUpgrade connected to a TLS 1.2-only server with TLS 1.3 minimum")
					}
					if got := atomic.LoadInt32(hits); got != 0 {
						t.Fatalf("TLS 1.2 only server hits = %d, want 0", got)
					}
				})
			})
		}
	})

	t.Run("unreadable default config without direct flags fails closed even with explicit TLS minimum", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			flag string
			env  string
		}{
			{name: "flag", flag: "1.3"},
			{name: "env", env: "1.3"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.env != "" {
					t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", tc.env)
				}
				cfgPath := writeUnreadableUpgradeConfig(t)
				stubConfigPath(t, cfgPath)
				args := []string{"--target", filepath.Join(t.TempDir(), "vulnfrog-agent"), "--dry-run"}
				if tc.flag != "" {
					args = append(args, "--tls-min-version", tc.flag)
				}
				var stdout, stderr bytes.Buffer
				code := runUpgrade(args, &stdout, &stderr)
				if code != 1 {
					t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "cannot load config") {
					t.Fatalf("stderr = %q, want cannot load config", stderr.String())
				}
				if strings.Contains(stderr.String(), "--tls-min-version") {
					t.Fatalf("stderr = %q, did not expect --tls-min-version guidance", stderr.String())
				}
			})
		}
	})

	t.Run("explicit unreadable config fails closed even with direct flags and explicit TLS minimum", func(t *testing.T) {
		cfgPath := writeUnreadableUpgradeConfig(t)
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		var stdout, stderr bytes.Buffer
		code := runUpgrade([]string{
			"--config", cfgPath,
			"--version", "v0.20.0",
			"--download-url", srv.URL,
			"--tls-min-version", "1.3",
			"--target", target,
			"--dry-run",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "cannot load config") {
			t.Fatalf("stderr = %q, want cannot load config", stderr.String())
		}
	})

	t.Run("malformed readable default config fails closed for direct upgrades", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		if err := os.WriteFile(cfgPath, []byte("server_url: [unterminated\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		stubConfigPath(t, cfgPath)
		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "explicit version", args: []string{"--version", "v0.20.0"}},
			{name: "download url", args: []string{"--download-url", srv.URL}},
			{name: "download url with explicit tls minimum", args: []string{"--download-url", srv.URL, "--tls-min-version", "1.3"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				target := filepath.Join(t.TempDir(), "vulnfrog-agent")
				args := append(append([]string{}, tc.args...), "--target", target, "--dry-run")
				var stdout, stderr bytes.Buffer
				code := runUpgrade(args, &stdout, &stderr)
				if code != 1 {
					t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "cannot load config") {
					t.Fatalf("stderr = %q, want cannot load config", stderr.String())
				}
			})
		}
	})
}

func TestUpgradeImplicitDefaultConfigValidation(t *testing.T) {
	stubConfigPath := func(t *testing.T, path string) {
		t.Helper()
		orig := defaultUpgradeConfigPath
		defaultUpgradeConfigPath = path
		t.Cleanup(func() { defaultUpgradeConfigPath = orig })
	}

	t.Run("malformed implicit default config fails", func(t *testing.T) {
		unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		if err := os.WriteFile(cfgPath, []byte("server_url: [unterminated\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		stubConfigPath(t, cfgPath)
		var stdout, stderr bytes.Buffer
		code := runUpgrade(nil, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "cannot load config") {
			t.Fatalf("stderr = %q, want cannot load config", stderr.String())
		}
	})

	t.Run("invalid tls_min_version in implicit default config fails", func(t *testing.T) {
		unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		if err := os.WriteFile(cfgPath, []byte("tls_min_version: \"1.1\"\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		stubConfigPath(t, cfgPath)
		var stdout, stderr bytes.Buffer
		code := runUpgrade(nil, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "cannot load config") {
			t.Fatalf("stderr = %q, want cannot load config", stderr.String())
		}
	})

	t.Run("explicit missing config fails", func(t *testing.T) {
		unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
		cfgPath := filepath.Join(t.TempDir(), "missing.yaml")
		var stdout, stderr bytes.Buffer
		code := runUpgrade([]string{"--config", cfgPath}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "cannot load config") {
			t.Fatalf("stderr = %q, want cannot load config", stderr.String())
		}
	})

	t.Run("missing implicit default config is tolerated", func(t *testing.T) {
		unsetEnvForTest(t, "VULNFROG_AGENT_TLS_MIN_VERSION")
		unsetEnvForTest(t, "VULNFROG_SERVER_URL")
		cfgPath := filepath.Join(t.TempDir(), "missing.yaml")
		stubConfigPath(t, cfgPath)
		asset := upgradeAssetName()
		binary := testAgentBinary(t)
		srv := newUpgradeTestServer(t, asset, binary, nil)
		sum := sha256.Sum256(binary)
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := runUpgrade([]string{
			"--download-url", srv.URL,
			"--target", target,
			"--sha256", fmt.Sprintf("%x", sum),
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
		}
	})
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vulnfrog-agent-test-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	orig := defaultUpgradeConfigPath
	defaultUpgradeConfigPath = filepath.Join(dir, "missing-agent.yaml")
	code := m.Run()
	defaultUpgradeConfigPath = orig
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func newUpgradeTestKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	return priv, pubPEM
}

func signUpgradeTestSums(t *testing.T, priv *ecdsa.PrivateKey, sums []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(sums)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func signedUpgradeTestSums(asset string, binary []byte, header string) []byte {
	sum := sha256.Sum256(binary)
	var b strings.Builder
	if header != "" {
		fmt.Fprintf(&b, "# vulnfrog-release: %s\n", header)
	}
	fmt.Fprintf(&b, "%x  %s\n", sum, asset)
	return []byte(b.String())
}

func inlinePubKeyYAML(pubPEM string) string {
	var b strings.Builder
	b.WriteString("upgrade_pubkey: |-\n")
	for _, line := range strings.Split(pubPEM, "\n") {
		b.WriteString("  " + line + "\n")
	}
	return b.String()
}

func writeUpgradeConfig(t *testing.T, body string) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write agent.yaml: %v", err)
	}
	return cfgPath
}

func runUpgradeCaptured(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runUpgrade(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func isolateUpgradeEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"VULNFROG_SERVER_URL",
		"VULNFROG_RELEASE_PUBKEY",
		"VULNFROG_AUTO_UPGRADE",
		"VULNFROG_AUTO_UPGRADE_WAVE",
		"VULNFROG_AGENT_TLS_MIN_VERSION",
	} {
		unsetEnvForTest(t, key)
	}
}

func setupUpgradeTestEnv(t *testing.T) {
	t.Helper()
	isolateUpgradeEnv(t)
	stubAgentUpgradeHooks(t)
	origConfig := defaultUpgradeConfigPath
	t.Cleanup(func() { defaultUpgradeConfigPath = origConfig })
	root := t.TempDir()
	defaultUpgradeConfigPath = filepath.Join(root, "missing-default-agent.yaml")
	defaultUpgradeStateDir = filepath.Join(root, "state")
	defaultManagedAgentTarget = filepath.Join(root, "bin", "vulnfrog-agent")
	if err := os.MkdirAll(filepath.Dir(defaultManagedAgentTarget), 0o755); err != nil {
		t.Fatal(err)
	}
	agentUpgradeStrictPathChecks = false
	agentUpgradeEnforceOwnership = false
	agentUpgradeCurrentVersion = "v0.20.0"
	agentUpgradeGOOS = "linux"
	agentUpgradeNow = time.Now
	agentUpgradeHealthPollInterval = 2 * time.Millisecond
	agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
		return "vulnfrog-agent v0.21.0 (commit test)\n", nil
	}
	var currentPID int32 = 1234
	agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
		pid := int(atomic.LoadInt32(&currentPID))
		return agentUpgradeServiceStatus{Active: true, MainPID: pid, StartMono: uint64(pid)}, nil
	}
	agentUpgradeSystemctlIsActive = func() (bool, error) { return true, nil }
	agentUpgradeSystemctlRestart = func() error {
		atomic.AddInt32(&currentPID, 1)
		return nil
	}
	agentUpgradeLookPath = func(string) (string, error) { return "", errors.New("cosign not found") }
	agentUpgradeRunCmd = defaultAgentUpgradeRunCmd
}

func seedManagedTarget(t *testing.T, content []byte) {
	t.Helper()
	if err := os.WriteFile(defaultManagedAgentTarget, content, 0o755); err != nil {
		t.Fatalf("seed managed target: %v", err)
	}
}

func readUpgradeStateForTest(t *testing.T, stateDir string) upgradeState {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "state.json"))
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var state upgradeState
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("parse state.json: %v", err)
	}
	return state
}

func sha256HexForTest(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

type testUpgradeHub struct {
	mux          *http.ServeMux
	asset        string
	binary       []byte
	sums         []byte
	sig          []byte
	bundle       []byte
	version      string
	publishedAt  string
	generation   string
	priv         *ecdsa.PrivateKey
	pubPEM       string
	binaryHits   int32
	sumsHits     int32
	sigHits      int32
	versionHits  int32
	bundleHits   int32
	onBinary     func()
	onVersion    func()
	requireGen   bool
	requireGenOK *bool
}

func newTestUpgradeHub(t *testing.T, binary []byte, header string) *testUpgradeHub {
	t.Helper()
	priv, pubPEM := newUpgradeTestKey(t)
	h := &testUpgradeHub{
		mux:         http.NewServeMux(),
		asset:       upgradeAssetName(),
		binary:      binary,
		version:     header,
		publishedAt: "2020-01-01T00:00:00Z",
		priv:        priv,
		pubPEM:      pubPEM,
	}
	h.sums = signedUpgradeTestSums(h.asset, binary, header)
	h.sig = signUpgradeTestSums(t, priv, h.sums)
	h.install()
	return h
}

func (h *testUpgradeHub) install() {
	h.mux.HandleFunc("/agent/version", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&h.versionHits, 1)
		if h.onVersion != nil {
			h.onVersion()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":       h.version,
			"published_at":  h.publishedAt,
			"generation":    h.generation,
			"signed_ecdsa":  len(h.sig) > 0,
			"signed_cosign": len(h.bundle) > 0,
		})
	})
	h.mux.HandleFunc("/agent/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&h.sumsHits, 1)
		if h.requireGen && r.URL.Query().Get("gen") != h.generation {
			http.Error(w, "missing gen", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(h.sums)
	})
	h.mux.HandleFunc("/agent/SHA256SUMS.sig", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&h.sigHits, 1)
		if h.requireGen && r.URL.Query().Get("gen") != h.generation {
			http.Error(w, "missing gen", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(h.sig)
	})
	h.mux.HandleFunc("/agent/SHA256SUMS.sigstore.json", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&h.bundleHits, 1)
		if h.requireGen && r.URL.Query().Get("gen") != h.generation {
			http.Error(w, "missing gen", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(h.bundle)
	})
	h.mux.HandleFunc("/agent/"+h.asset, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&h.binaryHits, 1)
		if h.requireGen && r.URL.Query().Get("gen") != h.generation {
			http.Error(w, "missing gen", http.StatusBadRequest)
			return
		}
		if h.onBinary != nil {
			h.onBinary()
		}
		_, _ = w.Write(h.binary)
	})
}

func (h *testUpgradeHub) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h.mux)
	t.Cleanup(srv.Close)
	return srv
}

func (h *testUpgradeHub) versionHitCount() int32 { return atomic.LoadInt32(&h.versionHits) }
func (h *testUpgradeHub) sumsHitCount() int32    { return atomic.LoadInt32(&h.sumsHits) }
func (h *testUpgradeHub) sigHitCount() int32     { return atomic.LoadInt32(&h.sigHits) }
func (h *testUpgradeHub) bundleHitCount() int32  { return atomic.LoadInt32(&h.bundleHits) }
func (h *testUpgradeHub) binaryHitCount() int32  { return atomic.LoadInt32(&h.binaryHits) }

func (h *testUpgradeHub) resetHitCounts() {
	atomic.StoreInt32(&h.versionHits, 0)
	atomic.StoreInt32(&h.sumsHits, 0)
	atomic.StoreInt32(&h.sigHits, 0)
	atomic.StoreInt32(&h.bundleHits, 0)
	atomic.StoreInt32(&h.binaryHits, 0)
}

func autoHubConfigBody(serverURL, pubPEM, wave string) string {
	var b strings.Builder
	b.WriteString("server_url: " + serverURL + "\nauto_upgrade: true\n")
	if wave != "" {
		b.WriteString("auto_upgrade_wave: " + wave + "\n")
	}
	if pubPEM != "" {
		b.WriteString(inlinePubKeyYAML(pubPEM))
	}
	return b.String()
}

func TestUpgradeECDSAP256StrictVerification(t *testing.T) {
	t.Run("valid signed from-server succeeds", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, stdout, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "verified sha256:") {
			t.Fatalf("stdout = %q, want verified sha256", stdout)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatal("target was not replaced with verified binary")
		}
		if hub.binaryHitCount() == 0 {
			t.Fatal("expected binary download")
		}
	})

	t.Run("invalid signature fails closed before binary download", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.sig = []byte("not-a-valid-der-signature")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("invalid ECDSA signature accepted")
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("binary downloaded %d times after signature failure", hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified on invalid signature: %q", got)
		}
		if !strings.Contains(stderr, "signature") && !strings.Contains(stderr, "decode") {
			t.Fatalf("stderr = %q, want signature error", stderr)
		}
	})

	t.Run("tampered SHA256SUMS fails closed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.sums = append(append([]byte{}, hub.sums...), []byte("# tampered\n")...)
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("tampered SHA256SUMS accepted")
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("binary downloaded %d times after tampered sums", hub.binaryHitCount())
		}
		if !strings.Contains(stderr, "signature verification failed") {
			t.Fatalf("stderr = %q, want signature verification failed", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified on tampered sums: %q", got)
		}
	})

	t.Run("wrong public key fails closed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		_, otherPEM := newUpgradeTestKey(t)
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(otherPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, _ := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("wrong public key accepted")
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("binary downloaded %d times with wrong key", hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified with wrong key: %q", got)
		}
	})

	t.Run("missing signed release header fails closed in strict mode", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.sums = signedUpgradeTestSums(hub.asset, bin, "")
		hub.sig = signUpgradeTestSums(t, hub.priv, hub.sums)
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("missing signed release header accepted in strict mode")
		}
		if !strings.Contains(stderr, "vulnfrog-release") {
			t.Fatalf("stderr = %q, want missing release header", stderr)
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("binary downloaded %d times without signed header", hub.binaryHitCount())
		}
	})

	t.Run("configured pubkey rejects sha256", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		cfgPath := writeUpgradeConfig(t, "server_url: http://127.0.0.1:1\n"+inlinePubKeyYAML(hub.pubPEM))
		code, _, stderr := runUpgradeCaptured("--download-url", "http://127.0.0.1:1", "--config", cfgPath, "--sha256", strings.Repeat("a", 64))
		if code != 2 {
			t.Fatalf("exit = %d, want 2; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "release public key") {
			t.Fatalf("stderr = %q, want release public key rejection", stderr)
		}
	})

	t.Run("configured pubkey never substitutes cosign", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.sig = []byte("invalid")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		var cosignCalls int32
		agentUpgradeLookPath = func(name string) (string, error) {
			if name == "cosign" {
				return "/usr/bin/cosign", nil
			}
			return "", errors.New("not found")
		}
		agentUpgradeRunCmd = func(name string, args ...string) error {
			atomic.AddInt32(&cosignCalls, 1)
			return nil
		}
		code, _, _ := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget, "--verify-signature")
		if code == 0 {
			t.Fatal("invalid ECDSA signature accepted")
		}
		if atomic.LoadInt32(&cosignCalls) != 0 {
			t.Fatalf("cosign was invoked %d times with configured release pubkey", cosignCalls)
		}
	})

	t.Run("release pubkey precedence flag over env over config", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		_, wrongPEM := newUpgradeTestKey(t)
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(wrongPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget, "--release-pubkey", hub.pubPEM)
		if code != 0 {
			t.Fatalf("flag pubkey override failed: code=%d stderr=%s", code, stderr)
		}
		t.Setenv("VULNFROG_RELEASE_PUBKEY", hub.pubPEM)
		seedManagedTarget(t, []byte("old"))
		code, _, stderr = runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 0 {
			t.Fatalf("env pubkey override failed: code=%d stderr=%s", code, stderr)
		}
	})
}

func TestUpgradeHubReleasePubKeyStrictPathEnforcement(t *testing.T) {
	cases := []struct {
		name string
		args func(srvURL, cfgPath, keyPath, asset string) []string
	}{
		{
			name: "from-server",
			args: func(srvURL, cfgPath, keyPath, asset string) []string {
				return []string{"--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget, "--release-pubkey", keyPath}
			},
		},
		{
			name: "implicit hub",
			args: func(srvURL, cfgPath, keyPath, asset string) []string {
				return []string{"--config", cfgPath, "--target", defaultManagedAgentTarget, "--release-pubkey", keyPath}
			},
		},
		{
			name: "explicit hub download",
			args: func(srvURL, cfgPath, keyPath, asset string) []string {
				return []string{"--download-url", srvURL + "/agent/" + asset, "--config", cfgPath, "--target", defaultManagedAgentTarget, "--release-pubkey", keyPath}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupUpgradeTestEnv(t)
			bin := testAgentBinary(t)
			hub := newTestUpgradeHub(t, bin, "v0.21.0")
			srv := hub.start(t)
			keyPath := filepath.Join(t.TempDir(), "release.pub")
			if err := os.WriteFile(keyPath, []byte(hub.pubPEM), 0o600); err != nil {
				t.Fatalf("write release key: %v", err)
			}
			agentUpgradeStrictPathChecks = true
			agentUpgradeEnforceOwnership = true
			cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
			seedManagedTarget(t, []byte("old"))
			code, _, stderr := runUpgradeCaptured(tc.args(srv.URL, cfgPath, keyPath, hub.asset)...)
			if code == 0 {
				t.Fatalf("%s accepted untrusted release pubkey path", tc.name)
			}
			if !strings.Contains(stderr, "release public key") {
				t.Fatalf("stderr = %q, want release public key trust failure", stderr)
			}
			if hub.versionHitCount()+hub.sumsHitCount()+hub.sigHitCount()+hub.binaryHitCount() != 0 {
				t.Fatalf("untrusted key still made hub requests: version=%d sums=%d sig=%d binary=%d", hub.versionHitCount(), hub.sumsHitCount(), hub.sigHitCount(), hub.binaryHitCount())
			}
			got, _ := os.ReadFile(defaultManagedAgentTarget)
			if string(got) != "old" {
				t.Fatalf("target modified with untrusted release key: %q", got)
			}
		})
	}

	t.Run("direct non-hub relative key path allowed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		hub := newTestUpgradeHub(t, testAgentBinary(t), "v0.21.0")
		mux := http.NewServeMux()
		mux.HandleFunc("/"+hub.asset, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(hub.binary) })
		mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(hub.sums) })
		mux.HandleFunc("/SHA256SUMS.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(hub.sig) })
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		keyDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(keyDir, "local.pub"), []byte(hub.pubPEM), 0o600); err != nil {
			t.Fatalf("write local key: %v", err)
		}
		t.Chdir(keyDir)
		agentUpgradeStrictPathChecks = true
		agentUpgradeEnforceOwnership = true
		target := filepath.Join(t.TempDir(), "vulnfrog-agent")
		if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		code, _, stderr := runUpgradeCaptured("--download-url", srv.URL, "--target", target, "--release-pubkey", "./local.pub")
		if code != 0 {
			t.Fatalf("direct non-hub relative release key rejected: code=%d stderr=%s", code, stderr)
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, hub.binary) {
			t.Fatal("direct non-hub relative key upgrade did not replace target")
		}
	})
}

func TestUpgradeEmptyReleasePubKeyFailsClosed(t *testing.T) {
	t.Run("empty release-pubkey flag", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--download-url", "http://127.0.0.1:1", "--target", defaultManagedAgentTarget, "--release-pubkey", "")
		if code == 0 {
			t.Fatal("empty --release-pubkey accepted")
		}
		if !strings.Contains(stderr, "release public key") {
			t.Fatalf("stderr = %q, want release public key error", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified with empty --release-pubkey: %q", got)
		}
	})

	t.Run("whitespace release-pubkey flag", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--download-url", "http://127.0.0.1:1", "--target", defaultManagedAgentTarget, "--release-pubkey", "   ")
		if code == 0 {
			t.Fatal("whitespace --release-pubkey accepted")
		}
		if !strings.Contains(stderr, "release public key") {
			t.Fatalf("stderr = %q, want release public key error", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified with whitespace --release-pubkey: %q", got)
		}
	})

	t.Run("empty release-pubkey env", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		t.Setenv("VULNFROG_RELEASE_PUBKEY", "")
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--download-url", "http://127.0.0.1:1", "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("empty VULNFROG_RELEASE_PUBKEY accepted")
		}
		if !strings.Contains(stderr, "release public key") {
			t.Fatalf("stderr = %q, want release public key error", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified with empty VULNFROG_RELEASE_PUBKEY: %q", got)
		}
	})

	t.Run("empty configured pin rejects sha256", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		code, _, stderr := runUpgradeCaptured(
			"--download-url", "http://127.0.0.1:1",
			"--target", defaultManagedAgentTarget,
			"--release-pubkey", "",
			"--sha256", strings.Repeat("a", 64),
		)
		if code != 2 {
			t.Fatalf("runUpgrade = %d, want 2; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "release public key") {
			t.Fatalf("stderr = %q, want configured pubkey sha256 rejection", stderr)
		}
	})
}

func TestUpgradeCosignExactTagPinAndDryRunCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test helper requires POSIX")
	}
	setupUpgradeTestEnv(t)
	bin := testAgentBinary(t)
	hub := newTestUpgradeHub(t, bin, "v0.21.0")
	hub.version = "v0.21.0+build.7"
	hub.sums = signedUpgradeTestSums(hub.asset, bin, "")
	hub.sig = nil
	hub.bundle = []byte(`{"bundle":true}`)
	srv := hub.start(t)

	scriptDir := t.TempDir()
	argsFile := filepath.Join(scriptDir, "args.txt")
	envFile := filepath.Join(scriptDir, "env.txt")
	cosignPath := filepath.Join(scriptDir, "cosign")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > " + argsFile + "\n" +
		"printf '%s\\n%s\\n' \"$HOME\" \"$XDG_CACHE_HOME\" > " + envFile + "\n"
	if err := os.WriteFile(cosignPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake cosign: %v", err)
	}
	agentUpgradeLookPath = func(name string) (string, error) {
		if name == "cosign" {
			return cosignPath, nil
		}
		return "", errors.New("not found")
	}
	cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
	seedManagedTarget(t, []byte("old"))

	code, stdout, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget, "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run cosign verify = %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "dry-run: target not modified") {
		t.Fatalf("stdout = %q, want dry-run confirmation", stdout)
	}
	argsRaw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read captured cosign args: %v", err)
	}
	args := string(argsRaw)
	wantIdentity := "https://github.com/lilfrogdev/vulnfrog/.github/workflows/release.yml@refs/tags/v0.21.0+build.7"
	if !strings.Contains(args, "--certificate-identity\n"+wantIdentity) {
		t.Fatalf("cosign args = %q, want exact tag identity %q", args, wantIdentity)
	}
	if !strings.Contains(args, "--certificate-oidc-issuer\nhttps://token.actions.githubusercontent.com") {
		t.Fatalf("cosign args = %q, want OIDC issuer pin", args)
	}
	envRaw, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatalf("read captured cosign env: %v", err)
	}
	envLines := strings.Split(strings.TrimSpace(string(envRaw)), "\n")
	if len(envLines) != 2 {
		t.Fatalf("captured env lines = %q", envRaw)
	}
	for _, p := range envLines {
		if p == "" || strings.HasPrefix(p, defaultUpgradeStateDir) {
			t.Fatalf("dry-run cosign env path %q must be isolated from state dir %q", p, defaultUpgradeStateDir)
		}
	}
	if _, err := os.Stat(envLines[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run cosign temp HOME %q was not cleaned up: %v", envLines[0], err)
	}
	if _, err := os.Stat(defaultUpgradeStateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run touched persistent state dir %q: %v", defaultUpgradeStateDir, err)
	}
	got, _ := os.ReadFile(defaultManagedAgentTarget)
	if string(got) != "old" {
		t.Fatalf("dry-run modified target: %q", got)
	}

	hub.resetHitCounts()
	agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
		return "vulnfrog-agent v0.21.0+build.7\n", nil
	}
	_ = os.Remove(argsFile)
	_ = os.Remove(envFile)
	code, _, stderr = runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
	if code != 0 {
		t.Fatalf("cosign upgrade = %d, stderr: %s", code, stderr)
	}
	envRaw, err = os.ReadFile(envFile)
	if err != nil {
		t.Fatalf("read non-dry-run cosign env: %v", err)
	}
	envLines = strings.Split(strings.TrimSpace(string(envRaw)), "\n")
	if len(envLines) != 2 || envLines[0] != defaultUpgradeStateDir || envLines[1] != filepath.Join(defaultUpgradeStateDir, "cosign-cache") {
		t.Fatalf("non-dry-run cosign env = %q, want state dir paths", envRaw)
	}
}

func TestUpgradeAutoRejectsDisallowedFlags(t *testing.T) {
	setupUpgradeTestEnv(t)
	cfgPath := writeUpgradeConfig(t, "server_url: http://127.0.0.1:1\nauto_upgrade: true\n")
	cases := []struct {
		name string
		args []string
	}{
		{name: "auto insecure", args: []string{"--auto", "--insecure", "--config", cfgPath}},
		{name: "auto sha256", args: []string{"--auto", "--sha256", strings.Repeat("a", 64), "--config", cfgPath}},
		{name: "auto allow downgrade", args: []string{"--auto", "--allow-downgrade", "--config", cfgPath}},
		{name: "auto download url", args: []string{"--auto", "--download-url", "http://127.0.0.1:1", "--config", cfgPath}},
		{name: "auto checksums url", args: []string{"--auto", "--checksums-url", "http://127.0.0.1:1/SHA256SUMS", "--config", cfgPath}},
		{name: "auto version", args: []string{"--auto", "--version", "v0.21.0", "--config", cfgPath}},
		{name: "auto target", args: []string{"--auto", "--target", "/tmp/vulnfrog-agent", "--config", cfgPath}},
		{name: "auto restart false", args: []string{"--auto", "--restart=false", "--config", cfgPath}},
		{name: "from-server insecure", args: []string{"--from-server", "--insecure", "--config", cfgPath}},
		{name: "from-server sha256", args: []string{"--from-server", "--sha256", strings.Repeat("a", 64), "--config", cfgPath}},
		{name: "from-server download url", args: []string{"--from-server", "--download-url", "http://127.0.0.1:1", "--config", cfgPath}},
		{name: "from-server checksums url", args: []string{"--from-server", "--checksums-url", "http://127.0.0.1:1/SHA256SUMS", "--config", cfgPath}},
		{name: "from-server version", args: []string{"--from-server", "--version", "v0.21.0", "--config", cfgPath}},
		{name: "rollback restart false", args: []string{"--rollback-on-fail", "--restart=false", "--config", cfgPath}},
		{name: "rollback sha256", args: []string{"--rollback-on-fail", "--sha256", strings.Repeat("a", 64), "--config", cfgPath}},
		{name: "health timeout zero", args: []string{"--health-timeout", "0s", "--config", cfgPath}},
		{name: "health timeout negative", args: []string{"--health-timeout", "-1s", "--config", cfgPath}},
		{name: "invalid wave", args: []string{"--wave", "often", "--config", cfgPath}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runUpgradeCaptured(tc.args...)
			if code != 2 {
				t.Fatalf("runUpgrade exit = %d, want 2; stderr: %s", code, stderr)
			}
		})
	}
	t.Run("auto non-linux fails", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		agentUpgradeGOOS = "darwin"
		cfgPath := writeUpgradeConfig(t, "server_url: http://127.0.0.1:1\nauto_upgrade: true\n")
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 1 {
			t.Fatalf("runUpgrade exit = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "requires Linux") {
			t.Fatalf("stderr = %q, want Linux requirement", stderr)
		}
	})
}

func TestUpgradeAutoDisabledAndInactiveService(t *testing.T) {
	t.Run("auto_upgrade false prints opt-in notice without network", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n")
		seedManagedTarget(t, []byte("old"))
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "auto-upgrade disabled in agent config (set auto_upgrade: true to opt in)") {
			t.Fatalf("stdout = %q, want disabled notice", stdout)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 {
			t.Fatalf("disabled auto-upgrade made network requests: %d/%d/%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified while auto_upgrade disabled: %q", got)
		}
	})

	t.Run("env kill switch disables auto-upgrade", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		t.Setenv("VULNFROG_AUTO_UPGRADE", "false")
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "auto-upgrade disabled in agent config") {
			t.Fatalf("stdout = %q, want disabled notice", stdout)
		}
		if hub.versionHitCount() != 0 {
			t.Fatalf("kill switch still made %d version requests", hub.versionHitCount())
		}
	})

	t.Run("cleanly inactive systemctl exit 3 skips", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		agentUpgradeSystemctlIsActive = defaultAgentUpgradeSystemctlIsActive
		agentUpgradeRunCmd = func(name string, args ...string) error {
			return exec.Command("sh", "-c", "exit 3").Run()
		}
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "vulnfrog-agent is not active; skipping automatic upgrade") {
			t.Fatalf("stdout = %q, want inactive skip notice", stdout)
		}
		if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 {
			t.Fatalf("inactive service still triggered network requests")
		}
	})

	t.Run("unexpected systemctl failure fails closed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		agentUpgradeSystemctlIsActive = defaultAgentUpgradeSystemctlIsActive
		agentUpgradeRunCmd = func(name string, args ...string) error {
			return errors.New("systemctl unavailable")
		}
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "check vulnfrog-agent service") {
			t.Fatalf("stderr = %q, want service check failure", stderr)
		}
		if hub.versionHitCount() != 0 {
			t.Fatal("systemctl failure still fetched version metadata")
		}
	})

	t.Run("auto unsigned hub fails closed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.bundle = nil
		hub.sig = nil
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, "", ""))
		seedManagedTarget(t, []byte("old"))
		agentUpgradeLookPath = func(string) (string, error) { return "", errors.New("cosign not found") }
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code == 0 {
			t.Fatalf("unsigned auto upgrade succeeded")
		}
		if !strings.Contains(stderr, "cosign") {
			t.Fatalf("stderr = %q, want cosign failure", stderr)
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("unsigned binary downloaded %d times", hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified on unsigned auto upgrade: %q", got)
		}
	})

	t.Run("missing managed target fails closed before network", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code == 0 {
			t.Fatalf("missing managed target accepted")
		}
		if hub.versionHitCount() != 0 {
			t.Fatal("missing managed target still fetched version metadata")
		}
		if !strings.Contains(stderr, "managed agent target") {
			t.Fatalf("stderr = %q, want managed target error", stderr)
		}
	})

	t.Run("symlink managed target fails closed before network", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		realTarget := filepath.Join(t.TempDir(), "real-agent")
		if err := os.WriteFile(realTarget, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realTarget, defaultManagedAgentTarget); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code == 0 {
			t.Fatalf("symlink managed target accepted")
		}
		if hub.versionHitCount() != 0 {
			t.Fatal("symlink target still fetched version metadata")
		}
		if !strings.Contains(stderr, "symlink") {
			t.Fatalf("stderr = %q, want symlink rejection", stderr)
		}
	})
}

func TestUpgradeAutoVersionPolicy(t *testing.T) {
	t.Run("prerelease skipped on stable host", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0-rc.1")
		hub.version = "v0.21.0-rc.1"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "skipping prerelease") {
			t.Fatalf("stdout = %q, want prerelease skip notice", stdout)
		}
		if hub.sumsHitCount() != 0 || hub.binaryHitCount() != 0 {
			t.Fatalf("prerelease skip still fetched sums/binary: %d/%d", hub.sumsHitCount(), hub.binaryHitCount())
		}
	})

	t.Run("already up to date exits cleanly", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.20.0")
		hub.version = "v0.20.0"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "already up to date") {
			t.Fatalf("stdout = %q, want up-to-date notice", stdout)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatalf("up-to-date run fetched checksums %d times", hub.sumsHitCount())
		}
	})

	t.Run("downgrade refused", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		agentUpgradeCurrentVersion = "v0.22.0"
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "refusing downgrade") {
			t.Fatalf("stderr = %q, want downgrade refusal", stderr)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatalf("downgrade run fetched checksums %d times", hub.sumsHitCount())
		}
	})

	t.Run("hub version spoofing rejects signed older header before download", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.20.0")
		hub.version = "v0.21.0"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code == 0 {
			t.Fatal("Hub version spoofing accepted")
		}
		if !strings.Contains(stderr, "does not match server version") && !strings.Contains(stderr, "not newer") {
			t.Fatalf("stderr = %q, want signed header mismatch", stderr)
		}
		if hub.binaryHitCount() != 0 {
			t.Fatalf("spoofed upgrade downloaded binary %d times", hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified on spoofed upgrade: %q", got)
		}
	})

	t.Run("invalid current version fails closed", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		agentUpgradeCurrentVersion = "not-a-semver"
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code == 0 {
			t.Fatal("invalid current version accepted")
		}
		if !strings.Contains(stderr, "invalid current agent version") {
			t.Fatalf("stderr = %q, want invalid current version", stderr)
		}
	})

	t.Run("config flipped off during download aborts before swap", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		hub.onBinary = func() {
			_ = os.WriteFile(cfgPath, []byte("server_url: "+srv.URL+"\nauto_upgrade: false\n"+inlinePubKeyYAML(hub.pubPEM)), 0o600)
		}
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "auto-upgrade disabled in agent config") {
			t.Fatalf("stdout = %q, want disabled notice", stdout)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified after config opt-in flipped off: %q", got)
		}
		if _, err := os.Stat(defaultManagedAgentTarget + ".prev"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup created despite re-verify abort: %v", err)
		}
	})
}

func TestUpgradeAutoWaveGating(t *testing.T) {
	fixedNow := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	published := func(hoursAgo int) string {
		return fixedNow.Add(-time.Duration(hoursAgo) * time.Hour).Format(time.RFC3339)
	}
	newWaveCase := func(t *testing.T, wave string) (*testUpgradeHub, string) {
		t.Helper()
		setupUpgradeTestEnv(t)
		agentUpgradeNow = func() time.Time { return fixedNow }
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.version = "v0.21.0"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, wave))
		seedManagedTarget(t, []byte("old"))
		return hub, cfgPath
	}

	t.Run("canary allows immediately with missing published_at", func(t *testing.T) {
		hub, cfgPath := newWaveCase(t, "canary")
		hub.publishedAt = ""
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath, "--health-timeout", "10ms")
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, hub.binary) {
			t.Fatal("canary wave did not install immediately")
		}
	})

	t.Run("standard defers recent publication", func(t *testing.T) {
		hub, cfgPath := newWaveCase(t, "standard")
		hub.publishedAt = published(23)
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "deferring upgrade") {
			t.Fatalf("stdout = %q, want deferral notice", stdout)
		}
		if hub.sumsHitCount() != 0 || hub.binaryHitCount() != 0 {
			t.Fatalf("deferred wave fetched sums/binary: %d/%d", hub.sumsHitCount(), hub.binaryHitCount())
		}
	})

	t.Run("standard allows after 24h", func(t *testing.T) {
		hub, cfgPath := newWaveCase(t, "standard")
		hub.publishedAt = published(25)
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath, "--health-timeout", "10ms")
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, hub.binary) {
			t.Fatal("standard wave did not install after 24h")
		}
	})

	t.Run("late defers before 72h", func(t *testing.T) {
		hub, cfgPath := newWaveCase(t, "late")
		hub.publishedAt = published(71)
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "deferring upgrade") {
			t.Fatalf("stdout = %q, want deferral notice", stdout)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatalf("deferred late wave fetched checksums %d times", hub.sumsHitCount())
		}
	})

	t.Run("late allows after 72h", func(t *testing.T) {
		hub, cfgPath := newWaveCase(t, "late")
		hub.publishedAt = published(73)
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath, "--health-timeout", "10ms")
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, hub.binary) {
			t.Fatal("late wave did not install after 72h")
		}
	})

	t.Run("standard defers missing or invalid published_at", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			pubAt string
		}{
			{name: "missing", pubAt: ""},
			{name: "invalid", pubAt: "not-a-timestamp"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				hub, cfgPath := newWaveCase(t, "standard")
				hub.publishedAt = tc.pubAt
				code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
				if code != 0 {
					t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
				}
				if !strings.Contains(stdout, "deferring upgrade") {
					t.Fatalf("stdout = %q, want deferral notice", stdout)
				}
				if hub.sumsHitCount() != 0 {
					t.Fatalf("invalid published_at still fetched checksums")
				}
			})
		}
	})

	t.Run("env wave overrides config wave", func(t *testing.T) {
		hub, cfgPath := newWaveCase(t, "standard")
		hub.publishedAt = published(25)
		t.Setenv("VULNFROG_AUTO_UPGRADE_WAVE", "late")
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "deferring upgrade") {
			t.Fatalf("stdout = %q, want late wave deferral", stdout)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatalf("env late wave still fetched checksums")
		}
	})

	t.Run("flag wave overrides env and config", func(t *testing.T) {
		hub, cfgPath := newWaveCase(t, "late")
		hub.publishedAt = published(1)
		t.Setenv("VULNFROG_AUTO_UPGRADE_WAVE", "late")
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath, "--wave", "canary", "--health-timeout", "10ms")
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, hub.binary) {
			t.Fatal("flag wave override did not install immediately")
		}
	})

	t.Run("explicit wave gates from-server manual", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		agentUpgradeNow = func() time.Time { return fixedNow }
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.publishedAt = published(23)
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, stdout, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget, "--wave", "standard")
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "deferring upgrade") {
			t.Fatalf("stdout = %q, want deferral notice", stdout)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatal("explicit wave deferral fetched checksums")
		}
	})
}

func TestUpgradeAutoFailedReleaseSuppression(t *testing.T) {
	t.Run("smoke test failure records digest and next run skips", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
			return "", errors.New("smoke execution failed")
		}
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "smoke test") {
			t.Fatalf("stderr = %q, want smoke test failure", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified on smoke failure: %q", got)
		}
		st := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		digest := sha256HexForTest(bin)
		rec, ok := st.FailedDigests[digest]
		if !ok {
			t.Fatalf("failed digest %s not recorded in state: %+v", digest, st.FailedDigests)
		}
		if rec.Version != "v0.21.0" {
			t.Fatalf("failed record version = %q, want v0.21.0", rec.Version)
		}
		if !strings.Contains(rec.Reason, "smoke execution failed") {
			t.Fatalf("failed record reason = %q", rec.Reason)
		}
		if st.PendingTx != nil {
			t.Fatalf("pending tx should be nil after smoke failure: %+v", st.PendingTx)
		}
		if hub.binaryHitCount() != 1 {
			t.Fatalf("binary hits after smoke failure = %d, want 1", hub.binaryHitCount())
		}
		agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
			return "vulnfrog-agent v0.21.0\n", nil
		}
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("second run = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "skipping previously failed release") {
			t.Fatalf("stdout = %q, want failed release skip notice", stdout)
		}
		if hub.binaryHitCount() != 1 {
			t.Fatalf("second run downloaded failed release again, hits = %d", hub.binaryHitCount())
		}
		got, _ = os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified after failed release skip: %q", got)
		}
	})

	t.Run("smoke version mismatch records digest", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old"))
		agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
			return "vulnfrog-agent v0.22.0\n", nil
		}
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "does not match expected version") {
			t.Fatalf("stderr = %q, want version mismatch", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified on smoke version mismatch: %q", got)
		}
		st := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if _, ok := st.FailedDigests[sha256HexForTest(bin)]; !ok {
			t.Fatalf("failed digest not recorded for version mismatch: %+v", st.FailedDigests)
		}
	})
}

func TestUpgradeAutoRollbackOnFail(t *testing.T) {
	t.Run("restart failure rolls back and records digest", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		old := []byte("old-binary")
		seedManagedTarget(t, old)
		var restartCalls, activeCalls int
		agentUpgradeSystemctlRestart = func() error {
			restartCalls++
			if restartCalls == 1 {
				return errors.New("restart failed")
			}
			return nil
		}
		agentUpgradeSystemctlIsActive = func() (bool, error) {
			activeCalls++
			return true, nil
		}
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "rolled back") || !strings.Contains(stderr, "restart failed") {
			t.Fatalf("stderr = %q, want restart failure and rollback diagnostic", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, old) {
			t.Fatalf("target not restored after restart failure: %q", got)
		}
		if restartCalls != 2 {
			t.Fatalf("restart calls = %d, want 2 (upgrade + rollback)", restartCalls)
		}
		if activeCalls != 2 {
			t.Fatalf("active checks = %d, want 2 (pre-check + rollback health)", activeCalls)
		}
		st := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if st.PendingTx != nil {
			t.Fatalf("pending tx should be cleared after successful restore: %+v", st.PendingTx)
		}
		rec, ok := st.FailedDigests[sha256HexForTest(bin)]
		if !ok {
			t.Fatalf("failed digest missing after restart failure: %+v", st.FailedDigests)
		}
		if !strings.Contains(rec.Reason, "restart failed") {
			t.Fatalf("failed reason = %q, want restart failed", rec.Reason)
		}
		assertNoUpgradeTempFiles(t, filepath.Dir(defaultManagedAgentTarget))
	})

	t.Run("rollback restart failure retains pending tx", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		old := []byte("old-binary")
		seedManagedTarget(t, old)
		var restartCalls int
		agentUpgradeSystemctlRestart = func() error {
			restartCalls++
			return errors.New("restart blocked")
		}
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
		if code != 1 {
			t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
		}
		if !strings.Contains(stderr, "rollback failed") || !strings.Contains(stderr, "restart blocked") {
			t.Fatalf("stderr = %q, want rollback restart failure", stderr)
		}
		if restartCalls != 2 {
			t.Fatalf("restart calls = %d, want 2", restartCalls)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, old) {
			t.Fatalf("target not restored after rollback restart failure: %q", got)
		}
		st := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if st.PendingTx == nil || !st.PendingTx.RollbackPending {
			t.Fatalf("pending tx must be retained with RollbackPending after rollback restart failure: %+v", st.PendingTx)
		}
		if _, ok := st.FailedDigests[sha256HexForTest(bin)]; !ok {
			t.Fatalf("failed digest missing after rollback restart failure: %+v", st.FailedDigests)
		}
	})

	t.Run("rollback is-active failure retains pending tx", func(t *testing.T) {
		cases := []struct {
			name      string
			activeFn  func() (bool, error)
			wantError string
		}{
			{name: "inactive", activeFn: func() (bool, error) { return false, nil }, wantError: "not active"},
			{name: "systemctl error", activeFn: func() (bool, error) { return false, errors.New("is-active failed") }, wantError: "is-active failed"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				setupUpgradeTestEnv(t)
				bin := testAgentBinary(t)
				hub := newTestUpgradeHub(t, bin, "v0.21.0")
				srv := hub.start(t)
				cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
				old := []byte("old-binary")
				seedManagedTarget(t, old)
				agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
					return agentUpgradeServiceStatus{Active: false}, nil
				}
				var activeCalls, restartCalls int
				agentUpgradeSystemctlIsActive = func() (bool, error) {
					activeCalls++
					if activeCalls == 1 {
						return true, nil
					}
					return tc.activeFn()
				}
				agentUpgradeSystemctlRestart = func() error {
					restartCalls++
					return nil
				}
				code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
				if code != 1 {
					t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
				}
				if !strings.Contains(stderr, "rollback failed") || !strings.Contains(stderr, tc.wantError) {
					t.Fatalf("stderr = %q, want rollback recovery failure %q", stderr, tc.wantError)
				}
				if restartCalls != 2 {
					t.Fatalf("restart calls = %d, want 2", restartCalls)
				}
				if activeCalls != 2 {
					t.Fatalf("active calls = %d, want 2", activeCalls)
				}
				got, _ := os.ReadFile(defaultManagedAgentTarget)
				if !bytes.Equal(got, old) {
					t.Fatalf("target not restored after rollback is-active failure: %q", got)
				}
				st := readUpgradeStateForTest(t, defaultUpgradeStateDir)
				if st.PendingTx == nil || !st.PendingTx.RollbackPending {
					t.Fatalf("pending tx must be retained with RollbackPending after rollback is-active failure: %+v", st.PendingTx)
				}
				if _, ok := st.FailedDigests[sha256HexForTest(bin)]; !ok {
					t.Fatalf("failed digest missing after rollback is-active failure: %+v", st.FailedDigests)
				}
			})
		}
	})

	t.Run("mid-window health failures roll back", func(t *testing.T) {
		cases := []struct {
			name      string
			second    agentUpgradeServiceStatus
			secondErr error
			wantError string
		}{
			{name: "active drop", second: agentUpgradeServiceStatus{Active: false, MainPID: 100}, wantError: "not active"},
			{name: "MainPID missing", second: agentUpgradeServiceStatus{Active: true, MainPID: 0}, wantError: "MainPID"},
			{name: "MainPID change", second: agentUpgradeServiceStatus{Active: true, MainPID: 200}, wantError: "MainPID changed"},
			{name: "NRestarts increment", second: agentUpgradeServiceStatus{Active: true, MainPID: 100, NRestarts: 1}, wantError: "NRestarts"},
			{name: "stale executable", second: agentUpgradeServiceStatus{Active: true, MainPID: 100, ExeStaleOrDeleted: true}, wantError: "stale or deleted"},
			{name: "inspect error", secondErr: errors.New("systemctl show failed"), wantError: "systemctl show failed"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				setupUpgradeTestEnv(t)
				bin := testAgentBinary(t)
				hub := newTestUpgradeHub(t, bin, "v0.21.0")
				srv := hub.start(t)
				cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
				old := []byte("old-binary")
				seedManagedTarget(t, old)
				agentUpgradeHealthPollInterval = time.Millisecond
				var inspectCalls int32
				agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
					switch atomic.AddInt32(&inspectCalls, 1) {
					case 1:
						return agentUpgradeServiceStatus{Active: true, MainPID: 99, StartMono: 1}, nil
					case 2:
						return agentUpgradeServiceStatus{Active: true, MainPID: 100, StartMono: 2}, nil
					default:
						return tc.second, tc.secondErr
					}
				}
				var restartCalls int
				agentUpgradeSystemctlRestart = func() error {
					restartCalls++
					return nil
				}
				code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath, "--health-timeout", "40ms")
				if code != 1 {
					t.Fatalf("runUpgrade = %d, want 1; stderr: %s", code, stderr)
				}
				if !strings.Contains(stderr, tc.wantError) {
					t.Fatalf("stderr = %q, want %q", stderr, tc.wantError)
				}
				if !strings.Contains(stderr, "rolled back") {
					t.Fatalf("stderr = %q, want rollback notice", stderr)
				}
				got, _ := os.ReadFile(defaultManagedAgentTarget)
				if !bytes.Equal(got, old) {
					t.Fatalf("target not restored after %s: %q", tc.name, got)
				}
				if restartCalls != 2 {
					t.Fatalf("restart calls = %d, want 2", restartCalls)
				}
				st := readUpgradeStateForTest(t, defaultUpgradeStateDir)
				if st.PendingTx != nil {
					t.Fatalf("pending tx should be cleared: %+v", st.PendingTx)
				}
				if _, ok := st.FailedDigests[sha256HexForTest(bin)]; !ok {
					t.Fatalf("failed digest not recorded for %s", tc.name)
				}
			})
		}
	})

	t.Run("healthy stability window succeeds", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		seedManagedTarget(t, []byte("old-binary"))
		agentUpgradeHealthPollInterval = time.Millisecond
		var inspectCalls int32
		var currentPID int32 = 776
		agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
			atomic.AddInt32(&inspectCalls, 1)
			pid := int(atomic.LoadInt32(&currentPID))
			return agentUpgradeServiceStatus{Active: true, MainPID: pid, StartMono: uint64(pid), NRestarts: 2}, nil
		}
		var restartCalls int
		agentUpgradeSystemctlRestart = func() error {
			restartCalls++
			atomic.AddInt32(&currentPID, 1)
			return nil
		}
		code, _, stderr := runUpgradeCaptured("--auto", "--config", cfgPath, "--health-timeout", "12ms")
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if restartCalls != 1 {
			t.Fatalf("restart calls = %d, want 1", restartCalls)
		}
		if atomic.LoadInt32(&inspectCalls) < 2 {
			t.Fatalf("health inspection calls = %d, want multiple samples", inspectCalls)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatal("target not replaced on healthy upgrade")
		}
		st := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if st.PendingTx != nil {
			t.Fatalf("pending tx should be cleared after success: %+v", st.PendingTx)
		}
		if len(st.FailedDigests) != 0 {
			t.Fatalf("failed digests should be empty: %+v", st.FailedDigests)
		}
		assertNoUpgradeTempFiles(t, filepath.Dir(defaultManagedAgentTarget))
	})
}

func TestUpgradeFromServerStrictTransportAndPathA(t *testing.T) {
	t.Run("path A swap without rollback", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.version = "v0.21.0"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		agentReleaseBaseURL = func(string) string {
			t.Fatal("from-server must not fall back to GitHub")
			return ""
		}
		var smokeCalls int32
		agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
			atomic.AddInt32(&smokeCalls, 1)
			return "vulnfrog-agent v0.21.0\n", nil
		}
		code, stdout, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "verified sha256:") {
			t.Fatalf("stdout = %q, want verified sha256", stdout)
		}
		if atomic.LoadInt32(&smokeCalls) != 1 {
			t.Fatalf("smoke test calls = %d, want 1", smokeCalls)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatal("target not replaced on from-server Path A")
		}
		if _, err := os.Stat(defaultManagedAgentTarget + ".prev"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Path A created backup file: %v", err)
		}
		if _, err := os.Stat(filepath.Join(defaultUpgradeStateDir, "state.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Path A created state.json: %v", err)
		}
		assertNoUpgradeTempFiles(t, filepath.Dir(defaultManagedAgentTarget))
	})

	t.Run("redirects refused in strict mirror mode", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		validSrv := hub.start(t)
		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, validSrv.URL+r.URL.Path, http.StatusFound)
		}))
		t.Cleanup(redirectSrv.Close)
		cfgPath := writeUpgradeConfig(t, "server_url: "+redirectSrv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("strict mirror mode followed a redirect")
		}
		if !strings.Contains(stderr, "refusing redirect in strict mirror mode") {
			t.Fatalf("stderr = %q, want redirect rejection", stderr)
		}
		if hub.versionHitCount() != 0 || hub.sumsHitCount() != 0 || hub.binaryHitCount() != 0 {
			t.Fatalf("redirect target was reached: version=%d sums=%d binary=%d", hub.versionHitCount(), hub.sumsHitCount(), hub.binaryHitCount())
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified after redirect: %q", got)
		}
	})

	t.Run("no GitHub fallback on 404", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		hub := newTestUpgradeHub(t, testAgentBinary(t), "v0.21.0")
		srv := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(srv.Close)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		agentReleaseBaseURL = func(string) string {
			t.Fatal("from-server must not fall back to GitHub on 404")
			return ""
		}
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("from-server 404 succeeded")
		}
		if !strings.Contains(stderr, "fetch server version") {
			t.Fatalf("stderr = %q, want version fetch failure", stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if string(got) != "old" {
			t.Fatalf("target modified on 404 fallback attempt: %q", got)
		}
	})

	t.Run("server_url with path rejected", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		hub := newTestUpgradeHub(t, testAgentBinary(t), "v0.21.0")
		cfgPath := writeUpgradeConfig(t, "server_url: http://127.0.0.1:1/prefix\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("server_url with path accepted")
		}
		if !strings.Contains(stderr, "invalid server_url") {
			t.Fatalf("stderr = %q, want invalid server_url", stderr)
		}
	})

	t.Run("generation query pinned on all mirror requests", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		hub.generation = "Gen_2026-01"
		hub.requireGen = true
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code != 0 {
			t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr)
		}
		got, _ := os.ReadFile(defaultManagedAgentTarget)
		if !bytes.Equal(got, bin) {
			t.Fatal("generation pinned upgrade did not replace target")
		}
		if hub.sumsHitCount() == 0 || hub.sigHitCount() == 0 || hub.binaryHitCount() == 0 {
			t.Fatalf("missing generation-pinned requests: sums=%d sig=%d binary=%d", hub.sumsHitCount(), hub.sigHitCount(), hub.binaryHitCount())
		}
	})

	t.Run("invalid generation rejected", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		hub := newTestUpgradeHub(t, testAgentBinary(t), "v0.21.0")
		hub.generation = "bad.gen"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("invalid generation accepted")
		}
		if !strings.Contains(stderr, "invalid generation") {
			t.Fatalf("stderr = %q, want invalid generation", stderr)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatal("invalid generation still fetched checksums")
		}
	})

	t.Run("whitespace padded generation rejected", func(t *testing.T) {
		setupUpgradeTestEnv(t)
		hub := newTestUpgradeHub(t, testAgentBinary(t), "v0.21.0")
		hub.generation = " Gen_2026-01"
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, "server_url: "+srv.URL+"\n"+inlinePubKeyYAML(hub.pubPEM))
		seedManagedTarget(t, []byte("old"))
		code, _, stderr := runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget)
		if code == 0 {
			t.Fatal("whitespace-padded generation accepted")
		}
		if !strings.Contains(stderr, "invalid generation") {
			t.Fatalf("stderr = %q, want invalid generation", stderr)
		}
		if hub.sumsHitCount() != 0 {
			t.Fatal("whitespace-padded generation still fetched checksums")
		}
	})
}

func TestUpgradeRollbackRequiresCryptographicVerification(t *testing.T) {
	setupUpgradeTestEnv(t)
	asset := upgradeAssetName()
	bin := testAgentBinary(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/"+asset, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bin) })
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(upgradeTestSums(asset, bin)) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	target := filepath.Join(t.TempDir(), "vulnfrog-agent")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	var smokeCalls int32
	agentUpgradeSmokeTest = func(ctx context.Context, path string) (string, error) {
		atomic.AddInt32(&smokeCalls, 1)
		return "vulnfrog-agent v0.21.0\n", nil
	}
	agentUpgradeLookPath = func(string) (string, error) { return "", errors.New("cosign not found") }
	code, _, stderr := runUpgradeCaptured("--download-url", srv.URL, "--target", target, "--rollback-on-fail", "--health-timeout", "5ms")
	if code == 0 {
		t.Fatal("rollback-on-fail accepted unsigned download")
	}
	if atomic.LoadInt32(&smokeCalls) != 0 {
		t.Fatalf("staged binary smoke test ran %d times without cryptographic verification", smokeCalls)
	}
	if !strings.Contains(stderr, "cosign") {
		t.Fatalf("stderr = %q, want cosign requirement", stderr)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old" {
		t.Fatalf("target modified without cryptographic verification: %q", got)
	}
}

func TestUpgradeCrashRecovery(t *testing.T) {
	oldBin := []byte("old-binary")
	newBin := []byte("new-binary")
	newDigest := sha256HexForTest(newBin)

	seedPending := func(t *testing.T, targetContent, backupContent []byte, missingBackup bool) (*upgradeState, string, string) {
		t.Helper()
		setupUpgradeTestEnv(t)
		targetPath := defaultManagedAgentTarget
		backupPath := targetPath + ".prev"
		if !missingBackup {
			if err := os.WriteFile(backupPath, backupContent, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(targetPath, targetContent, 0o755); err != nil {
			t.Fatal(err)
		}
		state := newUpgradeState()
		state.PendingTx = &pendingUpgradeTx{
			FromVersion:  "v0.20.0",
			ToVersion:    "v0.21.0",
			TargetPath:   targetPath,
			BackupPath:   backupPath,
			BinarySHA256: newDigest,
			StartedAt:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		if err := saveUpgradeState(defaultUpgradeStateDir, state); err != nil {
			t.Fatalf("seed pending state: %v", err)
		}
		return state, targetPath, backupPath
	}

	t.Run("case A healthy active clears pending", func(t *testing.T) {
		state, targetPath, _ := seedPending(t, newBin, oldBin, false)
		var restartCalls int
		agentUpgradeSystemctlRestart = func() error { restartCalls++; return nil }
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
		if code != 0 || err != nil {
			t.Fatalf("recoverPendingTx = (%d, %v), want (0, nil)", code, err)
		}
		if restartCalls != 0 {
			t.Fatalf("healthy active service was restarted %d times", restartCalls)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx != nil {
			t.Fatalf("pending tx not cleared: %+v", persisted.PendingTx)
		}
		if len(persisted.FailedDigests) != 0 {
			t.Fatalf("unexpected failed digests: %+v", persisted.FailedDigests)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, newBin) {
			t.Fatalf("target changed during healthy recovery: %q", got)
		}
	})

	t.Run("case A inactive or stale restart then healthy", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status agentUpgradeServiceStatus
		}{
			{name: "inactive", status: agentUpgradeServiceStatus{Active: false}},
			{name: "stale exe", status: agentUpgradeServiceStatus{Active: true, MainPID: 10, ExeStaleOrDeleted: true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				state, targetPath, _ := seedPending(t, newBin, oldBin, false)
				agentUpgradeHealthPollInterval = time.Millisecond
				var inspectCalls int32
				agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
					if atomic.AddInt32(&inspectCalls, 1) == 1 {
						return tc.status, nil
					}
					return agentUpgradeServiceStatus{Active: true, MainPID: 55}, nil
				}
				var restartCalls int
				agentUpgradeSystemctlRestart = func() error { restartCalls++; return nil }
				code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 6*time.Millisecond)
				if code != 0 || err != nil {
					t.Fatalf("recoverPendingTx = (%d, %v), want (0, nil)", code, err)
				}
				if restartCalls != 1 {
					t.Fatalf("restart calls = %d, want 1", restartCalls)
				}
				persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
				if persisted.PendingTx != nil {
					t.Fatalf("pending tx not cleared: %+v", persisted.PendingTx)
				}
				got, _ := os.ReadFile(targetPath)
				if !bytes.Equal(got, newBin) {
					t.Fatalf("target changed: %q", got)
				}
			})
		}
	})

	t.Run("case A unhealthy rolls back and records failed digest", func(t *testing.T) {
		state, targetPath, _ := seedPending(t, newBin, oldBin, false)
		agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
			return agentUpgradeServiceStatus{Active: false}, nil
		}
		var restartCalls, activeCalls int
		agentUpgradeSystemctlRestart = func() error { restartCalls++; return nil }
		agentUpgradeSystemctlIsActive = func() (bool, error) { activeCalls++; return true, nil }
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
		if code != 1 || err == nil {
			t.Fatalf("recoverPendingTx = (%d, %v), want exit 1", code, err)
		}
		if !strings.Contains(err.Error(), "restored previous binary") {
			t.Fatalf("error = %v, want restored previous binary", err)
		}
		if restartCalls != 2 {
			t.Fatalf("restart calls = %d, want 2", restartCalls)
		}
		if activeCalls != 1 {
			t.Fatalf("active checks = %d, want 1", activeCalls)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, oldBin) {
			t.Fatalf("target not rolled back: %q", got)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx != nil {
			t.Fatalf("pending tx should be cleared after restore: %+v", persisted.PendingTx)
		}
		rec, ok := persisted.FailedDigests[newDigest]
		if !ok {
			t.Fatalf("failed digest not recorded during rollback: %+v", persisted.FailedDigests)
		}
		if rec.Version != "v0.21.0" {
			t.Fatalf("failed record version = %q, want v0.21.0", rec.Version)
		}
	})

	t.Run("case A restore failure retains pending tx", func(t *testing.T) {
		state, targetPath, backupPath := seedPending(t, newBin, nil, true)
		agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
			return agentUpgradeServiceStatus{Active: false}, nil
		}
		var restartCalls int
		agentUpgradeSystemctlRestart = func() error { restartCalls++; return nil }
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
		if code != 1 || err == nil {
			t.Fatalf("recoverPendingTx = (%d, %v), want exit 1", code, err)
		}
		if !strings.Contains(err.Error(), "rollback failed") {
			t.Fatalf("error = %v, want rollback failed", err)
		}
		if restartCalls != 1 {
			t.Fatalf("restart calls = %d, want 1", restartCalls)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, newBin) {
			t.Fatalf("target changed despite failed restore: %q", got)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx == nil || persisted.PendingTx.BackupPath != backupPath {
			t.Fatalf("pending tx must be retained after restore failure: %+v", persisted.PendingTx)
		}
		if _, ok := persisted.FailedDigests[newDigest]; !ok {
			t.Fatalf("failed digest not recorded: %+v", persisted.FailedDigests)
		}
	})

	t.Run("rollback pending after restore rename recovers service", func(t *testing.T) {
		state, targetPath, _ := seedPending(t, oldBin, oldBin, false)
		state.PendingTx.RollbackPending = true
		state.recordFailure(newDigest, "v0.21.0", "health check failed")
		if err := saveUpgradeState(defaultUpgradeStateDir, state); err != nil {
			t.Fatalf("seed rollback pending state: %v", err)
		}
		var restartCalls, activeCalls int
		agentUpgradeSystemctlRestart = func() error { restartCalls++; return nil }
		agentUpgradeSystemctlIsActive = func() (bool, error) { activeCalls++; return true, nil }
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
		if code != 0 || err != nil {
			t.Fatalf("recoverPendingTx = (%d, %v), want (0, nil)", code, err)
		}
		if restartCalls != 1 {
			t.Fatalf("restart calls = %d, want 1", restartCalls)
		}
		if activeCalls != 1 {
			t.Fatalf("active checks = %d, want 1", activeCalls)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, oldBin) {
			t.Fatalf("target changed during rollback recovery: %q", got)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx != nil {
			t.Fatalf("pending tx not cleared after rollback recovery: %+v", persisted.PendingTx)
		}
		if _, ok := persisted.FailedDigests[newDigest]; !ok {
			t.Fatalf("failed digest lost during rollback recovery: %+v", persisted.FailedDigests)
		}
	})

	t.Run("rollback pending before restore rename restores backup", func(t *testing.T) {
		state, targetPath, _ := seedPending(t, newBin, oldBin, false)
		state.PendingTx.RollbackPending = true
		state.recordFailure(newDigest, "v0.21.0", "restart failed")
		if err := saveUpgradeState(defaultUpgradeStateDir, state); err != nil {
			t.Fatalf("seed rollback pending state: %v", err)
		}
		var restartCalls, activeCalls int
		agentUpgradeSystemctlRestart = func() error { restartCalls++; return nil }
		agentUpgradeSystemctlIsActive = func() (bool, error) { activeCalls++; return true, nil }
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
		if code != 0 || err != nil {
			t.Fatalf("recoverPendingTx = (%d, %v), want (0, nil)", code, err)
		}
		if restartCalls != 1 {
			t.Fatalf("restart calls = %d, want 1", restartCalls)
		}
		if activeCalls != 1 {
			t.Fatalf("active checks = %d, want 1", activeCalls)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, oldBin) {
			t.Fatalf("target not restored from backup: %q", got)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx != nil {
			t.Fatalf("pending tx not cleared after rollback restore: %+v", persisted.PendingTx)
		}
		if _, ok := persisted.FailedDigests[newDigest]; !ok {
			t.Fatalf("failed digest lost during rollback restore: %+v", persisted.FailedDigests)
		}
	})

	t.Run("case B crash before swap clears pending", func(t *testing.T) {
		state, targetPath, _ := seedPending(t, oldBin, oldBin, false)
		var activeCalls, restartCalls int
		agentUpgradeSystemctlIsActive = func() (bool, error) { activeCalls++; return false, nil }
		agentUpgradeSystemctlRestart = func() error { restartCalls++; return nil }
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
		if code != 0 || err != nil {
			t.Fatalf("recoverPendingTx = (%d, %v), want (0, nil)", code, err)
		}
		if activeCalls != 0 || restartCalls != 0 {
			t.Fatalf("case B clean pre-swap state called service hooks: active=%d restart=%d", activeCalls, restartCalls)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx != nil {
			t.Fatalf("pending tx not cleared: %+v", persisted.PendingTx)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, oldBin) {
			t.Fatalf("target changed: %q", got)
		}
	})

	t.Run("case B modified target active clears pending without overwrite", func(t *testing.T) {
		custom := []byte("operator-installed")
		state, targetPath, _ := seedPending(t, custom, oldBin, false)
		var activeCalls int
		agentUpgradeSystemctlIsActive = func() (bool, error) { activeCalls++; return true, nil }
		code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
		if code != 0 || err != nil {
			t.Fatalf("recoverPendingTx = (%d, %v), want (0, nil)", code, err)
		}
		if activeCalls != 1 {
			t.Fatalf("active checks = %d, want 1", activeCalls)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, custom) {
			t.Fatalf("case B overwrote modified target: %q", got)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx != nil {
			t.Fatalf("pending tx not cleared: %+v", persisted.PendingTx)
		}
	})

	t.Run("case B modified target inactive fails closed and retains pending", func(t *testing.T) {
		custom := []byte("operator-installed")
		for _, tc := range []struct {
			name string
			fn   func() (bool, error)
		}{
			{name: "inactive", fn: func() (bool, error) { return false, nil }},
			{name: "systemctl error", fn: func() (bool, error) { return false, errors.New("systemctl failed") }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				setupUpgradeTestEnv(t)
				targetPath := defaultManagedAgentTarget
				backupPath := targetPath + ".prev"
				if err := os.WriteFile(backupPath, oldBin, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(targetPath, custom, 0o755); err != nil {
					t.Fatal(err)
				}
				state := newUpgradeState()
				state.PendingTx = &pendingUpgradeTx{FromVersion: "v0.20.0", ToVersion: "v0.21.0", TargetPath: targetPath, BackupPath: backupPath, BinarySHA256: newDigest, StartedAt: time.Now().UTC()}
				if err := saveUpgradeState(defaultUpgradeStateDir, state); err != nil {
					t.Fatal(err)
				}
				agentUpgradeSystemctlIsActive = tc.fn
				code, err := recoverPendingTx(state, defaultUpgradeStateDir, targetPath, 5*time.Millisecond)
				if code != 1 || err == nil {
					t.Fatalf("recoverPendingTx = (%d, %v), want exit 1", code, err)
				}
				if err.Error() != "unresolved pending transaction with modified target binary; manual intervention required" {
					t.Fatalf("error = %q, want exact unresolved message", err.Error())
				}
				got, _ := os.ReadFile(targetPath)
				if !bytes.Equal(got, custom) {
					t.Fatalf("target overwritten in case B: %q", got)
				}
				persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
				if persisted.PendingTx == nil {
					t.Fatalf("pending tx must be retained on unresolved case B")
				}
			})
		}
	})

	t.Run("dry-run never mutates pending transaction", func(t *testing.T) {
		_, targetPath, _ := seedPending(t, newBin, oldBin, false)
		beforeRaw, err := os.ReadFile(filepath.Join(defaultUpgradeStateDir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		var restartCalls, inspectCalls int32
		agentUpgradeSystemctlRestart = func() error { atomic.AddInt32(&restartCalls, 1); return nil }
		agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
			atomic.AddInt32(&inspectCalls, 1)
			return agentUpgradeServiceStatus{Active: false}, nil
		}
		bin := testAgentBinary(t)
		hub := newTestUpgradeHub(t, bin, "v0.21.0")
		srv := hub.start(t)
		cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
		code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath, "--dry-run")
		if code != 0 {
			t.Fatalf("dry-run = %d, stderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "dry-run: target not modified") {
			t.Fatalf("stdout = %q, want dry-run confirmation", stdout)
		}
		if atomic.LoadInt32(&restartCalls) != 0 || atomic.LoadInt32(&inspectCalls) != 0 {
			t.Fatalf("dry-run invoked recovery hooks: restart=%d inspect=%d", restartCalls, inspectCalls)
		}
		afterRaw, err := os.ReadFile(filepath.Join(defaultUpgradeStateDir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeRaw, afterRaw) {
			t.Fatalf("dry-run mutated state.json\nafter: %s", afterRaw)
		}
		persisted := readUpgradeStateForTest(t, defaultUpgradeStateDir)
		if persisted.PendingTx == nil || persisted.PendingTx.BinarySHA256 != newDigest {
			t.Fatalf("dry-run changed pending tx: %+v", persisted.PendingTx)
		}
		got, _ := os.ReadFile(targetPath)
		if !bytes.Equal(got, newBin) {
			t.Fatalf("dry-run mutated target: %q", got)
		}
	})
}

func TestUpgradeLockContention(t *testing.T) {
	setupUpgradeTestEnv(t)
	bin := testAgentBinary(t)
	hub := newTestUpgradeHub(t, bin, "v0.21.0")
	srv := hub.start(t)
	cfgPath := writeUpgradeConfig(t, autoHubConfigBody(srv.URL, hub.pubPEM, ""))
	seedManagedTarget(t, []byte("old"))

	release1, acquired1, err := acquireUpgradeLock(defaultUpgradeStateDir)
	if err != nil || !acquired1 {
		t.Fatalf("first lock acquire = (%v, %v), want acquired", acquired1, err)
	}
	defer release1()
	release2, acquired2, err := acquireUpgradeLock(defaultUpgradeStateDir)
	if err != nil {
		t.Fatalf("second lock acquire error: %v", err)
	}
	if acquired2 {
		t.Fatal("second lock acquire succeeded while lock held")
	}
	if release2 != nil {
		release2()
	}
	code, stdout, stderr := runUpgradeCaptured("--auto", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("locked auto run = %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "another upgrade is already in progress") {
		t.Fatalf("stdout = %q, want lock contention notice", stdout)
	}
	if hub.versionHitCount()+hub.sumsHitCount()+hub.binaryHitCount() != 0 {
		t.Fatalf("locked run made network requests")
	}
	code, stdout, stderr = runUpgradeCaptured("--from-server", "--config", cfgPath, "--target", defaultManagedAgentTarget, "--dry-run")
	if code != 0 {
		t.Fatalf("locked dry-run = %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stdout, "already in progress") {
		t.Fatalf("dry-run was blocked by upgrade lock: %q", stdout)
	}
	if !strings.Contains(stdout, "dry-run: target not modified") {
		t.Fatalf("dry-run output = %q", stdout)
	}
	release1()
	release3, acquired3, err := acquireUpgradeLock(defaultUpgradeStateDir)
	if err != nil || !acquired3 {
		t.Fatalf("lock reacquire after release = (%v, %v)", acquired3, err)
	}
	release3()
	got, _ := os.ReadFile(defaultManagedAgentTarget)
	if string(got) != "old" {
		t.Fatalf("locked runs modified target: %q", got)
	}
}

func TestVerifyAgentUpgradeHealth(t *testing.T) {
	setupUpgradeTestEnv(t)
	agentUpgradeHealthPollInterval = time.Millisecond
	var calls int32
	agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			return agentUpgradeServiceStatus{Active: true, MainPID: 10, NRestarts: 0}, nil
		}
		return agentUpgradeServiceStatus{Active: true, MainPID: 10, NRestarts: 0}, nil
	}
	if err := verifyAgentUpgradeHealth(8*time.Millisecond, time.Millisecond); err != nil {
		t.Fatalf("stable health check failed: %v", err)
	}
	if atomic.LoadInt32(&calls) < 2 {
		t.Fatalf("health check sampled %d times, want >= 2", calls)
	}
	calls = 0
	agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			return agentUpgradeServiceStatus{Active: true, MainPID: 10}, nil
		}
		return agentUpgradeServiceStatus{Active: true, MainPID: 10, NRestarts: 2}, nil
	}
	if err := verifyAgentUpgradeHealth(8*time.Millisecond, time.Millisecond); err == nil || !strings.Contains(err.Error(), "NRestarts") {
		t.Fatalf("NRestarts increment error = %v, want NRestarts failure", err)
	}
	agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
		return agentUpgradeServiceStatus{Active: true, MainPID: 10, ExeStaleOrDeleted: true}, nil
	}
	if err := verifyAgentUpgradeHealth(8*time.Millisecond, time.Millisecond); err == nil || !strings.Contains(err.Error(), "stale or deleted") {
		t.Fatalf("stale executable error = %v, want stale or deleted failure", err)
	}
	agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
		return agentUpgradeServiceStatus{Active: true, MainPID: 0}, nil
	}
	if err := verifyAgentUpgradeHealth(8*time.Millisecond, time.Millisecond); err == nil || !strings.Contains(err.Error(), "MainPID") {
		t.Fatalf("missing MainPID error = %v, want MainPID failure", err)
	}
	agentUpgradeServiceInspect = func() (agentUpgradeServiceStatus, error) {
		return agentUpgradeServiceStatus{}, errors.New("inspect failed")
	}
	if err := verifyAgentUpgradeHealth(8*time.Millisecond, time.Millisecond); err == nil || !strings.Contains(err.Error(), "inspect failed") {
		t.Fatalf("inspect error = %v, want inspect failure", err)
	}
}

func TestUpgradeRelativeManagedTargetAcquiresLock(t *testing.T) {
	setupUpgradeTestEnv(t)
	seedManagedTarget(t, []byte("old"))
	release, acquired, err := acquireUpgradeLock(defaultUpgradeStateDir)
	if err != nil || !acquired {
		t.Fatalf("acquire lock = (%v, %v), want acquired", acquired, err)
	}
	defer release()
	t.Chdir(filepath.Dir(defaultManagedAgentTarget))
	var stdout, stderr bytes.Buffer
	code := runUpgrade([]string{
		"--target", "./" + filepath.Base(defaultManagedAgentTarget),
		"--download-url", "http://127.0.0.1:1",
		"--sha256", strings.Repeat("a", 64),
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runUpgrade = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "another upgrade is already in progress") {
		t.Fatalf("stdout = %q, want lock contention notice for relative managed target", stdout.String())
	}
	got, _ := os.ReadFile(defaultManagedAgentTarget)
	if string(got) != "old" {
		t.Fatalf("relative managed target modified while locked: %q", got)
	}
}
