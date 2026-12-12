package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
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

func TestUpgradeReplacesTargetAtomically(t *testing.T) {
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

func TestUpgradeRejectsInvalidBinaryMagic(t *testing.T) {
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
	if _, err := fetchChecksums(context.Background(), http.DefaultClient, "http://updates.example.com/SHA256SUMS"); err == nil {
		t.Fatal("fetchChecksums accepted a non-loopback plaintext http URL")
	} else if !strings.Contains(err.Error(), "plaintext http") {
		t.Fatalf("error = %v, want plaintext http rejection", err)
	}
}
