package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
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
	t.Cleanup(func() {
		agentReleaseBaseURL = origRelease
		agentUpgradeLookPath = origLookPath
		agentUpgradeRunCmd = origRunCmd
		agentUpgradeGOOS = origGOOS
	})
}

func TestUpgradeSelfHostedPrimaryAnd404Fallback(t *testing.T) {
	stubAgentUpgradeHooks(t)
	asset := upgradeAssetName()
	selfBin := testAgentBinary(t)
	fallbackBin := append(testAgentBinary(t), 0x42)

	t.Run("uses server /agent/ when populated", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/agent/"+asset, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(selfBin)
		})
		mux.HandleFunc("/agent/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(upgradeTestSums(asset, selfBin))
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		if err := os.WriteFile(cfgPath, []byte("server_url: "+srv.URL+"\n"), 0o600); err != nil {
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
		mux.HandleFunc("/agent/"+asset, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(selfBin)
		})
		srv := httptest.NewServer(mux)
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
		if code := runUpgrade([]string{"--config", cfgPath, "--target", target}, &stdout, &stderr); code == 0 {
			t.Fatalf("expected fail-closed error when self-hosted SHA256SUMS is missing")
		}
		got, _ := os.ReadFile(target)
		if string(got) != "old" {
			t.Fatalf("target was modified on missing self-hosted SHA256SUMS: %q", got)
		}
	})

	t.Run("fails closed when /agent/ SHA256SUMS mismatches binary", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/agent/"+asset, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(selfBin)
		})
		mux.HandleFunc("/agent/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(upgradeTestSums(asset, []byte("different-bytes")))
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		if err := os.WriteFile(cfgPath, []byte("server_url: "+srv.URL+"\n"), 0o600); err != nil {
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
