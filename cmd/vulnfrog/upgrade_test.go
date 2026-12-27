package main

import (
	"bytes"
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

func testCLIBinary(t *testing.T, goos string) []byte {
	t.Helper()
	var magic []byte
	switch goos {
	case "linux":
		magic = []byte{0x7f, 'E', 'L', 'F'}
	case "darwin":
		magic = []byte{0xcf, 0xfa, 0xed, 0xfe}
	case "windows":
		magic = []byte{'M', 'Z', 0x90, 0x00}
	default:
		t.Fatalf("unsupported test OS %s", goos)
	}
	return append(magic, bytes.Repeat([]byte{0x90}, 128)...)
}

func cliUpgradeAsset(goos, goarch string) string {
	asset := fmt.Sprintf("vulnfrog-%s-%s", goos, goarch)
	if goos == "windows" {
		asset += ".exe"
	}
	return asset
}

func cliUpgradeSums(asset string, data []byte) []byte {
	sum := sha256.Sum256(data)
	return []byte(fmt.Sprintf("%x  %s\n", sum, asset))
}

func newCLIUpgradeServer(t *testing.T, asset string, binary, sums, bundle []byte) *httptest.Server {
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
	if bundle != nil {
		mux.HandleFunc("/SHA256SUMS.sigstore.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bundle)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func stubCLIUpgradeHooks(t *testing.T) {
	t.Helper()
	origLookPath := cliUpgradeLookPath
	origRunCmd := cliUpgradeRunCmd
	origGOOS := cliUpgradeGOOS
	origGOARCH := cliUpgradeGOARCH
	origPubKey, hadPubKey := os.LookupEnv("VULNFROG_RELEASE_PUBKEY")
	_ = os.Unsetenv("VULNFROG_RELEASE_PUBKEY")
	t.Cleanup(func() {
		cliUpgradeLookPath = origLookPath
		cliUpgradeRunCmd = origRunCmd
		cliUpgradeGOOS = origGOOS
		cliUpgradeGOARCH = origGOARCH
		if hadPubKey {
			_ = os.Setenv("VULNFROG_RELEASE_PUBKEY", origPubKey)
		} else {
			_ = os.Unsetenv("VULNFROG_RELEASE_PUBKEY")
		}
	})
}

func TestUpgradeHTTPClientTLSConfig(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		insecure       bool
		tlsMin         []uint16
		wantMin        uint16
		wantSkipVerify bool
	}{
		{name: "default", wantMin: tls.VersionTLS12},
		{name: "tls13", tlsMin: []uint16{tls.VersionTLS13}, wantMin: tls.VersionTLS13},
		{name: "insecure tls13", insecure: true, tlsMin: []uint16{tls.VersionTLS13}, wantMin: tls.VersionTLS13, wantSkipVerify: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := upgradeHTTPClient(tc.insecure, false, tc.tlsMin...)
			transport, ok := client.Transport.(*http.Transport)
			if !ok || transport.TLSClientConfig == nil {
				t.Fatalf("transport = %T, want *http.Transport with TLS config", client.Transport)
			}
			if transport.TLSClientConfig.InsecureSkipVerify != tc.wantSkipVerify {
				t.Fatalf("InsecureSkipVerify = %t, want %t", transport.TLSClientConfig.InsecureSkipVerify, tc.wantSkipVerify)
			}
			if transport.TLSClientConfig.MinVersion != tc.wantMin {
				t.Fatalf("MinVersion = %#x, want %#x", transport.TLSClientConfig.MinVersion, tc.wantMin)
			}
		})
	}
}

func TestCLIUpgradeAtomicReplaceAndJSON(t *testing.T) {
	stubCLIUpgradeHooks(t)
	asset := cliUpgradeAsset(runtime.GOOS, runtime.GOARCH)
	binary := testCLIBinary(t, runtime.GOOS)
	srv := newCLIUpgradeServer(t, asset, binary, cliUpgradeSums(asset, binary), nil)

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog")
	if err := os.WriteFile(target, []byte("old cli"), 0o750); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	var out, errOut bytes.Buffer
	code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("upgrade exit = %d, stderr: %s", code, errOut.String())
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatalf("target bytes = %d, want %d", len(got), len(binary))
	}

	var payload struct {
		Asset             string `json:"asset"`
		Target            string `json:"target"`
		SHA256            string `json:"sha256"`
		SignatureVerified bool   `json:"signature_verified"`
		DryRun            bool   `json:"dry_run"`
		Restarted         bool   `json:"restarted"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if payload.Asset != asset || payload.DryRun || payload.Restarted || payload.SignatureVerified {
		t.Fatalf("unexpected JSON payload: %+v", payload)
	}
	wantSum := fmt.Sprintf("%x", sha256.Sum256(binary))
	if payload.SHA256 != wantSum {
		t.Fatalf("sha256 = %q, want %q", payload.SHA256, wantSum)
	}
}

func TestCLIUpgradeDryRunAndFailClosedChecks(t *testing.T) {
	stubCLIUpgradeHooks(t)
	asset := cliUpgradeAsset(runtime.GOOS, runtime.GOARCH)
	binary := testCLIBinary(t, runtime.GOOS)
	original := []byte("original cli")

	t.Run("dry-run leaves target untouched", func(t *testing.T) {
		srv := newCLIUpgradeServer(t, asset, binary, cliUpgradeSums(asset, binary), nil)
		target := filepath.Join(t.TempDir(), "vulnfrog")
		if err := os.WriteFile(target, original, 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		var out, errOut bytes.Buffer
		if code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--dry-run"}, &out, &errOut); code != 0 {
			t.Fatalf("dry-run exit = %d, stderr: %s", code, errOut.String())
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, original) {
			t.Fatalf("dry-run modified target")
		}
	})

	t.Run("checksum mismatch leaves target untouched", func(t *testing.T) {
		srv := newCLIUpgradeServer(t, asset, binary, cliUpgradeSums(asset, []byte("wrong")), nil)
		target := filepath.Join(t.TempDir(), "vulnfrog")
		if err := os.WriteFile(target, original, 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		var out, errOut bytes.Buffer
		if code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target}, &out, &errOut); code == 0 {
			t.Fatalf("expected checksum mismatch failure")
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, original) {
			t.Fatalf("checksum mismatch modified target")
		}
	})

	t.Run("invalid binary magic rejected", func(t *testing.T) {
		bad := bytes.Repeat([]byte("not-an-exe"), 16)
		srv := newCLIUpgradeServer(t, asset, bad, cliUpgradeSums(asset, bad), nil)
		target := filepath.Join(t.TempDir(), "vulnfrog")
		if err := os.WriteFile(target, original, 0o755); err != nil {
			t.Fatalf("seed target: %v", err)
		}
		var out, errOut bytes.Buffer
		if code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target}, &out, &errOut); code == 0 {
			t.Fatalf("expected invalid magic rejection")
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, original) {
			t.Fatalf("invalid magic modified target")
		}
	})

	t.Run("insecure without sha256 fails closed", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "vulnfrog")
		var out, errOut bytes.Buffer
		if code := runBinary("vulnfrog", []string{"upgrade", "--insecure", "--download-url", "https://example.invalid", "--target", target}, &out, &errOut); code == 0 {
			t.Fatalf("expected --insecure without --sha256 to fail closed")
		}
		if !strings.Contains(errOut.String(), "--sha256") {
			t.Fatalf("stderr = %q, want --sha256 message", errOut.String())
		}
	})
}

func TestCLIUpgradeWindowsMagicAndReplacement(t *testing.T) {
	t.Parallel()
	if err := verifyCLIUpgradeMagic("windows", []byte{'M', 'Z', 0x00, 0x00}); err != nil {
		t.Fatalf("valid PE magic rejected: %v", err)
	}
	if err := verifyCLIUpgradeMagic("windows", []byte{0x7f, 'E', 'L', 'F'}); err == nil {
		t.Fatalf("ELF accepted for windows")
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "vulnfrog.exe")
	staged := filepath.Join(dir, "vulnfrog.new")
	if err := os.WriteFile(target, []byte("old-exe"), 0o644); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.WriteFile(staged, []byte("new-exe"), 0o644); err != nil {
		t.Fatalf("write staged: %v", err)
	}
	if err := replaceUpgradeExecutable("windows", staged, target); err != nil {
		t.Fatalf("replace windows executable: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "new-exe" {
		t.Fatalf("target = %q (err=%v), want new-exe", got, err)
	}
	if _, err := os.Stat(target + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .old backup cleanup, err=%v", err)
	}

	// Verify rollback restores original target when staged rename fails.
	missingStaged := filepath.Join(dir, "does-not-exist")
	if err := replaceUpgradeExecutable("windows", missingStaged, target); err == nil {
		t.Fatalf("expected error for missing staged file")
	}
	restored, err := os.ReadFile(target)
	if err != nil || string(restored) != "new-exe" {
		t.Fatalf("rollback failed: target = %q (err=%v)", restored, err)
	}
}

func TestCLIUpgradeCosignVerification(t *testing.T) {
	stubCLIUpgradeHooks(t)
	asset := cliUpgradeAsset(runtime.GOOS, runtime.GOARCH)
	binary := testCLIBinary(t, runtime.GOOS)
	srv := newCLIUpgradeServer(t, asset, binary, cliUpgradeSums(asset, binary), []byte(`{"bundle":true}`))

	t.Run("verify-signature with sha256 rejected", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{"upgrade", "--verify-signature", "--sha256", strings.Repeat("a", 64)}, &out, &errOut)
		if code != 2 {
			t.Fatalf("exit = %d, want 2 (stderr=%s)", code, errOut.String())
		}
	})

	t.Run("missing cosign fails closed", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "", errors.New("not found") }
		target := filepath.Join(t.TempDir(), "vulnfrog")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--verify-signature"}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected failure when cosign is missing")
		}
		if !strings.Contains(errOut.String(), "cosign") {
			t.Fatalf("stderr = %q, want cosign error", errOut.String())
		}
	})

	t.Run("cosign failure fails closed", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		cliUpgradeRunCmd = func(string, ...string) error { return errors.New("bad signature") }
		target := filepath.Join(t.TempDir(), "vulnfrog")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--verify-signature"}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected failure on cosign verification error")
		}
	})

	t.Run("non-GitHub URL skips auto-verify even when cosign is on PATH", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		cliUpgradeRunCmd = func(name string, args ...string) error {
			t.Fatalf("cosign should not auto-run on custom mirror URL: %s %v", name, args)
			return nil
		}
		dir := t.TempDir()
		target := filepath.Join(dir, "vulnfrog")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--json"}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".vulnfrog-upgrade-") {
				t.Fatalf("stray temp file: %s", e.Name())
			}
		}
	})

	t.Run("cosign verification passes and sets JSON flag", func(t *testing.T) {
		var captured []string
		cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		cliUpgradeRunCmd = func(name string, args ...string) error {
			captured = append([]string{name}, args...)
			return nil
		}
		target := filepath.Join(t.TempDir(), "vulnfrog")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--verify-signature", "--json"}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		joined := strings.Join(captured, " ")
		if !strings.Contains(joined, "verify-blob") || !strings.Contains(joined, "https://token.actions.githubusercontent.com") {
			t.Fatalf("unexpected cosign invocation: %s", joined)
		}
		var payload struct {
			SignatureVerified bool `json:"signature_verified"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || !payload.SignatureVerified {
			t.Fatalf("expected signature_verified=true, got %s (err=%v)", out.String(), err)
		}
	})
}

func TestCLIUpgradeRestartBehavior(t *testing.T) {
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	asset := cliUpgradeAsset("linux", "amd64")
	binary := testCLIBinary(t, "linux")
	srv := newCLIUpgradeServer(t, asset, binary, cliUpgradeSums(asset, binary), nil)

	t.Run("restarts active vulnfrog-server", func(t *testing.T) {
		var calls []string
		cliUpgradeRunCmd = func(name string, args ...string) error {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return nil
		}
		target := filepath.Join(t.TempDir(), "vulnfrog")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--restart", "--json"}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		if len(calls) != 2 || calls[0] != "systemctl is-active --quiet vulnfrog-server" || calls[1] != "systemctl restart vulnfrog-server" {
			t.Fatalf("unexpected restart calls: %v", calls)
		}
	})

	t.Run("inactive server does not fail upgrade", func(t *testing.T) {
		var calls []string
		cliUpgradeRunCmd = func(name string, args ...string) error {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return errors.New("inactive")
		}
		target := filepath.Join(t.TempDir(), "vulnfrog")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--restart"}, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, errOut.String())
		}
		if len(calls) != 1 {
			t.Fatalf("expected only is-active probe when inactive, got %v", calls)
		}
	})
}

func newTestMirrorReleaseKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate release key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func signTestMirrorSums(t *testing.T, priv *ecdsa.PrivateKey, sums []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(sums)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign checksums: %v", err)
	}
	return sig
}

func testAgentBinary(fill byte) []byte {
	return append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{fill}, 120)...)
}

func buildMirrorSums(version, cliAsset string, cliBinary, amd64, arm64 []byte) []byte {
	lines := []string{
		"# vulnfrog-release: " + version,
		fmt.Sprintf("%x  %s", sha256.Sum256(cliBinary), cliAsset),
		fmt.Sprintf("%x  vulnfrog-agent-linux-amd64", sha256.Sum256(amd64)),
		fmt.Sprintf("%x  vulnfrog-agent-linux-arm64", sha256.Sum256(arm64)),
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func newMirrorReleaseServer(t *testing.T, cliAsset string, cliBinary, sums, sig, bundle, amd64, arm64 []byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/"+cliAsset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(cliBinary)
	})
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(sums)
	})
	mux.HandleFunc("/vulnfrog-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(amd64)
	})
	mux.HandleFunc("/vulnfrog-agent-linux-arm64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(arm64)
	})
	if sig != nil {
		mux.HandleFunc("/SHA256SUMS.sig", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(sig)
		})
	}
	if bundle != nil {
		mux.HandleFunc("/SHA256SUMS.sigstore.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bundle)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func readMirrorCurrentFile(t *testing.T, mirrorDir string) mirrorCurrentPointer {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(mirrorDir, "current.json"))
	if err != nil {
		t.Fatalf("read current.json: %v", err)
	}
	var current mirrorCurrentPointer
	if err := json.Unmarshal(raw, &current); err != nil {
		t.Fatalf("parse current.json: %v\n%s", err, raw)
	}
	return current
}

func TestUpgradeMirrorAgentsHappyPathAndRepublish(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mirror publication required")
	}
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0x11)
	arm64 := testAgentBinary(0x22)
	priv, pubPEM := newTestMirrorReleaseKey(t)
	sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
	sig := signTestMirrorSums(t, priv, sums)
	bundle := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle"}`)
	srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, bundle, amd64, arm64)

	dir := t.TempDir()
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	mirrorDir := filepath.Join(dir, "agent-bin")
	target := filepath.Join(dir, "vulnfrog")
	runUpgrade := func() (string, agentMirrorResult) {
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath, "--json",
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("upgrade exit = %d, stderr: %s", code, errOut.String())
		}
		var payload struct {
			SignatureVerified bool               `json:"signature_verified"`
			AgentMirror       *agentMirrorResult `json:"agent_mirror"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("decode JSON: %v\n%s", err, out.String())
		}
		if !payload.SignatureVerified {
			t.Fatalf("signature_verified = false, want true")
		}
		if payload.AgentMirror == nil {
			t.Fatalf("agent_mirror missing from JSON: %s", out.String())
		}
		return out.String(), *payload.AgentMirror
	}

	out, result := runUpgrade()
	if result.Dir != mirrorDir || result.Version != "v0.21.0" || !result.SignedECDSA || !result.SignedCosign || result.PublishedAt == "" {
		t.Fatalf("unexpected agent_mirror result: %+v\n%s", result, out)
	}
	if err := releaseverify.ValidateGenerationID(result.Generation); err != nil {
		t.Fatalf("generation %q invalid: %v", result.Generation, err)
	}
	for _, want := range []string{"vulnfrog-agent-linux-amd64", "vulnfrog-agent-linux-arm64", "SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.sigstore.json"} {
		if !strings.Contains(out, want) {
			t.Fatalf("agent_mirror assets missing %q: %s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(mirrorDir, "mirror.lock")); err != nil {
		t.Fatalf("mirror.lock missing: %v", err)
	}
	current := readMirrorCurrentFile(t, mirrorDir)
	if current.Generation != result.Generation || current.Version != "v0.21.0" || current.PublishedAt != result.PublishedAt || !current.SignedECDSA || !current.SignedCosign {
		t.Fatalf("current.json = %+v, result = %+v", current, result)
	}
	wantSumsSHA := fmt.Sprintf("%x", sha256.Sum256(sums))
	if current.SHA256SUMSSHA256 != wantSumsSHA {
		t.Fatalf("current.json sha256sums_sha256 = %q, want %q", current.SHA256SUMSSHA256, wantSumsSHA)
	}
	genDir := filepath.Join(mirrorDir, "releases", result.Generation)
	if info, err := os.Stat(genDir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
		t.Fatalf("generation dir stat = %v, err = %v", info, err)
	}
	wantFiles := map[string][]byte{
		"vulnfrog-agent-linux-amd64": amd64,
		"vulnfrog-agent-linux-arm64": arm64,
		"SHA256SUMS":                 sums,
		"SHA256SUMS.sig":             sig,
		"SHA256SUMS.sigstore.json":   bundle,
	}
	for name, want := range wantFiles {
		got, err := os.ReadFile(filepath.Join(genDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s bytes mismatch", name)
		}
		info, err := os.Stat(filepath.Join(genDir, name))
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %v, err = %v", name, info, err)
		}
	}
	manifestRaw, err := os.ReadFile(filepath.Join(genDir, "agent-mirror.json"))
	if err != nil {
		t.Fatalf("read agent-mirror.json: %v", err)
	}
	var manifest releaseverify.MirrorManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("parse agent-mirror.json: %v", err)
	}
	if manifest.Version != "v0.21.0" || manifest.Generation != result.Generation || manifest.PublishedAt != result.PublishedAt || manifest.SHA256SUMSSHA256 != wantSumsSHA {
		t.Fatalf("manifest = %+v", manifest)
	}

	firstGen := result.Generation
	firstPublished := result.PublishedAt
	_, second := runUpgrade()
	if second.PublishedAt != firstPublished {
		t.Fatalf("identical republish published_at = %q, want preserved %q", second.PublishedAt, firstPublished)
	}
	if second.Generation == firstGen {
		t.Fatalf("identical republish reused generation %q", firstGen)
	}
	current = readMirrorCurrentFile(t, mirrorDir)
	if current.Generation != second.Generation || current.PublishedAt != firstPublished {
		t.Fatalf("current.json after republish = %+v", current)
	}
	entries, err := os.ReadDir(filepath.Join(mirrorDir, "releases"))
	if err != nil {
		t.Fatalf("read releases: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("releases entries = %d, want 2 (current + previous)", len(entries))
	}
}

func TestUpgradeMirrorAgentsPrunesGenerations(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mirror publication required")
	}
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	dir := t.TempDir()
	mirrorDir := filepath.Join(dir, "agent-bin")
	target := filepath.Join(dir, "vulnfrog")

	publish := func(version string, fill byte) (string, string) {
		ammd := testAgentBinary(fill)
		arm := testAgentBinary(fill + 1)
		priv, pubPEM := newTestMirrorReleaseKey(t)
		sums := buildMirrorSums(version, cliAsset, cliBinary, ammd, arm)
		sig := signTestMirrorSums(t, priv, sums)
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, nil, ammd, arm)
		pubPath := filepath.Join(dir, version+".pub")
		if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
			t.Fatalf("write pubkey: %v", err)
		}
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", version,
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath, "--json",
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("%s upgrade exit = %d, stderr: %s", version, code, errOut.String())
		}
		var payload struct {
			AgentMirror *agentMirrorResult `json:"agent_mirror"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload.AgentMirror == nil {
			t.Fatalf("decode %s JSON: %v\n%s", version, err, out.String())
		}
		return payload.AgentMirror.Generation, payload.AgentMirror.PublishedAt
	}

	gen1, _ := publish("v0.21.0", 0x31)
	gen2, _ := publish("v0.21.1", 0x41)
	gen3, _ := publish("v0.21.2", 0x51)
	if gen1 == gen2 || gen2 == gen3 || gen1 == gen3 {
		t.Fatalf("expected distinct generations, got %q %q %q", gen1, gen2, gen3)
	}
	entries, err := os.ReadDir(filepath.Join(mirrorDir, "releases"))
	if err != nil {
		t.Fatalf("read releases: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 2 {
		t.Fatalf("releases entries = %v, want current %s and previous %s", names, gen3, gen2)
	}
	if _, err := os.Stat(filepath.Join(mirrorDir, "releases", gen1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old generation %s was not pruned: err=%v", gen1, err)
	}
	if _, err := os.Stat(filepath.Join(mirrorDir, "releases", gen2)); err != nil {
		t.Fatalf("previous generation %s missing: %v", gen2, err)
	}
	if _, err := os.Stat(filepath.Join(mirrorDir, "releases", gen3)); err != nil {
		t.Fatalf("current generation %s missing: %v", gen3, err)
	}
}

func TestUpgradeMirrorAgentsDryRunDoesNotTouchMirror(t *testing.T) {
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0x61)
	arm64 := testAgentBinary(0x62)
	priv, pubPEM := newTestMirrorReleaseKey(t)
	sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
	sig := signTestMirrorSums(t, priv, sums)
	srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, []byte(`{"bundle":true}`), amd64, arm64)
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	target := filepath.Join(dir, "vulnfrog")
	originalTarget := []byte("original cli")
	if err := os.WriteFile(target, originalTarget, 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	t.Run("existing mirror dir unchanged", func(t *testing.T) {
		mirrorDir := filepath.Join(dir, "existing-agent-bin")
		if err := os.MkdirAll(mirrorDir, 0o755); err != nil {
			t.Fatalf("mkdir mirror: %v", err)
		}
		marker := filepath.Join(mirrorDir, "keep.txt")
		if err := os.WriteFile(marker, []byte("keep"), 0o644); err != nil {
			t.Fatalf("write marker: %v", err)
		}
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath, "--dry-run", "--json",
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("dry-run exit = %d, stderr: %s", code, errOut.String())
		}
		var payload struct {
			DryRun      bool               `json:"dry_run"`
			AgentMirror *agentMirrorResult `json:"agent_mirror"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("decode dry-run JSON: %v\n%s", err, out.String())
		}
		if !payload.DryRun || payload.AgentMirror == nil || !payload.AgentMirror.SignedECDSA || !payload.AgentMirror.SignedCosign {
			t.Fatalf("unexpected dry-run JSON: %s", out.String())
		}
		entries, err := os.ReadDir(mirrorDir)
		if err != nil {
			t.Fatalf("read mirror dir: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != "keep.txt" {
			t.Fatalf("dry-run mutated mirror dir entries: %v", entries)
		}
		gotTarget, _ := os.ReadFile(target)
		if !bytes.Equal(gotTarget, originalTarget) {
			t.Fatalf("dry-run modified target")
		}
	})

	t.Run("absent mirror dir not created", func(t *testing.T) {
		mirrorDir := filepath.Join(dir, "absent-agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath, "--dry-run",
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("dry-run exit = %d, stderr: %s", code, errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dry-run created mirror dir: err=%v", err)
		}
	})
}

func TestUpgradeMirrorAgentsFailureLeavesMirrorUntouched(t *testing.T) {
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0x71)
	arm64 := testAgentBinary(0x72)
	priv, pubPEM := newTestMirrorReleaseKey(t)
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	target := filepath.Join(dir, "vulnfrog")

	t.Run("checksum mismatch leaves mirror untouched", func(t *testing.T) {
		badSums := []byte(strings.Join([]string{
			"# vulnfrog-release: v0.21.0",
			fmt.Sprintf("%x  %s", sha256.Sum256(cliBinary), cliAsset),
			fmt.Sprintf("%x  vulnfrog-agent-linux-amd64", sha256.Sum256(amd64)),
			fmt.Sprintf("%x  vulnfrog-agent-linux-arm64", sha256.Sum256([]byte("wrong arm64"))),
		}, "\n") + "\n")
		sig := signTestMirrorSums(t, priv, badSums)
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, badSums, sig, nil, amd64, arm64)
		mirrorDir := filepath.Join(dir, "mismatch-agent-bin")
		if err := os.MkdirAll(mirrorDir, 0o755); err != nil {
			t.Fatalf("mkdir mirror: %v", err)
		}
		if err := os.WriteFile(filepath.Join(mirrorDir, "keep.txt"), []byte("keep"), 0o644); err != nil {
			t.Fatalf("write marker: %v", err)
		}
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected checksum mismatch failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "checksum mismatch") {
			t.Fatalf("stderr = %q, want checksum mismatch", errOut.String())
		}
		entries, err := os.ReadDir(mirrorDir)
		if err != nil {
			t.Fatalf("read mirror dir: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != "keep.txt" {
			t.Fatalf("failed mirror run mutated mirror dir entries: %v", entries)
		}
	})

	t.Run("bad ECDSA signature fails closed", func(t *testing.T) {
		sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
		badSig := signTestMirrorSums(t, priv, []byte("different message"))
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, badSig, nil, amd64, arm64)
		mirrorDir := filepath.Join(dir, "ecdsa-agent-bin")
		if err := os.MkdirAll(mirrorDir, 0o755); err != nil {
			t.Fatalf("mkdir mirror: %v", err)
		}
		if err := os.WriteFile(filepath.Join(mirrorDir, "keep.txt"), []byte("keep"), 0o644); err != nil {
			t.Fatalf("write marker: %v", err)
		}
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", string(pubPEM),
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected ECDSA verification failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "signature") && !strings.Contains(errOut.String(), "verification") {
			t.Fatalf("stderr = %q, want ECDSA failure", errOut.String())
		}
		entries, err := os.ReadDir(mirrorDir)
		if err != nil {
			t.Fatalf("read mirror dir: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != "keep.txt" {
			t.Fatalf("failed ECDSA run mutated mirror dir entries: %v", entries)
		}
	})

	t.Run("missing ECDSA signature fails closed", func(t *testing.T) {
		sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, nil, nil, amd64, arm64)
		mirrorDir := filepath.Join(dir, "missing-sig-agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", string(pubPEM),
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected missing signature failure, stdout=%s", out.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing signature run created mirror dir: err=%v", err)
		}
	})
}

func TestUpgradeMirrorAgentsRejectsHeaderlessECDSASums(t *testing.T) {
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0xd1)
	arm64 := testAgentBinary(0xd2)
	priv, pubPEM := newTestMirrorReleaseKey(t)
	sums := buildMirrorSumsWithoutHeader(cliAsset, cliBinary, amd64, arm64)
	sig := signTestMirrorSums(t, priv, sums)
	srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, nil, amd64, arm64)
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	mirrorDir := filepath.Join(dir, "agent-bin")
	var out, errOut bytes.Buffer
	code := runBinary("vulnfrog", []string{
		"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
		"--target", filepath.Join(dir, "vulnfrog"), "--mirror-agents", "--agent-mirror-dir", mirrorDir,
		"--release-pubkey", pubPath,
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected headerless ECDSA mirror failure, stdout=%s", out.String())
	}
	if !strings.Contains(errOut.String(), "vulnfrog-release") && !strings.Contains(errOut.String(), "header") {
		t.Fatalf("stderr = %q, want signed release header requirement", errOut.String())
	}
	if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("headerless ECDSA run created mirror dir: err=%v", err)
	}
}

func TestUpgradeMirrorFlagValidation(t *testing.T) {
	stubCLIUpgradeHooks(t)
	sha := strings.Repeat("a", 64)
	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{name: "mirror agents with sha256", args: []string{"upgrade", "--mirror-agents", "--sha256", sha}},
		{name: "release pubkey flag with sha256", args: []string{"upgrade", "--release-pubkey", "release.pub", "--sha256", sha}},
		{name: "release pubkey env with sha256", args: []string{"upgrade", "--sha256", sha}, env: map[string]string{"VULNFROG_RELEASE_PUBKEY": "release.pub"}},
		{name: "mirror dir dotdot", args: []string{"upgrade", "--mirror-agents", "--agent-mirror-dir", "/var/lib/../agent-bin"}},
		{name: "mirror dir control char", args: []string{"upgrade", "--mirror-agents", "--agent-mirror-dir", "/var/lib/agent\nbin"}},
		{name: "mirror dir relative", args: []string{"upgrade", "--mirror-agents", "--agent-mirror-dir", "agent-bin"}},
		{name: "mirror dir root", args: []string{"upgrade", "--mirror-agents", "--agent-mirror-dir", "/"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			var out, errOut bytes.Buffer
			code := runBinary("vulnfrog", tc.args, &out, &errOut)
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr=%s)", code, errOut.String())
			}
		})
	}
}

func TestUpgradeMirrorRedirectTagCaptureAndCosignTagPin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mirror publication required")
	}
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0x81)
	arm64 := testAgentBinary(0x82)
	sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
	bundle := []byte(`{"bundle":true}`)
	mux := http.NewServeMux()
	mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/releases/download/v0.21.0/SHA256SUMS", http.StatusFound)
	})
	mux.HandleFunc("/releases/download/v0.21.0/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/cdn/objects/SHA256SUMS", http.StatusFound)
	})
	mux.HandleFunc("/cdn/objects/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(sums)
	})
	mux.HandleFunc("/SHA256SUMS.sigstore.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bundle)
	})
	mux.HandleFunc("/"+cliAsset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(cliBinary)
	})
	mux.HandleFunc("/vulnfrog-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(amd64)
	})
	mux.HandleFunc("/vulnfrog-agent-linux-arm64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(arm64)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var captured []string
	cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
	cliUpgradeRunCmd = func(name string, args ...string) error {
		captured = append([]string{name}, args...)
		return nil
	}
	dir := t.TempDir()
	mirrorDir := filepath.Join(dir, "agent-bin")
	target := filepath.Join(dir, "vulnfrog")
	var out, errOut bytes.Buffer
	code := runBinary("vulnfrog", []string{
		"upgrade", "--download-url", srv.URL, "--target", target,
		"--mirror-agents", "--agent-mirror-dir", mirrorDir,
		"--verify-signature", "--json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("upgrade exit = %d, stderr: %s", code, errOut.String())
	}
	joined := strings.Join(captured, " ")
	if !strings.Contains(joined, "--certificate-identity") || !strings.Contains(joined, "https://github.com/lilfrogdev/vulnfrog/.github/workflows/release.yml@refs/tags/v0.21.0") {
		t.Fatalf("cosign args = %q, want exact tag identity pin", joined)
	}
	var payload struct {
		AgentMirror *agentMirrorResult `json:"agent_mirror"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload.AgentMirror == nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if payload.AgentMirror.Version != "v0.21.0" {
		t.Fatalf("agent_mirror version = %q, want redirect-captured v0.21.0", payload.AgentMirror.Version)
	}
	if !payload.AgentMirror.SignedCosign || payload.AgentMirror.SignedECDSA {
		t.Fatalf("unexpected signature flags: %+v", payload.AgentMirror)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(mirrorDir, "releases", payload.AgentMirror.Generation, "agent-mirror.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest releaseverify.MirrorManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if manifest.Version != "v0.21.0" {
		t.Fatalf("manifest version = %q, want v0.21.0", manifest.Version)
	}
}

func buildMirrorSumsWithoutHeader(cliAsset string, cliBinary, amd64, arm64 []byte) []byte {
	return []byte(strings.Join([]string{
		fmt.Sprintf("%x  %s", sha256.Sum256(cliBinary), cliAsset),
		fmt.Sprintf("%x  vulnfrog-agent-linux-amd64", sha256.Sum256(amd64)),
		fmt.Sprintf("%x  vulnfrog-agent-linux-arm64", sha256.Sum256(arm64)),
	}, "\n") + "\n")
}

func TestUpgradeReleasePubkeyEmptyFailsClosed(t *testing.T) {
	stubCLIUpgradeHooks(t)
	sha := strings.Repeat("a", 64)
	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{name: "flag empty", args: []string{"upgrade", "--release-pubkey", ""}},
		{name: "flag whitespace", args: []string{"upgrade", "--release-pubkey", "   "}},
		{name: "env empty", args: []string{"upgrade", "--download-url", "https://example.invalid"}, env: map[string]string{"VULNFROG_RELEASE_PUBKEY": ""}},
		{name: "flag empty with sha256", args: []string{"upgrade", "--release-pubkey", "", "--sha256", sha}},
		{name: "env empty with sha256", args: []string{"upgrade", "--sha256", sha}, env: map[string]string{"VULNFROG_RELEASE_PUBKEY": ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			var out, errOut bytes.Buffer
			code := runBinary("vulnfrog", tc.args, &out, &errOut)
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr=%s)", code, errOut.String())
			}
			if !strings.Contains(errOut.String(), "release public key") {
				t.Fatalf("stderr = %q, want release public key error", errOut.String())
			}
		})
	}
}

func TestUpgradeMirrorDirExpansion(t *testing.T) {
	stubCLIUpgradeHooks(t)
	t.Setenv("VULNFROG_AGENT_BINARY_DIR", "")
	t.Setenv("VULNFROG_TEST_MIRROR_DIR", "")
	origConfigPath := upgradeServerConfigPath
	t.Cleanup(func() { upgradeServerConfigPath = origConfigPath })

	defaultDir := "/var/lib/vulnfrog/agent-bin"
	srvDir := "/srv/agent-bin"
	if runtime.GOOS == "windows" {
		defaultDir = `C:\var\lib\vulnfrog\agent-bin`
		srvDir = `C:\srv\agent-bin`
	}
	got, err := resolveAgentMirrorDir("${VULNFROG_TEST_MIRROR_DIR:-" + defaultDir + "}")
	if err != nil {
		t.Fatalf("resolve mirror dir default: %v", err)
	}
	if got != filepath.Clean(defaultDir) {
		t.Fatalf("resolved mirror dir = %q, want %q", got, filepath.Clean(defaultDir))
	}

	tmpMirror := t.TempDir()
	t.Setenv("VULNFROG_TEST_MIRROR_DIR", tmpMirror)
	got, err = resolveAgentMirrorDir("${VULNFROG_TEST_MIRROR_DIR:-" + defaultDir + "}")
	if err != nil {
		t.Fatalf("resolve mirror dir env override: %v", err)
	}
	if got != filepath.Clean(tmpMirror) {
		t.Fatalf("resolved mirror dir = %q, want %q", got, filepath.Clean(tmpMirror))
	}

	cfgFile := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(cfgFile, []byte("server:\n  agent_binary_dir: "+fmt.Sprintf("%q", "${VULNFROG_TEST_MIRROR_DIR:-"+srvDir+"}")+"\n"), 0o600); err != nil {
		t.Fatalf("write server config: %v", err)
	}
	upgradeServerConfigPath = cfgFile
	t.Setenv("VULNFROG_TEST_MIRROR_DIR", "")
	got, err = resolveAgentMirrorDir("")
	if err != nil {
		t.Fatalf("resolve mirror dir config default: %v", err)
	}
	if got != filepath.Clean(srvDir) {
		t.Fatalf("resolved mirror dir = %q, want %q", got, filepath.Clean(srvDir))
	}
	t.Setenv("VULNFROG_TEST_MIRROR_DIR", tmpMirror)
	got, err = resolveAgentMirrorDir("")
	if err != nil {
		t.Fatalf("resolve mirror dir config env: %v", err)
	}
	if got != filepath.Clean(tmpMirror) {
		t.Fatalf("resolved mirror dir = %q, want %q", got, filepath.Clean(tmpMirror))
	}
}

func TestCLIUpgradeDryRunDoesNotStageInTargetDir(t *testing.T) {
	stubCLIUpgradeHooks(t)
	asset := cliUpgradeAsset(runtime.GOOS, runtime.GOARCH)
	binary := testCLIBinary(t, runtime.GOOS)
	srv := newCLIUpgradeServer(t, asset, binary, cliUpgradeSums(asset, binary), nil)

	targetDir := filepath.Join(t.TempDir(), "readonly")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatalf("mkdir target dir: %v", err)
	}
	target := filepath.Join(targetDir, "vulnfrog")
	original := []byte("original cli")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if err := os.Chmod(targetDir, 0o555); err != nil {
		t.Fatalf("chmod target dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(targetDir, 0o755) })

	var out, errOut bytes.Buffer
	code := runBinary("vulnfrog", []string{"upgrade", "--download-url", srv.URL, "--target", target, "--dry-run"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("dry-run exit = %d, stderr: %s", code, errOut.String())
	}
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		t.Fatalf("read target dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "vulnfrog" {
		t.Fatalf("dry-run left files in target dir: %v", entries)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("dry-run modified target: %q (err=%v)", got, err)
	}
}

func TestUpgradeMirrorAgentsFreezesHeaderVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mirror publication required")
	}
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0x91)
	arm64 := testAgentBinary(0x92)
	priv, pubPEM := newTestMirrorReleaseKey(t)
	sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
	sig := signTestMirrorSums(t, priv, sums)
	srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, nil, amd64, arm64)
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	mirrorDir := filepath.Join(dir, "agent-bin")
	target := filepath.Join(dir, "vulnfrog")
	var out, errOut bytes.Buffer
	code := runBinary("vulnfrog", []string{
		"upgrade", "--download-url", srv.URL, "--target", target,
		"--mirror-agents", "--agent-mirror-dir", mirrorDir,
		"--release-pubkey", pubPath, "--json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("upgrade exit = %d, stderr: %s", code, errOut.String())
	}
	var payload struct {
		SignatureVerified bool               `json:"signature_verified"`
		AgentMirror       *agentMirrorResult `json:"agent_mirror"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out.String())
	}
	if !payload.SignatureVerified || payload.AgentMirror == nil {
		t.Fatalf("unexpected payload: %s", out.String())
	}
	if payload.AgentMirror.Version != "v0.21.0" {
		t.Fatalf("agent mirror version = %q, want frozen header v0.21.0", payload.AgentMirror.Version)
	}
	current := readMirrorCurrentFile(t, mirrorDir)
	if current.Version != "v0.21.0" || current.Generation != payload.AgentMirror.Generation {
		t.Fatalf("current.json = %+v", current)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(mirrorDir, "releases", payload.AgentMirror.Generation, "agent-mirror.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest releaseverify.MirrorManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if manifest.Version != "v0.21.0" {
		t.Fatalf("manifest version = %q, want v0.21.0", manifest.Version)
	}
}

func TestUpgradeMirrorAgentsRejectsVersionConflicts(t *testing.T) {
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0xa1)
	arm64 := testAgentBinary(0xa2)
	priv, pubPEM := newTestMirrorReleaseKey(t)
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	target := filepath.Join(dir, "vulnfrog")

	t.Run("explicit version conflicts with header", func(t *testing.T) {
		sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
		sig := signTestMirrorSums(t, priv, sums)
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, nil, amd64, arm64)
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.1",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected version conflict failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "conflicting release versions") {
			t.Fatalf("stderr = %q, want version conflict", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("conflict run created mirror dir: err=%v", err)
		}
	})

	t.Run("explicit version conflicts with redirect tag", func(t *testing.T) {
		sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
		sig := signTestMirrorSums(t, priv, sums)
		mux := http.NewServeMux()
		mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/releases/download/v0.21.0/SHA256SUMS", http.StatusFound)
		})
		mux.HandleFunc("/releases/download/v0.21.0/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(sums)
		})
		mux.HandleFunc("/SHA256SUMS.sig", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(sig)
		})
		mux.HandleFunc("/"+cliAsset, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(cliBinary)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.1",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected redirect conflict failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "conflicting release versions") {
			t.Fatalf("stderr = %q, want version conflict", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("conflict run created mirror dir: err=%v", err)
		}
	})

	t.Run("redirect tag conflicts with header", func(t *testing.T) {
		sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
		mux := http.NewServeMux()
		mux.HandleFunc("/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/releases/download/v0.21.2/SHA256SUMS", http.StatusFound)
		})
		mux.HandleFunc("/releases/download/v0.21.2/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(sums)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--target", target,
			"--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected header/redirect conflict failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "conflicting release versions") {
			t.Fatalf("stderr = %q, want version conflict", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("conflict run created mirror dir: err=%v", err)
		}
	})
}

func TestUpgradeMirrorAgentsUnsignedAndUnversionedFailClosed(t *testing.T) {
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0xb1)
	arm64 := testAgentBinary(0xb2)
	versionedSums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
	unversionedSums := buildMirrorSumsWithoutHeader(cliAsset, cliBinary, amd64, arm64)

	t.Run("missing cosign fails closed", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "", errors.New("not found") }
		cliUpgradeRunCmd = func(string, ...string) error { return nil }
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, versionedSums, nil, nil, amd64, arm64)
		dir := t.TempDir()
		mirrorDir := filepath.Join(dir, "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", filepath.Join(dir, "vulnfrog"), "--mirror-agents", "--agent-mirror-dir", mirrorDir,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected unsigned mirror failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "cosign") {
			t.Fatalf("stderr = %q, want cosign requirement", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed mirror run created dir: err=%v", err)
		}
	})

	t.Run("cosign verification failure fails closed", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		cliUpgradeRunCmd = func(string, ...string) error { return errors.New("bad signature") }
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, versionedSums, nil, []byte(`{"bundle":true}`), amd64, arm64)
		dir := t.TempDir()
		mirrorDir := filepath.Join(dir, "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", filepath.Join(dir, "vulnfrog"), "--mirror-agents", "--agent-mirror-dir", mirrorDir,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected cosign failure, stdout=%s", out.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed mirror run created dir: err=%v", err)
		}
	})

	t.Run("unversioned latest fails closed", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		cliUpgradeRunCmd = func(string, ...string) error { return nil }
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, unversionedSums, nil, []byte(`{"bundle":true}`), amd64, arm64)
		dir := t.TempDir()
		mirrorDir := filepath.Join(dir, "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL,
			"--target", filepath.Join(dir, "vulnfrog"), "--mirror-agents", "--agent-mirror-dir", mirrorDir,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected unversioned mirror failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "exact release version") {
			t.Fatalf("stderr = %q, want exact release version error", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unversioned mirror run created dir: err=%v", err)
		}
	})
}

func TestUpgradeMirrorAgentsRejectsEmptySignatureArtifacts(t *testing.T) {
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	amd64 := testAgentBinary(0xc1)
	arm64 := testAgentBinary(0xc2)
	sums := buildMirrorSums("v0.21.0", cliAsset, cliBinary, amd64, arm64)
	priv, pubPEM := newTestMirrorReleaseKey(t)
	sig := signTestMirrorSums(t, priv, sums)
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	target := filepath.Join(dir, "vulnfrog")

	t.Run("empty optional sig with cosign fails closed", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		cliUpgradeRunCmd = func(string, ...string) error { return nil }
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, []byte{}, []byte(`{"bundle":true}`), amd64, arm64)
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected empty sig failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "empty response") {
			t.Fatalf("stderr = %q, want empty response", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed mirror run created dir: err=%v", err)
		}
	})

	t.Run("empty optional bundle with ecdsa fails closed", func(t *testing.T) {
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, []byte{}, amd64, arm64)
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected empty bundle failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "empty response") {
			t.Fatalf("stderr = %q, want empty response", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed mirror run created dir: err=%v", err)
		}
	})

	t.Run("empty required bundle with cosign fails closed", func(t *testing.T) {
		cliUpgradeLookPath = func(string) (string, error) { return "/usr/bin/cosign", nil }
		cliUpgradeRunCmd = func(string, ...string) error { return nil }
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, nil, []byte{}, amd64, arm64)
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected empty required bundle failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "empty response") {
			t.Fatalf("stderr = %q, want empty response", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed mirror run created dir: err=%v", err)
		}
	})

	t.Run("empty required sig with ecdsa fails closed", func(t *testing.T) {
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, []byte{}, nil, amd64, arm64)
		mirrorDir := filepath.Join(t.TempDir(), "agent-bin")
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", "v0.21.0",
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath,
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected empty required sig failure, stdout=%s", out.String())
		}
		if !strings.Contains(errOut.String(), "empty response") {
			t.Fatalf("stderr = %q, want empty response", errOut.String())
		}
		if _, err := os.Stat(mirrorDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed mirror run created dir: err=%v", err)
		}
	})
}

func TestUpgradeMirrorPrunePreservesActiveGenerationOverOrphan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mirror publication required")
	}
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	dir := t.TempDir()
	mirrorDir := filepath.Join(dir, "agent-bin")
	target := filepath.Join(dir, "vulnfrog")

	publish := func(version string, fill byte) string {
		t.Helper()
		amd64 := testAgentBinary(fill)
		arm64 := testAgentBinary(fill + 1)
		priv, pubPEM := newTestMirrorReleaseKey(t)
		sums := buildMirrorSums(version, cliAsset, cliBinary, amd64, arm64)
		sig := signTestMirrorSums(t, priv, sums)
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, nil, amd64, arm64)
		pubPath := filepath.Join(dir, version+".pub")
		if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
			t.Fatalf("write pubkey: %v", err)
		}
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", version,
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath, "--json",
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("%s upgrade exit = %d, stderr: %s", version, code, errOut.String())
		}
		var payload struct {
			AgentMirror *agentMirrorResult `json:"agent_mirror"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload.AgentMirror == nil {
			t.Fatalf("decode %s JSON: %v\n%s", version, err, out.String())
		}
		return payload.AgentMirror.Generation
	}

	gen1 := publish("v0.21.0", 0x41)
	releasesDir := filepath.Join(mirrorDir, "releases")
	orphan := "gen-9999999999999999999-ffffffff-ff"
	if err := os.Mkdir(filepath.Join(releasesDir, orphan), 0o755); err != nil {
		t.Fatalf("create orphan generation: %v", err)
	}
	unrelated := "zzz-unrelated"
	if err := os.Mkdir(filepath.Join(releasesDir, unrelated), 0o755); err != nil {
		t.Fatalf("create unrelated dir: %v", err)
	}

	gen2 := publish("v0.21.1", 0x51)
	for _, keep := range []string{gen1, gen2, unrelated} {
		if _, err := os.Stat(filepath.Join(releasesDir, keep)); err != nil {
			t.Fatalf("expected %s to remain: %v", keep, err)
		}
	}
	if _, err := os.Stat(filepath.Join(releasesDir, orphan)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan generation %s was not pruned: err=%v", orphan, err)
	}
	current := readMirrorCurrentFile(t, mirrorDir)
	if current.Generation != gen2 {
		t.Fatalf("current generation = %q, want %q", current.Generation, gen2)
	}
}

func TestUpgradeMirrorAgentsPruneSkipsStrayGenEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mirror publication required")
	}
	stubCLIUpgradeHooks(t)
	cliUpgradeGOOS = "linux"
	cliUpgradeGOARCH = "amd64"
	cliAsset := cliUpgradeAsset("linux", "amd64")
	cliBinary := testCLIBinary(t, "linux")
	dir := t.TempDir()
	mirrorDir := filepath.Join(dir, "agent-bin")
	target := filepath.Join(dir, "vulnfrog")
	if err := os.WriteFile(target, []byte("old cli"), 0o755); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	publish := func(version string, fill byte) string {
		t.Helper()
		amd64 := testAgentBinary(fill)
		arm64 := testAgentBinary(fill + 1)
		priv, pubPEM := newTestMirrorReleaseKey(t)
		sums := buildMirrorSums(version, cliAsset, cliBinary, amd64, arm64)
		sig := signTestMirrorSums(t, priv, sums)
		srv := newMirrorReleaseServer(t, cliAsset, cliBinary, sums, sig, nil, amd64, arm64)
		pubPath := filepath.Join(dir, version+".pub")
		if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
			t.Fatalf("write pubkey: %v", err)
		}
		var out, errOut bytes.Buffer
		code := runBinary("vulnfrog", []string{
			"upgrade", "--download-url", srv.URL, "--version", version,
			"--target", target, "--mirror-agents", "--agent-mirror-dir", mirrorDir,
			"--release-pubkey", pubPath, "--json",
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("%s upgrade exit = %d, stderr: %s", version, code, errOut.String())
		}
		var payload struct {
			AgentMirror *agentMirrorResult `json:"agent_mirror"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload.AgentMirror == nil {
			t.Fatalf("decode %s JSON: %v\n%s", version, err, out.String())
		}
		return payload.AgentMirror.Generation
	}

	gen1 := publish("v0.21.0", 0x41)
	releasesDir := filepath.Join(mirrorDir, "releases")
	strayFile := filepath.Join(releasesDir, "gen-stray-file")
	if err := os.WriteFile(strayFile, []byte("stray"), 0o644); err != nil {
		t.Fatalf("write stray file: %v", err)
	}
	linkTarget := filepath.Join(dir, "symlink-target")
	if err := os.Mkdir(linkTarget, 0o755); err != nil {
		t.Fatalf("mkdir symlink target: %v", err)
	}
	sentinel := filepath.Join(linkTarget, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write symlink sentinel: %v", err)
	}
	strayLink := filepath.Join(releasesDir, "gen-stray-link")
	if err := os.Symlink(linkTarget, strayLink); err != nil {
		t.Fatalf("symlink stray link: %v", err)
	}
	strayGenLink := filepath.Join(releasesDir, "gen-1234567890123456789-abcdef12-ff")
	if err := os.Symlink(linkTarget, strayGenLink); err != nil {
		t.Fatalf("symlink valid-looking generation: %v", err)
	}

	gen2 := publish("v0.21.1", 0x51)
	gen3 := publish("v0.21.2", 0x61)
	for _, name := range []string{"gen-stray-file", "gen-stray-link", "gen-1234567890123456789-abcdef12-ff"} {
		if _, err := os.Lstat(filepath.Join(releasesDir, name)); err != nil {
			t.Fatalf("stray entry %s was removed: %v", name, err)
		}
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "keep" {
		t.Fatalf("symlink target modified: %q (err=%v)", got, err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, cliBinary) {
		t.Fatalf("target not replaced: %d bytes (err=%v)", len(got), err)
	}
	if _, err := os.Stat(filepath.Join(releasesDir, gen1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old generation %s was not pruned: err=%v", gen1, err)
	}
	if _, err := os.Stat(filepath.Join(releasesDir, gen2)); err != nil {
		t.Fatalf("previous generation %s missing: %v", gen2, err)
	}
	if _, err := os.Stat(filepath.Join(releasesDir, gen3)); err != nil {
		t.Fatalf("current generation %s missing: %v", gen3, err)
	}
	current := readMirrorCurrentFile(t, mirrorDir)
	if current.Generation != gen3 {
		t.Fatalf("current generation = %q, want %q", current.Generation, gen3)
	}
}
