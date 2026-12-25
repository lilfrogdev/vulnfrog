package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
	t.Cleanup(func() {
		cliUpgradeLookPath = origLookPath
		cliUpgradeRunCmd = origRunCmd
		cliUpgradeGOOS = origGOOS
		cliUpgradeGOARCH = origGOARCH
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
