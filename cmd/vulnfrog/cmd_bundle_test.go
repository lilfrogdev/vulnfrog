package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
)

const bundleTestJSON = `{"generated_at":"2026-01-01T00:00:00Z","advisories":[],"kev_cves":{}, "epss_scores":{}}`

func runBundleCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runBinary("vulnfrog", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeBundleTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestBundleKeygenSignVerifyRoundtrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "bundle-key.pem")
	pubPath := filepath.Join(dir, "bundle-key.pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))

	code, out, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath)
	if code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"alg:", "key_id:", "private_key:", "bundle_pubkey:", privPath, pubPath} {
		if !strings.Contains(out, want) {
			t.Fatalf("keygen output missing %q:\n%s", want, out)
		}
	}
	assertBundleKeyPermissions(t, privPath, pubPath)

	code, out, errOut = runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath)
	if code != 0 {
		t.Fatalf("sign exit code = %d, stderr: %s", code, errOut)
	}
	sigPath := bundlePath + ".sig"
	for _, want := range []string{"bundle:", "signature:", "alg:", "key_id:", "signed_at:", "bundle_sha256:", sigPath} {
		if !strings.Contains(out, want) {
			t.Fatalf("sign output missing %q:\n%s", want, out)
		}
	}
	sigData, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatalf("read signature: %v", err)
	}
	if !bytes.HasSuffix(sigData, []byte("\n")) {
		t.Fatal("signature file does not end with newline")
	}

	code, out, errOut = runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath)
	if code != 0 {
		t.Fatalf("verify exit code = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"status: verified", "bundle:", "signature:", "alg:", "key_id:", "signed_at:", "bundle_sha256:", "advisories:", "kev_cves:", "epss_scores:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("verify output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--json")
	if code != 0 {
		t.Fatalf("verify --json exit code = %d, stderr: %s", code, errOut)
	}
	var verified struct {
		Status       string `json:"status"`
		BundleSHA256 string `json:"bundle_sha256"`
		Alg          string `json:"alg"`
	}
	if err := json.Unmarshal([]byte(out), &verified); err != nil {
		t.Fatalf("decode verify json: %v\n%s", err, out)
	}
	if verified.Status != "verified" || len(verified.BundleSHA256) != 64 || verified.Alg == "" {
		t.Fatalf("unexpected verify json: %+v", verified)
	}
}

func TestBundleCustomOutputSignAndVerify(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	sigPath := filepath.Join(dir, "custom.sig")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))

	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath, "--json"); code != 0 {
		t.Fatalf("keygen --json exit code = %d, stderr: %s", code, errOut)
	}
	code, out, errOut := runBundleCLI("bundle", "sign", "--json", bundlePath, "--private-key", privPath, "--output", sigPath)
	if code != 0 {
		t.Fatalf("sign --json exit code = %d, stderr: %s", code, errOut)
	}
	var signed struct {
		Signature    string `json:"signature"`
		BundleSHA256 string `json:"bundle_sha256"`
		KeyID        string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &signed); err != nil {
		t.Fatalf("decode sign json: %v\n%s", err, out)
	}
	if signed.Signature != sigPath || len(signed.BundleSHA256) != 64 || len(signed.KeyID) != 64 {
		t.Fatalf("unexpected sign json: %+v", signed)
	}
	if _, err := os.Stat(sigPath); err != nil {
		t.Fatalf("custom signature not written: %v", err)
	}
	if _, err := os.Stat(bundlePath + ".sig"); !os.IsNotExist(err) {
		t.Fatalf("default signature path should not exist (stat err %v)", err)
	}

	code, _, errOut = runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--sig", sigPath)
	if code != 0 {
		t.Fatalf("verify --sig exit code = %d, stderr: %s", code, errOut)
	}
}

func TestBundleVerifyUsesEnvPubKeyFallback(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))

	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
		t.Fatalf("sign exit code = %d, stderr: %s", code, errOut)
	}

	t.Setenv("VULNFROG_BUNDLE_PUBKEY", pubPath)
	if code, _, errOut := runBundleCLI("bundle", "verify", bundlePath); code != 0 {
		t.Fatalf("verify with env pubkey exit code = %d, stderr: %s", code, errOut)
	}

	t.Setenv("VULNFROG_BUNDLE_PUBKEY", "")
	if code, _, _ := runBundleCLI("bundle", "verify", bundlePath); code != 2 {
		t.Fatalf("verify without pubkey exit code = %d, want 2", code)
	}
}

func TestBundleVerifyRejectsTamperingAndWrongKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	otherPubPath := filepath.Join(dir, "other.pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))

	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", filepath.Join(dir, "other.pem"), "--bundle-pubkey", otherPubPath); code != 0 {
		t.Fatalf("other keygen exit code = %d, stderr: %s", code, errOut)
	}

	// Wrong key.
	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
		t.Fatalf("sign exit code = %d, stderr: %s", code, errOut)
	}
	if code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", otherPubPath); code != 1 {
		t.Fatalf("verify with wrong key exit code = %d, want 1", code)
	}

	// Missing signature.
	if err := os.Remove(bundlePath + ".sig"); err != nil {
		t.Fatalf("remove sig: %v", err)
	}
	if code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath); code != 1 {
		t.Fatalf("verify without signature exit code = %d, want 1", code)
	}

	// Tampered signature.
	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
		t.Fatalf("re-sign exit code = %d, stderr: %s", code, errOut)
	}
	writeBundleTestFile(t, bundlePath+".sig", []byte(`{"manifest":{},"signature":"AAAA"}`))
	if code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath); code != 1 {
		t.Fatalf("verify with tampered signature exit code = %d, want 1", code)
	}

	// Tampered bundle content with intact old signature.
	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
		t.Fatalf("re-sign 2 exit code = %d, stderr: %s", code, errOut)
	}
	writeBundleTestFile(t, bundlePath, []byte(`{"generated_at":"2026-01-01T00:00:00Z","advisories":[{"id":"CVE-2026-0001"}],"kev_cves":{},"epss_scores":{}}`))
	code, _, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath)
	if code != 1 {
		t.Fatalf("verify with tampered bundle exit code = %d, want 1 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(errOut, "SHA-256") {
		t.Fatalf("tampered bundle stderr missing digest error:\n%s", errOut)
	}
}

func TestBundleRejectsGlobalKeyFlag(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
		t.Fatalf("sign exit code = %d, stderr: %s", code, errOut)
	}

	if code, _, _ := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath, "--key", "api-key"); code != 2 {
		t.Fatalf("bundle sign accepted --key (exit %d, want 2)", code)
	}
	if code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--key", "api-key"); code != 2 {
		t.Fatalf("bundle verify accepted --key (exit %d, want 2)", code)
	}
	if code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--key=api-key"); code != 2 {
		t.Fatalf("bundle verify accepted --key=value (exit %d, want 2)", code)
	}
}

func TestBundleKeygenRefusesOverwriteAndSamePaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")

	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("first keygen exit code = %d, stderr: %s", code, errOut)
	}
	firstPriv, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read priv: %v", err)
	}

	if code, _, _ := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code == 0 {
		t.Fatal("keygen overwrote existing key files without --force")
	}
	afterRefusal, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read priv after refusal: %v", err)
	}
	if !bytes.Equal(firstPriv, afterRefusal) {
		t.Fatal("keygen modified private key despite refusing overwrite")
	}

	// Fresh private key path with existing public key must roll back the private key.
	freshPriv := filepath.Join(dir, "fresh.pem")
	if code, _, _ := runBundleCLI("bundle", "keygen", "--private-key", freshPriv, "--bundle-pubkey", pubPath); code == 0 {
		t.Fatal("keygen overwrote existing public key without --force")
	}
	if _, err := os.Stat(freshPriv); !os.IsNotExist(err) {
		t.Fatalf("failed keygen left fresh private key behind (stat err %v)", err)
	}

	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath, "--force"); code != 0 {
		t.Fatalf("keygen --force exit code = %d, stderr: %s", code, errOut)
	}
	secondPriv, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read priv after force: %v", err)
	}
	if bytes.Equal(firstPriv, secondPriv) {
		t.Fatal("keygen --force did not replace the key")
	}

	if code, _, _ := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", filepath.Join(dir, ".", "priv.pem")); code != 2 {
		t.Fatalf("keygen accepted identical paths (exit %d, want 2)", code)
	}
}

func TestBundleSignRefusesToOverwriteInputs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	privBefore, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	bundleBefore, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{bundlePath, privPath} {
		code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath, "--output", target)
		if code != 2 {
			t.Fatalf("sign --output %s exit code = %d, want 2 (stderr: %s)", target, code, errOut)
		}
	}

	linkPath := filepath.Join(dir, "bundle-link.json")
	if err := os.Symlink(bundlePath, linkPath); err == nil {
		code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath, "--output", linkPath)
		if code != 2 {
			t.Fatalf("sign --output symlink exit code = %d, want 2 (stderr: %s)", code, errOut)
		}
	}

	privAfter, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	bundleAfter, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(privBefore, privAfter) {
		t.Fatal("sign modified the private key")
	}
	if !bytes.Equal(bundleBefore, bundleAfter) {
		t.Fatal("sign modified the bundle file")
	}
}

func TestBundleKeygenRejectsSymlinkedParentAlias(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	privViaLink := filepath.Join(linkDir, "key.pem")
	pubViaReal := filepath.Join(realDir, "key.pem")
	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privViaLink, "--bundle-pubkey", pubViaReal); code != 2 {
		t.Fatalf("keygen through symlinked parent exit code = %d, want 2 (stderr: %s)", code, errOut)
	}
	if _, err := os.Stat(pubViaReal); !os.IsNotExist(err) {
		t.Fatalf("keygen created aliased file (stat err %v)", err)
	}
}

func TestBundleKeygenForcePreservesPrivateKeyOnPublicFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	privBefore, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	blockingDir := filepath.Join(dir, "pubdir")
	if err := os.Mkdir(blockingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", blockingDir, "--force"); code == 0 {
		t.Fatal("keygen --force succeeded with a directory as public key target")
	}
	privAfter, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read priv after failed force: %v", err)
	}
	if !bytes.Equal(privBefore, privAfter) {
		t.Fatal("failed keygen --force modified the original private key")
	}
	info, err := os.Stat(blockingDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("public key target directory was replaced (info=%v err=%v)", info, err)
	}
}

func TestBundleVerifyExplicitEmptyPubKeyFlagRejected(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
		t.Fatalf("sign exit code = %d, stderr: %s", code, errOut)
	}
	t.Setenv("VULNFROG_BUNDLE_PUBKEY", pubPath)
	if code, _, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey="); code != 2 {
		t.Fatalf("verify with explicit empty --bundle-pubkey exit code = %d, want 2 (stderr: %s)", code, errOut)
	}
}

func TestBundleSignRejectsSymlinkDotDotAlias(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	deepDir := filepath.Join(realDir, "deep")
	if err := os.MkdirAll(deepDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link")
	if err := os.Symlink(deepDir, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	bundlePath := filepath.Join(realDir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
	if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
		t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
	}
	aliasOutput := dir + string(os.PathSeparator) + "link" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "bundle.json"
	if aliasOutput == bundlePath {
		t.Fatal("test setup produced identical path strings")
	}
	code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath, "--output", aliasOutput)
	if code != 2 {
		t.Fatalf("sign --output symlink/../bundle exit code = %d, want 2 (stderr: %s)", code, errOut)
	}
	after, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != bundleTestJSON {
		t.Fatalf("bundle was modified: %s", after)
	}
	same, err := sameResolvedPath(aliasOutput, bundlePath)
	if err != nil {
		t.Fatalf("sameResolvedPath: %v", err)
	}
	if !same {
		t.Fatal("sameResolvedPath failed to detect symlink/../bundle alias")
	}
}

func TestBundleKeygenForceRejectsCaseCollidingAbsentPaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe-case")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	upperProbe := filepath.Join(dir, "PROBE-CASE")
	if _, err := os.Stat(upperProbe); err != nil {
		t.Skip("filesystem is case-sensitive")
	}
	privPath := filepath.Join(dir, "key.pem")
	pubPath := filepath.Join(dir, "KEY.pem")
	code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath, "--force")
	if code == 0 {
		t.Fatalf("keygen --force accepted case-colliding paths (stdout/stderr: %s)", errOut)
	}
	if !strings.Contains(errOut, "same file") {
		t.Fatalf("keygen --force stderr missing same-file error: %s", errOut)
	}
	if _, err := os.Stat(privPath); !os.IsNotExist(err) {
		t.Fatalf("failed keygen --force left private key behind (stat err %v)", err)
	}
}

func TestBundleVerifyMultiKeyKeyring(t *testing.T) {
	unsetTestEnv(t, "VULNFROG_OFFLINE_BUNDLE_MAX_AGE")
	dir := t.TempDir()
	privA := filepath.Join(dir, "a.pem")
	pubA := filepath.Join(dir, "a.pub.pem")
	privB := filepath.Join(dir, "b.pem")
	pubB := filepath.Join(dir, "b.pub.pem")
	privC := filepath.Join(dir, "c.pem")
	pubC := filepath.Join(dir, "c.pub.pem")
	bundlePath := filepath.Join(dir, "bundle.json")
	writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))

	for _, pair := range [][2]string{{privA, pubA}, {privB, pubB}, {privC, pubC}} {
		if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", pair[0], "--bundle-pubkey", pair[1]); code != 0 {
			t.Fatalf("keygen %s exit code = %d, stderr: %s", pair[1], code, errOut)
		}
	}
	pubABytes, err := os.ReadFile(pubA)
	if err != nil {
		t.Fatalf("read pub A: %v", err)
	}
	pubBBytes, err := os.ReadFile(pubB)
	if err != nil {
		t.Fatalf("read pub B: %v", err)
	}
	keyringPath := filepath.Join(dir, "keyring.pem")
	writeBundleTestFile(t, keyringPath, append(append([]byte{}, pubABytes...), pubBBytes...))

	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privA); code != 0 {
		t.Fatalf("sign with A exit code = %d, stderr: %s", code, errOut)
	}
	if code, out, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", keyringPath); code != 0 {
		t.Fatalf("verify A-signed bundle with keyring exit code = %d, stderr: %s", code, errOut)
	} else if !strings.Contains(out, "status: verified") {
		t.Fatalf("verify output missing status: %s", out)
	}

	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privB); code != 0 {
		t.Fatalf("sign with B exit code = %d, stderr: %s", code, errOut)
	}
	if code, _, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", keyringPath); code != 0 {
		t.Fatalf("verify B-signed bundle with keyring exit code = %d, stderr: %s", code, errOut)
	}

	if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privC); code != 0 {
		t.Fatalf("sign with C exit code = %d, stderr: %s", code, errOut)
	}
	if code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", keyringPath); code != 1 {
		t.Fatalf("verify C-signed bundle with A+B keyring exit code = %d, want 1", code)
	}
}

func TestBundleVerifyMaxAge(t *testing.T) {
	t.Run("fresh bundle accepted with flag and JSON expires_at", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_OFFLINE_BUNDLE_MAX_AGE")
		dir := t.TempDir()
		privPath := filepath.Join(dir, "priv.pem")
		pubPath := filepath.Join(dir, "pub.pem")
		bundlePath := filepath.Join(dir, "bundle.json")
		writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
		if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
			t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
		}
		if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
			t.Fatalf("sign exit code = %d, stderr: %s", code, errOut)
		}
		code, out, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--bundle-max-age", "1h")
		if code != 0 {
			t.Fatalf("verify --bundle-max-age exit code = %d, stderr: %s", code, errOut)
		}
		if !strings.Contains(out, "expires_at:") {
			t.Fatalf("verify output missing expires_at:\n%s", out)
		}
		code, out, errOut = runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--bundle-max-age", "1h", "--json")
		if code != 0 {
			t.Fatalf("verify --bundle-max-age --json exit code = %d, stderr: %s", code, errOut)
		}
		var payload struct {
			SignedAt  string `json:"signed_at"`
			ExpiresAt string `json:"expires_at"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("decode verify json: %v\n%s", err, out)
		}
		if payload.ExpiresAt == "" {
			t.Fatalf("expected expires_at in JSON: %s", out)
		}
		if _, err := time.Parse(time.RFC3339, payload.ExpiresAt); err != nil {
			t.Fatalf("expires_at is not RFC3339: %v", err)
		}

		t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", "1h")
		code, out, errOut = runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath)
		if code != 0 {
			t.Fatalf("verify with env max age exit code = %d, stderr: %s", code, errOut)
		}
		if !strings.Contains(out, "expires_at:") {
			t.Fatalf("verify env max age output missing expires_at:\n%s", out)
		}
	})

	t.Run("expired bundle rejected by flag and env", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_OFFLINE_BUNDLE_MAX_AGE")
		dir := t.TempDir()
		privPath := filepath.Join(dir, "priv.pem")
		pubPath := filepath.Join(dir, "pub.pem")
		bundlePath := filepath.Join(dir, "bundle.json")
		writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
		if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
			t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
		}
		signBundleAt(t, bundlePath, privPath, time.Now().UTC().Add(-2*time.Hour))

		code, _, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--bundle-max-age", "1h")
		if code != 1 || !strings.Contains(errOut, "expired") {
			t.Fatalf("verify expired --bundle-max-age exit code = %d, stderr: %s", code, errOut)
		}
		t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", "1h")
		code, _, errOut = runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath)
		if code != 1 || !strings.Contains(errOut, "expired") {
			t.Fatalf("verify expired env max age exit code = %d, stderr: %s", code, errOut)
		}
	})

	t.Run("negative and malformed max age rejected", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_OFFLINE_BUNDLE_MAX_AGE")
		dir := t.TempDir()
		privPath := filepath.Join(dir, "priv.pem")
		pubPath := filepath.Join(dir, "pub.pem")
		bundlePath := filepath.Join(dir, "bundle.json")
		writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
		if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
			t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
		}
		if code, _, errOut := runBundleCLI("bundle", "sign", bundlePath, "--private-key", privPath); code != 0 {
			t.Fatalf("sign exit code = %d, stderr: %s", code, errOut)
		}
		for _, bad := range []string{"-5m", "soon", "", " "} {
			code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--bundle-max-age", bad)
			if code != 2 {
				t.Fatalf("verify --bundle-max-age %q exit code = %d, want 2", bad, code)
			}
		}
		for _, bad := range []string{"-5m", "soon", " "} {
			t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", bad)
			code, _, _ := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath)
			if code != 2 {
				t.Fatalf("verify env max age %q exit code = %d, want 2", bad, code)
			}
		}
		t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", "")
		code, _, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--bundle-max-age", "1h")
		if code != 2 || !strings.Contains(errOut, "VULNFROG_OFFLINE_BUNDLE_MAX_AGE") {
			t.Fatalf("verify explicit empty env with valid flag code=%d stderr=%s", code, errOut)
		}
	})

	t.Run("zero disables max age", func(t *testing.T) {
		unsetTestEnv(t, "VULNFROG_OFFLINE_BUNDLE_MAX_AGE")
		dir := t.TempDir()
		privPath := filepath.Join(dir, "priv.pem")
		pubPath := filepath.Join(dir, "pub.pem")
		bundlePath := filepath.Join(dir, "bundle.json")
		writeBundleTestFile(t, bundlePath, []byte(bundleTestJSON))
		if code, _, errOut := runBundleCLI("bundle", "keygen", "--private-key", privPath, "--bundle-pubkey", pubPath); code != 0 {
			t.Fatalf("keygen exit code = %d, stderr: %s", code, errOut)
		}
		signBundleAt(t, bundlePath, privPath, time.Now().UTC().Add(-24*time.Hour))
		code, out, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath, "--bundle-max-age", "0")
		if code != 0 {
			t.Fatalf("verify --bundle-max-age 0 exit code = %d, stderr: %s", code, errOut)
		}
		if strings.Contains(out, "expires_at:") {
			t.Fatalf("verify with disabled max age rendered expires_at:\n%s", out)
		}
		t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", "0")
		if code, _, errOut := runBundleCLI("bundle", "verify", bundlePath, "--bundle-pubkey", pubPath); code != 0 {
			t.Fatalf("verify env max age 0 exit code = %d, stderr: %s", code, errOut)
		}
	})
}

func signBundleAt(t *testing.T, bundlePath, privPath string, signedAt time.Time) {
	t.Helper()
	priv, err := analyzer.LoadBundlePrivateKey(privPath)
	if err != nil {
		t.Fatalf("load private key: %v", err)
	}
	sigBytes, _, err := analyzer.SignOfflineBundleFile(bundlePath, priv, signedAt)
	if err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	if err := os.WriteFile(analyzer.DefaultBundleSignaturePath(bundlePath), append(sigBytes, '\n'), 0o644); err != nil {
		t.Fatalf("write signature: %v", err)
	}
}

func TestBundleUsageAndErrors(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"bundle"}, {"bundle", "help"}, {"bundle", "-h"}, {"bundle", "--help"}} {
		code, out, errOut := runBundleCLI(args...)
		if code != 0 {
			t.Fatalf("%v exit code = %d, stderr: %s", args, code, errOut)
		}
		for _, want := range []string{"keygen", "sign", "verify"} {
			if !strings.Contains(out, want) {
				t.Fatalf("%v usage missing %q:\n%s", args, want, out)
			}
		}
	}
	if code, _, _ := runBundleCLI("bundle", "bogus"); code != 2 {
		t.Fatalf("bundle bogus exit code = %d, want 2", code)
	}
	if code, _, _ := runBundleCLI("bundle", "keygen"); code != 2 {
		t.Fatalf("keygen without flags exit code = %d, want 2", code)
	}
	if code, _, _ := runBundleCLI("bundle", "keygen", "extra", "--private-key", "a", "--bundle-pubkey", "b"); code != 2 {
		t.Fatalf("keygen with extra positional exit code = %d, want 2", code)
	}
	if code, _, _ := runBundleCLI("bundle", "sign"); code != 2 {
		t.Fatalf("sign without args exit code = %d, want 2", code)
	}
	if code, _, _ := runBundleCLI("bundle", "verify"); code != 2 {
		t.Fatalf("verify without args exit code = %d, want 2", code)
	}
}
