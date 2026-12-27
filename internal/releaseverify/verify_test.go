package releaseverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/version"
)

func newTestReleaseKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func signTestMessage(t *testing.T, priv *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestValidateGenerationID(t *testing.T) {
	for _, gen := range []string{"g1", "Gen_01-abc", "A", strings.Repeat("a", 64)} {
		if err := ValidateGenerationID(gen); err != nil {
			t.Errorf("ValidateGenerationID(%q): %v", gen, err)
		}
	}
	for _, gen := range []string{"", "-bad", "_bad", "bad.id", "bad/id", "bad id", "a\nb", strings.Repeat("a", 65)} {
		if err := ValidateGenerationID(gen); err == nil {
			t.Errorf("ValidateGenerationID(%q) unexpectedly succeeded", gen)
		}
	}
}

func TestIsUnsafeTrustPath(t *testing.T) {
	for _, p := range []string{
		"/var/lib/vulnfrog-agent",
		"/var/lib/vulnfrog-agent/agent.yaml",
		"/var/lib/vulnfrog",
		"/var/lib/vulnfrog/agent.yaml",
		"/tmp/key.pub",
		"/var/tmp/key.pub",
		"/dev/shm/key.pub",
		"/home/user/key.pub",
		"/root/key.pub",
	} {
		if !IsUnsafeTrustPath(p) {
			t.Errorf("IsUnsafeTrustPath(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"/etc/vulnfrog/agent.yaml", "/var/lib/vulnfrog-agent-other/key", "/tmpfoo/key", "/opt/release.pub"} {
		if IsUnsafeTrustPath(p) {
			t.Errorf("IsUnsafeTrustPath(%q) = true, want false", p)
		}
	}
}

func TestDecodeAndVerifyECDSASignature(t *testing.T) {
	priv, _ := newTestReleaseKey(t)
	msg := []byte("vulnfrog-release: v0.21.0\n")
	der := signTestMessage(t, priv, msg)

	got, err := DecodeECDSASignatureDER(der)
	if err != nil {
		t.Fatalf("DecodeECDSASignatureDER(raw): %v", err)
	}
	if !bytes.Equal(got, der) {
		t.Fatal("decoded DER differs from canonical DER")
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	wrapped := []byte(" \t" + b64[:4] + "\r\n" + b64[4:] + "\n")
	got, err = DecodeECDSASignatureDER(wrapped)
	if err != nil {
		t.Fatalf("DecodeECDSASignatureDER(base64): %v", err)
	}
	if !bytes.Equal(got, der) {
		t.Fatal("decoded base64 signature differs from DER")
	}
	if err := VerifyECDSASignature(&priv.PublicKey, msg, wrapped); err != nil {
		t.Fatalf("VerifyECDSASignature: %v", err)
	}
	if err := VerifyECDSASignature(&priv.PublicKey, []byte("different"), der); err == nil {
		t.Fatal("expected signature verification failure for different message")
	}
	if err := VerifyECDSASignature(nil, msg, der); err == nil {
		t.Fatal("expected nil public key rejection")
	}
	if _, err := DecodeECDSASignatureDER(nil); err == nil {
		t.Fatal("expected empty signature rejection")
	}
	if _, err := DecodeECDSASignatureDER(make([]byte, MaxReleaseSigBytes+1)); err == nil {
		t.Fatal("expected oversized signature rejection")
	}
	if _, err := DecodeECDSASignatureDER(append(append([]byte{}, der...), 0)); err == nil {
		t.Fatal("expected trailing DER bytes rejection")
	}
	if _, err := DecodeECDSASignatureDER([]byte("not-base64!!!")); err == nil {
		t.Fatal("expected invalid base64 rejection")
	}
	zeroSig, err := asn1.Marshal(ecdsaSignature{R: big.NewInt(0), S: big.NewInt(1)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeECDSASignatureDER(zeroSig); err == nil {
		t.Fatal("expected zero R rejection")
	}
}

func TestReadAllBounded(t *testing.T) {
	data, err := ReadAllBounded(strings.NewReader("12345"), 5)
	if err != nil || string(data) != "12345" {
		t.Fatalf("ReadAllBounded exact limit = %q, %v", data, err)
	}
	if _, err := ReadAllBounded(strings.NewReader("123456"), 5); err == nil {
		t.Fatal("expected oversized read rejection")
	}
	if _, err := ReadAllBounded(strings.NewReader(""), 0); err != nil {
		t.Fatalf("empty read at limit 0: %v", err)
	}
	if _, err := ReadAllBounded(strings.NewReader("x"), 0); err == nil {
		t.Fatal("expected oversize at limit 0 rejection")
	}
	if _, err := ReadAllBounded(errorReader{}, 10); err == nil {
		t.Fatal("expected reader error propagation")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestParseSHA256SumsStrict(t *testing.T) {
	const asset = "vulnfrog-agent-linux-amd64"
	digestA := strings.Repeat("A", 64)
	digestB := strings.Repeat("b", 64)
	data := []byte("# comment\n" + digestA + "  " + asset + "\n" + digestB + "  other\n")
	got, err := ParseSHA256SumsStrict(data, asset)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.ToLower(digestA); got != want {
		t.Errorf("digest = %q, want %q", got, want)
	}
	binary := []byte(digestB + " *" + asset + "\n")
	got, err = ParseSHA256SumsStrict(binary, asset)
	if err != nil {
		t.Fatal(err)
	}
	if got != digestB {
		t.Errorf("binary digest = %q, want %q", got, digestB)
	}

	invalid := map[string]string{
		"missing":   digestB + "  other\n",
		"duplicate": digestA + "  " + asset + "\n" + digestB + "  " + asset + "\n",
		"alias":     digestA + "  ./" + asset + "\n",
		"path":      digestA + "  dir/" + asset + "\n",
		"short":     "abcd  " + asset + "\n",
		"badhex":    strings.Repeat("z", 64) + "  " + asset + "\n",
	}
	for name, body := range invalid {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseSHA256SumsStrict([]byte(body), asset); err == nil {
				t.Fatalf("unexpected success digest=%q", got)
			}
		})
	}
	if _, err := ParseSHA256SumsStrict(data, ""); err == nil {
		t.Fatal("expected empty asset name rejection")
	}
}

func TestExtractSignedReleaseHeader(t *testing.T) {
	sums := []byte("# normal comment\n# vulnfrog-release: v0.21.0\nabc  file\n")
	v, ok, err := ExtractSignedReleaseHeader(sums)
	if err != nil || !ok {
		t.Fatalf("ExtractSignedReleaseHeader: ok=%v err=%v", ok, err)
	}
	if got, want := v.ExactTag(), "v0.21.0"; got != want {
		t.Errorf("tag = %q, want %q", got, want)
	}
	if _, ok, err := ExtractSignedReleaseHeader([]byte("abc  file\n")); err != nil || ok {
		t.Fatalf("expected absent header, ok=%v err=%v", ok, err)
	}
	if _, _, err := ExtractSignedReleaseHeader([]byte("# vulnfrog-release: v0.21.0\n# vulnfrog-release: v0.22.0\n")); err == nil {
		t.Fatal("expected multiple header rejection")
	}
	if _, _, err := ExtractSignedReleaseHeader([]byte("# vulnfrog-release: not-a-version\n")); err == nil {
		t.Fatal("expected invalid header semver rejection")
	}
}

func TestCosignCertificateIdentity(t *testing.T) {
	v, err := version.ParseSemver("v0.21.0+meta.1")
	if err != nil {
		t.Fatal(err)
	}
	flag, value := CosignCertificateIdentity(v, true)
	if flag != "--certificate-identity" {
		t.Errorf("flag = %q", flag)
	}
	if want := CosignWorkflowPrefix + "v0.21.0+meta.1"; value != want {
		t.Errorf("value = %q, want %q", value, want)
	}
	flag, value = CosignCertificateIdentity(v, false)
	if flag != "--certificate-identity-regexp" || value != CosignIdentityRegexp {
		t.Errorf("fallback identity = %q, %q", flag, value)
	}
}

func TestReadRegularFileNoFollow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadRegularFileNoFollow(path, 1024, FileTrustOptions{})
	if err != nil || string(data) != "payload" {
		t.Fatalf("ReadRegularFileNoFollow = %q, %v", data, err)
	}
	if _, err := ReadRegularFileNoFollow(path, 3, FileTrustOptions{}); err == nil {
		t.Fatal("expected bounded read rejection")
	}
	if _, err := ReadRegularFileNoFollow(dir, 1024, FileTrustOptions{}); err == nil {
		t.Fatal("expected directory rejection")
	}
	if _, err := ReadRegularFileNoFollow("", 1024, FileTrustOptions{}); err == nil {
		t.Fatal("expected empty path rejection")
	}
	for _, raw := range []string{"relative.pub", "/tmp/key.pub", "/var/lib/vulnfrog-agent/key.pub", "/home/u/key.pub", "/etc/../tmp/key.pub", "/etc/key\x01"} {
		if _, err := ReadRegularFileNoFollow(raw, 1024, FileTrustOptions{RequireTrustedPath: true}); err == nil {
			t.Errorf("RequireTrustedPath unexpectedly accepted %q", raw)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	if _, err := ReadRegularFileNoFollow(path, 1024, FileTrustOptions{EnforceOwnership: true}); err == nil {
		t.Fatal("expected ownership enforcement failure under temp dir")
	}
	t.Chdir(dir)
	if data, err := ReadRegularFileNoFollow("release.pub", 1024, FileTrustOptions{}); err != nil || string(data) != "payload" {
		t.Fatalf("relative read = %q, %v", data, err)
	}
	if err := os.Symlink("release.pub", "link.pub"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularFileNoFollow("link.pub", 1024, FileTrustOptions{}); err == nil {
		t.Fatal("expected relative symlink rejection")
	}
	if _, err := ReadRegularFileNoFollow(filepath.Join(dir, "link.pub"), 1024, FileTrustOptions{}); err == nil {
		t.Fatal("expected absolute leaf symlink rejection")
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "key.pub"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, filepath.Join(dir, "sub-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularFileNoFollow(filepath.Join(dir, "sub-link", "key.pub"), 1024, FileTrustOptions{}); err == nil {
		t.Fatal("expected symlink ancestor rejection")
	}
}

func TestLoadReleasePublicKey(t *testing.T) {
	priv, pubPEM := newTestReleaseKey(t)
	inline := "  \n" + string(pubPEM) + "  "
	pub, err := LoadReleasePublicKey(inline, FileTrustOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if pub.X.Cmp(priv.PublicKey.X) != 0 || pub.Y.Cmp(priv.PublicKey.Y) != 0 {
		t.Fatal("loaded inline public key does not match")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "release.pub")
	if err := os.WriteFile(keyPath, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pub, err = LoadReleasePublicKey(keyPath, FileTrustOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if pub.X.Cmp(priv.PublicKey.X) != 0 {
		t.Fatal("loaded file public key does not match")
	}
	if _, err := LoadReleasePublicKey("", FileTrustOptions{}); err == nil {
		t.Fatal("expected empty spec rejection")
	}
	if _, err := LoadReleasePublicKey("-----BEGIN PUBLIC KEY-----\nbad\n-----END PUBLIC KEY-----", FileTrustOptions{}); err == nil {
		t.Fatal("expected invalid PEM rejection")
	}
	if _, err := LoadReleasePublicKey("/tmp/release.pub", FileTrustOptions{RequireTrustedPath: true}); err == nil {
		t.Fatal("expected untrusted pubkey path rejection")
	}
}

func TestDescriptorRelativeNoFollowOps(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("descriptor-relative operations are unix only")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "asset"), []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "world"), []byte("abc"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "world"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("asset", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(dir, "sub-link")); err != nil {
		t.Fatal(err)
	}

	fd, err := OpenDirNoFollow(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseFD(fd)
	subFD, err := OpenDirAtNoFollow(fd, "sub")
	if err != nil {
		t.Fatal(err)
	}
	CloseFD(subFD)
	if _, err := OpenDirAtNoFollow(fd, "sub-link"); err == nil {
		t.Fatal("expected symlink directory rejection")
	}
	f, info, err := OpenRegularFileAtNoFollow(fd, "asset")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Size() != 3 {
		t.Fatalf("unexpected file info: mode=%v size=%d", info.Mode(), info.Size())
	}
	body := make([]byte, 3)
	if _, err := f.Read(body); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if string(body) != "abc" {
		t.Errorf("read %q, want abc", body)
	}
	for _, name := range []string{"empty", "world", "link", "missing"} {
		if f, _, err := OpenRegularFileAtNoFollow(fd, name); err == nil {
			_ = f.Close()
			t.Errorf("OpenRegularFileAtNoFollow(%q) unexpectedly succeeded", name)
		}
	}
	wf, err := OpenFileAtNoFollow(fd, "created", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.WriteString("data"); err != nil {
		t.Fatal(err)
	}
	_ = wf.Close()
	if got, err := os.ReadFile(filepath.Join(dir, "created")); err != nil || string(got) != "data" {
		t.Fatalf("created file = %q, %v", got, err)
	}
	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}
	if _, err := OpenDirNoFollow(filepath.Join(dir, "sub-link")); err == nil {
		t.Fatal("expected symlink in directory path rejection")
	}
}
