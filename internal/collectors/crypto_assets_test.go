package collectors

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func writeCryptoTestFile(t *testing.T, root, logicalPath string, data []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(logicalPath, "/")))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func testCryptoCA(t *testing.T, cn string, serial int64, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		Issuer:                pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func cryptoTestOptions(root string) cryptoAssetsCollectOptions {
	return cryptoAssetsCollectOptions{
		rootDir:       root,
		caSourcePaths: []string{"/etc/test/ca.pem"},
		caTargetPaths: []string{"/etc/test/target.pem"},
		now:           time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
	}
}

func TestCollectCryptoAssetsCATrustAnchors(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	derA, pemA := testCryptoCA(t, "Root A", 1, now.Add(-time.Hour), now.Add(10*24*time.Hour))
	derB, pemB := testCryptoCA(t, "Root B", 2, now.Add(-time.Hour), now.Add(20*24*time.Hour))
	derC, pemC := testCryptoCA(t, "Root C", 3, now.Add(-time.Hour), now.Add(-24*time.Hour))
	writeCryptoTestFile(t, root, "/etc/test/ca1.pem", append(append(append([]byte{}, pemA...), pemB...), pemA...))
	writeCryptoTestFile(t, root, "/etc/test/ca2.pem", append(append([]byte{}, pemB...), pemC...))
	opts := cryptoTestOptions(root)
	opts.caSourcePaths = []string{"/etc/test/ca1.pem", "/etc/test/ca2.pem"}

	evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect error = %v", err)
	}
	if len(evidence.TrustAnchors) != 3 || evidence.TrustAnchorTotal != 3 {
		t.Fatalf("anchors = %d total = %d, want 3/3", len(evidence.TrustAnchors), evidence.TrustAnchorTotal)
	}
	if evidence.TrustAnchorsTruncated || evidence.LoadedLibs != nil {
		t.Fatalf("unexpected truncation or libs: %+v", evidence)
	}
	wantSum := map[string]string{
		hex.EncodeToString(sha256Sum(derA)): "Root A",
		hex.EncodeToString(sha256Sum(derB)): "Root B",
		hex.EncodeToString(sha256Sum(derC)): "Root C",
	}
	var prevSHA string
	for _, anchor := range evidence.TrustAnchors {
		if prevSHA != "" && anchor.SHA256 < prevSHA {
			t.Fatalf("anchors not sorted by sha256: %q after %q", anchor.SHA256, prevSHA)
		}
		prevSHA = anchor.SHA256
		if wantSum[anchor.SHA256] == "" || anchor.Subject != "CN="+wantSum[anchor.SHA256] {
			t.Fatalf("unexpected anchor: %+v", anchor)
		}
		if anchor.PublicKeyAlgo != "ECDSA" || anchor.PublicKeyBits != 256 || !anchor.IsCA {
			t.Fatalf("anchor key metadata wrong: %+v", anchor)
		}
		if anchor.SourcePath != "/etc/test/ca1.pem" && anchor.Subject != "CN=Root C" {
			t.Fatalf("duplicate anchor source path = %q", anchor.SourcePath)
		}
		if anchor.Subject == "CN=Root A" && anchor.DaysRemaining != 10 {
			t.Fatalf("DaysRemaining = %d, want 10", anchor.DaysRemaining)
		}
		if anchor.Subject == "CN=Root C" && (!anchor.Expired || anchor.DaysRemaining >= 0) {
			t.Fatalf("expired anchor = %+v", anchor)
		}
	}

	writeCryptoTestFile(t, root, "/etc/ssl/certs/other-not-allowlisted.pem", pemA)
	opts = cryptoTestOptions(root)
	opts.caSourcePaths = nil
	opts.caTargetPaths = nil
	evidence, err = collectCryptoAssetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatalf("default allowlist collect error = %v", err)
	}
	if len(evidence.TrustAnchors) != 0 {
		t.Fatalf("directory fallback scanned non-allowlisted file: %+v", evidence.TrustAnchors)
	}
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func TestCollectCryptoAssetsCASymlinks(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	_, targetPEM := testCryptoCA(t, "Root Target", 11, now.Add(-time.Hour), now.Add(5*24*time.Hour))

	t.Run("allowlisted final symlink absolute and relative", func(t *testing.T) {
		for _, targetLink := range []string{"/etc/test/target.pem", "target.pem"} {
			root := t.TempDir()
			writeCryptoTestFile(t, root, "/etc/test/target.pem", targetPEM)
			linkPath := filepath.Join(root, "etc", "test", "ca.pem")
			if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(targetLink, linkPath); err != nil {
				t.Fatal(err)
			}
			evidence, err := collectCryptoAssetsWithOptions(context.Background(), cryptoTestOptions(root))
			if err != nil {
				t.Fatalf("symlink target %q error = %v", targetLink, err)
			}
			if len(evidence.TrustAnchors) != 1 || evidence.TrustAnchors[0].SourcePath != "/etc/test/ca.pem" {
				t.Fatalf("symlink target %q anchors = %+v", targetLink, evidence.TrustAnchors)
			}
		}
	})

	t.Run("non allowlisted final symlink target rejected", func(t *testing.T) {
		root := t.TempDir()
		privateKey := "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n"
		writeCryptoTestFile(t, root, "/etc/test/private.pem", []byte(privateKey))
		linkPath := filepath.Join(root, "etc", "test", "ca.pem")
		if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/test/private.pem", linkPath); err != nil {
			t.Fatal(err)
		}
		evidence, err := collectCryptoAssetsWithOptions(context.Background(), cryptoTestOptions(root))
		if err == nil || statusOf(t, err) != models.CollectorStatusPartial {
			t.Fatalf("err = %v, want partial", err)
		}
		if len(evidence.TrustAnchors) != 0 {
			t.Fatalf("non-allowlisted symlink target read: %+v", evidence.TrustAnchors)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("error leaked private key content: %v", err)
		}
	})

	t.Run("intermediate directory symlink rejected", func(t *testing.T) {
		root := t.TempDir()
		writeCryptoTestFile(t, root, "/etc/evil/ca.pem", targetPEM)
		if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/evil", filepath.Join(root, "etc", "test")); err != nil {
			t.Fatal(err)
		}
		evidence, err := collectCryptoAssetsWithOptions(context.Background(), cryptoTestOptions(root))
		if err == nil || statusOf(t, err) != models.CollectorStatusPartial {
			t.Fatalf("err = %v, want partial", err)
		}
		if len(evidence.TrustAnchors) != 0 {
			t.Fatalf("intermediate symlink traversed: %+v", evidence.TrustAnchors)
		}
	})

	t.Run("second symlink hop rejected", func(t *testing.T) {
		root := t.TempDir()
		writeCryptoTestFile(t, root, "/etc/test/real.pem", targetPEM)
		if err := os.MkdirAll(filepath.Join(root, "etc", "test"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/test/real.pem", filepath.Join(root, "etc", "test", "target.pem")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/test/target.pem", filepath.Join(root, "etc", "test", "ca.pem")); err != nil {
			t.Fatal(err)
		}
		evidence, err := collectCryptoAssetsWithOptions(context.Background(), cryptoTestOptions(root))
		if err == nil || statusOf(t, err) != models.CollectorStatusPartial {
			t.Fatalf("err = %v, want partial", err)
		}
		if len(evidence.TrustAnchors) != 0 {
			t.Fatalf("second symlink hop traversed: %+v", evidence.TrustAnchors)
		}
	})
}

func TestCollectCryptoAssetsCARejectsMixedMalformedAndOversized(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	_, certPEM := testCryptoCA(t, "Root Mixed", 21, now.Add(-time.Hour), now.Add(5*24*time.Hour))
	_, goodPEM := testCryptoCA(t, "Root Good", 22, now.Add(-time.Hour), now.Add(5*24*time.Hour))
	mixed := append(append([]byte{}, certPEM...), []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")...)
	privateMixed := append(append([]byte{}, certPEM...), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")...)
	malformed := append(append([]byte{}, certPEM...), []byte("-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n")...)
	malformedNonCert := append([]byte("-----BEGIN CERTIFICATE REQUEST-----\nnot-base64\n-----END CERTIFICATE REQUEST-----\n"), certPEM...)
	corruptedHeader := append([]byte("----BEGIN CERTIFICATE-----\nAAAA\n----END CERTIFICATE-----\n"), certPEM...)

	cases := []struct {
		name      string
		data      []byte
		truncated bool
	}{
		{name: "non certificate pem block", data: mixed},
		{name: "private key text", data: privateMixed},
		{name: "malformed marker count", data: malformed},
		{name: "malformed non certificate pem preceding certificate", data: malformedNonCert},
		{name: "corrupted pem header preceding certificate", data: corruptedHeader},
		{name: "empty bundle", data: []byte("")},
		{name: "oversized bundle", data: bytes.Repeat([]byte("a"), cryptoAssetsMaxCABundleBytes+1), truncated: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeCryptoTestFile(t, root, "/etc/test/ca.pem", tc.data)
			writeCryptoTestFile(t, root, "/etc/test/good.pem", goodPEM)
			opts := cryptoTestOptions(root)
			opts.caSourcePaths = []string{"/etc/test/ca.pem", "/etc/test/good.pem"}
			evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
			if err == nil || statusOf(t, err) != models.CollectorStatusPartial {
				t.Fatalf("err = %v, want partial", err)
			}
			if tc.truncated {
				if !isTruncatedError(err) || !evidence.TrustAnchorsTruncated {
					t.Fatalf("truncated flags missing: err=%v evidence=%+v", err, evidence)
				}
			}
			if len(evidence.TrustAnchors) != 1 || evidence.TrustAnchors[0].Subject != "CN=Root Good" {
				t.Fatalf("rejected file retained certs: %+v", evidence.TrustAnchors)
			}
		})
	}

	t.Run("non regular file rejected", func(t *testing.T) {
		root := t.TempDir()
		full := filepath.Join(root, "etc", "test", "ca.pem")
		if err := os.MkdirAll(full, 0o755); err != nil {
			t.Fatal(err)
		}
		evidence, err := collectCryptoAssetsWithOptions(context.Background(), cryptoTestOptions(root))
		if err == nil || statusOf(t, err) != models.CollectorStatusPartial {
			t.Fatalf("err = %v, want partial", err)
		}
		if len(evidence.TrustAnchors) != 0 {
			t.Fatalf("non-regular file parsed: %+v", evidence.TrustAnchors)
		}
	})
}

func TestParseCryptoLibraryBasenameAndVersion(t *testing.T) {
	t.Parallel()
	cases := []struct {
		base    string
		family  string
		version string
	}{
		{"libcrypto.so.3", "libcrypto", ""},
		{"libcrypto.so.3.0.13", "libcrypto", "3.0.13"},
		{"libssl.so.1.1", "libssl", "1.1"},
		{"libgnutls.so.30.34.0", "libgnutls", "30.34.0"},
		{"libnss3.so", "libnss3", ""},
		{"libnss3.so.3", "libnss3", ""},
		{"libmbedcrypto.so.2.28.1", "libmbedcrypto", "2.28.1"},
		{"libcrypto.so.3.0.13.1", "libcrypto", ""},
		{"libcrypto.so.3.x", "libcrypto", ""},
		{"libcrypto.so", "libcrypto", ""},
		{"libcryptoso.so.3", "", ""},
		{"libother.so.1.2", "", ""},
	}
	for _, tc := range cases {
		family, version := cryptoLibraryFamilyAndVersion(tc.base)
		if family != tc.family || version != tc.version {
			t.Errorf("cryptoLibraryFamilyAndVersion(%q) = (%q, %q), want (%q, %q)",
				tc.base, family, version, tc.family, tc.version)
		}
	}
}

func TestFinalizeCryptoAssetsSortsAndBudgets(t *testing.T) {
	t.Parallel()
	makeLibs := func(n int, pathLen int) []models.LoadedCryptoLibrary {
		out := make([]models.LoadedCryptoLibrary, n)
		for i := range out {
			path := fmt.Sprintf("/usr/lib/libssl%d.so.3", i)
			if pathLen > 0 {
				path = "/" + strings.Repeat("p", pathLen) + fmt.Sprintf("%03d", i)
			}
			out[i] = models.LoadedCryptoLibrary{
				Library:      "libssl",
				Path:         path,
				Device:       "08:01",
				Inode:        uint64(n - i),
				ProcessCount: 1,
				Provenance:   "unknown",
			}
		}
		return out
	}
	makeAnchors := func(n int, subjectLen int) []models.CATrustAnchor {
		out := make([]models.CATrustAnchor, n)
		for i := range out {
			subject := fmt.Sprintf("CN=CA-%03d", i)
			if subjectLen > 0 {
				subject = strings.Repeat("s", subjectLen) + fmt.Sprintf("%03d", i)
			}
			sha := fmt.Sprintf("%064x", i+1)
			out[i] = models.CATrustAnchor{
				SourcePath: "/etc/ssl/certs/ca-certificates.crt",
				Subject:    subject,
				Issuer:     "CN=CA",
				SHA256:     sha,
			}
		}
		return out
	}

	small := models.CryptoAssetEvidence{
		LoadedLibs:       makeLibs(2, 0),
		TrustAnchors:     makeAnchors(2, 0),
		TrustAnchorTotal: 2,
	}
	if err := finalizeCryptoAssets(&small); err != nil {
		t.Fatalf("small finalize error = %v", err)
	}
	if small.TrustAnchorTotal != 2 || small.LoadedLibsTruncated || small.TrustAnchorsTruncated {
		t.Fatalf("small finalize flags wrong: %+v", small)
	}
	if small.TrustAnchors[0].SHA256 > small.TrustAnchors[1].SHA256 {
		t.Fatalf("anchors not sorted: %+v", small.TrustAnchors)
	}
	if small.LoadedLibs[0].Path > small.LoadedLibs[1].Path {
		t.Fatalf("libs not sorted by identity: %+v", small.LoadedLibs)
	}
	raw, err := json.Marshal(small)
	if err != nil || len(raw) > models.MaxCryptoAssetsJSONBytes {
		t.Fatalf("small serialized size = %d err = %v", len(raw), err)
	}
	var libJSON, anchorJSON [][]byte
	for _, lib := range small.LoadedLibs {
		item, err := json.Marshal(lib)
		if err != nil {
			t.Fatal(err)
		}
		libJSON = append(libJSON, item)
	}
	for _, anchor := range small.TrustAnchors {
		item, err := json.Marshal(anchor)
		if err != nil {
			t.Fatal(err)
		}
		anchorJSON = append(anchorJSON, item)
	}
	if encoded := cryptoAssetsEncodedSize(libJSON, anchorJSON, small.TrustAnchorTotal, small.LoadedLibsTruncated, small.TrustAnchorsTruncated); encoded != len(raw) {
		t.Fatalf("encoded size = %d, marshaled size = %d", encoded, len(raw))
	}

	tooManyLibs := models.CryptoAssetEvidence{LoadedLibs: makeLibs(models.MaxCryptoLoadedLibs+3, 0)}
	err = finalizeCryptoAssets(&tooManyLibs)
	if err == nil || !isTruncatedError(err) || statusOf(t, err) != models.CollectorStatusPartial {
		t.Fatalf("lib count cap err = %v", err)
	}
	if len(tooManyLibs.LoadedLibs) != models.MaxCryptoLoadedLibs || !tooManyLibs.LoadedLibsTruncated {
		t.Fatalf("lib count cap result len=%d trunc=%v", len(tooManyLibs.LoadedLibs), tooManyLibs.LoadedLibsTruncated)
	}

	tooManyAnchors := models.CryptoAssetEvidence{TrustAnchors: makeAnchors(models.MaxCryptoTrustAnchors+5, 0)}
	tooManyAnchors.TrustAnchorTotal = len(tooManyAnchors.TrustAnchors)
	err = finalizeCryptoAssets(&tooManyAnchors)
	if err == nil || !isTruncatedError(err) {
		t.Fatalf("anchor count cap err = %v", err)
	}
	if len(tooManyAnchors.TrustAnchors) != models.MaxCryptoTrustAnchors ||
		tooManyAnchors.TrustAnchorTotal != models.MaxCryptoTrustAnchors+5 ||
		!tooManyAnchors.TrustAnchorsTruncated {
		t.Fatalf("anchor count cap result len=%d total=%d trunc=%v",
			len(tooManyAnchors.TrustAnchors), tooManyAnchors.TrustAnchorTotal, tooManyAnchors.TrustAnchorsTruncated)
	}

	byteAnchors := models.CryptoAssetEvidence{TrustAnchors: makeAnchors(200, 3000)}
	byteAnchors.TrustAnchorTotal = len(byteAnchors.TrustAnchors)
	err = finalizeCryptoAssets(&byteAnchors)
	if err == nil || !isTruncatedError(err) {
		t.Fatalf("anchor byte cap err = %v", err)
	}
	raw, err = json.Marshal(byteAnchors)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > models.MaxCryptoAssetsJSONBytes || len(byteAnchors.TrustAnchors) == 0 ||
		len(byteAnchors.TrustAnchors) >= 200 || byteAnchors.TrustAnchorTotal != 200 || !byteAnchors.TrustAnchorsTruncated {
		t.Fatalf("anchor byte cap serialized=%d len=%d total=%d trunc=%v",
			len(raw), len(byteAnchors.TrustAnchors), byteAnchors.TrustAnchorTotal, byteAnchors.TrustAnchorsTruncated)
	}

	byteLibs := models.CryptoAssetEvidence{LoadedLibs: makeLibs(128, 4500)}
	err = finalizeCryptoAssets(&byteLibs)
	if err == nil || !isTruncatedError(err) {
		t.Fatalf("lib byte cap err = %v", err)
	}
	raw, err = json.Marshal(byteLibs)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > models.MaxCryptoAssetsJSONBytes || len(byteLibs.LoadedLibs) == 0 ||
		len(byteLibs.LoadedLibs) >= 128 || !byteLibs.LoadedLibsTruncated {
		t.Fatalf("lib byte cap serialized=%d len=%d trunc=%v",
			len(raw), len(byteLibs.LoadedLibs), byteLibs.LoadedLibsTruncated)
	}
}

func TestLoadDpkgOwnersSafe(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux dpkg fixture test")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b.list"), []byte("/usr/lib/libb.so.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a:amd64.list"), []byte("/usr/lib/liba.so.2\n/usr/bin/tool\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.list")
	if err := os.WriteFile(outside, []byte("/usr/lib/libleak.so.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "c.list")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d.list"), 0o700); err != nil {
		t.Fatal(err)
	}
	owners, truncated, loaded := loadDpkgOwnersSafe(dir)
	if truncated || loaded {
		t.Fatalf("truncated=%v loaded=%v, want false/false with symlink and dir entries", truncated, loaded)
	}
	if owners["/usr/lib/liba.so.2"] != "a:amd64" || owners["/usr/lib/libb.so.1"] != "b" {
		t.Fatalf("owners = %+v", owners)
	}
	if owners["/usr/lib/libleak.so.1"] != "" || owners["/usr/bin/tool"] != "" {
		t.Fatalf("unexpected owner entries: %+v", owners)
	}

	aliasParent := t.TempDir()
	alias := filepath.Join(aliasParent, "info-link")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	missingOwners, missingTruncated, missingLoaded := loadDpkgOwnersSafe(alias)
	if missingOwners != nil || missingTruncated || missingLoaded {
		t.Fatalf("symlink dir accepted: owners=%v truncated=%v loaded=%v", missingOwners, missingTruncated, missingLoaded)
	}
	if owners, truncated, loaded := loadDpkgOwnersSafe(filepath.Join(dir, "missing")); owners != nil || truncated || loaded {
		t.Fatalf("missing dir result owners=%v truncated=%v loaded=%v", owners, truncated, loaded)
	}

	truncDir := t.TempDir()
	filler := strings.Repeat("/usr/share/doc/filler\n", (cryptoAssetsMaxDpkgListBytes/len("/usr/share/doc/filler\n"))+100)
	if err := os.WriteFile(filepath.Join(truncDir, "t.list"), []byte("/usr/lib/libfirst.so.1\n"+filler+"/usr/lib/libbeyond.so.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	owners, truncated, loaded = loadDpkgOwnersSafe(truncDir)
	if !truncated || !loaded || owners["/usr/lib/libfirst.so.1"] != "t" || owners["/usr/lib/libbeyond.so.1"] != "" {
		t.Fatalf("truncated result truncated=%v loaded=%v owners=%+v", truncated, loaded, owners)
	}
}

func dpkgFillerBytes(size int) []byte {
	line := []byte("/usr/share/doc/filler\n")
	buf := make([]byte, 0, size)
	for len(buf)+len(line) <= size {
		buf = append(buf, line...)
	}
	remaining := size - len(buf)
	if remaining == 1 {
		buf = append(buf, '\n')
	} else if remaining > 1 {
		buf = append(buf, '/')
		buf = append(buf, bytes.Repeat([]byte("f"), remaining-2)...)
		buf = append(buf, '\n')
	}
	return buf
}

func TestLoadDpkgOwnersSafeDiscardsTruncatedFinalLine(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux dpkg fixture test")
	}
	t.Run("per-file cap discards unterminated final line", func(t *testing.T) {
		dir := t.TempDir()
		first := "/usr/lib/libfirst.so.1\n"
		partial := "/usr/lib/libcut.so.1"
		prefixSize := cryptoAssetsMaxDpkgListBytes + 1 - len(partial)
		buf := make([]byte, 0, cryptoAssetsMaxDpkgListBytes+len(partial)+2)
		buf = append(buf, first...)
		buf = append(buf, dpkgFillerBytes(prefixSize-len(first))...)
		buf = append(buf, partial...)
		buf = append(buf, '\n')
		if err := os.WriteFile(filepath.Join(dir, "t.list"), buf, 0o600); err != nil {
			t.Fatal(err)
		}
		owners, truncated, loaded := loadDpkgOwnersSafe(dir)
		if !truncated || !loaded {
			t.Fatalf("truncated=%v loaded=%v, want true/true", truncated, loaded)
		}
		if owners["/usr/lib/libfirst.so.1"] != "t" {
			t.Fatalf("complete first line missing: %+v", owners)
		}
		for path := range owners {
			if strings.Contains(path, "libcut") {
				t.Fatalf("truncated final line kept: %q", path)
			}
		}
	})

	t.Run("aggregate cap discards unterminated final line", func(t *testing.T) {
		dir := t.TempDir()
		perFile := cryptoAssetsMaxDpkgListBytes
		lastLimit := 100
		totalBeforeLast := cryptoAssetsMaxDpkgTotalBytes - lastLimit
		full := dpkgFillerBytes(perFile)
		for i := 0; i < 7; i++ {
			name := fmt.Sprintf("a%02d.list", i)
			if err := os.WriteFile(filepath.Join(dir, name), full, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "a07.list"), dpkgFillerBytes(totalBeforeLast-7*perFile), 0o600); err != nil {
			t.Fatal(err)
		}
		first := "/usr/lib/libok.so.1\n"
		partial := "/usr/lib/libagg.so.1"
		prefixSize := lastLimit + 1 - len(partial)
		buf := make([]byte, 0, lastLimit+len(partial)+2)
		buf = append(buf, first...)
		buf = append(buf, dpkgFillerBytes(prefixSize-len(first))...)
		buf = append(buf, partial...)
		buf = append(buf, '\n')
		if err := os.WriteFile(filepath.Join(dir, "a08.list"), buf, 0o600); err != nil {
			t.Fatal(err)
		}
		owners, truncated, loaded := loadDpkgOwnersSafe(dir)
		if !truncated || !loaded {
			t.Fatalf("truncated=%v loaded=%v, want true/true", truncated, loaded)
		}
		if owners["/usr/lib/libok.so.1"] != "a08" {
			t.Fatalf("complete final-file line missing: %q", owners["/usr/lib/libok.so.1"])
		}
		for path := range owners {
			if strings.Contains(path, "libagg") {
				t.Fatalf("aggregate-truncated final line kept: %q", path)
			}
		}
	})
}

func TestCollectCryptoAssetsSanitizesUnicodeControls(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux proc fixture test")
	}
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	_, pemBytes := testCryptoCA(t, "Root\u0085\u009bCA", 77, now.Add(-time.Hour), now.Add(24*time.Hour))
	caSource := "/etc/test/ca\u0085\u009b.pem"
	writeCryptoTestFile(t, root, caSource, pemBytes)

	procRoot := t.TempDir()
	nsTarget := "mnt:[4026\u0085\u009b321840]"
	linkSelfNamespace(t, procRoot, 999999, nsTarget)
	linkSelfRoot(t, procRoot, 999999, root)

	rawPath := "/usr/lib/cr\xff\u0085ypto\u009b/libssl.so.3"
	dpkgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dpkgDir, "libssl3.list"), []byte(rawPath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	maps := "7f0000000000-7f0000100000 r-xp 00000000 08\u0085:01 101 " + rawPath + "\n"
	writeProcFixture(t, procRoot, 900, "ng\xff\u0085inx\u009b", 9000, maps)
	pidDir := filepath.Join(procRoot, "900")
	if err := os.Symlink(root, filepath.Join(pidDir, "root")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(nsTarget, filepath.Join(pidDir, "ns", "mnt")); err != nil {
		t.Fatal(err)
	}

	opts := cryptoTestOptions(root)
	opts.caSourcePaths = []string{caSource}
	opts.procRoot = procRoot
	opts.selfPID = 999999
	opts.dpkgInfoDir = dpkgDir
	opts.hostArch = "amd64"
	opts.packages = []models.PackageInfo{
		{Name: "libssl3", Version: "3.0\u0085\u009b.14", Arch: "amd64", Manager: "dpkg", Ecosystem: "Ubuntu"},
	}
	evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect error = %v", err)
	}
	if len(evidence.TrustAnchors) != 1 || len(evidence.LoadedLibs) != 1 {
		t.Fatalf("evidence = %+v", evidence)
	}
	anchor := evidence.TrustAnchors[0]
	if anchor.SourcePath != "/etc/test/ca.pem" || anchor.Subject != "CN=RootCA" || anchor.Issuer != "CN=RootCA" {
		t.Fatalf("anchor not sanitized: %+v", anchor)
	}
	lib := evidence.LoadedLibs[0]
	if lib.Path != "/usr/lib/crypto/libssl.so.3" || lib.Device != "08:01" ||
		lib.NamespaceID != "mnt:[4026321840]" || lib.Version != "3.0.14" ||
		lib.Provenance != "dpkg_owner" || strings.Join(lib.SampleComms, ",") != "nginx" {
		t.Fatalf("lib not sanitized: %+v", lib)
	}
	if lib.ProcessCount != 1 || len(lib.SamplePIDs) != 1 || lib.SamplePIDs[0] != 900 {
		t.Fatalf("lib sample metadata wrong: %+v", lib)
	}
	result := models.ValidateSnapshotEvidence(models.Snapshot{
		Facts: models.SnapshotFacts{CryptoAssets: &evidence},
	}, models.EvidenceValidationOptions{})
	if !result.Valid {
		t.Fatalf("sanitized evidence failed validation: %+v", result.Issues)
	}
}

func TestCollectCryptoAssetsLinuxUnverifiedNamespacesDoNotMerge(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux proc fixture test")
	}
	procRoot := t.TempDir()
	root := t.TempDir()
	linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
	linkSelfRoot(t, procRoot, 999999, root)
	maps := "7f0000000000-7f0000100000 r-xp 00000000 08:01 501 /usr/lib/libssl.so.3\n"
	for _, pid := range []int{1001, 1002} {
		writeProcFixture(t, procRoot, pid, fmt.Sprintf("proc%d", pid), uint64(pid*10), maps)
		if err := os.Symlink(root, filepath.Join(procRoot, fmt.Sprintf("%d", pid), "root")); err != nil {
			t.Fatal(err)
		}
	}
	opts := cryptoTestOptions(root)
	opts.procRoot = procRoot
	opts.selfPID = 999999
	evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect error = %v", err)
	}
	if len(evidence.LoadedLibs) != 2 {
		t.Fatalf("unverified namespace entries merged: %+v", evidence.LoadedLibs)
	}
	seen := map[int]bool{}
	for _, lib := range evidence.LoadedLibs {
		if lib.NamespaceID != "" || lib.ProcessCount != 1 || len(lib.SamplePIDs) != 1 {
			t.Fatalf("entry wrong: %+v", lib)
		}
		pid := lib.SamplePIDs[0]
		if (pid != 1001 && pid != 1002) || seen[pid] {
			t.Fatalf("unexpected or duplicate sample pid: %+v", evidence.LoadedLibs)
		}
		seen[pid] = true
	}
	if !seen[1001] || !seen[1002] {
		t.Fatalf("missing entries: %+v", evidence.LoadedLibs)
	}
}

func TestCollectCryptoAssetsLinuxPackageArchMatching(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux proc fixture test")
	}
	cases := []struct {
		name       string
		owner      string
		pkg        models.PackageInfo
		hostArch   string
		provenance string
		version    string
	}{
		{
			name:       "empty pkg arch rejects incompatible owner arch",
			owner:      "libssl3:i386",
			pkg:        models.PackageInfo{Name: "libssl3", Version: "9.9.9", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "amd64",
			provenance: "unknown",
		},
		{
			name:       "empty pkg arch matches host i386 for i386 owner",
			owner:      "libssl3:i386",
			pkg:        models.PackageInfo{Name: "libssl3", Version: "9.9.9", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "i386",
			provenance: "dpkg_owner",
			version:    "9.9.9",
		},
		{
			name:       "empty pkg arch matches normalized x86_64 host for amd64 owner",
			owner:      "libssl3:amd64",
			pkg:        models.PackageInfo{Name: "libssl3", Version: "9.9.9", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "x86_64",
			provenance: "dpkg_owner",
			version:    "9.9.9",
		},
		{
			name:       "empty pkg arch matches normalized aarch64 host for arm64 owner",
			owner:      "libssl3:arm64",
			pkg:        models.PackageInfo{Name: "libssl3", Version: "9.9.9", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "aarch64",
			provenance: "dpkg_owner",
			version:    "9.9.9",
		},
		{
			name:       "empty pkg arch with empty host rejects explicit owner arch",
			owner:      "libssl3:amd64",
			pkg:        models.PackageInfo{Name: "libssl3", Version: "9.9.9", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "",
			provenance: "unknown",
		},
		{
			name:       "explicit incompatible pkg arch rejected",
			owner:      "libssl3:amd64",
			pkg:        models.PackageInfo{Name: "libssl3", Version: "9.9.9", Arch: "i386", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "amd64",
			provenance: "unknown",
		},
		{
			name:       "explicit pkg arch case-insensitive match",
			owner:      "libssl3:AMD64",
			pkg:        models.PackageInfo{Name: "libssl3", Version: "9.9.9", Arch: "amd64", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "amd64",
			provenance: "dpkg_owner",
			version:    "9.9.9",
		},
		{
			name:       "explicit incompatible pkg name arch qualifier rejected",
			owner:      "libssl3:amd64",
			pkg:        models.PackageInfo{Name: "libssl3:i386", Version: "9.9.9", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "amd64",
			provenance: "unknown",
		},
		{
			name:       "explicit compatible pkg name arch qualifier accepted",
			owner:      "libssl3:amd64",
			pkg:        models.PackageInfo{Name: "libssl3:amd64", Version: "9.9.9", Manager: "dpkg", Ecosystem: "Ubuntu"},
			hostArch:   "amd64",
			provenance: "dpkg_owner",
			version:    "9.9.9",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procRoot := t.TempDir()
			root := t.TempDir()
			linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
			linkSelfRoot(t, procRoot, 999999, root)
			dpkgDir := t.TempDir()
			libPath := "/usr/lib/x86_64-linux-gnu/libssl.so.3"
			if err := os.WriteFile(filepath.Join(dpkgDir, tc.owner+".list"), []byte(libPath+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			maps := "7f0000000000-7f0000100000 r-xp 00000000 08:01 601 " + libPath + "\n"
			writeProcFixture(t, procRoot, 950, "archtest", 9500, maps)
			linkProcRoot(t, procRoot, 950, root)
			opts := cryptoTestOptions(root)
			opts.procRoot = procRoot
			opts.selfPID = 999999
			opts.dpkgInfoDir = dpkgDir
			opts.hostArch = tc.hostArch
			opts.packages = []models.PackageInfo{tc.pkg}
			evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
			if err != nil {
				t.Fatalf("collect error = %v", err)
			}
			if len(evidence.LoadedLibs) != 1 {
				t.Fatalf("loaded libs = %+v", evidence.LoadedLibs)
			}
			got := evidence.LoadedLibs[0]
			if got.Provenance != tc.provenance || got.Version != tc.version {
				t.Fatalf("got provenance=%q version=%q, want %q/%q", got.Provenance, got.Version, tc.provenance, tc.version)
			}
		})
	}
}

func TestCollectCryptoAssetsLinuxProcProvenance(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux proc fixture test")
	}
	procRoot := t.TempDir()
	root := t.TempDir()
	linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
	linkSelfRoot(t, procRoot, 999999, root)

	dpkgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dpkgDir, "libcrypto3:amd64.list"), []byte("/usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dpkgDir, "libssl3.list"), []byte("/usr/lib/x86_64-linux-gnu/libssl.so.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dpkgDir, "libgnutls30.list"), []byte("/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	packages := []models.PackageInfo{
		{Name: "libcrypto3", Version: "3.0.13", Arch: "amd64", Manager: "dpkg", Ecosystem: "Ubuntu"},
		{Name: "libssl3", Version: "3.0.14", Arch: "amd64", Manager: "dpkg", Ecosystem: "Ubuntu"},
		{Name: "libgnutls30", Version: "3.8.0", Arch: "arm64", Manager: "dpkg", Ecosystem: "Ubuntu"},
	}
	maps100 := "7f0000000000-7f0000100000 r-xp 00000000 08:01 101 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n" +
		"7f0000100000-7f0000200000 r-xp 00000000 08:01 102 /usr/lib/x86_64-linux-gnu/libssl.so.3\n" +
		"7f0000200000-7f0000300000 r-xp 00000000 08:01 103 /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.0\n" +
		"7f0000300000-7f0000400000 r-xp 00000000 08:01 104 /usr/lib/x86_64-linux-gnu/libnss3.so.3\n" +
		"7f0000400000-7f0000500000 r-xp 00000000 08:01 105 /usr/lib/x86_64-linux-gnu/libmbedcrypto.so.2.28.1\n" +
		"7f0000500000-7f0000600000 r-xp 00000000 08:01 106 /usr/lib/x86_64-linux-gnu/libssl.so.3.0.13 (deleted)\n" +
		"7f0000600000-7f0000700000 r-xp 00000000 08:01 101 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"
	maps200 := "7f0000700000-7f0000800000 r-xp 00000000 08:01 101 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"
	maps300 := "7f0000800000-7f0000900000 r-xp 00000000 08:01 102 /usr/lib/x86_64-linux-gnu/libssl.so.3\n"
	maps400 := "7f0000900000-7f0000a00000 r-xp 00000000 08:01 202 /usr/lib/x86_64-linux-gnu/libssl.so.3\n"
	writeProcFixture(t, procRoot, 100, "nginx", 111, maps100)
	linkProcRoot(t, procRoot, 100, root)
	writeProcFixture(t, procRoot, 200, "sshd", 222, maps200)
	linkProcRoot(t, procRoot, 200, root)
	writeProcFixture(t, procRoot, 300, "container", 333, maps300)
	linkProcRoot(t, procRoot, 300, root)
	containerNS := filepath.Join(procRoot, "300", "ns", "mnt")
	if err := os.Remove(containerNS); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("mnt:[4026531999]", containerNS); err != nil {
		t.Fatal(err)
	}
	chrootRoot := t.TempDir()
	writeProcFixture(t, procRoot, 400, "chrooted", 444, maps400)
	linkProcRoot(t, procRoot, 400, chrootRoot)

	opts := cryptoTestOptions(root)
	opts.procRoot = procRoot
	opts.selfPID = 999999
	opts.dpkgInfoDir = dpkgDir
	opts.hostArch = "amd64"
	opts.packages = packages
	evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect error = %v", err)
	}
	if len(evidence.TrustAnchors) != 0 || evidence.TrustAnchorTotal != 0 {
		t.Fatalf("unexpected trust anchors: %+v", evidence.TrustAnchors)
	}
	byKey := map[string]models.LoadedCryptoLibrary{}
	for _, lib := range evidence.LoadedLibs {
		key := lib.Path + "|" + lib.NamespaceID + "|" + fmt.Sprintf("%d", lib.Inode) + fmt.Sprintf("|%t", lib.Deleted)
		byKey[key] = lib
	}
	cryptoLib := byKey["/usr/lib/x86_64-linux-gnu/libcrypto.so.3|mnt:[4026531840]|101|false"]
	if cryptoLib.Provenance != "dpkg_owner" || cryptoLib.Version != "3.0.13" || cryptoLib.ProcessCount != 2 {
		t.Fatalf("libcrypto entry = %+v", cryptoLib)
	}
	if len(cryptoLib.SamplePIDs) != 2 || cryptoLib.SamplePIDs[0] != 100 || cryptoLib.SamplePIDs[1] != 200 ||
		strings.Join(cryptoLib.SampleComms, ",") != "nginx,sshd" {
		t.Fatalf("libcrypto samples = %+v", cryptoLib)
	}
	sslLib := byKey["/usr/lib/x86_64-linux-gnu/libssl.so.3|mnt:[4026531840]|102|false"]
	if sslLib.Provenance != "dpkg_owner" || sslLib.Version != "3.0.14" {
		t.Fatalf("libssl entry = %+v", sslLib)
	}
	gnutlsLib := byKey["/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.0|mnt:[4026531840]|103|false"]
	if gnutlsLib.Provenance != "filename_version" || gnutlsLib.Version != "30.34.0" {
		t.Fatalf("gnutls wrong-arch entry = %+v", gnutlsLib)
	}
	nssLib := byKey["/usr/lib/x86_64-linux-gnu/libnss3.so.3|mnt:[4026531840]|104|false"]
	if nssLib.Provenance != "unknown" || nssLib.Version != "" {
		t.Fatalf("nss bare major entry = %+v", nssLib)
	}
	mbedLib := byKey["/usr/lib/x86_64-linux-gnu/libmbedcrypto.so.2.28.1|mnt:[4026531840]|105|false"]
	if mbedLib.Provenance != "filename_version" || mbedLib.Version != "2.28.1" {
		t.Fatalf("mbedtls entry = %+v", mbedLib)
	}
	deletedLib := byKey["/usr/lib/x86_64-linux-gnu/libssl.so.3.0.13|mnt:[4026531840]|106|true"]
	if !deletedLib.Deleted || deletedLib.Version != "" || deletedLib.Provenance != "unknown" {
		t.Fatalf("deleted entry = %+v", deletedLib)
	}
	if len(evidence.LoadedLibs) != 8 {
		t.Fatalf("loaded libs len = %d, want 8: %+v", len(evidence.LoadedLibs), evidence.LoadedLibs)
	}
	containerLib := byKey["/usr/lib/x86_64-linux-gnu/libssl.so.3|mnt:[4026531999]|102|false"]
	if containerLib.Provenance != "unknown" || containerLib.Version != "" {
		t.Fatalf("container namespace entry attributed: %+v", containerLib)
	}
	chrootLib := byKey["/usr/lib/x86_64-linux-gnu/libssl.so.3|mnt:[4026531840]|202|false"]
	if chrootLib.Provenance != "unknown" || chrootLib.Version != "" {
		t.Fatalf("chroot entry attributed: %+v", chrootLib)
	}
}

func TestCollectCryptoAssetsLinuxProcPIDReuseAndBounds(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux proc fixture test")
	}
	t.Run("pid reuse skips mapping", func(t *testing.T) {
		procRoot := t.TempDir()
		root := t.TempDir()
		linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
		linkSelfRoot(t, procRoot, 999999, root)
		writeProcFixture(t, procRoot, 500, "reuse", 555, "7f0000000000-7f0000100000 r-xp 00000000 08:01 77 /usr/lib/libssl.so.3\n")
		linkProcRoot(t, procRoot, 500, root)
		opts := cryptoTestOptions(root)
		opts.procRoot = procRoot
		opts.selfPID = 999999
		opts.onAfterMaps = func(pid int) {
			if pid != 500 {
				return
			}
			stat := fmt.Sprintf("%d (reuse) S %s%d 0 0\n", 500, strings.Repeat("0 ", 18), uint64(556))
			if err := os.WriteFile(filepath.Join(procRoot, "500", "stat"), []byte(stat), 0o644); err != nil {
				t.Errorf("rewrite stat: %v", err)
			}
		}
		evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
		if len(evidence.LoadedLibs) != 0 {
			t.Fatalf("PID reuse kept entries: %+v", evidence.LoadedLibs)
		}
		if err == nil || statusOf(t, err) != models.CollectorStatusPartial || !isTruncatedError(err) {
			t.Fatalf("err = %v, want partial truncated", err)
		}
	})

	t.Run("maps line cap truncates", func(t *testing.T) {
		procRoot := t.TempDir()
		root := t.TempDir()
		linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
		linkSelfRoot(t, procRoot, 999999, root)
		var maps strings.Builder
		filler := "7f0000000000-7f0000100000 rw-p 00000000 00:00 0 [heap]\n"
		for i := 0; i < cryptoAssetsMaxMapsLines+10; i++ {
			maps.WriteString(filler)
		}
		maps.WriteString("7f0000200000-7f0000300000 r-xp 00000000 08:01 88 /usr/lib/libssl.so.3\n")
		writeProcFixture(t, procRoot, 600, "lines", 666, maps.String())
		linkProcRoot(t, procRoot, 600, root)
		opts := cryptoTestOptions(root)
		opts.procRoot = procRoot
		opts.selfPID = 999999
		evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
		if len(evidence.LoadedLibs) != 0 {
			t.Fatalf("line beyond cap parsed: %+v", evidence.LoadedLibs)
		}
		if err == nil || statusOf(t, err) != models.CollectorStatusPartial || !isTruncatedError(err) || !evidence.LoadedLibsTruncated {
			t.Fatalf("err = %v evidence = %+v, want truncated partial", err, evidence)
		}
	})
}

func TestCollectCryptoAssetsLinuxPreservesSemicolonPaths(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux proc fixture test")
	}
	procRoot := t.TempDir()
	root := t.TempDir()
	linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
	linkSelfRoot(t, procRoot, 999999, root)
	dpkgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dpkgDir, "libssl3.list"), []byte("/opt/lib;dir/libssl.so.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	packages := []models.PackageInfo{
		{Name: "libssl3", Version: "3.0.14", Arch: "amd64", Manager: "dpkg", Ecosystem: "Ubuntu"},
	}
	maps := "7f0000000000-7f0000100000 r-xp 00000000 08:01 301 /opt/lib;dir/libssl.so.3\n" +
		"7f0000100000-7f0000200000 r-xp 00000000 08:01 302 /opt/lib;dir/libcrypto.so.3 (deleted)\n"
	writeProcFixture(t, procRoot, 700, "semi", 707, maps)
	linkProcRoot(t, procRoot, 700, root)
	opts := cryptoTestOptions(root)
	opts.procRoot = procRoot
	opts.selfPID = 999999
	opts.dpkgInfoDir = dpkgDir
	opts.hostArch = "amd64"
	opts.packages = packages
	evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect error = %v", err)
	}
	byPath := map[string]models.LoadedCryptoLibrary{}
	for _, lib := range evidence.LoadedLibs {
		byPath[lib.Path] = lib
	}
	ssl, ok := byPath["/opt/lib;dir/libssl.so.3"]
	if !ok || ssl.Provenance != "dpkg_owner" || ssl.Version != "3.0.14" || ssl.Deleted {
		t.Fatalf("semicolon path lib = %+v ok=%v", ssl, ok)
	}
	deleted, ok := byPath["/opt/lib;dir/libcrypto.so.3"]
	if !ok || !deleted.Deleted || deleted.Provenance != "unknown" || deleted.Version != "" {
		t.Fatalf("semicolon deleted lib = %+v ok=%v", deleted, ok)
	}
}

func TestCollectCryptoAssetsLinuxTruncatedMapsLineDoesNotInheritVersion(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("linux proc fixture test")
	}
	procRoot := t.TempDir()
	root := t.TempDir()
	linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
	linkSelfRoot(t, procRoot, 999999, root)
	dpkgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dpkgDir, "libssl3.list"), []byte("/usr/lib/x86_64-linux-gnu/libssl.so.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	packages := []models.PackageInfo{
		{Name: "libssl3", Version: "3.0.14", Arch: "amd64", Manager: "dpkg", Ecosystem: "Ubuntu"},
	}
	partial := "7f0000200000-7f0000300000 r-xp 00000000 08:01 202 /usr/lib/x86_64-linux-gnu/libssl.so.3"
	suffix := " (deleted)\n"
	fillerPrefix := "7f0000000000-7f0000100000 rw-p 00000000 00:00 0 [heap]"
	filler := fillerPrefix + strings.Repeat("z", 1024-len(fillerPrefix)-1) + "\n"
	needed := cryptoAssetsMaxMapsBytes - len(partial)
	var maps strings.Builder
	maps.Grow(cryptoAssetsMaxMapsBytes + len(suffix))
	for i := 0; i < needed/len(filler); i++ {
		maps.WriteString(filler)
	}
	if rem := needed % len(filler); rem > 0 {
		if rem == 1 {
			maps.WriteString("\n")
		} else {
			maps.WriteString(strings.Repeat("z", rem-1))
			maps.WriteString("\n")
		}
	}
	if maps.Len() != needed {
		t.Fatalf("filler len = %d, want %d", maps.Len(), needed)
	}
	maps.WriteString(partial)
	maps.WriteString(suffix)
	writeProcFixture(t, procRoot, 800, "truncated", 808, maps.String())
	linkProcRoot(t, procRoot, 800, root)
	opts := cryptoTestOptions(root)
	opts.procRoot = procRoot
	opts.selfPID = 999999
	opts.dpkgInfoDir = dpkgDir
	opts.hostArch = "amd64"
	opts.packages = packages
	evidence, err := collectCryptoAssetsWithOptions(context.Background(), opts)
	if err == nil || statusOf(t, err) != models.CollectorStatusPartial || !isTruncatedError(err) || !evidence.LoadedLibsTruncated {
		t.Fatalf("err = %v evidence = %+v, want truncated partial", err, evidence)
	}
	if len(evidence.LoadedLibs) != 0 {
		t.Fatalf("truncated maps line retained entries: %+v", evidence.LoadedLibs)
	}
}
