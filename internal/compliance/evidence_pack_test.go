package compliance

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type epTestKey struct {
	priv    *ecdsa.PrivateKey
	privPEM []byte
	pubPEM  []byte
	keyID   string
}

type epTestRawEntry struct {
	name string
	data []byte
}

func epTestNow() time.Time {
	return time.Date(2026, 12, 27, 12, 34, 56, 789000000, time.UTC)
}

func epTestNowTrunc() time.Time {
	return epTestNow().UTC().Truncate(time.Second)
}

func epTestGenerateKey(t *testing.T) epTestKey {
	t.Helper()
	privPEM, pubPEM, keyID, err := keymaterial.GenerateP256KeyPair("evidence-pack-test")
	if err != nil {
		t.Fatalf("GenerateP256KeyPair: %v", err)
	}
	priv, err := keymaterial.ParsePrivateKeyPEM(privPEM, "evidence-pack-test", maxEvidencePackKeyPEMBytes)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	return epTestKey{priv: priv, privPEM: privPEM, pubPEM: pubPEM, keyID: keyID}
}

func epTestInputs() ([]models.Host, map[string]*models.Snapshot, []models.Finding) {
	hosts := []models.Host{
		{
			ID:       "host-b",
			Hostname: "beta",
			OS:       "linux",
			Distro:   "ubuntu",
			Status:   models.HostStatusOnline,
			Tags:     map[string]string{"env": "prod", "tier": "critical"},
			IPs:      []string{"10.0.0.2"},
		},
		{
			ID:       "host-a",
			Hostname: "alpha",
			OS:       "linux",
			Distro:   "debian",
			Status:   models.HostStatusOnline,
			Tags:     map[string]string{"env": "dev"},
			IPs:      []string{"10.0.0.1"},
		},
	}
	snapshots := map[string]*models.Snapshot{
		"host-a": {
			ID:          "snap-a",
			WorkspaceID: "ws-test",
			HostID:      "host-a",
			CollectedAt: epTestNow(),
			Facts: models.SnapshotFacts{
				Host:             models.HostMetadata{Hostname: "alpha", OS: "linux", Distro: "debian"},
				CollectorReports: map[string]models.CollectorReport{},
			},
		},
		"host-b": {
			ID:          "snap-b",
			WorkspaceID: "ws-test",
			HostID:      "host-b",
			CollectedAt: epTestNow(),
			Facts: models.SnapshotFacts{
				Host:             models.HostMetadata{Hostname: "beta", OS: "linux", Distro: "ubuntu"},
				CollectorReports: map[string]models.CollectorReport{},
			},
		},
	}
	return hosts, snapshots, nil
}

func epTestOptions() EvidencePackOptions {
	return EvidencePackOptions{
		WorkspaceID:   "ws-test",
		Now:           epTestNow(),
		Policy:        models.DefaultPolicy("ws-test"),
		FrameworkEval: FrameworkEvalOptions{FindingsVisible: true},
	}
}

func epTestBuild(t *testing.T, opts EvidencePackOptions) ([]byte, EvidencePackManifest) {
	t.Helper()
	hosts, snapshots, findings := epTestInputs()
	archive, manifest, err := BuildEvidencePack(hosts, snapshots, findings, opts)
	if err != nil {
		t.Fatalf("BuildEvidencePack: %v", err)
	}
	return archive, manifest
}

func epTestExpectInvalid(t *testing.T, archive []byte, opts EvidencePackVerifyOptions, label string) {
	t.Helper()
	result, err := VerifyEvidencePackReader(bytes.NewReader(archive), opts)
	if err != nil {
		t.Fatalf("%s: VerifyEvidencePackReader returned error: %v", label, err)
	}
	if result.Valid {
		t.Fatalf("%s: expected invalid evidence pack, got valid: %+v", label, result)
	}
	if len(result.Errors) == 0 {
		t.Fatalf("%s: expected verification errors", label)
	}
}

func epTestJSONString(t *testing.T, value string) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON string %q: %v", value, err)
	}
	return string(raw)
}

func epTestDecompress(t *testing.T, archive []byte) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gz.Close()
	gz.Multistream(false)
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	return data
}

func epTestCompress(t *testing.T, tarBytes []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Header.ModTime = epTestNowTrunc()
	gz.Header.OS = 255
	if _, err := gz.Write(tarBytes); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func epTestTarEntries(t *testing.T, tarBytes []byte) []epTestRawEntry {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	entries := make([]epTestRawEntry, 0)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar read %s: %v", hdr.Name, err)
		}
		entries = append(entries, epTestRawEntry{name: hdr.Name, data: data})
	}
	return entries
}

func epTestWriteTar(t *testing.T, entries []epTestRawEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     entry.name,
			Mode:     0o644,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Size:     int64(len(entry.data)),
			ModTime:  epTestNowTrunc(),
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader %s: %v", entry.name, err)
		}
		if len(entry.data) > 0 {
			if _, err := tw.Write(entry.data); err != nil {
				t.Fatalf("write %s: %v", entry.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func epTestRewriteArchive(t *testing.T, archive []byte, mutate func([]epTestRawEntry) []epTestRawEntry) []byte {
	t.Helper()
	entries := epTestTarEntries(t, epTestDecompress(t, archive))
	entries = mutate(entries)
	return epTestCompress(t, epTestWriteTar(t, entries))
}

func epTestRawHeader(name string, typeflag byte, size int64, modTime time.Time) [512]byte {
	var block [512]byte
	copy(block[0:100], name)
	copy(block[100:108], "0000644\x00")
	copy(block[108:116], "0000000\x00")
	copy(block[116:124], "0000000\x00")
	copy(block[124:136], fmt.Sprintf("%011o\x00", size))
	copy(block[136:148], fmt.Sprintf("%011o\x00", modTime.Unix()))
	for i := 148; i < 156; i++ {
		block[i] = ' '
	}
	block[156] = typeflag
	copy(block[257:263], "ustar\x00")
	copy(block[263:265], "00")
	copy(block[329:337], "0000000\x00")
	copy(block[337:345], "0000000\x00")
	epTestSetChecksum(block[:])
	return block
}

func epTestSetChecksum(block []byte) {
	for i := 148; i < 156; i++ {
		block[i] = ' '
	}
	var sum int64
	for _, b := range block {
		sum += int64(b)
	}
	copy(block[148:156], fmt.Sprintf("%06o\x00 ", sum))
}

func epTestOctalField(t *testing.T, field []byte) int64 {
	t.Helper()
	s := strings.Trim(string(field), " \x00")
	v, err := strconv.ParseInt(s, 8, 64)
	if err != nil {
		t.Fatalf("parse octal %q: %v", s, err)
	}
	return v
}

type epTestHeaderOffset struct {
	name   string
	offset int
	size   int64
}

func epTestHeaderOffsets(t *testing.T, tarBytes []byte) []epTestHeaderOffset {
	t.Helper()
	offsets := make([]epTestHeaderOffset, 0)
	for offset := 0; offset+512 <= len(tarBytes); {
		block := tarBytes[offset : offset+512]
		if allZeroBytes(block) {
			break
		}
		nameField := block[0:100]
		name := string(nameField)
		if idx := bytes.IndexByte(nameField, 0); idx >= 0 {
			name = string(nameField[:idx])
		}
		size := epTestOctalField(t, block[124:136])
		offsets = append(offsets, epTestHeaderOffset{name: name, offset: offset, size: size})
		offset += 512 + int((size+511)/512*512)
	}
	if len(offsets) == 0 {
		t.Fatal("no tar headers found")
	}
	return offsets
}

func epTestMutateHeaderBlock(t *testing.T, archive []byte, entryIndex int, mutate func(block []byte)) []byte {
	t.Helper()
	tarBytes := append([]byte(nil), epTestDecompress(t, archive)...)
	offsets := epTestHeaderOffsets(t, tarBytes)
	if entryIndex < 0 || entryIndex >= len(offsets) {
		t.Fatalf("entry index %d out of range", entryIndex)
	}
	block := tarBytes[offsets[entryIndex].offset : offsets[entryIndex].offset+512]
	mutate(block)
	epTestSetChecksum(block)
	return epTestCompress(t, tarBytes)
}

func TestEvidencePackSignedRoundTripAndDeterministicManifest(t *testing.T) {
	key := epTestGenerateKey(t)
	opts := epTestOptions()
	opts.SigningKeyPEM = key.privPEM
	archive1, manifest1 := epTestBuild(t, opts)
	archive2, manifest2 := epTestBuild(t, opts)
	if !reflect.DeepEqual(manifest1, manifest2) {
		t.Fatalf("signed manifest is not deterministic:\n%+v\n%+v", manifest1, manifest2)
	}
	if !bytes.Equal(archive1, archive2) {
		// Randomized ECDSA signatures make signed archive bytes differ.
		if manifest1.SigningKeyID == "" || !manifest1.Signed {
			t.Fatal("expected signed manifest")
		}
	}
	if manifest1.Schema != EvidencePackSchema {
		t.Fatalf("schema = %q", manifest1.Schema)
	}
	if !manifest1.GeneratedAt.Equal(epTestNowTrunc()) {
		t.Fatalf("generated_at = %s, want %s", manifest1.GeneratedAt, epTestNowTrunc())
	}
	if manifest1.ToolVersion != version.Version {
		t.Fatalf("tool_version = %q, want %q", manifest1.ToolVersion, version.Version)
	}
	if !manifest1.Signed || manifest1.SigningKeyID != key.keyID || manifest1.SignatureAlg != EvidencePackSignatureAlg {
		t.Fatalf("unexpected signing metadata: %+v", manifest1)
	}
	if manifest1.WorkspaceID != "ws-test" || manifest1.HostCount != 2 {
		t.Fatalf("unexpected manifest header: %+v", manifest1)
	}
	if len(manifest1.Frameworks) != 3 {
		t.Fatalf("frameworks = %v, want 3", manifest1.Frameworks)
	}
	if !sort.StringsAreSorted(manifest1.Frameworks) {
		t.Fatalf("frameworks not sorted: %v", manifest1.Frameworks)
	}
	expectedPaths := expectedEvidencePackPaths(manifest1.Frameworks)
	if len(manifest1.Files) != len(expectedPaths) {
		t.Fatalf("manifest files = %d, want %d", len(manifest1.Files), len(expectedPaths))
	}
	for i, file := range manifest1.Files {
		if file.Path != expectedPaths[i] {
			t.Fatalf("manifest file[%d] = %q, want %q", i, file.Path, expectedPaths[i])
		}
		if !isLowerHex64(file.SHA256) || file.Size < 0 {
			t.Fatalf("invalid manifest file entry: %+v", file)
		}
	}

	tarBytes := epTestDecompress(t, archive1)
	entries := epTestTarEntries(t, tarBytes)
	tarNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		tarNames = append(tarNames, entry.name)
	}
	expectedTarNames := append(append([]string(nil), expectedPaths...), "manifest.json", "manifest.sig")
	sort.Strings(expectedTarNames)
	if !reflect.DeepEqual(tarNames, expectedTarNames) {
		t.Fatalf("tar names = %v, want %v", tarNames, expectedTarNames)
	}
	var manifestRaw []byte
	for _, entry := range entries {
		if entry.name == "manifest.json" {
			manifestRaw = entry.data
		}
	}
	fileParts := make([]string, 0, len(manifest1.Files))
	for _, file := range manifest1.Files {
		fileParts = append(fileParts, fmt.Sprintf(`{"path":%s,"sha256":%s,"size":%d}`,
			epTestJSONString(t, file.Path), epTestJSONString(t, file.SHA256), file.Size))
	}
	expectedFrameworksJSON, err := json.Marshal(manifest1.Frameworks)
	if err != nil {
		t.Fatalf("marshal expected frameworks: %v", err)
	}
	expectedManifestJSON := fmt.Sprintf(
		`{"files":[%s],"frameworks":%s,"generated_at":%s,"host_count":%d,"schema":%s,"signature_alg":%s,"signed":true,"signing_key_id":%s,"tool_version":%s,"workspace_id":%s}`,
		strings.Join(fileParts, ","),
		expectedFrameworksJSON,
		epTestJSONString(t, manifest1.GeneratedAt.UTC().Format(time.RFC3339Nano)),
		manifest1.HostCount,
		epTestJSONString(t, EvidencePackSchema),
		epTestJSONString(t, EvidencePackSignatureAlg),
		epTestJSONString(t, key.keyID),
		epTestJSONString(t, version.Version),
		epTestJSONString(t, "ws-test"),
	)
	if string(manifestRaw) != expectedManifestJSON {
		t.Fatalf("manifest.json is not canonical sorted-key JSON:\ngot:  %s\nwant: %s", manifestRaw, expectedManifestJSON)
	}
	manifestSum := sha256.Sum256(manifestRaw)
	manifestSHA := hex.EncodeToString(manifestSum[:])

	gz, err := gzip.NewReader(bytes.NewReader(archive1))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	if !gz.Header.ModTime.Equal(epTestNowTrunc()) || gz.Header.OS != 255 {
		t.Fatalf("gzip header = modtime %s os %d", gz.Header.ModTime, gz.Header.OS)
	}
	gz.Close()

	result, err := VerifyEvidencePackReader(bytes.NewReader(archive1), EvidencePackVerifyOptions{PubKeyPEM: key.pubPEM})
	if err != nil {
		t.Fatalf("VerifyEvidencePackReader: %v", err)
	}
	if !result.Valid || !result.Signed || !result.SignatureVerified {
		t.Fatalf("unexpected verify result: %+v", result)
	}
	if result.VerificationMode != VerifyModeSignedAndVerified {
		t.Fatalf("mode = %q", result.VerificationMode)
	}
	if result.SigningKeyID != key.keyID {
		t.Fatalf("signing key id = %q, want %q", result.SigningKeyID, key.keyID)
	}
	if result.ManifestSHA256 != manifestSHA {
		t.Fatalf("manifest sha = %q, want %q", result.ManifestSHA256, manifestSHA)
	}
	if result.FileCount != len(manifest1.Files) || result.Manifest == nil || !reflect.DeepEqual(*result.Manifest, manifest1) {
		t.Fatalf("unexpected result manifest: %+v", result.Manifest)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.tar.gz")
	if err := os.WriteFile(path, archive1, 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	fileResult, err := VerifyEvidencePack(path, key.pubPEM)
	if err != nil || !fileResult.Valid || !fileResult.SignatureVerified {
		t.Fatalf("VerifyEvidencePack = %+v err=%v", fileResult, err)
	}
	directKeyResult, err := VerifyEvidencePackWithOptions(path, EvidencePackVerifyOptions{PubKey: &key.priv.PublicKey})
	if err != nil || !directKeyResult.Valid || !directKeyResult.SignatureVerified {
		t.Fatalf("VerifyEvidencePackWithOptions direct key = %+v err=%v", directKeyResult, err)
	}

	ambiguous := epTestOptions()
	ambiguous.SigningKey = key.priv
	ambiguous.SigningKeyPEM = key.privPEM
	hosts, snapshots, findings := epTestInputs()
	if _, _, err := BuildEvidencePack(hosts, snapshots, findings, ambiguous); err == nil {
		t.Fatal("expected error when both SigningKey and SigningKeyPEM are set")
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	nonP256 := epTestOptions()
	nonP256.SigningKey = p384
	if _, _, err := BuildEvidencePack(hosts, snapshots, findings, nonP256); err == nil {
		t.Fatal("expected P-384 signing key to be rejected")
	}
	badFramework := epTestOptions()
	badFramework.Frameworks = []string{"unknown_framework"}
	if _, _, err := BuildEvidencePack(hosts, snapshots, findings, badFramework); err == nil {
		t.Fatal("expected unknown framework to be rejected")
	}
	dupFramework := epTestOptions()
	dupFramework.Frameworks = []string{"cis_ubuntu", "cis_ubuntu"}
	if _, _, err := BuildEvidencePack(hosts, snapshots, findings, dupFramework); err == nil {
		t.Fatal("expected duplicate framework to be rejected")
	}
}

func TestEvidencePackUnsignedAndDowngradeProtection(t *testing.T) {
	key := epTestGenerateKey(t)
	wrongKey := epTestGenerateKey(t)
	opts := epTestOptions()
	opts.Frameworks = []string{"cis_ubuntu", "cis_rhel"}
	unsignedArchive, unsignedManifest := epTestBuild(t, opts)
	unsignedArchive2, _ := epTestBuild(t, opts)
	if !bytes.Equal(unsignedArchive, unsignedArchive2) {
		t.Fatal("unsigned evidence pack archive is not deterministic")
	}
	if unsignedManifest.Signed || unsignedManifest.SigningKeyID != "" || unsignedManifest.SignatureAlg != "" {
		t.Fatalf("unexpected unsigned manifest metadata: %+v", unsignedManifest)
	}

	epTestExpectInvalid(t, unsignedArchive, EvidencePackVerifyOptions{}, "unsigned default")
	epTestExpectInvalid(t, unsignedArchive, EvidencePackVerifyOptions{PubKeyPEM: key.pubPEM, AllowUnsigned: true}, "unsigned with pubkey allow unsigned")
	epTestExpectInvalid(t, unsignedArchive, EvidencePackVerifyOptions{PubKeySupplied: true, AllowUnsigned: true}, "unsigned empty pubkey supplied")
	epTestExpectInvalid(t, unsignedArchive, EvidencePackVerifyOptions{PubKeyPEM: []byte(" \n\t"), PubKeySupplied: true, AllowUnsigned: true}, "unsigned whitespace pubkey supplied")

	unsignedResult, err := VerifyEvidencePackReader(bytes.NewReader(unsignedArchive), EvidencePackVerifyOptions{AllowUnsigned: true})
	if err != nil {
		t.Fatalf("VerifyEvidencePackReader unsigned: %v", err)
	}
	if !unsignedResult.Valid || unsignedResult.Signed || unsignedResult.SignatureVerified {
		t.Fatalf("unexpected unsigned verify result: %+v", unsignedResult)
	}
	if unsignedResult.VerificationMode != VerifyModeIntegrityOnly {
		t.Fatalf("mode = %q", unsignedResult.VerificationMode)
	}
	if unsignedResult.Manifest == nil || unsignedResult.FileCount != len(unsignedManifest.Files) || unsignedResult.ManifestSHA256 == "" {
		t.Fatalf("unexpected unsigned result metadata: %+v", unsignedResult)
	}

	dir := t.TempDir()
	unsignedPath := filepath.Join(dir, "unsigned.tar.gz")
	if err := os.WriteFile(unsignedPath, unsignedArchive, 0o600); err != nil {
		t.Fatalf("write unsigned archive: %v", err)
	}
	unsignedFileResult, err := VerifyEvidencePack(unsignedPath, key.pubPEM)
	if err != nil {
		t.Fatalf("VerifyEvidencePack unsigned: %v", err)
	}
	if unsignedFileResult.Valid {
		t.Fatal("expected unsigned archive rejected by VerifyEvidencePack")
	}

	signedOpts := epTestOptions()
	signedOpts.Frameworks = []string{"cis_ubuntu", "cis_rhel"}
	signedOpts.SigningKeyPEM = key.privPEM
	signedArchive, signedManifest := epTestBuild(t, signedOpts)
	if !signedManifest.Signed {
		t.Fatal("expected signed manifest")
	}

	epTestExpectInvalid(t, signedArchive, EvidencePackVerifyOptions{}, "signed no pubkey")
	epTestExpectInvalid(t, signedArchive, EvidencePackVerifyOptions{AllowUnsigned: true}, "signed allow unsigned no pubkey")
	epTestExpectInvalid(t, signedArchive, EvidencePackVerifyOptions{PubKeyPEM: wrongKey.pubPEM, PubKeySupplied: true, AllowUnsigned: true}, "signed wrong pubkey allow unsigned")
	epTestExpectInvalid(t, signedArchive, EvidencePackVerifyOptions{PubKey: &wrongKey.priv.PublicKey, AllowUnsigned: true}, "signed wrong direct pubkey")

	signedResult, err := VerifyEvidencePackReader(bytes.NewReader(signedArchive), EvidencePackVerifyOptions{PubKeyPEM: key.pubPEM, AllowUnsigned: true})
	if err != nil {
		t.Fatalf("VerifyEvidencePackReader signed: %v", err)
	}
	if !signedResult.Valid || !signedResult.Signed || !signedResult.SignatureVerified {
		t.Fatalf("unexpected signed verify result: %+v", signedResult)
	}
	if signedResult.VerificationMode != VerifyModeSignedAndVerified || signedResult.SigningKeyID != key.keyID {
		t.Fatalf("unexpected signed verify mode or key id: %+v", signedResult)
	}
}

func TestEvidencePackTamperDetection(t *testing.T) {
	key := epTestGenerateKey(t)
	opts := epTestOptions()
	opts.Frameworks = []string{"cis_ubuntu", "cis_rhel"}
	archive, _ := epTestBuild(t, opts)
	verifyOpts := EvidencePackVerifyOptions{AllowUnsigned: true}
	tarBytes := epTestDecompress(t, archive)

	t.Run("modified file content", func(t *testing.T) {
		tampered := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
			for i := range entries {
				if entries[i].name == "poam.csv" {
					entries[i].data = append(append([]byte(nil), entries[i].data...), []byte("tampered")...)
				}
			}
			return entries
		})
		epTestExpectInvalid(t, tampered, verifyOpts, "modified content")
	})

	t.Run("stowaway extra file", func(t *testing.T) {
		tampered := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
			entries = append(entries, epTestRawEntry{name: "zzz-extra.txt", data: []byte("extra")})
			sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
			return entries
		})
		epTestExpectInvalid(t, tampered, verifyOpts, "stowaway")
	})

	for _, missing := range []string{"poam.csv", "oscal.json", "manifest.json"} {
		t.Run("missing "+missing, func(t *testing.T) {
			tampered := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
				out := make([]epTestRawEntry, 0, len(entries))
				for _, entry := range entries {
					if entry.name != missing {
						out = append(out, entry)
					}
				}
				return out
			})
			epTestExpectInvalid(t, tampered, verifyOpts, "missing "+missing)
		})
	}

	t.Run("duplicate JSON key", func(t *testing.T) {
		tampered := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
			for i := range entries {
				if entries[i].name == "manifest.json" {
					raw := string(entries[i].data)
					needle := `"schema":"vulnfrog.evidence_pack.v1",`
					if !strings.Contains(raw, needle) {
						t.Fatalf("manifest does not contain expected schema field: %s", raw)
					}
					raw = strings.Replace(raw, needle, `"schema":"vulnfrog.evidence_pack.v1","schema":"vulnfrog.evidence_pack.v1",`, 1)
					entries[i].data = []byte(raw)
				}
			}
			return entries
		})
		epTestExpectInvalid(t, tampered, verifyOpts, "duplicate JSON key")
	})

	t.Run("unknown JSON field", func(t *testing.T) {
		tampered := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
			for i := range entries {
				if entries[i].name == "manifest.json" {
					raw := strings.TrimSpace(string(entries[i].data))
					if !strings.HasSuffix(raw, "}") {
						t.Fatalf("manifest not JSON object: %s", raw)
					}
					raw = strings.TrimSuffix(raw, "}") + `,"unknown_field":true}`
					entries[i].data = []byte(raw)
				}
			}
			return entries
		})
		epTestExpectInvalid(t, tampered, verifyOpts, "unknown JSON field")
	})

	t.Run("non-canonical tar ordering", func(t *testing.T) {
		tampered := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
			entries[0], entries[1] = entries[1], entries[0]
			return entries
		})
		epTestExpectInvalid(t, tampered, verifyOpts, "ordering")
	})

	for _, tc := range []struct {
		label string
		flag  byte
	}{
		{"symlink", '2'},
		{"hardlink", '1'},
		{"directory", '5'},
		{"pax header", 'x'},
		{"gnu longname", 'L'},
	} {
		t.Run(tc.label+" header", func(t *testing.T) {
			tampered := epTestMutateHeaderBlock(t, archive, 0, func(block []byte) {
				block[156] = tc.flag
			})
			epTestExpectInvalid(t, tampered, verifyOpts, tc.label)
		})
	}

	for _, badName := range []string{"../escape", "/etc/passwd", "./poam.csv", `a\b`, "C:poam.csv", "a/../b"} {
		t.Run("path "+badName, func(t *testing.T) {
			tampered := epTestMutateHeaderBlock(t, archive, 0, func(block []byte) {
				for i := 0; i < 100; i++ {
					block[i] = 0
				}
				copy(block[0:100], badName)
			})
			epTestExpectInvalid(t, tampered, verifyOpts, "path "+badName)
		})
	}

	t.Run("missing zero terminator blocks", func(t *testing.T) {
		truncatedTar := append([]byte(nil), tarBytes[:len(tarBytes)-1024]...)
		tampered := epTestCompress(t, truncatedTar)
		epTestExpectInvalid(t, tampered, verifyOpts, "missing terminator")
	})

	t.Run("single zero terminator block", func(t *testing.T) {
		truncatedTar := append([]byte(nil), tarBytes[:len(tarBytes)-512]...)
		tampered := epTestCompress(t, truncatedTar)
		epTestExpectInvalid(t, tampered, verifyOpts, "single terminator")
	})

	t.Run("non-zero padding", func(t *testing.T) {
		mutated := append([]byte(nil), tarBytes...)
		offsets := epTestHeaderOffsets(t, mutated)
		mutatedPadding := false
		for _, offset := range offsets {
			if offset.size%512 != 0 {
				padOffset := offset.offset + 512 + int(offset.size)
				if padOffset < len(mutated) {
					mutated[padOffset] = 1
					mutatedPadding = true
					break
				}
			}
		}
		if !mutatedPadding {
			t.Fatal("no entry with padding found")
		}
		epTestExpectInvalid(t, epTestCompress(t, mutated), verifyOpts, "non-zero padding")
	})

	t.Run("trailing garbage after gzip EOF", func(t *testing.T) {
		tampered := append(append([]byte(nil), archive...), []byte("trailing-garbage")...)
		epTestExpectInvalid(t, tampered, verifyOpts, "trailing garbage")
	})

	t.Run("concatenated multistream gzip", func(t *testing.T) {
		tampered := append(append([]byte(nil), archive...), archive...)
		epTestExpectInvalid(t, tampered, verifyOpts, "multistream gzip")
	})

	t.Run("oversized entry", func(t *testing.T) {
		hdr := epTestRawHeader("cbom.cdx.json", '0', maxEvidencePackEntryBytes+1, epTestNowTrunc())
		var raw bytes.Buffer
		raw.Write(hdr[:])
		raw.Write(make([]byte, 1024))
		tampered := epTestCompress(t, raw.Bytes())
		epTestExpectInvalid(t, tampered, verifyOpts, "oversized entry")
	})

	t.Run("decompressed bomb", func(t *testing.T) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		gz.Header.ModTime = epTestNowTrunc()
		gz.Header.OS = 255
		zeroChunk := make([]byte, 64<<10)
		for i := 1; i <= 4; i++ {
			hdr := epTestRawHeader(fmt.Sprintf("a%d", i), '0', maxEvidencePackEntryBytes, epTestNowTrunc())
			if _, err := gz.Write(hdr[:]); err != nil {
				t.Fatalf("gzip header write: %v", err)
			}
			remaining := int64(maxEvidencePackEntryBytes)
			for remaining > 0 {
				n := int64(len(zeroChunk))
				if n > remaining {
					n = remaining
				}
				if _, err := gz.Write(zeroChunk[:n]); err != nil {
					t.Fatalf("gzip data write: %v", err)
				}
				remaining -= n
			}
		}
		if _, err := gz.Write(make([]byte, 1024)); err != nil {
			t.Fatalf("gzip terminator write: %v", err)
		}
		if err := gz.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
		epTestExpectInvalid(t, buf.Bytes(), verifyOpts, "decompressed bomb")
	})

	t.Run("signed manifest tamper fails signature", func(t *testing.T) {
		signedOpts := epTestOptions()
		signedOpts.Frameworks = []string{"cis_ubuntu", "cis_rhel"}
		signedOpts.SigningKeyPEM = key.privPEM
		signedArchive, _ := epTestBuild(t, signedOpts)
		tampered := epTestRewriteArchive(t, signedArchive, func(entries []epTestRawEntry) []epTestRawEntry {
			for i := range entries {
				if entries[i].name != "manifest.sig" {
					continue
				}
				var sig EvidencePackSignature
				if err := json.Unmarshal(entries[i].data, &sig); err != nil {
					t.Fatalf("unmarshal manifest.sig: %v", err)
				}
				der, err := base64.StdEncoding.DecodeString(sig.SignatureB64)
				if err != nil || len(der) == 0 {
					t.Fatalf("decode signature_b64: %v", err)
				}
				der[len(der)-1] ^= 0xff
				sig.SignatureB64 = base64.StdEncoding.EncodeToString(der)
				canonical, err := marshalCanonicalJSON(sig)
				if err != nil {
					t.Fatalf("marshal tampered signature: %v", err)
				}
				entries[i].data = canonical
			}
			return entries
		})
		result, err := VerifyEvidencePackReader(bytes.NewReader(tampered), EvidencePackVerifyOptions{PubKeyPEM: key.pubPEM, PubKeySupplied: true})
		if err != nil {
			t.Fatalf("verify tampered signed pack returned error: %v", err)
		}
		if result.Valid {
			t.Fatalf("tampered signature verified: %+v", result)
		}
		joined := strings.Join(result.Errors, "; ")
		if !strings.Contains(joined, "signature verification failed") {
			t.Fatalf("tampered signature failed for unexpected reason: %s", joined)
		}
		if strings.Contains(joined, "USTAR") || strings.Contains(joined, "tar") {
			t.Fatalf("tampered signature hit tar parsing error: %s", joined)
		}
	})
}

func TestEvidencePackMarshalBoundedJSON(t *testing.T) {
	value := map[string]any{
		"time": epTestNow(),
		"text": "a<b&c\u2028\"\\\n\t",
		"nums": []any{int64(-3), uint64(9007199254740993), 1.5, json.Number("1e+6"), true, nil},
		"nested": struct {
			Name string `json:"name"`
			Skip string `json:"-"`
			Opt  string `json:"opt,omitempty"`
		}{Name: "x"},
	}
	want, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal reference: %v", err)
	}
	got, err := marshalBoundedJSON(value, int64(len(want)))
	if err != nil {
		t.Fatalf("marshalBoundedJSON at exact limit: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("marshalBoundedJSON = %s, want %s", got, want)
	}
	if out, err := marshalBoundedJSON(value, int64(len(want)-1)); !errors.Is(err, errEvidencePackLimitExceeded) || len(out) != 0 {
		t.Fatalf("marshalBoundedJSON over limit = (%d bytes, %v), want limit error", len(out), err)
	}

	blob := strings.Repeat("x", 4096)
	items := make([]string, 1<<18)
	for i := range items {
		items[i] = blob
	}
	if out, err := marshalBoundedJSON(map[string]any{"items": items}, 64); !errors.Is(err, errEvidencePackLimitExceeded) || len(out) != 0 {
		t.Fatalf("marshalBoundedJSON huge payload = (%d bytes, %v), want limit error", len(out), err)
	}
}

func TestEvidencePackOSCALWriterRespectsBoundedBuffer(t *testing.T) {
	hosts, snapshots, findings := epTestInputs()
	policy := models.DefaultPolicy("ws-test")
	now := epTestNow()

	full, err := BuildOSCALAssessmentResults(hosts, snapshots, findings, policy, now, nil)
	if err != nil {
		t.Fatalf("BuildOSCALAssessmentResults: %v", err)
	}
	over := &evidenceCappedBuffer{max: int64(len(full) - 1)}
	if err := buildOSCALAssessmentResultsTo(over, hosts, snapshots, findings, policy, now, nil); !errors.Is(err, errEvidencePackLimitExceeded) {
		t.Fatalf("oversized OSCAL err = %v, want errEvidencePackLimitExceeded", err)
	}
	if over.buf.Len() > int(over.max) {
		t.Fatalf("oversized OSCAL wrote %d bytes exceeding cap %d", over.buf.Len(), over.max)
	}
	exact := &evidenceCappedBuffer{max: int64(len(full))}
	if err := buildOSCALAssessmentResultsTo(exact, hosts, snapshots, findings, policy, now, nil); err != nil {
		t.Fatalf("exact-limit OSCAL: %v", err)
	}
	if !bytes.Equal(exact.buf.Bytes(), full) {
		t.Fatal("bounded OSCAL bytes differ from BuildOSCALAssessmentResults")
	}

	closures := []VerifiedClosure{testVerifiedClosure()}
	closureFull, err := BuildOSCALAssessmentResultsWithClosures(hosts, snapshots, findings, closures, policy, now, nil)
	if err != nil {
		t.Fatalf("BuildOSCALAssessmentResultsWithClosures: %v", err)
	}
	closureOver := &evidenceCappedBuffer{max: int64(len(closureFull) - 1)}
	if err := buildOSCALAssessmentResultsWithClosuresTo(closureOver, hosts, snapshots, findings, closures, policy, now, nil); !errors.Is(err, errEvidencePackLimitExceeded) {
		t.Fatalf("oversized closure OSCAL err = %v, want errEvidencePackLimitExceeded", err)
	}
	if closureOver.buf.Len() > int(closureOver.max) {
		t.Fatalf("oversized closure OSCAL wrote %d bytes exceeding cap %d", closureOver.buf.Len(), closureOver.max)
	}
	closureExact := &evidenceCappedBuffer{max: int64(len(closureFull))}
	if err := buildOSCALAssessmentResultsWithClosuresTo(closureExact, hosts, snapshots, findings, closures, policy, now, nil); err != nil {
		t.Fatalf("exact-limit closure OSCAL: %v", err)
	}
	if !bytes.Equal(closureExact.buf.Bytes(), closureFull) {
		t.Fatal("bounded closure OSCAL bytes differ from BuildOSCALAssessmentResultsWithClosures")
	}
}

func TestEvidencePackResign(t *testing.T) {
	oldKey := epTestGenerateKey(t)
	newKey := epTestGenerateKey(t)
	opts := epTestOptions()
	opts.Frameworks = []string{"cis_ubuntu", "cis_rhel"}
	unsignedArchive, unsignedManifest := epTestBuild(t, opts)

	if _, _, err := ResignEvidencePackArchive(unsignedArchive, newKey.priv, EvidencePackVerifyOptions{}); err == nil {
		t.Fatal("expected resign of unsigned pack with default-deny options to fail")
	}
	unsignedResigned, unsignedResignedManifest, err := ResignEvidencePackArchive(unsignedArchive, newKey.priv, EvidencePackVerifyOptions{AllowUnsigned: true})
	if err != nil {
		t.Fatalf("resign unsigned pack with AllowUnsigned: %v", err)
	}
	if !unsignedResignedManifest.Signed || unsignedResignedManifest.SigningKeyID != newKey.keyID || unsignedResignedManifest.SignatureAlg != EvidencePackSignatureAlg {
		t.Fatalf("unexpected resigned manifest: %+v", unsignedResignedManifest)
	}
	if !reflect.DeepEqual(unsignedResignedManifest.Files, unsignedManifest.Files) {
		t.Fatalf("resigned files changed: %+v vs %+v", unsignedResignedManifest.Files, unsignedManifest.Files)
	}
	if !unsignedResignedManifest.GeneratedAt.Equal(unsignedManifest.GeneratedAt) {
		t.Fatalf("resigned generated_at changed: %s vs %s", unsignedResignedManifest.GeneratedAt, unsignedManifest.GeneratedAt)
	}
	resignedResult, err := VerifyEvidencePackReader(bytes.NewReader(unsignedResigned), EvidencePackVerifyOptions{PubKeyPEM: newKey.pubPEM})
	if err != nil || !resignedResult.Valid || !resignedResult.SignatureVerified || resignedResult.SigningKeyID != newKey.keyID {
		t.Fatalf("verify resigned unsigned pack = %+v err=%v", resignedResult, err)
	}
	epTestExpectInvalid(t, unsignedResigned, EvidencePackVerifyOptions{PubKeyPEM: oldKey.pubPEM, PubKeySupplied: true}, "resigned with wrong key")

	signedOpts := epTestOptions()
	signedOpts.Frameworks = []string{"cis_ubuntu", "cis_rhel"}
	signedOpts.SigningKeyPEM = oldKey.privPEM
	signedArchive, signedManifest := epTestBuild(t, signedOpts)

	if _, _, err := ResignEvidencePackArchive(signedArchive, newKey.priv, EvidencePackVerifyOptions{}); err == nil {
		t.Fatal("expected resign of signed pack without source pubkey to fail")
	}
	if _, _, err := ResignEvidencePackArchive(signedArchive, newKey.priv, EvidencePackVerifyOptions{AllowUnsigned: true}); err == nil {
		t.Fatal("expected resign of signed pack with AllowUnsigned only to fail")
	}
	if _, _, err := ResignEvidencePackArchive(signedArchive, newKey.priv, EvidencePackVerifyOptions{PubKeyPEM: newKey.pubPEM, PubKeySupplied: true}); err == nil {
		t.Fatal("expected resign of signed pack with wrong source pubkey to fail")
	}

	resignedSigned, resignedSignedManifest, err := ResignEvidencePackArchive(signedArchive, newKey.priv, EvidencePackVerifyOptions{PubKeyPEM: oldKey.pubPEM, PubKeySupplied: true})
	if err != nil {
		t.Fatalf("resign signed pack with source pubkey: %v", err)
	}
	if !resignedSignedManifest.Signed || resignedSignedManifest.SigningKeyID != newKey.keyID {
		t.Fatalf("unexpected resigned signed manifest: %+v", resignedSignedManifest)
	}
	if !reflect.DeepEqual(resignedSignedManifest.Files, signedManifest.Files) {
		t.Fatalf("resigned signed files changed")
	}
	newVerify, err := VerifyEvidencePackReader(bytes.NewReader(resignedSigned), EvidencePackVerifyOptions{PubKeyPEM: newKey.pubPEM})
	if err != nil || !newVerify.Valid || !newVerify.SignatureVerified || newVerify.SigningKeyID != newKey.keyID {
		t.Fatalf("verify re-signed pack with new key = %+v err=%v", newVerify, err)
	}
	epTestExpectInvalid(t, resignedSigned, EvidencePackVerifyOptions{PubKeyPEM: oldKey.pubPEM, PubKeySupplied: true}, "re-signed pack with old key")

	if _, _, err := ResignEvidencePackArchive(unsignedArchive, nil, EvidencePackVerifyOptions{}); err == nil {
		t.Fatal("expected nil resign key to fail")
	}
	if _, _, err := ResignEvidencePackArchive([]byte("not an archive"), newKey.priv, EvidencePackVerifyOptions{}); err == nil {
		t.Fatal("expected invalid archive resign to fail")
	}
}

func TestEvidencePackSignatureInteroperatesWithProofDigest(t *testing.T) {
	key := epTestGenerateKey(t)
	opts := epTestOptions()
	opts.Frameworks = []string{"cis_ubuntu"}
	opts.SigningKeyPEM = key.privPEM
	archive, manifest := epTestBuild(t, opts)
	if !manifest.Signed {
		t.Fatal("expected signed manifest")
	}
	entries := epTestTarEntries(t, epTestDecompress(t, archive))
	var manifestRaw, sigRaw []byte
	for _, entry := range entries {
		switch entry.name {
		case "manifest.json":
			manifestRaw = entry.data
		case "manifest.sig":
			sigRaw = entry.data
		}
	}
	if len(manifestRaw) == 0 || len(sigRaw) == 0 {
		t.Fatal("missing manifest.json or manifest.sig")
	}
	var sig EvidencePackSignature
	if err := json.Unmarshal(sigRaw, &sig); err != nil {
		t.Fatalf("unmarshal manifest.sig: %v", err)
	}
	pub, err := proof.ParsePublicKeyPEM(key.pubPEM)
	if err != nil {
		t.Fatalf("proof.ParsePublicKeyPEM: %v", err)
	}
	manifestDigest := sha256.Sum256(manifestRaw)
	verifiedKeyID, err := proof.VerifyDigest(
		EvidencePackDomainSeparator, EvidencePackSigSchema,
		sig.Schema, sig.Algorithm, sig.SigningKeyID, sig.SignatureB64,
		manifestDigest, pub,
	)
	if err != nil {
		t.Fatalf("proof.VerifyDigest on evidence pack signature: %v", err)
	}
	if verifiedKeyID != key.keyID {
		t.Fatalf("verified key id = %q, want %q", verifiedKeyID, key.keyID)
	}
	if _, err := proof.VerifyDigest(
		"wrong.domain\x00", EvidencePackSigSchema,
		sig.Schema, sig.Algorithm, sig.SigningKeyID, sig.SignatureB64,
		manifestDigest, pub,
	); err == nil {
		t.Fatal("expected wrong domain separator rejection on evidence pack signature")
	}

	external, err := proof.SignDigest(EvidencePackDomainSeparator, EvidencePackSigSchema, manifestDigest, key.priv)
	if err != nil {
		t.Fatalf("proof.SignDigest external signature: %v", err)
	}
	externalSig := EvidencePackSignature{
		Algorithm:      external.Algorithm,
		ManifestSHA256: external.PayloadDigestHex,
		Schema:         external.Schema,
		SignatureB64:   external.SignatureB64,
		SigningKeyID:   external.SigningKeyID,
	}
	externalRaw, err := marshalCanonicalJSON(externalSig)
	if err != nil {
		t.Fatalf("marshal external manifest.sig: %v", err)
	}
	rewritten := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
		for i := range entries {
			if entries[i].name == "manifest.sig" {
				entries[i].data = externalRaw
			}
		}
		return entries
	})
	result, err := VerifyEvidencePackReader(bytes.NewReader(rewritten), EvidencePackVerifyOptions{PubKeyPEM: key.pubPEM})
	if err != nil {
		t.Fatalf("VerifyEvidencePackReader external signature: %v", err)
	}
	if !result.Valid || !result.Signed || !result.SignatureVerified || result.SigningKeyID != key.keyID {
		t.Fatalf("external proof.SignDigest evidence pack verification = %+v", result)
	}
}

func TestEvidencePackManifestValidationHelpers(t *testing.T) {
	key := epTestGenerateKey(t)
	opts := epTestOptions()
	opts.Frameworks = []string{"cis_ubuntu"}
	opts.SigningKeyPEM = key.privPEM
	archive, manifest := epTestBuild(t, opts)
	if manifest.Frameworks[0] != "cis_ubuntu" {
		t.Fatalf("frameworks = %v", manifest.Frameworks)
	}
	var decoded map[string]any
	entries := epTestTarEntries(t, epTestDecompress(t, archive))
	for _, entry := range entries {
		if entry.name == "host-summary.json" {
			if err := json.Unmarshal(entry.data, &decoded); err != nil {
				t.Fatalf("unmarshal host-summary: %v", err)
			}
		}
	}
	if decoded == nil {
		t.Fatal("missing host-summary.json")
	}
	if decoded["workspace_id"] != "ws-test" {
		t.Fatalf("host-summary workspace_id = %v", decoded["workspace_id"])
	}
	if got, ok := decoded["host_count"].(float64); !ok || int(got) != 2 {
		t.Fatalf("host-summary host_count = %v", decoded["host_count"])
	}
	hosts, ok := decoded["hosts"].([]any)
	if !ok || len(hosts) != 2 {
		t.Fatalf("host-summary hosts = %v", decoded["hosts"])
	}
	first, ok := hosts[0].(map[string]any)
	if !ok || first["id"] != "host-a" || first["hostname"] != "alpha" {
		t.Fatalf("host-summary hosts not sorted by id: %v", hosts)
	}
	if _, ok := decoded["nist_800_53_summary"]; !ok {
		t.Fatal("host-summary missing nist_800_53_summary")
	}
	if _, ok := decoded["generated_at"]; !ok {
		t.Fatal("host-summary missing generated_at")
	}
	tampered := epTestRewriteArchive(t, archive, func(entries []epTestRawEntry) []epTestRawEntry {
		for i := range entries {
			if entries[i].name == "manifest.sig" {
				entries[i].data = bytes.Replace(entries[i].data, []byte(`"alg":"ECDSA-P256-SHA256-DER"`), []byte(`"alg":"ECDSA-P256-SHA256-DER","alg":"ECDSA-P256-SHA256-DER"`), 1)
			}
		}
		return entries
	})
	epTestExpectInvalid(t, tampered, EvidencePackVerifyOptions{PubKeyPEM: key.pubPEM, PubKeySupplied: true}, "duplicate sig JSON key")
}
