package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/adler32"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

type tarEntry struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
}

func buildTar(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     entry.name,
			Typeflag: typeflag,
			Mode:     0644,
			Size:     int64(len(entry.body)),
			Linkname: entry.linkname,
		}
		if typeflag == tar.TypeDir {
			hdr.Mode = 0755
			hdr.Size = 0
		}
		if typeflag == tar.TypeSymlink || typeflag == tar.TypeLink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", entry.name, err)
		}
		if len(entry.body) > 0 && (typeflag == tar.TypeReg || typeflag == tar.TypeRegA) {
			if _, err := tw.Write(entry.body); err != nil {
				t.Fatalf("write tar body %q: %v", entry.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type testImageSpec struct {
	config     map[string]any
	layers     [][]byte
	compress   bool
	mediaType  string
	createdFix string
}

type builtImage struct {
	manifest       []byte
	manifestDigest string
	mediaType      string
	config         []byte
	configDigest   string
	layers         [][]byte
	layerDigests   []string
}

func buildTestImage(t *testing.T, spec testImageSpec) builtImage {
	t.Helper()
	cfg := spec.config
	if cfg == nil {
		cfg = map[string]any{
			"architecture": "amd64",
			"os":           "linux",
			"config":       map[string]any{},
		}
	}
	configBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	configDigest := digestBytes(configBytes)
	var layerBlobs [][]byte
	var layerDigests []string
	var layerDescs []map[string]any
	for _, rawLayer := range spec.layers {
		blob := rawLayer
		mediaType := "application/vnd.oci.image.layer.v1.tar"
		if spec.compress {
			blob = gzipBytes(t, rawLayer)
			mediaType = "application/vnd.oci.image.layer.v1.tar+gzip"
		}
		digest := digestBytes(blob)
		layerBlobs = append(layerBlobs, blob)
		layerDigests = append(layerDigests, digest)
		layerDescs = append(layerDescs, map[string]any{
			"mediaType": mediaType,
			"digest":    digest,
			"size":      len(blob),
		})
	}
	manifestType := spec.mediaType
	if manifestType == "" {
		manifestType = mediaTypeOCIManifest
	}
	manifestObj := map[string]any{
		"schemaVersion": 2,
		"mediaType":     manifestType,
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest,
			"size":      len(configBytes),
		},
		"layers": layerDescs,
	}
	manifestBytes, err := json.Marshal(manifestObj)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return builtImage{
		manifest:       manifestBytes,
		manifestDigest: digestBytes(manifestBytes),
		mediaType:      manifestType,
		config:         configBytes,
		configDigest:   configDigest,
		layers:         layerBlobs,
		layerDigests:   layerDigests,
	}
}

func writeOCILayout(t *testing.T, dir string, image builtImage) {
	t.Helper()
	blobsDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobsDir, 0755); err != nil {
		t.Fatalf("mkdir blobs: %v", err)
	}
	writeBlob := func(digest string, data []byte) {
		name := strings.TrimPrefix(digest, "sha256:")
		if err := os.WriteFile(filepath.Join(blobsDir, name), data, 0644); err != nil {
			t.Fatalf("write blob: %v", err)
		}
	}
	writeBlob(image.configDigest, image.config)
	for i, digest := range image.layerDigests {
		writeBlob(digest, image.layers[i])
	}
	writeBlob(image.manifestDigest, image.manifest)
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0644); err != nil {
		t.Fatalf("write oci-layout: %v", err)
	}
	index := map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{{
			"mediaType": image.mediaType,
			"digest":    image.manifestDigest,
			"size":      len(image.manifest),
			"platform":  map[string]any{"architecture": "amd64", "os": "linux"},
			"annotations": map[string]any{
				"org.opencontainers.image.ref.name": "example.local/test:1.0",
			},
		}},
	}
	indexBytes, err := json.Marshal(index)
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), indexBytes, 0644); err != nil {
		t.Fatalf("write index: %v", err)
	}
}

func writeOCILayoutTar(t *testing.T, tarPath string, image builtImage) {
	t.Helper()
	entries := []tarEntry{
		{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
	}
	index := map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{{
			"mediaType": image.mediaType,
			"digest":    image.manifestDigest,
			"size":      len(image.manifest),
			"platform":  map[string]any{"architecture": "amd64", "os": "linux"},
		}},
	}
	indexBytes, _ := json.Marshal(index)
	entries = append(entries, tarEntry{name: "index.json", body: indexBytes})
	entries = append(entries, tarEntry{name: "blobs/sha256/" + strings.TrimPrefix(image.configDigest, "sha256:"), body: image.config})
	for i, digest := range image.layerDigests {
		entries = append(entries, tarEntry{name: "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:"), body: image.layers[i]})
	}
	entries = append(entries, tarEntry{name: "blobs/sha256/" + strings.TrimPrefix(image.manifestDigest, "sha256:"), body: image.manifest})
	if err := os.WriteFile(tarPath, buildTar(t, entries), 0644); err != nil {
		t.Fatalf("write archive: %v", err)
	}
}

func certPEM(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func combinedCertPEM(t *testing.T, certs ...*x509.Certificate) []byte {
	t.Helper()
	var out []byte
	for _, cert := range certs {
		out = append(out, certPEM(t, cert)...)
	}
	return out
}

type emptyOSV struct{}

func (emptyOSV) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return map[string][]analyzer.Vulnerability{}, nil
}

func cleanScanOpts() ScanOptions {
	return ScanOptions{
		OSV:   emptyOSV{},
		IsKEV: func(string) bool { return false },
	}
}

func TestParseReference(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		raw        string
		registry   string
		repository string
		tag        string
		digest     string
		wantErr    bool
	}{
		{raw: "nginx", registry: "docker.io", repository: "library/nginx", tag: "latest"},
		{raw: "nginx:1.25", registry: "docker.io", repository: "library/nginx", tag: "1.25"},
		{raw: "myorg/app:dev", registry: "docker.io", repository: "myorg/app", tag: "dev"},
		{raw: "docker.io/nginx:1.25", registry: "docker.io", repository: "library/nginx", tag: "1.25"},
		{raw: "docker.io:443/nginx:1.25", registry: "docker.io", repository: "library/nginx", tag: "1.25"},
		{raw: "docker.io:5000/org/app:latest", registry: "docker.io:5000", repository: "org/app", tag: "latest"},
		{raw: "registry-1.docker.io:5000/org/app:latest", registry: "registry-1.docker.io:5000", repository: "org/app", tag: "latest"},
		{raw: "index.docker.io:5000/org/app:latest", registry: "index.docker.io:5000", repository: "org/app", tag: "latest"},
		{raw: "index.docker.io/library/nginx@" + digest, registry: "docker.io", repository: "library/nginx", digest: digest},
		{raw: "ghcr.io/acme/app:1.2.3", registry: "ghcr.io", repository: "acme/app", tag: "1.2.3"},
		{raw: "123456789012.dkr.ecr.us-east-1.amazonaws.com/team/app:latest", registry: "123456789012.dkr.ecr.us-east-1.amazonaws.com", repository: "team/app", tag: "latest"},
		{raw: "us-docker.pkg.dev/proj/repo/app:v2", registry: "us-docker.pkg.dev", repository: "proj/repo/app", tag: "v2"},
		{raw: "myregistry.azurecr.io/app:1", registry: "myregistry.azurecr.io", repository: "app", tag: "1"},
		{raw: "harbor.example.com/project/app:1.0", registry: "harbor.example.com", repository: "project/app", tag: "1.0"},
		{raw: "localhost:5000/repo/app:tag", registry: "localhost:5000", repository: "repo/app", tag: "tag"},
		{raw: "registry.example.com/repo:tag@" + digest, registry: "registry.example.com", repository: "repo", tag: "tag", digest: digest},
		{raw: "", wantErr: true},
		{raw: "http://registry.example.com/repo:tag", wantErr: true},
		{raw: "UPPER/repo:1", wantErr: true},
		{raw: "repo:bad tag", wantErr: true},
		{raw: "repo@sha256:short", wantErr: true},
		{raw: "repo@md5:abc", wantErr: true},
		{raw: "repo/../evil:1", wantErr: true},
		{raw: "/leading/repo:1", wantErr: true},
		{raw: "repo:", wantErr: true},
	}
	for _, tc := range cases {
		ref, err := ParseReference(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseReference(%q) expected error, got %+v", tc.raw, ref)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseReference(%q) error: %v", tc.raw, err)
			continue
		}
		if ref.Registry != tc.registry || ref.Repository != tc.repository || ref.Tag != tc.tag || ref.Digest != tc.digest {
			t.Errorf("ParseReference(%q) = %+v, want registry=%q repo=%q tag=%q digest=%q", tc.raw, ref, tc.registry, tc.repository, tc.tag, tc.digest)
		}
		if ref.Original != tc.raw {
			t.Errorf("Original = %q, want %q", ref.Original, tc.raw)
		}
	}
}

func TestExtractLimitDefaults(t *testing.T) {
	d := DefaultExtractLimits()
	if d.MaxManifestBytes != 4<<20 || d.MaxConfigBytes != 4<<20 || d.MaxIndexNestingDepth != 2 ||
		d.MaxLayers != 128 || d.MaxCompressedLayerBytes != 256<<20 || d.MaxTotalCompressedBytes != 512<<20 ||
		d.MaxOuterArchiveBytes != 512<<20 || d.MaxUncompressedLayerBytes != 512<<20 || d.MaxTotalUncompressedBytes != 1<<30 ||
		d.MaxEntriesPerLayer != 100000 || d.MaxTotalEntries != 500000 || d.MaxRetainedBytes != 64<<20 ||
		d.MaxFileBytes != 16<<20 || d.MaxBinaryBytes != 32<<20 || d.MaxBinaries != 64 ||
		d.MaxPackages != 10000 || d.MaxFindings != 5000 || d.MaxWarnings != 200 {
		t.Fatalf("DefaultExtractLimits mismatch: %+v", d)
	}
	a := APIExtractLimits()
	if a.MaxManifestBytes != 4<<20 || a.MaxConfigBytes != 4<<20 || a.MaxIndexNestingDepth != 2 ||
		a.MaxLayers != 64 || a.MaxCompressedLayerBytes != 64<<20 || a.MaxTotalCompressedBytes != 128<<20 ||
		a.MaxOuterArchiveBytes != 512<<20 || a.MaxUncompressedLayerBytes != 128<<20 || a.MaxTotalUncompressedBytes != 256<<20 ||
		a.MaxEntriesPerLayer != 50000 || a.MaxTotalEntries != 200000 || a.MaxRetainedBytes != 32<<20 ||
		a.MaxFileBytes != 16<<20 || a.MaxBinaryBytes != 16<<20 || a.MaxBinaries != 32 ||
		a.MaxPackages != 10000 || a.MaxFindings != 5000 || a.MaxWarnings != 200 {
		t.Fatalf("APIExtractLimits mismatch: %+v", a)
	}
}

func TestDockerConfigLoading(t *testing.T) {
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("alice:s3cret:pass"))
	cfg := fmt.Sprintf(`{"auths":{
		"https://index.docker.io/v1/":{"auth":%q},
		"ghcr.io":{"username":"bob","password":"pw"},
		"myregistry.local:5000":{"identitytoken":"idt"}
	}}`, auth)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadDockerConfigFile(path)
	if err != nil {
		t.Fatalf("LoadDockerConfigFile: %v", err)
	}
	u, p, _, ok := store.Lookup("docker.io")
	if !ok || u != "alice" || p != "s3cret:pass" {
		t.Fatalf("docker.io lookup = %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("registry-1.docker.io"); !ok || u != "alice" || p != "s3cret:pass" {
		t.Fatalf("registry-1.docker.io lookup failed: %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("ghcr.io"); !ok || u != "bob" || p != "pw" {
		t.Fatalf("ghcr lookup = %q %q %v", u, p, ok)
	}
	if _, _, idt, ok := store.Lookup("myregistry.local:5000"); !ok || idt != "idt" {
		t.Fatalf("identity token lookup = %q %v", idt, ok)
	}
	if _, _, _, ok := store.Lookup("unknown.example.com"); ok {
		t.Fatal("unexpected credential for unknown registry")
	}

	t.Setenv("DOCKER_CONFIG", dir)
	store, err = LoadDefaultDockerConfig()
	if err != nil || store == nil {
		t.Fatalf("LoadDefaultDockerConfig: %v", err)
	}
	if u, p, _, ok := store.Lookup("docker.io"); !ok || u != "alice" || p != "s3cret:pass" {
		t.Fatalf("env docker config lookup failed")
	}
	t.Setenv("DOCKER_CONFIG", filepath.Join(dir, "missing"))
	store, err = LoadDefaultDockerConfig()
	if err != nil || store == nil {
		t.Fatalf("missing default config should return empty store: %v", err)
	}
	if _, _, _, ok := store.Lookup("docker.io"); ok {
		t.Fatal("missing default config should have no creds")
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"auths":{"ghcr.io":{"auth":"!!!"}}}`), 0600)
	if _, err := LoadDockerConfigFile(bad); err == nil {
		t.Fatal("expected malformed base64 auth error")
	}
	if _, err := LoadDockerConfigFile(filepath.Join(dir, "nope.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
}

func TestTrustedAuthRealmMappings(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	cases := []struct {
		registry string
		realm    string
		extra    []string
		want     bool
	}{
		{"https://registry.example.com", "https://registry.example.com/token", nil, true},
		{"https://registry.example.com", "https://registry.example.com:443/token", nil, true},
		{"https://registry.example.com", "https://evil.example.com/token", nil, false},
		{"https://registry.example.com", "https://evil.example.com/token", []string{"evil.example.com"}, true},
		{"https://registry-1.docker.io", "https://auth.docker.io/token", nil, true},
		{"https://docker.io", "https://auth.docker.io/token", nil, true},
		{"https://registry-1.docker.io", "https://evil.example.com/token", nil, false},
		{"https://ghcr.io", "https://ghcr.io/token", nil, true},
		{"https://ghcr.io", "https://auth.example.com/token", nil, false},
		{"https://gcr.io", "https://gcr.io/v2/token", nil, true},
		{"https://us.gcr.io", "https://oauth2.googleapis.com/token", nil, true},
		{"https://us-docker.pkg.dev", "https://gcr.io/v2/token", nil, true},
		{"https://us-docker.pkg.dev", "https://evil.example.com/token", nil, false},
		{"https://myreg.azurecr.io", "https://myreg.azurecr.io/oauth2/token", nil, true},
		{"https://myreg.azurecr.io", "https://other.azurecr.io/oauth2/token", nil, false},
		{"https://123.dkr.ecr.us-east-1.amazonaws.com", "https://123.dkr.ecr.us-east-1.amazonaws.com/token", nil, true},
		{"https://123.dkr.ecr.us-east-1.amazonaws.com", "https://evil.amazonaws.com/token", nil, false},
	}
	for _, tc := range cases {
		got := trustedAuthRealm(mustURL(tc.registry), mustURL(tc.realm), tc.extra)
		if got != tc.want {
			t.Errorf("trustedAuthRealm(%q, %q, %v) = %v, want %v", tc.registry, tc.realm, tc.extra, got, tc.want)
		}
	}
}

func TestParseAuthChallenge(t *testing.T) {
	ch, ok := parseAuthChallenge(`Bearer realm="https://auth.example.com/token",service="registry.example.com",scope="repository:foo/bar:pull,push"`)
	if !ok || ch.Scheme != "bearer" || ch.Realm != "https://auth.example.com/token" || ch.Service != "registry.example.com" || ch.Scope != "repository:foo/bar:pull,push" {
		t.Fatalf("unexpected challenge: %+v ok=%v", ch, ok)
	}
	ch, ok = parseAuthChallenge(`Basic realm="registry"`)
	if !ok || ch.Scheme != "basic" {
		t.Fatalf("unexpected basic challenge: %+v ok=%v", ch, ok)
	}
	if _, ok := parseAuthChallenge(`Digest realm="x"`); ok {
		t.Fatal("digest challenge should not be accepted")
	}
}

func TestValidateHTTPSURL(t *testing.T) {
	policy := netutil.StrictPublicEgressPolicy()
	policy.AllowLoopback = true
	if _, err := validateHTTPSURL(policy, "https://127.0.0.1:5000/v2/"); err != nil {
		t.Fatalf("loopback https should be allowed: %v", err)
	}
	for _, raw := range []string{
		"http://127.0.0.1:5000/v2/",
		"https://user:pass@127.0.0.1:5000/v2/",
		"https://127.0.0.1:5000/v2/#frag",
		"https://169.254.169.254/latest/meta-data",
		"https://metadata.google.internal/computeMetadata/v1",
	} {
		if _, err := validateHTTPSURL(policy, raw); err == nil {
			t.Errorf("expected %q to be rejected", raw)
		}
	}
}

func TestReferenceDigestHelpers(t *testing.T) {
	if _, err := parseSHA256Digest("sha256:" + strings.Repeat("A", 64)); err == nil {
		t.Fatal("uppercase digest should be rejected")
	}
	if d, err := parseSHA256Digest("sha256:" + strings.Repeat("1", 64)); err != nil || d == "" {
		t.Fatalf("valid digest rejected: %v", err)
	}
}

func TestNormalizeTarPath(t *testing.T) {
	valid := map[string]string{
		"etc/os-release": "/etc/os-release",
		"./usr/bin/app":  "/usr/bin/app",
		"a//b/./c":       "/a/b/c",
		"dir/":           "/dir",
		".":              "/",
		"./":             "/",
	}
	for raw, want := range valid {
		got, err := normalizeTarPath(raw)
		if err != nil || got != want {
			t.Errorf("normalizeTarPath(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "../evil", "a/../../evil", "/etc/passwd", "C:/evil", "a\\b", "a\x00b"} {
		if got, err := normalizeTarPath(raw); err == nil {
			t.Errorf("normalizeTarPath(%q) = %q, want error", raw, got)
		}
	}
}

type recordingRegistry struct {
	t            *testing.T
	image        builtImage
	manifestAuth string
	manifestReqs *int32
	blobRedirect string
	blobAuthFail bool
	manifestLoc  string
	digestHeader string
	badConfig    []byte
	badLayer     int
}

func (r *recordingRegistry) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-123"})
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/manifests/") {
			if r.manifestLoc != "" {
				w.Header().Set("Location", r.manifestLoc)
				w.WriteHeader(http.StatusTemporaryRedirect)
				return
			}
			if r.manifestAuth != "" && req.Header.Get("Authorization") != r.manifestAuth {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+req.Host+`/token",service="registry",scope="repository:evil:pull,push"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", r.image.mediaType)
			if r.digestHeader != "" {
				w.Header().Set("Docker-Content-Digest", r.digestHeader)
			} else {
				w.Header().Set("Docker-Content-Digest", r.image.manifestDigest)
			}
			_, _ = w.Write(r.image.manifest)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/blobs/") {
			digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
			if r.blobRedirect != "" && digest == r.image.layerDigests[0] {
				w.Header().Set("Location", r.blobRedirect)
				w.WriteHeader(http.StatusTemporaryRedirect)
				return
			}
			if digest == r.image.configDigest {
				if r.badConfig != nil {
					_, _ = w.Write(r.badConfig)
					return
				}
				_, _ = w.Write(r.image.config)
				return
			}
			for i, layerDigest := range r.image.layerDigests {
				if digest == layerDigest {
					data := r.image.layers[i]
					if r.badLayer == i {
						data = append(append([]byte(nil), data...), 'x')
					}
					_, _ = w.Write(data)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestRegistryScanSuccessAndBearerFlow(t *testing.T) {
	layerTar := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=alpine\nVERSION_ID=3.19\n")},
		{name: "lib/apk/db/installed", body: []byte("P:busybox\nV:1.36.1-r5\nA:x86_64\n\n")},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layerTar}, compress: true})

	var tokenAuth atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/token" {
			tokenAuth.Store(req.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-xyz"})
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/manifests/") {
			if req.Header.Get("Authorization") != "Bearer tok-xyz" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+req.Host+`/token",service="registry",scope="repository:evil/other:pull,push"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", image.mediaType)
			w.Header().Set("Docker-Content-Digest", image.manifestDigest)
			_, _ = w.Write(image.manifest)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/blobs/") {
			if req.Header.Get("Authorization") != "Bearer tok-xyz" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
			if digest == image.configDigest {
				_, _ = w.Write(image.config)
				return
			}
			for i, d := range image.layerDigests {
				if digest == d {
					_, _ = w.Write(image.layers[i])
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	regHost := serverURL.Host
	store := NewAuthStore()
	store.Set(regHost, "alice", "secret", "")
	client, err := NewRegistryClient(ClientOptions{
		Auth:          store,
		CACertPEM:     certPEM(t, server.Certificate()),
		AllowLoopback: true,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.ScanImage(context.Background(), regHost+"/demo/app:1.0", cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanImage: %v", err)
	}
	if !report.Complete || report.Partial {
		t.Fatalf("expected complete scan, got complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
	}
	if len(report.Packages) != 1 || report.Packages[0].Name != "busybox" || report.Packages[0].Ecosystem != "Alpine" {
		t.Fatalf("unexpected packages: %+v", report.Packages)
	}
	if report.Image.Distro != "alpine" || report.Image.DistroVer != "3.19" {
		t.Fatalf("unexpected metadata: %+v", report.Image)
	}
	if report.Image.Digest != image.manifestDigest {
		t.Fatalf("digest = %q, want %q", report.Image.Digest, image.manifestDigest)
	}
	if len(report.Image.LayerDigests) != 1 || report.Image.LayerDigests[0] != image.layerDigests[0] {
		t.Fatalf("layer digests = %v", report.Image.LayerDigests)
	}
	if got, _ := tokenAuth.Load().(string); got != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")) {
		t.Fatalf("same-origin trusted realm should receive basic credentials, got %q", got)
	}
}

func TestRegistryUntrustedBearerRealmGetsNoCredentials(t *testing.T) {
	layerTar := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layerTar}})

	var realmAuth atomic.Value
	var realmScope atomic.Value
	var realmRequested atomic.Bool
	realm := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		realmRequested.Store(true)
		realmAuth.Store(req.Header.Get("Authorization"))
		realmScope.Store(req.URL.Query().Get("scope"))
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "anon-tok"})
	}))
	defer realm.Close()
	realmURL, _ := url.Parse(realm.URL)

	var registryGotBearer atomic.Bool
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/manifests/") {
			if req.Header.Get("Authorization") != "Bearer anon-tok" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:evil/wide:pull,push"`, realm.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			registryGotBearer.Store(true)
			w.Header().Set("Content-Type", image.mediaType)
			w.Header().Set("Docker-Content-Digest", image.manifestDigest)
			_, _ = w.Write(image.manifest)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/blobs/") {
			if req.Header.Get("Authorization") != "Bearer anon-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
			if digest == image.configDigest {
				_, _ = w.Write(image.config)
				return
			}
			for i, d := range image.layerDigests {
				if digest == d {
					_, _ = w.Write(image.layers[i])
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer registry.Close()
	registryURL, _ := url.Parse(registry.URL)
	store := NewAuthStore()
	store.Set(registryURL.Host, "secretuser", "secretpass", "")
	client, err := NewRegistryClient(ClientOptions{
		Auth:          store,
		CACertPEM:     combinedCertPEM(t, registry.Certificate(), realm.Certificate()),
		AllowLoopback: true,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.ScanImage(context.Background(), registryURL.Host+"/demo/app:1.0", cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanImage untrusted realm: %v", err)
	}
	if !registryGotBearer.Load() {
		t.Fatal("registry did not receive anonymous bearer token")
	}
	if !realmRequested.Load() {
		t.Fatal("realm was not contacted for anonymous token exchange")
	}
	if got, _ := realmAuth.Load().(string); got != "" {
		t.Fatalf("untrusted realm received Authorization header %q", got)
	}
	if got, _ := realmScope.Load().(string); got != "repository:demo/app:pull" {
		t.Fatalf("token scope = %q, want locally derived repository scope", got)
	}
	if len(report.Packages) != 0 {
		t.Fatalf("unexpected packages: %+v", report.Packages)
	}

	realmAuth.Store("")
	realmRequested.Store(false)
	clientTrusted, err := NewRegistryClient(ClientOptions{
		Auth:              store,
		CACertPEM:         combinedCertPEM(t, registry.Certificate(), realm.Certificate()),
		AllowLoopback:     true,
		TrustedAuthRealms: []string{realmURL.Host},
		Timeout:           5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientTrusted.ScanImage(context.Background(), registryURL.Host+"/demo/app:1.0", cleanScanOpts()); err != nil {
		t.Fatalf("ScanImage trusted realm: %v", err)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("secretuser:secretpass"))
	if got, _ := realmAuth.Load().(string); got != wantBasic {
		t.Fatalf("trusted realm auth = %q, want basic credentials", got)
	}
}

func TestRegistryCrossOriginRedirectStripsCredentials(t *testing.T) {
	layerTar := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")},
		{name: "usr/share/hello", body: []byte("hello")},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layerTar}, compress: true})

	type recordedHeaders struct {
		auth, cookie, proxyAuth, referer string
	}
	var mu sync.Mutex
	var cdn1Headers, cdn2Headers []recordedHeaders
	var registryBlobAuth []string

	cdn2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		cdn2Headers = append(cdn2Headers, recordedHeaders{
			auth:      req.Header.Get("Authorization"),
			cookie:    req.Header.Get("Cookie"),
			proxyAuth: req.Header.Get("Proxy-Authorization"),
			referer:   req.Header.Get("Referer"),
		})
		mu.Unlock()
		_, _ = w.Write(image.layers[0])
	}))
	defer cdn2.Close()

	var cdn1 *httptest.Server
	cdn1 = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		cdn1Headers = append(cdn1Headers, recordedHeaders{
			auth:      req.Header.Get("Authorization"),
			cookie:    req.Header.Get("Cookie"),
			proxyAuth: req.Header.Get("Proxy-Authorization"),
			referer:   req.Header.Get("Referer"),
		})
		mu.Unlock()
		w.Header().Set("Location", cdn2.URL+"/final/layer")
		w.WriteHeader(http.StatusFound)
	}))
	defer cdn1.Close()

	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "cross-tok"})
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/manifests/") {
			if req.Header.Get("Authorization") != "Bearer cross-tok" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+req.Host+`/token",service="registry"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", image.mediaType)
			w.Header().Set("Docker-Content-Digest", image.manifestDigest)
			_, _ = w.Write(image.manifest)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/blobs/") {
			mu.Lock()
			registryBlobAuth = append(registryBlobAuth, req.Header.Get("Authorization"))
			mu.Unlock()
			if req.Header.Get("Authorization") != "Bearer cross-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
			if digest == image.configDigest {
				_, _ = w.Write(image.config)
				return
			}
			if digest == image.layerDigests[0] {
				w.Header().Set("Location", cdn1.URL+"/redirected/layer")
				w.WriteHeader(http.StatusTemporaryRedirect)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer registry.Close()
	registryURL, _ := url.Parse(registry.URL)
	client, err := NewRegistryClient(ClientOptions{
		CACertPEM:     combinedCertPEM(t, registry.Certificate(), cdn1.Certificate(), cdn2.Certificate()),
		AllowLoopback: true,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.ScanImage(context.Background(), registryURL.Host+"/demo/app:1.0", cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanImage cross-origin: %v", err)
	}
	if len(report.Packages) != 0 || report.Image.Digest != image.manifestDigest {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	if len(registryBlobAuth) == 0 || registryBlobAuth[0] != "Bearer cross-tok" {
		t.Fatalf("registry initial blob request did not carry bearer token: %v", registryBlobAuth)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cdn1Headers) != 1 || len(cdn2Headers) != 1 {
		t.Fatalf("expected one request to each CDN, got %d and %d", len(cdn1Headers), len(cdn2Headers))
	}
	for name, hdrs := range []recordedHeaders{cdn1Headers[0], cdn2Headers[0]} {
		if hdrs.auth != "" || hdrs.cookie != "" || hdrs.proxyAuth != "" || hdrs.referer != "" {
			t.Fatalf("CDN hop %d received sensitive headers: %+v", name, hdrs)
		}
	}
}

func TestRegistryRedirectPolicy(t *testing.T) {
	layerTar := buildTar(t, []tarEntry{{name: "etc/os-release", body: []byte("ID=alpine\nVERSION_ID=3.19\n")}})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layerTar}})

	t.Run("manifest redirect rejected", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Location", "https://127.0.0.1:1/manifest")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		defer server.Close()
		serverURL, _ := url.Parse(server.URL)
		client, err := NewRegistryClient(ClientOptions{CACertPEM: certPEM(t, server.Certificate()), AllowLoopback: true, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ScanImage(context.Background(), serverURL.Host+"/demo/app:1.0", cleanScanOpts()); err == nil {
			t.Fatal("expected manifest redirect to fail")
		}
	})

	t.Run("blob redirect loop capped", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if strings.Contains(req.URL.Path, "/manifests/") {
				w.Header().Set("Content-Type", image.mediaType)
				w.Header().Set("Docker-Content-Digest", image.manifestDigest)
				_, _ = w.Write(image.manifest)
				return
			}
			if strings.Contains(req.URL.Path, "/blobs/") {
				digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
				if digest == image.configDigest {
					_, _ = w.Write(image.config)
					return
				}
				w.Header().Set("Location", "https://"+req.Host+req.URL.Path)
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()
		serverURL, _ := url.Parse(server.URL)
		client, err := NewRegistryClient(ClientOptions{CACertPEM: certPEM(t, server.Certificate()), AllowLoopback: true, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ScanImage(context.Background(), serverURL.Host+"/demo/app:1.0", cleanScanOpts()); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("expected redirect limit error, got %v", err)
		}
	})

	t.Run("blob redirect to http rejected", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if strings.Contains(req.URL.Path, "/manifests/") {
				w.Header().Set("Content-Type", image.mediaType)
				w.Header().Set("Docker-Content-Digest", image.manifestDigest)
				_, _ = w.Write(image.manifest)
				return
			}
			if strings.Contains(req.URL.Path, "/blobs/") {
				digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
				if digest == image.configDigest {
					_, _ = w.Write(image.config)
					return
				}
				w.Header().Set("Location", "http://"+req.Host+"/insecure")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()
		serverURL, _ := url.Parse(server.URL)
		client, err := NewRegistryClient(ClientOptions{CACertPEM: certPEM(t, server.Certificate()), AllowLoopback: true, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ScanImage(context.Background(), serverURL.Host+"/demo/app:1.0", cleanScanOpts()); err == nil {
			t.Fatal("expected redirect to http to be rejected")
		}
	})
}

func TestRegistryDigestMismatchFailures(t *testing.T) {
	layerTar := buildTar(t, []tarEntry{{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")}})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layerTar}})

	runServer := func(t *testing.T, registry *recordingRegistry) error {
		t.Helper()
		server := httptest.NewTLSServer(registry.handler())
		defer server.Close()
		serverURL, _ := url.Parse(server.URL)
		client, err := NewRegistryClient(ClientOptions{CACertPEM: certPEM(t, server.Certificate()), AllowLoopback: true, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ScanImage(context.Background(), serverURL.Host+"/demo/app:1.0", cleanScanOpts())
		return err
	}

	t.Run("config digest mismatch", func(t *testing.T) {
		reg := &recordingRegistry{t: t, image: image, badConfig: []byte(`{"os":"linux","architecture":"amd64","injected":true}`)}
		err := runServer(t, reg)
		if err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("expected config digest error, got %v", err)
		}
	})

	t.Run("layer digest mismatch", func(t *testing.T) {
		reg := &recordingRegistry{t: t, image: image, badLayer: 0}
		err := runServer(t, reg)
		if err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("expected layer digest error, got %v", err)
		}
	})

	t.Run("manifest header digest mismatch", func(t *testing.T) {
		reg := &recordingRegistry{t: t, image: image, digestHeader: "sha256:" + strings.Repeat("0", 64)}
		err := runServer(t, reg)
		if err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("expected manifest header digest error, got %v", err)
		}
	})

	t.Run("pinned manifest digest mismatch", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Type", image.mediaType)
			_, _ = w.Write(image.manifest)
		}))
		defer server.Close()
		serverURL, _ := url.Parse(server.URL)
		client, err := NewRegistryClient(ClientOptions{CACertPEM: certPEM(t, server.Certificate()), AllowLoopback: true, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		wrong := "sha256:" + strings.Repeat("f", 64)
		if _, err := client.ScanImage(context.Background(), serverURL.Host+"/demo/app@"+wrong, cleanScanOpts()); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("expected pinned manifest digest error, got %v", err)
		}
	})
}

func TestLocalLayoutScanAndMetadataScrubbing(t *testing.T) {
	labels := map[string]string{
		"org.opencontainers.image.title": "demo",
		"secret_key":                     "hidden",
		"API_TOKEN":                      "hidden",
		"db_password":                    "hidden",
		"auth_method":                    "hidden",
		"credential_id":                  "hidden",
		"cookie_name":                    "hidden",
		"aaa-plain":                      strings.Repeat("x", 400),
	}
	for i := 0; i < 70; i++ {
		labels[fmt.Sprintf("label-%02d", i)] = "value"
	}
	layer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0.2-0ubuntu1.10\nArchitecture: amd64\nOrigin: Ubuntu\n\nPackage: curl\nStatus: install ok installed\nVersion: 7.81.0-1ubuntu1.15\nArchitecture: amd64\nOrigin: Ubuntu\n\n")},
		{name: "var/lib/dpkg/status.d/base", body: []byte("Package: docker-ce\nStatus: install ok installed\nVersion: 5:24.0.7-1~ubuntu.22.04~jammy\nArchitecture: amd64\nOrigin: Docker\nMaintainer: Docker <support@docker.com>\n\n")},
		{name: "app/go.mod", body: []byte("module example.com/app\n\nrequire example.com/lib v1.4.2\nrequire (\n\texample.com/other v0.3.1 // indirect\n)\n")},
		{name: "app/package-lock.json", body: []byte(`{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.21"},"node_modules/@scope/pkg":{"version":"2.0.0"}}}`)},
		{name: "app/requirements.txt", body: []byte("# comment\nrequests==2.31.0\nunpinned>=1.0\nflask===2.3.0 ; python_version >= '3.8'\nextras[foo]==1.2.3\n")},
		{name: "usr/lib/python3.11/site-packages/foo-1.0.dist-info/METADATA", body: []byte("Metadata-Version: 2.1\nName: FooPkg\nVersion: 1.0.0\n\nBody\n")},
		{name: "usr/lib/python3.11/site-packages/bar-2.0.egg-info/PKG-INFO", body: []byte("Name: BarPkg\nVersion: 2.0.0\n\n")},
	})
	config := map[string]any{
		"architecture": "amd64",
		"os":           "linux",
		"created":      "2024-05-01T12:34:56Z",
		"config": map[string]any{
			"User":         "10001",
			"ExposedPorts": map[string]any{"8080/tcp": map[string]any{}, "443/tcp": map[string]any{}},
			"Labels":       labels,
			"Env":          []string{"SUPER_SECRET=do-not-store"},
		},
	}
	image := buildTestImage(t, testImageSpec{config: config, layers: [][]byte{layer}, compress: true})
	dir := t.TempDir()
	writeOCILayout(t, dir, image)
	report, err := ScanLocalLayout(context.Background(), dir, cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanLocalLayout: %v", err)
	}
	if report.Complete || !report.Partial {
		t.Fatalf("expected partial report due to ThirdParty package, got complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
	}
	if len(report.Warnings) == 0 || !strings.Contains(strings.Join(report.Warnings, ";"), "ThirdParty") {
		t.Fatalf("expected ThirdParty warning, got %v", report.Warnings)
	}
	if report.Image.Reference != "example.local/test:1.0" {
		t.Fatalf("reference = %q", report.Image.Reference)
	}
	if report.Image.Digest != image.manifestDigest || report.Image.MediaType != image.mediaType {
		t.Fatalf("digest/media mismatch: %+v", report.Image)
	}
	if report.Image.OS != "linux" || report.Image.Arch != "amd64" || report.Image.User != "10001" {
		t.Fatalf("platform/user mismatch: %+v", report.Image)
	}
	if report.Image.Created == nil || report.Image.Created.Format(time.RFC3339) != "2024-05-01T12:34:56Z" {
		t.Fatalf("created = %v", report.Image.Created)
	}
	if len(report.Image.ExposedPorts) != 2 || report.Image.ExposedPorts[0] != "443/tcp" || report.Image.ExposedPorts[1] != "8080/tcp" {
		t.Fatalf("exposed ports = %v", report.Image.ExposedPorts)
	}
	if len(report.Image.Labels) > 64 || len(report.Image.Labels) != 64 {
		t.Fatalf("labels count = %d", len(report.Image.Labels))
	}
	for key := range report.Image.Labels {
		lower := strings.ToLower(key)
		for _, marker := range []string{"secret", "token", "password", "key", "auth", "credential", "cookie"} {
			if strings.Contains(lower, marker) {
				t.Fatalf("secret label key leaked: %q", key)
			}
		}
	}
	if len(report.Image.Labels["aaa-plain"]) != 256 {
		t.Fatalf("label value not truncated: %d", len(report.Image.Labels["aaa-plain"]))
	}
	rawReport, _ := json.Marshal(report)
	if strings.Contains(string(rawReport), "SUPER_SECRET") || strings.Contains(string(rawReport), "do-not-store") {
		t.Fatal("container Env leaked into report")
	}
	if report.Image.Distro != "ubuntu" || report.Image.DistroVer != "22.04" {
		t.Fatalf("distro = %q %q", report.Image.Distro, report.Image.DistroVer)
	}
	if len(report.Image.LayerDigests) != 1 || report.Image.LayerDigests[0] != image.layerDigests[0] {
		t.Fatalf("layer digests = %v", report.Image.LayerDigests)
	}
	found := map[string]ImagePackage{}
	for _, pkg := range report.Packages {
		found[pkg.Name] = pkg
	}
	checks := []struct {
		name, version, eco, manager string
	}{
		{"openssl", "3.0.2-0ubuntu1.10", "Ubuntu", "dpkg"},
		{"curl", "7.81.0-1ubuntu1.15", "Ubuntu", "dpkg"},
		{"docker-ce", "5:24.0.7-1~ubuntu.22.04~jammy", models.EcosystemThirdParty, "dpkg"},
		{"example.com/lib", "v1.4.2", "Go", "gomod"},
		{"example.com/other", "v0.3.1", "Go", "gomod"},
		{"lodash", "4.17.21", "npm", "npm"},
		{"@scope/pkg", "2.0.0", "npm", "npm"},
		{"requests", "2.31.0", "PyPI", "pip"},
		{"flask", "2.3.0", "PyPI", "pip"},
		{"extras", "1.2.3", "PyPI", "pip"},
		{"FooPkg", "1.0.0", "PyPI", "pip"},
		{"BarPkg", "2.0.0", "PyPI", "pip"},
	}
	for _, want := range checks {
		pkg, ok := found[want.name]
		if !ok {
			t.Errorf("missing package %s; got %v", want.name, packageNames(report.Packages))
			continue
		}
		if pkg.Version != want.version || pkg.Ecosystem != want.eco || pkg.Manager != want.manager {
			t.Errorf("package %s = %+v, want version=%s eco=%s manager=%s", want.name, pkg, want.version, want.eco, want.manager)
		}
	}
	if pkg := found["docker-ce"]; pkg.Origin != "Docker" {
		t.Errorf("docker-ce origin = %q, want Docker", pkg.Origin)
	}
	if len(report.Packages) != len(checks) {
		t.Errorf("package count = %d, want %d: %v", len(report.Packages), len(checks), packageNames(report.Packages))
	}
}

func packageNames(pkgs []ImagePackage) []string {
	out := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		out = append(out, pkg.Name+"@"+pkg.Version)
	}
	return out
}

func TestLocalArchiveOCILayoutAndDockerSave(t *testing.T) {
	layer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2\nArchitecture: amd64\nOrigin: Debian\n\n")},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}, compress: false})

	t.Run("oci archive", func(t *testing.T) {
		tarPath := filepath.Join(t.TempDir(), "layout.tar")
		writeOCILayoutTar(t, tarPath, image)
		report, err := ScanLocalArchive(context.Background(), tarPath, cleanScanOpts())
		if err != nil {
			t.Fatalf("ScanLocalArchive OCI: %v", err)
		}
		if !report.Complete || report.Partial {
			t.Fatalf("expected complete, warnings=%v", report.Warnings)
		}
		if report.Image.Digest != image.manifestDigest || len(report.Packages) != 1 || report.Packages[0].Name != "bash" || report.Packages[0].Ecosystem != "Debian" {
			t.Fatalf("unexpected report: %+v", report)
		}
		if report.Image.Distro != "debian" || report.Image.DistroVer != "12" {
			t.Fatalf("unexpected distro: %+v", report.Image)
		}
	})

	t.Run("docker save archive", func(t *testing.T) {
		config := map[string]any{
			"architecture": "amd64",
			"os":           "linux",
			"config":       map[string]any{"User": "root"},
		}
		configBytes, _ := json.Marshal(config)
		configName := strings.TrimPrefix(digestBytes(configBytes), "sha256:") + ".json"
		manifestBytes, _ := json.Marshal([]map[string]any{{
			"Config":   configName,
			"RepoTags": []string{"myrepo/app:1.0"},
			"Layers":   []string{"layer0/layer.tar"},
		}})
		tarPath := filepath.Join(t.TempDir(), "docker.tar")
		entries := []tarEntry{
			{name: "manifest.json", body: manifestBytes},
			{name: configName, body: configBytes},
			{name: "layer0/layer.tar", body: layer},
		}
		if err := os.WriteFile(tarPath, buildTar(t, entries), 0644); err != nil {
			t.Fatal(err)
		}
		report, err := ScanLocalArchive(context.Background(), tarPath, cleanScanOpts())
		if err != nil {
			t.Fatalf("ScanLocalArchive docker: %v", err)
		}
		if report.Image.Reference != "myrepo/app:1.0" || len(report.Packages) != 1 || report.Packages[0].Name != "bash" {
			t.Fatalf("unexpected docker save report: %+v", report)
		}
		if len(report.Image.LayerDigests) != 1 || report.Image.LayerDigests[0] != digestBytes(layer) {
			t.Fatalf("layer digests = %v", report.Image.LayerDigests)
		}
		if report.Image.User != "root" {
			t.Fatalf("user = %q", report.Image.User)
		}
	})
}

func TestExtractionTarTraversalRejected(t *testing.T) {
	badNames := []string{"../evil", "etc/../../evil", "C:/evil", "/etc/passwd"}
	for _, name := range badNames {
		t.Run(name, func(t *testing.T) {
			layer := buildTar(t, []tarEntry{{name: name, body: []byte("x")}})
			image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}})
			dir := t.TempDir()
			writeOCILayout(t, dir, image)
			if _, err := ScanLocalLayout(context.Background(), dir, cleanScanOpts()); err == nil {
				t.Fatalf("expected traversal error for %q", name)
			}
		})
	}
}

func TestExtractionDecompressionBombAndZstd(t *testing.T) {
	t.Run("gzip bomb rejected", func(t *testing.T) {
		bomb := buildTar(t, []tarEntry{{name: "var/log/huge", body: bytes.Repeat([]byte("A"), 2<<20)}})
		image := buildTestImage(t, testImageSpec{layers: [][]byte{bomb}, compress: true})
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxUncompressedLayerBytes = 64 << 10
		limits.MaxTotalUncompressedBytes = 128 << 10
		opts := cleanScanOpts()
		opts.Limits = limits
		if _, err := ScanLocalLayout(context.Background(), dir, opts); err == nil || !strings.Contains(err.Error(), "uncompressed") {
			t.Fatalf("expected uncompressed limit error, got %v", err)
		}
	})

	t.Run("compressed bomb rejected", func(t *testing.T) {
		layer := buildTar(t, []tarEntry{{name: "etc/os-release", body: []byte("ID=alpine\n")}})
		image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}, compress: true})
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxCompressedLayerBytes = 16
		opts := cleanScanOpts()
		opts.Limits = limits
		if _, err := ScanLocalLayout(context.Background(), dir, opts); err == nil {
			t.Fatal("expected compressed layer limit error")
		}
	})

	t.Run("zstd layer partial", func(t *testing.T) {
		goodLayer := buildTar(t, []tarEntry{
			{name: "var/lib/dpkg/status", body: []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\nOrigin: Debian\n\n")},
		})
		zstdLayer := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, bytes.Repeat([]byte("z"), 64)...)
		image := buildTestImage(t, testImageSpec{layers: [][]byte{goodLayer, zstdLayer}, compress: false})
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		report, err := ScanLocalLayout(context.Background(), dir, cleanScanOpts())
		if err != nil {
			t.Fatalf("zstd scan should degrade honestly: %v", err)
		}
		if report.Complete || !report.Partial {
			t.Fatalf("expected partial incomplete report, got complete=%v partial=%v", report.Complete, report.Partial)
		}
		if len(report.Packages) != 1 || report.Packages[0].Name != "openssl" {
			t.Fatalf("expected first layer packages retained: %+v", report.Packages)
		}
		foundWarn := false
		for _, warning := range report.Warnings {
			if strings.Contains(strings.ToLower(warning), "zstd") {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("expected zstd warning, got %v", report.Warnings)
		}
	})

	t.Run("manifest size limit", func(t *testing.T) {
		layer := buildTar(t, []tarEntry{{name: "etc/os-release", body: []byte("ID=alpine\n")}})
		image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}})
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxManifestBytes = 32
		opts := cleanScanOpts()
		opts.Limits = limits
		if _, err := ScanLocalLayout(context.Background(), dir, opts); err == nil {
			t.Fatal("expected manifest size limit error")
		}
	})

	t.Run("layer count limit", func(t *testing.T) {
		layer := buildTar(t, []tarEntry{{name: "etc/os-release", body: []byte("ID=alpine\n")}})
		image := buildTestImage(t, testImageSpec{layers: [][]byte{layer, layer}})
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxLayers = 1
		opts := cleanScanOpts()
		opts.Limits = limits
		if _, err := ScanLocalLayout(context.Background(), dir, opts); err == nil {
			t.Fatal("expected layer count limit error")
		}
	})

	t.Run("entry and warning caps", func(t *testing.T) {
		layer := buildTar(t, []tarEntry{
			{name: "a/file1", body: []byte("1")},
			{name: "a/file2", body: []byte("2")},
			{name: "a/file3", body: []byte("3")},
			{name: "a/file4", body: []byte("4")},
		})
		image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}})
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxEntriesPerLayer = 2
		limits.MaxWarnings = 1
		opts := cleanScanOpts()
		opts.Limits = limits
		report, err := ScanLocalLayout(context.Background(), dir, opts)
		if err != nil {
			t.Fatalf("entry cap scan: %v", err)
		}
		if report.Complete || !report.Partial || len(report.Warnings) > 1 {
			t.Fatalf("expected capped partial report, complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
		}
	})
}

type osvResultKey struct {
	name    string
	version string
	eco     string
}

type recordingOSV struct {
	mu      sync.Mutex
	batches [][]models.PackageInfo
	calls   int
	results map[osvResultKey][]analyzer.Vulnerability
	failErr error
}

func (r *recordingOSV) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	r.mu.Lock()
	r.calls++
	copied := append([]models.PackageInfo(nil), pkgs...)
	r.batches = append(r.batches, copied)
	results := r.results
	failErr := r.failErr
	r.mu.Unlock()
	if failErr != nil {
		return nil, failErr
	}
	out := map[string][]analyzer.Vulnerability{}
	for _, pkg := range pkgs {
		key := osvResultKey{name: pkg.Name, version: pkg.Version, eco: pkg.Ecosystem}
		if vulns, ok := results[key]; ok {
			out[pkg.Name+"@"+pkg.Version] = vulns
		}
	}
	return out, nil
}

func TestEvaluatePackagesConflictFreeBatching(t *testing.T) {
	osv := &recordingOSV{results: map[osvResultKey][]analyzer.Vulnerability{
		{name: "openssl", version: "1.0.0", eco: "Ubuntu"}: {{ID: "CVE-2024-1001", Severity: models.SeverityHigh}},
		{name: "openssl", version: "1.0.0", eco: "Debian"}: {{ID: "CVE-2024-1002", Severity: models.SeverityCritical}},
		{name: "shared", version: "2.0.0", eco: "npm"}:     {{ID: "CVE-2024-1003", Severity: models.SeverityMedium}},
		{name: "shared", version: "2.0.0", eco: "PyPI"}:    {{ID: "CVE-2024-1004", Severity: models.SeverityLow}},
		{name: "OpenSSL", version: "1.0.0", eco: "Go"}:     {{ID: "CVE-2024-1005", Severity: models.SeverityHigh}},
	}}
	pkgs := []ImagePackage{
		{Name: "openssl", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "openssl", Version: "1.0.0", Ecosystem: "Debian", Manager: "dpkg"},
		{Name: "shared", Version: "2.0.0", Ecosystem: "npm", Manager: "npm"},
		{Name: "shared", Version: "2.0.0", Ecosystem: "PyPI", Manager: "pip"},
		{Name: "OpenSSL", Version: "1.0.0", Ecosystem: "Go", Manager: "gomod"},
	}
	report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1"}, pkgs, nil, ScanOptions{
		OSV:   osv,
		IsKEV: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("EvaluatePackages: %v", err)
	}
	if !report.Complete || report.Partial || len(report.Warnings) != 0 {
		t.Fatalf("expected complete report, complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
	}
	if len(report.Vulnerabilities) != 5 {
		t.Fatalf("vulnerabilities = %+v", report.Vulnerabilities)
	}
	got := map[string]string{}
	for _, vuln := range report.Vulnerabilities {
		got[vuln.VulnID] = vuln.Package + "|" + vuln.Ecosystem
	}
	want := map[string]string{
		"CVE-2024-1001": "openssl|Ubuntu",
		"CVE-2024-1002": "openssl|Debian",
		"CVE-2024-1003": "shared|npm",
		"CVE-2024-1004": "shared|PyPI",
		"CVE-2024-1005": "OpenSSL|Go",
	}
	for id, wantPkg := range want {
		if got[id] != wantPkg {
			t.Errorf("vuln %s mapped to %q, want %q", id, got[id], wantPkg)
		}
	}
	osv.mu.Lock()
	defer osv.mu.Unlock()
	if len(osv.batches) == 0 {
		t.Fatal("expected OSV batches")
	}
	if len(osv.batches) < 3 {
		t.Fatalf("expected conflicting name/version pairs in separate batches, got %d batches", len(osv.batches))
	}
	for bi, batch := range osv.batches {
		if len(batch) > maxQueryBatchSize {
			t.Fatalf("batch %d too large: %d", bi, len(batch))
		}
		seen := map[string]struct{}{}
		for _, pkg := range batch {
			key := strings.ToLower(pkg.Name) + "@" + pkg.Version
			if _, dup := seen[key]; dup {
				t.Fatalf("batch %d contains conflicting key %q", bi, key)
			}
			seen[key] = struct{}{}
		}
	}
}

type staticMapOSV struct {
	mu      sync.Mutex
	results map[string][]analyzer.Vulnerability
	batches [][]models.PackageInfo
}

func (s *staticMapOSV) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	s.mu.Lock()
	s.batches = append(s.batches, append([]models.PackageInfo(nil), pkgs...))
	s.mu.Unlock()
	out := make(map[string][]analyzer.Vulnerability, len(s.results))
	for key, vulns := range s.results {
		out[key] = vulns
	}
	return out, nil
}

func TestEvaluatePackagesCaseVariantVersionIsolation(t *testing.T) {
	pkgs := []ImagePackage{
		{Name: "foo", Version: "1.0-RC1", Ecosystem: "npm", Manager: "npm"},
		{Name: "foo", Version: "1.0-rc1", Ecosystem: "npm", Manager: "npm"},
	}
	t.Run("separate batches and attribution", func(t *testing.T) {
		osv := &recordingOSV{results: map[osvResultKey][]analyzer.Vulnerability{
			{name: "foo", version: "1.0-RC1", eco: "npm"}: {{ID: "CVE-2024-6001", Severity: models.SeverityHigh}},
			{name: "foo", version: "1.0-rc1", eco: "npm"}: {{ID: "CVE-2024-6002", Severity: models.SeverityHigh}},
		}}
		report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1"}, pkgs, nil, ScanOptions{
			OSV:   osv,
			IsKEV: func(string) bool { return false },
		})
		if err != nil {
			t.Fatalf("EvaluatePackages: %v", err)
		}
		if len(report.Vulnerabilities) != 2 {
			t.Fatalf("vulnerabilities = %+v", report.Vulnerabilities)
		}
		got := map[string]string{}
		for _, vuln := range report.Vulnerabilities {
			got[vuln.Version] = vuln.VulnID
		}
		if got["1.0-RC1"] != "CVE-2024-6001" || got["1.0-rc1"] != "CVE-2024-6002" {
			t.Fatalf("version attribution mismatch: %+v", got)
		}
		osv.mu.Lock()
		batches := append([][]models.PackageInfo(nil), osv.batches...)
		osv.mu.Unlock()
		if len(batches) != 2 {
			t.Fatalf("case-variant versions shared a batch: %d batches", len(batches))
		}
		seen := map[string]bool{}
		for _, batch := range batches {
			if len(batch) != 1 {
				t.Fatalf("expected single-package batch, got %+v", batch)
			}
			seen[batch[0].Version] = true
		}
		if !seen["1.0-RC1"] || !seen["1.0-rc1"] {
			t.Fatalf("batch versions mismatch: %+v", seen)
		}
	})
	t.Run("no case-insensitive version contamination", func(t *testing.T) {
		cases := []struct {
			mapKey      string
			wantVersion string
			wantID      string
		}{
			{mapKey: "foo@1.0-rc1", wantVersion: "1.0-rc1", wantID: "CVE-2024-6003"},
			{mapKey: "FOO@1.0-RC1", wantVersion: "1.0-RC1", wantID: "CVE-2024-6004"},
		}
		for _, tc := range cases {
			osv := &staticMapOSV{results: map[string][]analyzer.Vulnerability{
				tc.mapKey: {{ID: tc.wantID, Severity: models.SeverityHigh}},
			}}
			report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1"}, pkgs, nil, ScanOptions{
				OSV:   osv,
				IsKEV: func(string) bool { return false },
			})
			if err != nil {
				t.Fatalf("EvaluatePackages(%q): %v", tc.mapKey, err)
			}
			if len(report.Vulnerabilities) != 1 {
				t.Fatalf("map key %q produced %d findings, want 1: %+v", tc.mapKey, len(report.Vulnerabilities), report.Vulnerabilities)
			}
			vuln := report.Vulnerabilities[0]
			if vuln.Version != tc.wantVersion || vuln.VulnID != tc.wantID {
				t.Fatalf("map key %q attributed to version %q id %q", tc.mapKey, vuln.Version, vuln.VulnID)
			}
			osv.mu.Lock()
			batchCount := len(osv.batches)
			osv.mu.Unlock()
			if batchCount != 2 {
				t.Fatalf("map key %q used %d batches, want 2", tc.mapKey, batchCount)
			}
		}
	})
}

func TestEvaluatePackagesOfflineEnforcementAndCoverage(t *testing.T) {
	bundleJSON := `{
		"generated_at":"2026-01-01T00:00:00Z",
		"advisories":[{
			"id":"CVE-2024-2001",
			"aliases":["GHSA-offline-1"],
			"summary":"offline openssl issue",
			"severity":"high",
			"affected_packages":[{"name":"openssl","ecosystem":"Ubuntu","introduced":"0","fixed":"1.0.2"}],
			"fixed_versions":["1.0.2"]
		}],
		"kev_cves":{"CVE-2024-2001":"2024-01-01"},
		"epss_scores":{"CVE-2024-2001":{"score":0.42,"percentile":0.9}}
	}`
	bundle, err := analyzer.ParseOfflineBundle([]byte(bundleJSON))
	if err != nil {
		t.Fatalf("parse bundle: %v", err)
	}
	osv := &recordingOSV{failErr: errors.New("online OSV must not be called")}
	opts := ScanOptions{
		Offline:       true,
		OSV:           osv,
		OfflineBundle: bundle,
		IsKEV: func(cve string) bool {
			_, ok := bundle.LookupKEV(cve)
			return ok
		},
		EPSS: bundle.LookupEPSS,
	}
	pkgs := []ImagePackage{{Name: "openssl", Version: "1.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1"}, pkgs, nil, opts)
	if err != nil {
		t.Fatalf("offline EvaluatePackages: %v", err)
	}
	osv.mu.Lock()
	calls := osv.calls
	osv.mu.Unlock()
	if calls != 0 {
		t.Fatalf("offline mode called online OSV %d time(s)", calls)
	}
	if !report.Complete || report.Partial || len(report.Warnings) != 0 {
		t.Fatalf("expected complete offline report, complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
	}
	if len(report.Vulnerabilities) != 1 {
		t.Fatalf("vulnerabilities = %+v", report.Vulnerabilities)
	}
	vuln := report.Vulnerabilities[0]
	if vuln.VulnID != "CVE-2024-2001" || vuln.FixedVersion != "1.0.2" || !vuln.KEV || vuln.EPSSScore != 0.42 || vuln.EPSSPercentile != 0.9 {
		t.Fatalf("unexpected vuln: %+v", vuln)
	}
	if len(vuln.CVEIDs) != 1 || vuln.CVEIDs[0] != "CVE-2024-2001" || len(vuln.Aliases) != 1 || vuln.Aliases[0] != "GHSA-offline-1" {
		t.Fatalf("alias derivation mismatch: %+v", vuln)
	}

	coverageOSV := &recordingOSV{}
	coverageReport, err := EvaluatePackages(context.Background(), ImageMetadata{}, []ImagePackage{
		{Name: "musl", Version: "1.2.4", Ecosystem: "Alpine", Manager: "apk"},
	}, nil, ScanOptions{Offline: true, OSV: coverageOSV, OfflineBundle: bundle, IsKEV: opts.IsKEV})
	if err != nil {
		t.Fatalf("coverage EvaluatePackages: %v", err)
	}
	coverageOSV.mu.Lock()
	coverageCalls := coverageOSV.calls
	coverageOSV.mu.Unlock()
	if coverageCalls != 0 {
		t.Fatalf("offline coverage scan called online OSV %d time(s)", coverageCalls)
	}
	if coverageReport.Complete || !coverageReport.Partial {
		t.Fatalf("expected incomplete report for uncovered ecosystem")
	}
	foundCoverageWarning := false
	for _, warning := range coverageReport.Warnings {
		if strings.Contains(warning, "Alpine") && strings.Contains(strings.ToLower(warning), "coverage") {
			foundCoverageWarning = true
		}
	}
	if !foundCoverageWarning {
		t.Fatalf("expected coverage warning, got %v", coverageReport.Warnings)
	}

	offlineNoBundleOSV := &recordingOSV{}
	noBundleReport, err := EvaluatePackages(context.Background(), ImageMetadata{}, pkgs, nil, ScanOptions{
		Offline: true,
		OSV:     offlineNoBundleOSV,
		IsKEV:   func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("offline no bundle: %v", err)
	}
	offlineNoBundleOSV.mu.Lock()
	noBundleCalls := offlineNoBundleOSV.calls
	offlineNoBundleOSV.mu.Unlock()
	if noBundleCalls != 0 {
		t.Fatal("offline mode called online OSV without bundle")
	}
	if noBundleReport.Complete || !noBundleReport.Partial || len(noBundleReport.Warnings) == 0 {
		t.Fatalf("expected incomplete offline report without bundle: %+v", noBundleReport)
	}

	kevReport, err := EvaluatePackages(context.Background(), ImageMetadata{}, nil, nil, ScanOptions{Offline: false, OSV: &recordingOSV{}})
	if err != nil {
		t.Fatalf("kev coverage EvaluatePackages: %v", err)
	}
	if kevReport.Complete || !kevReport.Partial {
		t.Fatal("missing KEV callback must mark report incomplete")
	}
	foundKEV := false
	for _, warning := range kevReport.Warnings {
		if strings.Contains(strings.ToUpper(warning), "KEV") {
			foundKEV = true
		}
	}
	if !foundKEV {
		t.Fatalf("expected KEV warning, got %v", kevReport.Warnings)
	}
}

func TestEvaluatePackagesIncompleteCases(t *testing.T) {
	t.Run("unsupported ecosystem", func(t *testing.T) {
		report, err := EvaluatePackages(context.Background(), ImageMetadata{}, []ImagePackage{
			{Name: "vendorpkg", Version: "1.0", Ecosystem: models.EcosystemThirdParty, Manager: "dpkg"},
		}, nil, cleanScanOpts())
		if err != nil {
			t.Fatal(err)
		}
		if report.Complete || !report.Partial {
			t.Fatal("ThirdParty package must mark report incomplete")
		}
		if len(report.Packages) != 1 || report.Packages[0].Name != "vendorpkg" {
			t.Fatalf("packages changed: %+v", report.Packages)
		}
		found := false
		for _, warning := range report.Warnings {
			if strings.Contains(warning, "ThirdParty") {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected unsupported ecosystem warning, got %v", report.Warnings)
		}
	})

	t.Run("empty ecosystem", func(t *testing.T) {
		report, err := EvaluatePackages(context.Background(), ImageMetadata{}, []ImagePackage{{Name: "x", Version: "1"}}, nil, cleanScanOpts())
		if err != nil {
			t.Fatal(err)
		}
		if report.Complete || !report.Partial || len(report.Warnings) == 0 {
			t.Fatalf("empty ecosystem must mark incomplete: %+v", report)
		}
	})

	t.Run("osv error degrades honestly", func(t *testing.T) {
		osv := &recordingOSV{failErr: errors.New("boom")}
		report, err := EvaluatePackages(context.Background(), ImageMetadata{}, []ImagePackage{
			{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
		}, nil, ScanOptions{OSV: osv, IsKEV: func(string) bool { return false }})
		if err != nil {
			t.Fatalf("OSV error should not abort report: %v", err)
		}
		if report.Complete || !report.Partial {
			t.Fatal("OSV error must mark report incomplete")
		}
		found := false
		for _, warning := range report.Warnings {
			if strings.Contains(warning, "OSV") {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected OSV warning, got %v", report.Warnings)
		}
	})

	t.Run("finding and package caps", func(t *testing.T) {
		var results []analyzer.Vulnerability
		for i := 0; i < 5; i++ {
			results = append(results, analyzer.Vulnerability{ID: fmt.Sprintf("CVE-2024-30%02d", i), Severity: models.SeverityHigh})
		}
		osv := &recordingOSV{results: map[osvResultKey][]analyzer.Vulnerability{
			{name: "openssl", version: "1.0", eco: "Ubuntu"}: results,
		}}
		limits := DefaultExtractLimits()
		limits.MaxFindings = 2
		limits.MaxPackages = 1
		pkgs := []ImagePackage{
			{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
			{Name: "curl", Version: "8.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
		}
		report, err := EvaluatePackages(context.Background(), ImageMetadata{}, pkgs, nil, ScanOptions{OSV: osv, IsKEV: func(string) bool { return false }, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		if !report.Partial || report.Complete {
			t.Fatal("caps must mark report incomplete")
		}
		if len(report.Packages) != 1 || len(report.Vulnerabilities) != 2 {
			t.Fatalf("caps not enforced: packages=%d vulns=%d", len(report.Packages), len(report.Vulnerabilities))
		}
		if report.Summary.TotalVulns != 2 || report.Summary.High != 2 {
			t.Fatalf("summary mismatch: %+v", report.Summary)
		}
	})
}

func TestVEXMatchingAndSuppression(t *testing.T) {
	imageDigest := "sha256:" + strings.Repeat("b", 64)
	vexJSON := `{
		"@context":"https://openvex.dev/ns/v0.2.0",
		"statements":[
			{
				"vulnerability":{"name":"CVE-2024-4001"},
				"products":[{"@id":"pkg:npm/lodash@4.17.21"}],
				"status":"not_affected",
				"justification":"vulnerable_code_not_present"
			},
			{
				"vulnerability":{"name":"CVE-2024-4002"},
				"products":["pkg:deb/ubuntu/openssl@3.0.1"],
				"status":"fixed"
			},
			{
				"vulnerability":{"name":"CVE-2024-4003"},
				"products":[],
				"status":"not_affected",
				"justification":"empty_products_ignored"
			},
			{
				"vulnerability":{"name":"CVE-2024-4004"},
				"products":["pkg:oci/example/app@` + imageDigest + `"],
				"status":"not_affected"
			},
			{
				"vulnerability":{"name":"CVE-2024-4005"},
				"products":["pkg:oci/example/app@sha256:` + strings.Repeat("c", 64) + `"],
				"status":"not_affected"
			},
			{
				"vulnerability":{"name":"CVE-2024-4006"},
				"products":["pkg:golang/example.com/dep@v1.2.3"],
				"status":"not_affected"
			},
			{
				"vulnerability":{"name":"GHSA-alias-match"},
				"products":["pkg:oci/example/app@` + imageDigest + `"],
				"status":"affected"
			}
		]
	}`
	vex, err := ParseVEX([]byte(vexJSON))
	if err != nil {
		t.Fatalf("ParseVEX: %v", err)
	}
	osv := &recordingOSV{results: map[osvResultKey][]analyzer.Vulnerability{
		{name: "lodash", version: "4.17.21", eco: "npm"}:   {{ID: "CVE-2024-4001", Severity: models.SeverityHigh}},
		{name: "openssl", version: "3.0.1", eco: "Ubuntu"}: {{ID: "GHSA-fixed-ref", Aliases: []string{"CVE-2024-4002"}, Severity: models.SeverityCritical}},
		{name: "curl", version: "8.0.0", eco: "Ubuntu"}: {
			{ID: "CVE-2024-4003", Severity: models.SeverityMedium},
			{ID: "CVE-2024-4004", Severity: models.SeverityHigh},
			{ID: "CVE-2024-4005", Severity: models.SeverityLow},
			{ID: "CVE-2024-4007", Aliases: []string{"GHSA-alias-match"}, Severity: models.SeverityMedium},
		},
		{name: "example.com/dep", version: "v1.2.3", eco: "Go"}: {{ID: "CVE-2024-4006", Severity: models.SeverityMedium}},
	}}
	pkgs := []ImagePackage{
		{Name: "lodash", Version: "4.17.21", Ecosystem: "npm", Manager: "npm"},
		{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "example.com/dep", Version: "v1.2.3", Ecosystem: "Go", Manager: "gomod"},
	}
	report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1", Digest: imageDigest}, pkgs, nil, ScanOptions{
		OSV:   osv,
		IsKEV: func(string) bool { return false },
		VEX:   vex,
	})
	if err != nil {
		t.Fatalf("EvaluatePackages: %v", err)
	}
	gotIDs := map[string]bool{}
	for _, vuln := range report.Vulnerabilities {
		gotIDs[vuln.VulnID] = true
	}
	for _, shouldSuppress := range []string{"CVE-2024-4001", "GHSA-fixed-ref", "CVE-2024-4004", "CVE-2024-4006"} {
		if gotIDs[shouldSuppress] {
			t.Errorf("vulnerability %s should have been suppressed", shouldSuppress)
		}
	}
	for _, shouldRemain := range []string{"CVE-2024-4003", "CVE-2024-4005", "CVE-2024-4007"} {
		if !gotIDs[shouldRemain] {
			t.Errorf("vulnerability %s should remain, got %v", shouldRemain, gotIDs)
		}
	}
	if report.Summary.VEXSuppressed != 4 || len(report.VEXSuppressed) != 4 {
		t.Fatalf("suppressed count mismatch: summary=%d list=%+v", report.Summary.VEXSuppressed, report.VEXSuppressed)
	}
	if report.Summary.TotalVulns != 3 || report.Summary.Critical != 0 {
		t.Fatalf("summary should exclude suppressed findings: %+v", report.Summary)
	}
	suppressed := map[string]VEXSuppression{}
	for _, s := range report.VEXSuppressed {
		suppressed[s.VulnID] = s
	}
	if s := suppressed["CVE-2024-4001"]; s.Status != "not_affected" || s.Justification != "vulnerable_code_not_present" || s.Package != "lodash" || s.Version != "4.17.21" {
		t.Fatalf("unexpected suppression record: %+v", s)
	}
	if s := suppressed["GHSA-fixed-ref"]; s.Status != "fixed" {
		t.Fatalf("unexpected fixed suppression: %+v", s)
	}
}

func TestParseVEXBounds(t *testing.T) {
	if _, err := ParseVEX(nil); err == nil {
		t.Fatal("empty VEX should fail")
	}
	if _, err := ParseVEX([]byte(`{"statements":[`)); err == nil {
		t.Fatal("malformed VEX should fail")
	}
	if _, err := ParseVEX([]byte(strings.Repeat(" ", maxVEXBytes+1))); err == nil {
		t.Fatal("oversized VEX should fail")
	}
	deep := strings.Repeat("[", maxVEXDepth+1) + strings.Repeat("]", maxVEXDepth+1)
	if _, err := ParseVEX([]byte(deep)); err == nil {
		t.Fatal("deep VEX should fail")
	}
	var b strings.Builder
	b.WriteString(`{"statements":[`)
	for i := 0; i < maxVEXStatements+1; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"vulnerability":{"name":"CVE-1"},"products":[],"status":"not_affected"}`)
	}
	b.WriteString(`]}`)
	if _, err := ParseVEX([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "statement") {
		t.Fatalf("expected statement count error, got %v", err)
	}
	trailing := `{"statements":[]} {"extra":true}`
	if _, err := ParseVEX([]byte(trailing)); err == nil {
		t.Fatal("trailing JSON should fail")
	}
}

func TestParsersDpkgApkGoModPackageLockRequirementsMetadata(t *testing.T) {
	dpkg := []byte("Package: ubuntu-good\nStatus: install ok installed\nVersion: 1.0-1ubuntu1\nArchitecture: amd64\nOrigin: Ubuntu\n\n" +
		"Package: docker-thirdparty\nStatus: install ok installed\nVersion: 5:24.0.7-1~ubuntu.22.04~jammy\nArchitecture: amd64\nOrigin: Docker\nMaintainer: Docker <support@docker.com>\n\n" +
		"Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\nArchitecture: amd64\n\n" +
		"Package: deb-pkg\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\nArchitecture: amd64\nOrigin: Debian\n\n")
	pkgs := parseDpkgStatusFile(dpkg, "/var/lib/dpkg/status")
	if len(pkgs) != 3 {
		t.Fatalf("dpkg packages = %+v", pkgs)
	}
	if pkgs[0].Ecosystem != "Ubuntu" || pkgs[1].Ecosystem != models.EcosystemThirdParty || pkgs[1].Origin != "Docker" || pkgs[2].Ecosystem != "Debian" {
		t.Fatalf("dpkg ecosystem detection wrong: %+v", pkgs)
	}
	if pkgs[0].Manager != "dpkg" || pkgs[0].Arch != "amd64" || pkgs[0].Location != "/var/lib/dpkg/status" {
		t.Fatalf("dpkg fields wrong: %+v", pkgs[0])
	}

	apk := parseApkInstalled([]byte("P:busybox\nV:1.36.1-r5\nA:x86_64\no:busybox\n\nP:musl\nV:1.2.4-r2\nA:x86_64\n\n"), "/lib/apk/db/installed")
	if len(apk) != 2 || apk[0].Name != "busybox" || apk[0].Version != "1.36.1-r5" || apk[0].Ecosystem != "Alpine" || apk[0].Manager != "apk" || apk[1].Name != "musl" {
		t.Fatalf("apk parsing wrong: %+v", apk)
	}

	gomod := parseGoMod([]byte("module example.com/app\n\nrequire example.com/single v1.0.0\nrequire (\n\texample.com/block v2.3.4 // indirect\n\texample.com/other v0.0.1\n)\n"), "/app/go.mod")
	if len(gomod) != 3 {
		t.Fatalf("go.mod packages = %+v", gomod)
	}
	for _, pkg := range gomod {
		if pkg.Ecosystem != "Go" || pkg.Manager != "gomod" || pkg.Location != "/app/go.mod" {
			t.Fatalf("go.mod pkg fields wrong: %+v", pkg)
		}
	}
	if gomod[0].Name != "example.com/single" || gomod[1].Name != "example.com/block" || gomod[2].Name != "example.com/other" {
		t.Fatalf("go.mod names wrong: %+v", gomod)
	}

	lockV1 := parsePackageLock([]byte(`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}`), "/app/package-lock.json")
	if len(lockV1) != 2 || lockV1[0].Name != "a" || lockV1[1].Name != "b" || lockV1[0].Ecosystem != "npm" {
		t.Fatalf("package-lock v1 wrong: %+v", lockV1)
	}
	lockV3 := parsePackageLock([]byte(`{"lockfileVersion":3,"packages":{"":{"name":"root","version":"1.0"},"node_modules/x":{"version":"1.2.3"},"node_modules/@scope/y":{"version":"4.5.6"}}}`), "/app/package-lock.json")
	if len(lockV3) != 2 || lockV3[0].Name != "@scope/y" || lockV3[1].Name != "x" {
		t.Fatalf("package-lock v3 wrong: %+v", lockV3)
	}
	nested := `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{`
	for i := 0; i < 40; i++ {
		nested += fmt.Sprintf("\"d%d\":{\"version\":\"1.0.0\",\"dependencies\":{", i)
	}
	nested += `"deep":{"version":"9.9.9"}`
	for i := 0; i < 40; i++ {
		nested += `}}`
	}
	nested += `}}}}`
	deepPkgs := parsePackageLock([]byte(nested), "/app/package-lock.json")
	if _, deepPartial := parsePackageLockBudget([]byte(nested), "/app/package-lock.json", 100); !deepPartial {
		t.Fatal("package-lock recursion depth overflow must report partial")
	}
	foundShallow := false
	for _, pkg := range deepPkgs {
		if pkg.Name == "a" && pkg.Version == "1.0.0" {
			foundShallow = true
		}
		if pkg.Name == "deep" {
			t.Fatal("package-lock recursion past depth 32 should be ignored")
		}
	}
	if !foundShallow {
		t.Fatalf("shallow package-lock entries should survive deep nesting: %+v", deepPkgs)
	}

	reqs := parseRequirements([]byte("# comment\nrequests==2.31.0\nflask===2.3.0\npkg[extra]==1.0\nunpinned>=1.0\nnotpinned==1.*\nmarkers==1.2 ; python_version < '3.12'\n"), "/app/requirements.txt")
	if len(reqs) != 4 {
		t.Fatalf("requirements packages = %+v", reqs)
	}
	wantReq := map[string]string{"requests": "2.31.0", "flask": "2.3.0", "pkg": "1.0", "markers": "1.2"}
	for _, pkg := range reqs {
		if wantReq[pkg.Name] != pkg.Version || pkg.Ecosystem != "PyPI" || pkg.Manager != "pip" {
			t.Fatalf("requirement pkg wrong: %+v", pkg)
		}
	}

	meta := parseDistMetadata([]byte("Metadata-Version: 2.1\nName: MyPkg\nVersion: 1.2.3\n\nMore: info\n"), "/usr/lib/python3.11/site-packages/MyPkg-1.2.3.dist-info/METADATA")
	if len(meta) != 1 || meta[0].Name != "MyPkg" || meta[0].Version != "1.2.3" || meta[0].Ecosystem != "PyPI" {
		t.Fatalf("metadata parse wrong: %+v", meta)
	}
	if classifyPath("/usr/lib/python3.11/site-packages/MyPkg-1.2.3.dist-info/METADATA") != sourceDistMetadata {
		t.Fatal("dist-info path not classified")
	}
	if classifyPath("/usr/lib/python3.11/site-packages/MyPkg-1.2.3.egg-info/PKG-INFO") != sourceEggMetadata {
		t.Fatal("egg-info path not classified")
	}
	if classifyPath("/var/lib/dpkg/status.d/base") != sourceDpkgStatusD {
		t.Fatal("status.d path not classified")
	}
}

func TestPackageLockNestedLongNamesBoundedSortKeys(t *testing.T) {
	const depth = 12
	longName := strings.Repeat("A", 1024)
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < depth; i++ {
		key := fmt.Sprintf("d%d%s", i, longName)
		fmt.Fprintf(&b, "%q:{\"version\":\"1.0.%d\",\"dependencies\":{", key, i)
	}
	leafKey := "leaf" + longName
	fmt.Fprintf(&b, "%q:{\"version\":\"2.0.0\"}", leafKey)
	for i := 0; i < depth; i++ {
		b.WriteString("}}")
	}
	b.WriteString("}")
	st := &packageLockParseState{
		budget:   newPackageBudget(1000),
		location: "/app/package-lock.json",
		seen:     map[string]struct{}{},
	}
	dec := json.NewDecoder(strings.NewReader(b.String()))
	if err := st.parseDependenciesObject(dec, 1, ""); err != nil {
		t.Fatalf("parseDependenciesObject: %v", err)
	}
	if len(st.out) != depth+1 {
		t.Fatalf("entries = %d, want %d", len(st.out), depth+1)
	}
	for _, entry := range st.out {
		if len(entry.sortKey) > maxPackageLockSortKeyBytes {
			t.Fatalf("sort key length = %d, want <= %d", len(entry.sortKey), maxPackageLockSortKeyBytes)
		}
		if len(entry.pkg.Name) > maxPackageLockNameBytes {
			t.Fatalf("package name length = %d, want <= %d", len(entry.pkg.Name), maxPackageLockNameBytes)
		}
	}
}

func TestPrevalidateELFAndParseGoELF(t *testing.T) {
	if err := prevalidateELF(bytes.NewReader([]byte("not an elf file at all")), 21); err == nil {
		t.Fatal("non-ELF should fail prevalidation")
	}
	header := make([]byte, 64)
	copy(header, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	binary.LittleEndian.PutUint64(header[32:40], 64)
	binary.LittleEndian.PutUint16(header[54:56], 56)
	binary.LittleEndian.PutUint16(header[56:58], 257)
	if err := prevalidateELF(bytes.NewReader(header), int64(len(header))); err == nil {
		t.Fatal("excessive program header count should fail")
	}
	badSection := make([]byte, 64)
	copy(badSection, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	binary.LittleEndian.PutUint64(badSection[40:48], 64)
	binary.LittleEndian.PutUint16(badSection[58:60], 64)
	binary.LittleEndian.PutUint16(badSection[60:62], 1)
	binary.LittleEndian.PutUint16(badSection[62:64], 1)
	if err := prevalidateELF(bytes.NewReader(badSection), int64(len(badSection))); err == nil {
		t.Fatal("shstrndx out of bounds should fail")
	}

	bin := buildGoTestBinary(t)
	if err := prevalidateELF(bytes.NewReader(bin), int64(len(bin))); err != nil {
		t.Fatalf("real Go binary failed prevalidation: %v", err)
	}
	pkgs := parseGoELF(bin, "/usr/bin/goapp")
	foundDep := false
	for _, pkg := range pkgs {
		if pkg.Name == "example.com/dep" && pkg.Version == "v1.2.3" && pkg.Ecosystem == "Go" && pkg.Manager == "gobinary" {
			foundDep = true
		}
	}
	if !foundDep {
		t.Fatalf("buildinfo dependency missing: %+v", pkgs)
	}
}

var (
	goBinaryOnce sync.Once
	goBinaryData []byte
	goBinaryErr  error
)

func buildGoTestBinary(t *testing.T) []byte {
	t.Helper()
	goBinaryOnce.Do(func() {
		goBinaryData, goBinaryErr = compileGoTestBinary()
	})
	if goBinaryErr != nil {
		t.Fatalf("build Go test binary: %v", goBinaryErr)
	}
	return goBinaryData
}

func compileGoTestBinary() ([]byte, error) {
	dir, err := os.MkdirTemp("", "oci-go-binary-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	depDir := filepath.Join(dir, "dep")
	if err := os.MkdirAll(depDir, 0755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(depDir, "go.mod"), []byte("module example.com/dep\n\ngo 1.22\n"), 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(depDir, "dep.go"), []byte("package dep\n\nfunc Version() string { return \"v1.2.3\" }\n"), 0644); err != nil {
		return nil, err
	}
	appDir := filepath.Join(dir, "app")
	if err := os.MkdirAll(appDir, 0755); err != nil {
		return nil, err
	}
	appMod := "module example.com/app\n\ngo 1.22\n\nrequire example.com/dep v1.2.3\n\nreplace example.com/dep => ../dep\n"
	if err := os.WriteFile(filepath.Join(appDir, "go.mod"), []byte(appMod), 0644); err != nil {
		return nil, err
	}
	mainGo := "package main\n\nimport (\n\t\"fmt\"\n\t\"example.com/dep\"\n)\n\nfunc main() { fmt.Println(dep.Version()) }\n"
	if err := os.WriteFile(filepath.Join(appDir, "main.go"), []byte(mainGo), 0644); err != nil {
		return nil, err
	}
	outPath := filepath.Join(dir, "goapp")
	cmd := exec.Command("go", "build", "-o", outPath, ".")
	cmd.Dir = appDir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "GOSUMDB=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("go build: %v: %s", err, string(output))
	}
	return os.ReadFile(outPath)
}

func TestExtractionWhiteoutAndReplacementProvenance(t *testing.T) {
	goBin := buildGoTestBinary(t)
	dpkgV1 := []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\nOrigin: Debian\n\nPackage: curl\nStatus: install ok installed\nVersion: 8.0.0\nArchitecture: amd64\nOrigin: Debian\n\n")
	dpkgV2 := []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\nOrigin: Debian\n\n")
	layer0 := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")},
		{name: "var/lib/dpkg/status", body: dpkgV1},
		{name: "usr/bin/goapp", body: goBin},
		{name: "usr/bin/keepapp", body: goBin},
		{name: "opt/replaced/goapp", body: goBin},
		{name: "opt/opaque/go.mod", body: []byte("module example.com/opaque\n\nrequire example.com/opqpkg v1.0.0\n")},
		{name: "opt/explicit/go.mod", body: []byte("module example.com/explicit\n\nrequire example.com/explicitpkg v1.0.0\n")},
	})
	layer1 := buildTar(t, []tarEntry{
		{name: "var/lib/dpkg/status", body: dpkgV2},
		{name: "usr/bin/goapp", body: []byte("replaced by regular file")},
		{name: "opt/replaced/goapp", typeflag: tar.TypeSymlink, linkname: "/bin/sh"},
		{name: "opt/opaque/.wh..wh..opq"},
		{name: "opt/explicit/.wh.go.mod"},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layer0, layer1}, compress: true})
	dir := t.TempDir()
	writeOCILayout(t, dir, image)
	report, err := ScanLocalLayout(context.Background(), dir, cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanLocalLayout provenance: %v", err)
	}
	if !report.Complete || report.Partial {
		t.Fatalf("unexpected incomplete report: warnings=%v", report.Warnings)
	}
	active := map[string]ImagePackage{}
	for _, pkg := range report.Packages {
		active[pkg.Name+"|"+pkg.Location] = pkg
	}
	if pkg, ok := active["openssl|/var/lib/dpkg/status"]; !ok || pkg.LayerIndex != 1 || pkg.LayerDigest != image.layerDigests[1] {
		t.Fatalf("openssl should remain from updated DB with layer 1 provenance: %+v", report.Packages)
	}
	if _, ok := active["curl|/var/lib/dpkg/status"]; ok {
		t.Fatal("curl should have been removed by DB update")
	}
	if _, ok := active["example.com/dep|/usr/bin/keepapp"]; !ok {
		t.Fatalf("untouched Go binary packages missing: %+v", report.Packages)
	}
	if _, ok := active["example.com/dep|/usr/bin/goapp"]; ok {
		t.Fatal("overwritten Go binary packages still active")
	}
	if _, ok := active["example.com/dep|/opt/replaced/goapp"]; ok {
		t.Fatal("symlink-replaced Go binary packages still active")
	}
	if _, ok := active["example.com/opqpkg|/opt/opaque/go.mod"]; ok {
		t.Fatal("opaque whiteout did not remove packages")
	}
	if _, ok := active["example.com/explicitpkg|/opt/explicit/go.mod"]; ok {
		t.Fatal("explicit whiteout did not remove packages")
	}
	removedByKey := map[string]ImagePackage{}
	for _, pkg := range report.RemovedPackages {
		removedByKey[pkg.Name+"|"+pkg.Location] = pkg
	}
	checkRemoved := func(name, location, reason string, deleted bool, layerIndex int, layerDigest string) {
		t.Helper()
		pkg, ok := removedByKey[name+"|"+location]
		if !ok {
			t.Errorf("missing removed package %s at %s; removed=%v", name, location, packageNames(report.RemovedPackages))
			return
		}
		if pkg.RemovedReason != reason || pkg.DeletedByWhiteout != deleted || pkg.RemovedLayerIndex != layerIndex || pkg.RemovedLayerDigest != layerDigest {
			t.Errorf("removed %s fields = reason=%q deleted=%v layer=%d digest=%q; want reason=%q deleted=%v layer=%d digest=%q",
				name, pkg.RemovedReason, pkg.DeletedByWhiteout, pkg.RemovedLayerIndex, pkg.RemovedLayerDigest, reason, deleted, layerIndex, layerDigest)
		}
	}
	checkRemoved("curl", "/var/lib/dpkg/status", "db_update", false, 1, image.layerDigests[1])
	checkRemoved("example.com/dep", "/usr/bin/goapp", "overwritten", false, 1, image.layerDigests[1])
	checkRemoved("example.com/dep", "/opt/replaced/goapp", "replaced", false, 1, image.layerDigests[1])
	checkRemoved("example.com/opqpkg", "/opt/opaque/go.mod", "whiteout", true, 1, image.layerDigests[1])
	checkRemoved("example.com/explicitpkg", "/opt/explicit/go.mod", "whiteout", true, 1, image.layerDigests[1])
	if report.Summary.RemovedPackages != len(report.RemovedPackages) {
		t.Fatalf("summary removed mismatch: %+v", report.Summary)
	}
}

type sqliteTestValue struct {
	kind    byte
	text    string
	blob    []byte
	integer int64
}

func sqliteEncodeRecord(t *testing.T, vals []sqliteTestValue) []byte {
	t.Helper()
	var serials []byte
	var data []byte
	for _, val := range vals {
		switch val.kind {
		case 't':
			serial := uint64(13 + 2*len(val.text))
			serials = append(serials, encodeVarint(serial)...)
			data = append(data, []byte(val.text)...)
		case 'b':
			serial := uint64(12 + 2*len(val.blob))
			serials = append(serials, encodeVarint(serial)...)
			data = append(data, val.blob...)
		case 'i':
			serials = append(serials, encodeVarint(1)...)
			data = append(data, byte(int8(val.integer)))
		default:
			t.Fatalf("unknown sqlite value kind %q", val.kind)
		}
	}
	headerSize := len(serials) + 1
	for {
		headerBytes := encodeVarint(uint64(headerSize))
		total := len(headerBytes) + len(serials)
		if total == headerSize {
			out := append([]byte(nil), headerBytes...)
			out = append(out, serials...)
			out = append(out, data...)
			return out
		}
		headerSize = total
	}
}

func encodeVarint(v uint64) []byte {
	var tmp [10]byte
	if v <= 0x7f {
		return []byte{byte(v)}
	}
	var groups []byte
	for x := v; x > 0; x >>= 7 {
		groups = append([]byte{byte(x & 0x7f)}, groups...)
	}
	for i := 0; i < len(groups)-1; i++ {
		groups[i] |= 0x80
	}
	_ = tmp
	return groups
}

func buildSQLiteCell(payload []byte, rowid uint64) []byte {
	cell := append([]byte(nil), encodeVarint(uint64(len(payload)))...)
	cell = append(cell, encodeVarint(rowid)...)
	cell = append(cell, payload...)
	return cell
}

func buildSQLiteLeafPage(t *testing.T, pageSize int, headerOff int, cells [][]byte) []byte {
	t.Helper()
	page := make([]byte, pageSize)
	headerSize := 8
	cellPtrStart := headerOff + headerSize
	contentStart := pageSize
	ptr := cellPtrStart + 2*len(cells)
	if ptr > pageSize {
		t.Fatal("sqlite test page overflow")
	}
	pointers := make([]byte, 2*len(cells))
	for i, cell := range cells {
		contentStart -= len(cell)
		if contentStart < ptr {
			t.Fatal("sqlite test page does not fit cells")
		}
		copy(page[contentStart:], cell)
		binary.BigEndian.PutUint16(pointers[i*2:i*2+2], uint16(contentStart))
	}
	page[headerOff] = 0x0d
	binary.BigEndian.PutUint16(page[headerOff+3:headerOff+5], uint16(len(cells)))
	binary.BigEndian.PutUint16(page[headerOff+5:headerOff+7], uint16(contentStart))
	copy(page[cellPtrStart:], pointers)
	return page
}

func buildTestSQLiteDB(t *testing.T, headers ...[]byte) []byte {
	t.Helper()
	var cells [][]byte
	for i, hdr := range headers {
		payload := sqliteEncodeRecord(t, []sqliteTestValue{
			{kind: 'i', integer: int64(i + 1)},
			{kind: 'b', blob: hdr},
		})
		cells = append(cells, buildSQLiteCell(payload, uint64(i+1)))
	}
	return buildTestSQLiteDBWithSchemaCells(t, "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)", cells)
}

func buildTestSQLiteDBWithSchema(t *testing.T, schemaSQL string, headers ...[]byte) []byte {
	t.Helper()
	var cells [][]byte
	for i, hdr := range headers {
		payload := sqliteEncodeRecord(t, []sqliteTestValue{
			{kind: 'i', integer: int64(i + 1)},
			{kind: 'b', blob: hdr},
		})
		cells = append(cells, buildSQLiteCell(payload, uint64(i+1)))
	}
	return buildTestSQLiteDBWithSchemaCells(t, schemaSQL, cells)
}

func buildTestSQLiteDBWithCells(t *testing.T, cells [][]byte) []byte {
	t.Helper()
	return buildTestSQLiteDBWithSchemaCells(t, "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)", cells)
}

func buildTestSQLiteDBWithSchemaCells(t *testing.T, schemaSQL string, cells [][]byte) []byte {
	t.Helper()
	const pageSize = 4096
	db := make([]byte, pageSize*2)
	copy(db[:16], []byte("SQLite format 3\x00"))
	binary.BigEndian.PutUint16(db[16:18], pageSize)
	db[18] = 1
	db[19] = 1
	db[20] = 0
	db[21] = 64
	db[22] = 32
	db[23] = 32
	binary.BigEndian.PutUint32(db[28:32], 2)
	binary.BigEndian.PutUint32(db[40:44], 1)
	binary.BigEndian.PutUint32(db[44:48], 4)
	binary.BigEndian.PutUint32(db[56:60], 1)
	binary.BigEndian.PutUint32(db[92:96], 1)
	binary.BigEndian.PutUint32(db[96:100], 3040000)
	schemaPayload := sqliteEncodeRecord(t, []sqliteTestValue{
		{kind: 't', text: "table"},
		{kind: 't', text: "Packages"},
		{kind: 't', text: "Packages"},
		{kind: 'i', integer: 2},
		{kind: 't', text: schemaSQL},
	})
	page1 := buildSQLiteLeafPage(t, pageSize, 100, [][]byte{buildSQLiteCell(schemaPayload, 1)})
	copy(db[100:pageSize], page1[100:])
	page2 := buildSQLiteLeafPage(t, pageSize, 0, cells)
	copy(db[pageSize:2*pageSize], page2)
	return db
}

func buildRPMHeaderForTest(t *testing.T, name, version, release, epoch, arch string) []byte {
	t.Helper()
	type tagData struct {
		tag  uint32
		typ  uint32
		data []byte
	}
	tags := []tagData{
		{1000, 6, append([]byte(name), 0)},
		{1001, 6, append([]byte(version), 0)},
		{1002, 6, append([]byte(release), 0)},
		{1022, 6, append([]byte(arch), 0)},
	}
	if epoch != "" {
		var e uint32
		for _, c := range epoch {
			e = e*10 + uint32(c-'0')
		}
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, e)
		tags = append(tags, tagData{1003, 4, buf})
	}
	var store []byte
	index := make([]byte, 0, len(tags)*16)
	for _, tag := range tags {
		entry := make([]byte, 16)
		binary.BigEndian.PutUint32(entry[0:4], tag.tag)
		binary.BigEndian.PutUint32(entry[4:8], tag.typ)
		binary.BigEndian.PutUint32(entry[8:12], uint32(len(store)))
		binary.BigEndian.PutUint32(entry[12:16], 1)
		index = append(index, entry...)
		store = append(store, tag.data...)
	}
	out := make([]byte, 0, 16+len(index)+len(store))
	out = append(out, 0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0)
	nindex := make([]byte, 4)
	binary.BigEndian.PutUint32(nindex, uint32(len(tags)))
	out = append(out, nindex...)
	hsize := make([]byte, 4)
	binary.BigEndian.PutUint32(hsize, uint32(len(store)))
	out = append(out, hsize...)
	out = append(out, index...)
	out = append(out, store...)
	return out
}

func buildNDBForTest(t *testing.T, headers ...[]byte) []byte {
	t.Helper()
	const pageSize = 4096
	page := make([]byte, pageSize)
	for off := 32; off < pageSize; off += 16 {
		copy(page[off:off+4], []byte("Slot"))
	}
	copy(page[0:4], []byte("RpmP"))
	binary.LittleEndian.PutUint32(page[4:8], 0)
	binary.LittleEndian.PutUint32(page[8:12], 1)
	binary.LittleEndian.PutUint32(page[12:16], 1)
	binary.LittleEndian.PutUint32(page[16:20], uint32(len(headers)+1))
	blobArea := make([]byte, 0)
	blockOffset := uint32(pageSize / 16)
	for i, hdr := range headers {
		pkgIdx := uint32(i + 1)
		blobLen := uint32(len(hdr))
		blkCnt := (16 + blobLen + 12 + 15) / 16
		region := make([]byte, int(blkCnt)*16)
		copy(region[0:4], []byte("BlbS"))
		binary.LittleEndian.PutUint32(region[4:8], pkgIdx)
		binary.LittleEndian.PutUint32(region[8:12], 1)
		binary.LittleEndian.PutUint32(region[12:16], blobLen)
		copy(region[16:], hdr)
		adl := adler32.Checksum(region[:len(region)-12])
		binary.LittleEndian.PutUint32(region[len(region)-12:len(region)-8], adl)
		binary.LittleEndian.PutUint32(region[len(region)-8:len(region)-4], blobLen)
		copy(region[len(region)-4:], []byte("BlbE"))
		slot := page[32+i*16 : 32+(i+1)*16]
		copy(slot[0:4], []byte("Slot"))
		binary.LittleEndian.PutUint32(slot[4:8], pkgIdx)
		binary.LittleEndian.PutUint32(slot[8:12], blockOffset)
		binary.LittleEndian.PutUint32(slot[12:16], blkCnt)
		blockOffset += blkCnt
		blobArea = append(blobArea, region...)
	}
	return append(page, blobArea...)
}

func TestRPMParsersNDBSQLiteBDB(t *testing.T) {
	rpmHeader := buildRPMHeaderForTest(t, "openssl-libs", "3.0.7", "24.el9", "1", "x86_64")
	parsed, partial, warnings := parseRPMDatabase("/var/lib/rpm/Packages.db", buildNDBForTest(t, rpmHeader))
	if partial || len(warnings) != 0 {
		t.Fatalf("NDB parse partial=%v warnings=%v", partial, warnings)
	}
	if len(parsed) != 1 || parsed[0].Name != "openssl-libs" || parsed[0].Version != "1:3.0.7-24.el9" || parsed[0].Arch != "x86_64" || parsed[0].Ecosystem != "RPM" || parsed[0].Manager != "rpm" {
		t.Fatalf("NDB packages wrong: %+v", parsed)
	}

	sqliteDB := buildTestSQLiteDB(t, rpmHeader)
	parsed, partial, warnings = parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", sqliteDB)
	if partial || len(warnings) != 0 {
		t.Fatalf("SQLite parse partial=%v warnings=%v", partial, warnings)
	}
	if len(parsed) != 1 || parsed[0].Name != "openssl-libs" || parsed[0].Version != "1:3.0.7-24.el9" || parsed[0].Ecosystem != "RPM" {
		t.Fatalf("SQLite packages wrong: %+v", parsed)
	}

	walDB := append([]byte(nil), sqliteDB...)
	walDB[18] = 2
	walDB[19] = 2
	parsed, partial, warnings = parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", walDB)
	if !partial || len(parsed) != 0 || len(warnings) == 0 {
		t.Fatalf("WAL SQLite should degrade honestly: parsed=%v partial=%v warnings=%v", parsed, partial, warnings)
	}
	foundWAL := false
	for _, warning := range warnings {
		if strings.Contains(warning, "WAL") {
			foundWAL = true
		}
	}
	if !foundWAL {
		t.Fatalf("expected WAL warning, got %v", warnings)
	}

	corruptSQLite := append([]byte(nil), sqliteDB...)
	corruptSQLite[16] = 0
	corruptSQLite[17] = 7
	_, partial, warnings = parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", corruptSQLite)
	if !partial || len(warnings) == 0 {
		t.Fatalf("corrupt SQLite should degrade honestly: partial=%v warnings=%v", partial, warnings)
	}

	cycleDB := append([]byte(nil), sqliteDB...)
	// Turn page 2 into an interior table page whose left child is page 2 itself.
	binary.BigEndian.PutUint16(cycleDB[4096+3:4096+5], 1)
	binary.BigEndian.PutUint16(cycleDB[4096+5:4096+7], 4096-4)
	cycleDB[4096] = 0x05
	binary.BigEndian.PutUint16(cycleDB[4096+12:4096+14], 4092)
	binary.BigEndian.PutUint32(cycleDB[4096+4092:4096+4096], 2)
	_, partial, warnings = parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", cycleDB)
	if !partial || len(warnings) == 0 {
		t.Fatalf("cyclic SQLite page should degrade honestly: partial=%v warnings=%v", partial, warnings)
	}

	bdb := append([]byte{0x61, 0x15, 0x06, 0x00}, bytes.Repeat([]byte{0}, 64)...)
	parsed, partial, warnings = parseRPMDatabase("/var/lib/rpm/Packages", bdb)
	if !partial || len(parsed) != 0 || len(warnings) == 0 {
		t.Fatalf("BDB should degrade honestly: parsed=%v partial=%v warnings=%v", parsed, partial, warnings)
	}
	foundBDB := false
	for _, warning := range warnings {
		if strings.Contains(warning, "Berkeley") {
			foundBDB = true
		}
	}
	if !foundBDB {
		t.Fatalf("expected Berkeley DB warning, got %v", warnings)
	}
}

func TestLocalLayoutRPMAndPartialPropagation(t *testing.T) {
	rpmHeader := buildRPMHeaderForTest(t, "bash", "5.2.15", "2.el9", "", "x86_64")
	layer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=rhel\nVERSION_ID=9.3\n")},
		{name: "var/lib/rpm/Packages.db", body: buildNDBForTest(t, rpmHeader)},
		{name: "var/lib/rpm/Packages", body: append([]byte{0x61, 0x15, 0x06, 0x00}, make([]byte, 64)...)},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}})
	dir := t.TempDir()
	writeOCILayout(t, dir, image)
	report, err := ScanLocalLayout(context.Background(), dir, cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanLocalLayout RPM: %v", err)
	}
	if report.Complete || !report.Partial {
		t.Fatalf("BDB unsupported should mark report partial: complete=%v partial=%v", report.Complete, report.Partial)
	}
	foundRPM := false
	for _, pkg := range report.Packages {
		if pkg.Name == "bash" && pkg.Version == "5.2.15-2.el9" && pkg.Ecosystem == "Red Hat" && pkg.Manager == "rpm" {
			foundRPM = true
		}
	}
	if !foundRPM {
		t.Fatalf("RPM package missing: %+v", report.Packages)
	}
	foundWarn := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "Berkeley") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected Berkeley DB warning in report: %v", report.Warnings)
	}
}

func TestRPMDistroEcosystemAndVEXMatching(t *testing.T) {
	distroCases := map[string]string{
		"rhel":      "Red Hat",
		"redhat":    "Red Hat",
		"ubi":       "Red Hat",
		"fedora":    "Fedora",
		"centos":    "CentOS",
		"rocky":     "Rocky Linux",
		"almalinux": "AlmaLinux",
		"sles":      "SUSE",
		"opensuse":  "SUSE",
		"suse":      "SUSE",
		"amzn":      "Amazon Linux",
		"ol":        "Oracle Linux",
		"":          "RPM",
		"unknown":   "RPM",
	}
	for distro, want := range distroCases {
		if got := rpmEcosystemForDistro(distro); got != want {
			t.Errorf("rpmEcosystemForDistro(%q) = %q, want %q", distro, got, want)
		}
	}

	rpmHeader := buildRPMHeaderForTest(t, "openssl", "3.0.7", "1", "", "x86_64")
	fedoraLayer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=fedora\nVERSION_ID=40\n")},
		{name: "var/lib/rpm/Packages.db", body: buildNDBForTest(t, rpmHeader)},
	})
	fedoraImage := buildTestImage(t, testImageSpec{layers: [][]byte{fedoraLayer}})
	dir := t.TempDir()
	writeOCILayout(t, dir, fedoraImage)
	report, err := ScanLocalLayout(context.Background(), dir, cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanLocalLayout fedora: %v", err)
	}
	if len(report.Packages) != 1 || report.Packages[0].Ecosystem != "Fedora" {
		t.Fatalf("fedora RPM ecosystem wrong: %+v", report.Packages)
	}

	unknownLayer := buildTar(t, []tarEntry{
		{name: "var/lib/rpm/Packages.db", body: buildNDBForTest(t, rpmHeader)},
	})
	unknownImage := buildTestImage(t, testImageSpec{layers: [][]byte{unknownLayer}})
	dir = t.TempDir()
	writeOCILayout(t, dir, unknownImage)
	report, err = ScanLocalLayout(context.Background(), dir, cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanLocalLayout unknown distro: %v", err)
	}
	if len(report.Packages) != 1 || report.Packages[0].Ecosystem != "RPM" {
		t.Fatalf("unknown-distro RPM ecosystem wrong: %+v", report.Packages)
	}

	purlCases := []struct {
		product string
		pkg     ImagePackage
		want    bool
	}{
		{"pkg:rpm/debian/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat", Manager: "rpm"}, false},
		{"pkg:rpm/debian/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Debian", Manager: "rpm"}, false},
		{"pkg:rpm/ubuntu/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat", Manager: "rpm"}, false},
		{"pkg:rpm/ubuntu/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Ubuntu", Manager: "rpm"}, false},
		{"pkg:rpm/fedora/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Fedora", Manager: "rpm"}, true},
		{"pkg:rpm/fedora/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Fedora:40", Manager: "rpm"}, true},
		{"pkg:rpm/fedora/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat", Manager: "rpm"}, false},
		{"pkg:rpm/fedora/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "RPM", Manager: "rpm"}, false},
		{"pkg:rpm/redhat/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "RPM", Manager: "rpm"}, false},
		{"pkg:rpm/redhat/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat", Manager: "rpm"}, true},
	}
	for _, tc := range purlCases {
		if got := productMatchesPURL(tc.product, tc.pkg); got != tc.want {
			t.Errorf("productMatchesPURL(%q, %+v) = %v, want %v", tc.product, tc.pkg, got, tc.want)
		}
	}

	vexJSON := `{"statements":[
		{"vulnerability":{"name":"CVE-2024-4300"},"products":["pkg:rpm/fedora/openssl@1.1"],"status":"not_affected"}
	]}`
	vex, err := ParseVEX([]byte(vexJSON))
	if err != nil {
		t.Fatalf("ParseVEX: %v", err)
	}
	pkgs := []ImagePackage{
		{Name: "openssl", Version: "1.1", Ecosystem: "Fedora", Manager: "rpm"},
		{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat", Manager: "rpm"},
		{Name: "openssl", Version: "1.1", Ecosystem: "RPM", Manager: "rpm"},
	}
	osvResults := map[osvResultKey][]analyzer.Vulnerability{}
	for _, pkg := range pkgs {
		key := osvResultKey{name: pkg.Name, version: pkg.Version, eco: osvEcosystemName(pkg.Ecosystem)}
		osvResults[key] = []analyzer.Vulnerability{{ID: "CVE-2024-4300", Severity: models.SeverityHigh}}
	}
	report, err = EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1"}, pkgs, nil, ScanOptions{
		OSV:   &recordingOSV{results: osvResults},
		IsKEV: func(string) bool { return false },
		VEX:   vex,
	})
	if err != nil {
		t.Fatalf("EvaluatePackages VEX: %v", err)
	}
	if len(report.VEXSuppressed) != 1 || len(report.Vulnerabilities) != 1 {
		t.Fatalf("fedora RPM VEX suppression wrong: suppressed=%+v findings=%+v", report.VEXSuppressed, report.Vulnerabilities)
	}
	if report.Complete {
		t.Fatal("unknown-distro RPM package must mark report incomplete")
	}
	remaining := map[string]bool{}
	for _, vuln := range report.Vulnerabilities {
		remaining[vuln.Ecosystem] = true
	}
	if remaining["Fedora"] || !remaining["Red Hat"] || remaining["RPM"] {
		t.Fatalf("unexpected remaining ecosystems: %v", remaining)
	}
	if got := osvEcosystemName("Fedora"); got != "Fedora" {
		t.Fatalf("osvEcosystemName(Fedora) = %q", got)
	}
	if got := osvEcosystemName("SUSE"); got != "SUSE" {
		t.Fatalf("osvEcosystemName(SUSE) = %q", got)
	}
	if got := osvEcosystemName("Amazon Linux"); got != "Amazon Linux" {
		t.Fatalf("osvEcosystemName(Amazon Linux) = %q", got)
	}
	if got := osvEcosystemName("Oracle Linux"); got != "Oracle Linux" {
		t.Fatalf("osvEcosystemName(Oracle Linux) = %q", got)
	}
	if got := osvEcosystemName("Rocky Linux"); got != "Rocky Linux" {
		t.Fatalf("osvEcosystemName(Rocky Linux) = %q", got)
	}
	if got := osvEcosystemName("AlmaLinux"); got != "AlmaLinux" {
		t.Fatalf("osvEcosystemName(AlmaLinux) = %q", got)
	}
	if got := osvEcosystemName("CentOS"); got != "CentOS" {
		t.Fatalf("osvEcosystemName(CentOS) = %q", got)
	}
}

func TestExtractionResourceLimits(t *testing.T) {
	dpkg := []byte("Package: aaa\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\nOrigin: Debian\n\nPackage: bbb\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\nOrigin: Debian\n\nPackage: ccc\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\nOrigin: Debian\n\n")
	layer := buildTar(t, []tarEntry{{name: "var/lib/dpkg/status", body: dpkg}})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}})

	t.Run("max retained bytes partial", func(t *testing.T) {
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxRetainedBytes = 8
		opts := cleanScanOpts()
		opts.Limits = limits
		report, err := ScanLocalLayout(context.Background(), dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		if report.Complete || !report.Partial || !strings.Contains(strings.Join(report.Warnings, " "), "retained") {
			t.Fatalf("expected retained limit partial warning, complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
		}
		if len(report.Packages) != 3 {
			t.Fatalf("packages = %d, want 3", len(report.Packages))
		}
	})

	t.Run("max file bytes skips relevant file", func(t *testing.T) {
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxFileBytes = 8
		opts := cleanScanOpts()
		opts.Limits = limits
		report, err := ScanLocalLayout(context.Background(), dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		if report.Complete || !report.Partial || len(report.Packages) != 0 {
			t.Fatalf("expected skipped file partial report, complete=%v partial=%v pkgs=%d warnings=%v", report.Complete, report.Partial, len(report.Packages), report.Warnings)
		}
	})

	t.Run("max packages caps active packages", func(t *testing.T) {
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxPackages = 2
		opts := cleanScanOpts()
		opts.Limits = limits
		report, err := ScanLocalLayout(context.Background(), dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		if report.Complete || !report.Partial || len(report.Packages) != 2 {
			t.Fatalf("expected package cap partial report, complete=%v partial=%v pkgs=%d warnings=%v", report.Complete, report.Partial, len(report.Packages), report.Warnings)
		}
	})

	t.Run("max binaries caps inspection", func(t *testing.T) {
		goBin := buildGoTestBinary(t)
		layer := buildTar(t, []tarEntry{
			{name: "usr/bin/a", body: goBin},
			{name: "usr/bin/b", body: goBin},
		})
		image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}})
		dir := t.TempDir()
		writeOCILayout(t, dir, image)
		limits := DefaultExtractLimits()
		limits.MaxBinaries = 1
		opts := cleanScanOpts()
		opts.Limits = limits
		report, err := ScanLocalLayout(context.Background(), dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		if report.Complete || !report.Partial {
			t.Fatalf("expected binary cap partial report, complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
		}
		if len(report.Packages) == 0 {
			t.Fatal("expected first binary packages to be retained")
		}
		for _, pkg := range report.Packages {
			if pkg.Location == "/usr/bin/b" {
				t.Fatalf("second binary should have been skipped: %+v", pkg)
			}
		}
	})
}

func TestDockerHubNonDefaultPortCredentialIsolation(t *testing.T) {
	ref, err := ParseReference("docker.io:5000/org/app:latest")
	if err != nil {
		t.Fatalf("ParseReference: %v", err)
	}
	if ref.Registry != "docker.io:5000" || ref.Repository != "org/app" || ref.Tag != "latest" {
		t.Fatalf("unexpected reference: %+v", ref)
	}
	if got := registryEndpointHost(ref.Registry); got != "docker.io:5000" {
		t.Fatalf("non-default docker port endpoint = %q, want docker.io:5000", got)
	}
	if got := registryEndpointHost("docker.io"); got != "registry-1.docker.io" {
		t.Fatalf("default docker endpoint = %q, want registry-1.docker.io", got)
	}
	store := NewAuthStore()
	store.Set("docker.io", "hubuser", "hubpass", "")
	store.Set("docker.io:5000", "portuser", "portpass", "")
	store.Set("registry-1.docker.io:5000", "r1user", "r1pass", "")
	if u, p, _, ok := store.Lookup(ref.Registry); !ok || u != "portuser" || p != "portpass" {
		t.Fatalf("docker.io:5000 lookup = %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("registry-1.docker.io"); !ok || u != "hubuser" || p != "hubpass" {
		t.Fatalf("default docker lookup = %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("registry-1.docker.io:5000"); !ok || u != "r1user" || p != "r1pass" {
		t.Fatalf("registry-1.docker.io:5000 lookup = %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("docker.io:443"); !ok || u != "hubuser" || p != "hubpass" {
		t.Fatalf("docker.io:443 lookup = %q %q %v", u, p, ok)
	}
	if got := registryEndpointHost("registry-1.docker.io:5000"); got != "registry-1.docker.io:5000" {
		t.Fatalf("registry-1.docker.io:5000 endpoint = %q", got)
	}
}

func TestExtractionIndexAndTrackingBounds(t *testing.T) {
	t.Run("empty and oversized recognized files are not indexed", func(t *testing.T) {
		layer := buildTar(t, []tarEntry{
			{name: "app/package-lock.json", body: []byte(`{}`)},
			{name: "var/lib/dpkg/status", body: []byte("")},
		})
		state := newExtractState(DefaultExtractLimits())
		if _, err := state.processLayer(context.Background(), bytes.NewReader(layer), digestBytes(layer), int64(len(layer)), 0); err != nil {
			t.Fatalf("processLayer: %v", err)
		}
		if len(state.vfs) != 0 || len(state.tracked) != 0 || len(state.dirIndex) != 0 {
			t.Fatalf("empty recognized files were indexed: vfs=%d tracked=%d dirs=%d", len(state.vfs), len(state.tracked), len(state.dirIndex))
		}

		limits := DefaultExtractLimits()
		limits.MaxFileBytes = 4
		oversized := buildTar(t, []tarEntry{
			{name: "app/package-lock.json", body: []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`)},
			{name: "var/lib/dpkg/status", body: []byte("Package: a\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n")},
		})
		state = newExtractState(limits)
		if _, err := state.processLayer(context.Background(), bytes.NewReader(oversized), digestBytes(oversized), int64(len(oversized)), 0); err != nil {
			t.Fatalf("processLayer oversized: %v", err)
		}
		if len(state.vfs) != 0 || len(state.tracked) != 0 || len(state.dirIndex) != 0 || !state.partial {
			t.Fatalf("oversized recognized files were indexed: vfs=%d tracked=%d dirs=%d partial=%v", len(state.vfs), len(state.tracked), len(state.dirIndex), state.partial)
		}
	})

	t.Run("retention rejection omits vfs and directory index", func(t *testing.T) {
		lock := []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`)
		layer := buildTar(t, []tarEntry{{name: "app/package-lock.json", body: lock}})
		limits := DefaultExtractLimits()
		limits.MaxRetainedBytes = 1
		state := newExtractState(limits)
		if _, err := state.processLayer(context.Background(), bytes.NewReader(layer), digestBytes(layer), int64(len(layer)), 0); err != nil {
			t.Fatalf("processLayer: %v", err)
		}
		if len(state.vfs) != 0 || len(state.tracked) != 0 || len(state.dirIndex) != 0 {
			t.Fatalf("retention-rejected file was indexed: vfs=%d tracked=%d dirs=%d", len(state.vfs), len(state.tracked), len(state.dirIndex))
		}
		result := state.finalize(ImageMetadata{})
		if len(result.pkgs) != 1 || !result.partial || len(result.warnings) == 0 {
			t.Fatalf("unexpected retained-rejection result: pkgs=%+v partial=%v warnings=%v", result.pkgs, result.partial, result.warnings)
		}
	})

	t.Run("retention-rejected packages still obey whiteouts", func(t *testing.T) {
		lock := []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`)
		layer0 := buildTar(t, []tarEntry{{name: "app/package-lock.json", body: lock}})
		layer1 := buildTar(t, []tarEntry{{name: "app/.wh.package-lock.json"}})
		limits := DefaultExtractLimits()
		limits.MaxRetainedBytes = 1
		state := newExtractState(limits)
		if _, err := state.processLayer(context.Background(), bytes.NewReader(layer0), digestBytes(layer0), int64(len(layer0)), 0); err != nil {
			t.Fatalf("processLayer layer0: %v", err)
		}
		if len(state.sourcePackages) != 1 {
			t.Fatalf("expected retention-rejected package active before whiteout: %d", len(state.sourcePackages))
		}
		if _, err := state.processLayer(context.Background(), bytes.NewReader(layer1), digestBytes(layer1), int64(len(layer1)), 1); err != nil {
			t.Fatalf("processLayer layer1: %v", err)
		}
		result := state.finalize(ImageMetadata{})
		if len(result.pkgs) != 0 || len(result.removed) != 1 || !result.removed[0].DeletedByWhiteout {
			t.Fatalf("retention-rejected package survived whiteout: active=%+v removed=%+v", result.pkgs, result.removed)
		}
	})

	t.Run("aggregate tracked file cap", func(t *testing.T) {
		state := newExtractState(DefaultExtractLimits())
		digest := "sha256:" + strings.Repeat("a", 64)
		for i := 0; i < maxTrackedFiles+16; i++ {
			state.putVFS(stagedFile{path: fmt.Sprintf("/app/%05d", i), kind: sourceDpkgStatusD, size: 1}, 0, digest)
		}
		if len(state.tracked) != maxTrackedFiles || len(state.vfs) != maxTrackedFiles {
			t.Fatalf("tracked cap not enforced: tracked=%d vfs=%d", len(state.tracked), len(state.vfs))
		}
		if !state.partial || !strings.Contains(strings.Join(state.warnings, " "), "tracked file limit") {
			t.Fatalf("expected tracked cap warning and partial state: partial=%v warnings=%v", state.partial, state.warnings)
		}
	})

	t.Run("tracking caps reject package commits", func(t *testing.T) {
		goBin := buildGoTestBinary(t)
		lock := []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`)
		fillFileCap := func(state *extractState) {
			for i := 0; i < maxTrackedFiles; i++ {
				state.tracked[fmt.Sprintf("/filler/%05d", i)] = struct{}{}
			}
		}
		dirCap := func(state *extractState) {
			state.dirEntryCount = maxTrackedDirEntries
		}
		cases := []struct {
			name     string
			setup    func(*extractState)
			entries  []tarEntry
			wantWarn string
		}{
			{"file cap rejected lockfile packages", fillFileCap, []tarEntry{{name: "app/package-lock.json", body: lock}}, "tracked file limit"},
			{"file cap rejected go binary packages", fillFileCap, []tarEntry{{name: "usr/bin/goapp", body: goBin}}, "tracked file limit"},
			{"directory cap rejected lockfile packages", dirCap, []tarEntry{{name: "app/package-lock.json", body: lock}}, "directory index entry limit"},
			{"directory cap rejected go binary packages", dirCap, []tarEntry{{name: "usr/bin/goapp", body: goBin}}, "directory index entry limit"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				state := newExtractState(DefaultExtractLimits())
				tc.setup(state)
				layer := buildTar(t, tc.entries)
				if _, err := state.processLayer(context.Background(), bytes.NewReader(layer), digestBytes(layer), int64(len(layer)), 0); err != nil {
					t.Fatalf("processLayer: %v", err)
				}
				if len(state.sourcePackages) != 0 || len(state.vfs) != 0 {
					t.Fatalf("rejected packages were admitted: sourcePackages=%d vfs=%d", len(state.sourcePackages), len(state.vfs))
				}
				result := state.finalize(ImageMetadata{})
				if len(result.pkgs) != 0 || !result.partial || !strings.Contains(strings.Join(result.warnings, " "), tc.wantWarn) {
					t.Fatalf("tracking rejection result wrong: pkgs=%d partial=%v warnings=%v", len(result.pkgs), result.partial, result.warnings)
				}
			})
		}
	})

	t.Run("aggregate directory index cap", func(t *testing.T) {
		state := newExtractState(DefaultExtractLimits())
		digest := "sha256:" + strings.Repeat("b", 64)
		prefix := "/" + strings.Repeat("d/", 1200)
		for i := 0; i < 20; i++ {
			state.putVFS(stagedFile{path: fmt.Sprintf("%sfile%02d", prefix, i), kind: sourceDpkgStatusD, size: 1}, 0, digest)
		}
		if state.dirEntryCount > maxTrackedDirEntries {
			t.Fatalf("directory index cap exceeded: %d", state.dirEntryCount)
		}
		if len(state.tracked) == 0 || len(state.tracked) >= 20 {
			t.Fatalf("expected deep paths to be capped before all files: tracked=%d", len(state.tracked))
		}
		if len(state.vfs) != len(state.tracked) {
			t.Fatalf("vfs and tracked diverged: vfs=%d tracked=%d", len(state.vfs), len(state.tracked))
		}
		if !state.partial || !strings.Contains(strings.Join(state.warnings, " "), "directory index entry limit") {
			t.Fatalf("expected directory index warning and partial state: partial=%v warnings=%v", state.partial, state.warnings)
		}
	})
}

func TestCredentialAuthorityIsolationAndNormalization(t *testing.T) {
	store := NewAuthStore()
	store.Set("registry.example.com", "hostuser", "hostpass", "")
	if u, p, _, ok := store.Lookup("registry.example.com"); !ok || u != "hostuser" || p != "hostpass" {
		t.Fatalf("host lookup = %q %q %v", u, p, ok)
	}
	if _, _, _, ok := store.Lookup("registry.example.com:5000"); ok {
		t.Fatal("port-qualified registry must not fall back to host-only credentials")
	}
	store.Set("registry.example.com:5000", "portuser", "portpass", "")
	if u, p, _, ok := store.Lookup("registry.example.com:5000"); !ok || u != "portuser" || p != "portpass" {
		t.Fatalf("port lookup = %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("registry.example.com"); !ok || u != "hostuser" || p != "hostpass" {
		t.Fatalf("host lookup changed after port set = %q %q %v", u, p, ok)
	}
	store.Set("secure.example.com:443", "tlsuser", "tlspass", "")
	if u, p, _, ok := store.Lookup("secure.example.com"); !ok || u != "tlsuser" || p != "tlspass" {
		t.Fatalf(":443 normalization failed: %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("secure.example.com:443"); !ok || u != "tlsuser" || p != "tlspass" {
		t.Fatalf(":443 lookup failed: %q %q %v", u, p, ok)
	}
	store.Set("docker.io", "dockeruser", "dockerpass", "")
	if u, p, _, ok := store.Lookup("registry-1.docker.io"); !ok || u != "dockeruser" || p != "dockerpass" {
		t.Fatalf("docker hub alias lookup failed: %q %q %v", u, p, ok)
	}
	if _, _, _, ok := store.Lookup("registry-1.docker.io:5000"); ok {
		t.Fatal("docker hub alias must not apply to non-default port")
	}
	if _, _, _, ok := store.Lookup("docker.io:5000"); ok {
		t.Fatal("docker hub credentials must not match non-default port")
	}
	store.Set("registry-1.docker.io:5000", "portuser", "portpass", "")
	if u, p, _, ok := store.Lookup("registry-1.docker.io:5000"); !ok || u != "portuser" || p != "portpass" {
		t.Fatalf("port-qualified docker host lookup failed: %q %q %v", u, p, ok)
	}
	if u, p, _, ok := store.Lookup("docker.io"); !ok || u != "dockeruser" || p != "dockerpass" {
		t.Fatalf("docker hub canonical lookup changed: %q %q %v", u, p, ok)
	}

	layer := buildTar(t, []tarEntry{{name: "etc/os-release", body: []byte("ID=alpine\n")}})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}})
	var realmAuth atomic.Value
	var realmSeen atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/token":
			realmSeen.Store(true)
			realmAuth.Store(req.Header.Get("Authorization"))
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "anon-token"})
		case strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/manifests/"):
			if req.Header.Get("Authorization") != "Bearer anon-token" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+req.Host+`/token",service="registry"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", image.mediaType)
			w.Header().Set("Docker-Content-Digest", image.manifestDigest)
			_, _ = w.Write(image.manifest)
		case strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/blobs/"):
			if req.Header.Get("Authorization") != "Bearer anon-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
			if digest == image.configDigest {
				_, _ = w.Write(image.config)
				return
			}
			for i, d := range image.layerDigests {
				if digest == d {
					_, _ = w.Write(image.layers[i])
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	clientStore := NewAuthStore()
	clientStore.Set(serverURL.Hostname(), "leakuser", "leakpass", "")
	client, err := NewRegistryClient(ClientOptions{
		Auth:          clientStore,
		CACertPEM:     certPEM(t, server.Certificate()),
		AllowLoopback: true,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ScanImage(context.Background(), serverURL.Host+"/demo/app:1.0", cleanScanOpts()); err != nil {
		t.Fatalf("ScanImage: %v", err)
	}
	if !realmSeen.Load() {
		t.Fatal("token realm was not contacted")
	}
	if got, _ := realmAuth.Load().(string); got != "" {
		t.Fatalf("host-only credentials leaked to port-qualified registry: %q", got)
	}
}

func TestVEXPurlAndDigestStrictness(t *testing.T) {
	validDigest := "sha256:" + strings.Repeat("d", 64)
	if !productMatchesDigest("pkg:oci/example/app@"+validDigest, validDigest) {
		t.Fatal("valid OCI purl digest did not match")
	}
	if !productMatchesDigest(validDigest, strings.ToUpper(validDigest)) {
		t.Fatal("valid digest should normalize case")
	}
	if productMatchesDigest("pkg:npm/lodash@4.17.21", "4.17.21") {
		t.Fatal("non-digest string must not match product versions")
	}
	if productMatchesDigest("pkg:oci/app@latest", "latest") {
		t.Fatal("non-digest tag must not match arbitrary purl")
	}
	if productMatchesDigest("sha256:short", "sha256:short") {
		t.Fatal("short digest string must be rejected")
	}
	if productMatchesDigest("pkg:oci/app@sha256:"+strings.Repeat("z", 64), validDigest) {
		t.Fatal("non-hex digest tail must not match")
	}
	if productMatchesDigest("pkg:oci/app@latest?repository_url=@"+validDigest, validDigest) {
		t.Fatal("digest inside query qualifier must not match")
	}
	if productMatchesDigest("pkg:oci/app@latest#@"+validDigest, validDigest) {
		t.Fatal("digest inside fragment must not match")
	}
	if productMatchesDigest("pkg:oci/app?x=y@"+validDigest, validDigest) {
		t.Fatal("digest inside qualifier without version must not match")
	}
	if !productMatchesDigest("pkg:oci/app@"+validDigest+"?x=y", validDigest) {
		t.Fatal("valid digest with qualifier should match")
	}
	if productMatchesPURL("pkg:npm/foo@1.0.0?x=@2.0.0", ImagePackage{Name: "foo", Version: "2.0.0", Ecosystem: "npm"}) {
		t.Fatal("version inside qualifier must not match")
	}
	if !productMatchesPURL("pkg:npm/foo@1.0.0?x=@2.0.0", ImagePackage{Name: "foo", Version: "1.0.0", Ecosystem: "npm"}) {
		t.Fatal("valid version with qualifier should match")
	}
	purlCases := []struct {
		product string
		pkg     ImagePackage
		want    bool
	}{
		{"pkg:npm/%40acme/foo@1.0.0", ImagePackage{Name: "@acme/foo", Version: "1.0.0", Ecosystem: "npm"}, true},
		{"pkg:npm/@acme/foo@1.0.0", ImagePackage{Name: "@acme/foo", Version: "1.0.0", Ecosystem: "npm"}, true},
		{"pkg:npm/%40acme/foo@1.0.0", ImagePackage{Name: "foo", Version: "1.0.0", Ecosystem: "npm"}, false},
		{"pkg:npm/foo@1.0.0", ImagePackage{Name: "@acme/foo", Version: "1.0.0", Ecosystem: "npm"}, false},
		{"pkg:npm/%40acme/foo@1.0.0", ImagePackage{Name: "@other/foo", Version: "1.0.0", Ecosystem: "npm"}, false},
		{"pkg:golang/example.com/dep@v1.2.3", ImagePackage{Name: "example.com/dep", Version: "v1.2.3", Ecosystem: "Go"}, true},
		{"pkg:golang/dep@v1.2.3", ImagePackage{Name: "example.com/dep", Version: "v1.2.3", Ecosystem: "Go"}, false},
		{"pkg:deb/ubuntu/openssl@3.0.1", ImagePackage{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu"}, true},
		{"pkg:deb/ubuntu/curl@3.0.1", ImagePackage{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu"}, false},
		{"pkg:apk/alpine/busybox@1.36.1-r5", ImagePackage{Name: "busybox", Version: "1.36.1-r5", Ecosystem: "Alpine"}, true},
		{"pkg:rpm/redhat/bash@5.2.15", ImagePackage{Name: "bash", Version: "5.2.15", Ecosystem: "Red Hat"}, true},
		{"pkg:rpm/redhat/bash@5.2.15", ImagePackage{Name: "bash", Version: "5.2.15", Ecosystem: "Red Hat:9"}, true},
		{"pkg:rpm/ubi/bash@5.2.15", ImagePackage{Name: "bash", Version: "5.2.15", Ecosystem: "Red Hat"}, true},
		{"pkg:rpm/fedora/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat"}, false},
		{"pkg:rpm/fedora/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Fedora"}, true},
		{"pkg:rpm/centos/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "CentOS"}, true},
		{"pkg:rpm/centos/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat"}, false},
		{"pkg:rpm/rocky/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Rocky Linux"}, true},
		{"pkg:rpm/almalinux/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "AlmaLinux"}, true},
		{"pkg:rpm/suse/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "SUSE"}, true},
		{"pkg:rpm/amzn/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Amazon Linux"}, true},
		{"pkg:rpm/ol/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Oracle Linux"}, true},
		{"pkg:rpm/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat"}, false},
		{"pkg:pypi/requests@2.31.0", ImagePackage{Name: "requests", Version: "2.31.0", Ecosystem: "PyPI"}, true},
		{"pkg:pypi/requests@2.31.0", ImagePackage{Name: "requests-foo", Version: "2.31.0", Ecosystem: "PyPI"}, false},
	}
	for _, tc := range purlCases {
		if got := productMatchesPURL(tc.product, tc.pkg); got != tc.want {
			t.Errorf("productMatchesPURL(%q, %+v) = %v, want %v", tc.product, tc.pkg, got, tc.want)
		}
	}

	vexJSON := `{"statements":[
		{"vulnerability":{"name":"CVE-2024-4100"},"products":["pkg:npm/%40acme/foo@1.0.0"],"status":"not_affected"},
		{"vulnerability":{"name":"CVE-2024-4101"},"products":["pkg:npm/foo@1.0.0"],"status":"not_affected"},
		{"vulnerability":{"name":"CVE-2024-4102"},"products":["pkg:deb/ubuntu/bar@9.9.9"],"status":"not_affected"},
		{"vulnerability":{"name":"CVE-2024-4103"},"products":["pkg:npm/%40acme/baz@2.0.0"],"status":"not_affected"}
	]}`
	vex, err := ParseVEX([]byte(vexJSON))
	if err != nil {
		t.Fatalf("ParseVEX: %v", err)
	}
	osv := &recordingOSV{results: map[osvResultKey][]analyzer.Vulnerability{
		{name: "foo", version: "1.0.0", eco: "npm"}:       {{ID: "CVE-2024-4100", Severity: models.SeverityHigh}},
		{name: "@acme/foo", version: "1.0.0", eco: "npm"}: {{ID: "CVE-2024-4101", Severity: models.SeverityHigh}},
		{name: "openssl", version: "1.0", eco: "Ubuntu"}:  {{ID: "CVE-2024-4102", Severity: models.SeverityHigh}},
		{name: "@acme/baz", version: "2.0.0", eco: "npm"}: {{ID: "CVE-2024-4103", Severity: models.SeverityHigh}},
	}}
	pkgs := []ImagePackage{
		{Name: "foo", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"},
		{Name: "@acme/foo", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"},
		{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "@acme/baz", Version: "2.0.0", Ecosystem: "npm", Manager: "npm"},
	}
	report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1", Digest: "9.9.9"}, pkgs, nil, ScanOptions{
		OSV:   osv,
		IsKEV: func(string) bool { return false },
		VEX:   vex,
	})
	if err != nil {
		t.Fatalf("EvaluatePackages: %v", err)
	}
	gotIDs := map[string]bool{}
	for _, vuln := range report.Vulnerabilities {
		gotIDs[vuln.VulnID] = true
	}
	for _, shouldRemain := range []string{"CVE-2024-4100", "CVE-2024-4101", "CVE-2024-4102"} {
		if !gotIDs[shouldRemain] {
			t.Errorf("vulnerability %s was wrongly suppressed; got %v", shouldRemain, gotIDs)
		}
	}
	if gotIDs["CVE-2024-4103"] {
		t.Fatal("valid scoped npm suppression was dropped")
	}
	if len(report.VEXSuppressed) != 1 || report.VEXSuppressed[0].VulnID != "CVE-2024-4103" {
		t.Fatalf("unexpected suppressed list: %+v", report.VEXSuppressed)
	}
}

func TestVEXCrossDistroAndQualifierNonSuppression(t *testing.T) {
	imageDigest := "sha256:" + strings.Repeat("e", 64)
	vexJSON := `{"statements":[
		{"vulnerability":{"name":"CVE-2024-4200"},"products":["pkg:rpm/fedora/openssl@1.1"],"status":"not_affected"},
		{"vulnerability":{"name":"CVE-2024-4201"},"products":["pkg:rpm/redhat/openssl@1.1"],"status":"not_affected"},
		{"vulnerability":{"name":"CVE-2024-4202"},"products":["pkg:oci/example/app@latest?repository_url=@` + imageDigest + `"],"status":"not_affected"},
		{"vulnerability":{"name":"CVE-2024-4203"},"products":["pkg:oci/example/app@latest#@` + imageDigest + `"],"status":"not_affected"}
	]}`
	vex, err := ParseVEX([]byte(vexJSON))
	if err != nil {
		t.Fatalf("ParseVEX: %v", err)
	}
	osv := &recordingOSV{results: map[osvResultKey][]analyzer.Vulnerability{
		{name: "openssl", version: "1.1", eco: "Red Hat"}: {
			{ID: "CVE-2024-4200", Severity: models.SeverityHigh},
			{ID: "CVE-2024-4201", Severity: models.SeverityHigh},
		},
		{name: "curl", version: "8.0.0", eco: "Ubuntu"}: {
			{ID: "CVE-2024-4202", Severity: models.SeverityHigh},
			{ID: "CVE-2024-4203", Severity: models.SeverityHigh},
		},
	}}
	pkgs := []ImagePackage{
		{Name: "openssl", Version: "1.1", Ecosystem: "Red Hat", Manager: "rpm"},
		{Name: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1", Digest: imageDigest}, pkgs, nil, ScanOptions{
		OSV:   osv,
		IsKEV: func(string) bool { return false },
		VEX:   vex,
	})
	if err != nil {
		t.Fatalf("EvaluatePackages: %v", err)
	}
	gotIDs := map[string]bool{}
	for _, vuln := range report.Vulnerabilities {
		gotIDs[vuln.VulnID] = true
	}
	for _, shouldRemain := range []string{"CVE-2024-4200", "CVE-2024-4202", "CVE-2024-4203"} {
		if !gotIDs[shouldRemain] {
			t.Errorf("vulnerability %s was wrongly suppressed", shouldRemain)
		}
	}
	if gotIDs["CVE-2024-4201"] {
		t.Fatal("redhat purl should suppress Red Hat package")
	}
	if len(report.VEXSuppressed) != 1 || report.VEXSuppressed[0].VulnID != "CVE-2024-4201" {
		t.Fatalf("unexpected suppressed list: %+v", report.VEXSuppressed)
	}
}

type partialErrorOSV struct {
	id string
}

func (p partialErrorOSV) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	out := map[string][]analyzer.Vulnerability{}
	for _, pkg := range pkgs {
		out[pkg.Name+"@"+pkg.Version] = []analyzer.Vulnerability{{ID: p.id, Severity: models.SeverityHigh}}
	}
	return out, errors.New("partial OSV failure")
}

func TestEvaluatePackagesKeepsPartialOSVResultsOnError(t *testing.T) {
	report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1"}, []ImagePackage{
		{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}, nil, ScanOptions{
		OSV:   partialErrorOSV{id: "CVE-2024-5001"},
		IsKEV: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("OSV partial error should not abort report: %v", err)
	}
	if len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].VulnID != "CVE-2024-5001" {
		t.Fatalf("partial OSV finding discarded: %+v", report.Vulnerabilities)
	}
	if report.Complete || !report.Partial {
		t.Fatalf("partial OSV results must mark report incomplete: complete=%v partial=%v", report.Complete, report.Partial)
	}
	foundWarn := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "OSV") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected OSV warning, got %v", report.Warnings)
	}
}

func TestExtractionOrdinaryFilesOmitVFSAndHonorContext(t *testing.T) {
	entries := make([]tarEntry, 0, 1201)
	for i := 0; i < 1200; i++ {
		entries = append(entries, tarEntry{name: fmt.Sprintf("usr/share/data/%04d.txt", i), body: []byte("x")})
	}
	entries = append(entries, tarEntry{
		name: "var/lib/dpkg/status",
		body: []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\nOrigin: Debian\n\n"),
	})
	layer := buildTar(t, entries)
	state := newExtractState(DefaultExtractLimits())
	computed, err := state.processLayer(context.Background(), bytes.NewReader(layer), digestBytes(layer), int64(len(layer)), 0)
	if err != nil {
		t.Fatalf("processLayer: %v", err)
	}
	if computed != digestBytes(layer) {
		t.Fatalf("digest = %q, want %q", computed, digestBytes(layer))
	}
	if len(state.vfs) != 1 {
		t.Fatalf("expected only relevant paths in VFS, got %d entries", len(state.vfs))
	}
	if _, ok := state.vfs["/var/lib/dpkg/status"]; !ok {
		t.Fatalf("relevant db path missing from VFS: %v", state.vfs)
	}
	if len(state.tracked) != 1 {
		t.Fatalf("expected only relevant paths tracked, got %d", len(state.tracked))
	}
	if _, ok := state.tracked["/usr/share/data/0000.txt"]; ok {
		t.Fatal("ordinary file was inserted into tracked index")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	staged := &stagedLayer{files: []stagedFile{{path: "/var/lib/dpkg/status", kind: sourceDpkgStatus}}}
	if err := state.commitLayer(staged, 1, digestBytes(layer), ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("commitLayer with canceled context = %v, want context.Canceled", err)
	}
}

func TestParserBudgetsStopEarly(t *testing.T) {
	dpkg := []byte("Package: a\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\nPackage: b\nStatus: install ok installed\nVersion: 2.0\nArchitecture: amd64\n\n")
	pkgs, limited := parseDpkgStatusFileBudget(dpkg, "/var/lib/dpkg/status", 1)
	if len(pkgs) != 1 || pkgs[0].Name != "a" || !limited {
		t.Fatalf("dpkg budget = %+v limited=%v", pkgs, limited)
	}
	dpkgExact := []byte("Package: a\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n")
	pkgs, limited = parseDpkgStatusFileBudget(dpkgExact, "/var/lib/dpkg/status", 1)
	if len(pkgs) != 1 || limited {
		t.Fatalf("dpkg exact budget = %+v limited=%v", pkgs, limited)
	}

	apk := []byte("P:a\nV:1.0\nA:x86_64\n\nP:b\nV:2.0\nA:x86_64\n\n")
	apkPkgs, limited := parseApkInstalledBudget(apk, "/lib/apk/db/installed", 1)
	if len(apkPkgs) != 1 || apkPkgs[0].Name != "a" || !limited {
		t.Fatalf("apk budget = %+v limited=%v", apkPkgs, limited)
	}

	gomod := []byte("module example.com/app\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n)\n")
	modPkgs, limited := parseGoModBudget(gomod, "/app/go.mod", 1)
	if len(modPkgs) != 1 || modPkgs[0].Name != "example.com/a" || !limited {
		t.Fatalf("gomod budget = %+v limited=%v", modPkgs, limited)
	}
	gomodExact := []byte("module example.com/app\nrequire (\n\texample.com/a v1.0.0\n)\n")
	modPkgs, limited = parseGoModBudget(gomodExact, "/app/go.mod", 1)
	if len(modPkgs) != 1 || limited {
		t.Fatalf("gomod exact budget = %+v limited=%v", modPkgs, limited)
	}

	reqs := []byte("a==1.0.0\nb==2.0.0\n")
	reqPkgs, limited := parseRequirementsBudget(reqs, "/app/requirements.txt", 1)
	if len(reqPkgs) != 1 || reqPkgs[0].Name != "a" || !limited {
		t.Fatalf("requirements budget = %+v limited=%v", reqPkgs, limited)
	}

	lock := []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"2.0.0"}}}`)
	lockPkgs, limited := parsePackageLockBudget(lock, "/app/package-lock.json", 1)
	if len(lockPkgs) != 1 || lockPkgs[0].Name != "a" || !limited {
		t.Fatalf("package-lock budget = %+v limited=%v", lockPkgs, limited)
	}
	lockExact := []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://registry.example/a.tgz"}}}`)
	lockPkgs, limited = parsePackageLockBudget(lockExact, "/app/package-lock.json", 1)
	if len(lockPkgs) != 1 || lockPkgs[0].Name != "a" || limited {
		t.Fatalf("package-lock exact budget = %+v limited=%v", lockPkgs, limited)
	}
	lockV1Budget := []byte(`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"c":{"version":"3.0.0"}}}`)
	v1BudgetPkgs, v1Limited := parsePackageLockBudget(lockV1Budget, "/app/package-lock.json", 1)
	if len(v1BudgetPkgs) != 1 || v1BudgetPkgs[0].Name != "a" || !v1Limited {
		t.Fatalf("package-lock v1 budget = %+v limited=%v", v1BudgetPkgs, v1Limited)
	}
	malformedLock := []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}`)
	if _, malformedPartial := parsePackageLockBudget(malformedLock, "/app/package-lock.json", 5); !malformedPartial {
		t.Fatal("malformed package-lock must report partial")
	}
	state := newExtractState(DefaultExtractLimits())
	badLayer := buildTar(t, []tarEntry{{name: "app/package-lock.json", body: malformedLock}})
	if _, err := state.processLayer(context.Background(), bytes.NewReader(badLayer), digestBytes(badLayer), int64(len(badLayer)), 0); err != nil {
		t.Fatalf("processLayer malformed lock: %v", err)
	}
	result := state.finalize(ImageMetadata{})
	if !result.partial || len(result.warnings) == 0 {
		t.Fatalf("malformed package-lock did not mark extraction partial: partial=%v warnings=%v", result.partial, result.warnings)
	}

	meta := []byte("Name: pkg\nVersion: 1.0\n\n")
	metaPkgs, limited := parseDistMetadataBudget(meta, "/usr/lib/python3/dist-packages/pkg-1.0.dist-info/METADATA", 0)
	if len(metaPkgs) != 0 || !limited {
		t.Fatalf("dist metadata budget = %+v limited=%v", metaPkgs, limited)
	}

	rpmA := buildRPMHeaderForTest(t, "a", "1.0", "1", "", "x86_64")
	rpmB := buildRPMHeaderForTest(t, "b", "2.0", "1", "", "x86_64")
	rpmPkgs, rpmPartial, rpmWarnings := parseRPMDatabaseBudget("/var/lib/rpm/Packages.db", buildNDBForTest(t, rpmA, rpmB), 1)
	if len(rpmPkgs) != 1 || !rpmPartial || len(rpmWarnings) == 0 {
		t.Fatalf("rpm budget = %+v partial=%v warnings=%v", rpmPkgs, rpmPartial, rpmWarnings)
	}
}

func TestPrevalidateELFRejectsUnsafeSections(t *testing.T) {
	build := func(shFlags, shOffset, shSize uint64, extra int) []byte {
		out := make([]byte, 192+extra)
		copy(out[:4], []byte{0x7f, 'E', 'L', 'F'})
		out[4] = 2
		out[5] = 1
		binary.LittleEndian.PutUint64(out[40:48], 128)
		binary.LittleEndian.PutUint16(out[58:60], 64)
		binary.LittleEndian.PutUint16(out[60:62], 1)
		binary.LittleEndian.PutUint16(out[62:64], 0)
		sh := out[128:192]
		binary.LittleEndian.PutUint32(sh[4:8], 1)
		binary.LittleEndian.PutUint64(sh[8:16], shFlags)
		binary.LittleEndian.PutUint64(sh[24:32], shOffset)
		binary.LittleEndian.PutUint64(sh[32:40], shSize)
		return out
	}
	outOfBounds := build(0, 192, 1, 0)
	if err := prevalidateELF(bytes.NewReader(outOfBounds), int64(len(outOfBounds))); err == nil {
		t.Fatal("out-of-bounds section should fail prevalidation")
	}
	if pkgs := parseGoELF(outOfBounds, "/usr/bin/bad"); len(pkgs) != 0 {
		t.Fatalf("out-of-bounds ELF yielded packages: %+v", pkgs)
	}
	compressedTruncated := build(0x800, 192, 8, 8)
	if err := prevalidateELF(bytes.NewReader(compressedTruncated), int64(len(compressedTruncated))); err == nil {
		t.Fatal("truncated compressed section header should fail prevalidation")
	}
	compressedOversized := build(0x800, 192, 24, 24)
	binary.LittleEndian.PutUint32(compressedOversized[192:196], 1)
	binary.LittleEndian.PutUint64(compressedOversized[200:208], 1<<40)
	if err := prevalidateELF(bytes.NewReader(compressedOversized), int64(len(compressedOversized))); err == nil {
		t.Fatal("oversized compressed section should fail prevalidation")
	}
	compressedValid := build(0x800, 192, 24, 24)
	binary.LittleEndian.PutUint32(compressedValid[192:196], 1)
	binary.LittleEndian.PutUint64(compressedValid[200:208], 1024)
	if err := prevalidateELF(bytes.NewReader(compressedValid), int64(len(compressedValid))); err != nil {
		t.Fatalf("valid compressed section rejected: %v", err)
	}
}

func TestRPMSQLiteStrictBoundsAndWarnings(t *testing.T) {
	overColumns := make([]byte, 1+maxSQLiteColumns+1)
	overColumns[0] = byte(len(overColumns))
	for i := 1; i < len(overColumns); i++ {
		overColumns[i] = 8
	}
	if _, err := parseSQLiteRecord(overColumns); err == nil || !strings.Contains(err.Error(), "column") {
		t.Fatalf("excessive column count error = %v", err)
	}

	validHeader := buildRPMHeaderForTest(t, "openssl", "3.0.7", "1", "", "x86_64")
	if _, ok := parseRPMHeader(validHeader); !ok {
		t.Fatal("valid RPM header rejected")
	}
	unterminated := append([]byte(nil), validHeader...)
	unterminated[len(unterminated)-1] = 'x'
	if _, ok := parseRPMHeader(unterminated); ok {
		t.Fatal("unterminated RPM string tag accepted")
	}
	badExtent := append([]byte(nil), validHeader...)
	binary.BigEndian.PutUint32(badExtent[8+12:8+16], 1<<20)
	if _, ok := parseRPMHeader(badExtent); ok {
		t.Fatal("out-of-bounds RPM field extent accepted")
	}

	corruptDB := buildTestSQLiteDBWithCells(t, [][]byte{buildSQLiteCell([]byte{0x00}, 1)})
	parsed, partial, warnings := parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", corruptDB)
	if !partial || len(warnings) == 0 || len(parsed) != 0 {
		t.Fatalf("corrupt row should warn and be partial: parsed=%v partial=%v warnings=%v", parsed, partial, warnings)
	}
	badHeaderDB := buildTestSQLiteDB(t, []byte("not-a-header"))
	_, partial, warnings = parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", badHeaderDB)
	if !partial || len(warnings) == 0 {
		t.Fatalf("malformed header row should warn and be partial: partial=%v warnings=%v", partial, warnings)
	}

	const pageSize = 512
	totalPages := maxVisitedPages + 8
	data := make([]byte, totalPages*pageSize)
	for p := 1; p <= totalPages; p++ {
		off := (p - 1) * pageSize
		next := uint32(p + 1)
		if p == totalPages {
			next = 0
		}
		binary.BigEndian.PutUint32(data[off:off+4], next)
	}
	r := &sqliteReader{
		data:       data,
		pageSize:   pageSize,
		usableSize: pageSize,
		maxPage:    uint32(totalPages),
		visited:    map[uint32]struct{}{},
	}
	payloadSize := uint64(5000*(pageSize-4) + 100)
	if payloadSize > maxSQLiteRecordBytes {
		t.Fatal("test overflow payload exceeds record cap")
	}
	page := make([]byte, pageSize)
	cellPtr := 8
	header := encodeVarint(payloadSize)
	copy(page[cellPtr:], header)
	cellPtr += len(header)
	page[cellPtr] = 1
	cellPtr++
	maxLocal := r.usableSize - 35
	minLocal := ((r.usableSize - 12) * 32 / 255) - 23
	local := int(payloadSize)
	if local > maxLocal {
		k := minLocal + int((payloadSize-uint64(minLocal))%uint64(r.usableSize-4))
		if k <= maxLocal {
			local = k
		} else {
			local = minLocal
		}
	}
	binary.BigEndian.PutUint32(page[cellPtr+local:cellPtr+local+4], 1)
	if _, err := r.readTableCell(page, 8); !errors.Is(err, errSQLiteOverflowLimit) {
		t.Fatalf("overflow budget error = %v, want overflow limit", err)
	}
}

func TestRPMSQLiteOverflowChainAndSchemaColumnCaps(t *testing.T) {
	buildOverflowCell := func(chunks int) (*sqliteReader, []byte) {
		t.Helper()
		const pageSize = 512
		totalPages := chunks
		data := make([]byte, totalPages*pageSize)
		for p := 1; p <= totalPages; p++ {
			off := (p - 1) * pageSize
			next := uint32(p + 1)
			if p == totalPages {
				next = 0
			}
			binary.BigEndian.PutUint32(data[off:off+4], next)
		}
		r := &sqliteReader{
			data:       data,
			pageSize:   pageSize,
			usableSize: pageSize,
			maxPage:    uint32(totalPages),
			visited:    map[uint32]struct{}{},
		}
		payloadSize := uint64(39 + chunks*(pageSize-4))
		page := make([]byte, pageSize)
		cellPtr := 8
		header := encodeVarint(payloadSize)
		copy(page[cellPtr:], header)
		cellPtr += len(header)
		page[cellPtr] = 1
		cellPtr++
		maxLocal := r.usableSize - 35
		minLocal := ((r.usableSize - 12) * 32 / 255) - 23
		local := int(payloadSize)
		if local > maxLocal {
			k := minLocal + int((payloadSize-uint64(minLocal))%uint64(r.usableSize-4))
			if k <= maxLocal {
				local = k
			} else {
				local = minLocal
			}
		}
		binary.BigEndian.PutUint32(page[cellPtr+local:cellPtr+local+4], 1)
		return r, page
	}

	r, page := buildOverflowCell(maxSQLiteOverflowPages)
	payload, err := r.readTableCell(page, 8)
	if err != nil {
		t.Fatalf("overflow chain at limit rejected: %v", err)
	}
	wantLen := 39 + maxSQLiteOverflowPages*(512-4)
	if len(payload) != wantLen {
		t.Fatalf("overflow payload length = %d, want %d", len(payload), wantLen)
	}
	r, page = buildOverflowCell(maxSQLiteOverflowPages + 1)
	if _, err := r.readTableCell(page, 8); !errors.Is(err, errSQLiteOverflowLimit) {
		t.Fatalf("overflow chain beyond limit error = %v, want overflow limit", err)
	}

	makeSchema := func(cols, blobAt int) string {
		parts := make([]string, cols)
		for i := range parts {
			if i == blobAt {
				parts[i] = "blob BLOB"
			} else {
				parts[i] = fmt.Sprintf("c%d TEXT", i)
			}
		}
		return "CREATE TABLE Packages (" + strings.Join(parts, ", ") + ")"
	}
	if got, err := findSQLiteBlobColumn(makeSchema(maxSQLiteColumns, maxSQLiteColumns-1)); err != nil || got != maxSQLiteColumns-1 {
		t.Fatalf("schema at column limit blob index = %d err=%v, want %d", got, err, maxSQLiteColumns-1)
	}
	if _, err := findSQLiteBlobColumn(makeSchema(maxSQLiteColumns+1, 0)); !errors.Is(err, errSQLiteSchemaLimit) {
		t.Fatalf("over-column schema error = %v, want errSQLiteSchemaLimit", err)
	}
	if _, err := findSQLiteBlobColumn(makeSchema(maxSQLiteColumns+1, maxSQLiteColumns)); !errors.Is(err, errSQLiteSchemaLimit) {
		t.Fatalf("over-column schema trailing blob error = %v, want errSQLiteSchemaLimit", err)
	}
	if got, err := findSQLiteBlobColumn("CREATE TABLE Packages (a DECIMAL(10,2), blob BLOB)"); err != nil || got != 1 {
		t.Fatalf("nested type comma blob index = %d err=%v, want 1", got, err)
	}
	if _, err := findSQLiteBlobColumn("CREATE TABLE Packages"); !errors.Is(err, errSQLiteSchemaMalformed) {
		t.Fatalf("malformed schema error = %v, want errSQLiteSchemaMalformed", err)
	}
	overSchema := makeSchema(maxSQLiteColumns+1, maxSQLiteColumns-1)
	rpmHeader := buildRPMHeaderForTest(t, "openssl", "3.0.7", "1", "", "x86_64")
	overDB := buildTestSQLiteDBWithSchema(t, overSchema, rpmHeader)
	_, partial, warnings := parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", overDB)
	if !partial || len(warnings) == 0 {
		t.Fatalf("over-column SQLite schema should be partial with warning: partial=%v warnings=%v", partial, warnings)
	}
	foundOverWarning := false
	for _, warning := range warnings {
		if strings.Contains(warning, "schema") && strings.Contains(warning, "column") {
			foundOverWarning = true
		}
	}
	if !foundOverWarning {
		t.Fatalf("expected schema column limit warning, got %v", warnings)
	}
	badSchemaDB := buildTestSQLiteDBWithSchema(t, "CREATE TABLE Packages", rpmHeader)
	_, partial, warnings = parseRPMDatabase("/var/lib/rpm/rpmdb.sqlite", badSchemaDB)
	if !partial || len(warnings) == 0 {
		t.Fatalf("malformed SQLite schema should be partial with warning: partial=%v warnings=%v", partial, warnings)
	}
}

func TestPlatformSelectionValidation(t *testing.T) {
	layer := buildTar(t, []tarEntry{{name: "etc/os-release", body: []byte("ID=alpine\n")}})
	image := buildTestImage(t, testImageSpec{
		config: map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{}},
		layers: [][]byte{layer},
	})
	dir := t.TempDir()
	writeOCILayout(t, dir, image)
	indexPath := filepath.Join(dir, "index.json")
	rawIndex, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	var idx struct {
		SchemaVersion int              `json:"schemaVersion"`
		Manifests     []map[string]any `json:"manifests"`
	}
	if err := json.Unmarshal(rawIndex, &idx); err != nil {
		t.Fatal(err)
	}
	idx.Manifests[0]["platform"] = map[string]any{"architecture": "arm64", "os": "linux"}
	updated, _ := json.Marshal(idx)
	if err := os.WriteFile(indexPath, updated, 0644); err != nil {
		t.Fatal(err)
	}
	opts := cleanScanOpts()
	opts.Platform = "linux/arm64"
	if _, err := ScanLocalLayout(context.Background(), dir, opts); err == nil || !strings.Contains(err.Error(), "platform") {
		t.Fatalf("single manifest platform mismatch error = %v", err)
	}
	idx.Manifests[0]["platform"] = map[string]any{"architecture": "amd64", "os": "linux"}
	updated, _ = json.Marshal(idx)
	if err := os.WriteFile(indexPath, updated, 0644); err != nil {
		t.Fatal(err)
	}
	opts.Platform = "linux/amd64"
	if _, err := ScanLocalLayout(context.Background(), dir, opts); err != nil {
		t.Fatalf("matching single manifest platform rejected: %v", err)
	}

	amdLayer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=alpine\n")},
		{name: "lib/apk/db/installed", body: []byte("P:amd-pkg\nV:1.0\nA:x86_64\n\n")},
	})
	armLayer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=alpine\n")},
		{name: "lib/apk/db/installed", body: []byte("P:arm-pkg\nV:2.0\nA:aarch64\n\n")},
	})
	makeConfig := func(arch, variant string) (string, []byte) {
		cfg := map[string]any{"architecture": arch, "os": "linux", "config": map[string]any{}}
		if variant != "" {
			cfg["variant"] = variant
		}
		data, _ := json.Marshal(cfg)
		return strings.TrimPrefix(digestBytes(data), "sha256:") + ".json", data
	}
	amdCfgName, amdCfg := makeConfig("amd64", "")
	armCfgName, armCfg := makeConfig("arm64", "v8")
	manifestBytes, _ := json.Marshal([]map[string]any{
		{"Config": amdCfgName, "RepoTags": []string{"repo/amd:1.0"}, "Layers": []string{"amd/layer.tar"}},
		{"Config": armCfgName, "RepoTags": []string{"repo/arm:1.0"}, "Layers": []string{"arm/layer.tar"}},
	})
	tarPath := filepath.Join(t.TempDir(), "docker.tar")
	archiveEntries := []tarEntry{
		{name: "manifest.json", body: manifestBytes},
		{name: amdCfgName, body: amdCfg},
		{name: armCfgName, body: armCfg},
		{name: "amd/layer.tar", body: amdLayer},
		{name: "arm/layer.tar", body: armLayer},
	}
	if err := os.WriteFile(tarPath, buildTar(t, archiveEntries), 0644); err != nil {
		t.Fatal(err)
	}
	opts.Platform = "linux/arm64/v8"
	report, err := ScanLocalArchive(context.Background(), tarPath, opts)
	if err != nil {
		t.Fatalf("Docker archive platform selection failed: %v", err)
	}
	if report.Image.Reference != "repo/arm:1.0" || report.Image.Arch != "arm64" || report.Image.Variant != "v8" {
		t.Fatalf("wrong Docker archive entry selected: %+v", report.Image)
	}
	foundArm := false
	for _, pkg := range report.Packages {
		if pkg.Name == "amd-pkg" {
			t.Fatal("amd64 archive entry packages leaked into arm64 scan")
		}
		if pkg.Name == "arm-pkg" {
			foundArm = true
		}
	}
	if !foundArm {
		t.Fatalf("arm64 entry packages missing: %+v", report.Packages)
	}
	opts.Platform = "linux/arm64"
	if _, err := ScanLocalArchive(context.Background(), tarPath, opts); err != nil {
		t.Fatalf("platform without variant should match arm64 variant: %v", err)
	}
	opts.Platform = "linux/riscv64"
	if _, err := ScanLocalArchive(context.Background(), tarPath, opts); err == nil || !strings.Contains(err.Error(), "platform") {
		t.Fatalf("missing requested platform error = %v", err)
	}
	opts.Platform = "linux/arm64/v7"
	if _, err := ScanLocalArchive(context.Background(), tarPath, opts); err == nil || !strings.Contains(err.Error(), "platform") {
		t.Fatalf("variant mismatch error = %v", err)
	}
}

func TestSanitizeLabelsScrubsOriginalKeyAndDeterministic(t *testing.T) {
	base := strings.Repeat("b", 256)
	labels := map[string]string{
		"safe": "ok",
		"prefix-" + strings.Repeat("a", 300) + "-secret": "leaked",
		base + "-one": "value-one",
		base + "-two": "value-two",
		"API_TOKEN":   "hidden",
		"db_password": "hidden",
	}
	first := sanitizeLabels(labels)
	if _, leaked := first["prefix-"+strings.Repeat("a", 249)]; leaked {
		t.Fatal("long key containing secret after truncation boundary leaked")
	}
	for key, value := range first {
		if strings.Contains(strings.ToLower(key), "secret") || value == "leaked" {
			t.Fatalf("secret label leaked: %q=%q", key, value)
		}
	}
	if len(first) != 2 {
		t.Fatalf("labels = %v, want safe and one collided key", first)
	}
	if first["safe"] != "ok" {
		t.Fatalf("safe label = %q", first["safe"])
	}
	if first[base] != "value-two" {
		t.Fatalf("colliding sanitized keys resolved to %q, want value-two", first[base])
	}
	for i := 0; i < 20; i++ {
		got := sanitizeLabels(labels)
		if got["safe"] != first["safe"] || got[base] != first[base] || len(got) != len(first) {
			t.Fatalf("sanitizeLabels not deterministic: %v vs %v", got, first)
		}
	}
}

func TestFinalPolishGenericRPMVEXAndEmptySQLiteSchema(t *testing.T) {
	if got := osvEcosystemName("RPM"); got != "" {
		t.Fatalf("osvEcosystemName(\"RPM\") = %q, want empty", got)
	}
	if got := rpmPURLDistro("fedora/redhat"); got != "" {
		t.Fatalf("rpmPURLDistro multi-family = %q, want empty", got)
	}
	if productMatchesPURL("pkg:rpm/fedora/redhat/openssl@1.1", ImagePackage{Name: "openssl", Version: "1.1", Ecosystem: "Fedora"}) {
		t.Fatal("ambiguous multi-family RPM namespace must not match")
	}
	if _, err := findSQLiteBlobColumn("CREATE TABLE Packages ()"); !errors.Is(err, errSQLiteSchemaMalformed) {
		t.Fatalf("empty schema err = %v, want errSQLiteSchemaMalformed", err)
	}
	if _, err := findSQLiteBlobColumn("CREATE TABLE Packages (hnum INTEGER, , blob BLOB)"); !errors.Is(err, errSQLiteSchemaMalformed) {
		t.Fatalf("blank column schema err = %v, want errSQLiteSchemaMalformed", err)
	}
	rep, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "example/rpm:1"}, []ImagePackage{{
		Name:      "openssl",
		Version:   "3.0.1-1",
		Ecosystem: "RPM",
		Manager:   "rpm",
	}}, nil, ScanOptions{
		OSV:   emptyOSV{},
		IsKEV: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("EvaluatePackages: %v", err)
	}
	if rep.Complete {
		t.Fatal("generic unknown-distro RPM package must mark report incomplete")
	}
}
