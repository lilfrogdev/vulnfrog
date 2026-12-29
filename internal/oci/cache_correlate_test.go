package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func testSHA256(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func makeTestInventory(digest, indexDigest, osName, arch, name, version string) ExtractedInventory {
	return ExtractedInventory{
		Meta: ImageMetadata{
			Digest:      digest,
			IndexDigest: indexDigest,
			OS:          osName,
			Arch:        arch,
		},
		Packages: []ImagePackage{{
			Name:      name,
			Version:   version,
			Ecosystem: "npm",
			Manager:   "npm",
		}},
		DigestVerified: true,
	}
}

func stampTestInventory(inv ExtractedInventory, registry, repository string) ExtractedInventory {
	inv = cloneInventory(inv)
	inv.Meta.Registry = registry
	inv.Meta.Repository = repository
	return inv
}

type testOCIInventoryExtractor struct {
	mu             sync.Mutex
	pulls          int
	refs           []string
	base           ExtractedInventory
	manifestDigest string
	delay          time.Duration
	mutate         func(inv *ExtractedInventory, ref Reference) error
	active         *atomic.Int32
	peak           *atomic.Int32
}

func (e *testOCIInventoryExtractor) ExtractImage(ctx context.Context, rawRef, platform string, limits ExtractLimits) (ExtractedInventory, error) {
	if e.active != nil && e.peak != nil {
		current := e.active.Add(1)
		defer e.active.Add(-1)
		for {
			prev := e.peak.Load()
			if current <= prev || e.peak.CompareAndSwap(prev, current) {
				break
			}
		}
	}
	e.mu.Lock()
	e.pulls++
	e.refs = append(e.refs, rawRef)
	e.mu.Unlock()
	if e.delay > 0 {
		select {
		case <-time.After(e.delay):
		case <-ctx.Done():
			return ExtractedInventory{}, ctx.Err()
		}
	}
	ref, err := ParseReference(rawRef)
	if err != nil {
		return ExtractedInventory{}, err
	}
	inv := cloneInventory(e.base)
	inv.DigestVerified = true
	inv.Meta.Registry = ref.Registry
	inv.Meta.Repository = ref.Repository
	inv.Meta.Reference = rawRef
	parts := strings.Split(platform, "/")
	if len(parts) >= 2 {
		inv.Meta.OS = parts[0]
		inv.Meta.Arch = parts[1]
		if len(parts) == 3 {
			inv.Meta.Variant = parts[2]
		} else {
			inv.Meta.Variant = ""
		}
	}
	if e.manifestDigest != "" {
		inv.Meta.Digest = e.manifestDigest
		if ref.Digest != "" && ref.Digest != inv.Meta.Digest {
			inv.Meta.IndexDigest = ref.Digest
		} else {
			inv.Meta.IndexDigest = ""
		}
	} else {
		inv.Meta.Digest = ref.Digest
		inv.Meta.IndexDigest = ""
	}
	if e.mutate != nil {
		if err := e.mutate(&inv, ref); err != nil {
			return ExtractedInventory{}, err
		}
	}
	return inv, nil
}

func (e *testOCIInventoryExtractor) PullCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pulls
}

type testOCIAuthCapture struct {
	mu    sync.Mutex
	auths map[string][]*AuthStore
}

func (c *testOCIAuthCapture) factory(extractor ImageExtractor) func(string, *AuthStore) (ImageExtractor, error) {
	return func(registry string, auth *AuthStore) (ImageExtractor, error) {
		c.mu.Lock()
		if c.auths == nil {
			c.auths = map[string][]*AuthStore{}
		}
		c.auths[registry] = append(c.auths[registry], auth)
		c.mu.Unlock()
		return extractor, nil
	}
}

func (c *testOCIAuthCapture) last(registry string) *AuthStore {
	c.mu.Lock()
	defer c.mu.Unlock()
	entries := c.auths[registry]
	if len(entries) == 0 {
		return nil
	}
	return entries[len(entries)-1]
}

func newTestHubScanner(t *testing.T, cfg HubScannerConfig) *HubScanner {
	t.Helper()
	h, err := NewHubScanner(cfg)
	if err != nil {
		t.Fatalf("NewHubScanner: %v", err)
	}
	return h
}

func buildNextLayout(t *testing.T) (string, builtImage) {
	t.Helper()
	layer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")},
		{name: "app/package-lock.json", body: []byte(`{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/next":{"version":"15.3.3"}}}`)},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}, compress: false})
	dir := t.TempDir()
	writeOCILayout(t, dir, image)
	return dir, image
}

func buildDockerSaveArchive(t *testing.T) string {
	t.Helper()
	layer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2\nArchitecture: amd64\nOrigin: Debian\n\n")},
	})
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
	return tarPath
}

func parseTestBundle(t *testing.T, raw string) *analyzer.OfflineBundle {
	t.Helper()
	bundle, err := analyzer.ParseOfflineBundle([]byte(raw))
	if err != nil {
		t.Fatalf("ParseOfflineBundle: %v", err)
	}
	return bundle
}

const testBundleV1 = `{"generated_at":"2026-01-01T00:00:00Z","advisories":[]}`

const testBundleV2 = `{
	"generated_at":"2026-01-02T00:00:00Z",
	"advisories":[{
		"id":"CVE-2025-55182",
		"aliases":["GHSA-react2shell"],
		"summary":"React2Shell",
		"severity":"critical",
		"affected_packages":[{"name":"next","ecosystem":"npm","introduced":"0","fixed":"15.3.4"}],
		"fixed_versions":["15.3.4"]
	}]
}`

func TestDigestCacheKeyValidationAndPlatformHelpers(t *testing.T) {
	digest := strings.Repeat("A", 64)
	key, err := ValidateDigestCacheKey(DigestCacheKey{
		WorkspaceID:    "  ws1  ",
		Registry:       "Registry.Example.COM:443",
		ManifestDigest: "  sha256:" + digest + "  ",
		Platform:       "linux/amd64",
	})
	if err != nil {
		t.Fatalf("ValidateDigestCacheKey valid: %v", err)
	}
	if key.WorkspaceID != "ws1" || key.Registry != "registry.example.com" || key.ManifestDigest != "sha256:"+strings.ToLower(digest) || key.Platform != "linux/amd64" {
		t.Fatalf("unexpected normalized key: %+v", key)
	}

	valid := DigestCacheKey{
		WorkspaceID:    "ws1",
		Registry:       "registry.example.com",
		ManifestDigest: "sha256:" + strings.Repeat("a", 64),
		Platform:       "linux/arm/v7",
	}
	if _, err := ValidateDigestCacheKey(valid); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*DigestCacheKey)
		wantErr error
	}{
		{"tag as digest", func(k *DigestCacheKey) { k.ManifestDigest = "next@15.3.3" }, ErrDigestRequired},
		{"mutable tag", func(k *DigestCacheKey) { k.ManifestDigest = "15.3.3" }, ErrDigestRequired},
		{"missing digest", func(k *DigestCacheKey) { k.ManifestDigest = "" }, ErrDigestRequired},
		{"short digest", func(k *DigestCacheKey) { k.ManifestDigest = "sha256:abcd" }, ErrDigestRequired},
		{"config id without prefix", func(k *DigestCacheKey) { k.ManifestDigest = strings.Repeat("b", 64) }, ErrDigestRequired},
		{"missing platform", func(k *DigestCacheKey) { k.Platform = "" }, ErrPlatformRequired},
		{"uppercase platform", func(k *DigestCacheKey) { k.Platform = "Linux/AMD64" }, ErrPlatformRequired},
		{"platform whitespace", func(k *DigestCacheKey) { k.Platform = " linux/amd64" }, ErrPlatformRequired},
		{"platform too many parts", func(k *DigestCacheKey) { k.Platform = "linux/arm/v7/extra" }, ErrPlatformRequired},
		{"missing workspace", func(k *DigestCacheKey) { k.WorkspaceID = "   " }, nil},
		{"control workspace", func(k *DigestCacheKey) { k.WorkspaceID = "ws\x01" }, nil},
		{"long workspace", func(k *DigestCacheKey) { k.WorkspaceID = strings.Repeat("w", 129) }, nil},
		{"missing registry", func(k *DigestCacheKey) { k.Registry = "" }, nil},
		{"registry scheme", func(k *DigestCacheKey) { k.Registry = "https://registry.example.com" }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := valid
			tc.mutate(&k)
			_, err := ValidateDigestCacheKey(k)
			if err == nil {
				t.Fatalf("expected error for %+v", k)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	if got := NormalizePlatform("Linux", "ARM64", "v8"); got != "linux/arm64/v8" {
		t.Fatalf("NormalizePlatform = %q", got)
	}
	if got := NormalizePlatform("linux", "amd64", ""); got != "linux/amd64" {
		t.Fatalf("NormalizePlatform = %q", got)
	}
	if got := NormalizePlatform("linux", "bad arch", ""); got != "" {
		t.Fatalf("NormalizePlatform invalid = %q", got)
	}
	if got, err := ParseCanonicalPlatform("linux/arm/v7"); err != nil || got != "linux/arm/v7" {
		t.Fatalf("ParseCanonicalPlatform = %q, %v", got, err)
	}
	for _, raw := range []string{"", "linux", "linux/amd64/", "linux/unknown token/amd64", "linux/x86_64", "Linux/amd64"} {
		if _, err := ParseCanonicalPlatform(raw); err == nil {
			t.Fatalf("ParseCanonicalPlatform(%q) succeeded", raw)
		}
	}
	hostCases := []struct {
		osName, arch, want string
		ok                 bool
	}{
		{"linux", "x86_64", "linux/amd64", true},
		{"darwin", "aarch64", "darwin/arm64", true},
		{"windows", "amd64", "windows/amd64", true},
		{"linux", "armv7l", "linux/arm/v7", true},
		{"linux", "arm64", "linux/arm64", true},
		{"", "amd64", "", false},
		{"plan9", "amd64", "", false},
		{"linux", "mips", "", false},
		{"linux", "", "", false},
	}
	for _, tc := range hostCases {
		got, ok := NormalizeHostPlatform(tc.osName, tc.arch)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("NormalizeHostPlatform(%q, %q) = %q, %v; want %q, %v", tc.osName, tc.arch, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAirgapForcedOfflineZeroPullZeroOSV(t *testing.T) {
	dir, image := buildNextLayout(t)
	const registry = "registry.example.com"
	const workspace = "ws1"
	const repository = "org/next"

	extractor := &testOCIInventoryExtractor{}
	hub := newTestHubScanner(t, HubScannerConfig{
		Enabled:             true,
		AirgapMode:          false,
		AllowedRegistries:   []string{registry},
		AllowedRepositories: map[string][]string{workspace: {registry + "/" + repository}},
		PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
	})
	key, err := hub.PreloadLocalOCI(context.Background(), workspace, registry, repository, dir, "linux/amd64", DefaultExtractLimits())
	if err != nil {
		t.Fatalf("PreloadLocalOCI: %v", err)
	}
	if key.ManifestDigest != image.manifestDigest || key.Platform != "linux/amd64" {
		t.Fatalf("preload key = %+v", key)
	}
	hub.SetAirgapMode(true)
	if !hub.AirgapMode() {
		t.Fatal("AirgapMode() = false after SetAirgapMode(true)")
	}
	spy := &recordingOSV{}
	opts := ScanOptions{
		Offline:       false,
		OSV:           spy,
		OfflineBundle: parseTestBundle(t, testBundleV1),
		IsKEV:         func(string) bool { return false },
	}

	hitReport, err := hub.ScanDigest(context.Background(), key, repository, opts)
	if err != nil {
		t.Fatalf("ScanDigest hit: %v", err)
	}
	if !hitReport.CacheHit || !hitReport.AdvisoryReevaluated || !hitReport.DigestVerified || hitReport.FindingOrigin != FindingOriginOCIImage {
		t.Fatalf("unexpected hit report flags: %+v", hitReport)
	}
	if hitReport.Image.Registry != registry || hitReport.Image.Repository != repository || hitReport.Image.Reference != registry+"/"+repository+"@"+key.ManifestDigest {
		t.Fatalf("unexpected hit metadata: %+v", hitReport.Image)
	}
	reReport, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
		WorkspaceID: workspace,
		Registry:    registry,
		Repository:  repository,
		Digest:      key.ManifestDigest,
		Platform:    key.Platform,
	}, opts)
	if err != nil {
		t.Fatalf("ReevaluateCached hit: %v", err)
	}
	if !reReport.CacheHit || !reReport.AdvisoryReevaluated || !reReport.DigestVerified {
		t.Fatalf("unexpected reevaluate flags: %+v", reReport)
	}

	missingKey := key
	missingKey.ManifestDigest = testSHA256("missing-digest")
	if _, err := hub.ScanDigest(context.Background(), missingKey, repository, opts); !errors.Is(err, ErrAirgapPullDisabled) {
		t.Fatalf("ScanDigest airgap miss err = %v, want ErrAirgapPullDisabled", err)
	}
	if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
		WorkspaceID: workspace,
		Registry:    registry,
		Repository:  repository,
		Digest:      missingKey.ManifestDigest,
		Platform:    key.Platform,
	}, opts); !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("ReevaluateCached miss err = %v, want ErrCacheMiss", err)
	}
	if extractor.PullCount() != 0 {
		t.Fatalf("airgap pulled %d time(s)", extractor.PullCount())
	}
	spy.mu.Lock()
	calls := spy.calls
	spy.mu.Unlock()
	if calls != 0 {
		t.Fatalf("airgap called OSV %d time(s)", calls)
	}
}

func TestChangedAdvisoryReevaluationUsesCachedInventoryWithoutPullOrOSV(t *testing.T) {
	dir, image := buildNextLayout(t)
	const registry = "registry.example.com"
	const workspace = "ws1"
	const repository = "org/next"

	extractor := &testOCIInventoryExtractor{}
	hub := newTestHubScanner(t, HubScannerConfig{
		Enabled:             true,
		AirgapMode:          true,
		AllowedRegistries:   []string{registry},
		AllowedRepositories: map[string][]string{workspace: {registry + "/" + repository}},
		PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
	})
	key, err := hub.PreloadLocalOCI(context.Background(), workspace, registry, repository, dir, "linux/amd64", DefaultExtractLimits())
	if err != nil {
		t.Fatalf("PreloadLocalOCI: %v", err)
	}
	if key.ManifestDigest != image.manifestDigest {
		t.Fatalf("preload digest = %q, want %q", key.ManifestDigest, image.manifestDigest)
	}
	req := ReevaluateRequest{
		WorkspaceID: workspace,
		Registry:    registry,
		Repository:  repository,
		Digest:      key.ManifestDigest,
		Platform:    key.Platform,
	}
	v1, err := hub.ReevaluateCached(context.Background(), req, ScanOptions{
		Offline:       false,
		OSV:           &recordingOSV{},
		OfflineBundle: parseTestBundle(t, testBundleV1),
		IsKEV:         func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("ReevaluateCached V1: %v", err)
	}
	if len(v1.Vulnerabilities) != 0 {
		t.Fatalf("V1 vulnerabilities = %+v", v1.Vulnerabilities)
	}
	if len(v1.Packages) != 1 || v1.Packages[0].Name != "next" || v1.Packages[0].Version != "15.3.3" {
		t.Fatalf("cached packages = %+v", v1.Packages)
	}
	if !v1.CacheHit || !v1.AdvisoryReevaluated {
		t.Fatalf("V1 flags: cache_hit=%v reevaluated=%v", v1.CacheHit, v1.AdvisoryReevaluated)
	}

	spy := &recordingOSV{}
	opts := ScanOptions{
		Offline:       false,
		OSV:           spy,
		OfflineBundle: parseTestBundle(t, testBundleV2),
		IsKEV:         func(string) bool { return false },
	}
	reReport, err := hub.ReevaluateCached(context.Background(), req, opts)
	if err != nil {
		t.Fatalf("ReevaluateCached V2: %v", err)
	}
	assertReact2ShellReport(t, "ReevaluateCached", reReport, true)
	scanReport, err := hub.ScanDigest(context.Background(), key, repository, opts)
	if err != nil {
		t.Fatalf("ScanDigest V2: %v", err)
	}
	assertReact2ShellReport(t, "ScanDigest", scanReport, true)
	if extractor.PullCount() != 0 {
		t.Fatalf("changed advisory reevaluation pulled %d time(s)", extractor.PullCount())
	}
	spy.mu.Lock()
	calls := spy.calls
	spy.mu.Unlock()
	if calls != 0 {
		t.Fatalf("airgap changed advisory reevaluation called OSV %d time(s)", calls)
	}
}

func assertReact2ShellReport(t *testing.T, label string, report ScanReport, wantCacheHit bool) {
	t.Helper()
	if report.CacheHit != wantCacheHit || !report.AdvisoryReevaluated || !report.DigestVerified || report.FindingOrigin != FindingOriginOCIImage {
		t.Fatalf("%s flags: cache_hit=%v reevaluated=%v digest_verified=%v origin=%q", label, report.CacheHit, report.AdvisoryReevaluated, report.DigestVerified, report.FindingOrigin)
	}
	if len(report.Vulnerabilities) != 1 {
		t.Fatalf("%s vulnerabilities = %+v", label, report.Vulnerabilities)
	}
	vuln := report.Vulnerabilities[0]
	if vuln.VulnID != "CVE-2025-55182" || vuln.FindingOrigin != FindingOriginOCIImage || vuln.Package != "next" || vuln.Version != "15.3.3" {
		t.Fatalf("%s unexpected vulnerability: %+v", label, vuln)
	}
	if len(report.Limitations) != 2 || !strings.Contains(report.Limitations[0], "finding_origin=oci_image") {
		t.Fatalf("%s limitations = %v", label, report.Limitations)
	}
}

func TestWorkspaceAndRepositoryIsolationAuthorizationAndProvenance(t *testing.T) {
	const registry = "registry.example.com"
	const repository = "org/app"
	digest := testSHA256("shared-manifest")
	base := makeTestInventory(digest, "", "linux", "amd64", "pkg", "1.0.0")

	t.Run("workspace isolation", func(t *testing.T) {
		extractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:           true,
			AllowedRegistries: []string{registry},
			AllowedRepositories: map[string][]string{
				"ws1": {registry + "/" + repository},
				"ws2": {registry + "/" + repository},
			},
			PullerFactory: func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		if _, err := hub.ScanDigest(context.Background(), key, repository, cleanScanOpts()); err != nil {
			t.Fatalf("ws1 ScanDigest: %v", err)
		}
		if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws2", Registry: registry, Repository: repository, Digest: digest, Platform: "linux/amd64",
		}, cleanScanOpts()); !errors.Is(err, ErrCacheMiss) {
			t.Fatalf("ws2 ReevaluateCached err = %v, want ErrCacheMiss", err)
		}
		key2 := key
		key2.WorkspaceID = "ws2"
		report2, err := hub.ScanDigest(context.Background(), key2, repository, cleanScanOpts())
		if err != nil {
			t.Fatalf("ws2 ScanDigest: %v", err)
		}
		if extractor.PullCount() != 2 {
			t.Fatalf("pulls = %d, want 2", extractor.PullCount())
		}
		if report2.Image.Repository != repository || report2.Image.Registry != registry {
			t.Fatalf("ws2 metadata = %+v", report2.Image)
		}
		stats := hub.CacheStats()
		if stats.Entries != 2 {
			t.Fatalf("cache entries = %d, want 2", stats.Entries)
		}
	})

	t.Run("repository authorization and prefix bounds", func(t *testing.T) {
		extractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		if _, err := hub.ScanDigest(context.Background(), key, "organization/app", cleanScanOpts()); !errors.Is(err, ErrRepositoryDenied) {
			t.Fatalf("prefix escape err = %v, want ErrRepositoryDenied", err)
		}
		if _, err := hub.ScanDigest(context.Background(), key, "other/app", cleanScanOpts()); !errors.Is(err, ErrRepositoryDenied) {
			t.Fatalf("unlisted repo err = %v, want ErrRepositoryDenied", err)
		}
		authorizerCalls := 0
		denyHub := newTestHubScanner(t, HubScannerConfig{
			Enabled:           true,
			AllowedRegistries: []string{registry},
			AuthorizeRepository: func(context.Context, string, string, string) error {
				authorizerCalls++
				return errors.New("no")
			},
			PullerFactory: func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		if _, err := denyHub.ScanDigest(context.Background(), key, repository, cleanScanOpts()); !errors.Is(err, ErrRepositoryDenied) {
			t.Fatalf("custom authorizer err = %v, want ErrRepositoryDenied", err)
		}
		if authorizerCalls == 0 {
			t.Fatal("custom authorizer was not invoked")
		}
		if extractor.PullCount() != 0 {
			t.Fatalf("denied requests pulled %d time(s)", extractor.PullCount())
		}
	})

	t.Run("repository provenance isolation and shared canonical cache", func(t *testing.T) {
		extractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		if _, err := hub.ScanDigest(context.Background(), key, "org/a", cleanScanOpts()); err != nil {
			t.Fatalf("ScanDigest org/a: %v", err)
		}
		if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: "org/b", Digest: digest, Platform: "linux/amd64",
		}, cleanScanOpts()); !errors.Is(err, ErrCacheMiss) {
			t.Fatalf("cross-repo reevaluate err = %v, want ErrCacheMiss", err)
		}
		hub.SetAirgapMode(true)
		if _, err := hub.ScanDigest(context.Background(), key, "org/b", cleanScanOpts()); !errors.Is(err, ErrAirgapPullDisabled) {
			t.Fatalf("cross-repo airgap err = %v, want ErrAirgapPullDisabled", err)
		}
		hub.SetAirgapMode(false)
		if extractor.PullCount() != 1 {
			t.Fatalf("cross-repo provenance hit pulled: %d", extractor.PullCount())
		}
		reportB, err := hub.ScanDigest(context.Background(), key, "org/b", cleanScanOpts())
		if err != nil {
			t.Fatalf("ScanDigest org/b: %v", err)
		}
		if extractor.PullCount() != 2 {
			t.Fatalf("pulls after org/b = %d, want 2", extractor.PullCount())
		}
		if reportB.Image.Repository != "org/b" || reportB.Image.Reference != registry+"/org/b@"+digest || reportB.Image.IndexDigest != "" {
			t.Fatalf("org/b metadata = %+v", reportB.Image)
		}
		reportA, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: "org/a", Digest: digest, Platform: "linux/amd64",
		}, cleanScanOpts())
		if err != nil {
			t.Fatalf("ReevaluateCached org/a: %v", err)
		}
		if reportA.Image.Repository != "org/a" || reportA.Image.Reference != registry+"/org/a@"+digest {
			t.Fatalf("org/a metadata = %+v", reportA.Image)
		}
		stats := hub.CacheStats()
		if stats.Entries != 1 {
			t.Fatalf("shared cache entries = %d, want 1", stats.Entries)
		}
	})

	t.Run("credentialed operations require explicit authorization policy", func(t *testing.T) {
		cred := NewAuthStore()
		cred.Set(registry, "user", "pass", "")
		extractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:           true,
			AllowedRegistries: []string{registry},
			Auth:              cred,
			PullerFactory:     func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		if _, err := hub.ScanDigest(context.Background(), key, repository, cleanScanOpts()); !errors.Is(err, ErrRepositoryDenied) {
			t.Fatalf("global auth without policy err = %v, want ErrRepositoryDenied", err)
		}
		if _, err := hub.resolveScopedAuth("ws1", registry); !errors.Is(err, ErrRepositoryDenied) {
			t.Fatalf("resolveScopedAuth without policy err = %v", err)
		}
		wsHub := newTestHubScanner(t, HubScannerConfig{
			Enabled:           true,
			AllowedRegistries: []string{registry},
			WorkspaceAuth:     map[string]*AuthStore{"ws1": cred},
			PullerFactory:     func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		if _, err := wsHub.ScanDigest(context.Background(), key, repository, cleanScanOpts()); !errors.Is(err, ErrRepositoryDenied) {
			t.Fatalf("workspace auth without policy err = %v, want ErrRepositoryDenied", err)
		}
		if extractor.PullCount() != 0 {
			t.Fatalf("fail-closed requests pulled %d time(s)", extractor.PullCount())
		}
		capture := &testOCIAuthCapture{}
		allowedHub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/" + repository}},
			Auth:                cred,
			PullerFactory:       capture.factory(extractor),
		})
		if _, err := allowedHub.ScanDigest(context.Background(), key, repository, cleanScanOpts()); err != nil {
			t.Fatalf("authorized credentialed ScanDigest: %v", err)
		}
		scoped := capture.last(registry)
		if scoped == nil {
			t.Fatal("authorized pull did not receive scoped auth")
		}
		if user, pass, _, ok := scoped.Lookup(registry); !ok || user != "user" || pass != "pass" {
			t.Fatalf("scoped credential = %q/%q ok=%v", user, pass, ok)
		}
		if _, _, _, ok := scoped.Lookup("other.example.com"); ok {
			t.Fatal("scoped auth leaked another registry")
		}
	})

	t.Run("credential fallback rules", func(t *testing.T) {
		wsCred := NewAuthStore()
		wsCred.Set(registry, "wsuser", "wspass", "")
		globalCred := NewAuthStore()
		globalCred.Set(registry, "globaluser", "globalpass", "")
		key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		key2 := key
		key2.WorkspaceID = "ws2"

		extractor1 := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		capture1 := &testOCIAuthCapture{}
		hub1 := newTestHubScanner(t, HubScannerConfig{
			Enabled:           true,
			AllowedRegistries: []string{registry},
			AllowedRepositories: map[string][]string{
				"ws1": {registry + "/" + repository},
				"ws2": {registry + "/" + repository},
			},
			Auth:          globalCred,
			WorkspaceAuth: map[string]*AuthStore{"ws1": wsCred, "ws2": NewAuthStore()},
			PullerFactory: capture1.factory(extractor1),
		})
		if _, err := hub1.ScanDigest(context.Background(), key, repository, cleanScanOpts()); err != nil {
			t.Fatalf("ws1 ScanDigest: %v", err)
		}
		wsAuth := capture1.last(registry)
		if wsAuth == nil {
			t.Fatal("ws1 did not receive workspace auth")
		}
		if user, pass, _, ok := wsAuth.Lookup(registry); !ok || user != "wsuser" || pass != "wspass" {
			t.Fatalf("ws1 auth = %q/%q ok=%v", user, pass, ok)
		}
		if _, err := hub1.ScanDigest(context.Background(), key2, repository, cleanScanOpts()); err != nil {
			t.Fatalf("ws2 ScanDigest: %v", err)
		}
		if auth := capture1.last(registry); auth != nil {
			t.Fatal("ws2 fell back to global credentials without opt-in")
		}

		extractor2 := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		capture2 := &testOCIAuthCapture{}
		hub2 := newTestHubScanner(t, HubScannerConfig{
			Enabled:           true,
			AllowedRegistries: []string{registry},
			AllowedRepositories: map[string][]string{
				"ws2": {registry + "/" + repository},
			},
			Auth:                    globalCred,
			WorkspaceAuth:           map[string]*AuthStore{"ws2": NewAuthStore()},
			AllowGlobalAuthFallback: true,
			PullerFactory:           capture2.factory(extractor2),
		})
		if _, err := hub2.ScanDigest(context.Background(), key2, repository, cleanScanOpts()); err != nil {
			t.Fatalf("ws2 fallback ScanDigest: %v", err)
		}
		if user, pass, _, ok := capture2.last(registry).Lookup(registry); !ok || user != "globaluser" || pass != "globalpass" {
			t.Fatalf("ws2 fallback auth = %q/%q ok=%v", user, pass, ok)
		}

		extractor3 := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		capture3 := &testOCIAuthCapture{}
		hub3 := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/" + repository}},
			Auth:                globalCred,
			PullerFactory:       capture3.factory(extractor3),
		})
		if _, err := hub3.ScanDigest(context.Background(), key, repository, cleanScanOpts()); err != nil {
			t.Fatalf("global auth ScanDigest: %v", err)
		}
		if user, pass, _, ok := capture3.last(registry).Lookup(registry); !ok || user != "globaluser" || pass != "globalpass" {
			t.Fatalf("global auth = %q/%q ok=%v", user, pass, ok)
		}

		extractor4 := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
		capture4 := &testOCIAuthCapture{}
		hub4 := newTestHubScanner(t, HubScannerConfig{
			Enabled:                 true,
			AllowedRegistries:       []string{registry},
			AllowedRepositories:     map[string][]string{"ws1": {registry + "/" + repository}},
			Auth:                    globalCred,
			WorkspaceAuth:           map[string]*AuthStore{"ws1": wsCred},
			AllowGlobalAuthFallback: true,
			PullerFactory:           capture4.factory(extractor4),
		})
		if _, err := hub4.ScanDigest(context.Background(), key, repository, cleanScanOpts()); err != nil {
			t.Fatalf("workspace precedence ScanDigest: %v", err)
		}
		if user, _, _, ok := capture4.last(registry).Lookup(registry); !ok || user != "wsuser" {
			t.Fatalf("workspace credential did not take precedence: %q ok=%v", user, ok)
		}
	})
}

func TestSharedCacheMetadataRestorationAndMultipleIndexAliases(t *testing.T) {
	const registry = "registry.example.com"
	const repository = "org/app"
	manifestDigest := testSHA256("manifest")
	index1 := testSHA256("index-1")
	index2 := testSHA256("index-2")
	base := makeTestInventory(manifestDigest, "", "linux", "amd64", "next", "15.3.3")

	extractor := &testOCIInventoryExtractor{base: base, manifestDigest: manifestDigest}
	hub := newTestHubScanner(t, HubScannerConfig{
		Enabled:             true,
		AllowedRegistries:   []string{registry},
		AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
		PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
	})
	keyFor := func(digest string) DigestCacheKey {
		return DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
	}
	report1, err := hub.ScanDigest(context.Background(), keyFor(index1), repository, cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanDigest index1: %v", err)
	}
	if report1.Image.Digest != manifestDigest || report1.Image.IndexDigest != index1 || report1.Image.Reference != registry+"/"+repository+"@"+index1 {
		t.Fatalf("index1 metadata = %+v", report1.Image)
	}
	report2, err := hub.ScanDigest(context.Background(), keyFor(index2), repository, cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanDigest index2: %v", err)
	}
	if report2.Image.IndexDigest != index2 || extractor.PullCount() != 2 {
		t.Fatalf("index2 report=%+v pulls=%d", report2.Image, extractor.PullCount())
	}
	stats := hub.CacheStats()
	if stats.Entries != 1 || stats.Aliases != 2 {
		t.Fatalf("stats after aliases = %+v", stats)
	}
	for _, indexDigest := range []string{index1, index2} {
		re, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: indexDigest, Platform: "linux/amd64",
		}, cleanScanOpts())
		if err != nil {
			t.Fatalf("ReevaluateCached %s: %v", indexDigest, err)
		}
		if re.Image.IndexDigest != indexDigest || re.Image.Reference != registry+"/"+repository+"@"+indexDigest || re.Image.Digest != manifestDigest {
			t.Fatalf("alias %s metadata = %+v", indexDigest, re.Image)
		}
	}
	direct, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
		WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: manifestDigest, Platform: "linux/amd64",
	}, cleanScanOpts())
	if err != nil {
		t.Fatalf("ReevaluateCached direct: %v", err)
	}
	if direct.Image.IndexDigest != "" || direct.Image.Reference != registry+"/"+repository+"@"+manifestDigest {
		t.Fatalf("direct metadata = %+v", direct.Image)
	}
	if extractor.PullCount() != 2 {
		t.Fatalf("cache hits triggered pulls: %d", extractor.PullCount())
	}

	byRepo, err := hub.ScanDigest(context.Background(), keyFor(index1), "org/b", cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanDigest org/b index1: %v", err)
	}
	if byRepo.Image.Repository != "org/b" || byRepo.Image.Reference != registry+"/org/b@"+index1 || byRepo.Image.IndexDigest != index1 {
		t.Fatalf("org/b metadata = %+v", byRepo.Image)
	}
	if extractor.PullCount() != 3 {
		t.Fatalf("org/b should verify provenance with a pull, got %d", extractor.PullCount())
	}
	reB, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
		WorkspaceID: "ws1", Registry: registry, Repository: "org/b", Digest: index1, Platform: "linux/amd64",
	}, cleanScanOpts())
	if err != nil {
		t.Fatalf("ReevaluateCached org/b index1: %v", err)
	}
	if reB.Image.Repository != "org/b" || reB.Image.Reference != registry+"/org/b@"+index1 || reB.Image.IndexDigest != index1 {
		t.Fatalf("org/b reeval metadata = %+v", reB.Image)
	}
	if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
		WorkspaceID: "ws1", Registry: registry, Repository: "org/b", Digest: index2, Platform: "linux/amd64",
	}, cleanScanOpts()); !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("org/b unverified index2 err = %v, want ErrCacheMiss", err)
	}
	directB, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
		WorkspaceID: "ws1", Registry: registry, Repository: "org/b", Digest: manifestDigest, Platform: "linux/amd64",
	}, cleanScanOpts())
	if err != nil {
		t.Fatalf("ReevaluateCached org/b direct: %v", err)
	}
	if directB.Image.IndexDigest != "" || directB.Image.Repository != "org/b" || directB.Image.Reference != registry+"/org/b@"+manifestDigest {
		t.Fatalf("org/b direct metadata = %+v", directB.Image)
	}

	t.Run("preloaded shared cache restores per-repository metadata", func(t *testing.T) {
		hub2 := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
		})
		invA := stampTestInventory(base, registry, "org/a")
		invA.Meta.IndexDigest = index1
		if err := hub2.PutInventory(keyFor(manifestDigest), "org/a", invA); err != nil {
			t.Fatalf("PutInventory org/a: %v", err)
		}
		invB := stampTestInventory(base, registry, "org/b")
		invB.Meta.IndexDigest = index1
		if err := hub2.PutInventory(keyFor(manifestDigest), "org/b", invB); err != nil {
			t.Fatalf("PutInventory org/b: %v", err)
		}
		reB, err := hub2.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: "org/b", Digest: index1, Platform: "linux/amd64",
		}, cleanScanOpts())
		if err != nil {
			t.Fatalf("ReevaluateCached org/b alias: %v", err)
		}
		if reB.Image.Repository != "org/b" || reB.Image.Reference != registry+"/org/b@"+index1 || reB.Image.IndexDigest != index1 {
			t.Fatalf("org/b alias metadata = %+v", reB.Image)
		}
		directB, err := hub2.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: "org/b", Digest: manifestDigest, Platform: "linux/amd64",
		}, cleanScanOpts())
		if err != nil {
			t.Fatalf("ReevaluateCached org/b direct: %v", err)
		}
		if directB.Image.IndexDigest != "" || directB.Image.Repository != "org/b" || directB.Image.Reference != registry+"/org/b@"+manifestDigest {
			t.Fatalf("org/b direct metadata = %+v", directB.Image)
		}
		reA, err := hub2.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: "org/a", Digest: manifestDigest, Platform: "linux/amd64",
		}, cleanScanOpts())
		if err != nil {
			t.Fatalf("ReevaluateCached org/a: %v", err)
		}
		if reA.Image.Repository != "org/a" || reA.Image.Reference != registry+"/org/a@"+manifestDigest || reA.Image.IndexDigest != "" {
			t.Fatalf("org/a metadata = %+v", reA.Image)
		}
	})
}

func TestCacheEvictionPackageCapAndTTLExpireAliases(t *testing.T) {
	const registry = "registry.example.com"
	const repository = "org/app"
	d1 := testSHA256("d1")
	d2 := testSHA256("d2")
	d3 := testSHA256("d3")
	index1 := testSHA256("i1")
	base := makeTestInventory(d1, "", "linux", "amd64", "pkg", "1.0.0")

	t.Run("LRU eviction purges aliases", func(t *testing.T) {
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			MaxCacheEntries:     2,
			CacheTTL:            time.Hour,
			Now:                 func() time.Time { return now },
		})
		put := func(digest, indexDigest string) {
			t.Helper()
			inv := makeTestInventory(digest, indexDigest, "linux", "amd64", "pkg", "1.0.0")
			inv.Meta.Registry = registry
			inv.Meta.Repository = repository
			key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
			if err := hub.PutInventory(key, repository, inv); err != nil {
				t.Fatalf("PutInventory %s: %v", digest, err)
			}
		}
		put(d1, index1)
		put(d2, "")
		put(d3, "")
		stats := hub.CacheStats()
		if stats.Entries != 2 || stats.Aliases != 0 || stats.Evictions != 1 {
			t.Fatalf("eviction stats = %+v", stats)
		}
		for _, digest := range []string{d1, index1} {
			if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
				WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: digest, Platform: "linux/amd64",
			}, cleanScanOpts()); !errors.Is(err, ErrCacheMiss) {
				t.Fatalf("evicted %s err = %v, want ErrCacheMiss", digest, err)
			}
		}
		for _, digest := range []string{d2, d3} {
			if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
				WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: digest, Platform: "linux/amd64",
			}, cleanScanOpts()); err != nil {
				t.Fatalf("retained %s err = %v", digest, err)
			}
		}
	})

	t.Run("package cap eviction and oversized rejection", func(t *testing.T) {
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			MaxCacheEntries:     10,
			MaxCachedPackages:   2,
		})
		put := func(digest string, packages int) error {
			inv := makeTestInventory(digest, "", "linux", "amd64", "pkg", "1.0.0")
			inv.Packages = nil
			for i := 0; i < packages; i++ {
				inv.Packages = append(inv.Packages, ImagePackage{Name: "pkg", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"})
			}
			inv.Meta.Registry = registry
			inv.Meta.Repository = repository
			return hub.PutInventory(DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}, repository, inv)
		}
		if err := put(d1, 1); err != nil {
			t.Fatal(err)
		}
		if err := put(d2, 1); err != nil {
			t.Fatal(err)
		}
		if err := put(d3, 1); err != nil {
			t.Fatal(err)
		}
		stats := hub.CacheStats()
		if stats.Entries != 2 || stats.CachedPackages != 2 || stats.Evictions != 1 {
			t.Fatalf("package cap stats = %+v", stats)
		}
		if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: d1, Platform: "linux/amd64",
		}, cleanScanOpts()); !errors.Is(err, ErrCacheMiss) {
			t.Fatalf("package-cap evicted entry err = %v", err)
		}
		if err := put(testSHA256("oversized"), 3); !errors.Is(err, errCacheCapacity) {
			t.Fatalf("oversized PutInventory err = %v, want errCacheCapacity", err)
		}
		if got := hub.CacheStats(); got.Entries != 2 || got.CachedPackages != 2 {
			t.Fatalf("cache mutated by rejected oversized inventory: %+v", got)
		}
		_ = base
	})

	t.Run("TTL expiry purges canonical and aliases", func(t *testing.T) {
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		extractor := &testOCIInventoryExtractor{base: base, manifestDigest: d1}
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AirgapMode:          true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			CacheTTL:            time.Hour,
			Now:                 func() time.Time { return now },
			PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		inv := makeTestInventory(d1, index1, "linux", "amd64", "pkg", "1.0.0")
		inv.Meta.Registry = registry
		inv.Meta.Repository = repository
		if err := hub.PutInventory(DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: d1, Platform: "linux/amd64"}, repository, inv); err != nil {
			t.Fatalf("PutInventory: %v", err)
		}
		if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
			WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: index1, Platform: "linux/amd64",
		}, cleanScanOpts()); err != nil {
			t.Fatalf("pre-expiry alias hit: %v", err)
		}
		now = now.Add(2 * time.Hour)
		for _, digest := range []string{d1, index1} {
			if _, err := hub.ReevaluateCached(context.Background(), ReevaluateRequest{
				WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: digest, Platform: "linux/amd64",
			}, cleanScanOpts()); !errors.Is(err, ErrCacheMiss) {
				t.Fatalf("expired %s err = %v, want ErrCacheMiss", digest, err)
			}
		}
		if _, err := hub.ScanDigest(context.Background(), DigestCacheKey{
			WorkspaceID: "ws1", Registry: registry, ManifestDigest: index1, Platform: "linux/amd64",
		}, repository, cleanScanOpts()); !errors.Is(err, ErrAirgapPullDisabled) {
			t.Fatalf("airgap scan after expiry err = %v, want ErrAirgapPullDisabled", err)
		}
		stats := hub.CacheStats()
		if stats.Entries != 0 || stats.Aliases != 0 || stats.Expirations == 0 {
			t.Fatalf("expiry stats = %+v", stats)
		}
		if extractor.PullCount() != 0 {
			t.Fatalf("expired airgap scan pulled %d time(s)", extractor.PullCount())
		}
	})
}

func TestProvenanceMismatchRejection(t *testing.T) {
	const registry = "registry.example.com"
	const repository = "org/app"
	digest := testSHA256("prov-manifest")
	indexDigest := testSHA256("prov-index")
	otherDigest := testSHA256("other")
	hub := newTestHubScanner(t, HubScannerConfig{
		Enabled:             true,
		AllowedRegistries:   []string{registry},
		AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
	})
	key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
	valid := stampTestInventory(makeTestInventory(digest, "", "linux", "amd64", "pkg", "1.0.0"), registry, repository)

	cases := []struct {
		name   string
		key    DigestCacheKey
		mutate func(*ExtractedInventory)
	}{
		{"unverified", key, func(inv *ExtractedInventory) { inv.DigestVerified = false }},
		{"registry mismatch", key, func(inv *ExtractedInventory) { inv.Meta.Registry = "other.example.com" }},
		{"repository mismatch", key, func(inv *ExtractedInventory) { inv.Meta.Repository = "org/other" }},
		{"digest mismatch", key, func(inv *ExtractedInventory) { inv.Meta.Digest = otherDigest }},
		{"platform mismatch", key, func(inv *ExtractedInventory) { inv.Meta.Arch = "arm64" }},
		{"invalid meta digest", key, func(inv *ExtractedInventory) { inv.Meta.Digest = "v1.0" }},
		{"invalid index digest", key, func(inv *ExtractedInventory) { inv.Meta.IndexDigest = "sha256:short" }},
		{"index equals digest", key, func(inv *ExtractedInventory) { inv.Meta.IndexDigest = inv.Meta.Digest }},
		{"requested index mismatch", DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: indexDigest, Platform: "linux/amd64"}, func(inv *ExtractedInventory) {
			inv.Meta.IndexDigest = otherDigest
		}},
		{"index digest as put key", DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: indexDigest, Platform: "linux/amd64"}, func(inv *ExtractedInventory) {
			inv.Meta.IndexDigest = indexDigest
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := cloneInventory(valid)
			tc.mutate(&inv)
			if err := hub.PutInventory(tc.key, repository, inv); !errors.Is(err, ErrProvenanceMismatch) {
				t.Fatalf("PutInventory err = %v, want ErrProvenanceMismatch", err)
			}
		})
	}
	if stats := hub.CacheStats(); stats.Entries != 0 || stats.Aliases != 0 {
		t.Fatalf("rejected provenance changed cache stats: %+v", stats)
	}
	tagKey := key
	tagKey.ManifestDigest = "latest"
	if err := hub.PutInventory(tagKey, repository, valid); !errors.Is(err, ErrDigestRequired) {
		t.Fatalf("tag key err = %v, want ErrDigestRequired", err)
	}

	extractor := &testOCIInventoryExtractor{
		base:           valid,
		manifestDigest: digest,
		mutate: func(inv *ExtractedInventory, ref Reference) error {
			inv.Meta.Repository = "org/hijacked"
			return nil
		},
	}
	pullHub := newTestHubScanner(t, HubScannerConfig{
		Enabled:             true,
		AllowedRegistries:   []string{registry},
		AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
		PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
	})
	if _, err := pullHub.ScanDigest(context.Background(), key, repository, cleanScanOpts()); !errors.Is(err, ErrProvenanceMismatch) {
		t.Fatalf("ScanDigest provenance mismatch err = %v, want ErrProvenanceMismatch", err)
	}
	if extractor.PullCount() != 1 {
		t.Fatalf("pulls = %d, want 1", extractor.PullCount())
	}
	if _, err := pullHub.ReevaluateCached(context.Background(), ReevaluateRequest{
		WorkspaceID: "ws1", Registry: registry, Repository: repository, Digest: digest, Platform: "linux/amd64",
	}, cleanScanOpts()); !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("mismatched inventory was cached: %v", err)
	}

	dockerTar := buildDockerSaveArchive(t)
	preloadHub := newTestHubScanner(t, HubScannerConfig{
		Enabled:             true,
		AllowedRegistries:   []string{registry},
		AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
	})
	if _, err := preloadHub.PreloadLocalOCI(context.Background(), "ws1", registry, repository, dockerTar, "linux/amd64", DefaultExtractLimits()); err == nil {
		t.Fatal("PreloadLocalOCI accepted a Docker save archive")
	}
	if stats := preloadHub.CacheStats(); stats.Entries != 0 {
		t.Fatalf("rejected Docker save preload cached entries: %+v", stats)
	}
	if _, err := ExtractLocalOCI(context.Background(), dockerTar, "linux/amd64", DefaultExtractLimits()); err == nil || !strings.Contains(strings.ToLower(err.Error()), "docker") {
		t.Fatalf("ExtractLocalOCI Docker save err = %v", err)
	}
}

func TestSingleflightCoalescingIsolationAndWorkerPoolBound(t *testing.T) {
	const registry = "registry.example.com"
	digest := testSHA256("coalesce")
	base := makeTestInventory(digest, "", "linux", "amd64", "pkg", "1.0.0")

	t.Run("same key coalesces to one pull", func(t *testing.T) {
		extractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest, delay: 80 * time.Millisecond}
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		const workers = 8
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				report, err := hub.ScanDigest(context.Background(), key, "org/app", cleanScanOpts())
				if err != nil {
					errs <- err
					return
				}
				if !report.DigestVerified || report.Image.Repository != "org/app" {
					errs <- errors.New("unexpected report metadata")
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent ScanDigest: %v", err)
		}
		if extractor.PullCount() != 1 {
			t.Fatalf("coalesced pulls = %d, want 1", extractor.PullCount())
		}
	})

	t.Run("cache miss and flight registration are atomic", func(t *testing.T) {
		key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		for round := 0; round < 25; round++ {
			extractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest}
			hub := newTestHubScanner(t, HubScannerConfig{
				Enabled:             true,
				AllowedRegistries:   []string{registry},
				AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
				PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
			})
			const workers = 16
			start := make(chan struct{})
			var wg sync.WaitGroup
			errs := make(chan error, workers)
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if _, err := hub.ScanDigest(context.Background(), key, "org/app", cleanScanOpts()); err != nil {
						errs <- err
					}
				}()
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatalf("round %d: %v", round, err)
			}
			if got := extractor.PullCount(); got != 1 {
				t.Fatalf("round %d: pulls = %d, want 1", round, got)
			}
		}
	})

	t.Run("different workspaces and repositories never share flights", func(t *testing.T) {
		wsExtractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest, delay: 60 * time.Millisecond}
		wsHub := newTestHubScanner(t, HubScannerConfig{
			Enabled:           true,
			AllowedRegistries: []string{registry},
			AllowedRepositories: map[string][]string{
				"ws1": {registry + "/org/*"},
				"ws2": {registry + "/org/*"},
			},
			PullerFactory: func(string, *AuthStore) (ImageExtractor, error) { return wsExtractor, nil },
		})
		key1 := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		key2 := key1
		key2.WorkspaceID = "ws2"
		runPair := func(first, second DigestCacheKey) {
			t.Helper()
			var wg sync.WaitGroup
			start := make(chan struct{})
			errs := make(chan error, 2)
			for _, key := range []DigestCacheKey{first, second} {
				wg.Add(1)
				go func(key DigestCacheKey) {
					defer wg.Done()
					<-start
					_, err := wsHub.ScanDigest(context.Background(), key, "org/app", cleanScanOpts())
					if err != nil {
						errs <- err
					}
				}(key)
			}
			close(start)
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatalf("parallel ScanDigest: %v", err)
			}
		}
		runPair(key1, key2)
		if wsExtractor.PullCount() != 2 {
			t.Fatalf("different workspace pulls = %d, want 2", wsExtractor.PullCount())
		}

		repoExtractor := &testOCIInventoryExtractor{base: base, manifestDigest: digest, delay: 60 * time.Millisecond}
		repoHub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return repoExtractor, nil },
		})
		keyRepo := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: digest, Platform: "linux/amd64"}
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make(chan error, 2)
		for _, repo := range []string{"org/a", "org/b"} {
			wg.Add(1)
			go func(repo string) {
				defer wg.Done()
				<-start
				report, err := repoHub.ScanDigest(context.Background(), keyRepo, repo, cleanScanOpts())
				if err != nil {
					errs <- err
					return
				}
				if report.Image.Repository != repo {
					errs <- errors.New("repository metadata leaked")
				}
			}(repo)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("parallel repository ScanDigest: %v", err)
		}
		if repoExtractor.PullCount() != 2 {
			t.Fatalf("different repository pulls = %d, want 2", repoExtractor.PullCount())
		}
		if stats := repoHub.CacheStats(); stats.Entries != 1 {
			t.Fatalf("shared canonical entries = %d, want 1", stats.Entries)
		}
	})

	t.Run("worker pool bounds concurrent pulls", func(t *testing.T) {
		var active, peak atomic.Int32
		extractor := &testOCIInventoryExtractor{
			base:   ExtractedInventory{Packages: []ImagePackage{{Name: "pkg", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"}}, DigestVerified: true},
			delay:  60 * time.Millisecond,
			active: &active,
			peak:   &peak,
		}
		hub := newTestHubScanner(t, HubScannerConfig{
			Enabled:             true,
			AllowedRegistries:   []string{registry},
			AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
			MaxConcurrentPulls:  2,
			PullerFactory:       func(string, *AuthStore) (ImageExtractor, error) { return extractor, nil },
		})
		const workers = 8
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			key := DigestCacheKey{WorkspaceID: "ws1", Registry: registry, ManifestDigest: testSHA256("worker-" + string(rune('a'+i))), Platform: "linux/amd64"}
			wg.Add(1)
			go func(key DigestCacheKey) {
				defer wg.Done()
				<-start
				if _, err := hub.ScanDigest(context.Background(), key, "org/app", cleanScanOpts()); err != nil {
					errs <- err
				}
			}(key)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("worker pool ScanDigest: %v", err)
		}
		if extractor.PullCount() != workers {
			t.Fatalf("pulls = %d, want %d", extractor.PullCount(), workers)
		}
		if peak.Load() > 2 {
			t.Fatalf("peak concurrent pulls = %d, want <= 2", peak.Load())
		}
	})
}

func TestFindingsIdentityLimitationsAndDockerSave(t *testing.T) {
	t.Run("evaluate packages identity and limitations", func(t *testing.T) {
		osv := &recordingOSV{results: map[osvResultKey][]analyzer.Vulnerability{
			{name: "next", version: "15.3.3", eco: "npm"}: {{ID: "CVE-2025-55182", Summary: "React2Shell", Severity: models.SeverityCritical, Aliases: []string{"GHSA-react2shell"}}},
		}}
		report, err := EvaluatePackages(context.Background(), ImageMetadata{Reference: "test:1"}, []ImagePackage{{
			Name: "next", Version: "15.3.3", Ecosystem: "npm", Manager: "npm",
		}}, nil, ScanOptions{OSV: osv, IsKEV: func(string) bool { return false }})
		if err != nil {
			t.Fatalf("EvaluatePackages: %v", err)
		}
		if report.DigestVerified {
			t.Fatal("EvaluatePackages report must not be digest verified")
		}
		if report.FindingOrigin != FindingOriginOCIImage {
			t.Fatalf("finding origin = %q", report.FindingOrigin)
		}
		wantLimitations := []string{
			"OCI image findings represent immutable image layers (finding_origin=oci_image), not live host or container filesystem observations.",
			"Lockfile entries do not prove runtime module loading, and package.json ranges do not establish installed versions.",
		}
		if len(report.Limitations) != 2 || report.Limitations[0] != wantLimitations[0] || report.Limitations[1] != wantLimitations[1] {
			t.Fatalf("limitations = %v", report.Limitations)
		}
		if len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].FindingOrigin != FindingOriginOCIImage {
			t.Fatalf("vulnerabilities = %+v", report.Vulnerabilities)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"digest_verified":false`) {
			t.Fatalf("digest_verified false missing from wire JSON: %s", raw)
		}
		if !strings.Contains(string(raw), `"finding_origin":"oci_image"`) {
			t.Fatalf("finding_origin missing from wire JSON: %s", raw)
		}
	})

	t.Run("docker save is honestly uncorrelated", func(t *testing.T) {
		tarPath := buildDockerSaveArchive(t)
		report, err := ScanLocalArchive(context.Background(), tarPath, cleanScanOpts())
		if err != nil {
			t.Fatalf("ScanLocalArchive docker save: %v", err)
		}
		if report.DigestVerified || report.Image.Digest != "" {
			t.Fatalf("docker save digest verified=%v digest=%q", report.DigestVerified, report.Image.Digest)
		}
		if report.CorrelationStatus != CorrelationStatusUncorrelated || report.CorrelationReason != "docker_save_missing_verified_manifest_digest" {
			t.Fatalf("docker save correlation = %q / %q", report.CorrelationStatus, report.CorrelationReason)
		}
		if report.FindingOrigin != FindingOriginOCIImage || len(report.Limitations) != 2 {
			t.Fatalf("docker save identity = %q limitations=%v", report.FindingOrigin, report.Limitations)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"digest_verified":false`) {
			t.Fatalf("docker save JSON missing digest_verified false: %s", raw)
		}
		CorrelateScanReport(&report, []RunningContainerTarget{{
			ContainerID: "c1", State: "running", ImageDigest: testSHA256("any"), Platform: "linux/amd64",
		}})
		if report.CorrelationStatus != CorrelationStatusUncorrelated || report.CorrelationReason != "docker_save_missing_verified_manifest_digest" || len(report.CorrelatedContainers) != 0 {
			t.Fatalf("docker save correlation after correlate = %q / %q / %+v", report.CorrelationStatus, report.CorrelationReason, report.CorrelatedContainers)
		}
	})

	t.Run("OCI layout and archive verify digest and correlate", func(t *testing.T) {
		dir, image := buildNextLayout(t)
		inv, err := ExtractLocalOCI(context.Background(), dir, "linux/amd64", DefaultExtractLimits())
		if err != nil {
			t.Fatalf("ExtractLocalOCI layout: %v", err)
		}
		if !inv.DigestVerified || inv.Meta.Digest != image.manifestDigest {
			t.Fatalf("layout inventory verified=%v digest=%q", inv.DigestVerified, inv.Meta.Digest)
		}
		report, err := ScanLocalLayout(context.Background(), dir, cleanScanOpts())
		if err != nil {
			t.Fatalf("ScanLocalLayout: %v", err)
		}
		if !report.DigestVerified || report.Image.Digest != image.manifestDigest || report.FindingOrigin != FindingOriginOCIImage {
			t.Fatalf("layout report = %+v", report)
		}
		CorrelateScanReport(&report, []RunningContainerTarget{{
			HostID: "h1", Hostname: "edge-1", ContainerID: "c1", ContainerName: "web", Image: "example.local/test:1.0",
			State: "running", ImageDigest: image.manifestDigest, Platform: "linux/amd64",
		}})
		if report.CorrelationStatus != CorrelationStatusCorrelated || report.CorrelationReason != "verified_manifest_digest_and_platform_match" {
			t.Fatalf("layout correlation = %q / %q", report.CorrelationStatus, report.CorrelationReason)
		}
		if len(report.CorrelatedContainers) != 1 {
			t.Fatalf("correlated containers = %+v", report.CorrelatedContainers)
		}
		correlated := report.CorrelatedContainers[0]
		if correlated.ContainerID != "c1" || correlated.Platform != "linux/amd64" || correlated.PlatformSource != "container_explicit" || correlated.MatchedDigest != image.manifestDigest {
			t.Fatalf("correlation entry = %+v", correlated)
		}

		tarPath := filepath.Join(t.TempDir(), "layout.tar")
		writeOCILayoutTar(t, tarPath, image)
		archiveReport, err := ScanLocalArchive(context.Background(), tarPath, cleanScanOpts())
		if err != nil {
			t.Fatalf("ScanLocalArchive OCI: %v", err)
		}
		if !archiveReport.DigestVerified || archiveReport.Image.Digest != image.manifestDigest {
			t.Fatalf("archive report verified=%v digest=%q", archiveReport.DigestVerified, archiveReport.Image.Digest)
		}
		archiveInv, err := ExtractLocalOCI(context.Background(), tarPath, "linux/amd64", DefaultExtractLimits())
		if err != nil {
			t.Fatalf("ExtractLocalOCI archive: %v", err)
		}
		if !archiveInv.DigestVerified || archiveInv.Meta.Digest != image.manifestDigest {
			t.Fatalf("archive inventory = %+v", archiveInv)
		}
	})

	t.Run("uncorrelated gates", func(t *testing.T) {
		digest := testSHA256("verified-image")
		indexDigest := testSHA256("verified-index")
		baseReport := func() ScanReport {
			return ScanReport{
				Image: ImageMetadata{
					Reference:  "registry.example.com/org/app@" + digest,
					Registry:   "registry.example.com",
					Repository: "org/app",
					Digest:     digest,
					OS:         "linux",
					Arch:       "amd64",
				},
				DigestVerified: true,
				FindingOrigin:  FindingOriginOCIImage,
			}
		}
		cases := []struct {
			name   string
			target RunningContainerTarget
		}{
			{"stopped", RunningContainerTarget{ContainerID: "c1", State: "exited", ImageDigest: digest, Platform: "linux/amd64"}},
			{"wrong platform", RunningContainerTarget{ContainerID: "c1", State: "running", ImageDigest: digest, Platform: "linux/arm64"}},
			{"tag only", RunningContainerTarget{ContainerID: "c1", State: "running", ImageDigest: "registry.example.com/org/app:latest", Platform: "linux/amd64"}},
			{"config id only", RunningContainerTarget{ContainerID: "c1", State: "running", ImageDigest: strings.Repeat("a", 64), Platform: "linux/amd64"}},
			{"missing platform", RunningContainerTarget{ContainerID: "c1", State: "running", ImageDigest: digest}},
			{"invalid platform", RunningContainerTarget{ContainerID: "c1", State: "running", ImageDigest: digest, Platform: "Linux/AMD64"}},
			{"missing state", RunningContainerTarget{ContainerID: "c1", ImageDigest: digest, Platform: "linux/amd64"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				report := baseReport()
				CorrelateScanReport(&report, []RunningContainerTarget{tc.target})
				if report.CorrelationStatus != CorrelationStatusUncorrelated || report.CorrelationReason != "no_matching_running_container_digest_and_platform" {
					t.Fatalf("correlation = %q / %q", report.CorrelationStatus, report.CorrelationReason)
				}
				if len(report.CorrelatedContainers) != 0 {
					t.Fatalf("unexpected correlations = %+v", report.CorrelatedContainers)
				}
			})
		}
		reportTagImage := baseReport()
		reportTagImage.Image.Digest = "registry.example.com/org/app:latest"
		CorrelateScanReport(&reportTagImage, []RunningContainerTarget{{
			ContainerID: "c1", State: "running", ImageDigest: "registry.example.com/org/app:latest", Platform: "linux/amd64",
		}})
		if reportTagImage.CorrelationStatus != CorrelationStatusUncorrelated {
			t.Fatalf("tag image digest correlated: %+v", reportTagImage)
		}
		reportNoPlatform := baseReport()
		reportNoPlatform.Image.OS = ""
		reportNoPlatform.Image.Arch = ""
		CorrelateScanReport(&reportNoPlatform, []RunningContainerTarget{{
			ContainerID: "c1", State: "running", ImageDigest: digest, Platform: "linux/amd64",
		}})
		if reportNoPlatform.CorrelationStatus != CorrelationStatusUncorrelated {
			t.Fatalf("missing image platform correlated: %+v", reportNoPlatform)
		}
		reportIndex := baseReport()
		reportIndex.Image.IndexDigest = indexDigest
		CorrelateScanReport(&reportIndex, []RunningContainerTarget{{
			HostID: "h1", ContainerID: "c2", State: "running", ImageDigest: "registry.example.com/org/app@" + indexDigest,
			Platform: "linux/amd64", PlatformSource: "host_inferred",
		}})
		if reportIndex.CorrelationStatus != CorrelationStatusCorrelated || len(reportIndex.CorrelatedContainers) != 1 {
			t.Fatalf("index digest correlation failed: %+v", reportIndex)
		}
		if reportIndex.CorrelatedContainers[0].MatchedDigest != indexDigest || reportIndex.CorrelatedContainers[0].PlatformSource != "host_inferred" {
			t.Fatalf("index digest correlation = %+v", reportIndex.CorrelatedContainers[0])
		}
	})

	t.Run("correlation dedupe sort and cap", func(t *testing.T) {
		digest := testSHA256("cap-image")
		report := ScanReport{
			Image:          ImageMetadata{Digest: digest, OS: "linux", Arch: "amd64"},
			DigestVerified: true,
		}
		targets := make([]RunningContainerTarget, 0, MaxCorrelatedContainers+11)
		for i := 0; i < MaxCorrelatedContainers+10; i++ {
			targets = append(targets, RunningContainerTarget{
				HostID:      "h1",
				ContainerID: fmt.Sprintf("c%05d", i),
				State:       "running",
				ImageDigest: digest,
				Platform:    "linux/amd64",
			})
		}
		duplicate := targets[0]
		targets = append(targets, duplicate)
		CorrelateScanReport(&report, targets)
		if report.CorrelationStatus != CorrelationStatusCorrelated {
			t.Fatalf("status = %q", report.CorrelationStatus)
		}
		if len(report.CorrelatedContainers) != MaxCorrelatedContainers {
			t.Fatalf("correlated count = %d, want %d", len(report.CorrelatedContainers), MaxCorrelatedContainers)
		}
		for i := 1; i < len(report.CorrelatedContainers); i++ {
			prev := report.CorrelatedContainers[i-1]
			cur := report.CorrelatedContainers[i]
			if prev.HostID > cur.HostID || (prev.HostID == cur.HostID && prev.ContainerID > cur.ContainerID) {
				t.Fatalf("correlations not sorted: %q > %q", prev.ContainerID, cur.ContainerID)
			}
		}
	})
}

func TestTargetsFromSnapshotAndDigestExtraction(t *testing.T) {
	digest := testSHA256("snapshot-image")
	configID := testSHA256("config-id")
	report := ScanReport{
		Image:          ImageMetadata{Digest: digest, OS: "linux", Arch: "amd64"},
		DigestVerified: true,
	}
	snap := models.Snapshot{
		HostID: "host-1",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "edge-1", OS: "linux", Arch: "x86_64"},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{
					{
						ID: "c1", Name: "web", Image: "ghcr.io/org/app:1.0", ImageID: configID,
						ImageDigest: digest, State: "running",
					},
					{
						ID: "c2", Name: "stopped", Image: "ghcr.io/org/app:1.0", ImageID: configID,
						ImageDigest: digest, State: "exited",
					},
					{
						ID: "c3", Name: "tagonly", Image: "ghcr.io/org/app:latest", ImageID: configID,
						State: "RUNNING",
					},
				},
			},
		},
	}
	targets := TargetsFromSnapshot(snap)
	if len(targets) != 2 {
		t.Fatalf("targets = %+v", targets)
	}
	if targets[0].ContainerID != "c1" || targets[0].HostID != "host-1" || targets[0].Hostname != "edge-1" ||
		targets[0].ImageDigest != digest || targets[0].Platform != "linux/amd64" || targets[0].PlatformSource != "host_inferred" {
		t.Fatalf("first target = %+v", targets[0])
	}
	if targets[1].ContainerID != "c3" || targets[1].ImageDigest != "" || targets[1].Platform != "linux/amd64" {
		t.Fatalf("tag-only target = %+v", targets[1])
	}
	CorrelateScanReport(&report, targets)
	if report.CorrelationStatus != CorrelationStatusCorrelated || len(report.CorrelatedContainers) != 1 {
		t.Fatalf("snapshot correlation = %q / %+v", report.CorrelationStatus, report.CorrelatedContainers)
	}
	if report.CorrelatedContainers[0].ContainerID != "c1" || report.CorrelatedContainers[0].PlatformSource != "host_inferred" {
		t.Fatalf("snapshot correlation entry = %+v", report.CorrelatedContainers[0])
	}

	missingHost := snap
	missingHost.Facts.Host = models.HostMetadata{Hostname: "edge-2"}
	missingTargets := TargetsFromSnapshot(missingHost)
	if len(missingTargets) != 2 || missingTargets[0].Platform != "" || missingTargets[0].PlatformSource != "" {
		t.Fatalf("missing host platform targets = %+v", missingTargets)
	}
	reportMissing := ScanReport{Image: ImageMetadata{Digest: digest, OS: "linux", Arch: "amd64"}, DigestVerified: true}
	CorrelateScanReport(&reportMissing, missingTargets)
	if reportMissing.CorrelationStatus != CorrelationStatusUncorrelated {
		t.Fatalf("missing host platform correlated: %+v", reportMissing)
	}

	badArch := snap
	badArch.Facts.Host.Arch = "mips"
	if got := TargetsFromSnapshot(badArch); len(got) == 0 || got[0].Platform != "" || got[0].PlatformSource != "" {
		t.Fatalf("unrecognized arch targets = %+v", got)
	}

	digestCases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{digest, digest, true},
		{"ghcr.io/org/app@" + digest, digest, true},
		{"ghcr.io/org/app:1.0", "", false},
		{strings.Repeat("a", 64), "", false},
		{"sha256:ABCDEF" + strings.Repeat("0", 58), "", false},
		{"sha256:short", "", false},
		{"@sha256:" + strings.Repeat("b", 64), "", false},
		{"", "", false},
	}
	for _, tc := range digestCases {
		got, ok := ExtractVerifiedDigest(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ExtractVerifiedDigest(%q) = %q, %v; want %q, %v", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAmbiguousSingleLabelRegistryRejectedBeforePull(t *testing.T) {
	const registry = "registry.example.com"
	digest := testSHA256("ambiguous-registry")
	if _, err := ValidateHubRegistryHost("myreg"); err == nil {
		t.Fatal("ValidateHubRegistryHost accepted single-label myreg")
	}
	for _, host := range []string{"localhost", "localhost:5000", "registry.example.com", "127.0.0.1", "myreg:5000"} {
		if _, err := ValidateHubRegistryHost(host); err != nil {
			t.Fatalf("ValidateHubRegistryHost(%q): %v", host, err)
		}
	}
	if _, err := ValidateDigestCacheKey(DigestCacheKey{
		WorkspaceID: "ws1", Registry: "myreg", ManifestDigest: digest, Platform: "linux/amd64",
	}); !errors.Is(err, ErrRegistryNotAllowed) {
		t.Fatalf("ValidateDigestCacheKey single-label err = %v, want ErrRegistryNotAllowed", err)
	}
	if _, err := NewHubScanner(HubScannerConfig{Enabled: true, AllowedRegistries: []string{"myreg"}}); err == nil {
		t.Fatal("NewHubScanner accepted single-label allowed registry")
	}

	extractor := &testOCIInventoryExtractor{base: makeTestInventory(digest, "", "linux", "amd64", "pkg", "1.0.0"), manifestDigest: digest}
	factoryCalls := 0
	hub := newTestHubScanner(t, HubScannerConfig{
		Enabled:             true,
		AllowedRegistries:   []string{registry},
		AllowedRepositories: map[string][]string{"ws1": {registry + "/org/*"}},
		AuthorizeRepository: func(context.Context, string, string, string) error { return nil },
		PullerFactory: func(string, *AuthStore) (ImageExtractor, error) {
			factoryCalls++
			return extractor, nil
		},
	})
	key := DigestCacheKey{WorkspaceID: "ws1", Registry: "myreg", ManifestDigest: digest, Platform: "linux/amd64"}
	if _, err := hub.ScanDigest(context.Background(), key, "org/app", cleanScanOpts()); !errors.Is(err, ErrRegistryNotAllowed) {
		t.Fatalf("ScanDigest ambiguous registry err = %v, want ErrRegistryNotAllowed", err)
	}
	if _, err := hub.runDigestPull(context.Background(), key, "org/app", cleanScanOpts()); err == nil {
		t.Fatal("runDigestPull accepted ambiguous registry")
	}
	if factoryCalls != 0 || extractor.PullCount() != 0 {
		t.Fatalf("ambiguous registry reached puller: factory=%d pulls=%d", factoryCalls, extractor.PullCount())
	}
}

func TestRegistryExtractImageIdentityMetadata(t *testing.T) {
	layer := buildTar(t, []tarEntry{
		{name: "etc/os-release", body: []byte("ID=alpine\nVERSION_ID=3.19\n")},
		{name: "lib/apk/db/installed", body: []byte("P:busybox\nV:1.36.1-r5\nA:x86_64\n\n")},
	})
	image := buildTestImage(t, testImageSpec{layers: [][]byte{layer}, compress: true})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/manifests/") {
			w.Header().Set("Content-Type", image.mediaType)
			w.Header().Set("Docker-Content-Digest", image.manifestDigest)
			_, _ = w.Write(image.manifest)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/v2/") && strings.Contains(req.URL.Path, "/blobs/") {
			digest := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
			if digest == image.configDigest {
				_, _ = w.Write(image.config)
				return
			}
			for i, layerDigest := range image.layerDigests {
				if digest == layerDigest {
					_, _ = w.Write(image.layers[i])
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	regHost := serverURL.Host
	client, err := NewRegistryClient(ClientOptions{
		CACertPEM:     certPEM(t, server.Certificate()),
		AllowLoopback: true,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := client.ExtractImage(context.Background(), regHost+"/demo/app:1.0", "linux/amd64", DefaultExtractLimits())
	if err != nil {
		t.Fatalf("ExtractImage: %v", err)
	}
	if !inv.DigestVerified || inv.Meta.Registry != regHost || inv.Meta.Repository != "demo/app" || inv.Meta.Digest != image.manifestDigest {
		t.Fatalf("ExtractImage identity = %+v verified=%v", inv.Meta, inv.DigestVerified)
	}
	report, err := client.ScanImage(context.Background(), regHost+"/demo/app:1.0", cleanScanOpts())
	if err != nil {
		t.Fatalf("ScanImage: %v", err)
	}
	if !report.DigestVerified || report.Image.Registry != regHost || report.Image.Repository != "demo/app" || report.FindingOrigin != FindingOriginOCIImage {
		t.Fatalf("ScanImage report identity = %+v verified=%v origin=%q", report.Image, report.DigestVerified, report.FindingOrigin)
	}
}
