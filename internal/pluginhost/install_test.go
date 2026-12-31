package pluginhost

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"gopkg.in/yaml.v3"
)

func writeManifest(t *testing.T, dir string, m Manifest) {
	t.Helper()
	data, err := yaml.Marshal(m)
	requireOK(t, err)
	requireOK(t, os.WriteFile(filepath.Join(dir, ManifestFileName), data, 0o644))
}

func fixtureOptions(t *testing.T) (PackOptions, InstallOptions) {
	t.Helper()
	dir := t.TempDir()
	writeManifest(t, dir, testManifest())
	requireOK(t, os.WriteFile(filepath.Join(dir, "demo-bin"), []byte("#!/bin/sh\necho verified\n"), 0o755))
	key := signingKey(t)
	ring, err := NewKeyring(&key.PublicKey)
	requireOK(t, err)
	bundle := filepath.Join(dir, "demo.tar.gz")
	return PackOptions{SourceDir: dir, OutputPath: bundle, SignKey: key},
		InstallOptions{BundlePath: bundle, PluginDir: filepath.Join(dir, "plugins"), Keyring: ring, AirgapMode: true, CurrentVulnfrogVersion: "v0.23.0"}
}

func saveArchive(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	var buf bytes.Buffer
	requireOK(t, writeArchive(&buf, files))
	requireOK(t, os.WriteFile(path, buf.Bytes(), 0o600))
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	requireOK(t, err)
	return data
}

func TestPackDeterminismAndInstall(t *testing.T) {
	pack, opts := fixtureOptions(t)
	requireOK(t, os.Mkdir(opts.PluginDir, 0o755))
	requireOK(t, os.Chmod(opts.PluginDir, 0o755))
	m := testManifest()
	m.Artifacts["freebsd/arm64"] = PlatformArtifact{Bin: "second-bin"}
	requireOK(t, os.WriteFile(filepath.Join(pack.SourceDir, "second-bin"), []byte("other binary"), 0o644))
	writeManifest(t, pack.SourceDir, m)
	first, err := PackBundle(pack)
	requireOK(t, err)
	raw := readFile(t, pack.OutputPath)
	der, err := x509.MarshalPKCS8PrivateKey(pack.SignKey)
	requireOK(t, err)
	pack.SignKey = nil
	pack.SignKeyPath = filepath.Join(pack.SourceDir, "key.pem")
	requireOK(t, os.WriteFile(pack.SignKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	second, err := PackBundle(pack)
	requireOK(t, err)
	if !bytes.Equal(raw, readFile(t, pack.OutputPath)) || first.BundleSHA256 != shaHex(raw) || first.BundleSHA256 != second.BundleSHA256 || first.SignerKeyID != opts.Keyring.KeyIDs()[0] {
		t.Fatal("non-deterministic or incorrectly signed archive")
	}
	files, err := readBundle(pack.OutputPath)
	requireOK(t, err)
	var sums strings.Builder
	sums.WriteString("# vulnfrog-plugin: demo@v1.0.0\n")
	for _, name := range []string{"demo-bin", "plugin.yaml", "second-bin"} {
		fmt.Fprintf(&sums, "%s  %s\n", shaHex(files[name]), name)
	}
	if string(files[ChecksumsFileName]) != sums.String() {
		t.Fatal("noncanonical sums")
	}
	result, err := InstallOfflineBundle(opts)
	requireOK(t, err)
	if result.Entry.SHA256 != first.Artifacts[CurrentPlatform()] || result.Manifest.Artifacts[CurrentPlatform()].SHA256 != result.Entry.SHA256 {
		t.Fatal("wrong installed digest")
	}
	dir := filepath.Dir(result.Entry.BinPath)
	for path, want := range map[string]os.FileMode{
		opts.PluginDir: 0o700, dir: 0o700, result.Entry.BinPath: 0o755, filepath.Join(opts.PluginDir, LockfileName): 0o600,
		filepath.Join(dir, ManifestFileName): 0o644, filepath.Join(dir, ChecksumsFileName): 0o644, filepath.Join(dir, SignatureFileName): 0o644,
	} {
		info, err := os.Lstat(path)
		requireOK(t, err)
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode %o, want %o", path, info.Mode().Perm(), want)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "second-bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("installed an unselected platform")
	}
	files["second-bin"][0] ^= 1
	saveArchive(t, pack.OutputPath, files)
	if _, err := InstallOfflineBundle(opts); err == nil {
		t.Fatal("accepted corrupt nonselected binary")
	}
	m.Artifacts[CurrentPlatform()] = PlatformArtifact{Bin: "demo-bin", SHA256: strings.Repeat("0", 64)}
	writeManifest(t, pack.SourceDir, m)
	if _, err := PackBundle(pack); err == nil {
		t.Fatal("ignored preexisting checksum")
	}
	writeManifest(t, pack.SourceDir, testManifest())
	bin := filepath.Join(pack.SourceDir, "demo-bin")
	requireOK(t, os.Remove(bin))
	requireOK(t, os.Symlink("second-bin", bin))
	if _, err := PackBundle(pack); err == nil {
		t.Fatal("packed symlink")
	}
}

func TestIdentityReplayAndCorruption(t *testing.T) {
	pack, opts := fixtureOptions(t)
	m := testManifest()
	m.Name = "b"
	m.Capabilities = Capabilities{}
	writeManifest(t, pack.SourceDir, m)
	_, err := PackBundle(pack)
	requireOK(t, err)
	for _, mutation := range []string{"replay", "version", "signature", "sums", "manifest", "binary", "extra"} {
		t.Run(mutation, func(t *testing.T) {
			files, err := readBundle(pack.OutputPath)
			requireOK(t, err)
			switch mutation {
			case "replay", "version":
				identity := "a@v1.0.0"
				if mutation == "version" {
					identity = "b@v1.0.1"
				}
				sums := bytes.Replace(files[ChecksumsFileName], []byte("b@v1.0.0"), []byte(identity), 1)
				files[ChecksumsFileName] = sums
				files[SignatureFileName] = sign(t, pack.SignKey, sums)
				_, err := opts.Keyring.VerifySignature(sums, files[SignatureFileName])
				requireOK(t, err)
			case "signature":
				files[SignatureFileName][0] ^= 1
			case "sums":
				files[ChecksumsFileName] = append(files[ChecksumsFileName], '\n')
			case "manifest":
				files[ManifestFileName] = append(files[ManifestFileName], '\n')
			case "binary":
				files["demo-bin"][0] ^= 1
			case "extra":
				files["undeclared"] = []byte("data")
			}
			install := opts
			install.BundlePath = filepath.Join(t.TempDir(), "changed.tgz")
			saveArchive(t, install.BundlePath, files)
			install.AllowUnsignedDev = true
			if _, err := InstallOfflineBundle(install); err == nil {
				t.Fatal("installed invalid bundle")
			}
			if _, err := os.Lstat(opts.PluginDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unverified content reached live directory")
			}
		})
	}
}

func TestUpgradeAndDowngrade(t *testing.T) {
	pack, opts := fixtureOptions(t)
	_, err := PackBundle(pack)
	requireOK(t, err)
	old := readFile(t, pack.OutputPath)
	bad := opts
	bad.CurrentVulnfrogVersion = "v0.19.9"
	if _, err := InstallOfflineBundle(bad); err == nil {
		t.Fatal("ignored minimum host version")
	}
	_, err = InstallOfflineBundle(opts)
	requireOK(t, err)
	m := testManifest()
	m.Version = "v1.1.0"
	writeManifest(t, pack.SourceDir, m)
	_, err = PackBundle(pack)
	requireOK(t, err)
	installed, err := InstallOfflineBundle(opts)
	requireOK(t, err)
	requireOK(t, os.WriteFile(pack.OutputPath, old, 0o600))
	if _, err = InstallOfflineBundle(opts); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("downgrade result %v", err)
	}
	all, err := VerifyAllInstalled(opts.PluginDir, VerifyOptions{Keyring: opts.Keyring, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion})
	requireOK(t, err)
	if len(all) != 1 || !all[0].matches(installed.Entry) || all[0].Version != "v1.1.0" {
		t.Fatal("downgrade changed installed plugin")
	}
}

func TestUnsignedAndHubTrust(t *testing.T) {
	pack, opts := fixtureOptions(t)
	script := "#!/bin/sh\nread -r request\necho '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"name\":\"demo\",\"version\":\"v1.0.0\"}}'\n"
	requireOK(t, os.WriteFile(filepath.Join(pack.SourceDir, "demo-bin"), []byte(script), 0o755))
	pack.SignKey = nil
	if _, err := PackBundle(pack); err == nil {
		t.Fatal("packed unsigned by default")
	}
	pack.AllowUnsignedDev = true
	_, err := PackBundle(pack)
	requireOK(t, err)
	ring := opts.Keyring
	opts.Keyring = nil
	if _, err := InstallOfflineBundle(opts); err == nil {
		t.Fatal("installed unsigned by default")
	}
	opts.AllowUnsignedDev = true
	opts.Keyring = ring
	if _, err := InstallOfflineBundle(opts); err == nil {
		t.Fatal("skipped keyring verification")
	}
	opts.Keyring = nil
	installed, err := InstallOfflineBundle(opts)
	requireOK(t, err)
	verify := VerifyOptions{PluginDir: opts.PluginDir, PluginName: "demo", Mode: ModeCLI, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion}
	if _, err := VerifyInstalledPlugin(verify); err == nil {
		t.Fatal("unsigned plugin verified by default")
	}
	verify.AllowUnsignedDev = true
	result, err := VerifyInstalledPlugin(verify)
	requireOK(t, err)
	if !result.UnsignedDev || !installed.Entry.UnsignedDev || result.SignerKeyID != "" {
		t.Fatal("unsigned plugin lost dev marker")
	}
	for _, allow := range []bool{false, true} {
		host, err := NewHost(HostOptions{PluginDir: opts.PluginDir, Mode: ModeCLI, AllowUnsignedDev: allow, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion})
		requireOK(t, err)
		if _, err = host.Load(t.Context(), "demo"); (err == nil) != allow {
			t.Fatalf("unsigned CLI plugin with allow=%v: %v", allow, err)
		}
	}
	verify.Mode = ModeHub
	if _, err := VerifyInstalledPluginForTest(t, verify); err == nil {
		t.Fatal("unsigned hub verification allowed")
	}
	if _, err := VerifyAllInstalled(opts.PluginDir, verify); err == nil {
		t.Fatal("unsigned hub bulk verification allowed")
	}
	if _, err := NewHost(HostOptions{Mode: ModeHub, AllowUnsignedDev: true, TrustOpts: &releaseverify.FileTrustOptions{}}); err == nil {
		t.Fatal("unsigned hub host allowed")
	}
	for _, dir := range []string{"/tmp", "/var/tmp/p", "/home/me", "/var/lib/vulnfrog", "relative", "/usr/../opt/plugins"} {
		if _, err := NewHost(HostOptions{Mode: ModeHub, PluginDir: dir}); err == nil {
			t.Fatalf("accepted unsafe hub root %q", dir)
		}
	}
}

func TestOfflineArchiveLimits(t *testing.T) {
	for _, path := range []string{"https://example.invalid/file", "http://example.invalid", "file:///tmp/plugin", "//server/share", "s3:bucket/file", "HTTPS://example.invalid"} {
		for _, airgap := range []bool{false, true} {
			if _, err := InstallOfflineBundle(InstallOptions{BundlePath: path, AirgapMode: airgap}); err == nil || !strings.Contains(err.Error(), "local bundle") {
				t.Errorf("did not reject URL %q: %v", path, err)
			}
		}
	}
	for _, c := range []struct {
		name  string
		kind  byte
		count int
		size  int64
	}{
		{"../bin", tar.TypeReg, 1, 1}, {"/absolute", tar.TypeReg, 1, 1}, {"nested/bin", tar.TypeReg, 1, 1},
		{"symlink", tar.TypeSymlink, 1, 0}, {"hardlink", tar.TypeLink, 1, 0}, {"device", tar.TypeChar, 1, 0},
		{"fifo", tar.TypeFifo, 1, 0}, {"dir", tar.TypeDir, 1, 0}, {"duplicate", tar.TypeReg, 2, 1},
		{"many", tar.TypeReg, 65, 1}, {"oversized", tar.TypeReg, 1, maxBundleBytes + 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var data bytes.Buffer
			gz := gzip.NewWriter(&data)
			tw := tar.NewWriter(gz)
			for i := range c.count {
				name := c.name
				if c.name == "many" {
					name = fmt.Sprintf("item-%d", i)
				}
				requireOK(t, tw.WriteHeader(&tar.Header{Name: name, Typeflag: c.kind, Size: c.size}))
				if c.size == 1 {
					_, err := tw.Write([]byte{'x'})
					requireOK(t, err)
				}
			}
			if c.size <= maxBundleBytes {
				requireOK(t, tw.Close())
			}
			requireOK(t, gz.Close())
			path := filepath.Join(t.TempDir(), "test.tgz")
			requireOK(t, os.WriteFile(path, data.Bytes(), 0o600))
			if _, err := readBundle(path); err == nil {
				t.Fatal("accepted unsafe tar entry")
			}
		})
	}
}

func TestLockfileAndRemovalNoFollow(t *testing.T) {
	pack, opts := fixtureOptions(t)
	lock := filepath.Join(opts.PluginDir, LockfileName)
	empty, err := LoadLockfile(lock)
	requireOK(t, err)
	if empty.SchemaVersion != 1 || empty.Plugins == nil || len(empty.Plugins) != 0 {
		t.Fatal("invalid default lockfile")
	}
	_, err = PackBundle(pack)
	requireOK(t, err)
	result, err := InstallOfflineBundle(opts)
	requireOK(t, err)
	other := filepath.Join(t.TempDir(), "other")
	requireOK(t, os.Rename(lock, other))
	requireOK(t, os.Symlink(other, lock))
	if _, err := LoadLockfile(lock); err == nil || SaveLockfileAtomic(lock, empty) == nil {
		t.Fatal("followed lockfile symlink")
	}
	requireOK(t, os.Remove(lock))
	requireOK(t, os.Rename(other, lock))
	live := filepath.Dir(result.Entry.BinPath)
	requireOK(t, os.Rename(live, other))
	requireOK(t, os.Symlink(other, live))
	if RemovePlugin(opts.PluginDir, "demo") == nil || RemovePlugin(opts.PluginDir, "../demo") == nil {
		t.Fatal("unsafe removal")
	}
	if _, err := os.Stat(filepath.Join(other, "demo-bin")); err != nil {
		t.Fatal("removed outside target")
	}
	lf, err := LoadLockfile(lock)
	requireOK(t, err)
	entry := lf.Plugins["demo"]
	entry.BinPath = "/tmp/other"
	lf.Plugins["demo"] = entry
	if SaveLockfileAtomic(lock, lf) == nil {
		t.Fatal("accepted invalid lockfile path")
	}
	for _, bad := range []string{`{"schema_version":2,"plugins":{}}`, `{"schema_version":1,"plugins":{"bad":{}}}`, `{"schema_version":1,"plugins":{}}{}`, strings.Repeat(" ", maxLockfileBytes+1)} {
		requireOK(t, os.WriteFile(lock, []byte(bad), 0o600))
		if _, err := LoadLockfile(lock); err == nil {
			t.Fatal("accepted invalid lockfile")
		}
	}
}

func TestHubTrustIgnoresCallerOptions(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewHost(HostOptions{Mode: ModeHub, PluginDir: dir, TrustOpts: &releaseverify.FileTrustOptions{}}); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("hub host accepted caller trust options: %v", err)
	}
	if _, err := VerifyInstalledPlugin(VerifyOptions{Mode: ModeHub, PluginDir: dir, PluginName: "demo", TrustOpts: releaseverify.FileTrustOptions{}}); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("hub verify accepted caller trust options: %v", err)
	}
}

func TestMinVulnfrogVersionFailClosed(t *testing.T) {
	pack, opts := fixtureOptions(t)
	_, err := PackBundle(pack)
	requireOK(t, err)
	_, err = InstallOfflineBundle(opts)
	requireOK(t, err)
	for _, current := range []string{"", "   ", "not-a-version"} {
		_, err := VerifyInstalledPlugin(VerifyOptions{PluginDir: opts.PluginDir, PluginName: "demo", Keyring: opts.Keyring, CurrentVulnfrogVersion: current})
		if err == nil {
			t.Fatalf("accepted current version %q", current)
		}
		if current == "" && !strings.Contains(err.Error(), "plugin requires current vulnfrog version to satisfy min_vulnfrog_version") {
			t.Fatalf("unexpected empty version error: %v", err)
		}
	}
}

func TestInstallOfflineBundleRejectsAirgapUnsupported(t *testing.T) {
	pack, opts := fixtureOptions(t)
	m := testManifest()
	m.Capabilities.SupportsAirgap = false
	writeManifest(t, pack.SourceDir, m)
	_, err := PackBundle(pack)
	requireOK(t, err)
	_, err = InstallOfflineBundle(opts)
	if err == nil || !strings.Contains(err.Error(), "airgap") {
		t.Fatalf("installed non-airgap plugin in airgap mode: %v", err)
	}
}
