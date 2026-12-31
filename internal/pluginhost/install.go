package pluginhost

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const installLockName = ".install.lock"

type InstallOptions struct {
	BundlePath, PluginDir, Platform, CurrentVulnfrogVersion string
	Keyring                                                 *Keyring
	AllowUnsignedDev, AirgapMode                            bool
}

type InstallResult struct {
	Entry    LockEntry `json:"entry"`
	Manifest Manifest  `json:"manifest"`
}

func readBundle(path string) (map[string][]byte, error) {
	local := filepath.ToSlash(path)
	if path == "" || strings.Contains(strings.TrimPrefix(path, filepath.VolumeName(path)), ":") ||
		strings.HasPrefix(strings.TrimSpace(local), "//") || strings.Contains(local, "\\") {
		return nil, errors.New("offline plugin install requires a local bundle file")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := openLocalFile(abs)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBundleBytes+(2<<20) {
		return nil, errors.New("invalid plugin bundle type or size")
	}
	br := bufio.NewReader(f)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	gz.Multistream(false)
	limited := &io.LimitedReader{R: gz, N: maxBundleBytes + 1}
	tr := tar.NewReader(limited)
	files := make(map[string][]byte)
	remaining := int64(maxBundleBytes)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(files) >= maxBundleEntries || !safeFilename(hdr.Name) || hdr.Typeflag != tar.TypeReg || hdr.Linkname != "" {
			return nil, errors.New("invalid or excessive plugin archive entries")
		}
		if _, duplicate := files[hdr.Name]; duplicate {
			return nil, fmt.Errorf("duplicate plugin archive entry %q", hdr.Name)
		}
		if limit, metadata := metadataLimits[hdr.Name]; hdr.Size <= 0 || hdr.Size > remaining || metadata && hdr.Size > limit {
			return nil, fmt.Errorf("invalid size for archive entry %q", hdr.Name)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		remaining -= int64(len(data))
		files[hdr.Name] = data
	}
	// Consume the gzip trailer and reject hidden payloads after the tar end marker.
	if n, err := io.Copy(io.Discard, limited); err != nil || n != 0 || limited.N == 0 {
		return nil, errors.New("trailing, corrupt or oversized plugin archive")
	}
	if _, err := br.Peek(1); err != io.EOF {
		return nil, errors.New("trailing compressed plugin data")
	}
	return files, nil
}

func checkArtifacts(files map[string][]byte, m Manifest) error {
	checked := make(map[string]string)
	for _, a := range m.Artifacts {
		if _, ok := checked[a.Bin]; !ok {
			data, present := files[a.Bin]
			if !present {
				return fmt.Errorf("missing plugin binary %q", a.Bin)
			}
			digest, err := releaseverify.ParseSHA256SumsStrict(files[ChecksumsFileName], a.Bin)
			if err != nil || digest != shaHex(data) {
				return fmt.Errorf("invalid plugin binary checksum for %q", a.Bin)
			}
			checked[a.Bin] = digest
		}
		if checked[a.Bin] != a.SHA256 {
			return fmt.Errorf("manifest checksum mismatch for %q", a.Bin)
		}
	}
	for name := range files {
		if _, metadata := metadataLimits[name]; !metadata && checked[name] == "" {
			return fmt.Errorf("undeclared plugin binary %q", name)
		}
	}
	return nil
}

func ensureDir(path string) error {
	if err := checkDir(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := ensureDir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return checkDir(path)
}

func privatePluginDir(path string, managed bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSticky != 0 {
		return errors.New("expected a private plugin directory")
	}
	if info.Mode().Perm() == 0o700 {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	if opened, err := dir.Stat(); err != nil || !os.SameFile(info, opened) {
		return errors.New("plugin directory changed during install")
	}
	if !managed {
		names, err := dir.Readdirnames(-1)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, name := range names {
			if name != installLockName {
				return errors.New("refusing to change permissions on a nonempty unmanaged directory")
			}
		}
	}
	return dir.Chmod(0o700)
}

func stageFiles(dir, bin string, files map[string][]byte) error {
	for name, data := range files {
		mode := os.FileMode(0o644)
		if name == bin {
			mode = 0o755
		} else if _, metadata := metadataLimits[name]; !metadata {
			continue
		}
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		if _, err = f.Write(data); err == nil {
			err = f.Chmod(mode)
		}
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	return releaseverify.SyncDir(dir)
}

func (v *VerifyResult) entry() LockEntry {
	return LockEntry{
		Name: v.Name, Version: v.Version, Platform: v.Platform, BinPath: v.BinPath,
		SHA256: v.SHA256, SignerKeyID: v.SignerKeyID, UnsignedDev: v.UnsignedDev,
	}
}

func InstallOfflineBundle(opts InstallOptions) (*InstallResult, error) {
	files, err := readBundle(opts.BundlePath)
	if err != nil {
		return nil, err
	}
	root, err := pluginDir(opts.PluginDir, releaseverify.FileTrustOptions{})
	if err != nil {
		return nil, err
	}
	v, err := verifyMetadata(VerifyOptions{
		PluginDir: root, Platform: opts.Platform, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion,
		Keyring: opts.Keyring, AllowUnsignedDev: opts.AllowUnsignedDev, Mode: ModeCLI,
	}, files)
	if err != nil {
		return nil, err
	}
	if opts.AirgapMode && !v.Manifest.Capabilities.SupportsAirgap {
		return nil, errors.New("plugin does not support airgap mode")
	}
	if err := checkArtifacts(files, v.Manifest); err != nil {
		return nil, err
	}
	if err := ensureDir(root); err != nil {
		return nil, err
	}
	unlock, err := lockDir(root)
	if err != nil {
		return nil, err
	}
	defer unlock()
	lockPath := filepath.Join(root, LockfileName)
	lf, err := LoadLockfile(lockPath)
	if err != nil {
		return nil, err
	}
	if err := privatePluginDir(root, len(lf.Plugins) > 0); err != nil {
		return nil, err
	}
	old, installed := lf.Plugins[v.Name]
	if installed {
		cmp, err := version.CompareVersionStrings(v.Version, old.Version)
		if err != nil || cmp < 0 {
			return nil, fmt.Errorf("refusing downgrade of %s from %s to %s", v.Name, old.Version, v.Version)
		}
	}
	live := filepath.Join(root, v.Name)
	info, err := os.Lstat(live)
	replacing := err == nil
	if replacing && (!installed || !info.IsDir()) {
		return nil, errors.New("refusing to replace an unmanaged path or symlink")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	staged, err := os.MkdirTemp(root, ".install-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staged)
	if err := stageFiles(staged, filepath.Base(v.BinPath), files); err != nil {
		return nil, err
	}
	entry := v.entry()
	entry.InstalledAt = time.Now().UTC().Format(time.RFC3339Nano)
	lf.Plugins[v.Name] = entry
	if err := publishDir(staged, live, replacing); err != nil {
		return nil, err
	}
	if committed, err := saveLockfile(lockPath, lf); err != nil {
		if !committed {
			return nil, errors.Join(err, publishDir(live, staged, replacing))
		}
		return nil, err
	}
	return &InstallResult{Entry: entry, Manifest: v.Manifest}, nil
}

func RemovePlugin(dir, name string) error {
	if err := ValidatePluginName(name); err != nil {
		return err
	}
	root, err := pluginDir(dir, releaseverify.FileTrustOptions{})
	if err != nil {
		return err
	}
	unlock, err := lockDir(root)
	if err != nil {
		return err
	}
	defer unlock()
	lockPath := filepath.Join(root, LockfileName)
	lf, err := LoadLockfile(lockPath)
	if err != nil {
		return err
	}
	if _, installed := lf.Plugins[name]; !installed {
		return fmt.Errorf("plugin %q is not installed", name)
	}
	live := filepath.Join(root, name)
	info, err := os.Lstat(live)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(lf.Plugins, name)
	if info == nil {
		return SaveLockfileAtomic(lockPath, lf)
	}
	if !info.IsDir() {
		return errors.New("refusing to remove a non-directory plugin path")
	}
	trash, err := os.MkdirTemp(root, ".remove-*")
	if err != nil {
		return err
	}
	defer os.Remove(trash)
	moved := filepath.Join(trash, name)
	if err := os.Rename(live, moved); err != nil {
		return err
	}
	committed, err := saveLockfile(lockPath, lf)
	if !committed {
		return errors.Join(err, os.Rename(moved, live))
	}
	return errors.Join(err, os.RemoveAll(moved))
}
