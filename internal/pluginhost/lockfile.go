package pluginhost

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

const maxLockfileBytes = 2 << 20

type Lockfile struct {
	SchemaVersion int                  `json:"schema_version"`
	Plugins       map[string]LockEntry `json:"plugins"`
}

type LockEntry struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Platform    string `json:"platform"`
	BinPath     string `json:"bin_path"`
	SHA256      string `json:"sha256"`
	SignerKeyID string `json:"signer_key_id,omitempty"`
	UnsignedDev bool   `json:"unsigned_dev,omitempty"`
	InstalledAt string `json:"installed_at"`
}

func DefaultCLIPluginDir() (string, error) {
	base := os.Getenv("XDG_DATA_HOME")
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "vulnfrog", "plugins"), nil
}

func (lf Lockfile) validate() error {
	if lf.SchemaVersion != 1 || lf.Plugins == nil {
		return errors.New("invalid plugin lockfile schema")
	}
	for name, e := range lf.Plugins {
		if e.Name != name || ValidatePluginName(name) != nil || !validPlatform(e.Platform) || !digestRE.MatchString(e.SHA256) {
			return fmt.Errorf("invalid lock entry for %q", name)
		}
		if _, err := pluginVersion(e.Version); err != nil {
			return err
		}
		if e.UnsignedDev && e.SignerKeyID != "" || !e.UnsignedDev && !digestRE.MatchString(e.SignerKeyID) {
			return fmt.Errorf("invalid signer for %q", name)
		}
		if !filepath.IsAbs(e.BinPath) || e.BinPath != filepath.Clean(e.BinPath) || filepath.Base(filepath.Dir(e.BinPath)) != name ||
			!validBin(filepath.Base(e.BinPath)) || strings.ContainsRune(e.BinPath, 0) {
			return fmt.Errorf("invalid binary path for %q", name)
		}
		if _, err := time.Parse(time.RFC3339Nano, e.InstalledAt); err != nil {
			return fmt.Errorf("invalid install timestamp for %q", name)
		}
	}
	return nil
}

func LoadLockfile(path string) (Lockfile, error) {
	return loadLockfile(path, releaseverify.FileTrustOptions{})
}

func loadLockfile(path string, trust releaseverify.FileTrustOptions) (Lockfile, error) {
	var lf Lockfile
	abs, err := filepath.Abs(path)
	if err != nil {
		return lf, err
	}
	data, err := releaseverify.ReadRegularFileNoFollow(abs, maxLockfileBytes, trust)
	if errors.Is(err, os.ErrNotExist) {
		return Lockfile{SchemaVersion: 1, Plugins: make(map[string]LockEntry)}, nil
	}
	if err != nil {
		return lf, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&lf); err != nil {
		return Lockfile{}, fmt.Errorf("decode plugin lockfile: %w", err)
	}
	if d.Decode(new(any)) != io.EOF {
		return Lockfile{}, errors.New("trailing data in plugin lockfile")
	}
	if err := lf.validate(); err != nil {
		return Lockfile{}, err
	}
	return lf, nil
}

func SaveLockfileAtomic(path string, lf Lockfile) error {
	_, err := saveLockfile(path, lf)
	return err
}

func saveLockfile(path string, lf Lockfile) (bool, error) {
	if err := lf.validate(); err != nil {
		return false, err
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return false, err
	}
	if len(data)+1 > maxLockfileBytes {
		return false, errors.New("plugin lockfile exceeds 2 MiB")
	}
	return atomicWrite(path, func(f *os.File) error {
		_, err := f.Write(append(data, '\n'))
		return err
	})
}

// The boolean distinguishes a committed rename from a subsequent directory sync failure.
func atomicWrite(path string, write func(*os.File) error) (bool, error) {
	dir := filepath.Dir(path)
	if err := checkDir(dir); err != nil {
		return false, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("refusing to replace non-regular file %q", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	f, err := os.CreateTemp(dir, ".plugin-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return false, err
	}
	return true, releaseverify.SyncDir(dir)
}
