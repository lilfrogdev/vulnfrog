//go:build !unix

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxScanBaselineBytes = 16 << 20

// Non-Unix relies on os.Root plus Lstat/Stat/SameFile checks rather than openat(O_NOFOLLOW|O_NONBLOCK) and flock.
func readScanBaselineFile(path string) ([]byte, bool, error) {
	dir, base, err := splitScanBaselinePath(path)
	if err != nil {
		return nil, false, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, fmt.Errorf("open baseline directory: %w", err)
	}
	defer root.Close()
	info, err := root.Lstat(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("inspect baseline file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, errors.New("baseline path must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, false, errors.New("baseline path must be a regular file")
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, false, fmt.Errorf("open baseline file: %w", err)
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat baseline file: %w", err)
	}
	if !stat.Mode().IsRegular() || !os.SameFile(info, stat) {
		return nil, false, errors.New("baseline path changed while opening")
	}
	if stat.Size() > maxScanBaselineBytes {
		return nil, false, fmt.Errorf("baseline exceeds %d bytes", maxScanBaselineBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxScanBaselineBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("read baseline file: %w", err)
	}
	if len(raw) > maxScanBaselineBytes {
		return nil, false, fmt.Errorf("baseline exceeds %d bytes", maxScanBaselineBytes)
	}
	return raw, true, nil
}

func writeScanBaselineFile(path string, data []byte, validateExisting func([]byte) error) error {
	dir, base, err := splitScanBaselinePath(path)
	if err != nil {
		return err
	}
	if len(data) > maxScanBaselineBytes {
		return fmt.Errorf("baseline exceeds %d bytes", maxScanBaselineBytes)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open baseline directory: %w", err)
	}
	defer root.Close()
	if info, err := root.Lstat(base); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("baseline path must not be a symlink")
		}
		if !info.Mode().IsRegular() {
			return errors.New("baseline path must be a regular file")
		}
		if validateExisting != nil {
			f, err := root.Open(base)
			if err != nil {
				return fmt.Errorf("open existing baseline file: %w", err)
			}
			stat, statErr := f.Stat()
			if statErr != nil {
				_ = f.Close()
				return fmt.Errorf("stat existing baseline file: %w", statErr)
			}
			if !stat.Mode().IsRegular() || !os.SameFile(info, stat) {
				_ = f.Close()
				return errors.New("existing baseline path changed while opening")
			}
			raw, readErr := io.ReadAll(io.LimitReader(f, maxScanBaselineBytes+1))
			closeErr := f.Close()
			if readErr != nil {
				return fmt.Errorf("read existing baseline file: %w", readErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close existing baseline file: %w", closeErr)
			}
			if len(raw) > maxScanBaselineBytes {
				return fmt.Errorf("existing baseline exceeds %d bytes", maxScanBaselineBytes)
			}
			if err := validateExisting(raw); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect baseline path: %w", err)
	}
	tmpName, err := createTempBaselineNonUnix(root)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = root.Remove(tmpName)
		}
	}()
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create baseline temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write baseline file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync baseline file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close baseline file: %w", err)
	}
	if info, err := root.Lstat(base); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("baseline path must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect baseline path: %w", err)
	}
	if err := root.Rename(tmpName, base); err != nil {
		return fmt.Errorf("replace baseline file: %w", err)
	}
	committed = true
	return nil
}

func createTempBaselineNonUnix(root *os.Root) (string, error) {
	for range 8 {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("generate baseline temp name: %w", err)
		}
		name := ".vulnfrog-baseline-" + hex.EncodeToString(buf[:]) + ".tmp"
		if _, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
			return name, nil
		}
	}
	return "", errors.New("create baseline temp file: exhausted attempts")
}
