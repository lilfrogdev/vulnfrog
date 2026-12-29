//go:build unix

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"golang.org/x/sys/unix"
)

const maxScanBaselineBytes = 16 << 20

func readScanBaselineFile(path string) ([]byte, bool, error) {
	dir, base, err := splitScanBaselinePath(path)
	if err != nil {
		return nil, false, err
	}
	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, fmt.Errorf("open baseline directory: %w", err)
	}
	defer unix.Close(dirfd)
	f, err := releaseverify.OpenFileAtNoFollow(dirfd, base, unix.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open baseline file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat baseline file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, errors.New("baseline path must be a regular file")
	}
	if info.Size() > maxScanBaselineBytes {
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
	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open baseline directory: %w", err)
	}
	defer unix.Close(dirfd)
	if err := unix.Flock(dirfd, unix.LOCK_EX); err != nil {
		return fmt.Errorf("lock baseline directory: %w", err)
	}
	defer func() { _ = unix.Flock(dirfd, unix.LOCK_UN) }()

	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if err := validateBaselineExistingStat(st); err != nil {
			return err
		}
		if validateExisting != nil {
			if err := validateExistingBaselineFileAt(dirfd, base, validateExisting); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inspect baseline path: %w", err)
	}

	tmpName, f, err := createTempBaselineAt(dirfd)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = unix.Unlinkat(dirfd, tmpName, 0)
		}
	}()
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
	if err := unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if err := validateBaselineExistingStat(st); err != nil {
			return err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inspect baseline path: %w", err)
	}
	if err := unix.Renameat(dirfd, tmpName, dirfd, base); err != nil {
		return fmt.Errorf("replace baseline file: %w", err)
	}
	committed = true
	_ = unix.Fsync(dirfd)
	return nil
}

func validateBaselineExistingStat(st unix.Stat_t) error {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		return nil
	case unix.S_IFLNK:
		return errors.New("baseline path must not be a symlink")
	default:
		return errors.New("baseline path must be a regular file")
	}
}

func validateExistingBaselineFileAt(dirfd int, base string, validateExisting func([]byte) error) error {
	f, err := releaseverify.OpenFileAtNoFollow(dirfd, base, unix.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open existing baseline file: %w", err)
	}
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return fmt.Errorf("stat existing baseline file: %w", statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return errors.New("existing baseline path must be a regular file")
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
	return validateExisting(raw)
}

func createTempBaselineAt(dirfd int) (string, *os.File, error) {
	for range 8 {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", nil, fmt.Errorf("generate baseline temp name: %w", err)
		}
		name := ".vulnfrog-baseline-" + hex.EncodeToString(buf[:]) + ".tmp"
		f, err := releaseverify.OpenFileAtNoFollow(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o600)
		if err == nil {
			return name, f, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", nil, fmt.Errorf("create baseline temp file: %w", err)
		}
	}
	return "", nil, errors.New("create baseline temp file: exhausted attempts")
}
