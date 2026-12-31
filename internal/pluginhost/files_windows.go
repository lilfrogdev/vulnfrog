//go:build windows

package pluginhost

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"golang.org/x/sys/windows"
)

func lockDir(path string) (func(), error) {
	if err := checkDir(path); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(path, installLockName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		var unlockOL windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &unlockOL)
		_ = f.Close()
	}, nil
}

func checkDir(path string) error {
	for {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("expected a non-symlink directory")
		}
		if filepath.Dir(path) == path {
			return nil
		}
		path = filepath.Dir(path)
	}
}

func openLocalFile(path string) (*os.File, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, errors.New("file changed during open")
	}
	return f, nil
}

func openBinary(root, name, bin string, _ releaseverify.FileTrustOptions) (*os.File, error) {
	return openLocalFile(filepath.Join(root, name, bin))
}

func rootOwned(os.FileInfo) bool { return false }
