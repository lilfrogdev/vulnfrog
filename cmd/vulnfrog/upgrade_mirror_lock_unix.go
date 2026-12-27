//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"golang.org/x/sys/unix"
)

func acquireUpgradeMirrorLock(mirrorDir string) (int, func(), error) {
	info, err := os.Lstat(mirrorDir)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return -1, nil, fmt.Errorf("agent mirror directory %s must not be a symlink", mirrorDir)
		}
		if !info.IsDir() {
			return -1, nil, fmt.Errorf("agent mirror path %s is not a directory", mirrorDir)
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(mirrorDir, 0o755); err != nil {
			return -1, nil, err
		}
		info, err = os.Lstat(mirrorDir)
		if err != nil {
			return -1, nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return -1, nil, fmt.Errorf("agent mirror directory %s is not a real directory", mirrorDir)
		}
	default:
		return -1, nil, err
	}
	dirFD, err := releaseverify.OpenDirNoFollow(mirrorDir)
	if err != nil {
		return -1, nil, fmt.Errorf("open agent mirror directory %s: %w", mirrorDir, err)
	}
	if err := mirrorSecureDirFD(dirFD); err != nil {
		releaseverify.CloseFD(dirFD)
		return -1, nil, err
	}
	lockFile, err := releaseverify.OpenFileAtNoFollow(dirFD, "mirror.lock", syscall.O_RDWR|syscall.O_CREAT, 0o644)
	if err != nil {
		releaseverify.CloseFD(dirFD)
		return -1, nil, fmt.Errorf("open agent mirror lock: %w", err)
	}
	closeAll := func() {
		_ = lockFile.Close()
		releaseverify.CloseFD(dirFD)
	}
	lockInfo, err := lockFile.Stat()
	if err != nil {
		closeAll()
		return -1, nil, err
	}
	if lockInfo.Mode()&os.ModeSymlink != 0 || !lockInfo.Mode().IsRegular() {
		closeAll()
		return -1, nil, errors.New("agent mirror lock must be a regular file")
	}
	var lockStat unix.Stat_t
	if err := unix.Fstat(int(lockFile.Fd()), &lockStat); err != nil {
		closeAll()
		return -1, nil, err
	}
	if lockStat.Nlink != 1 {
		closeAll()
		return -1, nil, fmt.Errorf("agent mirror lock must have exactly one hard link (got %d)", lockStat.Nlink)
	}
	if err := mirrorSecureFile(lockFile); err != nil {
		closeAll()
		return -1, nil, err
	}
	for {
		err = unix.Flock(int(lockFile.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		closeAll()
		return -1, nil, fmt.Errorf("lock agent mirror: %w", err)
	}
	return dirFD, func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
		releaseverify.CloseFD(dirFD)
	}, nil
}

func mirrorSecureDirFD(fd int) error {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, 0); err != nil {
			return err
		}
	}
	return unix.Fchmod(fd, 0o755)
}

func mirrorSecureFile(f *os.File) error {
	if f == nil {
		return errors.New("file is nil")
	}
	fd := int(f.Fd())
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, 0); err != nil {
			return err
		}
	}
	return unix.Fchmod(fd, 0o644)
}

func mirrorCreateDirAt(parentFD int, name string) (int, error) {
	if err := validateMirrorEntryName(name); err != nil {
		return -1, err
	}
	if err := unix.Mkdirat(parentFD, name, 0o755); err != nil {
		return -1, fmt.Errorf("create directory %s: %w", name, err)
	}
	fd, err := releaseverify.OpenDirAtNoFollow(parentFD, name)
	if err != nil {
		return -1, fmt.Errorf("open directory %s: %w", name, err)
	}
	if err := mirrorSecureDirFD(fd); err != nil {
		releaseverify.CloseFD(fd)
		return -1, err
	}
	return fd, nil
}

func mirrorOpenDirAt(parentFD int, name string) (int, error) {
	if err := validateMirrorEntryName(name); err != nil {
		return -1, err
	}
	return releaseverify.OpenDirAtNoFollow(parentFD, name)
}

func mirrorRenameAt(oldDirFD int, oldName string, newDirFD int, newName string) error {
	if err := validateMirrorEntryName(oldName); err != nil {
		return err
	}
	if err := validateMirrorEntryName(newName); err != nil {
		return err
	}
	return unix.Renameat(oldDirFD, oldName, newDirFD, newName)
}

func mirrorUnlinkAt(dirFD int, name string, isDir bool) error {
	if err := validateMirrorEntryName(name); err != nil {
		return err
	}
	flags := 0
	if isDir {
		flags = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(dirFD, name, flags)
}

func mirrorDirEntryIsDirAt(parentFD int, name string) (bool, error) {
	fd, err := mirrorOpenDirAt(parentFD, name)
	if err != nil {
		if mirrorErrNotExist(err) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
			return false, nil
		}
		return false, err
	}
	mirrorCloseFD(fd)
	return true, nil
}

func mirrorListDirAt(dirFD int) ([]string, error) {
	openFD, err := unix.Openat(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(openFD), "mirror-dir")
	if f == nil {
		unix.Close(openFD)
		return nil, errors.New("failed to wrap directory descriptor")
	}
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return names, nil
}

func mirrorFsyncFD(fd int) error {
	err := unix.Fsync(fd)
	if err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	return nil
}

func mirrorCloseFD(fd int) {
	releaseverify.CloseFD(fd)
}

func mirrorErrNotExist(err error) bool {
	return errors.Is(err, unix.ENOENT)
}

func validateMirrorEntryName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") || strings.IndexFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("invalid mirror entry name %q", name)
	}
	return nil
}
