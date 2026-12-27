//go:build unix

package releaseverify

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func OpenDirNoFollow(rawPath string) (int, error) {
	if rawPath == "" {
		return -1, errors.New("directory path is empty")
	}
	if strings.IndexFunc(rawPath, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return -1, fmt.Errorf("directory path %q contains control characters", rawPath)
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return -1, fmt.Errorf("directory path %q must not contain '..' segments", rawPath)
		}
	}
	clean := path.Clean(rawPath)
	var fd int
	var err error
	if strings.HasPrefix(clean, "/") {
		fd, err = syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	} else {
		fd, err = syscall.Open(".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	}
	if err != nil {
		return -1, err
	}
	if clean == "/" || clean == "." {
		return fd, nil
	}
	for _, comp := range strings.Split(clean, "/") {
		if comp == "" || comp == "." {
			continue
		}
		next, err := OpenDirAtNoFollow(fd, comp)
		if err != nil {
			CloseFD(fd)
			return -1, fmt.Errorf("open directory %q: %w", comp, err)
		}
		CloseFD(fd)
		fd = next
	}
	return fd, nil
}

func OpenDirAtNoFollow(dirfd int, name string) (int, error) {
	if err := validateDirEntryName(dirfd, name); err != nil {
		return -1, err
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	return fd, nil
}

func OpenFileAtNoFollow(dirfd int, name string, flags int, mode uint32) (*os.File, error) {
	if err := validateDirEntryName(dirfd, name); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(dirfd, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, mode)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		CloseFD(fd)
		return nil, errors.New("failed to wrap file descriptor")
	}
	return f, nil
}

func OpenRegularFileAtNoFollow(dirfd int, name string) (*os.File, os.FileInfo, error) {
	f, err := OpenFileAtNoFollow(dirfd, name, syscall.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s must be a regular file", name)
	}
	if info.Size() <= 0 {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s must not be empty", name)
	}
	if info.Mode().Perm()&0o002 != 0 {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s must not be world-writable", name)
	}
	return f, info, nil
}

func CloseFD(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}

func SyncDir(rawPath string) error {
	fd, err := OpenDirNoFollow(rawPath)
	if err != nil {
		return err
	}
	defer CloseFD(fd)
	if err := syscall.Fsync(fd); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}
	return nil
}

func ReadRegularFileNoFollow(rawPath string, maxBytes int64, opts FileTrustOptions) ([]byte, error) {
	clean, err := validateNoFollowPath(rawPath, opts)
	if err != nil {
		return nil, err
	}
	if maxBytes < 0 {
		return nil, errors.New("max bytes must be non-negative")
	}
	var f *os.File
	if opts.RequireTrustedPath || strings.HasPrefix(clean, "/") {
		f, err = openAbsoluteNoFollow(clean, opts)
	} else {
		f, err = openRelativeNoFollow(clean, opts)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s must be a regular file", clean)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", clean, maxBytes)
	}
	if opts.EnforceOwnership {
		if err := checkTrustedStat(info.Sys(), clean); err != nil {
			return nil, err
		}
	}
	return ReadAllBounded(f, maxBytes)
}

func openAbsoluteNoFollow(clean string, opts FileTrustOptions) (*os.File, error) {
	var parts []string
	for _, comp := range strings.Split(clean, "/") {
		if comp != "" && comp != "." {
			parts = append(parts, comp)
		}
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("file path %q must refer to a file", clean)
	}
	dirfd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if opts.EnforceOwnership {
		if err := checkTrustedFD(dirfd, "/"); err != nil {
			CloseFD(dirfd)
			return nil, err
		}
	}
	for _, comp := range parts[:len(parts)-1] {
		next, err := OpenDirAtNoFollow(dirfd, comp)
		if err != nil {
			CloseFD(dirfd)
			return nil, fmt.Errorf("open directory %q: %w", comp, err)
		}
		if opts.EnforceOwnership {
			if err := checkTrustedFD(next, comp); err != nil {
				CloseFD(next)
				CloseFD(dirfd)
				return nil, err
			}
		}
		CloseFD(dirfd)
		dirfd = next
	}
	f, err := OpenFileAtNoFollow(dirfd, parts[len(parts)-1], syscall.O_RDONLY, 0)
	CloseFD(dirfd)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func openRelativeNoFollow(clean string, opts FileTrustOptions) (*os.File, error) {
	f, err := os.OpenFile(clean, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if opts.EnforceOwnership {
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, statErr
		}
		if err := checkTrustedStat(info.Sys(), clean); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

func validateDirEntryName(dirfd int, name string) error {
	if dirfd < 0 {
		return errors.New("invalid directory descriptor")
	}
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\\') || strings.IndexFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("invalid directory entry name %q", name)
	}
	return nil
}

func checkTrustedFD(fd int, label string) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	return checkTrustedMode(uint64(st.Uid), uint64(st.Mode), label)
}

func checkTrustedStat(sys any, label string) error {
	st, ok := sys.(*syscall.Stat_t)
	if !ok || st == nil {
		return fmt.Errorf("stat %s: missing ownership metadata", label)
	}
	return checkTrustedMode(uint64(st.Uid), uint64(st.Mode), label)
}

func checkTrustedMode(uid, mode uint64, label string) error {
	if uid != 0 {
		return fmt.Errorf("path %s must be owned by root (uid=%d)", label, uid)
	}
	if mode&0o022 != 0 {
		return fmt.Errorf("path %s must not be group- or world-writable", label)
	}
	return nil
}
