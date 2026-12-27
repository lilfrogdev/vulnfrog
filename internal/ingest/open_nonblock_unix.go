//go:build unix

package ingest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type dirRoot struct {
	fd int
}

func (r *dirRoot) Close() error {
	if r == nil || r.fd < 0 {
		return nil
	}
	err := unix.Close(r.fd)
	r.fd = -1
	return err
}

func openDirRoot(path string) (*dirRoot, error) {
	cleaned := filepath.Clean(path)
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NONBLOCK | unix.O_CLOEXEC
	var fd int
	var err error
	var rest string
	if filepath.IsAbs(cleaned) {
		fd, err = unix.Open("/", flags, 0)
		rest = strings.TrimPrefix(cleaned, string(filepath.Separator))
	} else {
		fd, err = unix.Open(".", flags, 0)
		rest = cleaned
	}
	if err != nil {
		return nil, err
	}
	if rest != "" && rest != "." {
		for _, part := range strings.Split(filepath.ToSlash(rest), "/") {
			if part == "" || part == "." {
				continue
			}
			next, err := openDirComponent(fd, part, path)
			_ = unix.Close(fd)
			if err != nil {
				return nil, err
			}
			fd = next
		}
	}
	return &dirRoot{fd: fd}, nil
}

func rejectSymlinkAt(parent int, name, display string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil
	}
	if uint32(st.Mode)&uint32(unix.S_IFMT) == uint32(unix.S_IFLNK) {
		return fmt.Errorf("ingest: %s is a symlink", display)
	}
	return nil
}

func openDirComponent(parent int, name, display string) (int, error) {
	if err := rejectSymlinkAt(parent, name, display); err != nil {
		return -1, err
	}
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("ingest: %s is a symlink", display)
		}
		if errors.Is(err, unix.ENOTDIR) {
			if serr := rejectSymlinkAt(parent, name, display); serr != nil {
				return -1, serr
			}
			return -1, fmt.Errorf("ingest: %s is not a directory", display)
		}
		return -1, err
	}
	return fd, nil
}

func openRegularAt(parent int, name, display string) (int, error) {
	if err := rejectSymlinkAt(parent, name, display); err != nil {
		return -1, err
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("ingest: %s is a symlink", display)
		}
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if uint32(st.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFREG) {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("ingest: %s is not a regular file", display)
	}
	return fd, nil
}

func fileFromRegularFD(fd int, name string) (*os.File, os.FileInfo, error) {
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = unix.Close(fd)
		return nil, nil, errors.New("ingest: failed to open file")
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func splitArchiveKey(key string) ([]string, error) {
	cleaned := filepath.ToSlash(filepath.Clean(key))
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "/") {
		return nil, fmt.Errorf("ingest: invalid archive key %q", key)
	}
	parts := strings.Split(cleaned, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("ingest: invalid archive key %q", key)
		}
	}
	return parts, nil
}

func openDirInRoot(root *dirRoot, relPath string) (*os.File, error) {
	if root == nil || root.fd < 0 {
		return nil, errors.New("ingest: nil root")
	}
	cleaned := filepath.ToSlash(filepath.Clean(relPath))
	if cleaned == "." || cleaned == "" {
		fd, err := openDirComponent(root.fd, ".", relPath)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fd), relPath)
		if f == nil {
			_ = unix.Close(fd)
			return nil, errors.New("ingest: failed to open directory")
		}
		return f, nil
	}
	parts, err := splitArchiveKey(relPath)
	if err != nil {
		return nil, err
	}
	cur := root.fd
	owned := false
	for _, part := range parts {
		next, err := openDirComponent(cur, part, relPath)
		if owned {
			_ = unix.Close(cur)
		}
		if err != nil {
			return nil, err
		}
		cur = next
		owned = true
	}
	f := os.NewFile(uintptr(cur), relPath)
	if f == nil {
		_ = unix.Close(cur)
		return nil, errors.New("ingest: failed to open directory")
	}
	return f, nil
}

func openRegularInRoot(root *dirRoot, relPath string) (*os.File, os.FileInfo, error) {
	if root == nil || root.fd < 0 {
		return nil, nil, errors.New("ingest: nil root")
	}
	parts, err := splitArchiveKey(relPath)
	if err != nil {
		return nil, nil, err
	}
	cur := root.fd
	owned := false
	for _, part := range parts[:len(parts)-1] {
		next, err := openDirComponent(cur, part, relPath)
		if owned {
			_ = unix.Close(cur)
		}
		if err != nil {
			return nil, nil, err
		}
		cur = next
		owned = true
	}
	fd, err := openRegularAt(cur, parts[len(parts)-1], relPath)
	if owned {
		_ = unix.Close(cur)
	}
	if err != nil {
		return nil, nil, err
	}
	return fileFromRegularFD(fd, relPath)
}

func openRegularPathNonblock(path string) (*os.File, os.FileInfo, error) {
	cleaned := filepath.Clean(path)
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NONBLOCK | unix.O_CLOEXEC
	var startFD int
	var err error
	var rest string
	if filepath.IsAbs(cleaned) {
		startFD, err = unix.Open("/", flags, 0)
		rest = strings.TrimPrefix(cleaned, string(filepath.Separator))
	} else {
		startFD, err = unix.Open(".", flags, 0)
		rest = cleaned
	}
	if err != nil {
		return nil, nil, err
	}
	rest = filepath.ToSlash(rest)
	if rest == "" {
		_ = unix.Close(startFD)
		return nil, nil, fmt.Errorf("ingest: %s is not a regular file", path)
	}
	parts := strings.Split(rest, "/")
	cur := startFD
	owned := true
	for _, part := range parts[:len(parts)-1] {
		next, err := openDirComponent(cur, part, path)
		if owned {
			_ = unix.Close(cur)
		}
		if err != nil {
			return nil, nil, err
		}
		cur = next
		owned = true
	}
	fd, err := openRegularAt(cur, parts[len(parts)-1], path)
	if owned {
		_ = unix.Close(cur)
	}
	if err != nil {
		return nil, nil, err
	}
	return fileFromRegularFD(fd, path)
}

func fileModeFromUnix(m uint32) os.FileMode {
	mode := os.FileMode(m & 0o777)
	switch m & uint32(unix.S_IFMT) {
	case uint32(unix.S_IFDIR):
		mode |= os.ModeDir
	case uint32(unix.S_IFLNK):
		mode |= os.ModeSymlink
	case uint32(unix.S_IFREG):
	case uint32(unix.S_IFIFO):
		mode |= os.ModeNamedPipe
	case uint32(unix.S_IFSOCK):
		mode |= os.ModeSocket
	case uint32(unix.S_IFCHR):
		mode |= os.ModeDevice | os.ModeCharDevice
	case uint32(unix.S_IFBLK):
		mode |= os.ModeDevice
	}
	return mode
}

func lstatInRoot(root *dirRoot, relPath string) (rootEntryInfo, error) {
	if root == nil || root.fd < 0 {
		return rootEntryInfo{}, errors.New("ingest: nil root")
	}
	cleaned := filepath.ToSlash(filepath.Clean(relPath))
	if cleaned == "." || cleaned == "" {
		var st unix.Stat_t
		if err := unix.Fstat(root.fd, &st); err != nil {
			return rootEntryInfo{}, err
		}
		return rootEntryInfo{mode: fileModeFromUnix(uint32(st.Mode)), size: int64(st.Size)}, nil
	}
	parts, err := splitArchiveKey(relPath)
	if err != nil {
		return rootEntryInfo{}, err
	}
	cur := root.fd
	owned := false
	for _, part := range parts[:len(parts)-1] {
		next, err := openDirComponent(cur, part, relPath)
		if owned {
			_ = unix.Close(cur)
		}
		if err != nil {
			return rootEntryInfo{}, err
		}
		cur = next
		owned = true
	}
	var st unix.Stat_t
	err = unix.Fstatat(cur, parts[len(parts)-1], &st, unix.AT_SYMLINK_NOFOLLOW)
	if owned {
		_ = unix.Close(cur)
	}
	if err != nil {
		return rootEntryInfo{}, err
	}
	return rootEntryInfo{mode: fileModeFromUnix(uint32(st.Mode)), size: int64(st.Size)}, nil
}
