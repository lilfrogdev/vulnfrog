//go:build !unix

package releaseverify

import (
	"errors"
	"fmt"
	"os"
)

var errNoFollowUnsupported = errors.New("descriptor-relative no-follow operations are not supported on this platform")

func OpenDirNoFollow(path string) (int, error) {
	return -1, errNoFollowUnsupported
}

func OpenDirAtNoFollow(dirfd int, name string) (int, error) {
	return -1, errNoFollowUnsupported
}

func OpenFileAtNoFollow(dirfd int, name string, flags int, mode uint32) (*os.File, error) {
	return nil, errNoFollowUnsupported
}

func OpenRegularFileAtNoFollow(dirfd int, name string) (*os.File, os.FileInfo, error) {
	return nil, nil, errNoFollowUnsupported
}

func CloseFD(fd int) {}

func SyncDir(rawPath string) error {
	f, err := os.Open(rawPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func ReadRegularFileNoFollow(rawPath string, maxBytes int64, opts FileTrustOptions) ([]byte, error) {
	clean, err := validateNoFollowPath(rawPath, opts)
	if err != nil {
		return nil, err
	}
	if maxBytes < 0 {
		return nil, errors.New("max bytes must be non-negative")
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("file %s must not be a symlink", clean)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s must be a regular file", clean)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", clean, maxBytes)
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadAllBounded(f, maxBytes)
}
