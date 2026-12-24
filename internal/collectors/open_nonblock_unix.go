//go:build unix

package collectors

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openRegularFileInRoot(root *os.Root, relPath string) (*os.File, os.FileInfo, error) {
	return openRegularFileInRootWithError(root, relPath, func() error {
		return fmt.Errorf("%s is not a regular file", relPath)
	})
}

func loadedLibsOpenRegularInRoot(root *os.Root, relPath string) (*os.File, os.FileInfo, error) {
	return openRegularFileInRootWithError(root, relPath, func() error {
		return errors.New("mapped library is not a regular file")
	})
}

func openRegularFileInRootWithError(root *os.Root, relPath string, nonRegularErr func() error) (*os.File, os.FileInfo, error) {
	f, err := root.OpenFile(relPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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
		return nil, nil, nonRegularErr()
	}
	return f, info, nil
}

func openRegularFileNoFollow(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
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
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, info, nil
}
