//go:build !unix

package collectors

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	info, err := root.Stat(relPath)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, nonRegularErr()
	}
	f, err := root.Open(relPath)
	if err != nil {
		return nil, nil, err
	}
	openedInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !openedInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, nonRegularErr()
	}
	return f, openedInfo, nil
}

func openRegularFileNoFollow(path string) (*os.File, os.FileInfo, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	return openRegularFileInRoot(root, filepath.Base(path))
}
