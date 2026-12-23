//go:build !unix

package collectors

import (
	"errors"
	"os"
)

func loadedLibsOpenRegularInRoot(root *os.Root, relPath string) (*os.File, os.FileInfo, error) {
	preInfo, err := root.Stat(relPath)
	if err != nil {
		return nil, nil, err
	}
	if !preInfo.Mode().IsRegular() {
		return nil, nil, errors.New("mapped library is not a regular file")
	}
	f, err := root.Open(relPath)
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
		return nil, nil, errors.New("mapped library is not a regular file")
	}
	return f, info, nil
}
