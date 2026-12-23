//go:build unix

package collectors

import (
	"errors"
	"os"
	"syscall"
)

func loadedLibsOpenRegularInRoot(root *os.Root, relPath string) (*os.File, os.FileInfo, error) {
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
		return nil, nil, errors.New("mapped library is not a regular file")
	}
	return f, info, nil
}
