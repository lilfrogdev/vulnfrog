//go:build unix

package collectors

import (
	"fmt"
	"os"
	"syscall"
)

func openRegularFileInRoot(root *os.Root, relPath string) (*os.File, os.FileInfo, error) {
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
		return nil, nil, fmt.Errorf("%s is not a regular file", relPath)
	}
	return f, info, nil
}
