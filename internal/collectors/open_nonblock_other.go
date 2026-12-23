//go:build !unix

package collectors

import (
	"fmt"
	"os"
)

func openRegularFileInRoot(root *os.Root, relPath string) (*os.File, os.FileInfo, error) {
	info, err := root.Stat(relPath)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", relPath)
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
		return nil, nil, fmt.Errorf("%s is not a regular file", relPath)
	}
	return f, openedInfo, nil
}
