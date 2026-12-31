//go:build !unix && !windows

package main

import (
	"fmt"
	"os"
)

func openNoFollow(path string) (*os.File, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink %q", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, fmt.Errorf("refusing concurrently replaced file %q", path)
	}
	return f, nil
}
