//go:build unix

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const maxExportFileBytes = int64(32 << 20)

func readExportFile(path string) ([]byte, error) {
	clean, err := validateExportPath(path)
	if err != nil {
		return nil, err
	}
	info, err := checkExportPathComponents(clean)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("export file %q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("export file %q must be a regular file", path)
	}
	fd, err := syscall.Open(clean, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("export file %q must not be a symlink", path)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("export file %q must be a regular file", path)
	}
	if !os.SameFile(info, st) {
		return nil, fmt.Errorf("export file %q changed while opening", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxExportFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxExportFileBytes {
		return nil, fmt.Errorf("export file %q exceeds %d byte limit", path, maxExportFileBytes)
	}
	return raw, nil
}
