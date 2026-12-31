package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

func validateExportPath(path string) (string, error) {
	if path == "" {
		return "", errors.New("export file path is required")
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("export file path %q contains control characters", path)
		}
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return "", fmt.Errorf("export file path %q must not contain .. segments", path)
		}
	}
	return filepath.Clean(path), nil
}

func checkExportPathComponents(clean string) (os.FileInfo, error) {
	base := "."
	rel := clean
	if filepath.IsAbs(clean) {
		vol := filepath.VolumeName(clean)
		base = vol + string(filepath.Separator)
		rel = strings.TrimPrefix(clean, base)
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	current := base
	var last os.FileInfo
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("export file %q must not traverse symlink %q", clean, current)
		}
		last = info
	}
	if last == nil {
		return os.Lstat(clean)
	}
	return last, nil
}
