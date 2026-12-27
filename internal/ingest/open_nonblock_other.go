//go:build !unix

package ingest

import (
	"errors"
	"fmt"
	"os"
)

type dirRoot struct {
	root *os.Root
}

func (r *dirRoot) Close() error {
	if r == nil || r.root == nil {
		return nil
	}
	return r.root.Close()
}

func openDirRoot(path string) (*dirRoot, error) {
	if err := rejectSymlinkComponents(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("ingest: %s is a symlink", path)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("ingest: %s is not a directory", path)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	opened, statErr := dir.Stat()
	_ = dir.Close()
	if statErr != nil || !opened.IsDir() || !os.SameFile(info, opened) {
		_ = root.Close()
		return nil, fmt.Errorf("ingest: archive directory %q changed while opening", path)
	}
	return &dirRoot{root: root}, nil
}

func openDirInRoot(root *dirRoot, relPath string) (*os.File, error) {
	if root == nil || root.root == nil {
		return nil, errors.New("ingest: nil root")
	}
	info, err := root.root.Lstat(relPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("ingest: %s is not a directory", relPath)
	}
	f, err := root.root.Open(relPath)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !opened.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("ingest: %s is not a directory", relPath)
	}
	return f, nil
}

func openRegularInRoot(root *dirRoot, relPath string) (*os.File, os.FileInfo, error) {
	if root == nil || root.root == nil {
		return nil, nil, errors.New("ingest: nil root")
	}
	info, err := root.root.Lstat(relPath)
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("ingest: %s is not a regular file", relPath)
	}
	f, err := root.root.Open(relPath)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("ingest: %s is not a regular file", relPath)
	}
	return f, opened, nil
}

func openRegularPathNonblock(path string) (*os.File, os.FileInfo, error) {
	if err := rejectSymlinkComponents(path); err != nil {
		return nil, nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("ingest: %s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("ingest: %s is not a regular file", path)
	}
	return f, opened, nil
}

func lstatInRoot(root *dirRoot, relPath string) (rootEntryInfo, error) {
	if root == nil || root.root == nil {
		return rootEntryInfo{}, errors.New("ingest: nil root")
	}
	info, err := root.root.Lstat(relPath)
	if err != nil {
		return rootEntryInfo{}, err
	}
	return rootEntryInfo{mode: info.Mode(), size: info.Size()}, nil
}
