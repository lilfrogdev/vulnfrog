//go:build !unix

package api

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

type agentMirrorHandle struct {
	root *os.Root
}

func validateMirrorPath(rawPath string) error {
	if rawPath == "" {
		return errors.New("directory path is empty")
	}
	if strings.IndexFunc(rawPath, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("directory path %q contains control characters", rawPath)
	}
	for _, seg := range strings.FieldsFunc(rawPath, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("directory path %q must not contain '..' segments", rawPath)
		}
	}
	return nil
}

func openMirrorRoot(rawPath string) (*agentMirrorHandle, error) {
	if err := validateMirrorPath(rawPath); err != nil {
		return nil, err
	}
	info, err := os.Lstat(rawPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("mirror path %q must be a non-symlink directory", rawPath)
	}
	root, err := os.OpenRoot(rawPath)
	if err != nil {
		return nil, err
	}
	rootInfo, err := root.Stat(".")
	if err != nil || !os.SameFile(info, rootInfo) || !rootInfo.IsDir() {
		_ = root.Close()
		return nil, fmt.Errorf("mirror path %q changed while opening", rawPath)
	}
	return &agentMirrorHandle{root: root}, nil
}

func openMirrorSubdir(parent *agentMirrorHandle, name string) (*agentMirrorHandle, error) {
	if parent == nil || parent.root == nil {
		return nil, os.ErrNotExist
	}
	info, err := parent.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%s must be a non-symlink directory", name)
	}
	sub, err := parent.root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	subInfo, err := sub.Stat(".")
	if err != nil || !os.SameFile(info, subInfo) || !subInfo.IsDir() {
		_ = sub.Close()
		return nil, fmt.Errorf("%s changed while opening", name)
	}
	return &agentMirrorHandle{root: sub}, nil
}

func openMirrorRegularFile(dir *agentMirrorHandle, name string) (*os.File, os.FileInfo, error) {
	if dir == nil || dir.root == nil {
		return nil, nil, os.ErrNotExist
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return nil, nil, os.ErrNotExist
	}
	info, err := dir.root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 {
		return nil, nil, fmt.Errorf("%s must be a non-symlink non-empty regular file", name)
	}
	file, err := dir.root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	fileInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, fileInfo) || !fileInfo.Mode().IsRegular() || fileInfo.Size() <= 0 {
		_ = file.Close()
		return nil, nil, fmt.Errorf("%s changed while opening", name)
	}
	return file, fileInfo, nil
}

func closeMirrorHandle(handle *agentMirrorHandle) {
	if handle == nil || handle.root == nil {
		return
	}
	_ = handle.root.Close()
	handle.root = nil
}
