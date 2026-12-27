//go:build !unix

package main

import (
	"errors"
	"os"
)

var errMirrorPlatformUnsupported = errors.New("agent mirror publication is not supported on this platform")

func acquireUpgradeMirrorLock(string) (int, func(), error) {
	return -1, nil, errMirrorPlatformUnsupported
}

func mirrorSecureDirFD(int) error {
	return nil
}

func mirrorSecureFile(f *os.File) error {
	if f == nil {
		return errors.New("file is nil")
	}
	return f.Chmod(0o644)
}

func mirrorCreateDirAt(int, string) (int, error) {
	return -1, errMirrorPlatformUnsupported
}

func mirrorOpenDirAt(int, string) (int, error) {
	return -1, errMirrorPlatformUnsupported
}

func mirrorRenameAt(int, string, int, string) error {
	return errMirrorPlatformUnsupported
}

func mirrorUnlinkAt(int, string, bool) error {
	return errMirrorPlatformUnsupported
}

func mirrorDirEntryIsDirAt(int, string) (bool, error) {
	return false, errMirrorPlatformUnsupported
}

func mirrorListDirAt(int) ([]string, error) {
	return nil, errMirrorPlatformUnsupported
}

func mirrorFsyncFD(int) error {
	return errMirrorPlatformUnsupported
}

func mirrorCloseFD(int) {}

func mirrorErrNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}
