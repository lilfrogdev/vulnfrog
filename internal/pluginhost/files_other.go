//go:build !unix && !windows

package pluginhost

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

const (
	installLockWait = 30 * time.Second
	installLockPoll = 25 * time.Millisecond
)

func lockDir(path string) (func(), error) {
	if err := checkDir(path); err != nil {
		return nil, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	token := []byte(strconv.Itoa(os.Getpid()) + ":" + hex.EncodeToString(nonce[:]))
	lockPath := filepath.Join(path, installLockName)
	deadline := time.Now().Add(installLockWait)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, writeErr := f.Write(token)
			closeErr := f.Close()
			if writeErr != nil || closeErr != nil {
				_ = os.Remove(lockPath)
				return nil, errors.Join(writeErr, closeErr)
			}
			return func() {
				if cur, readErr := os.ReadFile(lockPath); readErr == nil && bytes.Equal(cur, token) {
					_ = os.Remove(lockPath)
				}
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if !time.Now().Before(deadline) {
			return nil, errors.New("timed out waiting for plugin install lock")
		}
		time.Sleep(installLockPoll)
	}
}

func checkDir(path string) error {
	for {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("expected a non-symlink directory")
		}
		if filepath.Dir(path) == path {
			return nil
		}
		path = filepath.Dir(path)
	}
}

func openLocalFile(path string) (*os.File, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, errors.New("file changed during open")
	}
	return f, nil
}

func openBinary(root, name, bin string, _ releaseverify.FileTrustOptions) (*os.File, error) {
	return openLocalFile(filepath.Join(root, name, bin))
}

func rootOwned(os.FileInfo) bool { return false }
