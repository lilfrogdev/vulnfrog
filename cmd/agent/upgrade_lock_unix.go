//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

func acquireUpgradeLock(stateDir string) (func(), bool, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, false, fmt.Errorf("create upgrade state dir: %w", err)
	}
	lockPath := filepath.Join(stateDir, upgradeLockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("open upgrade lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("acquire upgrade lock: %w", err)
	}
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	return release, true, nil
}

func upgradePathOwnedByRootNoGroupWrite(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return false
	}
	return st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

func defaultUpgradeStrictPathChecks() bool {
	return runtime.GOOS == "linux" && os.Geteuid() == 0
}

func defaultUpgradeEnforceOwnership() bool {
	return runtime.GOOS == "linux" && os.Geteuid() == 0
}
