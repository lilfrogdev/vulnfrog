//go:build !unix

package main

import "os"

func acquireUpgradeLock(stateDir string) (func(), bool, error) {
	return func() {}, true, nil
}

func upgradePathOwnedByRootNoGroupWrite(info os.FileInfo) bool {
	return false
}

func defaultUpgradeStrictPathChecks() bool {
	return false
}

func defaultUpgradeEnforceOwnership() bool {
	return false
}
