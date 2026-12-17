//go:build !windows

package main

import (
	"os"
	"testing"
)

func assertBundleKeyPermissions(t *testing.T, privPath, pubPath string) {
	t.Helper()
	privInfo, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if privInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", privInfo.Mode().Perm())
	}
	pubInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatalf("stat public key: %v", err)
	}
	if pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf("public key mode = %o, want 644", pubInfo.Mode().Perm())
	}
}
