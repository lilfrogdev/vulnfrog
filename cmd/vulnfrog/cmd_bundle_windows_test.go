//go:build windows

package main

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertBundleKeyPermissions(t *testing.T, privPath, pubPath string) {
	t.Helper()
	pubInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatalf("stat public key: %v", err)
	}
	if !pubInfo.Mode().IsRegular() {
		t.Fatalf("public key mode = %v, want regular file", pubInfo.Mode())
	}
	sd, err := windows.GetNamedSecurityInfo(privPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	if sd == nil {
		t.Fatal("private key has nil security descriptor")
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("security descriptor control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("private key DACL is not protected (control=%#x)", control)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("private key DACL: %v", err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		t.Fatal("private key DACL is nil or empty")
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatalf("OpenCurrentProcessToken: %v", err)
	}
	defer token.Close()
	tokenUser, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	foundOwner := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce %d: %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("private key DACL contains unexpected ACE type %d", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !windows.EqualSid(sid, tokenUser.User.Sid) {
			t.Fatalf("private key DACL grants access to unexpected principal %s", sid.String())
		}
		foundOwner = true
	}
	if !foundOwner {
		t.Fatal("private key DACL does not grant access to the current user")
	}
}
