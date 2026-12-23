package models

import "testing"

func TestPermHostsRotateTokenCatalogAndRoles(t *testing.T) {
	if !contains(AllPermissions(), PermHostsRotateToken) {
		t.Fatalf("AllPermissions missing %s", PermHostsRotateToken)
	}
	if contains(ReadOnlyPermissions(), PermHostsRotateToken) {
		t.Fatalf("ReadOnlyPermissions unexpectedly contains %s", PermHostsRotateToken)
	}

	owner, _ := SystemRolePermissions(SystemRoleOwner)
	admin, _ := SystemRolePermissions(SystemRoleAdmin)
	member, _ := SystemRolePermissions(SystemRoleMember)
	viewer, _ := SystemRolePermissions(SystemRoleViewer)

	if !contains(owner, PermHostsRotateToken) {
		t.Fatalf("owner missing %s", PermHostsRotateToken)
	}
	if !contains(admin, PermHostsRotateToken) {
		t.Fatalf("admin missing %s", PermHostsRotateToken)
	}
	if contains(member, PermHostsRotateToken) {
		t.Fatalf("member unexpectedly contains %s", PermHostsRotateToken)
	}
	if contains(viewer, PermHostsRotateToken) {
		t.Fatalf("viewer unexpectedly contains %s", PermHostsRotateToken)
	}

	if contains(PermissionsForScopes([]string{"write"}), PermHostsRotateToken) {
		t.Fatalf("legacy write scope unexpectedly includes %s", PermHostsRotateToken)
	}
	if !contains(PermissionsForScopes([]string{"admin"}), PermHostsRotateToken) {
		t.Fatalf("admin scope missing %s", PermHostsRotateToken)
	}
	if !contains(PermissionsForScopes([]string{PermHostsRotateToken}), PermHostsRotateToken) {
		t.Fatalf("explicit %s scope missing", PermHostsRotateToken)
	}

	scopes := ScopesFromPermissions([]string{PermHostsRotateToken})
	if !contains(scopes, "write") || contains(scopes, "read") {
		t.Fatalf("ScopesFromPermissions(%s) = %v, want [write]", PermHostsRotateToken, scopes)
	}
}
