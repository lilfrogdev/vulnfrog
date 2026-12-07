package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func clearHubEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"VULNFROG_ADMIN_EMAIL",
		"VULNFROG_ADMIN_PASSWORD",
		"VULNFROG_DB_PATH",
		"VULNFROG_BASE_URL",
		"VULNFROG_DEMO",
		"VULNFROG_LISTEN_ADDR",
	} {
		t.Setenv(key, "")
	}
}

func TestInitBootstrapsAdminAndAdminKey(t *testing.T) {
	clearHubEnv(t)
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	var out, errOut bytes.Buffer
	code := runWithIO([]string{"init", "--db", dbPath, "--base-url", "http://hub.test", "--email", "admin@example.com"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, errOut.String())
	}

	output := out.String()
	if !strings.Contains(output, "vulnfrog login --url http://hub.test --key ") {
		t.Fatalf("init output missing login command:\n%s", output)
	}
	if !strings.Contains(output, "http://hub.test/mcp") || !strings.Contains(output, "Authorization: Bearer ") {
		t.Fatalf("init output missing MCP snippet:\n%s", output)
	}
	rawKey := extractKey(t, output)

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	if _, err := st.GetUserByEmail(ctx, models.DefaultWorkspaceID, "admin@example.com"); err != nil {
		t.Fatalf("admin user was not created: %v", err)
	}

	principal, err := auth.NewLocalAdminAuth(st, "", false).VerifyAPIKey(ctx, rawKey)
	if err != nil {
		t.Fatalf("minted key did not authenticate: %v", err)
	}
	if !principal.HasScope(auth.ScopeAdmin) {
		t.Fatalf("minted key is not admin-scoped: %v", principal.Scopes)
	}
}

func TestInitReusesExistingWorkspace(t *testing.T) {
	clearHubEnv(t)
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	dir := []string{"init", "--db", dbPath, "--base-url", "http://hub.test", "--email", "admin@example.com"}

	var firstOut, firstErr bytes.Buffer
	if code := runWithIO(dir, &firstOut, &firstErr); code != 0 {
		t.Fatalf("first init exit code = %d, stderr: %s", code, firstErr.String())
	}

	var secondOut, secondErr bytes.Buffer
	if code := runWithIO(dir, &secondOut, &secondErr); code != 0 {
		t.Fatalf("second init exit code = %d, stderr: %s", code, secondErr.String())
	}
	if !strings.Contains(secondOut.String(), "reused existing workspace admin") {
		t.Fatalf("second init did not report reuse:\n%s", secondOut.String())
	}

	firstKey := extractKey(t, firstOut.String())
	secondKey := extractKey(t, secondOut.String())
	if firstKey == secondKey {
		t.Fatal("second init reused the previous raw key instead of minting a new one")
	}

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	a := auth.NewLocalAdminAuth(st, "", false)
	if _, err := a.VerifyAPIKey(ctx, secondKey); err != nil {
		t.Fatalf("second key did not authenticate: %v", err)
	}
	if count, err := st.CountUsers(ctx, models.DefaultWorkspaceID); err != nil || count != 1 {
		t.Fatalf("expected exactly one admin user, got %d (err %v)", count, err)
	}
}

func TestKeyCreateScopedKey(t *testing.T) {
	clearHubEnv(t)
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	var initOut, initErr bytes.Buffer
	if code := runWithIO([]string{"init", "--db", dbPath, "--email", "admin@example.com"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, initErr.String())
	}

	var out, errOut bytes.Buffer
	code := runWithIO([]string{"key", "create", "--db", dbPath, "--name", "ci", "--scopes", "read,write"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("key create exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "scopes:   read, write") {
		t.Fatalf("key create output missing scopes:\n%s", out.String())
	}
	rawKey := extractKey(t, out.String())

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	principal, err := auth.NewLocalAdminAuth(st, "", false).VerifyAPIKey(context.Background(), rawKey)
	if err != nil {
		t.Fatalf("scoped key did not authenticate: %v", err)
	}
	if !principal.HasScope(auth.ScopeRead) || !principal.HasScope(auth.ScopeWrite) || principal.HasScope(auth.ScopeAdmin) {
		t.Fatalf("unexpected scoped principal: %v", principal.Scopes)
	}

	var badScopeOut, badScopeErr bytes.Buffer
	if code := runWithIO([]string{"key", "create", "--db", dbPath, "--name", "bad", "--scopes", "root"}, &badScopeOut, &badScopeErr); code == 0 {
		t.Fatal("key create accepted an invalid scope")
	}

	var noNameOut, noNameErr bytes.Buffer
	if code := runWithIO([]string{"key", "create", "--db", dbPath}, &noNameOut, &noNameErr); code == 0 {
		t.Fatal("key create accepted a missing --name")
	}
}

func TestKeyCreateRejectsInvalidScopesWithoutCreatingDatabase(t *testing.T) {
	clearHubEnv(t)
	for _, scopes := range []string{"", ",", "root"} {
		dbPath := filepath.Join(t.TempDir(), "hub.db")
		var out, errOut bytes.Buffer
		code := runWithIO([]string{"key", "create", "--db", dbPath, "--name", "ci", "--scopes", scopes}, &out, &errOut)
		if code == 0 {
			t.Fatalf("key create accepted scopes %q\nstdout: %s", scopes, out.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("scopes %q created a database file (stat err %v)", scopes, err)
		}
	}
}

func TestInitReusesWorkspaceWithoutEmail(t *testing.T) {
	clearHubEnv(t)
	dbPath := filepath.Join(t.TempDir(), "hub.db")

	var initOut, initErr bytes.Buffer
	if code := runWithIO([]string{"init", "--db", dbPath, "--email", "admin@example.com", "--password", "original"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, initErr.String())
	}

	var out, errOut bytes.Buffer
	code := runWithIO([]string{"init", "--db", dbPath, "--password", "replacement"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("reuse init exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "reused existing workspace admin") {
		t.Fatalf("reuse init did not report reuse:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "existing admin kept; --password not applied") {
		t.Fatalf("reuse init did not note the ignored password:\n%s", out.String())
	}

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	if count, err := st.CountUsers(ctx, models.DefaultWorkspaceID); err != nil || count != 1 {
		t.Fatalf("expected exactly one admin user, got %d (err %v)", count, err)
	}
	if _, err := st.GetUserByEmail(ctx, models.DefaultWorkspaceID, "admin@example.com"); err != nil {
		t.Fatalf("original admin was not kept: %v", err)
	}
}

func TestVersionReportsFIPS(t *testing.T) {
	clearHubEnv(t)
	for _, args := range [][]string{{"version"}, {"--version"}} {
		var out, errOut bytes.Buffer
		if code := runWithIO(args, &out, &errOut); code != 0 {
			t.Fatalf("%v exit code = %d, stderr: %s", args, code, errOut.String())
		}
		if !strings.Contains(out.String(), "fips=") {
			t.Fatalf("%v output missing fips flag:\n%s", args, out.String())
		}
	}
}

func extractKey(t *testing.T, output string) string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "  key:      ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "  key:      "))
		}
	}
	t.Fatalf("no API key in output:\n%s", output)
	return ""
}
