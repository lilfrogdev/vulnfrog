package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func clearHubEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"VULNFROG_ADMIN_EMAIL",
		"VULNFROG_ADMIN_PASSWORD",
		"VULNFROG_DEMO",
		"VULNFROG_DB_PATH",
		"VULNFROG_BASE_URL",
		"VULNFROG_PUBLIC_URL",
		"VULNFROG_LISTEN_ADDR",
		"VULNFROG_LOG_RETENTION_DAYS",
		"VULNFROG_SESSION_SECRET",
		"VULNFROG_OFFLINE_BUNDLE",
		"VULNFROG_BUNDLE_PUBKEY",
		"VULNFROG_OFFLINE_BUNDLE_MAX_AGE",
		"VULNFROG_AIRGAP_MODE",
		"VULNFROG_TLS_MIN_VERSION",
		"VULNFROG_TLS_OUTBOUND_MIN_VERSION",
		"VULNFROG_CLIENT_TLS_MIN_VERSION",
		"VULNFROG_AGENT_TLS_MIN_VERSION",
		"VULNFROG_METRICS_LISTEN",
		"VULNFROG_PROOF_SIGNING_KEY_FILE",
	} {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
}

func TestServeRejectsLegacyDemoBeforeOpeningDB(t *testing.T) {
	runCaptured := func(t *testing.T, args []string) (int, string) {
		t.Helper()
		var out, errOut, logOut bytes.Buffer
		prev := log.Writer()
		log.SetOutput(&logOut)
		defer log.SetOutput(prev)
		code := runServerServe(args, &out, &errOut)
		return code, errOut.String() + logOut.String()
	}
	t.Run("yaml", func(t *testing.T) {
		clearHubEnv(t)
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "legacy-demo.db")
		cfgPath := filepath.Join(dir, "server.yaml")
		body := "server:\n  demo: true\n  db_path: " + dbPath + "\n  session_secret: \"0123456789abcdef0123456789abcdef\"\n"
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		code, combined := runCaptured(t, []string{"--config", cfgPath})
		if code == 0 {
			t.Fatalf("runServerServe succeeded for legacy server.demo: true")
		}
		if !strings.Contains(combined, "demo mode was removed") {
			t.Fatalf("expected demo removal message, got output: %s", combined)
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("expected database %s not to be created on rejected legacy demo config, stat err=%v", dbPath, err)
		}
	})
	t.Run("env", func(t *testing.T) {
		clearHubEnv(t)
		dbPath := filepath.Join(t.TempDir(), "legacy-demo-env.db")
		t.Setenv("VULNFROG_DEMO", "true")
		t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
		code, combined := runCaptured(t, []string{"--db", dbPath})
		if code == 0 {
			t.Fatalf("runServerServe succeeded for VULNFROG_DEMO=true")
		}
		if !strings.Contains(combined, "demo mode was removed") {
			t.Fatalf("expected demo removal message, got output: %s", combined)
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("expected database %s not to be created on rejected VULNFROG_DEMO, stat err=%v", dbPath, err)
		}
	})
}

func TestInitBootstrapsAdminAndAdminKey(t *testing.T) {
	clearHubEnv(t)
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	var out, errOut bytes.Buffer
	code := runServerCommand([]string{"init", "--db", dbPath, "--base-url", "http://hub.test", "--email", "admin@example.com"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, errOut.String())
	}

	output := out.String()
	if !strings.Contains(output, "vulnfrog login --url 'http://hub.test' --key '") {
		t.Fatalf("init output missing login command:\n%s", output)
	}
	if !strings.Contains(output, "http://hub.test/mcp") || !strings.Contains(output, "Authorization: Bearer ") {
		t.Fatalf("init output missing MCP snippet:\n%s", output)
	}
	rawKey := extractKey(t, output)

	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer st.Close()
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

func TestInitUsesPublicURLAndShellQuotesBootstrapCommands(t *testing.T) {
	clearHubEnv(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  base_url: https://base.example.com\n  public_url: https://public.example.com/\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	dbPath := cliTestDBTemplate.CloneFile(t, "hub.db")
	var out, errOut bytes.Buffer
	code := runServerCommand([]string{"init", "--config", cfgPath, "--db", dbPath, "--email", "admin@example.com"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, errOut.String())
	}
	output := out.String()
	rawKey := extractKey(t, output)
	if !strings.Contains(output, "vulnfrog login --url 'https://public.example.com' --key '"+rawKey+"'") {
		t.Fatalf("init output missing quoted public login command:\n%s", output)
	}
	if !strings.Contains(output, "export VULNFROG_URL='https://public.example.com'") {
		t.Fatalf("init output missing quoted export:\n%s", output)
	}
	if !strings.Contains(output, "export VULNFROG_API_KEY='"+rawKey+"'") {
		t.Fatalf("init output missing quoted key export:\n%s", output)
	}
	if strings.Contains(output, "base.example.com") {
		t.Fatalf("init output used base_url instead of public_url:\n%s", output)
	}
}

func TestInitRejectsInvalidBaseURLBeforeOpeningDB(t *testing.T) {
	clearHubEnv(t)
	for _, raw := range []string{"https://:8080", "", "   ", "\t"} {
		dbPath := filepath.Join(t.TempDir(), "should-not-exist.db")
		var out, errOut bytes.Buffer
		code := runServerCommand([]string{"init", "--db", dbPath, "--base-url", raw, "--email", "admin@example.com"}, &out, &errOut)
		if code == 0 {
			t.Fatalf("init with invalid --base-url %q exited 0, stdout:\n%s", raw, out.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("invalid --base-url %q created database file %s (stat err=%v)", raw, dbPath, err)
		}
	}
}

func TestBaseURLFlagOverridesInvalidConfiguredBaseURL(t *testing.T) {
	clearHubEnv(t)
	t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")

	sources := map[string]struct {
		env  string
		yaml string
	}{
		"stale env":    {env: "http://[bad]"},
		"invalid yaml": {yaml: "server:\n  base_url: \"https://example.com#frag\"\n"},
	}
	for name, src := range sources {
		t.Run(name, func(t *testing.T) {
			configPath := ""
			if src.yaml != "" {
				configPath = filepath.Join(t.TempDir(), "server.yaml")
				if err := os.WriteFile(configPath, []byte(src.yaml), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if src.env != "" {
				t.Setenv("VULNFROG_BASE_URL", src.env)
			}

			t.Run("serve accepts valid base-url override", func(t *testing.T) {
				cfg, err := config.LoadHubConfig(configPath)
				if err != nil {
					t.Fatalf("LoadHubConfig: %v", err)
				}
				cfg.BaseURL = "https://hub.example.com/"
				var stderr bytes.Buffer
				if err := validateServeStartup(&cfg, &stderr); err != nil {
					t.Fatalf("validateServeStartup: %v", err)
				}
				if cfg.BaseURL != "https://hub.example.com" {
					t.Fatalf("BaseURL = %q, want normalized https://hub.example.com", cfg.BaseURL)
				}
			})

			t.Run("serve rejects invalid configured base_url without flag", func(t *testing.T) {
				cfg, err := config.LoadHubConfig(configPath)
				if err != nil {
					t.Fatalf("LoadHubConfig: %v", err)
				}
				var stderr bytes.Buffer
				err = validateServeStartup(&cfg, &stderr)
				if err == nil || !strings.Contains(err.Error(), "base_url") {
					t.Fatalf("validateServeStartup error = %v, want error mentioning base_url", err)
				}

				dbPath := filepath.Join(t.TempDir(), "hub.db")
				var out, errOut bytes.Buffer
				code := runServerServe([]string{"--config", configPath, "--db", dbPath}, &out, &errOut)
				if code != 1 {
					t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
				}
				if !strings.Contains(errOut.String(), "base_url") {
					t.Fatalf("serve stderr missing base_url error:\n%s", errOut.String())
				}
				if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
					t.Fatalf("failed serve created database (stat err %v)", err)
				}
			})

			t.Run("serve rejects empty explicit base-url flag", func(t *testing.T) {
				dbPath := filepath.Join(t.TempDir(), "hub.db")
				var out, errOut bytes.Buffer
				code := runServerServe([]string{"--config", configPath, "--db", dbPath, "--base-url="}, &out, &errOut)
				if code != 2 {
					t.Fatalf("serve exit code = %d, want 2 (stderr: %s)", code, errOut.String())
				}
			})

			t.Run("init accepts valid base-url override", func(t *testing.T) {
				dbPath := cliTestDBTemplate.CloneFile(t, "hub.db")
				var out, errOut bytes.Buffer
				code := runInitWithOptions([]string{"--config", configPath, "--db", dbPath, "--email", "admin@example.com", "--base-url", "https://hub.example.com/"}, strings.NewReader(""), &out, &errOut, false)
				if code != 0 {
					t.Fatalf("init exit code = %d, stderr: %s", code, errOut.String())
				}
				if !strings.Contains(out.String(), "vulnfrog login --url 'https://hub.example.com' --key '") {
					t.Fatalf("init output missing normalized login url:\n%s", out.String())
				}
			})

			t.Run("init rejects invalid configured base_url without flag", func(t *testing.T) {
				dbPath := filepath.Join(t.TempDir(), "hub.db")
				var out, errOut bytes.Buffer
				code := runInitWithOptions([]string{"--config", configPath, "--db", dbPath, "--email", "admin@example.com"}, strings.NewReader(""), &out, &errOut, false)
				if code != 2 {
					t.Fatalf("init exit code = %d, want 2 (stderr: %s)", code, errOut.String())
				}
				if !strings.Contains(errOut.String(), "base_url") {
					t.Fatalf("init stderr missing base_url error:\n%s", errOut.String())
				}
				if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
					t.Fatalf("failed init created database (stat err %v)", err)
				}
			})
		})
	}
}

func TestInitReusesExistingWorkspace(t *testing.T) {
	clearHubEnv(t)
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)
	dir := []string{"init", "--db", dbPath, "--base-url", "http://hub.test", "--email", "admin@example.com"}

	var firstOut, firstErr bytes.Buffer
	if code := runServerCommand(dir, &firstOut, &firstErr); code != 0 {
		t.Fatalf("first init exit code = %d, stderr: %s", code, firstErr.String())
	}

	var secondOut, secondErr bytes.Buffer
	if code := runServerCommand(dir, &secondOut, &secondErr); code != 0 {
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
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)
	var initOut, initErr bytes.Buffer
	if code := runServerCommand([]string{"init", "--db", dbPath, "--email", "admin@example.com"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, initErr.String())
	}

	var out, errOut bytes.Buffer
	code := runServerCommand([]string{"key", "create", "--db", dbPath, "--name", "ci", "--scopes", "read,write"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("key create exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "scopes:   read, write") {
		t.Fatalf("key create output missing scopes:\n%s", out.String())
	}
	rawKey := extractKey(t, out.String())

	principal, err := auth.NewLocalAdminAuth(st, "", false).VerifyAPIKey(context.Background(), rawKey)
	if err != nil {
		t.Fatalf("scoped key did not authenticate: %v", err)
	}
	if !principal.HasScope(auth.ScopeRead) || !principal.HasScope(auth.ScopeWrite) || principal.HasScope(auth.ScopeAdmin) {
		t.Fatalf("unexpected scoped principal: %v", principal.Scopes)
	}

	var badScopeOut, badScopeErr bytes.Buffer
	if code := runServerCommand([]string{"key", "create", "--db", dbPath, "--name", "bad", "--scopes", "root"}, &badScopeOut, &badScopeErr); code == 0 {
		t.Fatal("key create accepted an invalid scope")
	}

	var noNameOut, noNameErr bytes.Buffer
	if code := runServerCommand([]string{"key", "create", "--db", dbPath}, &noNameOut, &noNameErr); code == 0 {
		t.Fatal("key create accepted a missing --name")
	}
}

func TestKeyCreateRejectsInvalidScopesWithoutCreatingDatabase(t *testing.T) {
	clearHubEnv(t)
	for _, scopes := range []string{"", ",", "root"} {
		dbPath := filepath.Join(t.TempDir(), "hub.db")
		var out, errOut bytes.Buffer
		code := runServerCommand([]string{"key", "create", "--db", dbPath, "--name", "ci", "--scopes", scopes}, &out, &errOut)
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
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)

	var initOut, initErr bytes.Buffer
	if code := runServerCommand([]string{"init", "--db", dbPath, "--email", "admin@example.com", "--password", "original"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, initErr.String())
	}

	var out, errOut bytes.Buffer
	code := runServerCommand([]string{"init", "--db", dbPath, "--password", "replacement"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("reuse init exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "reused existing workspace admin") {
		t.Fatalf("reuse init did not report reuse:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "existing admin kept; --password not applied") {
		t.Fatalf("reuse init did not note the ignored password:\n%s", out.String())
	}

	ctx := context.Background()
	if count, err := st.CountUsers(ctx, models.DefaultWorkspaceID); err != nil || count != 1 {
		t.Fatalf("expected exactly one admin user, got %d (err %v)", count, err)
	}
	if _, err := st.GetUserByEmail(ctx, models.DefaultWorkspaceID, "admin@example.com"); err != nil {
		t.Fatalf("original admin was not kept: %v", err)
	}
}

func TestHubRateLimitConfigMapsEveryTier(t *testing.T) {
	t.Parallel()
	in := config.RateLimitConfig{
		Enabled:        true,
		TrustedProxies: []string{"10.0.0.0/8", "192.168.0.0/16"},
		MaxBuckets:     4242,
		Auth:           config.RateLimitTierConfig{PerMinute: 11, Burst: 12},
		Pairing:        config.RateLimitTierConfig{PerMinute: 21, Burst: 22},
		Public:         config.RateLimitTierConfig{PerMinute: 31, Burst: 32},
		Agent:          config.RateLimitTierConfig{PerMinute: 41, Burst: 42},
		API:            config.RateLimitTierConfig{PerMinute: 51, Burst: 52},
	}
	got := hubRateLimitConfig(in)
	if got == nil {
		t.Fatal("hubRateLimitConfig returned nil")
	}
	if !got.Enabled || got.MaxBuckets != in.MaxBuckets {
		t.Fatalf("enabled/max buckets = %t/%d, want true/%d", got.Enabled, got.MaxBuckets, in.MaxBuckets)
	}
	if strings.Join(got.TrustedProxies, ",") != strings.Join(in.TrustedProxies, ",") {
		t.Fatalf("trusted proxies = %v, want %v", got.TrustedProxies, in.TrustedProxies)
	}
	type tier struct{ perMinute, burst int }
	gotTiers := map[string]tier{
		"auth":    {got.Auth.PerMinute, got.Auth.Burst},
		"pairing": {got.Pairing.PerMinute, got.Pairing.Burst},
		"public":  {got.Public.PerMinute, got.Public.Burst},
		"agent":   {got.Agent.PerMinute, got.Agent.Burst},
		"api":     {got.API.PerMinute, got.API.Burst},
	}
	wantTiers := map[string]tier{
		"auth":    {in.Auth.PerMinute, in.Auth.Burst},
		"pairing": {in.Pairing.PerMinute, in.Pairing.Burst},
		"public":  {in.Public.PerMinute, in.Public.Burst},
		"agent":   {in.Agent.PerMinute, in.Agent.Burst},
		"api":     {in.API.PerMinute, in.API.Burst},
	}
	for name, want := range wantTiers {
		if gotTiers[name] != want {
			t.Errorf("%s tier = %+v, want %+v", name, gotTiers[name], want)
		}
	}

	in.TrustedProxies[0] = "203.0.113.0/24"
	if got.TrustedProxies[0] != "10.0.0.0/8" {
		t.Fatalf("trusted proxies aliased the config slice: %v", got.TrustedProxies)
	}

	disabled := hubRateLimitConfig(config.RateLimitConfig{Enabled: false})
	if disabled.Enabled {
		t.Fatal("disabled rate limiting mapped as enabled")
	}
}

func TestInitPromptPasswordPipedInput(t *testing.T) {
	clearHubEnv(t)
	cases := []struct {
		name          string
		input         string
		wantCode      int
		wantGenerated bool
		wantPassword  string
	}{
		{name: "matching", input: "s3cret-value\ns3cret-value\n", wantCode: 0, wantPassword: "s3cret-value"},
		{name: "mismatch", input: "first\nsecond\n", wantCode: 2},
		{name: "blank falls back to generated", input: "\n", wantCode: 0, wantGenerated: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)
			var out, errOut bytes.Buffer
			code := runInitWithInput(
				[]string{"--db", dbPath, "--email", "admin@example.com", "--prompt-password"},
				strings.NewReader(tc.input), &out, &errOut,
			)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr: %s)", code, tc.wantCode, errOut.String())
			}
			if tc.wantCode != 0 {
				if strings.Contains(out.String(), "  password: ") {
					t.Fatalf("failed init printed a password:\n%s", out.String())
				}
				return
			}

			password := tc.wantPassword
			if tc.wantGenerated {
				password = extractPassword(t, out.String())
				if password == "" {
					t.Fatal("generated password was not printed")
				}
			} else if strings.Contains(out.String(), "  password: ") {
				t.Fatalf("prompted password was echoed to stdout:\n%s", out.String())
			}

			if _, err := auth.NewLocalAdminAuth(st, "", false).AuthenticateCredentials(context.Background(), "admin@example.com", password); err != nil {
				t.Fatalf("admin password did not authenticate: %v", err)
			}
		})
	}
}

func TestInitAutoGeneratesWithNonTTYStdout(t *testing.T) {
	clearHubEnv(t)
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)
	var out, errOut bytes.Buffer
	code := runInitWithInput(
		[]string{"--db", dbPath, "--email", "admin@example.com"},
		strings.NewReader(""), &out, &errOut,
	)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut.String())
	}
	if strings.Contains(errOut.String(), "Admin password") {
		t.Fatalf("non-TTY stdout triggered a password prompt:\n%s", errOut.String())
	}
	password := extractPassword(t, out.String())
	if password == "" {
		t.Fatal("generated password was not printed")
	}

	if _, err := auth.NewLocalAdminAuth(st, "", false).AuthenticateCredentials(context.Background(), "admin@example.com", password); err != nil {
		t.Fatalf("admin password did not authenticate: %v", err)
	}
}

func extractPassword(t *testing.T, output string) string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "  password: ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "  password: "))
		}
	}
	return ""
}

func TestVersionReportsFIPS(t *testing.T) {
	clearHubEnv(t)
	for _, args := range [][]string{{"version"}, {"--version"}} {
		var out, errOut bytes.Buffer
		if code := runServerCommand(args, &out, &errOut); code != 0 {
			t.Fatalf("%v exit code = %d, stderr: %s", args, code, errOut.String())
		}
		for _, want := range []string{"fips=", "fips_enabled=", "fips_enforced=", "fips_module_version="} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("%v output missing %s:\n%s", args, want, out.String())
			}
		}
	}
}

func TestWorkspaceCreateAndList(t *testing.T) {
	clearHubEnv(t)
	dbPath := cliTestDBTemplate.CloneFile(t, "hub.db")

	var initOut, initErr bytes.Buffer
	if code := runServerCommand([]string{"init", "--db", dbPath, "--email", "admin@example.com"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, initErr.String())
	}

	var out, errOut bytes.Buffer
	if code := runServerCommand([]string{"workspace", "create", "--db", dbPath, "--name", "Staging", "--slug", "staging"}, &out, &errOut); code != 0 {
		t.Fatalf("workspace create exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ws_staging") || !strings.Contains(out.String(), "Staging") {
		t.Fatalf("workspace create output missing id/name:\n%s", out.String())
	}

	var dupNameOut, dupNameErr bytes.Buffer
	if code := runServerCommand([]string{"workspace", "create", "--db", dbPath, "--name", "staging", "--slug", "staging-2"}, &dupNameOut, &dupNameErr); code == 0 {
		t.Fatalf("workspace create accepted a duplicate name:\n%s", dupNameOut.String())
	}

	var dupSlugOut, dupSlugErr bytes.Buffer
	if code := runServerCommand([]string{"workspace", "create", "--db", dbPath, "--name", "Other", "--slug", "staging"}, &dupSlugOut, &dupSlugErr); code == 0 {
		t.Fatalf("workspace create accepted a duplicate slug:\n%s", dupSlugOut.String())
	}

	var listOut, listErr bytes.Buffer
	if code := runServerCommand([]string{"workspace", "list", "--db", dbPath}, &listOut, &listErr); code != 0 {
		t.Fatalf("workspace list exit code = %d, stderr: %s", code, listErr.String())
	}
	for _, want := range []string{models.DefaultWorkspaceID, "ws_staging", "Staging"} {
		if !strings.Contains(listOut.String(), want) {
			t.Fatalf("workspace list missing %q:\n%s", want, listOut.String())
		}
	}

	missingDB := filepath.Join(t.TempDir(), "missing.db")
	var noNameOut, noNameErr bytes.Buffer
	if code := runServerCommand([]string{"workspace", "create", "--db", missingDB}, &noNameOut, &noNameErr); code != 2 {
		t.Fatalf("workspace create without --name exit code = %d, stderr: %s", code, noNameErr.String())
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("workspace create without --name created a database (stat err %v)", err)
	}
}

func TestKeyCreateGranularScopesInNamedWorkspace(t *testing.T) {
	clearHubEnv(t)
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)

	var initOut, initErr bytes.Buffer
	if code := runServerCommand([]string{"init", "--db", dbPath, "--email", "admin@example.com"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, initErr.String())
	}
	var wsOut, wsErr bytes.Buffer
	if code := runServerCommand([]string{"workspace", "create", "--db", dbPath, "--name", "Staging", "--slug", "staging"}, &wsOut, &wsErr); code != 0 {
		t.Fatalf("workspace create exit code = %d, stderr: %s", code, wsErr.String())
	}

	var out, errOut bytes.Buffer
	code := runServerCommand([]string{"key", "create", "--db", dbPath, "--name", "ci", "--workspace", "Staging", "--scopes", "hosts:read,compliance:export"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("key create exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "workspace: ws_staging") {
		t.Fatalf("key create output missing target workspace:\n%s", out.String())
	}
	rawKey := extractKey(t, out.String())

	principal, err := auth.NewLocalAdminAuth(st, "", false).VerifyAPIKey(context.Background(), rawKey)
	if err != nil {
		t.Fatalf("minted key did not authenticate: %v", err)
	}
	if principal.WorkspaceID != "ws_staging" {
		t.Fatalf("key workspace = %q, want ws_staging", principal.WorkspaceID)
	}
	if got := strings.Join(principal.Permissions, ","); got != "compliance:export,hosts:read" {
		t.Fatalf("key permissions = %q, want exact granular permissions", got)
	}
}

func TestAuthApproveDeviceCode(t *testing.T) {
	clearHubEnv(t)
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)

	var initOut, initErr bytes.Buffer
	if code := runServerCommand([]string{"init", "--db", dbPath, "--email", "admin@example.com"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, initErr.String())
	}

	ctx := context.Background()
	admin, err := st.GetUserByEmail(ctx, models.DefaultWorkspaceID, "admin@example.com")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	now := time.Now().UTC()
	deviceCodes := []models.OAuthDeviceCode{
		{DeviceCodeHash: "hash-one", UserCode: "ABCD-1234", ClientID: "cli", Scope: "hosts:read compliance:export", Status: models.DeviceCodeStatusPending, ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now},
		{DeviceCodeHash: "hash-two", UserCode: "EFGH-5678", ClientID: "cli", Scope: "read", Status: models.DeviceCodeStatusPending, ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now},
	}
	for _, dc := range deviceCodes {
		if err := st.CreateOAuthDeviceCode(ctx, dc); err != nil {
			t.Fatalf("create device code %s: %v", dc.UserCode, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close db before approve: %v", err)
	}

	// Positional user code first, no --email, all workspaces.
	var out, errOut bytes.Buffer
	if code := runServerCommand([]string{"auth", "approve", "abcd1234", "--db", dbPath}, &out, &errOut); code != 0 {
		t.Fatalf("positional approve exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "admin@example.com") || !strings.Contains(out.String(), "workspace: all") {
		t.Fatalf("positional approve output missing user/workspace:\n%s", out.String())
	}

	// Flags before the positional user code, explicit email and workspace.
	var flagsOut, flagsErr bytes.Buffer
	if code := runServerCommand([]string{"auth", "approve", "--db", dbPath, "--email", "admin@example.com", "--workspace", models.DefaultWorkspaceID, "efgh5678"}, &flagsOut, &flagsErr); code != 0 {
		t.Fatalf("flags-first approve exit code = %d, stderr: %s", code, flagsErr.String())
	}
	if !strings.Contains(flagsOut.String(), "workspace: "+models.DefaultWorkspaceID) {
		t.Fatalf("flags-first approve output missing workspace:\n%s", flagsOut.String())
	}

	reopened, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen db after approve: %v", err)
	}
	defer reopened.Close()

	dc, err := reopened.GetOAuthDeviceCodeByUserCode(ctx, "ABCD-1234")
	if err != nil {
		t.Fatalf("load approved device code: %v", err)
	}
	if dc.Status != models.DeviceCodeStatusApproved || dc.UserID != admin.ID || dc.WorkspaceID != "" {
		t.Fatalf("unexpected approved device code: status=%s user=%s workspace=%s", dc.Status, dc.UserID, dc.WorkspaceID)
	}
	wantPerms := strings.Join(models.PermissionsForScopes([]string{"hosts:read", "compliance:export"}), ",")
	if got := strings.Join(dc.Permissions, ","); got != wantPerms {
		t.Fatalf("device code permissions = %q, want %q", got, wantPerms)
	}

	dc, err = reopened.GetOAuthDeviceCodeByUserCode(ctx, "EFGH-5678")
	if err != nil {
		t.Fatalf("load scoped device code: %v", err)
	}
	if dc.Status != models.DeviceCodeStatusApproved || dc.UserID != admin.ID || dc.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("unexpected scoped device code: status=%s user=%s workspace=%s", dc.Status, dc.UserID, dc.WorkspaceID)
	}
}

func TestInitCreatesWorkspaceWithOwnerAndKey(t *testing.T) {
	clearHubEnv(t)
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)

	var out, errOut bytes.Buffer
	code := runServerCommand([]string{"init", "--db", dbPath, "--base-url", "http://hub.test", "--email", "admin@example.com", "--workspace", "staging"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("init exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "vulnfrog login --url 'http://hub.test' --key '") {
		t.Fatalf("init output missing login command:\n%s", out.String())
	}
	rawKey := extractKey(t, out.String())

	ctx := context.Background()
	ws, err := st.GetWorkspaceByName(ctx, "staging")
	if err != nil {
		t.Fatalf("staging workspace was not created: %v", err)
	}
	admin, err := st.GetUserByEmail(ctx, models.DefaultWorkspaceID, "admin@example.com")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	member, err := st.GetWorkspaceMember(ctx, ws.ID, admin.ID)
	if err != nil {
		t.Fatalf("admin is not a staging member: %v", err)
	}
	if !strings.EqualFold(member.RoleName, models.SystemRoleOwner) {
		t.Fatalf("admin role in staging = %q, want owner", member.RoleName)
	}

	principal, err := auth.NewLocalAdminAuth(st, "", false).VerifyAPIKey(ctx, rawKey)
	if err != nil {
		t.Fatalf("minted key did not authenticate: %v", err)
	}
	if principal.WorkspaceID != ws.ID {
		t.Fatalf("minted key workspace = %q, want %q", principal.WorkspaceID, ws.ID)
	}
	if !principal.HasScope(auth.ScopeAdmin) {
		t.Fatalf("minted key is not admin-scoped: %v", principal.Scopes)
	}
}

func TestHelpAndUnknownCommand(t *testing.T) {
	clearHubEnv(t)
	for _, arg := range []string{"help", "-h", "--help"} {
		var out, errOut bytes.Buffer
		if code := runServerCommand([]string{arg}, &out, &errOut); code != 0 {
			t.Fatalf("%q exit code = %d, stderr: %s", arg, code, errOut.String())
		}
		for _, want := range []string{"serve", "init", "workspace", "key", "auth", "db", "version"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("%q usage missing %q:\n%s", arg, want, out.String())
			}
		}
	}

	var out, errOut bytes.Buffer
	if code := runServerCommand([]string{"bogus"}, &out, &errOut); code != 2 {
		t.Fatalf("bogus exit code = %d, want 2 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "unknown command or argument") {
		t.Fatalf("bogus stderr missing unknown command message:\n%s", errOut.String())
	}
}

func TestSweepOfflineHostsAcrossWorkspaces(t *testing.T) {
	clearHubEnv(t)
	st := testdb.OpenMemory(t, cliTestDBTemplate, sqlite.Open)

	ctx := context.Background()
	secondID := "ws_second"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: secondID, Name: "Second", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create second workspace: %v", err)
	}

	// Different thresholds prove each workspace's own policy drives the sweep.
	defaultPolicy := models.DefaultPolicy(models.DefaultWorkspaceID)
	defaultPolicy.HeartbeatOfflineMins = 5
	if err := st.UpsertPolicy(ctx, defaultPolicy); err != nil {
		t.Fatalf("default policy: %v", err)
	}
	secondPolicy := models.DefaultPolicy(secondID)
	secondPolicy.HeartbeatOfflineMins = 90
	if err := st.UpsertPolicy(ctx, secondPolicy); err != nil {
		t.Fatalf("second policy: %v", err)
	}

	now := time.Now().UTC()
	hosts := []models.Host{
		{ID: "hst_default_stale", WorkspaceID: models.DefaultWorkspaceID, Hostname: "default-stale",
			Status: models.HostStatusOnline, LastHeartbeatAt: now.Add(-10 * time.Minute), CreatedAt: now.Add(-time.Hour)},
		{ID: "hst_second_stale", WorkspaceID: secondID, Hostname: "second-stale",
			Status: models.HostStatusOnline, LastHeartbeatAt: now.Add(-120 * time.Minute), CreatedAt: now.Add(-time.Hour)},
		{ID: "hst_second_fresh", WorkspaceID: secondID, Hostname: "second-fresh",
			Status: models.HostStatusOnline, LastHeartbeatAt: now.Add(-30 * time.Minute), CreatedAt: now.Add(-time.Hour)},
		{ID: "hst_default_awaiting", WorkspaceID: models.DefaultWorkspaceID, Hostname: "default-awaiting",
			Status: models.HostStatusAwaitingFirstSnapshot, LastHeartbeatAt: now.Add(-10 * time.Minute), CreatedAt: now.Add(-time.Hour)},
	}
	for _, host := range hosts {
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("seed host %s: %v", host.ID, err)
		}
	}

	sweepOfflineHosts(ctx, st, alerts.NewRouter(st, nil), "http://hub.test")

	cases := []struct {
		workspace string
		hostID    string
		want      models.HostStatus
	}{
		{models.DefaultWorkspaceID, "hst_default_stale", models.HostStatusOffline},
		{models.DefaultWorkspaceID, "hst_default_awaiting", models.HostStatusOffline},
		{secondID, "hst_second_stale", models.HostStatusOffline},
		{secondID, "hst_second_fresh", models.HostStatusOnline},
	}
	for _, tc := range cases {
		got, err := st.GetHost(ctx, tc.workspace, tc.hostID)
		if err != nil {
			t.Fatalf("load host %s: %v", tc.hostID, err)
		}
		if got.Status != tc.want {
			t.Errorf("host %s status = %s, want %s", tc.hostID, got.Status, tc.want)
		}
	}
}

func TestServeFailsFastWithoutSessionSecret(t *testing.T) {
	clearHubEnv(t)
	var out, errOut bytes.Buffer
	code := runServerServe([]string{"--db", filepath.Join(t.TempDir(), "hub.db")}, &out, &errOut)
	if code != 1 {
		t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "VULNFROG_SESSION_SECRET=$(openssl rand -hex 32)") {
		t.Fatalf("serve stderr missing session secret remediation:\n%s", errOut.String())
	}
}

func validServeTestConfig() config.HubConfig {
	cfg := config.DefaultHubConfig()
	cfg.SessionSecret = "0123456789abcdef0123456789abcdef"
	cfg.BaseURL = "http://127.0.0.1:8080"
	cfg.ListenAddr = "127.0.0.1:8080"
	return cfg
}

func TestValidateServeStartup(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*config.HubConfig)
		want   []string
	}{
		{
			name:   "placeholder base url warns",
			mutate: func(c *config.HubConfig) { c.BaseURL = "https://vulnfrog.example.com" },
			want:   []string{"vulnfrog.example.com"},
		},
		{
			name:   "loopback base url with all-interface listen warns",
			mutate: func(c *config.HubConfig) { c.ListenAddr = ":8080" },
			want:   []string{"loopback"},
		},
		{
			name:   "loopback base url with 0.0.0.0 listen warns",
			mutate: func(c *config.HubConfig) { c.ListenAddr = "0.0.0.0:8080" },
			want:   []string{"loopback"},
		},
		{
			name: "loopback base url with loopback listen is quiet",
		},
		{
			name: "allow http bootstrap over plaintext non-loopback warns",
			mutate: func(c *config.HubConfig) {
				c.BaseURL = "http://hub.internal:8080"
				c.ListenAddr = ":8080"
				c.AllowHTTPBootstrap = true
			},
			want: []string{"allow_http_bootstrap"},
		},
		{
			name: "non-loopback plaintext base url warns token-bearing wakeups unusable",
			mutate: func(c *config.HubConfig) {
				c.BaseURL = "http://hub.internal:8080"
			},
			want: []string{"token-bearing wakeups", "canonical https:// or loopback http://"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := validServeTestConfig()
			if tc.mutate != nil {
				tc.mutate(&cfg)
			}
			var stderr bytes.Buffer
			if err := validateServeStartup(&cfg, &stderr); err != nil {
				t.Fatalf("validateServeStartup error: %v", err)
			}
			if len(tc.want) == 0 {
				if stderr.Len() != 0 {
					t.Fatalf("expected no warnings, got:\n%s", stderr.String())
				}
				return
			}
			for _, want := range tc.want {
				if !strings.Contains(stderr.String(), want) {
					t.Fatalf("stderr missing %q:\n%s", want, stderr.String())
				}
			}
		})
	}
}

func TestValidateServeStartupRejectsOutOfBoundsOperationsConfig(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*config.HubConfig)
		want   string
	}{
		{"analysis workers", func(c *config.HubConfig) { c.Analysis.Workers = 0 }, "analysis.workers"},
		{"delivery workers", func(c *config.HubConfig) { c.Delivery.Workers = 65 }, "delivery.workers"},
		{"stale threshold", func(c *config.HubConfig) { c.StaleSnapshotThreshold = time.Minute }, "stale_snapshot_threshold"},
		{"prune budget", func(c *config.HubConfig) { c.Retention.SnapshotPruneBudgetMiB = 0 }, "snapshot_prune_budget_mib"},
		{"history days", func(c *config.HubConfig) { v := -1; c.Retention.HistoryDays = &v }, "retention.history_days"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := validServeTestConfig()
			tc.mutate(&cfg)
			var stderr bytes.Buffer
			err := validateServeStartup(&cfg, &stderr)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateServeStartup error = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateServeStartupRejectsShortHMACSecrets(t *testing.T) {
	t.Parallel()
	cfg := validServeTestConfig()
	cfg.SessionSecret = "short"
	var stderr bytes.Buffer
	err := validateServeStartup(&cfg, &stderr)
	if err == nil {
		t.Fatal("validateServeStartup accepted a 5-byte session_secret")
	}
	for _, want := range []string{"16 bytes", "128 bits"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %q: %v", want, err)
		}
	}
}

func TestValidateServeStartupRedactsBaseURLCredentials(t *testing.T) {
	clearHubEnv(t)
	cfg := validServeTestConfig()
	cfg.BaseURL = "https://user:supersecretpass@hub.example.com"
	var stderr bytes.Buffer
	err := validateServeStartup(&cfg, &stderr)
	if err == nil || !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("validateServeStartup error = %v, want userinfo rejection", err)
	}
	if strings.Contains(err.Error(), "supersecretpass") || strings.Contains(err.Error(), "user:") ||
		strings.Contains(stderr.String(), "supersecretpass") || strings.Contains(stderr.String(), "user:") {
		t.Fatalf("error/stderr leaked URL credentials: err=%v stderr=%s", err, stderr.String())
	}

	warnCfg := validServeTestConfig()
	warnCfg.BaseURL = "http://hub.example.com"
	var warnStderr bytes.Buffer
	if err := validateServeStartup(&warnCfg, &warnStderr); err != nil {
		t.Fatalf("validateServeStartup(http): %v", err)
	}
	if !strings.Contains(warnStderr.String(), "token-bearing wakeups") {
		t.Fatalf("stderr missing wakeup warning:\n%s", warnStderr.String())
	}

	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(prev) })
	logWakeupBaseURLWarning(cfg.BaseURL, fmt.Errorf("wakeup: invalid canonical base URL: invalid mcp endpoint"))
	if strings.Contains(logged.String(), "supersecretpass") || strings.Contains(logged.String(), "user:") {
		t.Fatalf("log warning leaked URL credentials:\n%s", logged.String())
	}
}

func TestWakeupCanonicalBaseURLValidation(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"", "https://hub.example", "https://hub.example/", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		if err := validateWakeupCanonicalBaseURL(valid); err != nil {
			t.Errorf("validateWakeupCanonicalBaseURL(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{"http://hub.example", "ftp://hub.example", "https://user:pass@hub.example"} {
		if err := validateWakeupCanonicalBaseURL(invalid); err == nil {
			t.Errorf("validateWakeupCanonicalBaseURL(%q) = nil, want error", invalid)
		}
	}
}

func TestBootstrapConfiguredAdmin(t *testing.T) {
	clearHubEnv(t)
	st := testdb.OpenMemory(t, cliTestDBTemplate, sqlite.Open)
	authenticator := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	ctx := context.Background()

	if err := bootstrapConfiguredAdmin(ctx, st, authenticator, "admin@example.com", "s3cret-value"); err != nil {
		t.Fatalf("first bootstrap: %v", err)
	}
	if err := bootstrapConfiguredAdmin(ctx, st, authenticator, "admin@example.com", "s3cret-value"); err != nil {
		t.Fatalf("idempotent bootstrap: %v", err)
	}

	if err := bootstrapConfiguredAdmin(ctx, st, authenticator, "not-an-email", "s3cret-value"); err == nil {
		t.Fatal("accepted an invalid admin email")
	}
	if err := bootstrapConfiguredAdmin(ctx, st, authenticator, "admin@example.com", "short"); err == nil {
		t.Fatal("accepted a weak admin password")
	}
	for _, creds := range [][2]string{{"admin@example.com", ""}, {"", "s3cret-value"}} {
		if err := bootstrapConfiguredAdmin(ctx, st, authenticator, creds[0], creds[1]); err == nil {
			t.Fatalf("accepted partial credentials email=%q password=%q", creds[0], creds[1])
		}
	}
	if err := bootstrapConfiguredAdmin(ctx, st, authenticator, "  ", ""); err != nil {
		t.Fatalf("empty credentials should be a no-op: %v", err)
	}
}

func TestRunRetentionPruneOnce(t *testing.T) {
	clearHubEnv(t)
	ctx := context.Background()
	st := testdb.OpenMemory(t, cliTestDBTemplate, sqlite.Open)

	now := time.Now().UTC()
	hostID := "hst_retention"
	if err := st.UpsertHost(ctx, models.Host{
		ID: hostID, WorkspaceID: models.DefaultWorkspaceID, Hostname: "retention-host",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	oldHostID := "hst_only_old"
	if err := st.UpsertHost(ctx, models.Host{
		ID: oldHostID, WorkspaceID: models.DefaultWorkspaceID, Hostname: "only-old-host",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}

	snaps := []models.Snapshot{
		{ID: "snap_old", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, CollectedAt: now.Add(-40 * 24 * time.Hour)},
		{ID: "snap_stale", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, CollectedAt: now.Add(-31 * 24 * time.Hour)},
		{ID: "snap_recent", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, CollectedAt: now.Add(-24 * time.Hour)},
		{ID: "snap_only_old", WorkspaceID: models.DefaultWorkspaceID, HostID: oldHostID, CollectedAt: now.Add(-45 * 24 * time.Hour)},
	}
	for _, snap := range snaps {
		snap.CreatedAt = snap.CollectedAt
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("create snapshot %s: %v", snap.ID, err)
		}
	}

	runRetentionPruneOnce(ctx, st, nil, 30, now)

	remaining, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, hostID, 0)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != "snap_recent" {
		t.Fatalf("snapshots after prune = %+v, want only snap_recent", remaining)
	}
	latestOnly, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, oldHostID, 0)
	if err != nil {
		t.Fatalf("list old host snapshots: %v", err)
	}
	if len(latestOnly) != 1 || latestOnly[0].ID != "snap_only_old" {
		t.Fatalf("expired latest snapshot was pruned: %+v", latestOnly)
	}

	runRetentionPruneOnce(ctx, st, nil, 0, now)

	unchanged, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, hostID, 0)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(unchanged) != 1 || unchanged[0].ID != "snap_recent" {
		t.Fatalf("retention 0 pruned history: %+v", unchanged)
	}
}

func seedRetentionPruneFixture(t *testing.T) (*sqlite.SQLiteStore, logstore.LogStore, *audit.Service, context.Context, time.Time) {
	t.Helper()
	st := testdb.OpenMemory(t, cliTestDBTemplate, sqlite.Open)
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -40)
	recent := now.AddDate(0, 0, -1)
	const hostID = "hst_opts"
	if err := st.UpsertHost(ctx, models.Host{
		ID: hostID, WorkspaceID: models.DefaultWorkspaceID, Hostname: "opts-host",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: old,
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	for _, snap := range []models.Snapshot{
		{ID: "snap_opts_old", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, CollectedAt: old, CreatedAt: old},
		{ID: "snap_opts_recent", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, CollectedAt: recent, CreatedAt: recent},
	} {
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("seed snapshot %s: %v", snap.ID, err)
		}
	}
	if err := st.CreateDriftEvents(ctx, []models.DriftEvent{
		{ID: "drift_opts_old", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Kind: "port_opened", Severity: models.SeverityHigh, Title: "old", CreatedAt: old},
		{ID: "drift_opts_recent", WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Kind: "port_opened", Severity: models.SeverityHigh, Title: "recent", CreatedAt: recent},
	}); err != nil {
		t.Fatalf("seed drift events: %v", err)
	}
	for _, recorded := range []time.Time{old, recent} {
		if err := st.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: models.DefaultWorkspaceID, RecordedAt: recorded, PostureScore: 90}); err != nil {
			t.Fatalf("seed posture history: %v", err)
		}
	}
	svc := audit.NewService(audit.ServiceOptions{Store: st, LogStore: ls})
	if _, err := svc.Record(ctx, models.SecurityLogEvent{
		ID: "aud_opts_old", WorkspaceID: models.DefaultWorkspaceID, Timestamp: old,
		Source: "audit", Category: "policy.update", Severity: models.SeverityInfo,
		Actor: "admin@example.com", Message: "old audit event",
	}); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}
	return st, ls, svc, ctx, now
}

func TestRunRetentionPruneOnceWithOptionsIndependentRetention(t *testing.T) {
	t.Parallel()
	t.Run("history only leaves logs and snapshots", func(t *testing.T) {
		st, ls, svc, ctx, now := seedRetentionPruneFixture(t)
		runRetentionPruneOnceWithOptions(ctx, st, ls, 0, 7, 0, now)

		drifts, err := st.ListDriftEvents(ctx, models.DefaultWorkspaceID, "", 0)
		if err != nil {
			t.Fatalf("list drift: %v", err)
		}
		if len(drifts) != 1 || drifts[0].ID != "drift_opts_recent" {
			t.Fatalf("drift after history prune = %+v, want only drift_opts_recent", drifts)
		}
		points, err := st.ListPostureHistory(ctx, models.DefaultWorkspaceID, time.Time{}, 0)
		if err != nil {
			t.Fatalf("list posture: %v", err)
		}
		if len(points) != 1 {
			t.Fatalf("posture count after history prune = %d, want 1", len(points))
		}
		snaps, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, "hst_opts", 0)
		if err != nil {
			t.Fatalf("list snapshots: %v", err)
		}
		if len(snaps) != 2 {
			t.Fatalf("snapshot count after history prune = %d, want 2", len(snaps))
		}
		verify, err := svc.Verify(ctx, models.DefaultWorkspaceID, audit.VerifyOptions{})
		if err != nil || !verify.Valid || verify.PrunedCount != 0 {
			t.Fatalf("audit verify after history prune = %+v, err=%v", verify, err)
		}
	})

	t.Run("snapshot only leaves logs and history", func(t *testing.T) {
		st, ls, svc, ctx, now := seedRetentionPruneFixture(t)
		runRetentionPruneOnceWithOptions(ctx, st, ls, 0, 0, 7, now)

		snaps, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, "hst_opts", 0)
		if err != nil {
			t.Fatalf("list snapshots: %v", err)
		}
		if len(snaps) != 1 || snaps[0].ID != "snap_opts_recent" {
			t.Fatalf("snapshots after snapshot prune = %+v, want only snap_opts_recent", snaps)
		}
		drifts, err := st.ListDriftEvents(ctx, models.DefaultWorkspaceID, "", 0)
		if err != nil {
			t.Fatalf("list drift: %v", err)
		}
		if len(drifts) != 2 {
			t.Fatalf("drift count after snapshot prune = %d, want 2", len(drifts))
		}
		points, err := st.ListPostureHistory(ctx, models.DefaultWorkspaceID, time.Time{}, 0)
		if err != nil {
			t.Fatalf("list posture: %v", err)
		}
		if len(points) != 2 {
			t.Fatalf("posture count after snapshot prune = %d, want 2", len(points))
		}
		verify, err := svc.Verify(ctx, models.DefaultWorkspaceID, audit.VerifyOptions{})
		if err != nil || !verify.Valid || verify.PrunedCount != 0 {
			t.Fatalf("audit verify after snapshot prune = %+v, err=%v", verify, err)
		}
	})
}

func TestServeRejectsInvalidOperationsFlags(t *testing.T) {
	clearHubEnv(t)
	cases := []struct {
		name string
		args []string
	}{
		{"analysis workers", []string{"--analysis-workers", "0"}},
		{"snapshot prune budget", []string{"--snapshot-prune-budget-mib", "999"}},
		{"stale snapshot threshold out of bounds", []string{"--stale-snapshot-threshold", "1m"}},
		{"negative history retention", []string{"--history-retention-days", "-1"}},
		{"negative log retention", []string{"--log-retention-days", "-1"}},
		{"invalid duration", []string{"--offline-check-interval", "not-a-duration"}},
		{"invalid prune duration", []string{"--prune-interval", "not-a-duration"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "hub.db")
			args := append([]string{"--db", dbPath}, tc.args...)
			var out, errOut bytes.Buffer
			code := runServerServe(args, &out, &errOut)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr: %s)", code, errOut.String())
			}
			if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
				t.Fatalf("invalid flags created database (stat err %v)", err)
			}
		})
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

func TestServerCommandBareInvocationPrintsUsage(t *testing.T) {
	clearHubEnv(t)
	var out, errOut bytes.Buffer
	if code := runServerCommand(nil, &out, &errOut); code != 0 {
		t.Fatalf("bare server command exit code = %d, stderr: %s", code, errOut.String())
	}
	for _, want := range []string{"serve", "init", "key", "workspace", "auth", "db", "version"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("bare server usage missing %q:\n%s", want, out.String())
		}
	}
}

func TestServerCommandRoutesAllSubcommands(t *testing.T) {
	clearHubEnv(t)
	dbPath := cliTestDBTemplate.CloneFile(t, "hub.db")

	var out, errOut bytes.Buffer
	if code := runBinary("vulnfrog", []string{"server", "init", "--db", dbPath, "--base-url", "http://hub.test", "--email", "admin@example.com"}, &out, &errOut); code != 0 {
		t.Fatalf("server init exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "vulnfrog login --url 'http://hub.test' --key '") {
		t.Fatalf("server init output missing login command:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"server", "key", "create", "--db", dbPath, "--name", "ci"}, &out, &errOut); code != 0 {
		t.Fatalf("server key create exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "api key created") {
		t.Fatalf("server key create output missing confirmation:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"server", "workspace", "create", "--db", dbPath, "--name", "Staging", "--slug", "staging"}, &out, &errOut); code != 0 {
		t.Fatalf("server workspace create exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ws_staging") {
		t.Fatalf("server workspace create output missing id:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"server", "workspace", "list", "--db", dbPath}, &out, &errOut); code != 0 {
		t.Fatalf("server workspace list exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ws_staging") {
		t.Fatalf("server workspace list missing workspace:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"server", "auth", "--help"}, &out, &errOut); code != 0 {
		t.Fatalf("server auth help exit code = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "approve") {
		t.Fatalf("server auth usage missing approve:\n%s", out.String())
	}
}

func TestLegacyHubNameDoesNotDispatchServer(t *testing.T) {
	clearHubEnv(t)
	var out, errOut bytes.Buffer
	if code := runBinary("/usr/local/bin/vulnfrog-hub", []string{"init", "--db", filepath.Join(t.TempDir(), "hub.db")}, &out, &errOut); code != 2 {
		t.Fatalf("vulnfrog-hub init exit code = %d, want 2 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), `unknown command "init"`) {
		t.Fatalf("vulnfrog-hub stderr missing unknown command:\n%s", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"hub"}, &out, &errOut); code != 2 {
		t.Fatalf("vulnfrog hub exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), `unknown command "hub"`) {
		t.Fatalf("vulnfrog hub stderr missing unknown command:\n%s", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"server", "bogus"}, &out, &errOut); code != 2 {
		t.Fatalf("server bogus exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "unknown command or argument") {
		t.Fatalf("server bogus stderr missing message:\n%s", errOut.String())
	}
}

func TestPersistDeclarativeAudit(t *testing.T) {
	t.Parallel()
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	st := testdb.OpenMemory(t, cliTestDBTemplate, sqlite.Open)
	ctx := context.Background()
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_prod", Name: "Prod", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("ensure prod workspace: %v", err)
	}
	actions := []config.DeclarativeAuditAction{
		{
			WorkspaceID:  models.DefaultWorkspaceID,
			Action:       "policy.update",
			ResourceType: "policy",
			ResourceID:   models.DefaultWorkspaceID,
			Message:      "applied declarative policy",
		},
		{
			WorkspaceID:  "ws_prod",
			Action:       "wakeup.upsert",
			ResourceType: "wakeup",
			ResourceID:   "wkp_123",
			Message:      `upserted wakeup "prod-triage"`,
		},
	}
	persistDeclarativeAudit(ctx, st, ls, actions)

	res, err := ls.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Source: "audit"})
	if err != nil {
		t.Fatalf("query default audit: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("default audit events = %d, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Category != "policy.update" || ev.Actor != "declarative" || ev.Fields["transport"] != "declarative" || ev.Fields["outcome"] != "success" || ev.Fields["resource_type"] != "policy" {
		t.Fatalf("unexpected default audit event: %+v", ev)
	}

	prodRes, err := ls.Query(ctx, "ws_prod", models.LogQuery{Source: "audit"})
	if err != nil {
		t.Fatalf("query prod audit: %v", err)
	}
	if len(prodRes.Events) != 1 || prodRes.Events[0].Fields["resource_id"] != "wkp_123" {
		t.Fatalf("unexpected prod audit events: %+v", prodRes.Events)
	}

	svc := audit.NewService(audit.ServiceOptions{Store: st, LogStore: ls})
	for _, wsID := range []string{models.DefaultWorkspaceID, "ws_prod"} {
		verify, err := svc.Verify(ctx, wsID, audit.VerifyOptions{})
		if err != nil {
			t.Fatalf("verify %s chain: %v", wsID, err)
		}
		if !verify.Valid || verify.VerifiedCount != 1 {
			t.Fatalf("verify %s = %+v, want valid with 1 verified event", wsID, verify)
		}
	}
}

func TestRunRetentionPruneOnceRecordsAuditPruneBoundary(t *testing.T) {
	t.Parallel()
	st := testdb.OpenMemory(t, cliTestDBTemplate, sqlite.Open)
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	ctx := context.Background()
	svc := audit.NewService(audit.ServiceOptions{Store: st, LogStore: ls})
	old := time.Now().UTC().AddDate(0, 0, -40)
	if _, err := svc.Record(ctx, models.SecurityLogEvent{
		ID:          "aud_old",
		WorkspaceID: models.DefaultWorkspaceID,
		Timestamp:   old,
		Source:      "audit",
		Category:    "policy.update",
		Severity:    models.SeverityInfo,
		Actor:       "admin@example.com",
		Message:     "old audit event",
	}); err != nil {
		t.Fatalf("record audit event: %v", err)
	}

	now := time.Now().UTC()
	runRetentionPruneOnce(ctx, st, ls, 30, now)

	verify, err := svc.Verify(ctx, models.DefaultWorkspaceID, audit.VerifyOptions{})
	if err != nil {
		t.Fatalf("verify chain after prune: %v", err)
	}
	if !verify.Valid || verify.Inconclusive {
		t.Fatalf("verify after prune = %+v, want valid", verify)
	}
	if verify.PrunedCount != 1 {
		t.Fatalf("pruned count = %d, want 1 (result: %+v)", verify.PrunedCount, verify)
	}
}

const hubBundleTestJSON = `{"generated_at":"2026-01-01T00:00:00Z","advisories":[],"kev_cves":{},"epss_scores":{}}`

func writeHubBundleFixture(t *testing.T, dir string, signed bool) (bundlePath, pubPath, privPath string) {
	t.Helper()
	privPEM, pubPEM, _, err := analyzer.GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("GenerateBundleKeyPair: %v", err)
	}
	privPath = filepath.Join(dir, "bundle-key.pem")
	pubPath = filepath.Join(dir, "bundle-key.pub.pem")
	bundlePath = filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	if err := os.WriteFile(bundlePath, []byte(hubBundleTestJSON), 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	if signed {
		priv, err := analyzer.LoadBundlePrivateKey(privPath)
		if err != nil {
			t.Fatalf("LoadBundlePrivateKey: %v", err)
		}
		sigBytes, _, err := analyzer.SignOfflineBundleFile(bundlePath, priv, time.Now().UTC())
		if err != nil {
			t.Fatalf("SignOfflineBundleFile: %v", err)
		}
		if err := os.WriteFile(analyzer.DefaultBundleSignaturePath(bundlePath), append(sigBytes, '\n'), 0o644); err != nil {
			t.Fatalf("write signature: %v", err)
		}
	}
	return bundlePath, pubPath, privPath
}

func writeHubSignedBundleAt(t *testing.T, dir, name, privPath string, signedAt time.Time) string {
	t.Helper()
	bundlePath := filepath.Join(dir, name)
	if err := os.WriteFile(bundlePath, []byte(hubBundleTestJSON), 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	priv, err := analyzer.LoadBundlePrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadBundlePrivateKey: %v", err)
	}
	sigBytes, _, err := analyzer.SignOfflineBundleFile(bundlePath, priv, signedAt)
	if err != nil {
		t.Fatalf("SignOfflineBundleFile: %v", err)
	}
	if err := os.WriteFile(analyzer.DefaultBundleSignaturePath(bundlePath), append(sigBytes, '\n'), 0o644); err != nil {
		t.Fatalf("write signature: %v", err)
	}
	return bundlePath
}

func TestServeTLSAndBundleFlags(t *testing.T) {
	clearHubEnv(t)

	t.Run("flag validation rejects malformed values", func(t *testing.T) {
		cases := [][]string{
			{"--tls-min-version", "1.1"},
			{"--tls-min-version="},
			{"--tls-outbound-min-version", "1.0"},
			{"--tls-outbound-min-version="},
			{"--bundle-max-age", "-1h"},
			{"--bundle-max-age", "soon"},
			{"--bundle-max-age="},
		}
		for _, args := range cases {
			var out, errOut bytes.Buffer
			code := runServerServe(args, &out, &errOut)
			if code != 2 {
				t.Fatalf("%v exit code = %d, want 2 (stderr: %s)", args, code, errOut.String())
			}
			if strings.TrimSpace(errOut.String()) == "" {
				t.Fatalf("%v produced no error message", args)
			}
		}
	})

	t.Run("valid flags pass validation", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := runServerServe([]string{
			"--tls-min-version", "1.3", "--tls-outbound-min-version", "1.3", "--bundle-max-age", "0",
			"--stale-snapshot-threshold", "2h", "--offline-check-interval", "30s", "--prune-interval", "24h",
		}, &out, &errOut)
		if code != 1 {
			t.Fatalf("valid flags with missing session secret exit code = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "VULNFROG_SESSION_SECRET") {
			t.Fatalf("stderr missing session secret failure: %s", errOut.String())
		}
	})

	t.Run("precedence flag over env over YAML over default", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "server.yaml")
		yamlBody := "server:\n  offline_bundle_max_age: \"1h\"\n  tls:\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n"
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		defaultCfg, err := config.LoadHubConfig("")
		if err != nil {
			t.Fatalf("LoadHubConfig default: %v", err)
		}
		if defaultCfg.TLS.MinVersion != "1.2" || defaultCfg.TLS.OutboundMinVersion != "1.2" || defaultCfg.OfflineBundleMaxAge != 0 {
			t.Fatalf("defaults = %+v max_age %s", defaultCfg.TLS, defaultCfg.OfflineBundleMaxAge)
		}

		yamlCfg, err := config.LoadHubConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadHubConfig YAML: %v", err)
		}
		if yamlCfg.TLS.MinVersion != "1.3" || yamlCfg.TLS.OutboundMinVersion != "1.3" || yamlCfg.OfflineBundleMaxAge != time.Hour {
			t.Fatalf("YAML config = %+v max_age %s", yamlCfg.TLS, yamlCfg.OfflineBundleMaxAge)
		}

		t.Setenv("VULNFROG_TLS_MIN_VERSION", "1.2")
		t.Setenv("VULNFROG_TLS_OUTBOUND_MIN_VERSION", "1.2")
		t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", "2h")
		envCfg, err := config.LoadHubConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadHubConfig env: %v", err)
		}
		if envCfg.TLS.MinVersion != "1.2" || envCfg.TLS.OutboundMinVersion != "1.2" || envCfg.OfflineBundleMaxAge != 2*time.Hour {
			t.Fatalf("env config = %+v max_age %s", envCfg.TLS, envCfg.OfflineBundleMaxAge)
		}

		set := map[string]bool{"tls-min-version": true, "tls-outbound-min-version": true, "bundle-max-age": true}
		if err := applyServeTLSFlags(&envCfg, set, "1.3", "1.3", "30m"); err != nil {
			t.Fatalf("applyServeTLSFlags: %v", err)
		}
		if envCfg.TLS.MinVersion != "1.3" || envCfg.TLS.OutboundMinVersion != "1.3" || envCfg.OfflineBundleMaxAge != 30*time.Minute {
			t.Fatalf("flag config = %+v max_age %s", envCfg.TLS, envCfg.OfflineBundleMaxAge)
		}

		for _, args := range []struct {
			name   string
			set    map[string]bool
			min    string
			out    string
			maxAge string
		}{
			{name: "empty inbound", set: map[string]bool{"tls-min-version": true}},
			{name: "invalid inbound", set: map[string]bool{"tls-min-version": true}, min: "1.1"},
			{name: "empty outbound", set: map[string]bool{"tls-outbound-min-version": true}},
			{name: "invalid outbound", set: map[string]bool{"tls-outbound-min-version": true}, out: "1.0"},
			{name: "negative max age", set: map[string]bool{"bundle-max-age": true}, maxAge: "-5m"},
			{name: "invalid max age", set: map[string]bool{"bundle-max-age": true}, maxAge: "nope"},
			{name: "empty max age", set: map[string]bool{"bundle-max-age": true}},
		} {
			cfg := config.DefaultHubConfig()
			if err := applyServeTLSFlags(&cfg, args.set, args.min, args.out, args.maxAge); err == nil {
				t.Fatalf("%s: applyServeTLSFlags accepted invalid flag", args.name)
			}
		}

		zeroCfg := config.DefaultHubConfig()
		if err := applyServeTLSFlags(&zeroCfg, map[string]bool{"bundle-max-age": true}, "", "", "0"); err != nil || zeroCfg.OfflineBundleMaxAge != 0 {
			t.Fatalf("bundle-max-age 0 = %s, err %v", zeroCfg.OfflineBundleMaxAge, err)
		}
	})
}

func TestLoadStartupOfflineBundleMaxAgeAndKeyring(t *testing.T) {
	clearHubEnv(t)

	t.Run("expired bundle rejected at startup", func(t *testing.T) {
		dir := t.TempDir()
		_, pubPath, privPath := writeHubBundleFixture(t, dir, false)
		bundlePath := writeHubSignedBundleAt(t, dir, "expired.json", privPath, time.Now().UTC().Add(-2*time.Hour))
		cfg := config.HubConfig{OfflineBundlePath: bundlePath, OfflineBundlePubKeyPath: pubPath, OfflineBundleMaxAge: time.Hour}
		var stderr bytes.Buffer
		if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("loadStartupOfflineBundle expired err = %v, want expired error", err)
		}
	})

	t.Run("positive max age without pubkey rejected at startup", func(t *testing.T) {
		dir := t.TempDir()
		bundlePath, _, _ := writeHubBundleFixture(t, dir, true)
		cfg := config.HubConfig{OfflineBundlePath: bundlePath, OfflineBundleMaxAge: time.Hour}
		var stderr bytes.Buffer
		if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil || !strings.Contains(err.Error(), "requires a pinned P-256 public key") {
			t.Fatalf("loadStartupOfflineBundle err = %v, want pinned key requirement", err)
		}
	})

	t.Run("positive max age without keyring rejected at startup", func(t *testing.T) {
		dir := t.TempDir()
		_, pubPath, _ := writeHubBundleFixture(t, dir, false)
		cfg := config.HubConfig{OfflineBundleMaxAge: time.Hour, OfflineBundlePubKeyPath: pubPath}
		var stderr bytes.Buffer
		if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil || !strings.Contains(err.Error(), "requires an offline bundle") {
			t.Fatalf("loadStartupOfflineBundle err = %v, want offline bundle requirement", err)
		}
		cfg = config.HubConfig{OfflineBundleMaxAge: time.Hour}
		if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil || !strings.Contains(err.Error(), "requires a pinned P-256 public key") {
			t.Fatalf("loadStartupOfflineBundle err = %v, want pinned key requirement", err)
		}
	})

	t.Run("positive max age startup fails before database creation", func(t *testing.T) {
		t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "hub-nobundle.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--db", dbPath, "--bundle-max-age", "1h"}, &out, &errOut)
		if code != 1 {
			t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "offline_bundle_max_age requires") {
			t.Fatalf("stderr missing offline_bundle_max_age requirement:\n%s", errOut.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("failed startup created database (stat err %v)", err)
		}
	})

	t.Run("multi-key keyring verifies bundle signed by second key", func(t *testing.T) {
		dir := t.TempDir()
		_, pubAPEM, _, err := analyzer.GenerateBundleKeyPair()
		if err != nil {
			t.Fatalf("generate key A: %v", err)
		}
		privBPEM, pubBPEM, keyIDB, err := analyzer.GenerateBundleKeyPair()
		if err != nil {
			t.Fatalf("generate key B: %v", err)
		}
		privBPath := filepath.Join(dir, "key-b.pem")
		if err := os.WriteFile(privBPath, privBPEM, 0o600); err != nil {
			t.Fatalf("write key B: %v", err)
		}
		keyringPath := filepath.Join(dir, "keyring.pem")
		keyringPEM := append(append([]byte{}, pubAPEM...), pubBPEM...)
		if err := os.WriteFile(keyringPath, keyringPEM, 0o644); err != nil {
			t.Fatalf("write keyring: %v", err)
		}
		bundlePath := writeHubSignedBundleAt(t, dir, "bundle.json", privBPath, time.Now().UTC())
		cfg := config.HubConfig{OfflineBundlePath: bundlePath, OfflineBundlePubKeyPath: keyringPath, OfflineBundleMaxAge: time.Hour}
		var stderr bytes.Buffer
		verified, keyring, err := loadStartupOfflineBundle(&cfg, &stderr)
		if err != nil {
			t.Fatalf("loadStartupOfflineBundle: %v", err)
		}
		if verified == nil || !verified.Verified || verified.Bundle == nil {
			t.Fatalf("unexpected verified bundle: %+v", verified)
		}
		if keyring == nil || keyring.Len() != 2 {
			t.Fatalf("keyring = %+v, want 2 keys", keyring)
		}
		if verified.KeyID != keyIDB {
			t.Fatalf("verified key_id = %q, want %q", verified.KeyID, keyIDB)
		}
		if verified.ExpiresAt.IsZero() {
			t.Fatal("expected non-zero expires_at with max age")
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %s", stderr.String())
		}
	})

	t.Run("negative max age rejected", func(t *testing.T) {
		cfg := validServeTestConfig()
		cfg.OfflineBundleMaxAge = -time.Hour
		var stderr bytes.Buffer
		if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil {
			t.Fatal("loadStartupOfflineBundle accepted negative max age")
		}
		var startupErr bytes.Buffer
		if err := validateServeStartup(&cfg, &startupErr); err == nil {
			t.Fatal("validateServeStartup accepted negative offline_bundle_max_age")
		}
	})

	t.Run("startup fails closed before database creation", func(t *testing.T) {
		t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
		dir := t.TempDir()
		bundlePath, _, _ := writeHubBundleFixture(t, dir, true)
		dbPath := filepath.Join(dir, "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--db", dbPath, "--offline-bundle", bundlePath, "--bundle-max-age", "1h"}, &out, &errOut)
		if code != 1 {
			t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "requires a pinned P-256 public key") {
			t.Fatalf("stderr missing pinned key error:\n%s", errOut.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("failed startup created database (stat err %v)", err)
		}
	})
}

func TestLoadStartupOfflineBundle(t *testing.T) {
	t.Run("air-gap signed bundle with pinned key succeeds", func(t *testing.T) {
		clearHubEnv(t)
		dir := t.TempDir()
		bundlePath, pubPath, _ := writeHubBundleFixture(t, dir, true)
		cfg := config.HubConfig{AirgapMode: true, OfflineBundlePath: bundlePath, OfflineBundlePubKeyPath: pubPath}
		var stderr bytes.Buffer
		verified, keyring, err := loadStartupOfflineBundle(&cfg, &stderr)
		if err != nil {
			t.Fatalf("loadStartupOfflineBundle: %v", err)
		}
		if verified == nil || !verified.Verified || verified.Bundle == nil || verified.Manifest == nil {
			t.Fatalf("unexpected verified bundle: %+v", verified)
		}
		if keyring == nil || keyring.Len() != 1 {
			t.Fatalf("expected loaded public keyring, got %+v", keyring)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %s", stderr.String())
		}
	})

	t.Run("bundle-free air-gap succeeds", func(t *testing.T) {
		clearHubEnv(t)
		dir := t.TempDir()
		_, pubPath, _ := writeHubBundleFixture(t, dir, false)
		cfg := config.HubConfig{AirgapMode: true, OfflineBundlePubKeyPath: pubPath}
		var stderr bytes.Buffer
		verified, keyring, err := loadStartupOfflineBundle(&cfg, &stderr)
		if err != nil {
			t.Fatalf("loadStartupOfflineBundle: %v", err)
		}
		if verified != nil || keyring == nil {
			t.Fatalf("got verified=%v keyring=%v, want nil verified and non-nil keyring", verified, keyring)
		}
		// Without a pinned key, bundle-free air-gap is still valid.
		cfg = config.HubConfig{AirgapMode: true}
		verified, keyring, err = loadStartupOfflineBundle(&cfg, &stderr)
		if err != nil || verified != nil || keyring != nil {
			t.Fatalf("bundle-free air-gap without key = (%v, %v, %v), want (nil, nil, nil)", verified, keyring, err)
		}
	})

	t.Run("unsigned legacy bundle without pubkey warns and succeeds", func(t *testing.T) {
		clearHubEnv(t)
		dir := t.TempDir()
		bundlePath, _, _ := writeHubBundleFixture(t, dir, false)
		cfg := config.HubConfig{OfflineBundlePath: bundlePath}
		var stderr bytes.Buffer
		verified, keyring, err := loadStartupOfflineBundle(&cfg, &stderr)
		if err != nil {
			t.Fatalf("loadStartupOfflineBundle: %v", err)
		}
		if verified == nil || verified.Verified || verified.Bundle == nil {
			t.Fatalf("unexpected verified bundle: %+v", verified)
		}
		if keyring != nil {
			t.Fatal("expected nil keyring without flag")
		}
		if !strings.Contains(stderr.String(), "without signature verification") || !strings.Contains(stderr.String(), fmt.Sprintf("%q", bundlePath)) {
			t.Fatalf("stderr missing unsigned warning:\n%s", stderr.String())
		}
	})

	t.Run("pubkey with unsigned bundle fails closed", func(t *testing.T) {
		clearHubEnv(t)
		dir := t.TempDir()
		bundlePath, pubPath, _ := writeHubBundleFixture(t, dir, false)
		cfg := config.HubConfig{OfflineBundlePath: bundlePath, OfflineBundlePubKeyPath: pubPath}
		var stderr bytes.Buffer
		if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil {
			t.Fatal("expected unsigned bundle with pubkey to fail")
		}
	})

	t.Run("pubkey with tampered bundle fails closed", func(t *testing.T) {
		clearHubEnv(t)
		dir := t.TempDir()
		bundlePath, pubPath, _ := writeHubBundleFixture(t, dir, true)
		if err := os.WriteFile(bundlePath, []byte(`{"generated_at":"2026-01-01T00:00:00Z","advisories":[{"id":"CVE-2026-0001"}],"kev_cves":{},"epss_scores":{}}`), 0o644); err != nil {
			t.Fatalf("tamper bundle: %v", err)
		}
		cfg := config.HubConfig{OfflineBundlePath: bundlePath, OfflineBundlePubKeyPath: pubPath}
		var stderr bytes.Buffer
		if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil {
			t.Fatal("expected tampered bundle to fail")
		}
	})

	t.Run("invalid and non-P-256 pubkeys fail fast without bundle", func(t *testing.T) {
		clearHubEnv(t)
		dir := t.TempDir()
		invalidPath := filepath.Join(dir, "invalid.pem")
		if err := os.WriteFile(invalidPath, []byte("not a key"), 0o644); err != nil {
			t.Fatalf("write invalid key: %v", err)
		}
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-384 key: %v", err)
		}
		der, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
		if err != nil {
			t.Fatalf("marshal P-384 key: %v", err)
		}
		p384Path := filepath.Join(dir, "p384.pem")
		if err := os.WriteFile(p384Path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
			t.Fatalf("write P-384 key: %v", err)
		}
		for _, keyPath := range []string{invalidPath, p384Path} {
			cfg := config.HubConfig{OfflineBundlePubKeyPath: keyPath}
			var stderr bytes.Buffer
			if _, _, err := loadStartupOfflineBundle(&cfg, &stderr); err == nil {
				t.Fatalf("loadStartupOfflineBundle accepted key %q without bundle", keyPath)
			}
		}
	})
}

func TestServeFailClosedBeforeDatabaseCreation(t *testing.T) {
	clearHubEnv(t)
	t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")

	t.Run("air-gap bundle without pubkey", func(t *testing.T) {
		dir := t.TempDir()
		bundlePath, _, _ := writeHubBundleFixture(t, dir, true)
		dbPath := filepath.Join(dir, "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--db", dbPath, "--airgap-mode", "--offline-bundle", bundlePath}, &out, &errOut)
		if code != 1 {
			t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "requires a pinned P-256 public key") {
			t.Fatalf("stderr missing fail-closed message:\n%s", errOut.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("failed startup created database (stat err %v)", err)
		}
	})

	t.Run("empty bundle-pubkey flag overrides configured key and fails closed", func(t *testing.T) {
		dir := t.TempDir()
		_, pubPath, _ := writeHubBundleFixture(t, dir, false)
		cfgPath := filepath.Join(dir, "server.yaml")
		if err := os.WriteFile(cfgPath, []byte("server:\n  offline_bundle_pubkey: "+pubPath+"\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		dbPath := filepath.Join(dir, "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--config", cfgPath, "--db", dbPath, "--bundle-pubkey="}, &out, &errOut)
		if code != 1 {
			t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "empty path") {
			t.Fatalf("stderr missing fail-closed message:\n%s", errOut.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("failed startup created database (stat err %v)", err)
		}
	})

	t.Run("empty bundle-pubkey flag overrides env key and fails closed", func(t *testing.T) {
		dir := t.TempDir()
		_, pubPath, _ := writeHubBundleFixture(t, dir, false)
		t.Setenv("VULNFROG_BUNDLE_PUBKEY", pubPath)
		dbPath := filepath.Join(dir, "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--db", dbPath, "--bundle-pubkey="}, &out, &errOut)
		if code != 1 {
			t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "empty path") {
			t.Fatalf("stderr missing fail-closed message:\n%s", errOut.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("failed startup created database (stat err %v)", err)
		}
	})

	t.Run("unset pubkey env expansion fails closed before database", func(t *testing.T) {
		t.Setenv("UNSET_PUBKEY", "")
		if err := os.Unsetenv("UNSET_PUBKEY"); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "server.yaml")
		if err := os.WriteFile(cfgPath, []byte("server:\n  offline_bundle_pubkey: \"${UNSET_PUBKEY}\"\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		dbPath := filepath.Join(dir, "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--config", cfgPath, "--db", dbPath}, &out, &errOut)
		if code != 1 {
			t.Fatalf("serve exit code = %d, want 1", code)
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("failed startup created database (stat err %v)", err)
		}
	})

	t.Run("tampered bundle with pubkey", func(t *testing.T) {
		dir := t.TempDir()
		bundlePath, pubPath, _ := writeHubBundleFixture(t, dir, true)
		if err := os.WriteFile(bundlePath, []byte(`{"generated_at":"2026-01-01T00:00:00Z","advisories":[{"id":"CVE-2026-0001"}],"kev_cves":{},"epss_scores":{}}`), 0o644); err != nil {
			t.Fatalf("tamper bundle: %v", err)
		}
		dbPath := filepath.Join(dir, "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--db", dbPath, "--offline-bundle", bundlePath, "--bundle-pubkey", pubPath}, &out, &errOut)
		if code != 1 {
			t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "offline bundle") {
			t.Fatalf("stderr missing bundle error:\n%s", errOut.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("failed startup created database (stat err %v)", err)
		}
	})

	t.Run("valid CLI bundle-pubkey overrides empty env and empty YAML", func(t *testing.T) {
		dir := t.TempDir()
		bundlePath, pubPath, _ := writeHubBundleFixture(t, dir, true)
		cfgPath := filepath.Join(dir, "server.yaml")
		if err := os.WriteFile(cfgPath, []byte("server:\n  offline_bundle_pubkey: \"\"\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("VULNFROG_BUNDLE_PUBKEY", "")
		cfg, err := config.LoadHubConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadHubConfig failed before CLI override: %v", err)
		}
		cfg.OfflineBundlePath = bundlePath
		cfg.OfflineBundlePubKeyConfigured = true
		cfg.OfflineBundlePubKeyPath = pubPath
		cfg.AirgapMode = true
		var stderr bytes.Buffer
		verified, keyring, err := loadStartupOfflineBundle(&cfg, &stderr)
		if err != nil {
			t.Fatalf("loadStartupOfflineBundle failed with valid CLI override: %v", err)
		}
		if verified == nil || keyring == nil {
			t.Fatalf("expected verified bundle and keyring, got verified=%v keyring=%v", verified != nil, keyring != nil)
		}
	})
}

func TestOfflineAdminCommandsIgnoreShortSessionSecret(t *testing.T) {
	clearHubEnv(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  session_secret: \"short\"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)

	var initOut, initErr bytes.Buffer
	if code := runServerCommand([]string{"init", "--config", cfgPath, "--db", dbPath, "--email", "admin@example.com"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init with short session_secret failed: code=%d stderr=%s", code, initErr.String())
	}
	initKey := extractKey(t, initOut.String())

	var keyOut, keyErr bytes.Buffer
	if code := runServerCommand([]string{"key", "create", "--config", cfgPath, "--db", dbPath, "--name", "ci", "--scopes", "read"}, &keyOut, &keyErr); code != 0 {
		t.Fatalf("key create with short session_secret failed: code=%d stderr=%s", code, keyErr.String())
	}
	scopedKey := extractKey(t, keyOut.String())

	a := auth.NewLocalAdminAuth(st, "", false)
	if _, err := a.VerifyAPIKey(context.Background(), initKey); err != nil {
		t.Fatalf("verify init key: %v", err)
	}
	if _, err := a.VerifyAPIKey(context.Background(), scopedKey); err != nil {
		t.Fatalf("verify scoped key: %v", err)
	}
}

func TestServeProofSigningKeyFlagValidation(t *testing.T) {
	t.Run("configured but empty path fails startup", func(t *testing.T) {
		clearHubEnv(t)
		t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
		t.Setenv("VULNFROG_PROOF_SIGNING_KEY_FILE", "")
		_ = os.Unsetenv("VULNFROG_PROOF_SIGNING_KEY_FILE")
		dbPath := filepath.Join(t.TempDir(), "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--db", dbPath, "--proof-signing-key="}, &out, &errOut)
		if code == 0 {
			t.Fatalf("serve accepted empty --proof-signing-key")
		}
		if !strings.Contains(errOut.String(), "proof_signing_key_file") {
			t.Fatalf("stderr missing proof_signing_key_file error: %s", errOut.String())
		}
		if _, err := os.Stat(dbPath); err == nil {
			t.Fatalf("failed startup created database")
		}
	})

	t.Run("invalid key file fails startup", func(t *testing.T) {
		clearHubEnv(t)
		t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
		t.Setenv("VULNFROG_PROOF_SIGNING_KEY_FILE", "")
		_ = os.Unsetenv("VULNFROG_PROOF_SIGNING_KEY_FILE")
		keyPath := filepath.Join(t.TempDir(), "bad-key.pem")
		if err := os.WriteFile(keyPath, []byte("not a private key"), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		dbPath := filepath.Join(t.TempDir(), "hub.db")
		var out, errOut bytes.Buffer
		code := runServerServe([]string{"--db", dbPath, "--proof-signing-key", keyPath}, &out, &errOut)
		if code == 0 {
			t.Fatalf("serve accepted invalid proof signing key")
		}
		if !strings.Contains(errOut.String(), "proof signing key") {
			t.Fatalf("stderr missing proof signing key error: %s", errOut.String())
		}
	})
}

func TestServeRejectsNonLoopbackMetricsListenBeforeDatabase(t *testing.T) {
	clearHubEnv(t)
	t.Setenv("VULNFROG_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	var out, errOut bytes.Buffer
	code := runServerServe([]string{"--db", dbPath, "--metrics-listen", "0.0.0.0:9091"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("serve exit code = %d, want 1 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "127.0.0.1") {
		t.Fatalf("stderr missing metrics loopback error:\n%s", errOut.String())
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("failed metrics startup created database (stat err %v)", err)
	}
}

func TestMetricsListenerServesBuildInfoAndShutsDown(t *testing.T) {
	t.Parallel()
	if _, _, err := startMetricsServer("0.0.0.0:9091", metrics.NewRegistry()); err == nil {
		t.Fatal("startMetricsServer accepted a non-loopback address")
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	srv, ln, err := startMetricsServer(addr, metrics.NewRegistry())
	if err != nil {
		t.Fatalf("startMetricsServer: %v", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/metrics")
	if err != nil {
		shutdownMetricsServer(srv, ln)
		t.Fatalf("GET /metrics: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		shutdownMetricsServer(srv, ln)
		t.Fatalf("GET /metrics status = %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "vulnfrog_build_info") {
		shutdownMetricsServer(srv, ln)
		t.Fatalf("GET /metrics missing vulnfrog_build_info:\n%s", body)
	}
	shutdownMetricsServer(srv, ln)
	if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("metrics listener still accepting after shutdown")
	}
}

func TestServerDBDowngradeV22(t *testing.T) {
	clearHubEnv(t)
	dbPath := filepath.Join(t.TempDir(), "hub.db")

	// Missing DB must fail without creating a file.
	var out, errOut bytes.Buffer
	if code := runBinary("vulnfrog", []string{"server", "db", "downgrade-v22", "--db", dbPath}, &out, &errOut); code != 1 {
		t.Fatalf("missing db exit code = %d, want 1 (stderr: %s)", code, errOut.String())
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("downgrade-v22 created missing database (stat err: %v)", err)
	}

	// Usage / validation checks.
	out.Reset()
	errOut.Reset()
	if code := runServerCommand([]string{"db", "--help"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "downgrade-v22") {
		t.Fatalf("db --help code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := runServerCommand([]string{"db", "bogus"}, &out, &errOut); code != 2 {
		t.Fatalf("db bogus exit code = %d, want 2", code)
	}
	out.Reset()
	errOut.Reset()
	if code := runServerCommand([]string{"db", "downgrade-v22", "--db", dbPath, "extra"}, &out, &errOut); code != 2 {
		t.Fatalf("db downgrade-v22 extra arg exit code = %d, want 2", code)
	}

	// Seed a real v23 SQLite database with compressed snapshot, inventory blocks, and compressed evidence metadata.
	st, dbPath := testdb.OpenFile(t, cliTestDBTemplate, "hub.db", sqlite.Open)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{ID: "h_dg_cli", WorkspaceID: models.DefaultWorkspaceID, Hostname: "dg-cli-host", OS: "linux", Arch: "amd64", Status: "online"}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	snap := models.Snapshot{
		ID:          "snap_dg_cli",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      host.ID,
		CollectedAt: now,
		CreatedAt:   now,
		Facts: models.SnapshotFacts{
			Host:         models.HostMetadata{Hostname: host.Hostname, OS: "linux"},
			SnapshotMode: models.SnapshotModeFull,
			Packages:     []models.PackageInfo{{Name: "openssl", Version: "3.0.2", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			ContainerPackages: []models.ContainerPackageInfo{
				{ContainerID: "c1", ContainerName: "app", Image: "app:1", Name: "musl", Version: "1.2.4", Ecosystem: "Alpine", Manager: "apk"},
			},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if err := st.SaveSnapshotEvidenceMeta(ctx, models.SnapshotEvidenceMeta{
		WorkspaceID:        models.DefaultWorkspaceID,
		SnapshotID:         snap.ID,
		HostID:             host.ID,
		CollectorsJSON:     `{"packages":{"status":"complete","authoritative":true}}`,
		CollectedAtPresent: true,
		CreatedMs:          now.UnixMilli(),
	}); err != nil {
		t.Fatalf("UpsertSnapshotEvidenceMeta: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close seed db: %v", err)
	}

	// Run offline CLI downgrade.
	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"server", "db", "downgrade-v22", "--db", dbPath}, &out, &errOut); code != 0 {
		t.Fatalf("downgrade-v22 exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "downgraded 1 snapshot(s)") {
		t.Fatalf("downgrade-v22 stdout = %q, want downgraded 1 snapshot(s)", out.String())
	}

	// Verify raw SQLite rows are legacy JSON (facts_encoding=0, collectors_encoding=0) and inventory blocks are cleared.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer rawDB.Close()
	var factsEncoding int
	var factsJSON string
	if err := rawDB.QueryRow(`SELECT facts_encoding, facts_json FROM snapshots WHERE id = ?`, snap.ID).Scan(&factsEncoding, &factsJSON); err != nil {
		t.Fatalf("query snapshot row: %v", err)
	}
	if factsEncoding != 0 {
		t.Fatalf("facts_encoding = %d, want 0", factsEncoding)
	}
	var decodedFacts models.SnapshotFacts
	if err := json.Unmarshal([]byte(factsJSON), &decodedFacts); err != nil {
		t.Fatalf("unmarshal legacy facts_json: %v", err)
	}
	if len(decodedFacts.Packages) != 1 || decodedFacts.Packages[0].Name != "openssl" || len(decodedFacts.ContainerPackages) != 1 {
		t.Fatalf("decoded legacy facts mismatch: %+v", decodedFacts)
	}
	var collectorsEncoding int
	var collectorsJSON string
	if err := rawDB.QueryRow(`SELECT collectors_encoding, collectors_json FROM snapshot_evidence_meta WHERE snapshot_id = ?`, snap.ID).Scan(&collectorsEncoding, &collectorsJSON); err != nil {
		t.Fatalf("query evidence row: %v", err)
	}
	if collectorsEncoding != 0 || !strings.Contains(collectorsJSON, `"packages"`) {
		t.Fatalf("evidence row after downgrade = encoding:%d json:%q", collectorsEncoding, collectorsJSON)
	}
	var blockCount int
	if err := rawDB.QueryRow(`SELECT COUNT(*) FROM snapshot_inventory_blocks`).Scan(&blockCount); err != nil {
		t.Fatalf("count inventory blocks: %v", err)
	}
	if blockCount != 0 {
		t.Fatalf("snapshot_inventory_blocks count = %d, want 0", blockCount)
	}
	_ = rawDB.Close()

	// Idempotent re-run converts 0 snapshots and succeeds.
	out.Reset()
	errOut.Reset()
	if code := runBinary("vulnfrog", []string{"server", "db", "downgrade-v22", "--db", dbPath}, &out, &errOut); code != 0 {
		t.Fatalf("second downgrade-v22 exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "downgraded 0 snapshot(s)") {
		t.Fatalf("second downgrade-v22 stdout = %q, want downgraded 0 snapshot(s)", out.String())
	}
}
