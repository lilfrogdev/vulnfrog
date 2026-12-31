package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/store/postgres"
)

func TestHubDatabaseWithSignedPlugins(t *testing.T) {
	clearHubEnv(t)
	t.Setenv("VULNFROG_DATABASE_DRIVER", "")
	t.Setenv("VULNFROG_DATABASE_URL", "")
	path := filepath.Join(t.TempDir(), "hub.yaml")
	body := `server:
  database:
    driver: postgres
    url: postgres://db.example.org/hub
  plugins:
    pubkey_file: /etc/vulnfrog/plugins.pub.pem
    allow:
      - name: aws
        perm: compliance:read
        sha256: ` + strings.Repeat("a", 64)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadHubConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "postgres" || cfg.Database.URL != "postgres://db.example.org/hub" ||
		cfg.Plugins.PubKeyFile != "/etc/vulnfrog/plugins.pub.pem" || len(cfg.Plugins.Allow) != 1 || cfg.Plugins.Allow[0].Name != "aws" {
		t.Fatal("database or plugin configuration lost")
	}
}

func TestOpenHubStoreDefaultSQLite(t *testing.T) {
	clearHubEnv(t)
	for _, tc := range []struct {
		name   string
		driver string
	}{
		{name: "default empty driver", driver: ""},
		{name: "explicit sqlite", driver: " SQLite "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultHubConfig()
			cfg.DBPath = filepath.Join(t.TempDir(), "hub.db")
			cfg.Database.Driver = tc.driver
			st, haMode, err := openHubStore(context.Background(), cfg, tls.VersionTLS12)
			if err != nil {
				t.Fatalf("openHubStore: %v", err)
			}
			defer st.Close()
			if haMode {
				t.Fatal("haMode = true for sqlite, want false")
			}
			if err := st.Ping(context.Background()); err != nil {
				t.Fatalf("ping: %v", err)
			}
		})
	}
}

func TestOpenHubStorePostgresMaxIdleConnsMapping(t *testing.T) {
	clearHubEnv(t)
	cfg := config.DefaultHubConfig()
	cfg.Database.Driver = "postgres"
	cfg.Database.URL = "postgres://localhost:5432/vulnfrog"
	cfg.Database.MaxOpenConns = 0
	cfg.Database.MaxIdleConns = 10
	pgCfg, err := hubPostgresConfig(cfg, tls.VersionTLS12)
	if err != nil {
		t.Fatalf("hubPostgresConfig: %v", err)
	}
	if pgCfg.MaxConns != 0 || pgCfg.MinConns != 0 || pgCfg.MaxIdleConns != 10 {
		t.Fatalf("mapping MaxConns=%d MinConns=%d MaxIdleConns=%d, want 0/0/10", pgCfg.MaxConns, pgCfg.MinConns, pgCfg.MaxIdleConns)
	}
	pc, err := postgres.ParseAndValidateConfig(pgCfg)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig: %v", err)
	}
	if pc.MinConns != 0 {
		t.Fatalf("pool MinConns = %d, want 0", pc.MinConns)
	}
}

func TestOpenHubStoreRejectsUnknownDriver(t *testing.T) {
	clearHubEnv(t)
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	cfg := config.DefaultHubConfig()
	cfg.DBPath = dbPath
	cfg.Database.Driver = "mysql"
	st, haMode, err := openHubStore(context.Background(), cfg, tls.VersionTLS12)
	if err == nil {
		t.Fatal("openHubStore succeeded for unsupported driver")
	}
	if !strings.Contains(err.Error(), `unsupported database driver "mysql"`) {
		t.Fatalf("error = %q, want unsupported database driver", err)
	}
	if st != nil {
		t.Fatal("store is non-nil for unsupported driver")
	}
	if haMode {
		t.Fatal("haMode = true for unsupported driver, want false")
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("unsupported driver created db file: stat err = %v", statErr)
	}
}

func TestOpenHubStorePostgresRemoteInsecureFailsClosedWithoutLeakingCredentials(t *testing.T) {
	clearHubEnv(t)
	const (
		pgUser     = "vulnfroguser"
		pgPassword = "super-secret-password"
		pgHost     = "db.example.invalid"
	)
	const baseDSN = "postgres://" + pgUser + ":" + pgPassword + "@" + pgHost + ":5432/vulnfrog"
	for _, tc := range []struct {
		name    string
		dsn     string
		sslMode string
	}{
		{name: "sslmode in dsn", dsn: baseDSN + "?sslmode=disable", sslMode: ""},
		{name: "sslmode in config", dsn: baseDSN, sslMode: "disable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultHubConfig()
			cfg.Database.Driver = "postgres"
			cfg.Database.URL = tc.dsn
			cfg.Database.SSLMode = tc.sslMode
			cfg.Database.AllowInsecure = false
			st, haMode, err := openHubStore(context.Background(), cfg, tls.VersionTLS12)
			if err == nil {
				st.Close()
				t.Fatal("openHubStore succeeded for remote postgres with sslmode=disable")
			}
			if st != nil {
				t.Fatal("store is non-nil on failed open")
			}
			if !haMode {
				t.Fatal("haMode = false for postgres driver, want true")
			}
			msg := err.Error()
			if !strings.Contains(msg, "remote hosts require") {
				t.Fatalf("error = %q, want remote TLS policy rejection", msg)
			}
			for _, secret := range []string{pgUser, pgPassword, pgHost, "5432"} {
				if strings.Contains(msg, secret) {
					t.Fatalf("error %q leaked %q", msg, secret)
				}
			}
		})
	}
}

func TestServerDBDowngradeV22RejectsPostgres(t *testing.T) {
	clearHubEnv(t)
	t.Setenv("VULNFROG_DATABASE_DRIVER", "")
	t.Setenv("VULNFROG_DATABASE_URL", "")
	t.Setenv("VULNFROG_DATABASE_SSLMODE", "")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.yaml")
	body := "server:\n" +
		"  database:\n" +
		"    driver: postgres\n" +
		"    url: postgres://vulnfroguser:super-secret-password@db.example.invalid:5432/vulnfrog\n" +
		"    sslmode: require\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	var out, errOut bytes.Buffer
	code := runServerDBDowngradeV22([]string{"--config", cfgPath}, &out, &errOut)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, errOut.String())
	}
	const want = "vulnfrog server db downgrade-v22: only supported for sqlite databases"
	if !strings.Contains(errOut.String(), want) {
		t.Fatalf("stderr = %q, want %q", errOut.String(), want)
	}
	if strings.Contains(errOut.String(), "super-secret-password") || strings.Contains(errOut.String(), "vulnfroguser") {
		t.Fatalf("stderr leaked database credentials: %q", errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", out.String())
	}
}
