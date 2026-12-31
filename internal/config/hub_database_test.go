package config

import (
	"strings"
	"testing"
	"time"
)

func clearDatabaseEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"VULNFROG_DATABASE_DRIVER",
		"VULNFROG_DATABASE_URL",
		"VULNFROG_DATABASE_MAX_OPEN_CONNS",
		"VULNFROG_DATABASE_MAX_IDLE_CONNS",
		"VULNFROG_DATABASE_CONN_MAX_LIFETIME",
		"VULNFROG_DATABASE_SSLMODE",
		"VULNFROG_DATABASE_ALLOW_INSECURE",
	} {
		t.Setenv(key, "")
	}
}

func TestLoadHubConfigDatabaseDefaults(t *testing.T) {
	clearDatabaseEnv(t)

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "sqlite" {
		t.Errorf("Database.Driver = %q, want sqlite", cfg.Database.Driver)
	}
	if cfg.Database.URL != "" {
		t.Errorf("Database.URL = %q, want empty", cfg.Database.URL)
	}
	if cfg.Database.MaxOpenConns != 0 || cfg.Database.MaxIdleConns != 0 || cfg.Database.ConnMaxLifetime != 0 {
		t.Errorf("Database pool defaults = %+v, want zero values", cfg.Database)
	}
	if cfg.Database.SSLMode != "" || cfg.Database.AllowInsecure {
		t.Errorf("Database ssl defaults = %+v, want empty/false", cfg.Database)
	}
}

func TestLoadHubConfigDatabaseYAML(t *testing.T) {
	clearDatabaseEnv(t)

	cases := map[string]string{
		"wrapped": `
server:
  database:
    driver: postgres
    url: postgres://user:pass@db.internal:5432/vulnfrog
    max_open_conns: 25
    max_idle_conns: 5
    conn_max_lifetime: 30m
    sslmode: require
    allow_insecure: true
`,
		"direct": `
database:
  driver: postgres
  url: postgres://user:pass@db.internal:5432/vulnfrog
  max_open_conns: 25
  max_idle_conns: 5
  conn_max_lifetime: 30m
  sslmode: require
  allow_insecure: true
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			want := DatabaseConfig{
				Driver:          "postgres",
				URL:             "postgres://user:pass@db.internal:5432/vulnfrog",
				MaxOpenConns:    25,
				MaxIdleConns:    5,
				ConnMaxLifetime: 30 * time.Minute,
				SSLMode:         "require",
				AllowInsecure:   true,
			}
			if cfg.Database != want {
				t.Errorf("Database = %+v, want %+v", cfg.Database, want)
			}
		})
	}
}

func TestLoadHubConfigDatabaseYAMLExpansion(t *testing.T) {
	clearDatabaseEnv(t)
	t.Setenv("TEST_DB_DRIVER", "postgres")
	t.Setenv("TEST_DB_URL", "postgres://u:p@localhost:5432/db")
	t.Setenv("TEST_DB_SSLMODE", "verify-full")

	body := `
database:
  driver: "${TEST_DB_DRIVER}"
  url: "${TEST_DB_URL}"
  conn_max_lifetime: "0"
  sslmode: "${TEST_DB_SSLMODE}"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "postgres" {
		t.Errorf("Database.Driver = %q, want postgres", cfg.Database.Driver)
	}
	if cfg.Database.URL != "postgres://u:p@localhost:5432/db" {
		t.Errorf("Database.URL = %q", cfg.Database.URL)
	}
	if cfg.Database.SSLMode != "verify-full" {
		t.Errorf("Database.SSLMode = %q, want verify-full", cfg.Database.SSLMode)
	}
	if cfg.Database.ConnMaxLifetime != 0 {
		t.Errorf("Database.ConnMaxLifetime = %s, want 0", cfg.Database.ConnMaxLifetime)
	}
}

func TestLoadHubConfigDatabaseEnv(t *testing.T) {
	clearDatabaseEnv(t)

	yamlPath := writeHubYAML(t, `
database:
  driver: sqlite
  max_open_conns: 1
`)
	t.Setenv("VULNFROG_DATABASE_DRIVER", "postgres")
	t.Setenv("VULNFROG_DATABASE_URL", "postgres://envuser:envpass@envhost:5432/envdb")
	t.Setenv("VULNFROG_DATABASE_MAX_OPEN_CONNS", " 12 ")
	t.Setenv("VULNFROG_DATABASE_MAX_IDLE_CONNS", "4")
	t.Setenv("VULNFROG_DATABASE_CONN_MAX_LIFETIME", "15m")
	t.Setenv("VULNFROG_DATABASE_SSLMODE", "VERIFY-FULL")
	t.Setenv("VULNFROG_DATABASE_ALLOW_INSECURE", "yes")

	cfg, err := LoadHubConfig(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	want := DatabaseConfig{
		Driver:          "postgres",
		URL:             "postgres://envuser:envpass@envhost:5432/envdb",
		MaxOpenConns:    12,
		MaxIdleConns:    4,
		ConnMaxLifetime: 15 * time.Minute,
		SSLMode:         "verify-full",
		AllowInsecure:   true,
	}
	if cfg.Database != want {
		t.Errorf("Database = %+v, want %+v", cfg.Database, want)
	}
}

func TestLoadHubConfigDatabaseEnvLifetimeZero(t *testing.T) {
	clearDatabaseEnv(t)
	t.Setenv("VULNFROG_DATABASE_CONN_MAX_LIFETIME", "0")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.ConnMaxLifetime != 0 {
		t.Errorf("Database.ConnMaxLifetime = %s, want 0", cfg.Database.ConnMaxLifetime)
	}
}

func TestLoadHubConfigDatabaseEnvErrors(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		value   string
		wantSub string
	}{
		{"max open invalid", "VULNFROG_DATABASE_MAX_OPEN_CONNS", "abc", "VULNFROG_DATABASE_MAX_OPEN_CONNS"},
		{"max open negative", "VULNFROG_DATABASE_MAX_OPEN_CONNS", "-1", "must be >= 0"},
		{"max idle invalid", "VULNFROG_DATABASE_MAX_IDLE_CONNS", "1.5", "VULNFROG_DATABASE_MAX_IDLE_CONNS"},
		{"max idle negative", "VULNFROG_DATABASE_MAX_IDLE_CONNS", "-2", "must be >= 0"},
		{"lifetime invalid", "VULNFROG_DATABASE_CONN_MAX_LIFETIME", "soon", "VULNFROG_DATABASE_CONN_MAX_LIFETIME"},
		{"lifetime negative", "VULNFROG_DATABASE_CONN_MAX_LIFETIME", "-5s", "must be >= 0"},
		{"allow insecure invalid", "VULNFROG_DATABASE_ALLOW_INSECURE", "perhaps", "VULNFROG_DATABASE_ALLOW_INSECURE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearDatabaseEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := LoadHubConfig("")
			if err == nil {
				t.Fatalf("LoadHubConfig() with %s=%q succeeded, want error", tc.key, tc.value)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("err = %q, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestLoadHubConfigDatabaseValidationFailures(t *testing.T) {
	clearDatabaseEnv(t)

	cases := []struct {
		name    string
		body    string
		wantSub string
	}{
		{
			name:    "postgres missing url",
			body:    "database:\n  driver: postgres\n",
			wantSub: "database.url (or VULNFROG_DATABASE_URL) is required",
		},
		{
			name:    "postgres whitespace url",
			body:    "database:\n  driver: postgres\n  url: \"   \"\n",
			wantSub: "database.url (or VULNFROG_DATABASE_URL) is required",
		},
		{
			name:    "unsupported driver",
			body:    "database:\n  driver: mysql\n",
			wantSub: "database.driver must be sqlite or postgres",
		},
		{
			name:    "bad sslmode",
			body:    "database:\n  driver: postgres\n  url: postgres://user:pass@h/db\n  sslmode: bogus\n",
			wantSub: "database.sslmode",
		},
		{
			name:    "negative max open conns",
			body:    "database:\n  max_open_conns: -1\n",
			wantSub: "max_open_conns",
		},
		{
			name:    "negative max idle conns",
			body:    "database:\n  max_idle_conns: -3\n",
			wantSub: "max_idle_conns",
		},
		{
			name:    "negative max lifetime",
			body:    "database:\n  conn_max_lifetime: -1m\n",
			wantSub: "conn_max_lifetime",
		},
		{
			name:    "bad yaml duration",
			body:    "database:\n  conn_max_lifetime: eventually\n",
			wantSub: "database.conn_max_lifetime",
		},
		{
			name:    "idle exceeds open",
			body:    "database:\n  max_open_conns: 4\n  max_idle_conns: 8\n",
			wantSub: "must not exceed max_open_conns",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err == nil {
				t.Fatalf("LoadHubConfig() succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("err = %q, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestLoadHubConfigDatabaseErrorsDoNotLeakURL(t *testing.T) {
	clearDatabaseEnv(t)
	secretURL := "postgres://secretuser:supersecret@db.internal:5432/vulnfrog"
	body := "database:\n  driver: postgres\n  url: " + secretURL + "\n  sslmode: bogus\n"

	_, err := LoadHubConfig(writeHubYAML(t, body))
	if err == nil {
		t.Fatal("LoadHubConfig() succeeded, want sslmode error")
	}
	for _, leaked := range []string{secretURL, "supersecret", "secretuser"} {
		if strings.Contains(err.Error(), leaked) {
			t.Errorf("error leaked database URL content %q: %v", leaked, err)
		}
	}
}

func TestLoadHubConfigDatabaseSQLiteBackwardCompatibility(t *testing.T) {
	t.Run("default db_path", func(t *testing.T) {
		clearDatabaseEnv(t)
		cfg, err := LoadHubConfig(writeHubYAML(t, "db_path: /var/lib/vulnfrog/custom.db\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DBPath != "/var/lib/vulnfrog/custom.db" {
			t.Errorf("DBPath = %q", cfg.DBPath)
		}
		if cfg.Database.Driver != "sqlite" {
			t.Errorf("Database.Driver = %q, want sqlite", cfg.Database.Driver)
		}
	})

	t.Run("env db_path", func(t *testing.T) {
		clearDatabaseEnv(t)
		t.Setenv("VULNFROG_DB_PATH", "/env/vulnfrog.db")
		cfg, err := LoadHubConfig("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DBPath != "/env/vulnfrog.db" {
			t.Errorf("DBPath = %q", cfg.DBPath)
		}
		if cfg.Database.Driver != "sqlite" {
			t.Errorf("Database.Driver = %q, want sqlite", cfg.Database.Driver)
		}
	})

	t.Run("explicit sqlite driver with no url", func(t *testing.T) {
		clearDatabaseEnv(t)
		cfg, err := LoadHubConfig(writeHubYAML(t, "database:\n  driver: SQLite\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Database.Driver != "sqlite" {
			t.Errorf("Database.Driver = %q, want sqlite", cfg.Database.Driver)
		}
	})
}

func TestValidateDatabaseConfigNormalization(t *testing.T) {
	cfg := DatabaseConfig{
		Driver:  "  Postgres ",
		URL:     "  postgres://u:p@h:5432/db  ",
		SSLMode: " VERIFY-CA ",
	}
	if err := ValidateDatabaseConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Driver != "postgres" {
		t.Errorf("Driver = %q, want postgres", cfg.Driver)
	}
	if cfg.URL != "postgres://u:p@h:5432/db" {
		t.Errorf("URL = %q", cfg.URL)
	}
	if cfg.SSLMode != "verify-ca" {
		t.Errorf("SSLMode = %q, want verify-ca", cfg.SSLMode)
	}

	emptyDriver := DatabaseConfig{}
	if err := ValidateDatabaseConfig(&emptyDriver); err != nil {
		t.Fatal(err)
	}
	if emptyDriver.Driver != "sqlite" {
		t.Errorf("Driver = %q, want sqlite", emptyDriver.Driver)
	}
}

func TestValidateDatabaseConfigAllowsAllSSLModes(t *testing.T) {
	for _, mode := range []string{"", "disable", "allow", "prefer", "require", "verify-ca", "verify-full"} {
		cfg := DatabaseConfig{Driver: "postgres", URL: "postgres://u:p@h/db", SSLMode: mode}
		if err := ValidateDatabaseConfig(&cfg); err != nil {
			t.Errorf("ValidateDatabaseConfig(sslmode=%q) err = %v, want nil", mode, err)
		}
	}
}

func TestValidateDatabaseConfigPoolBounds(t *testing.T) {
	if err := ValidateDatabaseConfig(&DatabaseConfig{MaxIdleConns: 10}); err != nil {
		t.Errorf("MaxOpenConns=0 with idle=10 err = %v, want nil", err)
	}
	if err := ValidateDatabaseConfig(&DatabaseConfig{MaxOpenConns: 10, MaxIdleConns: 10}); err != nil {
		t.Errorf("MaxIdleConns == MaxOpenConns err = %v, want nil", err)
	}
	if err := ValidateDatabaseConfig(&DatabaseConfig{MaxOpenConns: 10, MaxIdleConns: 11}); err == nil {
		t.Error("MaxIdleConns > MaxOpenConns err = nil, want error")
	}
}
