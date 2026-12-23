package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func clearLoginTLSEnv(t *testing.T) {
	t.Helper()
	unsetTestEnv(t, "VULNFROG_CLIENT_TLS_MIN_VERSION")
	unsetTestEnv(t, "VULNFROG_WORKSPACE")
}

func newDeviceLoginHub(t *testing.T, pending int) *testHub {
	t.Helper()
	hub := newTestHub(t)
	hub.device = DeviceAuthResponse{
		DeviceCode:              "dev_tls",
		UserCode:                "TLS-1234",
		VerificationURI:         "https://hub.example/device",
		VerificationURIComplete: "https://hub.example/device?code=TLS-1234",
		ExpiresIn:               90,
		Interval:                1,
	}
	hub.devicePending = pending
	hub.deviceTokens = OAuthTokenResponse{
		AccessToken:  "at_tls",
		RefreshToken: "rt_tls",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
	}
	return hub
}

func readRawConfig(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	return string(raw)
}

func TestLoginDoesNotPersistTemporaryClientTLSOverride(t *testing.T) {
	clearLoginTLSEnv(t)
	cases := []struct {
		name string
		flag string
		env  string
	}{
		{"flag 1.2", "1.2", ""},
		{"flag 1.3", "1.3", ""},
		{"env 1.3", "", "1.3"},
	}
	for _, tc := range cases {
		t.Run("api key/"+tc.name, func(t *testing.T) {
			clearLoginTLSEnv(t)
			if tc.env != "" {
				t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", tc.env)
			}
			hub := newTestHub(t)
			h := newCLI(t)
			args := []string{"login", "--url", hub.url(), "--key", "api-key"}
			if tc.flag != "" {
				args = append(args, "--client-tls-min-version", tc.flag)
			}
			code, _, errOut := h.run(args...)
			requireCode(t, code, 0)
			if strings.TrimSpace(errOut) != "" {
				t.Fatalf("unexpected stderr: %s", errOut)
			}
			saved, err := loadConfigFile(h.configPath)
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			if saved.TLSMinVersion != "" {
				t.Fatalf("saved tls_min_version = %q, want unset", saved.TLSMinVersion)
			}
			if saved.APIKey != "api-key" {
				t.Fatalf("saved api_key = %q, want api-key", saved.APIKey)
			}
			if raw := readRawConfig(t, h.configPath); strings.Contains(raw, "tls_min_version") {
				t.Fatalf("raw config persisted tls_min_version:\n%s", raw)
			}
		})
		t.Run("device flow/"+tc.name, func(t *testing.T) {
			clearLoginTLSEnv(t)
			if tc.env != "" {
				t.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", tc.env)
			}
			hub := newDeviceLoginHub(t, 0)
			h := newCLI(t)
			h.app.sleep = func(time.Duration) {}
			args := []string{"login", "--url", hub.url()}
			if tc.flag != "" {
				args = append(args, "--client-tls-min-version", tc.flag)
			}
			code, _, errOut := h.run(args...)
			requireCode(t, code, 0)
			if strings.TrimSpace(errOut) != "" {
				t.Fatalf("unexpected stderr: %s", errOut)
			}
			saved, err := loadConfigFile(h.configPath)
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			if saved.TLSMinVersion != "" {
				t.Fatalf("saved tls_min_version = %q, want unset", saved.TLSMinVersion)
			}
			if saved.AccessToken != "at_tls" || saved.RefreshToken != "rt_tls" {
				t.Fatalf("saved tokens = %+v", saved)
			}
			if raw := readRawConfig(t, h.configPath); strings.Contains(raw, "tls_min_version") {
				t.Fatalf("raw config persisted tls_min_version:\n%s", raw)
			}
		})
	}
}

func TestLoginPreservesSavedTLSMinVersion(t *testing.T) {
	clearLoginTLSEnv(t)
	t.Run("api key", func(t *testing.T) {
		clearLoginTLSEnv(t)
		hub := newTestHub(t)
		h := newCLI(t)
		if err := saveConfigFile(h.configPath, CLIConfig{
			ServerURL:     hub.url(),
			APIKey:        "old-key",
			TLSMinVersion: "1.3",
		}); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		code, _, errOut := h.run("login", "--url", hub.url(), "--key", "new-key", "--client-tls-min-version", "1.2")
		requireCode(t, code, 0)
		if strings.TrimSpace(errOut) != "" {
			t.Fatalf("unexpected stderr: %s", errOut)
		}
		saved, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if saved.TLSMinVersion != "1.3" {
			t.Fatalf("saved tls_min_version = %q, want 1.3", saved.TLSMinVersion)
		}
		if saved.APIKey != "new-key" {
			t.Fatalf("saved api_key = %q, want new-key", saved.APIKey)
		}
	})
	t.Run("device flow", func(t *testing.T) {
		clearLoginTLSEnv(t)
		hub := newDeviceLoginHub(t, 0)
		h := newCLI(t)
		if err := saveConfigFile(h.configPath, CLIConfig{
			ServerURL:     hub.url(),
			Workspace:     "ws-a",
			TLSMinVersion: "1.3",
		}); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		h.app.sleep = func(time.Duration) {}
		code, _, errOut := h.run("login", "--url", hub.url(), "--client-tls-min-version", "1.2")
		requireCode(t, code, 0)
		if strings.TrimSpace(errOut) != "" {
			t.Fatalf("unexpected stderr: %s", errOut)
		}
		saved, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if saved.TLSMinVersion != "1.3" {
			t.Fatalf("saved tls_min_version = %q, want 1.3", saved.TLSMinVersion)
		}
		if saved.AccessToken != "at_tls" || saved.RefreshToken != "rt_tls" {
			t.Fatalf("saved tokens = %+v", saved)
		}
	})
}

func TestDeviceLoginPreservesPrePollWorkspace(t *testing.T) {
	clearLoginTLSEnv(t)
	t.Run("empty pre-poll workspace", func(t *testing.T) {
		clearLoginTLSEnv(t)
		hub := newDeviceLoginHub(t, 1)
		h := newCLI(t)
		mutated := false
		h.app.sleep = func(time.Duration) {
			if mutated {
				return
			}
			mutated = true
			if err := saveConfigFile(h.configPath, CLIConfig{
				ServerURL: hub.url(),
				Workspace: "ws-b",
			}); err != nil {
				t.Errorf("mutate config: %v", err)
			}
		}
		code, _, errOut := h.run("login", "--url", hub.url())
		requireCode(t, code, 0)
		if strings.TrimSpace(errOut) != "" {
			t.Fatalf("unexpected stderr: %s", errOut)
		}
		saved, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if saved.Workspace != "" {
			t.Fatalf("saved workspace = %q, want empty", saved.Workspace)
		}
		if saved.AccessToken != "at_tls" || saved.RefreshToken != "rt_tls" {
			t.Fatalf("saved tokens = %+v", saved)
		}
		if raw := readRawConfig(t, h.configPath); strings.Contains(raw, "workspace:") {
			t.Fatalf("raw config persisted concurrent workspace:\n%s", raw)
		}
	})
	t.Run("explicit pre-poll workspace", func(t *testing.T) {
		clearLoginTLSEnv(t)
		hub := newDeviceLoginHub(t, 1)
		h := newCLI(t)
		if err := saveConfigFile(h.configPath, CLIConfig{
			ServerURL: hub.url(),
			Workspace: "ws-a",
		}); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		mutated := false
		h.app.sleep = func(time.Duration) {
			if mutated {
				return
			}
			mutated = true
			if err := saveConfigFile(h.configPath, CLIConfig{
				ServerURL: hub.url(),
				Workspace: "ws-b",
			}); err != nil {
				t.Errorf("mutate config: %v", err)
			}
		}
		code, _, errOut := h.run("login", "--url", hub.url())
		requireCode(t, code, 0)
		if strings.TrimSpace(errOut) != "" {
			t.Fatalf("unexpected stderr: %s", errOut)
		}
		saved, err := loadConfigFile(h.configPath)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if saved.Workspace != "ws-a" {
			t.Fatalf("saved workspace = %q, want ws-a", saved.Workspace)
		}
		if saved.AccessToken != "at_tls" || saved.RefreshToken != "rt_tls" {
			t.Fatalf("saved tokens = %+v", saved)
		}
	})
}

func TestDeviceLoginSurvivesConfigCorruptionDuringPolling(t *testing.T) {
	clearLoginTLSEnv(t)
	hub := newDeviceLoginHub(t, 1)
	h := newCLI(t)
	if err := saveConfigFile(h.configPath, CLIConfig{
		ServerURL:     hub.url(),
		Workspace:     "ws-a",
		TLSMinVersion: "1.3",
		AccessToken:   "at_old",
		RefreshToken:  "rt_old",
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	mutated := false
	h.app.sleep = func(time.Duration) {
		if mutated {
			return
		}
		mutated = true
		if err := os.WriteFile(h.configPath, []byte("server_url: [\n"), 0o600); err != nil {
			t.Errorf("corrupt config: %v", err)
		}
	}
	code, _, errOut := h.run("login", "--url", hub.url(), "--client-tls-min-version", "1.2")
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	saved, err := loadConfigFile(h.configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if saved.AccessToken != "at_tls" || saved.RefreshToken != "rt_tls" {
		t.Fatalf("issued tokens dropped: %+v", saved)
	}
	if saved.ServerURL != hub.url() {
		t.Fatalf("saved server_url = %q, want %q", saved.ServerURL, hub.url())
	}
	if saved.Workspace != "ws-a" {
		t.Fatalf("saved workspace = %q, want ws-a", saved.Workspace)
	}
	if saved.TLSMinVersion != "1.3" {
		t.Fatalf("saved tls_min_version = %q, want 1.3", saved.TLSMinVersion)
	}
}

func TestDeviceLoginSaveFailureRevokesIssuedTokens(t *testing.T) {
	clearLoginTLSEnv(t)
	cases := []struct {
		name       string
		revokeFail bool
		wantSubstr []string
	}{
		{"revocation succeeds", false, []string{"cannot save config", "revoked issued OAuth tokens"}},
		{"revocation fails", true, []string{"cannot save config", "also failed to revoke issued OAuth tokens", "refresh token", "access token"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearLoginTLSEnv(t)
			hub := newDeviceLoginHub(t, 0)
			if tc.revokeFail {
				hub.failPaths = map[string]bool{"/oauth/revoke": true}
			}
			h := newCLI(t)
			mutated := false
			h.app.sleep = func(time.Duration) {
				if mutated {
					return
				}
				mutated = true
				if err := os.Remove(h.configPath); err != nil && !os.IsNotExist(err) {
					t.Errorf("remove config: %v", err)
				}
				if err := os.Mkdir(h.configPath, 0o700); err != nil {
					t.Errorf("block config path: %v", err)
				}
			}
			code, _, errOut := h.run("login", "--url", hub.url())
			if code == 0 {
				t.Fatalf("login succeeded, want non-zero exit")
			}
			for _, want := range tc.wantSubstr {
				requireContains(t, errOut, want)
			}
			if strings.Contains(errOut, "at_tls") || strings.Contains(errOut, "rt_tls") {
				t.Fatalf("stderr leaked issued tokens: %s", errOut)
			}
			if !tc.revokeFail {
				hub.mu.Lock()
				revoked := append([]string(nil), hub.revokedTokens...)
				hub.mu.Unlock()
				got := map[string]bool{}
				for _, tok := range revoked {
					got[tok] = true
				}
				if !got["rt_tls"] || !got["at_tls"] {
					t.Fatalf("revoked tokens = %v, want rt_tls and at_tls", got)
				}
			}
		})
	}
}
