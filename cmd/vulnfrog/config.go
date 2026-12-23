package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	configLockWaitTimeout  = 20 * time.Second
	configLockPollInterval = 25 * time.Millisecond
	configLockStaleAge     = 45 * time.Second
)

type CLIConfig struct {
	ServerURL      string `yaml:"server_url"`
	APIKey         string `yaml:"api_key,omitempty"`
	AccessToken    string `yaml:"access_token,omitempty"`
	RefreshToken   string `yaml:"refresh_token,omitempty"`
	TokenExpiresAt string `yaml:"token_expires_at,omitempty"`
	Workspace      string `yaml:"workspace,omitempty"`
	TLSMinVersion  string `yaml:"tls_min_version,omitempty"`
}

func defaultConfigPath() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "vulnfrog", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "vulnfrog", "config.yaml"), nil
}

func loadConfigFile(path string) (CLIConfig, error) {
	cfg, _, err := loadConfigFileIfExists(path)
	return cfg, err
}

func loadConfigFileIfExists(path string) (CLIConfig, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CLIConfig{}, false, nil
		}
		return CLIConfig{}, false, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg CLIConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return CLIConfig{}, true, fmt.Errorf("parse config %s: %w", path, err)
	}
	var raw struct {
		TLSMinVersion yaml.Node `yaml:"tls_min_version"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return CLIConfig{}, true, fmt.Errorf("parse config %s: %w", path, err)
	}
	if raw.TLSMinVersion.Kind != 0 {
		value, present, err := decodeCLIYAMLNodeString(raw.TLSMinVersion)
		if err != nil {
			return CLIConfig{}, true, fmt.Errorf("parse config %s: tls_min_version: %w", path, err)
		}
		if !present {
			value = ""
		}
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(value)
		if err != nil {
			return CLIConfig{}, true, fmt.Errorf("parse config %s: tls_min_version: %w", path, err)
		}
		cfg.TLSMinVersion = normalized
	}
	cfg.ServerURL = normalizeServerURL(cfg.ServerURL)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.AccessToken = strings.TrimSpace(cfg.AccessToken)
	cfg.RefreshToken = strings.TrimSpace(cfg.RefreshToken)
	cfg.TokenExpiresAt = strings.TrimSpace(cfg.TokenExpiresAt)
	cfg.Workspace = strings.TrimSpace(cfg.Workspace)
	return cfg, true, nil
}

func decodeCLIYAMLNodeString(node yaml.Node) (string, bool, error) {
	if node.Kind == 0 {
		return "", false, nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = *node.Alias
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		return "", true, nil
	}
	var value string
	if err := node.Decode(&value); err != nil {
		return "", true, err
	}
	return value, true, nil
}

func saveConfigFile(path string, cfg CLIConfig) error {
	cfg.ServerURL = normalizeServerURL(cfg.ServerURL)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.AccessToken = strings.TrimSpace(cfg.AccessToken)
	cfg.RefreshToken = strings.TrimSpace(cfg.RefreshToken)
	cfg.TokenExpiresAt = strings.TrimSpace(cfg.TokenExpiresAt)
	cfg.Workspace = strings.TrimSpace(cfg.Workspace)

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if dir != "." {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("secure config directory: %w", err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create config temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("secure config temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write config %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync config %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close config %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace config %s: %w", path, err)
	}
	return nil
}

var errConfigLockBusy = errors.New("config lock busy")

func withConfigLock(configPath string, fn func() error) error {
	unlock, err := acquireConfigLock(configPath)
	if err != nil {
		if errors.Is(err, errConfigLockBusy) {
			return err
		}
		return fmt.Errorf("%w: %w (check file and directory permissions, then re-run 'vulnfrog login')", errTokenPersist, err)
	}
	defer unlock()
	return fn()
}

func acquireConfigLock(configPath string) (func(), error) {
	lockPath := configPath + ".lock"
	dir := filepath.Dir(lockPath)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create config directory: %w", err)
	}

	var rawNonce [16]byte
	_, _ = rand.Read(rawNonce[:])
	ownerToken := fmt.Sprintf("%s %d %s\n", hex.EncodeToString(rawNonce[:]), os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))

	deadline := time.Now().Add(configLockWaitTimeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, writeErr := f.WriteString(ownerToken)
			if err := errors.Join(writeErr, f.Close()); err != nil {
				_ = os.Remove(lockPath)
				return nil, fmt.Errorf("write config lock %s: %w", lockPath, err)
			}
			return func() { removeOwnedLock(lockPath, ownerToken) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("acquire config lock %s: %w", lockPath, err)
		}
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > configLockStaleAge {
			if stale, readErr := os.ReadFile(lockPath); readErr == nil {
				// Re-check content after stat so a newly created lock is not evicted.
				if info2, statErr2 := os.Stat(lockPath); statErr2 == nil && time.Since(info2.ModTime()) > configLockStaleAge {
					removeOwnedLock(lockPath, string(stale))
				}
			}
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: timed out waiting for config lock %s", errConfigLockBusy, lockPath)
		}
		time.Sleep(configLockPollInterval)
	}
}

func removeOwnedLock(lockPath, expected string) {
	if expected == "" {
		return
	}
	if data, err := os.ReadFile(lockPath); err == nil && string(data) == expected {
		_ = os.Remove(lockPath)
	}
}

func resolveConfig(flagURL, flagKey, flagWorkspace, configPath string) (CLIConfig, error) {
	return resolveConfigWithTLS(flagURL, flagKey, flagWorkspace, "", false, configPath)
}

func resolveConfigWithTLS(flagURL, flagKey, flagWorkspace, flagClientTLSMinVersion string, flagClientTLSMinVersionSet bool, configPath string) (CLIConfig, error) {
	saved := CLIConfig{}
	if configPath != "" {
		loaded, err := loadConfigFile(configPath)
		if err != nil {
			return CLIConfig{}, err
		}
		saved = loaded
	}
	return resolveConfigFromSaved(saved, flagURL, flagKey, flagWorkspace, flagClientTLSMinVersion, flagClientTLSMinVersionSet)
}

func resolveConfigFromSaved(saved CLIConfig, flagURL, flagKey, flagWorkspace, flagClientTLSMinVersion string, flagClientTLSMinVersionSet bool) (CLIConfig, error) {
	cfg := saved
	loadedURL := normalizeServerURL(cfg.ServerURL)

	if envTLSMin, envSet := os.LookupEnv("VULNFROG_CLIENT_TLS_MIN_VERSION"); envSet {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(envTLSMin)
		if err != nil {
			return CLIConfig{}, fmt.Errorf("VULNFROG_CLIENT_TLS_MIN_VERSION: %w", err)
		}
		cfg.TLSMinVersion = normalized
	}
	if flagClientTLSMinVersionSet || flagClientTLSMinVersion != "" {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(flagClientTLSMinVersion)
		if err != nil {
			return CLIConfig{}, fmt.Errorf("--client-tls-min-version: %w", err)
		}
		cfg.TLSMinVersion = normalized
	}
	normalizedTLS, err := netutil.NormalizeTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return CLIConfig{}, fmt.Errorf("tls_min_version: %w", err)
	}
	cfg.TLSMinVersion = normalizedTLS

	explicitKey := false
	explicitWorkspace := false
	if v := strings.TrimSpace(os.Getenv("VULNFROG_URL")); v != "" {
		cfg.ServerURL = v
	}
	if v := strings.TrimSpace(os.Getenv("VULNFROG_API_KEY")); v != "" {
		cfg.APIKey = v
		explicitKey = true
	}
	if v := strings.TrimSpace(os.Getenv("VULNFROG_WORKSPACE")); v != "" {
		cfg.Workspace = v
		explicitWorkspace = true
	}
	if v := strings.TrimSpace(flagURL); v != "" {
		cfg.ServerURL = v
	}
	if v := strings.TrimSpace(flagKey); v != "" {
		cfg.APIKey = v
		explicitKey = true
	}
	if v := strings.TrimSpace(flagWorkspace); v != "" {
		cfg.Workspace = v
		explicitWorkspace = true
	}

	// An explicit API key always overrides any saved OAuth session.
	if explicitKey {
		cfg.AccessToken = ""
		cfg.RefreshToken = ""
		cfg.TokenExpiresAt = ""
	}

	cfg.ServerURL = normalizeServerURL(cfg.ServerURL)
	if loadedURL != "" && cfg.ServerURL != "" && !sameServerOrigin(loadedURL, cfg.ServerURL) {
		if !explicitKey {
			cfg.APIKey = ""
			cfg.AccessToken = ""
			cfg.RefreshToken = ""
			cfg.TokenExpiresAt = ""
		}
		if !explicitWorkspace {
			cfg.Workspace = ""
		}
	}
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.AccessToken = strings.TrimSpace(cfg.AccessToken)
	cfg.RefreshToken = strings.TrimSpace(cfg.RefreshToken)
	cfg.TokenExpiresAt = strings.TrimSpace(cfg.TokenExpiresAt)
	cfg.Workspace = strings.TrimSpace(cfg.Workspace)
	return cfg, nil
}

func normalizeServerURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func sameServerOrigin(a, b string) bool {
	au, err := url.Parse(strings.TrimSpace(a))
	if err != nil {
		return false
	}
	bu, err := url.Parse(strings.TrimSpace(b))
	if err != nil {
		return false
	}
	if !strings.EqualFold(au.Scheme, bu.Scheme) {
		return false
	}
	if !strings.EqualFold(au.Hostname(), bu.Hostname()) {
		return false
	}
	return serverEffectivePort(au) == serverEffectivePort(bu)
}

func serverEffectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}
