package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type CLIConfig struct {
	ServerURL      string `yaml:"server_url"`
	APIKey         string `yaml:"api_key,omitempty"`
	AccessToken    string `yaml:"access_token,omitempty"`
	RefreshToken   string `yaml:"refresh_token,omitempty"`
	TokenExpiresAt string `yaml:"token_expires_at,omitempty"`
	Workspace      string `yaml:"workspace,omitempty"`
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
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CLIConfig{}, nil
		}
		return CLIConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg CLIConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return CLIConfig{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ServerURL = normalizeServerURL(cfg.ServerURL)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.AccessToken = strings.TrimSpace(cfg.AccessToken)
	cfg.RefreshToken = strings.TrimSpace(cfg.RefreshToken)
	cfg.TokenExpiresAt = strings.TrimSpace(cfg.TokenExpiresAt)
	cfg.Workspace = strings.TrimSpace(cfg.Workspace)
	return cfg, nil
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
		_ = os.Chmod(dir, 0o700)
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

func resolveConfig(flagURL, flagKey, flagWorkspace, configPath string) (CLIConfig, error) {
	cfg := CLIConfig{}
	if configPath != "" {
		loaded, err := loadConfigFile(configPath)
		if err != nil {
			return CLIConfig{}, err
		}
		cfg = loaded
	}

	explicitKey := false
	if v := strings.TrimSpace(os.Getenv("VULNFROG_URL")); v != "" {
		cfg.ServerURL = v
	}
	if v := strings.TrimSpace(os.Getenv("VULNFROG_API_KEY")); v != "" {
		cfg.APIKey = v
		explicitKey = true
	}
	if v := strings.TrimSpace(os.Getenv("VULNFROG_WORKSPACE")); v != "" {
		cfg.Workspace = v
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
	}

	// An explicit API key always overrides any saved OAuth session.
	if explicitKey {
		cfg.AccessToken = ""
		cfg.RefreshToken = ""
		cfg.TokenExpiresAt = ""
	}

	cfg.ServerURL = normalizeServerURL(cfg.ServerURL)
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
