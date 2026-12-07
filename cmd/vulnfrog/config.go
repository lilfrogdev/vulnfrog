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
	HubURL string `yaml:"hub_url"`
	APIKey string `yaml:"api_key"`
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
	cfg.HubURL = normalizeHubURL(cfg.HubURL)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	return cfg, nil
}

func saveConfigFile(path string, cfg CLIConfig) error {
	cfg.HubURL = normalizeHubURL(cfg.HubURL)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)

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

func resolveConfig(flagURL, flagKey, configPath string) (CLIConfig, error) {
	cfg := CLIConfig{}
	if configPath != "" {
		loaded, err := loadConfigFile(configPath)
		if err != nil {
			return CLIConfig{}, err
		}
		cfg = loaded
	}
	if v := strings.TrimSpace(os.Getenv("VULNFROG_HUB_URL")); v != "" {
		cfg.HubURL = v
	}
	if v := strings.TrimSpace(os.Getenv("VULNFROG_API_KEY")); v != "" {
		cfg.APIKey = v
	}
	if v := strings.TrimSpace(flagURL); v != "" {
		cfg.HubURL = v
	}
	if v := strings.TrimSpace(flagKey); v != "" {
		cfg.APIKey = v
	}
	cfg.HubURL = normalizeHubURL(cfg.HubURL)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	return cfg, nil
}

func normalizeHubURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}
