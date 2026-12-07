package config

import (
	"os"
	"strconv"

	"gopkg.in/yaml.v3"
)

type HubConfig struct {
	ListenAddr       string `yaml:"listen_addr"`
	BaseURL          string `yaml:"base_url"`
	DBPath           string `yaml:"db_path"`
	SessionSecret    string `yaml:"session_secret"`
	AdminEmail       string `yaml:"admin_email"`
	AdminPassword    string `yaml:"admin_password"`
	Demo             bool   `yaml:"demo"`
	CookieSecure     bool   `yaml:"cookie_secure"`
	EnableOSV        bool   `yaml:"enable_osv"`
	AgentDownloadURL string `yaml:"agent_download_url"`
}

func DefaultHubConfig() HubConfig {
	return HubConfig{
		ListenAddr: ":8080",
		BaseURL:    "http://localhost:8080",
		DBPath:     "./vulnfrog.db",
		EnableOSV:  true,
	}
}

func LoadHubConfig(path string) (HubConfig, error) {
	cfg := DefaultHubConfig()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		var wrapper struct {
			Hub *struct {
				ListenAddr       string `yaml:"listen_addr"`
				BaseURL          string `yaml:"base_url"`
				DBPath           string `yaml:"db_path"`
				SessionSecret    string `yaml:"session_secret"`
				AdminEmail       string `yaml:"admin_email"`
				AdminPassword    string `yaml:"admin_password"`
				Demo             *bool  `yaml:"demo"`
				CookieSecure     *bool  `yaml:"cookie_secure"`
				EnableOSV        *bool  `yaml:"enable_osv"`
				AgentDownloadURL string `yaml:"agent_download_url"`
			} `yaml:"hub"`
		}
		if err := yaml.Unmarshal(raw, &wrapper); err == nil && wrapper.Hub != nil {
			mergeHubOverlay(&cfg, wrapper.Hub.ListenAddr, wrapper.Hub.BaseURL, wrapper.Hub.DBPath, wrapper.Hub.SessionSecret, wrapper.Hub.AdminEmail, wrapper.Hub.AdminPassword, wrapper.Hub.AgentDownloadURL, wrapper.Hub.Demo, wrapper.Hub.CookieSecure, wrapper.Hub.EnableOSV)
		} else {
			var direct struct {
				ListenAddr       string `yaml:"listen_addr"`
				BaseURL          string `yaml:"base_url"`
				DBPath           string `yaml:"db_path"`
				SessionSecret    string `yaml:"session_secret"`
				AdminEmail       string `yaml:"admin_email"`
				AdminPassword    string `yaml:"admin_password"`
				Demo             *bool  `yaml:"demo"`
				CookieSecure     *bool  `yaml:"cookie_secure"`
				EnableOSV        *bool  `yaml:"enable_osv"`
				AgentDownloadURL string `yaml:"agent_download_url"`
			}
			if err := yaml.Unmarshal(raw, &direct); err != nil {
				return cfg, err
			}
			mergeHubOverlay(&cfg, direct.ListenAddr, direct.BaseURL, direct.DBPath, direct.SessionSecret, direct.AdminEmail, direct.AdminPassword, direct.AgentDownloadURL, direct.Demo, direct.CookieSecure, direct.EnableOSV)
		}
	}
	applyHubEnv(&cfg)
	return cfg, nil
}

func mergeHubOverlay(dst *HubConfig, listenAddr, baseURL, dbPath, secret, email, pass, agentDownloadURL string, demo, secure, osv *bool) {
	if listenAddr != "" {
		dst.ListenAddr = listenAddr
	}
	if baseURL != "" {
		dst.BaseURL = baseURL
	}
	if dbPath != "" {
		dst.DBPath = dbPath
	}
	if secret != "" {
		dst.SessionSecret = secret
	}
	if email != "" {
		dst.AdminEmail = email
	}
	if pass != "" {
		dst.AdminPassword = pass
	}
	if agentDownloadURL != "" {
		dst.AgentDownloadURL = agentDownloadURL
	}
	if demo != nil {
		dst.Demo = *demo
	}
	if secure != nil {
		dst.CookieSecure = *secure
	}
	if osv != nil {
		dst.EnableOSV = *osv
	}
}

func applyHubEnv(cfg *HubConfig) {
	if v := os.Getenv("VULNFROG_LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("VULNFROG_BASE_URL"); v != "" {
		cfg.BaseURL = v
	}
	if v := os.Getenv("VULNFROG_DB_PATH"); v != "" {
		cfg.DBPath = v
	}
	if v := os.Getenv("VULNFROG_SESSION_SECRET"); v != "" {
		cfg.SessionSecret = v
	}
	if v := os.Getenv("VULNFROG_ADMIN_EMAIL"); v != "" {
		cfg.AdminEmail = v
	}
	if v := os.Getenv("VULNFROG_ADMIN_PASSWORD"); v != "" {
		cfg.AdminPassword = v
	}
	if v := os.Getenv("VULNFROG_DEMO"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Demo = b
		}
	}
	if v := os.Getenv("VULNFROG_COOKIE_SECURE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.CookieSecure = b
		}
	}
	if v := os.Getenv("VULNFROG_ENABLE_OSV"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.EnableOSV = b
		}
	}
	if v := os.Getenv("VULNFROG_AGENT_DOWNLOAD_URL"); v != "" {
		cfg.AgentDownloadURL = v
	}
}
