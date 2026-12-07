package config

import (
	"os"
	"strconv"

	"gopkg.in/yaml.v3"
)

type HubConfig struct {
	ListenAddr        string `yaml:"listen_addr"`
	BaseURL           string `yaml:"base_url"`
	DBPath            string `yaml:"db_path"`
	SessionSecret     string `yaml:"session_secret"`
	AdminEmail        string `yaml:"admin_email"`
	AdminPassword     string `yaml:"admin_password"`
	Demo              bool   `yaml:"demo"`
	CookieSecure      bool   `yaml:"cookie_secure"`
	EnableOSV         bool   `yaml:"enable_osv"`
	AgentDownloadURL  string `yaml:"agent_download_url"`
	OfflineBundlePath string `yaml:"offline_bundle_path"`
	AirgapMode        bool   `yaml:"airgap_mode"`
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
				ListenAddr        string `yaml:"listen_addr"`
				BaseURL           string `yaml:"base_url"`
				DBPath            string `yaml:"db_path"`
				SessionSecret     string `yaml:"session_secret"`
				AdminEmail        string `yaml:"admin_email"`
				AdminPassword     string `yaml:"admin_password"`
				Demo              *bool  `yaml:"demo"`
				CookieSecure      *bool  `yaml:"cookie_secure"`
				EnableOSV         *bool  `yaml:"enable_osv"`
				AgentDownloadURL  string `yaml:"agent_download_url"`
				OfflineBundlePath string `yaml:"offline_bundle_path"`
				AirgapMode        *bool  `yaml:"airgap_mode"`
			} `yaml:"hub"`
		}
		if err := yaml.Unmarshal(raw, &wrapper); err != nil {
			return cfg, err
		}
		if wrapper.Hub != nil {
			mergeHubOverlay(&cfg, wrapper.Hub.ListenAddr, wrapper.Hub.BaseURL, wrapper.Hub.DBPath, wrapper.Hub.SessionSecret, wrapper.Hub.AdminEmail, wrapper.Hub.AdminPassword, wrapper.Hub.AgentDownloadURL, wrapper.Hub.OfflineBundlePath, wrapper.Hub.Demo, wrapper.Hub.CookieSecure, wrapper.Hub.EnableOSV, wrapper.Hub.AirgapMode)
		} else {
			var direct struct {
				ListenAddr        string `yaml:"listen_addr"`
				BaseURL           string `yaml:"base_url"`
				DBPath            string `yaml:"db_path"`
				SessionSecret     string `yaml:"session_secret"`
				AdminEmail        string `yaml:"admin_email"`
				AdminPassword     string `yaml:"admin_password"`
				Demo              *bool  `yaml:"demo"`
				CookieSecure      *bool  `yaml:"cookie_secure"`
				EnableOSV         *bool  `yaml:"enable_osv"`
				AgentDownloadURL  string `yaml:"agent_download_url"`
				OfflineBundlePath string `yaml:"offline_bundle_path"`
				AirgapMode        *bool  `yaml:"airgap_mode"`
			}
			if err := yaml.Unmarshal(raw, &direct); err != nil {
				return cfg, err
			}
			mergeHubOverlay(&cfg, direct.ListenAddr, direct.BaseURL, direct.DBPath, direct.SessionSecret, direct.AdminEmail, direct.AdminPassword, direct.AgentDownloadURL, direct.OfflineBundlePath, direct.Demo, direct.CookieSecure, direct.EnableOSV, direct.AirgapMode)
		}
	}
	applyHubEnv(&cfg)
	return cfg, nil
}

func mergeHubOverlay(dst *HubConfig, listenAddr, baseURL, dbPath, secret, email, pass, agentDownloadURL, offlineBundlePath string, demo, secure, osv, airgap *bool) {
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
	if offlineBundlePath != "" {
		dst.OfflineBundlePath = offlineBundlePath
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
	if airgap != nil {
		dst.AirgapMode = *airgap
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
	if v := os.Getenv("VULNFROG_OFFLINE_BUNDLE"); v != "" {
		cfg.OfflineBundlePath = v
	}
	if v := os.Getenv("VULNFROG_AIRGAP_MODE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.AirgapMode = b
		}
	}
}
