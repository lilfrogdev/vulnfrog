package config

import (
	"os"
	"strconv"

	"gopkg.in/yaml.v3"
)

type LogStoreConfig struct {
	Driver             string `yaml:"driver"`
	Dir                string `yaml:"dir"`
	RetentionDays      int    `yaml:"retention_days"`
	ClickHouseURL      string `yaml:"clickhouse_url"`
	ClickHouseDB       string `yaml:"clickhouse_db"`
	ClickHouseUser     string `yaml:"clickhouse_user"`
	ClickHousePassword string `yaml:"clickhouse_password"`
	S3Endpoint         string `yaml:"s3_endpoint"`
	S3Region           string `yaml:"s3_region"`
	S3Bucket           string `yaml:"s3_bucket"`
	S3Prefix           string `yaml:"s3_prefix"`
	S3AccessKey        string `yaml:"s3_access_key"`
	S3SecretKey        string `yaml:"s3_secret_key"`
}

type HubConfig struct {
	ListenAddr        string            `yaml:"listen_addr"`
	BaseURL           string            `yaml:"base_url"`
	DBPath            string            `yaml:"db_path"`
	SessionSecret     string            `yaml:"session_secret"`
	AdminEmail        string            `yaml:"admin_email"`
	AdminPassword     string            `yaml:"admin_password"`
	Demo              bool              `yaml:"demo"`
	CookieSecure      bool              `yaml:"cookie_secure"`
	EnableOSV         bool              `yaml:"enable_osv"`
	AgentDownloadURL  string            `yaml:"agent_download_url"`
	OfflineBundlePath string            `yaml:"offline_bundle_path"`
	AirgapMode        bool              `yaml:"airgap_mode"`
	LogStore          LogStoreConfig    `yaml:"log_store"`
	Declarative       DeclarativeConfig `yaml:"declarative"`
}

type hubYAML struct {
	ListenAddr        string            `yaml:"listen_addr"`
	BaseURL           string            `yaml:"base_url"`
	DBPath            string            `yaml:"db_path"`
	SessionSecret     string            `yaml:"session_secret"`
	AdminEmail        string            `yaml:"admin_email"`
	AdminPassword     string            `yaml:"admin_password"`
	Demo              *bool             `yaml:"demo"`
	CookieSecure      *bool             `yaml:"cookie_secure"`
	EnableOSV         *bool             `yaml:"enable_osv"`
	AgentDownloadURL  string            `yaml:"agent_download_url"`
	OfflineBundlePath string            `yaml:"offline_bundle_path"`
	AirgapMode        *bool             `yaml:"airgap_mode"`
	LogStore          *logStoreYAML     `yaml:"log_store"`
	Declarative       DeclarativeConfig `yaml:"declarative"`
}

type logStoreYAML struct {
	Driver             string `yaml:"driver"`
	Dir                string `yaml:"dir"`
	RetentionDays      *int   `yaml:"retention_days"`
	ClickHouseURL      string `yaml:"clickhouse_url"`
	ClickHouseDB       string `yaml:"clickhouse_db"`
	ClickHouseUser     string `yaml:"clickhouse_user"`
	ClickHousePassword string `yaml:"clickhouse_password"`
	S3Endpoint         string `yaml:"s3_endpoint"`
	S3Region           string `yaml:"s3_region"`
	S3Bucket           string `yaml:"s3_bucket"`
	S3Prefix           string `yaml:"s3_prefix"`
	S3AccessKey        string `yaml:"s3_access_key"`
	S3SecretKey        string `yaml:"s3_secret_key"`
}

func DefaultHubConfig() HubConfig {
	return HubConfig{
		ListenAddr: ":8080",
		BaseURL:    "http://localhost:8080",
		DBPath:     "./vulnfrog.db",
		EnableOSV:  true,
		LogStore: LogStoreConfig{
			Driver:        "parquet",
			RetentionDays: 30,
		},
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
			Hub         *hubYAML           `yaml:"hub"`
			Declarative *DeclarativeConfig `yaml:"declarative"`
		}
		if err := yaml.Unmarshal(raw, &wrapper); err != nil {
			return cfg, err
		}
		if wrapper.Hub != nil {
			mergeHubYAML(&cfg, *wrapper.Hub)
			if declarativeEmpty(cfg.Declarative) && wrapper.Declarative != nil {
				cfg.Declarative = *wrapper.Declarative
			}
		} else {
			var direct hubYAML
			if err := yaml.Unmarshal(raw, &direct); err != nil {
				return cfg, err
			}
			mergeHubYAML(&cfg, direct)
		}
	}
	expandHubConfig(&cfg)
	applyHubEnv(&cfg)
	return cfg, nil
}

func mergeHubYAML(dst *HubConfig, src hubYAML) {
	if src.ListenAddr != "" {
		dst.ListenAddr = src.ListenAddr
	}
	if src.BaseURL != "" {
		dst.BaseURL = src.BaseURL
	}
	if src.DBPath != "" {
		dst.DBPath = src.DBPath
	}
	if src.SessionSecret != "" {
		dst.SessionSecret = src.SessionSecret
	}
	if src.AdminEmail != "" {
		dst.AdminEmail = src.AdminEmail
	}
	if src.AdminPassword != "" {
		dst.AdminPassword = src.AdminPassword
	}
	if src.AgentDownloadURL != "" {
		dst.AgentDownloadURL = src.AgentDownloadURL
	}
	if src.OfflineBundlePath != "" {
		dst.OfflineBundlePath = src.OfflineBundlePath
	}
	if src.Demo != nil {
		dst.Demo = *src.Demo
	}
	if src.CookieSecure != nil {
		dst.CookieSecure = *src.CookieSecure
	}
	if src.EnableOSV != nil {
		dst.EnableOSV = *src.EnableOSV
	}
	if src.AirgapMode != nil {
		dst.AirgapMode = *src.AirgapMode
	}
	if src.LogStore != nil {
		mergeLogStore(dst, *src.LogStore)
	}
	if !declarativeEmpty(src.Declarative) {
		dst.Declarative = src.Declarative
	}
}

func mergeLogStore(dst *HubConfig, src logStoreYAML) {
	if src.Driver != "" {
		dst.LogStore.Driver = src.Driver
	}
	if src.Dir != "" {
		dst.LogStore.Dir = src.Dir
	}
	if src.RetentionDays != nil {
		dst.LogStore.RetentionDays = *src.RetentionDays
	}
	if src.ClickHouseURL != "" {
		dst.LogStore.ClickHouseURL = src.ClickHouseURL
	}
	if src.ClickHouseDB != "" {
		dst.LogStore.ClickHouseDB = src.ClickHouseDB
	}
	if src.ClickHouseUser != "" {
		dst.LogStore.ClickHouseUser = src.ClickHouseUser
	}
	if src.ClickHousePassword != "" {
		dst.LogStore.ClickHousePassword = src.ClickHousePassword
	}
	if src.S3Endpoint != "" {
		dst.LogStore.S3Endpoint = src.S3Endpoint
	}
	if src.S3Region != "" {
		dst.LogStore.S3Region = src.S3Region
	}
	if src.S3Bucket != "" {
		dst.LogStore.S3Bucket = src.S3Bucket
	}
	if src.S3Prefix != "" {
		dst.LogStore.S3Prefix = src.S3Prefix
	}
	if src.S3AccessKey != "" {
		dst.LogStore.S3AccessKey = src.S3AccessKey
	}
	if src.S3SecretKey != "" {
		dst.LogStore.S3SecretKey = src.S3SecretKey
	}
}

func expandHubConfig(cfg *HubConfig) {
	cfg.ListenAddr = ExpandEnvVars(cfg.ListenAddr)
	cfg.BaseURL = ExpandEnvVars(cfg.BaseURL)
	cfg.DBPath = ExpandEnvVars(cfg.DBPath)
	cfg.SessionSecret = ExpandEnvVars(cfg.SessionSecret)
	cfg.AdminEmail = ExpandEnvVars(cfg.AdminEmail)
	cfg.AdminPassword = ExpandEnvVars(cfg.AdminPassword)
	cfg.AgentDownloadURL = ExpandEnvVars(cfg.AgentDownloadURL)
	cfg.OfflineBundlePath = ExpandEnvVars(cfg.OfflineBundlePath)

	cfg.LogStore.Driver = ExpandEnvVars(cfg.LogStore.Driver)
	cfg.LogStore.Dir = ExpandEnvVars(cfg.LogStore.Dir)
	cfg.LogStore.ClickHouseURL = ExpandEnvVars(cfg.LogStore.ClickHouseURL)
	cfg.LogStore.ClickHouseDB = ExpandEnvVars(cfg.LogStore.ClickHouseDB)
	cfg.LogStore.ClickHouseUser = ExpandEnvVars(cfg.LogStore.ClickHouseUser)
	cfg.LogStore.ClickHousePassword = ExpandEnvVars(cfg.LogStore.ClickHousePassword)
	cfg.LogStore.S3Endpoint = ExpandEnvVars(cfg.LogStore.S3Endpoint)
	cfg.LogStore.S3Region = ExpandEnvVars(cfg.LogStore.S3Region)
	cfg.LogStore.S3Bucket = ExpandEnvVars(cfg.LogStore.S3Bucket)
	cfg.LogStore.S3Prefix = ExpandEnvVars(cfg.LogStore.S3Prefix)
	cfg.LogStore.S3AccessKey = ExpandEnvVars(cfg.LogStore.S3AccessKey)
	cfg.LogStore.S3SecretKey = ExpandEnvVars(cfg.LogStore.S3SecretKey)

	expandDeclarative(&cfg.Declarative)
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
	if v := os.Getenv("VULNFROG_LOG_DRIVER"); v != "" {
		cfg.LogStore.Driver = v
	}
	if v := os.Getenv("VULNFROG_LOG_DIR"); v != "" {
		cfg.LogStore.Dir = v
	}
	if v := os.Getenv("VULNFROG_LOG_RETENTION_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.LogStore.RetentionDays = n
		}
	}
	if v := os.Getenv("VULNFROG_CLICKHOUSE_URL"); v != "" {
		cfg.LogStore.ClickHouseURL = v
	}
	if v := os.Getenv("VULNFROG_CLICKHOUSE_DB"); v != "" {
		cfg.LogStore.ClickHouseDB = v
	}
	if v := os.Getenv("VULNFROG_CLICKHOUSE_USER"); v != "" {
		cfg.LogStore.ClickHouseUser = v
	}
	if v := os.Getenv("VULNFROG_CLICKHOUSE_PASSWORD"); v != "" {
		cfg.LogStore.ClickHousePassword = v
	}
	if v := os.Getenv("VULNFROG_S3_ENDPOINT"); v != "" {
		cfg.LogStore.S3Endpoint = v
	}
	if v := os.Getenv("VULNFROG_S3_REGION"); v != "" {
		cfg.LogStore.S3Region = v
	}
	if v := os.Getenv("VULNFROG_S3_BUCKET"); v != "" {
		cfg.LogStore.S3Bucket = v
	}
	if v := os.Getenv("VULNFROG_S3_PREFIX"); v != "" {
		cfg.LogStore.S3Prefix = v
	}
	if v := os.Getenv("VULNFROG_S3_ACCESS_KEY"); v != "" {
		cfg.LogStore.S3AccessKey = v
	}
	if v := os.Getenv("VULNFROG_S3_SECRET_KEY"); v != "" {
		cfg.LogStore.S3SecretKey = v
	}
}
