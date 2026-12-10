package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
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

type RateLimitTierConfig struct {
	PerMinute int `yaml:"per_minute"`
	Burst     int `yaml:"burst"`
}

type RateLimitConfig struct {
	Enabled        bool                `yaml:"enabled"`
	TrustedProxies []string            `yaml:"trusted_proxies"`
	MaxBuckets     int                 `yaml:"max_buckets"`
	Auth           RateLimitTierConfig `yaml:"auth"`
	Pairing        RateLimitTierConfig `yaml:"pairing"`
	Public         RateLimitTierConfig `yaml:"public"`
	Agent          RateLimitTierConfig `yaml:"agent"`
	API            RateLimitTierConfig `yaml:"api"`
}

type OIDCConfig struct {
	Enabled               bool              `yaml:"enabled"`
	DisplayName           string            `yaml:"display_name"`
	IssuerURL             string            `yaml:"issuer_url"`
	ClientID              string            `yaml:"client_id"`
	ClientSecret          string            `yaml:"client_secret"`
	Scopes                []string          `yaml:"scopes"`
	AllowedDomains        []string          `yaml:"allowed_domains"`
	EmailVerifiedRequired bool              `yaml:"email_verified_required"`
	GroupClaim            string            `yaml:"group_claim"`
	GroupRoleMap          map[string]string `yaml:"group_role_map"`
	DefaultRole           string            `yaml:"default_role"`
	AutoProvision         bool              `yaml:"auto_provision"`
	DisablePasswordLogin  bool              `yaml:"disable_password_login"`
	AllowInsecureHTTP     bool              `yaml:"allow_insecure_http"`
}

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
	// AdvisoryRefreshInterval is the background advisory refresh cadence; 0 disables the loop.
	AdvisoryRefreshInterval time.Duration     `yaml:"advisory_refresh_interval"`
	EPSSSpikeThreshold      float64           `yaml:"epss_spike_threshold"`
	LogStore                LogStoreConfig    `yaml:"log_store"`
	Declarative             DeclarativeConfig `yaml:"declarative"`
	RateLimit               RateLimitConfig   `yaml:"rate_limit"`
	OIDC                    OIDCConfig        `yaml:"oidc"`
}

type hubYAML struct {
	ListenAddr              string            `yaml:"listen_addr"`
	BaseURL                 string            `yaml:"base_url"`
	DBPath                  string            `yaml:"db_path"`
	SessionSecret           string            `yaml:"session_secret"`
	AdminEmail              string            `yaml:"admin_email"`
	AdminPassword           string            `yaml:"admin_password"`
	Demo                    *bool             `yaml:"demo"`
	CookieSecure            *bool             `yaml:"cookie_secure"`
	EnableOSV               *bool             `yaml:"enable_osv"`
	AgentDownloadURL        string            `yaml:"agent_download_url"`
	OfflineBundlePath       string            `yaml:"offline_bundle_path"`
	AirgapMode              *bool             `yaml:"airgap_mode"`
	AdvisoryRefreshInterval *string           `yaml:"advisory_refresh_interval"`
	EPSSSpikeThreshold      *float64          `yaml:"epss_spike_threshold"`
	LogStore                *logStoreYAML     `yaml:"log_store"`
	Declarative             DeclarativeConfig `yaml:"declarative"`
	RateLimit               *rateLimitYAML    `yaml:"rate_limit"`
	OIDC                    *oidcYAML         `yaml:"oidc"`
}

type rateLimitYAML struct {
	Enabled        *bool              `yaml:"enabled"`
	TrustedProxies *[]string          `yaml:"trusted_proxies"`
	MaxBuckets     *int               `yaml:"max_buckets"`
	Auth           *rateLimitTierYAML `yaml:"auth"`
	Pairing        *rateLimitTierYAML `yaml:"pairing"`
	Public         *rateLimitTierYAML `yaml:"public"`
	Agent          *rateLimitTierYAML `yaml:"agent"`
	API            *rateLimitTierYAML `yaml:"api"`
}

type rateLimitTierYAML struct {
	PerMinute *int `yaml:"per_minute"`
	Burst     *int `yaml:"burst"`
}

type oidcYAML struct {
	Enabled               *bool             `yaml:"enabled"`
	DisplayName           string            `yaml:"display_name"`
	IssuerURL             string            `yaml:"issuer_url"`
	ClientID              string            `yaml:"client_id"`
	ClientSecret          string            `yaml:"client_secret"`
	Scopes                *[]string         `yaml:"scopes"`
	AllowedDomains        *[]string         `yaml:"allowed_domains"`
	EmailVerifiedRequired *bool             `yaml:"email_verified_required"`
	GroupClaim            string            `yaml:"group_claim"`
	GroupRoleMap          map[string]string `yaml:"group_role_map"`
	DefaultRole           string            `yaml:"default_role"`
	AutoProvision         *bool             `yaml:"auto_provision"`
	DisablePasswordLogin  *bool             `yaml:"disable_password_login"`
	AllowInsecureHTTP     *bool             `yaml:"allow_insecure_http"`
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
		ListenAddr:              ":8080",
		BaseURL:                 "http://localhost:8080",
		DBPath:                  "./vulnfrog.db",
		EnableOSV:               true,
		AdvisoryRefreshInterval: 30 * time.Minute,
		EPSSSpikeThreshold:      0.20,
		LogStore: LogStoreConfig{
			Driver:        "parquet",
			RetentionDays: 30,
		},
		RateLimit: RateLimitConfig{
			Enabled:    true,
			MaxBuckets: 16384,
			Auth:       RateLimitTierConfig{PerMinute: 20, Burst: 10},
			Pairing:    RateLimitTierConfig{PerMinute: 30, Burst: 15},
			Public:     RateLimitTierConfig{PerMinute: 120, Burst: 40},
			Agent:      RateLimitTierConfig{PerMinute: 300, Burst: 60},
			API:        RateLimitTierConfig{PerMinute: 240, Burst: 80},
		},
		OIDC: OIDCConfig{
			DisplayName:           "SSO",
			Scopes:                []string{"openid", "email", "profile"},
			EmailVerifiedRequired: true,
			AutoProvision:         true,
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
			Server      *hubYAML           `yaml:"server"`
			LegacyHub   *yaml.Node         `yaml:"hub"`
			Declarative *DeclarativeConfig `yaml:"declarative"`
		}
		if err := yaml.Unmarshal(raw, &wrapper); err != nil {
			return cfg, err
		}
		if wrapper.LegacyHub != nil && wrapper.Server == nil {
			return cfg, errors.New("config uses removed top-level 'hub:' section; rename it to 'server:'")
		}
		if wrapper.Server != nil {
			if err := mergeHubYAML(&cfg, *wrapper.Server); err != nil {
				return cfg, err
			}
			if declarativeEmpty(cfg.Declarative) && wrapper.Declarative != nil {
				cfg.Declarative = *wrapper.Declarative
			}
		} else {
			var direct hubYAML
			if err := yaml.Unmarshal(raw, &direct); err != nil {
				return cfg, err
			}
			if err := mergeHubYAML(&cfg, direct); err != nil {
				return cfg, err
			}
		}
	}
	expandHubConfig(&cfg)
	if err := applyHubEnv(&cfg); err != nil {
		return cfg, err
	}
	if cfg.AdvisoryRefreshInterval < 0 {
		return cfg, fmt.Errorf("server: advisory_refresh_interval must be >= 0, got %s", cfg.AdvisoryRefreshInterval)
	}
	if math.IsNaN(cfg.EPSSSpikeThreshold) || math.IsInf(cfg.EPSSSpikeThreshold, 0) || cfg.EPSSSpikeThreshold <= 0 || cfg.EPSSSpikeThreshold > 1 {
		return cfg, fmt.Errorf("server: epss_spike_threshold must be > 0 and <= 1, got %v", cfg.EPSSSpikeThreshold)
	}
	if err := ValidateOIDCConfig(&cfg.OIDC); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func parseAdvisoryRefreshInterval(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	if d < 0 {
		return 0, fmt.Errorf("must be >= 0, got %q", raw)
	}
	return d, nil
}

func mergeHubYAML(dst *HubConfig, src hubYAML) error {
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
	if src.AdvisoryRefreshInterval != nil {
		interval, err := parseAdvisoryRefreshInterval(ExpandEnvVars(*src.AdvisoryRefreshInterval))
		if err != nil {
			return fmt.Errorf("server: advisory_refresh_interval: %w", err)
		}
		dst.AdvisoryRefreshInterval = interval
	}
	if src.EPSSSpikeThreshold != nil {
		dst.EPSSSpikeThreshold = *src.EPSSSpikeThreshold
	}
	if src.LogStore != nil {
		mergeLogStore(dst, *src.LogStore)
	}
	if src.RateLimit != nil {
		mergeRateLimit(dst, *src.RateLimit)
	}
	if src.OIDC != nil {
		mergeOIDC(&dst.OIDC, *src.OIDC)
	}
	if !declarativeEmpty(src.Declarative) {
		dst.Declarative = src.Declarative
	}
	return nil
}

func mergeOIDC(dst *OIDCConfig, src oidcYAML) {
	if src.Enabled != nil {
		dst.Enabled = *src.Enabled
	}
	if src.DisplayName != "" {
		dst.DisplayName = src.DisplayName
	}
	if src.IssuerURL != "" {
		dst.IssuerURL = src.IssuerURL
	}
	if src.ClientID != "" {
		dst.ClientID = src.ClientID
	}
	if src.ClientSecret != "" {
		dst.ClientSecret = src.ClientSecret
	}
	if src.Scopes != nil {
		dst.Scopes = append([]string(nil), (*src.Scopes)...)
	}
	if src.AllowedDomains != nil {
		dst.AllowedDomains = append([]string(nil), (*src.AllowedDomains)...)
	}
	if src.EmailVerifiedRequired != nil {
		dst.EmailVerifiedRequired = *src.EmailVerifiedRequired
	}
	if src.GroupClaim != "" {
		dst.GroupClaim = src.GroupClaim
	}
	if src.GroupRoleMap != nil {
		dst.GroupRoleMap = make(map[string]string, len(src.GroupRoleMap))
		for k, v := range src.GroupRoleMap {
			dst.GroupRoleMap[k] = v
		}
	}
	if src.DefaultRole != "" {
		dst.DefaultRole = src.DefaultRole
	}
	if src.AutoProvision != nil {
		dst.AutoProvision = *src.AutoProvision
	}
	if src.DisablePasswordLogin != nil {
		dst.DisablePasswordLogin = *src.DisablePasswordLogin
	}
	if src.AllowInsecureHTTP != nil {
		dst.AllowInsecureHTTP = *src.AllowInsecureHTTP
	}
}

func mergeRateLimit(dst *HubConfig, src rateLimitYAML) {
	if src.Enabled != nil {
		dst.RateLimit.Enabled = *src.Enabled
	}
	if src.TrustedProxies != nil {
		dst.RateLimit.TrustedProxies = append([]string(nil), (*src.TrustedProxies)...)
	}
	if src.MaxBuckets != nil {
		dst.RateLimit.MaxBuckets = *src.MaxBuckets
	}
	if src.Auth != nil {
		mergeRateLimitTier(&dst.RateLimit.Auth, *src.Auth)
	}
	if src.Pairing != nil {
		mergeRateLimitTier(&dst.RateLimit.Pairing, *src.Pairing)
	}
	if src.Public != nil {
		mergeRateLimitTier(&dst.RateLimit.Public, *src.Public)
	}
	if src.Agent != nil {
		mergeRateLimitTier(&dst.RateLimit.Agent, *src.Agent)
	}
	if src.API != nil {
		mergeRateLimitTier(&dst.RateLimit.API, *src.API)
	}
}

func mergeRateLimitTier(dst *RateLimitTierConfig, src rateLimitTierYAML) {
	if src.PerMinute != nil {
		dst.PerMinute = *src.PerMinute
	}
	if src.Burst != nil {
		dst.Burst = *src.Burst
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

	for i := range cfg.RateLimit.TrustedProxies {
		cfg.RateLimit.TrustedProxies[i] = ExpandEnvVars(cfg.RateLimit.TrustedProxies[i])
	}

	cfg.OIDC.DisplayName = ExpandEnvVars(cfg.OIDC.DisplayName)
	cfg.OIDC.IssuerURL = ExpandEnvVars(cfg.OIDC.IssuerURL)
	cfg.OIDC.ClientID = ExpandEnvVars(cfg.OIDC.ClientID)
	cfg.OIDC.ClientSecret = ExpandEnvVars(cfg.OIDC.ClientSecret)
	cfg.OIDC.GroupClaim = ExpandEnvVars(cfg.OIDC.GroupClaim)
	cfg.OIDC.DefaultRole = ExpandEnvVars(cfg.OIDC.DefaultRole)
	for i := range cfg.OIDC.Scopes {
		cfg.OIDC.Scopes[i] = ExpandEnvVars(cfg.OIDC.Scopes[i])
	}
	for i := range cfg.OIDC.AllowedDomains {
		cfg.OIDC.AllowedDomains[i] = ExpandEnvVars(cfg.OIDC.AllowedDomains[i])
	}
	for group, role := range cfg.OIDC.GroupRoleMap {
		cfg.OIDC.GroupRoleMap[group] = ExpandEnvVars(role)
	}

	expandDeclarative(&cfg.Declarative)
}

func applyHubEnv(cfg *HubConfig) error {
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
	if v := os.Getenv("VULNFROG_ADVISORY_REFRESH_INTERVAL"); v != "" {
		interval, err := parseAdvisoryRefreshInterval(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_ADVISORY_REFRESH_INTERVAL: %w", err)
		}
		cfg.AdvisoryRefreshInterval = interval
	}
	if v := os.Getenv("VULNFROG_EPSS_SPIKE_THRESHOLD"); v != "" {
		threshold, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return fmt.Errorf("VULNFROG_EPSS_SPIKE_THRESHOLD: invalid float %q", v)
		}
		if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold <= 0 || threshold > 1 {
			return fmt.Errorf("VULNFROG_EPSS_SPIKE_THRESHOLD: must be > 0 and <= 1, got %q", v)
		}
		cfg.EPSSSpikeThreshold = threshold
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
	if v := os.Getenv("VULNFROG_RATE_LIMIT_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.RateLimit.Enabled = b
		}
	}
	if v := os.Getenv("VULNFROG_RATE_LIMIT_TRUSTED_PROXIES"); v != "" {
		cfg.RateLimit.TrustedProxies = splitCommaList(v)
	}
	if v := os.Getenv("VULNFROG_RATE_LIMIT_MAX_BUCKETS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.RateLimit.MaxBuckets = n
		}
	}
	applyRateLimitTierEnv(&cfg.RateLimit.Auth, "AUTH")
	applyRateLimitTierEnv(&cfg.RateLimit.Pairing, "PAIRING")
	applyRateLimitTierEnv(&cfg.RateLimit.Public, "PUBLIC")
	applyRateLimitTierEnv(&cfg.RateLimit.Agent, "AGENT")
	applyRateLimitTierEnv(&cfg.RateLimit.API, "API")
	applyOIDCEnv(&cfg.OIDC)
	return nil
}

func applyOIDCEnv(cfg *OIDCConfig) {
	if v := os.Getenv("VULNFROG_OIDC_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Enabled = b
		}
	}
	if v := os.Getenv("VULNFROG_OIDC_DISPLAY_NAME"); v != "" {
		cfg.DisplayName = v
	}
	if v := os.Getenv("VULNFROG_OIDC_ISSUER_URL"); v != "" {
		cfg.IssuerURL = v
	}
	if v := os.Getenv("VULNFROG_OIDC_CLIENT_ID"); v != "" {
		cfg.ClientID = v
	}
	if v := os.Getenv("VULNFROG_OIDC_CLIENT_SECRET"); v != "" {
		cfg.ClientSecret = v
	}
	if v := os.Getenv("VULNFROG_OIDC_SCOPES"); v != "" {
		cfg.Scopes = splitCommaList(v)
	}
	if v := os.Getenv("VULNFROG_OIDC_ALLOWED_DOMAINS"); v != "" {
		cfg.AllowedDomains = splitCommaList(v)
	}
	if v := os.Getenv("VULNFROG_OIDC_EMAIL_VERIFIED_REQUIRED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.EmailVerifiedRequired = b
		}
	}
	if v := os.Getenv("VULNFROG_OIDC_GROUP_CLAIM"); v != "" {
		cfg.GroupClaim = v
	}
	if v := os.Getenv("VULNFROG_OIDC_GROUP_ROLE_MAP"); v != "" {
		if m, ok := parseGroupRoleMap(v); ok {
			cfg.GroupRoleMap = m
		}
	}
	if v := os.Getenv("VULNFROG_OIDC_DEFAULT_ROLE"); v != "" {
		cfg.DefaultRole = v
	}
	if v := os.Getenv("VULNFROG_OIDC_AUTO_PROVISION"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.AutoProvision = b
		}
	}
	if v := os.Getenv("VULNFROG_OIDC_DISABLE_PASSWORD_LOGIN"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.DisablePasswordLogin = b
		}
	}
	if v := os.Getenv("VULNFROG_OIDC_ALLOW_INSECURE_HTTP"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.AllowInsecureHTTP = b
		}
	}
}

func parseGroupRoleMap(raw string) (map[string]string, bool) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") {
		var out map[string]string
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, false
		}
		return out, true
	}
	out := make(map[string]string)
	for _, pair := range splitCommaList(trimmed) {
		group, role, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		group = strings.TrimSpace(group)
		role = strings.TrimSpace(role)
		if group != "" && role != "" {
			out[group] = role
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func applyRateLimitTierEnv(tier *RateLimitTierConfig, prefix string) {
	if v := os.Getenv("VULNFROG_RATE_LIMIT_" + prefix + "_PER_MINUTE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			tier.PerMinute = n
		}
	}
	if v := os.Getenv("VULNFROG_RATE_LIMIT_" + prefix + "_BURST"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			tier.Burst = n
		}
	}
}

func splitCommaList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

var oidcRoles = map[string]struct{}{
	"admin":    {},
	"operator": {},
	"member":   {},
	"viewer":   {},
}

func ValidateOIDCConfig(cfg *OIDCConfig) error {
	cfg.DisplayName = strings.TrimSpace(cfg.DisplayName)
	if cfg.DisplayName == "" {
		cfg.DisplayName = "SSO"
	}
	cfg.IssuerURL = strings.TrimSpace(cfg.IssuerURL)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.GroupClaim = strings.TrimSpace(cfg.GroupClaim)
	cfg.DefaultRole = strings.ToLower(strings.TrimSpace(cfg.DefaultRole))

	var domains []string
	for _, domain := range cfg.AllowedDomains {
		domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "@"))
		if domain == "" {
			continue
		}
		if strings.ContainsAny(domain, " \t\r\n/:@*") || strings.HasPrefix(domain, ".") {
			return fmt.Errorf("oidc: invalid allowed_domains entry %q", domain)
		}
		domains = append(domains, domain)
	}
	cfg.AllowedDomains = domains

	scopes := make([]string, 0, len(cfg.Scopes))
	for _, scope := range cfg.Scopes {
		if scope = strings.TrimSpace(scope); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	defaultScopes := len(scopes) == 0
	if defaultScopes {
		scopes = []string{"openid", "email", "profile"}
	}
	if strings.EqualFold(cfg.GroupClaim, "groups") && (defaultScopes || isDefaultOIDCScopes(scopes)) && !containsFold(scopes, "groups") {
		scopes = append(scopes, "groups")
	}
	if cfg.Enabled && !containsFold(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	cfg.Scopes = scopes

	if cfg.DefaultRole != "" {
		if _, ok := oidcRoles[cfg.DefaultRole]; !ok {
			return fmt.Errorf("oidc: invalid default_role %q", cfg.DefaultRole)
		}
	}

	if cfg.GroupRoleMap != nil {
		normalized := make(map[string]string, len(cfg.GroupRoleMap))
		for group, role := range cfg.GroupRoleMap {
			group = strings.TrimSpace(group)
			role = strings.ToLower(strings.TrimSpace(role))
			if group == "" {
				return errors.New("oidc: group_role_map contains an empty group name")
			}
			if _, ok := oidcRoles[role]; !ok {
				return fmt.Errorf("oidc: invalid role %q for group %q in group_role_map", role, group)
			}
			normalized[group] = role
		}
		cfg.GroupRoleMap = normalized
	}

	if cfg.DisablePasswordLogin && !cfg.Enabled {
		return errors.New("oidc: disable_password_login requires oidc.enabled")
	}

	if !cfg.Enabled {
		return nil
	}

	if cfg.IssuerURL == "" {
		return errors.New("oidc: issuer_url is required when oidc.enabled")
	}
	issuer, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(cfg.IssuerURL)
	if err != nil {
		return fmt.Errorf("oidc: invalid issuer_url: %w", err)
	}
	if strings.EqualFold(issuer.Scheme, "http") && !cfg.AllowInsecureHTTP && !netutil.IsLoopbackHost(issuer.Hostname()) {
		return errors.New("oidc: issuer_url must use https unless the host is loopback or oidc.allow_insecure_http is set")
	}
	if cfg.ClientID == "" {
		return errors.New("oidc: client_id is required when oidc.enabled")
	}
	return nil
}

func isDefaultOIDCScopes(scopes []string) bool {
	if len(scopes) != 3 {
		return false
	}
	for i, want := range []string{"openid", "email", "profile"} {
		if !strings.EqualFold(scopes[i], want) {
			return false
		}
	}
	return true
}

func containsFold(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}
