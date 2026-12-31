package config

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"gopkg.in/yaml.v3"
)

type LogStoreConfig struct {
	Driver        string                `yaml:"driver"`
	Dir           string                `yaml:"dir"`
	RetentionDays int                   `yaml:"retention_days"`
	S3Endpoint    string                `yaml:"s3_endpoint"`
	S3Region      string                `yaml:"s3_region"`
	S3Bucket      string                `yaml:"s3_bucket"`
	S3Prefix      string                `yaml:"s3_prefix"`
	S3AccessKey   string                `yaml:"s3_access_key"`
	S3SecretKey   string                `yaml:"s3_secret_key"`
	Parquet       ParquetLogStoreConfig `yaml:"parquet"`
	S3            S3LogStoreConfig      `yaml:"s3"`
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

type TLSConfig struct {
	Mode               string   `yaml:"mode"`
	Domains            []string `yaml:"domains"`
	Email              string   `yaml:"email"`
	CacheDir           string   `yaml:"cache_dir"`
	HTTPListenAddr     string   `yaml:"http_listen_addr"`
	DirectoryURL       string   `yaml:"directory_url"`
	CertFile           string   `yaml:"cert_file"`
	KeyFile            string   `yaml:"key_file"`
	MinVersion         string   `yaml:"min_version"`
	OutboundMinVersion string   `yaml:"outbound_min_version"`
}

func (c *TLSConfig) MinVersionUint16() (uint16, error) {
	return netutil.ParseTLSMinVersion(c.MinVersion)
}

func (c *TLSConfig) OutboundMinVersionUint16() (uint16, error) {
	return netutil.ParseTLSMinVersion(c.OutboundMinVersion)
}

type PluginsConfig struct {
	Dir            string                `yaml:"dir"`
	PubKeyFile     string                `yaml:"pubkey_file"`
	DefaultTimeout time.Duration         `yaml:"default_timeout"`
	Allow          []AllowedPluginConfig `yaml:"allow"`
}

type AllowedPluginConfig struct {
	Name       string   `yaml:"name"`
	Version    string   `yaml:"version,omitempty"`
	SHA256     string   `yaml:"sha256"`
	AllowedEnv []string `yaml:"allowed_env,omitempty"`
	Perm       string   `yaml:"perm,omitempty"`
	AnyPerms   []string `yaml:"any_perms,omitempty"`
	AllPerms   []string `yaml:"all_perms,omitempty"`
}

type DatabaseConfig struct {
	Driver          string        `yaml:"driver"`
	URL             string        `yaml:"url"`
	MaxOpenConns    int           `yaml:"max_open_conns"`
	MaxIdleConns    int           `yaml:"max_idle_conns"`
	ConnMaxLifetime time.Duration `yaml:"conn_max_lifetime"`
	SSLMode         string        `yaml:"sslmode"`
	AllowInsecure   bool          `yaml:"allow_insecure"`
}

type HubConfig struct {
	ListenAddr                    string         `yaml:"listen_addr"`
	MetricsListenAddr             string         `yaml:"metrics_listen"`
	BaseURL                       string         `yaml:"base_url"`
	PublicURL                     string         `yaml:"public_url"`
	DBPath                        string         `yaml:"db_path"`
	Database                      DatabaseConfig `yaml:"database"`
	SessionSecret                 string         `yaml:"session_secret"`
	AdminEmail                    string         `yaml:"admin_email"`
	AdminPassword                 string         `yaml:"admin_password"`
	CookieSecure                  bool           `yaml:"cookie_secure"`
	EnableOSV                     bool           `yaml:"enable_osv"`
	AgentDownloadURL              string         `yaml:"agent_download_url"`
	AgentBinaryDir                string         `yaml:"agent_binary_dir"`
	OfflineBundlePath             string         `yaml:"offline_bundle_path"`
	OfflineBundlePubKeyPath       string         `yaml:"offline_bundle_pubkey"`
	OfflineBundlePubKeyConfigured bool           `yaml:"-"`
	ProofSigningKeyFile           string         `yaml:"proof_signing_key_file"`
	ProofSigningKeyFileConfigured bool           `yaml:"-"`
	AirgapMode                    bool           `yaml:"airgap_mode"`
	AllowHTTPBootstrap            bool           `yaml:"allow_http_bootstrap"`
	OfflineBundleMaxAge           time.Duration  `yaml:"offline_bundle_max_age"`
	// AdvisoryRefreshInterval is the background advisory refresh cadence; 0 disables the loop.
	AdvisoryRefreshInterval time.Duration     `yaml:"advisory_refresh_interval"`
	EPSSSpikeThreshold      float64           `yaml:"epss_spike_threshold"`
	AutoCloseVerifiedCases  bool              `yaml:"auto_close_verified_cases"`
	StaleSnapshotThreshold  time.Duration     `yaml:"stale_snapshot_threshold"`
	OfflineCheckInterval    time.Duration     `yaml:"offline_check_interval"`
	Analysis                AnalysisConfig    `yaml:"analysis"`
	Delivery                DeliveryConfig    `yaml:"delivery"`
	Retention               RetentionConfig   `yaml:"retention"`
	LogStore                LogStoreConfig    `yaml:"log_store"`
	Declarative             DeclarativeConfig `yaml:"declarative"`
	RateLimit               RateLimitConfig   `yaml:"rate_limit"`
	OIDC                    OIDCConfig        `yaml:"oidc"`
	TLS                     TLSConfig         `yaml:"tls"`
	Plugins                 PluginsConfig     `yaml:"plugins"`
}

type hubYAML struct {
	ListenAddr              string        `yaml:"listen_addr"`
	MetricsListenAddr       string        `yaml:"metrics_listen"`
	BaseURL                 string        `yaml:"base_url"`
	PublicURL               string        `yaml:"public_url"`
	DBPath                  string        `yaml:"db_path"`
	Database                *databaseYAML `yaml:"database"`
	SessionSecret           string        `yaml:"session_secret"`
	AdminEmail              string        `yaml:"admin_email"`
	AdminPassword           string        `yaml:"admin_password"`
	LegacyDemo              *bool         `yaml:"demo"`
	CookieSecure            *bool         `yaml:"cookie_secure"`
	EnableOSV               *bool         `yaml:"enable_osv"`
	AgentDownloadURL        string        `yaml:"agent_download_url"`
	AgentBinaryDir          string        `yaml:"agent_binary_dir"`
	OfflineBundlePath       string        `yaml:"offline_bundle_path"`
	OfflineBundlePubKeyPath yaml.Node     `yaml:"offline_bundle_pubkey"`
	BundlePubKeyPath        yaml.Node     `yaml:"bundle_pubkey"`
	ProofSigningKeyFile     yaml.Node     `yaml:"proof_signing_key_file"`
	AirgapMode              *bool         `yaml:"airgap_mode"`
	AllowHTTPBootstrap      *bool         `yaml:"allow_http_bootstrap"`
	OfflineBundleMaxAge     yaml.Node     `yaml:"offline_bundle_max_age"`
	AdvisoryRefreshInterval *string       `yaml:"advisory_refresh_interval"`
	EPSSSpikeThreshold      *float64      `yaml:"epss_spike_threshold"`
	hubOperationsYAML       `yaml:",inline"`
	LogStore                *logStoreYAML     `yaml:"log_store"`
	Declarative             DeclarativeConfig `yaml:"declarative"`
	RateLimit               *rateLimitYAML    `yaml:"rate_limit"`
	OIDC                    *oidcYAML         `yaml:"oidc"`
	TLS                     *tlsYAML          `yaml:"tls"`
	Plugins                 *pluginsYAML      `yaml:"plugins"`
}

type pluginsYAML struct {
	Dir              string                `yaml:"dir"`
	PubKeyFile       string                `yaml:"pubkey_file"`
	DefaultTimeout   *string               `yaml:"default_timeout"`
	AllowUnsignedDev *bool                 `yaml:"allow_unsigned_dev"`
	Allow            []AllowedPluginConfig `yaml:"allow"`
}

type databaseYAML struct {
	Driver          string    `yaml:"driver"`
	URL             string    `yaml:"url"`
	MaxOpenConns    yaml.Node `yaml:"max_open_conns"`
	MaxIdleConns    yaml.Node `yaml:"max_idle_conns"`
	ConnMaxLifetime yaml.Node `yaml:"conn_max_lifetime"`
	SSLMode         string    `yaml:"sslmode"`
	AllowInsecure   *bool     `yaml:"allow_insecure"`
}

func decodeYAMLNodeString(node yaml.Node) (string, bool, error) {
	if node.Kind == 0 {
		return "", false, nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = *node.Alias
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		return "", true, nil
	}
	var v string
	if err := node.Decode(&v); err != nil {
		return "", true, err
	}
	return v, true, nil
}

type tlsYAML struct {
	Mode               string    `yaml:"mode"`
	Domains            *[]string `yaml:"domains"`
	Email              string    `yaml:"email"`
	CacheDir           string    `yaml:"cache_dir"`
	HTTPListenAddr     string    `yaml:"http_listen_addr"`
	DirectoryURL       string    `yaml:"directory_url"`
	CertFile           string    `yaml:"cert_file"`
	KeyFile            string    `yaml:"key_file"`
	MinVersion         yaml.Node `yaml:"min_version"`
	OutboundMinVersion yaml.Node `yaml:"outbound_min_version"`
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
	Driver        string              `yaml:"driver"`
	Dir           string              `yaml:"dir"`
	RetentionDays yaml.Node           `yaml:"retention_days"`
	S3Endpoint    string              `yaml:"s3_endpoint"`
	S3Region      string              `yaml:"s3_region"`
	S3Bucket      string              `yaml:"s3_bucket"`
	S3Prefix      string              `yaml:"s3_prefix"`
	S3AccessKey   string              `yaml:"s3_access_key"`
	S3SecretKey   string              `yaml:"s3_secret_key"`
	Parquet       parquetLogStoreYAML `yaml:"parquet"`
	S3            s3LogStoreYAML      `yaml:"s3"`
}

func DefaultHubConfig() HubConfig {
	return HubConfig{
		ListenAddr:              ":8080",
		BaseURL:                 "http://localhost:8080",
		DBPath:                  "./vulnfrog.db",
		Database:                DatabaseConfig{Driver: "sqlite"},
		EnableOSV:               true,
		AdvisoryRefreshInterval: 30 * time.Minute,
		EPSSSpikeThreshold:      0.20,
		StaleSnapshotThreshold:  time.Hour,
		OfflineCheckInterval:    30 * time.Second,
		Analysis: AnalysisConfig{
			Workers:    4,
			MaxPending: 128,
		},
		Delivery: DeliveryConfig{
			Workers:      4,
			PollInterval: 5 * time.Second,
		},
		Retention: RetentionConfig{
			PruneInterval:          24 * time.Hour,
			SnapshotPruneBudgetMiB: 16,
		},
		LogStore: LogStoreConfig{
			Driver:        "parquet",
			RetentionDays: 30,
			Parquet: ParquetLogStoreConfig{
				CompactMinFiles:     16,
				AutoCompactMinFiles: 32,
				CompactBatchMiB:     16,
			},
			S3: S3LogStoreConfig{
				Timeout:           60 * time.Second,
				ReconcileInterval: 30 * time.Second,
				UploadConcurrency: 4,
				UploadsPerPass:    32,
				PassBudget:        5 * time.Second,
			},
		},
		TLS: TLSConfig{
			Mode:               "off",
			HTTPListenAddr:     ":80",
			MinVersion:         netutil.DefaultTLSMinVersion,
			OutboundMinVersion: netutil.DefaultTLSMinVersion,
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

func DefaultACMECacheDir(dbPath string) string {
	dir := filepath.Dir(strings.TrimSpace(dbPath))
	if strings.TrimSpace(dbPath) == "" {
		dir = "."
	}
	return filepath.Join(dir, "acme-certs")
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
	if err := cfg.ValidateOperations(); err != nil {
		return cfg, err
	}
	if err := ValidateTLSConfig(&cfg.TLS); err != nil {
		return cfg, err
	}
	if err := ValidateDatabaseConfig(&cfg.Database); err != nil {
		return cfg, err
	}
	if cfg.PublicURL != "" {
		normalized, err := ValidateBaseURL(cfg.PublicURL)
		if err != nil {
			return cfg, fmt.Errorf("server: invalid public_url: %w", err)
		}
		cfg.PublicURL = normalized
	}
	if cfg.BaseURL != "" {
		if normalized, err := ValidateBaseURL(cfg.BaseURL); err == nil {
			cfg.BaseURL = normalized
		}
	}
	if _, err := netutil.ParseTrustedProxies(cfg.RateLimit.TrustedProxies); err != nil {
		return cfg, fmt.Errorf("server: invalid rate_limit.trusted_proxies: %w", err)
	}
	if cfg.AdvisoryRefreshInterval < 0 {
		return cfg, fmt.Errorf("server: advisory_refresh_interval must be >= 0, got %s", cfg.AdvisoryRefreshInterval)
	}
	if cfg.OfflineBundleMaxAge < 0 {
		return cfg, fmt.Errorf("server: offline_bundle_max_age must be >= 0, got %s", cfg.OfflineBundleMaxAge)
	}
	if math.IsNaN(cfg.EPSSSpikeThreshold) || math.IsInf(cfg.EPSSSpikeThreshold, 0) || cfg.EPSSSpikeThreshold <= 0 || cfg.EPSSSpikeThreshold > 1 {
		return cfg, fmt.Errorf("server: epss_spike_threshold must be > 0 and <= 1, got %v", cfg.EPSSSpikeThreshold)
	}
	if err := ValidateOIDCConfig(&cfg.OIDC); err != nil {
		return cfg, err
	}
	if err := ValidatePluginsConfig(&cfg.Plugins); err != nil {
		return cfg, err
	}
	if err := cfg.ValidateMetricsListenAddr(); err != nil {
		return cfg, fmt.Errorf("server: metrics_listen: %w", err)
	}
	return cfg, nil
}

func (c HubConfig) EffectiveBaseURL() string {
	if u := strings.TrimSpace(c.PublicURL); u != "" {
		return u
	}
	return strings.TrimSpace(c.BaseURL)
}

func ValidateBaseURL(raw string) (string, error) {
	return netutil.ValidateBaseURL(raw)
}

// ValidateBaseURLs validates and normalizes public_url and base_url after CLI overrides.
func (c *HubConfig) ValidateBaseURLs() error {
	if c.PublicURL != "" {
		normalized, err := ValidateBaseURL(c.PublicURL)
		if err != nil {
			return fmt.Errorf("server: invalid public_url: %w", err)
		}
		c.PublicURL = normalized
	}
	if c.BaseURL != "" {
		normalized, err := ValidateBaseURL(c.BaseURL)
		if err != nil {
			return fmt.Errorf("server: invalid base_url: %w", err)
		}
		c.BaseURL = normalized
	}
	return nil
}

func (c *HubConfig) ValidateMetricsListenAddr() error {
	addr := strings.TrimSpace(c.MetricsListenAddr)
	if addr == "" {
		return nil
	}
	return netutil.ValidateLoopbackAddr(addr)
}

// ValidateOfflineBundlePubKey rejects a configured pubkey that resolved empty after CLI/env/YAML merge.
func (c *HubConfig) ValidateOfflineBundlePubKey() error {
	if c.OfflineBundlePubKeyConfigured && strings.TrimSpace(c.OfflineBundlePubKeyPath) == "" {
		return errors.New("server: offline_bundle_pubkey is configured but resolved to an empty path")
	}
	return nil
}

func (c *HubConfig) ValidateProofSigningKeyFile() error {
	if c.ProofSigningKeyFileConfigured && strings.TrimSpace(c.ProofSigningKeyFile) == "" {
		return errors.New("server: proof_signing_key_file is configured but resolved to an empty path")
	}
	return nil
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

func ParseOfflineBundleMaxAge(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "0" {
		return 0, nil
	}
	if raw == "" {
		return 0, fmt.Errorf("invalid duration %q", raw)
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
	if src.MetricsListenAddr != "" {
		dst.MetricsListenAddr = src.MetricsListenAddr
	}
	if src.BaseURL != "" {
		dst.BaseURL = src.BaseURL
	}
	if src.PublicURL != "" {
		dst.PublicURL = src.PublicURL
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
	if src.LegacyDemo != nil && *src.LegacyDemo {
		return errors.New("server.demo: demo mode was removed in v0.20.0; remove demo: true and configure an explicit listen_addr and session_secret")
	}
	if src.AgentDownloadURL != "" {
		dst.AgentDownloadURL = src.AgentDownloadURL
	}
	if src.AgentBinaryDir != "" {
		dst.AgentBinaryDir = src.AgentBinaryDir
	}
	if src.OfflineBundlePath != "" {
		dst.OfflineBundlePath = src.OfflineBundlePath
	}
	offlinePub, offlinePubPresent, err := decodeYAMLNodeString(src.OfflineBundlePubKeyPath)
	if err != nil {
		return fmt.Errorf("server: offline_bundle_pubkey: %w", err)
	}
	aliasPub, aliasPubPresent, err := decodeYAMLNodeString(src.BundlePubKeyPath)
	if err != nil {
		return fmt.Errorf("server: bundle_pubkey: %w", err)
	}
	if offlinePubPresent && aliasPubPresent {
		if strings.TrimSpace(offlinePub) != strings.TrimSpace(aliasPub) {
			return errors.New("server: set either offline_bundle_pubkey or bundle_pubkey, not both")
		}
		dst.OfflineBundlePubKeyConfigured = true
		dst.OfflineBundlePubKeyPath = offlinePub
	} else if offlinePubPresent {
		dst.OfflineBundlePubKeyConfigured = true
		dst.OfflineBundlePubKeyPath = offlinePub
	} else if aliasPubPresent {
		dst.OfflineBundlePubKeyConfigured = true
		dst.OfflineBundlePubKeyPath = aliasPub
	}
	proofKeyFile, proofKeyFilePresent, err := decodeYAMLNodeString(src.ProofSigningKeyFile)
	if err != nil {
		return fmt.Errorf("server: proof_signing_key_file: %w", err)
	}
	if proofKeyFilePresent {
		dst.ProofSigningKeyFileConfigured = true
		dst.ProofSigningKeyFile = proofKeyFile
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
	if src.AllowHTTPBootstrap != nil {
		dst.AllowHTTPBootstrap = *src.AllowHTTPBootstrap
	}
	maxAge, maxAgePresent, err := decodeYAMLNodeString(src.OfflineBundleMaxAge)
	if err != nil {
		return fmt.Errorf("server: offline_bundle_max_age: %w", err)
	}
	if maxAgePresent {
		age, err := ParseOfflineBundleMaxAge(ExpandEnvVars(maxAge))
		if err != nil {
			return fmt.Errorf("server: offline_bundle_max_age: %w", err)
		}
		dst.OfflineBundleMaxAge = age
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
	if err := mergeOperationsYAML(dst, src.hubOperationsYAML); err != nil {
		return err
	}
	if src.LogStore != nil {
		if err := mergeLogStore(dst, *src.LogStore); err != nil {
			return err
		}
	}
	if src.RateLimit != nil {
		mergeRateLimit(dst, *src.RateLimit)
	}
	if src.OIDC != nil {
		mergeOIDC(&dst.OIDC, *src.OIDC)
	}
	if src.Database != nil {
		if err := mergeDatabase(&dst.Database, *src.Database); err != nil {
			return err
		}
	}
	if src.TLS != nil {
		if err := mergeTLS(&dst.TLS, *src.TLS); err != nil {
			return err
		}
	}
	if src.Plugins != nil {
		if err := mergePlugins(&dst.Plugins, *src.Plugins); err != nil {
			return err
		}
	}
	if !declarativeEmpty(src.Declarative) {
		dst.Declarative = src.Declarative
	}
	return nil
}

func mergeDatabase(dst *DatabaseConfig, src databaseYAML) error {
	if src.Driver != "" {
		dst.Driver = src.Driver
	}
	if src.URL != "" {
		dst.URL = src.URL
	}
	if src.SSLMode != "" {
		dst.SSLMode = src.SSLMode
	}
	if src.AllowInsecure != nil {
		dst.AllowInsecure = *src.AllowInsecure
	}
	return errors.Join(
		assignYAML(src.MaxOpenConns, "server: database.max_open_conns", &dst.MaxOpenConns, parseDatabaseNonNegativeInt),
		assignYAML(src.MaxIdleConns, "server: database.max_idle_conns", &dst.MaxIdleConns, parseDatabaseNonNegativeInt),
		assignYAML(src.ConnMaxLifetime, "server: database.conn_max_lifetime", &dst.ConnMaxLifetime, parseDatabaseDuration),
	)
}

func parseDatabaseNonNegativeInt(raw string) (int, error) {
	n, err := parseInt(strings.TrimSpace(raw))
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, fmt.Errorf("must be >= 0, got %d", n)
	}
	return n, nil
}

func parseDatabaseDuration(raw string) (time.Duration, error) {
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

func ValidateDatabaseConfig(cfg *DatabaseConfig) error {
	cfg.Driver = strings.ToLower(strings.TrimSpace(cfg.Driver))
	if cfg.Driver == "" {
		cfg.Driver = "sqlite"
	}
	switch cfg.Driver {
	case "sqlite", "postgres":
	default:
		return fmt.Errorf("server: database.driver must be sqlite or postgres, got %q", cfg.Driver)
	}
	cfg.URL = strings.TrimSpace(cfg.URL)
	cfg.SSLMode = strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	if cfg.MaxOpenConns < 0 {
		return fmt.Errorf("server: database.max_open_conns must be >= 0, got %d", cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns < 0 {
		return fmt.Errorf("server: database.max_idle_conns must be >= 0, got %d", cfg.MaxIdleConns)
	}
	if cfg.ConnMaxLifetime < 0 {
		return fmt.Errorf("server: database.conn_max_lifetime must be >= 0, got %s", cfg.ConnMaxLifetime)
	}
	if cfg.MaxOpenConns > 0 && cfg.MaxIdleConns > cfg.MaxOpenConns {
		return fmt.Errorf("server: database.max_idle_conns (%d) must not exceed max_open_conns (%d)", cfg.MaxIdleConns, cfg.MaxOpenConns)
	}
	if cfg.SSLMode != "" {
		switch cfg.SSLMode {
		case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
		default:
			return fmt.Errorf("server: database.sslmode must be one of disable, allow, prefer, require, verify-ca, verify-full, got %q", cfg.SSLMode)
		}
	}
	if cfg.Driver == "postgres" && cfg.URL == "" {
		return errors.New("server: database.url (or VULNFROG_DATABASE_URL) is required when database.driver is postgres")
	}
	return nil
}

func mergeTLS(dst *TLSConfig, src tlsYAML) error {
	if src.Mode != "" {
		dst.Mode = src.Mode
	}
	if src.Domains != nil {
		dst.Domains = append([]string(nil), (*src.Domains)...)
	}
	if src.Email != "" {
		dst.Email = src.Email
	}
	if src.CacheDir != "" {
		dst.CacheDir = src.CacheDir
	}
	if src.HTTPListenAddr != "" {
		dst.HTTPListenAddr = src.HTTPListenAddr
	}
	if src.DirectoryURL != "" {
		dst.DirectoryURL = src.DirectoryURL
	}
	if src.CertFile != "" {
		dst.CertFile = src.CertFile
	}
	if src.KeyFile != "" {
		dst.KeyFile = src.KeyFile
	}
	minVersion, minPresent, err := decodeYAMLNodeString(src.MinVersion)
	if err != nil {
		return fmt.Errorf("server: tls.min_version: %w", err)
	}
	if minPresent {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(ExpandEnvVars(minVersion))
		if err != nil {
			return fmt.Errorf("server: tls.min_version: %w", err)
		}
		dst.MinVersion = normalized
	}
	outboundMinVersion, outboundPresent, err := decodeYAMLNodeString(src.OutboundMinVersion)
	if err != nil {
		return fmt.Errorf("server: tls.outbound_min_version: %w", err)
	}
	if outboundPresent {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(ExpandEnvVars(outboundMinVersion))
		if err != nil {
			return fmt.Errorf("server: tls.outbound_min_version: %w", err)
		}
		dst.OutboundMinVersion = normalized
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

func mergeLogStore(dst *HubConfig, src logStoreYAML) error {
	if src.Driver != "" {
		dst.LogStore.Driver = src.Driver
	}
	if src.Dir != "" {
		dst.LogStore.Dir = src.Dir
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
	return errors.Join(
		assignYAML(src.RetentionDays, "server: log_store.retention_days", &dst.LogStore.RetentionDays, parseInt),
		mergeLogStoreTuningYAML(&dst.LogStore, src),
	)
}

func expandHubConfig(cfg *HubConfig) {
	cfg.ListenAddr = ExpandEnvVars(cfg.ListenAddr)
	cfg.MetricsListenAddr = ExpandEnvVars(cfg.MetricsListenAddr)
	cfg.BaseURL = ExpandEnvVars(cfg.BaseURL)
	cfg.PublicURL = ExpandEnvVars(cfg.PublicURL)
	cfg.DBPath = ExpandEnvVars(cfg.DBPath)
	cfg.Database.Driver = ExpandEnvVars(cfg.Database.Driver)
	cfg.Database.URL = ExpandEnvVars(cfg.Database.URL)
	cfg.Database.SSLMode = ExpandEnvVars(cfg.Database.SSLMode)
	cfg.SessionSecret = ExpandEnvVars(cfg.SessionSecret)
	cfg.AdminEmail = ExpandEnvVars(cfg.AdminEmail)
	cfg.AdminPassword = ExpandEnvVars(cfg.AdminPassword)
	cfg.AgentDownloadURL = ExpandEnvVars(cfg.AgentDownloadURL)
	cfg.AgentBinaryDir = ExpandEnvVars(cfg.AgentBinaryDir)
	cfg.OfflineBundlePath = ExpandEnvVars(cfg.OfflineBundlePath)
	cfg.OfflineBundlePubKeyPath = ExpandEnvVars(cfg.OfflineBundlePubKeyPath)
	cfg.ProofSigningKeyFile = ExpandEnvVars(cfg.ProofSigningKeyFile)

	cfg.TLS.Mode = ExpandEnvVars(cfg.TLS.Mode)
	cfg.TLS.Email = ExpandEnvVars(cfg.TLS.Email)
	cfg.TLS.CacheDir = ExpandEnvVars(cfg.TLS.CacheDir)
	cfg.TLS.HTTPListenAddr = ExpandEnvVars(cfg.TLS.HTTPListenAddr)
	cfg.TLS.DirectoryURL = ExpandEnvVars(cfg.TLS.DirectoryURL)
	cfg.TLS.CertFile = ExpandEnvVars(cfg.TLS.CertFile)
	cfg.TLS.KeyFile = ExpandEnvVars(cfg.TLS.KeyFile)
	cfg.TLS.MinVersion = ExpandEnvVars(cfg.TLS.MinVersion)
	cfg.TLS.OutboundMinVersion = ExpandEnvVars(cfg.TLS.OutboundMinVersion)
	for i := range cfg.TLS.Domains {
		cfg.TLS.Domains[i] = ExpandEnvVars(cfg.TLS.Domains[i])
	}

	cfg.LogStore.Driver = ExpandEnvVars(cfg.LogStore.Driver)
	cfg.LogStore.Dir = ExpandEnvVars(cfg.LogStore.Dir)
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
	cfg.Plugins.Dir = ExpandEnvVars(cfg.Plugins.Dir)
	cfg.Plugins.PubKeyFile = ExpandEnvVars(cfg.Plugins.PubKeyFile)
	for i := range cfg.Plugins.Allow {
		cfg.Plugins.Allow[i].Name = ExpandEnvVars(cfg.Plugins.Allow[i].Name)
		cfg.Plugins.Allow[i].Version = ExpandEnvVars(cfg.Plugins.Allow[i].Version)
		cfg.Plugins.Allow[i].SHA256 = ExpandEnvVars(cfg.Plugins.Allow[i].SHA256)
	}
}

func applyHubEnv(cfg *HubConfig) error {
	if v := os.Getenv("VULNFROG_LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("VULNFROG_METRICS_LISTEN"); v != "" {
		cfg.MetricsListenAddr = v
	}
	if v := os.Getenv("VULNFROG_BASE_URL"); v != "" {
		cfg.BaseURL = v
	}
	if v := os.Getenv("VULNFROG_PUBLIC_URL"); v != "" {
		cfg.PublicURL = v
	}
	if v := os.Getenv("VULNFROG_DB_PATH"); v != "" {
		cfg.DBPath = v
	}
	if v := os.Getenv("VULNFROG_DATABASE_DRIVER"); v != "" {
		cfg.Database.Driver = v
	}
	if v := os.Getenv("VULNFROG_DATABASE_URL"); v != "" {
		cfg.Database.URL = v
	}
	if v := os.Getenv("VULNFROG_DATABASE_MAX_OPEN_CONNS"); v != "" {
		n, err := parseDatabaseNonNegativeInt(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_DATABASE_MAX_OPEN_CONNS: %w", err)
		}
		cfg.Database.MaxOpenConns = n
	}
	if v := os.Getenv("VULNFROG_DATABASE_MAX_IDLE_CONNS"); v != "" {
		n, err := parseDatabaseNonNegativeInt(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_DATABASE_MAX_IDLE_CONNS: %w", err)
		}
		cfg.Database.MaxIdleConns = n
	}
	if v := os.Getenv("VULNFROG_DATABASE_CONN_MAX_LIFETIME"); v != "" {
		d, err := parseDatabaseDuration(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_DATABASE_CONN_MAX_LIFETIME: %w", err)
		}
		cfg.Database.ConnMaxLifetime = d
	}
	if v := os.Getenv("VULNFROG_DATABASE_SSLMODE"); v != "" {
		cfg.Database.SSLMode = v
	}
	if v := os.Getenv("VULNFROG_DATABASE_ALLOW_INSECURE"); v != "" {
		b, ok := parseEnvBool(v)
		if !ok {
			return fmt.Errorf("VULNFROG_DATABASE_ALLOW_INSECURE: invalid bool %q", v)
		}
		cfg.Database.AllowInsecure = b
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
	if v := strings.TrimSpace(os.Getenv("VULNFROG_DEMO")); v != "" {
		b, ok := parseEnvBool(v)
		if !ok || b {
			return errors.New("VULNFROG_DEMO: demo mode was removed in v0.20.0; unset VULNFROG_DEMO and configure an explicit listen address and VULNFROG_SESSION_SECRET")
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
	if v := os.Getenv("VULNFROG_AGENT_BINARY_DIR"); v != "" {
		cfg.AgentBinaryDir = v
	}
	if v := os.Getenv("VULNFROG_OFFLINE_BUNDLE"); v != "" {
		cfg.OfflineBundlePath = v
	}
	if v, ok := os.LookupEnv("VULNFROG_BUNDLE_PUBKEY"); ok {
		cfg.OfflineBundlePubKeyConfigured = true
		cfg.OfflineBundlePubKeyPath = v
	}
	if v, ok := os.LookupEnv("VULNFROG_PROOF_SIGNING_KEY_FILE"); ok {
		cfg.ProofSigningKeyFileConfigured = true
		cfg.ProofSigningKeyFile = v
	}
	if v := os.Getenv("VULNFROG_AIRGAP_MODE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.AirgapMode = b
		}
	}
	if v := os.Getenv("VULNFROG_ALLOW_HTTP_BOOTSTRAP"); v != "" {
		if b, ok := parseEnvBool(v); ok {
			cfg.AllowHTTPBootstrap = b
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
	if v := os.Getenv("VULNFROG_TLS_MODE"); v != "" {
		cfg.TLS.Mode = v
	}
	if v := os.Getenv("VULNFROG_TLS_DOMAINS"); v != "" {
		cfg.TLS.Domains = splitCommaList(v)
	}
	if v := os.Getenv("VULNFROG_TLS_EMAIL"); v != "" {
		cfg.TLS.Email = v
	}
	if v := os.Getenv("VULNFROG_TLS_CACHE_DIR"); v != "" {
		cfg.TLS.CacheDir = v
	}
	if v := os.Getenv("VULNFROG_TLS_HTTP_LISTEN_ADDR"); v != "" {
		cfg.TLS.HTTPListenAddr = v
	}
	if v := os.Getenv("VULNFROG_TLS_DIRECTORY_URL"); v != "" {
		cfg.TLS.DirectoryURL = v
	}
	if v := os.Getenv("VULNFROG_TLS_CERT_FILE"); v != "" {
		cfg.TLS.CertFile = v
	}
	if v := os.Getenv("VULNFROG_TLS_KEY_FILE"); v != "" {
		cfg.TLS.KeyFile = v
	}
	if v, ok := os.LookupEnv("VULNFROG_TLS_MIN_VERSION"); ok {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_TLS_MIN_VERSION: %w", err)
		}
		cfg.TLS.MinVersion = normalized
	}
	if v, ok := os.LookupEnv("VULNFROG_TLS_OUTBOUND_MIN_VERSION"); ok {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_TLS_OUTBOUND_MIN_VERSION: %w", err)
		}
		cfg.TLS.OutboundMinVersion = normalized
	}
	if v, ok := os.LookupEnv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE"); ok {
		age, err := ParseOfflineBundleMaxAge(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_OFFLINE_BUNDLE_MAX_AGE: %w", err)
		}
		cfg.OfflineBundleMaxAge = age
	}
	if err := applyOperationsEnv(cfg); err != nil {
		return err
	}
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

func parseEnvBool(raw string) (bool, bool) {
	raw = strings.TrimSpace(raw)
	switch strings.ToLower(raw) {
	case "1", "true", "yes":
		return true, true
	case "0", "false", "no":
		return false, true
	}
	if b, err := strconv.ParseBool(raw); err == nil {
		return b, true
	}
	return false, false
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

func ValidateTLSConfig(cfg *TLSConfig) error {
	minVersion, err := netutil.NormalizeTLSMinVersion(cfg.MinVersion)
	if err != nil {
		return fmt.Errorf("server: tls.min_version: %w", err)
	}
	cfg.MinVersion = minVersion
	outboundMinVersion, err := netutil.NormalizeTLSMinVersion(cfg.OutboundMinVersion)
	if err != nil {
		return fmt.Errorf("server: tls.outbound_min_version: %w", err)
	}
	cfg.OutboundMinVersion = outboundMinVersion

	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode == "" {
		cfg.Mode = "off"
	}
	switch cfg.Mode {
	case "off", "acme", "manual":
	default:
		return fmt.Errorf("server: tls.mode must be off, acme, or manual, got %q", cfg.Mode)
	}

	cfg.Email = strings.TrimSpace(cfg.Email)
	cfg.CacheDir = strings.TrimSpace(cfg.CacheDir)
	cfg.HTTPListenAddr = strings.TrimSpace(cfg.HTTPListenAddr)
	cfg.DirectoryURL = strings.TrimSpace(cfg.DirectoryURL)
	cfg.CertFile = strings.TrimSpace(cfg.CertFile)
	cfg.KeyFile = strings.TrimSpace(cfg.KeyFile)
	if cfg.HTTPListenAddr == "" {
		cfg.HTTPListenAddr = ":80"
	}

	if cfg.Mode == "off" {
		return nil
	}

	if cfg.Mode == "acme" {
		if len(cfg.Domains) == 0 {
			return errors.New("server: tls.domains is required when tls.mode is acme")
		}
		domains, err := normalizeACMEDomains(cfg.Domains)
		if err != nil {
			return err
		}
		cfg.Domains = domains

		if cfg.Email != "" {
			for _, r := range cfg.Email {
				if unicode.IsSpace(r) || unicode.IsControl(r) {
					return fmt.Errorf("server: tls.email contains whitespace or control characters: %q", cfg.Email)
				}
			}
			if !strings.Contains(cfg.Email, "@") {
				return fmt.Errorf("server: tls.email must be a valid address: %q", cfg.Email)
			}
		}

		_, port, err := net.SplitHostPort(cfg.HTTPListenAddr)
		if err != nil {
			return fmt.Errorf("server: tls.http_listen_addr must be a host:port, got %q", cfg.HTTPListenAddr)
		}
		portNum, err := strconv.Atoi(strings.TrimSpace(port))
		if err != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("server: tls.http_listen_addr port must be 1-65535, got %q", cfg.HTTPListenAddr)
		}

		if cfg.DirectoryURL != "" {
			parsed, err := url.Parse(cfg.DirectoryURL)
			if err != nil || parsed.Scheme == "" || parsed.Host == "" {
				return fmt.Errorf("server: tls.directory_url is invalid: %q", cfg.DirectoryURL)
			}
			switch strings.ToLower(parsed.Scheme) {
			case "https":
			case "http":
				if !netutil.IsLoopbackHost(parsed.Hostname()) {
					return fmt.Errorf("server: tls.directory_url must use https unless the host is loopback: %q", cfg.DirectoryURL)
				}
			default:
				return fmt.Errorf("server: tls.directory_url scheme %q is not supported", parsed.Scheme)
			}
		}
		return nil
	}

	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return errors.New("server: tls.cert_file and tls.key_file are required when tls.mode is manual")
	}
	return nil
}

func normalizeACMEDomains(domains []string) ([]string, error) {
	out := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		domain := strings.ToLower(strings.TrimSpace(raw))
		if domain == "" {
			return nil, errors.New("server: tls.domains contains an empty entry")
		}
		if err := validateACMEDomain(domain); err != nil {
			return nil, err
		}
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
	}
	return out, nil
}

func validateACMEDomain(domain string) error {
	if strings.Contains(domain, "*") {
		return fmt.Errorf("server: tls.domains: wildcard domain %q is not allowed", domain)
	}
	for _, r := range domain {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("server: tls.domains: domain %q contains whitespace or control characters", domain)
		}
	}
	if strings.ContainsAny(domain, "/:") {
		return fmt.Errorf("server: tls.domains: domain %q must not contain a port or path", domain)
	}
	if net.ParseIP(domain) != nil {
		return fmt.Errorf("server: tls.domains: IP literal %q is not allowed", domain)
	}
	if strings.EqualFold(domain, "localhost") || strings.HasSuffix(domain, ".localhost") {
		return fmt.Errorf("server: tls.domains: loopback host %q is not allowed", domain)
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return fmt.Errorf("server: tls.domains: domain %q must not start or end with a dot", domain)
	}
	if !strings.Contains(domain, ".") {
		return fmt.Errorf("server: tls.domains: domain %q must have at least two labels", domain)
	}
	if len(domain) > 253 {
		return fmt.Errorf("server: tls.domains: domain %q exceeds 253 characters", domain)
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" {
			return fmt.Errorf("server: tls.domains: domain %q contains an empty label", domain)
		}
		if len(label) > 63 {
			return fmt.Errorf("server: tls.domains: domain %q has a label longer than 63 characters", domain)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("server: tls.domains: domain %q has a label that starts or ends with a hyphen", domain)
		}
	}
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' {
			continue
		}
		return fmt.Errorf("server: tls.domains: domain %q contains invalid character %q", domain, c)
	}
	return nil
}

func mergePlugins(dst *PluginsConfig, src pluginsYAML) error {
	if src.AllowUnsignedDev != nil && *src.AllowUnsignedDev {
		return errors.New("server: plugins.allow_unsigned_dev is forbidden on Hub; unsigned plugins are strictly CLI-only")
	}
	if src.Dir != "" {
		dst.Dir = src.Dir
	}
	if src.PubKeyFile != "" {
		dst.PubKeyFile = src.PubKeyFile
	}
	if src.DefaultTimeout != nil {
		raw := strings.TrimSpace(ExpandEnvVars(*src.DefaultTimeout))
		if raw == "" {
			return errors.New("server: plugins.default_timeout must not be empty")
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("server: plugins.default_timeout: invalid duration %q", raw)
		}
		if d <= 0 {
			return fmt.Errorf("server: plugins.default_timeout must be > 0, got %s", d)
		}
		dst.DefaultTimeout = d
	}
	if src.Allow != nil {
		dst.Allow = make([]AllowedPluginConfig, len(src.Allow))
		for i, entry := range src.Allow {
			entry.AllowedEnv = append([]string(nil), entry.AllowedEnv...)
			entry.AnyPerms = append([]string(nil), entry.AnyPerms...)
			entry.AllPerms = append([]string(nil), entry.AllPerms...)
			dst.Allow[i] = entry
		}
	}
	return nil
}

func ValidatePluginsConfig(cfg *PluginsConfig) error {
	if cfg == nil {
		return nil
	}
	cfg.Dir = strings.TrimSpace(cfg.Dir)
	cfg.PubKeyFile = strings.TrimSpace(cfg.PubKeyFile)
	if cfg.DefaultTimeout < 0 {
		return fmt.Errorf("server: plugins.default_timeout must be >= 0, got %s", cfg.DefaultTimeout)
	}
	if cfg.Dir == "" && cfg.PubKeyFile == "" && len(cfg.Allow) == 0 {
		return nil
	}
	if cfg.Dir == "" && len(cfg.Allow) > 0 {
		cfg.Dir = "/usr/libexec/vulnfrog/plugins"
	}
	if cfg.Dir != "" {
		if err := validateSafeHubPluginPath("plugins.dir", cfg.Dir); err != nil {
			return err
		}
		cfg.Dir = path.Clean(cfg.Dir)
	}
	if len(cfg.Allow) > 0 && cfg.PubKeyFile == "" {
		return errors.New("server: plugins.pubkey_file is required when plugins.allow is configured")
	}
	if cfg.PubKeyFile != "" {
		if err := validateSafeHubPluginPath("plugins.pubkey_file", cfg.PubKeyFile); err != nil {
			return err
		}
		cfg.PubKeyFile = path.Clean(cfg.PubKeyFile)
	}
	seen := make(map[string]struct{}, len(cfg.Allow))
	for i := range cfg.Allow {
		entry := &cfg.Allow[i]
		entry.Name = strings.TrimSpace(entry.Name)
		entry.Version = strings.TrimSpace(entry.Version)
		entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
		entry.Perm = strings.TrimSpace(entry.Perm)
		if !validPluginConfigName(entry.Name) {
			return fmt.Errorf("server: plugins.allow[%d].name %q is invalid", i, entry.Name)
		}
		if _, dup := seen[entry.Name]; dup {
			return fmt.Errorf("server: plugins.allow contains duplicate plugin %q", entry.Name)
		}
		seen[entry.Name] = struct{}{}
		if entry.Version != "" {
			parsedVer, err := version.ParseSemver(entry.Version)
			if err != nil || parsedVer.ExactTag() != entry.Version {
				return fmt.Errorf("server: plugins.allow[%s].version %q must be canonical semver vX.Y.Z", entry.Name, entry.Version)
			}
		}
		if len(entry.SHA256) != 64 {
			return fmt.Errorf("server: plugins.allow[%s].sha256 must be a 64-character hex SHA-256 digest", entry.Name)
		}
		if _, err := hex.DecodeString(entry.SHA256); err != nil {
			return fmt.Errorf("server: plugins.allow[%s].sha256 is invalid hex", entry.Name)
		}
		if entry.Perm != "" && !models.ValidPermission(entry.Perm) {
			return fmt.Errorf("server: plugins.allow[%s].perm %q is invalid", entry.Name, entry.Perm)
		}
		for j, p := range entry.AnyPerms {
			trimmed := strings.TrimSpace(p)
			if !models.ValidPermission(trimmed) {
				return fmt.Errorf("server: plugins.allow[%s].any_perms contains invalid permission %q", entry.Name, p)
			}
			entry.AnyPerms[j] = trimmed
		}
		for j, p := range entry.AllPerms {
			trimmed := strings.TrimSpace(p)
			if !models.ValidPermission(trimmed) {
				return fmt.Errorf("server: plugins.allow[%s].all_perms contains invalid permission %q", entry.Name, p)
			}
			entry.AllPerms[j] = trimmed
		}
		for _, envName := range entry.AllowedEnv {
			if err := validatePluginConfigEnvName(envName); err != nil {
				return fmt.Errorf("server: plugins.allow[%s].allowed_env: %w", entry.Name, err)
			}
		}
	}
	return nil
}

func validateSafeHubPluginPath(field, raw string) error {
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("server: %s contains control characters", field)
	}
	if !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("server: %s must be an absolute path", field)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return fmt.Errorf("server: %s must not contain '..' segments", field)
		}
	}
	clean := path.Clean(raw)
	if clean == "/" || releaseverify.IsUnsafeTrustPath(clean) {
		return fmt.Errorf("server: %s %q is in an untrusted location", field, clean)
	}
	return nil
}

func validPluginConfigName(name string) bool {
	if len(name) == 0 || len(name) > 63 || name[0] < 'a' || name[0] > 'z' || name[len(name)-1] == '-' || strings.Contains(name, "--") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func validatePluginConfigEnvName(name string) error {
	if name == "" {
		return errors.New("env var name must not be empty")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if i == 0 {
			ok = (c >= 'A' && c <= 'Z') || c == '_'
		}
		if !ok {
			return fmt.Errorf("invalid env var name %q", name)
		}
	}
	for _, prefix := range []string{"VULNFROG_", "LD_", "DYLD_", "OIDC_", "SCIM_", "DATABASE_", "DB_", "SESSION_", "PROOF_"} {
		if strings.HasPrefix(name, prefix) {
			return fmt.Errorf("forbidden env var %q", name)
		}
	}
	switch name {
	case "GODEBUG", "GOFIPS140", "PATH", "HOME", "TMPDIR", "LANG", "TZ", "IFS", "BASH_ENV", "ENV":
		return fmt.Errorf("forbidden env var %q", name)
	}
	return nil
}
