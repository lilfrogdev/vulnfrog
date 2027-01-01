package config

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"gopkg.in/yaml.v3"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultLogMaxBytes    int64 = 512 << 10
	MinLogMaxBytes              = int64(4 << 10)
	MaxLogMaxBytes              = int64(1 << 20)
	DefaultLogMaxEvents         = 200
	MinLogMaxEvents             = 1
	MaxLogMaxEvents             = 500
	ManagedAgentStateDir        = "/var/lib/vulnfrog-agent"
	ManagedAgentTokenPath       = "/var/lib/vulnfrog-agent/agent.token"
)

var DefaultAgentTLSPaths = []string{"/etc/letsencrypt/live/*/fullchain.pem", "/etc/ssl/certs/vulnfrog-*.pem"}

type AgentConfig struct {
	ServerURL               string            `yaml:"server_url"`
	AgentToken              string            `yaml:"agent_token"`
	EnrollmentToken         string            `yaml:"enrollment_token"`
	Interval                time.Duration     `yaml:"interval"`
	InventoryInterval       time.Duration     `yaml:"inventory_interval"`
	Heartbeat               time.Duration     `yaml:"heartbeat"`
	TLSPaths                []string          `yaml:"tls_paths"`
	TLSEndpoints            []string          `yaml:"tls_endpoints"`
	TLSMinVersion           string            `yaml:"tls_min_version"`
	DockerSocket            string            `yaml:"docker_socket"`
	Tags                    map[string]string `yaml:"tags"`
	InsecureSkipTLS         bool              `yaml:"insecure_skip_tls"`
	FIMPaths                []string          `yaml:"fim_paths"`
	CanaryPaths             []string          `yaml:"canary_paths"`
	LogsEnabled             bool              `yaml:"logs_enabled"`
	LogsInterval            time.Duration     `yaml:"logs_interval"`
	LogCursorFile           string            `yaml:"log_cursor_file"`
	AuthLogPaths            []string          `yaml:"auth_log_paths"`
	AuditLogPaths           []string          `yaml:"audit_log_paths"`
	FirewallLogPaths        []string          `yaml:"firewall_log_paths"`
	JournaldFallback        bool              `yaml:"journald_fallback"`
	LogMaxBytes             int64             `yaml:"log_max_bytes"`
	LogMaxEvents            int               `yaml:"log_max_events"`
	UseDefaultTLSPaths      bool              `yaml:"use_default_tls_paths"`
	EBPFEnabled             bool              `yaml:"ebpf_enabled"`
	EBPFExtendedProbes      bool              `yaml:"ebpf_extended_probes"`
	RuntimeInterval         time.Duration     `yaml:"runtime_interval"`
	RetainProcessArgs       bool              `yaml:"retain_process_args"`
	ProcessExeInspection    bool              `yaml:"process_exe_inspection"`
	ContainerPreloadCheck   bool              `yaml:"container_preload_check"`
	PodmanSocket            string            `yaml:"podman_socket"`
	NodePosture             bool              `yaml:"node_posture"`
	NodeName                string            `yaml:"node_name"`
	HostRoot                string            `yaml:"host_root"`
	AutoUpgrade             bool              `yaml:"auto_upgrade"`
	AutoUpgradeWave         string            `yaml:"auto_upgrade_wave"`
	UpgradePubKey           string            `yaml:"upgrade_pubkey"`
	tlsPathsExplicit        bool
	UpgradePubKeyConfigured bool `yaml:"-"`
}

func (c *AgentConfig) HasExplicitTLSPaths() bool { return c.tlsPathsExplicit }
func (c *AgentConfig) SetExplicitTLSPaths(paths []string) {
	c.tlsPathsExplicit = len(paths) > 0
	c.TLSPaths = slices.Clone(paths)
	c.applyTLSPaths()
}
func (c *AgentConfig) SetUseDefaultTLSPaths(use bool) { c.UseDefaultTLSPaths = use; c.applyTLSPaths() }
func (c *AgentConfig) applyTLSPaths() {
	if c.tlsPathsExplicit {
		return
	}
	if c.UseDefaultTLSPaths {
		c.TLSPaths = slices.Clone(DefaultAgentTLSPaths)
	} else {
		c.TLSPaths = nil
	}
}

type agentLogsYAML struct {
	Enabled          *bool          `yaml:"enabled"`
	Interval         *time.Duration `yaml:"interval"`
	CursorFile       *string        `yaml:"cursor_file"`
	AuthPaths        *[]string      `yaml:"auth_paths"`
	AuditPaths       *[]string      `yaml:"audit_paths"`
	FirewallPaths    *[]string      `yaml:"firewall_paths"`
	JournaldFallback *bool          `yaml:"journald_fallback"`
	MaxBytes         *int64         `yaml:"max_bytes"`
	MaxEvents        *int           `yaml:"max_events"`
}
type agentRuntimeYAML struct {
	Enabled        *bool          `yaml:"enabled"`
	Interval       *time.Duration `yaml:"interval"`
	CanaryPaths    []string       `yaml:"canary_paths"`
	ExtendedProbes *bool          `yaml:"extended_probes"`
}

func DefaultAgentConfig() AgentConfig {
	return AgentConfig{
		ServerURL: "http://127.0.0.1:8080", Interval: 5 * time.Minute, InventoryInterval: 60 * time.Minute, Heartbeat: 60 * time.Second,
		TLSPaths: slices.Clone(DefaultAgentTLSPaths), TLSMinVersion: netutil.DefaultTLSMinVersion, DockerSocket: "/var/run/docker.sock",
		Tags: map[string]string{}, LogsEnabled: false, LogsInterval: 60 * time.Second, JournaldFallback: true,
		LogMaxBytes: DefaultLogMaxBytes, LogMaxEvents: DefaultLogMaxEvents, UseDefaultTLSPaths: true, EBPFEnabled: true, RuntimeInterval: 30 * time.Second,
		AutoUpgradeWave: "standard",
	}
}
func ParseAgentConfigBytes(raw []byte) (AgentConfig, error) { return loadAgentConfigYAML(raw) }

// InspectRemoteAgentUpgradePolicy extracts local upgrade trust policy without workstation env expansion.
func InspectRemoteAgentUpgradePolicy(raw []byte) (autoUpgrade bool, upgradePubKey string, pubKeyConfigured bool, err error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false, "", false, nil
	}
	_, node, err := loadAgentYAMLDoc(raw)
	if err != nil {
		return false, "", false, err
	}
	var doc struct {
		AutoUpgrade bool `yaml:"auto_upgrade"`
	}
	if err := node.Decode(&doc); err != nil {
		return false, "", false, err
	}
	autoUpgrade = doc.AutoUpgrade
	waveNode, err := findInheritedMapEntry(node, "auto_upgrade_wave")
	if err != nil {
		return false, "", false, err
	}
	if waveNode != nil {
		rawWave, _, err := decodeYAMLNodeString(*waveNode)
		if err != nil {
			return false, "", false, fmt.Errorf("agent: auto_upgrade_wave: %w", err)
		}
		if hasEnvVarRef(rawWave) {
			return false, "", false, errors.New("agent: remote auto_upgrade_wave uses environment variable expansion; resolve on target host or pass --upgrade-wave explicitly")
		}
		if strings.TrimSpace(rawWave) != "" {
			if _, err := ValidateAutoUpgradeWave(rawWave); err != nil {
				return false, "", false, fmt.Errorf("agent: %w", err)
			}
		}
	}
	pubNode, err := findInheritedMapEntry(node, "upgrade_pubkey")
	if err != nil {
		return false, "", false, err
	}
	if pubNode != nil {
		rawPub, _, err := decodeYAMLNodeString(*pubNode)
		if err != nil {
			return false, "", true, fmt.Errorf("agent: upgrade_pubkey: %w", err)
		}
		pubKeyConfigured = true
		if hasEnvVarRef(rawPub) {
			return false, "", true, errors.New("agent: remote upgrade_pubkey uses environment variable expansion; resolve on target host or pass --upgrade-pubkey explicitly")
		}
		validated, err := ValidateUpgradePubKey(rawPub)
		if err != nil {
			return false, "", true, fmt.Errorf("agent: %w", err)
		}
		upgradePubKey = validated
	}
	return autoUpgrade, upgradePubKey, pubKeyConfigured, nil
}

func hasEnvVarRef(s string) bool {
	for i := 0; i < len(s); {
		if s[i] != '$' {
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			i += 2
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' && expandEnvVarEnd(s, i+2) > 0 {
			return true
		}
		i++
	}
	return false
}
func finalizeAgentConfig(cfg *AgentConfig) error {
	cfg.applyTLSPaths()
	normalized, err := netutil.NormalizeTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return fmt.Errorf("agent: tls_min_version: %w", err)
	}
	cfg.TLSMinVersion = normalized
	return validateAgentConfig(cfg)
}
func LoadAgentConfigFromBytesWithEnv(raw []byte) (AgentConfig, error) {
	cfg, err := parseAgentConfigYAML(raw)
	if err != nil {
		return cfg, err
	}
	if err := applyAgentEnv(&cfg); err != nil {
		return cfg, err
	}
	return cfg, finalizeAgentConfig(&cfg)
}
func LoadAgentConfig(path string) (AgentConfig, error) {
	if path == "" {
		cfg := DefaultAgentConfig()
		if err := applyAgentEnv(&cfg); err != nil {
			return cfg, err
		}
		return cfg, finalizeAgentConfig(&cfg)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return DefaultAgentConfig(), err
	}
	return LoadAgentConfigFromBytesWithEnv(raw)
}
func loadAgentConfigYAML(raw []byte) (AgentConfig, error) {
	cfg, err := parseAgentConfigYAML(raw)
	if err != nil {
		return cfg, err
	}
	return cfg, finalizeAgentConfig(&cfg)
}
func parseAgentConfigYAML(raw []byte) (AgentConfig, error) {
	cfg := DefaultAgentConfig()
	if len(bytes.TrimSpace(raw)) == 0 {
		return cfg, nil
	}
	_, node, err := loadAgentYAMLDoc(raw)
	if err != nil {
		return cfg, err
	}
	doc := struct {
		AgentConfig  `yaml:",inline"`
		Logs         *agentLogsYAML    `yaml:"logs"`
		Runtime      *agentRuntimeYAML `yaml:"runtime"`
		LegacyHubURL string            `yaml:"hub_url"`
	}{AgentConfig: cfg}
	if err := node.Decode(&doc); err != nil {
		return cfg, err
	}
	var tlsDoc struct {
		TLSMinVersion yaml.Node `yaml:"tls_min_version"`
	}
	if err := node.Decode(&tlsDoc); err != nil {
		return cfg, err
	}
	if strings.TrimSpace(doc.LegacyHubURL) != "" {
		return cfg, errors.New("agent config uses removed 'hub_url' key; rename it to 'server_url'")
	}
	cfg = doc.AgentConfig
	if len(cfg.TLSPaths) > 0 {
		tlsNode, err := findInheritedMapEntry(node, "tls_paths")
		if err != nil {
			return cfg, err
		}
		if tlsNode != nil {
			cfg.SetExplicitTLSPaths(cfg.TLSPaths)
		}
	}
	for _, p := range []*[]string{&cfg.FIMPaths, &cfg.TLSEndpoints, &cfg.CanaryPaths} {
		if len(*p) == 0 {
			*p = nil
		}
	}
	def := DefaultAgentConfig()
	for _, d := range []struct{ got, def *time.Duration }{
		{&cfg.Interval, &def.Interval}, {&cfg.InventoryInterval, &def.InventoryInterval}, {&cfg.Heartbeat, &def.Heartbeat},
		{&cfg.LogsInterval, &def.LogsInterval}, {&cfg.RuntimeInterval, &def.RuntimeInterval},
	} {
		if *d.got <= 0 {
			*d.got = *d.def
		}
	}
	pubNode, err := findInheritedMapEntry(node, "upgrade_pubkey")
	if err != nil {
		return cfg, err
	}
	if pubNode != nil {
		rawPub, _, err := decodeYAMLNodeString(*pubNode)
		if err != nil {
			return cfg, fmt.Errorf("agent: upgrade_pubkey: %w", err)
		}
		cfg.UpgradePubKeyConfigured = true
		cfg.UpgradePubKey = rawPub
	}
	// yaml.v3 leaves a preinitialized bool unchanged on explicit null.
	if ebpf, err := findInheritedMapEntry(node, "ebpf_enabled"); err != nil {
		return cfg, err
	} else if ebpf != nil && ebpf.ShortTag() == "!!null" {
		cfg.EBPFEnabled = false
	}
	mergeAgentYAML(&cfg, doc.Logs, doc.Runtime)
	expandAgentConfig(&cfg)
	rawValue, present, err := decodeYAMLNodeString(tlsDoc.TLSMinVersion)
	if err != nil {
		return cfg, fmt.Errorf("agent: tls_min_version: %w", err)
	}
	if present {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(ExpandEnvVars(rawValue))
		if err != nil {
			return cfg, fmt.Errorf("agent: tls_min_version: %w", err)
		}
		cfg.TLSMinVersion = normalized
	}
	return cfg, nil
}

// ExpandEnvVars expands ${VAR} and ${VAR:-default}; $$ stays a literal $.
func ExpandEnvVars(s string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' {
			b.WriteByte(s[i])
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			b.WriteByte('$')
			i += 2
			continue
		}
		if i+1 >= len(s) || s[i+1] != '{' {
			b.WriteByte('$')
			i++
			continue
		}
		end := expandEnvVarEnd(s, i+2)
		if end < 0 {
			b.WriteByte('$')
			i++
			continue
		}
		name, fallback, hasFallback := strings.Cut(s[i+2:end], ":-")
		value, ok := os.LookupEnv(name)
		if !ok || (hasFallback && value == "") {
			value = ""
			if hasFallback {
				value = ExpandEnvVars(fallback)
			}
		}
		b.WriteString(value)
		i = end + 1
	}
	return b.String()
}
func expandEnvVarEnd(s string, start int) int {
	depth := 1
	for i := start; i < len(s); i++ {
		if s[i] == '{' {
			depth++
		} else if s[i] == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
func expandAgentConfig(cfg *AgentConfig) {
	for _, p := range []*string{&cfg.ServerURL, &cfg.AgentToken, &cfg.EnrollmentToken, &cfg.TLSMinVersion, &cfg.DockerSocket, &cfg.PodmanSocket, &cfg.NodeName, &cfg.HostRoot, &cfg.LogCursorFile, &cfg.AutoUpgradeWave, &cfg.UpgradePubKey} {
		*p = ExpandEnvVars(*p)
	}
	for _, list := range []*[]string{&cfg.TLSPaths, &cfg.TLSEndpoints, &cfg.FIMPaths, &cfg.CanaryPaths, &cfg.AuthLogPaths, &cfg.AuditLogPaths, &cfg.FirewallLogPaths} {
		for i := range *list {
			(*list)[i] = ExpandEnvVars((*list)[i])
		}
	}
	if len(cfg.Tags) > 0 {
		tags := make(map[string]string, len(cfg.Tags))
		for k, v := range cfg.Tags {
			tags[ExpandEnvVars(k)] = ExpandEnvVars(v)
		}
		cfg.Tags = tags
	}
}
func setAgentPtr[T any](dst *T, src *T) {
	if src != nil {
		*dst = *src
	}
}
func mergeAgentYAML(dst *AgentConfig, logs *agentLogsYAML, rt *agentRuntimeYAML) {
	if logs != nil {
		setAgentPtr(&dst.LogsEnabled, logs.Enabled)
		setPositiveDuration(&dst.LogsInterval, logs.Interval)
		if logs.CursorFile != nil && *logs.CursorFile != "" {
			dst.LogCursorFile = *logs.CursorFile
		}
		for _, l := range []struct{ dst, src *[]string }{{&dst.AuthLogPaths, logs.AuthPaths}, {&dst.AuditLogPaths, logs.AuditPaths}, {&dst.FirewallLogPaths, logs.FirewallPaths}} {
			if l.src != nil {
				*l.dst = slices.Clone(*l.src)
			}
		}
		setAgentPtr(&dst.JournaldFallback, logs.JournaldFallback)
		setAgentPtr(&dst.LogMaxBytes, logs.MaxBytes)
		setAgentPtr(&dst.LogMaxEvents, logs.MaxEvents)
	}
	if rt != nil {
		setAgentPtr(&dst.EBPFEnabled, rt.Enabled)
		setAgentPtr(&dst.EBPFExtendedProbes, rt.ExtendedProbes)
		setPositiveDuration(&dst.RuntimeInterval, rt.Interval)
		if len(rt.CanaryPaths) > 0 {
			dst.CanaryPaths = rt.CanaryPaths
		}
	}
}
func setPositiveDuration(dst *time.Duration, src *time.Duration) {
	if src != nil && *src > 0 {
		*dst = *src
	}
}
func validateAgentConfig(cfg *AgentConfig) error {
	for _, f := range []struct {
		label string
		dst   *[]string
		globs bool
	}{
		{"auth_log_paths", &cfg.AuthLogPaths, false}, {"audit_log_paths", &cfg.AuditLogPaths, false}, {"firewall_log_paths", &cfg.FirewallLogPaths, false},
		{"fim_paths", &cfg.FIMPaths, true}, {"tls_paths", &cfg.TLSPaths, true},
	} {
		cleaned, err := posixList(f.label, *f.dst, f.globs)
		if err != nil {
			return err
		}
		*f.dst = cleaned
	}
	if len(cfg.CanaryPaths) > 0 {
		cleaned, err := ebpf.ValidateCanaryPaths(cfg.CanaryPaths)
		if err != nil {
			return err
		}
		cfg.CanaryPaths = cleaned
	}
	if len(cfg.TLSEndpoints) > 0 {
		cleaned, err := dedupStrings(cfg.TLSEndpoints, ValidateTLSEndpoint)
		if err != nil {
			return err
		}
		cfg.TLSEndpoints = cleaned
	}
	for _, f := range []struct {
		label string
		dst   *string
	}{
		{"log_cursor_file", &cfg.LogCursorFile}, {"docker_socket", &cfg.DockerSocket}, {"podman_socket", &cfg.PodmanSocket},
	} {
		if *f.dst != "" {
			cleaned, err := ValidateAbsolutePOSIXPath(f.label, *f.dst, false)
			if err != nil {
				return err
			}
			*f.dst = cleaned
		}
	}
	if cfg.LogMaxBytes < MinLogMaxBytes || cfg.LogMaxBytes > MaxLogMaxBytes {
		return fmt.Errorf("agent: log_max_bytes %d out of range [%d, %d]", cfg.LogMaxBytes, MinLogMaxBytes, MaxLogMaxBytes)
	}
	if cfg.LogMaxEvents < MinLogMaxEvents || cfg.LogMaxEvents > MaxLogMaxEvents {
		return fmt.Errorf("agent: log_max_events %d out of range [%d, %d]", cfg.LogMaxEvents, MinLogMaxEvents, MaxLogMaxEvents)
	}
	if strings.TrimSpace(cfg.AutoUpgradeWave) == "" {
		cfg.AutoUpgradeWave = "standard"
	}
	wave, err := ValidateAutoUpgradeWave(cfg.AutoUpgradeWave)
	if err != nil {
		return err
	}
	cfg.AutoUpgradeWave = wave
	if cfg.UpgradePubKeyConfigured || strings.TrimSpace(cfg.UpgradePubKey) != "" {
		cleaned, err := ValidateUpgradePubKey(cfg.UpgradePubKey)
		if err != nil {
			return err
		}
		cfg.UpgradePubKey = cleaned
		cfg.UpgradePubKeyConfigured = true
	}
	return nil
}

func ValidateAutoUpgradeWave(raw string) (string, error) {
	wave := strings.ToLower(strings.TrimSpace(raw))
	switch wave {
	case "canary", "standard", "late":
		return wave, nil
	}
	return "", fmt.Errorf("invalid auto_upgrade_wave %q: must be one of canary, standard, late", strings.TrimSpace(raw))
}

func ValidateUpgradePubKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("agent: upgrade_pubkey is configured but empty")
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		if _, err := keymaterial.ParsePublicKeyPEM([]byte(trimmed), "upgrade_pubkey", releaseverify.MaxReleasePubKeyBytes); err != nil {
			return "", err
		}
		return trimmed, nil
	}
	cleaned, err := ValidateAbsolutePOSIXPath("upgrade_pubkey", trimmed, false)
	if err != nil {
		return "", err
	}
	if releaseverify.IsUnsafeTrustPath(cleaned) {
		return "", fmt.Errorf("invalid upgrade_pubkey %q: path is in an untrusted location", cleaned)
	}
	return cleaned, nil
}

var agentEnvVars = []struct{ env, field, kind string }{
	{"VULNFROG_SERVER_URL", "ServerURL", "str"}, {"VULNFROG_AGENT_TOKEN", "AgentToken", "str"}, {"VULNFROG_ENROLLMENT_TOKEN", "EnrollmentToken", "str"}, {"VULNFROG_ENROLL_TOKEN", "EnrollmentToken", "str"},
	{"VULNFROG_DOCKER_SOCKET", "DockerSocket", "str"}, {"VULNFROG_LOG_CURSOR_FILE", "LogCursorFile", "str"}, {"VULNFROG_PODMAN_SOCKET", "PodmanSocket", "str"}, {"VULNFROG_NODE_NAME", "NodeName", "str"}, {"VULNFROG_HOST_ROOT", "HostRoot", "str"},
	{"VULNFROG_INTERVAL", "Interval", "dur"}, {"VULNFROG_INVENTORY_INTERVAL", "InventoryInterval", "dur"}, {"VULNFROG_HEARTBEAT", "Heartbeat", "dur"}, {"VULNFROG_LOGS_INTERVAL", "LogsInterval", "dur"}, {"VULNFROG_RUNTIME_INTERVAL", "RuntimeInterval", "dur"},
	{"VULNFROG_TLS_ENDPOINTS", "TLSEndpoints", "list"}, {"VULNFROG_FIM_PATHS", "FIMPaths", "list"}, {"VULNFROG_CANARY_PATHS", "CanaryPaths", "list"}, {"VULNFROG_AUTH_LOG_PATHS", "AuthLogPaths", "list"}, {"VULNFROG_AUDIT_LOG_PATHS", "AuditLogPaths", "list"}, {"VULNFROG_FIREWALL_LOG_PATHS", "FirewallLogPaths", "list"},
	{"VULNFROG_INSECURE_SKIP_TLS", "InsecureSkipTLS", "bool"}, {"VULNFROG_ENABLE_LOGS", "LogsEnabled", "bool"}, {"VULNFROG_ENABLE_EBPF", "EBPFEnabled", "boolStrict"}, {"VULNFROG_NODE_POSTURE", "NodePosture", "bool"},
	{"VULNFROG_PROCESS_EXE_INSPECTION", "ProcessExeInspection", "boolStrict"}, {"VULNFROG_CONTAINER_PRELOAD_CHECK", "ContainerPreloadCheck", "boolStrict"},
	{"VULNFROG_USE_DEFAULT_TLS_PATHS", "UseDefaultTLSPaths", "boolStrict"}, {"VULNFROG_JOURNALD_FALLBACK", "JournaldFallback", "boolStrict"}, {"VULNFROG_LOG_MAX_BYTES", "LogMaxBytes", "logBytes"}, {"VULNFROG_LOG_MAX_EVENTS", "LogMaxEvents", "logEvents"},
	{"VULNFROG_RETAIN_PROCESS_ARGS", "RetainProcessArgs", "boolLoose"}, {"VULNFROG_TLS_PATHS", "", "tlsPaths"}, {"VULNFROG_AGENT_TLS_MIN_VERSION", "TLSMinVersion", "tlsMin"},
}

func applyAgentEnv(cfg *AgentConfig) error {
	rv := reflect.ValueOf(cfg).Elem()
	for _, e := range agentEnvVars {
		raw, ok := os.LookupEnv(e.env)
		if !ok || (raw == "" && e.kind != "tlsMin") {
			continue
		}
		if e.kind == "tlsPaths" {
			cfg.SetExplicitTLSPaths(splitCSV(raw))
			continue
		}
		f := rv.FieldByName(e.field)
		switch e.kind {
		case "str":
			f.SetString(raw)
		case "dur":
			if d, err := time.ParseDuration(raw); err == nil && d > 0 {
				f.SetInt(int64(d))
			}
		case "list":
			f.Set(reflect.ValueOf(splitCSV(raw)))
		case "bool":
			if b, err := strconv.ParseBool(raw); err == nil {
				f.SetBool(b)
			}
		case "boolLoose":
			if b, err := parseAgentEnvBool(e.env, raw); err == nil {
				f.SetBool(b)
			}
		case "boolStrict":
			b, err := parseAgentEnvBool(e.env, raw)
			if err != nil {
				return err
			}
			f.SetBool(b)
		case "logBytes":
			n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil || n < MinLogMaxBytes || n > MaxLogMaxBytes {
				return fmt.Errorf("VULNFROG_LOG_MAX_BYTES: %q out of range [%d, %d]", raw, MinLogMaxBytes, MaxLogMaxBytes)
			}
			f.SetInt(n)
		case "logEvents":
			n, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || n < MinLogMaxEvents || n > MaxLogMaxEvents {
				return fmt.Errorf("VULNFROG_LOG_MAX_EVENTS: %q out of range [%d, %d]", raw, MinLogMaxEvents, MaxLogMaxEvents)
			}
			f.SetInt(int64(n))
		case "tlsMin":
			normalized, _, err := netutil.ParseExplicitTLSMinVersion(raw)
			if err != nil {
				return fmt.Errorf("VULNFROG_AGENT_TLS_MIN_VERSION: %w", err)
			}
			f.SetString(normalized)
		}
	}
	for _, name := range []string{"VULNFROG_TAGS", "VULNFROG_AGENT_TAGS"} {
		if v := os.Getenv(name); v != "" {
			mergeAgentTags(cfg, parseAgentTags(v))
		}
	}
	if raw, ok := os.LookupEnv("VULNFROG_AUTO_UPGRADE"); ok && raw != "" {
		enabled, err := parseAgentEnvBool("VULNFROG_AUTO_UPGRADE", raw)
		if err != nil {
			return err
		}
		if enabled {
			return errors.New("VULNFROG_AUTO_UPGRADE cannot enable auto_upgrade via environment; set auto_upgrade: true in agent.yaml")
		}
		cfg.AutoUpgrade = false
	}
	if raw, ok := os.LookupEnv("VULNFROG_AUTO_UPGRADE_WAVE"); ok && raw != "" {
		cfg.AutoUpgradeWave = raw
	}
	if raw, ok := os.LookupEnv("VULNFROG_RELEASE_PUBKEY"); ok {
		cfg.UpgradePubKeyConfigured = true
		cfg.UpgradePubKey = raw
	}
	return nil
}
func parseAgentEnvBool(name, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true, nil
	case "0", "false", "no":
		return false, nil
	}
	return false, fmt.Errorf("%s: invalid boolean %q", name, raw)
}
func parseAgentTags(s string) map[string]string {
	tags := map[string]string{}
	for _, entry := range strings.Split(s, ",") {
		key, value, _ := strings.Cut(strings.TrimSpace(entry), "=")
		if key = strings.TrimSpace(key); key != "" {
			tags[key] = strings.TrimSpace(value)
		}
	}
	return tags
}
func mergeAgentTags(cfg *AgentConfig, tags map[string]string) {
	if len(tags) == 0 {
		return
	}
	if cfg.Tags == nil {
		cfg.Tags = map[string]string{}
	}
	maps.Copy(cfg.Tags, tags)
}
func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
