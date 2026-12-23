package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"gopkg.in/yaml.v3"
)

type AgentConfig struct {
	ServerURL         string            `yaml:"server_url"`
	AgentToken        string            `yaml:"agent_token"`
	EnrollmentToken   string            `yaml:"enrollment_token"`
	Interval          time.Duration     `yaml:"interval"`
	InventoryInterval time.Duration     `yaml:"inventory_interval"`
	Heartbeat         time.Duration     `yaml:"heartbeat"`
	TLSPaths          []string          `yaml:"tls_paths"`
	TLSEndpoints      []string          `yaml:"tls_endpoints"`
	TLSMinVersion     string            `yaml:"tls_min_version"`
	DockerSocket      string            `yaml:"docker_socket"`
	Tags              map[string]string `yaml:"tags"`
	InsecureSkipTLS   bool              `yaml:"insecure_skip_tls"`
	FIMPaths          []string          `yaml:"fim_paths"`
	CanaryPaths       []string          `yaml:"canary_paths"`
	LogsEnabled       bool              `yaml:"logs_enabled"`
	LogsInterval      time.Duration     `yaml:"logs_interval"`
	LogCursorFile     string            `yaml:"log_cursor_file"`
	EBPFEnabled       bool              `yaml:"ebpf_enabled"`
	RuntimeInterval   time.Duration     `yaml:"runtime_interval"`
	RetainProcessArgs bool              `yaml:"retain_process_args"`
	PodmanSocket      string            `yaml:"podman_socket"`
	NodePosture       bool              `yaml:"node_posture"`
	NodeName          string            `yaml:"node_name"`
	HostRoot          string            `yaml:"host_root"`
}

type agentYAML struct {
	AgentConfig  `yaml:",inline"`
	LegacyHubURL string            `yaml:"hub_url"`
	Logs         *agentLogsYAML    `yaml:"logs"`
	Runtime      *agentRuntimeYAML `yaml:"runtime"`
}

type agentLogsYAML struct {
	Enabled    *bool          `yaml:"enabled"`
	Interval   *time.Duration `yaml:"interval"`
	CursorFile string         `yaml:"cursor_file"`
}

type agentRuntimeYAML struct {
	Enabled     *bool          `yaml:"enabled"`
	Interval    *time.Duration `yaml:"interval"`
	CanaryPaths []string       `yaml:"canary_paths"`
}

func DefaultAgentConfig() AgentConfig {
	return AgentConfig{
		ServerURL:         "http://127.0.0.1:8080",
		Interval:          5 * time.Minute,
		InventoryInterval: 60 * time.Minute,
		Heartbeat:         60 * time.Second,
		TLSPaths:          []string{"/etc/letsencrypt/live/*/fullchain.pem", "/etc/ssl/certs/vulnfrog-*.pem"},
		TLSMinVersion:     netutil.DefaultTLSMinVersion,
		DockerSocket:      "/var/run/docker.sock",
		Tags:              map[string]string{},
		LogsEnabled:       false,
		LogsInterval:      60 * time.Second,
		EBPFEnabled:       false,
		RuntimeInterval:   30 * time.Second,
	}
}

type agentTLSMinNodeYAML struct {
	TLSMinVersion yaml.Node `yaml:"tls_min_version"`
}

func LoadAgentConfig(path string) (AgentConfig, error) {
	cfg := DefaultAgentConfig()
	var explicitTLSMinVersion string
	var hasExplicitTLSMinVersion bool
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		var wrapper struct {
			Agent *agentYAML `yaml:"agent"`
		}
		if err := yaml.Unmarshal(raw, &wrapper); err != nil {
			return cfg, err
		}
		var minNode *yaml.Node
		if wrapper.Agent != nil {
			if strings.TrimSpace(wrapper.Agent.LegacyHubURL) != "" {
				return cfg, errors.New("agent config uses removed 'hub_url' key; rename it to 'server_url'")
			}
			mergeAgentYAML(&cfg, *wrapper.Agent)
			var minWrapper struct {
				Agent *agentTLSMinNodeYAML `yaml:"agent"`
			}
			if err := yaml.Unmarshal(raw, &minWrapper); err != nil {
				return cfg, err
			}
			if minWrapper.Agent != nil {
				minNode = &minWrapper.Agent.TLSMinVersion
			}
		} else {
			var direct agentYAML
			if err := yaml.Unmarshal(raw, &direct); err != nil {
				return cfg, err
			}
			if strings.TrimSpace(direct.LegacyHubURL) != "" {
				return cfg, errors.New("agent config uses removed 'hub_url' key; rename it to 'server_url'")
			}
			mergeAgentYAML(&cfg, direct)
			var minDirect agentTLSMinNodeYAML
			if err := yaml.Unmarshal(raw, &minDirect); err != nil {
				return cfg, err
			}
			minNode = &minDirect.TLSMinVersion
		}
		if minNode != nil {
			rawValue, present, err := decodeYAMLNodeString(*minNode)
			if err != nil {
				return cfg, fmt.Errorf("agent: tls_min_version: %w", err)
			}
			if present {
				normalized, _, err := netutil.ParseExplicitTLSMinVersion(ExpandEnvVars(rawValue))
				if err != nil {
					return cfg, fmt.Errorf("agent: tls_min_version: %w", err)
				}
				explicitTLSMinVersion = normalized
				hasExplicitTLSMinVersion = true
			}
		}
	}
	expandAgentConfig(&cfg)
	if hasExplicitTLSMinVersion {
		cfg.TLSMinVersion = explicitTLSMinVersion
	}
	if err := applyAgentEnv(&cfg); err != nil {
		return cfg, err
	}
	normalized, err := netutil.NormalizeTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return cfg, fmt.Errorf("agent: tls_min_version: %w", err)
	}
	cfg.TLSMinVersion = normalized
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
		expr := s[i+2 : end]
		name, fallback, hasFallback := strings.Cut(expr, ":-")
		value, ok := os.LookupEnv(name)
		if !ok || (hasFallback && value == "") {
			if hasFallback {
				value = ExpandEnvVars(fallback)
			} else {
				value = ""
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
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func expandAgentConfig(cfg *AgentConfig) {
	cfg.ServerURL = ExpandEnvVars(cfg.ServerURL)
	cfg.AgentToken = ExpandEnvVars(cfg.AgentToken)
	cfg.EnrollmentToken = ExpandEnvVars(cfg.EnrollmentToken)
	cfg.TLSMinVersion = ExpandEnvVars(cfg.TLSMinVersion)
	cfg.DockerSocket = ExpandEnvVars(cfg.DockerSocket)
	cfg.PodmanSocket = ExpandEnvVars(cfg.PodmanSocket)
	cfg.NodeName = ExpandEnvVars(cfg.NodeName)
	cfg.HostRoot = ExpandEnvVars(cfg.HostRoot)
	cfg.LogCursorFile = ExpandEnvVars(cfg.LogCursorFile)
	for i := range cfg.TLSPaths {
		cfg.TLSPaths[i] = ExpandEnvVars(cfg.TLSPaths[i])
	}
	for i := range cfg.TLSEndpoints {
		cfg.TLSEndpoints[i] = ExpandEnvVars(cfg.TLSEndpoints[i])
	}
	for i := range cfg.FIMPaths {
		cfg.FIMPaths[i] = ExpandEnvVars(cfg.FIMPaths[i])
	}
	for i := range cfg.CanaryPaths {
		cfg.CanaryPaths[i] = ExpandEnvVars(cfg.CanaryPaths[i])
	}
	if len(cfg.Tags) > 0 {
		tags := make(map[string]string, len(cfg.Tags))
		for k, v := range cfg.Tags {
			tags[ExpandEnvVars(k)] = ExpandEnvVars(v)
		}
		cfg.Tags = tags
	}
}

func mergeAgentYAML(dst *AgentConfig, src agentYAML) {
	mergeAgentConfig(dst, src.AgentConfig)
	if logs := src.Logs; logs != nil {
		if logs.Enabled != nil {
			dst.LogsEnabled = *logs.Enabled
		}
		if logs.Interval != nil && *logs.Interval > 0 {
			dst.LogsInterval = *logs.Interval
		}
		if logs.CursorFile != "" {
			dst.LogCursorFile = logs.CursorFile
		}
	}
	if runtime := src.Runtime; runtime != nil {
		if runtime.Enabled != nil {
			dst.EBPFEnabled = *runtime.Enabled
		}
		if runtime.Interval != nil && *runtime.Interval > 0 {
			dst.RuntimeInterval = *runtime.Interval
		}
		if len(runtime.CanaryPaths) > 0 {
			dst.CanaryPaths = runtime.CanaryPaths
		}
	}
}

func mergeAgentConfig(dst *AgentConfig, src AgentConfig) {
	if src.ServerURL != "" {
		dst.ServerURL = src.ServerURL
	}
	if src.AgentToken != "" {
		dst.AgentToken = src.AgentToken
	}
	if src.EnrollmentToken != "" {
		dst.EnrollmentToken = src.EnrollmentToken
	}
	if src.Interval > 0 {
		dst.Interval = src.Interval
	}
	if src.InventoryInterval > 0 {
		dst.InventoryInterval = src.InventoryInterval
	}
	if src.Heartbeat > 0 {
		dst.Heartbeat = src.Heartbeat
	}
	if len(src.TLSPaths) > 0 {
		dst.TLSPaths = src.TLSPaths
	}
	if len(src.TLSEndpoints) > 0 {
		dst.TLSEndpoints = src.TLSEndpoints
	}
	if src.TLSMinVersion != "" {
		dst.TLSMinVersion = src.TLSMinVersion
	}
	if src.DockerSocket != "" {
		dst.DockerSocket = src.DockerSocket
	}
	if len(src.Tags) > 0 {
		dst.Tags = src.Tags
	}
	if src.InsecureSkipTLS {
		dst.InsecureSkipTLS = true
	}
	if len(src.FIMPaths) > 0 {
		dst.FIMPaths = src.FIMPaths
	}
	if len(src.CanaryPaths) > 0 {
		dst.CanaryPaths = src.CanaryPaths
	}
	if src.LogsEnabled {
		dst.LogsEnabled = true
	}
	if src.LogsInterval > 0 {
		dst.LogsInterval = src.LogsInterval
	}
	if src.LogCursorFile != "" {
		dst.LogCursorFile = src.LogCursorFile
	}
	if src.EBPFEnabled {
		dst.EBPFEnabled = true
	}
	if src.RuntimeInterval > 0 {
		dst.RuntimeInterval = src.RuntimeInterval
	}
	if src.RetainProcessArgs {
		dst.RetainProcessArgs = true
	}
	if src.PodmanSocket != "" {
		dst.PodmanSocket = src.PodmanSocket
	}
	if src.NodePosture {
		dst.NodePosture = true
	}
	if src.NodeName != "" {
		dst.NodeName = src.NodeName
	}
	if src.HostRoot != "" {
		dst.HostRoot = src.HostRoot
	}
}

func applyAgentEnv(cfg *AgentConfig) error {
	if v := os.Getenv("VULNFROG_SERVER_URL"); v != "" {
		cfg.ServerURL = v
	}
	if v := os.Getenv("VULNFROG_AGENT_TOKEN"); v != "" {
		cfg.AgentToken = v
	}
	if v := os.Getenv("VULNFROG_ENROLLMENT_TOKEN"); v != "" {
		cfg.EnrollmentToken = v
	}
	if v := os.Getenv("VULNFROG_ENROLL_TOKEN"); v != "" {
		cfg.EnrollmentToken = v
	}
	if v := os.Getenv("VULNFROG_TAGS"); v != "" {
		mergeAgentTags(cfg, parseAgentTags(v))
	}
	if v := os.Getenv("VULNFROG_AGENT_TAGS"); v != "" {
		mergeAgentTags(cfg, parseAgentTags(v))
	}
	if v := os.Getenv("VULNFROG_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.Interval = d
		}
	}
	if v := os.Getenv("VULNFROG_INVENTORY_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.InventoryInterval = d
		}
	}
	if v := os.Getenv("VULNFROG_HEARTBEAT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.Heartbeat = d
		}
	}
	if v := os.Getenv("VULNFROG_TLS_PATHS"); v != "" {
		cfg.TLSPaths = splitCSV(v)
	}
	if v := os.Getenv("VULNFROG_TLS_ENDPOINTS"); v != "" {
		cfg.TLSEndpoints = splitCSV(v)
	}
	if v := os.Getenv("VULNFROG_DOCKER_SOCKET"); v != "" {
		cfg.DockerSocket = v
	}
	if v := os.Getenv("VULNFROG_INSECURE_SKIP_TLS"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.InsecureSkipTLS = b
		}
	}
	if v := os.Getenv("VULNFROG_FIM_PATHS"); v != "" {
		cfg.FIMPaths = splitCSV(v)
	}
	if v := os.Getenv("VULNFROG_CANARY_PATHS"); v != "" {
		cfg.CanaryPaths = splitCSV(v)
	}
	if v := os.Getenv("VULNFROG_ENABLE_LOGS"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.LogsEnabled = b
		}
	}
	if v := os.Getenv("VULNFROG_LOGS_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.LogsInterval = d
		}
	}
	if v := os.Getenv("VULNFROG_LOG_CURSOR_FILE"); v != "" {
		cfg.LogCursorFile = v
	}
	if v := os.Getenv("VULNFROG_ENABLE_EBPF"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.EBPFEnabled = b
		}
	}
	if v := os.Getenv("VULNFROG_RUNTIME_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.RuntimeInterval = d
		}
	}
	if v := os.Getenv("VULNFROG_RETAIN_PROCESS_ARGS"); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes":
			cfg.RetainProcessArgs = true
		case "0", "false", "no":
			cfg.RetainProcessArgs = false
		}
	}
	if v := os.Getenv("VULNFROG_PODMAN_SOCKET"); v != "" {
		cfg.PodmanSocket = v
	}
	if v := os.Getenv("VULNFROG_NODE_POSTURE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.NodePosture = b
		}
	}
	if v := os.Getenv("VULNFROG_NODE_NAME"); v != "" {
		cfg.NodeName = v
	}
	if v := os.Getenv("VULNFROG_HOST_ROOT"); v != "" {
		cfg.HostRoot = v
	}
	if v, ok := os.LookupEnv("VULNFROG_AGENT_TLS_MIN_VERSION"); ok {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(v)
		if err != nil {
			return fmt.Errorf("VULNFROG_AGENT_TLS_MIN_VERSION: %w", err)
		}
		cfg.TLSMinVersion = normalized
	}
	return nil
}

func parseAgentTags(s string) map[string]string {
	tags := map[string]string{}
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		key, value, _ := strings.Cut(entry, "=")
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		tags[key] = strings.TrimSpace(value)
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
	for k, v := range tags {
		cfg.Tags[k] = v
	}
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
