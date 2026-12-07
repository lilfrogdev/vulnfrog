package config

import (
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type AgentConfig struct {
	HubURL            string            `yaml:"hub_url"`
	AgentToken        string            `yaml:"agent_token"`
	EnrollmentToken   string            `yaml:"enrollment_token"`
	Interval          time.Duration     `yaml:"interval"`
	InventoryInterval time.Duration     `yaml:"inventory_interval"`
	Heartbeat         time.Duration     `yaml:"heartbeat"`
	TLSPaths          []string          `yaml:"tls_paths"`
	TLSEndpoints      []string          `yaml:"tls_endpoints"`
	DockerSocket      string            `yaml:"docker_socket"`
	Tags              map[string]string `yaml:"tags"`
	InsecureSkipTLS   bool              `yaml:"insecure_skip_tls"`
	FIMPaths          []string          `yaml:"fim_paths"`
	LogsEnabled       bool              `yaml:"logs_enabled"`
	LogsInterval      time.Duration     `yaml:"logs_interval"`
	LogCursorFile     string            `yaml:"log_cursor_file"`
	EBPFEnabled       bool              `yaml:"ebpf_enabled"`
	RuntimeInterval   time.Duration     `yaml:"runtime_interval"`
}

type agentYAML struct {
	AgentConfig `yaml:",inline"`
	Logs        *agentLogsYAML    `yaml:"logs"`
	Runtime     *agentRuntimeYAML `yaml:"runtime"`
}

type agentLogsYAML struct {
	Enabled    *bool          `yaml:"enabled"`
	Interval   *time.Duration `yaml:"interval"`
	CursorFile string         `yaml:"cursor_file"`
}

type agentRuntimeYAML struct {
	Enabled  *bool          `yaml:"enabled"`
	Interval *time.Duration `yaml:"interval"`
}

func DefaultAgentConfig() AgentConfig {
	return AgentConfig{
		HubURL:            "http://127.0.0.1:8080",
		Interval:          5 * time.Minute,
		InventoryInterval: 60 * time.Minute,
		Heartbeat:         60 * time.Second,
		TLSPaths:          []string{"/etc/letsencrypt/live/*/fullchain.pem", "/etc/ssl/certs/vulnfrog-*.pem"},
		DockerSocket:      "/var/run/docker.sock",
		Tags:              map[string]string{},
		LogsEnabled:       false,
		LogsInterval:      60 * time.Second,
		EBPFEnabled:       false,
		RuntimeInterval:   30 * time.Second,
	}
}

func LoadAgentConfig(path string) (AgentConfig, error) {
	cfg := DefaultAgentConfig()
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
		if wrapper.Agent != nil {
			mergeAgentYAML(&cfg, *wrapper.Agent)
		} else {
			var direct agentYAML
			if err := yaml.Unmarshal(raw, &direct); err != nil {
				return cfg, err
			}
			mergeAgentYAML(&cfg, direct)
		}
	}
	applyAgentEnv(&cfg)
	return cfg, nil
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
	}
}

func mergeAgentConfig(dst *AgentConfig, src AgentConfig) {
	if src.HubURL != "" {
		dst.HubURL = src.HubURL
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
}

func applyAgentEnv(cfg *AgentConfig) {
	if v := os.Getenv("VULNFROG_HUB_URL"); v != "" {
		cfg.HubURL = v
	}
	if v := os.Getenv("VULNFROG_AGENT_TOKEN"); v != "" {
		cfg.AgentToken = v
	}
	if v := os.Getenv("VULNFROG_ENROLLMENT_TOKEN"); v != "" {
		cfg.EnrollmentToken = v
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
