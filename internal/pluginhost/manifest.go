package pluginhost

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"gopkg.in/yaml.v3"
)

const (
	APIVersion           = "vulnfrog.plugin/v1"
	FindingSchemaVersion = "vulnfrog.finding.v1"
	DefaultHubPluginDir  = "/usr/libexec/vulnfrog/plugins"
	LockfileName         = "plugins.lock.json"
	ManifestFileName     = "plugin.yaml"
	ChecksumsFileName    = "SHA256SUMS"
	SignatureFileName    = "SHA256SUMS.sig"
	MaxMCPResponseBytes  = 512 << 10
	MaxKeyringKeys       = 16
	RPCFlag              = "--vulnfrog-plugin-rpc"

	maxManifestBytes = 256 << 10
	maxBundleBytes   = 128 << 20
	maxBundleEntries = 64
)

type Manifest struct {
	APIVersion         string                      `yaml:"api_version" json:"api_version"`
	Name               string                      `yaml:"name" json:"name"`
	Version            string                      `yaml:"version" json:"version"`
	MinVulnfrogVersion string                      `yaml:"min_vulnfrog_version,omitempty" json:"min_vulnfrog_version,omitempty"`
	License            string                      `yaml:"license,omitempty" json:"license,omitempty"`
	Description        string                      `yaml:"description,omitempty" json:"description,omitempty"`
	Capabilities       Capabilities                `yaml:"capabilities" json:"capabilities"`
	Artifacts          map[string]PlatformArtifact `yaml:"artifacts" json:"artifacts"`
}

type Capabilities struct {
	CLICommands    []CLICommandSpec  `yaml:"cli_commands,omitempty" json:"cli_commands,omitempty"`
	Scanners       []ScannerSpec     `yaml:"scanners,omitempty" json:"scanners,omitempty"`
	MCPTools       []MCPToolDecl     `yaml:"mcp_tools,omitempty" json:"mcp_tools,omitempty"`
	MCPResources   []MCPResourceDecl `yaml:"mcp_resources,omitempty" json:"mcp_resources,omitempty"`
	EgressDomains  []string          `yaml:"egress_domains,omitempty" json:"egress_domains,omitempty"`
	AllowedEnvVars []string          `yaml:"allowed_env_vars,omitempty" json:"allowed_env_vars,omitempty"`
	SupportsAirgap bool              `yaml:"supports_airgap" json:"supports_airgap"`
}

type CLICommandSpec struct {
	Name    string `yaml:"name" json:"name"`
	Summary string `yaml:"summary,omitempty" json:"summary,omitempty"`
	Usage   string `yaml:"usage,omitempty" json:"usage,omitempty"`
}

type ScannerSpec struct {
	Name         string   `yaml:"name" json:"name"`
	Description  string   `yaml:"description,omitempty" json:"description,omitempty"`
	Capabilities []string `yaml:"capabilities,omitempty" json:"capabilities,omitempty"`
}

type MCPToolDecl struct {
	Name        string         `yaml:"name" json:"name"`
	Description string         `yaml:"description,omitempty" json:"description,omitempty"`
	ReadOnly    bool           `yaml:"read_only" json:"read_only"`
	Perm        string         `yaml:"perm,omitempty" json:"perm,omitempty"`
	AnyPerms    []string       `yaml:"any_perms,omitempty" json:"any_perms,omitempty"`
	AllPerms    []string       `yaml:"all_perms,omitempty" json:"all_perms,omitempty"`
	InputSchema map[string]any `yaml:"input_schema,omitempty" json:"input_schema,omitempty"`
}

type MCPResourceDecl struct {
	URI         string `yaml:"uri" json:"uri"`
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	MimeType    string `yaml:"mime_type,omitempty" json:"mime_type,omitempty"`
	Perm        string `yaml:"perm,omitempty" json:"perm,omitempty"`
}

type PlatformArtifact struct {
	Bin    string `yaml:"bin" json:"bin"`
	SHA256 string `yaml:"sha256,omitempty" json:"sha256,omitempty"`
}

var (
	pluginNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	toolNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
	digestRE     = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func CurrentPlatform() string { return runtime.GOOS + "/" + runtime.GOARCH }

func validPlatform(platform string) bool {
	// Supported GOOS/GOARCH pairs from go tool dist list.
	switch platform {
	case "aix/ppc64", "android/386", "android/amd64", "android/arm", "android/arm64",
		"darwin/amd64", "darwin/arm64", "dragonfly/amd64", "freebsd/386", "freebsd/amd64",
		"freebsd/arm", "freebsd/arm64", "illumos/amd64", "ios/amd64", "ios/arm64", "js/wasm",
		"linux/386", "linux/amd64", "linux/arm", "linux/arm64", "linux/loong64", "linux/mips",
		"linux/mips64", "linux/mips64le", "linux/mipsle", "linux/ppc64", "linux/ppc64le",
		"linux/riscv64", "linux/s390x", "netbsd/386", "netbsd/amd64", "netbsd/arm", "netbsd/arm64",
		"openbsd/386", "openbsd/amd64", "openbsd/arm", "openbsd/arm64", "openbsd/ppc64",
		"openbsd/riscv64", "plan9/386", "plan9/amd64", "plan9/arm", "solaris/amd64",
		"wasip1/wasm", "windows/386", "windows/amd64", "windows/arm64":
		return true
	}
	return platform == CurrentPlatform()
}

func ParseManifest(data []byte) (Manifest, error) {
	var m Manifest
	if len(data) > maxManifestBytes {
		return m, errors.New("plugin manifest exceeds 256 KiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("decode plugin manifest: %w", err)
	}
	if dec.Decode(new(yaml.Node)) != io.EOF {
		return Manifest{}, errors.New("expected a single YAML document")
	}
	if err := ValidateManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func ValidatePluginName(name string) error {
	if !pluginNameRE.MatchString(name) || strings.HasSuffix(name, "-") || strings.Contains(name, "--") {
		return fmt.Errorf("invalid plugin or capability name %q", name)
	}
	return nil
}

func pluginVersion(raw string) (version.Semver, error) {
	v, err := version.ParseSemver(raw)
	if err != nil || v.ExactTag() != raw {
		return version.Semver{}, fmt.Errorf("invalid plugin version %q, expected vX.Y.Z", raw)
	}
	return v, nil
}

func safeFilename(name string) bool {
	return name != "" && name != "." && len(name) <= 255 && !strings.Contains(name, "..") &&
		!strings.ContainsAny(name, "/\\:") && strings.IndexFunc(name, unicode.IsControl) < 0
}

func validBin(name string) bool {
	return safeFilename(name) && name != ManifestFileName && name != ChecksumsFileName && name != SignatureFileName
}

func validatePolicy(perm string, anyPerms, allPerms []string) error {
	if perm != "" && !models.ValidPermission(perm) {
		return fmt.Errorf("invalid plugin permission %q", perm)
	}
	for _, perms := range [][]string{anyPerms, allPerms} {
		for _, p := range perms {
			if !models.ValidPermission(p) {
				return fmt.Errorf("invalid plugin permission %q", p)
			}
		}
	}
	return nil
}

func uniqueNames[T any](items []T, name func(T) string) error {
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		n := name(item)
		if seen[n] {
			return fmt.Errorf("duplicate capability %q", n)
		}
		seen[n] = true
	}
	return nil
}

func ValidateManifest(m Manifest) error {
	if m.APIVersion != APIVersion {
		return fmt.Errorf("unsupported plugin API version %q", m.APIVersion)
	}
	if err := ValidatePluginName(m.Name); err != nil {
		return err
	}
	if _, err := pluginVersion(m.Version); err != nil {
		return err
	}
	if m.MinVulnfrogVersion != "" {
		if _, err := version.ParseSemver(m.MinVulnfrogVersion); err != nil {
			return fmt.Errorf("invalid min_vulnfrog_version: %w", err)
		}
	}
	c := m.Capabilities
	if err := errors.Join(
		uniqueNames(c.CLICommands, func(v CLICommandSpec) string { return v.Name }),
		uniqueNames(c.Scanners, func(v ScannerSpec) string { return v.Name }),
		uniqueNames(c.MCPTools, func(v MCPToolDecl) string { return v.Name }),
		uniqueNames(c.MCPResources, func(v MCPResourceDecl) string { return v.URI }),
	); err != nil {
		return err
	}
	for _, cmd := range c.CLICommands {
		if err := ValidatePluginName(cmd.Name); err != nil {
			return err
		}
	}
	for _, scanner := range c.Scanners {
		if err := ValidatePluginName(scanner.Name); err != nil {
			return err
		}
	}
	for _, tool := range c.MCPTools {
		if !strings.HasPrefix(tool.Name, m.Name+"_") || !toolNameRE.MatchString(tool.Name) {
			return fmt.Errorf("invalid MCP tool name %q for plugin %q", tool.Name, m.Name)
		}
		if err := validatePolicy(tool.Perm, tool.AnyPerms, tool.AllPerms); err != nil {
			return err
		}
	}
	for _, r := range c.MCPResources {
		if !strings.HasPrefix(r.URI, "vulnfrog://plugins/"+m.Name+"/") || strings.Contains(r.URI, "..") || strings.IndexFunc(r.URI, unicode.IsControl) >= 0 {
			return fmt.Errorf("invalid MCP resource URI %q", r.URI)
		}
		if err := validatePolicy(r.Perm, nil, nil); err != nil {
			return err
		}
	}
	for _, key := range c.AllowedEnvVars {
		if err := ValidateAllowedEnvName(key); err != nil {
			return err
		}
	}
	if len(m.Artifacts) == 0 {
		return errors.New("plugin must declare at least one artifact")
	}
	for platform, artifact := range m.Artifacts {
		if !validPlatform(platform) || !validBin(artifact.Bin) {
			return fmt.Errorf("invalid plugin platform %q or binary %q", platform, artifact.Bin)
		}
		if artifact.SHA256 != "" && !digestRE.MatchString(artifact.SHA256) {
			return fmt.Errorf("invalid SHA256 for %q", artifact.Bin)
		}
	}
	return nil
}
