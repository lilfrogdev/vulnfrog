package pluginhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

type Mode string

const (
	ModeCLI Mode = "cli"
	ModeHub Mode = "hub"
)

type HubPluginPin struct {
	Name       string   `json:"name" yaml:"name"`
	Version    string   `json:"version" yaml:"version"`
	SHA256     string   `json:"sha256" yaml:"sha256"`
	AllowedEnv []string `json:"allowed_env,omitempty" yaml:"allowed_env,omitempty"`
	Perm       string   `json:"perm,omitempty" yaml:"perm,omitempty"`
	AnyPerms   []string `json:"any_perms,omitempty" yaml:"any_perms,omitempty"`
	AllPerms   []string `json:"all_perms,omitempty" yaml:"all_perms,omitempty"`
}

type HostOptions struct {
	Mode                   Mode
	PluginDir              string
	Keyring                *Keyring
	HubPins                map[string]HubPluginPin
	TrustOpts              *releaseverify.FileTrustOptions
	AirgapMode             bool
	AllowUnsignedDev       bool
	DefaultTimeout         time.Duration
	CurrentVulnfrogVersion string
	ExtraEnv               map[string]string
}

type Host struct {
	opts  HostOptions
	trust releaseverify.FileTrustOptions
}

type LoadedPlugin struct {
	host       *Host
	manifest   Manifest
	entry      LockEntry
	descriptor DescribeResult
	pin        *HubPluginPin
	allowed    []string
}

func validateMode(mode Mode, unsigned bool) error {
	switch mode {
	case "", ModeCLI:
		return nil
	case ModeHub:
		if unsigned {
			return errors.New("unsigned development plugins are forbidden in hub mode")
		}
		return nil
	default:
		return fmt.Errorf("invalid plugin host mode %q", mode)
	}
}

func hubTrust() releaseverify.FileTrustOptions {
	return releaseverify.FileTrustOptions{RequireTrustedPath: true, EnforceOwnership: true}
}

func NewHost(opts HostOptions) (*Host, error) {
	return newHost(opts, false)
}

func NewHostForTest(tb interface{ Helper() }, opts HostOptions) (*Host, error) {
	if tb == nil {
		return nil, errors.New("host test helper requires a testing handle")
	}
	tb.Helper()
	return newHost(opts, true)
}

func newHost(opts HostOptions, allowTestTrust bool) (*Host, error) {
	if opts.Mode == "" {
		opts.Mode = ModeCLI
	}
	if err := validateMode(opts.Mode, opts.AllowUnsignedDev); err != nil {
		return nil, err
	}
	var trust releaseverify.FileTrustOptions
	if opts.Mode == ModeHub {
		trust = hubTrust()
		if allowTestTrust && opts.TrustOpts != nil {
			trust = *opts.TrustOpts
		}
		if opts.PluginDir == "" {
			opts.PluginDir = DefaultHubPluginDir
		}
	} else if opts.TrustOpts != nil {
		trust = *opts.TrustOpts
	}
	if opts.PluginDir == "" {
		dir, err := DefaultCLIPluginDir()
		if err != nil {
			return nil, err
		}
		opts.PluginDir = dir
	}
	dir, err := pluginDir(opts.PluginDir, trust)
	if err != nil {
		return nil, err
	}
	opts.PluginDir = dir
	if opts.DefaultTimeout <= 0 {
		opts.DefaultTimeout = 30 * time.Second
	}
	opts.ExtraEnv = maps.Clone(opts.ExtraEnv)
	opts.HubPins = maps.Clone(opts.HubPins)
	for name, pin := range opts.HubPins {
		if pin.Name == "" {
			pin.Name = name
		}
		if name != pin.Name || ValidatePluginName(name) != nil || !digestRE.MatchString(pin.SHA256) {
			return nil, fmt.Errorf("invalid hub plugin pin %q", name)
		}
		if pin.Version != "" {
			if _, err := pluginVersion(pin.Version); err != nil {
				return nil, err
			}
		}
		if err := validatePolicy(pin.Perm, pin.AnyPerms, pin.AllPerms); err != nil {
			return nil, err
		}
		for _, key := range pin.AllowedEnv {
			if err := ValidateAllowedEnvName(key); err != nil {
				return nil, err
			}
		}
		pin.AllowedEnv = slices.Clone(pin.AllowedEnv)
		pin.AnyPerms = slices.Clone(pin.AnyPerms)
		pin.AllPerms = slices.Clone(pin.AllPerms)
		opts.HubPins[name] = pin
	}
	return &Host{opts: opts, trust: trust}, nil
}

func (h *Host) lockfile() (Lockfile, error) {
	return loadLockfile(filepath.Join(h.opts.PluginDir, LockfileName), h.trust)
}

func (h *Host) List(ctx context.Context) ([]LockEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lf, err := h.lockfile()
	if err != nil {
		return nil, err
	}
	if h.opts.Mode == ModeHub {
		var entries []LockEntry
		for _, name := range slices.Sorted(maps.Keys(h.opts.HubPins)) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			p, err := h.verify(name, lf)
			if err != nil {
				return nil, err
			}
			entries = append(entries, p.entry)
		}
		return entries, nil
	}
	entries := make([]LockEntry, 0, len(lf.Plugins))
	for _, name := range slices.Sorted(maps.Keys(lf.Plugins)) {
		entries = append(entries, lf.Plugins[name])
	}
	return entries, nil
}

func (h *Host) verify(name string, lf Lockfile) (*LoadedPlugin, error) {
	e, locked := lf.Plugins[name]
	opts := VerifyOptions{
		Mode: h.opts.Mode, PluginDir: h.opts.PluginDir, PluginName: name, Keyring: h.opts.Keyring,
		CurrentVulnfrogVersion: h.opts.CurrentVulnfrogVersion, TrustOpts: h.trust, AllowUnsignedDev: h.opts.AllowUnsignedDev,
	}
	if h.opts.Mode == ModeHub {
		pin, ok := h.opts.HubPins[name]
		if !ok {
			return nil, errors.New("plugin is not pinned by the hub")
		}
		opts.HubPin = &pin
	} else if !locked {
		return nil, fmt.Errorf("plugin %q is not installed", name)
	}
	v, err := verifyInstalled(opts)
	if err != nil {
		return nil, err
	}
	if locked && !v.matches(e) {
		return nil, errors.New("plugin does not match lockfile")
	}
	if !locked {
		e = v.entry()
	}
	caps := v.Manifest.Capabilities
	if h.opts.AirgapMode && !caps.SupportsAirgap {
		return nil, errors.New("plugin does not support airgap mode")
	}
	p := &LoadedPlugin{host: h, entry: e, manifest: v.Manifest, pin: opts.HubPin}
	for _, env := range caps.AllowedEnvVars {
		if p.pin == nil || slices.Contains(p.pin.AllowedEnv, env) {
			p.allowed = append(p.allowed, env)
		}
	}
	return p, nil
}

func (h *Host) Load(ctx context.Context, name string) (*LoadedPlugin, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidatePluginName(name); err != nil {
		return nil, err
	}
	lf, err := h.lockfile()
	if err != nil {
		return nil, err
	}
	p, err := h.verify(name, lf)
	if err != nil {
		return nil, err
	}
	describeParams := struct {
		VulnfrogVersion string `json:"vulnfrog_version,omitempty"`
		AirgapMode      bool   `json:"airgap_mode,omitempty"`
	}{VulnfrogVersion: h.opts.CurrentVulnfrogVersion, AirgapMode: h.opts.AirgapMode}
	if err := p.rpc(ctx, "plugin/describe", describeParams, &p.descriptor); err != nil {
		return nil, err
	}
	if err := validateDescription(p.manifest, p.descriptor); err != nil {
		return nil, err
	}
	return p, nil
}

func (h *Host) LoadAll(ctx context.Context) ([]*LoadedPlugin, error) {
	entries, err := h.List(ctx)
	if err != nil {
		return nil, err
	}
	plugins := make([]*LoadedPlugin, 0, len(entries))
	for _, e := range entries {
		p, err := h.Load(ctx, e.Name)
		if err != nil {
			return nil, fmt.Errorf("load plugin %s: %w", e.Name, err)
		}
		plugins = append(plugins, p)
	}
	return plugins, nil
}

// The public snapshots must not alias signed policy slices or input schemas.
func snapshot[T Manifest | DescribeResult](value T) T {
	data, _ := json.Marshal(value)
	var clone T
	_ = json.Unmarshal(data, &clone)
	return clone
}

func (p *LoadedPlugin) Manifest() Manifest       { return snapshot(p.manifest) }
func (p *LoadedPlugin) LockEntry() LockEntry     { return p.entry }
func (p *LoadedPlugin) Describe() DescribeResult { return snapshot(p.descriptor) }
