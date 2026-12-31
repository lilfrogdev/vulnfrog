package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/extension"
	"github.com/lilfrogdev/vulnfrog/internal/mcp"
	"github.com/lilfrogdev/vulnfrog/internal/pluginhost"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

func (a *cliApp) cmdPlugin(args []string, g globalFlags) int {
	if len(args) == 0 {
		a.printPluginUsage(a.stdout)
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		a.printPluginUsage(a.stdout)
		return 0
	case "list":
		return a.cmdPluginList(args[1:], g)
	case "verify":
		return a.cmdPluginVerify(args[1:], g)
	case "pack":
		return a.cmdPluginPack(args[1:], g)
	case "install":
		return a.cmdPluginInstall(args[1:], g)
	case "remove":
		return a.cmdPluginRemove(args[1:], g)
	case "run":
		return a.cmdPluginRun(args[1:], g)
	default:
		fmt.Fprintf(a.stderr, "vulnfrog plugin: unknown subcommand %q\n", args[0])
		a.printPluginUsage(a.stderr)
		return 2
	}
}

func (a *cliApp) printPluginUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: vulnfrog plugin <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  list     list installed plugins from plugins.lock.json")
	fmt.Fprintln(w, "  verify   verify installed plugin manifests, signatures, and binaries")
	fmt.Fprintln(w, "  pack     build a deterministic signed offline plugin bundle")
	fmt.Fprintln(w, "  install  install a signed local plugin bundle offline")
	fmt.Fprintln(w, "  remove   remove an installed plugin")
	fmt.Fprintln(w, "  run      verify and run an installed plugin CLI command")
}

func resolvePluginDir(flagDir string) (string, error) {
	dir := strings.TrimSpace(flagDir)
	if dir == "" {
		dir = strings.TrimSpace(os.Getenv("VULNFROG_PLUGIN_DIR"))
	}
	if dir == "" {
		def, err := pluginhost.DefaultCLIPluginDir()
		if err != nil {
			return "", err
		}
		dir = def
	}
	return filepath.Abs(dir)
}

func pluginAirgapMode(flagSet bool) bool {
	if flagSet {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("VULNFROG_AIRGAP_MODE"))) {
	case "true", "1":
		return true
	}
	return false
}

func resolvePluginPubKey(flagPath string) string {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p
	}
	return strings.TrimSpace(os.Getenv("VULNFROG_PLUGIN_PUBKEY"))
}

func loadPluginKeyring(path string) (*pluginhost.Keyring, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	return pluginhost.LoadKeyringFile(path, releaseverify.FileTrustOptions{})
}

func pluginSignerDisplay(entry pluginhost.LockEntry) string {
	if entry.UnsignedDev || entry.SignerKeyID == "" {
		return "unsigned-dev"
	}
	return entry.SignerKeyID
}

func pluginDigestPrefix(digest string) string {
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

func sortedPluginNames(lf pluginhost.Lockfile) []string {
	names := make([]string, 0, len(lf.Plugins))
	for name := range lf.Plugins {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

type pluginListEntry struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Platform    string `json:"platform"`
	SignerKeyID string `json:"signer_key_id"`
	UnsignedDev bool   `json:"unsigned_dev,omitempty"`
	SHA256      string `json:"sha256"`
	InstalledAt string `json:"installed_at"`
}

func (a *cliApp) cmdPluginList(args []string, g globalFlags) int {
	p := a.newParser("plugin list", &g)
	dirFlag := p.fs.String("plugin-dir", "", "plugin directory (default: VULNFROG_PLUGIN_DIR or XDG data dir)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("plugin list takes no arguments")
	}
	dir, err := resolvePluginDir(*dirFlag)
	if err != nil {
		return a.errf("plugin list: %v", err)
	}
	lf, err := pluginhost.LoadLockfile(filepath.Join(dir, pluginhost.LockfileName))
	if err != nil {
		return a.errf("plugin list: %v", err)
	}
	entries := make([]pluginListEntry, 0, len(lf.Plugins))
	for _, name := range sortedPluginNames(lf) {
		e := lf.Plugins[name]
		entries = append(entries, pluginListEntry{
			Name: e.Name, Version: e.Version, Platform: e.Platform,
			SignerKeyID: pluginSignerDisplay(e), UnsignedDev: e.UnsignedDev,
			SHA256: e.SHA256, InstalledAt: e.InstalledAt,
		})
	}
	out := struct {
		PluginDir string            `json:"plugin_dir"`
		Plugins   []pluginListEntry `json:"plugins"`
	}{PluginDir: dir, Plugins: entries}
	if g.JSON {
		return a.emitJSON(out, "plugin list")
	}
	if len(entries) == 0 {
		fmt.Fprintln(a.stdout, "No plugins installed.")
		return 0
	}
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, []string{
			e.Name, e.Version, e.Platform, e.SignerKeyID,
			pluginDigestPrefix(e.SHA256), e.InstalledAt,
		})
	}
	writeTable(a.stdout, []string{"NAME", "VERSION", "PLATFORM", "SIGNER", "SHA256", "INSTALLED_AT"}, rows)
	return 0
}

type pluginVerifyEntry struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Platform    string `json:"platform"`
	SHA256      string `json:"sha256"`
	SignerKeyID string `json:"signer_key_id"`
	UnsignedDev bool   `json:"unsigned_dev,omitempty"`
}

func (a *cliApp) cmdPluginVerify(args []string, g globalFlags) int {
	p := a.newParser("plugin verify", &g)
	pubkey := p.fs.String("pubkey", "", "P-256 public key or keyring PEM file")
	dirFlag := p.fs.String("plugin-dir", "", "plugin directory (default: VULNFROG_PLUGIN_DIR or XDG data dir)")
	allowUnsigned := p.fs.Bool("allow-unsigned-dev", false, "allow unsigned development plugins")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 1 {
		return a.usagef("plugin verify accepts at most one plugin name")
	}
	dir, err := resolvePluginDir(*dirFlag)
	if err != nil {
		return a.errf("plugin verify: %v", err)
	}
	ring, err := loadPluginKeyring(resolvePluginPubKey(*pubkey))
	if err != nil {
		return a.errf("plugin verify: load pubkey: %v", err)
	}
	allow := *allowUnsigned && ring == nil
	opts := pluginhost.VerifyOptions{
		PluginDir: dir, Keyring: ring, AllowUnsignedDev: allow,
		Mode: pluginhost.ModeCLI, CurrentVulnfrogVersion: version.Version,
	}
	var results []pluginhost.VerifyResult
	if len(pos) == 1 {
		name := strings.TrimSpace(pos[0])
		if name == "" {
			return a.usagef("plugin verify: plugin name must not be empty")
		}
		opts.PluginName = name
		res, err := pluginhost.VerifyInstalledPlugin(opts)
		if err != nil {
			return a.errf("plugin verify: %v", err)
		}
		results = append(results, *res)
	} else {
		results, err = pluginhost.VerifyAllInstalled(dir, opts)
		if err != nil {
			return a.errf("plugin verify: %v", err)
		}
	}
	entries := make([]pluginVerifyEntry, 0, len(results))
	for _, r := range results {
		entry := pluginVerifyEntry{
			Name: r.Name, Version: r.Version, Platform: r.Platform,
			SHA256: r.SHA256, SignerKeyID: r.SignerKeyID, UnsignedDev: r.UnsignedDev,
		}
		if r.UnsignedDev || entry.SignerKeyID == "" {
			entry.SignerKeyID = "unsigned-dev"
		}
		entries = append(entries, entry)
	}
	out := struct {
		PluginDir string              `json:"plugin_dir"`
		Status    string              `json:"status"`
		Verified  int                 `json:"verified"`
		Plugins   []pluginVerifyEntry `json:"plugins"`
	}{PluginDir: dir, Status: "verified", Verified: len(entries), Plugins: entries}
	if g.JSON {
		return a.emitJSON(out, "plugin verify")
	}
	fmt.Fprintf(a.stdout, "verified %d plugin(s) in %s\n", len(entries), dir)
	if len(entries) > 0 {
		rows := make([][]string, 0, len(entries))
		for _, e := range entries {
			rows = append(rows, []string{
				e.Name, e.Version, e.Platform, e.SignerKeyID, pluginDigestPrefix(e.SHA256),
			})
		}
		writeTable(a.stdout, []string{"NAME", "VERSION", "PLATFORM", "SIGNER", "SHA256"}, rows)
	}
	return 0
}

func (a *cliApp) cmdPluginPack(args []string, g globalFlags) int {
	p := a.newParser("plugin pack", &g)
	signKey := p.fs.String("sign-key", "", "P-256 private key PEM for signing the bundle")
	outPath := p.fs.String("out", "", "output bundle path (.tar.gz)")
	outShort := p.fs.String("o", "", "output bundle path (.tar.gz)")
	allowUnsigned := p.fs.Bool("allow-unsigned-dev", false, "build an unsigned development bundle")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("plugin pack expects exactly one <plugin-dir-or-manifest>")
	}
	output := strings.TrimSpace(*outPath)
	short := strings.TrimSpace(*outShort)
	if output != "" && short != "" && output != short {
		return a.usagef("plugin pack: --out and -o must match when both are set")
	}
	if output == "" {
		output = short
	}
	if output == "" {
		return a.usagef("plugin pack: -o/--out <bundle.tar.gz> is required")
	}
	keyPath := strings.TrimSpace(*signKey)
	if keyPath == "" && !*allowUnsigned {
		return a.errf("plugin pack: --sign-key is required (use --allow-unsigned-dev only for unsigned development plugins)")
	}
	source := strings.TrimSpace(pos[0])
	info, err := os.Stat(source)
	if err != nil {
		return a.errf("plugin pack: %v", err)
	}
	opts := pluginhost.PackOptions{
		SignKeyPath: keyPath, OutputPath: output, AllowUnsignedDev: *allowUnsigned,
	}
	if info.IsDir() {
		opts.SourceDir = source
	} else {
		opts.ManifestPath = source
	}
	res, err := pluginhost.PackBundle(opts)
	if err != nil {
		return a.errf("plugin pack: %v", err)
	}
	if g.JSON {
		return a.emitJSON(res, "plugin pack")
	}
	fmt.Fprintf(a.stdout, "packed plugin %s %s\n", res.Name, res.Version)
	fmt.Fprintf(a.stdout, "  output:        %s\n", res.OutputPath)
	fmt.Fprintf(a.stdout, "  bundle_sha256: %s\n", res.BundleSHA256)
	if res.SignerKeyID != "" {
		fmt.Fprintf(a.stdout, "  signer_key_id: %s\n", res.SignerKeyID)
	} else {
		fmt.Fprintln(a.stdout, "  signer:        unsigned-dev")
	}
	return 0
}

type offlineInstallFlag struct {
	enabled bool
	path    string
}

func (f *offlineInstallFlag) String() string {
	if f.path != "" {
		return f.path
	}
	if f.enabled {
		return "true"
	}
	return ""
}

func (f *offlineInstallFlag) Set(value string) error {
	trimmed := strings.TrimSpace(value)
	switch strings.ToLower(trimmed) {
	case "true", "1":
		f.enabled = true
		f.path = ""
	case "false", "0":
		f.enabled = false
		f.path = ""
	default:
		f.enabled = true
		f.path = trimmed
	}
	return nil
}

func (f *offlineInstallFlag) IsBoolFlag() bool { return true }

func isOnlinePluginSource(raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return false
	}
	return strings.Contains(v, "://") || strings.HasPrefix(v, "http:") || strings.HasPrefix(v, "https:")
}

type pluginInstallOutput struct {
	PluginDir   string `json:"plugin_dir"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Platform    string `json:"platform"`
	BinPath     string `json:"bin_path"`
	SHA256      string `json:"sha256"`
	SignerKeyID string `json:"signer_key_id"`
	UnsignedDev bool   `json:"unsigned_dev,omitempty"`
	InstalledAt string `json:"installed_at"`
}

func (a *cliApp) cmdPluginInstall(args []string, g globalFlags) int {
	p := a.newParser("plugin install", &g)
	var offline offlineInstallFlag
	p.fs.Var(&offline, "offline", "install a local offline plugin bundle (required)")
	pubkey := p.fs.String("pubkey", "", "P-256 public key or keyring PEM file")
	dirFlag := p.fs.String("plugin-dir", "", "plugin directory (default: VULNFROG_PLUGIN_DIR or XDG data dir)")
	airgap := p.fs.Bool("airgap", false, "enable airgap mode for the installed plugin")
	allowUnsigned := p.fs.Bool("allow-unsigned-dev", false, "allow installing an unsigned development plugin")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	sources := make([]string, 0, len(pos)+1)
	if offline.path != "" {
		sources = append(sources, offline.path)
	}
	sources = append(sources, pos...)
	for _, src := range sources {
		if isOnlinePluginSource(src) {
			return a.errf("plugin install: online source %q rejected: plugin installation is offline/airgap-only", strings.TrimSpace(src))
		}
	}
	if !offline.enabled {
		return a.usagef("plugin install: --offline <bundle.tar.gz> is required; plugin installation is offline-only")
	}
	bundle := offline.path
	if bundle == "" {
		if len(pos) != 1 {
			return a.usagef("plugin install expects exactly one offline bundle path")
		}
		bundle = strings.TrimSpace(pos[0])
	} else if len(pos) > 0 {
		return a.usagef("plugin install: unexpected argument %q", pos[0])
	}
	if bundle == "" {
		return a.usagef("plugin install: --offline <bundle.tar.gz> is required")
	}
	ring, err := loadPluginKeyring(resolvePluginPubKey(*pubkey))
	if err != nil {
		return a.errf("plugin install: load pubkey: %v", err)
	}
	allow := *allowUnsigned && ring == nil
	if ring == nil && !allow {
		return a.errf("plugin install: --pubkey is required (use --allow-unsigned-dev only for unsigned development plugins)")
	}
	dir, err := resolvePluginDir(*dirFlag)
	if err != nil {
		return a.errf("plugin install: %v", err)
	}
	res, err := pluginhost.InstallOfflineBundle(pluginhost.InstallOptions{
		BundlePath: bundle, PluginDir: dir, CurrentVulnfrogVersion: version.Version,
		Keyring: ring, AllowUnsignedDev: allow, AirgapMode: pluginAirgapMode(*airgap),
	})
	if err != nil {
		return a.errf("plugin install: %v", err)
	}
	e := res.Entry
	entry := pluginInstallOutput{
		PluginDir: dir, Name: e.Name, Version: e.Version, Platform: e.Platform,
		BinPath: e.BinPath, SHA256: e.SHA256, SignerKeyID: pluginSignerDisplay(e),
		UnsignedDev: e.UnsignedDev, InstalledAt: e.InstalledAt,
	}
	if g.JSON {
		return a.emitJSON(entry, "plugin install")
	}
	fmt.Fprintf(a.stdout, "installed plugin %s %s (%s)\n", entry.Name, entry.Version, entry.Platform)
	fmt.Fprintf(a.stdout, "  plugin_dir:    %s\n", entry.PluginDir)
	fmt.Fprintf(a.stdout, "  bin_path:      %s\n", entry.BinPath)
	fmt.Fprintf(a.stdout, "  sha256:        %s\n", entry.SHA256)
	fmt.Fprintf(a.stdout, "  signer_key_id: %s\n", entry.SignerKeyID)
	fmt.Fprintf(a.stdout, "  installed_at:  %s\n", entry.InstalledAt)
	return 0
}

func (a *cliApp) cmdPluginRemove(args []string, g globalFlags) int {
	p := a.newParser("plugin remove", &g)
	dirFlag := p.fs.String("plugin-dir", "", "plugin directory (default: VULNFROG_PLUGIN_DIR or XDG data dir)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("plugin remove expects exactly one plugin name")
	}
	name := strings.TrimSpace(pos[0])
	dir, err := resolvePluginDir(*dirFlag)
	if err != nil {
		return a.errf("plugin remove: %v", err)
	}
	if err := pluginhost.RemovePlugin(dir, name); err != nil {
		return a.errf("plugin remove: %v", err)
	}
	if g.JSON {
		return a.emitJSON(struct {
			PluginDir string `json:"plugin_dir"`
			Removed   string `json:"removed"`
		}{PluginDir: dir, Removed: name}, "plugin remove")
	}
	fmt.Fprintf(a.stdout, "removed plugin %s\n", name)
	return 0
}

func splitPluginRunArgs(args []string) (before, after []string, hasSeparator bool) {
	for i, arg := range args {
		if arg == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}

func (a *cliApp) cmdPluginRun(args []string, g globalFlags) int {
	before, pluginArgs, hasSeparator := splitPluginRunArgs(args)
	p := a.newParser("plugin run", &g)
	pubkey := p.fs.String("pubkey", "", "P-256 public key or keyring PEM file")
	dirFlag := p.fs.String("plugin-dir", "", "plugin directory (default: VULNFROG_PLUGIN_DIR or XDG data dir)")
	allowUnsigned := p.fs.Bool("allow-unsigned-dev", false, "allow running an unsigned development plugin")
	airgap := p.fs.Bool("airgap", false, "enable airgap mode for the plugin")
	timeout := p.fs.Duration("timeout", 30*time.Second, "plugin execution timeout")
	pos, code, ok := p.parse(before)
	if !ok {
		return code
	}
	if len(pos) == 0 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("plugin run expects a plugin name")
	}
	name := strings.TrimSpace(pos[0])
	if hasSeparator {
		if len(pos) > 1 {
			return a.usagef("plugin run: unexpected argument %q before --", pos[1])
		}
	} else {
		pluginArgs = pos[1:]
	}
	if *timeout <= 0 {
		return a.usagef("plugin run: --timeout must be > 0")
	}
	ring, err := loadPluginKeyring(resolvePluginPubKey(*pubkey))
	if err != nil {
		return a.errf("plugin run: load pubkey: %v", err)
	}
	allow := *allowUnsigned && ring == nil
	if ring == nil && !allow {
		return a.errf("plugin run: --pubkey or VULNFROG_PLUGIN_PUBKEY is required (use --allow-unsigned-dev only for unsigned development plugins)")
	}
	dir, err := resolvePluginDir(*dirFlag)
	if err != nil {
		return a.errf("plugin run: %v", err)
	}
	host, err := pluginhost.NewHost(pluginhost.HostOptions{
		Mode: pluginhost.ModeCLI, PluginDir: dir, Keyring: ring, AllowUnsignedDev: allow,
		DefaultTimeout: *timeout, CurrentVulnfrogVersion: version.Version,
		AirgapMode: pluginAirgapMode(*airgap),
	})
	if err != nil {
		return a.errf("plugin run: %v", err)
	}
	ctx := context.Background()
	loaded, err := host.Load(ctx, name)
	if err != nil {
		return a.errf("plugin run %s: %v", name, err)
	}
	return loaded.RunCLI(ctx, pluginArgs, extension.IOStreams{In: a.stdin, Out: a.stdout, ErrOut: a.stderr})
}

func readInstalledManifestForDispatch(dir, name string) (pluginhost.Manifest, error) {
	path := filepath.Join(dir, name, pluginhost.ManifestFileName)
	data, err := releaseverify.ReadRegularFileNoFollow(path, 256<<10, releaseverify.FileTrustOptions{})
	if err != nil {
		return pluginhost.Manifest{}, err
	}
	return pluginhost.ParseManifest(data)
}

func manifestHasCLICommand(m pluginhost.Manifest, command string) bool {
	for _, decl := range m.Capabilities.CLICommands {
		if decl.Name == command {
			return true
		}
	}
	return false
}

func loadHubPluginProviders(ctx context.Context, cfg config.HubConfig) ([]mcp.PluginMCPProvider, error) {
	if len(cfg.Plugins.Allow) == 0 {
		return nil, nil
	}
	if err := config.ValidatePluginsConfig(&cfg.Plugins); err != nil {
		return nil, err
	}
	keyring, err := pluginhost.LoadKeyringFile(cfg.Plugins.PubKeyFile, releaseverify.FileTrustOptions{
		RequireTrustedPath: true, EnforceOwnership: true,
	})
	if err != nil {
		return nil, fmt.Errorf("load hub plugin keyring: %w", err)
	}
	pins := make(map[string]pluginhost.HubPluginPin, len(cfg.Plugins.Allow))
	for _, p := range cfg.Plugins.Allow {
		pins[p.Name] = pluginhost.HubPluginPin{
			Name: p.Name, Version: p.Version, SHA256: p.SHA256,
			AllowedEnv: p.AllowedEnv, Perm: p.Perm, AnyPerms: p.AnyPerms, AllPerms: p.AllPerms,
		}
	}
	host, err := pluginhost.NewHost(pluginhost.HostOptions{
		Mode: pluginhost.ModeHub, PluginDir: cfg.Plugins.Dir, Keyring: keyring,
		HubPins: pins, AirgapMode: cfg.AirgapMode, DefaultTimeout: cfg.Plugins.DefaultTimeout,
		CurrentVulnfrogVersion: version.Version,
	})
	if err != nil {
		return nil, err
	}
	loaded, err := host.LoadAll(ctx)
	if err != nil {
		return nil, err
	}
	providers := make([]mcp.PluginMCPProvider, 0, len(loaded))
	for _, p := range loaded {
		if p == nil {
			continue
		}
		if provider := p.MCPProvider(); provider != nil {
			providers = append(providers, provider)
		}
	}
	return providers, nil
}

func (a *cliApp) dispatchPluginCommand(command string, args []string, g globalFlags) (int, bool) {
	_ = g
	dir, err := resolvePluginDir("")
	if err != nil {
		return 0, false
	}
	lf, err := pluginhost.LoadLockfile(filepath.Join(dir, pluginhost.LockfileName))
	if err != nil || len(lf.Plugins) == 0 {
		return 0, false
	}
	var candidates []string
	for _, name := range sortedPluginNames(lf) {
		m, err := readInstalledManifestForDispatch(dir, name)
		if err != nil {
			continue
		}
		if manifestHasCLICommand(m, command) {
			candidates = append(candidates, name)
		}
	}
	if len(candidates) == 0 {
		return 0, false
	}
	keyPath := strings.TrimSpace(os.Getenv("VULNFROG_PLUGIN_PUBKEY"))
	if keyPath == "" {
		return a.errf("plugin command %q requires VULNFROG_PLUGIN_PUBKEY for signature verification", command), true
	}
	ring, err := pluginhost.LoadKeyringFile(keyPath, releaseverify.FileTrustOptions{})
	if err != nil {
		return a.errf("plugin command %q: load plugin keyring: %v", command, err), true
	}
	host, err := pluginhost.NewHost(pluginhost.HostOptions{
		Mode: pluginhost.ModeCLI, PluginDir: dir, Keyring: ring,
		CurrentVulnfrogVersion: version.Version, AirgapMode: pluginAirgapMode(false),
	})
	if err != nil {
		return a.errf("plugin command %q: %v", command, err), true
	}
	ctx := context.Background()
	for _, name := range candidates {
		loaded, err := host.Load(ctx, name)
		if err != nil {
			return a.errf("plugin command %q: %v", command, err), true
		}
		if !manifestHasCLICommand(loaded.Manifest(), command) {
			continue
		}
		runArgs := append([]string{command}, args...)
		return loaded.RunCLI(ctx, runArgs, extension.IOStreams{In: a.stdin, Out: a.stdout, ErrOut: a.stderr}), true
	}
	return 0, false
}
