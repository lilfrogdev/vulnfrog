package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type setupOptions struct {
	Mode             string
	NonInteractive   bool
	Dir              string
	BaseURL          string
	Listen           string
	DBPath           string
	Email            string
	Password         string
	AlertSeverity    string
	LogRetentionDays int
	Systemd          bool
	Force            bool
}

type setupResult struct {
	Mode                 string   `json:"mode"`
	Dir                  string   `json:"dir"`
	BaseURL              string   `json:"base_url"`
	DefaultAlertSeverity string   `json:"default_alert_severity"`
	LogRetentionDays     int      `json:"log_retention_days"`
	Files                []string `json:"files"`
	NextSteps            []string `json:"next_steps"`
}

func (a *cliApp) cmdSetup(args []string, g globalFlags) int {
	p := a.newParser("setup", &g)
	mode := p.fs.String("mode", "", "deployment mode: local, remote, or docker")
	nonInteractive := p.fs.Bool("non-interactive", false, "do not prompt; use flags and defaults")
	dir := p.fs.String("dir", "", "output directory")
	baseURL := p.fs.String("base-url", "", "public server URL")
	listen := p.fs.String("listen", "", "listen address")
	dbPath := p.fs.String("db", "", "SQLite database path")
	email := p.fs.String("email", "", "bootstrap admin email")
	password := p.fs.String("password", "", "bootstrap admin password")
	alertSeverity := p.fs.String("alert-severity", "", "default alert severity threshold for alerts and wakeups: critical, high, medium, or low")
	logRetentionDays := p.fs.Int("log-retention-days", 30, "security log and history retention in days (0 = keep forever)")
	systemd := p.fs.Bool("systemd", false, "local mode: also write vulnfrog-server.service")
	force := p.fs.Bool("force", false, "overwrite existing files")
	deploy := p.fs.String("deploy", "", "provision a remote Linux VPS over SSH (user@host)")
	sshPort := p.fs.Int("ssh-port", 22, "SSH port for --deploy")
	sshIdentity := p.fs.String("ssh-identity", "", "SSH private key identity file for --deploy")
	tlsMode := p.fs.String("tls", "", "TLS mode for --deploy: acme, tailscale, caddy, or none")
	tlsMinVersion := p.fs.String("tls-min-version", "", "minimum inbound TLS version for --deploy server config (1.2 or 1.3)")
	tlsOutboundMinVersion := p.fs.String("tls-outbound-min-version", "", "minimum outbound TLS version for --deploy server config (1.2 or 1.3)")
	agentTLSMinVersion := p.fs.String("agent-tls-min-version", "", "minimum TLS version for --deploy agent config (1.2 or 1.3)")
	skipAgentMirror := p.fs.Bool("skip-agent-mirror", false, "with --deploy, skip populating /var/lib/vulnfrog/agent-bin on the remote host")
	profile := p.fs.String("profile", "", "production deployment profile for --deploy: vps-web")
	installAgent := p.fs.Bool("install-agent", false, "with --deploy, install and enroll the local agent on the remote host")
	skipAgentInstall := p.fs.Bool("skip-agent-install", false, "with --deploy, skip local agent installation even when the profile enables it")
	dryRun := p.fs.Bool("dry-run", false, "with --deploy, print the execution plan without running it")
	var enrollTargets opsPathFlags
	p.fs.Var(&enrollTargets, "enroll", "with --deploy, enroll additional remote Linux hosts over SSH (user@host; repeatable)")
	mcpAuto := p.fs.Bool("mcp-auto", false, "with --deploy, automatically configure detected local MCP clients without prompting")
	noMCP := p.fs.Bool("no-mcp", false, "skip local MCP client detection and prompting")
	agentFlags := bindAgentProvisionFlags(p.fs, "agent-")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("setup takes no arguments")
	}
	set := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	opts := setupOptions{
		Mode:             strings.ToLower(strings.TrimSpace(*mode)),
		NonInteractive:   *nonInteractive,
		Dir:              strings.TrimSpace(*dir),
		BaseURL:          strings.TrimSpace(*baseURL),
		Listen:           strings.TrimSpace(*listen),
		DBPath:           strings.TrimSpace(*dbPath),
		Email:            strings.TrimSpace(*email),
		Password:         *password,
		AlertSeverity:    strings.ToLower(strings.TrimSpace(*alertSeverity)),
		LogRetentionDays: *logRetentionDays,
		Systemd:          *systemd,
		Force:            *force,
	}
	if *logRetentionDays < 0 {
		return a.usagef("invalid --log-retention-days %d (must be >= 0; 0 keeps forever)", *logRetentionDays)
	}
	if opts.Mode != "" && !validSetupMode(opts.Mode) {
		return a.usagef("invalid --mode %q (use local, remote, or docker)", *mode)
	}
	if opts.AlertSeverity != "" && !models.ValidAlertSeverity(models.Severity(opts.AlertSeverity)) {
		return a.usagef("invalid --alert-severity %q (use critical, high, medium, or low)", *alertSeverity)
	}
	deployTarget := strings.TrimSpace(*deploy)
	normalizedTLS := strings.ToLower(strings.TrimSpace(*tlsMode))
	switch normalizedTLS {
	case "", "acme", "tailscale", "caddy", "none":
	default:
		return a.usagef("invalid --tls %q (use acme, tailscale, caddy, or none)", *tlsMode)
	}
	normalizedProfile := strings.ToLower(strings.TrimSpace(*profile))
	switch normalizedProfile {
	case "", "vps-web":
	default:
		return a.usagef("invalid --profile %q (valid: vps-web)", *profile)
	}
	if *installAgent && *skipAgentInstall {
		return a.usagef("--install-agent and --skip-agent-install cannot be combined")
	}
	if *mcpAuto && *noMCP {
		return a.usagef("--mcp-auto and --no-mcp cannot be combined")
	}
	if normalizedProfile != "" && deployTarget == "" {
		return a.usagef("--deploy is required with --profile")
	}
	if deployTarget == "" {
		if len(enrollTargets) > 0 || *mcpAuto {
			return a.usagef("--enroll and --mcp-auto require --deploy")
		}
		agentProvisionSet := false
		for name := range set {
			if name == "replace-agent-config" || strings.HasPrefix(name, "agent-") {
				agentProvisionSet = true
			}
		}
		if *skipAgentMirror || *dryRun || strings.TrimSpace(*sshIdentity) != "" || normalizedTLS != "" || *sshPort != 22 || *installAgent || *skipAgentInstall || set["tls-min-version"] || set["tls-outbound-min-version"] || set["agent-tls-min-version"] || agentProvisionSet {
			return a.usagef("--deploy is required with --dry-run, --ssh-port, --ssh-identity, --tls, --tls-min-version, --tls-outbound-min-version, --agent-tls-min-version, --agent-*, --replace-agent-config, --skip-agent-mirror, --install-agent, or --skip-agent-install")
		}
	} else {
		if opts.Mode != "" {
			return a.usagef("--deploy cannot be combined with --mode")
		}
		if *sshPort < 1 || *sshPort > 65535 {
			return a.usagef("invalid --ssh-port %d (must be 1..65535)", *sshPort)
		}
		deployTLSMinVersion, err := resolveSetupTLSMinVersion("tls-min-version", *tlsMinVersion, set["tls-min-version"], "VULNFROG_TLS_MIN_VERSION")
		if err != nil {
			return a.usagef("%v", err)
		}
		deployTLSOutboundMinVersion, err := resolveSetupTLSMinVersion("tls-outbound-min-version", *tlsOutboundMinVersion, set["tls-outbound-min-version"], "VULNFROG_TLS_OUTBOUND_MIN_VERSION")
		if err != nil {
			return a.usagef("%v", err)
		}
		deployAgentTLSMinVersion, err := resolveSetupTLSMinVersion("agent-tls-min-version", *agentTLSMinVersion, set["agent-tls-min-version"], "VULNFROG_AGENT_TLS_MIN_VERSION")
		if err != nil {
			return a.usagef("%v", err)
		}
		agentSpec, _, err := agentFlags.buildSpec(p.fs)
		if err != nil {
			return a.usagef("%v", err)
		}
		_, agentTLSEnvSet := os.LookupEnv("VULNFROG_AGENT_TLS_MIN_VERSION")
		agentTLSMinExplicit := set["agent-tls-min-version"] || agentTLSEnvSet || deployAgentTLSMinVersion != ""
		if deployAgentTLSMinVersion != "" {
			tls := deployAgentTLSMinVersion
			agentSpec.TLSMinVersion = &tls
			if agentSpec, err = agentSpec.Validate(config.AgentProvisionValidationOptions{ManagedCursorContainment: true}); err != nil {
				return a.usagef("%v", err)
			}
		}
		installAgentEnabled := *installAgent || (normalizedProfile == "vps-web" && !*skipAgentInstall)
		deployOpts := deployOptions{
			Target:                deployTarget,
			SkipAgentMirror:       *skipAgentMirror,
			Profile:               normalizedProfile,
			AlertSeverity:         opts.AlertSeverity,
			InstallAgent:          installAgentEnabled,
			SkipAgentInstall:      *skipAgentInstall,
			SSHPort:               *sshPort,
			SSHIdentity:           strings.TrimSpace(*sshIdentity),
			TLS:                   normalizedTLS,
			TLSMinVersion:         deployTLSMinVersion,
			TLSOutboundMinVersion: deployTLSOutboundMinVersion,
			AgentTLSMinVersion:    deployAgentTLSMinVersion,
			Email:                 opts.Email,
			BaseURL:               opts.BaseURL,
			Listen:                opts.Listen,
			DryRun:                *dryRun,
			LogRetentionDays:      opts.LogRetentionDays,
			LogRetentionDaysSet:   set["log-retention-days"],
			AgentTLSMinExplicit:   agentTLSMinExplicit,
			AgentProvision:        agentSpec,
			EnrollTargets:         append([]string(nil), enrollTargets...),
			MCPAuto:               *mcpAuto,
			NoMCP:                 *noMCP,
			NonInteractive:        opts.NonInteractive,
		}
		return a.cmdSetupDeploy(deployOpts, g)
	}
	if !opts.NonInteractive {
		if err := a.setupWizard(&opts, g); err != nil {
			return a.errf("%v", err)
		}
	}
	if opts.Mode == "" {
		opts.Mode = "local"
	}
	applySetupDefaults(&opts)
	if err := validateServerURL(opts.BaseURL); err != nil {
		return a.usagef("%v", err)
	}

	dirAbs, err := filepath.Abs(opts.Dir)
	if err != nil {
		return a.errf("resolve output directory: %v", err)
	}
	if opts.Mode == "local" && opts.Systemd {
		dbAbs, err := filepath.Abs(opts.DBPath)
		if err != nil {
			return a.errf("resolve database path: %v", err)
		}
		opts.DBPath = dbAbs
	}
	if err := os.MkdirAll(dirAbs, 0o750); err != nil {
		return a.errf("create output directory: %v", err)
	}
	serverPath := filepath.Join(opts.Dir, "server.yaml")
	if !opts.Force {
		for _, path := range plannedSetupFiles(opts) {
			if _, err := os.Stat(path); err == nil {
				return a.errf("%s already exists (use --force to overwrite)", path)
			}
		}
	}

	secret, err := generateSessionSecret()
	if err != nil {
		return a.errf("generate session secret: %v", err)
	}

	result := setupResult{Mode: opts.Mode, Dir: opts.Dir, BaseURL: opts.BaseURL, DefaultAlertSeverity: opts.AlertSeverity, LogRetentionDays: opts.LogRetentionDays}
	sessionYAML, err := renderSetupServerYAML(opts, secret)
	if err != nil {
		return a.errf("render %s: %v", serverPath, err)
	}
	if err := writeSetupFile(serverPath, sessionYAML, 0o600); err != nil {
		return a.errf("write %s: %v", serverPath, err)
	}
	result.Files = append(result.Files, serverPath)

	switch opts.Mode {
	case "local":
		return a.setupLocal(opts, g, serverPath, dirAbs, result)
	case "remote":
		return a.setupRemote(opts, g, secret, result)
	case "docker":
		return a.setupDocker(opts, g, secret, result)
	default:
		return a.usagef("invalid --mode %q (use local, remote, or docker)", opts.Mode)
	}
}

func resolveSetupTLSMinVersion(flagName, flagValue string, flagSet bool, envName string) (string, error) {
	envNormalized := ""
	if envValue, envSet := os.LookupEnv(envName); envSet {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(envValue)
		if err != nil {
			return "", fmt.Errorf("invalid %s: %w", envName, err)
		}
		envNormalized = normalized
	}
	if flagSet {
		normalized, _, err := netutil.ParseExplicitTLSMinVersion(flagValue)
		if err != nil {
			return "", fmt.Errorf("invalid --%s: %w", flagName, err)
		}
		return normalized, nil
	}
	return envNormalized, nil
}

func validSetupMode(mode string) bool {
	switch mode {
	case "local", "remote", "docker":
		return true
	default:
		return false
	}
}

type setupModeDefaults struct {
	Dir     string
	BaseURL string
	Listen  string
	DBPath  string
}

func setupDefaultsFor(mode string) setupModeDefaults {
	switch mode {
	case "remote":
		return setupModeDefaults{
			Dir:     "./vulnfrog-deploy",
			BaseURL: "https://vulnfrog.example.com",
			Listen:  "127.0.0.1:8080",
			DBPath:  "/var/lib/vulnfrog/vulnfrog.db",
		}
	case "docker":
		return setupModeDefaults{
			Dir:     "./vulnfrog-docker",
			BaseURL: "http://127.0.0.1:8080",
			Listen:  ":8080",
			DBPath:  "/data/vulnfrog.db",
		}
	default:
		return setupModeDefaults{
			Dir:     "./vulnfrog-local",
			BaseURL: "http://127.0.0.1:8080",
			Listen:  "127.0.0.1:8080",
		}
	}
}

func applySetupDefaults(opts *setupOptions) {
	d := setupDefaultsFor(opts.Mode)
	if opts.Dir == "" {
		opts.Dir = d.Dir
	}
	if opts.BaseURL == "" {
		opts.BaseURL = d.BaseURL
	}
	if opts.Listen == "" {
		opts.Listen = d.Listen
	}
	if opts.DBPath == "" {
		if opts.Mode == "local" {
			opts.DBPath = filepath.Join(opts.Dir, "vulnfrog.db")
		} else {
			opts.DBPath = d.DBPath
		}
	}
	if opts.Email == "" {
		opts.Email = "admin@vulnfrog.local"
	}
	if opts.AlertSeverity == "" {
		opts.AlertSeverity = string(models.SeverityHigh)
	}
}

func (a *cliApp) setupWizard(opts *setupOptions, g globalFlags) error {
	out := io.Writer(a.stdout)
	if g.JSON {
		out = a.stderr
	}
	scanner := bufio.NewScanner(a.stdin)
	ask := func(label, def string) (string, error) {
		suffix := ""
		if def != "" {
			suffix = " [" + def + "]"
		}
		if _, err := fmt.Fprintf(out, "%s%s: ", label, suffix); err != nil {
			return "", err
		}
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				return "", err
			}
			return "", fmt.Errorf("setup aborted: no input")
		}
		value := strings.TrimSpace(scanner.Text())
		if value == "" {
			return def, nil
		}
		return value, nil
	}

	defMode := opts.Mode
	if defMode == "" {
		defMode = "local"
	}
	for {
		mode, err := ask("Deployment mode (local/remote/docker)", defMode)
		if err != nil {
			return err
		}
		mode = strings.ToLower(mode)
		if validSetupMode(mode) {
			opts.Mode = mode
			break
		}
		if _, err := fmt.Fprintf(out, "  invalid mode %q; choose local, remote, or docker\n", mode); err != nil {
			return err
		}
	}

	d := setupDefaultsFor(opts.Mode)
	defDir := opts.Dir
	if defDir == "" {
		defDir = d.Dir
	}
	defURL := opts.BaseURL
	if defURL == "" {
		defURL = d.BaseURL
	}
	defEmail := opts.Email
	if defEmail == "" {
		defEmail = "admin@vulnfrog.local"
	}

	value, err := ask("Public base URL", defURL)
	if err != nil {
		return err
	}
	opts.BaseURL = value

	value, err = ask("Output directory", defDir)
	if err != nil {
		return err
	}
	opts.Dir = value

	value, err = ask("Admin email", defEmail)
	if err != nil {
		return err
	}
	opts.Email = value

	defSeverity := opts.AlertSeverity
	if defSeverity == "" {
		defSeverity = string(models.SeverityHigh)
	}
	for {
		value, err = ask("Default alert severity (critical/high/medium/low)", defSeverity)
		if err != nil {
			return err
		}
		value = strings.ToLower(strings.TrimSpace(value))
		if models.ValidAlertSeverity(models.Severity(value)) {
			opts.AlertSeverity = value
			break
		}
		if _, err := fmt.Fprintf(out, "  invalid severity %q; choose critical, high, medium, or low\n", value); err != nil {
			return err
		}
	}

	defRetention := strconv.Itoa(opts.LogRetentionDays)
	for {
		value, err = ask("Log & history retention in days (14=small VPS, 30=default, 90=SOC2, 365=FedRAMP, 0=keep forever)", defRetention)
		if err != nil {
			return err
		}
		days, convErr := strconv.Atoi(strings.TrimSpace(value))
		if convErr == nil && days >= 0 {
			opts.LogRetentionDays = days
			break
		}
		if _, err := fmt.Fprintf(out, "  invalid retention %q; enter an integer >= 0 (0 keeps forever)\n", value); err != nil {
			return err
		}
	}

	if opts.Mode == "local" {
		def := "N"
		if opts.Systemd {
			def = "y"
		}
		answer, err := ask("Install a systemd unit file? (y/N)", def)
		if err != nil {
			return err
		}
		opts.Systemd = strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes")
	}
	return nil
}

func generateSessionSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type setupServerYAML struct {
	Server      setupServerSection       `yaml:"server"`
	Declarative *setupDeclarativeSection `yaml:"declarative,omitempty"`
}

type setupServerSection struct {
	ListenAddr    string               `yaml:"listen_addr"`
	BaseURL       string               `yaml:"base_url"`
	DBPath        string               `yaml:"db_path"`
	SessionSecret string               `yaml:"session_secret"`
	CookieSecure  bool                 `yaml:"cookie_secure"`
	LogStore      setupLogStoreSection `yaml:"log_store"`
}

type setupLogStoreSection struct {
	Driver        string `yaml:"driver,omitempty"`
	RetentionDays int    `yaml:"retention_days"`
}

type setupDeclarativeSection struct {
	Workspaces []setupDeclarativeWorkspace `yaml:"workspaces"`
}

type setupDeclarativeWorkspace struct {
	ID     string                  `yaml:"id"`
	Name   string                  `yaml:"name"`
	Policy *setupDeclarativePolicy `yaml:"policy,omitempty"`
}

type setupDeclarativePolicy struct {
	DefaultAlertSeverity string `yaml:"default_alert_severity"`
}

func renderSetupServerYAML(opts setupOptions, secret string) (string, error) {
	doc := setupServerYAML{Server: setupServerSection{
		ListenAddr:    opts.Listen,
		BaseURL:       opts.BaseURL,
		DBPath:        opts.DBPath,
		SessionSecret: secret,
		CookieSecure:  strings.HasPrefix(strings.ToLower(opts.BaseURL), "https://"),
		LogStore:      setupLogStoreSection{RetentionDays: opts.LogRetentionDays},
	}}
	if opts.AlertSeverity != "" {
		doc.Declarative = &setupDeclarativeSection{
			Workspaces: []setupDeclarativeWorkspace{{
				ID:     models.DefaultWorkspaceID,
				Name:   "Default",
				Policy: &setupDeclarativePolicy{DefaultAlertSeverity: opts.AlertSeverity},
			}},
		}
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func writeSetupFile(path, content string, mode os.FileMode) error {
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func (a *cliApp) setupLocal(opts setupOptions, g globalFlags, serverPath, dirAbs string, result setupResult) int {
	if opts.Systemd {
		unitPath := filepath.Join(opts.Dir, "vulnfrog-server.service")
		if err := writeSetupFile(unitPath, localSystemdUnit(dirAbs, serverPath, opts.DBPath), 0o644); err != nil {
			return a.errf("write %s: %v", unitPath, err)
		}
		result.Files = append(result.Files, unitPath)
	}

	initArgs := []string{
		"--config", serverPath,
		"--db", opts.DBPath,
		"--base-url", opts.BaseURL,
		"--email", opts.Email,
	}
	if opts.Password != "" {
		initArgs = append(initArgs, "--password", opts.Password)
	}
	var initOut, initErr strings.Builder
	initCode := runInitWithOptions(initArgs, strings.NewReader(""), &initOut, &initErr, false)
	if initCode != 0 {
		fmt.Fprint(a.stderr, initErr.String())
		fmt.Fprint(a.stderr, initOut.String())
		return initCode
	}
	if err := applySetupDefaultAlertSeverity(opts.DBPath, opts.AlertSeverity); err != nil {
		return a.errf("apply default alert severity: %v", err)
	}

	nextSteps := []string{
		fmt.Sprintf("vulnfrog serve --config %s", serverPath),
		fmt.Sprintf("vulnfrog login %s", opts.BaseURL),
		"vulnfrog doctor",
	}
	if opts.Systemd {
		nextSteps = append([]string{
			fmt.Sprintf("sudo cp %s /etc/systemd/system/vulnfrog-server.service", filepath.Join(opts.Dir, "vulnfrog-server.service")),
			"sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-server",
		}, nextSteps...)
	}
	result.NextSteps = nextSteps

	if g.JSON {
		if err := writeJSONOut(a.stdout, result); err != nil {
			return a.errf("%v", err)
		}
		fmt.Fprint(a.stderr, initOut.String())
		return 0
	}

	fmt.Fprint(a.stdout, initOut.String())
	printSetupSummary(a.stdout, result)
	printSetupNextStepsCard(a.stdout, opts.Mode, opts.BaseURL, opts.Listen)
	return 0
}

func (a *cliApp) setupRemote(opts setupOptions, g globalFlags, secret string, result setupResult) int {
	composePath := filepath.Join(opts.Dir, "docker-compose.yml")
	if err := writeSetupFile(composePath, remoteComposeFile(opts.BaseURL, opts.Listen, opts.LogRetentionDays), 0o644); err != nil {
		return a.errf("write %s: %v", composePath, err)
	}
	unitPath := filepath.Join(opts.Dir, "vulnfrog-server.service")
	if err := writeSetupFile(unitPath, remoteSystemdUnit(), 0o644); err != nil {
		return a.errf("write %s: %v", unitPath, err)
	}
	envPath := filepath.Join(opts.Dir, ".env")
	if err := writeSetupFile(envPath, setupEnvFile(opts, secret), 0o600); err != nil {
		return a.errf("write %s: %v", envPath, err)
	}
	caddyPath := filepath.Join(opts.Dir, "Caddyfile")
	if err := writeSetupFile(caddyPath, setupCaddyfile(opts.BaseURL, opts.Listen), 0o644); err != nil {
		return a.errf("write %s: %v", caddyPath, err)
	}
	result.Files = append(result.Files, composePath, unitPath, envPath, caddyPath)

	serverYAML := filepath.Join(opts.Dir, "server.yaml")
	nextSteps := []string{
		fmt.Sprintf("scp -r %s ops@vps:/tmp/vulnfrog-deploy", opts.Dir),
		"curl -fsSL https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh | sudo sh -s -- --dir /usr/local/bin",
		"sudo useradd --system --home /var/lib/vulnfrog --shell /usr/sbin/nologin vulnfrog 2>/dev/null || true",
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 /var/lib/vulnfrog && sudo install -d -o root -g vulnfrog -m 0750 /etc/vulnfrog && sudo install -o root -g vulnfrog -m 0640 /tmp/vulnfrog-deploy/server.yaml /etc/vulnfrog/server.yaml",
		fmt.Sprintf("sudo -u vulnfrog /usr/local/bin/vulnfrog server init --config /etc/vulnfrog/server.yaml --email %s", opts.Email),
		"sudo cp /tmp/vulnfrog-deploy/vulnfrog-server.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-server",
		fmt.Sprintf("vulnfrog login %s", opts.BaseURL),
		"vulnfrog mcp-config --write",
		"vulnfrog doctor",
	}
	result.NextSteps = nextSteps

	if g.JSON {
		if err := writeJSONOut(a.stdout, result); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}

	printSetupSummary(a.stdout, result)
	fmt.Fprintln(a.stdout, "Remote deploy bundle (no local database was created)")
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, "Copy the bundle to your VPS and bootstrap it there:")
	for i, step := range nextSteps {
		fmt.Fprintf(a.stdout, "  %d. %s\n", i+1, step)
	}
	fmt.Fprintln(a.stdout)
	fmt.Fprintf(a.stdout, "Or run it with Docker on the VPS (from the copied bundle):\n")
	fmt.Fprintf(a.stdout, "  cd /tmp/vulnfrog-deploy && docker compose up -d\n")
	fmt.Fprintf(a.stdout, "  docker compose run --rm --entrypoint /vulnfrog vulnfrog server init --db /data/vulnfrog.db --email %s\n", opts.Email)
	fmt.Fprintf(a.stdout, "\nServer config: %s\n", serverYAML)
	printSetupNextStepsCard(a.stdout, opts.Mode, opts.BaseURL, opts.Listen)
	return 0
}

func (a *cliApp) setupDocker(opts setupOptions, g globalFlags, secret string, result setupResult) int {
	dataDir := filepath.Join(opts.Dir, "data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return a.errf("create data directory: %v", err)
	}
	composePath := filepath.Join(opts.Dir, "docker-compose.yml")
	if err := writeSetupFile(composePath, dockerComposeFile(), 0o644); err != nil {
		return a.errf("write %s: %v", composePath, err)
	}
	envPath := filepath.Join(opts.Dir, ".env")
	if err := writeSetupFile(envPath, setupEnvFile(opts, secret), 0o600); err != nil {
		return a.errf("write %s: %v", envPath, err)
	}
	result.Files = append(result.Files, composePath, envPath)

	nextSteps := []string{
		fmt.Sprintf("cd %s", opts.Dir),
		"sudo chown -R 65532:65532 data server.yaml",
		fmt.Sprintf("docker compose run --rm --entrypoint /vulnfrog vulnfrog server init --config /data/server.yaml --email %s", opts.Email),
		"docker compose up -d",
		fmt.Sprintf("vulnfrog login %s", opts.BaseURL),
		"vulnfrog doctor",
	}
	result.NextSteps = nextSteps

	if g.JSON {
		if err := writeJSONOut(a.stdout, result); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}

	printSetupSummary(a.stdout, result)
	fmt.Fprintln(a.stdout, "Docker deploy bundle")
	fmt.Fprintln(a.stdout)
	for i, step := range nextSteps {
		fmt.Fprintf(a.stdout, "  %d. %s\n", i+1, step)
	}
	printSetupNextStepsCard(a.stdout, opts.Mode, opts.BaseURL, opts.Listen)
	return 0
}

func applySetupDefaultAlertSeverity(dbPath, severity string) error {
	severity = strings.ToLower(strings.TrimSpace(severity))
	if severity == "" {
		return nil
	}
	st, err := sqlite.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	policy, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		return err
	}
	policy.DefaultAlertSeverity = models.Severity(severity)
	return st.UpsertPolicy(ctx, *policy)
}

func setupUpstreamAndPort(listenAddr string) (string, string) {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return "127.0.0.1:8080", "8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "127.0.0.1:8080", "8080"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), port
}

func setupCaddyfile(baseURL, listenAddr string) string {
	site := "vulnfrog.example.com"
	if u, err := url.Parse(strings.TrimSpace(baseURL)); err == nil && u.Hostname() != "" {
		host := u.Hostname()
		port := u.Port()
		isDefaultPort := (strings.EqualFold(u.Scheme, "https") && port == "443") ||
			(strings.EqualFold(u.Scheme, "http") && port == "80")
		switch {
		case port != "" && !isDefaultPort:
			site = net.JoinHostPort(host, port)
		case strings.Contains(host, ":"):
			site = "[" + host + "]"
		default:
			site = host
		}
	}
	upstream, _ := setupUpstreamAndPort(listenAddr)
	return fmt.Sprintf("%s {\n  reverse_proxy %s\n}\n", site, upstream)
}

func printSetupNextStepsCard(w io.Writer, mode, baseURL, listenAddr string) {
	serverURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	upstream, port := setupUpstreamAndPort(listenAddr)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "────────────────────────────────────────────────────────────")
	fmt.Fprintln(w, "Credentials & Next-Steps Card")
	fmt.Fprintln(w, "────────────────────────────────────────────────────────────")
	fmt.Fprintln(w, "[server] expose HTTPS in ~1 minute (pick one):")
	fmt.Fprintln(w, "  Tailscale Serve (private, auto-TLS):")
	fmt.Fprintf(w, "    tailscale serve --bg %s\n", port)
	fmt.Fprintln(w, "  Caddy (public domain):")
	fmt.Fprintf(w, "    caddy reverse-proxy --from https://<your-host> --to %s\n", upstream)
	if mode == "remote" {
		fmt.Fprintln(w, "    (a ready-to-use Caddyfile was written to the bundle)")
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "[server] health check:")
	fmt.Fprintf(w, "  curl %s/api/v1/health\n", serverURL)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "[laptop] log in and connect your MCP client:")
	fmt.Fprintf(w, "  vulnfrog login %s\n", serverURL)
	fmt.Fprintln(w, "  vulnfrog mcp-config --write")
	fmt.Fprintln(w, "  vulnfrog doctor")
	fmt.Fprintf(w, "  MCP: %s/mcp\n", serverURL)
}

func printSetupSummary(w io.Writer, result setupResult) {
	fmt.Fprintf(w, "Vulnfrog setup complete (mode: %s)\n", result.Mode)
	fmt.Fprintf(w, "  directory: %s\n", result.Dir)
	fmt.Fprintf(w, "  base URL:  %s\n", result.BaseURL)
	fmt.Fprintf(w, "  Default alert severity: %s\n", orDash(result.DefaultAlertSeverity))
	fmt.Fprintf(w, "  Log retention: %s\n", formatSetupRetention(result.LogRetentionDays))
	fmt.Fprintln(w, "  files:")
	for _, file := range result.Files {
		fmt.Fprintf(w, "    - %s\n", file)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Next steps:")
	for i, step := range result.NextSteps {
		fmt.Fprintf(w, "  %d. %s\n", i+1, step)
	}
	fmt.Fprintln(w)
}

func formatSetupRetention(days int) string {
	if days <= 0 {
		return "unlimited (keep forever)"
	}
	return fmt.Sprintf("%d days", days)
}

func setupEnvFile(opts setupOptions, secret string) string {
	cookieSecure := strings.HasPrefix(strings.ToLower(opts.BaseURL), "https://")
	if opts.Mode == "remote" {
		return fmt.Sprintf("VULNFROG_SESSION_SECRET=%s\nVULNFROG_BASE_URL=%s\nVULNFROG_COOKIE_SECURE=%t\nVULNFROG_LOG_RETENTION_DAYS=%d\n", secret, opts.BaseURL, cookieSecure, opts.LogRetentionDays)
	}
	return fmt.Sprintf("VULNFROG_SESSION_SECRET=%s\nVULNFROG_BASE_URL=%s\nVULNFROG_COOKIE_SECURE=%t\n", secret, opts.BaseURL, cookieSecure)
}

func plannedSetupFiles(opts setupOptions) []string {
	files := []string{filepath.Join(opts.Dir, "server.yaml")}
	switch opts.Mode {
	case "local":
		if opts.Systemd {
			files = append(files, filepath.Join(opts.Dir, "vulnfrog-server.service"))
		}
	case "remote":
		files = append(files,
			filepath.Join(opts.Dir, "docker-compose.yml"),
			filepath.Join(opts.Dir, "vulnfrog-server.service"),
			filepath.Join(opts.Dir, ".env"),
			filepath.Join(opts.Dir, "Caddyfile"),
		)
	case "docker":
		files = append(files,
			filepath.Join(opts.Dir, "docker-compose.yml"),
			filepath.Join(opts.Dir, ".env"),
		)
	}
	return files
}

func systemdQuotePath(p string) string {
	if !strings.ContainsAny(p, " \t\"\\") {
		return p
	}
	escaped := strings.ReplaceAll(p, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func isHomePath(p string) bool {
	clean := filepath.Clean(p)
	for _, prefix := range []string{"/home", "/root", "/Users"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		home = filepath.Clean(home)
		if clean == home || strings.HasPrefix(clean, home+"/") {
			return true
		}
	}
	return false
}

func localSystemdUnit(dirAbs, serverPath, dbPathAbs string) string {
	absServer, err := filepath.Abs(serverPath)
	if err != nil {
		absServer = serverPath
	}
	dbDir := dirAbs
	if dbPathAbs != "" {
		if absDB, err := filepath.Abs(dbPathAbs); err == nil {
			dbDir = filepath.Dir(absDB)
		}
	}
	rwPaths := []string{systemdQuotePath(dirAbs)}
	if dbDir != dirAbs {
		rwPaths = append(rwPaths, systemdQuotePath(dbDir))
	}
	userName := ""
	groupName := ""
	if cur, err := user.Current(); err == nil && cur.Username != "" {
		userName = cur.Username
		if grp, err := user.LookupGroupId(cur.Gid); err == nil && grp.Name != "" {
			groupName = grp.Name
		}
	}
	protectHome := "true"
	if isHomePath(dirAbs) || isHomePath(dbDir) {
		protectHome = "false"
	}
	return renderServerSystemdUnit(serverSystemdUnitOptions{
		User:             userName,
		Group:            groupName,
		WorkingDirectory: systemdQuotePath(dirAbs),
		ExecStart:        "/usr/local/bin/vulnfrog serve --config " + systemdQuotePath(absServer),
		ProtectHome:      protectHome,
		ReadWritePaths:   strings.Join(rwPaths, " "),
	})
}

func remoteSystemdUnit() string {
	return renderServerSystemdUnit(serverSystemdUnitOptions{
		User:               "vulnfrog",
		Group:              "vulnfrog",
		WorkingDirectory:   deployRemoteDataDir,
		ExecStart:          deployRemoteBinary + " serve --config " + deployRemoteConfig,
		StateDirectory:     "vulnfrog",
		StateDirectoryMode: "0750",
		ProtectHome:        "true",
	})
}

func remoteComposeFile(baseURL, listenAddr string, logRetentionDays int) string {
	upstream, _ := setupUpstreamAndPort(listenAddr)
	return fmt.Sprintf(`services:
  vulnfrog:
    image: ghcr.io/lilfrogdev/vulnfrog:latest
    restart: unless-stopped
    user: "65532:65532"
    ports:
      - "%s:8080"
    volumes:
      - "vulnfrog-data:/data"
    environment:
      VULNFROG_LISTEN_ADDR: ":8080"
      VULNFROG_BASE_URL: "${VULNFROG_BASE_URL:-%s}"
      VULNFROG_DB_PATH: "/data/vulnfrog.db"
      VULNFROG_SESSION_SECRET: "${VULNFROG_SESSION_SECRET:?set VULNFROG_SESSION_SECRET in .env}"
      VULNFROG_COOKIE_SECURE: "${VULNFROG_COOKIE_SECURE:-true}"
      VULNFROG_LOG_RETENTION_DAYS: "${VULNFROG_LOG_RETENTION_DAYS:-%d}"
    read_only: true
    tmpfs:
      - /tmp
    security_opt:
      - "no-new-privileges:true"
    cap_drop:
      - "ALL"

volumes:
  vulnfrog-data: {}
`, upstream, baseURL, logRetentionDays)
}

func dockerComposeFile() string {
	return `services:
  vulnfrog:
    image: ghcr.io/lilfrogdev/vulnfrog:latest
    restart: unless-stopped
    user: "65532:65532"
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - "./data:/data"
      - "./server.yaml:/data/server.yaml:ro"
    entrypoint: ["/vulnfrog"]
    command: ["serve", "--config", "/data/server.yaml"]
    environment:
      VULNFROG_SESSION_SECRET: "${VULNFROG_SESSION_SECRET:?set VULNFROG_SESSION_SECRET in .env}"
    read_only: true
    tmpfs:
      - /tmp
    security_opt:
      - "no-new-privileges:true"
    cap_drop:
      - "ALL"
`
}
