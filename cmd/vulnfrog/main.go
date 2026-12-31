package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type globalFlags struct {
	URL                    string
	Key                    string
	Workspace              string
	JSON                   bool
	ClientTLSMinVersion    string
	ClientTLSMinVersionSet bool
}

type cliApp struct {
	stdout     io.Writer
	stderr     io.Writer
	stdin      io.Reader
	configPath string
	noColor    bool
	httpClient *http.Client
	sleep      func(time.Duration)
}

func main() {
	os.Exit(runBinary(os.Args[0], os.Args[1:], os.Stdout, os.Stderr))
}

func runBinary(argv0 string, args []string, stdout, stderr io.Writer) int {
	return newApp(stdout, stderr).run(args)
}

func newApp(stdout, stderr io.Writer) *cliApp {
	app := &cliApp{stdout: stdout, stderr: stderr, stdin: os.Stdin, sleep: time.Sleep}
	if os.Getenv("NO_COLOR") != "" {
		app.noColor = true
	}
	if file, ok := stdout.(*os.File); ok {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			app.noColor = true
		}
	} else {
		app.noColor = true
	}
	return app
}

func (a *cliApp) useColor() bool { return !a.noColor }

func (a *cliApp) snooze(d time.Duration) {
	if a.sleep != nil {
		a.sleep(d)
		return
	}
	time.Sleep(d)
}

func (a *cliApp) effectiveConfigPath() (string, error) {
	if a.configPath != "" {
		return a.configPath, nil
	}
	return defaultConfigPath()
}

func (a *cliApp) resolve(g globalFlags) (CLIConfig, error) {
	path, err := a.effectiveConfigPath()
	if err != nil {
		return CLIConfig{}, err
	}
	return resolveConfigWithTLS(g.URL, g.Key, g.Workspace, g.ClientTLSMinVersion, g.ClientTLSMinVersionSet, path)
}

func (a *cliApp) client(g globalFlags) (*hubClient, CLIConfig, error) {
	path, err := a.effectiveConfigPath()
	if err != nil {
		return nil, CLIConfig{}, err
	}
	cfg, err := resolveConfigWithTLS(g.URL, g.Key, g.Workspace, g.ClientTLSMinVersion, g.ClientTLSMinVersionSet, path)
	if err != nil {
		return nil, CLIConfig{}, err
	}
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, cfg, fmt.Errorf("server URL not configured: run 'vulnfrog login <server-url>' or set VULNFROG_URL")
	}
	if err := validateServerURL(cfg.ServerURL); err != nil {
		return nil, cfg, err
	}
	return newHubClientFromConfig(cfg, path, a.httpClient), cfg, nil
}

func (a *cliApp) errf(format string, args ...any) int {
	fmt.Fprintf(a.stderr, "vulnfrog: "+format+"\n", args...)
	return 1
}

func (a *cliApp) usagef(format string, args ...any) int {
	fmt.Fprintf(a.stderr, "vulnfrog: "+format+"\n", args...)
	return 2
}

func (a *cliApp) emitJSON(v any, errCtx string) int {
	if err := writeJSONOut(a.stdout, v); err != nil {
		if errCtx == "" {
			return a.errf("%v", err)
		}
		return a.errf("%s: %v", errCtx, err)
	}
	return 0
}

type flagParser struct {
	fs                  *flag.FlagSet
	g                   *globalFlags
	url                 *string
	key                 *string
	workspace           *string
	json                *bool
	clientTLSMinVersion *string
}

func (a *cliApp) newParser(name string, g *globalFlags) *flagParser {
	fs := flag.NewFlagSet("vulnfrog "+name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	return &flagParser{
		fs:                  fs,
		g:                   g,
		url:                 fs.String("url", "", "server URL (default: config file or VULNFROG_URL)"),
		key:                 fs.String("key", "", "API key (default: config file or VULNFROG_API_KEY)"),
		workspace:           fs.String("workspace", "", "workspace ID (default: config file or VULNFROG_WORKSPACE)"),
		json:                fs.Bool("json", false, "emit JSON instead of a table"),
		clientTLSMinVersion: fs.String("client-tls-min-version", "", "minimum TLS version for client connections (1.2 or 1.3)"),
	}
}

func (p *flagParser) parse(args []string) (pos []string, code int, ok bool) {
	flagArgs := make([]string, 0, len(args))
	positional := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			positional = append(positional, arg)
			continue
		}
		if leadingDashes(arg) > 2 {
			fmt.Fprintf(p.fs.Output(), "vulnfrog: invalid flag %q\n", arg)
			return nil, 2, false
		}
		flagArgs = append(flagArgs, arg)
		name, inline := flagTokenName(arg)
		if inline || !p.flagTakesValue(name) {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}

	if err := p.fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0, false
		}
		return nil, 2, false
	}
	p.fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url":
			p.g.URL = *p.url
		case "key":
			p.g.Key = *p.key
		case "workspace":
			p.g.Workspace = *p.workspace
		case "json":
			p.g.JSON = *p.json
		case "client-tls-min-version":
			p.g.ClientTLSMinVersion = *p.clientTLSMinVersion
			p.g.ClientTLSMinVersionSet = true
		}
	})
	return positional, 0, true
}

func (p *flagParser) flagTakesValue(name string) bool {
	f := p.fs.Lookup(name)
	if f == nil {
		return false
	}
	if boolFlag, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && boolFlag.IsBoolFlag() {
		return false
	}
	return true
}

func (a *cliApp) run(args []string) int {
	g := globalFlags{}

	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if arg == "-h" || arg == "--help" {
			a.printUsage()
			return 0
		}
		if len(arg) < 2 || arg[0] != '-' {
			break
		}
		if leadingDashes(arg) > 2 {
			return a.usagef("invalid global flag %q", arg)
		}

		name, value, hasValue := splitGlobalFlag(arg)
		switch name {
		case "url":
			if !hasValue {
				if i+1 >= len(args) {
					return a.usagef("flag --url requires a value")
				}
				i++
				value = args[i]
			}
			g.URL = value
		case "key":
			if !hasValue {
				if i+1 >= len(args) {
					return a.usagef("flag --key requires a value")
				}
				i++
				value = args[i]
			}
			g.Key = value
		case "workspace":
			if !hasValue {
				if i+1 >= len(args) {
					return a.usagef("flag --workspace requires a value")
				}
				i++
				value = args[i]
			}
			g.Workspace = value
		case "client-tls-min-version":
			if !hasValue {
				if i+1 >= len(args) {
					return a.usagef("flag --client-tls-min-version requires a value")
				}
				i++
				value = args[i]
			}
			g.ClientTLSMinVersion = value
			g.ClientTLSMinVersionSet = true
		case "json":
			if hasValue {
				parsed, err := strconv.ParseBool(value)
				if err != nil {
					return a.usagef("invalid value for --json: %q", value)
				}
				g.JSON = parsed
			} else {
				g.JSON = true
			}
		case "h", "help":
			a.printUsage()
			return 0
		default:
			return a.usagef("unknown global flag %q", arg)
		}
		i++
	}

	rest := args[i:]
	if len(rest) == 0 || rest[0] == "help" {
		a.printUsage()
		return 0
	}

	command := rest[0]
	cmdArgs := rest[1:]
	switch command {
	case "serve":
		return runServerServe(cmdArgs, a.stdout, a.stderr)
	case "server":
		return runServerCommand(cmdArgs, a.stdout, a.stderr)
	case "upgrade":
		return a.cmdUpgrade(cmdArgs, g)
	case "setup":
		return a.cmdSetup(cmdArgs, g)
	case "doctor":
		return a.cmdDoctor(cmdArgs, g)
	case "completion":
		return a.cmdCompletion(cmdArgs, g)
	case "version":
		return a.cmdVersion(cmdArgs, g)
	case "login":
		return a.cmdLogin(cmdArgs, g)
	case "logout":
		return a.cmdLogout(cmdArgs, g)
	case "join":
		return a.cmdJoin(cmdArgs, g)
	case "workspace":
		return a.cmdWorkspace(cmdArgs, g)
	case "role":
		return a.cmdRole(cmdArgs, g)
	case "member":
		return a.cmdMember(cmdArgs, g)
	case "invite":
		return a.cmdInvite(cmdArgs, g)
	case "status":
		return a.cmdStatus(cmdArgs, g)
	case "hosts":
		return a.cmdHosts(cmdArgs, g)
	case "host":
		return a.cmdHost(cmdArgs, g)
	case "topology":
		return a.cmdTopology(cmdArgs, g)
	case "paths":
		return a.cmdPaths(cmdArgs, g)
	case "advisories":
		return a.cmdAdvisories(cmdArgs, g)
	case "findings":
		return a.cmdFindings(cmdArgs, g)
	case "finding":
		return a.cmdFinding(cmdArgs, g)
	case "suppress":
		return a.cmdSuppress(cmdArgs, g)
	case "unsuppress":
		return a.cmdUnsuppress(cmdArgs, g)
	case "resolve":
		return a.cmdResolve(cmdArgs, g)
	case "cases":
		return a.cmdCases(cmdArgs, g)
	case "maintenance":
		return a.cmdMaintenance(cmdArgs, g)
	case "scan":
		return a.cmdScan(cmdArgs, g)
	case "scan-gate":
		return a.cmdScanGate(cmdArgs, g)
	case "k8s":
		return a.cmdK8s(cmdArgs, g)
	case "oci":
		return a.cmdOCI(cmdArgs, g)
	case "triage":
		return a.cmdTriage(cmdArgs, g)
	case "inventory":
		return a.cmdInventory(cmdArgs, g)
	case "compliance":
		return a.cmdCompliance(cmdArgs, g)
	case "crypto":
		return a.cmdCrypto(cmdArgs, g)
	case "audit":
		return a.cmdAudit(cmdArgs, g)
	case "policy":
		return a.cmdPolicy(cmdArgs, g)
	case "config":
		return a.cmdConfig(cmdArgs, g)
	case "logs":
		return a.cmdLogs(cmdArgs, g)
	case "fim":
		return a.cmdFIM(cmdArgs, g)
	case "runtime":
		if len(cmdArgs) > 0 && cmdArgs[0] == "baselines" {
			return a.cmdRuntimeBaselines(cmdArgs[1:], g)
		}
		return a.cmdRuntime(cmdArgs, g)
	case "canary":
		return a.cmdCanary(cmdArgs, g)
	case "rules":
		return a.cmdRules(cmdArgs, g)
	case "ingest":
		return a.cmdIngest(cmdArgs, g)
	case "migrate":
		return a.cmdMigrate(cmdArgs, g)
	case "enroll":
		return a.cmdEnroll(cmdArgs, g)
	case "mcp":
		return a.cmdMCP(cmdArgs, g)
	case "mcp-config":
		return a.cmdMCPConfig(cmdArgs, g)
	case "plugin":
		return a.cmdPlugin(cmdArgs, g)
	case "report":
		return a.cmdReport(cmdArgs, g)
	case "bundle":
		return a.cmdBundle(cmdArgs, g)
	case "export":
		return a.cmdExport(cmdArgs, g)
	case "decoys":
		return a.cmdDecoys(cmdArgs, g)
	case "cloud":
		return a.cmdCloud(cmdArgs, g)
	case "webhooks":
		return a.cmdWebhooks(cmdArgs, g)
	case "events":
		return a.cmdEvents(cmdArgs, g)
	case "scim":
		return a.cmdSCIM(cmdArgs, g)
	case "risk":
		return a.cmdRisk(cmdArgs, g)
	case "grants":
		return a.cmdGrants(cmdArgs, g)
	default:
		if code, handled := a.dispatchPluginCommand(command, cmdArgs, g); handled {
			return code
		}
		fmt.Fprintf(a.stderr, "vulnfrog: unknown command %q\n", command)
		fmt.Fprintln(a.stderr, "run 'vulnfrog help' for usage")
		return 2
	}
}

func leadingDashes(arg string) int {
	n := 0
	for n < len(arg) && arg[n] == '-' {
		n++
	}
	return n
}

func splitGlobalFlag(arg string) (name, value string, hasValue bool) {
	trimmed := strings.TrimLeft(arg, "-")
	if idx := strings.IndexByte(trimmed, '='); idx >= 0 {
		return trimmed[:idx], trimmed[idx+1:], true
	}
	return trimmed, "", false
}

func flagTokenName(arg string) (name string, inline bool) {
	trimmed := strings.TrimLeft(arg, "-")
	if idx := strings.IndexByte(trimmed, '='); idx >= 0 {
		return trimmed[:idx], true
	}
	return trimmed, false
}

func (a *cliApp) printUsage() {
	fmt.Fprint(a.stdout, usageText)
}

const usageText = `vulnfrog - command line client for the VulnFrog server

Usage:
  vulnfrog [global flags] <command> [flags] [args]

Global flags:
  --url string                    Server base URL (overrides config and VULNFROG_URL)
  --key string                    API key (overrides config and VULNFROG_API_KEY)
  --workspace string              Workspace ID (overrides config and VULNFROG_WORKSPACE)
  --client-tls-min-version string Minimum TLS version for client connections (1.2 or 1.3)
  --json                          Emit JSON instead of tables
  -h, --help                      Show this help

Commands:
  Setup
    scan [target] Run a zero-setup read-only Linux or remote SSH security scan
    setup         Interactive first-run setup
    upgrade       Upgrade the vulnfrog binary from verified releases
    version       Print CLI version and build info
    login         Sign in with OAuth device flow (or --key for an API key)
    logout        Revoke tokens and clear saved credentials
    join          Accept a workspace invite and join the server
    status        Show server health and fleet overview
    doctor        Diagnose configuration and connectivity
    completion    Print shell completion scripts

  Workspace administration
    workspace     List, create, use, or delete workspaces
    role          List, create, update, or delete roles
    member        List, set-role, or remove workspace members
    invite        Create, list, or revoke invites

  Fleet
    hosts         List hosts (repeatable --tag filters) or manage host agent tokens
    hosts token-status <host-id>              Show host agent token rotation status
    hosts rotate-token <host-id> --token-out <file> | --stdout
    hosts revoke-token <host-id> --previous | --all --yes
    host <host>   Show host detail, findings, and attack surface
    host move <host> --to <workspace>
    host tag <host> k=v [k2=v2 ...]
    host untag <host> <key> [<key2> ...]
    topology      Show attack surface across the fleet
    paths         Show correlated attack paths (repeatable --tag filters)
    paths explain <host>  Explain a host's risk graph

  Findings
    findings      List findings (repeatable --tag filters)
    finding <id>  Show a finding
    suppress      Suppress a finding
    unsuppress    Remove a suppression
    resolve       Resolve an event-driven finding (logs or runtime)
    cases         List, inspect, acknowledge, and resolve remediation cases
    maintenance   Manage maintenance windows
    scan-gate     Evaluate Trivy SARIF or CycloneDX SBOM against policy
    k8s           Evaluate Kubernetes cluster posture or audit logs
    oci           Scan OCI images from registries, archives, or layouts
    triage        Triage a CVE, package, image, service, or port

  Inventory and compliance
    inventory     Query packages, containers, or services
    compliance    Show compliance summary, evaluate frameworks, export POA&M/OSCAL, or evidence packs
    crypto        Show post-quantum and TLS/SSH crypto posture, graph, plan, or export CBOM
    policy        Show or update workspace policy
    config        Export, validate, or apply declarative config
    advisories    Refresh advisory intel (KEV/EPSS)

  Telemetry
    logs          Query security logs
    audit         Query the audit log
    fim           Show file integrity status
    runtime       Show runtime sensor summary or events
    canary        List or create inert CLI agent-bait canary files
    rules         Validate, import, or backtest custom detection rules
    ingest        Parse and ingest logs (syslog, json, datadog-s3, dns, suricata)

  Enterprise workflow
    export        Export OCSF events
    decoys        Manage host-bound external decoy integrations
    cloud         Import cloud posture scans and view posture and snapshots
    webhooks      Manage unified signed webhooks and delivery history
    events        Pull workspace events with cursor pagination
    scim          Manage SCIM 2.0 tokens and group role mappings
    risk          Manage risk acceptances and OpenVEX export/import
    grants        Create, list, revoke, or audit delegated MCP grants

  Administration
    serve         Run the VulnFrog server in this process
    server        Server administration (init, key, workspace, auth, db, version)
    enroll        Create enrollment tokens, approve pairings, or print commands
                  (create, command, ssh, list, pending, approve, reject)
    mcp           Run stdio MCP bridge for local MCP clients
    mcp-config    Print or write MCP client configuration
    plugin        Manage signed offline CLI plugins (list, verify, pack, install, remove, run)
    migrate       Generate a Wazuh migration plan and parity artifacts
    report        Generate a fleet report
    bundle        Generate keys, sign, and verify offline advisory bundles

Environment:
  VULNFROG_URL                        Server base URL
  VULNFROG_API_KEY                    API key (overrides saved OAuth tokens)
  VULNFROG_WORKSPACE                  Workspace ID
  VULNFROG_CLIENT_TLS_MIN_VERSION     Minimum client TLS version (1.2 or 1.3)
  NO_COLOR                            Disable colored output

Config:
  $XDG_CONFIG_HOME/vulnfrog/config.yaml (defaults to ~/.config/vulnfrog/config.yaml)
`
