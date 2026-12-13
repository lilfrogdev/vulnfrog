package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	deployRemoteAgentBinDir   = "/var/lib/vulnfrog/agent-bin"
	deployReleaseDownloadBase = "https://github.com/lilfrogdev/vulnfrog/releases/latest/download"
	deployRemoteBinary        = "/usr/local/bin/vulnfrog"
	deployRemoteConfig        = "/etc/vulnfrog/server.yaml"
	deployRemoteDataDir       = "/var/lib/vulnfrog"
	deployRemoteDB            = "/var/lib/vulnfrog/vulnfrog.db"
	deployRemoteUnit          = "/etc/systemd/system/vulnfrog-server.service"
	deployRemoteCaddy         = "/etc/vulnfrog/Caddyfile"
	deployRemoteACMEDir       = "/var/lib/vulnfrog/acme-certs"
	deployInstallURL          = "https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh"
	deployHealthTries         = 20
)

var (
	deployAPIKeyPattern        = regexp.MustCompile(`vfk_[A-Za-z0-9_-]+`)
	deployAdminPasswordPattern = regexp.MustCompile(`(?m)^\s*password:\s*(\S+)\s*$`)
)

type deployOptions struct {
	SkipAgentMirror  bool
	Target           string
	SSHPort          int
	SSHIdentity      string
	TLS              string
	Email            string
	BaseURL          string
	Listen           string
	DryRun           bool
	JSON             bool
	LogRetentionDays int
}

type deployRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout string, stderr string, err error)
}

type deployDeps struct {
	LocalAgentBinaries func() map[string]string
	Runner             deployRunner
	Health             *http.Client
	Sleep              func(time.Duration)
	ConfigPath         string
	SaveConfig         func(path string, cfg CLIConfig) error
	LocalBinary        func(goos, goarch string) string
	Random             io.Reader
}

type execDeployRunner struct{}

func (execDeployRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

type deployProfile struct {
	Arch         string
	TLSMode      string
	BaseURL      string
	ListenAddr   string
	Email        string
	ACMEDomain   string
	CookieSecure bool
	BinaryExists bool
	DBExists     bool
	Retention    int
}

type deployResult struct {
	Target      string   `json:"target"`
	TLSMode     string   `json:"tls_mode"`
	BaseURL     string   `json:"base_url"`
	ListenAddr  string   `json:"listen_addr"`
	DryRun      bool     `json:"dry_run"`
	APIKeySaved bool     `json:"api_key_saved"`
	Steps       []string `json:"steps,omitempty"`
	NextSteps   []string `json:"next_steps"`
}

type deployServerYAML struct {
	Server deployServerSection `yaml:"server"`
}

type deployServerSection struct {
	AgentBinaryDir string               `yaml:"agent_binary_dir,omitempty"`
	ListenAddr     string               `yaml:"listen_addr"`
	BaseURL        string               `yaml:"base_url"`
	DBPath         string               `yaml:"db_path"`
	SessionSecret  string               `yaml:"session_secret"`
	CookieSecure   bool                 `yaml:"cookie_secure"`
	LogStore       setupLogStoreSection `yaml:"log_store"`
	TLS            *deployTLSSection    `yaml:"tls,omitempty"`
}

type deployTLSSection struct {
	Mode           string   `yaml:"mode"`
	Domains        []string `yaml:"domains"`
	Email          string   `yaml:"email"`
	CacheDir       string   `yaml:"cache_dir"`
	HTTPListenAddr string   `yaml:"http_listen_addr"`
}

func (a *cliApp) cmdSetupDeploy(opts deployOptions, g globalFlags) int {
	opts.JSON = g.JSON
	configPath, err := a.effectiveConfigPath()
	if err != nil {
		return a.errf("%v", err)
	}
	deps := deployDeps{
		Runner:             execDeployRunner{},
		Health:             a.doctorHTTPClient(),
		Sleep:              a.snooze,
		ConfigPath:         configPath,
		SaveConfig:         saveConfigFile,
		LocalBinary:        localVulnfrogBinary,
		LocalAgentBinaries: localAgentBinaries,
		Random:             rand.Reader,
	}
	return runDeploy(context.Background(), opts, deps, a.stdout, a.stderr)
}

const deployAgentAssets = "vulnfrog-agent-linux-amd64 vulnfrog-agent-linux-arm64"

func localAgentBinaries() map[string]string {
	files := make(map[string]string)
	for _, name := range strings.Fields(deployAgentAssets) {
		path := filepath.Join("bin", name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			files[name] = path
		}
	}
	return files
}

func mirrorDeployAgentBinaries(remote *deployExec, deps deployDeps, localDir string, stderr io.Writer) {
	if deps.LocalAgentBinaries != nil {
		filtered := filterDeployAgentBinaries(deps.LocalAgentBinaries())
		if len(filtered) != 0 {
			if err := uploadDeployAgents(remote, filtered, localDir); err != nil {
				fmt.Fprintf(stderr, "warning: failed to mirror local agent binaries: %v\n", err)
			}
			return
		}
	}
	const script = `set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
base=` + deployReleaseDownloadBase + `
curl -fsSL --max-time 60 "$base/SHA256SUMS" -o release.sums
for asset in ` + deployAgentAssets + `; do
  curl -fsSL --max-time 120 "$base/$asset" -o "$asset"
  awk -v name="$asset" '($2 == name || $2 == "*" name) && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ {print $1 "  " name; n++} END {exit (n != 1)}' release.sums >> SHA256SUMS
done
if command -v sha256sum >/dev/null; then
  sha256sum -c SHA256SUMS
else
  shasum -a 256 -c SHA256SUMS
fi
sudo install -o vulnfrog -g vulnfrog -m 0644 ` + deployAgentAssets + " SHA256SUMS " + deployRemoteAgentBinDir + "/"
	if _, err := remote.mustSSH("mirror agent binaries from GitHub Releases", script); err != nil {
		fmt.Fprintf(stderr, "warning: could not mirror agent binaries from GitHub Releases (offline/airgapped?): %v\n", err)
	}
}

func filterDeployAgentBinaries(files map[string]string) map[string]string {
	if len(files) == 0 {
		return nil
	}
	out := make(map[string]string, len(files))
	for _, name := range strings.Fields(deployAgentAssets) {
		if path, ok := files[name]; ok && strings.TrimSpace(path) != "" {
			out[name] = path
		}
	}
	return out
}

func uploadDeployAgents(remote *deployExec, files map[string]string, localDir string) error {
	var sums strings.Builder
	var names, untouched []string
	for _, name := range strings.Fields(deployAgentAssets) {
		path, ok := files[name]
		if !ok {
			untouched = append(untouched, name)
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", h.Sum(nil), name)
		names = append(names, name)
	}
	manifest := filepath.Join(localDir, "SHA256SUMS")
	if err := os.WriteFile(manifest, []byte(sums.String()), 0600); err != nil {
		return err
	}
	stage := "/tmp/" + filepath.Base(localDir) + "-agents"
	if _, err := remote.mustSSH("stage agent binaries", "mkdir -m 0700 "+posixQuote(stage)); err != nil {
		return err
	}
	cleanup := "rm -rf " + posixQuote(stage)
	for _, name := range append(names, "SHA256SUMS") {
		path := files[name]
		if name == "SHA256SUMS" {
			path = manifest
		}
		if _, err := remote.mustSCP("upload "+name, path, stage+"/"+name); err != nil {
			remote.mustSSH("clean up agent staging directory", cleanup)
			return err
		}
	}
	preserve := ""
	if len(untouched) > 0 {
		preserve = "for asset in " + strings.Join(untouched, " ") + "; do " +
			"if sudo test -f " + deployRemoteAgentBinDir + "/\"$asset\" && sudo test -f " + deployRemoteAgentBinDir + "/SHA256SUMS; then " +
			"sudo awk -v name=\"$asset\" '($2 == name || $2 == \"*\" name) && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ {print $1 \"  \" name; exit}' " + deployRemoteAgentBinDir + "/SHA256SUMS >> SHA256SUMS; " +
			"fi; done && "
	}
	script := "trap " + posixQuote(cleanup) + " EXIT && cd " + posixQuote(stage) + " && " + preserve + "sudo install -o vulnfrog -g vulnfrog -m 0644 " + strings.Join(names, " ") + " SHA256SUMS " + deployRemoteAgentBinDir + "/"
	_, err := remote.mustSSH("install agent binaries", script)
	return err
}

func localVulnfrogBinary(goos, goarch string) string {
	if goos != "linux" || goarch == "" {
		return ""
	}
	candidates := []string{
		filepath.Join("bin", "vulnfrog-linux-"+goarch),
	}
	if runtime.GOOS == goos && runtime.GOARCH == goarch {
		if exe, err := os.Executable(); err == nil {
			candidates = append([]string{exe}, candidates...)
		}
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func validateDeployTarget(target string) error {
	if target == "" {
		return errors.New("--deploy requires user@host")
	}
	if strings.HasPrefix(target, "-") {
		return fmt.Errorf("invalid --deploy target %q: must not start with '-'", target)
	}
	if strings.Count(target, "@") != 1 {
		return fmt.Errorf("invalid --deploy target %q: expected user@host", target)
	}
	user, host, _ := strings.Cut(target, "@")
	if user == "" || host == "" {
		return fmt.Errorf("invalid --deploy target %q: user and host are required", target)
	}
	if strings.HasPrefix(user, "-") || strings.HasPrefix(host, "-") {
		return fmt.Errorf("invalid --deploy target %q: user and host must not start with '-'", target)
	}
	if deployHasUnsafeChars(target) {
		return fmt.Errorf("invalid --deploy target %q: contains whitespace, control, or shell metacharacters", target)
	}
	return nil
}

func validateDeployOptions(opts deployOptions) error {
	if err := validateDeployTarget(strings.TrimSpace(opts.Target)); err != nil {
		return err
	}
	if opts.SSHPort < 1 || opts.SSHPort > 65535 {
		return fmt.Errorf("invalid --ssh-port %d (must be 1..65535)", opts.SSHPort)
	}
	if identity := opts.SSHIdentity; identity != "" {
		if strings.HasPrefix(identity, "-") {
			return errors.New("invalid --ssh-identity: must not start with '-'")
		}
		if deployHasControlChars(identity) {
			return errors.New("invalid --ssh-identity: must not contain control characters")
		}
	}
	if listen := strings.TrimSpace(opts.Listen); listen != "" {
		_, port, err := net.SplitHostPort(listen)
		if err != nil {
			return fmt.Errorf("invalid --listen %q: expected host:port", opts.Listen)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid --listen %q: port must be 1..65535", opts.Listen)
		}
	}
	email := opts.Email
	if email == "" {
		email = "admin@vulnfrog.local"
	}
	if !strings.Contains(email, "@") || deployHasUnsafeChars(email) {
		return fmt.Errorf("invalid --email %q", email)
	}
	mode := strings.ToLower(strings.TrimSpace(opts.TLS))
	switch mode {
	case "", "acme", "tailscale", "caddy", "none":
	default:
		return fmt.Errorf("invalid --tls %q (use acme, tailscale, caddy, or none)", opts.TLS)
	}
	if opts.BaseURL != "" {
		if err := validateServerURL(opts.BaseURL); err != nil {
			return err
		}
	}
	if mode == "acme" {
		if opts.BaseURL == "" {
			return errors.New("--tls acme requires --base-url https://<public-domain>")
		}
		u, err := url.Parse(strings.TrimSpace(opts.BaseURL))
		if err != nil || !strings.EqualFold(u.Scheme, "https") {
			return errors.New("--tls acme requires an https:// base URL")
		}
		host := u.Hostname()
		if !isValidACMEDomain(host) {
			return fmt.Errorf("--tls acme requires a public domain in --base-url, got %q", host)
		}
	}
	return nil
}

func deployHasUnsafeChars(s string) bool {
	if deployHasControlChars(s) {
		return true
	}
	return strings.ContainsAny(s, " \t\r\n;|&$`'\"\\()<>*?{}[]/~!#")
}

func deployHasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isValidACMEDomain(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || strings.Contains(host, "*") || !strings.Contains(host, ".") {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return false
	}
	return true
}

func isPublicHTTPSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return isValidACMEDomain(u.Hostname())
}

func deployTargetHost(target string) string {
	_, host, ok := strings.Cut(strings.TrimSpace(target), "@")
	if !ok {
		return ""
	}
	return host
}

func buildDeployProfile(opts deployOptions, arch string, tailscaleActive bool, tailscaleDNS string, binaryExists, dbExists bool) deployProfile {
	email := strings.TrimSpace(opts.Email)
	if email == "" {
		email = "admin@vulnfrog.local"
	}
	baseURL := strings.TrimSpace(opts.BaseURL)
	mode := strings.ToLower(strings.TrimSpace(opts.TLS))
	if mode == "" {
		switch {
		case isPublicHTTPSURL(baseURL):
			mode = "acme"
		case tailscaleActive:
			mode = "tailscale"
		default:
			mode = "none"
		}
	}
	profile := deployProfile{
		Arch:         arch,
		TLSMode:      mode,
		Email:        email,
		BaseURL:      baseURL,
		BinaryExists: binaryExists,
		DBExists:     dbExists,
		Retention:    opts.LogRetentionDays,
	}
	switch mode {
	case "acme":
		profile.ListenAddr = ":443"
		profile.CookieSecure = true
		if u, err := url.Parse(baseURL); err == nil {
			profile.ACMEDomain = strings.TrimSuffix(u.Hostname(), ".")
		}
	case "tailscale":
		profile.ListenAddr = "127.0.0.1:8080"
		profile.CookieSecure = true
		if profile.BaseURL == "" && tailscaleDNS != "" {
			profile.BaseURL = "https://" + strings.TrimSuffix(strings.TrimSpace(tailscaleDNS), ".")
		}
	case "caddy":
		profile.ListenAddr = "127.0.0.1:8080"
		if listen := strings.TrimSpace(opts.Listen); listen != "" {
			profile.ListenAddr = listen
		}
		if profile.BaseURL == "" {
			profile.BaseURL = "https://" + deployTargetHost(opts.Target)
		}
		profile.CookieSecure = strings.HasPrefix(strings.ToLower(profile.BaseURL), "https://")
	default:
		profile.ListenAddr = "127.0.0.1:8080"
		if listen := strings.TrimSpace(opts.Listen); listen != "" {
			profile.ListenAddr = listen
		}
		profile.CookieSecure = strings.HasPrefix(strings.ToLower(profile.BaseURL), "https://")
	}
	if profile.BaseURL == "" {
		host := deployTargetHost(opts.Target)
		profile.BaseURL = "http://" + host + ":8080"
	}
	return profile
}

func renderDeployServerYAML(profile deployProfile, secret string) (string, error) {
	doc := deployServerYAML{Server: deployServerSection{
		ListenAddr:     profile.ListenAddr,
		BaseURL:        profile.BaseURL,
		DBPath:         deployRemoteDB,
		AgentBinaryDir: deployRemoteAgentBinDir,
		SessionSecret:  secret,
		CookieSecure:   profile.CookieSecure,
		LogStore:       setupLogStoreSection{RetentionDays: profile.Retention},
	}}
	if profile.TLSMode == "acme" {
		doc.Server.TLS = &deployTLSSection{
			Mode:           "acme",
			Domains:        []string{profile.ACMEDomain},
			Email:          profile.Email,
			CacheDir:       deployRemoteACMEDir,
			HTTPListenAddr: ":80",
		}
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func renderDeployServiceUnit(profile deployProfile) string {
	capabilities := ""
	readWritePaths := deployRemoteDataDir
	if profile.TLSMode == "acme" {
		capabilities = "CAP_NET_BIND_SERVICE"
		readWritePaths = deployRemoteDataDir + " " + deployRemoteACMEDir
	}
	return fmt.Sprintf(`[Unit]
Description=Vulnfrog server
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vulnfrog
Group=vulnfrog
WorkingDirectory=%s
ExecStart=%s serve --config %s
Restart=always
RestartSec=5
TimeoutStopSec=30
StateDirectory=vulnfrog
StateDirectoryMode=0750
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
RemoveIPC=true
CapabilityBoundingSet=%s
AmbientCapabilities=%s
UMask=0077
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ReadWritePaths=%s

[Install]
WantedBy=multi-user.target
`, deployRemoteDataDir, deployRemoteBinary, deployRemoteConfig, capabilities, capabilities, readWritePaths)
}

func posixQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

var deploySSHOptions = []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15"}

func deploySSHArgs(opts deployOptions, remoteCommand string) []string {
	args := []string{"-p", strconv.Itoa(opts.SSHPort)}
	args = append(args, deploySSHOptions...)
	if opts.SSHIdentity != "" {
		args = append(args, "-i", opts.SSHIdentity)
	}
	args = append(args, "--", opts.Target, remoteCommand)
	return args
}

func deploySCPArgs(opts deployOptions, localPath, remotePath string) []string {
	args := []string{"-P", strconv.Itoa(opts.SSHPort)}
	args = append(args, deploySSHOptions...)
	if opts.SSHIdentity != "" {
		args = append(args, "-i", opts.SSHIdentity)
	}
	args = append(args, "--", localPath, opts.Target+":"+remotePath)
	return args
}

func formatDeployCommand(name string, args []string) string {
	return strings.TrimSpace(name + " " + strings.Join(args, " "))
}

func deployProbeScript() string {
	return strings.Join([]string{
		`printf 'VF_OS=%s\n' "$(uname -s)"`,
		`printf 'VF_ARCH=%s\n' "$(uname -m)"`,
		`if command -v tailscale >/dev/null 2>&1 && tailscale status >/dev/null 2>&1; then`,
		`  printf 'VF_TAILSCALE=1\n'`,
		`  printf 'VF_TAILSCALE_DNS=%s\n' "$(tailscale status --json 2>/dev/null | grep -o '"DNSName"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n1 | sed 's/.*"\([^"]*\)"$/\1/' | sed 's/\.$//')"`,
		`else`,
		`  printf 'VF_TAILSCALE=0\n'`,
		`fi`,
		`if [ -x ` + deployRemoteBinary + ` ]; then printf 'VF_BINARY=1\n'; else printf 'VF_BINARY=0\n'; fi`,
		`if sudo -n test -e ` + deployRemoteDB + ` 2>/dev/null || [ -e ` + deployRemoteDB + ` ]; then printf 'VF_DB=1\n'; else printf 'VF_DB=0\n'; fi`,
	}, "\n")
}

func parseDeployProbe(out string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.HasPrefix(key, "VF_") {
			values[key] = value
		}
	}
	return values
}

func normalizeDeployArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		return ""
	}
}

func deployListenPort(listenAddr string) string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return "8080"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "8080"
	}
	return port
}

func randomDeployHex(r io.Reader, n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func runDeploy(ctx context.Context, opts deployOptions, deps deployDeps, stdout, stderr io.Writer) int {
	opts.Target = strings.TrimSpace(opts.Target)
	opts.TLS = strings.ToLower(strings.TrimSpace(opts.TLS))
	if opts.Email == "" {
		opts.Email = "admin@vulnfrog.local"
	}
	if opts.SSHPort == 0 {
		opts.SSHPort = 22
	}
	if err := validateDeployOptions(opts); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 2
	}
	if deps.Sleep == nil {
		deps.Sleep = time.Sleep
	}
	if deps.SaveConfig == nil {
		deps.SaveConfig = saveConfigFile
	}
	if deps.LocalAgentBinaries == nil {
		deps.LocalAgentBinaries = localAgentBinaries
	}
	if deps.LocalBinary == nil {
		deps.LocalBinary = localVulnfrogBinary
	}
	if deps.Health == nil {
		deps.Health = &http.Client{Timeout: 10 * time.Second}
	}
	if deps.Random == nil {
		deps.Random = rand.Reader
	}

	progress := stdout
	if opts.JSON {
		progress = stderr
	}

	if opts.DryRun {
		profile := buildDeployProfile(opts, "", opts.TLS == "tailscale", "", false, false)
		return printDeployPlan(opts, profile, stdout, stderr)
	}

	profile, err := probeDeploy(ctx, opts, deps)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}

	remote := &deployExec{ctx: ctx, opts: opts, deps: deps, out: progress}
	fmt.Fprintf(progress, "Deploying Vulnfrog to %s (tls=%s, arch=%s)\n", opts.Target, profile.TLSMode, profile.Arch)

	stageID, err := randomDeployHex(deps.Random, 8)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: generate staging id: %v\n", err)
		return 1
	}
	stage := "/tmp/vulnfrog-deploy-" + stageID
	if _, err := remote.mustSSH("create staging directory", "install -d -m 0700 "+posixQuote(stage)); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}

	if !profile.BinaryExists {
		if local := deps.LocalBinary("linux", profile.Arch); local != "" {
			if _, err := remote.mustSCP("upload vulnfrog binary", local, stage+"/vulnfrog"); err != nil {
				fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
				return 1
			}
			script := "sudo install -m 0755 " + posixQuote(stage+"/vulnfrog") + " " + deployRemoteBinary +
				" && rm -f " + posixQuote(stage+"/vulnfrog")
			if _, err := remote.mustSSH("install vulnfrog binary", script); err != nil {
				fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
				return 1
			}
		} else {
			script := "curl -fsSL " + deployInstallURL + " | sudo sh -s -- --dir /usr/local/bin"
			if _, err := remote.mustSSH("install vulnfrog binary", script); err != nil {
				fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
				return 1
			}
		}
	}

	secret, err := randomDeployHex(deps.Random, 32)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: generate session secret: %v\n", err)
		return 1
	}
	serverYAML, err := renderDeployServerYAML(profile, secret)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: render server config: %v\n", err)
		return 1
	}
	unit := renderDeployServiceUnit(profile)

	localDir, err := os.MkdirTemp("", "vulnfrog-deploy-")
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: create local staging directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(localDir)
	serverLocal := filepath.Join(localDir, "server.yaml")
	unitLocal := filepath.Join(localDir, "vulnfrog-server.service")
	if err := writeSetupFile(serverLocal, serverYAML, 0o600); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: write %s: %v\n", serverLocal, err)
		return 1
	}
	if err := writeSetupFile(unitLocal, unit, 0o644); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: write %s: %v\n", unitLocal, err)
		return 1
	}
	if profile.TLSMode == "caddy" {
		caddyLocal := filepath.Join(localDir, "Caddyfile")
		if err := writeSetupFile(caddyLocal, setupCaddyfile(profile.BaseURL, profile.ListenAddr), 0o644); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: write %s: %v\n", caddyLocal, err)
			return 1
		}
	}
	if _, err := remote.mustSCP("upload server config", serverLocal, stage+"/server.yaml"); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}
	if _, err := remote.mustSCP("upload systemd unit", unitLocal, stage+"/vulnfrog-server.service"); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}
	if profile.TLSMode == "caddy" {
		if _, err := remote.mustSCP("upload Caddyfile", filepath.Join(localDir, "Caddyfile"), stage+"/Caddyfile"); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 1
		}
	}

	installLines := []string{
		"(sudo useradd --system --home " + deployRemoteDataDir + " --shell /usr/sbin/nologin vulnfrog 2>/dev/null || true)",
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 " + deployRemoteDataDir,
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 " + deployRemoteAgentBinDir,
		"sudo install -d -o root -g vulnfrog -m 0750 /etc/vulnfrog",
	}
	if profile.TLSMode == "acme" {
		installLines = append(installLines, "sudo install -d -o vulnfrog -g vulnfrog -m 0700 "+deployRemoteACMEDir)
	}
	installLines = append(installLines,
		"sudo install -o root -g vulnfrog -m 0640 "+posixQuote(stage+"/server.yaml")+" "+deployRemoteConfig,
		"sudo install -o root -g root -m 0644 "+posixQuote(stage+"/vulnfrog-server.service")+" "+deployRemoteUnit,
	)
	if profile.TLSMode == "caddy" {
		installLines = append(installLines, "sudo install -o root -g root -m 0644 "+posixQuote(stage+"/Caddyfile")+" "+deployRemoteCaddy)
	}
	installLines = append(installLines, "rm -rf "+posixQuote(stage))
	cleanupTrap := `trap "rm -rf ` + stage + `" EXIT`
	if _, err := remote.mustSSH("install server config", cleanupTrap+" && "+strings.Join(installLines, " && ")); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}

	apiKey := ""
	adminPassword := ""
	if !profile.DBExists {
		initCmd := "sudo -u vulnfrog " + deployRemoteBinary + " server init --config " + deployRemoteConfig +
			" --email " + posixQuote(opts.Email)
		initOut, err := remote.mustSSH("initialize vulnfrog database", initCmd)
		if err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 1
		}
		apiKey = deployAPIKeyPattern.FindString(initOut)
		if match := deployAdminPasswordPattern.FindStringSubmatch(initOut); match != nil {
			adminPassword = match[1]
		}
		if adminPassword != "" {
			fmt.Fprintf(progress, "created admin %s\n  password: %s\n\n", opts.Email, adminPassword)
		}
	}

	saved := false
	if apiKey != "" {
		if err := deps.SaveConfig(deps.ConfigPath, CLIConfig{ServerURL: profile.BaseURL, APIKey: apiKey}); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: save CLI credentials: %v\n", err)
			printDeployKeyRecovery(stderr, deps.ConfigPath, profile.BaseURL, apiKey)
			return 1
		}
		saved = true
	}
	failAfterInit := func(err error) int {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		if apiKey != "" {
			printDeployKeyRecovery(stderr, deps.ConfigPath, profile.BaseURL, apiKey)
		}
		return 1
	}

	if !opts.SkipAgentMirror {
		mirrorDeployAgentBinaries(remote, deps, localDir, stderr)
	}
	serviceCmd := "sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-server && sudo systemctl restart vulnfrog-server"
	if _, err := remote.mustSSH("enable and start vulnfrog service", serviceCmd); err != nil {
		return failAfterInit(err)
	}

	if profile.TLSMode == "tailscale" {
		script := "sudo tailscale serve --bg " + deployListenPort(profile.ListenAddr)
		if _, err := remote.mustSSH("configure tailscale serve", script); err != nil {
			return failAfterInit(err)
		}
	}

	if deployNeedsRemoteHealthCheck(profile) {
		if err := waitForDeployHealthRemote(ctx, remote, profile.ListenAddr); err != nil {
			return failAfterInit(err)
		}
	} else if err := waitForDeployHealth(ctx, deps, profile.BaseURL); err != nil {
		return failAfterInit(err)
	}

	nextSteps := deployNextSteps(profile.BaseURL)
	if profile.TLSMode == "caddy" {
		nextSteps = append(nextSteps, deployCaddyNextSteps(profile.BaseURL, profile.ListenAddr)...)
	}
	result := deployResult{
		Target:      opts.Target,
		TLSMode:     profile.TLSMode,
		BaseURL:     profile.BaseURL,
		ListenAddr:  profile.ListenAddr,
		APIKeySaved: saved,
		NextSteps:   nextSteps,
	}
	if opts.JSON {
		if err := writeJSONOut(stdout, result); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 1
		}
		return 0
	}
	printDeploySummary(stdout, result, saved, profile.DBExists, deps.ConfigPath)
	return 0
}

func probeDeploy(ctx context.Context, opts deployOptions, deps deployDeps) (deployProfile, error) {
	out, errOut, err := deps.Runner.Run(ctx, "ssh", deploySSHArgs(opts, deployProbeScript())...)
	if err != nil {
		return deployProfile{}, fmt.Errorf("probe remote host: %v: %s", err, strings.TrimSpace(errOut))
	}
	values := parseDeployProbe(out)
	if osName := strings.ToLower(strings.TrimSpace(values["VF_OS"])); osName != "linux" {
		return deployProfile{}, fmt.Errorf("remote host must run Linux, detected %q", values["VF_OS"])
	}
	arch := normalizeDeployArch(values["VF_ARCH"])
	if arch == "" {
		return deployProfile{}, fmt.Errorf("unsupported remote architecture %q (use amd64 or arm64)", values["VF_ARCH"])
	}
	tailscaleActive := values["VF_TAILSCALE"] == "1"
	return buildDeployProfile(
		opts,
		arch,
		tailscaleActive,
		values["VF_TAILSCALE_DNS"],
		values["VF_BINARY"] == "1",
		values["VF_DB"] == "1",
	), nil
}

func waitForDeployHealth(ctx context.Context, deps deployDeps, baseURL string) error {
	healthURL := strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/api/v1/health"
	delay := 500 * time.Millisecond
	var lastErr error
	for attempt := 1; attempt <= deployHealthTries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err != nil {
			return fmt.Errorf("build health request: %w", err)
		}
		req.Header.Set("Accept", "application/json")
		resp, err := deps.Health.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("%s returned HTTP %d", healthURL, resp.StatusCode)
		} else {
			lastErr = err
		}
		if attempt < deployHealthTries {
			deps.Sleep(delay)
			if delay < 3*time.Second {
				delay *= 2
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no response")
	}
	return fmt.Errorf("server did not become healthy at %s: %v", healthURL, lastErr)
}

func deployNeedsRemoteHealthCheck(profile deployProfile) bool {
	if !isLoopbackListenAddr(profile.ListenAddr) {
		return false
	}
	return profile.TLSMode == "none" || profile.TLSMode == "caddy"
}

func deployRemoteHealthURL(listenAddr string) string {
	return "http://" + net.JoinHostPort("127.0.0.1", deployListenPort(listenAddr)) + "/api/v1/health"
}

func waitForDeployHealthRemote(ctx context.Context, remote *deployExec, listenAddr string) error {
	healthURL := deployRemoteHealthURL(listenAddr)
	script := "curl -fsS " + posixQuote(healthURL) + " >/dev/null"
	fmt.Fprintf(remote.out, "  ssh: verify health at %s\n", healthURL)
	delay := 500 * time.Millisecond
	var lastErr error
	for attempt := 1; attempt <= deployHealthTries; attempt++ {
		_, stderr, err := remote.deps.Runner.Run(ctx, "ssh", deploySSHArgs(remote.opts, script)...)
		if err == nil {
			return nil
		}
		lastErr = fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr))
		if attempt < deployHealthTries {
			remote.deps.Sleep(delay)
			if delay < 3*time.Second {
				delay *= 2
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no response")
	}
	return fmt.Errorf("server did not become healthy at %s: %v", healthURL, lastErr)
}

func printDeployKeyRecovery(w io.Writer, configPath, baseURL, apiKey string) {
	fmt.Fprintln(w, "Bootstrap API key minted by this deploy (re-running deploy skips init):")
	fmt.Fprintf(w, "  server_url: %s\n", baseURL)
	fmt.Fprintf(w, "  api_key:    %s\n", apiKey)
	fmt.Fprintf(w, "  config:     %s\n", configPath)
	fmt.Fprintf(w, "  vulnfrog login --url %s --key %s\n", baseURL, apiKey)
}

func deployCaddyNextSteps(baseURL, listenAddr string) []string {
	upstream, _ := setupUpstreamAndPort(listenAddr)
	from := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return []string{
		"install Caddy on the server, then run: sudo caddy run --config " + deployRemoteCaddy,
		"or reverse-proxy directly: caddy reverse-proxy --from " + from + " --to " + upstream,
	}
}

func deployNextSteps(baseURL string) []string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return []string{
		"vulnfrog doctor",
		"vulnfrog mcp-config --write",
		baseURL + "/mcp",
	}
}

func printDeploySummary(w io.Writer, result deployResult, saved, dbExisted bool, configPath string) {
	fmt.Fprintf(w, "Vulnfrog deploy complete: %s (tls=%s)\n", result.BaseURL, result.TLSMode)
	if saved {
		fmt.Fprintf(w, "Saved CLI credentials to %s (0600)\n", configPath)
	} else if dbExisted {
		fmt.Fprintln(w, "Server database was already initialized; existing credentials were kept.")
		fmt.Fprintf(w, "Sign in with:\n  vulnfrog login %s\n", result.BaseURL)
	} else {
		fmt.Fprintf(w, "No API key was minted; sign in with:\n  vulnfrog login %s\n", result.BaseURL)
	}
	fmt.Fprintln(w, "Next steps:")
	for _, step := range result.NextSteps {
		fmt.Fprintf(w, "  %s\n", step)
	}
}

type deployExec struct {
	ctx  context.Context
	opts deployOptions
	deps deployDeps
	out  io.Writer
}

func (e *deployExec) mustSSH(desc, script string) (string, error) {
	fmt.Fprintf(e.out, "  ssh: %s\n", desc)
	stdout, stderr, err := e.deps.Runner.Run(e.ctx, "ssh", deploySSHArgs(e.opts, script)...)
	if err != nil {
		return stdout, fmt.Errorf("%s: %w: %s", desc, err, strings.TrimSpace(stderr))
	}
	return stdout, nil
}

func (e *deployExec) mustSCP(desc, localPath, remotePath string) (string, error) {
	fmt.Fprintf(e.out, "  scp: %s\n", desc)
	stdout, stderr, err := e.deps.Runner.Run(e.ctx, "scp", deploySCPArgs(e.opts, localPath, remotePath)...)
	if err != nil {
		return stdout, fmt.Errorf("%s: %w: %s", desc, err, strings.TrimSpace(stderr))
	}
	return stdout, nil
}

func printDeployPlan(opts deployOptions, profile deployProfile, stdout, stderr io.Writer) int {
	stage := "/tmp/vulnfrog-deploy-<random>"
	steps := []string{
		"probe remote host: " + formatDeployCommand("ssh", deploySSHArgs(opts, "<probe script>")),
		"create staging directory: " + formatDeployCommand("ssh", deploySSHArgs(opts, "install -d -m 0700 "+posixQuote(stage))),
	}
	if profile.BinaryExists {
		steps = append(steps, "install vulnfrog: skipped ("+deployRemoteBinary+" already exists)")
	} else {
		steps = append(steps, "install vulnfrog: "+formatDeployCommand("ssh", deploySSHArgs(opts, "curl -fsSL "+deployInstallURL+" | sudo sh -s -- --dir /usr/local/bin"))+" (or scp a local bin/vulnfrog-linux-<arch> when present)")
	}
	steps = append(steps,
		fmt.Sprintf("render server config locally (tls=%s, listen_addr=%s, base_url=%s)", profile.TLSMode, profile.ListenAddr, profile.BaseURL),
		"upload server config: "+formatDeployCommand("scp", deploySCPArgs(opts, "<local>/server.yaml", stage+"/server.yaml")),
		"upload systemd unit: "+formatDeployCommand("scp", deploySCPArgs(opts, "<local>/vulnfrog-server.service", stage+"/vulnfrog-server.service")),
	)
	if profile.TLSMode == "caddy" {
		upstream, _ := setupUpstreamAndPort(profile.ListenAddr)
		steps = append(steps,
			"render Caddyfile locally (reverse_proxy "+upstream+")",
			"upload Caddyfile: "+formatDeployCommand("scp", deploySCPArgs(opts, "<local>/Caddyfile", stage+"/Caddyfile")),
		)
	}
	prepare := "(sudo useradd --system --home " + deployRemoteDataDir + " --shell /usr/sbin/nologin vulnfrog 2>/dev/null || true) && " +
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 " + deployRemoteDataDir + " && " +
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 " + deployRemoteAgentBinDir + " && " +
		"sudo install -d -o root -g vulnfrog -m 0750 /etc/vulnfrog"
	if profile.TLSMode == "acme" {
		prepare += " && sudo install -d -o vulnfrog -g vulnfrog -m 0700 " + deployRemoteACMEDir
	}
	steps = append(steps, "prepare system user and directories: "+formatDeployCommand("ssh", deploySSHArgs(opts, prepare)))
	install := "sudo install -o root -g vulnfrog -m 0640 " + posixQuote(stage+"/server.yaml") + " " + deployRemoteConfig +
		" && sudo install -o root -g root -m 0644 " + posixQuote(stage+"/vulnfrog-server.service") + " " + deployRemoteUnit
	if profile.TLSMode == "caddy" {
		install += " && sudo install -o root -g root -m 0644 " + posixQuote(stage+"/Caddyfile") + " " + deployRemoteCaddy
	}
	install += " && rm -rf " + posixQuote(stage)
	steps = append(steps, "install config and unit: "+formatDeployCommand("ssh", deploySSHArgs(opts, install)))
	if profile.TLSMode == "acme" {
		steps = append(steps, "systemd capabilities: AmbientCapabilities=CAP_NET_BIND_SERVICE CapabilityBoundingSet=CAP_NET_BIND_SERVICE ReadWritePaths="+deployRemoteDataDir+" "+deployRemoteACMEDir)
	} else {
		steps = append(steps, "systemd capabilities: CapabilityBoundingSet= AmbientCapabilities=")
	}
	if profile.DBExists {
		steps = append(steps, "initialize database: skipped ("+deployRemoteDB+" already exists)")
	} else {
		steps = append(steps, "initialize database (idempotent; skipped when "+deployRemoteDB+" exists): "+formatDeployCommand("ssh", deploySSHArgs(opts, "sudo -u vulnfrog "+deployRemoteBinary+" server init --config "+deployRemoteConfig+" --email "+posixQuote(opts.Email))))
	}
	if opts.SkipAgentMirror {
		steps = append(steps, "mirror agent binaries: skipped (--skip-agent-mirror)")
	} else {
		steps = append(steps, "mirror agent binaries: local builds or verified GitHub Releases into "+deployRemoteAgentBinDir+" (best effort)")
	}
	steps = append(steps, "enable service: "+formatDeployCommand("ssh", deploySSHArgs(opts, "sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-server && sudo systemctl restart vulnfrog-server")))
	if profile.TLSMode == "tailscale" {
		steps = append(steps, "tailscale serve: "+formatDeployCommand("ssh", deploySSHArgs(opts, "sudo tailscale serve --bg "+deployListenPort(profile.ListenAddr))))
	}
	if deployNeedsRemoteHealthCheck(profile) {
		steps = append(steps, "health check (over SSH): "+formatDeployCommand("ssh", deploySSHArgs(opts, "curl -fsS "+posixQuote(deployRemoteHealthURL(profile.ListenAddr))+" >/dev/null")))
	} else {
		steps = append(steps, "health check: GET "+strings.TrimRight(profile.BaseURL, "/")+"/api/v1/health")
	}
	nextSteps := deployNextSteps(profile.BaseURL)
	if profile.TLSMode == "caddy" {
		nextSteps = append(nextSteps, deployCaddyNextSteps(profile.BaseURL, profile.ListenAddr)...)
	}
	steps = append(steps, "next steps: "+strings.Join(nextSteps, "; "))

	if opts.JSON {
		result := deployResult{
			Target:     opts.Target,
			TLSMode:    profile.TLSMode,
			BaseURL:    profile.BaseURL,
			ListenAddr: profile.ListenAddr,
			DryRun:     true,
			Steps:      steps,
			NextSteps:  nextSteps,
		}
		if err := writeJSONOut(stdout, result); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "Vulnfrog deploy plan for %s (dry run; nothing will run or be written)\n", opts.Target)
	fmt.Fprintf(stdout, "  tls: %s\n  base URL: %s\n  listen: %s\n", profile.TLSMode, profile.BaseURL, profile.ListenAddr)
	for i, step := range steps {
		fmt.Fprintf(stdout, "  %d. %s\n", i+1, step)
	}
	return 0
}
