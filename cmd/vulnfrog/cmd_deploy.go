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

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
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
	deployRemoteAgentBinary   = "/usr/local/bin/vulnfrog-agent"
	deployRemoteAgentConfig   = "/etc/vulnfrog/agent.yaml"
	deployRemoteAgentStateDir = "/var/lib/vulnfrog-agent"
	deployRemoteAgentToken    = "/var/lib/vulnfrog-agent/agent.token"
	deployRemoteAgentUnit     = "/etc/systemd/system/vulnfrog-agent.service"
	deployInstallURL          = "https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh"
	deployHealthTries         = 20
)

var (
	deployAPIKeyPattern        = regexp.MustCompile(`vfk_[A-Za-z0-9_-]+`)
	deploySecretTokenPattern   = regexp.MustCompile(`vf[kfea]_[A-Za-z0-9_-]+`)
	deployAdminPasswordPattern = regexp.MustCompile(`(?m)^\s*password:\s*(\S+)\s*$`)
	deployEnrolledHostPattern  = regexp.MustCompile(`(?m)^Enrolled host\s+(\S+)\s+in workspace\b`)
)

type deployOptions struct {
	SkipAgentMirror       bool
	Target                string
	SSHPort               int
	SSHIdentity           string
	TLS                   string
	TLSMinVersion         string
	TLSOutboundMinVersion string
	AgentTLSMinVersion    string
	ClientTLSMinVersion   uint16
	Profile               string
	AlertSeverity         string
	InstallAgent          bool
	SkipAgentInstall      bool
	Email                 string
	BaseURL               string
	Listen                string
	DryRun                bool
	JSON                  bool
	LogRetentionDays      int
}

type deployRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout string, stderr string, err error)
}

type deployStdinRunner interface {
	RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (stdout string, stderr string, err error)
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

func (execDeployRunner) RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

type deployProfile struct {
	Arch                      string
	Profile                   string
	TLSMode                   string
	TLSMinVersion             string
	TLSOutboundMinVersion     string
	AgentTLSMinVersion        string
	BaseURL                   string
	ListenAddr                string
	Email                     string
	ACMEDomain                string
	AlertSeverity             string
	CookieSecure              bool
	AllowHTTPBootstrap        bool
	BinaryExists              bool
	DBExists                  bool
	ConfigExists              bool
	AgentBinaryExists         bool
	AgentTokenExists          bool
	BinarySupportsTLSMin      bool
	AgentBinarySupportsTLSMin bool
	InstallAgent              bool
	Retention                 int
}

type deployProbeState struct {
	ConfigExists              bool
	AgentBinaryExists         bool
	AgentTokenExists          bool
	ServerTLSMin              string
	ServerTLSOutboundMin      string
	AgentTLSMin               string
	BinarySupportsTLSMin      bool
	AgentBinarySupportsTLSMin bool
}

type deployResult struct {
	Target                   string   `json:"target"`
	Profile                  string   `json:"profile,omitempty"`
	TLSMode                  string   `json:"tls_mode"`
	BaseURL                  string   `json:"base_url"`
	ListenAddr               string   `json:"listen_addr"`
	AlertSeverity            string   `json:"alert_severity,omitempty"`
	DryRun                   bool     `json:"dry_run"`
	APIKeySaved              bool     `json:"api_key_saved"`
	ServerReady              bool     `json:"server_ready,omitempty"`
	AgentInstalled           bool     `json:"agent_installed,omitempty"`
	AgentEnrolled            bool     `json:"agent_enrolled,omitempty"`
	EnrolledHostID           string   `json:"enrolled_host_id,omitempty"`
	FirstSnapshotObserved    bool     `json:"first_snapshot_observed,omitempty"`
	FirstSnapshotStatus      string   `json:"first_snapshot_status,omitempty"`
	BootstrapCredentialsFile string   `json:"bootstrap_credentials_file,omitempty"`
	Steps                    []string `json:"steps,omitempty"`
	NextSteps                []string `json:"next_steps"`
}

type deployServerYAML struct {
	Server      deployServerSection      `yaml:"server"`
	Declarative *setupDeclarativeSection `yaml:"declarative,omitempty"`
}

type deployServerSection struct {
	AgentBinaryDir     string               `yaml:"agent_binary_dir,omitempty"`
	ListenAddr         string               `yaml:"listen_addr"`
	BaseURL            string               `yaml:"base_url"`
	DBPath             string               `yaml:"db_path"`
	SessionSecret      string               `yaml:"session_secret"`
	CookieSecure       bool                 `yaml:"cookie_secure"`
	AllowHTTPBootstrap *bool                `yaml:"allow_http_bootstrap,omitempty"`
	LogStore           setupLogStoreSection `yaml:"log_store"`
	TLS                *deployTLSSection    `yaml:"tls,omitempty"`
}

type deployTLSSection struct {
	Mode               string   `yaml:"mode"`
	MinVersion         string   `yaml:"min_version,omitempty"`
	OutboundMinVersion string   `yaml:"outbound_min_version,omitempty"`
	Domains            []string `yaml:"domains,omitempty"`
	Email              string   `yaml:"email,omitempty"`
	CacheDir           string   `yaml:"cache_dir,omitempty"`
	HTTPListenAddr     string   `yaml:"http_listen_addr,omitempty"`
}

func (a *cliApp) cmdSetupDeploy(opts deployOptions, g globalFlags) int {
	opts.JSON = g.JSON
	configPath, err := a.effectiveConfigPath()
	if err != nil {
		return a.errf("%v", err)
	}
	cfg, err := a.resolve(g)
	if err != nil {
		return a.errf("%v", err)
	}
	clientTLSMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return a.errf("%v", err)
	}
	opts.ClientTLSMinVersion = clientTLSMinVer
	deps := deployDeps{
		Runner:             execDeployRunner{},
		Health:             a.doctorHTTPClient(clientTLSMinVer),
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
	mode := strings.ToLower(strings.TrimSpace(opts.TLS))
	switch mode {
	case "", "acme", "tailscale", "caddy", "none":
	default:
		return fmt.Errorf("invalid --tls %q (use acme, tailscale, caddy, or none)", opts.TLS)
	}
	profile := strings.ToLower(strings.TrimSpace(opts.Profile))
	switch profile {
	case "", "vps-web":
	default:
		return fmt.Errorf("invalid --profile %q (valid: vps-web)", opts.Profile)
	}
	effectiveMode := mode
	if effectiveMode == "" {
		if profile == "vps-web" || (strings.TrimSpace(opts.BaseURL) != "" && isPublicHTTPSURL(opts.BaseURL)) {
			effectiveMode = "acme"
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
		if (mode == "caddy" || mode == "tailscale") && !isLoopbackListenAddr(listen) {
			return fmt.Errorf("--tls %s requires a loopback --listen address, got %q", mode, opts.Listen)
		}
	}
	email := opts.Email
	if email == "" {
		email = "admin@vulnfrog.local"
	}
	if !strings.Contains(email, "@") || deployHasUnsafeChars(email) {
		return fmt.Errorf("invalid --email %q", email)
	}
	if opts.InstallAgent && opts.SkipAgentInstall {
		return errors.New("--install-agent and --skip-agent-install cannot be combined")
	}
	if opts.LogRetentionDays < 0 {
		return fmt.Errorf("invalid --log-retention-days %d (must be >= 0)", opts.LogRetentionDays)
	}
	if sev := strings.ToLower(strings.TrimSpace(opts.AlertSeverity)); sev != "" {
		if !models.ValidAlertSeverity(models.Severity(sev)) {
			return fmt.Errorf("invalid --alert-severity %q (use critical, high, medium, or low)", opts.AlertSeverity)
		}
	}
	for _, field := range []struct {
		flag  string
		value string
	}{
		{"--tls-min-version", opts.TLSMinVersion},
		{"--tls-outbound-min-version", opts.TLSOutboundMinVersion},
		{"--agent-tls-min-version", opts.AgentTLSMinVersion},
	} {
		if field.value == "" {
			continue
		}
		if _, _, err := netutil.ParseExplicitTLSMinVersion(field.value); err != nil {
			return fmt.Errorf("%s: %w", field.flag, err)
		}
	}
	if rawBase := strings.TrimSpace(opts.BaseURL); rawBase != "" {
		if strings.Contains(rawBase, "?") {
			return errors.New("--base-url must not include a query string")
		}
		if strings.Contains(rawBase, "#") {
			return errors.New("--base-url must not include a fragment")
		}
		if err := validateServerURL(rawBase); err != nil {
			return err
		}
		u, err := url.Parse(rawBase)
		if err != nil {
			return fmt.Errorf("invalid --base-url %q", opts.BaseURL)
		}
		if u.User != nil {
			return errors.New("--base-url must not include credentials")
		}
		if u.RawQuery != "" {
			return errors.New("--base-url must not include a query string")
		}
		if u.Fragment != "" {
			return errors.New("--base-url must not include a fragment")
		}
		if u.Path != "" && u.Path != "/" {
			return errors.New("--base-url must not include a path prefix")
		}
		if opts.InstallAgent {
			if err := validateDeployCredentialBaseURL(rawBase); err != nil {
				return err
			}
		}
	}
	if profile == "vps-web" {
		switch mode {
		case "none":
			return errors.New("--profile vps-web refuses --tls none; use acme, caddy, or tailscale")
		case "", "acme", "caddy":
			if !isPublicHTTPSURL(opts.BaseURL) {
				if strings.TrimSpace(opts.BaseURL) == "" {
					return errors.New("--profile vps-web requires --base-url https://<public-domain>")
				}
				return fmt.Errorf("--profile vps-web requires a public https:// --base-url, got %q", opts.BaseURL)
			}
		case "tailscale":
			if strings.TrimSpace(opts.BaseURL) != "" {
				u, err := url.Parse(strings.TrimSpace(opts.BaseURL))
				if err != nil || !strings.EqualFold(u.Scheme, "https") {
					return errors.New("--profile vps-web with --tls tailscale requires an https:// --base-url")
				}
			}
		}
	}
	if effectiveMode == "acme" {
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
		if port := u.Port(); port != "" && port != "443" {
			return fmt.Errorf("--tls acme requires port 443 in --base-url (ACME binds :443), got %q", u.Host)
		}
	}
	return nil
}

func validateDeployCredentialBaseURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if strings.ContainsAny(trimmed, "?#") {
		return errors.New("server URL must not include a query string or fragment")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http")) {
		return fmt.Errorf("invalid server URL %q", redactedDeployURL(raw))
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("server URL %q must not include credentials, query, or fragment", u.Redacted())
	}
	if !strings.EqualFold(u.Scheme, "https") && !netutil.IsLoopbackHost(u.Hostname()) {
		return fmt.Errorf("refusing to send API credentials over plaintext HTTP to %s", u.Host)
	}
	return nil
}

func redactedDeployURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	return u.String()
}

func sanitizeDeployError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, secret := range secrets {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[redacted]")
		}
	}
	msg = deploySecretTokenPattern.ReplaceAllString(msg, "[redacted]")
	const maxLen = 400
	runes := []rune(msg)
	if len(runes) > maxLen {
		msg = string(runes[:maxLen]) + "...(truncated)"
	}
	return errors.New(msg)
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
	if host == "" || strings.ContainsAny(host, "*[]:/") || !strings.Contains(host, ".") {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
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
	return buildDeployProfileFromProbe(opts, arch, tailscaleActive, tailscaleDNS, binaryExists, dbExists, false, false, false)
}

func buildDeployProfileFromProbe(opts deployOptions, arch string, tailscaleActive bool, tailscaleDNS string, binaryExists, dbExists, configExists, agentBinaryExists, agentTokenExists bool) deployProfile {
	return buildDeployProfileFromProbeState(opts, arch, tailscaleActive, tailscaleDNS, binaryExists, dbExists, deployProbeState{
		ConfigExists:      configExists,
		AgentBinaryExists: agentBinaryExists,
		AgentTokenExists:  agentTokenExists,
	})
}

func resolveDeployTLSMinVersion(explicit, observed string) string {
	if strings.TrimSpace(explicit) != "" {
		if normalized, err := netutil.NormalizeTLSMinVersion(explicit); err == nil {
			return normalized
		}
		return netutil.DefaultTLSMinVersion
	}
	if normalized, _, err := netutil.ParseExplicitTLSMinVersion(observed); err == nil {
		return normalized
	}
	return netutil.DefaultTLSMinVersion
}

func buildDeployProfileFromProbeState(opts deployOptions, arch string, tailscaleActive bool, tailscaleDNS string, binaryExists, dbExists bool, state deployProbeState) deployProfile {
	email := strings.TrimSpace(opts.Email)
	if email == "" {
		email = "admin@vulnfrog.local"
	}
	baseURL := strings.TrimSpace(opts.BaseURL)
	mode := strings.ToLower(strings.TrimSpace(opts.TLS))
	prof := strings.ToLower(strings.TrimSpace(opts.Profile))
	alertSeverity := strings.ToLower(strings.TrimSpace(opts.AlertSeverity))
	installAgent := opts.InstallAgent
	retention := opts.LogRetentionDays
	if prof == "vps-web" {
		if mode == "" {
			mode = "acme"
		}
		if alertSeverity == "" {
			alertSeverity = string(models.SeverityHigh)
		}
		if retention <= 0 {
			retention = 30
		}
		if opts.SkipAgentInstall {
			installAgent = false
		} else {
			installAgent = true
		}
	}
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
	tlsMinVersion := resolveDeployTLSMinVersion(opts.TLSMinVersion, state.ServerTLSMin)
	tlsOutboundMinVersion := resolveDeployTLSMinVersion(opts.TLSOutboundMinVersion, state.ServerTLSOutboundMin)
	agentTLSMinVersion := resolveDeployTLSMinVersion(opts.AgentTLSMinVersion, state.AgentTLSMin)
	profile := deployProfile{
		Arch:                      arch,
		Profile:                   prof,
		TLSMode:                   mode,
		TLSMinVersion:             tlsMinVersion,
		TLSOutboundMinVersion:     tlsOutboundMinVersion,
		AgentTLSMinVersion:        agentTLSMinVersion,
		Email:                     email,
		BaseURL:                   baseURL,
		AlertSeverity:             alertSeverity,
		BinaryExists:              binaryExists,
		DBExists:                  dbExists,
		ConfigExists:              state.ConfigExists,
		AgentBinaryExists:         state.AgentBinaryExists,
		AgentTokenExists:          state.AgentTokenExists,
		BinarySupportsTLSMin:      state.BinarySupportsTLSMin,
		AgentBinarySupportsTLSMin: state.AgentBinarySupportsTLSMin,
		InstallAgent:              installAgent,
		Retention:                 retention,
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
	if prof == "vps-web" {
		profile.CookieSecure = true
		profile.AllowHTTPBootstrap = false
	}
	if profile.BaseURL == "" {
		host := deployTargetHost(opts.Target)
		if prof == "vps-web" && profile.TLSMode == "tailscale" {
			profile.BaseURL = "https://" + host
		} else {
			profile.BaseURL = "http://" + host + ":8080"
		}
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
	if profile.Profile == "vps-web" {
		allow := false
		doc.Server.AllowHTTPBootstrap = &allow
		doc.Server.CookieSecure = true
		doc.Server.LogStore = setupLogStoreSection{Driver: "parquet", RetentionDays: profile.Retention}
	}
	if profile.TLSMode == "acme" {
		doc.Server.TLS = &deployTLSSection{
			Mode:               "acme",
			MinVersion:         profile.TLSMinVersion,
			OutboundMinVersion: profile.TLSOutboundMinVersion,
			Domains:            []string{profile.ACMEDomain},
			Email:              profile.Email,
			CacheDir:           deployRemoteACMEDir,
			HTTPListenAddr:     ":80",
		}
	} else if (profile.TLSMinVersion != "" && profile.TLSMinVersion != "1.2") || (profile.TLSOutboundMinVersion != "" && profile.TLSOutboundMinVersion != "1.2") {
		doc.Server.TLS = &deployTLSSection{
			Mode:               "off",
			MinVersion:         profile.TLSMinVersion,
			OutboundMinVersion: profile.TLSOutboundMinVersion,
		}
	}
	severity := profile.AlertSeverity
	if profile.Profile == "vps-web" && severity == "" {
		severity = string(models.SeverityHigh)
	}
	if severity != "" {
		doc.Declarative = &setupDeclarativeSection{
			Workspaces: []setupDeclarativeWorkspace{{
				ID:     models.DefaultWorkspaceID,
				Name:   "Default",
				Policy: &setupDeclarativePolicy{DefaultAlertSeverity: severity},
			}},
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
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

func renderPreserveSessionSecretScript(existingPath, stagedPath string) string {
	awkHelpers := `function fail(msg) { print "preserve session_secret: " msg > "/dev/stderr"; bad = 1; exit 1 }
function trim(s) { sub(/^[[:blank:]]+/, "", s); sub(/[[:blank:]]+$/, "", s); return s }
function decode_scalar(raw,   s, q, body, out, i, n, c, e) {
  s = trim(raw)
  if (s == "") fail("empty session_secret")
  if (s ~ /^[|>]/) fail("block scalar session_secret is not supported")
  if (s ~ /^!/) fail("tagged session_secret is not supported")
  if (s ~ /^[&*]/) fail("anchored session_secret is not supported")
  q = substr(s, 1, 1)
  if (q == "'") {
    if (length(s) < 2 || substr(s, length(s), 1) != "'") fail("malformed single-quoted session_secret")
    body = substr(s, 2, length(s) - 2)
    out = ""
    i = 1; n = length(body)
    while (i <= n) {
      c = substr(body, i, 1)
      if (c == "'") {
        if (i < n && substr(body, i + 1, 1) == "'") { out = out "'"; i += 2; continue }
        fail("malformed single-quoted session_secret")
      }
      out = out c
      i++
    }
    return out
  }
  if (q == "\"") {
    if (length(s) < 2 || substr(s, length(s), 1) != "\"") fail("malformed double-quoted session_secret")
    body = substr(s, 2, length(s) - 2)
    out = ""
    i = 1; n = length(body)
    while (i <= n) {
      c = substr(body, i, 1)
      if (c == "\"") fail("malformed double-quoted session_secret")
      if (c == "\\") {
        i++
        if (i > n) fail("malformed escape in session_secret")
        e = substr(body, i, 1)
        if (e == "n" || e == "r" || e == "t" || e == "0") fail("control characters in session_secret")
        if (e == "\\" || e == "\"" || e == "/") out = out e
        else fail("unsupported escape in session_secret")
      } else {
        out = out c
      }
      i++
    }
    return out
  }
  if (index(s, "#") > 0) fail("commented session_secret is not supported")
  if (s ~ /^[-?:,\[\]{}&!|>%@\\]/) fail("unsupported plain session_secret syntax")
  return s
}
function single_quote(s,   out, i, n, c) {
  out = "'"
  n = length(s)
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (c == "'") out = out "''"
    else out = out c
  }
  return out "'"
}
function check_secret(s) {
  if (s == "") fail("empty session_secret")
  if (index(s, "\n") > 0 || index(s, "\r") > 0 || index(s, "\t") > 0) fail("control characters in session_secret")
}
`
	extract := awkHelpers + `BEGIN { count = 0; seen = 0; secret = ""; bad = 0; in_existing_server = 0; existing_child_indent = -1; pending = 0; secret_indent = 0; in_staged_server = 0; staged_child_indent = -1 }
FNR == NR {
  line = $0
  if (index(line, "\t") > 0) fail("tab in existing server config")
  if (line ~ /^[^[:blank:]#]/) {
    if (pending) pending = 0
    if (line ~ /^server:[[:blank:]]*$/) { in_existing_server = 1; existing_child_indent = -1 } else { in_existing_server = 0 }
    next
  }
  if (!in_existing_server) next
  if (line ~ /^[[:blank:]]*#/ || line ~ /^[[:blank:]]*$/) next
  match(line, /^[[:blank:]]+/)
  indent = RLENGTH
  if (pending) {
    if (indent > secret_indent) fail("multiline plain session_secret continuation is not supported")
    pending = 0
  }
  if (existing_child_indent < 0) existing_child_indent = indent
  if (indent == existing_child_indent && line ~ /^[[:blank:]]+session_secret:/) {
    raw = line
    sub(/^[[:blank:]]+session_secret:[[:blank:]]*/, "", raw)
    count++
    secret = decode_scalar(raw)
    pending = 1
    secret_indent = indent
  }
  next
}
{
  line = $0
  if (index(line, "\t") > 0) fail("tab in staged server config")
  if (line ~ /^[^[:blank:]#]/) {
    if (line ~ /^server:[[:blank:]]*$/) { in_staged_server = 1; staged_child_indent = -1 } else { in_staged_server = 0 }
    print line
    next
  }
  if (!in_staged_server) { print line; next }
  if (line ~ /^[[:blank:]]*#/ || line ~ /^[[:blank:]]*$/) { print line; next }
  match(line, /^[[:blank:]]+/)
  indent = RLENGTH
  if (staged_child_indent < 0) staged_child_indent = indent
  if (indent == staged_child_indent && line ~ /^[[:blank:]]+session_secret:/) {
    if (seen == 0) {
      prefix = substr(line, 1, indent)
      print prefix "session_secret: " single_quote(secret)
    }
    seen++
    next
  }
  print line
}
END {
  if (bad) exit 1
  if (count != 1) fail("existing config must contain exactly one session_secret under server:")
  check_secret(secret)
  if (seen != 1) fail("staged config must contain exactly one session_secret under server:")
}`
	validate := awkHelpers + `BEGIN { bad = 0; count = 0; count_tmp = 0; orig = ""; tmps = ""; in_orig = 0; in_tmp = 0; orig_child = -1; tmp_child = -1; pending = 0; pending_tmp = 0; orig_indent = 0; tmp_indent = 0 }
FNR == NR {
  line = $0
  if (index(line, "\t") > 0) fail("tab in existing server config")
  if (line ~ /^[^[:blank:]#]/) {
    if (pending) pending = 0
    if (line ~ /^server:[[:blank:]]*$/) { in_orig = 1; orig_child = -1 } else { in_orig = 0 }
    next
  }
  if (!in_orig) next
  if (line ~ /^[[:blank:]]*#/ || line ~ /^[[:blank:]]*$/) next
  match(line, /^[[:blank:]]+/)
  indent = RLENGTH
  if (pending) {
    if (indent > orig_indent) fail("multiline plain session_secret continuation is not supported")
    pending = 0
  }
  if (orig_child < 0) orig_child = indent
  if (indent == orig_child && line ~ /^[[:blank:]]+session_secret:/) {
    raw = line
    sub(/^[[:blank:]]+session_secret:[[:blank:]]*/, "", raw)
    count++
    orig = decode_scalar(raw)
    pending = 1
    orig_indent = indent
  }
  next
}
{
  line = $0
  if (index(line, "\t") > 0) fail("tab in staged server config")
  if (line ~ /^[^[:blank:]#]/) {
    if (pending_tmp) pending_tmp = 0
    if (line ~ /^server:[[:blank:]]*$/) { in_tmp = 1; tmp_child = -1 } else { in_tmp = 0 }
    next
  }
  if (!in_tmp) next
  if (line ~ /^[[:blank:]]*#/ || line ~ /^[[:blank:]]*$/) next
  match(line, /^[[:blank:]]+/)
  indent = RLENGTH
  if (pending_tmp) {
    if (indent > tmp_indent) fail("multiline plain session_secret continuation is not supported")
    pending_tmp = 0
  }
  if (tmp_child < 0) tmp_child = indent
  if (indent == tmp_child && line ~ /^[[:blank:]]+session_secret:/) {
    raw = line
    sub(/^[[:blank:]]+session_secret:[[:blank:]]*/, "", raw)
    count_tmp++
    tmps = decode_scalar(raw)
    pending_tmp = 1
    tmp_indent = indent
  }
  next
}
END {
  if (bad) exit 1
  if (count != 1) fail("existing config must contain exactly one session_secret under server:")
  if (count_tmp != 1) fail("staged config must contain exactly one session_secret under server:")
  check_secret(orig)
  check_secret(tmps)
  if (orig != tmps) fail("rewritten session_secret does not match existing secret")
}`
	primary := `import sys, yaml
def fail(msg):
    print("preserve session_secret: " + msg, file=sys.stderr)
    raise SystemExit(1)
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        orig = yaml.safe_load(f)
    with open(sys.argv[2], encoding="utf-8") as f:
        staged = yaml.safe_load(f)
except Exception as e:
    fail("invalid YAML input (" + type(e).__name__ + ")")
if not isinstance(orig, dict) or not isinstance(orig.get("server"), dict):
    fail("existing config missing server mapping")
secret = orig["server"].get("session_secret")
if not isinstance(secret, str) or secret == "":
    fail("existing config missing non-empty string session_secret")
if not isinstance(staged, dict) or not isinstance(staged.get("server"), dict):
    fail("staged config missing server mapping")
staged["server"]["session_secret"] = secret
try:
    out = yaml.safe_dump(staged, sort_keys=False, default_flow_style=False)
    reloaded = yaml.safe_load(out)
except Exception as e:
    fail("failed to serialize staged config (" + type(e).__name__ + ")")
if not isinstance(reloaded, dict) or not isinstance(reloaded.get("server"), dict) or reloaded["server"].get("session_secret") != secret:
    fail("rewritten staged config failed session_secret round-trip")
sys.stdout.write(out)
`
	verifyPython := `import sys, yaml
def fail(msg):
    print("preserve session_secret: " + msg, file=sys.stderr)
    raise SystemExit(1)
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        orig = yaml.safe_load(f)
    with open(sys.argv[2], encoding="utf-8") as f:
        updated = yaml.safe_load(f)
except Exception as e:
    fail("invalid YAML output (" + type(e).__name__ + ")")
if not isinstance(orig, dict) or not isinstance(orig.get("server"), dict):
    fail("existing config missing server mapping")
secret = orig["server"].get("session_secret")
if not isinstance(secret, str) or secret == "":
    fail("existing config missing non-empty string session_secret")
if not isinstance(updated, dict) or not isinstance(updated.get("server"), dict) or updated["server"].get("session_secret") != secret:
    fail("rewritten session_secret does not match existing secret")
`
	tmp := stagedPath + ".preserved"
	return strings.Join([]string{
		`set -eu`,
		`existing=` + posixQuote(existingPath),
		`staged=` + posixQuote(stagedPath),
		`tmp=` + posixQuote(tmp),
		`cleanup() { rm -f "$tmp"; }`,
		`trap cleanup 0`,
		`SUDO=""`,
		`if [ ! -r "$existing" ]; then SUDO="sudo"; fi`,
		`if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then`,
		`  $SUDO python3 - "$existing" "$staged" <<'VULNFROG_PRESERVE_YAML' > "$tmp"`,
		primary + `VULNFROG_PRESERVE_YAML`,
		`  $SUDO python3 - "$existing" "$tmp" <<'VULNFROG_VERIFY_YAML'`,
		verifyPython + `VULNFROG_VERIFY_YAML`,
		`else`,
		`  $SUDO awk ` + posixQuote(extract) + ` "$existing" "$staged" > "$tmp"`,
		`  $SUDO awk ` + posixQuote(validate) + ` "$existing" "$tmp"`,
		`fi`,
		`install -m 0600 "$tmp" "$staged"`,
	}, "\n")
}

func preserveDeploySessionSecretScript(stagedPath, remotePath string) string {
	return renderPreserveSessionSecretScript(remotePath, stagedPath)
}

type deployAgentYAML struct {
	ServerURL         string `yaml:"server_url"`
	TLSMinVersion     string `yaml:"tls_min_version,omitempty"`
	Interval          string `yaml:"interval"`
	InventoryInterval string `yaml:"inventory_interval"`
	LogsEnabled       bool   `yaml:"logs_enabled"`
	EBPFEnabled       bool   `yaml:"ebpf_enabled"`
	RetainProcessArgs bool   `yaml:"retain_process_args"`
}

func renderDeployAgentYAML(profile deployProfile) (string, error) {
	doc := deployAgentYAML{
		ServerURL:         profile.BaseURL,
		TLSMinVersion:     profile.AgentTLSMinVersion,
		Interval:          "5m",
		InventoryInterval: "60m",
		LogsEnabled:       false,
		EBPFEnabled:       false,
		RetainProcessArgs: false,
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func renderDeployAgentServiceUnit() string {
	return `[Unit]
Description=Vulnfrog agent
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=` + deployRemoteAgentBinary + ` run --config ` + deployRemoteAgentConfig + ` --state-file ` + deployRemoteAgentToken + `
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=10
TimeoutStopSec=20
StateDirectory=vulnfrog-agent
StateDirectoryMode=0750
ReadWritePaths=` + deployRemoteAgentStateDir + `
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RemoveIPC=true
UMask=0077
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
`
}

func renderDeployAgentBinaryInstallScript(arch string) string {
	asset := "vulnfrog-agent-linux-" + arch
	privileged := `set -eu
asset=$1
base=$2
target=$3
tmp_target="${target}.tmp.$$"
dir=$(mktemp -d)
cleanup() { rm -rf "$dir"; rm -f "$tmp_target" || true; }
trap cleanup 0
chown root:root "$dir"
chmod 0700 "$dir"
cd "$dir"
curl --proto '=https' --proto-redir '=https' -fsSL --max-time 60 "$base/SHA256SUMS" -o SHA256SUMS
curl --proto '=https' --proto-redir '=https' -fsSL --max-time 120 "$base/$asset" -o "$asset"
if command -v cosign >/dev/null 2>&1; then
  curl --proto '=https' --proto-redir '=https' -fsSL --max-time 60 "$base/SHA256SUMS.sigstore.json" -o SHA256SUMS.sigstore.json
  cosign verify-blob --bundle SHA256SUMS.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    SHA256SUMS >/dev/null
fi
line=$(awk -v name="$asset" '($2 == name || $2 == "*" name) && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ {print tolower($1) "  " name; n++} END {exit (n != 1)}' SHA256SUMS)
printf '%s\n' "$line" > "$asset.sha256"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "$asset.sha256"
else
  shasum -a 256 -c "$asset.sha256"
fi
install -o root -g root -m 0755 "$dir/$asset" "$tmp_target"
mv -f "$tmp_target" "$target"
`
	return strings.Join([]string{
		`set -eu`,
		`asset=` + posixQuote(asset),
		`base=` + posixQuote(deployReleaseDownloadBase),
		`target="${VULNFROG_AGENT_INSTALL_PATH:-` + deployRemoteAgentBinary + `}"`,
		`sudo -n sh -s -- "$asset" "$base" "$target" <<'VULNFROG_AGENT_INSTALL'`,
		strings.TrimSuffix(privileged, "\n"),
		`VULNFROG_AGENT_INSTALL`,
	}, "\n")
}

func isLoopbackBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return netutil.IsLoopbackHost(u.Hostname())
}

func mintDeployEnrollmentToken(ctx context.Context, deps deployDeps, baseURL, apiKey string, tlsMinVersion ...uint16) (string, error) {
	if err := validateDeployCredentialBaseURL(baseURL); err != nil {
		return "", err
	}
	if isLoopbackBaseURL(baseURL) {
		return "", errors.New("refusing to mint enrollment token for a remote loopback base URL")
	}
	client := newHubClient(baseURL, apiKey, deps.Health, tlsMinVersion...)
	resp, err := client.CreateEnrollmentToken(ctx, "vps-web-local-agent", 15)
	if err != nil {
		return "", sanitizeDeployError(fmt.Errorf("mint enrollment token: %w", err), apiKey)
	}
	if strings.TrimSpace(resp.RawToken) == "" {
		return "", errors.New("enrollment token response missing raw_token")
	}
	return resp.RawToken, nil
}

func parseDeployEnrolledHostID(out string) string {
	m := deployEnrolledHostPattern.FindStringSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func installDeployAgent(ctx context.Context, remote *deployExec, deps deployDeps, profile deployProfile, apiKey string) (installed, enrolled bool, enrolledHostID string, nextSteps []string, err error) {
	if err := validateDeployCredentialBaseURL(profile.BaseURL); err != nil {
		return false, false, "", nil, err
	}
	stageID, err := randomDeployHex(deps.Random, 8)
	if err != nil {
		return false, false, "", nil, fmt.Errorf("generate agent staging id: %w", err)
	}
	stage := "/tmp/vulnfrog-agent-deploy-" + stageID
	if _, err := remote.mustSSH("create agent staging directory", "install -d -m 0700 "+posixQuote(stage)); err != nil {
		return false, false, "", nil, err
	}
	localDir, err := os.MkdirTemp("", "vulnfrog-agent-deploy-")
	if err != nil {
		return false, false, "", nil, fmt.Errorf("create local agent staging directory: %w", err)
	}
	defer os.RemoveAll(localDir)

	agentYAML, err := renderDeployAgentYAML(profile)
	if err != nil {
		return false, false, "", nil, fmt.Errorf("render agent config: %w", err)
	}
	agentLocal := filepath.Join(localDir, "agent.yaml")
	agentUnitLocal := filepath.Join(localDir, "vulnfrog-agent.service")
	if err := writeSetupFile(agentLocal, agentYAML, 0o600); err != nil {
		return false, false, "", nil, fmt.Errorf("write %s: %w", agentLocal, err)
	}
	if err := writeSetupFile(agentUnitLocal, renderDeployAgentServiceUnit(), 0o644); err != nil {
		return false, false, "", nil, fmt.Errorf("write %s: %w", agentLocal, err)
	}
	if _, err := remote.mustSCP("upload agent config", agentLocal, stage+"/agent.yaml"); err != nil {
		return false, false, "", nil, err
	}
	if _, err := remote.mustSCP("upload agent systemd unit", agentUnitLocal, stage+"/vulnfrog-agent.service"); err != nil {
		return false, false, "", nil, err
	}

	if !profile.AgentBinaryExists {
		if _, err := remote.mustSSH("install local agent binary (verified from HTTPS release manifest)", renderDeployAgentBinaryInstallScript(profile.Arch)); err != nil {
			return false, false, "", nil, err
		}
	}
	installLines := []string{
		"sudo install -d -o root -g root -m 0750 " + deployRemoteAgentStateDir,
		"sudo install -o root -g root -m 0600 " + posixQuote(stage+"/agent.yaml") + " " + deployRemoteAgentConfig,
		"sudo install -o root -g root -m 0644 " + posixQuote(stage+"/vulnfrog-agent.service") + " " + deployRemoteAgentUnit,
	}
	script := `trap "rm -rf ` + stage + `" EXIT && ` + strings.Join(installLines, " && ")
	if _, err := remote.mustSSH("install local agent", script); err != nil {
		return false, false, "", nil, err
	}
	installed = true

	base := strings.TrimRight(strings.TrimSpace(profile.BaseURL), "/")
	switch {
	case profile.AgentTokenExists:
		enrolled = true
	case isLoopbackBaseURL(profile.BaseURL):
		nextSteps = append(nextSteps,
			"remote loopback base URL "+base+" is only reachable on the VPS; pair the local agent from the VPS: sudo "+deployRemoteAgentBinary+" pair --config "+deployRemoteAgentConfig+" --server "+base+" --state-file "+deployRemoteAgentToken,
			"approve the pairing code in Vulnfrog, then run: sudo systemctl enable --now vulnfrog-agent",
		)
		return installed, false, "", nextSteps, nil
	case profile.TLSMode == "caddy":
		// Caddy is not serving yet on a fresh deploy; defer enrollment until after it starts.
		nextSteps = append(nextSteps,
			"Caddy is not yet serving "+base+"; start Caddy first, then pair the local agent: sudo "+deployRemoteAgentBinary+" pair --config "+deployRemoteAgentConfig+" --server "+base+" --state-file "+deployRemoteAgentToken,
			"approve the pairing code in Vulnfrog, then run: sudo systemctl enable --now vulnfrog-agent",
		)
		return installed, false, "", nextSteps, nil
	case apiKey != "":
		rawToken, err := mintDeployEnrollmentToken(ctx, deps, profile.BaseURL, apiKey, remote.opts.ClientTLSMinVersion)
		if err != nil {
			return installed, false, "", nil, sanitizeDeployError(err, apiKey)
		}
		enrollScript := "sudo " + deployRemoteAgentBinary + " enroll --config " + deployRemoteAgentConfig +
			" --state-file " + deployRemoteAgentToken + " --enroll-stdin"
		out, err := remote.mustSSHStdin("enroll local agent", strings.NewReader(rawToken+"\n"), enrollScript)
		if err != nil {
			return installed, false, "", nil, sanitizeDeployError(err, rawToken, apiKey)
		}
		verifyScript := `sudo -n sh -c 'test -f ` + deployRemoteAgentToken + ` && test ! -L ` + deployRemoteAgentToken + ` && test -n "$(tr -d "[:space:]" < ` + deployRemoteAgentToken + `)"' 2>/dev/null` +
			` || { test -f ` + deployRemoteAgentToken + ` && test ! -L ` + deployRemoteAgentToken + ` && test -n "$(tr -d '[:space:]' < ` + deployRemoteAgentToken + ` 2>/dev/null)"; }`
		if _, err := remote.mustSSH("verify enrolled agent token", verifyScript); err != nil {
			return installed, false, "", nil, sanitizeDeployError(err, rawToken, apiKey)
		}
		enrolled = true
		enrolledHostID = parseDeployEnrolledHostID(out)
	default:
		nextSteps = append(nextSteps,
			"pair the local agent: sudo "+deployRemoteAgentBinary+" pair --config "+deployRemoteAgentConfig+" --server "+base+" --state-file "+deployRemoteAgentToken,
			"approve the pairing code in Vulnfrog, then run: sudo systemctl enable --now vulnfrog-agent",
		)
	}

	if enrolled {
		serviceCmd := "sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-agent && sudo systemctl restart vulnfrog-agent"
		if _, err := remote.mustSSH("enable and start vulnfrog-agent service", serviceCmd); err != nil {
			return installed, enrolled, enrolledHostID, nextSteps, err
		}
	}
	return installed, enrolled, enrolledHostID, nextSteps, nil
}

func observeDeployFirstSnapshot(ctx context.Context, deps deployDeps, baseURL, apiKey, enrolledHostID string, tlsMinVersion ...uint16) (bool, string) {
	if strings.TrimSpace(apiKey) == "" || strings.TrimSpace(enrolledHostID) == "" {
		return false, "unverified"
	}
	if err := validateDeployCredentialBaseURL(baseURL); err != nil {
		return false, "unverified"
	}
	if isLoopbackBaseURL(baseURL) {
		return false, "unverified"
	}
	client := newHubClient(baseURL, apiKey, deps.Health, tlsMinVersion...)
	detail, err := client.HostDetail(ctx, strings.TrimSpace(enrolledHostID))
	if err != nil {
		return false, "unverified"
	}
	snap := detail.LatestSnapshot
	if snap == nil || strings.TrimSpace(snap.ID) == "" {
		return false, "pending"
	}
	for _, rep := range snap.Facts.CollectorReports {
		if rep.Authoritative && strings.EqualFold(strings.TrimSpace(rep.Status), models.CollectorStatusComplete) {
			return true, "observed"
		}
	}
	return false, "received_unverified"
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

const deployProbeYAMLAwkHelpers = `function trim(s) {
  sub(/^[[:blank:]]+/, "", s)
  sub(/[[:blank:]]+$/, "", s)
  return s
}
function fail(msg) {
  print msg > "/dev/stderr"
  bad = 1
  exit 1
}
function reject_unsupported(label, hint) {
  fail("probe remote " label ": flow-style or unsupported YAML requires python3 with PyYAML (install PyYAML or pass explicit " hint ")")
}
function value_is_block(rest,   s) {
  s = trim(rest)
  return (s == "" || substr(s, 1, 1) == "#")
}
function value_is_null(rest,   s) {
  s = trim(rest)
  if (s == "" || substr(s, 1, 1) == "#") return 0
  sub(/[[:blank:]]+#.*$/, "", s)
  s = tolower(trim(s))
  return (s == "~" || s == "null")
}
function decode_scalar(raw,   s, q, i, n, c, out, rest) {
  s = trim(raw)
  dec_err = 0
  if (s == "") return ""
  q = substr(s, 1, 1)
  if (q == "\"" || q == "'") {
    out = ""
    n = length(s)
    for (i = 2; i <= n; i++) {
      c = substr(s, i, 1)
      if (q == "\"" && c == "\\" && i < n) {
        i++
        c = substr(s, i, 1)
        if (c != "\"" && c != "\\" && c != "/") { dec_err = 1; return "" }
        out = out c
        continue
      }
      if (c == q) {
        if (q == "'" && i < n && substr(s, i + 1, 1) == "'") {
          out = out "'"
          i++
          continue
        }
        rest = substr(s, i + 1)
        sub(/^[[:blank:]]+/, "", rest)
        if (rest != "" && rest !~ /^#/) { dec_err = 1; return "" }
        return out
      }
      out = out c
    }
    dec_err = 1
    return ""
  }
  sub(/[[:blank:]]+#.*$/, "", s)
  s = trim(s)
  if (s ~ /^[!&*|>]/) { dec_err = 1; return "" }
  return s
}
function split_key(line,   n, i, c, q, idx, raw_key) {
  n = length(line)
  q = ""
  idx = 0
  for (i = 1; i <= n; i++) {
    c = substr(line, i, 1)
    if (q != "") {
      if (q == "\"" && c == "\\" && i < n) { i++; continue }
      if (c == q) q = ""
      continue
    }
    if (c == "\"" || c == "'") { q = c; continue }
    if (c == ":" && (i == n || substr(line, i + 1, 1) ~ /[[:blank:]]/)) {
      idx = i
      break
    }
  }
  if (idx <= 0) {
    entry_key = ""
    entry_rest = ""
    entry_has_key = 0
    entry_dec_err = 0
    return ""
  }
  raw_key = trim(substr(line, 1, idx - 1))
  entry_key = decode_scalar(raw_key)
  entry_dec_err = dec_err
  entry_rest = trim(substr(line, idx + 1))
  entry_has_key = (raw_key != "")
  return entry_key
}
function is_merge_key(k) {
  return (k == "<<")
}
function decode_tls_min(raw, label, hint,   s, v) {
  s = trim(raw)
  if (s == "" || substr(s, 1, 1) == "#") return ""
  if (s ~ /^[][{}&*!|>?]/) reject_unsupported(label, hint)
  v = decode_scalar(raw)
  if (dec_err) reject_unsupported(label, hint)
  v = trim(v)
  if (v == "" || tolower(v) == "null" || v == "~") return ""
  if (v == "1.2" || v == "1.3") return v
  return ""
}
`

const deployProbeServerTLSMinAwk = `BEGIN { CR = sprintf("%c", 13); bad = 0; dec_err = 0; entry_dec_err = 0; entry_has_key = 0; entry_key = ""; entry_rest = ""; in_server = 0; server_child = -1; has_server = 0; in_server_tls = 0; stls_indent = -1; stls_child = -1; srv_min = ""; srv_out = ""; in_top_tls = 0; ttls_indent = -1; ttls_child = -1; top_min = ""; top_out = "" }
{
  line = $0
  if (length(line) > 0 && substr(line, length(line), 1) == CR) line = substr(line, 1, length(line) - 1)
  if (line ~ /^[[:blank:]]*$/ || line ~ /^[[:blank:]]*#/) next
  if (line ~ /^[[:blank:]]*\t/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
  match(line, /^[[:blank:]]*/)
  indent = RLENGTH
  trimmed = substr(line, indent + 1)
  if (indent == 0) {
    in_server = 0; server_child = -1
    in_server_tls = 0; stls_indent = -1; stls_child = -1
    in_top_tls = 0; ttls_indent = -1; ttls_child = -1
    if (trimmed ~ /^[][{}&*!?]/ || trimmed ~ /^---[[:blank:]]+[^[:blank:]#]/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    split_key(trimmed)
    if (entry_has_key && entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    k = entry_key
    rest = entry_rest
    if (is_merge_key(k)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    if (k == "server") {
      if (value_is_block(rest)) { in_server = 1; server_child = -1 }
      else if (!value_is_null(rest)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    } else if (k == "tls") {
      if (value_is_block(rest)) { in_top_tls = 1; ttls_indent = 0; ttls_child = -1 }
      else if (!value_is_null(rest)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    }
    next
  }
  if (in_top_tls) {
    if (ttls_child < 0) ttls_child = indent
    if (indent == ttls_child) {
      split_key(trimmed)
      if (entry_has_key && entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      k = entry_key
      if (k == "min_version") {
        v = decode_tls_min(entry_rest, "server.yaml", "--tls-min-version/--tls-outbound-min-version")
        if (v == "1.2" || v == "1.3") top_min = v
      } else if (k == "outbound_min_version") {
        v = decode_tls_min(entry_rest, "server.yaml", "--tls-min-version/--tls-outbound-min-version")
        if (v == "1.2" || v == "1.3") top_out = v
      } else if (is_merge_key(k)) {
        reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      }
    } else if (indent < ttls_child) {
      in_top_tls = 0
    }
    next
  }
  if (!in_server) next
  if (server_child < 0) { server_child = indent; has_server = 1 }
  if (indent < server_child) { in_server = 0; in_server_tls = 0; next }
  if (in_server_tls && indent > stls_indent) {
    if (stls_child < 0) stls_child = indent
    if (indent == stls_child) {
      split_key(trimmed)
      if (entry_has_key && entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      k = entry_key
      if (k == "min_version") {
        v = decode_tls_min(entry_rest, "server.yaml", "--tls-min-version/--tls-outbound-min-version")
        if (v == "1.2" || v == "1.3") srv_min = v
      } else if (k == "outbound_min_version") {
        v = decode_tls_min(entry_rest, "server.yaml", "--tls-min-version/--tls-outbound-min-version")
        if (v == "1.2" || v == "1.3") srv_out = v
      } else if (is_merge_key(k)) {
        reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      }
    }
    next
  }
  if (in_server_tls) in_server_tls = 0
  if (indent == server_child) {
    split_key(trimmed)
    if (entry_has_key && entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    k = entry_key
    rest = entry_rest
    if (k == "tls") {
      if (value_is_block(rest)) { in_server_tls = 1; stls_indent = indent; stls_child = -1 }
      else if (!value_is_null(rest)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    } else if (is_merge_key(k)) {
      reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    }
  }
}
END {
  if (bad) exit 1
  if (has_server) {
    if (srv_min != "") printf "VF_SERVER_TLS_MIN=%s\n", srv_min
    if (srv_out != "") printf "VF_SERVER_TLS_OUTBOUND_MIN=%s\n", srv_out
  } else {
    if (top_min != "") printf "VF_SERVER_TLS_MIN=%s\n", top_min
    if (top_out != "") printf "VF_SERVER_TLS_OUTBOUND_MIN=%s\n", top_out
  }
}
`

const deployProbeAgentTLSMinAwk = `BEGIN { CR = sprintf("%c", 13); bad = 0; dec_err = 0; entry_dec_err = 0; entry_has_key = 0; entry_key = ""; entry_rest = ""; in_agent = 0; agent_child = -1; has_agent = 0; nested_v = ""; direct_v = "" }
{
  line = $0
  if (length(line) > 0 && substr(line, length(line), 1) == CR) line = substr(line, 1, length(line) - 1)
  if (line ~ /^[[:blank:]]*$/ || line ~ /^[[:blank:]]*#/) next
  if (line ~ /^[[:blank:]]*\t/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
  match(line, /^[[:blank:]]*/)
  indent = RLENGTH
  trimmed = substr(line, indent + 1)
  if (indent == 0) {
    in_agent = 0; agent_child = -1
    if (trimmed ~ /^[][{}&*!?]/ || trimmed ~ /^---[[:blank:]]+[^[:blank:]#]/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    split_key(trimmed)
    if (entry_has_key && entry_dec_err) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    k = entry_key
    rest = entry_rest
    if (is_merge_key(k)) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    if (k == "agent") {
      if (value_is_block(rest)) { in_agent = 1; agent_child = -1 }
      else if (!value_is_null(rest)) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    } else if (k == "tls_min_version") {
      v = decode_tls_min(rest, "agent.yaml", "--agent-tls-min-version")
      if (v == "1.2" || v == "1.3") direct_v = v
    }
    next
  }
  if (!in_agent) next
  if (agent_child < 0) { agent_child = indent; has_agent = 1 }
  if (indent < agent_child) { in_agent = 0; next }
  if (indent == agent_child) {
    split_key(trimmed)
    if (entry_has_key && entry_dec_err) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    k = entry_key
    if (k == "tls_min_version") {
      v = decode_tls_min(entry_rest, "agent.yaml", "--agent-tls-min-version")
      if (v == "1.2" || v == "1.3") nested_v = v
    } else if (is_merge_key(k)) {
      reject_unsupported("agent.yaml", "--agent-tls-min-version")
    }
  }
}
END {
  if (bad) exit 1
  if (has_agent) {
    if (nested_v != "") printf "VF_AGENT_TLS_MIN=%s\n", nested_v
  } else {
    if (direct_v != "") printf "VF_AGENT_TLS_MIN=%s\n", direct_v
  }
}
`

const deployProbeYAMLPyHelpers = `import sys, yaml
label = sys.argv[1] if len(sys.argv) > 1 else "config"
try:
    doc = yaml.safe_load(sys.stdin.read())
except Exception as e:
    print("probe remote " + label + ": invalid YAML (" + type(e).__name__ + ")", file=sys.stderr)
    raise SystemExit(1)
def normalize(raw):
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        raw = str(raw)
    elif isinstance(raw, str):
        raw = raw.strip()
    else:
        return None
    return raw if raw in ("1.2", "1.3") else None
def emit(key, value):
    if value is not None:
        print(key + "=" + value)
`

const deployProbeServerTLSMinPy = `
if isinstance(doc, dict):
    server_cfg = None
    if "server" in doc and doc["server"] is not None:
        if isinstance(doc["server"], dict):
            server_cfg = doc["server"]
    else:
        server_cfg = doc
    if isinstance(server_cfg, dict):
        tls = server_cfg.get("tls")
        if isinstance(tls, dict):
            emit("VF_SERVER_TLS_MIN", normalize(tls.get("min_version")))
            emit("VF_SERVER_TLS_OUTBOUND_MIN", normalize(tls.get("outbound_min_version")))
`

const deployProbeAgentTLSMinPy = `
if isinstance(doc, dict):
    if "agent" in doc and doc["agent"] is not None:
        if isinstance(doc["agent"], dict):
            emit("VF_AGENT_TLS_MIN", normalize(doc["agent"].get("tls_min_version")))
    else:
        emit("VF_AGENT_TLS_MIN", normalize(doc.get("tls_min_version")))
`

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
		`if [ -x ` + deployRemoteBinary + ` ]; then`,
		`  printf 'VF_BINARY=1\n'`,
		`  if ` + deployRemoteBinary + ` serve --help 2>&1 | grep -Eq -- '(^|[[:space:]])--?tls-min-version([[:space:]=]|$)' && ` + deployRemoteBinary + ` serve --help 2>&1 | grep -Eq -- '(^|[[:space:]])--?tls-outbound-min-version([[:space:]=]|$)'; then`,
		`    printf 'VF_BINARY_TLS_MIN=1\n'`,
		`  else`,
		`    printf 'VF_BINARY_TLS_MIN=0\n'`,
		`  fi`,
		`else`,
		`  printf 'VF_BINARY=0\n'`,
		`  printf 'VF_BINARY_TLS_MIN=0\n'`,
		`fi`,
		`if sudo -n test -e ` + deployRemoteDB + ` 2>/dev/null || [ -e ` + deployRemoteDB + ` ]; then printf 'VF_DB=1\n'; else printf 'VF_DB=0\n'; fi`,
		`if sudo -n test -e ` + deployRemoteConfig + ` 2>/dev/null || [ -e ` + deployRemoteConfig + ` ]; then printf 'VF_CONFIG=1\n'; else printf 'VF_CONFIG=0\n'; fi`,
		`vf_read_config() { if [ -r "$1" ]; then cat "$1" 2>/dev/null; else sudo -n cat "$1" 2>/dev/null; fi; }`,
		`vf_has_pyyaml=0`,
		`if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then vf_has_pyyaml=1; fi`,
		`vf_tmp=""`,
		`trap 'rm -f "${vf_tmp:-}"' 0`,
		`vf_probe_yaml() {`,
		`  vf_cfg="$1"; vf_label="$2"; vf_py="$3"; vf_awk="$4"`,
		`  vf_tmp=$(umask 077 && mktemp) || exit 1`,
		`  if ! vf_read_config "$vf_cfg" > "$vf_tmp"; then`,
		`    printf 'probe remote %s: unreadable (need read permission or passwordless sudo)\n' "$vf_label" >&2`,
		`    exit 1`,
		`  fi`,
		`  if [ "$vf_has_pyyaml" = "1" ]; then`,
		`    python3 -c "$vf_py" "$vf_label" < "$vf_tmp" || exit 1`,
		`  else`,
		`    awk "$vf_awk" < "$vf_tmp" || exit 1`,
		`  fi`,
		`  rm -f "$vf_tmp"`,
		`  vf_tmp=""`,
		`}`,
		`if sudo -n test -e ` + deployRemoteConfig + ` 2>/dev/null || [ -e ` + deployRemoteConfig + ` ]; then`,
		`  vf_probe_yaml ` + deployRemoteConfig + ` server.yaml ` + posixQuote(deployProbeYAMLPyHelpers+deployProbeServerTLSMinPy) + ` ` + posixQuote(deployProbeYAMLAwkHelpers+deployProbeServerTLSMinAwk),
		`fi`,
		`if sudo -n test -e ` + deployRemoteAgentConfig + ` 2>/dev/null || [ -e ` + deployRemoteAgentConfig + ` ]; then`,
		`  vf_probe_yaml ` + deployRemoteAgentConfig + ` agent.yaml ` + posixQuote(deployProbeYAMLPyHelpers+deployProbeAgentTLSMinPy) + ` ` + posixQuote(deployProbeYAMLAwkHelpers+deployProbeAgentTLSMinAwk),
		`fi`,
		`agent_ok=0`,
		`if [ -f ` + deployRemoteAgentBinary + ` ] && [ ! -L ` + deployRemoteAgentBinary + ` ] && [ -x ` + deployRemoteAgentBinary + ` ]; then`,
		`  agent_stat=$(stat -c '%u %a' ` + deployRemoteAgentBinary + ` 2>/dev/null || stat -f '%u %Lp' ` + deployRemoteAgentBinary + ` 2>/dev/null || true)`,
		`  agent_uid=${agent_stat%% *}`,
		`  agent_mode=${agent_stat##* }`,
		`  if [ "$agent_uid" = "0" ] && [ -n "$agent_mode" ] && [ "$agent_stat" != "$agent_mode" ]; then`,
		`    if [ $((0$agent_mode & 0022)) -eq 0 ]; then agent_ok=1; fi`,
		`  fi`,
		`fi`,
		`if [ "$agent_ok" = "1" ]; then`,
		`  printf 'VF_AGENT_BINARY=1\n'`,
		`  if ` + deployRemoteAgentBinary + ` run --help 2>&1 | grep -Eq -- '(^|[[:space:]])--?tls-min-version([[:space:]=]|$)'; then`,
		`    printf 'VF_AGENT_BINARY_TLS_MIN=1\n'`,
		`  else`,
		`    printf 'VF_AGENT_BINARY_TLS_MIN=0\n'`,
		`  fi`,
		`else`,
		`  printf 'VF_AGENT_BINARY=0\n'`,
		`  printf 'VF_AGENT_BINARY_TLS_MIN=0\n'`,
		`fi`,
		`agent_token_ok=0`,
		`if sudo -n sh -c 'test -f ` + deployRemoteAgentToken + ` && test ! -L ` + deployRemoteAgentToken + ` && test -n "$(tr -d "[:space:]" < ` + deployRemoteAgentToken + `)"' 2>/dev/null; then`,
		`  agent_token_ok=1`,
		`elif [ -f ` + deployRemoteAgentToken + ` ] && [ ! -L ` + deployRemoteAgentToken + ` ] && [ -n "$(tr -d '[:space:]' < ` + deployRemoteAgentToken + ` 2>/dev/null)" ]; then`,
		`  agent_token_ok=1`,
		`fi`,
		`if [ "$agent_token_ok" = "1" ]; then printf 'VF_AGENT_TOKEN=1\n'; else printf 'VF_AGENT_TOKEN=0\n'; fi`,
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
	opts.Profile = strings.ToLower(strings.TrimSpace(opts.Profile))
	opts.AlertSeverity = strings.ToLower(strings.TrimSpace(opts.AlertSeverity))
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
	if opts.Profile == "vps-web" {
		if opts.TLS == "" {
			opts.TLS = "acme"
		}
		if opts.AlertSeverity == "" {
			opts.AlertSeverity = string(models.SeverityHigh)
		}
		if opts.LogRetentionDays <= 0 {
			opts.LogRetentionDays = 30
		}
		if opts.SkipAgentInstall {
			opts.InstallAgent = false
		} else {
			opts.InstallAgent = true
		}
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
		deps.Health = &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: netutil.ClientTLSConfigWithMinVersion(opts.ClientTLSMinVersion)},
		}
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
		if profile.InstallAgent {
			if err := validateDeployCredentialBaseURL(profile.BaseURL); err != nil {
				fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
				return 2
			}
		}
		return printDeployPlan(opts, profile, stdout, stderr)
	}

	profile, err := probeDeploy(ctx, opts, deps)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}
	if profile.BinaryExists && !profile.BinarySupportsTLSMin && (profile.TLSMinVersion == "1.3" || profile.TLSOutboundMinVersion == "1.3") {
		fmt.Fprintf(stderr, "vulnfrog: existing remote %s binary predates TLS minimum-version enforcement (--tls-min-version / --tls-outbound-min-version) and cannot serve TLS 1.3; upgrade it before deploying TLS 1.3 (run `sudo vulnfrog upgrade` on the host or remove/replace %s)\n", deployRemoteBinary, deployRemoteBinary)
		return 1
	}
	if profile.InstallAgent && profile.AgentTLSMinVersion == "1.3" && profile.AgentBinaryExists && !profile.AgentBinarySupportsTLSMin {
		fmt.Fprintf(stderr, "vulnfrog: existing remote %s binary predates TLS minimum-version enforcement (--tls-min-version) and cannot use agent TLS 1.3; upgrade it before deploying agent TLS 1.3 (run `sudo vulnfrog-agent upgrade` on the host or remove/replace %s)\n", deployRemoteAgentBinary, deployRemoteAgentBinary)
		return 1
	}
	if profile.InstallAgent {
		if err := validateDeployCredentialBaseURL(profile.BaseURL); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 2
		}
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

	prepareLines := []string{
		"(sudo useradd --system --home " + deployRemoteDataDir + " --shell /usr/sbin/nologin vulnfrog 2>/dev/null || true)",
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 " + deployRemoteDataDir,
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 " + deployRemoteAgentBinDir,
		"sudo install -d -o root -g vulnfrog -m 0750 /etc/vulnfrog",
	}
	if profile.TLSMode == "acme" {
		prepareLines = append(prepareLines, "sudo install -d -o vulnfrog -g vulnfrog -m 0700 "+deployRemoteACMEDir)
	}
	if _, err := remote.mustSSH("prepare system user and directories", strings.Join(prepareLines, " && ")); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}
	if profile.ConfigExists {
		if _, err := remote.mustSSH("preserve existing session_secret", renderPreserveSessionSecretScript(deployRemoteConfig, stage+"/server.yaml")); err != nil {
			remote.mustSSH("clean up staging directory", "rm -rf "+posixQuote(stage))
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 1
		}
	}
	installLines := []string{
		"sudo install -o root -g vulnfrog -m 0640 " + posixQuote(stage+"/server.yaml") + " " + deployRemoteConfig,
		"sudo install -o root -g root -m 0644 " + posixQuote(stage+"/vulnfrog-server.service") + " " + deployRemoteUnit,
	}
	if profile.TLSMode == "caddy" {
		installLines = append(installLines, "sudo install -o root -g root -m 0644 "+posixQuote(stage+"/Caddyfile")+" "+deployRemoteCaddy)
	}
	installLines = append(installLines, "rm -rf "+posixQuote(stage))
	cleanupTrap := `trap "rm -rf ` + stage + `" EXIT`
	if _, err := remote.mustSSH("install server config", cleanupTrap+" && "+strings.Join(installLines, " && ")); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}

	vpsWeb := opts.Profile == "vps-web"
	protectedBootstrap := vpsWeb || profile.InstallAgent
	apiKey := ""
	adminPassword := ""
	bootstrapPath := ""
	writeBootstrap := func() (string, error) {
		if !protectedBootstrap || (adminPassword == "" && apiKey == "") {
			return "", nil
		}
		dir := filepath.Dir(deps.ConfigPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return "", err
			}
		}
		var b strings.Builder
		fmt.Fprintf(&b, "server_url: %s\n", profile.BaseURL)
		fmt.Fprintf(&b, "admin_email: %s\n", opts.Email)
		if adminPassword != "" {
			fmt.Fprintf(&b, "admin_password: %s\n", adminPassword)
		}
		if apiKey != "" {
			fmt.Fprintf(&b, "api_key: %s\n", apiKey)
		}
		if deps.ConfigPath != "" {
			fmt.Fprintf(&b, "cli_config: %s\n", deps.ConfigPath)
		}
		path := ""
		for attempt := 0; attempt < 8; attempt++ {
			id, err := randomDeployHex(deps.Random, 8)
			if err != nil {
				return "", err
			}
			candidate := filepath.Join(dir, "vps-web-bootstrap-"+id+".txt")
			f, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				if errors.Is(err, os.ErrExist) {
					continue
				}
				return "", err
			}
			_, werr := f.WriteString(b.String())
			cerr := f.Chmod(0o600)
			serr := f.Sync()
			clerr := f.Close()
			if werr != nil || cerr != nil || serr != nil || clerr != nil {
				os.Remove(candidate)
				return "", errors.Join(werr, cerr, serr, clerr)
			}
			path = candidate
			break
		}
		if path == "" {
			return "", errors.New("could not create unique bootstrap credentials file")
		}
		return path, nil
	}
	if !profile.DBExists {
		initCmd := "sudo -u vulnfrog " + deployRemoteBinary + " server init --config " + deployRemoteConfig +
			" --email " + posixQuote(opts.Email)
		initOut, initErr := remote.mustSSH("initialize vulnfrog database", initCmd)
		apiKey = deployAPIKeyPattern.FindString(initOut)
		if match := deployAdminPasswordPattern.FindStringSubmatch(initOut); match != nil {
			adminPassword = match[1]
		}
		if protectedBootstrap {
			if adminPassword != "" || apiKey != "" {
				path, err := writeBootstrap()
				if err != nil {
					if initErr != nil {
						fmt.Fprintf(stderr, "vulnfrog: %v\n", sanitizeDeployError(initErr, apiKey, adminPassword))
					}
					fmt.Fprintf(stderr, "vulnfrog: save bootstrap credentials: %v\n", sanitizeDeployError(err, apiKey, adminPassword))
					return 1
				}
				bootstrapPath = path
			}
		}
		if initErr != nil {
			if !protectedBootstrap {
				if adminPassword != "" {
					fmt.Fprintf(progress, "created admin %s\n  password: %s\n\n", opts.Email, adminPassword)
				}
				if apiKey != "" {
					if err := deps.SaveConfig(deps.ConfigPath, deployCLIConfigForSave(deps, profile.BaseURL, apiKey)); err != nil {
						fmt.Fprintf(stderr, "vulnfrog: save CLI credentials: %v\n", sanitizeDeployError(err, apiKey, adminPassword))
						printDeployKeyRecovery(stderr, deps.ConfigPath, profile.BaseURL, apiKey)
					} else {
						fmt.Fprintf(progress, "Saved CLI credentials to %s (0600)\n", deps.ConfigPath)
					}
				}
			}
			fmt.Fprintf(stderr, "vulnfrog: %v\n", sanitizeDeployError(initErr, apiKey, adminPassword))
			if protectedBootstrap && bootstrapPath != "" {
				fmt.Fprintf(stderr, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", bootstrapPath)
			}
			return 1
		}
		if protectedBootstrap {
			if bootstrapPath != "" {
				fmt.Fprintf(progress, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", bootstrapPath)
			}
		} else if adminPassword != "" {
			fmt.Fprintf(progress, "created admin %s\n  password: %s\n\n", opts.Email, adminPassword)
		}
	}

	saved := false
	if apiKey != "" && !(protectedBootstrap && isLoopbackBaseURL(profile.BaseURL)) {
		if err := deps.SaveConfig(deps.ConfigPath, deployCLIConfigForSave(deps, profile.BaseURL, apiKey)); err != nil {
			if protectedBootstrap {
				fmt.Fprintf(stderr, "vulnfrog: save CLI credentials: %v\n", err)
				if bootstrapPath == "" {
					if path, werr := writeBootstrap(); werr == nil {
						bootstrapPath = path
					}
				}
				if bootstrapPath != "" {
					fmt.Fprintf(stderr, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", bootstrapPath)
				}
				return 1
			}
			fmt.Fprintf(stderr, "vulnfrog: save CLI credentials: %v\n", err)
			printDeployKeyRecovery(stderr, deps.ConfigPath, profile.BaseURL, apiKey)
			return 1
		}
		saved = true
	}
	failAfterInit := func(err error) int {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", sanitizeDeployError(err, apiKey, adminPassword))
		if protectedBootstrap {
			if saved {
				fmt.Fprintf(stderr, "API key already saved to %s (0600).\n", deps.ConfigPath)
			}
			if bootstrapPath != "" {
				fmt.Fprintf(stderr, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", bootstrapPath)
			}
			return 1
		}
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
		if profile.Profile == "vps-web" {
			if err := waitForDeployReadyRemote(ctx, remote, profile.ListenAddr); err != nil {
				return failAfterInit(err)
			}
		} else if err := waitForDeployHealthRemote(ctx, remote, profile.ListenAddr); err != nil {
			return failAfterInit(err)
		}
	} else if profile.Profile == "vps-web" {
		if err := waitForDeployReady(ctx, deps, profile.BaseURL); err != nil {
			return failAfterInit(err)
		}
	} else if err := waitForDeployHealth(ctx, deps, profile.BaseURL); err != nil {
		return failAfterInit(err)
	}
	serverReady := true

	nextSteps := deployNextSteps(profile.BaseURL)
	if note := deployExternalTLSNote(profile.TLSMode, profile.ListenAddr); note != "" {
		nextSteps = append(nextSteps, note)
	}
	if profile.TLSMode == "caddy" {
		nextSteps = append(nextSteps, deployCaddyNextSteps(profile.BaseURL, profile.ListenAddr)...)
	}
	agentInstalled := false
	agentEnrolled := false
	enrolledHostID := ""
	if profile.InstallAgent {
		installed, enrolled, hostID, agentNextSteps, err := installDeployAgent(ctx, remote, deps, profile, apiKey)
		if err != nil {
			return failAfterInit(err)
		}
		agentInstalled = installed
		agentEnrolled = enrolled
		enrolledHostID = hostID
		nextSteps = append(nextSteps, agentNextSteps...)
	}
	firstSnapshotObserved := false
	firstSnapshotStatus := "unverified"
	if apiKey != "" && agentEnrolled && enrolledHostID != "" && !isLoopbackBaseURL(profile.BaseURL) {
		firstSnapshotObserved, firstSnapshotStatus = observeDeployFirstSnapshot(ctx, deps, profile.BaseURL, apiKey, enrolledHostID, opts.ClientTLSMinVersion)
	}
	result := deployResult{
		Target:                   opts.Target,
		Profile:                  profile.Profile,
		TLSMode:                  profile.TLSMode,
		BaseURL:                  profile.BaseURL,
		ListenAddr:               profile.ListenAddr,
		AlertSeverity:            profile.AlertSeverity,
		APIKeySaved:              saved,
		ServerReady:              serverReady,
		AgentInstalled:           agentInstalled,
		AgentEnrolled:            agentEnrolled,
		EnrolledHostID:           enrolledHostID,
		FirstSnapshotObserved:    firstSnapshotObserved,
		FirstSnapshotStatus:      firstSnapshotStatus,
		BootstrapCredentialsFile: bootstrapPath,
		NextSteps:                nextSteps,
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
	return buildDeployProfileFromProbeState(
		opts,
		arch,
		tailscaleActive,
		values["VF_TAILSCALE_DNS"],
		values["VF_BINARY"] == "1",
		values["VF_DB"] == "1",
		deployProbeState{
			ConfigExists:              values["VF_CONFIG"] == "1",
			AgentBinaryExists:         values["VF_AGENT_BINARY"] == "1",
			AgentTokenExists:          values["VF_AGENT_TOKEN"] == "1",
			ServerTLSMin:              values["VF_SERVER_TLS_MIN"],
			ServerTLSOutboundMin:      values["VF_SERVER_TLS_OUTBOUND_MIN"],
			AgentTLSMin:               values["VF_AGENT_TLS_MIN"],
			BinarySupportsTLSMin:      values["VF_BINARY_TLS_MIN"] == "1",
			AgentBinarySupportsTLSMin: values["VF_AGENT_BINARY_TLS_MIN"] == "1",
		},
	), nil
}

func waitForDeployHealth(ctx context.Context, deps deployDeps, baseURL string) error {
	return waitForDeployHTTP(ctx, deps, baseURL, "/api/v1/health", "")
}

func waitForDeployReady(ctx context.Context, deps deployDeps, baseURL string) error {
	return waitForDeployHTTP(ctx, deps, baseURL, "/api/v1/ready", "/api/v1/health")
}

func waitForDeployHTTP(ctx context.Context, deps deployDeps, baseURL, primaryPath, fallbackPath string) error {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	primaryURL := base + primaryPath
	fallbackURL := ""
	if fallbackPath != "" {
		fallbackURL = base + fallbackPath
	}
	client := *deps.Health
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	probe := func(targetURL string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return 0, fmt.Errorf("build health request: %w", err)
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	delay := 500 * time.Millisecond
	var lastErr error
	for attempt := 1; attempt <= deployHealthTries; attempt++ {
		status, err := probe(primaryURL)
		if err == nil && status == http.StatusOK {
			return nil
		}
		if err == nil && status == http.StatusNotFound && fallbackURL != "" {
			fallbackStatus, fallbackErr := probe(fallbackURL)
			if fallbackErr == nil && fallbackStatus == http.StatusOK {
				return nil
			}
			if fallbackErr != nil {
				lastErr = fallbackErr
			} else {
				lastErr = fmt.Errorf("%s returned HTTP %d", fallbackURL, fallbackStatus)
			}
		} else if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("%s returned HTTP %d", primaryURL, status)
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
	return fmt.Errorf("server did not become healthy at %s: %v", primaryURL, lastErr)
}

func deployNeedsRemoteHealthCheck(profile deployProfile) bool {
	if !isLoopbackListenAddr(profile.ListenAddr) {
		return false
	}
	return profile.TLSMode == "none" || profile.TLSMode == "caddy"
}

func deployRemoteHealthURL(listenAddr string) string {
	return deployRemoteProbeURL(listenAddr, "/api/v1/health")
}

func deployRemoteProbeURL(listenAddr, path string) string {
	hostPort, _ := setupUpstreamAndPort(listenAddr)
	return "http://" + hostPort + path
}

func waitForDeployHealthRemote(ctx context.Context, remote *deployExec, listenAddr string) error {
	return waitForDeployRemoteCheck(ctx, remote, listenAddr, "/api/v1/health", "")
}

func waitForDeployReadyRemote(ctx context.Context, remote *deployExec, listenAddr string) error {
	return waitForDeployRemoteCheck(ctx, remote, listenAddr, "/api/v1/ready", "/api/v1/health")
}

func renderDeployRemoteProbeScript(primaryURL, fallbackURL string) string {
	lines := []string{
		`primary_code=$(curl -g -sS --max-time 10 -o /dev/null -w '%{http_code}' ` + posixQuote(primaryURL) + ` 2>/dev/null || true)`,
		`if [ "$primary_code" = "200" ]; then exit 0; fi`,
	}
	if fallbackURL != "" {
		lines = append(lines,
			`if [ "$primary_code" = "404" ]; then`,
			`  fallback_code=$(curl -g -sS --max-time 10 -o /dev/null -w '%{http_code}' `+posixQuote(fallbackURL)+` 2>/dev/null || true)`,
			`  if [ "$fallback_code" = "200" ]; then exit 0; fi`,
			`fi`,
		)
	}
	lines = append(lines, `exit 1`)
	return strings.Join(lines, "\n")
}

func waitForDeployRemoteCheck(ctx context.Context, remote *deployExec, listenAddr, primaryPath, fallbackPath string) error {
	primaryURL := deployRemoteProbeURL(listenAddr, primaryPath)
	fallbackURL := ""
	if fallbackPath != "" {
		fallbackURL = deployRemoteProbeURL(listenAddr, fallbackPath)
	}
	script := renderDeployRemoteProbeScript(primaryURL, fallbackURL)
	fmt.Fprintf(remote.out, "  ssh: verify readiness at %s\n", primaryURL)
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
	return fmt.Errorf("server did not become ready at %s: %v", primaryURL, lastErr)
}

func deployCLIConfigForSave(deps deployDeps, baseURL, apiKey string) CLIConfig {
	cfg := CLIConfig{ServerURL: baseURL, APIKey: apiKey}
	if deps.ConfigPath != "" {
		if saved, err := loadConfigFile(deps.ConfigPath); err == nil {
			cfg.TLSMinVersion = saved.TLSMinVersion
		}
	}
	return cfg
}

func printDeployKeyRecovery(w io.Writer, configPath, baseURL, apiKey string) {
	fmt.Fprintln(w, "Bootstrap API key minted by this deploy (re-running deploy skips init):")
	fmt.Fprintf(w, "  server_url: %s\n", baseURL)
	fmt.Fprintf(w, "  api_key:    %s\n", apiKey)
	fmt.Fprintf(w, "  config:     %s\n", configPath)
	fmt.Fprintf(w, "  vulnfrog login --url %s --key %s\n", baseURL, apiKey)
}

func deployExternalTLSNote(mode string, listenAddr ...string) string {
	addr := "127.0.0.1:8080"
	if len(listenAddr) > 0 && strings.TrimSpace(listenAddr[0]) != "" {
		addr = strings.TrimSpace(listenAddr[0])
	}
	switch mode {
	case "caddy":
		return "Caddy manages external HTTPS TLS termination independently while the VulnFrog server listens on plaintext HTTP on loopback (" + addr + "); server.tls.min_version is inactive behind Caddy"
	case "tailscale":
		return "Tailscale manages external HTTPS TLS termination independently while the VulnFrog server listens on plaintext HTTP on loopback (" + addr + "); server.tls.min_version is inactive behind Tailscale"
	default:
		return ""
	}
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
	if result.Profile != "" {
		fmt.Fprintf(w, "Vulnfrog deploy complete: %s (tls=%s, profile=%s)\n", result.BaseURL, result.TLSMode, result.Profile)
	} else {
		fmt.Fprintf(w, "Vulnfrog deploy complete: %s (tls=%s)\n", result.BaseURL, result.TLSMode)
	}
	if note := deployExternalTLSNote(result.TLSMode, result.ListenAddr); note != "" {
		fmt.Fprintf(w, "  TLS: %s\n", note)
	}
	if result.Profile == "vps-web" {
		fmt.Fprintf(w, "  alert severity: %s\n", result.AlertSeverity)
		fmt.Fprintln(w, "  server config: allow_http_bootstrap=false, cookie_secure=true, log_store=parquet")
		fmt.Fprintf(w, "  server readiness: %s (%s/api/v1/ready)\n", boolToReadyLabel(result.ServerReady), strings.TrimRight(result.BaseURL, "/"))
		status := result.FirstSnapshotStatus
		if status == "" {
			if result.FirstSnapshotObserved {
				status = "observed"
			} else {
				status = "pending"
			}
		}
		switch status {
		case "observed":
			fmt.Fprintln(w, "  first authoritative snapshot: observed")
		case "received_unverified":
			fmt.Fprintln(w, "  first authoritative snapshot: received_unverified (snapshot received without an explicit authoritative complete collector report)")
		case "pending":
			fmt.Fprintln(w, "  first authoritative snapshot: pending (agent enrolled; awaiting first snapshot)")
		default:
			if result.AgentEnrolled {
				fmt.Fprintln(w, "  first authoritative snapshot: unverified (enrolled host could not be queried)")
			} else {
				fmt.Fprintln(w, "  first authoritative snapshot: unverified (local agent not yet enrolled)")
			}
		}
		if result.AgentInstalled {
			fmt.Fprintln(w, "  local agent: installed")
		}
	}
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

func boolToReadyLabel(ready bool) string {
	if ready {
		return "ready"
	}
	return "not verified"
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

func (e *deployExec) mustSSHStdin(desc string, stdin io.Reader, script string) (string, error) {
	fmt.Fprintf(e.out, "  ssh: %s\n", desc)
	sr, ok := e.deps.Runner.(deployStdinRunner)
	if !ok {
		return "", fmt.Errorf("%s: runner does not support stdin", desc)
	}
	stdout, stderr, err := sr.RunWithStdin(e.ctx, stdin, "ssh", deploySSHArgs(e.opts, script)...)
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
	renderStep := fmt.Sprintf("render server config locally (tls=%s, tls_min_version=%s, tls_outbound_min_version=%s, listen_addr=%s, base_url=%s)",
		profile.TLSMode, profile.TLSMinVersion, profile.TLSOutboundMinVersion, profile.ListenAddr, profile.BaseURL)
	if profile.Profile == "vps-web" {
		renderStep = fmt.Sprintf("render hardened server config locally (profile=vps-web, tls=%s, tls_min_version=%s, tls_outbound_min_version=%s, allow_http_bootstrap=false, cookie_secure=true, log_store=parquet retention_days=%d, alert_severity=%s, listen_addr=%s, base_url=%s, session_secret=<redacted>)",
			profile.TLSMode, profile.TLSMinVersion, profile.TLSOutboundMinVersion, profile.Retention, profile.AlertSeverity, profile.ListenAddr, profile.BaseURL)
	}
	steps = append(steps,
		renderStep,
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
	if profile.Profile == "vps-web" {
		steps = append(steps, "preserve existing session_secret from "+deployRemoteConfig+" on rerun (strict YAML extraction and single-quoted rewrite validated before replacing the config; never printed or passed as an argument)")
	}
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
	if deployNeedsRemoteHealthCheck(profile) && profile.Profile == "vps-web" {
		readyURL := deployRemoteProbeURL(profile.ListenAddr, "/api/v1/ready")
		healthURL := deployRemoteProbeURL(profile.ListenAddr, "/api/v1/health")
		steps = append(steps, "readiness check (over SSH): GET "+readyURL+" requires HTTP 200 (fallback "+healthURL+" only on HTTP 404)")
	} else if deployNeedsRemoteHealthCheck(profile) {
		steps = append(steps, "health check (over SSH): GET "+deployRemoteHealthURL(profile.ListenAddr)+" requires HTTP 200")
	} else if profile.Profile == "vps-web" {
		base := strings.TrimRight(profile.BaseURL, "/")
		steps = append(steps, "readiness check: GET "+base+"/api/v1/ready requires HTTP 200 (fallback "+base+"/api/v1/health only on HTTP 404)")
	} else {
		steps = append(steps, "health check: GET "+strings.TrimRight(profile.BaseURL, "/")+"/api/v1/health requires HTTP 200")
	}
	if profile.Profile == "vps-web" {
		steps = append(steps, "no firewall modifications (ufw, iptables, nftables, and firewalld are never touched)")
	}
	if profile.InstallAgent {
		agentStep := "render and upload agent config " + deployRemoteAgentConfig + " (mode 0600 root:root"
		if profile.AgentTLSMinVersion != "" {
			agentStep += ", tls_min_version=" + profile.AgentTLSMinVersion
		}
		agentStep += ") and systemd unit " + deployRemoteAgentUnit + " (mode 0644 root:root)"
		steps = append(steps,
			fmt.Sprintf("install local agent binary to %s (mode 0755): stage, fetch vulnfrog-agent-linux-<arch> and SHA256SUMS over HTTPS (with cosign bundle verification when cosign is present), verify one exact SHA-256, then install atomically inside a single sudo -n sh invocation (never trusts %s)", deployRemoteAgentBinary, deployRemoteAgentBinDir),
			agentStep,
			"create "+deployRemoteAgentStateDir+" (mode 0750 root:root)",
		)
		if isLoopbackBaseURL(profile.BaseURL) {
			steps = append(steps,
				"defer local agent enrollment for remote loopback base URL "+strings.TrimRight(profile.BaseURL, "/")+": pair from the VPS with sudo "+deployRemoteAgentBinary+" pair --config "+deployRemoteAgentConfig+" --server "+strings.TrimRight(profile.BaseURL, "/")+" --state-file "+deployRemoteAgentToken,
				"approve the pairing code, then run: sudo systemctl enable --now vulnfrog-agent (service is not started while unenrolled)",
			)
		} else if profile.TLSMode == "caddy" {
			steps = append(steps,
				"defer local agent enrollment until Caddy is serving "+strings.TrimRight(profile.BaseURL, "/")+": start Caddy, then pair with sudo "+deployRemoteAgentBinary+" pair --config "+deployRemoteAgentConfig+" --server "+strings.TrimRight(profile.BaseURL, "/")+" --state-file "+deployRemoteAgentToken,
				"approve the pairing code, then run: sudo systemctl enable --now vulnfrog-agent (service is not started while unenrolled)",
			)
		} else {
			steps = append(steps,
				"enroll local agent via SSH stdin: sudo "+deployRemoteAgentBinary+" enroll --config "+deployRemoteAgentConfig+" --state-file "+deployRemoteAgentToken+" --enroll-stdin (enrollment token <redacted>; short-lived 15m single-use, never in SSH/SCP arguments)",
				"enable and restart vulnfrog-agent service only when enrolled (existing non-empty agent.token or successful enrollment); otherwise print pair and systemctl enable --now vulnfrog-agent steps",
			)
		}
	} else if profile.Profile == "vps-web" {
		steps = append(steps, "local agent installation: skipped (--skip-agent-install)")
	}
	if profile.Profile == "vps-web" {
		steps = append(steps, "first authoritative snapshot check (non-fatal): GET "+strings.TrimRight(profile.BaseURL, "/")+"/api/v1/hosts/<enrolled-host-id>; status observed|received_unverified|pending|unverified (observed requires latest_snapshot with an authoritative complete collector report)")
	}
	if note := deployExternalTLSNote(profile.TLSMode, profile.ListenAddr); note != "" {
		steps = append(steps, "tls note: "+note)
	}
	nextSteps := deployNextSteps(profile.BaseURL)
	if note := deployExternalTLSNote(profile.TLSMode, profile.ListenAddr); note != "" {
		nextSteps = append(nextSteps, note)
	}
	if profile.TLSMode == "caddy" {
		nextSteps = append(nextSteps, deployCaddyNextSteps(profile.BaseURL, profile.ListenAddr)...)
	}
	steps = append(steps, "next steps: "+strings.Join(nextSteps, "; "))

	if opts.JSON {
		result := deployResult{
			Target:        opts.Target,
			Profile:       profile.Profile,
			TLSMode:       profile.TLSMode,
			BaseURL:       profile.BaseURL,
			ListenAddr:    profile.ListenAddr,
			AlertSeverity: profile.AlertSeverity,
			DryRun:        true,
			Steps:         steps,
			NextSteps:     nextSteps,
		}
		if err := writeJSONOut(stdout, result); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "Vulnfrog deploy plan for %s (dry run; nothing will run or be written)\n", opts.Target)
	fmt.Fprintf(stdout, "  tls: %s\n  base URL: %s\n  listen: %s\n", profile.TLSMode, profile.BaseURL, profile.ListenAddr)
	if profile.Profile != "" {
		fmt.Fprintf(stdout, "  profile: %s\n  alert severity: %s\n  log retention: %d days (parquet)\n", profile.Profile, profile.AlertSeverity, profile.Retention)
	}
	for i, step := range steps {
		fmt.Fprintf(stdout, "  %d. %s\n", i+1, step)
	}
	return 0
}
