package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"gopkg.in/yaml.v3"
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
)

var (
	//go:embed deploy_assets/preserve_secret_helpers.awk
	preserveSecretAwkHelpers string
	//go:embed deploy_assets/preserve_secret.awk
	preserveSecretAwkMain string
	//go:embed deploy_assets/preserve_secret.py
	preserveSecretPython string
	//go:embed deploy_assets/probe_tls_helpers.awk
	probeTLSHelpersAwk string
	//go:embed deploy_assets/probe_tls_server.awk
	probeTLSServerAwk string
	//go:embed deploy_assets/probe_tls_agent.awk
	probeTLSAgentAwk string
	//go:embed deploy_assets/probe_tls_helpers.py
	probeTLSHelpersPython string
	//go:embed deploy_assets/probe_tls_server.py
	probeTLSServerPython string
	//go:embed deploy_assets/probe_tls_agent.py
	probeTLSAgentPython string
)

const (
	deployRemoteAgentBinDir          = "/var/lib/vulnfrog/agent-bin"
	deployReleaseDownloadBase        = "https://github.com/lilfrogdev/vulnfrog/releases/latest/download"
	deployRemoteBinary               = "/usr/local/bin/vulnfrog"
	deployRemoteConfig               = "/etc/vulnfrog/server.yaml"
	deployRemoteDataDir              = "/var/lib/vulnfrog"
	deployRemoteDB                   = "/var/lib/vulnfrog/vulnfrog.db"
	deployRemoteUnit                 = "/etc/systemd/system/vulnfrog-server.service"
	deployRemoteCaddy                = "/etc/vulnfrog/Caddyfile"
	deployRemoteACMEDir              = "/var/lib/vulnfrog/acme-certs"
	deployRemoteAgentBinary          = "/usr/local/bin/vulnfrog-agent"
	deployRemoteAgentConfig          = "/etc/vulnfrog/agent.yaml"
	deployRemoteAgentStateDir        = "/var/lib/vulnfrog-agent"
	deployRemoteAgentToken           = "/var/lib/vulnfrog-agent/agent.token"
	deployRemoteAgentUnit            = "/etc/systemd/system/vulnfrog-agent.service"
	deployRemoteAgentUpgradeUnit     = "/etc/systemd/system/vulnfrog-agent-upgrade.service"
	deployRemoteAgentUpgradeTimer    = "/etc/systemd/system/vulnfrog-agent-upgrade.timer"
	deployRemoteAgentUpgradeStateDir = "/var/lib/vulnfrog-agent-upgrade"
	deployInstallURL                 = "https://raw.githubusercontent.com/lilfrogdev/vulnfrog/main/scripts/install.sh"
	deployHealthTries                = 20
)

var (
	deployAPIKeyPattern        = regexp.MustCompile(`vfk_[A-Za-z0-9_-]+`)
	deploySecretTokenPattern   = regexp.MustCompile(`vf[kfea]_[A-Za-z0-9_-]+`)
	deployAdminPasswordPattern = regexp.MustCompile(`(?m)^\s*password:\s*(\S+)\s*$`)
	deployEnrolledHostPattern  = regexp.MustCompile(`(?m)^Enrolled host\s+(\S+)\s+in workspace\b`)
)

type deployOptions struct {
	Target, SSHIdentity, TLS, TLSMinVersion, TLSOutboundMinVersion string
	AgentTLSMinVersion, Profile, AlertSeverity, Email, BaseURL     string
	Listen                                                         string
	SkipAgentMirror, InstallAgent, SkipAgentInstall, DryRun        bool
	JSON, LogRetentionDaysSet, AgentTLSMinExplicit                 bool
	MCPAuto, NoMCP, NonInteractive, IsInteractive                  bool
	SSHPort, LogRetentionDays                                      int
	ClientTLSMinVersion                                            uint16
	AgentProvision                                                 config.AgentProvisionSpec
	EnrollTargets                                                  []string
	Stdin                                                          io.Reader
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
	DetectedMCPClients func() []string
	WriteMCPClient     func(name, baseURL string) (string, error)
	ExistingConfig     *CLIConfig
	ExplicitKey        bool
	ExplicitWorkspace  bool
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
	Arch, Profile, TLSMode, TLSMinVersion, TLSOutboundMinVersion string
	AgentTLSMinVersion, BaseURL, ListenAddr, Email               string
	ACMEDomain, AlertSeverity                                    string
	CookieSecure, AllowHTTPBootstrap, BinaryExists               bool
	DBExists, ConfigExists, AgentConfigExists, AgentUnitExists   bool
	AgentUnitMissing, TLSMinExplicit, TLSOutboundExplicit        bool
	AgentBinaryExists, AgentTokenExists, InstallAgent            bool
	BinarySupportsTLSMin, AgentBinarySupportsTLSMin              bool
	Retention                                                    int
}
type deployProbeState struct {
	ConfigExists, AgentConfigExists, AgentUnitExists, AgentUnitMissing bool
	AgentBinaryExists, AgentTokenExists                                bool
	BinarySupportsTLSMin, AgentBinarySupportsTLSMin                    bool
	ServerTLSMin, ServerTLSOutboundMin, AgentTLSMin                    string
}
type deployResult struct {
	Target                   string                `json:"target"`
	Profile                  string                `json:"profile,omitempty"`
	TLSMode                  string                `json:"tls_mode"`
	BaseURL                  string                `json:"base_url"`
	ListenAddr               string                `json:"listen_addr"`
	AlertSeverity            string                `json:"alert_severity,omitempty"`
	DryRun                   bool                  `json:"dry_run"`
	APIKeySaved              bool                  `json:"api_key_saved"`
	ServerReady              bool                  `json:"server_ready,omitempty"`
	AgentInstalled           bool                  `json:"agent_installed,omitempty"`
	AgentEnrolled            bool                  `json:"agent_enrolled,omitempty"`
	EnrolledHostID           string                `json:"enrolled_host_id,omitempty"`
	FirstSnapshotObserved    bool                  `json:"first_snapshot_observed,omitempty"`
	FirstSnapshotStatus      string                `json:"first_snapshot_status,omitempty"`
	BootstrapCredentialsFile string                `json:"bootstrap_credentials_file,omitempty"`
	Steps                    []string              `json:"steps,omitempty"`
	NextSteps                []string              `json:"next_steps"`
	HostBrief                *hostRiskBrief        `json:"host_brief,omitempty"`
	RemoteEnrollments        []enrollSSHHostResult `json:"remote_enrollments,omitempty"`
	DetectedMCPClients       *[]string             `json:"detected_mcp_clients,omitempty"`
	ConfiguredMCPClients     []string              `json:"configured_mcp_clients,omitempty"`
	MCPConfigWarnings        []string              `json:"mcp_config_warnings,omitempty"`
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
	opts.Stdin = a.stdin
	_, isTTY := isTerminalReader(a.stdin)
	opts.IsInteractive = isTTY && isTerminalWriter(a.stdout)
	deps := deployDeps{
		Runner:             execDeployRunner{},
		Health:             a.doctorHTTPClient(clientTLSMinVer),
		Sleep:              a.sleep,
		ConfigPath:         configPath,
		SaveConfig:         saveConfigFile,
		LocalBinary:        localVulnfrogBinary,
		LocalAgentBinaries: localAgentBinaries,
		Random:             rand.Reader,
		DetectedMCPClients: detectInstalledMCPClients,
		WriteMCPClient:     writeDetectedMCPClient,
		ExistingConfig:     &cfg,
		ExplicitKey:        strings.TrimSpace(g.Key) != "" || strings.TrimSpace(os.Getenv("VULNFROG_API_KEY")) != "",
		ExplicitWorkspace:  strings.TrimSpace(g.Workspace) != "" || strings.TrimSpace(os.Getenv("VULNFROG_WORKSPACE")) != "",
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
	sudoScript := `set -eu
mirror_dir=` + posixQuote(deployRemoteAgentBinDir) + `
lock_file=` + deployRemoteAgentBinDir + `/mirror.lock
src_dir=$1
if ! command -v flock >/dev/null 2>&1; then echo "agent mirror: flock is required to serialize publication" >&2; exit 1; fi
parent_dir=${mirror_dir%/*}
test ! -L "$parent_dir" || { echo "agent mirror: $parent_dir must not be a symlink" >&2; exit 1; }
test ! -L "$mirror_dir" || { echo "agent mirror: $mirror_dir must not be a symlink" >&2; exit 1; }
install -d -o root -g vulnfrog -m 0750 "$mirror_dir"
if [ ! -d "$mirror_dir" ]; then echo "agent mirror: $mirror_dir is not a real directory" >&2; exit 1; fi
if [ -L "$lock_file" ] || [ -e "$lock_file" ]; then
  test ! -L "$lock_file" || { echo "agent mirror: $lock_file must not be a symlink" >&2; exit 1; }
  test -f "$lock_file" || { echo "agent mirror: $lock_file must be a regular file" >&2; exit 1; }
  lock_links=$(stat -c %h "$lock_file" 2>/dev/null || true)
  if [ "$lock_links" != "1" ]; then echo "agent mirror: $lock_file must have link count 1" >&2; exit 1; fi
fi
exec 9>>"$lock_file"
flock -x 9
test ! -L "$mirror_dir" || { echo "agent mirror: $mirror_dir must not be a symlink" >&2; exit 1; }
test ! -L "$lock_file" || { echo "agent mirror: $lock_file must not be a symlink" >&2; exit 1; }
install -o root -g vulnfrog -m 0644 "$src_dir/SHA256SUMS" "$mirror_dir/SHA256SUMS"
install -o root -g vulnfrog -m 0644 "$src_dir/vulnfrog-agent-linux-amd64" "$mirror_dir/vulnfrog-agent-linux-amd64"
install -o root -g vulnfrog -m 0644 "$src_dir/vulnfrog-agent-linux-arm64" "$mirror_dir/vulnfrog-agent-linux-arm64"
if [ "$2" = "1" ]; then install -o root -g vulnfrog -m 0644 "$src_dir/SHA256SUMS.sigstore.json" "$mirror_dir/SHA256SUMS.sigstore.json"; fi
if [ "$3" = "1" ]; then install -o root -g vulnfrog -m 0644 "$src_dir/SHA256SUMS.sig" "$mirror_dir/SHA256SUMS.sig"; fi
rm -f "$mirror_dir/current.json"
if [ "$3" != "1" ]; then rm -f "$mirror_dir/SHA256SUMS.sig"; fi
if [ "$2" != "1" ]; then rm -f "$mirror_dir/SHA256SUMS.sigstore.json"; fi
`
	script := `set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
check_size() { size=$(wc -c < "$1" 2>/dev/null | tr -d ' '); if [ -z "$size" ] || [ "$size" -lt 1 ] || [ "$size" -gt "$2" ]; then echo "agent mirror: $1 has invalid size" >&2; return 1; fi; }
base=` + deployReleaseDownloadBase + `
curl -fsSL --connect-timeout 15 --max-time 60 --max-filesize 262144 "$base/SHA256SUMS" -o SHA256SUMS
check_size SHA256SUMS 262144
: > verify.sums
for asset in ` + deployAgentAssets + `; do
  curl -fsSL --connect-timeout 15 --max-time 120 --max-filesize 134217728 "$base/$asset" -o "$asset"
  check_size "$asset" 134217728
  awk -v name="$asset" '
    {
      f = $2
      base = f
      sub(/^\*+/, "", base)
      if (base == name) {
        n++
        if (NF != 2 || !(f == name || f == "*" name) || length($1) != 64 || $1 !~ /^[0-9a-fA-F]+$/) bad = 1
        d = $1
      }
    }
    END { if (bad || n != 1) exit 1; print d "  " name }
  ' SHA256SUMS >> verify.sums
done
if command -v sha256sum >/dev/null; then
  sha256sum -c verify.sums
else
  shasum -a 256 -c verify.sums
fi
have_sigstore=0
if curl -fsSL --connect-timeout 15 --max-time 60 --max-filesize 262144 "$base/SHA256SUMS.sigstore.json" -o SHA256SUMS.sigstore.json 2>/dev/null && check_size SHA256SUMS.sigstore.json 262144; then have_sigstore=1; else rm -f SHA256SUMS.sigstore.json; fi
have_sig=0
if curl -fsSL --connect-timeout 15 --max-time 60 --max-filesize 4096 "$base/SHA256SUMS.sig" -o SHA256SUMS.sig 2>/dev/null && check_size SHA256SUMS.sig 4096; then have_sig=1; else rm -f SHA256SUMS.sig; fi
if ! command -v flock >/dev/null 2>&1; then echo "agent mirror: flock is required to serialize publication" >&2; exit 1; fi
sudo sh -c ` + posixQuote(sudoScript) + ` sh "$dir" "$have_sigstore" "$have_sig"
`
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
	cleanup := "sudo rm -rf " + posixQuote(stage)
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
	preserveBlock := ""
	if len(untouched) > 0 {
		preserveBlock = `test ! -L "$mirror_dir/current.json" || { echo "agent mirror: current.json must not be a symlink" >&2; exit 1; }
src_dir="$mirror_dir"
if [ -f "$mirror_dir/current.json" ]; then
  gen=$(awk -F'"' '{for (i = 1; i < NF; i++) if ($i == "generation") {print $(i + 2); exit}}' "$mirror_dir/current.json")
  case "$gen" in ""|*[!A-Za-z0-9_-]*|[-]*) echo "agent mirror: invalid current.json generation" >&2; exit 1 ;; esac
  if [ ${#gen} -gt 64 ]; then echo "agent mirror: invalid current.json generation" >&2; exit 1; fi
  test ! -L "$mirror_dir/releases" || { echo "agent mirror: releases must not be a symlink" >&2; exit 1; }
  test ! -L "$mirror_dir/releases/$gen" || { echo "agent mirror: generation must not be a symlink" >&2; exit 1; }
  if [ -d "$mirror_dir/releases/$gen" ]; then src_dir="$mirror_dir/releases/$gen"; fi
fi
test ! -L "$src_dir/SHA256SUMS" || { echo "agent mirror: SHA256SUMS must not be a symlink" >&2; exit 1; }
if [ ! -f "$src_dir/SHA256SUMS" ]; then echo "agent mirror: missing SHA256SUMS in $src_dir" >&2; exit 1; fi
mkdir -m 0700 "$stage_dir/preserve"
cp "$stage_dir/SHA256SUMS" "$stage_dir/final.SHA256SUMS"
for asset in ` + strings.Join(untouched, " ") + `; do
  test ! -L "$src_dir/$asset" || { echo "agent mirror: untouched $asset must not be a symlink" >&2; exit 1; }
  if [ ! -f "$src_dir/$asset" ]; then echo "agent mirror: missing untouched $asset in $src_dir" >&2; exit 1; fi
  digest=$(awk -v name="$asset" '
    {
      f = $2
      base = f
      sub(/^\*+/, "", base)
      if (base == name) {
        n++
        if (NF != 2 || !(f == name || f == "*" name) || length($1) != 64 || $1 !~ /^[0-9a-fA-F]+$/) bad = 1
        d = tolower($1)
      }
    }
    END { if (bad || n != 1) exit 1; print d }
  ' "$src_dir/SHA256SUMS") || { echo "agent mirror: missing unique checksum for untouched $asset" >&2; exit 1; }
  cp "$src_dir/$asset" "$stage_dir/preserve/$asset"
  if command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "$stage_dir/preserve/$asset" | awk '{print tolower($1)}'); else actual=$(shasum -a 256 "$stage_dir/preserve/$asset" | awk '{print tolower($1)}'); fi
  if [ "$actual" != "$digest" ]; then echo "agent mirror: checksum mismatch for untouched $asset" >&2; exit 1; fi
  printf '%s  %s\n' "$digest" "$asset" >> "$stage_dir/final.SHA256SUMS"
done
`
	}
	installUpdated := ""
	if len(names) > 0 {
		installUpdated = `for asset in ` + strings.Join(names, " ") + `; do install -o root -g vulnfrog -m 0644 "$stage_dir/$asset" "$mirror_dir/$asset"; done
`
	}
	installUntouched := ""
	if len(untouched) > 0 {
		installUntouched = `for asset in ` + strings.Join(untouched, " ") + `; do install -o root -g vulnfrog -m 0644 "$stage_dir/preserve/$asset" "$mirror_dir/$asset"; done
`
	}
	manifestPath := "$stage_dir/SHA256SUMS"
	if len(untouched) > 0 {
		manifestPath = "$stage_dir/final.SHA256SUMS"
	}
	sudoScript := `set -eu
mirror_dir=` + posixQuote(deployRemoteAgentBinDir) + `
lock_file=` + deployRemoteAgentBinDir + `/mirror.lock
stage_dir=$1
if ! command -v flock >/dev/null 2>&1; then echo "agent mirror: flock is required to serialize publication" >&2; exit 1; fi
parent_dir=${mirror_dir%/*}
test ! -L "$parent_dir" || { echo "agent mirror: $parent_dir must not be a symlink" >&2; exit 1; }
test ! -L "$mirror_dir" || { echo "agent mirror: $mirror_dir must not be a symlink" >&2; exit 1; }
install -d -o root -g vulnfrog -m 0750 "$mirror_dir"
if [ ! -d "$mirror_dir" ]; then echo "agent mirror: $mirror_dir is not a real directory" >&2; exit 1; fi
if [ -L "$lock_file" ] || [ -e "$lock_file" ]; then
  test ! -L "$lock_file" || { echo "agent mirror: $lock_file must not be a symlink" >&2; exit 1; }
  test -f "$lock_file" || { echo "agent mirror: $lock_file must be a regular file" >&2; exit 1; }
  lock_links=$(stat -c %h "$lock_file" 2>/dev/null || true)
  if [ "$lock_links" != "1" ]; then echo "agent mirror: $lock_file must have link count 1" >&2; exit 1; fi
fi
exec 9>>"$lock_file"
flock -x 9
test ! -L "$mirror_dir" || { echo "agent mirror: $mirror_dir must not be a symlink" >&2; exit 1; }
test ! -L "$lock_file" || { echo "agent mirror: $lock_file must not be a symlink" >&2; exit 1; }
` + preserveBlock + installUpdated + installUntouched + `install -o root -g vulnfrog -m 0644 "` + manifestPath + `" "$mirror_dir/SHA256SUMS"
rm -rf "$stage_dir/preserve"
rm -f "$mirror_dir/current.json" "$mirror_dir/SHA256SUMS.sig" "$mirror_dir/SHA256SUMS.sigstore.json"
`
	script := "set -eu && trap " + posixQuote(cleanup) + " EXIT && if ! command -v flock >/dev/null 2>&1; then echo \"agent mirror: flock is required to serialize publication\" >&2; exit 1; fi && sudo sh -c " + posixQuote(sudoScript) + " sh " + posixQuote(stage)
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
func validateDeployOptions(opts deployOptions) error {
	if err := validateSSHHostTarget("--deploy", strings.TrimSpace(opts.Target)); err != nil {
		return err
	}
	if err := validateSSHConnection(opts.SSHPort, opts.SSHIdentity); err != nil {
		return err
	}
	if opts.MCPAuto && opts.NoMCP {
		return errors.New("--mcp-auto and --no-mcp cannot be combined")
	}
	for _, target := range opts.EnrollTargets {
		if err := validateSSHHostTarget("--enroll", target); err != nil {
			return err
		}
	}
	mode := strings.ToLower(strings.TrimSpace(opts.TLS))
	switch mode {
	case "", "acme", "tailscale", "caddy", "none":
	default:
		return fmt.Errorf("invalid --tls %q (use acme, tailscale, caddy, or none)", opts.TLS)
	}
	if len(opts.EnrollTargets) > 0 && mode == "caddy" {
		return errors.New("--enroll cannot be combined with --tls caddy because Caddy must be started manually after deploy; start Caddy then run 'vulnfrog enroll ssh ...'")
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
	if opts.AgentProvision.HasConfigOverrides() || opts.AgentProvision.ReplaceConfig {
		if _, err := opts.AgentProvision.Validate(config.AgentProvisionValidationOptions{ManagedCursorContainment: true}); err != nil {
			return err
		}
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
		if len(opts.EnrollTargets) > 0 {
			if isLoopbackBaseURL(rawBase) {
				return errors.New("--enroll requires a non-loopback --base-url reachable from enrolled hosts")
			}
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
		if retention <= 0 && !opts.LogRetentionDaysSet {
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
		Arch: arch, Profile: prof, TLSMode: mode,
		TLSMinVersion: tlsMinVersion, TLSOutboundMinVersion: tlsOutboundMinVersion, AgentTLSMinVersion: agentTLSMinVersion,
		Email: email, BaseURL: baseURL, AlertSeverity: alertSeverity,
		BinaryExists: binaryExists, DBExists: dbExists, ConfigExists: state.ConfigExists,
		AgentConfigExists: state.AgentConfigExists, AgentUnitExists: state.AgentUnitExists, AgentUnitMissing: state.AgentUnitMissing,
		TLSMinExplicit: strings.TrimSpace(opts.TLSMinVersion) != "", TLSOutboundExplicit: strings.TrimSpace(opts.TLSOutboundMinVersion) != "",
		AgentBinaryExists: state.AgentBinaryExists, AgentTokenExists: state.AgentTokenExists, BinarySupportsTLSMin: state.BinarySupportsTLSMin,
		AgentBinarySupportsTLSMin: state.AgentBinarySupportsTLSMin, InstallAgent: installAgent, Retention: retention,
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
		ListenAddr: profile.ListenAddr, BaseURL: profile.BaseURL, DBPath: deployRemoteDB,
		AgentBinaryDir: deployRemoteAgentBinDir, SessionSecret: secret,
		CookieSecure: profile.CookieSecure, LogStore: setupLogStoreSection{RetentionDays: profile.Retention},
	}}
	if profile.Profile == "vps-web" {
		doc.Server.AllowHTTPBootstrap = new(bool)
		doc.Server.CookieSecure = true
		doc.Server.LogStore = setupLogStoreSection{Driver: "parquet", RetentionDays: profile.Retention}
	}
	if profile.TLSMode == "acme" {
		doc.Server.TLS = &deployTLSSection{Mode: "acme", MinVersion: profile.TLSMinVersion, OutboundMinVersion: profile.TLSOutboundMinVersion,
			Domains: []string{profile.ACMEDomain}, Email: profile.Email, CacheDir: deployRemoteACMEDir, HTTPListenAddr: ":80"}
	} else if profile.TLSMinExplicit || profile.TLSOutboundExplicit || (profile.TLSMinVersion != "" && profile.TLSMinVersion != "1.2") || (profile.TLSOutboundMinVersion != "" && profile.TLSOutboundMinVersion != "1.2") {
		doc.Server.TLS = &deployTLSSection{Mode: "off", MinVersion: profile.TLSMinVersion, OutboundMinVersion: profile.TLSOutboundMinVersion}
	}
	severity := profile.AlertSeverity
	if profile.Profile == "vps-web" && severity == "" {
		severity = string(models.SeverityHigh)
	}
	if severity != "" {
		doc.Declarative = &setupDeclarativeSection{Workspaces: []setupDeclarativeWorkspace{{
			ID: models.DefaultWorkspaceID, Name: "Default", Policy: &setupDeclarativePolicy{DefaultAlertSeverity: severity},
		}}}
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
func mergeDeployServerYAML(existing, fresh []byte, tlsMode string) ([]byte, error) {
	if len(bytes.TrimSpace(existing)) == 0 {
		return fresh, nil
	}
	var oldDoc, newDoc yaml.Node
	if err := yaml.Unmarshal(existing, &oldDoc); err != nil {
		return nil, fmt.Errorf("parse existing server config: %w", err)
	}
	if err := yaml.Unmarshal(fresh, &newDoc); err != nil {
		return nil, fmt.Errorf("parse rendered server config: %w", err)
	}
	if len(oldDoc.Content) == 0 || len(newDoc.Content) == 0 || oldDoc.Content[0].Kind != yaml.MappingNode || newDoc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("server config root must be a YAML mapping")
	}
	root := oldDoc.Content[0]
	mergeYAML(root, newDoc.Content[0], "")
	if tlsMode != "acme" {
		if i := yamlKeyIndex(root, "server"); i >= 0 && root.Content[i].Kind == yaml.MappingNode {
			srv := root.Content[i]
			if j := yamlKeyIndex(srv, "tls"); j >= 0 && srv.Content[j].Kind == yaml.MappingNode {
				tls := srv.Content[j]
				if k := yamlKeyIndex(tls, "mode"); k >= 0 && tls.Content[k].Kind == yaml.ScalarNode {
					tls.Content[k].Value, tls.Content[k].Tag, tls.Content[k].Style = "off", "!!str", yaml.DoubleQuotedStyle
				} else {
					tls.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "mode"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: "off", Style: yaml.DoubleQuotedStyle}}, tls.Content...)
				}
				removeYAMLMapKeys(tls)
			}
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&oldDoc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
func removeYAMLMapKeys(m *yaml.Node) {
	drop := map[string]bool{"domains": true, "email": true, "cache_dir": true, "http_listen_addr": true}
	kept := m.Content[:0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if k := m.Content[i]; k.Kind == yaml.ScalarNode && drop[k.Value] {
			continue
		}
		kept = append(kept, m.Content[i], m.Content[i+1])
	}
	m.Content = kept
}
func mergeYAML(dst, src *yaml.Node, path string) {
	if dst.Kind == yaml.MappingNode && src.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(src.Content); i += 2 {
			k, v := src.Content[i], src.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				continue
			}
			if idx := yamlKeyIndex(dst, k.Value); idx >= 0 {
				mergeYAML(dst.Content[idx], v, strings.TrimPrefix(path+"."+k.Value, "."))
			} else {
				dst.Content = append(dst.Content, k, v)
			}
		}
		return
	}
	if dst.Kind == yaml.SequenceNode && src.Kind == yaml.SequenceNode && path == "declarative.workspaces" {
		for _, s := range src.Content {
			if s.Kind != yaml.MappingNode {
				continue
			}
			id, found := yamlScalar(s, "id"), false
			for _, d := range dst.Content {
				if d.Kind == yaml.MappingNode && yamlScalar(d, "id") == id {
					mergeYAML(d, s, "declarative.workspaces.item")
					found = true
					break
				}
			}
			if !found {
				dst.Content = append(dst.Content, s)
			}
		}
		return
	}
	head, line, foot := dst.HeadComment, dst.LineComment, dst.FootComment
	*dst = *src
	dst.HeadComment, dst.LineComment, dst.FootComment = cmp.Or(head, src.HeadComment), cmp.Or(line, src.LineComment), cmp.Or(foot, src.FootComment)
}
func yamlKeyIndex(m *yaml.Node, key string) int {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			return i + 1
		}
	}
	return -1
}
func yamlScalar(m *yaml.Node, key string) string {
	if i := yamlKeyIndex(m, key); i >= 0 && m.Content[i].Kind == yaml.ScalarNode {
		return m.Content[i].Value
	}
	return ""
}
func renderDeployServiceUnit(profile deployProfile) string {
	capabilities := ""
	readWritePaths := deployRemoteDataDir
	if profile.TLSMode == "acme" {
		capabilities = "CAP_NET_BIND_SERVICE"
		readWritePaths = deployRemoteDataDir + " " + deployRemoteACMEDir
	}
	return renderServerSystemdUnit(serverSystemdUnitOptions{
		User:               "vulnfrog",
		Group:              "vulnfrog",
		WorkingDirectory:   deployRemoteDataDir,
		ExecStart:          deployRemoteBinary + " serve --config " + deployRemoteConfig,
		StateDirectory:     "vulnfrog",
		StateDirectoryMode: "0750",
		ProtectHome:        "true",
		Capabilities:       capabilities,
		ReadWritePaths:     readWritePaths,
	})
}
func renderPreserveSessionSecretScript(existingPath, stagedPath string) string {
	awkProgram := preserveSecretAwkHelpers + preserveSecretAwkMain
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
		`  $SUDO python3 - extract "$existing" "$staged" <<'VULNFROG_PRESERVE_YAML' > "$tmp"`,
		preserveSecretPython + `VULNFROG_PRESERVE_YAML`,
		`  $SUDO python3 - verify "$existing" "$tmp" <<'VULNFROG_VERIFY_YAML'`,
		preserveSecretPython + `VULNFROG_VERIFY_YAML`,
		`else`,
		`  LANG=C LC_ALL=C $SUDO awk -v mode=extract ` + posixQuote(awkProgram) + ` "$existing" "$staged" > "$tmp"`,
		`  LANG=C LC_ALL=C $SUDO awk -v mode=verify ` + posixQuote(awkProgram) + ` "$existing" "$tmp"`,
		`fi`,
		`install -m 0600 "$tmp" "$staged"`,
	}, "\n")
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
	return renderAgentYAML(profile.BaseURL, profile.AgentTLSMinVersion, false, false, nil)
}
func renderDeployAgentServiceUnit() string {
	return renderAgentSystemdUnit(deployRemoteAgentBinary, deployRemoteAgentConfig, deployRemoteAgentToken, deployRemoteAgentStateDir)
}
func renderDeployAgentBinaryInstallScript(arch string) string {
	return renderAgentBinaryInstallScript(arch, "")
}
func isLoopbackBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return netutil.IsLoopbackHost(u.Hostname())
}
func parseDeployEnrolledHostID(out string) string {
	m := deployEnrolledHostPattern.FindStringSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

const maskedSessionSecretValue = "__VF_MASKED_SESSION_SECRET__"

func readRemoteConfigFile(remote *deployExec, remotePath, desc string, mask bool) ([]byte, error) {
	read := "if [ -r " + remotePath + " ]; then cat " + remotePath + "; else sudo -n cat " + remotePath + "; fi"
	script := "set -eu\n" + read
	if mask {
		py := "import sys,yaml\ntry:\n d=yaml.safe_load(sys.stdin.read())\nexcept Exception:\n sys.stderr.write(\"mask yaml failed\"); sys.exit(1)\nm=\"" + maskedSessionSecretValue + "\"\nif isinstance(d,dict):\n if \"session_secret\" in d: d[\"session_secret\"]=m\n s=d.get(\"server\")\n if isinstance(s,dict) and \"session_secret\" in s: s[\"session_secret\"]=m\nsys.stdout.write(yaml.safe_dump(d,sort_keys=False))"
		awkProg := `function ind(s){match(s,/^ */);return RLENGTH}
function closed(s,q,   i,c){for(i=2;i<=length(s);i++){c=substr(s,i,1);if(q=="\""&&c=="\\"){i++;continue}if(c==q){if(q==Q&&substr(s,i+1,1)==Q){i++;continue}return 1}}return 0}
function fd(s,d,   i,c,q){q="";for(i=1;i<=length(s);i++){c=substr(s,i,1);if(q!=""){if(q=="\""&&c=="\\"){i++;continue}if(c==q){if(q==Q&&substr(s,i+1,1)==Q){i++;continue}q=""}continue}if(c=="\""||c==Q){q=c;continue}if(c=="#")break;if(c=="{")d++;else if(c=="}"){d--;if(d<0)exit 1}}return d}
function flow(s,   o,p,r,q,i,c){o="";while(match(s,RE)){p=substr(s,1,RSTART+RLENGTH-1);r=substr(s,RSTART+RLENGTH);sub(/^[[:space:]]+/,"",r);q=substr(r,1,1);if(q=="\""){for(i=2;i<=length(r);i++){c=substr(r,i,1);if(c=="\\"){i++;continue}if(c=="\"")break}}else if(q==Q){for(i=2;i<=length(r);i++){c=substr(r,i,1);if(c==Q){if(substr(r,i+1,1)==Q){i++;continue}break}}}else{for(i=1;i<=length(r);i++){c=substr(r,i,1);if(c==","||c=="}"||c=="]"){i--;break}}if(i>length(r))i=length(r)}o=o p " \"" M "\"";s=substr(r,i+1)}return o s}
BEGIN { M = "` + maskedSessionSecretValue + `"; Q = "\047"; RE = "[\"" Q "\"]?session_secret[\"" Q "\"]?[[:space:]]*:"; KEY = "^[[:space:]]*[\"" Q "\"]?session_secret[\"" Q "\"]?[[:space:]]*:"; in_blk = 0; blk = -1; depth = 0; pend = -1 }
{ if (in_blk) { if ($0 ~ /^[[:space:]]*$/) next; if (ind($0) > blk) next; in_blk = 0 }
  if ($0 ~ /^[[:space:]]*$/) { print; next }
  if ($0 ~ /^[[:space:]]*#/) { print; next }
  if (pend >= 0 && ind($0) > pend) exit 1
  pend = -1
  has = match($0, RE)
  if (depth > 0 && has) exit 1
  if (match($0, KEY)) { r = substr($0, RLENGTH + 1); sub(/^[[:space:]]+/, "", r); match($0, /^[[:space:]]*/); sp = substr($0, 1, RLENGTH); if (r ~ /^[|>]/) { in_blk = 1; blk = ind($0) } else { if (substr(r, 1, 1) == "\"" || substr(r, 1, 1) == Q) { if (!closed(r, substr(r, 1, 1))) exit 1 }; pend = ind($0) }; depth = fd($0, depth); print sp "session_secret: \"" M "\""; next }
  if (has) { if (!index($0, "{") || fd($0, 0) != 0) exit 1; print flow($0); next }
  depth = fd($0, depth); print }
END { if (depth != 0) exit 1 }`
		script = "set -eu\nraw=$(" + read + ")\nif command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then printf '%s\\n' \"$raw\" | python3 -c '" + py + "'; else printf '%s\\n' \"$raw\" | awk '" + awkProg + "'; fi"
	}
	out, err := remote.mustSSH(desc, script)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}
func seedAgentYAML(serverURL, tlsMin string) []byte {
	b := "server_url: " + strconv.Quote(strings.TrimSpace(serverURL)) + "\n"
	if t := strings.TrimSpace(tlsMin); t != "" {
		b += "tls_min_version: " + strconv.Quote(t) + "\n"
	}
	return []byte(b)
}

type agentProvisionMode int

const agentProvisionFresh, agentProvisionPreserve, agentProvisionMerge, agentProvisionReplace = agentProvisionMode(0), agentProvisionMode(1), agentProvisionMode(2), agentProvisionMode(3)

type agentProvisionPlan struct {
	Mode                                               agentProvisionMode
	StagePrefix, Arch, ServerURL, HubBinaryBase        string
	ProbedTLS, TLSMin                                  string
	Remote                                             *deployExec
	Rand                                               io.Reader
	Spec                                               config.AgentProvisionSpec
	Existing                                           []byte
	UnitExists, UnitMissing, InstallBinary, FullRender bool
	AllowTLSDowngrade                                  bool
}

func installDeployAgent(ctx context.Context, remote *deployExec, deps deployDeps, profile deployProfile, opts deployOptions, apiKey string) (installed, enrolled bool, enrolledHostID string, nextSteps []string, err error) {
	if err := validateDeployCredentialBaseURL(profile.BaseURL); err != nil {
		return false, false, "", nil, err
	}
	spec := opts.AgentProvision
	existing := profile.AgentConfigExists || profile.AgentTokenExists
	explicitTLS := strings.TrimSpace(opts.AgentTLSMinVersion)
	agentTLSExplicit := explicitTLS != "" || opts.AgentTLSMinExplicit
	mode, existingCfg := agentProvisionFresh, []byte(nil)
	if existing {
		if spec.ReplaceConfig {
			mode = agentProvisionReplace
		} else if !spec.HasConfigOverrides() && !agentTLSExplicit {
			mode = agentProvisionPreserve
		} else {
			mode = agentProvisionMerge
			if spec.TLSMinVersion == nil && explicitTLS != "" {
				spec.TLSMinVersion = &explicitTLS
			}
		}
		if mode == agentProvisionMerge || (profile.AgentConfigExists && (spec.ReplaceConfig || !profile.AgentTokenExists)) {
			if existingCfg, err = readRemoteConfigFile(remote, deployRemoteAgentConfig, "read existing agent config", false); err != nil {
				return false, false, "", nil, err
			}
		}
	}
	if profile.AgentConfigExists && !profile.AgentTokenExists && !spec.ReplaceConfig {
		if len(bytes.TrimSpace(existingCfg)) == 0 {
			return false, false, "", nil, fmt.Errorf("existing %s is empty; rerun with --replace-agent-config to overwrite it", deployRemoteAgentConfig)
		}
		if _, _, _, inspectErr := config.InspectRemoteAgentUpgradePolicy(existingCfg); inspectErr != nil {
			return false, false, "", nil, inspectErr
		}
		cfg, cfgErr := config.ParseAgentConfigBytes(existingCfg)
		if cfgErr != nil {
			return false, false, "", nil, cfgErr
		}
		if strings.TrimSpace(cfg.ServerURL) == "" || !sameServerOrigin(cfg.ServerURL, profile.BaseURL) {
			return false, false, "", nil, fmt.Errorf("existing %s has server_url %q (target server is %s); rerun with --replace-agent-config to retarget it", deployRemoteAgentConfig, redactedDeployURL(cfg.ServerURL), redactedDeployURL(profile.BaseURL))
		}
	}
	timerAction, err := applyAgentProvisionPlan(agentProvisionPlan{Mode: mode, Remote: remote, Rand: deps.Random, StagePrefix: "/tmp/vulnfrog-agent-deploy-",
		Arch: profile.Arch, ServerURL: profile.BaseURL, Spec: spec, Existing: existingCfg, ProbedTLS: profile.AgentTLSMinVersion, TLSMin: profile.AgentTLSMinVersion,
		UnitExists: profile.AgentUnitExists, UnitMissing: profile.AgentUnitMissing, InstallBinary: !profile.AgentBinaryExists, FullRender: mode == agentProvisionReplace, AllowTLSDowngrade: explicitTLS != ""})
	if err != nil {
		return false, false, "", nil, err
	}
	timerStep := ""
	if timerAction == timerEnable {
		timerStep = "enable auto-upgrade timer: sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-agent-upgrade.timer"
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
		if timerStep != "" {
			nextSteps = append(nextSteps, timerStep)
		}
		return installed, false, "", nextSteps, nil
	case profile.TLSMode == "caddy":
		// Caddy is not serving yet on a fresh deploy; defer enrollment until after it starts.
		nextSteps = append(nextSteps,
			"Caddy is not yet serving "+base+"; start Caddy first, then pair the local agent: sudo "+deployRemoteAgentBinary+" pair --config "+deployRemoteAgentConfig+" --server "+base+" --state-file "+deployRemoteAgentToken,
			"approve the pairing code in Vulnfrog, then run: sudo systemctl enable --now vulnfrog-agent",
		)
		if timerStep != "" {
			nextSteps = append(nextSteps, timerStep)
		}
		return installed, false, "", nextSteps, nil
	case apiKey != "":
		hub := newHubClient(profile.BaseURL, apiKey, deps.Health, remote.opts.ClientTLSMinVersion)
		enrolledHostID, err = enrollAgentWithToken(ctx, remote, hub, "vps-web-local-agent")
		if err != nil {
			return installed, false, "", nil, sanitizeDeployError(err, apiKey)
		}
		enrolled = true
	default:
		nextSteps = append(nextSteps,
			"pair the local agent: sudo "+deployRemoteAgentBinary+" pair --config "+deployRemoteAgentConfig+" --server "+base+" --state-file "+deployRemoteAgentToken,
			"approve the pairing code in Vulnfrog, then run: sudo systemctl enable --now vulnfrog-agent",
		)
		if timerStep != "" {
			nextSteps = append(nextSteps, timerStep)
		}
	}
	if enrolled {
		serviceCmd := "sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-agent && sudo systemctl restart vulnfrog-agent"
		if timerAction == timerEnable {
			serviceCmd += " && sudo systemctl enable --now vulnfrog-agent-upgrade.timer"
		}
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
	return evaluateSnapshotStatus(detail)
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
func deployAgentTokenCheckSnippet() string {
	return `sudo -n sh -c 'test -f ` + deployRemoteAgentToken + ` && test ! -L ` + deployRemoteAgentToken + ` && test -n "$(tr -d "[:space:]" < ` + deployRemoteAgentToken + `)"' 2>/dev/null` +
		` || { test -f ` + deployRemoteAgentToken + ` && test ! -L ` + deployRemoteAgentToken + ` && test -n "$(tr -d '[:space:]' < ` + deployRemoteAgentToken + ` 2>/dev/null)"; }`
}
func deployProbeScript() string {
	return deployProbeScriptForOptions(deployOptions{InstallAgent: true})
}
func deployProbeScriptForOptions(opts deployOptions) string {
	needServerTLS := strings.TrimSpace(opts.TLSMinVersion) == "" || strings.TrimSpace(opts.TLSOutboundMinVersion) == ""
	installAgent := opts.InstallAgent
	if strings.EqualFold(strings.TrimSpace(opts.Profile), "vps-web") {
		installAgent = !opts.SkipAgentInstall
	}
	needAgentTLS := installAgent && strings.TrimSpace(opts.AgentTLSMinVersion) == ""
	lines := []string{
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
	}
	if needServerTLS || needAgentTLS {
		lines = append(lines, deployYAMLProbeSetupLines()...)
	}
	if needServerTLS {
		lines = append(lines,
			`if sudo -n test -e `+deployRemoteConfig+` 2>/dev/null || [ -e `+deployRemoteConfig+` ]; then`,
			`  vf_probe_yaml `+deployRemoteConfig+` server.yaml `+posixQuote(probeTLSServerPython)+` `+posixQuote(probeTLSServerAwk),
			`fi`,
		)
	}
	if needAgentTLS {
		lines = append(lines,
			`if sudo -n test -e `+deployRemoteAgentConfig+` 2>/dev/null || [ -e `+deployRemoteAgentConfig+` ]; then`,
			`  vf_probe_yaml `+deployRemoteAgentConfig+` agent.yaml `+posixQuote(probeTLSAgentPython)+` `+posixQuote(probeTLSAgentAwk),
			`fi`,
		)
	}
	lines = append(lines, deployAgentProbeLines(false)...)
	return strings.Join(lines, "\n")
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
	return map[string]string{"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}[strings.ToLower(strings.TrimSpace(raw))]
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
func normalizeDeployOptions(opts deployOptions, deps deployDeps) (deployOptions, deployDeps, error) {
	opts.Target = strings.TrimSpace(opts.Target)
	opts.TLS = strings.ToLower(strings.TrimSpace(opts.TLS))
	opts.Profile = strings.ToLower(strings.TrimSpace(opts.Profile))
	opts.AlertSeverity = strings.ToLower(strings.TrimSpace(opts.AlertSeverity))
	for i := range opts.EnrollTargets {
		opts.EnrollTargets[i] = strings.TrimSpace(opts.EnrollTargets[i])
	}
	if opts.Stdin == nil {
		opts.Stdin = strings.NewReader("")
	}
	if opts.Email == "" {
		opts.Email = "admin@vulnfrog.local"
	}
	if opts.SSHPort == 0 {
		opts.SSHPort = 22
	}
	if err := validateDeployOptions(opts); err != nil {
		return opts, deps, err
	}
	if opts.Profile == "vps-web" {
		if opts.TLS == "" {
			opts.TLS = "acme"
		}
		if opts.AlertSeverity == "" {
			opts.AlertSeverity = string(models.SeverityHigh)
		}
		if opts.LogRetentionDays <= 0 && !opts.LogRetentionDaysSet {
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
	if deps.DetectedMCPClients == nil {
		deps.DetectedMCPClients = detectInstalledMCPClients
	}
	if deps.WriteMCPClient == nil {
		deps.WriteMCPClient = writeDetectedMCPClient
	}
	return opts, deps, nil
}
func remoteStageTrapCommand(stage, cmd string) string {
	return "stage=" + posixQuote(stage) + `; trap 'rm -rf "$stage"' 0; trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM; ` + cmd
}

type remoteStage struct {
	Dir        string
	remoteDone bool
}

func (s *remoteStage) MarkCleaned() {
	s.remoteDone = true
}
func withRemoteStage(remote *deployExec, randReader io.Reader, prefix, desc string, fn func(stage *remoteStage) error) error {
	stageID, err := randomDeployHex(randReader, 8)
	if err != nil {
		return fmt.Errorf("generate staging id: %w", err)
	}
	st := &remoteStage{Dir: prefix + stageID}
	if _, err := remote.mustSSH(desc, "install -d -m 0700 "+posixQuote(st.Dir)); err != nil {
		return err
	}
	runErr := fn(st)
	if runErr == nil && st.remoteDone {
		return nil
	}
	baseCtx := remote.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 15*time.Second)
	defer cancel()
	cleanupRemote := *remote
	cleanupRemote.ctx = cleanupCtx
	if _, cleanErr := cleanupRemote.mustSSH("clean up staging directory", "rm -rf "+posixQuote(st.Dir)); cleanErr != nil {
		warn := remote.errOut
		if warn == nil {
			warn = remote.out
		}
		if warn != nil {
			fmt.Fprintf(warn, "warning: failed to clean up remote staging directory %s: %v\n", st.Dir, cleanErr)
		}
	}
	return runErr
}

type deployServerInstallStep struct {
	Kind, Description, Display, SSH, LocalName, RemotePath string
}

func buildServerInstallSteps(opts deployOptions, profile deployProfile, stage string) []deployServerInstallStep {
	steps := make([]deployServerInstallStep, 0, 10)
	if profile.BinaryExists {
		steps = append(steps, deployServerInstallStep{
			Kind:    "binary",
			Display: "install vulnfrog: skipped (" + deployRemoteBinary + " already exists)",
		})
	} else {
		curlScript := "curl -fsSL " + deployInstallURL + " | sudo sh -s -- --dir /usr/local/bin"
		steps = append(steps, deployServerInstallStep{
			Kind:    "binary",
			SSH:     curlScript,
			Display: "install vulnfrog: " + formatDeployCommand("ssh", deploySSHArgs(opts, curlScript)) + " (or scp a local bin/vulnfrog-linux-<arch> when present)",
		})
	}
	renderStep := fmt.Sprintf("render server config locally (tls=%s, tls_min_version=%s, tls_outbound_min_version=%s, listen_addr=%s, base_url=%s)",
		profile.TLSMode, profile.TLSMinVersion, profile.TLSOutboundMinVersion, profile.ListenAddr, profile.BaseURL)
	if profile.Profile == "vps-web" {
		renderStep = fmt.Sprintf("render hardened server config locally (profile=vps-web, tls=%s, tls_min_version=%s, tls_outbound_min_version=%s, allow_http_bootstrap=false, cookie_secure=true, log_store=parquet retention_days=%d, alert_severity=%s, listen_addr=%s, base_url=%s, session_secret=<redacted>)",
			profile.TLSMode, profile.TLSMinVersion, profile.TLSOutboundMinVersion, profile.Retention, profile.AlertSeverity, profile.ListenAddr, profile.BaseURL)
	}
	steps = append(steps,
		deployServerInstallStep{Kind: "local", LocalName: "server", Display: renderStep},
		deployServerInstallStep{
			Kind:        "scp",
			Description: "upload server config",
			LocalName:   "server.yaml",
			RemotePath:  stage + "/server.yaml",
			Display:     "upload server config: " + formatDeployCommand("scp", deploySCPArgs(opts, "<local>/server.yaml", stage+"/server.yaml")),
		},
		deployServerInstallStep{
			Kind:        "scp",
			Description: "upload systemd unit",
			LocalName:   "vulnfrog-server.service",
			RemotePath:  stage + "/vulnfrog-server.service",
			Display:     "upload systemd unit: " + formatDeployCommand("scp", deploySCPArgs(opts, "<local>/vulnfrog-server.service", stage+"/vulnfrog-server.service")),
		},
	)
	if profile.TLSMode == "caddy" {
		upstream, _ := setupUpstreamAndPort(profile.ListenAddr)
		steps = append(steps,
			deployServerInstallStep{Kind: "local", LocalName: "Caddyfile", Display: "render Caddyfile locally (reverse_proxy " + upstream + ")"},
			deployServerInstallStep{
				Kind:        "scp",
				Description: "upload Caddyfile",
				LocalName:   "Caddyfile",
				RemotePath:  stage + "/Caddyfile",
				Display:     "upload Caddyfile: " + formatDeployCommand("scp", deploySCPArgs(opts, "<local>/Caddyfile", stage+"/Caddyfile")),
			},
		)
	}
	prepareLines := []string{
		"(sudo useradd --system --home " + deployRemoteDataDir + " --shell /usr/sbin/nologin vulnfrog 2>/dev/null || true)",
		"if sudo test -L " + deployRemoteDataDir + "; then echo \"refusing symlink data dir\" >&2; exit 1; fi",
		"sudo install -d -o vulnfrog -g vulnfrog -m 0750 " + deployRemoteDataDir,
		"if sudo test -L " + deployRemoteAgentBinDir + "; then echo \"refusing symlink mirror dir\" >&2; exit 1; fi",
		"sudo install -d -o root -g vulnfrog -m 0750 " + deployRemoteAgentBinDir,
		"sudo install -d -o root -g vulnfrog -m 0750 /etc/vulnfrog",
	}
	if profile.TLSMode == "acme" {
		prepareLines = append(prepareLines, "sudo install -d -o vulnfrog -g vulnfrog -m 0700 "+deployRemoteACMEDir)
	}
	prepare := strings.Join(prepareLines, " && ")
	steps = append(steps, deployServerInstallStep{
		Kind:        "ssh",
		Description: "prepare system user and directories",
		SSH:         prepare,
		Display:     "prepare system user and directories: " + formatDeployCommand("ssh", deploySSHArgs(opts, prepare)),
	})
	steps = append(steps, deployServerInstallStep{
		Kind:        "preserve",
		Description: "preserve existing session_secret",
		SSH:         renderPreserveSessionSecretScript(deployRemoteConfig, stage+"/server.yaml"),
		Display:     "preserve existing session_secret from " + deployRemoteConfig + " on rerun (strict YAML extraction and single-quoted rewrite validated before replacing the config; never printed or passed as an argument)",
	})
	installLines := []string{
		"sudo install -o root -g vulnfrog -m 0640 " + posixQuote(stage+"/server.yaml") + " " + deployRemoteConfig,
		"sudo install -o root -g root -m 0644 " + posixQuote(stage+"/vulnfrog-server.service") + " " + deployRemoteUnit,
	}
	if profile.TLSMode == "caddy" {
		installLines = append(installLines, "sudo install -o root -g root -m 0644 "+posixQuote(stage+"/Caddyfile")+" "+deployRemoteCaddy)
	}
	installDisplay := strings.Join(installLines, " && ")
	steps = append(steps, deployServerInstallStep{
		Kind:        "install",
		Description: "install server config",
		SSH:         remoteStageTrapCommand(stage, installDisplay),
		Display:     "install config and unit: " + formatDeployCommand("ssh", deploySSHArgs(opts, installDisplay)),
	})
	return steps
}

type deployBootstrap struct {
	apiKey, adminPassword, bootstrapPath, baseURL string
	saved, protected                              bool
	deps                                          deployDeps
	stderr                                        io.Writer
}

func (b deployBootstrap) failAfterInit(err error) int {
	fmt.Fprintf(b.stderr, "vulnfrog: %v\n", sanitizeDeployError(err, b.apiKey, b.adminPassword))
	if b.protected {
		if b.saved {
			fmt.Fprintf(b.stderr, "API key already saved to %s (0600).\n", b.deps.ConfigPath)
		}
		if b.bootstrapPath != "" {
			fmt.Fprintf(b.stderr, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", b.bootstrapPath)
		}
		return 1
	}
	if b.apiKey != "" {
		printDeployKeyRecovery(b.stderr, b.deps.ConfigPath, b.baseURL, b.apiKey)
	}
	return 1
}
func persistDeployBootstrap(ctx context.Context, opts deployOptions, profile deployProfile, deps deployDeps, remote *deployExec, progress, stderr io.Writer) (deployBootstrap, int) {
	protectedBootstrap := opts.Profile == "vps-web" || profile.InstallAgent
	state := deployBootstrap{
		protected: protectedBootstrap,
		baseURL:   profile.BaseURL,
		deps:      deps,
		stderr:    stderr,
	}
	writeBootstrap := func() (string, error) {
		if !protectedBootstrap || (state.adminPassword == "" && state.apiKey == "") {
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
		if state.adminPassword != "" {
			fmt.Fprintf(&b, "admin_password: %s\n", state.adminPassword)
		}
		if state.apiKey != "" {
			fmt.Fprintf(&b, "api_key: %s\n", state.apiKey)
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
		state.apiKey = deployAPIKeyPattern.FindString(initOut)
		if match := deployAdminPasswordPattern.FindStringSubmatch(initOut); match != nil {
			state.adminPassword = match[1]
		}
		if protectedBootstrap {
			if state.adminPassword != "" || state.apiKey != "" {
				path, err := writeBootstrap()
				if err != nil {
					if initErr != nil {
						fmt.Fprintf(stderr, "vulnfrog: %v\n", sanitizeDeployError(initErr, state.apiKey, state.adminPassword))
					}
					fmt.Fprintf(stderr, "vulnfrog: save bootstrap credentials: %v\n", sanitizeDeployError(err, state.apiKey, state.adminPassword))
					return state, 1
				}
				state.bootstrapPath = path
			}
		}
		if initErr != nil {
			if !protectedBootstrap {
				if state.adminPassword != "" {
					fmt.Fprintf(progress, "created admin %s\n  password: %s\n\n", opts.Email, state.adminPassword)
				}
				if state.apiKey != "" {
					if err := deps.SaveConfig(deps.ConfigPath, deployCLIConfigForSave(deps, profile.BaseURL, state.apiKey)); err != nil {
						fmt.Fprintf(stderr, "vulnfrog: save CLI credentials: %v\n", sanitizeDeployError(err, state.apiKey, state.adminPassword))
						printDeployKeyRecovery(stderr, deps.ConfigPath, profile.BaseURL, state.apiKey)
					} else {
						fmt.Fprintf(progress, "Saved CLI credentials to %s (0600)\n", deps.ConfigPath)
					}
				}
			}
			fmt.Fprintf(stderr, "vulnfrog: %v\n", sanitizeDeployError(initErr, state.apiKey, state.adminPassword))
			if protectedBootstrap && state.bootstrapPath != "" {
				fmt.Fprintf(stderr, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", state.bootstrapPath)
			}
			return state, 1
		}
		if protectedBootstrap {
			if state.bootstrapPath != "" {
				fmt.Fprintf(progress, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", state.bootstrapPath)
			}
		} else if state.adminPassword != "" {
			fmt.Fprintf(progress, "created admin %s\n  password: %s\n\n", opts.Email, state.adminPassword)
		}
	}
	if state.apiKey != "" && !(protectedBootstrap && isLoopbackBaseURL(profile.BaseURL)) {
		if err := deps.SaveConfig(deps.ConfigPath, deployCLIConfigForSave(deps, profile.BaseURL, state.apiKey)); err != nil {
			if protectedBootstrap {
				fmt.Fprintf(stderr, "vulnfrog: save CLI credentials: %v\n", err)
				if state.bootstrapPath == "" {
					if path, werr := writeBootstrap(); werr == nil {
						state.bootstrapPath = path
					}
				}
				if state.bootstrapPath != "" {
					fmt.Fprintf(stderr, "Bootstrap admin credentials saved to %s (0600); record and delete this file.\n", state.bootstrapPath)
				}
				return state, 1
			}
			fmt.Fprintf(stderr, "vulnfrog: save CLI credentials: %v\n", err)
			printDeployKeyRecovery(stderr, deps.ConfigPath, profile.BaseURL, state.apiKey)
			return state, 1
		}
		state.saved = true
	}
	return state, 0
}
func runDeploy(ctx context.Context, opts deployOptions, deps deployDeps, stdout, stderr io.Writer) int {
	opts, deps, err := normalizeDeployOptions(opts, deps)
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 2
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
		if len(opts.EnrollTargets) > 0 {
			if isLoopbackBaseURL(profile.BaseURL) {
				fmt.Fprintln(stderr, "vulnfrog: --enroll requires a non-loopback --base-url")
				return 2
			}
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
	if len(opts.EnrollTargets) > 0 {
		if _, err := validateEnrollSSHServerURL(profile.BaseURL); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 2
		}
		if profile.TLSMode == "caddy" {
			fmt.Fprintf(stderr, "vulnfrog: --enroll cannot be combined with --tls caddy because Caddy must be started manually after deploy\n")
			return 2
		}
	}
	remote := &deployExec{ctx: ctx, opts: opts, deps: deps, out: progress, errOut: stderr}
	fmt.Fprintf(progress, "Deploying Vulnfrog to %s (tls=%s, arch=%s)\n", opts.Target, profile.TLSMode, profile.Arch)
	localDir := ""
	defer func() {
		if localDir != "" {
			os.RemoveAll(localDir)
		}
	}()
	err = withRemoteStage(remote, deps.Random, "/tmp/vulnfrog-deploy-", "create staging directory", func(stage *remoteStage) error {
		for _, step := range buildServerInstallSteps(opts, profile, stage.Dir) {
			switch step.Kind {
			case "binary":
				if profile.BinaryExists {
					continue
				}
				if local := deps.LocalBinary("linux", profile.Arch); local != "" {
					if _, err := remote.mustSCP("upload vulnfrog binary", local, stage.Dir+"/vulnfrog"); err != nil {
						return err
					}
					script := "sudo install -m 0755 " + posixQuote(stage.Dir+"/vulnfrog") + " " + deployRemoteBinary +
						" && rm -f " + posixQuote(stage.Dir+"/vulnfrog")
					if _, err := remote.mustSSH("install vulnfrog binary", script); err != nil {
						return err
					}
				} else if _, err := remote.mustSSH("install vulnfrog binary", step.SSH); err != nil {
					return err
				}
			case "local":
				if step.LocalName == "Caddyfile" {
					if localDir == "" {
						var err error
						localDir, err = os.MkdirTemp("", "vulnfrog-deploy-")
						if err != nil {
							return fmt.Errorf("create local staging directory: %w", err)
						}
					}
					caddyLocal := filepath.Join(localDir, "Caddyfile")
					if err := writeSetupFile(caddyLocal, setupCaddyfile(profile.BaseURL, profile.ListenAddr), 0o644); err != nil {
						return fmt.Errorf("write %s: %w", caddyLocal, err)
					}
					continue
				}
				secret, err := randomDeployHex(deps.Random, 32)
				if err != nil {
					return fmt.Errorf("generate session secret: %w", err)
				}
				serverYAML, err := renderDeployServerYAML(profile, secret)
				if err != nil {
					return fmt.Errorf("render server config: %w", err)
				}
				if profile.ConfigExists {
					existing, err := readRemoteConfigFile(remote, deployRemoteConfig, "read existing server config", true)
					if err != nil {
						return err
					}
					if len(bytes.TrimSpace(existing)) > 0 {
						merged, err := mergeDeployServerYAML(existing, []byte(serverYAML), profile.TLSMode)
						if err != nil {
							return fmt.Errorf("merge existing server config: %w", err)
						}
						serverYAML = string(merged)
					}
				}
				unit := renderDeployServiceUnit(profile)
				localDir, err = os.MkdirTemp("", "vulnfrog-deploy-")
				if err != nil {
					return fmt.Errorf("create local staging directory: %w", err)
				}
				serverLocal := filepath.Join(localDir, "server.yaml")
				unitLocal := filepath.Join(localDir, "vulnfrog-server.service")
				if err := writeSetupFile(serverLocal, serverYAML, 0o600); err != nil {
					return fmt.Errorf("write %s: %w", serverLocal, err)
				}
				if err := writeSetupFile(unitLocal, unit, 0o644); err != nil {
					return fmt.Errorf("write %s: %w", unitLocal, err)
				}
			case "scp":
				if _, err := remote.mustSCP(step.Description, filepath.Join(localDir, step.LocalName), step.RemotePath); err != nil {
					return err
				}
			case "preserve":
				if !profile.ConfigExists {
					continue
				}
				if _, err := remote.mustSSH(step.Description, step.SSH); err != nil {
					return err
				}
			case "ssh":
				if _, err := remote.mustSSH(step.Description, step.SSH); err != nil {
					return err
				}
			case "install":
				if _, err := remote.mustSSH(step.Description, step.SSH); err != nil {
					return err
				}
				stage.MarkCleaned()
			}
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 1
	}
	bootstrap, code := persistDeployBootstrap(ctx, opts, profile, deps, remote, progress, stderr)
	if code != 0 {
		return code
	}
	if !opts.SkipAgentMirror {
		mirrorDeployAgentBinaries(remote, deps, localDir, stderr)
	}
	serviceCmd := "sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-server && sudo systemctl restart vulnfrog-server"
	if _, err := remote.mustSSH("enable and start vulnfrog service", serviceCmd); err != nil {
		return bootstrap.failAfterInit(err)
	}
	if profile.TLSMode == "tailscale" {
		script := "sudo tailscale serve --bg " + deployListenPort(profile.ListenAddr)
		if _, err := remote.mustSSH("configure tailscale serve", script); err != nil {
			return bootstrap.failAfterInit(err)
		}
	}
	if deployNeedsRemoteHealthCheck(profile) {
		if profile.Profile == "vps-web" {
			if err := waitForDeployReadyRemote(ctx, remote, profile.ListenAddr); err != nil {
				return bootstrap.failAfterInit(err)
			}
		} else if err := waitForDeployHealthRemote(ctx, remote, profile.ListenAddr); err != nil {
			return bootstrap.failAfterInit(err)
		}
	} else if profile.Profile == "vps-web" {
		if err := waitForDeployReady(ctx, deps, profile.BaseURL); err != nil {
			return bootstrap.failAfterInit(err)
		}
	} else if err := waitForDeployHealth(ctx, deps, profile.BaseURL); err != nil {
		return bootstrap.failAfterInit(err)
	}
	return finishDeploy(ctx, opts, profile, deps, remote, bootstrap, stdout, stderr)
}
func finishDeploy(ctx context.Context, opts deployOptions, profile deployProfile, deps deployDeps, remote *deployExec, bootstrap deployBootstrap, stdout, stderr io.Writer) int {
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
		installed, enrolled, hostID, agentNextSteps, err := installDeployAgent(ctx, remote, deps, profile, opts, bootstrap.apiKey)
		if err != nil {
			return bootstrap.failAfterInit(err)
		}
		agentInstalled = installed
		agentEnrolled = enrolled
		enrolledHostID = hostID
		nextSteps = append(nextSteps, agentNextSteps...)
	}
	firstSnapshotObserved := false
	firstSnapshotStatus := "unverified"
	var hostBrief *hostRiskBrief
	if bootstrap.apiKey != "" && agentEnrolled && enrolledHostID != "" && !isLoopbackBaseURL(profile.BaseURL) {
		hub := newHubClient(profile.BaseURL, bootstrap.apiKey, deps.Health, opts.ClientTLSMinVersion)
		firstSnapshotObserved, firstSnapshotStatus, _, hostBrief = waitForHostSnapshotAndBrief(ctx, hub, enrolledHostID, nil, 15*time.Second, deps.Sleep)
	}
	progress := stdout
	if opts.JSON {
		progress = stderr
	}
	var remoteEnrollments []enrollSSHHostResult
	remoteEnrollFailed := false
	if len(opts.EnrollTargets) > 0 {
		prov := opts.AgentProvision
		if tls := strings.TrimSpace(opts.AgentTLSMinVersion); tls != "" && prov.TLSMinVersion == nil {
			prov.TLSMinVersion = &tls
		}
		enrollOpts := enrollSSHOptions{SSHPort: opts.SSHPort, SSHIdentity: opts.SSHIdentity, AgentTLSMinVersion: opts.AgentTLSMinVersion, ServerURL: profile.BaseURL, ClientTLSMinVersion: opts.ClientTLSMinVersion, Provision: prov, provisionBound: true}
		hub, blocked := deployEnrollHub(profile, bootstrap.apiKey, deps, opts.ClientTLSMinVersion)
		for _, target := range opts.EnrollTargets {
			if blocked != "" {
				remoteEnrollments = append(remoteEnrollments, enrollSSHHostResult{Target: target, State: "failed", Error: strings.ReplaceAll(blocked, "<target>", target)})
				remoteEnrollFailed = true
				continue
			}
			res := enrollSSHHost(ctx, enrollOpts, target, enrollSSHDeps{Runner: deps.Runner, Sleep: deps.Sleep, Random: deps.Random}, hub, progress, stderr)
			remoteEnrollments = append(remoteEnrollments, res)
			remoteEnrollFailed = remoteEnrollFailed || res.Error != "" || res.State == "failed" || (!res.Enrolled && !res.AlreadyEnrolled)
		}
	}
	var detectedMCPClients *[]string
	var configuredMCPClients, mcpConfigWarnings []string
	if !opts.NoMCP && !isLoopbackBaseURL(profile.BaseURL) && validateDeployCredentialBaseURL(profile.BaseURL) == nil {
		detected := deps.DetectedMCPClients()
		if detected == nil {
			detected = []string{}
		}
		detectedMCPClients = &detected
		shouldWrite := opts.MCPAuto && len(detected) > 0
		if !opts.MCPAuto && !opts.NonInteractive && opts.IsInteractive && !opts.JSON && len(detected) > 0 {
			fmt.Fprintf(stdout, "Detected local AI clients: %s. Connect them to %s? [Y/n] ", strings.Join(detected, ", "), strings.TrimRight(profile.BaseURL, "/"))
			scanner := bufio.NewScanner(opts.Stdin)
			if scanner.Scan() {
				answer := strings.ToLower(strings.TrimSpace(scanner.Text()))
				shouldWrite = answer == "" || answer == "y" || answer == "yes"
			}
			fmt.Fprintln(stdout)
		}
		if shouldWrite {
			for _, client := range detected {
				if _, err := deps.WriteMCPClient(client, profile.BaseURL); err != nil {
					mcpConfigWarnings = append(mcpConfigWarnings, fmt.Sprintf("%s: %v", client, err))
				} else {
					configuredMCPClients = append(configuredMCPClients, client)
				}
			}
		}
	}
	result := deployResult{
		Target:                   opts.Target,
		Profile:                  profile.Profile,
		TLSMode:                  profile.TLSMode,
		BaseURL:                  profile.BaseURL,
		ListenAddr:               profile.ListenAddr,
		AlertSeverity:            profile.AlertSeverity,
		APIKeySaved:              bootstrap.saved,
		ServerReady:              true,
		AgentInstalled:           agentInstalled,
		AgentEnrolled:            agentEnrolled,
		EnrolledHostID:           enrolledHostID,
		FirstSnapshotObserved:    firstSnapshotObserved,
		FirstSnapshotStatus:      firstSnapshotStatus,
		RemoteEnrollments:        remoteEnrollments,
		DetectedMCPClients:       detectedMCPClients,
		ConfiguredMCPClients:     configuredMCPClients,
		MCPConfigWarnings:        mcpConfigWarnings,
		BootstrapCredentialsFile: bootstrap.bootstrapPath,
		NextSteps:                nextSteps,
	}
	if firstSnapshotObserved {
		result.HostBrief = hostBrief
	}
	exitCode := 0
	if remoteEnrollFailed {
		exitCode = 1
	}
	if opts.JSON {
		if err := writeJSONOut(stdout, result); err != nil {
			fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
			return 1
		}
		return exitCode
	}
	printDeploySummary(stdout, result, bootstrap.saved, profile.DBExists, deps.ConfigPath)
	return exitCode
}
func deployEnrollHub(profile deployProfile, apiKey string, deps deployDeps, tlsMinVersion uint16) (*hubClient, string) {
	base := strings.TrimRight(strings.TrimSpace(profile.BaseURL), "/")
	if profile.TLSMode == "caddy" {
		return nil, "Caddy is not yet serving " + base + "; start Caddy then run 'vulnfrog enroll ssh <target>'"
	}
	if _, err := validateEnrollSSHServerURL(profile.BaseURL); err != nil {
		return nil, err.Error()
	}
	if strings.TrimSpace(apiKey) != "" {
		return newHubClient(profile.BaseURL, apiKey, deps.Health, tlsMinVersion), ""
	}
	if deps.ExistingConfig != nil {
		cfg := *deps.ExistingConfig
		sameOrigin := strings.TrimSpace(cfg.ServerURL) != "" && sameServerOrigin(cfg.ServerURL, profile.BaseURL)
		if (deps.ExplicitKey || sameOrigin) && (strings.TrimSpace(cfg.APIKey) != "" || strings.TrimSpace(cfg.AccessToken) != "") {
			cfg.ServerURL = profile.BaseURL
			if !deps.ExplicitWorkspace && !sameOrigin {
				cfg.Workspace = ""
			}
			return newHubClientFromConfig(cfg, deps.ConfigPath, deps.Health), ""
		}
	}
	return nil, "no Hub credentials available for " + base + "; run 'vulnfrog login " + base + "' then 'vulnfrog enroll ssh <target>'"
}
func probeDeploy(ctx context.Context, opts deployOptions, deps deployDeps) (deployProfile, error) {
	out, errOut, err := deps.Runner.Run(ctx, "ssh", deploySSHArgs(opts, deployProbeScriptForOptions(opts))...)
	if err != nil {
		return deployProfile{}, fmt.Errorf("probe remote host: %v: %s", err, strings.TrimSpace(errOut))
	}
	values := parseDeployProbe(out)
	installAgent := opts.InstallAgent || (strings.EqualFold(strings.TrimSpace(opts.Profile), "vps-web") && !opts.SkipAgentInstall)
	if cfgState, ok := values["VF_AGENT_CONFIG"]; (ok && cfgState != "0" && cfgState != "1") || (installAgent && (!ok || (cfgState != "0" && cfgState != "1"))) {
		return deployProfile{}, errors.New("cannot verify whether /etc/vulnfrog/agent.yaml exists on remote host (check sudo permissions)")
	}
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
			ConfigExists: values["VF_CONFIG"] == "1", AgentConfigExists: values["VF_AGENT_CONFIG"] == "1",
			AgentUnitExists: values["VF_AGENT_UNIT"] == "1", AgentUnitMissing: values["VF_AGENT_UNIT"] == "0",
			AgentBinaryExists: values["VF_AGENT_BINARY"] == "1", AgentTokenExists: values["VF_AGENT_TOKEN"] == "1",
			ServerTLSMin: values["VF_SERVER_TLS_MIN"], ServerTLSOutboundMin: values["VF_SERVER_TLS_OUTBOUND_MIN"],
			AgentTLSMin: values["VF_AGENT_TLS_MIN"], BinarySupportsTLSMin: values["VF_BINARY_TLS_MIN"] == "1",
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
func retryDeployProbe(ctx context.Context, sleep func(time.Duration), tries int, attemptFn func() (done bool, err error)) error {
	delay := 500 * time.Millisecond
	var lastErr error
	for attempt := 1; attempt <= tries; attempt++ {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				if lastErr != nil {
					return lastErr
				}
				return err
			}
		}
		done, err := attemptFn()
		if done {
			return nil
		}
		if err != nil {
			lastErr = err
		}
		if attempt < tries {
			sleep(delay)
			delay = min(delay*2, 4*time.Second)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no response")
	}
	return lastErr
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
	err := retryDeployProbe(ctx, deps.Sleep, deployHealthTries, func() (bool, error) {
		status, err := probe(primaryURL)
		if err == nil && status == http.StatusOK {
			return true, nil
		}
		if err == nil && status == http.StatusNotFound && fallbackURL != "" {
			fallbackStatus, fallbackErr := probe(fallbackURL)
			if fallbackErr == nil && fallbackStatus == http.StatusOK {
				return true, nil
			}
			if fallbackErr != nil {
				return false, fallbackErr
			}
			return false, fmt.Errorf("%s returned HTTP %d", fallbackURL, fallbackStatus)
		}
		if err != nil {
			return false, err
		}
		return false, fmt.Errorf("%s returned HTTP %d", primaryURL, status)
	})
	if err != nil {
		return fmt.Errorf("server did not become healthy at %s: %v", primaryURL, err)
	}
	return nil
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
	err := retryDeployProbe(ctx, remote.deps.Sleep, deployHealthTries, func() (bool, error) {
		_, stderr, err := remote.deps.Runner.Run(ctx, "ssh", deploySSHArgs(remote.opts, script)...)
		if err == nil {
			return true, nil
		}
		return false, fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr))
	})
	if err != nil {
		return fmt.Errorf("server did not become ready at %s: %v", primaryURL, err)
	}
	return nil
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
		if result.HostBrief != nil {
			printHostRiskBrief(w, "  ", "Local host risk brief", true, "observed", result.HostBrief)
		}
		if result.AgentInstalled {
			fmt.Fprintln(w, "  local agent: installed")
		}
	} else if result.HostBrief != nil {
		printHostRiskBrief(w, "  ", "Local host risk brief", true, "observed", result.HostBrief)
	}
	if len(result.RemoteEnrollments) > 0 {
		fmt.Fprintln(w, "Remote host enrollments:")
		for _, enrollment := range result.RemoteEnrollments {
			state := enrollment.State
			if state == "" {
				state = "unknown"
			}
			if enrollment.Error != "" {
				state = "failed: " + enrollment.Error
			}
			fmt.Fprintf(w, "  %s: %s\n", enrollment.Target, state)
			if enrollment.Error == "" && (enrollment.Enrolled || enrollment.AlreadyEnrolled) {
				printHostRiskBrief(w, "  ", "Remote host risk brief ("+enrollment.Target+")", enrollment.FirstSnapshotObserved, enrollment.FirstSnapshotStatus, enrollment.HostBrief)
			}
		}
	}
	if len(result.ConfiguredMCPClients) > 0 {
		fmt.Fprintf(w, "Configured local MCP clients: %s\n", strings.Join(result.ConfiguredMCPClients, ", "))
		if !saved {
			fmt.Fprintf(w, "  Note: stdio MCP clients need Hub credentials; run 'vulnfrog login %s' so they can authenticate.\n", strings.TrimRight(result.BaseURL, "/"))
		}
	}
	for _, warning := range result.MCPConfigWarnings {
		fmt.Fprintf(w, "  MCP config warning: %s\n", warning)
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
	ctx         context.Context
	opts        deployOptions
	deps        deployDeps
	out, errOut io.Writer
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
func deployAgentPlanSummary(opts deployOptions) string {
	spec := opts.AgentProvision
	if tls := strings.TrimSpace(opts.AgentTLSMinVersion); tls != "" && spec.TLSMinVersion == nil {
		spec.TLSMinVersion = &tls
	}
	mode := map[bool]string{true: "replace-agent-config", false: map[bool]string{true: "surgical merge", false: "preserve existing"}[spec.HasConfigOverrides() || opts.AgentTLSMinExplicit]}[spec.ReplaceConfig]
	s := agentProvisionSummary(spec)
	return "agent config mode: " + mode + map[bool]string{true: ", provisioning: " + s}[s != "none"]
}
func printDeployPlan(opts deployOptions, profile deployProfile, stdout, stderr io.Writer) int {
	stage := "/tmp/vulnfrog-deploy-<random>"
	steps := []string{
		"probe remote host: " + formatDeployCommand("ssh", deploySSHArgs(opts, "<probe script>")),
		"create staging directory: " + formatDeployCommand("ssh", deploySSHArgs(opts, "install -d -m 0700 "+posixQuote(stage))),
	}
	for _, step := range buildServerInstallSteps(opts, profile, stage) {
		steps = append(steps, step.Display)
	}
	steps = append(steps, "clean up staging directory: "+formatDeployCommand("ssh", deploySSHArgs(opts, "rm -rf "+posixQuote(stage))))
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
		agentStep += ") [" + deployAgentPlanSummary(opts) + "] and systemd unit " + deployRemoteAgentUnit + " (mode 0644 root:root)"
		steps = append(steps,
			fmt.Sprintf("install local agent binary to %s (mode 0755): stage, fetch vulnfrog-agent-linux-<arch> and SHA256SUMS over HTTPS (with cosign bundle verification when cosign is present), verify one exact SHA-256, then install atomically inside a single sudo -n sh invocation (never trusts %s)", deployRemoteAgentBinary, deployRemoteAgentBinDir),
			agentStep,
			"create "+deployRemoteAgentStateDir+" (mode 0750 root:root)",
		)
		autoUpgradeEnabled := opts.AgentProvision.AutoUpgrade != nil && *opts.AgentProvision.AutoUpgrade
		if autoUpgradeEnabled {
			steps = append(steps,
				"install vulnfrog-agent-upgrade.service and vulnfrog-agent-upgrade.timer (mode 0644 root:root), create "+deployRemoteAgentUpgradeStateDir+" (mode 0700 root:root), and enable vulnfrog-agent-upgrade.timer",
			)
		}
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
	enrollCmdParts := []string{"vulnfrog", "enroll", "ssh", "--url", strings.TrimRight(profile.BaseURL, "/")}
	if opts.SSHPort != 22 {
		enrollCmdParts = append(enrollCmdParts, "--ssh-port", strconv.Itoa(opts.SSHPort))
	}
	if opts.SSHIdentity != "" {
		enrollCmdParts = append(enrollCmdParts, "--ssh-identity", opsShellQuoteIfNeeded(opts.SSHIdentity))
	}
	if opts.AgentTLSMinVersion != "" {
		enrollCmdParts = append(enrollCmdParts, "--agent-tls-min-version", opts.AgentTLSMinVersion)
	}
	if opts.AgentProvision.ReplaceConfig {
		enrollCmdParts = append(enrollCmdParts, "--replace-agent-config")
	}
	for _, target := range opts.EnrollTargets {
		cmd := strings.Join(append(append([]string(nil), enrollCmdParts...), target), " ")
		steps = append(steps, "enroll remote host "+target+" over SSH with Hub credentials ["+deployAgentPlanSummary(opts)+"]: "+cmd+" (enrollment token <redacted>, delivered via stdin)")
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
