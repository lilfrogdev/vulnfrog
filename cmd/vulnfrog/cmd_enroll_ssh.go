package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"gopkg.in/yaml.v3"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

type hostRiskItem struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	RuleID   string `json:"rule_id,omitempty"`
	KEV      bool   `json:"kev,omitempty"`
}
type hostRiskBrief struct {
	HostID        string         `json:"host_id"`
	Hostname      string         `json:"hostname,omitempty"`
	PostureScore  int            `json:"posture_score"`
	OpenFindings  int            `json:"open_findings"`
	CriticalCount int            `json:"critical,omitempty"`
	HighCount     int            `json:"high,omitempty"`
	MediumCount   int            `json:"medium,omitempty"`
	LowCount      int            `json:"low,omitempty"`
	AttackPaths   int            `json:"attack_paths,omitempty"`
	TopRisks      []hostRiskItem `json:"top_risks,omitempty"`
}
type enrollSSHOptions struct {
	Targets                                                            []string
	SSHPort                                                            int
	SSHIdentity, AgentTLSMinVersion, ServerURL                         string
	Tags                                                               map[string]string
	EnableLogs, EnableEBPF, DisableEBPF, Upgrade, NoWait, DryRun, JSON bool
	ClientTLSMinVersion                                                uint16
	Provision                                                          config.AgentProvisionSpec
	provisionBound                                                     bool
}
type enrollSSHHostResult struct {
	Target                string         `json:"target"`
	HostID                string         `json:"host_id,omitempty"`
	Hostname              string         `json:"hostname,omitempty"`
	Arch                  string         `json:"arch,omitempty"`
	State                 string         `json:"state"`
	Installed             bool           `json:"installed"`
	Upgraded              bool           `json:"upgraded,omitempty"`
	Enrolled              bool           `json:"enrolled"`
	AlreadyEnrolled       bool           `json:"already_enrolled,omitempty"`
	FirstSnapshotObserved bool           `json:"first_snapshot_observed,omitempty"`
	FirstSnapshotStatus   string         `json:"first_snapshot_status,omitempty"`
	HostBrief             *hostRiskBrief `json:"host_brief,omitempty"`
	Error                 string         `json:"error,omitempty"`
}
type enrollSSHDeps struct {
	Runner deployRunner
	Sleep  func(time.Duration)
	Random io.Reader
}
type agentInstallSpec struct {
	Arch, ServerURL, HubBinaryBase, TLSMinVersion                                                                                                              string
	LogsEnabled, EBPFEnabled, InstallBinary, ManageSensors, SkipConfig, SkipUnit, SkipSensors, BackupConfig, AtomicConfig, PreserveSensors, RefreshSensorsOnly bool
	RequireVerified, AutoUpgradeEnabled                                                                                                                        bool
	UpgradePubKey, ExpectedConfigSHA256                                                                                                                        string
	TimerAction                                                                                                                                                autoUpgradeTimerAction
	Tags                                                                                                                                                       map[string]string
	ConfigYAML                                                                                                                                                 []byte
}

func normalizeEnrollSSHProvision(opts enrollSSHOptions) config.AgentProvisionSpec {
	s := opts.Provision
	if opts.provisionBound {
		return s
	}
	if len(opts.Tags) > 0 && s.Tags == nil {
		s.Tags = maps.Clone(opts.Tags)
	}
	enabled := true
	if opts.EnableLogs && s.EnableLogs == nil {
		s.EnableLogs = &enabled
	}
	if (opts.EnableEBPF || opts.DisableEBPF) && s.EnableEBPF == nil {
		s.EnableEBPF = new(!opts.DisableEBPF)
	}
	if tls := strings.TrimSpace(opts.AgentTLSMinVersion); tls != "" && s.TLSMinVersion == nil {
		s.TLSMinVersion = &tls
	}
	return s
}
func stringOr(v, fallback string) string { return cmp.Or(strings.TrimSpace(v), fallback) }
func validateSSHHostTarget(flagName, target string) error {
	if target == "" {
		return errors.New(flagName + " requires user@host")
	}
	user, host, ok := strings.Cut(target, "@")
	if !ok || strings.Count(target, "@") != 1 || user == "" || host == "" ||
		strings.HasPrefix(target, "-") || strings.HasPrefix(user, "-") ||
		strings.HasPrefix(host, "-") || deployHasUnsafeChars(target) {
		return fmt.Errorf("invalid %s target %q: expected safe user@host", flagName, target)
	}
	return nil
}
func validateSSHConnection(port int, identity string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid --ssh-port %d (must be 1..65535)", port)
	}
	if strings.HasPrefix(identity, "-") || deployHasControlChars(identity) {
		return errors.New("invalid --ssh-identity: must not start with '-' or contain control characters")
	}
	return nil
}
func validateEnrollSSHServerURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("server URL not configured: run 'vulnfrog login <server-url>' or set VULNFROG_URL")
	}
	if err := validateDeployCredentialBaseURL(trimmed); err != nil {
		return "", err
	}
	if isLoopbackBaseURL(trimmed) {
		return "", fmt.Errorf("refusing to enroll remote hosts against loopback server URL %q", redactedDeployURL(trimmed))
	}
	return trimmed, nil
}
func renderAgentYAML(serverURL, tlsMinVersion string, logsEnabled, ebpfEnabled bool, tags map[string]string) (string, error) {
	doc := map[string]any{"server_url": strings.TrimRight(strings.TrimSpace(serverURL), "/"), "interval": "5m", "inventory_interval": "60m", "logs_enabled": logsEnabled, "retain_process_args": false}
	if ebpfEnabled {
		doc["ebpf_enabled"] = true
	} else {
		doc["runtime"] = map[string]bool{"enabled": false}
	}
	if v := strings.TrimSpace(tlsMinVersion); v != "" {
		doc["tls_min_version"] = v
	}
	if len(tags) > 0 {
		doc["tags"] = tags
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(doc), enc.Close()); err != nil {
		return "", err
	}
	return buf.String(), nil
}
func renderAgentBinaryInstallScript(arch, hubBaseURL string) string {
	return renderAgentBinaryInstallScriptWithPolicy(arch, hubBaseURL, false, "")
}

const strictSumEntryAwk = `{f=$2; b=f; sub(/^\*+/,"",b); if(b==name){n++; if(NF!=2 || !(f==name || f=="*" name) || length($1)!=64 || $1 !~ /^[0-9a-fA-F]+$/) bad=1; d=tolower($1)}} END {if(bad || n!=1) exit 1; print d "  " name}`
const strictSumCheckAwk = `{f=$2; b=f; sub(/^\*+/,"",b); if(b==name){n++; if(NF!=2 || !(f==name || f=="*" name) || length($1)!=64 || $1 !~ /^[0-9a-fA-F]+$/) bad=1}} END {exit (bad || n!=1)}`

func renderAgentBinaryInstallScriptWithPolicy(arch, hubBaseURL string, requireVerified bool, upgradePubKey string) string {
	return renderAgentBinaryInstallScriptForSpec(agentInstallSpec{Arch: arch, HubBinaryBase: hubBaseURL, RequireVerified: requireVerified, UpgradePubKey: upgradePubKey})
}

func renderAgentBinaryInstallScriptForSpec(spec agentInstallSpec) string {
	upgradePubKey := strings.TrimSpace(spec.UpgradePubKey)
	requireVerified := spec.RequireVerified || spec.AutoUpgradeEnabled || upgradePubKey != ""
	ecdsaPin := upgradePubKey != ""
	requireCosign := requireVerified && !ecdsaPin
	optionalCosign := !ecdsaPin && !requireVerified
	ecdsaSetup := ""
	if ecdsaPin {
		if strings.Contains(upgradePubKey, "-----BEGIN ") {
			ecdsaSetup = "printf '%s\\n' " + posixQuote(upgradePubKey) + " > \"$dir/release.pub\"; chmod 0600 \"$dir/release.pub\"; ecdsa_key=\"$dir/release.pub\"\n"
		} else {
			ecdsaSetup = "ecdsa_source=" + posixQuote(upgradePubKey) + "\n"
		}
	}
	hubBlock, hubEnd := "", ""
	if hubBase := strings.TrimRight(strings.TrimSpace(spec.HubBinaryBase), "/"); strings.HasPrefix(strings.ToLower(hubBase), "https://") {
		var b strings.Builder
		fmt.Fprintf(&b, "hub_base=%s; verified=0\n", posixQuote(hubBase))
		b.WriteString("if dl --connect-timeout 15 --max-time 30 --max-filesize 262144 \"$hub_base/agent/SHA256SUMS\" -o hub.SHA256SUMS 2>/dev/null \\\n")
		b.WriteString("   && check_size hub.SHA256SUMS 262144 2>/dev/null \\\n")
		b.WriteString("   && dl --connect-timeout 15 --max-time 120 --max-filesize 134217728 \"$hub_base/agent/$asset\" -o \"$asset\" 2>/dev/null \\\n")
		b.WriteString("   && check_size \"$asset\" 134217728 2>/dev/null \\\n")
		switch {
		case ecdsaPin:
			b.WriteString("   && dl --connect-timeout 15 --max-time 30 --max-filesize 4096 \"$hub_base/agent/SHA256SUMS.sig\" -o hub.SHA256SUMS.sig 2>/dev/null \\\n")
			b.WriteString("   && check_size hub.SHA256SUMS.sig 4096 2>/dev/null \\\n")
		case requireCosign:
			b.WriteString("   && dl --connect-timeout 15 --max-time 30 --max-filesize 262144 \"$hub_base/agent/SHA256SUMS.sigstore.json\" -o hub.SHA256SUMS.sigstore.json 2>/dev/null \\\n")
			b.WriteString("   && check_size hub.SHA256SUMS.sigstore.json 262144 2>/dev/null \\\n")
		case optionalCosign:
			b.WriteString("   && { if command -v cosign >/dev/null 2>&1; then dl --connect-timeout 15 --max-time 30 --max-filesize 262144 \"$hub_base/agent/SHA256SUMS.sigstore.json\" -o hub.SHA256SUMS.sigstore.json 2>/dev/null && check_size hub.SHA256SUMS.sigstore.json 262144 2>/dev/null; fi; } \\\n")
		}
		b.WriteString("   && awk -v name=\"$asset\" '" + strictSumCheckAwk + "' hub.SHA256SUMS; then\n")
		if ecdsaPin {
			b.WriteString("  verify_ecdsa hub.SHA256SUMS hub.SHA256SUMS.sig\n")
		} else if requireCosign {
			b.WriteString("  verify_cosign hub.SHA256SUMS hub.SHA256SUMS.sigstore.json\n")
		} else {
			b.WriteString("  if command -v cosign >/dev/null 2>&1; then verify_cosign hub.SHA256SUMS hub.SHA256SUMS.sigstore.json; fi\n")
		}
		b.WriteString("  verify_sha \"$asset\" hub.SHA256SUMS >/dev/null\n")
		b.WriteString("  verified=1\n")
		b.WriteString("fi\n")
		b.WriteString("if [ \"$verified\" != \"1\" ]; then rm -f \"$asset\" \"$asset.sha256\" hub.SHA256SUMS hub.SHA256SUMS.sig hub.SHA256SUMS.sigstore.json\n")
		hubBlock, hubEnd = b.String(), "fi\n"
	}
	releaseVerify := ""
	switch {
	case ecdsaPin:
		releaseVerify = "dl --connect-timeout 15 --max-time 30 --max-filesize 4096 \"$base/SHA256SUMS.sig\" -o SHA256SUMS.sig\ncheck_size SHA256SUMS.sig 4096\nverify_ecdsa SHA256SUMS SHA256SUMS.sig\n"
	case requireCosign:
		releaseVerify = "dl --connect-timeout 15 --max-time 30 --max-filesize 262144 \"$base/SHA256SUMS.sigstore.json\" -o SHA256SUMS.sigstore.json\ncheck_size SHA256SUMS.sigstore.json 262144\nverify_cosign SHA256SUMS SHA256SUMS.sigstore.json\n"
	default:
		releaseVerify = `if command -v cosign >/dev/null 2>&1; then
  dl --connect-timeout 15 --max-time 30 --max-filesize 262144 "$base/SHA256SUMS.sigstore.json" -o SHA256SUMS.sigstore.json
  check_size SHA256SUMS.sigstore.json 262144
  cosign verify-blob --bundle SHA256SUMS.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' SHA256SUMS >/dev/null
fi
`
	}
	ecdsaHelper := ""
	if ecdsaPin {
		ecdsaHelper = `verify_ecdsa() {
  if ! command -v openssl >/dev/null 2>&1; then echo "agent install: openssl is required for ECDSA release verification" >&2; exit 1; fi
  if [ ! -f "$1" ] || [ ! -f "$2" ]; then echo "agent install: missing SHA256SUMS or SHA256SUMS.sig" >&2; exit 1; fi
  key="$ecdsa_key"
  if [ -n "$ecdsa_source" ]; then
    src="$ecdsa_source"
    case "$src" in /*) ;; *) echo "agent install: release public key path must be absolute" >&2; exit 1 ;; esac
    rest="${src#/}"
    cur=""
    while [ -n "$rest" ]; do
      comp="${rest%%/*}"
      case "$rest" in */*) rest="${rest#*/}" ;; *) rest="" ;; esac
      [ -n "$comp" ] || continue
      cur="$cur/$comp"
      test ! -L "$cur" || { echo "agent install: release public key path contains symlink: $cur" >&2; exit 1; }
      if [ -n "$rest" ]; then
        anc_stat=$(stat -c '%u %a' "$cur" 2>/dev/null || stat -f '%u %Lp' "$cur" 2>/dev/null || true)
        anc_uid=${anc_stat%% *}
        anc_mode=${anc_stat##* }
        if [ -z "$anc_stat" ] || [ "$anc_uid" != "0" ] || [ -z "$anc_mode" ] || [ "$anc_stat" = "$anc_mode" ] || [ $((0$anc_mode & 0022)) -ne 0 ]; then
          echo "agent install: release public key path component $cur must be root-owned without group or world write permissions" >&2
          exit 1
        fi
      fi
    done
    if [ ! -f "$src" ]; then echo "agent install: release public key not found: $src" >&2; exit 1; fi
    pub_stat=$(stat -c '%u %a' "$src" 2>/dev/null || stat -f '%u %Lp' "$src" 2>/dev/null || true)
    pub_uid=${pub_stat%% *}
    pub_mode=${pub_stat##* }
    if [ -z "$pub_stat" ] || [ "$pub_uid" != "0" ] || [ -z "$pub_mode" ] || [ "$pub_stat" = "$pub_mode" ] || [ $((0$pub_mode & 0022)) -ne 0 ]; then
      echo "agent install: release public key $src must be root-owned without group or world write permissions" >&2
      exit 1
    fi
    pub_size=$(wc -c < "$src" | tr -d ' ')
    if [ -z "$pub_size" ] || [ "$pub_size" -lt 1 ] || [ "$pub_size" -gt 16384 ]; then
      echo "agent install: release public key $src must be non-empty and at most 16384 bytes" >&2
      exit 1
    fi
    cp "$src" "$dir/release.pub"
    chmod 0600 "$dir/release.pub"
    key="$dir/release.pub"
  fi
  if [ ! -f "$key" ] || [ ! -s "$key" ]; then echo "agent install: release public key not found or empty" >&2; exit 1; fi
  key_info=$(openssl pkey -pubin -in "$key" -text -noout 2>/dev/null) || { echo "agent install: invalid ECDSA P-256 release public key" >&2; exit 1; }
  if [ -z "$key_info" ]; then echo "agent install: invalid ECDSA P-256 release public key" >&2; exit 1; fi
  case "$key_info" in *"Public-Key: (256 bit)"*) ;; *) echo "agent install: release public key must be ECDSA P-256" >&2; exit 1 ;; esac
  case "$key_info" in *"ASN1 OID: prime256v1"*|*"NIST CURVE: P-256"*) ;; *) echo "agent install: release public key must use curve prime256v1 (P-256)" >&2; exit 1 ;; esac
  if [ "$(od -An -tx1 -N1 "$2" | tr -d ' \n')" = "30" ]; then cp "$2" ecdsa.sig
  else tr -d '\r\n \t' < "$2" | base64 -d > ecdsa.sig 2>/dev/null || { echo "agent install: invalid base64 SHA256SUMS.sig" >&2; exit 1; }
  fi
  if [ ! -s ecdsa.sig ]; then echo "agent install: empty SHA256SUMS.sig" >&2; exit 1; fi
  openssl dgst -sha256 -verify "$key" -signature ecdsa.sig "$1" >/dev/null 2>&1 || { echo "agent install: ECDSA signature verification failed" >&2; exit 1; }
}
`
	}
	cosignHelper := ""
	if !ecdsaPin {
		cosignHelper = `verify_cosign() {
  if ! command -v cosign >/dev/null 2>&1; then echo "agent install: cosign is required for cryptographic release verification" >&2; exit 1; fi
  if [ ! -f "$1" ] || [ ! -f "$2" ]; then echo "agent install: missing SHA256SUMS or SHA256SUMS.sigstore.json" >&2; exit 1; fi
  cosign verify-blob --bundle "$2" \
    --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "$1" >/dev/null
}
`
	}
	cfgCheck := spec.installLockGuard("during binary install")
	lockStep := `if ! command -v flock >/dev/null 2>&1; then echo "agent install: flock is required to serialize agent binary updates" >&2; exit 1; fi
lock_dir=/var/lib/vulnfrog-agent-upgrade
lock_file=/var/lib/vulnfrog-agent-upgrade/upgrade.lock
mkdir -p "$lock_dir" && chmod 0700 "$lock_dir" && chown root:root "$lock_dir"
exec 9>>"$lock_file"
flock -x 9
` + cfgCheck + `install -o root -g root -m 0755 "$dir/$asset" "$tmp_target" && mv -f "$tmp_target" "$target"
`
	const scriptTemplate = `set -eu
asset=__ASSET__; base=__BASE__; target="${VULNFROG_AGENT_INSTALL_PATH:-__TARGET__}"
sudo -n sh -s -- "$asset" "$base" "$target" <<'VULNFROG_AGENT_INSTALL'
set -eu
asset=$1; base=$2; target=$3; tmp_target="${target}.tmp.$$"; dir=$(mktemp -d)
dl() { curl --proto '=https' --proto-redir '=https' -fsSL "$@"; }
check_size() { size=$(wc -c < "$1" 2>/dev/null | tr -d ' '); if [ -z "$size" ] || [ "$size" -lt 1 ] || [ "$size" -gt "$2" ]; then echo "agent install: $1 has invalid size" >&2; return 1; fi; }
cleanup() { rm -rf "$dir"; rm -f "$tmp_target" || true; }
trap cleanup 0; chown root:root "$dir"; chmod 0700 "$dir"; cd "$dir"
verify_sha() {
  line=$(awk -v name="$1" '` + strictSumEntryAwk + `' "$2") || { echo "agent install: SHA256SUMS must contain exactly one valid entry for $1" >&2; exit 1; }
  printf '%s\n' "$line" > "$1.sha256"
  if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$1.sha256"; else shasum -a 256 -c "$1.sha256"; fi
}
ecdsa_key=""; ecdsa_source=""
__ECDSA_HELPER____COSIGN_HELPER____ECDSA_SETUP____HUB_BLOCK__dl --connect-timeout 15 --max-time 30 --max-filesize 262144 "$base/SHA256SUMS" -o SHA256SUMS
check_size SHA256SUMS 262144
dl --connect-timeout 15 --max-time 120 --max-filesize 134217728 "$base/$asset" -o "$asset"
check_size "$asset" 134217728
__RELEASE_VERIFY__verify_sha "$asset" SHA256SUMS
__HUB_END____LOCK_STEP__VULNFROG_AGENT_INSTALL
`
	return strings.NewReplacer(
		"__ASSET__", posixQuote("vulnfrog-agent-linux-"+spec.Arch),
		"__BASE__", posixQuote(deployReleaseDownloadBase),
		"__TARGET__", deployRemoteAgentBinary,
		"__ECDSA_HELPER__", ecdsaHelper,
		"__COSIGN_HELPER__", cosignHelper,
		"__ECDSA_SETUP__", ecdsaSetup,
		"__HUB_BLOCK__", hubBlock,
		"__RELEASE_VERIFY__", releaseVerify,
		"__HUB_END__", hubEnd,
		"__LOCK_STEP__", lockStep,
	).Replace(scriptTemplate)
}
func deployYAMLProbeSetupLines() []string {
	return []string{fmt.Sprintf(`vf_read_config() { if [ -r "$1" ]; then cat "$1" 2>/dev/null; else sudo -n cat "$1" 2>/dev/null; fi; }
vf_has_pyyaml=0; if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then vf_has_pyyaml=1; fi
vf_tmp=""; trap 'rm -f "${vf_tmp:-}"' 0; vf_py_helpers=%s; vf_awk_helpers=%s
vf_probe_yaml() {
  vf_cfg="$1"; vf_label="$2"; vf_py="$3"; vf_awk="$4"; vf_tmp=$(umask 077 && mktemp) || exit 1
  if ! vf_read_config "$vf_cfg" > "$vf_tmp"; then printf 'probe remote %%s: unreadable (need read permission or passwordless sudo)\n' "$vf_label" >&2; exit 1; fi
  if [ "$vf_has_pyyaml" = "1" ]; then python3 -c "$vf_py_helpers
$vf_py" "$vf_label" < "$vf_tmp" || exit 1
  else LC_ALL=C awk "$vf_awk_helpers
$vf_awk" < "$vf_tmp" || exit 1; fi
  rm -f "$vf_tmp"; vf_tmp=""
}`, posixQuote(probeTLSHelpersPython), posixQuote(probeTLSHelpersAwk))}
}
func deployAgentProbeLines(includeHostname bool) []string {
	hostLine, b := "", deployRemoteAgentBinary
	if includeHostname {
		hostLine = "printf 'VF_HOSTNAME=%s\\n' \"$(hostname 2>/dev/null || uname -n 2>/dev/null || true)\"\n"
	}
	return []string{fmt.Sprintf(`%sagent_ok=0
if [ -f %s ] && [ ! -L %s ] && [ -x %s ]; then
  agent_stat=$(stat -c '%%u %%a' %s 2>/dev/null || stat -f '%%u %%Lp' %s 2>/dev/null || true)
  agent_uid=${agent_stat%%%% *}; agent_mode=${agent_stat##* }
  if [ "$agent_uid" = "0" ] && [ -n "$agent_mode" ] && [ "$agent_stat" != "$agent_mode" ] && [ $((0$agent_mode & 0022)) -eq 0 ]; then agent_ok=1; fi
fi
if [ "$agent_ok" = "1" ]; then
  printf 'VF_AGENT_BINARY=1\n'
  if %s run --help 2>&1 | grep -Eq -- '(^|[[:space:]])--?tls-min-version([[:space:]=]|$)'; then printf 'VF_AGENT_BINARY_TLS_MIN=1\n'; else printf 'VF_AGENT_BINARY_TLS_MIN=0\n'; fi
else printf 'VF_AGENT_BINARY=0\nVF_AGENT_BINARY_TLS_MIN=0\n'; fi
if %s; then printf 'VF_AGENT_TOKEN=1\n'; else printf 'VF_AGENT_TOKEN=0\n'; fi
if [ -e %s ]; then printf 'VF_AGENT_CONFIG=1\n'; elif [ -r /etc/vulnfrog ] && [ -x /etc/vulnfrog ] && [ ! -e %s ]; then printf 'VF_AGENT_CONFIG=0\n'; elif sudo -n test -e %s 2>/dev/null; then printf 'VF_AGENT_CONFIG=1\n'; elif sudo -n test ! -e %s 2>/dev/null; then printf 'VF_AGENT_CONFIG=0\n'; else printf 'VF_AGENT_CONFIG=err\n'; fi
if sudo -n test -e %s 2>/dev/null || [ -e %s ]; then printf 'VF_AGENT_UNIT=1\n'; else printf 'VF_AGENT_UNIT=0\n'; fi`,
		hostLine, b, b, b, b, b, b, deployAgentTokenCheckSnippet(), deployRemoteAgentConfig, deployRemoteAgentConfig, deployRemoteAgentConfig, deployRemoteAgentConfig, deployRemoteAgentUnit, deployRemoteAgentUnit)}
}
func enrollSSHProbeScript(needAgentTLS bool) string {
	tlsProbe := ""
	lines := append([]string{`printf 'VF_OS=%s\nVF_ARCH=%s\n' "$(uname -s)" "$(uname -m)"`}, deployAgentProbeLines(true)...)
	if needAgentTLS {
		lines = append(lines, deployYAMLProbeSetupLines()...)
		tlsProbe = fmt.Sprintf("\n  vf_probe_yaml %s agent.yaml %s %s", deployRemoteAgentConfig, posixQuote(probeTLSAgentPython), posixQuote(probeTLSAgentAwk))
	}
	lines = append(lines, fmt.Sprintf(`if sudo -n test -e %s 2>/dev/null || [ -e %s ]; then
  vf_raw=$(if [ -r %s ]; then cat %s 2>/dev/null; else sudo -n cat %s 2>/dev/null; fi)
  vf_srv=$(printf '%%s\n' "$vf_raw" | awk '/^[[:space:]]*(server_url|hub_url)[[:space:]]*:/ {sub(/^[^:]*:[[:space:]]*/, ""); sub(/[[:space:]]+#.*$/, ""); gsub(/^["'\'']|["'\'']$/, ""); print; exit}')
  printf 'VF_AGENT_SERVER_URL=%%s\n' "$vf_srv"%s
fi`, deployRemoteAgentConfig, deployRemoteAgentConfig, deployRemoteAgentConfig, deployRemoteAgentConfig, deployRemoteAgentConfig, tlsProbe))
	return strings.Join(lines, "\n")
}
func evaluateSnapshotStatus(detail HostDetailResponse) (bool, string) {
	if detail.LatestSnapshot == nil || strings.TrimSpace(detail.LatestSnapshot.ID) == "" {
		return false, "pending"
	}
	for _, rep := range detail.LatestSnapshot.Facts.CollectorReports {
		if rep.Authoritative && !rep.Observation.IsCarriedInventory() && strings.EqualFold(strings.TrimSpace(rep.Status), models.CollectorStatusComplete) {
			return true, "observed"
		}
	}
	return false, "received_unverified"
}
func severityCountsTotal(c models.SeverityCounts) int {
	return c.Critical + c.High + c.Medium + c.Low + c.Info
}
func fetchHostRiskBrief(ctx context.Context, client *hubClient, detail HostDetailResponse) *hostRiskBrief {
	ctx = cmp.Or(ctx, context.Background())
	brief := &hostRiskBrief{HostID: strings.TrimSpace(detail.Host.ID), Hostname: strings.TrimSpace(detail.Host.Hostname), PostureScore: detail.Host.PostureScore}
	findings, candidates := append([]models.Finding(nil), detail.Findings...), []hostRiskItem(nil)
	if client != nil && brief.HostID != "" {
		if fetched, err := client.ListFindings(ctx, brief.HostID, "", "", "open", "", 0); err == nil {
			findings = append(findings, fetched...)
		}
		if ctx.Err() == nil {
			if resp, err := client.AttackPaths(ctx, brief.HostID, "", 5); err == nil {
				brief.AttackPaths = max(resp.TotalPaths, len(resp.Paths))
				for _, p := range resp.Paths {
					candidates = append(candidates, hostRiskItem{Kind: "attack_path", Severity: strings.ToLower(strings.TrimSpace(string(p.Severity))), Title: stringOr(p.Title, stringOr(p.Kind, "attack path")), RuleID: strings.TrimSpace(p.Kind)})
				}
			}
		}
	}
	seen, openFindings := make(map[string]bool), make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		id, fp := strings.TrimSpace(f.ID), strings.TrimSpace(f.Fingerprint)
		if f.Status != models.FindingStatusOpen || (id != "" && seen["i:"+id]) || (fp != "" && seen["f:"+fp]) {
			continue
		}
		seen["i:"+id], seen["f:"+fp] = id != "", fp != ""
		openFindings = append(openFindings, f)
		candidates = append(candidates, hostRiskItem{Kind: "finding", Severity: strings.ToLower(strings.TrimSpace(string(f.Severity))), Title: stringOr(f.Title, stringOr(f.RuleID, "finding")), RuleID: strings.TrimSpace(f.RuleID), KEV: f.KEV})
	}
	counts := detail.Host.FindingCounts
	if severityCountsTotal(counts) == 0 {
		counts = analyzer.CountOpenFindings(openFindings)
	}
	brief.OpenFindings, brief.CriticalCount, brief.HighCount, brief.MediumCount, brief.LowCount = severityCountsTotal(counts), counts.Critical, counts.High, counts.Medium, counts.Low
	tie := func(x hostRiskItem) int {
		s := 0
		if x.KEV {
			s += 2
		}
		if x.Kind == "attack_path" {
			s++
		}
		return s
	}
	slices.SortStableFunc(candidates, func(a, b hostRiskItem) int {
		return cmp.Or(
			cmp.Compare(models.SeverityRank(models.Severity(b.Severity)), models.SeverityRank(models.Severity(a.Severity))),
			cmp.Compare(tie(b), tie(a)), cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), cmp.Compare(a.RuleID, b.RuleID),
		)
	})
	for _, item := range candidates {
		if key := "r:" + item.Kind + ":" + strings.ToLower(item.Title) + ":" + item.RuleID; !seen[key] && len(brief.TopRisks) < 3 {
			seen[key], brief.TopRisks = true, append(brief.TopRisks, item)
		}
	}
	return brief
}
func resolveExactHostByHostname(ctx context.Context, client *hubClient, hostname string) string {
	ref := strings.TrimSpace(hostname)
	if client == nil || ref == "" {
		return ""
	}
	hosts, err := client.ListHosts(ctx)
	if err != nil {
		return ""
	}
	match := ""
	for _, h := range hosts {
		id := strings.TrimSpace(h.ID)
		if id == "" || !strings.EqualFold(strings.TrimSpace(h.Hostname), ref) {
			continue
		}
		if match != "" {
			return ""
		}
		match = id
	}
	return match
}
func waitForHostSnapshotAndBrief(
	ctx context.Context, client *hubClient, hostID string,
	resolveID func(context.Context) string, maxWait time.Duration, sleep func(time.Duration),
) (bool, string, string, *hostRiskBrief) {
	ctx, hostID = cmp.Or(ctx, context.Background()), strings.TrimSpace(hostID)
	if client == nil {
		return false, "unverified", hostID, nil
	}
	waitCtx := ctx
	if maxWait > 0 {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(ctx, maxWait)
		defer cancel()
	}
	delays := []time.Duration{time.Second, 2 * time.Second, 2 * time.Second, 3 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second}
	customSleep := sleep != nil && reflect.ValueOf(sleep).Pointer() != reflect.ValueOf(time.Sleep).Pointer()
	observedSeen, lastStatus, rem := false, "unverified", maxWait
	for attempt := 0; waitCtx.Err() == nil; attempt++ {
		if hostID == "" && resolveID != nil {
			if hostID = strings.TrimSpace(resolveID(waitCtx)); waitCtx.Err() != nil {
				break
			}
		}
		if hostID != "" {
			if detail, err := client.HostDetail(waitCtx, hostID); err == nil {
				if ok, snapStatus := evaluateSnapshotStatus(detail); ok {
					observedSeen = true
					pending := detail.Host.Status == models.HostStatusAwaitingFirstSnapshot ||
						(detail.Host.LatestSnapshotID != "" && detail.LatestSnapshot != nil && detail.Host.LatestSnapshotID != detail.LatestSnapshot.ID) ||
						(detail.Host.PostureScore == 0 && len(detail.Findings) == 0 && severityCountsTotal(detail.Host.FindingCounts) == 0)
					if !pending {
						return true, snapStatus, hostID, fetchHostRiskBrief(waitCtx, client, detail)
					}
				} else if !observedSeen {
					lastStatus = snapStatus
				}
			} else if !observedSeen {
				lastStatus = "unverified"
			}
		}
		if attempt >= len(delays) || rem <= 0 {
			break
		}
		delay := min(delays[attempt], rem)
		rem -= delay
		if deadline, ok := waitCtx.Deadline(); ok {
			delay = min(delay, time.Until(deadline))
		}
		if delay <= 0 || waitCtx.Err() != nil {
			break
		}
		if customSleep {
			sleep(delay)
		} else {
			timer := time.NewTimer(delay)
			select {
			case <-waitCtx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	}
	if observedSeen {
		return true, "observed", hostID, nil
	}
	return false, lastStatus, hostID, nil
}
func printHostRiskBrief(w io.Writer, indent, label string, observed bool, status string, brief *hostRiskBrief) {
	if w == nil {
		return
	}
	name := stringOr(label, "Risk brief")
	if !observed || brief == nil {
		msg := "snapshot observed, analysis pending"
		if !observed {
			msg = stringOr(status, "pending")
		}
		fmt.Fprintf(w, "%s%s: %s; run 'vulnfrog status' to check again\n", indent, name, msg)
		return
	}
	fmt.Fprintf(w, "%s%s: posture %d/100, open findings %d (critical %d, high %d, medium %d, low %d)\n",
		indent, name, brief.PostureScore, brief.OpenFindings, brief.CriticalCount, brief.HighCount, brief.MediumCount, brief.LowCount)
	if brief.AttackPaths > 0 {
		fmt.Fprintf(w, "%s  attack paths: %d\n", indent, brief.AttackPaths)
	}
	for _, r := range brief.TopRisks {
		suffix := ""
		if r.KEV {
			suffix = " (KEV)"
		}
		fmt.Fprintf(w, "%s- [%s] %s%s\n", indent, strings.ToUpper(stringOr(r.Severity, "UNKNOWN")), stringOr(r.Title, stringOr(r.RuleID, "unnamed risk")), suffix)
	}
}

const agentSensorsDropInDir = "/etc/systemd/system/vulnfrog-agent.service.d"

func renderAgentSensorsDropIn(logsEnabled bool) string {
	s := "[Service]\nCapabilityBoundingSet=\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\nEnvironment=VULNFROG_ENABLE_EBPF=true\n"
	if logsEnabled {
		s += "Environment=VULNFROG_ENABLE_LOGS=true\n"
	}
	return s
}
func renderAgentPostureOnlyDropIn() string {
	return `# Optional posture-only systemd drop-in: /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf
[Service]
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN
Environment=VULNFROG_ENABLE_EBPF=false
`
}

func (spec agentInstallSpec) sensorDropIn() (name, content string) {
	if spec.EBPFEnabled {
		return "sensors.conf", renderAgentSensorsDropIn(spec.LogsEnabled)
	}
	return "posture-only.conf", renderAgentPostureOnlyDropIn()
}

func (spec agentInstallSpec) installLockGuard(contextLabel string) string {
	guard := renderAgentConfigLockGuard(spec.ExpectedConfigSHA256, contextLabel)
	if spec.ManageSensors && !spec.SkipSensors && !spec.EBPFEnabled {
		guard += `posture=` + agentSensorsDropInDir + `/posture-only.conf
if { [ -e "$posture" ] || [ -L "$posture" ]; } && [ ! -f "$posture" ]; then
  echo "agent install: $posture is masked or non-regular; remove it before disabling eBPF so systemd drops CAP_BPF and CAP_PERFMON" >&2
  exit 1
fi
`
	}
	return guard
}

func renderAgentConfigLockGuard(expectedConfigSHA, contextLabel string) string {
	trimmed := strings.TrimSpace(expectedConfigSHA)
	if trimmed == "" {
		return ""
	}
	if trimmed == expectedConfigAbsentMarker {
		return fmt.Sprintf("if [ -e %s ]; then echo \"agent install: %s appeared concurrently %s\" >&2; exit 1; fi\n", deployRemoteAgentConfig, deployRemoteAgentConfig, contextLabel)
	}
	return fmt.Sprintf(`if [ ! -f %s ]; then echo "agent install: %s disappeared concurrently %s" >&2; exit 1; fi
cur_cfg_sha=$(if command -v sha256sum >/dev/null 2>&1; then sha256sum %s | awk '{print tolower($1)}'; else shasum -a 256 %s | awk '{print tolower($1)}'; fi)
if [ "$cur_cfg_sha" != %s ]; then echo "agent install: %s changed concurrently %s" >&2; exit 1; fi
`, deployRemoteAgentConfig, deployRemoteAgentConfig, contextLabel, deployRemoteAgentConfig, deployRemoteAgentConfig, posixQuote(strings.ToLower(trimmed)), deployRemoteAgentConfig, contextLabel)
}
func agentInstallScript(stageDir string, spec agentInstallSpec) string {
	parts := []string{
		"if ! sudo test -d /etc/vulnfrog; then sudo install -d -o root -g root -m 0750 /etc/vulnfrog; fi",
		"sudo install -d -o root -g root -m 0750 " + deployRemoteAgentStateDir,
	}
	if !spec.SkipConfig {
		if spec.BackupConfig {
			parts = append(parts, "if sudo test -e "+deployRemoteAgentConfig+"; then sudo install -o root -g root -m 0600 "+deployRemoteAgentConfig+" "+deployRemoteAgentConfig+".bak; fi")
		}
		if spec.AtomicConfig {
			parts = append(parts, "sudo install -o root -g root -m 0600 "+posixQuote(stageDir+"/agent.yaml")+" "+deployRemoteAgentConfig+".tmp && sudo mv -f "+deployRemoteAgentConfig+".tmp "+deployRemoteAgentConfig)
		} else {
			parts = append(parts, "sudo install -o root -g root -m 0600 "+posixQuote(stageDir+"/agent.yaml")+" "+deployRemoteAgentConfig)
		}
	}
	if !spec.SkipUnit {
		parts = append(parts, "sudo install -o root -g root -m 0644 "+posixQuote(stageDir+"/vulnfrog-agent.service")+" "+deployRemoteAgentUnit)
	}
	if spec.TimerAction == timerEnable {
		parts = append(parts,
			"sudo install -d -o root -g root -m 0700 "+deployRemoteAgentUpgradeStateDir,
			"sudo install -o root -g root -m 0644 "+posixQuote(stageDir+"/vulnfrog-agent-upgrade.service")+" "+deployRemoteAgentUpgradeUnit,
			"sudo install -o root -g root -m 0644 "+posixQuote(stageDir+"/vulnfrog-agent-upgrade.timer")+" "+deployRemoteAgentUpgradeTimer,
		)
	} else if spec.TimerAction == timerDisable {
		parts = append(parts,
			"if sudo test -f "+deployRemoteAgentUpgradeTimer+" || sudo systemctl is-enabled --quiet vulnfrog-agent-upgrade.timer 2>/dev/null; then sudo systemctl disable --now vulnfrog-agent-upgrade.timer; fi",
			"sudo rm -f "+deployRemoteAgentUpgradeUnit+" "+deployRemoteAgentUpgradeTimer,
		)
	}
	if spec.ManageSensors && !spec.SkipSensors {
		name, _ := spec.sensorDropIn()
		dest := agentSensorsDropInDir + "/" + name
		installCmd := "sudo install -o root -g root -m 0644 " + posixQuote(stageDir+"/"+name) + " " + dest
		posture := agentSensorsDropInDir + "/posture-only.conf"
		sensors := agentSensorsDropInDir + "/sensors.conf"
		ebpfDrop := agentSensorsDropInDir + "/ebpf.conf"
		switch {
		case spec.RefreshSensorsOnly && spec.PreserveSensors:
			// Refresh only an exact vulnfrog-managed sensors.conf, or install when no drop-ins/masks exist.
			managedNoLogs := posixQuote(renderAgentSensorsDropIn(false) + "x")
			managedLogs := posixQuote(renderAgentSensorsDropIn(true) + "x")
			cmd := "if ! sudo test -e " + posture + " && ! sudo test -L " + posture + "; then " +
				"if sudo test -e " + sensors + " || sudo test -L " + sensors + "; then " +
				"if sudo test -f " + sensors + " && ! sudo test -L " + sensors + "; then cur=$(sudo cat " + sensors + "; printf x); if [ \"$cur\" = " + managedNoLogs + " ] || [ \"$cur\" = " + managedLogs + " ]; then " + installCmd + "; fi; fi; " +
				"elif ! sudo test -e " + ebpfDrop + " && ! sudo test -L " + ebpfDrop + "; then " + installCmd + "; fi; fi"
			parts = append(parts, "sudo install -d -o root -g root -m 0755 "+agentSensorsDropInDir, cmd)
		case spec.RefreshSensorsOnly:
			// Only update an existing sensors.conf; never remove or override posture-only.conf.
			cmd := "if sudo test -f " + sensors + " && ! sudo test -f " + posture + "; then " + installCmd + "; fi"
			parts = append(parts, cmd)
		case spec.PreserveSensors:
			// Preserve any existing operator drop-in symmetrically across both eBPF states.
			cmd := "if ! sudo test -f " + posture + " && ! sudo test -f " + sensors + " && ! sudo test -f " + ebpfDrop + "; then " + installCmd + "; fi"
			parts = append(parts, "sudo install -d -o root -g root -m 0755 "+agentSensorsDropInDir, cmd)
		default:
			// Replacement manages regular drop-ins only. Preserve operator links, including systemd masks.
			stale := posture
			if !spec.EBPFEnabled {
				stale = sensors
			}
			parts = append(parts, "sudo install -d -o root -g root -m 0755 "+agentSensorsDropInDir,
				"if ! sudo test -L "+dest+" && { ! sudo test -e "+dest+" || sudo test -f "+dest+"; }; then "+installCmd+"; fi")
			for _, path := range []string{stale, ebpfDrop} {
				parts = append(parts, "if sudo test -f "+path+" && ! sudo test -L "+path+"; then sudo rm -f "+path+"; fi")
			}
		}
	}
	body := strings.Join(parts, " && ")
	if !spec.SkipConfig || !spec.SkipUnit || spec.TimerAction != timerPreserve || (spec.ManageSensors && !spec.SkipSensors) {
		guard := spec.installLockGuard("during host install")
		locked := "sudo install -d -o root -g root -m 0700 " + deployRemoteAgentUpgradeStateDir +
			" && if ! command -v flock >/dev/null 2>&1; then echo \"agent install: flock is required to serialize host updates\" >&2; exit 1; fi" +
			" && sudo flock -x " + deployRemoteAgentUpgradeStateDir + "/upgrade.lock sh -eu -s <<'VULNFROG_AGENT_STAGE_LOCK'\n" +
			guard + body + "\nVULNFROG_AGENT_STAGE_LOCK"
		return remoteStageTrapCommand(stageDir, locked)
	}
	return remoteStageTrapCommand(stageDir, body)
}
func stageAndInstallAgent(remote *deployExec, randReader io.Reader, stagePrefix string, spec agentInstallSpec) error {
	if spec.TimerAction == timerEnable && !spec.InstallBinary {
		probe := "sudo " + deployRemoteAgentBinary + " upgrade --help 2>&1 | grep -Eq -- '(^|[[:space:]])--?auto([[:space:]]|$)'"
		if _, err := remote.mustSSH("probe remote agent auto-upgrade support", probe); err != nil {
			return errors.New("existing remote vulnfrog-agent predates --auto support; upgrade it first (run 'sudo vulnfrog-agent upgrade --restart' on the host, or refresh it over SSH with 'vulnfrog enroll ssh --upgrade <user@host>' and rerun the deploy)")
		}
	}
	return withRemoteStage(remote, randReader, stagePrefix, "create agent staging directory", func(stage *remoteStage) error {
		localDir, err := os.MkdirTemp("", "vulnfrog-agent-stage-")
		if err != nil {
			return fmt.Errorf("create local staging directory: %w", err)
		}
		defer os.RemoveAll(localDir)
		var agentYAML string
		if len(spec.ConfigYAML) > 0 {
			agentYAML = string(spec.ConfigYAML)
		} else if agentYAML, err = renderAgentYAML(spec.ServerURL, spec.TLSMinVersion, spec.LogsEnabled, spec.EBPFEnabled, spec.Tags); err != nil {
			return fmt.Errorf("render agent config: %w", err)
		}
		upload := func(name, content string, mode os.FileMode) error {
			local := filepath.Join(localDir, name)
			if err := writeSetupFile(local, content, mode); err != nil {
				return fmt.Errorf("write %s: %w", local, err)
			}
			_, err := remote.mustSCP("upload "+name, local, stage.Dir+"/"+name)
			return err
		}
		var firstErr error
		try := func(err error) { firstErr = cmp.Or(firstErr, err) }
		if !spec.SkipConfig {
			try(upload("agent.yaml", agentYAML, 0o600))
		}
		if !spec.SkipUnit {
			try(upload("vulnfrog-agent.service", renderDeployAgentServiceUnit(), 0o644))
		}
		if spec.TimerAction == timerEnable {
			try(upload("vulnfrog-agent-upgrade.service", renderAgentUpgradeServiceUnit(), 0o644))
			try(upload("vulnfrog-agent-upgrade.timer", renderAgentUpgradeTimerUnit(), 0o644))
		}
		if spec.ManageSensors && !spec.SkipSensors {
			name, content := spec.sensorDropIn()
			try(upload(name, content, 0o644))
		}
		if firstErr != nil {
			return firstErr
		}
		if spec.InstallBinary {
			if _, err := remote.mustSSH("install agent binary", renderAgentBinaryInstallScriptForSpec(spec)); err != nil {
				return err
			}
		}
		if _, err := remote.mustSSH("install agent config and unit", agentInstallScript(stage.Dir, spec)); err != nil {
			return err
		}
		stage.MarkCleaned()
		return nil
	})
}
func enrollAgentWithToken(ctx context.Context, remote *deployExec, client *hubClient, label string) (string, error) {
	if client == nil {
		return "", errors.New("server client is required to mint an enrollment token")
	}
	resp, err := client.CreateEnrollmentToken(ctx, label, 15)
	if err != nil {
		return "", fmt.Errorf("create enrollment token: %w", err)
	}
	rawToken := strings.TrimSpace(resp.RawToken)
	if rawToken == "" {
		return "", errors.New("enrollment token response missing raw_token")
	}
	out, err := remote.mustSSHStdin("enroll local agent", strings.NewReader(rawToken+"\n"),
		"sudo "+deployRemoteAgentBinary+" enroll --config "+deployRemoteAgentConfig+" --state-file "+deployRemoteAgentToken+" --enroll-stdin")
	if err == nil {
		_, err = remote.mustSSH("verify enrolled agent token", deployAgentTokenCheckSnippet())
	}
	if err != nil {
		return "", sanitizeDeployError(err, rawToken)
	}
	return parseDeployEnrolledHostID(out), nil
}
func enrollSSHHost(ctx context.Context, opts enrollSSHOptions, target string, deps enrollSSHDeps, client *hubClient, progress, stderr io.Writer) enrollSSHHostResult {
	ctx, progress, stderr = cmp.Or(ctx, context.Background()), cmp.Or(progress, io.Discard), cmp.Or(stderr, io.Discard)
	target, opts.SSHPort = strings.TrimSpace(target), cmp.Or(opts.SSHPort, 22)
	deps.Runner, deps.Random = cmp.Or[deployRunner](deps.Runner, execDeployRunner{}), cmp.Or[io.Reader](deps.Random, rand.Reader)
	res := enrollSSHHostResult{Target: target}
	var apiKey, bearer string
	if client != nil {
		_, _, bearer, apiKey = client.authSnapshot()
	}
	fail := func(err error) enrollSSHHostResult {
		res.State, res.Error = "failed", sanitizeDeployError(err, apiKey, bearer).Error()
		return res
	}
	serverURL, err := validateEnrollSSHServerURL(opts.ServerURL)
	if err != nil {
		return fail(err)
	}
	if !opts.provisionBound && opts.EnableEBPF && opts.DisableEBPF {
		return fail(errors.New("--enable-ebpf conflicts with --disable-ebpf"))
	}
	provision, err := normalizeEnrollSSHProvision(opts).Validate(config.AgentProvisionValidationOptions{ManagedCursorContainment: true})
	if err != nil {
		return fail(err)
	}
	remote := &deployExec{ctx: ctx, out: progress, errOut: stderr, opts: deployOptions{Target: target, SSHPort: opts.SSHPort, SSHIdentity: opts.SSHIdentity}, deps: deployDeps{Runner: deps.Runner, Sleep: deps.Sleep, Random: deps.Random}}
	needTLSProbe := provision.TLSMinVersion == nil || *provision.TLSMinVersion != "1.3"
	probeOut, err := remote.mustSSH("probe remote host", enrollSSHProbeScript(needTLSProbe))
	if err != nil {
		return fail(err)
	}
	v := parseDeployProbe(probeOut)
	if cfgState := strings.TrimSpace(v["VF_AGENT_CONFIG"]); cfgState != "0" && cfgState != "1" {
		return fail(errors.New("cannot verify whether /etc/vulnfrog/agent.yaml exists on remote host (check sudo permissions)"))
	}
	arch := normalizeDeployArch(v["VF_ARCH"])
	if !strings.EqualFold(strings.TrimSpace(v["VF_OS"]), "linux") || arch == "" {
		return fail(fmt.Errorf("unsupported remote host OS=%q arch=%q (need Linux amd64 or arm64)", v["VF_OS"], v["VF_ARCH"]))
	}
	res.Arch, res.Hostname = arch, stringOr(v["VF_HOSTNAME"], deployTargetHost(target))
	binExists, binSupportsTLS, tokenExists := v["VF_AGENT_BINARY"] == "1", v["VF_AGENT_BINARY_TLS_MIN"] == "1", v["VF_AGENT_TOKEN"] == "1"
	configExists := v["VF_AGENT_CONFIG"] == "1" || strings.TrimSpace(v["VF_AGENT_SERVER_URL"]) != ""
	unitExists, unitMissing := v["VF_AGENT_UNIT"] == "1", v["VF_AGENT_UNIT"] == "0"
	probedTLS := strings.TrimSpace(v["VF_AGENT_TLS_MIN"])
	explicitTLS := ""
	if provision.TLSMinVersion != nil {
		explicitTLS = *provision.TLSMinVersion
	}
	if explicitTLS == "1.2" && resolveDeployTLSMinVersion("", probedTLS) == "1.3" && !provision.ReplaceConfig {
		return fail(errors.New("refusing to downgrade existing agent tls_min_version from 1.3 to 1.2"))
	}
	agentTLSMin := resolveDeployTLSMinVersion(explicitTLS, probedTLS)
	if agentTLSMin == "1.3" && binExists && !opts.Upgrade && !binSupportsTLS {
		return fail(fmt.Errorf("existing remote %s binary predates TLS minimum-version enforcement and cannot use agent TLS 1.3; rerun with --upgrade or replace %s", deployRemoteAgentBinary, deployRemoteAgentBinary))
	}
	mode, existingCfg := agentProvisionFresh, []byte(nil)
	if tokenExists || configExists {
		mode = agentProvisionPreserve
		if provision.ReplaceConfig {
			mode = agentProvisionReplace
		} else if provision.HasConfigOverrides() {
			mode = agentProvisionMerge
		}
		if existingCfg, err = readRemoteConfigFile(remote, deployRemoteAgentConfig, "read existing agent config", false); err != nil {
			return fail(err)
		}
	}
	if tokenExists || (configExists && !provision.ReplaceConfig) {
		if strings.TrimSpace(string(existingCfg)) == "" {
			if tokenExists {
				return fail(fmt.Errorf("host has an existing agent token at %s but %s server_url could not be verified; remove %s before enrolling", deployRemoteAgentToken, deployRemoteAgentConfig, deployRemoteAgentToken))
			}
			return fail(fmt.Errorf("host has an existing empty %s whose server_url could not be verified; rerun with --replace-agent-config to overwrite it", deployRemoteAgentConfig))
		}
		if _, _, _, inspectErr := config.InspectRemoteAgentUpgradePolicy(existingCfg); inspectErr != nil {
			return fail(fmt.Errorf("parse existing %s: %w", deployRemoteAgentConfig, inspectErr))
		}
		cfg, parseErr := config.ParseAgentConfigBytes(existingCfg)
		if parseErr != nil {
			return fail(fmt.Errorf("parse existing %s: %w", deployRemoteAgentConfig, parseErr))
		}
		existingURL := strings.TrimSpace(cfg.ServerURL)
		if existingURL == "" || !sameServerOrigin(existingURL, serverURL) {
			if tokenExists {
				return fail(fmt.Errorf("host is already enrolled with %s (target server is %s); remove %s on the host before re-enrolling against a different Hub", redactedDeployURL(existingURL), redactedDeployURL(serverURL), deployRemoteAgentToken))
			}
			return fail(fmt.Errorf("host has an existing %s with server_url %s (target server is %s); rerun with --replace-agent-config to retarget it", deployRemoteAgentConfig, redactedDeployURL(existingURL), redactedDeployURL(serverURL)))
		}
	}
	if !tokenExists && (client == nil || (strings.TrimSpace(apiKey) == "" && strings.TrimSpace(bearer) == "")) {
		return fail(errors.New("Hub credentials are required to enroll a fresh host; run 'vulnfrog login' or pass --key"))
	}
	hubBase := ""
	if strings.HasPrefix(strings.ToLower(serverURL), "https://") {
		hubBase = serverURL
	}
	timerAction, err := applyAgentProvisionPlan(agentProvisionPlan{Mode: mode, Remote: remote, Rand: deps.Random, StagePrefix: "/tmp/vulnfrog-agent-enroll-",
		Arch: arch, ServerURL: serverURL, HubBinaryBase: hubBase, Spec: provision, Existing: existingCfg, ProbedTLS: probedTLS, TLSMin: agentTLSMin,
		UnitExists: unitExists, UnitMissing: unitMissing, InstallBinary: !binExists || opts.Upgrade})
	if err != nil {
		return fail(err)
	}
	res.Installed, res.Upgraded, res.Enrolled, res.AlreadyEnrolled, res.State = true, binExists && opts.Upgrade, true, tokenExists, "updated"
	if !tokenExists {
		id, err := enrollAgentWithToken(ctx, remote, client, "ssh-enroll-"+stringOr(deployTargetHost(target), "host"))
		if err != nil {
			res.Enrolled = false
			return fail(err)
		}
		res.HostID, res.State = id, "enrolled"
	} else if res.Upgraded {
		res.State = "upgraded"
	}
	svcCmd := "sudo systemctl daemon-reload && sudo systemctl enable --now vulnfrog-agent"
	if timerAction == timerEnable {
		svcCmd += " && sudo systemctl enable --now vulnfrog-agent-upgrade.timer"
	}
	svcCmd += " && sudo systemctl restart vulnfrog-agent && sudo systemctl is-active --quiet vulnfrog-agent"
	if _, err := remote.mustSSH("enable and start vulnfrog-agent service", svcCmd); err != nil {
		return fail(err)
	}
	if !opts.NoWait && client != nil {
		resolveID := func(pollCtx context.Context) string { return resolveExactHostByHostname(pollCtx, client, res.Hostname) }
		observed, status, resolvedHostID, brief := waitForHostSnapshotAndBrief(ctx, client, res.HostID, resolveID, 15*time.Second, deps.Sleep)
		res.HostID, res.FirstSnapshotObserved, res.FirstSnapshotStatus, res.HostBrief = cmp.Or(resolvedHostID, res.HostID), observed, status, brief
	}
	return res
}
func validateEnrollSSHOptions(opts *enrollSSHOptions) error {
	if !opts.provisionBound && opts.EnableEBPF && opts.DisableEBPF {
		return errors.New("--enable-ebpf conflicts with --disable-ebpf")
	}
	opts.SSHPort = cmp.Or(opts.SSHPort, 22)
	if len(opts.Targets) == 0 {
		return errors.New("SSH requires user@host")
	}
	for i, raw := range opts.Targets {
		opts.Targets[i] = strings.TrimSpace(raw)
		if err := validateSSHHostTarget("SSH", opts.Targets[i]); err != nil {
			return err
		}
	}
	var tlsErr error
	if v := strings.TrimSpace(opts.AgentTLSMinVersion); v != "" {
		if _, _, err := netutil.ParseExplicitTLSMinVersion(v); err != nil {
			tlsErr = fmt.Errorf("invalid --agent-tls-min-version: %w", err)
		}
	}
	var provisionErr error
	if _, err := normalizeEnrollSSHProvision(*opts).Validate(config.AgentProvisionValidationOptions{ManagedCursorContainment: true}); err != nil {
		provisionErr = err
	}
	return cmp.Or(validateSSHConnection(opts.SSHPort, opts.SSHIdentity), models.ValidateHostTags(opts.Tags), tlsErr, provisionErr)
}
func runEnrollSSH(ctx context.Context, opts enrollSSHOptions, deps enrollSSHDeps, client *hubClient, stdout, stderr io.Writer) int {
	ctx, stdout, stderr = cmp.Or(ctx, context.Background()), cmp.Or(stdout, io.Discard), cmp.Or(stderr, io.Discard)
	serverURL, urlErr := validateEnrollSSHServerURL(opts.ServerURL)
	if err := cmp.Or(validateEnrollSSHOptions(&opts), urlErr); err != nil {
		fmt.Fprintf(stderr, "vulnfrog: %v\n", err)
		return 2
	}
	opts.ServerURL = serverURL
	if opts.DryRun {
		return printEnrollSSHPlan(opts, serverURL, stdout)
	}
	if client == nil {
		fmt.Fprintln(stderr, "vulnfrog: server client is required")
		return 2
	}
	progress := stdout
	if opts.JSON {
		progress = stderr
	}
	results, failed := make([]enrollSSHHostResult, 0, len(opts.Targets)), false
	for _, target := range opts.Targets {
		res := enrollSSHHost(ctx, opts, target, deps, client, progress, stderr)
		results = append(results, res)
		failed = failed || res.Error != ""
		if opts.JSON {
			continue
		}
		if res.Error != "" {
			fmt.Fprintf(stdout, "Failed %s: %s\n", res.Target, res.Error)
			continue
		}
		fmt.Fprintf(stdout, "%s %s: host=%s arch=%s state=%s\n", strings.ToUpper(res.State[:1])+res.State[1:], res.Target, stringOr(res.HostID, "-"), stringOr(res.Arch, "-"), res.State)
		if res.FirstSnapshotObserved || res.FirstSnapshotStatus != "" || res.HostBrief != nil {
			printHostRiskBrief(stdout, "  ", "Risk brief", res.FirstSnapshotObserved, res.FirstSnapshotStatus, res.HostBrief)
		}
	}
	if opts.JSON && writeJSONOut(stdout, map[string]any{"server_url": serverURL, "hosts": results}) != nil {
		fmt.Fprintln(stderr, "vulnfrog: encode enroll ssh output")
		return 1
	}
	if failed {
		return 1
	}
	return 0
}
func printEnrollSSHPlan(opts enrollSSHOptions, serverURL string, stdout io.Writer) int {
	if opts.JSON {
		hosts := make([]enrollSSHHostResult, len(opts.Targets))
		for i, t := range opts.Targets {
			hosts[i] = enrollSSHHostResult{Target: t, State: "planned"}
		}
		if writeJSONOut(stdout, map[string]any{"dry_run": true, "server_url": serverURL, "hosts": hosts}) != nil {
			return 1
		}
		return 0
	}
	binVerb, missing, waitLine := "install", " when missing", ""
	if opts.Upgrade {
		binVerb, missing = "refresh", ""
	}
	waitLine = map[bool]string{true: "    6. wait up to 15s for the first authoritative snapshot and print posture and top risks\n"}[!opts.NoWait]
	planSpec := normalizeEnrollSSHProvision(opts)
	logs := planSpec.EnableLogs != nil && *planSpec.EnableLogs
	ebpf := planSpec.EnableEBPF == nil || *planSpec.EnableEBPF
	agentTLS := *cmp.Or(planSpec.TLSMinVersion, &opts.AgentTLSMinVersion)
	autoUpgrade := planSpec.AutoUpgrade != nil && *planSpec.AutoUpgrade
	configMode, configStep := "preserve existing config when present (fresh hosts render agent.yaml)", "stage agent.yaml (0600) and vulnfrog-agent.service (0644) only when needed, preserving existing config on reruns"
	switch {
	case planSpec.ReplaceConfig:
		configMode = "full replacement (rewrites agent.yaml, backs up agent.yaml.bak, preserves agent token)"
		configStep = "back up existing agent.yaml to agent.yaml.bak (0600), atomically replace agent.yaml (0600), and install vulnfrog-agent.service (0644) via scp"
	case planSpec.HasConfigOverrides():
		configMode = "surgical validated YAML merge with backup (preserves custom keys and agent token; fresh hosts render agent.yaml)"
		configStep = "read existing agent.yaml, surgically merge validated overrides, back up to agent.yaml.bak (0600), atomically replace agent.yaml (0600), and preserve existing vulnfrog-agent.service when present"
	case opts.Upgrade:
		configMode = "binary-only config-preserving upgrade (preserve existing agent.yaml, unit, sensors, and token)"
		configStep = "refresh vulnfrog-agent binary only; leave existing agent.yaml, vulnfrog-agent.service, and sensors drop-in untouched (fresh hosts stage agent.yaml and vulnfrog-agent.service)"
	}
	fmt.Fprintf(stdout, "Vulnfrog enroll ssh plan (dry run; nothing will run or be written)\n  server: %s\n  ssh port: %d\n  identity: %s\n  tags: %s\n  logs: %t\n  ebpf: %t\n  agent tls min: %s\n  upgrade: %t\n  auto-upgrade: %t\n  config mode: %s\n  provisioning: %s\n",
		serverURL, opts.SSHPort, stringOr(opts.SSHIdentity, "-"), stringOr(strings.Join(hostTagPairs(planSpec.Tags), ", "), "-"), logs, ebpf, agentTLS, opts.Upgrade, autoUpgrade, configMode, agentProvisionSummary(planSpec))
	serviceStep := "enable and restart vulnfrog-agent and verify it is active"
	if autoUpgrade {
		serviceStep += ", install vulnfrog-agent-upgrade.service and vulnfrog-agent-upgrade.timer, and enable vulnfrog-agent-upgrade.timer"
	}
	for _, target := range opts.Targets {
		fmt.Fprintf(stdout, "  target %s:\n"+
			"    1. probe remote host over SSH (Linux amd64 or arm64)\n"+
			"    2. %s\n"+
			"    3. %s vulnfrog-agent from %s/agent/SHA256SUMS over HTTPS%s (fallback: verified GitHub Releases)\n"+
			"    4. enroll via --enroll-stdin with a 15m single-use token only when %s is absent; preserve existing token otherwise\n"+
			"    5. %s\n%s",
			target, configStep, binVerb, serverURL, missing, deployRemoteAgentToken, serviceStep, waitLine)
	}
	return 0
}
func (a *cliApp) cmdEnrollSSH(args []string, g globalFlags) int {
	var opts enrollSSHOptions
	p := a.newParser("enroll ssh", &g)
	agentFlags := bindAgentProvisionFlags(p.fs, "")
	p.fs.IntVar(&opts.SSHPort, "ssh-port", 22, "SSH port")
	p.fs.StringVar(&opts.SSHIdentity, "ssh-identity", "", "SSH identity file")
	p.fs.StringVar(&opts.AgentTLSMinVersion, "agent-tls-min-version", "", "minimum TLS version for the agent (1.2 or 1.3)")
	p.fs.BoolVar(&opts.Upgrade, "upgrade", false, "refresh the agent binary on the remote host")
	p.fs.BoolVar(&opts.NoWait, "no-wait", false, "do not wait for the first snapshot")
	p.fs.BoolVar(&opts.DryRun, "dry-run", false, "print the plan without running it")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog enroll ssh [flags] <user@host> [user@host2 ...]")
		return 2
	}
	if opts.SSHPort < 1 || opts.SSHPort > 65535 {
		return a.usagef("invalid --ssh-port %d (must be 1..65535)", opts.SSHPort)
	}
	agentTLSFlagSet := false
	p.fs.Visit(func(f *flag.Flag) { agentTLSFlagSet = agentTLSFlagSet || f.Name == "agent-tls-min-version" })
	provision, _, specErr := agentFlags.buildSpec(p.fs)
	var tlsErr error
	opts.AgentTLSMinVersion, tlsErr = resolveSetupTLSMinVersion("agent-tls-min-version", opts.AgentTLSMinVersion, agentTLSFlagSet, "VULNFROG_AGENT_TLS_MIN_VERSION")
	if specErr == nil && opts.AgentTLSMinVersion != "" {
		provision.TLSMinVersion = &opts.AgentTLSMinVersion
		provision, specErr = provision.Validate(config.AgentProvisionValidationOptions{ManagedCursorContainment: true})
	}
	opts.Provision, opts.provisionBound = provision, true
	opts.Tags = provision.Tags
	opts.Targets, opts.JSON = append([]string(nil), pos...), g.JSON
	if err := cmp.Or(specErr, tlsErr, validateEnrollSSHOptions(&opts)); err != nil {
		return a.usagef("%v", err)
	}
	var appClient *hubClient
	cfg, err := a.resolve(g)
	if !opts.DryRun && err == nil {
		appClient, cfg, err = a.client(g)
	}
	if err != nil {
		return a.errf("%v", err)
	}
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return a.errf("server URL not configured: run 'vulnfrog login <server-url>' or set VULNFROG_URL")
	}
	if opts.ClientTLSMinVersion, err = netutil.ParseTLSMinVersion(cfg.TLSMinVersion); err != nil {
		return a.errf("%v", err)
	}
	opts.ServerURL = cfg.ServerURL
	return runEnrollSSH(context.Background(), opts, enrollSSHDeps{Runner: execDeployRunner{}, Sleep: a.sleep, Random: rand.Reader}, appClient, a.stdout, a.stderr)
}
