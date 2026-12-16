package ebpf

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	RuleReverseShell       = "runtime-reverse-shell"
	RuleContainerEscape    = "runtime-container-escape"
	RuleMemfdExec          = "runtime-memfd-exec"
	RuleCryptoMiner        = "runtime-crypto-miner"
	RuleCredentialAccess   = "runtime-credential-access"
	RuleUnexpectedPrivEsc  = "runtime-unexpected-privesc"
	RuleSuspiciousOutbound = "runtime-suspicious-outbound"
	RuleAgenticReconBurst  = "runtime-agentic-recon-burst"
	RuleAgenticExploitLoop = "runtime-agentic-exploit-loop"
	RuleOffensiveTooling   = "runtime-offensive-tooling"
	RuleAgenticAttackChain = "runtime-agentic-attack-chain"
	RuleCanaryAccess       = "runtime-canary-access"
)

type DetectionMatch struct {
	RuleID         string
	Title          string
	Severity       models.Severity
	MITRETechnique string
	Description    string
	Remediation    string
}

var ruleCatalog = map[string]DetectionMatch{
	RuleReverseShell: {
		RuleID:         RuleReverseShell,
		Title:          "Interactive reverse shell detected",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1059.004",
		Description:    "A process spawned an interactive shell connected to a remote endpoint, a common post-exploitation technique.",
		Remediation:    "Terminate the offending process, isolate the host, and review authentication and egress logs.",
	},
	RuleContainerEscape: {
		RuleID:         RuleContainerEscape,
		Title:          "Container escape attempt detected",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1611",
		Description:    "A process attempted to enter host namespaces or access the container runtime socket from inside a container.",
		Remediation:    "Do not mount runtime sockets into containers; apply seccomp/AppArmor profiles and drop CAP_SYS_ADMIN.",
	},
	RuleMemfdExec: {
		RuleID:         RuleMemfdExec,
		Title:          "Fileless or shared-memory binary execution",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1620",
		Description:    "A process executed a binary from anonymous memory or shared memory, indicating fileless malware.",
		Remediation:    "Capture process memory for forensics, block unsigned in-memory execution, and audit the parent process.",
	},
	RuleCryptoMiner: {
		RuleID:         RuleCryptoMiner,
		Title:          "Cryptocurrency mining activity detected",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1496",
		Description:    "Cryptocurrency mining software or mining pool traffic was observed on the host.",
		Remediation:    "Terminate the miner, remove persistence, and audit resource usage and image provenance.",
	},
	RuleCredentialAccess: {
		RuleID:         RuleCredentialAccess,
		Title:          "Unauthorized credential store access",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1003.008",
		Description:    "An unexpected process accessed a sensitive password, group, or SSH private key file.",
		Remediation:    "Rotate affected credentials, review the process tree, and restrict sensitive file permissions.",
	},
	RuleUnexpectedPrivEsc: {
		RuleID:         RuleUnexpectedPrivEsc,
		Title:          "Unexpected privilege escalation to root",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1548",
		Description:    "An unexpected process escalated to root privileges outside the trusted setuid and system helpers.",
		Remediation:    "Review the parent process, audit setuid binaries, and remove the escalation path.",
	},
	RuleSuspiciousOutbound: {
		RuleID:         RuleSuspiciousOutbound,
		Title:          "Unexpected outbound public connection from service daemon",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1071",
		Description:    "A service daemon initiated a connection to a public IP address, which may indicate compromise.",
		Remediation:    "Validate the destination, review the daemon configuration, and restrict egress to required endpoints.",
	},
	RuleAgenticReconBurst: {
		RuleID:         RuleAgenticReconBurst,
		Title:          "Agentic reconnaissance burst detected",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1082",
		Description:    "A single UID rapidly executed multiple distinct host-discovery commands, consistent with automated reconnaissance.",
		Remediation:    "Review the process tree, identify the parent agent, and restrict host enumeration tooling.",
	},
	RuleAgenticExploitLoop: {
		RuleID:         RuleAgenticExploitLoop,
		Title:          "Agentic exploitation loop detected",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1059",
		Description:    "A single UID repeatedly launched download, interpreter, or shell tools in a short window, consistent with an automated exploitation loop.",
		Remediation:    "Terminate the offending process tree, isolate the host, and review egress and command history.",
	},
	RuleOffensiveTooling: {
		RuleID:         RuleOffensiveTooling,
		Title:          "Offensive security tooling execution detected",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1588.002",
		Description:    "A known offensive security, exploitation, or post-exploitation binary was executed on the host.",
		Remediation:    "Terminate the tool, isolate the host, and investigate how it was delivered and what it targeted.",
	},
	RuleAgenticAttackChain: {
		RuleID:         RuleAgenticAttackChain,
		Title:          "Correlated agentic attack chain detected",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1059",
		Description:    "Multiple kill-chain stages were observed on the same host within a five-minute window, indicating a coordinated attack.",
		Remediation:    "Isolate the host immediately, capture the process tree and network state, and begin incident response.",
	},
	RuleCanaryAccess: {
		RuleID:         RuleCanaryAccess,
		Title:          "Canary trap file access detected",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1083",
		Description:    "A process accessed a canary trap file, which should never be read during normal operation.",
		Remediation:    "Isolate the host, identify the accessing process and its parent, and preserve the canary file for forensics.",
	},
}

var nsenterTargetRe = regexp.MustCompile(`(^|[\s;|&])-t\s?1(\s|$|[;|&])|(^|[\s;|&])--target[= ]1(\s|$|[;|&])|/proc/1/ns/`)

var credentialTrustedBinaries = map[string]struct{}{
	"sshd": {}, "sudo": {}, "su": {}, "passwd": {}, "login": {}, "chpasswd": {},
	"unix_chkpwd": {}, "chage": {}, "useradd": {}, "usermod": {}, "userdel": {},
	"groupadd": {}, "groupmod": {}, "groupdel": {}, "gpasswd": {}, "vipw": {},
	"vigr": {}, "pwck": {}, "grpck": {}, "cron": {}, "crond": {}, "systemd": {},
	"(systemd)": {}, "systemd-userwork": {}, "systemd-userwor": {}, "systemd-homed": {},
	"vulnfrog-agent": {},
}

var privEscTrustedBinaries = map[string]struct{}{
	"sudo": {}, "su": {}, "sshd": {}, "login": {}, "passwd": {}, "systemd": {},
	"(systemd)": {}, "systemd-userwork": {}, "systemd-userwor": {}, "systemd-homed": {},
	"cron": {}, "crond": {}, "polkit-agent-helper-1": {}, "pkexec": {},
	"newgrp": {}, "gpasswd": {}, "chsh": {}, "chfn": {},
	"dbus-daemon-launch-helper": {}, "vulnfrog-agent": {},
}

var suspiciousOutboundDaemons = map[string]struct{}{
	"nginx": {}, "apache2": {}, "httpd": {}, "caddy": {}, "postgres": {},
	"postgresql": {}, "mysqld": {}, "mariadbd": {}, "redis-server": {},
	"mongod": {}, "memcached": {}, "elasticsearch": {},
}

var cryptoMinerMarkers = []string{
	"xmrig", "ethminer", "cpuminer", "nbminer", "kdevtmpfsi", "kinsing",
	"stratum+tcp://", "stratum+ssl://", "stratum2+tcp://", "--donate-level",
}

var offensiveToolingBinaries = map[string]struct{}{
	"artex": {}, "nmap": {}, "masscan": {}, "linpeas": {}, "pspy": {},
	"chisel": {}, "ligolo": {}, "sliver": {}, "hydra": {}, "sqlmap": {},
	"nikto": {}, "gobuster": {}, "ffuf": {}, "msfconsole": {},
}

// RuleMetadata returns the static metadata for a runtime detection rule.
func RuleMetadata(ruleID string) (DetectionMatch, bool) {
	m, ok := ruleCatalog[ruleID]
	return m, ok
}

// IsPublicIP reports whether raw is a routable, non-private IP address.
func IsPublicIP(raw string) bool {
	return netutil.IsPublicIP(raw)
}

// EvaluateEvent applies the runtime detection rules to evt in priority order.
func EvaluateEvent(evt *models.RuntimeEvent) (DetectionMatch, bool) {
	if evt == nil {
		return DetectionMatch{}, false
	}
	if match, ok := evaluate(evt); ok {
		evt.RuleID = match.RuleID
		evt.RuleTitle = match.Title
		evt.MITRETechnique = match.MITRETechnique
		if evt.Severity == "" || models.SeverityRank(match.Severity) > models.SeverityRank(evt.Severity) {
			evt.Severity = match.Severity
		}
		return match, true
	}
	if evt.Severity == "" {
		evt.Severity = models.SeverityInfo
	}
	return DetectionMatch{}, false
}

// MatchesAllowlist reports whether evt matches any non-empty allowlist entry.
func MatchesAllowlist(evt *models.RuntimeEvent, allowlist []string) bool {
	if evt == nil || len(allowlist) == 0 {
		return false
	}
	comm := strings.ToLower(strings.TrimSpace(evt.Comm))
	exe := strings.ToLower(strings.TrimSpace(evt.Exe))
	filePath := strings.ToLower(strings.TrimSpace(evt.FilePath))
	destIP := strings.ToLower(strings.TrimSpace(evt.DestIP))
	execKind := evt.Kind == "" || evt.Kind == models.RuntimeKindExec
	var firstArg string
	if fields := strings.Fields(strings.ToLower(evt.Args)); len(fields) > 0 {
		firstArg = fields[0]
	}
	for _, pattern := range allowlist {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		if strings.HasPrefix(pattern, "/") {
			if strings.HasPrefix(exe, pattern) || strings.HasPrefix(filePath, pattern) {
				return true
			}
			if execKind && firstArg != "" && strings.HasPrefix(firstArg, pattern) {
				return true
			}
			continue
		}
		if isIPPattern(pattern) {
			if destIP == "" {
				continue
			}
			if destIP == pattern {
				return true
			}
			if evt.DestPort != 0 && fmt.Sprintf("%s:%d", destIP, evt.DestPort) == pattern {
				return true
			}
			continue
		}
		if comm != "" && comm == pattern {
			return true
		}
		if exe != "" {
			base := strings.ToLower(filepath.Base(strings.TrimSuffix(exe, " (deleted)")))
			if base == pattern {
				return true
			}
		}
	}
	return false
}

func isIPPattern(pattern string) bool {
	if _, err := netip.ParseAddr(pattern); err == nil {
		return true
	}
	if host, _, err := net.SplitHostPort(pattern); err == nil {
		if _, err := netip.ParseAddr(host); err == nil {
			return true
		}
	}
	return false
}

// EvaluateEventWithAllowlist suppresses detections matched by allowlist.
func EvaluateEventWithAllowlist(evt *models.RuntimeEvent, allowlist []string) (DetectionMatch, bool) {
	if evt == nil {
		return DetectionMatch{}, false
	}
	if MatchesAllowlist(evt, allowlist) {
		evt.RuleID = ""
		evt.RuleTitle = ""
		evt.MITRETechnique = ""
		evt.Severity = models.SeverityInfo
		return DetectionMatch{}, false
	}
	return EvaluateEvent(evt)
}

// EvaluateAndRedactEvent evaluates raw arguments first, then scrubs secrets from the event in place.
func EvaluateAndRedactEvent(evt *models.RuntimeEvent, allowlist []string) (DetectionMatch, bool) {
	if evt == nil {
		return DetectionMatch{}, false
	}
	match, ok := EvaluateEventWithAllowlist(evt, allowlist)
	RedactRuntimeEvent(evt)
	return match, ok
}

type evalView struct {
	evt                                          *models.RuntimeEvent
	comm, exe, args, filePath, baseComm, baseExe string
	lowerHay, lowerFile                          string
	hayFields, argsFields                        []string
}

func newEvalView(evt *models.RuntimeEvent) evalView {
	v := evalView{evt: evt, comm: strings.TrimSpace(evt.Comm), exe: strings.TrimSpace(evt.Exe), args: strings.TrimSpace(evt.Args), filePath: strings.TrimSpace(evt.FilePath)}
	if v.comm != "" {
		v.baseComm = strings.ToLower(filepath.Base(v.comm))
	}
	if v.exe != "" {
		v.baseExe = strings.ToLower(filepath.Base(v.exe))
	}
	return v
}

func (v *evalView) hay() string {
	if v.lowerHay == "" {
		v.lowerHay = lowerAll(v.comm, v.exe, v.args)
	}
	return v.lowerHay
}

func (v *evalView) fileHay() string {
	if v.lowerFile == "" {
		v.lowerFile = strings.ToLower(v.filePath + " " + v.args)
	}
	return v.lowerFile
}

func (v *evalView) arguments() []string {
	if v.argsFields == nil {
		v.argsFields = strings.Fields(v.args)
	}
	return v.argsFields
}

func (v *evalView) tokens() []string {
	if v.hayFields == nil {
		v.hayFields = strings.Fields(v.hay())
		for i, t := range v.hayFields {
			v.hayFields[i] = strings.Trim(t, "\"'`()[]{}<>,;|&")
		}
	}
	return v.hayFields
}

func evaluate(evt *models.RuntimeEvent) (DetectionMatch, bool) {
	v := newEvalView(evt)
	if v.isReverseShell() {
		return ruleCatalog[RuleReverseShell], true
	}
	if v.isContainerEscape() {
		return ruleCatalog[RuleContainerEscape], true
	}
	if v.isMemfdExec() {
		return ruleCatalog[RuleMemfdExec], true
	}
	if v.isOffensiveTooling() {
		return ruleCatalog[RuleOffensiveTooling], true
	}
	if v.isCryptoMiner() {
		return ruleCatalog[RuleCryptoMiner], true
	}
	if v.isCredentialAccess() {
		return ruleCatalog[RuleCredentialAccess], true
	}
	if v.isUnexpectedPrivEsc() {
		return ruleCatalog[RuleUnexpectedPrivEsc], true
	}
	if v.isSuspiciousOutbound() {
		return ruleCatalog[RuleSuspiciousOutbound], true
	}
	return DetectionMatch{}, false
}

func (v *evalView) isReverseShell() bool {
	hay := v.hay()
	if strings.Contains(hay, "/dev/tcp/") || strings.Contains(hay, "/dev/udp/") {
		return true
	}
	if hasInteractiveShell(v.tokens()) {
		return true
	}
	if hasCommandToken(v.tokens(), "nc", "ncat", "netcat") &&
		(hasExactToken(v.tokens(), "-e") || hasExactToken(v.tokens(), "-c") ||
			hasExactToken(v.tokens(), "--exec") || hasExactToken(v.tokens(), "--sh-exec")) {
		return true
	}
	if hasCommandToken(v.tokens(), "socat") && strings.Contains(hay, "exec:") {
		return true
	}
	if hasCommandToken(v.tokens(), "python", "python3") && strings.Contains(hay, "socket") {
		if strings.Contains(hay, "dup2") || strings.Contains(hay, "pty.spawn") ||
			(strings.Contains(hay, "subprocess") && strings.Contains(hay, "connect")) {
			return true
		}
	}
	if hasCommandToken(v.tokens(), "perl") && strings.Contains(hay, "socket") &&
		(strings.Contains(hay, "exec") || strings.Contains(hay, "/bin/sh")) {
		return true
	}
	if hasCommandToken(v.tokens(), "php") && strings.Contains(hay, "fsockopen") &&
		(strings.Contains(hay, "exec") || strings.Contains(hay, "proc_open") || strings.Contains(hay, "/bin/sh")) {
		return true
	}
	if hasCommandToken(v.tokens(), "mkfifo") &&
		(hasCommandToken(v.tokens(), "nc", "ncat", "telnet") || strings.Contains(hay, "/bin/sh")) {
		return true
	}
	return false
}

func (v *evalView) isContainerEscape() bool {
	hay := v.hay()
	if hasCommandToken(v.tokens(), "nsenter") && nsenterTargetRe.MatchString(hay) {
		return true
	}
	if hasCommandToken(v.tokens(), "mount") &&
		(strings.Contains(hay, "/proc/1/root") || strings.Contains(hay, "release_agent")) {
		return true
	}
	if v.evt.ContainerID != "" {
		combined := v.fileHay()
		if strings.Contains(combined, "/var/run/docker.sock") ||
			strings.Contains(combined, "/run/docker.sock") ||
			strings.Contains(combined, "/run/containerd/containerd.sock") {
			return true
		}
	}
	return false
}

func (v *evalView) isMemfdExec() bool {
	if v.evt.Kind != "" && v.evt.Kind != models.RuntimeKindExec {
		return false
	}
	exe := v.evt.Exe
	if strings.HasPrefix(exe, "/memfd:") || strings.Contains(exe, "memfd:") || strings.HasPrefix(exe, "/dev/shm/") {
		return true
	}
	if fields := v.arguments(); len(fields) > 0 && strings.HasPrefix(fields[0], "/dev/shm/") {
		return true
	}
	return false
}

func (v *evalView) isCryptoMiner() bool {
	hay := v.hay()
	for _, marker := range cryptoMinerMarkers {
		if strings.Contains(hay, marker) {
			return true
		}
	}
	return false
}

func (v *evalView) isCredentialAccess() bool {
	if v.hasAnyBinary(credentialTrustedBinaries) {
		return false
	}
	hay := v.fileHay()
	if strings.Contains(hay, "/etc/shadow") || strings.Contains(hay, "/etc/gshadow") ||
		strings.Contains(hay, "/etc/security/opasswd") {
		return true
	}
	for _, tok := range strings.Fields(hay) {
		tok = strings.Trim(tok, "\"'`()[]{}<>,;|&")
		if strings.HasPrefix(tok, "/root/.ssh/id_") && !strings.HasSuffix(tok, ".pub") {
			return true
		}
	}
	return false
}

func (v *evalView) isUnexpectedPrivEsc() bool {
	if v.evt.Kind != models.RuntimeKindPrivEsc || v.evt.UID != 0 {
		return false
	}
	return !v.hasAnyBinary(privEscTrustedBinaries)
}

func (v *evalView) isSuspiciousOutbound() bool {
	if v.evt.Kind != models.RuntimeKindNetConnect || !IsPublicIP(v.evt.DestIP) {
		return false
	}
	for _, name := range [...]string{v.baseComm, v.baseExe} {
		if _, ok := suspiciousOutboundDaemons[name]; ok {
			return true
		}
	}
	return false
}

// argsLauncherCommands can run another program named in their arguments.
var argsLauncherCommands = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ash": {}, "ksh": {},
	"python": {}, "python3": {}, "perl": {}, "ruby": {}, "php": {},
	"env": {}, "sudo": {}, "nohup": {}, "timeout": {}, "nice": {},
	"setsid": {}, "strace": {}, "xargs": {},
}

func (v *evalView) isOffensiveTooling() bool {
	switch v.evt.Kind {
	case "", models.RuntimeKindExec, models.RuntimeKindNetConnect, models.RuntimeKindFileOpen:
	default:
		return false
	}
	if offensiveToolMatch(v.evt.Comm) != "" || offensiveToolMatch(v.evt.Exe) != "" {
		return true
	}
	if v.evt.Kind != "" && v.evt.Kind != models.RuntimeKindExec {
		return false
	}
	fields := v.arguments()
	if len(fields) == 0 {
		return false
	}
	if offensiveToolMatch(fields[0]) != "" {
		return true
	}
	if _, ok := argsLauncherCommands[baseName(fields[0])]; !ok {
		return false
	}
	for _, field := range fields[1:] {
		if offensiveToolMatch(field) != "" {
			return true
		}
	}
	return false
}

// offensiveToolMatch reports the canonical tool name for a basename, allowing suffixes like "pspy64" or "ligolo-ng".
func offensiveToolMatch(raw string) string {
	name := normalizeToolName(raw)
	if name == "" {
		return ""
	}
	if _, ok := offensiveToolingBinaries[name]; ok {
		return name
	}
	for tool := range offensiveToolingBinaries {
		if !strings.HasPrefix(name, tool) {
			continue
		}
		rest := name[len(tool):]
		if rest == "" || !isASCIILetter(rest[0]) {
			return tool
		}
	}
	return ""
}

// nonExecutableExtensions are argument file types that never indicate an executed tool.
var nonExecutableExtensions = map[string]struct{}{
	".log": {}, ".txt": {}, ".md": {}, ".yml": {}, ".yaml": {}, ".json": {},
	".conf": {}, ".cfg": {}, ".ini": {}, ".gz": {}, ".tar": {}, ".zip": {},
	".service": {}, ".unit": {}, ".1": {}, ".8": {},
}

func normalizeToolName(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "\"'`()[]{}<>,;|&")
	if raw == "" {
		return ""
	}
	raw = strings.TrimSuffix(raw, " (deleted)")
	raw = strings.ToLower(filepath.Base(raw))
	if ext := filepath.Ext(raw); ext != "" {
		if _, blocked := nonExecutableExtensions[ext]; blocked {
			return ""
		}
	}
	for _, suffix := range []string{".sh", ".py", ".pl", ".rb", ".elf", ".exe", ".bin"} {
		raw = strings.TrimSuffix(raw, suffix)
	}
	return raw
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// NormalizeCanaryPaths cleans, deduplicates, and rejects empty, relative, or root canary paths.
func NormalizeCanaryPaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		clean := cleanCanaryPath(raw)
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

// ValidateCanaryPaths validates, cleans, and deduplicates POSIX canary paths.
func ValidateCanaryPaths(paths []string) ([]string, error) {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if hasControlChar(trimmed) || strings.Contains(trimmed, "\\") || !strings.HasPrefix(trimmed, "/") {
			msg := fmt.Sprintf("invalid canary path %q: must be an absolute POSIX path without control characters or backslashes", trimmed)
			if len(trimmed) >= 3 && isASCIILetter(trimmed[0]) && trimmed[1] == ':' && (trimmed[2] == '/' || trimmed[2] == '\\') {
				msg += " (Git Bash path conversion detected; set MSYS_NO_PATHCONV=1)"
			}
			return nil, fmt.Errorf("%s", msg)
		}
		clean := path.Clean(trimmed)
		if clean == "/" || !strings.HasPrefix(clean, "/") {
			return nil, fmt.Errorf("invalid canary path %q: must be an absolute POSIX path other than /", trimmed)
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out, nil
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// cleanCanaryPath returns a cleaned absolute POSIX path, or "" when invalid.
func cleanCanaryPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	clean := path.Clean(trimmed)
	if !strings.HasPrefix(clean, "/") || clean == "/" {
		return ""
	}
	return clean
}

// openatAllowedPrefixes returns the kernel openat prefix allowlist including any custom canaries.
func openatAllowedPrefixes(canaries []string) []string {
	prefixes := []string{"/etc/", "/root/", "/home/", "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/", "/tmp/", "/dev/shm/", "/memfd"}
	limit := len(prefixes) + 16
paths:
	for _, raw := range canaries {
		p := cleanCanaryPath(raw)
		if p == "" {
			continue
		}
		for _, prefix := range prefixes {
			if strings.HasPrefix(p, prefix) {
				continue paths
			}
		}
		if len(prefixes) == limit {
			return []string{"/"}
		}
		prefixes = append(prefixes, p[:min(len(p), 16)])
	}
	return prefixes
}

// MatchesCanaryPath reports the canary path matched by filePath on an exact or directory-prefix basis.
func MatchesCanaryPath(filePath string, canaryPaths []string) (string, bool) {
	return matchesNormalizedCanaryPath(filePath, NormalizeCanaryPaths(canaryPaths))
}

func matchesNormalizedCanaryPath(filePath string, canaryPaths []string) (string, bool) {
	cleanFile := path.Clean(strings.TrimSpace(filePath))
	if cleanFile == "/" || cleanFile == "." {
		return "", false
	}
	for _, cleanCanary := range canaryPaths {
		if cleanFile == cleanCanary || strings.HasPrefix(cleanFile, cleanCanary+"/") {
			return cleanCanary, true
		}
	}
	return "", false
}

// EvaluateCanaryAccess flags file_open events that touch a configured canary trap.
func EvaluateCanaryAccess(evt *models.RuntimeEvent, canaryPaths []string) (DetectionMatch, string, bool) {
	if evt == nil || evt.Kind != models.RuntimeKindFileOpen {
		return DetectionMatch{}, "", false
	}
	return evaluateCanaryAccessNormalized(evt, NormalizeCanaryPaths(canaryPaths))
}

func evaluateCanaryAccessNormalized(evt *models.RuntimeEvent, canaryPaths []string) (DetectionMatch, string, bool) {
	if evt == nil || evt.Kind != models.RuntimeKindFileOpen || len(canaryPaths) == 0 {
		return DetectionMatch{}, "", false
	}
	if baseName(evt.Comm) == "vulnfrog-agent" || baseName(evt.Exe) == "vulnfrog-agent" {
		return DetectionMatch{}, "", false
	}
	matched, ok := matchesNormalizedCanaryPath(evt.FilePath, canaryPaths)
	if !ok {
		return DetectionMatch{}, "", false
	}
	match := ruleCatalog[RuleCanaryAccess]
	evt.RuleID = match.RuleID
	evt.RuleTitle = match.Title
	evt.MITRETechnique = match.MITRETechnique
	evt.Severity = models.SeverityCritical
	return match, matched, true
}

func baseName(raw string) string {
	raw = strings.TrimSuffix(strings.TrimSpace(raw), " (deleted)")
	if raw == "" {
		return ""
	}
	return strings.ToLower(filepath.Base(raw))
}

// isPasswdPath reports whether raw resolves to /etc/passwd.
func isPasswdPath(raw string) bool {
	return cleanCanaryPath(raw) == "/etc/passwd"
}

func lowerAll(parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			kept = append(kept, p)
		}
	}
	return strings.ToLower(strings.Join(kept, " "))
}

func binaryNames(evt *models.RuntimeEvent) []string {
	var names []string
	for _, p := range []string{evt.Comm, evt.Exe} {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		names = append(names, strings.ToLower(filepath.Base(p)))
	}
	return names
}

func (v *evalView) hasAnyBinary(set map[string]struct{}) bool {
	name := v.baseComm
	if exe := strings.TrimSuffix(v.exe, " (deleted)"); exe != "" {
		if !trustedBinaryPath(exe) {
			return false
		}
		name = v.baseExe
		if exe != v.exe {
			name = strings.ToLower(filepath.Base(exe))
		}
	}
	_, ok := set[name]
	return ok
}

func trustedBinaryPath(exe string) bool {
	if exe == "/usr/local/bin/vulnfrog-agent" {
		return true
	}
	for _, prefix := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/", "/usr/lib/", "/usr/libexec/", "/lib/systemd/"} {
		if strings.HasPrefix(exe, prefix) {
			return true
		}
	}
	return false
}

var interactiveShells = map[string]struct{}{"sh": {}, "bash": {}, "dash": {}, "ash": {}, "zsh": {}}

func hasInteractiveShell(fields []string) bool {
	for i, token := range fields {
		if token == "" {
			continue
		}
		if _, ok := interactiveShells[filepath.Base(token)]; !ok {
			continue
		}
		for _, flag := range fields[i+1:] {
			if flag == "-i" || flag == "-ic" || flag == "-li" {
				return true
			}
			if !strings.HasPrefix(flag, "-") {
				break
			}
		}
	}
	return false
}

func hasCommandToken(fields []string, names ...string) bool {
	for _, tok := range fields {
		if tok == "" {
			continue
		}
		base := filepath.Base(tok)
		for _, name := range names {
			if base == name {
				return true
			}
		}
	}
	return false
}

func hasExactToken(fields []string, want string) bool {
	for _, tok := range fields {
		if tok == want {
			return true
		}
	}
	return false
}

// EventToLogEvent converts a runtime event into the canonical security log shape.
func EventToLogEvent(evt models.RuntimeEvent) models.SecurityLogEvent {
	evt.Args = collectors.RedactProcessArgs(evt.Args)
	sev := evt.Severity
	if sev == "" {
		sev = models.SeverityInfo
	}
	out := models.SecurityLogEvent{
		ID:          evt.ID,
		WorkspaceID: evt.WorkspaceID,
		HostID:      evt.HostID,
		Hostname:    evt.Hostname,
		Timestamp:   evt.Timestamp,
		Source:      "ebpf",
		Category:    evt.Kind,
		Severity:    sev,
		Process:     evt.Comm,
		SrcIP:       evt.DestIP,
	}
	if evt.UID == 0 {
		out.Actor = "root"
	} else {
		out.Actor = fmt.Sprintf("uid:%d", evt.UID)
	}
	out.Message = runtimeEventMessage(evt)
	out.Fields = runtimeEventFields(evt)
	return out
}

// LogEventToRuntimeEvent reconstructs a runtime event from a stored security log.
func LogEventToRuntimeEvent(ev models.SecurityLogEvent) models.RuntimeEvent {
	sev := ev.Severity
	if sev == "" {
		sev = models.SeverityInfo
	}
	evt := models.RuntimeEvent{
		ID:          ev.ID,
		WorkspaceID: ev.WorkspaceID,
		HostID:      ev.HostID,
		Hostname:    ev.Hostname,
		Timestamp:   ev.Timestamp,
		Kind:        ev.Category,
		Severity:    sev,
		Comm:        ev.Process,
		DestIP:      ev.SrcIP,
	}
	if ev.Fields == nil {
		return evt
	}
	if v := ev.Fields["kind"]; v != "" {
		evt.Kind = v
	}
	if v := ev.Fields["comm"]; v != "" {
		evt.Comm = v
	}
	if v := ev.Fields["dest_ip"]; v != "" {
		evt.DestIP = v
	}
	evt.RuleID = ev.Fields["rule_id"]
	evt.RuleTitle = ev.Fields["rule_title"]
	evt.MITRETechnique = ev.Fields["mitre_technique"]
	evt.Exe = ev.Fields["exe"]
	evt.Args = ev.Fields["args"]
	evt.ContainerID = ev.Fields["container_id"]
	evt.FilePath = ev.Fields["file_path"]
	evt.SensorMode = ev.Fields["sensor_mode"]
	evt.PID = uint32(parseFieldUint(ev.Fields["pid"], 32))
	evt.PPID = uint32(parseFieldUint(ev.Fields["ppid"], 32))
	evt.UID = uint32(parseFieldUint(ev.Fields["uid"], 32))
	evt.DestPort = uint16(parseFieldUint(ev.Fields["dest_port"], 16))
	return evt
}

func runtimeEventMessage(evt models.RuntimeEvent) string {
	var b strings.Builder
	switch {
	case evt.RuleTitle != "":
		b.WriteString(evt.RuleTitle)
		b.WriteString(": ")
	case evt.RuleID != "":
		b.WriteString(evt.RuleID)
		b.WriteString(": ")
	}
	proc := evt.Comm
	if proc == "" {
		proc = evt.Exe
	}
	if proc == "" {
		proc = "unknown process"
	}
	b.WriteString(proc)
	if args := evt.Args; args != "" {
		b.WriteString(" ")
		b.WriteString(args)
	}
	if evt.FilePath != "" {
		b.WriteString(" file=")
		b.WriteString(evt.FilePath)
	}
	if evt.DestIP != "" {
		b.WriteString(" -> ")
		b.WriteString(evt.DestIP)
		if evt.DestPort != 0 {
			b.WriteString(":")
			b.WriteString(strconv.FormatUint(uint64(evt.DestPort), 10))
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func runtimeEventFields(evt models.RuntimeEvent) map[string]string {
	fields := make(map[string]string)
	set := func(key, value string) {
		if value != "" {
			fields[key] = value
		}
	}
	set("rule_id", evt.RuleID)
	set("rule_title", evt.RuleTitle)
	set("mitre_technique", evt.MITRETechnique)
	if evt.PID != 0 {
		set("pid", strconv.FormatUint(uint64(evt.PID), 10))
	}
	if evt.PPID != 0 {
		set("ppid", strconv.FormatUint(uint64(evt.PPID), 10))
	}
	set("uid", strconv.FormatUint(uint64(evt.UID), 10))
	set("comm", evt.Comm)
	set("exe", evt.Exe)
	set("args", evt.Args)
	set("container_id", evt.ContainerID)
	set("dest_ip", evt.DestIP)
	if evt.DestPort != 0 {
		set("dest_port", strconv.FormatUint(uint64(evt.DestPort), 10))
	}
	set("file_path", evt.FilePath)
	set("sensor_mode", evt.SensorMode)
	if len(fields) == 0 {
		return nil
	}
	return fields
}

func parseFieldUint(raw string, bits int) uint64 {
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseUint(raw, 10, bits)
	if err != nil {
		return 0
	}
	return v
}
