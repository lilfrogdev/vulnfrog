package ebpf

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	RuleReverseShell       = "runtime-reverse-shell"
	RuleContainerEscape    = "runtime-container-escape"
	RuleMemfdExec          = "runtime-memfd-exec"
	RuleCryptoMiner        = "runtime-crypto-miner"
	RuleCredentialAccess   = "runtime-credential-access"
	RuleUnexpectedPrivEsc  = "runtime-unexpected-privesc"
	RuleSuspiciousOutbound = "runtime-suspicious-outbound"
	RuleSuspiciousDNS      = "runtime-suspicious-dns"
	RuleUnexpectedBind     = "runtime-unexpected-bind"
	RuleAgenticReconBurst  = "runtime-agentic-recon-burst"
	RuleAgenticExploitLoop = "runtime-agentic-exploit-loop"
	RuleOffensiveTooling   = "runtime-offensive-tooling"
	RuleAgenticAttackChain = "runtime-agentic-attack-chain"
	RuleCanaryAccess       = "runtime-canary-access"
	RuleProcessMasquerade  = "runtime-process-masquerade"
	RulePreloadPersistence = "runtime-preload-persistence"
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
	RuleSuspiciousDNS: {
		RuleID:         RuleSuspiciousDNS,
		Title:          "Suspicious DNS tunneling or non-resolver DNS activity detected",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1048.003",
		Description:    "A DNS tunneling tool executed or an untrusted process contacted a public DNS server, consistent with exfiltration or command-and-control.",
		Remediation:    "Identify the process and destination, block unauthorized DNS egress, and review resolver configuration.",
	},
	RuleUnexpectedBind: {
		RuleID:         RuleUnexpectedBind,
		Title:          "Unexpected network bind by shell or utility",
		Severity:       models.SeverityHigh,
		MITRETechnique: "T1571",
		Description:    "A shell, interpreter, or network utility bound a listening port, which may indicate a reverse shell or backdoor.",
		Remediation:    "Terminate the process, identify its parent process, and inspect the bound address and port.",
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
	RuleProcessMasquerade: {
		RuleID:         RuleProcessMasquerade,
		Title:          "Process masquerading as kernel thread or system daemon",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1036.004",
		Description:    "A process with a confirmed executable path used a kernel thread or system daemon name to disguise its identity.",
		Remediation:    "Terminate the process, inspect its executable and parent process, and verify host integrity.",
	},
	RulePreloadPersistence: {
		RuleID:         RulePreloadPersistence,
		Title:          "Persistence file write attempt detected",
		Severity:       models.SeverityCritical,
		MITRETechnique: "T1574.006",
		Description:    "A process performed a syscall-entry write attempt on a persistence file, indicating persistence write intent.",
		Remediation:    "Review the process and target file, revert unauthorized changes, and restrict write access to persistence locations.",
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
	"sshd-session": {}, "sshd-auth": {},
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

var dnsTunnelBinaries = map[string]struct{}{
	"iodine": {}, "iodined": {}, "dnscat": {}, "dnscat2": {},
	"dns2tcp": {}, "dns2tcpc": {}, "godoh": {},
}

var trustedDNSResolvers = map[string]struct{}{
	"systemd-resolved": {}, "systemd-resolve": {}, "dnsmasq": {}, "unbound": {},
	"named": {}, "bind9": {}, "coredns": {}, "chronyd": {}, "ntpd": {},
	"networkmanager": {}, "systemd-networkd": {}, "systemd-network": {}, "vulnfrog-agent": {},
}

var bindUtilityBinaries = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "ash": {}, "zsh": {},
	"nc": {}, "ncat": {}, "netcat": {}, "socat": {},
	"python": {}, "python3": {}, "perl": {}, "php": {}, "ruby": {},
	"curl": {}, "wget": {},
}

var containerEscapeMarkers = []string{
	"/proc/1/ns/", "/proc/1/root", "release_agent", "notify_on_release", "core_pattern", "uevent_helper",
}

var unshareEscapeFlags = map[string]struct{}{
	"-r": {}, "--map-root-user": {}, "-U": {}, "-m": {}, "-p": {}, "-n": {},
	"--user": {}, "--mount": {}, "--pid": {}, "--net": {},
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

var spoofedSystemDaemons = map[string]struct{}{
	"redis-server": {}, "sshd": {}, "nginx": {}, "postgres": {},
	"mysqld": {}, "mariadbd": {}, "systemd": {}, "dockerd": {}, "containerd": {},
}

var persistenceWriterBinaries = map[string]struct{}{
	"dpkg": {}, "rpm": {}, "apk": {}, "apt": {}, "apt-get": {},
	"dnf": {}, "yum": {}, "systemd": {}, "vulnfrog-agent": {},
}

var benignHiddenParents = map[string]struct{}{
	".cargo": {}, ".rustup": {}, ".nvm": {}, ".pyenv": {}, ".rbenv": {},
	".asdf": {}, ".local": {}, ".vscode-server": {}, ".cursor-server": {},
	".cache": {}, ".npm": {}, ".pnpm": {}, ".nix-profile": {}, ".venv": {},
	".conda": {}, ".sdkman": {}, ".gradle": {}, ".m2": {}, ".go": {},
	".docker": {}, ".volta": {}, ".bun": {}, ".deno": {}, ".mise": {},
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

type EvalContext struct {
	HostDNSResolvers  []string
	RuntimeExceptions []models.RuntimeException
	HostID            string
	HostTags          map[string]string
	Now               time.Time
}

func (ctx EvalContext) exceptionFor(evt *models.RuntimeEvent, ruleID string) *models.RuntimeException {
	ex, _ := MatchRuntimeException(evt, ruleID, ctx.HostID, ctx.HostTags, ctx.RuntimeExceptions, ctx.Now)
	return ex
}

// EvaluateEvent applies the runtime detection rules to evt in priority order.
func EvaluateEvent(evt *models.RuntimeEvent) (DetectionMatch, bool) {
	return EvaluateEventWithContext(evt, nil, EvalContext{})
}

// MatchesAllowlist reports whether evt matches any unscoped allowlist entry.
func MatchesAllowlist(evt *models.RuntimeEvent, allowlist []string) bool {
	if evt == nil || len(allowlist) == 0 {
		return false
	}
	return newAllowlistMatcher(evt).matchesUnscoped(allowlist)
}

// MatchesAllowlistForRule reports whether any entry matches evt and is unscoped or scoped to ruleID.
func MatchesAllowlistForRule(evt *models.RuntimeEvent, ruleID string, allowlist []string) bool {
	if evt == nil || len(allowlist) == 0 {
		return false
	}
	m := newAllowlistMatcher(evt)
	ruleID = strings.ToLower(strings.TrimSpace(ruleID))
	for _, raw := range allowlist {
		scope, matcher := parseAllowlistEntry(raw)
		if matcher == "" {
			continue
		}
		if scope != "" && (ruleID == "" || scope != ruleID) {
			continue
		}
		if m.matchPattern(matcher) {
			return true
		}
	}
	return false
}

func parseAllowlistEntry(raw string) (ruleScope, matcher string) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return "", ""
	}
	if idx := strings.IndexByte(entry, ':'); idx > 0 {
		prefix := entry[:idx]
		if !strings.ContainsAny(prefix, "/ \t\r\n") {
			lower := strings.ToLower(prefix)
			if _, ok := ruleCatalog[lower]; ok {
				if lower == RuleCanaryAccess || lower == RuleAgenticAttackChain {
					return "", ""
				}
				rest := strings.TrimSpace(entry[idx+1:])
				if rest == "" {
					return "", ""
				}
				return lower, rest
			}
		}
	}
	return "", entry
}

func hasPathGlob(s string) bool {
	return strings.ContainsAny(s, "*?[]")
}

func wildcardLiteralCount(seg string) int {
	count := 0
	inClass := false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if inClass {
			if c == ']' {
				inClass = false
			}
			continue
		}
		switch c {
		case '[':
			inClass = true
		case '*', '?', ']':
		default:
			count++
		}
	}
	return count
}

// ValidateRuntimeAllowlistEntry rejects malformed or overly broad allowlist entries.
func ValidateRuntimeAllowlistEntry(raw string) error {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return nil
	}
	if hasControlChar(entry) {
		return fmt.Errorf("invalid runtime allowlist entry %q: control characters are not allowed", entry)
	}
	_, pattern := parseAllowlistEntry(entry)
	if pattern == "" {
		return nil
	}
	pathPart := pattern
	if idx := allowlistPathArgsSeparator(pattern); idx >= 0 {
		pathPart = pattern[:idx]
	}
	if _, err := netip.ParseAddr(pattern); err == nil {
		return nil
	}
	if _, err := netip.ParseAddrPort(pattern); err == nil {
		return nil
	}
	if !hasPathGlob(pathPart) {
		return nil
	}
	if _, err := parseAllowlistPathGlob(pathPart); err != nil {
		return fmt.Errorf("invalid runtime allowlist entry %q: %v", entry, err)
	}
	return nil
}

func hasSlashInCharClass(seg string) bool {
	inClass := false
	for i := 0; i < len(seg); i++ {
		switch seg[i] {
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if inClass {
				return true
			}
		}
	}
	return false
}

func parseAllowlistPathGlob(pattern string) ([]string, error) {
	if !strings.HasPrefix(pattern, "/") || strings.Contains(pattern, "\\") ||
		strings.Contains(pattern, "..") || strings.Contains(pattern, "**") {
		return nil, fmt.Errorf("path globs must be clean absolute POSIX paths without traversal")
	}
	if pattern != path.Clean(pattern) {
		return nil, fmt.Errorf("path glob must be normalized")
	}
	if hasSlashInCharClass(pattern) {
		return nil, fmt.Errorf("malformed path pattern")
	}
	segs := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	if len(segs) < 2 || hasPathGlob(segs[0]) {
		return nil, fmt.Errorf("path glob is too broad")
	}
	wildSegs := 0
	for _, seg := range segs {
		if !hasPathGlob(seg) {
			continue
		}
		wildSegs++
		if wildSegs > 1 || wildcardLiteralCount(seg) < 2 {
			return nil, fmt.Errorf("path glob is too broad")
		}
		if _, err := path.Match(seg, "a"); err != nil {
			return nil, fmt.Errorf("malformed path pattern")
		}
	}
	return segs, nil
}

// ValidateRuntimeAllowlist trims, validates, and deduplicates runtime allowlist entries.
func ValidateRuntimeAllowlist(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if err := ValidateRuntimeAllowlistEntry(entry); err != nil {
			return nil, err
		}
		key := AllowlistDedupKey(entry)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, entry)
	}
	return out, nil
}

// AllowlistDedupKey returns a case-normalized deduplication key for an allowlist entry.
func AllowlistDedupKey(raw string) string {
	entry := strings.TrimSpace(raw)
	scope, pattern := "", entry
	if idx := strings.IndexByte(entry, ':'); idx > 0 {
		prefix := entry[:idx]
		if !strings.ContainsAny(prefix, "/ \t\r\n") && strings.HasPrefix(strings.ToLower(prefix), "runtime-") {
			scope = strings.ToLower(prefix)
			pattern = strings.TrimSpace(entry[idx+1:])
		}
	}
	pathPart := pattern
	if idx := allowlistPathArgsSeparator(pattern); idx >= 0 {
		pathPart = pattern[:idx]
	}
	if strings.HasPrefix(pattern, "/") && (allowlistPathArgsSeparator(pattern) >= 0 || hasPathGlob(pathPart)) {
		if scope != "" {
			return scope + ":" + pattern
		}
		return pattern
	}
	return strings.ToLower(entry)
}

func matchAllowlistPathGlobSegs(patSegs []string, candidate string) bool {
	candidate = cleanExePath(candidate)
	if candidate == "" || !strings.HasPrefix(candidate, "/") || candidate != path.Clean(candidate) {
		return false
	}
	candSegs := strings.Split(strings.TrimPrefix(candidate, "/"), "/")
	if len(candSegs) != len(patSegs) {
		return false
	}
	for i, pat := range patSegs {
		if !hasPathGlob(pat) && !strings.Contains(pat, "\\") {
			if candSegs[i] != pat {
				return false
			}
			continue
		}
		ok, err := path.Match(pat, candSegs[i])
		if err != nil || !ok {
			return false
		}
	}
	return true
}

func partitionAllowlist(allowlist []string) (unscoped []string, scoped map[string][]string) {
	for _, raw := range allowlist {
		scope, matcher := parseAllowlistEntry(raw)
		if matcher == "" {
			continue
		}
		if scope == "" {
			unscoped = append(unscoped, matcher)
			continue
		}
		if scoped == nil {
			scoped = make(map[string][]string)
		}
		scoped[scope] = append(scoped[scope], matcher)
	}
	return unscoped, scoped
}

type allowlistMatcher struct {
	evt         *models.RuntimeEvent
	initialized bool
	comm        string
	exe         string
	filePath    string
	execKind    bool
	destAddr    string
	destValid   bool
	firstArg    string
	firstArgSet bool
	rawArgs     []string
	rawArgsSet  bool
	rawArgsOK   bool
	rawExe      string
	rawExeSet   bool
	rawExeOK    bool
	rawExeKnown bool
}

func newAllowlistMatcher(evt *models.RuntimeEvent) *allowlistMatcher {
	return &allowlistMatcher{evt: evt}
}

func (m *allowlistMatcher) init() {
	if m.initialized {
		return
	}
	m.initialized = true
	m.comm = strings.ToLower(strings.TrimSpace(m.evt.Comm))
	m.exe = strings.ToLower(strings.TrimSpace(m.evt.Exe))
	m.filePath = strings.ToLower(strings.TrimSpace(m.evt.FilePath))
	m.execKind = m.evt.Kind == "" || m.evt.Kind == models.RuntimeKindExec
	if addr, err := netip.ParseAddr(strings.TrimSpace(m.evt.DestIP)); err == nil {
		m.destAddr = addr.Unmap().String()
		m.destValid = true
	}
}

func (m *allowlistMatcher) rawArgumentFields() ([]string, bool) {
	if !m.rawArgsSet {
		m.rawArgsSet = true
		raw := m.evt.Args
		if isTruncatedOrControlArgs(raw) {
			m.rawArgsOK = false
			return nil, false
		}
		m.rawArgsOK = true
		m.rawArgs = strings.Fields(strings.TrimSpace(raw))
	}
	return m.rawArgs, m.rawArgsOK
}

func (m *allowlistMatcher) rawExecutable() (string, bool) {
	if !m.rawExeSet {
		m.rawExeSet = true
		trimmed := strings.TrimSpace(m.evt.Exe)
		if trimmed == "" {
			return "", false
		}
		m.rawExeKnown = true
		exe := strings.TrimSuffix(trimmed, " (deleted)")
		if exe != "" && exe == path.Clean(exe) {
			m.rawExe = exe
			m.rawExeOK = true
		}
	}
	return m.rawExe, m.rawExeOK
}

func (m *allowlistMatcher) matchesPatterns(patterns []string) bool {
	if m == nil || m.evt == nil {
		return false
	}
	for _, pattern := range patterns {
		if m.matchPattern(pattern) {
			return true
		}
	}
	return false
}

func (m *allowlistMatcher) matchesUnscoped(allowlist []string) bool {
	for _, raw := range allowlist {
		scope, matcher := parseAllowlistEntry(raw)
		if scope != "" || matcher == "" {
			continue
		}
		if m.matchPattern(matcher) {
			return true
		}
	}
	return false
}

func (m *allowlistMatcher) matchesScoped(ruleID string, allowlist []string) bool {
	ruleID = strings.ToLower(strings.TrimSpace(ruleID))
	if ruleID == "" {
		return false
	}
	for _, raw := range allowlist {
		scope, matcher := parseAllowlistEntry(raw)
		if scope == "" || matcher == "" || scope != ruleID {
			continue
		}
		if m.matchPattern(matcher) {
			return true
		}
	}
	return false
}

func (m *allowlistMatcher) matchPattern(rawMatcher string) bool {
	if m == nil || m.evt == nil {
		return false
	}
	pattern := strings.TrimSpace(rawMatcher)
	if pattern == "" {
		return false
	}
	m.init()
	if strings.HasPrefix(pattern, "/") {
		if idx := allowlistPathArgsSeparator(pattern); idx >= 0 {
			return m.matchPathWithArgs(pattern[:idx], strings.Fields(pattern[idx:]))
		}
		if hasPathGlob(pattern) {
			return m.matchPathGlob(pattern)
		}
		return m.matchPathPrefix(strings.ToLower(pattern))
	}
	if patAddr, err := netip.ParseAddr(pattern); err == nil {
		return m.destValid && m.destAddr == patAddr.Unmap().String()
	}
	if patAP, err := netip.ParseAddrPort(pattern); err == nil {
		return m.destValid && m.evt.DestPort != 0 && m.destAddr == patAP.Addr().Unmap().String() && m.evt.DestPort == patAP.Port()
	}
	lower := strings.ToLower(pattern)
	if m.comm != "" && m.comm == lower {
		return true
	}
	if m.exe != "" {
		base := strings.ToLower(filepath.Base(strings.TrimSuffix(m.exe, " (deleted)")))
		if base == lower {
			return true
		}
	}
	return false
}

func allowlistPathArgsSeparator(pattern string) int {
	best := -1
	for _, sep := range []string{" -", "\t-"} {
		if idx := strings.Index(pattern, sep); idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}
	return best
}

func (m *allowlistMatcher) matchPathPrefix(pattern string) bool {
	if pattern == "" {
		return false
	}
	if strings.HasPrefix(m.exe, pattern) || strings.HasPrefix(m.filePath, pattern) {
		return true
	}
	if m.execKind {
		if !m.firstArgSet {
			m.firstArgSet = true
			fields := strings.Fields(strings.ToLower(strings.TrimSpace(m.evt.Args)))
			if len(fields) > 0 {
				m.firstArg = fields[0]
			}
		}
		if m.firstArg != "" && strings.HasPrefix(m.firstArg, pattern) {
			return true
		}
	}
	return false
}

func (m *allowlistMatcher) matchPathWithArgs(pathPrefix string, wantArgs []string) bool {
	if pathPrefix == "" || len(wantArgs) == 0 || !m.execKind {
		return false
	}
	argsFields, ok := m.rawArgumentFields()
	if !ok {
		return false
	}
	glob := hasPathGlob(pathPrefix)
	var patSegs []string
	if glob {
		var err error
		patSegs, err = parseAllowlistPathGlob(pathPrefix)
		if err != nil {
			return false
		}
	}
	pathMatches := func(candidate string) bool {
		if glob {
			return matchAllowlistPathGlobSegs(patSegs, candidate)
		}
		return strings.HasPrefix(candidate, pathPrefix)
	}
	exe, exeOK := m.rawExecutable()
	if m.rawExeKnown {
		if !exeOK || !pathMatches(exe) {
			return false
		}
	} else {
		if len(argsFields) == 0 {
			return false
		}
		arg0 := argsFields[0]
		if arg0 != path.Clean(arg0) || !pathMatches(arg0) {
			return false
		}
	}
	tail := argsFields
	if len(tail) > 0 {
		first := tail[0]
		strip := pathMatches(first)
		if m.rawExeKnown {
			strip = first == exe || (!strings.Contains(first, "/") && first == filepath.Base(exe))
		}
		if strip {
			tail = tail[1:]
		}
	}
	if len(tail) != len(wantArgs) {
		return false
	}
	for i := range wantArgs {
		if tail[i] != wantArgs[i] {
			return false
		}
	}
	return true
}

func (m *allowlistMatcher) matchPathGlob(pattern string) bool {
	patSegs, err := parseAllowlistPathGlob(pattern)
	if err != nil {
		return false
	}
	if isTruncatedOrControlArgs(m.evt.Args) {
		return false
	}
	if filePath := strings.TrimSpace(m.evt.FilePath); filePath != "" && matchAllowlistPathGlobSegs(patSegs, filePath) {
		return true
	}
	exe, exeOK := m.rawExecutable()
	if m.rawExeKnown {
		return exeOK && matchAllowlistPathGlobSegs(patSegs, exe)
	}
	if m.execKind {
		argsFields, ok := m.rawArgumentFields()
		if !ok || len(argsFields) == 0 {
			return false
		}
		arg0 := argsFields[0]
		if arg0 != path.Clean(arg0) {
			return false
		}
		if matchAllowlistPathGlobSegs(patSegs, arg0) {
			return true
		}
	}
	return false
}

// EvaluateEventWithAllowlist suppresses detections matched by allowlist.
func EvaluateEventWithAllowlist(evt *models.RuntimeEvent, allowlist []string) (DetectionMatch, bool) {
	return EvaluateEventWithContext(evt, allowlist, EvalContext{})
}

func EvaluateEventWithContext(evt *models.RuntimeEvent, allowlist []string, ctx EvalContext) (DetectionMatch, bool) {
	match, _, ok := EvaluateEventWithContextDetailed(evt, allowlist, ctx)
	return match, ok
}

func EvaluateEventWithContextDetailed(evt *models.RuntimeEvent, allowlist []string, ctx EvalContext) (DetectionMatch, *models.RuntimeException, bool) {
	if evt == nil {
		return DetectionMatch{}, nil, false
	}
	var match DetectionMatch
	exception, suppressed := evaluateMatches(evt, allowlist, ctx, func(m DetectionMatch) bool {
		match = m
		return false
	})
	if match.RuleID == "" {
		if suppressed {
			evt.RuleID = ""
			evt.RuleTitle = ""
			evt.MITRETechnique = ""
			evt.Severity = models.SeverityInfo
		} else if evt.Severity == "" {
			evt.Severity = models.SeverityInfo
		}
		return DetectionMatch{}, exception, false
	}
	evt.RuleID = match.RuleID
	evt.RuleTitle = match.Title
	evt.MITRETechnique = match.MITRETechnique
	if suppressed || evt.Severity == "" || models.SeverityRank(match.Severity) > models.SeverityRank(evt.Severity) {
		evt.Severity = match.Severity
	}
	return match, nil, true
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
	ctx                                          EvalContext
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

type evalRule struct {
	id    string
	match func() (DetectionMatch, bool)
}

func (v *evalView) orderedEvalRules() []evalRule {
	boolRule := func(id string, fn func() bool) evalRule {
		return evalRule{id: id, match: func() (DetectionMatch, bool) {
			if !fn() {
				return DetectionMatch{}, false
			}
			return ruleCatalog[id], true
		}}
	}
	return []evalRule{
		boolRule(RuleReverseShell, v.isReverseShell),
		boolRule(RuleContainerEscape, v.isContainerEscape),
		boolRule(RuleMemfdExec, v.isMemfdExec),
		{RulePreloadPersistence, func() (DetectionMatch, bool) { return v.persistenceMatch(true) }},
		boolRule(RuleProcessMasquerade, v.isProcessMasquerade),
		boolRule(RuleOffensiveTooling, v.isOffensiveTooling),
		{RulePreloadPersistence, func() (DetectionMatch, bool) { return v.persistenceMatch(false) }},
		boolRule(RuleCryptoMiner, v.isCryptoMiner),
		boolRule(RuleCredentialAccess, v.isCredentialAccess),
		boolRule(RuleUnexpectedPrivEsc, v.isUnexpectedPrivEsc),
		boolRule(RuleSuspiciousOutbound, v.isSuspiciousOutbound),
		boolRule(RuleSuspiciousDNS, v.isSuspiciousDNS),
		boolRule(RuleUnexpectedBind, v.isUnexpectedBind),
	}
}

func evaluateMatches(evt *models.RuntimeEvent, allowlist []string, ctx EvalContext, yield func(DetectionMatch) bool) (*models.RuntimeException, bool) {
	m := newAllowlistMatcher(evt)
	if m.matchesUnscoped(allowlist) {
		return nil, true
	}
	v := newEvalView(evt)
	v.ctx = ctx
	var exception *models.RuntimeException
	suppressed := false
	for _, rule := range v.orderedEvalRules() {
		match, ok := rule.match()
		if !ok {
			continue
		}
		if len(allowlist) > 0 && m.matchesScoped(rule.id, allowlist) {
			suppressed = true
			continue
		}
		if ex := ctx.exceptionFor(evt, rule.id); ex != nil {
			if exception == nil {
				exception = ex
			}
			suppressed = true
			continue
		}
		if !yield(match) {
			break
		}
	}
	return exception, suppressed
}

// EvaluateAllMatchesWithAllowlist returns all non-suppressed matches in precedence order without mutating evt.
func EvaluateAllMatchesWithAllowlist(evt *models.RuntimeEvent, allowlist []string) []DetectionMatch {
	return EvaluateAllMatchesWithContext(evt, allowlist, EvalContext{})
}

func EvaluateAllMatchesWithContext(evt *models.RuntimeEvent, allowlist []string, ctx EvalContext) []DetectionMatch {
	if evt == nil {
		return nil
	}
	var matches []DetectionMatch
	evaluateMatches(evt, allowlist, ctx, func(match DetectionMatch) bool {
		matches = append(matches, match)
		return true
	})
	return matches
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
	if hasRealContainerID(v.evt.ContainerID) {
		combined := v.fileHay()
		if strings.Contains(combined, "/var/run/docker.sock") ||
			strings.Contains(combined, "/run/docker.sock") ||
			strings.Contains(combined, "/run/containerd/containerd.sock") {
			return true
		}
		if hasCommandToken(v.tokens(), "nsenter") {
			return true
		}
		if hasCommandToken(v.tokens(), "unshare") && hasUnshareEscapeFlags(v.arguments()) {
			return true
		}
		if v.evt.Kind == models.RuntimeKindFileOpen || v.evt.Kind == models.RuntimeKindExec || v.evt.Kind == "" {
			access := strings.ToLower(v.filePath + " " + v.exe + " " + v.args)
			for _, marker := range containerEscapeMarkers {
				if strings.Contains(access, marker) {
					return true
				}
			}
		}
	}
	return false
}

func hasRealContainerID(id string) bool {
	trimmed := strings.TrimSpace(id)
	return trimmed != "" && !strings.EqualFold(trimmed, "host")
}

func hasUnshareEscapeFlags(fields []string) bool {
	for _, raw := range fields {
		tok := strings.Trim(raw, "\"'`()[]{}<>,;|&")
		if _, ok := unshareEscapeFlags[tok]; ok {
			return true
		}
		if len(tok) > 2 && tok[0] == '-' && tok[1] != '-' {
			for i := 1; i < len(tok); i++ {
				switch tok[i] {
				case 'r', 'U', 'm', 'p', 'n':
					return true
				}
			}
		}
	}
	return false
}

func (v *evalView) isMemfdExec() bool {
	if v.evt.Kind != "" && v.evt.Kind != models.RuntimeKindExec {
		return false
	}
	if isMemfdExe(v.evt.Exe) && !isLegitimateRuncMemfd(v.evt) {
		return true
	}
	if strings.HasPrefix(v.evt.Exe, "/dev/shm/") {
		return true
	}
	if fields := v.arguments(); len(fields) > 0 && strings.HasPrefix(fields[0], "/dev/shm/") {
		return true
	}
	return false
}

func (v *evalView) isProcessMasquerade() bool {
	switch v.evt.Kind {
	case "", models.RuntimeKindExec, models.RuntimeKindNetConnect, models.RuntimeKindFileOpen:
	default:
		return false
	}
	if v.exe == "" {
		return false
	}
	if isLegitimateRuncMemfd(v.evt) {
		return false
	}
	cleanExe := cleanExePath(v.exe)
	if baseName(cleanExe) == "busybox" && trustedBinaryPath(cleanExe) {
		return false
	}
	if isFakeKernelThreadComm(v.comm) && v.evt.PPID != 2 && v.evt.PID != 2 {
		return true
	}
	name := normalizeDaemonComm(v.comm)
	if _, ok := spoofedSystemDaemons[name]; ok && isUntrustedMaliciousExe(v.evt) {
		return true
	}
	return false
}

func (v *evalView) persistenceMatch(wantCritical bool) (DetectionMatch, bool) {
	if v.evt.Kind != models.RuntimeKindFileOpen && !(v.evt.Kind == "" && v.filePath != "") {
		return DetectionMatch{}, false
	}
	if !IsWriteOpenFlags(v.evt.OpenFlags) {
		return DetectionMatch{}, false
	}
	severity, mitre, ok := classifyPersistencePath(v.evt.FilePath)
	if !ok {
		return DetectionMatch{}, false
	}
	if (severity == models.SeverityCritical) != wantCritical {
		return DetectionMatch{}, false
	}
	if isTrustedPersistenceWriter(v.evt) {
		return DetectionMatch{}, false
	}
	match := ruleCatalog[RulePreloadPersistence]
	match.Severity = severity
	match.MITRETechnique = mitre
	return match, true
}

func isNetworkCorroborated(v *evalView) bool {
	if v == nil || v.evt == nil {
		return false
	}
	return isUntrustedMaliciousExe(v.evt) || isSuspiciousDeletedExe(v.evt) || v.isProcessMasquerade()
}

func (v *evalView) isNetworkCorroborated() bool {
	return isNetworkCorroborated(v)
}

func (v *evalView) isCryptoMiner() bool {
	hay := v.hay()
	for _, marker := range cryptoMinerMarkers {
		if strings.Contains(hay, marker) {
			return true
		}
	}
	if v.evt.Kind != models.RuntimeKindNetConnect || !IsPublicIP(v.evt.DestIP) {
		return false
	}
	if !isNetworkCorroborated(v) {
		return false
	}
	switch v.evt.DestPort {
	case 3333, 4444, 5555, 14433, 14444, 45700:
		return true
	}
	return false
}

func (v *evalView) isCredentialAccess() bool {
	if v.hasAnyBinary(credentialTrustedBinaries) {
		return false
	}
	if v.isTrustedRootMaintenanceShadowRead() {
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

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isExactOrVersioned(name, base string) bool {
	if name == base {
		return true
	}
	return isVersionedAfter(name, base, 1)
}

func isVersionedAfter(name, base string, maxParts int) bool {
	if !strings.HasPrefix(name, base+".") {
		return false
	}
	parts := strings.Split(name[len(base)+1:], ".")
	if len(parts) == 0 || len(parts) > maxParts {
		return false
	}
	for _, part := range parts {
		if !isDigits(part) {
			return false
		}
	}
	return true
}

func isPerl5Versioned(name string) bool {
	return isVersionedAfter(name, "perl5", 2)
}

func isPython3Name(name string) bool {
	return isExactOrVersioned(name, "python3")
}

func isPerlInterpreterName(name string) bool {
	return name == "perl" || isPerl5Versioned(name)
}

func isPythonInterpreterName(name string) bool {
	return name == "python" || isPython3Name(name)
}

func isRootMaintenanceInterpreter(name string) bool {
	return isPerlInterpreterName(name) || isPythonInterpreterName(name)
}

func isRootMaintenanceBinary(name string) bool {
	return isRootMaintenanceInterpreter(name) || name == "needrestart" || name == "unattended-upgrade"
}

func isPerlCompatibleIdentity(name string) bool {
	return isPerlInterpreterName(name) || name == "frontend" || name == "needrestart"
}

func isPythonCompatibleIdentity(name string) bool {
	return isPythonInterpreterName(name) || name == "unattended-upgr" || name == "unattended-upgrade"
}

func rootMaintenanceScriptFamily(script string) string {
	switch script {
	case "/usr/sbin/needrestart", "/usr/share/debconf/frontend":
		return "perl"
	case "/usr/bin/unattended-upgrade", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown":
		return "python"
	}
	switch {
	case strings.HasPrefix(script, "/usr/lib/needrestart/"):
		return "perl"
	case strings.HasPrefix(script, "/usr/lib/update-notifier/"):
		return "python"
	}
	return ""
}

func rootMaintenanceCorroborated(identity, interp, script string) bool {
	family := rootMaintenanceScriptFamily(script)
	switch family {
	case "perl":
		if !isPerlCompatibleIdentity(identity) {
			return false
		}
		return interp == "" || isPerlInterpreterName(interp)
	case "python":
		if !isPythonCompatibleIdentity(identity) {
			return false
		}
		return interp == "" || isPythonInterpreterName(interp)
	}
	if isPerlInterpreterName(interp) {
		return isPerlCompatibleIdentity(identity)
	}
	if isPythonInterpreterName(interp) {
		return isPythonCompatibleIdentity(identity)
	}
	return isRootMaintenanceInterpreter(identity)
}

func isInterpreterLeadingFlag(interp, flag string) bool {
	if isPerlInterpreterName(interp) {
		switch flag {
		case "-w", "-T", "--":
			return true
		}
		return false
	}
	if isPythonInterpreterName(interp) {
		switch flag {
		case "-u", "-B", "-s", "-S", "-E", "-I", "--":
			return true
		}
	}
	return false
}

func validNeedrestartArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-q", "-v", "-b", "-p", "-k", "-l", "-n":
		case "-m":
			if i+1 >= len(args) {
				return false
			}
			switch args[i+1] {
			case "e", "a", "u", "i", "l":
			default:
				return false
			}
			i++
		case "-r":
			if i+1 >= len(args) {
				return false
			}
			switch args[i+1] {
			case "i", "a", "l":
			default:
				return false
			}
			i++
		default:
			return false
		}
	}
	return true
}

var unattendedUpgradeAllowedFlags = map[string]struct{}{
	"-d": {}, "--debug": {}, "-v": {}, "--verbose": {}, "--dry-run": {},
	"--download-only": {}, "--minimal-upgrade-steps": {}, "--no-minimal-upgrade-steps": {},
	"--wait-for-signal": {}, "--stop-only": {},
}

func validUnattendedUpgradeArgs(args []string) bool {
	for _, arg := range args {
		if _, ok := unattendedUpgradeAllowedFlags[arg]; !ok {
			return false
		}
	}
	return true
}

var genericMaintenanceScriptFlags = map[string]struct{}{
	"--force": {}, "--quiet": {}, "--verbose": {}, "--debug": {}, "--dry-run": {},
}

func validGenericMaintenanceScriptArgs(args []string) bool {
	for _, arg := range args {
		if _, ok := genericMaintenanceScriptFlags[arg]; !ok {
			return false
		}
	}
	return true
}

func validRootMaintenanceScriptArgs(script string, args []string) bool {
	switch script {
	case "/usr/sbin/needrestart", "/usr/lib/needrestart/apt-pinvoke":
		return validNeedrestartArgs(args)
	case "/usr/bin/unattended-upgrade", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown":
		return validUnattendedUpgradeArgs(args)
	case "/usr/lib/update-notifier/update-motd-updates-available":
		return len(args) == 0 || (len(args) == 1 && args[0] == "--force")
	}
	switch {
	case strings.HasPrefix(script, "/usr/lib/update-notifier/"),
		strings.HasPrefix(script, "/usr/lib/needrestart/"),
		strings.HasPrefix(script, "/usr/lib/apt/"),
		strings.HasPrefix(script, "/usr/lib/ubuntu-advantage/"):
		return validGenericMaintenanceScriptArgs(args)
	}
	return false
}

func isRootMaintenanceDirectScript(raw string) bool {
	if raw == "" || raw != path.Clean(raw) {
		return false
	}
	switch raw {
	case "/usr/sbin/needrestart", "/usr/bin/unattended-upgrade", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown":
		return true
	}
	return false
}

func isRootNeedrestartLibScript(raw string) bool {
	if raw == "" || raw != path.Clean(raw) || !isSafeMaintenanceArg(raw) {
		return false
	}
	const prefix = "/usr/lib/needrestart/"
	return strings.HasPrefix(raw, prefix) && len(raw) > len(prefix)
}

func (v *evalView) rootMaintenanceIdentity() (string, bool) {
	if v.exe != "" {
		exe := strings.TrimSuffix(v.exe, " (deleted)")
		if !trustedBinaryPath(exe) {
			return "", false
		}
		name := baseName(exe)
		if !isRootMaintenanceBinary(name) {
			return "", false
		}
		return name, true
	}
	name := v.baseComm
	if !isRootMaintenanceBinary(name) && name != "frontend" && name != "unattended-upgr" {
		return "", false
	}
	return name, true
}

func (v *evalView) isTrustedRootMaintenanceShadowRead() bool {
	if v.evt.UID != 0 {
		return false
	}
	if v.evt.Kind != models.RuntimeKindFileOpen && !(v.evt.Kind == "" && v.filePath != "") {
		return false
	}
	switch cleanCanaryPath(v.filePath) {
	case "/etc/shadow", "/etc/gshadow":
	default:
		return false
	}
	rawArgs := v.evt.Args
	if isTruncatedOrControlArgs(rawArgs) || strings.ContainsAny(rawArgs, ";|&`$<>") || strings.Contains(rawArgs, "..") {
		return false
	}
	lowerArgs := strings.ToLower(v.args)
	for _, marker := range []string{"/etc/shadow", "/etc/gshadow", "/etc/security/opasswd", "/root/.ssh/id_"} {
		if strings.Contains(lowerArgs, marker) {
			return false
		}
	}
	identity, ok := v.rootMaintenanceIdentity()
	if !ok {
		return false
	}
	fields := v.arguments()
	if len(fields) == 0 {
		return false
	}
	i := 0
	argvInterp := ""
	if interp := baseName(fields[0]); isRootMaintenanceInterpreter(interp) {
		if strings.Contains(fields[0], "/") && !trustedBinaryPath(fields[0]) {
			return false
		}
		argvInterp = interp
		i++
		for i < len(fields) && strings.HasPrefix(fields[i], "-") {
			if !isInterpreterLeadingFlag(interp, fields[i]) {
				return false
			}
			i++
		}
	} else if strings.HasPrefix(fields[0], "-") {
		return false
	}
	if i >= len(fields) {
		return false
	}
	script := fields[i]
	if script != path.Clean(script) {
		return false
	}
	rest := fields[i+1:]
	if script == "/usr/share/debconf/frontend" {
		if !rootMaintenanceCorroborated(identity, argvInterp, script) {
			return false
		}
		if len(rest) == 0 {
			return false
		}
		target := rest[0]
		if target != path.Clean(target) {
			return false
		}
		if !isRootMaintenanceDirectScript(target) && !isRootNeedrestartLibScript(target) {
			return false
		}
		script = target
		rest = rest[1:]
	} else if !isRootMaintenanceDirectScript(script) {
		return false
	} else if !rootMaintenanceCorroborated(identity, argvInterp, script) {
		return false
	}
	return validRootMaintenanceScriptArgs(script, rest)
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
	if !isNetworkCorroborated(v) || isLegitimateTorDaemon(v.evt) {
		return false
	}
	switch v.evt.DestPort {
	case 9001, 9030:
		return true
	}
	return false
}

func (v *evalView) isSuspiciousDNS() bool {
	if v.evt.Kind == "" || v.evt.Kind == models.RuntimeKindExec {
		for _, name := range binaryNames(v.evt) {
			if _, ok := dnsTunnelBinaries[name]; ok {
				return true
			}
		}
	}
	if v.evt.Kind != models.RuntimeKindNetConnect || v.evt.DestPort != 53 || !IsPublicIP(v.evt.DestIP) {
		return false
	}
	if !isUntrustedMaliciousExe(v.evt) && !isSuspiciousDeletedExe(v.evt) && v.hasAnyBinary(trustedDNSResolvers) {
		return false
	}
	return !v.matchesConfiguredDNSResolver() || isNetworkCorroborated(v) || v.isDNSTunnelOrOutboundDaemon()
}

func (v *evalView) matchesConfiguredDNSResolver() bool {
	if len(v.ctx.HostDNSResolvers) == 0 {
		return false
	}
	dest, ok := resolverAddress(v.evt.DestIP)
	if !ok {
		return false
	}
	valid := 0
	for _, raw := range v.ctx.HostDNSResolvers {
		addr, ok := resolverAddress(raw)
		if !ok {
			continue
		}
		if addr == dest {
			return true
		}
		valid++
		if valid == maxDNSResolvers {
			break
		}
	}
	return false
}

func (v *evalView) isDNSTunnelOrOutboundDaemon() bool {
	for _, name := range [...]string{v.baseComm, v.baseExe} {
		if _, ok := dnsTunnelBinaries[name]; ok {
			return true
		}
		if _, ok := suspiciousOutboundDaemons[name]; ok {
			return true
		}
	}
	return false
}

func (v *evalView) isUnexpectedBind() bool {
	if v.evt.Kind != models.RuntimeKindNetBind || v.evt.DestPort == 0 {
		return false
	}
	for _, name := range [...]string{v.baseComm, v.baseExe} {
		if _, ok := bindUtilityBinaries[name]; ok {
			return true
		}
		if isPythonInterpreterName(name) || isPerlInterpreterName(name) {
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

func isTruncatedOrControlArgs(raw string) bool {
	return len(raw) >= maxProcCmdlineBytes || strings.HasSuffix(raw, truncatedCmdlineMarker) || hasControlChar(raw)
}

func hasControlChar(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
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
	prefixes := []string{
		"/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/security/opasswd",
		"/etc/ld.so.preload", "/etc/crontab", "/etc/cron.d/", "/etc/rc.local", "/etc/systemd/system/",
		"/root/", "/home/", "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/",
	}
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
		names = append(names, strings.Clone(strings.ToLower(filepath.Base(p))))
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
	if exe == "" || exe != path.Clean(exe) {
		return false
	}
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

func cleanExePath(raw string) string {
	return strings.TrimSuffix(strings.TrimSpace(raw), " (deleted)")
}

func isMemfdExe(raw string) bool {
	exe := strings.TrimSpace(raw)
	if exe == "" {
		return false
	}
	return strings.HasPrefix(exe, "/memfd:") ||
		strings.HasPrefix(exe, "memfd:") ||
		(strings.HasPrefix(exe, "/proc/self/fd/") && strings.Contains(exe, " memfd:"))
}

func isLegitimateRuncMemfd(evt *models.RuntimeEvent) bool {
	if evt == nil {
		return false
	}
	exe := strings.TrimSpace(evt.Exe)
	if exe != "/memfd:runc_cloned:/proc/self/exe" && exe != "/memfd:runc_cloned:/proc/self/exe (deleted)" {
		return false
	}
	switch strings.TrimSpace(evt.Comm) {
	case "runc", "exe", "runc:[0:PARENT]", "runc:[1:CHILD]", "runc:[2:INIT]":
		return true
	default:
		return false
	}
}

func isVolatileExePath(cleanExe string) bool {
	return strings.HasPrefix(cleanExe, "/tmp/") ||
		strings.HasPrefix(cleanExe, "/var/tmp/") ||
		strings.HasPrefix(cleanExe, "/dev/shm/")
}

func isBenignHiddenParent(seg string) bool {
	_, ok := benignHiddenParents[seg]
	return ok
}

func isSuspiciousHiddenDirExe(cleanExe string) bool {
	if cleanExe == "" || !strings.HasPrefix(cleanExe, "/") || cleanExe != path.Clean(cleanExe) {
		return false
	}
	trimmed := strings.TrimPrefix(cleanExe, "/")
	if trimmed == "" {
		return false
	}
	segs := strings.Split(trimmed, "/")
	for _, seg := range segs[:len(segs)-1] {
		if seg == "." || seg == ".." {
			continue
		}
		if strings.HasPrefix(seg, ".") && !isBenignHiddenParent(seg) {
			return true
		}
	}
	return false
}

func isUntrustedMaliciousExe(evt *models.RuntimeEvent) bool {
	if evt == nil || strings.TrimSpace(evt.Exe) == "" {
		return false
	}
	cleanExe := cleanExePath(evt.Exe)
	return (isMemfdExe(evt.Exe) && !isLegitimateRuncMemfd(evt)) ||
		isVolatileExePath(cleanExe) ||
		isSuspiciousHiddenDirExe(cleanExe)
}

func isSuspiciousDeletedExe(evt *models.RuntimeEvent) bool {
	if evt == nil || !evt.ExeDeleted {
		return false
	}
	cleanExe := cleanExePath(evt.Exe)
	if cleanExe == "" || trustedBinaryPath(cleanExe) || isLegitimateRuncMemfd(evt) {
		return false
	}
	return true
}

func isTrustedPersistenceWriter(evt *models.RuntimeEvent) bool {
	if evt == nil || strings.TrimSpace(evt.Exe) == "" {
		return false
	}
	cleanExe := cleanExePath(evt.Exe)
	if !trustedBinaryPath(cleanExe) {
		return false
	}
	_, ok := persistenceWriterBinaries[baseName(cleanExe)]
	return ok
}

func isLegitimateTorDaemon(evt *models.RuntimeEvent) bool {
	if evt == nil {
		return false
	}
	if baseName(evt.Comm) != "tor" && baseName(evt.Exe) != "tor" {
		return false
	}
	return evt.Exe == "" || trustedBinaryPath(cleanExePath(evt.Exe))
}

func isFakeKernelThreadComm(comm string) bool {
	s := strings.TrimSpace(comm)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) >= 2 {
		s = s[1 : len(s)-1]
	}
	if s == "kthreadd" {
		return true
	}
	if strings.HasPrefix(s, "ksoftirqd/") {
		return isDigits(s[len("ksoftirqd/"):])
	}
	if strings.HasPrefix(s, "migration/") {
		return isDigits(s[len("migration/"):])
	}
	if strings.HasPrefix(s, "kworker/") {
		rest := s[len("kworker/"):]
		parts := strings.Split(rest, ":")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return false
		}
		pool, workerID := parts[0], parts[1]
		poolOK := isDigits(pool) || (len(pool) > 1 && pool[0] == 'u' && isDigits(pool[1:]))
		if !poolOK {
			return false
		}
		if isDigits(workerID) {
			return true
		}
		if len(workerID) < 2 || !isDigits(workerID[:len(workerID)-1]) {
			return false
		}
		switch workerID[len(workerID)-1] {
		case 'H', 'L', 'K':
			return true
		}
		return false
	}
	return false
}

func normalizeDaemonComm(comm string) string {
	s := strings.TrimSpace(comm)
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && len(s) >= 2 {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if idx := strings.Index(s, ":"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, " *"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return strings.ToLower(s)
}

func classifyPersistencePath(filePath string) (models.Severity, string, bool) {
	clean := cleanCanaryPath(filePath)
	if clean == "" {
		return "", "", false
	}
	switch clean {
	case "/etc/ld.so.preload":
		return models.SeverityCritical, "T1574.006", true
	case "/etc/crontab":
		return models.SeverityHigh, "T1053.003", true
	case "/etc/rc.local":
		return models.SeverityHigh, "T1037.004", true
	}
	if strings.HasPrefix(clean, "/etc/cron.d/") && len(clean) > len("/etc/cron.d/") {
		return models.SeverityHigh, "T1053.003", true
	}
	if strings.HasPrefix(clean, "/etc/systemd/system/") && len(clean) > len("/etc/systemd/system/") {
		return models.SeverityHigh, "T1543.002", true
	}
	return "", "", false
}

func isPersistenceWritePath(path string, openFlags uint32) bool {
	if !IsWriteOpenFlags(openFlags) {
		return false
	}
	_, _, ok := classifyPersistencePath(path)
	return ok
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
	evt.Args = secret.RedactProcessArgs(evt.Args)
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
	evt.ExeDeleted = strings.EqualFold(strings.TrimSpace(ev.Fields["exe_deleted"]), "true")
	evt.Args = ev.Fields["args"]
	evt.ContainerID = ev.Fields["container_id"]
	evt.CgroupUnit = ev.Fields["cgroup_unit"]
	evt.ParentComm = ev.Fields["parent_comm"]
	evt.ParentExe = ev.Fields["parent_exe"]
	if raw := ev.Fields["ancestor_exes"]; raw != "" {
		var ancestors []string
		if json.Unmarshal([]byte(raw), &ancestors) == nil {
			evt.AncestorExes = ancestors
		}
	}
	evt.PodName = ev.Fields["pod_name"]
	evt.PodNamespace = ev.Fields["pod_namespace"]
	evt.ContainerName = ev.Fields["container_name"]
	evt.ImageDigest = ev.Fields["image_digest"]
	evt.FilePath = ev.Fields["file_path"]
	evt.SensorMode = ev.Fields["sensor_mode"]
	evt.PID = uint32(parseFieldUint(ev.Fields["pid"], 32))
	evt.PPID = uint32(parseFieldUint(ev.Fields["ppid"], 32))
	evt.UID = uint32(parseFieldUint(ev.Fields["uid"], 32))
	evt.DestPort = uint16(parseFieldUint(ev.Fields["dest_port"], 16))
	evt.OpenFlags = uint32(parseFieldUint(ev.Fields["open_flags"], 32))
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
		if evt.Kind == models.RuntimeKindNetBind {
			b.WriteString(" bind ")
		} else {
			b.WriteString(" -> ")
		}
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
	if evt.ExeDeleted {
		set("exe_deleted", "true")
	}
	set("args", evt.Args)
	set("container_id", evt.ContainerID)
	set("cgroup_unit", evt.CgroupUnit)
	set("parent_comm", evt.ParentComm)
	set("parent_exe", evt.ParentExe)
	if len(evt.AncestorExes) > 0 {
		if raw, err := json.Marshal(evt.AncestorExes); err == nil {
			set("ancestor_exes", string(raw))
		}
	}
	set("pod_name", evt.PodName)
	set("pod_namespace", evt.PodNamespace)
	set("container_name", evt.ContainerName)
	set("image_digest", evt.ImageDigest)
	set("dest_ip", evt.DestIP)
	if evt.DestPort != 0 {
		set("dest_port", strconv.FormatUint(uint64(evt.DestPort), 10))
	}
	set("file_path", evt.FilePath)
	if evt.OpenFlags != 0 {
		set("open_flags", strconv.FormatUint(uint64(evt.OpenFlags), 10))
	}
	set("sensor_mode", evt.SensorMode)
	if len(fields) == 0 {
		return nil
	}
	return fields
}

func parseFieldUint(raw string, bits int) uint64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseUint(raw, 10, bits)
	if err != nil {
		return 0
	}
	return v
}
