package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxScanSSHOutputBytes, maxScanSSHErrBytes                     = 16 << 20, 64 << 10
	maxScanSSHPackages, maxScanSSHProcesses, maxScanSSHContainers = 10000, 500, 200
	maxScanSSHNftBytes, scanSSHAgentMarker, scanSSHFallbackMarker = 524288, "===VF_AGENT_JSON===", "===VF_FALLBACK==="
)

type scanSSHOptions struct {
	Target, Identity string
	Port             int
	UseSudo          bool
	IncludeMachineID bool
	Timeout          time.Duration
	Now              time.Time
}
type remoteHostIdentity struct {
	ObservedHostname string
	MachineIDRaw     string
}
type scanSSHRunner func(ctx context.Context, args []string, maxStdout int) (stdout []byte, stderr string, truncated bool, err error)

func validateScanSSHOptions(opts scanSSHOptions) error {
	if user, host, ok := strings.Cut(opts.Target, "@"); !ok || strings.Count(opts.Target, "@") != 1 || user == "" || host == "" || strings.HasPrefix(opts.Target, "-") || strings.HasPrefix(user, "-") || strings.HasPrefix(host, "-") || deployHasUnsafeChars(opts.Target) {
		return fmt.Errorf("invalid scan ssh target %q: expected safe user@host", opts.Target)
	} else if opts.Port < 1 || opts.Port > 65535 {
		return fmt.Errorf("invalid scan ssh port %d (must be 1..65535)", opts.Port)
	} else if opts.Identity != "" && (strings.HasPrefix(opts.Identity, "-") || deployHasControlChars(opts.Identity)) {
		return errors.New("invalid scan ssh identity: must not start with '-' or contain control characters")
	}
	return nil
}
func buildScanSSHArgs(opts scanSSHOptions, remoteScript string) []string {
	timeout := 15
	if opts.Timeout > 0 {
		timeout = min(15, max(1, int(opts.Timeout.Seconds())))
	}
	args := []string{"-p", strconv.Itoa(opts.Port), "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=" + strconv.Itoa(timeout)}
	if opts.Identity != "" {
		args = append(args, "-i", opts.Identity)
	}
	return append(args, "--", opts.Target, remoteScript)
}

type cappedWriter struct {
	buf       []byte
	remaining int
	truncated bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	n := min(len(p), max(w.remaining, 0))
	w.buf, w.remaining, w.truncated = append(w.buf, p[:n]...), w.remaining-n, w.truncated || n < len(p)
	return len(p), nil
}
func defaultScanSSHRunner(ctx context.Context, args []string, maxStdout int) ([]byte, string, bool, error) {
	if maxStdout <= 0 {
		maxStdout = maxScanSSHOutputBytes
	}
	cmd, out, errBuf := exec.CommandContext(ctx, "ssh", args...), &cappedWriter{remaining: maxStdout}, &cappedWriter{remaining: maxScanSSHErrBytes}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(nil), out, errBuf
	err := cmd.Run()
	return out.buf, string(errBuf.buf), out.truncated, err
}

const scanSSHScriptTemplate = `@R@
AGENT_BIN=$(command -v vulnfrog-agent 2>/dev/null || true); [ -x /usr/local/bin/vulnfrog-agent ] && AGENT_BIN=/usr/local/bin/vulnfrog-agent; if [ -n "$AGENT_BIN" ]; then @AGENT_MID@printf '%s\n' '===VF_AGENT_JSON==='; VULNFROG_RETAIN_PROCESS_ARGS=false VULNFROG_ENABLE_EBPF=false r "$AGENT_BIN" scan --json --retain-process-args=false --enable-ebpf=false && exit 0; fi; printf '%s\n' '===VF_FALLBACK===' '===VF_SECTION:HOST==='; printf 'os=%s\nkernel=%s\narch=%s\nhostname=%s\n' "$(uname -s 2>/dev/null)" "$(uname -r 2>/dev/null)" "$(uname -m 2>/dev/null)" "$(hostname 2>/dev/null)"; @FALLBACK_MID@printf '%s\n' '===VF_SECTION:OS_RELEASE==='; cat /etc/os-release 2>/dev/null || true; printf '\n'; printf '%s\n' '===VF_SECTION:UPTIME==='; cat /proc/uptime 2>/dev/null || true; printf '%s\n' '===VF_SECTION:IPS==='; hostname -I 2>/dev/null || true; if command -v dpkg-query >/dev/null 2>&1; then printf '%s\n' '===VF_SECTION:PKG_DPKG_QUERY==='; dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\t${source:Package}\t${Origin}\t${Maintainer}\n' 2>/dev/null | head -n 10001; elif [ -r /var/lib/dpkg/status ]; then printf '%s\n' '===VF_SECTION:PKG_DPKG_STATUS==='; head -c 8388609 /var/lib/dpkg/status 2>/dev/null; printf '\n'; elif command -v rpm >/dev/null 2>&1; then printf '%s\n' '===VF_SECTION:PKG_RPM==='; rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n' 2>/dev/null | head -n 10001; elif [ -r /lib/apk/db/installed ]; then printf '%s\n' '===VF_SECTION:PKG_APK_DB==='; head -c 4194305 /lib/apk/db/installed 2>/dev/null; printf '\n'; elif command -v apk >/dev/null 2>&1; then printf '%s\n' '===VF_SECTION:PKG_APK_LIST==='; apk info -v 2>/dev/null | head -n 10001; fi; printf '%s\n' '===VF_SECTION:PORTS==='; (r ss -H -lntup || r ss -H -lntu || true); printf '%s\n' '===VF_SECTION:SSHD_T==='; (r sshd -T || true); printf '%s\n' '===VF_SECTION:SSHD_CONFIG==='; rd() { if r test -r "$1"; then printf '%s\n' "---FILE:$1---"; r cat "$1" || true; printf '\n'; elif r test -e "$1"; then printf '%s\n' "---UNREADABLE:$1---"; fi; }; rd /etc/ssh/sshd_config; if r test -d /etc/ssh/sshd_config.d; then if [ -r /etc/ssh/sshd_config.d ] && [ -x /etc/ssh/sshd_config.d ]; then i=0; for f in /etc/ssh/sshd_config.d/*.conf; do [ "$f" = '/etc/ssh/sshd_config.d/*.conf' ] && break; if [ "$i" -ge 32 ]; then printf '%s\n' '---TRUNCATED:/etc/ssh/sshd_config.d/*.conf---'; break; fi; rd "$f"; i=$((i+1)); done; else printf '%s\n' '---UNREADABLE:/etc/ssh/sshd_config.d---'; fi; fi; printf '%s\n' '===VF_SECTION:FW_UFW==='; (r ufw status verbose || true); printf '%s\n' '===VF_SECTION:FW_NFT==='; (r nft list ruleset || true) | head -c 524289; printf '\n'; printf '%s\n' '===VF_SECTION:FW_IPTABLES==='; (r iptables -S INPUT || true); (r iptables -S OUTPUT || true); printf '%s\n' '===VF_SECTION:FW_IP6TABLES==='; (r ip6tables -S INPUT || true); (r ip6tables -S OUTPUT || true); printf '%s\n' '===VF_SECTION:FW_FIREWALLD==='; (r firewall-cmd --state || true); printf '%s\n' '===VF_SECTION:PROCS==='; ps -eo pid=,uid=,comm= 2>/dev/null | head -n 501; printf '%s\n' '===VF_SECTION:CONTAINERS==='; (r docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Ports}}' || r podman ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Ports}}' || true) | head -n 201; exit 0`

func buildRemoteScanScript(useSudo bool) string {
	return buildRemoteScanScriptWithOptions(useSudo, false)
}

func buildRemoteScanScriptWithOptions(useSudo, includeMachineID bool) string {
	rHelper := `r() { "$@" 2>/dev/null; }`
	if useSudo {
		rHelper = `r() { sudo -n "$@" 2>/dev/null || "$@" 2>/dev/null; }`
	}
	agentMid, fallbackMid := "", ""
	if includeMachineID {
		agentMid = `printf '%s\n' '===VF_MACHINE_ID==='; cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true; printf '\n'; `
		fallbackMid = `printf '%s\n' '===VF_SECTION:MACHINE_ID==='; cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true; printf '\n'; `
	}
	s := strings.Replace(scanSSHScriptTemplate, "@R@", rHelper, 1)
	s = strings.Replace(s, "@AGENT_MID@", agentMid, 1)
	return strings.Replace(s, "@FALLBACK_MID@", fallbackMid, 1)
}
func collectRemoteSSH(ctx context.Context, opts scanSSHOptions, runner scanSSHRunner) (models.SnapshotFacts, []string, error) {
	facts, warnings, _, err := collectRemoteSSHWithIdentity(ctx, opts, runner)
	return facts, warnings, err
}

func collectRemoteSSHWithIdentity(ctx context.Context, opts scanSSHOptions, runner scanSSHRunner) (models.SnapshotFacts, []string, remoteHostIdentity, error) {
	if err := validateScanSSHOptions(opts); err != nil {
		return models.SnapshotFacts{}, nil, remoteHostIdentity{}, err
	}
	if runner == nil {
		runner = defaultScanSSHRunner
	}
	stdout, stderr, truncated, err := runner(ctx, buildScanSSHArgs(opts, buildRemoteScanScriptWithOptions(opts.UseSudo, opts.IncludeMachineID)), maxScanSSHOutputBytes)
	if err != nil {
		if msg := truncateText(strings.TrimSpace(stripANSI(sanitizeTerminal(stderr))), 512); msg != "" {
			return models.SnapshotFacts{}, nil, remoteHostIdentity{}, fmt.Errorf("remote ssh scan failed: %w: %s", err, msg)
		}
		return models.SnapshotFacts{}, nil, remoteHostIdentity{}, fmt.Errorf("remote ssh scan failed: %w", err)
	}
	facts, warnings, identity, err := parseRemoteScanOutputWithIdentityAt(stdout, opts.Target, opts.Now)
	if err == nil && truncated {
		warnings = append(warnings, "remote ssh scan output truncated")
		for name, rep := range facts.CollectorReports {
			if rep.Status == models.CollectorStatusComplete {
				rep.Status, rep.Truncated = models.CollectorStatusPartial, true
			}
			rep.Authoritative = false
			facts.CollectorReports[name] = rep
		}
	}
	return facts, warnings, identity, err
}
func parseRemoteScanOutput(raw []byte, target string) (models.SnapshotFacts, []string, error) {
	facts, warnings, _, err := parseRemoteScanOutputWithIdentity(raw, target)
	return facts, warnings, err
}
func parseRemoteScanOutputWithIdentity(raw []byte, target string) (models.SnapshotFacts, []string, remoteHostIdentity, error) {
	return parseRemoteScanOutputWithIdentityAt(raw, target, time.Now().UTC())
}
func parseRemoteScanOutputWithIdentityAt(raw []byte, target string, collectedAt time.Time) (models.SnapshotFacts, []string, remoteHostIdentity, error) {
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	}
	identity := remoteHostIdentity{}
	if _, body, ok := strings.Cut(string(raw), scanSSHFallbackMarker); ok {
		identity.ObservedHostname = parseScanSSHObservedHostname(sectionBody(body, "HOST"))
		identity.MachineIDRaw = strings.TrimSpace(firstNonEmptySectionLine(sectionBody(body, "MACHINE_ID")))
		facts, warnings, err := parseScanSSHFallbackAt(body, target, collectedAt)
		return facts, warnings, identity, err
	} else if idx := strings.Index(string(raw), scanSSHAgentMarker); idx >= 0 {
		identity.MachineIDRaw = parseScanSSHAgentMachineID(string(raw[:idx]))
		raw = []byte(string(raw)[idx+len(scanSSHAgentMarker):])
	} else if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return models.SnapshotFacts{}, nil, identity, errors.New("unrecognized remote scan output")
	}
	var facts models.SnapshotFacts
	if err := json.Unmarshal(bytes.TrimSpace(raw), &facts); err != nil {
		return models.SnapshotFacts{}, nil, identity, fmt.Errorf("parse remote agent json: %w", err)
	}
	identity.ObservedHostname = strings.TrimSpace(facts.Host.Hostname)
	if facts.Host.Hostname == "" {
		_, h, _ := strings.Cut(target, "@")
		facts.Host.Hostname = briefFirstNonEmpty(h, target)
	}
	return facts, normalizeScanFacts(&facts), identity, nil
}
func sectionBody(body, name string) string {
	marker := "===VF_SECTION:" + name + "==="
	start := strings.Index(body, marker)
	if start < 0 {
		return ""
	}
	rest := body[start+len(marker):]
	if next := strings.Index(rest, "===VF_SECTION:"); next >= 0 {
		rest = rest[:next]
	}
	return rest
}
func firstNonEmptySectionLine(body string) string {
	for raw := range strings.SplitSeq(body, "\n") {
		if line := strings.TrimSpace(strings.TrimRight(raw, "\r")); line != "" {
			return line
		}
	}
	return ""
}
func parseScanSSHObservedHostname(body string) string {
	for raw := range strings.SplitSeq(body, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimRight(raw, "\r")), "="); ok && strings.EqualFold(strings.TrimSpace(k), "hostname") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
func parseScanSSHAgentMachineID(prefix string) string {
	lines := strings.Split(strings.ReplaceAll(prefix, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if line == "===VF_MACHINE_ID===" {
			for j := i + 1; j < len(lines); j++ {
				if value := strings.TrimSpace(lines[j]); value != "" && value != "===VF_MACHINE_ID===" {
					return value
				}
			}
			return ""
		}
		if rest, ok := strings.CutPrefix(line, "===VF_MACHINE_ID==="); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}
func normalizeScanFacts(facts *models.SnapshotFacts) []string {
	if facts == nil {
		return []string{}
	}
	if facts.CollectorReports == nil {
		facts.CollectorReports = map[string]models.CollectorReport{}
	}
	if !facts.SSH.Present {
		facts.SSH = models.SSHConfig{}
	} else if !facts.SSH.EffectiveObserved {
		explicit := map[string]bool{}
		for _, d := range facts.SSH.ExplicitDirectives {
			explicit[strings.ToLower(strings.TrimSpace(d))] = true
		}
		clearAll := len(facts.SSH.UnreadableIncludes) > 0 || facts.SSH.HasMatchBlocks
		policy := []struct {
			key string
			ptr *string
		}{
			{"permitrootlogin", &facts.SSH.PermitRootLogin},
			{"passwordauthentication", &facts.SSH.PasswordAuthentication},
			{"pubkeyauthentication", &facts.SSH.PubkeyAuthentication},
			{"permitemptypasswords", &facts.SSH.PermitEmptyPasswords},
			{"x11forwarding", &facts.SSH.X11Forwarding},
		}
		for _, f := range policy {
			if clearAll || !explicit[f.key] {
				*f.ptr = ""
			}
		}
		rep, ok := facts.CollectorReports["ssh"]
		status := strings.ToLower(strings.TrimSpace(rep.Status))
		if !ok || status == models.CollectorStatusComplete || (status == "" && rep.Authoritative) {
			rep.Status = models.CollectorStatusPartial
			rep.Authoritative = false
			rep.Error = briefFirstNonEmpty(rep.Error, "ssh config incomplete: sshd -T unavailable; evaluated explicit sshd_config directives only")
			facts.CollectorReports["ssh"] = rep
		} else if rep.Authoritative || (status != "" && status != rep.Status) {
			if status != "" {
				rep.Status = status
			}
			rep.Authoritative = false
			facts.CollectorReports["ssh"] = rep
		}
	}
	for i := range facts.Processes {
		facts.Processes[i].Args = ""
	}
	trimScanSlice(&facts.Packages, maxScanSSHPackages, facts, "packages")
	trimScanSlice(&facts.Processes, maxScanSSHProcesses, facts, "processes")
	trimScanSlice(&facts.Docker.Containers, maxScanSSHContainers, facts, "docker")
	warnings := []string{}
	rep, hasFW := facts.CollectorReports["firewall"]
	if !facts.Firewall.Active && (facts.Firewall.Backend == "" || facts.Firewall.Backend == "none") && len(facts.Firewall.Rules) == 0 {
		rep, hasFW = models.CollectorReport{Status: models.CollectorStatusUnavailable, Truncated: rep.Truncated, Error: briefFirstNonEmpty(rep.Error, "firewall status unavailable")}, true
		facts.CollectorReports["firewall"] = rep
	}
	if hasFW {
		if (rep.Status != models.CollectorStatusComplete || rep.Truncated) && !facts.Firewall.Active {
			rep.Authoritative = false
			facts.CollectorReports["firewall"] = rep
		}
		if rep.Status == models.CollectorStatusUnavailable {
			warnings = append(warnings, "firewall unavailable: port exposure assumes no host firewall")
		}
	}
	for _, k := range slices.Sorted(maps.Keys(facts.CollectorReports)) {
		if rep := facts.CollectorReports[k]; rep.Truncated || rep.Status == models.CollectorStatusPartial {
			warnings = append(warnings, briefFirstNonEmpty(rep.Error, k+" truncated"))
		}
	}
	return warnings
}
func trimScanSlice[T any](s *[]T, limit int, facts *models.SnapshotFacts, name string) {
	if len(*s) > limit {
		*s = (*s)[:limit]
		scanSSHPartialReport(facts, name, name+" truncated", true)
	}
}
func parseScanSSHFallback(content, target string) (models.SnapshotFacts, []string, error) {
	return parseScanSSHFallbackAt(content, target, time.Now().UTC())
}
func parseScanSSHFallbackAt(content, target string, collectedAt time.Time) (models.SnapshotFacts, []string, error) {
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	}
	sec, name, lines := map[string]string{}, "", map[string][]string{}
	for raw := range strings.SplitSeq(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "===VF_SECTION:") && strings.HasSuffix(t, "===") && len(t) > 16 {
			name = t[14 : len(t)-3]
		} else if name != "" {
			lines[name] = append(lines[name], line)
		}
	}
	for n, ls := range lines {
		sec[n] = strings.Join(ls, "\n")
	}
	facts := models.SnapshotFacts{Host: parseScanSSHHost(sec["HOST"], sec["IPS"], target), Ports: []models.ListeningSocket{}, Packages: []models.PackageInfo{}, Firewall: models.FirewallPosture{DefaultInbound: "unknown", Rules: []models.FirewallRule{}}, Processes: []models.ProcessInfo{}, Docker: models.DockerPosture{Containers: []models.DockerContainer{}}, CollectorReports: map[string]models.CollectorReport{}}
	finish := func(k string, trunc, ok bool, msg string) {
		if trunc {
			scanSSHPartialReport(&facts, k, k+" truncated", true)
			rep := facts.CollectorReports[k]
			rep.CollectedAt = collectedAt
			facts.CollectorReports[k] = rep
		} else if ok {
			facts.CollectorReports[k] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: collectedAt}
		} else {
			facts.CollectorReports[k] = models.CollectorReport{Status: models.CollectorStatusUnavailable, Error: msg, CollectedAt: collectedAt}
		}
	}
	facts.Host.Distro, facts.Host.DistroVersion = collectors.ParseOSRelease(sec["OS_RELEASE"])
	facts.Host.UptimeSeconds = collectors.ParseProcUptime(sec["UPTIME"])
	finish("host", false, strings.TrimSpace(sec["HOST"]) != "", "host metadata unavailable")
	var pkgOK, pkgTrunc bool
	facts.Packages, pkgOK, pkgTrunc = parseScanSSHPackages(sec, facts.Host.Distro, facts.Host.DistroVersion)
	finish("packages", pkgTrunc, pkgOK, "package inventory unavailable")
	if body := sec["PORTS"]; strings.TrimSpace(body) != "" {
		complete := true
		facts.Ports, facts.CollectorReports["ports"] = collectors.ParseSSOutput(body), models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: collectedAt, PortsCompleteFamilies: &complete}
	} else {
		finish("ports", false, false, "listening sockets unavailable")
	}
	sshCfg, sshPartial, sshTrunc := parseScanSSHConfig(sec["SSHD_CONFIG"], sec["SSHD_T"])
	facts.SSH = sshCfg
	if sshPartial != "" {
		scanSSHPartialReport(&facts, "ssh", sshPartial, sshTrunc)
		rep := facts.CollectorReports["ssh"]
		rep.CollectedAt = collectedAt
		facts.CollectorReports["ssh"] = rep
	} else {
		finish("ssh", false, facts.SSH.Present, "ssh configuration unavailable")
	}
	fw, fwOK, fwPartial := parseScanSSHFirewall(sec, facts.Ports)
	facts.Firewall = fw
	if fwPartial != "" {
		scanSSHPartialReport(&facts, "firewall", fwPartial, false)
		rep := facts.CollectorReports["firewall"]
		rep.CollectedAt = collectedAt
		facts.CollectorReports["firewall"] = rep
	} else {
		finish("firewall", facts.Firewall.Backend == "nftables" && len(sec["FW_NFT"]) > maxScanSSHNftBytes, fwOK, "firewall status unavailable")
	}
	for raw := range strings.SplitSeq(sec["PROCS"], "\n") {
		if f := strings.Fields(raw); len(f) >= 3 {
			if pid, err := strconv.Atoi(f[0]); err == nil {
				facts.Processes = append(facts.Processes, models.ProcessInfo{PID: pid, User: f[1], Comm: f[2]})
			}
		}
	}
	finish("processes", scanCountNonEmptyLines(sec["PROCS"]) > maxScanSSHProcesses, strings.TrimSpace(sec["PROCS"]) != "", "process list unavailable")
	facts.Docker.Containers = parseScanSSHContainers(sec["CONTAINERS"])
	facts.Docker.Available = len(facts.Docker.Containers) > 0
	finish("docker", scanCountNonEmptyLines(sec["CONTAINERS"]) > maxScanSSHContainers, facts.Docker.Available, "docker unavailable")
	return facts, normalizeScanFacts(&facts), nil
}
func parseScanSSHFirewall(sec map[string]string, ports []models.ListeningSocket) (models.FirewallPosture, bool, string) {
	parsers, first, firstPartial := map[string]func(string) models.FirewallPosture{"FW_UFW": collectors.ParseUFWStatus, "FW_NFT": collectors.ParseNftRuleset}, (*models.FirewallPosture)(nil), ""
	for _, name := range []string{"FW_UFW", "FW_NFT", "FW_IPTABLES", "FW_FIREWALLD"} {
		if name == "FW_IPTABLES" {
			v4Raw, v6Raw := sec["FW_IPTABLES"], sec["FW_IP6TABLES"]
			if strings.TrimSpace(v4Raw) == "" && strings.TrimSpace(v6Raw) == "" {
				continue
			}
			p, partial := parseScanSSHIPTables(v4Raw, v6Raw, ports)
			if p.Active || partial != "" {
				return p, true, partial
			}
			if first == nil {
				cp := p
				first, firstPartial = &cp, partial
			}
			continue
		}
		if raw := strings.TrimSpace(sec[name]); raw != "" {
			p := models.FirewallPosture{Backend: "firewalld", DefaultInbound: "unknown", Rules: []models.FirewallRule{}}
			if fn := parsers[name]; fn != nil {
				p = fn(sec[name])
			} else if strings.EqualFold(raw, "running") {
				return p, true, "firewalld running; inbound rules not inspected"
			}
			if p.Active {
				return p, true, ""
			} else if first == nil {
				first = &p
			}
		}
	}
	if first != nil {
		return *first, true, firstPartial
	}
	return models.FirewallPosture{Backend: "none", DefaultInbound: "unknown", Rules: []models.FirewallRule{}}, false, ""
}
func parseScanSSHIPTables(v4Raw, v6Raw string, ports []models.ListeningSocket) (models.FirewallPosture, string) {
	isKnownPolicy := func(pol string) bool {
		switch strings.ToLower(strings.TrimSpace(pol)) {
		case "allow", "deny", "drop", "reject":
			return true
		}
		return false
	}
	var v4, v6 models.FirewallPosture
	rules := []models.FirewallRule{}
	addFamily := func(p models.FirewallPosture, fam string) {
		for _, r := range p.Rules {
			r.Family = fam
			rules = append(rules, r)
		}
		if pol := strings.ToLower(strings.TrimSpace(p.DefaultInbound)); pol == "deny" || pol == "drop" || pol == "reject" {
			rules = append(rules, models.FirewallRule{Action: "DROP", Direction: "in", Protocol: "any", Port: "any", From: "Anywhere", Family: fam})
		} else if pol == "allow" {
			rules = append(rules, models.FirewallRule{Action: "ALLOW", Direction: "in", Protocol: "any", Port: "any", From: "Anywhere", Family: fam})
		}
	}
	if strings.TrimSpace(v4Raw) != "" {
		v4 = collectors.ParseIPTablesSave(v4Raw)
		addFamily(v4, "v4")
	}
	if strings.TrimSpace(v6Raw) != "" {
		v6 = collectors.ParseIPTablesSave(v6Raw)
		addFamily(v6, "v6")
	}
	hasV4, hasV6 := isKnownPolicy(v4.DefaultInbound), isKnownPolicy(v6.DefaultInbound)
	out := models.FirewallPosture{Backend: "iptables", Active: (hasV4 && v4.Active) || (hasV6 && v6.Active), DefaultInbound: "unknown", Rules: rules}
	if hasV4 && hasV6 {
		p4, p6 := strings.ToLower(strings.TrimSpace(v4.DefaultInbound)), strings.ToLower(strings.TrimSpace(v6.DefaultInbound))
		if p4 == "allow" || p6 == "allow" {
			out.DefaultInbound = "allow"
		} else {
			out.DefaultInbound = "deny"
		}
		return out, ""
	}
	if !hasV4 && !hasV6 {
		out.Active, out.DefaultInbound = false, "unknown"
		return out, "iptables/ip6tables inbound policy unavailable; firewall rules incomplete"
	}
	missingFam, partial := "v6", "ip6tables unavailable; IPv6 firewall rules not inspected"
	if !hasV4 {
		missingFam, partial = "v4", "iptables unavailable; IPv4 firewall rules not inspected"
	}
	if scanHasPublicFamilyPort(ports, missingFam) {
		// Avoid marking uninspected-family public listeners as blocked.
		out.Active, out.DefaultInbound = false, "unknown"
	} else if hasV4 {
		out.DefaultInbound = v4.DefaultInbound
	} else {
		out.DefaultInbound = v6.DefaultInbound
	}
	return out, partial
}
func scanHasPublicFamilyPort(ports []models.ListeningSocket, family string) bool {
	for _, s := range ports {
		if !s.Public {
			continue
		}
		b := strings.TrimSpace(s.BindAddress)
		dual := b == "" || b == "*" || b == "::" || b == "0:0:0:0:0:0:0:0"
		if dual || (family == "v6" && strings.Contains(b, ":")) || (family == "v4" && !strings.Contains(b, ":")) {
			return true
		}
	}
	return false
}
func parseScanSSHHost(body, ipsBody, target string) models.HostMetadata {
	host, seen := models.HostMetadata{IPs: []string{}}, map[string]bool{}
	fields := map[string]*string{"os": &host.OS, "kernel": &host.Kernel, "arch": &host.Arch, "hostname": &host.Hostname}
	for raw := range strings.SplitSeq(body, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(raw), "="); ok && fields[strings.ToLower(strings.TrimSpace(k))] != nil {
			*fields[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	host.OS, host.Arch = strings.ToLower(host.OS), strings.ToLower(host.Arch)
	if m := map[string]string{"x86_64": "amd64", "aarch64": "arm64"}[host.Arch]; m != "" {
		host.Arch = m
	}
	if host.Hostname == "" {
		_, h, _ := strings.Cut(target, "@")
		host.Hostname = briefFirstNonEmpty(h, target)
	}
	for _, field := range strings.Fields(ipsBody) {
		if ip := net.ParseIP(field); ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !seen[ip.String()] {
			seen[ip.String()], host.IPs = true, append(host.IPs, ip.String())
		}
	}
	return host
}
func parseScanSSHPackages(sec map[string]string, distro, version string) ([]models.PackageInfo, bool, bool) {
	pkgs, ctrPkgs, truncated := []models.PackageInfo{}, []models.ContainerPackageInfo(nil), false
	switch {
	case strings.TrimSpace(sec["PKG_DPKG_QUERY"]) != "":
		pkgs, truncated = collectors.ParseDpkgQuery(sec["PKG_DPKG_QUERY"]), scanCountNonEmptyLines(sec["PKG_DPKG_QUERY"]) > maxScanSSHPackages
	case strings.TrimSpace(sec["PKG_DPKG_STATUS"]) != "":
		ctrPkgs, truncated = collectors.ParseDpkgStatus(sec["PKG_DPKG_STATUS"], models.DockerContainer{}), len(sec["PKG_DPKG_STATUS"]) > 8388608
	case strings.TrimSpace(sec["PKG_RPM"]) != "":
		pkgs, truncated = collectors.ParseRpmQuery(sec["PKG_RPM"]), scanCountNonEmptyLines(sec["PKG_RPM"]) > maxScanSSHPackages
	case strings.TrimSpace(sec["PKG_APK_DB"]) != "":
		ctrPkgs, truncated = collectors.ParseApkInstalled(sec["PKG_APK_DB"], models.DockerContainer{}), len(sec["PKG_APK_DB"]) > 4194304
	case strings.TrimSpace(sec["PKG_APK_LIST"]) != "":
		pkgs, truncated = collectors.ParseApkList(sec["PKG_APK_LIST"]), scanCountNonEmptyLines(sec["PKG_APK_LIST"]) > maxScanSSHPackages
	default:
		return []models.PackageInfo{}, false, false
	}
	for _, it := range ctrPkgs {
		pkgs = append(pkgs, models.PackageInfo{Name: it.Name, Version: it.Version, Arch: it.Arch, Ecosystem: it.Ecosystem, Manager: it.Manager, Origin: it.Origin})
	}
	v, d, eco := strings.TrimSpace(version), strings.ToLower(strings.TrimSpace(distro)), ""
	if d == "ubuntu" || d == "debian" {
		eco = strings.TrimSuffix(strings.ToUpper(d[:1])+d[1:]+":"+v, ":")
	} else if d == "alpine" {
		p := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
		eco = strings.TrimSuffix("Alpine:v"+strings.Join(p[:min(len(p), 2)], "."), ":v")
	} else if d == "rhel" || d == "centos" || d == "rocky" || d == "almalinux" || d == "redhat" {
		eco = "Red Hat"
	}
	for i := range pkgs {
		if eco != "" && !models.IsThirdPartyDebPackage(pkgs[i]) {
			pkgs[i].Ecosystem = eco
		}
	}
	return append([]models.PackageInfo{}, pkgs...), true, truncated
}
func parseScanSSHConfig(cfgBody, sshdT string) (models.SSHConfig, string, bool) {
	files, ordered, unreadable, truncated := map[string]string{}, []string{}, map[string]bool{}, false
	var curFile string
	var curLines []string
	flush := func() {
		if curFile != "" {
			if _, exists := files[curFile]; !exists {
				files[curFile], ordered = strings.Join(curLines, "\n"), append(ordered, curFile)
			}
		}
		curFile, curLines = "", nil
	}
	for raw := range strings.SplitSeq(cfgBody, "\n") {
		t := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(t, "---FILE:") && strings.HasSuffix(t, "---"):
			flush()
			curFile = strings.TrimSuffix(strings.TrimPrefix(t, "---FILE:"), "---")
		case strings.HasPrefix(t, "---UNREADABLE:") && strings.HasSuffix(t, "---"):
			flush()
			if p := strings.TrimSuffix(strings.TrimPrefix(t, "---UNREADABLE:"), "---"); p != "" {
				unreadable[p] = true
			}
		case strings.HasPrefix(t, "---TRUNCATED:") && strings.HasSuffix(t, "---"):
			flush()
			truncated = true
			if p := strings.TrimSuffix(strings.TrimPrefix(t, "---TRUNCATED:"), "---"); p != "" {
				unreadable[p] = true
			}
		case curFile != "":
			curLines = append(curLines, raw)
		}
	}
	flush()
	cfg, applied := models.SSHConfig{}, false
	if _, ok := files["/etc/ssh/sshd_config"]; ok {
		cfg = collectors.ParseSSHConfig(files, ordered)
	}
	strs := map[string]*string{"permitrootlogin": &cfg.PermitRootLogin, "passwordauthentication": &cfg.PasswordAuthentication, "pubkeyauthentication": &cfg.PubkeyAuthentication, "permitemptypasswords": &cfg.PermitEmptyPasswords, "x11forwarding": &cfg.X11Forwarding}
	ints := map[string]*int{"port": &cfg.Port, "maxauthtries": &cfg.MaxAuthTries}
	for raw := range strings.SplitSeq(strings.TrimSpace(sshdT), "\n") {
		if f := strings.Fields(raw); len(f) >= 2 {
			if key := strings.ToLower(f[0]); strs[key] != nil {
				*strs[key], applied = strings.ToLower(strings.Join(f[1:], " ")), true
			} else if ints[key] != nil {
				if n, err := strconv.Atoi(f[1]); err == nil && n > 0 && (key != "port" || n <= 65535) {
					*ints[key], applied = n, true
				}
			}
		}
	}
	if applied {
		cfg.Present, cfg.EffectiveObserved = true, true
		return cfg, "", false
	}
	if !cfg.Present {
		return models.SSHConfig{}, "", false
	}
	confirmed, activeUnreadable, activeTrunc, blocked := map[string]bool{}, map[string]bool{}, false, false
	checkFileDirectives := func(content string, allowDropin bool) {
		for raw := range strings.SplitSeq(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.Index(line, " #"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			f := strings.Fields(strings.ReplaceAll(line, "=", " "))
			if len(f) < 2 {
				continue
			}
			key := strings.ToLower(f[0])
			if key == "match" {
				blocked = true
				return
			}
			if key == "include" {
				for _, rawPat := range f[1:] {
					isStdDropin := rawPat == "/etc/ssh/sshd_config.d/*.conf" || rawPat == "sshd_config.d/*.conf"
					if !isStdDropin || !allowDropin {
						activeUnreadable[rawPat], blocked = true, true
					} else if len(unreadable) > 0 || truncated {
						for p := range unreadable {
							activeUnreadable[p] = true
						}
						activeTrunc = activeTrunc || truncated
						blocked = true
					} else {
						for _, path := range ordered {
							if strings.HasPrefix(path, "/etc/ssh/sshd_config.d/") && slices.Contains(cfg.ConfigFiles, path) {
								for dr := range strings.SplitSeq(files[path], "\n") {
									dl := strings.TrimSpace(dr)
									if dl == "" || strings.HasPrefix(dl, "#") {
										continue
									}
									if i := strings.Index(dl, " #"); i >= 0 {
										dl = strings.TrimSpace(dl[:i])
									}
									df := strings.Fields(strings.ReplaceAll(dl, "=", " "))
									if len(df) < 2 {
										continue
									}
									dk := strings.ToLower(df[0])
									if dk == "match" || dk == "include" {
										if dk == "include" {
											for _, p := range df[1:] {
												activeUnreadable[p] = true
											}
										}
										blocked = true
										break
									}
									if !blocked {
										confirmed[dk] = true
									}
								}
							}
						}
					}
				}
				continue
			}
			if !blocked {
				confirmed[key] = true
			}
		}
	}
	checkFileDirectives(files["/etc/ssh/sshd_config"], true)
	// Clear synthesized or unconfirmed defaults when sshd -T is unavailable.
	for k, ptr := range strs {
		if !confirmed[k] {
			*ptr = ""
		}
	}
	if len(activeUnreadable) > 0 {
		cfg.UnreadableIncludes = slices.Sorted(maps.Keys(activeUnreadable))
		return cfg, "ssh config incomplete: sshd -T unavailable and includes unreadable or skipped", activeTrunc
	}
	if cfg.HasMatchBlocks {
		return cfg, "ssh config incomplete: sshd -T unavailable and Match blocks present", false
	}
	return cfg, "ssh config incomplete: sshd -T unavailable; evaluated explicit sshd_config directives only", false
}
func parseScanSSHContainers(body string) []models.DockerContainer {
	ctrs := []models.DockerContainer{}
	for raw := range strings.SplitSeq(body, "\n") {
		if f := strings.Split(strings.TrimRight(raw, "\r"), "\t"); len(f) >= 4 {
			if id, name, image, state := strings.TrimSpace(f[0]), strings.TrimPrefix(strings.TrimSpace(f[1]), "/"), strings.TrimSpace(f[2]), strings.TrimSpace(f[3]); id != "" || name != "" || image != "" {
				bindings := []models.DockerPortBinding{}
				for _, part := range strings.Split(strings.Join(f[4:], "\t"), ",") {
					if host, cont, ok := strings.Cut(strings.TrimSpace(part), "->"); ok {
						c, p, _ := strings.Cut(strings.TrimSpace(cont), "/")
						hostIP, portStr := "", strings.TrimSpace(host)
						if i := strings.LastIndex(portStr, ":"); i >= 0 {
							hostIP, portStr = strings.Trim(portStr[:i], "[]"), strings.TrimSpace(portStr[i+1:])
						}
						cp, e1 := strconv.Atoi(strings.TrimSpace(c))
						if hp, e2 := strconv.Atoi(portStr); e1 == nil && e2 == nil && cp > 0 && hp > 0 {
							bindings = append(bindings, models.DockerPortBinding{HostIP: hostIP, HostPort: hp, ContainerPort: cp, Protocol: briefFirstNonEmpty(strings.ToLower(strings.TrimSpace(p)), "tcp")})
						}
					}
				}
				ctrs = append(ctrs, models.DockerContainer{ID: id, Name: name, Image: image, State: state, Mounts: []string{}, Ports: bindings})
			}
		}
	}
	return ctrs
}
func scanSSHPartialReport(facts *models.SnapshotFacts, name, msg string, truncated bool) {
	facts.CollectorReports[name] = models.CollectorReport{Status: models.CollectorStatusPartial, Truncated: truncated, Error: msg}
}
func scanCountNonEmptyLines(s string) int {
	n := 0
	for line := range strings.SplitSeq(s, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}
