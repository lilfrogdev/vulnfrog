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
	Timeout          time.Duration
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
	args := []string{"-p", strconv.Itoa(opts.Port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=" + strconv.Itoa(timeout)}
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
AGENT_BIN=$(command -v vulnfrog-agent 2>/dev/null || true); [ -x /usr/local/bin/vulnfrog-agent ] && AGENT_BIN=/usr/local/bin/vulnfrog-agent; if [ -n "$AGENT_BIN" ]; then printf '%s\n' '===VF_AGENT_JSON==='; VULNFROG_RETAIN_PROCESS_ARGS=false r "$AGENT_BIN" scan --json --retain-process-args=false && exit 0; fi; printf '%s\n' '===VF_FALLBACK===' '===VF_SECTION:HOST==='; printf 'os=%s\nkernel=%s\narch=%s\nhostname=%s\n' "$(uname -s 2>/dev/null)" "$(uname -r 2>/dev/null)" "$(uname -m 2>/dev/null)" "$(hostname 2>/dev/null)"; printf '%s\n' '===VF_SECTION:OS_RELEASE==='; cat /etc/os-release 2>/dev/null || true; printf '\n'; printf '%s\n' '===VF_SECTION:UPTIME==='; cat /proc/uptime 2>/dev/null || true; printf '%s\n' '===VF_SECTION:IPS==='; hostname -I 2>/dev/null || true; if command -v dpkg-query >/dev/null 2>&1; then printf '%s\n' '===VF_SECTION:PKG_DPKG_QUERY==='; dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\t${source:Package}\t${Origin}\t${Maintainer}\n' 2>/dev/null | head -n 10001; elif [ -r /var/lib/dpkg/status ]; then printf '%s\n' '===VF_SECTION:PKG_DPKG_STATUS==='; head -c 8388609 /var/lib/dpkg/status 2>/dev/null; printf '\n'; elif command -v rpm >/dev/null 2>&1; then printf '%s\n' '===VF_SECTION:PKG_RPM==='; rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n' 2>/dev/null | head -n 10001; elif [ -r /lib/apk/db/installed ]; then printf '%s\n' '===VF_SECTION:PKG_APK_DB==='; head -c 4194305 /lib/apk/db/installed 2>/dev/null; printf '\n'; elif command -v apk >/dev/null 2>&1; then printf '%s\n' '===VF_SECTION:PKG_APK_LIST==='; apk info -v 2>/dev/null | head -n 10001; fi; printf '%s\n' '===VF_SECTION:PORTS==='; (r ss -H -lntup || r ss -H -lntu || true); printf '%s\n' '===VF_SECTION:SSHD_T==='; (r sshd -T || true); printf '%s\n' '===VF_SECTION:SSHD_CONFIG==='; rd() { r test -r "$1" || return 0; printf '%s\n' "---FILE:$1---"; r cat "$1" || true; printf '\n'; }; rd /etc/ssh/sshd_config; i=0; for f in /etc/ssh/sshd_config.d/*.conf; do [ "$i" -ge 32 ] && break; r test -r "$f" || continue; rd "$f"; i=$((i+1)); done; printf '%s\n' '===VF_SECTION:FW_UFW==='; (r ufw status verbose || true); printf '%s\n' '===VF_SECTION:FW_NFT==='; (r nft list ruleset || true) | head -c 524289; printf '\n'; printf '%s\n' '===VF_SECTION:FW_IPTABLES==='; (r iptables -S INPUT || true); (r iptables -S OUTPUT || true); printf '%s\n' '===VF_SECTION:FW_FIREWALLD==='; (r firewall-cmd --state || true); printf '%s\n' '===VF_SECTION:PROCS==='; ps -eo pid=,uid=,comm= 2>/dev/null | head -n 501; printf '%s\n' '===VF_SECTION:CONTAINERS==='; (r docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Ports}}' || r podman ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Ports}}' || true) | head -n 201; exit 0`

func buildRemoteScanScript(useSudo bool) string {
	if useSudo {
		return strings.Replace(scanSSHScriptTemplate, "@R@", `r() { sudo -n "$@" 2>/dev/null || "$@" 2>/dev/null; }`, 1)
	}
	return strings.Replace(scanSSHScriptTemplate, "@R@", `r() { "$@" 2>/dev/null; }`, 1)
}
func collectRemoteSSH(ctx context.Context, opts scanSSHOptions, runner scanSSHRunner) (models.SnapshotFacts, []string, error) {
	if err := validateScanSSHOptions(opts); err != nil {
		return models.SnapshotFacts{}, nil, err
	}
	if runner == nil {
		runner = defaultScanSSHRunner
	}
	stdout, stderr, truncated, err := runner(ctx, buildScanSSHArgs(opts, buildRemoteScanScript(opts.UseSudo)), maxScanSSHOutputBytes)
	if err != nil {
		if msg := truncateText(strings.TrimSpace(stderr), 512); msg != "" {
			return models.SnapshotFacts{}, nil, fmt.Errorf("remote ssh scan failed: %w: %s", err, msg)
		}
		return models.SnapshotFacts{}, nil, fmt.Errorf("remote ssh scan failed: %w", err)
	}
	facts, warnings, err := parseRemoteScanOutput(stdout, opts.Target)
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
	return facts, warnings, err
}
func parseRemoteScanOutput(raw []byte, target string) (models.SnapshotFacts, []string, error) {
	if _, body, ok := strings.Cut(string(raw), scanSSHFallbackMarker); ok {
		return parseScanSSHFallback(body, target)
	} else if _, body, ok := strings.Cut(string(raw), scanSSHAgentMarker); ok {
		raw = []byte(body)
	} else if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return models.SnapshotFacts{}, nil, errors.New("unrecognized remote scan output")
	}
	var facts models.SnapshotFacts
	if err := json.Unmarshal(bytes.TrimSpace(raw), &facts); err != nil {
		return models.SnapshotFacts{}, nil, fmt.Errorf("parse remote agent json: %w", err)
	}
	if facts.Host.Hostname == "" {
		_, h, _ := strings.Cut(target, "@")
		facts.Host.Hostname = briefFirstNonEmpty(h, target)
	}
	return facts, normalizeScanFacts(&facts), nil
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
		} else if ok {
			facts.CollectorReports[k] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true}
		} else {
			facts.CollectorReports[k] = models.CollectorReport{Status: models.CollectorStatusUnavailable, Error: msg}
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
		facts.Ports, facts.CollectorReports["ports"] = collectors.ParseSSOutput(body), models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, PortsCompleteFamilies: &complete}
	} else {
		finish("ports", false, false, "listening sockets unavailable")
	}
	facts.SSH = parseScanSSHConfig(sec["SSHD_CONFIG"], sec["SSHD_T"])
	finish("ssh", false, facts.SSH.Present, "ssh configuration unavailable")
	fw, fwOK, fwPartial := parseScanSSHFirewall(sec)
	facts.Firewall = fw
	if fwPartial != "" {
		scanSSHPartialReport(&facts, "firewall", fwPartial, false)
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
func parseScanSSHFirewall(sec map[string]string) (models.FirewallPosture, bool, string) {
	parsers, first := map[string]func(string) models.FirewallPosture{"FW_UFW": collectors.ParseUFWStatus, "FW_NFT": collectors.ParseNftRuleset, "FW_IPTABLES": collectors.ParseIPTablesSave}, (*models.FirewallPosture)(nil)
	for _, name := range []string{"FW_UFW", "FW_NFT", "FW_IPTABLES", "FW_FIREWALLD"} {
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
		return *first, true, ""
	}
	return models.FirewallPosture{Backend: "none", DefaultInbound: "unknown", Rules: []models.FirewallRule{}}, false, ""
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
func parseScanSSHConfig(cfgBody, sshdT string) models.SSHConfig {
	files, ordered := map[string]string{}, []string{}
	for _, part := range strings.Split(cfgBody, "---FILE:")[1:] {
		if header, content, _ := strings.Cut(part, "\n"); strings.HasSuffix(strings.TrimSpace(header), "---") {
			if path := strings.TrimSuffix(strings.TrimSpace(header), "---"); path != "" {
				if _, exists := files[path]; !exists {
					files[path], ordered = content, append(ordered, path)
				}
			}
		}
	}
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
	}
	return cfg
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
