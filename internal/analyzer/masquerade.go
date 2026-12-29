package analyzer

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	corroboratorMemfdExe               = "memfd_exe"
	corroboratorUntrustedDeletedExe    = "untrusted_deleted_exe"
	corroboratorUntrustedOrHiddenPath  = "untrusted_or_hidden_exe_path"
	corroboratorUnexpectedListenSocket = "unexpected_listening_socket"
	corroboratorHostPreloadPresent     = "host_preload_present"
)

var multicallBinaryNames = map[string]struct{}{
	"busybox":              {},
	"busybox-static":       {},
	"toybox":               {},
	"coreutils":            {},
	"kmod":                 {},
	"ip":                   {},
	"xtables-legacy-multi": {},
	"xtables-nft-multi":    {},
	"ebtables-legacy":      {},
	"lvm":                  {},
	"dropbearmulti":        {},
	"systemd":              {},
	"udevadm":              {},
}

var daemonAliasGroups = [][]string{
	{"apache2", "httpd", "apache"},
	{"cron", "crond"},
	{"mysql", "mysqld", "mariadb", "mariadbd"},
	{"postgresql", "postgres", "postmaster"},
	{"redis-server", "redis"},
	{"dockerd", "docker"},
	{"rsyslogd", "rsyslog"},
	{"chronyd", "chrony"},
	{"ntpd", "ntp"},
	{"dhclient", "dhcpcd"},
	{"init", "systemd"},
	{"ssh", "sshd", "sshd-session", "sshd-auth"},
	{"named", "bind"},
	{"samba", "smbd", "nmbd", "nmb"},
	{"snmpd", "snmp"},
	{"fail2ban-server", "fail2ban"},
	{"tailscaled", "tailscale"},
	{"systemd-logind", "logind"},
	{"systemd-udevd", "udevd"},
	{"systemd-networkd", "systemd-network"},
	{"systemd-resolved", "systemd-resolve"},
}

var expectedPortServices = map[int][]string{
	21:    {"ftp", "vsftpd", "proftpd", "pure-ftpd", "ftpd"},
	22:    {"ssh", "sshd", "openssh"},
	25:    {"smtp", "postfix", "sendmail", "exim", "exim4", "master"},
	53:    {"dns", "named", "bind", "unbound", "dnsmasq", "coredns"},
	80:    {"http", "httpd", "nginx", "apache2", "caddy", "haproxy", "lighttpd", "traefik", "envoy"},
	110:   {"pop3", "dovecot", "courier"},
	123:   {"ntp", "ntpd", "chronyd", "chrony"},
	139:   {"smb", "smbd", "samba", "nmbd"},
	143:   {"imap", "dovecot", "courier"},
	389:   {"ldap", "slapd", "389-ds", "dirsrv"},
	443:   {"https", "httpd", "nginx", "apache2", "caddy", "haproxy", "lighttpd", "traefik", "envoy"},
	445:   {"smb", "smbd", "samba"},
	465:   {"smtp", "postfix", "sendmail", "exim", "exim4", "master"},
	514:   {"syslog", "rsyslog", "rsyslogd", "syslogd"},
	587:   {"smtp", "submission", "postfix", "sendmail", "exim", "exim4", "master"},
	636:   {"ldap", "ldaps", "slapd", "389-ds", "dirsrv"},
	993:   {"imaps", "dovecot"},
	995:   {"pop3s", "dovecot"},
	2375:  {"docker", "dockerd"},
	2376:  {"docker", "dockerd"},
	3306:  {"mysql", "mysqld", "mariadb", "mariadbd"},
	3389:  {"rdp", "xrdp"},
	5432:  {"postgres", "postgresql", "postmaster"},
	5672:  {"rabbitmq", "beam.smp", "amqp"},
	5900:  {"vnc", "vncserver", "x11vnc"},
	6379:  {"redis", "redis-server"},
	6443:  {"kube-apiserver", "kubelet", "kubernetes"},
	8080:  {"http", "httpd", "nginx", "apache2", "caddy", "haproxy", "tomcat", "java", "envoy"},
	8443:  {"https", "httpd", "nginx", "apache2", "caddy", "haproxy", "tomcat", "java", "envoy"},
	9200:  {"elasticsearch", "http"},
	9300:  {"elasticsearch"},
	11211: {"memcached"},
	27017: {"mongodb", "mongod", "mongo"},
}

func evaluateProcessMasqueradeFindings(facts models.SnapshotFacts, host models.Host, snap models.Snapshot, refNow time.Time, carried map[string]bool, add func(findingSpec) models.Finding) {
	if len(facts.Processes) == 0 {
		return
	}
	observedAt := refNow
	if observedAt.IsZero() {
		observedAt = snap.CreatedAt
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	portsVerified := corroborationCollectorVerified(facts, "ports", refNow, carried)
	hostPreloadVerified := authoritativeHostPreloadPresent(facts, refNow, carried)

	for _, proc := range facts.Processes {
		if proc.StartTimeTicks == 0 || proc.ExeObservation == nil ||
			proc.ExeObservation.State != models.ObservationStatePresent ||
			strings.TrimSpace(proc.Exe) == "" {
			continue
		}
		state, _ := models.EvaluateResourceObservation(proc.ExeObservation, refNow, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, true)
		if state != models.ObservationStatePresent {
			continue
		}
		exe, exeDeleted := normalizeProcessExe(proc)
		if exe == "" {
			continue
		}
		if isLegitimateRuncProcess(proc) {
			continue
		}
		exeBase := filepath.Base(exe)
		exeMemfd := proc.ExeMemfd || isMemfdExePath(exe)
		comm := strings.TrimSpace(proc.Comm)

		masquerade := false
		if isKernelThreadComm(comm) {
			masquerade = true
		} else if !proc.InContainerNS {
			masquerade = commExeMasquerade(proc, exe, exeBase)
			if !masquerade && exeDeleted && !exeMemfd && isTrustedSystemBinaryPath(exe) && processNamesMatch(comm, exeBase) {
				continue
			}
		}

		if masquerade {
			corroborators := masqueradeCorroborators(proc, facts, exe, exeBase, exeDeleted, exeMemfd, portsVerified, hostPreloadVerified)
			severity := models.SeverityHigh
			if len(corroborators) > 0 {
				severity = models.SeverityCritical
			}
			evidence := processEvidence(proc, exe, exeDeleted, exeMemfd, corroborators, observedAt, snap.ID)
			title := fmt.Sprintf("Process %q masquerades with an unexpected executable", comm)
			if isKernelThreadComm(comm) {
				title = fmt.Sprintf("Userspace process masquerades as kernel thread %q", comm)
			}
			description := fmt.Sprintf("Process %d reports command name %q but executes %s.", proc.PID, comm, exe)
			if len(corroborators) > 0 {
				description = fmt.Sprintf("%s Independent corroborating signals: %s.", description, strings.Join(corroborators, ", "))
			}
			add(findingSpec{
				RuleID:           RuleProcessMasquerade,
				Category:         models.CategoryFIM,
				Severity:         severity,
				Title:            title,
				Description:      description,
				Evidence:         evidence,
				Remediation:      "Inspect the process executable and parent lineage, then terminate and investigate if the binary is not authorized.",
				Service:          comm,
				FingerprintParts: processFingerprintParts(proc),
			})
			continue
		}

		if exeDeleted && !exeMemfd && isTrustedSystemBinaryPath(exe) && processNamesMatch(comm, exeBase) {
			continue
		}
		if !exeMemfd && !exeDeleted {
			continue
		}
		corroborators := filelessCorroborators(proc, facts, exe, exeBase, portsVerified, hostPreloadVerified)
		severity := models.SeverityHigh
		if len(corroborators) > 0 {
			severity = models.SeverityCritical
		}
		evidence := processEvidence(proc, exe, exeDeleted, exeMemfd, corroborators, observedAt, snap.ID)
		description := fmt.Sprintf("Process %d (%q) executes from a %s without a persistent on-disk binary.", proc.PID, comm, filelessKind(exeMemfd, exeDeleted))
		if len(corroborators) > 0 {
			description = fmt.Sprintf("%s Independent corroborating signals: %s.", description, strings.Join(corroborators, ", "))
		}
		add(findingSpec{
			RuleID:           RuleProcessFileless,
			Category:         models.CategoryFIM,
			Severity:         severity,
			Title:            fmt.Sprintf("Fileless process execution detected: %s", comm),
			Description:      description,
			Evidence:         evidence,
			Remediation:      "Identify the fileless process origin and parent, capture volatile state, then terminate and investigate persistence mechanisms.",
			Service:          comm,
			FingerprintParts: processFingerprintParts(proc),
		})
	}
}

func filelessKind(memfd, deleted bool) string {
	switch {
	case memfd && deleted:
		return "memfd deleted executable"
	case memfd:
		return "memfd executable"
	default:
		return "deleted executable"
	}
}

func processFingerprintParts(proc models.ProcessInfo) []string {
	return []string{strconv.Itoa(proc.PID), strconv.FormatUint(proc.StartTimeTicks, 10)}
}

func processEvidence(proc models.ProcessInfo, exe string, exeDeleted, exeMemfd bool, corroborators []string, observedAt time.Time, snapshotID string) map[string]any {
	if corroborators == nil {
		corroborators = []string{}
	}
	evidence := map[string]any{
		"pid":                proc.PID,
		"start_time_ticks":   proc.StartTimeTicks,
		"comm":               proc.Comm,
		"exe":                exe,
		"exe_deleted":        exeDeleted,
		"exe_memfd":          exeMemfd,
		"in_container_ns":    proc.InContainerNS,
		"namespace_observed": proc.NamespaceObserved,
		"corroborators":      corroborators,
	}
	stampEvidenceProvenance(evidence, snapshotID, observedAt)
	return evidence
}

func normalizeProcessExe(proc models.ProcessInfo) (string, bool) {
	exe := strings.TrimSpace(proc.Exe)
	deleted := proc.ExeDeleted
	if strings.HasSuffix(exe, " (deleted)") {
		deleted = true
		exe = strings.TrimSpace(strings.TrimSuffix(exe, " (deleted)"))
	}
	return exe, deleted
}

func isMemfdExePath(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	return strings.HasPrefix(lower, "/memfd:") || strings.HasPrefix(lower, "memfd:")
}

func isLegitimateRuncProcess(proc models.ProcessInfo) bool {
	if strings.Contains(strings.ToLower(proc.Exe), "runc_cloned") {
		return true
	}
	comm := strings.ToLower(strings.TrimSpace(proc.Comm))
	switch comm {
	case "runc", "docker-runc", "runc:[0:parent]", "runc:[1:child]", "runc:[2:init]", "crun":
		return true
	}
	return strings.HasPrefix(comm, "containerd-shim")
}

func isKernelThreadComm(comm string) bool {
	value := strings.ToLower(strings.TrimSpace(comm))
	value = strings.TrimPrefix(value, "[")
	value = strings.TrimSuffix(value, "]")
	if value == "" {
		return false
	}
	prefixes := []string{
		"kworker", "ksoftirqd", "migration", "rcu", "kcompactd", "kswapd",
		"khugepaged", "oom_reaper", "watchdog", "idle", "swapper", "kthreadd",
		"irq/", "jbd2", "kdevtmpfs", "khelper", "kblockd", "ksmd", "cpuhp/",
		"idle_inject", "kstrp",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func isMulticallBinary(exeBase string) bool {
	_, ok := multicallBinaryNames[strings.ToLower(strings.TrimSpace(exeBase))]
	return ok
}

func isInterpreterBinary(name string) bool {
	value := strings.ToLower(strings.TrimSpace(name))
	if value == "" {
		return false
	}
	for _, prefix := range []string{"python", "perl", "ruby", "php"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	if idx := strings.IndexAny(value, ": "); idx > 0 {
		value = value[:idx]
	}
	switch value {
	case "node", "nodejs", "java", "bash", "sh", "dash", "ash", "zsh", "env",
		"pwsh", "dotnet", "beam.smp", "erl":
		return true
	}
	return false
}

func isRenamedWorkerThread(comm string) bool {
	value := strings.ToLower(strings.TrimSpace(comm))
	if value == "" {
		return false
	}
	switch value {
	case "gmain", "gdbus", "libuv-worker", "web content", "isolated web co":
		return true
	}
	for _, prefix := range []string{"pool-", "tokio-runtime-", "v8 worker", "threadpool"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func isSdPamProcess(comm, exeBase, exe string) bool {
	if !strings.EqualFold(strings.TrimSpace(comm), "(sd-pam)") && !strings.EqualFold(strings.TrimSpace(comm), "sd-pam") {
		return false
	}
	lowerBase := strings.ToLower(exeBase)
	lowerExe := strings.ToLower(exe)
	return strings.Contains(lowerBase, "systemd") || strings.Contains(lowerBase, "pam") ||
		strings.Contains(lowerExe, "/systemd/") || strings.Contains(lowerExe, "/pam")
}

func isSshdTitleMatch(comm, exeBase string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(comm)), "sshd") &&
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(exeBase)), "sshd")
}

func commExeMasquerade(proc models.ProcessInfo, exe, exeBase string) bool {
	comm := strings.TrimSpace(proc.Comm)
	if comm == "" {
		return false
	}
	if isMulticallBinary(exeBase) {
		return false
	}
	if isSshdTitleMatch(comm, exeBase) {
		return false
	}
	if isSdPamProcess(comm, exeBase, exe) {
		return false
	}
	if isRenamedWorkerThread(comm) {
		return false
	}
	if isInterpreterBinary(exeBase) {
		return false
	}
	return !processNamesMatch(comm, exeBase)
}

func processNamesMatch(comm, exeBase string) bool {
	value := strings.ToLower(strings.TrimSpace(comm))
	base := strings.ToLower(filepath.Base(strings.TrimSpace(exeBase)))
	if strings.HasPrefix(base, "memfd:") {
		base = strings.TrimPrefix(base, "memfd:")
	}
	if value == "" || base == "" || base == "." {
		return false
	}
	candidates := []string{value}
	if idx := strings.IndexAny(value, ": "); idx > 0 {
		if token := strings.TrimSpace(value[:idx]); token != "" {
			candidates = append(candidates, token)
		}
	}
	for _, candidate := range candidates {
		if candidate == base {
			return true
		}
		if len(candidate) == 15 && strings.HasPrefix(base, candidate) {
			return true
		}
		if len(candidate) >= 3 && len(base) >= 3 {
			if strings.HasPrefix(base, candidate) && isNameSuffixBoundary(base[len(candidate):]) {
				return true
			}
			if strings.HasPrefix(candidate, base) && isNameSuffixBoundary(candidate[len(base):]) {
				return true
			}
		}
		if daemonNamesAlias(candidate, base) {
			return true
		}
	}
	return false
}

func isNameSuffixBoundary(rest string) bool {
	if rest == "" {
		return true
	}
	c := rest[0]
	return c == '.' || c == '-' || c == '_' || c == '/' || (c >= '0' && c <= '9')
}

func daemonNamesAlias(left, right string) bool {
	for _, group := range daemonAliasGroups {
		leftFound := false
		rightFound := false
		for _, member := range group {
			if left == member {
				leftFound = true
			}
			if right == member {
				rightFound = true
			}
		}
		if leftFound && rightFound {
			return true
		}
	}
	return false
}

func isTrustedSystemBinaryPath(path string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	if cleaned == "." || !strings.HasPrefix(cleaned, "/") {
		return false
	}
	for _, prefix := range []string{
		"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
		"/usr/lib/", "/usr/libexec/", "/usr/lib64/", "/lib/", "/lib64/",
	} {
		if strings.HasPrefix(cleaned, prefix) {
			return true
		}
	}
	return false
}

func isUntrustedOrHiddenExePath(exe string) bool {
	if isMemfdExePath(exe) {
		return true
	}
	cleaned := filepath.Clean(strings.TrimSpace(exe))
	if cleaned == "." || !strings.HasPrefix(cleaned, "/") {
		return true
	}
	if strings.HasPrefix(filepath.Base(cleaned), ".") {
		return true
	}
	return !isTrustedSystemBinaryPath(cleaned)
}

func corroborationCollectorVerified(facts models.SnapshotFacts, collector string, refNow time.Time, carried map[string]bool) bool {
	if carried != nil && carried[collector] {
		return false
	}
	rep, hasRep := facts.RawCollectorReport(collector)
	strict := facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion ||
		(hasRep && rep.Observation != nil)
	if strict {
		ok, _ := models.EvaluateCollectorAuthority(facts, collector, models.CollectorAuthorityOptions{
			ReferenceNow:      refNow,
			RequireRawReport:  true,
			CarriedCollectors: carried,
		})
		return ok
	}
	if hasRep && rep.Truncated {
		return false
	}
	return facts.CollectorAuthoritative(collector)
}

func masqueradeCorroborators(proc models.ProcessInfo, facts models.SnapshotFacts, exe, exeBase string, exeDeleted, exeMemfd, portsVerified, hostPreloadVerified bool) []string {
	corroborators := make([]string, 0, 3)
	switch {
	case exeMemfd:
		corroborators = append(corroborators, corroboratorMemfdExe)
	case exeDeleted:
		if !isTrustedSystemBinaryPath(exe) {
			corroborators = append(corroborators, corroboratorUntrustedDeletedExe)
		}
	default:
		if isUntrustedOrHiddenExePath(exe) {
			corroborators = append(corroborators, corroboratorUntrustedOrHiddenPath)
		}
	}
	if processHasUnexpectedListeningSocket(proc, facts, exeBase, portsVerified) {
		corroborators = append(corroborators, corroboratorUnexpectedListenSocket)
	}
	if hostPreloadCorroborates(proc, hostPreloadVerified) {
		corroborators = append(corroborators, corroboratorHostPreloadPresent)
	}
	return corroborators
}

func filelessCorroborators(proc models.ProcessInfo, facts models.SnapshotFacts, exe, exeBase string, portsVerified, hostPreloadVerified bool) []string {
	corroborators := make([]string, 0, 2)
	if processHasUnexpectedListeningSocket(proc, facts, exeBase, portsVerified) {
		corroborators = append(corroborators, corroboratorUnexpectedListenSocket)
	}
	if hostPreloadCorroborates(proc, hostPreloadVerified) {
		corroborators = append(corroborators, corroboratorHostPreloadPresent)
	}
	return corroborators
}

func processHasUnexpectedListeningSocket(proc models.ProcessInfo, facts models.SnapshotFacts, exeBase string, portsVerified bool) bool {
	if !portsVerified || proc.PID <= 0 {
		return false
	}
	for _, socket := range facts.Ports {
		if socket.PID <= 0 || socket.PID != proc.PID {
			continue
		}
		if socketConflictsWithExe(socket, exeBase) {
			return true
		}
	}
	return false
}

func socketConflictsWithExe(socket models.ListeningSocket, exeBase string) bool {
	service := strings.TrimSpace(socket.Process)
	if service != "" && !processNamesMatch(service, exeBase) {
		return true
	}
	expected := expectedPortServices[socket.Port]
	if len(expected) == 0 {
		return false
	}
	if matchesAnyExpectedName(exeBase, expected) {
		return false
	}
	return true
}

func matchesAnyExpectedName(value string, expected []string) bool {
	for _, name := range expected {
		if processNamesMatch(value, name) {
			return true
		}
	}
	return false
}

func hostPreloadCorroborates(proc models.ProcessInfo, hostPreloadVerified bool) bool {
	if !hostPreloadVerified || !proc.NamespaceObserved || proc.InContainerNS {
		return false
	}
	return true
}

func authoritativeHostPreloadPresent(facts models.SnapshotFacts, refNow time.Time, carried map[string]bool) bool {
	if carried != nil && carried["fim"] {
		return false
	}
	legacy := facts.EvidenceSchemaVersion == 0 && len(facts.CollectorReports) == 0
	if legacy {
		if !facts.CollectorAuthoritative("fim") {
			return false
		}
	} else {
		ok, _ := models.EvaluateCollectorAuthority(facts, "fim", models.CollectorAuthorityOptions{
			ReferenceNow:      refNow,
			RequireRawReport:  true,
			CarriedCollectors: carried,
		})
		if !ok {
			return false
		}
	}
	entry, ok := fimEntryMap(facts.FIM)[ldSoPreloadPath]
	if !ok || !entry.Exists {
		return false
	}
	if entry.Observation == nil {
		return legacy
	}
	state, reason := models.EvaluateResourceObservation(entry.Observation, refNow, models.DefaultMaxFreshnessAge, models.DefaultMaxClockSkew, !legacy)
	return state == models.ObservationStatePresent && reason == ""
}
