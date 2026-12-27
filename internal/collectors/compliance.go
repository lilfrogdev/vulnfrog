package collectors

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const complianceCommandTimeout = 2 * time.Second

// CollectCompliance gathers read-only host hardening evidence from local files and bounded commands.
func CollectCompliance(ctx context.Context, services []models.ServiceInfo) (models.CompliancePosture, error) {
	return collectCompliance(ctx, services, false)
}
func collectCompliance(ctx context.Context, services []models.ServiceInfo, servicesAuthoritative bool) (models.CompliancePosture, error) {
	posture := models.CompliancePosture{
		WeakSSHCrypto:     []string{},
		ExtraUID0Accounts: []string{},
		MACFramework:      "none",
		MACMode:           "disabled",
		FapolicydMode:     "absent",
	}
	collected := false

	if raw, ok := readComplianceFile("/proc/sys/crypto/fips_enabled"); ok {
		collected = true
		posture.FIPSEnabled = ParseFIPSEnabled(raw)
	}
	if raw, ok := readComplianceFile("/etc/crypto-policies/state/current"); ok {
		collected = true
		posture.CryptoPolicy = ParseCryptoPolicy(raw)
	}
	var sshFiles map[string]string
	var sshOrdered []string
	var sshUnreadable map[string]bool
	sshdT, sshdTruncated, sshdErr := runComplianceCommandStatus(ctx, "sshd", "-T")
	if sshdErr == nil && strings.TrimSpace(sshdT) != "" {
		collected = true
	} else {
		sshdT = ""
		sshFiles, sshOrdered, sshUnreadable = loadSSHComplianceFilesDetailed()
		collected = collected || len(sshFiles) > 0
	}

	posture.WeakSSHCrypto = DetectWeakSSHCrypto(sshFiles, sshOrdered, sshdT)
	posture.SSHKexAlgorithms, posture.SSHPQCKex = DetectSSHKexAlgorithms(sshFiles, sshOrdered, sshdT)
	posture.SSHCryptoObserved = detectSSHCryptoObserved(sshFiles, sshOrdered, sshdT, sshdTruncated, sshUnreadable)

	posture.AuditdActive = detectAuditdActive(ctx, services, servicesAuthoritative)
	if raw, ok := readComplianceFile("/etc/audit/auditd.conf"); ok {
		collected = true
		posture.AuditdConfObserved = true
		posture.AuditMaxLogAction, posture.AuditSpaceLeftAction = ParseAuditdConfig(raw)
	}
	posture.AuditRuleCount, posture.AuditRulesObserved = collectAuditRuleCountStatus(ctx)

	fapConfRaw, fapConfOK := readComplianceFile("/etc/fapolicyd/fapolicyd.conf")
	fapActive, fapUnitKnown := detectFapolicydStatus(ctx, services, fapConfOK, servicesAuthoritative)
	posture.FapolicydMode, posture.FapolicydIntegrity = ResolveFapolicydPosture(fapConfRaw, fapConfOK, fapActive, fapUnitKnown)
	if fapConfOK || fapActive {
		collected = true
	}

	sysctls, sysctlsFound := collectSysctlHardening()
	posture.Sysctls = sysctls
	collected = collected || sysctlsFound

	appArmor, appArmorOK := readComplianceFile("/sys/module/apparmor/parameters/enabled")
	selinuxEnforce, selinuxEnforceOK := readComplianceFile("/sys/fs/selinux/enforce")
	selinuxConfig, selinuxConfigOK := readComplianceFile("/etc/selinux/config")
	if appArmorOK || selinuxEnforceOK || selinuxConfigOK {
		collected = true
	}
	posture.MACFramework, posture.MACMode = ParseMACStatus(appArmor, selinuxEnforce, selinuxConfig)

	if raw, ok := readComplianceFile("/etc/passwd"); ok {
		collected = true
		posture.PasswdObserved = true
		posture.ExtraUID0Accounts = ParseExtraUID0Accounts(raw)
	}
	if raw, ok := readComplianceFile("/etc/shadow"); ok {
		collected = true
		posture.ShadowObserved = true
		posture.EmptyPasswordAccounts = CountEmptyPasswordAccounts(raw)
	}
	if raw, ok := readComplianceFile("/etc/login.defs"); ok {
		collected = true
		posture.LoginDefsObserved = true
		posture.PassMaxDays, posture.PassMinLen = ParseLoginDefs(raw)
	}

	posture.TimeSyncActive, posture.TimeSyncService = DetectTimeSync(services)
	if !posture.TimeSyncActive && !servicesAuthoritative {
		if name := activeServiceViaSystemctl(ctx, []string{"chronyd", "chrony", "systemd-timesyncd", "ntpd"}); name != "" {
			collected = true
			posture.TimeSyncActive = true
			posture.TimeSyncService = name
		}
	}

	aptConf, aptOK := readComplianceFile("/etc/apt/apt.conf.d/20auto-upgrades")
	if !aptOK {
		aptConf, aptOK = readComplianceFile("/etc/apt/apt.conf.d/10periodic")
	}
	dnfConf, dnfOK := readComplianceFile("/etc/dnf/automatic.conf")
	if aptOK || dnfOK {
		collected = true
	}
	posture.AutoUpdatesEnabled, posture.AutoUpdatesService = ParseAutoUpdates(aptConf, dnfConf)

	if !collected {
		return posture, fmt.Errorf("no compliance data sources available")
	}
	return posture, nil
}

func readComplianceFile(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(data), true
}

func runComplianceCommand(ctx context.Context, name string, args ...string) (string, error) {
	out, _, err := runComplianceCommandStatus(ctx, name, args...)
	return out, err
}

func runComplianceCommandStatus(ctx context.Context, name string, args ...string) (string, bool, error) {
	cctx, cancel := context.WithTimeout(ctx, complianceCommandTimeout)
	defer cancel()

	var out cappedBuffer
	out.remaining = maxCommandOutputBytes
	cmd := commandContext(cctx, name, args...)
	cmd.Stdout = &out
	err := cmd.Run()
	return out.String(), out.truncated, err
}

func loadSSHComplianceFiles() (map[string]string, []string) {
	files, ordered, _ := loadSSHComplianceFilesDetailed()
	return files, ordered
}

func loadSSHComplianceFilesDetailed() (map[string]string, []string, map[string]bool) {
	files := map[string]string{}
	ordered := []string{}
	unreadable := map[string]bool{}
	if raw, ok := readComplianceFile(defaultSSHConfigPath); ok {
		files[defaultSSHConfigPath] = raw
		ordered = append(ordered, defaultSSHConfigPath)
	} else if _, err := os.Stat(defaultSSHConfigPath); err == nil {
		unreadable[defaultSSHConfigPath] = true
	}
	dropIns, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	if err != nil {
		dropIns = nil
	}
	sort.Strings(dropIns)
	for _, path := range dropIns {
		if raw, ok := readComplianceFile(path); ok {
			files[path] = raw
		} else {
			unreadable[path] = true
		}
	}
	return files, ordered, unreadable
}

func ParseFIPSEnabled(raw string) bool {
	return strings.TrimSpace(raw) == "1"
}

func ParseCryptoPolicy(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// DetectWeakSSHCrypto prefers `sshd -T` output and falls back to sshd_config plus included drop-ins.
func DetectWeakSSHCrypto(files map[string]string, orderedPaths []string, sshdTOutput string) []string {
	values := map[string]string{}
	if strings.TrimSpace(sshdTOutput) != "" {
		for _, raw := range strings.Split(sshdTOutput, "\n") {
			key, value := splitSSHDirective(strings.TrimSpace(raw))
			switch key {
			case "ciphers", "macs", "kexalgorithms":
				if _, exists := values[key]; !exists {
					values[key] = value
				}
			}
		}
	}
	if len(values) == 0 {
		values = sshCryptoFromConfig(files, orderedPaths)
	}

	seen := map[string]bool{}
	weak := []string{}
	add := func(kind, alg string) {
		entry := kind + ":" + alg
		if !seen[entry] {
			seen[entry] = true
			weak = append(weak, entry)
		}
	}
	for _, alg := range splitSSHAlgorithms(values["ciphers"]) {
		if isWeakCipher(alg) {
			add("cipher", alg)
		}
	}
	for _, alg := range splitSSHAlgorithms(values["macs"]) {
		if isWeakMAC(alg) {
			add("mac", alg)
		}
	}
	for _, alg := range splitSSHAlgorithms(values["kexalgorithms"]) {
		if isWeakKex(alg) {
			add("kex", alg)
		}
	}
	sort.Strings(weak)
	return weak
}

// DetectSSHKexAlgorithms prefers `sshd -T` output and falls back to sshd_config plus included drop-ins.
func DetectSSHKexAlgorithms(files map[string]string, orderedPaths []string, sshdTOutput string) ([]string, bool) {
	value := ""
	fromConfig := false
	if strings.TrimSpace(sshdTOutput) != "" {
		for _, raw := range strings.Split(sshdTOutput, "\n") {
			key, val := splitSSHDirective(strings.TrimSpace(raw))
			if key == "kexalgorithms" {
				value = val
				break
			}
		}
	}
	if value == "" {
		value = sshCryptoFromConfig(files, orderedPaths)["kexalgorithms"]
		fromConfig = value != ""
	}

	seen := map[string]bool{}
	algorithms := []string{}
	pqc := false
	for _, alg := range splitSSHAlgorithms(value) {
		if !seen[alg] {
			seen[alg] = true
			algorithms = append(algorithms, alg)
		}
		if alg == "mlkem768x25519-sha256" || alg == "sntrup761x25519-sha512" ||
			strings.HasPrefix(alg, "mlkem") || strings.HasPrefix(alg, "sntrup761") {
			pqc = true
		}
	}
	if fromConfig && !pqc {
		trimmed := strings.Trim(strings.TrimSpace(value), `"'`)
		if strings.HasPrefix(trimmed, "+") || strings.HasPrefix(trimmed, "^") {
			return []string{}, false
		}
	}
	return algorithms, pqc
}

func sshCryptoFromConfig(files map[string]string, orderedPaths []string) map[string]string {
	values := map[string]string{}
	visited := map[string]bool{}

	var process func(path string)
	process = func(path string) {
		content, ok := files[path]
		if !ok || visited[path] {
			return
		}
		visited[path] = true
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.Index(line, " #"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			key, value := splitSSHDirective(line)
			switch key {
			case "match":
				return
			case "include":
				for _, pattern := range strings.Fields(value) {
					for _, include := range expandSSHInclude(pattern, files) {
						process(include)
					}
				}
			case "ciphers", "macs", "kexalgorithms":
				if _, exists := values[key]; !exists {
					values[key] = value
				}
			}
		}
	}

	root := ""
	if _, ok := files[defaultSSHConfigPath]; ok {
		root = defaultSSHConfigPath
	} else if len(orderedPaths) > 0 {
		root = orderedPaths[0]
	}
	if root != "" {
		process(root)
	}
	return values
}

func detectSSHCryptoObserved(files map[string]string, orderedPaths []string, sshdTOutput string, sshdTruncated bool, unreadable map[string]bool) bool {
	if strings.TrimSpace(sshdTOutput) != "" {
		if sshdTruncated {
			return false
		}
		values := map[string]string{}
		for _, raw := range strings.Split(sshdTOutput, "\n") {
			key, value := splitSSHDirective(strings.TrimSpace(raw))
			switch key {
			case "ciphers", "macs", "kexalgorithms":
				if _, exists := values[key]; !exists {
					values[key] = value
				}
			}
		}
		for _, family := range []string{"ciphers", "macs", "kexalgorithms"} {
			trimmed := strings.Trim(strings.TrimSpace(values[family]), `"'`)
			if trimmed == "" || strings.HasPrefix(trimmed, "+") || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "^") ||
				len(splitSSHAlgorithms(trimmed)) == 0 {
				return false
			}
		}
		return true
	}
	return sshCryptoObservedFromConfig(files, orderedPaths, unreadable)
}

func sshCryptoObservedFromConfig(files map[string]string, orderedPaths []string, unreadable map[string]bool) bool {
	values := map[string]string{}
	visited := map[string]bool{}
	unresolved := false

	var process func(path string)
	process = func(path string) {
		if unresolved {
			return
		}
		content, ok := files[path]
		if !ok || visited[path] {
			return
		}
		visited[path] = true
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.Index(line, " #"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			key, value := splitSSHDirective(line)
			switch key {
			case "match":
				unresolved = true
				return
			case "include":
				for _, pattern := range strings.Fields(value) {
					matches := expandSSHInclude(pattern, files)
					if len(matches) == 0 {
						unresolved = true
						return
					}
					for path := range unreadable {
						if sshIncludePatternMatches(pattern, path) {
							unresolved = true
							return
						}
					}
					for _, include := range matches {
						process(include)
						if unresolved {
							return
						}
					}
				}
			case "ciphers", "macs", "kexalgorithms":
				if _, exists := values[key]; !exists {
					values[key] = value
				}
			}
		}
	}

	root := ""
	if _, ok := files[defaultSSHConfigPath]; ok {
		root = defaultSSHConfigPath
	} else if len(orderedPaths) > 0 {
		root = orderedPaths[0]
	}
	if root == "" {
		return false
	}
	process(root)
	if unresolved {
		return false
	}
	for _, family := range []string{"ciphers", "macs", "kexalgorithms"} {
		raw, ok := values[family]
		if !ok {
			return false
		}
		trimmed := strings.Trim(strings.TrimSpace(raw), `"'`)
		if trimmed == "" || strings.HasPrefix(trimmed, "+") || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "^") {
			return false
		}
		if len(splitSSHAlgorithms(trimmed)) == 0 {
			return false
		}
	}
	return true
}

func sshIncludePatternMatches(pattern, path string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if ok, err := filepath.Match(pattern, path); err == nil && ok {
		return true
	}
	if !filepath.IsAbs(pattern) {
		if ok, err := filepath.Match(filepath.Join("/etc/ssh", pattern), path); err == nil && ok {
			return true
		}
	}
	return false
}

func splitSSHAlgorithms(value string) []string {
	trimmed := strings.Trim(strings.TrimSpace(value), `"'`)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return []string{}
	}
	trimmed = strings.TrimLeft(trimmed, "+^")
	algorithms := []string{}
	for _, part := range strings.Split(trimmed, ",") {
		alg := strings.ToLower(strings.Trim(strings.TrimSpace(part), `"'`))
		if alg == "" || strings.HasPrefix(alg, "-") {
			continue
		}
		alg = strings.TrimLeft(alg, "+^")
		if alg != "" {
			algorithms = append(algorithms, alg)
		}
	}
	return algorithms
}

func isWeakCipher(alg string) bool {
	return strings.HasPrefix(alg, "arcfour") ||
		strings.HasPrefix(alg, "blowfish") ||
		strings.HasPrefix(alg, "cast128") ||
		strings.HasSuffix(alg, "-cbc") ||
		alg == "none"
}

func isWeakMAC(alg string) bool {
	return strings.HasPrefix(alg, "hmac-md5") ||
		strings.HasPrefix(alg, "hmac-sha1") ||
		strings.HasPrefix(alg, "umac-64") ||
		strings.HasPrefix(alg, "hmac-ripemd160") ||
		alg == "none"
}

func isWeakKex(alg string) bool {
	switch alg {
	case "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1":
		return true
	}
	return strings.HasPrefix(alg, "gss-gex-sha1-") ||
		strings.HasPrefix(alg, "gss-group1-sha1-") ||
		strings.HasPrefix(alg, "gss-group14-sha1-")
}

func detectAuditdActive(ctx context.Context, services []models.ServiceInfo, authoritative bool) bool {
	for _, service := range services {
		unit := strings.ToLower(strings.TrimSpace(service.Unit))
		if unit != "auditd.service" && unit != "auditd" {
			continue
		}
		if serviceIsActive(service) {
			return true
		}
	}
	if !authoritative {
		if out, err := runComplianceCommand(ctx, "systemctl", "is-active", "auditd"); err == nil {
			if strings.EqualFold(strings.TrimSpace(out), "active") {
				return true
			}
		}
	}
	for _, path := range []string{"/var/run/auditd.pid", "/run/auditd.pid"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

func ParseFapolicydConfig(raw string) (bool, string) {
	permissive := false
	integrity := ""
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "permissive":
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "1", "true", "yes":
				permissive = true
			case "0", "false", "no":
				permissive = false
			}
		case "integrity":
			switch v := strings.ToLower(strings.TrimSpace(value)); v {
			case "none", "size", "sha256":
				integrity = v
			}
		}
	}
	return permissive, integrity
}

func ResolveFapolicydPosture(confRaw string, confExists bool, active bool, unitKnown bool) (string, string) {
	permissive := false
	integrity := ""
	if confExists {
		permissive, integrity = ParseFapolicydConfig(confRaw)
	}
	if active {
		if confExists && permissive {
			return "permissive", integrity
		}
		return "enforcing", integrity
	}
	if confExists || unitKnown {
		return "disabled", integrity
	}
	return "absent", ""
}

func detectFapolicydStatus(ctx context.Context, services []models.ServiceInfo, confExists, authoritative bool) (bool, bool) {
	unitKnown := false
	for _, service := range services {
		unit := strings.ToLower(strings.TrimSpace(service.Unit))
		if unit != "fapolicyd.service" && unit != "fapolicyd" {
			continue
		}
		unitKnown = true
		if serviceIsActive(service) {
			return true, true
		}
	}
	pidPresent := fapolicydPidFileExists()
	if !confExists && !unitKnown && !pidPresent {
		return false, false
	}
	if !authoritative {
		if out, err := runComplianceCommand(ctx, "systemctl", "is-active", "fapolicyd"); err == nil {
			if strings.EqualFold(strings.TrimSpace(out), "active") {
				return true, true
			}
		}
	}
	if pidPresent {
		return true, true
	}
	return false, unitKnown
}

func fapolicydPidFileExists() bool {
	for _, path := range []string{"/run/fapolicyd.pid", "/var/run/fapolicyd.pid"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

func collectAuditRuleCount(ctx context.Context) int {
	count, _ := collectAuditRuleCountStatus(ctx)
	return count
}

var auditRulesDir = "/etc/audit/rules.d"

func collectAuditRuleCountStatus(ctx context.Context) (int, bool) {
	if out, err := runComplianceCommand(ctx, "auditctl", "-l"); err == nil {
		return CountAuditRules(out), true
	}
	total := 0
	matches, err := filepath.Glob(filepath.Join(auditRulesDir, "*.rules"))
	if err != nil {
		return 0, false
	}
	sort.Strings(matches)
	for _, path := range matches {
		if raw, ok := readComplianceFile(path); ok {
			total += CountAuditRules(raw)
		}
	}
	return total, false
}

func ParseAuditdConfig(raw string) (string, string) {
	maxLogAction := ""
	spaceLeftAction := ""
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "max_log_file_action":
			if maxLogAction == "" {
				maxLogAction = strings.TrimSpace(value)
			}
		case "space_left_action":
			if spaceLeftAction == "" {
				spaceLeftAction = strings.TrimSpace(value)
			}
		}
	}
	return maxLogAction, spaceLeftAction
}

var auditControlFlags = map[string]bool{
	"-D":                  true,
	"-b":                  true,
	"-f":                  true,
	"-e":                  true,
	"-r":                  true,
	"--backlog_wait_time": true,
	"-i":                  true,
	"-c":                  true,
}

func CountAuditRules(raw string) int {
	count := 0
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.EqualFold(line, "No rules") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || auditControlFlags[fields[0]] {
			continue
		}
		count++
	}
	return count
}

func ParseSysctlInt(raw string) *int {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	return &value
}

func collectSysctlHardening() (models.SysctlHardening, bool) {
	var posture models.SysctlHardening
	found := false
	read := func(path string) *int {
		raw, ok := readComplianceFile(path)
		if !ok {
			return nil
		}
		found = true
		return ParseSysctlInt(raw)
	}
	posture.ASLR = read("/proc/sys/kernel/randomize_va_space")
	posture.IPForward = read("/proc/sys/net/ipv4/ip_forward")
	posture.RPFilter = read("/proc/sys/net/ipv4/conf/all/rp_filter")
	posture.AcceptRedirects = read("/proc/sys/net/ipv4/conf/all/accept_redirects")
	posture.TCPSyncookies = read("/proc/sys/net/ipv4/tcp_syncookies")
	posture.SUIDDumpable = read("/proc/sys/fs/suid_dumpable")
	posture.DmesgRestrict = read("/proc/sys/kernel/dmesg_restrict")
	return posture, found
}

func ParseMACStatus(appArmorEnabled, selinuxEnforce, selinuxConfig string) (string, string) {
	switch strings.TrimSpace(selinuxEnforce) {
	case "1":
		return "selinux", "enforcing"
	case "0":
		return "selinux", "permissive"
	}

	switch strings.ToLower(strings.TrimSpace(appArmorEnabled)) {
	case "y", "1", "true":
		return "apparmor", "enforcing"
	}

	for _, rawLine := range strings.Split(selinuxConfig, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "SELINUX") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "disabled", "permissive", "enforcing":
			// Without /sys/fs/selinux/enforce, SELinux is not active in the running kernel.
			return "selinux", "disabled"
		}
	}
	return "none", "disabled"
}

func ParseExtraUID0Accounts(passwdContent string) []string {
	seen := map[string]bool{}
	accounts := []string{}
	for _, rawLine := range strings.Split(passwdContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 || strings.TrimSpace(fields[2]) != "0" {
			continue
		}
		user := strings.TrimSpace(fields[0])
		if user == "" || user == "root" || seen[user] {
			continue
		}
		seen[user] = true
		accounts = append(accounts, user)
	}
	sort.Strings(accounts)
	return accounts
}

// CountEmptyPasswordAccounts never retains hashes or usernames; locked markers are not empty passwords.
func CountEmptyPasswordAccounts(shadowContent string) int {
	count := 0
	for _, rawLine := range strings.Split(shadowContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) >= 3 && strings.TrimSpace(fields[0]) != "" && fields[1] == "" {
			count++
		}
	}
	return count
}

func ParseLoginDefs(raw string) (int, int) {
	passMaxDays := 0
	passMinLen := 0
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "PASS_MAX_DAYS":
			passMaxDays = value
		case "PASS_MIN_LEN":
			passMinLen = value
		}
	}
	return passMaxDays, passMinLen
}

var timeSyncServiceUnits = []string{
	"chronyd.service",
	"chrony.service",
	"systemd-timesyncd.service",
	"ntpd.service",
	"ntp.service",
}

func DetectTimeSync(services []models.ServiceInfo) (bool, string) {
	active := map[string]bool{}
	for _, service := range services {
		if serviceIsActive(service) {
			active[strings.ToLower(strings.TrimSpace(service.Unit))] = true
		}
	}
	for _, unit := range timeSyncServiceUnits {
		if active[unit] {
			return true, strings.TrimSuffix(unit, ".service")
		}
	}
	return false, ""
}

func serviceIsActive(service models.ServiceInfo) bool {
	active := strings.ToLower(strings.TrimSpace(service.ActiveState))
	sub := strings.ToLower(strings.TrimSpace(service.SubState))
	return active == "active" || active == "running" || sub == "running"
}

func activeServiceViaSystemctl(ctx context.Context, names []string) string {
	for _, name := range names {
		out, err := runComplianceCommand(ctx, "systemctl", "is-active", name)
		if err == nil && strings.EqualFold(strings.TrimSpace(out), "active") {
			return name
		}
	}
	return ""
}

func ParseAutoUpdates(aptAutoUpgrades, dnfAutoConf string) (bool, string) {
	if aptUnattendedUpgradesEnabled(aptAutoUpgrades) {
		return true, "unattended-upgrades"
	}
	if dnfApplyUpdatesEnabled(dnfAutoConf) {
		return true, "dnf-automatic"
	}
	return false, ""
}

func aptUnattendedUpgradesEnabled(raw string) bool {
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		for _, marker := range []string{"//", "#"} {
			if idx := strings.Index(line, marker); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
		}
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		idx := strings.Index(lower, "unattended-upgrade")
		if idx < 0 {
			continue
		}
		value := strings.TrimSpace(line[idx+len("unattended-upgrade"):])
		value = strings.TrimSpace(strings.TrimLeft(value, "=:"))
		value = strings.TrimSuffix(value, ";")
		value = strings.ToLower(strings.Trim(strings.TrimSpace(value), `"`))
		if value == "1" || value == "true" || value == "yes" {
			return true
		}
	}
	return false
}

func dnfApplyUpdatesEnabled(raw string) bool {
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "apply_updates") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "yes", "true", "1":
			return true
		}
	}
	return false
}
