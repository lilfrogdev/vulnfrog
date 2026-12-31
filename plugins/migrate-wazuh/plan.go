package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultValidationDays = 14
	MaxHostTags           = 32
	MaxHostTagKeyLen      = 64
	MaxHostTagValueLen    = 128
	ipv6SSHReason         = "IPv6 SSH rollout is not yet supported by vulnfrog enroll ssh"
)

var sshUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)

type PlanOptions struct {
	SSHUser           string
	SSHPort           int
	VulnfrogServerURL string
	ValidationDays    int
	EnableLogs        bool
	EnableEBPF        bool
	Truncated         bool
	InputWarnings     []string
}

func DefaultPlanOptions() PlanOptions {
	return PlanOptions{
		SSHUser:        "root",
		SSHPort:        22,
		ValidationDays: DefaultValidationDays,
		EnableLogs:     true,
		EnableEBPF:     true,
	}
}

type ClassifiedHost struct {
	AgentID      string            `json:"agent_id"`
	Hostname     string            `json:"hostname"`
	IP           string            `json:"ip"`
	OSName       string            `json:"os_name"`
	OSPlatform   string            `json:"os_platform"`
	OSVersion    string            `json:"os_version,omitempty"`
	Arch         string            `json:"arch,omitempty"`
	Status       string            `json:"status"`
	WazuhGroups  []string          `json:"wazuh_groups,omitempty"`
	VulnfrogTags map[string]string `json:"vulnfrog_tags,omitempty"`
	Supported    bool              `json:"supported"`
	Readiness    string            `json:"readiness"`
	SafeTarget   bool              `json:"safe_target"`
	Reason       string            `json:"reason,omitempty"`
}

type ParityItem struct {
	Capability   string `json:"capability"`
	WazuhFeature string `json:"wazuh_feature"`
	VulnfrogCap  string `json:"vulnfrog_capability"`
	Status       string `json:"status"`
	Notes        string `json:"notes"`
}

type CoverageSummary struct {
	TotalAgents            int     `json:"total_agents"`
	SupportedLinux         int     `json:"supported_linux"`
	LinuxReady             int     `json:"linux_ready"`
	LinuxPreflightRequired int     `json:"linux_preflight_required"`
	UnsupportedWindows     int     `json:"unsupported_windows"`
	UnsupportedMacOS       int     `json:"unsupported_macos"`
	UnsupportedOther       int     `json:"unsupported_other"`
	SkippedManager         int     `json:"skipped_manager"`
	UnsafeTargets          int     `json:"unsafe_targets"`
	LinuxCoveragePct       float64 `json:"linux_coverage_pct"`
}

type MigrationPlan struct {
	GeneratedAt      time.Time        `json:"generated_at"`
	Truncated        bool             `json:"truncated,omitempty"`
	Coverage         CoverageSummary  `json:"coverage"`
	SupportedHosts   []ClassifiedHost `json:"supported_hosts"`
	UnsupportedHosts []ClassifiedHost `json:"unsupported_hosts"`
	Parity           []ParityItem     `json:"parity"`
	Warnings         []string         `json:"warnings,omitempty"`
}

func normalizePlanOptions(opts PlanOptions) (PlanOptions, error) {
	if !sshUserPattern.MatchString(opts.SSHUser) {
		return PlanOptions{}, errors.New("invalid SSHUser: must match ^[a-z_][a-z0-9._-]{0,31}$")
	}
	if opts.SSHPort < 1 || opts.SSHPort > 65535 {
		return PlanOptions{}, fmt.Errorf("invalid SSHPort %d: must be in 1..65535", opts.SSHPort)
	}
	if opts.ValidationDays <= 0 {
		opts.ValidationDays = DefaultValidationDays
	}
	if strings.TrimSpace(opts.VulnfrogServerURL) != "" {
		validated, err := validateVulnfrogServerURL(opts.VulnfrogServerURL)
		if err != nil {
			return PlanOptions{}, err
		}
		opts.VulnfrogServerURL = validated
	} else {
		opts.VulnfrogServerURL = ""
	}
	if opts.InputWarnings != nil {
		opts.InputWarnings = append([]string(nil), opts.InputWarnings...)
	}
	return opts, nil
}

func validateVulnfrogServerURL(raw string) (string, error) {
	validated, err := validateBaseURL(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid VulnfrogServerURL: %w", err)
	}
	if !strings.HasPrefix(strings.ToLower(validated), "https://") {
		return "", errors.New("invalid VulnfrogServerURL: must use https://")
	}
	parsed, err := url.Parse(validated)
	if err != nil {
		return "", errors.New("invalid VulnfrogServerURL")
	}
	host := parsed.Hostname()
	if isLoopbackOrUnspecifiedHost(host) {
		return "", fmt.Errorf("invalid VulnfrogServerURL: loopback host %q is not allowed", host)
	}
	return validated, nil
}

func isLoopbackOrUnspecifiedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if isLoopbackHost(h) {
		return true
	}
	if addr, ok := parseAddr(h); ok {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}

func BuildPlan(agents []Agent, opts PlanOptions) (MigrationPlan, error) {
	norm, err := normalizePlanOptions(opts)
	if err != nil {
		return MigrationPlan{}, err
	}
	plan := MigrationPlan{
		GeneratedAt: time.Now().UTC(),
		Truncated:   norm.Truncated,
		Parity:      FeatureParityReport(),
	}
	if len(norm.InputWarnings) > 0 {
		plan.Warnings = make([]string, 0, len(norm.InputWarnings))
		plan.Warnings = append(plan.Warnings, norm.InputWarnings...)
	}
	cov := CoverageSummary{TotalAgents: len(agents)}
	for _, agent := range agents {
		if strings.TrimSpace(agent.ID) == "000" {
			cov.SkippedManager++
			continue
		}
		host, family, err := classifyAgent(agent)
		if err != nil {
			return MigrationPlan{}, err
		}
		if !host.SafeTarget {
			cov.UnsafeTargets++
		}
		switch family {
		case "linux":
			cov.SupportedLinux++
			if host.Readiness == "ready" {
				cov.LinuxReady++
			} else {
				cov.LinuxPreflightRequired++
			}
			plan.SupportedHosts = append(plan.SupportedHosts, host)
		case "windows":
			cov.UnsupportedWindows++
			plan.UnsupportedHosts = append(plan.UnsupportedHosts, host)
		case "macos":
			cov.UnsupportedMacOS++
			plan.UnsupportedHosts = append(plan.UnsupportedHosts, host)
		default:
			cov.UnsupportedOther++
			plan.UnsupportedHosts = append(plan.UnsupportedHosts, host)
		}
	}
	endpoints := cov.TotalAgents - cov.SkippedManager
	if endpoints > 0 {
		cov.LinuxCoveragePct = float64(cov.SupportedLinux) * 100 / float64(endpoints)
	}
	plan.Coverage = cov
	sortClassifiedHosts(plan.SupportedHosts)
	sortClassifiedHosts(plan.UnsupportedHosts)
	return plan, nil
}

func classifyAgent(agent Agent) (ClassifiedHost, string, error) {
	id := strings.TrimSpace(agent.ID)
	name := strings.TrimSpace(agent.Name)
	ip := strings.TrimSpace(agent.IP)
	osName := strings.TrimSpace(agent.OS.Name)
	osPlatform := strings.TrimSpace(agent.OS.Platform)
	osVersion := strings.TrimSpace(agent.OS.Version)
	arch := effectiveArch(agent.OS)
	groups := make([]string, 0, len(agent.Groups))
	for _, g := range agent.Groups {
		groups = append(groups, g)
	}
	tags, err := mapWazuhGroups(agent.Groups)
	if err != nil {
		return ClassifiedHost{}, "", err
	}
	host := ClassifiedHost{
		AgentID:      id,
		Hostname:     name,
		IP:           ip,
		OSName:       osName,
		OSPlatform:   osPlatform,
		OSVersion:    osVersion,
		Arch:         arch,
		Status:       strings.TrimSpace(agent.Status),
		WazuhGroups:  groups,
		VulnfrogTags: tags,
	}
	if len(groups) == 0 {
		host.WazuhGroups = nil
	}
	_, safe, targetReason := validateSSHTarget(classifyTarget(ip, name))
	host.SafeTarget = safe
	family := detectOSFamily(osPlatform, osName, agent.OS.Uname)
	switch family {
	case "linux":
		host.Supported = true
		archReady := isReadyArch(arch)
		switch {
		case archReady && safe:
			host.Readiness = "ready"
		case !archReady && !safe:
			host.Readiness = "preflight_required"
			host.Reason = fmt.Sprintf("architecture %q requires preflight confirmation; %s", archDisplay(arch), targetReason)
		case !archReady:
			host.Readiness = "preflight_required"
			host.Reason = fmt.Sprintf("architecture %q requires preflight confirmation; supported rollout architectures are amd64/x86_64 and arm64/aarch64", archDisplay(arch))
		default:
			host.Readiness = "preflight_required"
			host.Reason = targetReason
		}
	case "windows":
		host.Supported = false
		host.Readiness = "unsupported"
		host.Reason = "Windows endpoints are not supported by the VulnFrog Linux agent; keep Wazuh or use a native EDR agent"
	case "macos":
		host.Supported = false
		host.Readiness = "unsupported"
		host.Reason = "macOS endpoints are not supported by the VulnFrog Linux agent; keep Wazuh or use a native EDR agent"
	default:
		host.Supported = false
		host.Readiness = "unsupported"
		host.Reason = "unsupported operating system family; Linux amd64/arm64 is required"
	}
	return host, family, nil
}

func classifyTarget(ip, hostname string) string {
	if ip != "" {
		return ip
	}
	return hostname
}

func effectiveArch(os AgentOS) string {
	arch := strings.TrimSpace(os.Arch)
	if arch != "" {
		return arch
	}
	for _, field := range strings.Fields(strings.ToLower(os.Uname)) {
		switch field {
		case "amd64", "x86_64", "arm64", "aarch64":
			return field
		}
	}
	return ""
}

func isReadyArch(arch string) bool {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64", "x86_64", "arm64", "aarch64":
		return true
	default:
		return false
	}
}

func archDisplay(arch string) string {
	if strings.TrimSpace(arch) == "" {
		return "unknown"
	}
	return arch
}

func detectOSFamily(platform, name, uname string) string {
	p := strings.ToLower(strings.TrimSpace(platform))
	n := strings.ToLower(strings.TrimSpace(name))
	u := strings.ToLower(strings.TrimSpace(uname))
	if p == "windows" || strings.Contains(p, "windows") ||
		n == "windows" || strings.Contains(n, "windows") ||
		strings.Contains(u, "windows") || strings.Contains(u, "microsoft") {
		return "windows"
	}
	if p == "darwin" || strings.Contains(p, "darwin") || p == "macos" || strings.Contains(p, "macos") ||
		strings.Contains(p, "mac os") || p == "osx" ||
		strings.Contains(n, "macos") || strings.Contains(n, "mac os") || strings.Contains(n, "os x") || strings.Contains(n, "darwin") ||
		strings.Contains(u, "darwin") {
		return "macos"
	}
	if p == "linux" || strings.Contains(p, "linux") || n == "linux" || strings.Contains(n, "linux") || strings.Contains(u, "linux") {
		return "linux"
	}
	for _, token := range []string{
		"ubuntu", "debian", "centos", "rhel", "redhat", "red hat", "fedora", "amazon", "amzn",
		"almalinux", "rocky", "suse", "sles", "arch", "alpine", "mint", "kali", "raspbian", "gentoo", "oracle",
	} {
		if p == token || strings.Contains(p, token) || n == token || strings.Contains(n, token) {
			return "linux"
		}
	}
	return "other"
}

func validateSSHTarget(raw string) (string, bool, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false, "SSH target is missing"
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", false, "SSH target contains whitespace or control characters"
		}
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", false, "SSH target must not start with a hyphen"
	}
	lower := strings.ToLower(strings.TrimSuffix(trimmed, "."))
	switch lower {
	case "any", "unknown", "localhost", "none":
		return "", false, fmt.Sprintf("placeholder or loopback target %q is not safe for SSH rollout", trimmed)
	}
	if strings.HasSuffix(lower, ".localhost") {
		return "", false, fmt.Sprintf("placeholder or loopback target %q is not safe for SSH rollout", trimmed)
	}
	addrText := trimmed
	if strings.HasPrefix(addrText, "[") && strings.HasSuffix(addrText, "]") && strings.Contains(addrText, ":") {
		addrText = addrText[1 : len(addrText)-1]
	}
	if addr, err := netip.ParseAddr(addrText); err == nil {
		if addr.Zone() != "" {
			return "", false, ipv6SSHReason
		}
		if addr.IsLoopback() {
			return "", false, fmt.Sprintf("loopback SSH target %q is not allowed", trimmed)
		}
		addr = addr.Unmap()
		if addr.IsLoopback() {
			return "", false, fmt.Sprintf("loopback SSH target %q is not allowed", trimmed)
		}
		if addr.Is6() {
			return "", false, ipv6SSHReason
		}
		if addr.IsUnspecified() {
			return "", false, fmt.Sprintf("unspecified SSH target %q is not allowed", trimmed)
		}
		if addr.IsMulticast() {
			return "", false, fmt.Sprintf("multicast SSH target %q is not allowed", trimmed)
		}
		if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			return "", false, fmt.Sprintf("link-local SSH target %q is not allowed", trimmed)
		}
		if !addr.Is4() {
			return "", false, fmt.Sprintf("unsupported IP SSH target %q", trimmed)
		}
		return addr.String(), true, ""
	}
	if strings.Contains(trimmed, ":") || strings.Contains(trimmed, "%") {
		return "", false, "invalid SSH target format; IPv6 SSH rollout is not supported"
	}
	if !isValidDNSName(trimmed) {
		return "", false, fmt.Sprintf("SSH target %q is not a valid IPv4 address or DNS name", trimmed)
	}
	return trimmed, true, ""
}

func mapWazuhGroups(groups []string) (map[string]string, error) {
	cleaned := make([]string, 0, len(groups))
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		value := sanitizeTagValue(group)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		cleaned = append(cleaned, value)
	}
	sort.Strings(cleaned)
	if len(cleaned) == 0 {
		return nil, nil
	}
	tags := make(map[string]string, len(cleaned))
	for i, value := range cleaned {
		if i >= MaxHostTags {
			break
		}
		key := "wazuh_group"
		if i > 0 {
			key = "wazuh_group_" + strconv.Itoa(i+1)
		}
		tags[key] = value
	}
	if err := validateHostTags(tags); err != nil {
		return nil, fmt.Errorf("invalid Wazuh group tag mapping: %w", err)
	}
	return tags, nil
}

func sanitizeTagValue(raw string) string {
	s := strings.ToValidUTF8(raw, "")
	s = strings.ReplaceAll(s, "\u2014", "-")
	s = strings.ReplaceAll(s, "\u2013", "-")
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		if count >= MaxHostTagValueLen {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func sortClassifiedHosts(hosts []ClassifiedHost) {
	sort.SliceStable(hosts, func(i, j int) bool {
		ai, aj := hosts[i].AgentID, hosts[j].AgentID
		ni, ei := strconv.Atoi(ai)
		nj, ej := strconv.Atoi(aj)
		if ei == nil && ej == nil && ni != nj {
			return ni < nj
		}
		if ai != aj {
			return ai < aj
		}
		if hosts[i].Hostname != hosts[j].Hostname {
			return hosts[i].Hostname < hosts[j].Hostname
		}
		return hosts[i].IP < hosts[j].IP
	})
}

func validateHostTagKey(key string) error {
	if key == "" {
		return errors.New("host tag key is required")
	}
	if len(key) > MaxHostTagKeyLen {
		return fmt.Errorf("host tag key exceeds %d characters", MaxHostTagKeyLen)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '.', '_', ':', '/', '+', '-':
			continue
		}
		return fmt.Errorf("host tag key %q contains invalid character %q", key, c)
	}
	return nil
}

func validateHostTagValue(value string) error {
	if !utf8.ValidString(value) {
		return errors.New("host tag value is not valid UTF-8")
	}
	if utf8.RuneCountInString(value) > MaxHostTagValueLen {
		return fmt.Errorf("host tag value exceeds %d characters", MaxHostTagValueLen)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return errors.New("host tag value contains control characters")
		}
	}
	return nil
}

func validateHostTags(tags map[string]string) error {
	if len(tags) > MaxHostTags {
		return fmt.Errorf("host has %d tags, maximum is %d", len(tags), MaxHostTags)
	}
	for k, v := range tags {
		if err := validateHostTagKey(k); err != nil {
			return err
		}
		if err := validateHostTagValue(v); err != nil {
			return fmt.Errorf("host tag %q: %w", k, err)
		}
	}
	return nil
}

func validateBaseURL(raw string) (string, error) {
	for _, r := range raw {
		if r <= 0x1f || r == 0x7f {
			return "", errors.New("url contains control characters")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("url is required")
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) {
			return "", errors.New("url contains whitespace")
		}
	}
	if strings.ContainsAny(trimmed, "?#") {
		return "", errors.New("url must not include a query or fragment")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("invalid url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}
	if u.User != nil {
		return "", errors.New("url must not include userinfo")
	}
	if u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("invalid url authority or components")
	}
	if u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("url must not include a path")
	}
	if u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return "", errors.New("url host is required")
	}
	authority := u.Host
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end <= 1 {
			return "", errors.New("invalid url host")
		}
		host := authority[1:end]
		rest := authority[end+1:]
		if strings.Contains(host, "%") {
			return "", errors.New("invalid url host")
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", errors.New("invalid url host")
		}
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", errors.New("invalid url host")
			}
			if _, err := parseStrictPort(rest[1:]); err != nil {
				return "", errors.New("invalid url port")
			}
		}
	} else {
		if strings.ContainsAny(authority, "[]") {
			return "", errors.New("invalid url host")
		}
		host := authority
		if idx := strings.IndexByte(authority, ':'); idx >= 0 {
			if strings.IndexByte(authority[idx+1:], ':') >= 0 {
				return "", errors.New("invalid url host")
			}
			host = authority[:idx]
			if _, err := parseStrictPort(authority[idx+1:]); err != nil {
				return "", errors.New("invalid url port")
			}
		}
		if host == "" || strings.Contains(host, "%") {
			return "", errors.New("invalid url host")
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if !addr.Is4() || addr.Zone() != "" {
				return "", errors.New("invalid url host")
			}
		} else if !isValidDNSName(host) {
			return "", errors.New("invalid url host")
		}
	}
	u.Scheme = scheme
	return strings.TrimRight(u.String(), "/"), nil
}

func parseStrictPort(port string) (int, error) {
	if port == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return 0, errors.New("non-numeric port")
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port out of range")
	}
	return n, nil
}

func isValidDNSName(host string) bool {
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return !isAllDigits(labels[len(labels)-1])
}

func isAllDigits(s string) bool {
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

func parseAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	s = strings.Trim(s, "[]")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && addr.IsLoopback()
}
