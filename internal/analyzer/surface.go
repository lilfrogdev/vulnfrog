package analyzer

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

const (
	FirewallStatusExposed    = "exposed"
	FirewallStatusRestricted = "restricted"
	FirewallStatusBlocked    = "blocked"
	FirewallStatusLoopback   = "loopback"
)

var (
	tailscaleCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleIPv6Prefix  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func isTailscaleProcess(name string) bool {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".service"))
	return norm == "tailscaled"
}

func stripRuleComment(raw string) string {
	lower := strings.ToLower(raw)
	cut := len(raw)
	if i := strings.Index(lower, "#"); i >= 0 {
		cut = i
	}
	if i := strings.Index(lower, "comment "); i >= 0 && i < cut {
		cut = i
	}
	return raw[:cut]
}

func hasTailscaleInterfaceClause(rule models.FirewallRule) bool {
	fromFields := strings.Fields(strings.ToLower(stripRuleComment(rule.From)))
	for i, token := range fromFields {
		if token == "tailscale0" {
			if i == 0 || fromFields[i-1] == "on" {
				return true
			}
		}
	}
	tokens := strings.Fields(strings.ToLower(stripRuleComment(rule.Raw)))
	for i := 0; i+1 < len(tokens); i++ {
		next := strings.Trim(tokens[i+1], `"'`)
		switch tokens[i] {
		case "on", "-i", "iif":
			if next == "tailscale0" {
				return true
			}
		case "iifname":
			if next == "tailscale0" {
				return true
			}
		}
	}
	return false
}

func isTailscaleHost(facts models.SnapshotFacts) bool {
	if facts.CollectorAuthoritative("processes") {
		for _, proc := range facts.Processes {
			if isTailscaleProcess(proc.Comm) {
				return true
			}
		}
	}
	if facts.CollectorAuthoritative("services") {
		for _, svc := range facts.Services {
			if !isTailscaleProcess(svc.Unit) && !isTailscaleProcess(svc.Process) {
				continue
			}
			active := svc.ActiveState == "" || strings.EqualFold(svc.ActiveState, "active")
			running := svc.SubState == "" || strings.EqualFold(svc.SubState, "running")
			if active && running {
				return true
			}
		}
	}
	if !facts.CollectorAuthoritative("host") {
		return false
	}
	hasCGNAT := false
	for _, rawIP := range facts.Host.IPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if tailscaleIPv6Prefix.Contains(ip) {
			return true
		}
		if tailscaleCGNATPrefix.Contains(ip) {
			hasCGNAT = true
		}
	}
	if !hasCGNAT || !facts.CollectorAuthoritative("firewall") {
		return false
	}
	for _, rule := range facts.Firewall.Rules {
		if hasTailscaleInterfaceClause(rule) {
			return true
		}
	}
	return false
}

func isTailscaleSocket(socket models.ListeningSocket, tailscaleHost bool) bool {
	if normalizeProtocol(socket.Protocol) != "udp" || socket.Port != 41641 {
		return false
	}
	if strings.TrimSpace(socket.ContainerID) != "" || strings.TrimSpace(socket.ContainerName) != "" {
		return false
	}
	if isTailscaleProcess(socket.Process) {
		return true
	}
	return strings.TrimSpace(socket.Process) == "" && socket.PID == 0 && tailscaleHost
}

var sensitivePorts = map[int]string{
	3306:  "mysql",
	5432:  "postgresql",
	6379:  "redis",
	27017: "mongodb",
	9200:  "elasticsearch",
	2375:  "docker",
	11211: "memcached",
	5900:  "vnc",
}

var portServiceNames = map[int]string{
	22:    "ssh",
	25:    "smtp",
	53:    "dns",
	80:    "http",
	110:   "pop3",
	143:   "imap",
	443:   "https",
	465:   "smtps",
	587:   "submission",
	993:   "imaps",
	995:   "pop3s",
	3306:  "mysql",
	5432:  "postgresql",
	6379:  "redis",
	27017: "mongodb",
	9200:  "elasticsearch",
	2375:  "docker",
	11211: "memcached",
	5900:  "vnc",
}

func isSensitivePort(port int) bool {
	_, ok := sensitivePorts[port]
	return ok
}

func portServiceName(port int) string {
	if name, ok := portServiceNames[port]; ok {
		return name
	}
	return ""
}

func sensitiveServiceName(port int) string {
	if name, ok := sensitivePorts[port]; ok {
		return name
	}
	return portServiceName(port)
}

func isWellKnownPort(port int) bool {
	_, ok := portServiceNames[port]
	return ok
}

func normalizeProtocol(protocol string) string {
	value := strings.ToLower(strings.TrimSpace(protocol))
	value = strings.TrimSuffix(value, "6")
	if value == "" {
		return "tcp"
	}
	return value
}

func normalizeRuleProtocol(protocol string) string {
	value := strings.ToLower(strings.TrimSpace(protocol))
	value = strings.TrimSuffix(value, "6")
	switch value {
	case "", "all", "any", "*":
		return ""
	}
	return value
}

func isAllowAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "allow", "accept", "permit", "limit":
		return true
	}
	return false
}

func isDenyAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "deny", "drop", "reject":
		return true
	}
	return false
}

func isInboundRule(rule models.FirewallRule) bool {
	switch strings.ToLower(strings.TrimSpace(rule.Direction)) {
	case "", "in", "inbound", "incoming", "input", "ingress":
		return true
	}
	return false
}

type firewallIndex struct {
	inactive     bool
	defaultAllow bool
	hasV4        bool
	hasV6        bool
	rules        []indexedRule
}
type indexedRule struct {
	allow             bool
	protocol          string
	openAll, wildcard bool
	family            string
	low, high         int
}

func looksLikeIPv4(value string) bool {
	if !strings.Contains(value, ".") {
		return false
	}
	for _, r := range value {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func ruleAddressFamily(rule models.FirewallRule) string {
	switch strings.ToLower(strings.TrimSpace(rule.Family)) {
	case "v4", "ipv4", "ip":
		return "v4"
	case "v6", "ipv6", "ip6":
		return "v6"
	}
	raw := strings.TrimSpace(rule.Raw)
	lower := strings.ToLower(raw)
	if strings.Contains(rule.Raw, "(v6)") || strings.HasPrefix(lower, "ip6 ") || strings.Contains(lower, " ip6 ") || strings.Contains(rule.From, ":") {
		return "v6"
	}
	if strings.HasPrefix(lower, "ip ") || strings.Contains(lower, " ip ") || looksLikeIPv4(rule.From) {
		return "v4"
	}
	return ""
}

func newFirewallIndex(f models.FirewallPosture) firewallIndex {
	if !f.Active {
		return firewallIndex{inactive: true}
	}
	idx := firewallIndex{defaultAllow: strings.EqualFold(strings.TrimSpace(f.DefaultInbound), "allow")}
	isUFW := strings.EqualFold(strings.TrimSpace(f.Backend), "ufw")
	hasV6Raw := false
	for _, rule := range f.Rules {
		if strings.Contains(rule.Raw, "(v6)") || ruleAddressFamily(rule) == "v6" {
			hasV6Raw = true
			break
		}
	}
	for _, rule := range f.Rules {
		if !isInboundRule(rule) {
			continue
		}
		allow := isAllowAction(rule.Action)
		if !allow && !isDenyAction(rule.Action) {
			continue
		}
		family := ruleAddressFamily(rule)
		if family == "" && isUFW && hasV6Raw {
			family = "v4"
		}
		proto := normalizeRuleProtocol(rule.Protocol)
		open := ruleFromOpenAll(rule.From)
		if strings.TrimSpace(rule.Port) == "" {
			idx.rules = append(idx.rules, indexedRule{allow: allow, protocol: proto, openAll: open, wildcard: true, family: family})
			continue
		}
		for _, part := range strings.Split(rule.Port, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			spec, suffix, _ := strings.Cut(part, "/")
			p := normalizeRuleProtocol(suffix)
			if p == "" {
				p = proto
			} else if proto != "" && p != proto {
				continue
			}
			r := indexedRule{allow: allow, protocol: p, openAll: open, family: family}
			spec = strings.ToLower(strings.TrimSpace(spec))
			switch spec {
			case "", "any", "all", "*":
				r.wildcard = true
			default:
				if v, err := strconv.Atoi(spec); err == nil {
					r.low, r.high = v, v
				} else {
					lo, hi, ok := strings.Cut(spec, ":")
					if !ok {
						lo, hi, ok = strings.Cut(spec, "-")
					}
					if !ok {
						continue
					}
					a, err1 := strconv.Atoi(strings.TrimSpace(lo))
					b, err2 := strconv.Atoi(strings.TrimSpace(hi))
					if err1 != nil || err2 != nil {
						continue
					}
					r.low, r.high = a, b
				}
			}
			idx.rules = append(idx.rules, r)
		}
	}
	for _, r := range idx.rules {
		switch r.family {
		case "v4":
			idx.hasV4 = true
		case "v6":
			idx.hasV6 = true
		}
	}
	return idx
}

func (idx firewallIndex) familyDefaultAllow(family string) bool {
	for _, r := range idx.rules {
		if r.protocol != "" || !r.wildcard || !r.openAll {
			continue
		}
		if family == "" {
			if r.family == "" {
				return r.allow
			}
			continue
		}
		if r.family == "" || r.family == family {
			return r.allow
		}
	}
	return idx.defaultAllow
}

func (idx firewallIndex) effectiveDefaultAllow() bool {
	if idx.inactive {
		return false
	}
	if idx.hasV4 || idx.hasV6 {
		return idx.familyDefaultAllow("v4") || idx.familyDefaultAllow("v6")
	}
	return idx.familyDefaultAllow("")
}

func ruleFromOpenAll(from string) bool {
	source := strings.ToLower(strings.TrimSpace(from))
	switch source {
	case "", "any", "anywhere", "all", "0.0.0.0", "0.0.0.0/0", "::", "::/0", "internet":
		return true
	}
	return strings.HasPrefix(source, "anywhere")
}

func firewallStatusRank(status string) int {
	switch status {
	case FirewallStatusExposed:
		return 3
	case FirewallStatusRestricted:
		return 2
	case FirewallStatusBlocked:
		return 1
	}
	return 0
}

func (idx firewallIndex) status(socket models.ListeningSocket) string {
	if !socket.Public {
		return FirewallStatusLoopback
	}
	if idx.inactive {
		return FirewallStatusExposed
	}
	bind := strings.TrimSpace(socket.BindAddress)
	if strings.Contains(bind, ":") && bind != "::" {
		return idx.evaluate(socket, "v6")
	}
	if bind != "" && !strings.Contains(bind, ":") {
		return idx.evaluate(socket, "v4")
	}
	if idx.hasV4 || idx.hasV6 {
		v4 := idx.evaluate(socket, "v4")
		v6 := idx.evaluate(socket, "v6")
		if firewallStatusRank(v6) > firewallStatusRank(v4) {
			return v6
		}
		return v4
	}
	return idx.evaluate(socket, "")
}

func (idx firewallIndex) evaluate(socket models.ListeningSocket, family string) string {
	p := normalizeProtocol(socket.Protocol)
	restricted := false
	for _, r := range idx.rules {
		if family != "" && r.family != "" && r.family != family {
			continue
		}
		if r.protocol != "" && r.protocol != p || !r.wildcard && (socket.Port < r.low || socket.Port > r.high) {
			continue
		}
		if r.allow {
			if r.openAll {
				return FirewallStatusExposed
			}
			restricted = true
			continue
		}
		if r.openAll {
			if restricted {
				return FirewallStatusRestricted
			}
			return FirewallStatusBlocked
		}
	}
	if idx.defaultAllow {
		return FirewallStatusExposed
	}
	if restricted {
		return FirewallStatusRestricted
	}
	return FirewallStatusBlocked
}
func firewallStatusFor(socket models.ListeningSocket, firewall models.FirewallPosture) string {
	return newFirewallIndex(firewall).status(socket)
}

func isPubliclyReachable(socket models.ListeningSocket, firewall models.FirewallPosture) bool {
	return firewallStatusFor(socket, firewall) == FirewallStatusExposed
}

// IsSSHPubliclyExposed reports whether an authoritative snapshot shows an internet-exposed SSH listener.
func IsSSHPubliclyExposed(facts models.SnapshotFacts) (exposed bool, authoritative bool) {
	if !facts.CollectorAuthoritative("ports") || !facts.CollectorAuthoritative("firewall") || !facts.CollectorAuthoritative("ssh") {
		return false, false
	}
	sshPort := facts.SSH.Port
	if sshPort == 0 {
		sshPort = 22
	}
	fwIdx := newFirewallIndex(facts.Firewall)
	for _, socket := range facts.Ports {
		if socket.Port != sshPort && socket.Port != 22 && !strings.Contains(strings.ToLower(socket.Process), "ssh") {
			continue
		}
		if fwIdx.status(socket) == FirewallStatusExposed {
			return true, true
		}
	}
	return false, true
}

func findSSHSocket(ports []models.ListeningSocket, sshPort int) (models.ListeningSocket, bool) {
	var fallback *models.ListeningSocket
	for i := range ports {
		socket := ports[i]
		matchesPort := sshPort > 0 && socket.Port == sshPort
		matchesProcess := strings.Contains(strings.ToLower(socket.Process), "ssh")
		if !matchesPort && !matchesProcess {
			continue
		}
		if socket.Public {
			return socket, true
		}
		if fallback == nil {
			copy := socket
			fallback = &copy
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return models.ListeningSocket{}, false
}

func certTargetPort(target string) int {
	target = strings.TrimSpace(target)
	if port, err := strconv.Atoi(target); err == nil {
		return port
	}
	index := strings.LastIndex(target, ":")
	if index < 0 || index == len(target)-1 {
		return 0
	}
	port, err := strconv.Atoi(target[index+1:])
	if err != nil {
		return 0
	}
	return port
}

func certificateIsPublic(cert models.TLSCertInfo, ports []models.ListeningSocket) bool {
	port := certTargetPort(cert.Target)
	if port == 0 {
		return false
	}
	for _, socket := range ports {
		if socket.Port == port && socket.Public {
			return true
		}
	}
	return false
}

func containerForSocket(socket models.ListeningSocket, containers []models.DockerContainer) (models.DockerContainer, bool) {
	for _, container := range containers {
		if socket.ContainerID != "" && container.ID != "" {
			if strings.HasPrefix(container.ID, socket.ContainerID) || strings.HasPrefix(socket.ContainerID, container.ID) {
				return container, true
			}
		}
		if socket.ContainerName != "" && strings.EqualFold(container.Name, socket.ContainerName) {
			return container, true
		}
		for _, binding := range container.Ports {
			if binding.HostPort == 0 || binding.HostPort != socket.Port {
				continue
			}
			if normalizeProtocol(binding.Protocol) != normalizeProtocol(socket.Protocol) {
				continue
			}
			if !hostIPMatchesSocket(binding.HostIP, socket) {
				continue
			}
			return container, true
		}
	}
	return models.DockerContainer{}, false
}

func hostIPMatchesSocket(hostIP string, socket models.ListeningSocket) bool {
	ip := strings.TrimSpace(hostIP)
	switch ip {
	case "", "0.0.0.0", "::", "*":
		return true
	}
	if isLoopbackHost(ip) {
		return !socket.Public || isLoopbackHost(socket.BindAddress)
	}
	return strings.EqualFold(ip, strings.TrimSpace(socket.BindAddress))
}

func isLoopbackHost(host string) bool {
	return netutil.IsLoopbackHost(host)
}

func ComputeAttackSurface(host models.Host, snap models.Snapshot, findings []models.Finding) []models.AttackSurfaceEntry {
	return computeAttackSurface(host, snap, findings, newSnapshotIndex(snap.Facts, false))
}
func computeAttackSurface(host models.Host, snap models.Snapshot, findings []models.Finding, idx *snapshotIndex) []models.AttackSurfaceEntry {
	facts := snap.Facts
	tailscaleHost := isTailscaleHost(facts)
	entries := make([]models.AttackSurfaceEntry, 0, len(facts.Ports))
	for _, socket := range facts.Ports {
		displaySocket := socket
		if _, hasContainer := idx.containerForSocket(socket); !hasContainer && strings.TrimSpace(displaySocket.Process) == "" && isTailscaleSocket(displaySocket, tailscaleHost) {
			displaySocket.Process = "tailscaled"
		}
		status := idx.fwIdx.status(socket)
		linked := linkedFindings(displaySocket, findings)
		risk := models.SeverityInfo
		if status == FirewallStatusBlocked || status == FirewallStatusRestricted {
			risk = models.SeverityLow
		}
		toxic := false
		findingIDs := make([]string, 0, len(linked))
		openFindings := 0
		for _, finding := range linked {
			if finding.Status == models.FindingStatusResolved {
				continue
			}
			findingIDs = append(findingIDs, finding.ID)
			if finding.Status != models.FindingStatusOpen {
				continue
			}
			openFindings++
			if finding.Category == models.CategoryToxicCombo {
				toxic = true
			}
			if models.SeverityRank(finding.Severity) > models.SeverityRank(risk) {
				risk = finding.Severity
			}
		}

		containerName := socket.ContainerName
		containerImage := ""
		if container, ok := idx.containerForSocket(socket); ok {
			if containerName == "" {
				containerName = container.Name
			}
			containerImage = container.Image
		}

		hostname := host.Hostname
		if hostname == "" {
			hostname = facts.Host.Hostname
		}
		entries = append(entries, models.AttackSurfaceEntry{
			HostID:         host.ID,
			Hostname:       hostname,
			HostStatus:     host.Status,
			Protocol:       normalizeProtocol(socket.Protocol),
			BindAddress:    socket.BindAddress,
			Port:           socket.Port,
			Process:        displaySocket.Process,
			PID:            socket.PID,
			ContainerName:  containerName,
			ContainerImage: containerImage,
			Public:         socket.Public,
			FirewallStatus: status,
			ExposureRisk:   risk,
			Toxic:          toxic,
			FindingIDs:     findingIDs,
			FindingCount:   openFindings,
			Summary:        surfaceSummary(displaySocket, status, containerName),
		})
	}

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Toxic != entries[j].Toxic {
			return entries[i].Toxic
		}
		left := models.SeverityRank(entries[i].ExposureRisk)
		right := models.SeverityRank(entries[j].ExposureRisk)
		if left != right {
			return left > right
		}
		if entries[i].Public != entries[j].Public {
			return entries[i].Public
		}
		return entries[i].Port < entries[j].Port
	})
	return entries
}

func linkedFindings(socket models.ListeningSocket, findings []models.Finding) []models.Finding {
	linked := make([]models.Finding, 0)
	for _, finding := range findings {
		if !socket.Public && (finding.Category == models.CategoryExposure || finding.Category == models.CategoryToxicCombo) {
			continue
		}
		if finding.Port != 0 && finding.Port == socket.Port {
			if (finding.Category == models.CategoryExposure || finding.Category == models.CategoryToxicCombo) && !findingMatchesSocketIdentity(finding, socket) {
				continue
			}
			linked = append(linked, finding)
			continue
		}
		if socket.ContainerName != "" && finding.Service != "" && strings.EqualFold(finding.Service, socket.ContainerName) {
			linked = append(linked, finding)
		}
	}
	return linked
}

func findingMatchesSocketIdentity(finding models.Finding, socket models.ListeningSocket) bool {
	if proto, ok := finding.Evidence["protocol"].(string); ok && proto != "" && normalizeProtocol(proto) != normalizeProtocol(socket.Protocol) {
		return false
	}
	if proc, ok := finding.Evidence["process"].(string); ok && proc != "" && socket.Process != "" && !strings.EqualFold(proc, socket.Process) {
		return false
	}
	if ctr, ok := finding.Evidence["container"].(string); ok && ctr != "" && socket.ContainerName != "" && !strings.EqualFold(ctr, socket.ContainerName) {
		return false
	}
	if finding.RuleID == RuleExposurePublicPort && isTailscaleProcess(socket.Process) && normalizeProtocol(socket.Protocol) == "udp" && socket.Port == 41641 && strings.TrimSpace(socket.ContainerID) == "" && strings.TrimSpace(socket.ContainerName) == "" {
		return false
	}
	return true
}

func surfaceSummary(socket models.ListeningSocket, status, containerName string) string {
	service := socket.Process
	if service == "" {
		service = portServiceName(socket.Port)
	}
	if service == "" {
		service = "unknown-service"
	}
	state := "listening"
	switch status {
	case FirewallStatusExposed:
		state = "exposed to the internet"
	case FirewallStatusRestricted:
		state = "restricted to trusted networks"
	case FirewallStatusBlocked:
		state = "bound publicly but blocked by firewall"
	case FirewallStatusLoopback:
		state = "listening on loopback"
	}
	summary := fmt.Sprintf("%s/%d %s %s", normalizeProtocol(socket.Protocol), socket.Port, service, state)
	if containerName != "" {
		summary += fmt.Sprintf(" (container %s)", containerName)
	}
	return summary
}
