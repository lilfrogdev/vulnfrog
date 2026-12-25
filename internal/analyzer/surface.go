package analyzer

import (
	"fmt"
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

func isTailscaleProcess(name string) bool {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".service"))
	return norm == "tailscaled"
}

func isTailscaleSocket(socket models.ListeningSocket) bool {
	if normalizeProtocol(socket.Protocol) != "udp" || socket.Port != 41641 {
		return false
	}
	if strings.TrimSpace(socket.ContainerID) != "" || strings.TrimSpace(socket.ContainerName) != "" {
		return false
	}
	return isTailscaleProcess(socket.Process)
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

func sensitivePortSet(additional []int) map[int]struct{} {
	if len(additional) == 0 {
		return nil
	}
	set := make(map[int]struct{}, len(additional))
	for _, port := range additional {
		if port < 1 || port > 65535 {
			continue
		}
		set[port] = struct{}{}
	}
	return set
}

func isSensitivePortWithAdditional(port int, extra map[int]struct{}) bool {
	if isSensitivePort(port) {
		return true
	}
	_, ok := extra[port]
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

func stripInlineComment(s string) string {
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func ruleAddressFamily(rule models.FirewallRule) string {
	switch strings.ToLower(strings.TrimSpace(rule.Family)) {
	case "v4", "ipv4", "ip":
		return "v4"
	case "v6", "ipv6", "ip6":
		return "v6"
	}
	raw := stripInlineComment(rule.Raw)
	lower := strings.ToLower(raw)
	if strings.Contains(raw, "(v6)") || strings.HasPrefix(lower, "ip6 ") || strings.Contains(lower, " ip6 ") || strings.Contains(rule.From, ":") {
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
		if strings.Contains(stripInlineComment(rule.Raw), "(v6)") || ruleAddressFamily(rule) == "v6" {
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
		open := ruleFromOpenAll(rule.From, allow)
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

func ruleFromOpenAll(from string, allow bool) bool {
	source := strings.ToLower(strings.TrimSpace(from))
	fields := strings.Fields(source)
	if len(fields) > 0 && fields[0] == "on" {
		if !allow {
			return false
		}
		return len(fields) < 2 || !netutil.IsPrivateInterface(fields[1])
	}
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
	if strings.Contains(bind, ":") && bind != "::" && bind != "0:0:0:0:0:0:0:0" {
		return idx.evaluate(socket, "v6")
	}
	if bind != "" && bind != "*" && !strings.Contains(bind, ":") {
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
		if normalizeProtocol(socket.Protocol) != "tcp" {
			continue
		}
		if socket.Port != sshPort && socket.Port != 22 && !strings.Contains(strings.ToLower(socket.Process), "ssh") {
			continue
		}
		if fwIdx.status(socket) == FirewallStatusExposed {
			return true, true
		}
	}
	return false, true
}

func findSSHSocket(ports []models.ListeningSocket, sshPort int, fwIdx firewallIndex) (models.ListeningSocket, bool) {
	var best models.ListeningSocket
	bestRank := -1
	found := false
	for _, socket := range ports {
		if normalizeProtocol(socket.Protocol) != "tcp" {
			continue
		}
		matchesPort := sshPort > 0 && socket.Port == sshPort
		matchesProcess := strings.Contains(strings.ToLower(socket.Process), "ssh")
		if !matchesPort && !matchesProcess {
			continue
		}
		rank := firewallStatusRank(fwIdx.status(socket))
		if !found || rank > bestRank || (rank == bestRank && socket.Public && !best.Public) {
			best = socket
			bestRank = rank
			found = true
		}
	}
	return best, found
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
	fIdx := newSurfaceFindingIndex(findings)
	entries := make([]models.AttackSurfaceEntry, 0, len(facts.Ports))
	for _, socket := range facts.Ports {
		container, hasContainer := idx.containerForSocket(socket)
		effectiveSocket := socket
		if hasContainer {
			if effectiveSocket.ContainerID == "" {
				effectiveSocket.ContainerID = container.ID
			}
			if effectiveSocket.ContainerName == "" {
				effectiveSocket.ContainerName = container.Name
			}
		}
		status := idx.fwIdx.status(effectiveSocket)
		var portIdx, svcIdx []int
		if effectiveSocket.Port != 0 {
			portIdx = fIdx.byPort[effectiveSocket.Port]
		}
		if effectiveSocket.ContainerName != "" {
			svcIdx = fIdx.byZeroPortService[strings.ToLower(effectiveSocket.ContainerName)]
		}
		risk := models.SeverityInfo
		if status == FirewallStatusBlocked || status == FirewallStatusRestricted {
			risk = models.SeverityLow
		}
		toxic := false
		findingIDs := make([]string, 0, len(portIdx)+len(svcIdx))
		openFindings := 0
		for pi, si := 0, 0; pi < len(portIdx) || si < len(svcIdx); {
			candidate := 0
			if si >= len(svcIdx) || (pi < len(portIdx) && portIdx[pi] < svcIdx[si]) {
				candidate = portIdx[pi]
				pi++
			} else {
				candidate = svcIdx[si]
				si++
			}
			finding := fIdx.active[candidate]
			if !effectiveSocket.Public && (finding.Category == models.CategoryExposure || finding.Category == models.CategoryToxicCombo) {
				continue
			}
			if !findingMatchesSocketIdentity(finding, effectiveSocket, status) {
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

		containerName := effectiveSocket.ContainerName
		containerImage := ""
		if hasContainer {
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
			Protocol:       normalizeProtocol(effectiveSocket.Protocol),
			BindAddress:    effectiveSocket.BindAddress,
			Port:           effectiveSocket.Port,
			Process:        effectiveSocket.Process,
			PID:            effectiveSocket.PID,
			ContainerName:  containerName,
			ContainerImage: containerImage,
			Public:         effectiveSocket.Public,
			FirewallStatus: status,
			ExposureRisk:   risk,
			Toxic:          toxic,
			FindingIDs:     findingIDs,
			FindingCount:   openFindings,
			Summary:        surfaceSummary(effectiveSocket, status, containerName),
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

type surfaceFindingIndex struct {
	active            []models.Finding
	byPort            map[int][]int
	byZeroPortService map[string][]int
}

func newSurfaceFindingIndex(findings []models.Finding) surfaceFindingIndex {
	idx := surfaceFindingIndex{
		active:            make([]models.Finding, 0, len(findings)),
		byPort:            make(map[int][]int),
		byZeroPortService: make(map[string][]int),
	}
	for _, finding := range findings {
		if finding.Status == models.FindingStatusResolved {
			continue
		}
		i := len(idx.active)
		idx.active = append(idx.active, finding)
		if finding.Port != 0 {
			idx.byPort[finding.Port] = append(idx.byPort[finding.Port], i)
		} else if finding.Service != "" {
			key := strings.ToLower(finding.Service)
			idx.byZeroPortService[key] = append(idx.byZeroPortService[key], i)
		}
	}
	return idx
}

func findingMatchesSocketIdentity(finding models.Finding, socket models.ListeningSocket, status string) bool {
	if finding.Category == models.CategorySSH {
		if normalizeProtocol(socket.Protocol) != "tcp" {
			return false
		}
		if evidenceBool(finding.Evidence, "ssh_publicly_reachable") && status != FirewallStatusExposed {
			return false
		}
	}
	if finding.Category != models.CategoryExposure && finding.Category != models.CategoryToxicCombo {
		return true
	}
	if proto, ok := finding.Evidence["protocol"].(string); ok && proto != "" && normalizeProtocol(proto) != normalizeProtocol(socket.Protocol) {
		return false
	}
	if proc, ok := finding.Evidence["process"].(string); ok && proc != "" && socket.Process != "" && !strings.EqualFold(proc, socket.Process) {
		return false
	}
	if ctr, ok := finding.Evidence["container"].(string); ok && ctr != "" && socket.ContainerName != "" && !strings.EqualFold(ctr, socket.ContainerName) {
		return false
	}
	if finding.Category == models.CategoryExposure {
		if evStatus, ok := finding.Evidence["firewall_status"].(string); ok && evStatus != "" && !strings.EqualFold(evStatus, status) {
			return false
		}
		switch finding.RuleID {
		case RuleExposureSensitive, RuleExposurePublicPort:
			if status != FirewallStatusExposed {
				return false
			}
		case RuleExposureFirewalled:
			if status != FirewallStatusBlocked && status != FirewallStatusRestricted {
				return false
			}
		}
	}
	if finding.Category == models.CategoryToxicCombo && status != FirewallStatusExposed {
		return false
	}
	if finding.RuleID == RuleExposurePublicPort && isTailscaleSocket(socket) {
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
