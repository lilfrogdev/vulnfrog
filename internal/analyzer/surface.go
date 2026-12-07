package analyzer

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	FirewallStatusExposed    = "exposed"
	FirewallStatusRestricted = "restricted"
	FirewallStatusBlocked    = "blocked"
	FirewallStatusLoopback   = "loopback"
)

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
	case "allow", "accept", "permit":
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

func ruleMatchesPort(rule models.FirewallRule, port int, protocol string) bool {
	if !isInboundRule(rule) {
		return false
	}
	if !protocolMatches(rule.Protocol, protocol) {
		return false
	}
	for _, part := range strings.Split(rule.Port, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if index := strings.Index(part, "/"); index >= 0 {
			if !protocolMatches(part[index+1:], protocol) {
				continue
			}
			part = part[:index]
		}
		if portSpecMatches(part, port) {
			return true
		}
	}
	return false
}

func protocolMatches(ruleProtocol, socketProtocol string) bool {
	rule := normalizeRuleProtocol(ruleProtocol)
	if rule == "" {
		return true
	}
	return rule == normalizeProtocol(socketProtocol)
}

func portSpecMatches(spec string, port int) bool {
	spec = strings.ToLower(strings.TrimSpace(spec))
	switch spec {
	case "", "any", "all", "*":
		return true
	}
	if value, err := strconv.Atoi(spec); err == nil {
		return value == port
	}
	for _, separator := range []string{":", "-"} {
		start, end, ok := strings.Cut(spec, separator)
		if !ok {
			continue
		}
		low, errLow := strconv.Atoi(strings.TrimSpace(start))
		high, errHigh := strconv.Atoi(strings.TrimSpace(end))
		if errLow == nil && errHigh == nil {
			return port >= low && port <= high
		}
	}
	return false
}

func ruleFromOpenAll(from string) bool {
	source := strings.ToLower(strings.TrimSpace(from))
	switch source {
	case "", "any", "anywhere", "all", "0.0.0.0", "0.0.0.0/0", "::", "::/0", "internet":
		return true
	}
	return strings.HasPrefix(source, "anywhere")
}

func firewallAllows(firewall models.FirewallPosture, port int, protocol string) (bool, bool) {
	allowed := false
	restricted := false
	for _, rule := range firewall.Rules {
		if !isAllowAction(rule.Action) || !ruleMatchesPort(rule, port, protocol) {
			continue
		}
		allowed = true
		if ruleFromOpenAll(rule.From) {
			return true, false
		}
		restricted = true
	}
	return allowed, restricted
}

func firewallStatusFor(socket models.ListeningSocket, firewall models.FirewallPosture) string {
	if !socket.Public {
		return FirewallStatusLoopback
	}
	if !firewall.Active || strings.EqualFold(strings.TrimSpace(firewall.DefaultInbound), "allow") {
		return FirewallStatusExposed
	}
	allowed, restricted := firewallAllows(firewall, socket.Port, socket.Protocol)
	if !allowed {
		return FirewallStatusBlocked
	}
	if restricted {
		return FirewallStatusRestricted
	}
	return FirewallStatusExposed
}

func isPubliclyReachable(socket models.ListeningSocket, firewall models.FirewallPosture) bool {
	return firewallStatusFor(socket, firewall) == FirewallStatusExposed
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
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func ComputeAttackSurface(host models.Host, snap models.Snapshot, findings []models.Finding) []models.AttackSurfaceEntry {
	facts := snap.Facts
	entries := make([]models.AttackSurfaceEntry, 0, len(facts.Ports))
	for _, socket := range facts.Ports {
		status := firewallStatusFor(socket, facts.Firewall)
		linked := linkedFindings(socket, findings)
		risk := models.SeverityInfo
		if status == FirewallStatusBlocked || status == FirewallStatusRestricted {
			risk = models.SeverityLow
		}
		toxic := false
		findingIDs := make([]string, 0, len(linked))
		openFindings := 0
		for _, finding := range linked {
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
		if container, ok := containerForSocket(socket, facts.Docker.Containers); ok {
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
			Process:        socket.Process,
			PID:            socket.PID,
			ContainerName:  containerName,
			ContainerImage: containerImage,
			Public:         socket.Public,
			FirewallStatus: status,
			ExposureRisk:   risk,
			Toxic:          toxic,
			FindingIDs:     findingIDs,
			FindingCount:   openFindings,
			Summary:        surfaceSummary(socket, status, containerName),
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
			linked = append(linked, finding)
			continue
		}
		if socket.ContainerName != "" && finding.Service != "" && strings.EqualFold(finding.Service, socket.ContainerName) {
			linked = append(linked, finding)
		}
	}
	return linked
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
