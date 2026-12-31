package analyzer

import (
	"sort"
	"strconv"
	"strings"
	"time"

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
	if len(f.Rules) > 0 {
		idx.rules = make([]indexedRule, 0, len(f.Rules))
	}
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

type containerResolutionState uint8

const (
	containerMatchNone containerResolutionState = iota
	containerMatchFound
	containerMatchRejected
)

type containerResolution struct {
	state     containerResolutionState
	container models.DockerContainer
}

type containerIDEntry struct {
	id    string
	index int
}

type containerPortBinding struct {
	key    socketKey
	index  int
	hostIP string
}

type containerInventory struct {
	containers   []models.DockerContainer
	byName       map[string]int
	portBindings []containerPortBinding
	idEntries    []containerIDEntry
}

var emptyContainerInventory containerInventory

func compareSocketKey(a, b socketKey) int {
	if a.proto != b.proto {
		if a.proto < b.proto {
			return -1
		}
		return 1
	}
	if a.port < b.port {
		return -1
	}
	if a.port > b.port {
		return 1
	}
	return 0
}

func newContainerInventory(containers []models.DockerContainer) containerInventory {
	inv := containerInventory{containers: containers}
	if len(containers) == 0 {
		return inv
	}
	inv.byName = make(map[string]int, len(containers))
	portCount, idCount := 0, 0
	for _, container := range containers {
		portCount += len(container.Ports)
		if strings.TrimSpace(container.ID) != "" {
			idCount++
		}
	}
	if portCount > 0 {
		inv.portBindings = make([]containerPortBinding, 0, portCount)
	}
	if idCount > 0 {
		inv.idEntries = make([]containerIDEntry, 0, idCount)
	}
	for i, container := range containers {
		if name := strings.ToLower(strings.TrimSpace(container.Name)); name != "" {
			if _, exists := inv.byName[name]; exists {
				inv.byName[name] = -1
			} else {
				inv.byName[name] = i
			}
		}
		if id := strings.ToLower(strings.TrimSpace(container.ID)); id != "" {
			inv.idEntries = append(inv.idEntries, containerIDEntry{id: id, index: i})
		}
		for _, binding := range container.Ports {
			if binding.HostPort == 0 {
				continue
			}
			key := socketKey{normalizeProtocol(binding.Protocol), binding.HostPort}
			inv.portBindings = append(inv.portBindings, containerPortBinding{key: key, index: i, hostIP: binding.HostIP})
		}
	}
	sort.Slice(inv.idEntries, func(i, j int) bool {
		if inv.idEntries[i].id != inv.idEntries[j].id {
			return inv.idEntries[i].id < inv.idEntries[j].id
		}
		return inv.idEntries[i].index < inv.idEntries[j].index
	})
	sort.Slice(inv.portBindings, func(i, j int) bool {
		if cmp := compareSocketKey(inv.portBindings[i].key, inv.portBindings[j].key); cmp != 0 {
			return cmp < 0
		}
		return inv.portBindings[i].index < inv.portBindings[j].index
	})
	return inv
}

func hasExplicitContainerIdentity(socket models.ListeningSocket) bool {
	return strings.TrimSpace(socket.ContainerID) != "" || strings.TrimSpace(socket.ContainerName) != ""
}

func socketContainerOwned(socket models.ListeningSocket, res containerResolution) bool {
	return hasExplicitContainerIdentity(socket) || res.state != containerMatchNone
}

func sameContainerIdentity(a, b models.DockerContainer) bool {
	aID, bID := strings.TrimSpace(a.ID), strings.TrimSpace(b.ID)
	if aID != "" && bID != "" {
		return strings.EqualFold(aID, bID)
	}
	aName, bName := strings.TrimSpace(a.Name), strings.TrimSpace(b.Name)
	return aName != "" && strings.EqualFold(aName, bName)
}

func (inv *containerInventory) matchName(name string) (int, int) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" || inv.byName == nil {
		return -1, 0
	}
	value, ok := inv.byName[key]
	if !ok {
		return -1, 0
	}
	if value < 0 {
		return -1, 2
	}
	return value, 1
}

func (inv *containerInventory) matchIDUnique(id string) (int, bool) {
	lower := strings.ToLower(strings.TrimSpace(id))
	if lower == "" || len(inv.idEntries) == 0 {
		return -1, false
	}
	first := -1
	unique := true
	record := func(index int) {
		if index < 0 {
			return
		}
		if first < 0 {
			first = index
			return
		}
		if first != index {
			unique = false
		}
	}
	start := sort.Search(len(inv.idEntries), func(i int) bool { return inv.idEntries[i].id >= lower })
	if len(lower) >= 6 {
		for i := start; i < len(inv.idEntries); i++ {
			if !strings.HasPrefix(inv.idEntries[i].id, lower) {
				break
			}
			record(inv.idEntries[i].index)
		}
	} else {
		for i := start; i < len(inv.idEntries) && inv.idEntries[i].id == lower; i++ {
			record(inv.idEntries[i].index)
		}
	}
	maxLength := len(lower) - 1
	if maxLength > 64 {
		maxLength = 64
	}
	for length := 6; length <= maxLength; length++ {
		prefix := lower[:length]
		i := sort.Search(len(inv.idEntries), func(i int) bool { return inv.idEntries[i].id >= prefix })
		for ; i < len(inv.idEntries) && inv.idEntries[i].id == prefix; i++ {
			record(inv.idEntries[i].index)
		}
	}
	if first < 0 || !unique {
		return -1, false
	}
	return first, true
}

func (inv *containerInventory) resolveExplicit(id, name string) containerResolution {
	id = strings.TrimSpace(id)
	name = strings.TrimSpace(name)
	if id == "" && name == "" {
		return containerResolution{state: containerMatchNone}
	}
	if id != "" {
		idIndex, ok := inv.matchIDUnique(id)
		if !ok {
			return containerResolution{state: containerMatchRejected}
		}
		if name != "" {
			nameIndex, nameCount := inv.matchName(name)
			if nameCount > 1 || (nameCount == 1 && nameIndex != idIndex) {
				return containerResolution{state: containerMatchRejected}
			}
		}
		if idIndex < 0 || idIndex >= len(inv.containers) {
			return containerResolution{state: containerMatchRejected}
		}
		return containerResolution{state: containerMatchFound, container: inv.containers[idIndex]}
	}
	nameIndex, nameCount := inv.matchName(name)
	if nameCount != 1 || nameIndex < 0 || nameIndex >= len(inv.containers) {
		return containerResolution{state: containerMatchRejected}
	}
	return containerResolution{state: containerMatchFound, container: inv.containers[nameIndex]}
}

func (inv *containerInventory) resolveSocket(socket models.ListeningSocket) containerResolution {
	if hasExplicitContainerIdentity(socket) {
		return inv.resolveExplicit(socket.ContainerID, socket.ContainerName)
	}
	if len(inv.containers) == 0 || len(inv.portBindings) == 0 {
		return containerResolution{state: containerMatchNone}
	}
	key := socketKey{normalizeProtocol(socket.Protocol), socket.Port}
	start := sort.Search(len(inv.portBindings), func(i int) bool {
		return compareSocketKey(inv.portBindings[i].key, key) >= 0
	})
	first := -1
	unique := true
	for i := start; i < len(inv.portBindings) && compareSocketKey(inv.portBindings[i].key, key) == 0; i++ {
		binding := inv.portBindings[i]
		if !hostIPMatchesSocket(binding.hostIP, socket) {
			continue
		}
		if first < 0 {
			first = binding.index
		} else if first != binding.index {
			unique = false
		}
	}
	if first < 0 {
		return containerResolution{state: containerMatchNone}
	}
	if !unique || first >= len(inv.containers) {
		return containerResolution{state: containerMatchRejected}
	}
	return containerResolution{state: containerMatchFound, container: inv.containers[first]}
}

func (inv *containerInventory) hasIdentity(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if _, count := inv.matchName(value); count > 0 {
		return true
	}
	_, ok := inv.matchIDUnique(value)
	return ok
}

func (inv *containerInventory) owned(socket models.ListeningSocket) bool {
	return socketContainerOwned(socket, inv.resolveSocket(socket))
}

func containerForSocket(socket models.ListeningSocket, containers []models.DockerContainer) (models.DockerContainer, bool) {
	inv := newContainerInventory(containers)
	res := inv.resolveSocket(socket)
	return res.container, res.state == containerMatchFound
}

func resolveExplicitSocketContainer(containers []models.DockerContainer, id, name string) (models.DockerContainer, bool) {
	inv := newContainerInventory(containers)
	res := inv.resolveExplicit(id, name)
	return res.container, res.state == containerMatchFound
}

func containerMatchesIdentityString(container models.DockerContainer, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(container.Name), value) {
		return true
	}
	return strings.TrimSpace(container.ID) != "" && containerIDPrefixMatch(container.ID, value)
}

func socketBindFamily(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" || addr == "*" {
		return 0
	}
	addr = strings.Trim(addr, "[]")
	if index := strings.IndexByte(addr, '%'); index >= 0 {
		addr = addr[:index]
	}
	switch {
	case strings.Contains(addr, ":"):
		return 6
	case strings.Contains(addr, "."):
		return 4
	}
	return 0
}

func hostIPMatchesSocket(hostIP string, socket models.ListeningSocket) bool {
	ip := strings.TrimSpace(hostIP)
	family := socketBindFamily(socket.BindAddress)
	switch ip {
	case "", "*":
		return true
	case "0.0.0.0":
		return family == 0 || family == 4
	case "::", "0:0:0:0:0:0:0:0":
		return family == 0 || family == 6
	}
	hostAddr, ok := netutil.ParseAddr(ip)
	if !ok {
		if isLoopbackHost(ip) {
			return !socket.Public || isLoopbackHost(socket.BindAddress)
		}
		return strings.EqualFold(ip, strings.TrimSpace(socket.BindAddress))
	}
	bindAddr, ok := netutil.ParseAddr(socket.BindAddress)
	if !ok {
		return false
	}
	return hostAddr == bindAddr
}

func isLoopbackHost(host string) bool {
	return netutil.IsLoopbackHost(host)
}

func ComputeAttackSurface(host models.Host, snap models.Snapshot, findings []models.Finding) []models.AttackSurfaceEntry {
	return computeAttackSurface(host, snap, findings, newSnapshotIndex(snap.Facts, false), time.Now().UTC(), nil)
}
func computeAttackSurface(host models.Host, snap models.Snapshot, findings []models.Finding, idx *snapshotIndex, now time.Time, carried map[string]bool) []models.AttackSurfaceEntry {
	facts := snap.Facts
	portsFresh := !carried["ports"] && triageListenerEvidenceFresh(facts, &snap, now)
	_, canExposeStale := staleLibrarySocketEvidence(&snap, now, carried, portsFresh)
	fIdx := newSurfaceFindingIndex(findings)
	entries := make([]models.AttackSurfaceEntry, 0, len(facts.Ports))
	for _, socket := range facts.Ports {
		resolution := idx.containerResolutionForSocket(socket)
		hasContainer := resolution.state == containerMatchFound
		container := resolution.container
		effectiveSocket := socket
		if hasContainer {
			if effectiveSocket.ContainerID == "" {
				effectiveSocket.ContainerID = container.ID
			}
			if effectiveSocket.ContainerName == "" {
				effectiveSocket.ContainerName = container.Name
			}
		} else if resolution.state == containerMatchRejected {
			effectiveSocket.ContainerID = ""
			effectiveSocket.ContainerName = ""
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
			finding := fIdx.findings[fIdx.active[candidate]]
			if finding.RuleID == RuleServiceNeedsRestart && (!canExposeStale || idx.socketIsContainerOwned(socket) ||
				!staleFindingOwnsSocket(finding, effectiveSocket, facts.StaleLibraries) ||
				!evidenceBool(finding.Evidence, "public_exposed") || status != FirewallStatusExposed) {
				continue
			}
			if effectivePort := findingEffectivePort(finding); effectivePort > 0 && effectiveSocket.Port != effectivePort {
				continue
			}
			if !effectiveSocket.Public && (finding.Category == models.CategoryExposure || finding.Category == models.CategoryToxicCombo) {
				continue
			}
			if !findingScopeMatchesSocket(finding, &idx.containerInv, socket, resolution) {
				continue
			}
			if !findingMatchesSocketIdentityWithResolution(finding, effectiveSocket, status, &idx.containerInv, resolution) {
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
			Summary:        surfaceSummary(effectiveSocket, status, containerName, host, facts, idx.fwIdx, now, snap.CreatedAt, carried, portsFresh),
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
	findings          []models.Finding
	active            []int
	byPort            map[int][]int
	byZeroPortService map[string][]int
}

func findingEffectivePort(finding models.Finding) int {
	if finding.Port > 0 {
		return finding.Port
	}
	if port := graphEvidenceNumber(finding.Evidence, "port"); port > 0 {
		return int(port)
	}
	return 0
}

func newSurfaceFindingIndex(findings []models.Finding) surfaceFindingIndex {
	idx := surfaceFindingIndex{
		findings:          findings,
		active:            make([]int, 0, len(findings)),
		byPort:            make(map[int][]int),
		byZeroPortService: make(map[string][]int),
	}
	for i, finding := range findings {
		if finding.Status == models.FindingStatusResolved {
			continue
		}
		activeIndex := len(idx.active)
		idx.active = append(idx.active, i)
		if port := findingEffectivePort(finding); port > 0 {
			idx.byPort[port] = append(idx.byPort[port], activeIndex)
		} else if finding.Service != "" {
			key := strings.ToLower(finding.Service)
			idx.byZeroPortService[key] = append(idx.byZeroPortService[key], activeIndex)
		}
	}
	return idx
}

func bindAddressesCompatible(recorded, actual string) bool {
	recorded = strings.TrimSpace(recorded)
	actual = strings.TrimSpace(actual)
	if recorded == "" || actual == "" || strings.EqualFold(recorded, actual) {
		return true
	}
	if !isWildcardBind(recorded) || !isWildcardBind(actual) {
		return false
	}
	recordedFamily := socketBindFamily(recorded)
	actualFamily := socketBindFamily(actual)
	if recordedFamily != 0 && actualFamily != 0 {
		return recordedFamily == actualFamily
	}
	return true
}

func findingIsContainerScoped(finding models.Finding, inv *containerInventory) bool {
	if graphEvidenceString(finding.Evidence, "container") != "" || graphEvidenceString(finding.Evidence, "container_id") != "" {
		return true
	}
	if graphEvidenceString(finding.Evidence, "package") != "" {
		return false
	}
	service := strings.TrimSpace(finding.Service)
	if service == "" || inv == nil {
		return false
	}
	return inv.hasIdentity(service)
}

func findingScopeMatchesSocket(finding models.Finding, inv *containerInventory, socket models.ListeningSocket, res containerResolution) bool {
	if finding.Category != models.CategoryCVE && finding.Category != models.CategoryToxicCombo {
		return true
	}
	if finding.RuleID == "" && finding.Category == models.CategoryToxicCombo &&
		finding.Status != models.FindingStatusOpen &&
		graphEvidenceString(finding.Evidence, "package") == "" &&
		graphEvidenceString(finding.Evidence, "container") == "" &&
		graphEvidenceString(finding.Evidence, "container_id") == "" {
		return true
	}
	containerScoped := findingIsContainerScoped(finding, inv)
	if !containerScoped {
		return !socketContainerOwned(socket, res)
	}
	if res.state != containerMatchFound {
		return false
	}
	wantName := graphEvidenceString(finding.Evidence, "container")
	wantID := graphEvidenceString(finding.Evidence, "container_id")
	if wantName == "" && wantID == "" {
		return containerMatchesIdentityString(res.container, finding.Service)
	}
	if inv != nil {
		if wantRes := inv.resolveExplicit(wantID, wantName); wantRes.state == containerMatchFound {
			return sameContainerIdentity(wantRes.container, res.container)
		}
		if wantID == "" && wantName != "" {
			if _, count := inv.matchName(wantName); count == 0 && strings.EqualFold(strings.TrimSpace(socket.ContainerName), wantName) {
				return true
			}
		}
		return false
	}
	if wantName != "" && !strings.EqualFold(strings.TrimSpace(res.container.Name), wantName) && !strings.EqualFold(strings.TrimSpace(socket.ContainerName), wantName) {
		return false
	}
	if wantID != "" && !containerIDPrefixMatch(res.container.ID, wantID) {
		return false
	}
	return true
}

func socketMatchesFindingEvidence(finding models.Finding, socket models.ListeningSocket) bool {
	return socketMatchesFindingEvidenceWithResolution(finding, socket, nil, containerResolution{state: containerMatchNone})
}

func socketMatchesFindingEvidenceWithResolution(finding models.Finding, socket models.ListeningSocket, inv *containerInventory, res containerResolution) bool {
	ev := finding.Evidence
	if proto := graphEvidenceString(ev, "protocol"); proto != "" {
		if strings.TrimSpace(socket.Protocol) == "" || normalizeProtocol(proto) != normalizeProtocol(socket.Protocol) {
			return false
		}
	}
	if bind := graphEvidenceString(ev, "bind_address"); bind != "" {
		if strings.TrimSpace(socket.BindAddress) == "" || !bindAddressesCompatible(bind, socket.BindAddress) {
			return false
		}
	}
	if pid := int(graphEvidenceNumber(ev, "pid")); pid > 0 && socket.PID != pid {
		return false
	}
	if proc := graphEvidenceString(ev, "process"); proc != "" {
		if strings.TrimSpace(socket.Process) == "" || !strings.EqualFold(proc, strings.TrimSpace(socket.Process)) {
			return false
		}
	}
	wantContainer := graphEvidenceString(ev, "container")
	wantContainerID := graphEvidenceString(ev, "container_id")
	if wantContainer != "" || wantContainerID != "" {
		if res.state == containerMatchRejected {
			return false
		}
		if inv != nil && len(inv.containers) > 0 {
			if res.state != containerMatchFound {
				return false
			}
			if wantRes := inv.resolveExplicit(wantContainerID, wantContainer); wantRes.state == containerMatchFound {
				return sameContainerIdentity(wantRes.container, res.container)
			}
			if wantContainerID == "" && wantContainer != "" {
				if _, count := inv.matchName(wantContainer); count == 0 && strings.EqualFold(strings.TrimSpace(socket.ContainerName), wantContainer) {
					return true
				}
			}
			return false
		}
		if wantContainer != "" {
			matched := res.state == containerMatchFound && strings.EqualFold(strings.TrimSpace(res.container.Name), wantContainer)
			if !matched && strings.TrimSpace(socket.ContainerName) != "" && strings.EqualFold(strings.TrimSpace(socket.ContainerName), wantContainer) {
				matched = true
			}
			if !matched {
				return false
			}
		}
		if wantContainerID != "" {
			matched := res.state == containerMatchFound && containerIDPrefixMatch(res.container.ID, wantContainerID)
			if !matched && strings.TrimSpace(socket.ContainerID) != "" && containerIDPrefixMatch(socket.ContainerID, wantContainerID) {
				matched = true
			}
			if !matched {
				return false
			}
		}
	}
	return true
}

func findingMatchesSocketIdentity(finding models.Finding, socket models.ListeningSocket, status string) bool {
	return findingMatchesSocketIdentityWithResolution(finding, socket, status, nil, containerResolution{state: containerMatchNone})
}

func findingMatchesSocketIdentityWithResolution(finding models.Finding, socket models.ListeningSocket, status string, inv *containerInventory, res containerResolution) bool {
	if finding.Category == models.CategorySSH {
		if normalizeProtocol(socket.Protocol) != "tcp" {
			return false
		}
		if evidenceBool(finding.Evidence, "ssh_publicly_reachable") && status != FirewallStatusExposed {
			return false
		}
	}
	if !socketMatchesFindingEvidenceWithResolution(finding, socket, inv, res) {
		return false
	}
	if finding.Category != models.CategoryExposure && finding.Category != models.CategoryToxicCombo {
		return true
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

func surfaceSummary(socket models.ListeningSocket, status, containerName string, host models.Host, facts models.SnapshotFacts, fwIdx firewallIndex, now, ingestNow time.Time, carried map[string]bool, portsFresh bool) string {
	service := strings.TrimSpace(socket.Process)
	if service == "" {
		if isSensitivePort(socket.Port) {
			service = "port-" + strconv.Itoa(socket.Port)
		} else if name := portServiceName(socket.Port); name != "" {
			service = name
		} else {
			service = "unknown-service"
		}
	}
	state := "listening"
	switch {
	case !portsFresh:
		state = "listener evidence unverified"
	case status == FirewallStatusExposed:
		scope := classifyExposureScopeWithOptions(socket, host, facts, fwIdx, now, ingestNow, carried, true)
		state = exposureScopeSummaryPhrase(scope)
	case status == FirewallStatusLoopback:
		state = "listening on loopback"
	case !firewallEvidenceVerifiedWithOptions(facts, fwIdx, socket, now, ingestNow, carried, false):
		state = "host firewall status unverified"
	case status == FirewallStatusRestricted:
		state = "restricted by host firewall"
	case status == FirewallStatusBlocked:
		state = "blocked by host firewall"
	}
	var b strings.Builder
	b.Grow(len(socket.Protocol) + len(service) + len(state) + len(containerName) + 32)
	b.WriteString(normalizeProtocol(socket.Protocol))
	b.WriteByte('/')
	b.WriteString(strconv.Itoa(socket.Port))
	b.WriteByte(' ')
	b.WriteString(service)
	b.WriteByte(' ')
	b.WriteString(state)
	if containerName != "" {
		b.WriteString(" (container ")
		b.WriteString(containerName)
		b.WriteByte(')')
	}
	return b.String()
}
