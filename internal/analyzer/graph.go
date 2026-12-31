package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type GraphHostInput struct {
	Host          models.Host
	Snapshot      *models.Snapshot
	Findings      []models.Finding
	RuntimeEvents []models.RuntimeEvent
	K8sCluster    *K8sGraphInput
	OCIImages     []OCIGraphInput
}

type AttackPathFilter struct {
	HostID   string
	Tags     map[string]string
	Severity models.Severity
	Limit    int
}

type GraphOptions struct {
	Context   context.Context
	IsKEV     func(cveID string) bool
	EPSSScore func(cveID string) float64
	Now       time.Time
}

var graphIntrusionRules = map[string]struct{}{
	RuleRuntimeCanaryAccess:       {},
	RuleRuntimeAgenticAttackChain: {},
	RuleRuntimeReverseShell:       {},
	RuleRuntimeContainerEscape:    {},
	RuleRuntimeCredentialAccess:   {},
	RuleRuntimeMemfdExec:          {},
	RuleFIMLdSoPreloadPresent:     {},
}

type graphSignal struct {
	Key           string
	RuleID        string
	Title         string
	Severity      models.Severity
	MITRE         string
	Timestamp     time.Time
	Comm          string
	Args          string
	ContainerID   string
	ContainerName string
	DestPort      int
	FindingID     string
}

type graphBuilder struct {
	rootPrivileged, defenseMissing bool
	host                           models.Host
	snapshot                       *models.Snapshot
	facts                          models.SnapshotFacts
	runtimeEvents                  []models.RuntimeEvent
	open                           []models.Finding
	signals                        []graphSignal
	opts                           GraphOptions
	now                            time.Time
	hostID                         string
	hostname                       string
	exposed                        []models.ListeningSocket
	fwIdx                          firewallIndex
	idx                            *snapshotIndex
	containerIdx                   *snapshotIndex
	portSockets                    map[int]models.ListeningSocket
	exposedByContainer             map[string]models.ListeningSocket
	reachIdx                       *reachabilityIndex
	portsFresh                     bool
	pkgsFresh                      bool
	contPkgsFresh                  bool
	dockerFresh                    bool
	containerNSPIDs                map[int]struct{}
	findingIDs                     map[string]models.Finding
	k8sCluster                     *K8sGraphInput
	ociImages                      []OCIGraphInput
}

func newGraphBuilder(input GraphHostInput, opts GraphOptions) *graphBuilder {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	b := &graphBuilder{
		host:          input.Host,
		snapshot:      input.Snapshot,
		runtimeEvents: input.RuntimeEvents,
		opts:          opts,
		now:           now,
		hostID:        input.Host.ID,
		findingIDs:    make(map[string]models.Finding),
		k8sCluster:    input.K8sCluster,
		ociImages:     input.OCIImages,
	}
	if input.Snapshot != nil {
		b.facts = input.Snapshot.Facts
		if b.hostID == "" {
			b.hostID = input.Snapshot.HostID
		}
	}
	b.fwIdx = newFirewallIndex(b.facts.Firewall)
	if len(b.facts.Docker.Containers) > 0 {
		b.containerIdx = newSnapshotIndexWithFirewall(b.facts, false, b.fwIdx)
	}
	if input.Snapshot != nil {
		b.reachIdx = newReachabilityIndexWithFirewall(b.facts, b.fwIdx)
	}
	b.hostname = strings.TrimSpace(input.Host.Hostname)
	if b.hostname == "" {
		b.hostname = strings.TrimSpace(b.facts.Host.Hostname)
	}
	if b.hostname == "" {
		b.hostname = b.hostID
	}

	b.open = make([]models.Finding, 0, len(input.Findings))
	for _, finding := range input.Findings {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		b.open = append(b.open, finding)
		b.findingIDs[finding.ID] = finding
	}
	sort.SliceStable(b.open, func(i, j int) bool {
		left := models.SeverityRank(b.open[i].Severity)
		right := models.SeverityRank(b.open[j].Severity)
		if left != right {
			return left > right
		}
		if b.open[i].RuleID != b.open[j].RuleID {
			return b.open[i].RuleID < b.open[j].RuleID
		}
		return b.open[i].ID < b.open[j].ID
	})

	b.portSockets = make(map[int]models.ListeningSocket)
	b.portsFresh = triageListenerEvidenceFresh(b.facts, b.snapshot, b.now)
	b.pkgsFresh = triagePositiveCollectorFresh(b.facts, b.snapshot, "packages", b.now)
	b.contPkgsFresh = triagePositiveCollectorFresh(b.facts, b.snapshot, "container_packages", b.now)
	b.dockerFresh = triagePositiveCollectorFresh(b.facts, b.snapshot, "docker", b.now)
	b.containerNSPIDs = containerNamespacePIDSet(b.facts.Processes)
	portExposed := make(map[int]bool)
	if b.portsFresh {
		for _, socket := range b.facts.Ports {
			if socket.Port <= 0 {
				continue
			}
			exposed := b.fwIdx.status(socket) == FirewallStatusExposed
			if _, ok := b.portSockets[socket.Port]; ok && (portExposed[socket.Port] || !exposed) {
				continue
			}
			b.portSockets[socket.Port] = socket
			portExposed[socket.Port] = exposed
		}
		for _, socket := range b.facts.Ports {
			if normalizeProtocol(socket.Protocol) == "" || socket.Port <= 0 {
				continue
			}
			res := b.containerResolutionForSocket(socket)
			if res.state == containerMatchFound {
				if socket.ContainerID == "" {
					socket.ContainerID = res.container.ID
				}
				if socket.ContainerName == "" {
					socket.ContainerName = res.container.Name
				}
			}
			if b.fwIdx.status(socket) == FirewallStatusExposed {
				b.exposed = append(b.exposed, socket)
			}
		}
	}
	sort.SliceStable(b.exposed, func(i, j int) bool {
		if b.exposed[i].Port != b.exposed[j].Port {
			return b.exposed[i].Port < b.exposed[j].Port
		}
		return normalizeProtocol(b.exposed[i].Protocol) < normalizeProtocol(b.exposed[j].Protocol)
	})
	b.exposedByContainer = make(map[string]models.ListeningSocket)
	for _, socket := range b.exposed {
		res := b.containerResolutionForSocket(socket)
		if res.state != containerMatchFound {
			continue
		}
		if key := strings.ToLower(strings.TrimSpace(res.container.Name)); key != "" {
			if _, ok := b.exposedByContainer[key]; !ok {
				b.exposedByContainer[key] = socket
			}
		}
		if key := strings.ToLower(strings.TrimSpace(socket.ContainerName)); key != "" {
			if _, ok := b.exposedByContainer[key]; !ok {
				b.exposedByContainer[key] = socket
			}
		}
	}
	b.rootPrivileged = b.hostRootPrivileged()
	b.defenseMissing = b.missingDefenses()
	b.signals = b.collectSignals(input.RuntimeEvents)
	return b
}

func (b *graphBuilder) collectSignals(events []models.RuntimeEvent) []graphSignal {
	byKey := make(map[string]graphSignal)
	add := func(signal graphSignal) {
		if signal.Key == "" {
			return
		}
		if existing, ok := byKey[signal.Key]; ok {
			if models.SeverityRank(signal.Severity) <= models.SeverityRank(existing.Severity) {
				return
			}
		}
		byKey[signal.Key] = signal
	}
	for _, finding := range b.open {
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		if finding.RuleID == models.RuleExternalDecoyAlert && !evidenceBool(finding.Evidence, "corroborated") {
			continue
		}
		if finding.Category != models.CategoryRuntime && finding.Category != models.CategoryLogs && finding.Category != models.CategoryFIM {
			if _, ok := graphIntrusionRules[finding.RuleID]; !ok {
				continue
			}
		}
		add(graphSignal{
			Key:       "finding:" + finding.RuleID + ":" + finding.Service,
			RuleID:    finding.RuleID,
			Title:     finding.Title,
			Severity:  finding.Severity,
			MITRE:     graphEvidenceString(finding.Evidence, "mitre_technique"),
			Timestamp: finding.LastSeenAt,
			Comm:      graphEvidenceString(finding.Evidence, "comm"),
			FindingID: finding.ID,
		})
	}
	for _, event := range events {
		if !graphEventRecent(event.Timestamp, b.now) {
			continue
		}
		rule := strings.TrimSpace(event.RuleID)
		if rule == "" {
			rule = strings.TrimSpace(event.Kind)
		}
		if rule == "" {
			continue
		}
		title := strings.TrimSpace(event.RuleTitle)
		if title == "" {
			title = rule
		}
		add(graphSignal{
			Key:         fmt.Sprintf("event:%s:%s:%s:%s:%d", rule, event.Comm, event.ContainerID, event.DestIP, event.DestPort),
			RuleID:      rule,
			Title:       title,
			Severity:    event.Severity,
			MITRE:       event.MITRETechnique,
			Timestamp:   event.Timestamp,
			Comm:        event.Comm,
			Args:        event.Args,
			ContainerID: event.ContainerID,
			DestPort:    int(event.DestPort),
			FindingID:   event.ID,
		})
	}
	out := make([]graphSignal, 0, len(byKey))
	for _, signal := range byKey {
		out = append(out, signal)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func graphEventRecent(timestamp, now time.Time) bool {
	return reachabilityEventRecent(timestamp, now)
}

func graphEvidenceString(evidence map[string]any, key string) string {
	if evidence == nil {
		return ""
	}
	switch value := evidence[key].(type) {
	case string:
		return strings.TrimSpace(value)
	}
	return ""
}

func graphEvidenceStrings(evidence map[string]any, key string) []string {
	if evidence == nil {
		return nil
	}
	out := make([]string, 0)
	switch values := evidence[key].(type) {
	case []string:
		out = append(out, values...)
	case []any:
		for _, value := range values {
			if text, ok := value.(string); ok {
				out = append(out, text)
			}
		}
	}
	return out
}

func graphEvidenceInts(evidence map[string]any, key string) []int {
	if evidence == nil {
		return nil
	}
	out := make([]int, 0)
	switch values := evidence[key].(type) {
	case []int:
		out = append(out, values...)
	case []any:
		for _, value := range values {
			switch typed := value.(type) {
			case int:
				out = append(out, typed)
			case int64:
				out = append(out, int(typed))
			case float64:
				out = append(out, int(typed))
			}
		}
	}
	return out
}

func graphEvidenceNumber(evidence map[string]any, key string) float64 {
	if evidence == nil {
		return 0
	}
	switch value := evidence[key].(type) {
	case float64:
		return value
	case float32:
		return float64(value)
	case int:
		return float64(value)
	case int64:
		return float64(value)
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err == nil {
			return parsed
		}
	}
	return 0
}

func graphFindingCVEs(finding models.Finding) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(finding.CVEIDs))
	for _, cve := range finding.CVEIDs {
		cve = strings.ToUpper(strings.TrimSpace(cve))
		if cve == "" {
			continue
		}
		if _, ok := seen[cve]; ok {
			continue
		}
		seen[cve] = struct{}{}
		out = append(out, cve)
	}
	if len(out) == 0 {
		for _, cve := range graphEvidenceStrings(finding.Evidence, "cve_ids") {
			cve = strings.ToUpper(strings.TrimSpace(cve))
			if cve == "" {
				continue
			}
			if _, ok := seen[cve]; ok {
				continue
			}
			seen[cve] = struct{}{}
			out = append(out, cve)
		}
	}
	sort.Strings(out)
	return out
}

func (b *graphBuilder) kevFor(finding models.Finding, cves []string) bool {
	if finding.KEV || evidenceBool(finding.Evidence, "kev") {
		return true
	}
	if b.opts.IsKEV == nil {
		return false
	}
	for _, cve := range cves {
		if b.opts.IsKEV(cve) {
			return true
		}
	}
	return false
}

func (b *graphBuilder) epssFor(finding models.Finding, cves []string) float64 {
	best := graphEvidenceNumber(finding.Evidence, "epss_score")
	if b.opts.EPSSScore == nil {
		return best
	}
	for _, cve := range cves {
		if score := b.opts.EPSSScore(cve); score > best {
			best = score
		}
	}
	return best
}

func (b *graphBuilder) internetExposed() bool {
	return len(b.exposed) > 0
}

func (b *graphBuilder) hostRootPrivileged() bool {
	for _, finding := range b.open {
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		if finding.RuleID == models.RuleExternalDecoyAlert && !evidenceBool(finding.Evidence, "corroborated") {
			continue
		}
		switch finding.RuleID {
		case RuleDockerPrivileged, RuleDockerSockMount, RuleDockerRootUser:
			if b.dockerFresh {
				return true
			}
		case RuleComplianceUID0Extra:
			return true
		}
		if b.dockerFresh && (evidenceBool(finding.Evidence, "privileged") ||
			evidenceBool(finding.Evidence, "docker_sock") ||
			evidenceBool(finding.Evidence, "running_as_root")) {
			return true
		}
	}
	if b.facts.Compliance != nil && len(b.facts.Compliance.ExtraUID0Accounts) > 0 {
		return true
	}
	if b.dockerFresh {
		for _, container := range b.facts.Docker.Containers {
			if container.Privileged || container.DockerSock || container.RunningAsRoot {
				return true
			}
		}
	}
	return false
}

func (b *graphBuilder) missingDefenses() bool {
	for _, finding := range b.open {
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		if finding.RuleID == models.RuleExternalDecoyAlert && !evidenceBool(finding.Evidence, "corroborated") {
			continue
		}
		switch finding.RuleID {
		case RuleFirewallInactive, RuleFirewallDefaultAllow, RuleComplianceAuditdInactive, RuleComplianceFapolicydInactive, RuleComplianceMACDisabled:
			return true
		}
	}
	return false
}

func (b *graphBuilder) hostNode() models.GraphNode {
	metadata := map[string]any{"hostname": b.hostname}
	if b.host.OS != "" {
		metadata["os"] = b.host.OS
	}
	if len(b.host.Tags) > 0 {
		metadata["tags"] = cloneGraphTags(b.host.Tags)
	}
	return models.GraphNode{ID: "host:" + b.hostID, Kind: models.GraphNodeHost, Label: b.hostname, Metadata: metadata}
}

func graphEntryNode(scope string) models.GraphNode {
	label := "External/Network"
	if scope == ExposureScopePublicHostIP {
		label = "Internet"
	}
	return models.GraphNode{
		ID:       "internet",
		Kind:     models.GraphNodeInternet,
		Label:    label,
		Metadata: map[string]any{"exposure_scope": scope},
	}
}

func graphPortNode(socket models.ListeningSocket) models.GraphNode {
	protocol := normalizeProtocol(socket.Protocol)
	metadata := make(map[string]any, 4)
	metadata["port"] = socket.Port
	metadata["protocol"] = protocol
	if socket.BindAddress != "" {
		metadata["bind_address"] = socket.BindAddress
	}
	if socket.Process != "" {
		metadata["process"] = socket.Process
	}
	port := strconv.Itoa(socket.Port)
	return models.GraphNode{
		ID:       "port:" + protocol + "/" + port,
		Kind:     models.GraphNodePort,
		Label:    port + "/" + protocol,
		Metadata: metadata,
	}
}

func graphServiceNode(name string) models.GraphNode {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "unknown"
	}
	return models.GraphNode{
		ID:       "service:" + strings.ToLower(name),
		Kind:     models.GraphNodeService,
		Label:    name,
		Metadata: map[string]any{"service": name},
	}
}

func graphContainerNode(name, image string, metadata map[string]any) models.GraphNode {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "unknown"
	}
	out := map[string]any{"container": name}
	if image != "" {
		out["image"] = image
	}
	for key, value := range metadata {
		out[key] = value
	}
	return models.GraphNode{
		ID:       "container:" + strings.ToLower(name),
		Kind:     models.GraphNodeContainer,
		Label:    name,
		Metadata: out,
	}
}

func graphPackageNode(name string) models.GraphNode {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "unknown"
	}
	metadata := make(map[string]any, 2)
	metadata["package"] = name
	return models.GraphNode{
		ID:       "package:" + strings.ToLower(name),
		Kind:     models.GraphNodePackage,
		Label:    name,
		Metadata: metadata,
	}
}

func graphCVENode(cve string, severity models.Severity, kev bool, epss float64) models.GraphNode {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	metadata := map[string]any{"cve": cve}
	if kev {
		metadata["kev"] = true
	}
	if epss > 0 {
		metadata["epss_score"] = epss
	}
	return models.GraphNode{
		ID:       "cve:" + cve,
		Kind:     models.GraphNodeCVE,
		Label:    cve,
		Severity: severity,
		Metadata: metadata,
	}
}

func graphMisconfigNode(ruleID, label string, severity models.Severity, metadata map[string]any) models.GraphNode {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		ruleID = "misconfig"
	}
	if label == "" {
		label = ruleID
	}
	out := map[string]any{"rule_id": ruleID}
	for key, value := range metadata {
		out[key] = value
	}
	return models.GraphNode{
		ID:       "misconfig:" + ruleID,
		Kind:     models.GraphNodeMisconfig,
		Label:    label,
		Severity: severity,
		Metadata: out,
	}
}

// isMeshVPNSocket reports whether a socket is a mesh/VPN tunnel rather than a generic internet listener.
func isMeshVPNSocket(socket models.ListeningSocket) bool {
	if normalizeProtocol(socket.Protocol) != "udp" {
		return false
	}
	if strings.TrimSpace(socket.ContainerID) != "" || strings.TrimSpace(socket.ContainerName) != "" {
		return false
	}
	switch strings.ToLower(strings.TrimSuffix(strings.TrimSpace(socket.Process), ".service")) {
	case "tailscaled", "tailscale", "wireguard", "wireguard-go", "boringtun", "wg", "wg-quick":
		return true
	}
	return false
}

// graphSocketBindsService reports whether a socket belongs to the named host service.
func graphSocketBindsService(socket models.ListeningSocket, service string) bool {
	return packageBindsSocket(service, socket, false, nil)
}

// meshServiceBindsSocket lets mesh/VPN packages own their tunnel socket despite a differing process name.
func meshServiceBindsSocket(socket models.ListeningSocket, service string) bool {
	if normalizeProtocol(socket.Protocol) != "udp" {
		return false
	}
	if strings.TrimSpace(socket.ContainerID) != "" || strings.TrimSpace(socket.ContainerName) != "" {
		return false
	}
	process := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(socket.Process), ".service"))
	if service == "tailscale" || strings.HasPrefix(service, "tailscale-") {
		return process == "tailscaled" || process == "tailscale"
	}
	if service == "wireguard" || strings.HasPrefix(service, "wireguard-") || service == "wg" || service == "wg-quick" || service == "boringtun" {
		switch process {
		case "wireguard", "wireguard-go", "wg", "wg-quick", "boringtun":
			return true
		}
	}
	return false
}

func graphSlug(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	dash := false
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "unknown"
	}
	return out
}

func (b *graphBuilder) signalNode(signal graphSignal) models.GraphNode {
	metadata := map[string]any{"rule_id": signal.RuleID}
	if signal.MITRE != "" {
		metadata["mitre_technique"] = signal.MITRE
	}
	if signal.Comm != "" {
		metadata["comm"] = signal.Comm
	}
	if signal.ContainerName != "" {
		metadata["container"] = signal.ContainerName
	}
	if !signal.Timestamp.IsZero() {
		metadata["timestamp"] = signal.Timestamp.UTC().Format(time.RFC3339)
	}
	return models.GraphNode{
		ID:       "runtime_signal:" + signal.Key,
		Kind:     models.GraphNodeRuntimeSignal,
		Label:    signal.Title,
		Severity: signal.Severity,
		Metadata: metadata,
	}
}

type graphPathParts struct {
	nodes       map[string]models.GraphNode
	edges       map[string]models.GraphEdge
	findings    map[string]struct{}
	remediation map[string]struct{}
}

func newGraphPathParts() *graphPathParts {
	return &graphPathParts{
		nodes:       make(map[string]models.GraphNode),
		edges:       make(map[string]models.GraphEdge),
		findings:    make(map[string]struct{}),
		remediation: make(map[string]struct{}),
	}
}

func cloneGraphMetadata(metadata map[string]any) map[string]any {
	if metadata == nil {
		return nil
	}
	out := make(map[string]any, len(metadata))
	for key, value := range metadata {
		out[key] = value
	}
	return out
}

func (p *graphPathParts) addNode(node models.GraphNode) string {
	if node.ID == "" {
		return ""
	}
	if existing, ok := p.nodes[node.ID]; ok {
		if node.ID == "internet" && existing.Kind == models.GraphNodeInternet && node.Kind == models.GraphNodeInternet {
			existingScope, _ := existing.Metadata["exposure_scope"].(string)
			nodeScope, _ := node.Metadata["exposure_scope"].(string)
			mergedScope := nodeScope
			if exposureScopePrecedence(existingScope) > exposureScopePrecedence(nodeScope) {
				mergedScope = existingScope
			}
			if mergedScope != existingScope || existing.Label == "" {
				p.nodes[node.ID] = graphEntryNode(mergedScope)
			}
			return node.ID
		}
		if models.SeverityRank(node.Severity) > models.SeverityRank(existing.Severity) {
			existing.Severity = node.Severity
		}
		if len(node.Metadata) > 0 {
			missing := false
			for key := range node.Metadata {
				if _, ok := existing.Metadata[key]; !ok {
					missing = true
					break
				}
			}
			if missing {
				merged := cloneGraphMetadata(existing.Metadata)
				if merged == nil {
					merged = make(map[string]any, len(node.Metadata))
				}
				for key, value := range node.Metadata {
					if _, ok := merged[key]; !ok {
						merged[key] = value
					}
				}
				existing.Metadata = merged
			}
		}
		if existing.Label == "" {
			existing.Label = node.Label
		}
		p.nodes[node.ID] = existing
		return node.ID
	}
	p.nodes[node.ID] = node
	return node.ID
}

func (p *graphPathParts) addEdge(from, to, relation string) {
	if from == "" || to == "" || relation == "" {
		return
	}
	key := from + "\x00" + to + "\x00" + relation
	p.edges[key] = models.GraphEdge{From: from, To: to, Relation: relation}
}

func (p *graphPathParts) addFinding(finding models.Finding) {
	if finding.ID != "" {
		p.findings[finding.ID] = struct{}{}
	}
	if text := strings.TrimSpace(finding.Remediation); text != "" {
		p.remediation[text] = struct{}{}
	}
}

func (p *graphPathParts) addRemediation(text string) {
	if text = strings.TrimSpace(text); text != "" {
		p.remediation[text] = struct{}{}
	}
}

func (b *graphBuilder) finalizePath(kind, dedupeKey, title, summary, blastRadius string, severity models.Severity, score int, parts *graphPathParts) models.AttackPath {
	nodes := make([]models.GraphNode, 0, len(parts.nodes))
	for _, node := range parts.nodes {
		nodes = append(nodes, node)
	}
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	edges := make([]models.GraphEdge, 0, len(parts.edges))
	for _, edge := range parts.edges {
		edges = append(edges, edge)
	}
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		return edges[i].Relation < edges[j].Relation
	})

	findingIDs := make([]string, 0, len(parts.findings))
	for id := range parts.findings {
		if id != "" {
			findingIDs = append(findingIDs, id)
		}
	}
	sort.Strings(findingIDs)

	remediation := make([]string, 0, len(parts.remediation))
	for text := range parts.remediation {
		remediation = append(remediation, text)
	}
	sort.Strings(remediation)

	priorityScore, priorityVersion, _ := ComputeAttackPathPriority(score, b.host)
	return models.AttackPath{
		ID:              "ap_" + Fingerprint(b.hostID, kind, dedupeKey)[:16],
		HostID:          b.hostID,
		Hostname:        b.hostname,
		HostTags:        cloneGraphTags(b.host.Tags),
		Severity:        severity,
		Score:           score,
		PriorityScore:   priorityScore,
		PriorityVersion: priorityVersion,
		Kind:            kind,
		Title:           title,
		Summary:         summary,
		BlastRadius:     blastRadius,
		Nodes:           nodes,
		Edges:           edges,
		FindingIDs:      findingIDs,
		Remediation:     remediation,
	}
}

func cloneGraphTags(tags map[string]string) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string]string, len(tags))
	for key, value := range tags {
		out[key] = value
	}
	return out
}

type graphScoreInput struct {
	Severity        models.Severity
	InternetExposed bool
	KEV             bool
	EPSS            float64
	Runtime         bool
	RootPrivileged  bool
	MissingDefense  bool
}

func graphScore(input graphScoreInput) int {
	base := 10
	switch input.Severity {
	case models.SeverityCritical:
		base = 50
	case models.SeverityHigh:
		base = 35
	case models.SeverityMedium:
		base = 20
	case models.SeverityLow:
		base = 10
	}
	score := base
	if input.InternetExposed {
		score += 15
	}
	if input.KEV {
		score += 15
	}
	if input.EPSS >= 0.20 {
		score += 10
	} else if input.EPSS >= 0.10 {
		score += 5
	}
	if input.Runtime {
		score += 15
	}
	if input.RootPrivileged {
		score += 10
	}
	if input.MissingDefense {
		score += 5
	}
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func graphSeverity(score int, activeIntrusion, kevExposed, criticalToxic bool) models.Severity {
	switch {
	case score >= 80 || activeIntrusion || kevExposed || criticalToxic:
		return models.SeverityCritical
	case score >= 60:
		return models.SeverityHigh
	case score >= 35:
		return models.SeverityMedium
	default:
		return models.SeverityLow
	}
}

func (b *graphBuilder) lowestExposedSocket() (models.ListeningSocket, bool) {
	for _, socket := range b.exposed {
		if isMeshVPNSocket(socket) {
			continue
		}
		return socket, true
	}
	return models.ListeningSocket{}, false
}

func (b *graphBuilder) containerInventory() *containerInventory {
	idx := b.containerIdx
	if idx == nil {
		idx = b.idx
	}
	if idx == nil {
		return &emptyContainerInventory
	}
	return &idx.containerInv
}

func (b *graphBuilder) containerResolutionForSocket(socket models.ListeningSocket) containerResolution {
	return b.containerInventory().resolveSocket(socket)
}

func (b *graphBuilder) containerForSocket(socket models.ListeningSocket) (models.DockerContainer, bool) {
	res := b.containerResolutionForSocket(socket)
	return res.container, res.state == containerMatchFound
}

func (b *graphBuilder) entrySocketForPort(port int) (models.ListeningSocket, bool) {
	if port <= 0 {
		return models.ListeningSocket{}, false
	}
	socket, ok := b.portSockets[port]
	return socket, ok
}

func (b *graphBuilder) exposedSocketForContainer(name string) (models.ListeningSocket, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		if len(b.exposed) == 0 {
			return models.ListeningSocket{}, false
		}
		return b.exposed[0], true
	}
	socket, ok := b.exposedByContainer[name]
	return socket, ok
}

func (b *graphBuilder) snapshotIdx() *snapshotIndex {
	if b.idx == nil {
		b.idx = newSnapshotIndexWithFirewall(b.facts, true, b.fwIdx)
	}
	return b.idx
}

type graphResolvedSocket struct {
	socket          models.ListeningSocket
	linkage         string
	version         string
	arch            string
	containerScoped bool
}

func (b *graphBuilder) hasHostPackage(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || b.reachIdx == nil {
		return false
	}
	_, ok := b.reachIdx.packages[name]
	return ok
}

func sameSocketEndpoint(a, b models.ListeningSocket) bool {
	return a.Port == b.Port &&
		normalizeProtocol(a.Protocol) == normalizeProtocol(b.Protocol) &&
		strings.EqualFold(strings.TrimSpace(a.BindAddress), strings.TrimSpace(b.BindAddress)) &&
		a.PID == b.PID
}

func (b *graphBuilder) hasContainerIdentity(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	return b.containerInventory().hasIdentity(value)
}

func graphContainerScopeKey(res containerResolution) string {
	if res.state != containerMatchFound {
		return "host"
	}
	if id := strings.TrimSpace(res.container.ID); id != "" {
		return "container:" + strings.ToLower(id)
	}
	if name := strings.TrimSpace(res.container.Name); name != "" {
		return "container:" + strings.ToLower(name)
	}
	return "host"
}

func containerIDPrefixMatch(left, right string) bool {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if left == "" || right == "" {
		return false
	}
	if strings.EqualFold(left, right) {
		return true
	}
	if len(left) < 6 || len(right) < 6 {
		return false
	}
	return strings.HasPrefix(strings.ToLower(left), strings.ToLower(right)) ||
		strings.HasPrefix(strings.ToLower(right), strings.ToLower(left))
}

func (b *graphBuilder) containerIdentityMatches(socket models.ListeningSocket, res containerResolution, wantName, wantID string) bool {
	wantName = strings.TrimSpace(wantName)
	wantID = strings.TrimSpace(wantID)
	if wantName == "" && wantID == "" {
		return true
	}
	if res.state != containerMatchFound {
		return false
	}
	inv := b.containerInventory()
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

func (b *graphBuilder) resolvedSocketsForFinding(finding models.Finding, service, pkgName string) []graphResolvedSocket {
	ev := finding.Evidence
	if pkgName == "" {
		pkgName = service
	}
	version := graphEvidenceString(ev, "version")
	arch := graphEvidenceString(ev, "linked_arch")
	if arch == "" {
		arch = graphEvidenceString(ev, "arch")
	}
	if arch == "" {
		arch = graphEvidenceString(ev, "architecture")
	}
	hostPkg := graphEvidenceString(ev, "package")
	wantContainer := graphEvidenceString(ev, "container")
	wantContainerID := graphEvidenceString(ev, "container_id")
	containerScoped := wantContainer != "" || wantContainerID != ""
	if !containerScoped && hostPkg == "" && b.hasContainerIdentity(service) && !b.hasHostPackage(service) {
		containerScoped = true
		wantContainer = strings.TrimSpace(service)
	}
	allowContainer := wantContainer != "" || wantContainerID != ""
	if !b.portsFresh || evidenceBool(ev, "evidence_unverified") || evidenceBool(ev, "evidence_carried_forward") {
		return nil
	}
	if containerScoped {
		if !b.dockerFresh || !b.contPkgsFresh {
			return nil
		}
	} else if !b.pkgsFresh {
		return nil
	}
	port := findingEffectivePort(finding)
	var libExposed []models.ListeningSocket
	linkedVersion := ""
	linkedArch := ""
	if !containerScoped {
		caseSens := evidenceBool(ev, "case_disambiguated") ||
			IsRPMEcosystem(graphEvidenceString(ev, "osv_ecosystem")) ||
			IsRPMEcosystem(graphEvidenceString(ev, "ecosystem")) ||
			IsRPMEcosystem(graphEvidenceString(ev, "manager"))
		libExposed, _, linkedVersion, linkedArch, _ = verifiedLoadedLibrarySocketsWithCase(b.snapshot, b.facts, b.fwIdx, b.reachIdx, b.now, pkgName, version, arch, caseSens)
	}
	out := make([]graphResolvedSocket, 0)
	for _, socket := range b.exposed {
		if port > 0 && socket.Port != port {
			continue
		}
		res := b.containerResolutionForSocket(socket)
		if !socketMatchesFindingEvidenceWithResolution(finding, socket, b.containerInventory(), res) {
			continue
		}
		socketIsContainer := socketContainerOwned(socket, res)
		if !socketIsContainer && socket.PID > 0 {
			_, socketIsContainer = b.containerNSPIDs[socket.PID]
		}
		var container *models.DockerContainer
		if res.state == containerMatchFound {
			c := res.container
			container = &c
		}
		if containerScoped {
			if res.state != containerMatchFound || !b.containerIdentityMatches(socket, res, wantContainer, wantContainerID) {
				continue
			}
		} else if socketIsContainer {
			continue
		}
		if packageBindsSocket(service, socket, allowContainer, container) {
			out = append(out, graphResolvedSocket{socket: socket, linkage: ExposureLinkageDirect, version: version, arch: arch, containerScoped: containerScoped || socketIsContainer})
			continue
		}
		if containerScoped || socket.PID <= 0 {
			continue
		}
		for _, exposed := range libExposed {
			if exposed.PID == socket.PID && sameSocketEndpoint(exposed, socket) {
				resolvedVersion := version
				if resolvedVersion == "" {
					resolvedVersion = linkedVersion
				}
				resolvedArch := arch
				if resolvedArch == "" {
					resolvedArch = linkedArch
				}
				out = append(out, graphResolvedSocket{socket: socket, linkage: ExposureLinkageLoadedLibrary, version: resolvedVersion, arch: resolvedArch, containerScoped: socketIsContainer})
				break
			}
		}
	}
	return out
}

func graphHighestSeverity(findings []models.Finding, signals []graphSignal) models.Severity {
	highest := models.SeverityInfo
	for _, finding := range findings {
		if models.SeverityRank(finding.Severity) > models.SeverityRank(highest) {
			highest = finding.Severity
		}
	}
	for _, signal := range signals {
		if models.SeverityRank(signal.Severity) > models.SeverityRank(highest) {
			highest = signal.Severity
		}
	}
	return highest
}

func (b *graphBuilder) signalsForService(service string) []graphSignal {
	service = strings.ToLower(strings.TrimSpace(service))
	out := make([]graphSignal, 0)
	for _, signal := range b.signals {
		haystack := strings.ToLower(signal.RuleID + " " + signal.Title + " " + signal.Comm + " " + signal.Args + " " + signal.ContainerName)
		matched := service != "" && strings.Contains(haystack, service)
		if _, ok := graphIntrusionRules[signal.RuleID]; ok {
			matched = true
		}
		if service == "ssh" {
			switch signal.RuleID {
			case RuleLogsSSHBruteforce, RuleRuntimeAgenticReconBurst, RuleRuntimeOffensiveTooling:
				matched = true
			}
		}
		if matched {
			out = append(out, signal)
		}
	}
	return out
}

func (b *graphBuilder) attachWeaknesses(parts *graphPathParts, service, hostID string, containerScoped bool, entry models.ListeningSocket, entryRes containerResolution) {
	serviceLower := strings.ToLower(strings.TrimSpace(service))
	for _, finding := range b.open {
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		if finding.RuleID == models.RuleExternalDecoyAlert && !evidenceBool(finding.Evidence, "corroborated") {
			continue
		}
		include := false
		switch finding.RuleID {
		case RuleFirewallInactive, RuleFirewallDefaultAllow:
			include = true
		case RuleSSHRootLogin, RuleSSHPasswordAuth, RuleSSHEmptyPasswords, RuleToxicPublicSSH:
			include = serviceLower == "ssh" || strings.Contains(serviceLower, "ssh")
		case RuleDockerPrivileged, RuleDockerSockMount, RuleDockerRootUser, RuleDockerHostNamespace, RuleToxicPublicDocker:
			if containerScoped && entryRes.state == containerMatchFound {
				if dockerSocket, dockerRes, ok := b.exposedSocketForDockerFinding(finding); ok &&
					sameContainerIdentity(dockerRes.container, entryRes.container) &&
					(findingEffectivePort(finding) == 0 || sameSocketEndpoint(dockerSocket, entry)) {
					include = true
				}
			}
		case RuleTLSLegacyProtocol, RuleTLSWeakKey:
			include = finding.Service != "" && strings.EqualFold(finding.Service, service)
		}
		if !include {
			continue
		}
		node := graphMisconfigNode(finding.RuleID, finding.Title, finding.Severity, map[string]any{"service": service})
		id := parts.addNode(node)
		parts.addEdge(hostID, id, models.GraphEdgeWeakenedBy)
		parts.addFinding(finding)
	}
}

func (b *graphBuilder) appendRuntimeSignals(parts *graphPathParts, fromID string, signals []graphSignal) {
	for _, signal := range signals {
		id := parts.addNode(b.signalNode(signal))
		parts.addEdge(fromID, id, models.GraphEdgeTriggeredBy)
		if signal.FindingID != "" {
			if finding, ok := b.findingIDs[signal.FindingID]; ok {
				parts.addFinding(finding)
			}
		}
	}
}

type graphCVECandidate struct {
	finding         models.Finding
	service         string
	pkgName         string
	cves            []string
	socket          models.ListeningSocket
	hasSocket       bool
	exposed         bool
	version         string
	arch            string
	linkage         string
	containerScoped bool
	kev             bool
	epss            float64
}

type graphCVEMeta struct {
	severity models.Severity
	kev      bool
	epss     float64
}

type graphReachTarget struct {
	pkg     string
	version string
	arch    string
}

func (b *graphBuilder) reachabilityTargets(candidates []graphCVECandidate, service string) []graphReachTarget {
	seen := make(map[string]struct{})
	out := make([]graphReachTarget, 0, len(candidates))
	add := func(pkg, version, arch string) {
		key := strings.ToLower(strings.TrimSpace(pkg)) + "|" + version + "|" + strings.ToLower(strings.TrimSpace(arch))
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, graphReachTarget{pkg: pkg, version: version, arch: arch})
	}
	for _, candidate := range candidates {
		pkg := candidate.pkgName
		if pkg == "" {
			pkg = graphEvidenceString(candidate.finding.Evidence, "package")
		}
		if pkg == "" {
			pkg = service
		}
		version := strings.TrimSpace(candidate.version)
		if version == "" {
			version = graphEvidenceString(candidate.finding.Evidence, "version")
		}
		arch := strings.TrimSpace(candidate.arch)
		if arch == "" {
			arch = graphEvidenceString(candidate.finding.Evidence, "arch")
		}
		if arch == "" {
			arch = graphEvidenceString(candidate.finding.Evidence, "architecture")
		}
		if version == "" {
			continue
		}
		var installed []reachabilityPackage
		if b.reachIdx != nil {
			installed = b.reachIdx.packages[strings.ToLower(strings.TrimSpace(pkg))]
		}
		matched := false
		for _, p := range installed {
			if strings.TrimSpace(p.version) != strings.TrimSpace(version) {
				continue
			}
			matched = true
			a := arch
			if a == "" {
				a = p.arch
			}
			add(pkg, version, a)
		}
		if !matched {
			add(pkg, version, arch)
		}
	}
	return out
}

func (b *graphBuilder) buildInternetCVEPaths() []models.AttackPath {
	groups := make(map[string][]graphCVECandidate)
	serviceGroups := make(map[string]int)
	for _, finding := range b.open {
		if finding.RuleID != RuleCVEPackage && finding.Category != models.CategoryCVE && finding.RuleID != RuleToxicPublicService {
			continue
		}
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		service := strings.TrimSpace(finding.Service)
		if service == "" {
			service = graphEvidenceString(finding.Evidence, "package")
		}
		if service == "" {
			service = "unknown"
		}
		pkgName := graphEvidenceString(finding.Evidence, "package")
		if pkgName == "" {
			pkgName = service
		}
		cves := graphFindingCVEs(finding)
		if len(cves) == 0 {
			continue
		}
		for _, resolved := range b.resolvedSocketsForFinding(finding, service, pkgName) {
			scopeKey := "h"
			if resolved.containerScoped {
				scopeKey = graphContainerScopeKey(b.containerResolutionForSocket(resolved.socket))
				if strings.HasPrefix(scopeKey, "container:") {
					scopeKey = "c" + scopeKey[len("container:"):]
				}
			}
			linkageKey := "d"
			switch resolved.linkage {
			case ExposureLinkageDirect:
			case ExposureLinkageLoadedLibrary:
				linkageKey = "l"
			default:
				linkageKey = resolved.linkage
			}
			pkgKey := strings.ToLower(pkgName)
			serviceKey := strings.ToLower(service)
			if pkgKey == serviceKey {
				pkgKey = ""
			}
			key := serviceKey + "\x00" + pkgKey + "\x00" + resolved.version + "\x00" +
				strings.ToLower(resolved.arch) + "\x00" + normalizeProtocol(resolved.socket.Protocol) + "/" +
				strconv.Itoa(resolved.socket.Port) + "\x00" + resolved.socket.BindAddress + "\x00" +
				strconv.Itoa(resolved.socket.PID) + "\x00" + linkageKey + "\x00" + scopeKey + "\x00" +
				strings.ToLower(strings.TrimSpace(resolved.socket.Process))
			if _, ok := groups[key]; !ok {
				serviceGroups[serviceKey]++
			}
			groups[key] = append(groups[key], graphCVECandidate{
				finding:         finding,
				service:         service,
				pkgName:         pkgName,
				cves:            cves,
				socket:          resolved.socket,
				hasSocket:       true,
				exposed:         true,
				version:         resolved.version,
				arch:            resolved.arch,
				linkage:         resolved.linkage,
				containerScoped: resolved.containerScoped,
				kev:             b.kevFor(finding, cves),
				epss:            b.epssFor(finding, cves),
			})
		}
	}

	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	paths := make([]models.AttackPath, 0, len(keys))
	for _, key := range keys {
		candidates := groups[key]
		findings := make([]models.Finding, 0, len(candidates))
		cveSet := make(map[string]struct{})
		cveMeta := make(map[string]graphCVEMeta)
		kev := false
		epss := 0.0
		hasToxic := false
		containerScoped := false
		entry := candidates[0].socket
		for _, candidate := range candidates {
			containerScoped = containerScoped || candidate.containerScoped
			findings = append(findings, candidate.finding)
			for _, cve := range candidate.cves {
				cveSet[cve] = struct{}{}
				meta := cveMeta[cve]
				if meta.severity == "" || models.SeverityRank(candidate.finding.Severity) > models.SeverityRank(meta.severity) {
					meta.severity = candidate.finding.Severity
				}
				if len(candidate.cves) == 1 {
					if candidate.finding.KEV || evidenceBool(candidate.finding.Evidence, "kev") {
						meta.kev = true
					}
					if score := graphEvidenceNumber(candidate.finding.Evidence, "epss_score"); score > meta.epss {
						meta.epss = score
					}
				}
				cveMeta[cve] = meta
			}
			kev = kev || candidate.kev
			if candidate.epss > epss {
				epss = candidate.epss
			}
			if candidate.finding.RuleID == RuleToxicPublicService || candidate.finding.Category == models.CategoryToxicCombo {
				hasToxic = true
			}
		}
		severity := graphHighestSeverity(findings, nil)
		cves := make([]string, 0, len(cveSet))
		for cve := range cveSet {
			cves = append(cves, cve)
		}
		sort.Strings(cves)

		service := candidates[0].service
		pkgName := candidates[0].pkgName
		if pkgName == "" {
			pkgName = graphEvidenceString(candidates[0].finding.Evidence, "package")
		}
		if pkgName == "" {
			pkgName = service
		}
		dedupeKey := strings.ToLower(service)
		if serviceGroups[strings.ToLower(service)] > 1 {
			dedupeKey = key
		}
		ingestNow := time.Time{}
		if b.snapshot != nil {
			ingestNow = b.snapshot.CreatedAt
		}
		scope := classifyExposureScopeWithOptions(entry, b.host, b.facts, b.fwIdx, b.now, ingestNow, nil, true)
		var reachability models.ReachabilityDecision
		if containerScoped {
			reachability = unsupportedContainerReachability(b.snapshot, b.now)
		} else {
			var reachabilityPorts []int
			if entry.Port > 0 {
				reachabilityPorts = []int{entry.Port}
			}
			targets := b.reachabilityTargets(candidates, service)
			decisions := make([]models.ReachabilityDecision, 0, len(targets))
			for _, target := range targets {
				decisions = append(decisions, EvaluateReachability(ReachabilityRequest{
					Snapshot:       b.snapshot,
					PackageName:    target.pkg,
					PackageVersion: target.version,
					Architecture:   target.arch,
					Service:        service,
					Ports:          reachabilityPorts,
					RuntimeSignals: b.runtimeEvents,
					Now:            b.now,
					Index:          b.reachIdx,
				}))
			}
			if len(decisions) > 0 {
				reachability = aggregateReachabilityDecisions(decisions)
			} else {
				reachability = EvaluateReachability(ReachabilityRequest{
					Snapshot: b.snapshot,
					Service:  service,
					Now:      b.now,
					Index:    b.reachIdx,
				})
			}
		}
		parts := newGraphPathParts()
		internetID := parts.addNode(graphEntryNode(scope))
		portID := parts.addNode(graphPortNode(entry))
		parts.addEdge(internetID, portID, models.GraphEdgeExposes)
		hostID := parts.addNode(b.hostNode())

		linkage := candidates[0].linkage
		serviceName := service
		if linkage == ExposureLinkageLoadedLibrary {
			serviceName = observedListenerName(entry)
		}
		containerName := ""
		containerImage := ""
		if container, ok := b.containerForSocket(entry); ok && (strings.EqualFold(container.Name, service) || strings.EqualFold(entry.ContainerName, service)) {
			containerName = container.Name
			containerImage = container.Image
			metadata := map[string]any{}
			if container.Privileged {
				metadata["privileged"] = true
			}
			if container.DockerSock {
				metadata["docker_sock"] = true
			}
			if container.RunningAsRoot {
				metadata["running_as_root"] = true
			}
			containerID := parts.addNode(graphContainerNode(containerName, containerImage, metadata))
			parts.addEdge(portID, containerID, models.GraphEdgeBinds)
			parts.addEdge(containerID, hostID, models.GraphEdgeRuns)
		} else {
			serviceID := parts.addNode(graphServiceNode(serviceName))
			parts.addEdge(portID, serviceID, models.GraphEdgeBinds)
			parts.addEdge(serviceID, hostID, models.GraphEdgeRuns)
		}
		packageNode := graphPackageNode(pkgName)
		if reachability.State != "" {
			packageNode.Metadata["reachability"] = string(reachability.State)
		}
		packageID := parts.addNode(packageNode)
		parts.addEdge(hostID, packageID, models.GraphEdgeDependsOn)
		for _, cve := range cves {
			meta := cveMeta[cve]
			cveSeverity := meta.severity
			if cveSeverity == "" {
				cveSeverity = severity
			}
			cveKEV := meta.kev || (b.opts.IsKEV != nil && b.opts.IsKEV(cve))
			cveEPSS := meta.epss
			if b.opts.EPSSScore != nil {
				if score := b.opts.EPSSScore(cve); score > cveEPSS {
					cveEPSS = score
				}
			}
			cveNode := graphCVENode(cve, cveSeverity, cveKEV, cveEPSS)
			cveID := parts.addNode(cveNode)
			parts.addEdge(packageID, cveID, models.GraphEdgeVulnerableTo)
		}
		for _, finding := range findings {
			parts.addFinding(finding)
		}
		b.attachWeaknesses(parts, serviceName, hostID, containerScoped, entry, b.containerResolutionForSocket(entry))
		signals := b.signalsForService(serviceName)
		if len(signals) > 0 {
			parts.addRemediation(fmt.Sprintf("Investigate runtime activity on %s before patching.", serviceName))
			b.appendRuntimeSignals(parts, packageID, signals)
		}

		score := graphScore(graphScoreInput{
			Severity:        severity,
			InternetExposed: true,
			KEV:             kev,
			EPSS:            epss,
			Runtime:         len(signals) > 0,
			RootPrivileged:  b.rootPrivileged,
			MissingDefense:  b.defenseMissing,
		})
		pathSeverity := graphSeverity(score, false, kev, hasToxic && severity == models.SeverityCritical)
		prefix := graphExposurePrefix(scope)
		title := prefix + " " + serviceName + " is vulnerable to " + cappedJoin(cves, 3)
		if len(cves) > 1 {
			title = prefix + " " + serviceName + " has " + strconv.Itoa(len(cves)) + " known vulnerabilities"
		}
		if linkage == ExposureLinkageLoadedLibrary {
			title = prefix + " " + serviceName + " loads vulnerable " + pkgName + " (" + strconv.Itoa(len(cves)) + " known vulnerabilities)"
		}
		protocol := normalizeProtocol(entry.Protocol)
		port := strconv.Itoa(entry.Port)
		summary := b.hostname + " exposes " + serviceName + " on " + protocol + "/" + port + " (exposure scope: " + scope + ") and depends on package " + pkgName
		if scope == ExposureScopePublicHostIP {
			summary = b.hostname + " reaches " + serviceName + " on " + protocol + "/" + port + " and depends on package " + pkgName
		}
		if kev {
			summary += " (CISA KEV)"
		}
		if epss >= 0.10 {
			summary += fmt.Sprintf(" (EPSS %.2f)", epss)
		}
		path := b.finalizePath(
			models.AttackPathInternetCVE,
			dedupeKey,
			title,
			summary,
			"Remote code execution or data compromise on "+b.hostname,
			pathSeverity,
			score,
			parts,
		)
		path.Reachability = &reachability
		paths = append(paths, path)
	}
	return paths
}

func (b *graphBuilder) buildStaleLibraryPaths() []models.AttackPath {
	groups := make(map[string][]models.Finding)
	for _, finding := range b.open {
		if finding.RuleID != RuleServiceNeedsRestart {
			continue
		}
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		service := strings.TrimSpace(finding.Service)
		if service == "" {
			service = graphEvidenceString(finding.Evidence, "service")
		}
		if service == "" {
			service = "unknown"
		}
		groups[strings.ToLower(service)] = append(groups[strings.ToLower(service)], finding)
	}

	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	paths := make([]models.AttackPath, 0, len(keys))
	canLink, canExpose := staleLibrarySocketEvidence(b.snapshot, b.now, nil, b.portsFresh)
	for _, key := range keys {
		findings := groups[key]
		service := strings.TrimSpace(findings[0].Service)
		if service == "" {
			service = graphEvidenceString(findings[0].Evidence, "service")
		}
		var socket models.ListeningSocket
		listening, publicSocket := false, false
		libs := make([]string, 0)
		criticalLibs := make([]string, 0)
		pids := make([]int, 0)
		for _, finding := range findings {
			libs = append(libs, graphEvidenceStrings(finding.Evidence, "deleted_libs")...)
			criticalLibs = append(criticalLibs, graphEvidenceStrings(finding.Evidence, "security_critical_libs")...)
			pids = append(pids, graphEvidenceInts(finding.Evidence, "pids")...)
			if !canLink || finding.Port <= 0 {
				continue
			}
			for _, candidate := range b.facts.Ports {
				if candidate.Port != finding.Port || !staleFindingOwnsSocket(finding, candidate, b.facts.StaleLibraries) ||
					b.containerInventory().owned(candidate) {
					continue
				}
				if _, inContainer := b.containerNSPIDs[candidate.PID]; inContainer {
					continue
				}
				listening = true
				if canExpose && evidenceBool(finding.Evidence, "public_exposed") && b.fwIdx.status(candidate) == FirewallStatusExposed &&
					(!publicSocket || listeningSocketLess(candidate, socket)) {
					socket, publicSocket = candidate, true
				}
			}
		}
		sort.Strings(libs)
		sort.Strings(criticalLibs)
		sort.Ints(pids)

		severity := graphHighestSeverity(findings, nil)
		if !listening {
			severity = models.SeverityLow
		} else if !publicSocket && models.SeverityRank(severity) > models.SeverityRank(models.SeverityMedium) {
			severity = models.SeverityMedium
		}
		parts := newGraphPathParts()
		hostID := parts.addNode(b.hostNode())
		anchorID := ""

		scope := ""
		if publicSocket {
			ingestNow := time.Time{}
			if b.snapshot != nil {
				ingestNow = b.snapshot.CreatedAt
			}
			scope = classifyExposureScopeWithOptions(socket, b.host, b.facts, b.fwIdx, b.now, ingestNow, nil, true)
			internetID := parts.addNode(graphEntryNode(scope))
			portID := parts.addNode(graphPortNode(socket))
			parts.addEdge(internetID, portID, models.GraphEdgeExposes)
			serviceID := parts.addNode(graphServiceNode(service))
			parts.addEdge(portID, serviceID, models.GraphEdgeBinds)
			parts.addEdge(serviceID, hostID, models.GraphEdgeRuns)
			anchorID = serviceID
		} else {
			serviceID := parts.addNode(graphServiceNode(service))
			parts.addEdge(serviceID, hostID, models.GraphEdgeRuns)
			anchorID = serviceID
		}

		metadata := map[string]any{"service": service, "deleted_libs": libs, "security_critical_libs": criticalLibs}
		if len(pids) > 0 {
			metadata["pids"] = pids
		}
		misconfig := graphMisconfigNode(RuleServiceNeedsRestart, fmt.Sprintf("%s runs with deleted libraries", service), severity, metadata)
		misconfig.ID = fmt.Sprintf("misconfig:%s:%s", RuleServiceNeedsRestart, graphSlug(service))
		misconfigID := parts.addNode(misconfig)
		parts.addEdge(hostID, misconfigID, models.GraphEdgeWeakenedBy)
		for _, finding := range findings {
			parts.addFinding(finding)
		}

		signals := b.signalsForService(service)
		b.appendRuntimeSignals(parts, anchorID, signals)

		score := graphScore(graphScoreInput{
			Severity:        severity,
			InternetExposed: publicSocket,
			Runtime:         len(signals) > 0,
			RootPrivileged:  b.rootPrivileged,
			MissingDefense:  b.defenseMissing,
		})
		pathSeverity := graphSeverity(score, false, false, false)
		title := fmt.Sprintf("Service %s keeps deleted shared libraries loaded", service)
		summary := fmt.Sprintf("%s runs %s with %d deleted library mapping(s)", b.hostname, service, len(libs))
		if len(criticalLibs) > 0 {
			summary += ", including security-critical libraries"
		}
		if publicSocket {
			summary += fmt.Sprintf(" reachable on port %d (exposure scope: %s)", socket.Port, scope)
		}
		paths = append(paths, b.finalizePath(
			models.AttackPathStaleLibrary,
			key,
			title,
			summary,
			fmt.Sprintf("Stale code continues to run on %s until the service restarts", b.hostname),
			pathSeverity,
			score,
			parts,
		))
	}
	return paths
}

type graphVector struct {
	key       string
	dedupeKey string
	port      int
	protocol  string
	socket    models.ListeningSocket
	hasSocket bool
	service   string
	container string
	findings  []models.Finding
}

func graphSocketIdentityKey(socket models.ListeningSocket) string {
	owner := strings.ToLower(strings.TrimSpace(socket.ContainerName)) + "/" + strings.ToLower(strings.TrimSpace(socket.ContainerID))
	return fmt.Sprintf("%s/%d/%s/%d/%s/%s", normalizeProtocol(socket.Protocol), socket.Port,
		strings.ToLower(strings.TrimSpace(socket.BindAddress)), socket.PID, owner,
		strings.ToLower(strings.TrimSpace(socket.Process)))
}

func (b *graphBuilder) socketIdentityKey(socket models.ListeningSocket) string {
	owner := strings.ToLower(strings.TrimSpace(socket.ContainerName)) + "/" + strings.ToLower(strings.TrimSpace(socket.ContainerID))
	if res := b.containerResolutionForSocket(socket); res.state == containerMatchFound {
		owner = graphContainerScopeKey(res)
	}
	return fmt.Sprintf("%s/%d/%s/%d/%s/%s", normalizeProtocol(socket.Protocol), socket.Port,
		strings.ToLower(strings.TrimSpace(socket.BindAddress)), socket.PID, owner,
		strings.ToLower(strings.TrimSpace(socket.Process)))
}

func (b *graphBuilder) exposedSocketMatchingEvidence(finding models.Finding, port int, proto string) (models.ListeningSocket, bool) {
	for _, socket := range b.exposed {
		if port > 0 && socket.Port != port {
			continue
		}
		if proto != "" && normalizeProtocol(socket.Protocol) != proto {
			continue
		}
		if b.fwIdx.status(socket) != FirewallStatusExposed {
			continue
		}
		if !socketMatchesFindingEvidenceWithResolution(finding, socket, b.containerInventory(), b.containerResolutionForSocket(socket)) {
			continue
		}
		return socket, true
	}
	return models.ListeningSocket{}, false
}

func (b *graphBuilder) socketForVector(vector *graphVector) (models.ListeningSocket, bool) {
	for _, socket := range b.exposed {
		if vector.port > 0 && socket.Port != vector.port {
			continue
		}
		if vector.protocol != "" && normalizeProtocol(socket.Protocol) != vector.protocol {
			continue
		}
		if b.fwIdx.status(socket) != FirewallStatusExposed {
			continue
		}
		res := b.containerResolutionForSocket(socket)
		matched := true
		for _, finding := range vector.findings {
			if !socketMatchesFindingEvidenceWithResolution(finding, socket, b.containerInventory(), res) {
				matched = false
				break
			}
		}
		if matched {
			return socket, true
		}
	}
	return models.ListeningSocket{}, false
}

func (b *graphBuilder) exposedSocketForDockerFinding(finding models.Finding) (models.ListeningSocket, containerResolution, bool) {
	ev := finding.Evidence
	containerName := graphEvidenceString(ev, "container")
	if containerName == "" {
		containerName = strings.TrimSpace(finding.Service)
	}
	containerID := graphEvidenceString(ev, "container_id")
	res := b.containerInventory().resolveExplicit(containerID, containerName)
	if res.state != containerMatchFound {
		return models.ListeningSocket{}, res, false
	}
	if service := strings.TrimSpace(finding.Service); service != "" && !containerMatchesIdentityString(res.container, service) {
		return models.ListeningSocket{}, res, false
	}
	port := findingEffectivePort(finding)
	proto := ""
	if raw := graphEvidenceString(ev, "protocol"); raw != "" {
		proto = normalizeProtocol(raw)
	}
	for _, socket := range b.exposed {
		if port > 0 && socket.Port != port {
			continue
		}
		if proto != "" && normalizeProtocol(socket.Protocol) != proto {
			continue
		}
		if b.fwIdx.status(socket) != FirewallStatusExposed {
			continue
		}
		sres := b.containerResolutionForSocket(socket)
		if sres.state != containerMatchFound || !sameContainerIdentity(sres.container, res.container) {
			continue
		}
		if !socketMatchesFindingEvidenceWithResolution(finding, socket, b.containerInventory(), sres) {
			continue
		}
		return socket, res, true
	}
	return models.ListeningSocket{}, res, false
}

func (b *graphBuilder) collectMisconfigVectors() []*graphVector {
	vectors := make(map[string]*graphVector)
	get := func(key string) *graphVector {
		vector, ok := vectors[key]
		if !ok {
			vector = &graphVector{key: key}
			vectors[key] = vector
		}
		return vector
	}
	type resolvedSensitive struct {
		finding models.Finding
		socket  models.ListeningSocket
		port    int
		proto   string
		baseKey string
	}
	var sensitive []resolvedSensitive
	sensitiveSockets := make(map[string]map[string]struct{})
	for _, finding := range b.open {
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		if finding.RuleID == models.RuleExternalDecoyAlert && !evidenceBool(finding.Evidence, "corroborated") {
			continue
		}
		switch finding.RuleID {
		case RuleSSHRootLogin, RuleSSHPasswordAuth, RuleSSHEmptyPasswords, RuleToxicPublicSSH:
			vector := get("ssh")
			vector.service = "ssh"
			vector.findings = append(vector.findings, finding)
		case RuleFirewallInactive, RuleFirewallDefaultAllow:
			vector := get("firewall")
			vector.findings = append(vector.findings, finding)
		case RuleExposureSensitive:
			port := findingEffectivePort(finding)
			if port <= 0 {
				continue
			}
			proto := ""
			if raw := graphEvidenceString(finding.Evidence, "protocol"); raw != "" {
				proto = normalizeProtocol(raw)
			}
			socket, ok := b.exposedSocketMatchingEvidence(finding, port, proto)
			if !ok {
				continue
			}
			resolvedProto := normalizeProtocol(socket.Protocol)
			baseKey := "sensitive:" + resolvedProto + "/" + strconv.Itoa(socket.Port)
			if sensitiveSockets[baseKey] == nil {
				sensitiveSockets[baseKey] = map[string]struct{}{}
			}
			sensitiveSockets[baseKey][b.socketIdentityKey(socket)] = struct{}{}
			sensitive = append(sensitive, resolvedSensitive{finding: finding, socket: socket, port: socket.Port, proto: resolvedProto, baseKey: baseKey})
		case RuleDockerPrivileged, RuleDockerSockMount, RuleDockerRootUser, RuleDockerHostNamespace, RuleToxicPublicDocker:
			if !b.dockerFresh || evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
				continue
			}
			socket, res, ok := b.exposedSocketForDockerFinding(finding)
			if !ok {
				continue
			}
			container := strings.TrimSpace(res.container.Name)
			if container == "" {
				container = strings.TrimSpace(res.container.ID)
			}
			key := "docker:" + strings.ToLower(container) + "|" + strings.ToLower(strings.TrimSpace(res.container.ID)) +
				"|" + normalizeProtocol(socket.Protocol) + "/" + strconv.Itoa(socket.Port)
			vector := get(key)
			vector.container = container
			vector.service = container
			vector.socket = socket
			vector.hasSocket = true
			vector.port = socket.Port
			vector.protocol = normalizeProtocol(socket.Protocol)
			vector.findings = append(vector.findings, finding)
		case RuleTLSLegacyProtocol, RuleTLSWeakKey:
			target := graphEvidenceString(finding.Evidence, "target")
			if target == "" {
				target = strings.TrimSpace(finding.Service)
			}
			port := certTargetPort(target)
			if port <= 0 {
				continue
			}
			proto := normalizeProtocol(graphEvidenceString(finding.Evidence, "protocol"))
			socket, ok := b.exposedSocketMatchingEvidence(finding, port, proto)
			if !ok {
				continue
			}
			key := "tls:" + target + "|" + proto + "/" + strconv.Itoa(port)
			vector := get(key)
			vector.port = port
			vector.protocol = proto
			vector.service = target
			vector.socket = socket
			vector.hasSocket = true
			vector.findings = append(vector.findings, finding)
		case RuleComplianceFapolicydInactive:
			vector := get("fapolicyd")
			vector.findings = append(vector.findings, finding)
		}
	}
	for _, item := range sensitive {
		key := item.baseKey
		if len(sensitiveSockets[item.baseKey]) > 1 {
			key = item.baseKey + "/" + b.socketIdentityKey(item.socket)
		}
		vector := get(key)
		vector.port = item.port
		vector.protocol = item.proto
		vector.service = strings.TrimSpace(item.finding.Service)
		vector.socket = item.socket
		vector.hasSocket = true
		vector.findings = append(vector.findings, item.finding)
	}

	keys := make([]string, 0, len(vectors))
	for key := range vectors {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	tlsTargetVectors := make(map[string]int)
	sensitivePortVectors := make(map[int]int)
	dockerContainerVectors := make(map[string]int)
	for _, key := range keys {
		switch {
		case strings.HasPrefix(key, "tls:"):
			tlsTargetVectors[vectors[key].service]++
		case strings.HasPrefix(key, "sensitive:"):
			sensitivePortVectors[vectors[key].port]++
		case strings.HasPrefix(key, "docker:"):
			dockerContainerVectors[strings.ToLower(vectors[key].container)]++
		}
	}

	out := make([]*graphVector, 0, len(keys))
	for _, key := range keys {
		vector := vectors[key]
		switch {
		case key == "ssh":
			if !b.portsFresh {
				break
			}
			sshPort := b.facts.SSH.Port
			if sshPort == 0 {
				sshPort = 22
			}
			if socket, ok := findSSHSocket(b.exposed, sshPort, b.fwIdx); ok && b.fwIdx.status(socket) == FirewallStatusExposed {
				vector.port = socket.Port
				vector.socket = socket
				vector.hasSocket = true
			} else if socket, ok := b.entrySocketForPort(sshPort); ok && b.fwIdx.status(socket) == FirewallStatusExposed {
				vector.port = socket.Port
				vector.socket = socket
				vector.hasSocket = true
			}
		case key == "firewall" || key == "fapolicyd":
			if !b.portsFresh {
				break
			}
			if socket, ok := b.lowestExposedSocket(); ok {
				vector.port = socket.Port
				vector.socket = socket
				vector.hasSocket = true
			}
		case strings.HasPrefix(key, "sensitive:"), strings.HasPrefix(key, "tls:"):
			if !b.portsFresh {
				break
			}
			if !vector.hasSocket {
				if socket, ok := b.socketForVector(vector); ok && b.fwIdx.status(socket) == FirewallStatusExposed {
					vector.socket = socket
					vector.hasSocket = true
				}
			}
		}
		if !vector.hasSocket {
			continue
		}
		if vector.service == "" {
			vector.service = listenerIdentity(vector.socket, "unknown")
		}
		vector.dedupeKey = vector.key
		switch {
		case strings.HasPrefix(vector.key, "tls:") && tlsTargetVectors[vector.service] == 1:
			vector.dedupeKey = "tls:" + vector.service
		case strings.HasPrefix(vector.key, "sensitive:") && sensitivePortVectors[vector.port] == 1:
			vector.dedupeKey = "sensitive:" + strconv.Itoa(vector.port)
		case strings.HasPrefix(vector.key, "docker:") && dockerContainerVectors[strings.ToLower(vector.container)] == 1:
			vector.dedupeKey = "docker:" + strings.ToLower(vector.container)
		}
		out = append(out, vector)
	}
	return out
}

func graphSignalMatchesVector(signal graphSignal, vector *graphVector) bool {
	haystack := strings.ToLower(signal.RuleID + " " + signal.Title + " " + signal.Comm + " " + signal.Args)
	switch {
	case vector.key == "ssh":
		switch signal.RuleID {
		case RuleLogsSSHBruteforce, RuleRuntimeAgenticReconBurst, RuleRuntimeOffensiveTooling, RuleRuntimeAgenticExploitLoop, RuleRuntimeAgenticAttackChain:
			return true
		}
		return strings.Contains(haystack, "ssh")
	case strings.HasPrefix(vector.key, "docker:"):
		container := strings.ToLower(strings.TrimSpace(vector.container))
		if container != "" && (strings.EqualFold(signal.ContainerName, container) || strings.HasPrefix(strings.ToLower(signal.ContainerID), container)) {
			return true
		}
		switch signal.RuleID {
		case RuleRuntimeContainerEscape, RuleRuntimeMemfdExec, RuleRuntimeCredentialAccess:
			return true
		}
		return container != "" && strings.Contains(strings.ToLower(signal.ContainerName+" "+signal.Args), container)
	case strings.HasPrefix(vector.key, "sensitive:"):
		return vector.port > 0 && signal.DestPort == vector.port
	case strings.HasPrefix(vector.key, "tls:"):
		if vector.port > 0 && signal.DestPort == vector.port {
			return true
		}
		return vector.service != "" && strings.Contains(haystack, strings.ToLower(vector.service))
	case vector.key == "firewall":
		switch signal.RuleID {
		case RuleRuntimeSuspiciousOutbound, RuleRuntimeAgenticAttackChain, RuleRuntimeAgenticReconBurst:
			return true
		}
	case vector.key == "fapolicyd":
		switch signal.RuleID {
		case RuleRuntimeMemfdExec, RuleFIMLdSoPreloadPresent, RuleRuntimeOffensiveTooling:
			return true
		}
	}
	return false
}

func (b *graphBuilder) signalsForVector(vector *graphVector) []graphSignal {
	out := make([]graphSignal, 0)
	for _, signal := range b.signals {
		if graphSignalMatchesVector(signal, vector) {
			out = append(out, signal)
		}
	}
	return out
}

func (b *graphBuilder) buildMisconfigPaths() []models.AttackPath {
	vectors := b.collectMisconfigVectors()
	paths := make([]models.AttackPath, 0, len(vectors))
	for _, vector := range vectors {
		parts := newGraphPathParts()
		ingestNow := time.Time{}
		if b.snapshot != nil {
			ingestNow = b.snapshot.CreatedAt
		}
		scope := classifyExposureScopeWithOptions(vector.socket, b.host, b.facts, b.fwIdx, b.now, ingestNow, nil, true)
		internetID := parts.addNode(graphEntryNode(scope))
		portID := parts.addNode(graphPortNode(vector.socket))
		parts.addEdge(internetID, portID, models.GraphEdgeExposes)
		hostID := parts.addNode(b.hostNode())

		anchorID := ""
		if vector.container != "" {
			metadata := map[string]any{}
			if container, ok := b.containerForSocket(vector.socket); ok {
				if container.Image != "" {
					metadata["image"] = container.Image
				}
				if container.Privileged {
					metadata["privileged"] = true
				}
				if container.DockerSock {
					metadata["docker_sock"] = true
				}
				if container.RunningAsRoot {
					metadata["running_as_root"] = true
				}
			}
			containerID := parts.addNode(graphContainerNode(vector.container, "", metadata))
			parts.addEdge(portID, containerID, models.GraphEdgeBinds)
			parts.addEdge(containerID, hostID, models.GraphEdgeRuns)
		} else {
			serviceID := parts.addNode(graphServiceNode(vector.service))
			parts.addEdge(portID, serviceID, models.GraphEdgeBinds)
			parts.addEdge(serviceID, hostID, models.GraphEdgeRuns)
			anchorID = serviceID
		}

		seenRules := make(map[string]struct{})
		for _, finding := range vector.findings {
			parts.addFinding(finding)
			if _, ok := seenRules[finding.RuleID]; ok {
				continue
			}
			seenRules[finding.RuleID] = struct{}{}
			metadata := map[string]any{"service": vector.service}
			if vector.container != "" {
				metadata["container"] = vector.container
			}
			misconfigID := parts.addNode(graphMisconfigNode(finding.RuleID, finding.Title, finding.Severity, metadata))
			parts.addEdge(hostID, misconfigID, models.GraphEdgeWeakenedBy)
		}

		signals := b.signalsForVector(vector)
		kind := models.AttackPathExposedMisconfig
		if len(signals) > 0 {
			kind = models.AttackPathInternetRuntime
		}
		for _, signal := range signals {
			signalID := parts.addNode(b.signalNode(signal))
			relation := models.GraphEdgeTriggeredBy
			switch signal.RuleID {
			case RuleLogsSSHBruteforce, RuleRuntimeAgenticReconBurst, RuleRuntimeOffensiveTooling:
				relation = models.GraphEdgeProbedBy
			}
			parts.addEdge(anchorID, signalID, relation)
			if signal.FindingID != "" {
				if finding, ok := b.findingIDs[signal.FindingID]; ok {
					parts.addFinding(finding)
				}
			}
		}

		score := graphScore(graphScoreInput{
			Severity:        graphHighestSeverity(vector.findings, signals),
			InternetExposed: true,
			Runtime:         len(signals) > 0,
			RootPrivileged:  b.rootPrivileged,
			MissingDefense:  vector.key == "firewall" || vector.key == "fapolicyd" || b.defenseMissing,
		})
		criticalToxic := false
		for _, finding := range vector.findings {
			if finding.Category == models.CategoryToxicCombo || finding.RuleID == RuleToxicPublicSSH || finding.RuleID == RuleToxicPublicDocker {
				criticalToxic = true
			}
		}
		pathSeverity := graphSeverity(score, false, false, criticalToxic)

		title := ""
		prefix := graphExposurePrefix(scope)
		switch {
		case vector.key == "ssh":
			title = prefix + " SSH misconfiguration"
		case strings.HasPrefix(vector.key, "docker:"):
			title = fmt.Sprintf("%s risky container %s", prefix, vector.container)
		case strings.HasPrefix(vector.key, "sensitive:"):
			title = fmt.Sprintf("%s sensitive service %s", prefix, vector.service)
		case strings.HasPrefix(vector.key, "tls:"):
			title = fmt.Sprintf("%s TLS weakness on %s", prefix, vector.service)
		case vector.key == "firewall":
			title = prefix + " host with inactive firewall"
		case vector.key == "fapolicyd":
			title = prefix + " host without application allow-listing"
		default:
			title = prefix + " misconfiguration"
		}
		if len(signals) > 0 {
			title += " with active runtime activity"
		}
		summary := fmt.Sprintf("%s exposes %s/%d and weakens %s via %s", b.hostname, normalizeProtocol(vector.socket.Protocol), vector.socket.Port, vector.service, strings.Join(graphRuleLabels(vector.findings), ", "))
		if len(signals) > 0 {
			summary += fmt.Sprintf("; correlated with %s", strings.Join(graphSignalTitles(signals), ", "))
		}
		paths = append(paths, b.finalizePath(
			kind,
			vector.dedupeKey,
			title,
			summary,
			fmt.Sprintf("Remote entry through %s can reach the host %s", vector.service, b.hostname),
			pathSeverity,
			score,
			parts,
		))
	}
	return paths
}

func graphRuleLabels(findings []models.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, finding := range findings {
		label := finding.RuleID
		if label == "" {
			label = string(finding.Category)
		}
		out = append(out, label)
	}
	sort.Strings(out)
	return out
}

func graphSignalTitles(signals []graphSignal) []string {
	out := make([]string, 0, len(signals))
	for _, signal := range signals {
		out = append(out, signal.Title)
	}
	sort.Strings(out)
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}

func (b *graphBuilder) intrusionSignals() []graphSignal {
	out := make([]graphSignal, 0)
	for _, signal := range b.signals {
		if _, ok := graphIntrusionRules[signal.RuleID]; ok {
			out = append(out, signal)
		}
	}
	return out
}

func (b *graphBuilder) buildActiveIntrusionPaths() []models.AttackPath {
	signals := b.intrusionSignals()
	if len(signals) == 0 {
		return nil
	}
	parts := newGraphPathParts()
	hostID := parts.addNode(b.hostNode())
	if len(b.exposed) > 0 {
		mergedScope := ""
		for i, socket := range b.exposed {
			ingestNow := time.Time{}
			if b.snapshot != nil {
				ingestNow = b.snapshot.CreatedAt
			}
			scope := classifyExposureScopeWithOptions(socket, b.host, b.facts, b.fwIdx, b.now, ingestNow, nil, true)
			if i == 0 || exposureScopePrecedence(scope) > exposureScopePrecedence(mergedScope) {
				mergedScope = scope
			}
		}
		internetID := parts.addNode(graphEntryNode(mergedScope))
		for _, socket := range b.exposed {
			portID := parts.addNode(graphPortNode(socket))
			parts.addEdge(internetID, portID, models.GraphEdgeExposes)
			service := listenerIdentity(socket, "unknown")
			serviceID := parts.addNode(graphServiceNode(service))
			parts.addEdge(portID, serviceID, models.GraphEdgeBinds)
			parts.addEdge(serviceID, hostID, models.GraphEdgeRuns)
		}
	}

	verifiedOpen := make([]models.Finding, 0, len(b.open))
	for _, finding := range b.open {
		if evidenceBool(finding.Evidence, "evidence_unverified") || evidenceBool(finding.Evidence, "evidence_carried_forward") {
			continue
		}
		if finding.RuleID == models.RuleExternalDecoyAlert && !evidenceBool(finding.Evidence, "corroborated") {
			continue
		}
		verifiedOpen = append(verifiedOpen, finding)
		if finding.Severity != models.SeverityCritical {
			continue
		}
		if finding.Category == models.CategoryRuntime || finding.Category == models.CategoryLogs || finding.Category == models.CategoryFIM {
			continue
		}
		if finding.Category == models.CategoryCVE || finding.RuleID == RuleCVEPackage || finding.RuleID == RuleToxicPublicService {
			continue
		}
		if _, ok := graphIntrusionRules[finding.RuleID]; ok {
			continue
		}
		parts.addFinding(finding)
		misconfigID := parts.addNode(graphMisconfigNode(finding.RuleID, finding.Title, finding.Severity, map[string]any{"service": finding.Service}))
		parts.addEdge(hostID, misconfigID, models.GraphEdgeWeakenedBy)
	}

	for _, signal := range signals {
		signalID := parts.addNode(b.signalNode(signal))
		parts.addEdge(hostID, signalID, models.GraphEdgeTriggeredBy)
		if signal.FindingID != "" {
			if finding, ok := b.findingIDs[signal.FindingID]; ok {
				parts.addFinding(finding)
			}
		}
	}

	severity := graphHighestSeverity(verifiedOpen, signals)
	if models.SeverityRank(severity) < models.SeverityRank(models.SeverityCritical) {
		severity = models.SeverityCritical
	}
	score := graphScore(graphScoreInput{
		Severity:        severity,
		InternetExposed: b.internetExposed(),
		Runtime:         true,
		RootPrivileged:  b.rootPrivileged,
		MissingDefense:  b.defenseMissing,
	})
	pathSeverity := graphSeverity(score, true, false, false)
	title := fmt.Sprintf("Active intrusion activity detected on %s", b.hostname)
	summary := fmt.Sprintf("%s shows %d high-confidence intrusion signal(s): %s", b.hostname, len(signals), cappedJoin(graphSignalTitles(signals), 3))
	return []models.AttackPath{b.finalizePath(
		models.AttackPathActiveIntrusion,
		"intrusion",
		title,
		summary,
		fmt.Sprintf("Active adversary presence on %s with host-level impact", b.hostname),
		pathSeverity,
		score,
		parts,
	)}
}

func (b *graphBuilder) buildPaths() []models.AttackPath {
	paths := make([]models.AttackPath, 0)
	paths = append(paths, b.buildInternetCVEPaths()...)
	paths = append(paths, b.buildStaleLibraryPaths()...)
	paths = append(paths, b.buildMisconfigPaths()...)
	paths = append(paths, b.buildActiveIntrusionPaths()...)
	paths = append(paths, b.buildK8sOCIPaths()...)
	sortGraphAttackPaths(paths)
	return paths
}

func sortGraphAttackPaths(paths []models.AttackPath) {
	sort.SliceStable(paths, func(i, j int) bool {
		left := models.SeverityRank(paths[i].Severity)
		right := models.SeverityRank(paths[j].Severity)
		if left != right {
			return left > right
		}
		if paths[i].PriorityScore != paths[j].PriorityScore {
			return paths[i].PriorityScore > paths[j].PriorityScore
		}
		if paths[i].Score != paths[j].Score {
			return paths[i].Score > paths[j].Score
		}
		if paths[i].Hostname != paths[j].Hostname {
			return paths[i].Hostname < paths[j].Hostname
		}
		if paths[i].Kind != paths[j].Kind {
			return paths[i].Kind < paths[j].Kind
		}
		return paths[i].ID < paths[j].ID
	})
}

func BuildHostRiskExplanation(input GraphHostInput, opts GraphOptions) models.HostRiskExplanation {
	b := newGraphBuilder(input, opts)
	paths := b.buildPaths()
	if paths == nil {
		paths = []models.AttackPath{}
	}
	explanation := models.HostRiskExplanation{
		HostID:         b.hostID,
		Hostname:       b.hostname,
		PostureScore:   ComputePostureScoreForSnapshot(b.open, b.snapshot),
		RiskLevel:      models.SeverityInfo,
		AttackPaths:    paths,
		Nodes:          []models.GraphNode{},
		Edges:          []models.GraphEdge{},
		TopRemediation: []string{},
	}
	merged := newGraphPathParts()
	for _, path := range paths {
		if models.SeverityRank(path.Severity) > models.SeverityRank(explanation.RiskLevel) {
			explanation.RiskLevel = path.Severity
		}
		for _, node := range path.Nodes {
			merged.addNode(node)
		}
		for _, edge := range path.Edges {
			merged.addEdge(edge.From, edge.To, edge.Relation)
		}
		for _, text := range path.Remediation {
			merged.addRemediation(text)
		}
	}
	hostNode := b.hostNode()
	hostNode.Severity = explanation.RiskLevel
	merged.addNode(hostNode)

	explanation.Nodes = graphSortedNodes(merged)
	explanation.Edges = graphSortedEdges(merged)
	explanation.TopRemediation = graphSortedRemediation(merged, 8)
	if len(paths) == 0 {
		explanation.Summary = fmt.Sprintf("No cross-layer attack paths detected for %s.", b.hostname)
	} else {
		explanation.Summary = fmt.Sprintf("%d attack path(s) detected on %s; highest risk is %s via %s.", len(paths), b.hostname, explanation.RiskLevel, paths[0].Title)
	}
	return explanation
}

func graphSortedNodes(parts *graphPathParts) []models.GraphNode {
	out := make([]models.GraphNode, 0, len(parts.nodes))
	for _, node := range parts.nodes {
		out = append(out, node)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func graphSortedEdges(parts *graphPathParts) []models.GraphEdge {
	out := make([]models.GraphEdge, 0, len(parts.edges))
	for _, edge := range parts.edges {
		out = append(out, edge)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		if out[i].To != out[j].To {
			return out[i].To < out[j].To
		}
		return out[i].Relation < out[j].Relation
	})
	return out
}

func graphSortedRemediation(parts *graphPathParts, limit int) []string {
	out := make([]string, 0, len(parts.remediation))
	for text := range parts.remediation {
		out = append(out, text)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func graphHostMatches(input GraphHostInput, hostID string) bool {
	if strings.TrimSpace(hostID) == "" {
		return true
	}
	if input.Host.ID == hostID {
		return true
	}
	hostname := strings.TrimSpace(input.Host.Hostname)
	if hostname == "" && input.Snapshot != nil {
		hostname = strings.TrimSpace(input.Snapshot.Facts.Host.Hostname)
	}
	return strings.EqualFold(hostname, hostID)
}

func BuildAttackPaths(workspaceID string, inputs []GraphHostInput, filter AttackPathFilter, opts GraphOptions) models.AttackPathsResponse {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	response := models.AttackPathsResponse{
		WorkspaceID: workspaceID,
		GeneratedAt: now.UTC(),
		Paths:       []models.AttackPath{},
	}
	type sortablePath struct {
		path      models.AttackPath
		critDelta int
	}
	wrapped := make([]sortablePath, 0)
	for _, input := range inputs {
		if !graphHostMatches(input, filter.HostID) {
			continue
		}
		if !models.MatchHostTags(input.Host.Tags, filter.Tags) {
			continue
		}
		response.TotalHosts++
		critDelta := ResolveAssetCriticality(input.Host).Delta
		for _, path := range newGraphBuilder(input, opts).buildPaths() {
			if filter.Severity != "" && path.Severity != filter.Severity {
				continue
			}
			wrapped = append(wrapped, sortablePath{path: path, critDelta: critDelta})
		}
	}
	sort.SliceStable(wrapped, func(i, j int) bool {
		left := models.SeverityRank(wrapped[i].path.Severity)
		right := models.SeverityRank(wrapped[j].path.Severity)
		if left != right {
			return left > right
		}
		if wrapped[i].path.PriorityScore != wrapped[j].path.PriorityScore {
			return wrapped[i].path.PriorityScore > wrapped[j].path.PriorityScore
		}
		if wrapped[i].path.Score != wrapped[j].path.Score {
			return wrapped[i].path.Score > wrapped[j].path.Score
		}
		if wrapped[i].critDelta != wrapped[j].critDelta {
			return wrapped[i].critDelta > wrapped[j].critDelta
		}
		if wrapped[i].path.Hostname != wrapped[j].path.Hostname {
			return wrapped[i].path.Hostname < wrapped[j].path.Hostname
		}
		if wrapped[i].path.Kind != wrapped[j].path.Kind {
			return wrapped[i].path.Kind < wrapped[j].path.Kind
		}
		return wrapped[i].path.ID < wrapped[j].path.ID
	})
	paths := make([]models.AttackPath, len(wrapped))
	for i, item := range wrapped {
		paths[i] = item.path
	}

	affected := make(map[string]struct{})
	for _, path := range paths {
		response.TotalPaths++
		switch path.Severity {
		case models.SeverityCritical:
			response.CriticalPaths++
		case models.SeverityHigh:
			response.HighPaths++
		}
		affected[path.HostID] = struct{}{}
	}
	response.AffectedHosts = len(affected)
	// Totals are computed on the filtered scope before Limit is applied.
	if filter.Limit > 0 && len(paths) > filter.Limit {
		paths = paths[:filter.Limit]
	}
	response.Paths = paths
	return response
}
