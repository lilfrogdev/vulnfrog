package auth

import (
	"fmt"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// HostDetailProjection captures which host detail capabilities a principal may read.
type HostDetailProjection struct {
	CanReadHost          bool
	CanReadFindings      bool
	CanReadAttackSurface bool
	CanReadDrift         bool
	CanReadSnapshot      bool
	CanReadCompliance    bool
	CanReadFIM           bool
	CanReadRuntime       bool
	CanReadLogs          bool
}

func HostDetailProjectionFor(p *Principal) HostDetailProjection {
	if p == nil {
		return HostDetailProjection{}
	}
	canReadHost := p.HasPermission(models.PermHostsRead)
	canReadFindings := p.HasPermission(models.PermFindingsRead)
	return HostDetailProjection{
		CanReadHost:          canReadHost,
		CanReadFindings:      canReadFindings,
		CanReadAttackSurface: canReadFindings,
		CanReadDrift:         canReadFindings,
		CanReadSnapshot:      canReadHost && canReadFindings,
		CanReadCompliance:    p.HasPermission(models.PermComplianceRead),
		CanReadFIM:           p.HasPermission(models.PermFIMRead),
		CanReadRuntime:       p.HasPermission(models.PermRuntimeRead),
		CanReadLogs:          p.HasPermission(models.PermLogsRead),
	}
}

// ProjectSnapshot returns a copy with fields outside the projection scrubbed.
func ProjectSnapshot(snap *models.Snapshot, proj HostDetailProjection) *models.Snapshot {
	if snap == nil || !proj.CanReadSnapshot {
		return nil
	}
	cp := cloneSnapshot(snap)
	if !proj.CanReadCompliance {
		cp.Facts.Compliance = nil
	}
	if !proj.CanReadFIM {
		cp.Facts.FIM = nil
	}
	if !proj.CanReadRuntime {
		stripRuntimeFacts(&cp.Facts)
	}
	return cp
}

// ScrubRuntimeSnapshot returns a copy with runtime-only facts removed unless allowed.
func ScrubRuntimeSnapshot(snap *models.Snapshot, canReadRuntime bool) *models.Snapshot {
	if snap == nil {
		return nil
	}
	cp := cloneSnapshot(snap)
	if !canReadRuntime {
		stripRuntimeFacts(&cp.Facts)
	}
	return cp
}

// ProjectSnapshotForAnalysis returns a copy with hidden compliance, FIM, and runtime facts removed for graph and triage scoring.
func ProjectSnapshotForAnalysis(snap *models.Snapshot, proj HostDetailProjection) *models.Snapshot {
	if snap == nil {
		return nil
	}
	cp := cloneSnapshot(snap)
	if !proj.CanReadRuntime {
		stripRuntimeFacts(&cp.Facts)
	}
	if !proj.CanReadCompliance {
		cp.Facts.Compliance = nil
	}
	if !proj.CanReadFIM {
		cp.Facts.FIM = nil
	}
	return cp
}

// ProjectSnapshotForCBOM returns a minimally projected snapshot for CBOM export.
func ProjectSnapshotForCBOM(snap *models.Snapshot, p *Principal) *models.Snapshot {
	if snap == nil || p == nil || !p.HasPermission(models.PermComplianceExport) || !p.HasPermission(models.PermHostsRead) {
		return nil
	}
	proj := HostDetailProjection{
		CanReadHost:       true,
		CanReadSnapshot:   true,
		CanReadCompliance: p.HasPermission(models.PermComplianceRead),
		CanReadRuntime:    p.HasPermission(models.PermRuntimeRead),
	}
	return ProjectSnapshot(snap, proj)
}

// ProjectSnapshotForCrypto returns a projected snapshot for crypto graph and planning endpoints.
func ProjectSnapshotForCrypto(snap *models.Snapshot, p *Principal) *models.Snapshot {
	if snap == nil || p == nil || !p.HasPermission(models.PermComplianceRead) || !p.HasPermission(models.PermHostsRead) {
		return nil
	}
	cp := cloneSnapshot(snap)
	if !p.HasPermission(models.PermRuntimeRead) {
		stripRuntimeFacts(&cp.Facts)
	}
	if !p.HasPermission(models.PermFIMRead) {
		cp.Facts.FIM = nil
	}
	return cp
}

func stripRuntimeFacts(facts *models.SnapshotFacts) {
	facts.RuntimeSensor = nil
	facts.LoadedLibraries = nil
	if facts.CryptoAssets != nil {
		facts.CryptoAssets.LoadedLibs = nil
		facts.CryptoAssets.LoadedLibsTruncated = false
		if len(facts.CryptoAssets.TrustAnchors) == 0 && facts.CryptoAssets.TrustAnchorTotal == 0 && !facts.CryptoAssets.TrustAnchorsTruncated {
			facts.CryptoAssets = nil
		}
	}
	if facts.CollectorReports != nil {
		reports := make(map[string]models.CollectorReport, len(facts.CollectorReports))
		for key, value := range facts.CollectorReports {
			if strings.EqualFold(key, "loaded_libraries") {
				continue
			}
			if strings.EqualFold(key, "crypto_assets") {
				if facts.CryptoAssets == nil {
					continue
				}
				value.Error = ""
			}
			reports[key] = value
		}
		facts.CollectorReports = reports
	}
	if len(facts.Collectors) > 0 {
		collectors := make([]models.CollectorStatus, 0, len(facts.Collectors))
		for _, collector := range facts.Collectors {
			if strings.EqualFold(collector.Name, "loaded_libraries") {
				continue
			}
			if strings.EqualFold(collector.Name, "crypto_assets") {
				if facts.CryptoAssets == nil {
					continue
				}
				collector.Error = ""
			}
			collectors = append(collectors, collector)
		}
		facts.Collectors = collectors
	}
}

func cloneCryptoAssets(src *models.CryptoAssetEvidence) *models.CryptoAssetEvidence {
	if src == nil {
		return nil
	}
	cp := *src
	if src.LoadedLibs != nil {
		cp.LoadedLibs = make([]models.LoadedCryptoLibrary, len(src.LoadedLibs))
		for i, lib := range src.LoadedLibs {
			cp.LoadedLibs[i] = lib
			if lib.SamplePIDs != nil {
				cp.LoadedLibs[i].SamplePIDs = make([]int, len(lib.SamplePIDs))
				copy(cp.LoadedLibs[i].SamplePIDs, lib.SamplePIDs)
			}
			if lib.SampleComms != nil {
				cp.LoadedLibs[i].SampleComms = make([]string, len(lib.SampleComms))
				copy(cp.LoadedLibs[i].SampleComms, lib.SampleComms)
			}
		}
	}
	if src.TrustAnchors != nil {
		cp.TrustAnchors = make([]models.CATrustAnchor, len(src.TrustAnchors))
		copy(cp.TrustAnchors, src.TrustAnchors)
	}
	return &cp
}

func cloneSlice[T any](src []T) []T {
	if src == nil {
		return nil
	}
	dst := make([]T, len(src))
	copy(dst, src)
	return dst
}

func clonePtr[T any](src *T) *T {
	if src == nil {
		return nil
	}
	cp := *src
	return &cp
}

func cloneSnapshot(snap *models.Snapshot) *models.Snapshot {
	cp := *snap
	cp.Facts = cloneSnapshotFacts(snap.Facts)
	if snap.Tags != nil {
		cp.Tags = make(map[string]string, len(snap.Tags))
		for key, value := range snap.Tags {
			cp.Tags[key] = value
		}
	}
	return &cp
}

func cloneSnapshotFacts(facts models.SnapshotFacts) models.SnapshotFacts {
	cp := facts
	cp.Host.IPs = cloneSlice(facts.Host.IPs)
	cp.Ports = cloneSlice(facts.Ports)
	cp.Firewall.Rules = cloneSlice(facts.Firewall.Rules)
	cp.SSH.AllowUsers = cloneSlice(facts.SSH.AllowUsers)
	cp.SSH.ConfigFiles = cloneSlice(facts.SSH.ConfigFiles)
	cp.SSH.UnreadableIncludes = cloneSlice(facts.SSH.UnreadableIncludes)
	cp.SSH.ExplicitDirectives = cloneSlice(facts.SSH.ExplicitDirectives)
	if facts.Docker.Containers != nil {
		cp.Docker.Containers = make([]models.DockerContainer, len(facts.Docker.Containers))
		for i, container := range facts.Docker.Containers {
			cp.Docker.Containers[i] = container
			cp.Docker.Containers[i].Mounts = cloneSlice(container.Mounts)
			cp.Docker.Containers[i].Ports = cloneSlice(container.Ports)
		}
	}
	cp.Packages = cloneSlice(facts.Packages)
	if facts.TLSCerts != nil {
		cp.TLSCerts = make([]models.TLSCertInfo, len(facts.TLSCerts))
		for i, cert := range facts.TLSCerts {
			cp.TLSCerts[i] = cert
			cp.TLSCerts[i].SANs = cloneSlice(cert.SANs)
			cp.TLSCerts[i].TrustVerified = clonePtr(cert.TrustVerified)
		}
	}
	cp.Processes = cloneSlice(facts.Processes)
	cp.Services = cloneSlice(facts.Services)
	cp.ContainerPackages = cloneSlice(facts.ContainerPackages)
	if facts.StaleLibraries != nil {
		cp.StaleLibraries = make([]models.StaleLibraryProcess, len(facts.StaleLibraries))
		for i, stale := range facts.StaleLibraries {
			cp.StaleLibraries[i] = stale
			cp.StaleLibraries[i].ListeningPorts = cloneSlice(stale.ListeningPorts)
			cp.StaleLibraries[i].DeletedLibs = cloneSlice(stale.DeletedLibs)
		}
	}
	cp.LoadedLibraries = cloneSlice(facts.LoadedLibraries)
	cp.CryptoAssets = cloneCryptoAssets(facts.CryptoAssets)
	if facts.Compliance != nil {
		compliance := *facts.Compliance
		compliance.WeakSSHCrypto = cloneSlice(facts.Compliance.WeakSSHCrypto)
		compliance.ExtraUID0Accounts = cloneSlice(facts.Compliance.ExtraUID0Accounts)
		compliance.SSHKexAlgorithms = cloneSlice(facts.Compliance.SSHKexAlgorithms)
		compliance.Sysctls.ASLR = clonePtr(facts.Compliance.Sysctls.ASLR)
		compliance.Sysctls.IPForward = clonePtr(facts.Compliance.Sysctls.IPForward)
		compliance.Sysctls.RPFilter = clonePtr(facts.Compliance.Sysctls.RPFilter)
		compliance.Sysctls.AcceptRedirects = clonePtr(facts.Compliance.Sysctls.AcceptRedirects)
		compliance.Sysctls.TCPSyncookies = clonePtr(facts.Compliance.Sysctls.TCPSyncookies)
		compliance.Sysctls.SUIDDumpable = clonePtr(facts.Compliance.Sysctls.SUIDDumpable)
		compliance.Sysctls.DmesgRestrict = clonePtr(facts.Compliance.Sysctls.DmesgRestrict)
		cp.Compliance = &compliance
	}
	cp.FIM = cloneSlice(facts.FIM)
	if facts.RuntimeSensor != nil {
		status := *facts.RuntimeSensor
		status.ProbesAttached = cloneSlice(facts.RuntimeSensor.ProbesAttached)
		cp.RuntimeSensor = &status
	}
	cp.Collectors = cloneSlice(facts.Collectors)
	if facts.CollectorReports != nil {
		cp.CollectorReports = make(map[string]models.CollectorReport, len(facts.CollectorReports))
		for key, value := range facts.CollectorReports {
			value.PortsCompleteFamilies = clonePtr(value.PortsCompleteFamilies)
			cp.CollectorReports[key] = value
		}
	}
	return cp
}

func FilterFindings(findings []models.Finding, proj HostDetailProjection) []models.Finding {
	if !proj.CanReadFindings {
		return nil
	}
	out := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if !FindingCategoryVisible(finding.Category, proj) {
			continue
		}
		if finding.Reachability != nil {
			finding.Reachability = ProjectReachability(finding.Reachability, proj)
		}
		out = append(out, finding)
	}
	return out
}

// ProjectReachability redacts runtime-only reachability fields unless the caller may read runtime.
func ProjectReachability(decision *models.ReachabilityDecision, proj HostDetailProjection) *models.ReachabilityDecision {
	if decision == nil {
		return nil
	}
	if proj.CanReadRuntime {
		return decision
	}
	return redactReachability(decision)
}

// ProjectTriageResponse returns a copy with runtime reachability redacted.
func ProjectTriageResponse(resp *models.TriageResponse, proj HostDetailProjection) *models.TriageResponse {
	if resp == nil || !proj.CanReadFindings {
		return nil
	}
	cp := *resp
	cp.Hosts = make([]models.TriageHostResult, len(resp.Hosts))
	copy(cp.Hosts, resp.Hosts)
	for i := range cp.Hosts {
		cp.Hosts[i].Reachability = ProjectReachability(resp.Hosts[i].Reachability, proj)
	}
	return &cp
}

// ProjectAttackPathsResponse returns a copy with runtime reachability redacted.
func ProjectAttackPathsResponse(resp *models.AttackPathsResponse, proj HostDetailProjection) *models.AttackPathsResponse {
	if resp == nil || !proj.CanReadFindings {
		return nil
	}
	cp := *resp
	cp.Paths = make([]models.AttackPath, 0, len(resp.Paths))
	for _, path := range resp.Paths {
		projected, keep := projectAttackPath(path, proj)
		if !keep {
			continue
		}
		cp.Paths = append(cp.Paths, projected)
	}
	if !proj.CanReadRuntime {
		cp.TotalPaths = len(cp.Paths)
		cp.CriticalPaths = 0
		cp.HighPaths = 0
		affected := make(map[string]struct{})
		for _, path := range cp.Paths {
			switch path.Severity {
			case models.SeverityCritical:
				cp.CriticalPaths++
			case models.SeverityHigh:
				cp.HighPaths++
			}
			affected[path.HostID] = struct{}{}
		}
		cp.AffectedHosts = len(affected)
	}
	return &cp
}

// ProjectHostRiskExplanation returns a copy with runtime reachability redacted.
func ProjectHostRiskExplanation(resp *models.HostRiskExplanation, proj HostDetailProjection) *models.HostRiskExplanation {
	if resp == nil || !proj.CanReadFindings {
		return nil
	}
	cp := *resp
	cp.AttackPaths = make([]models.AttackPath, 0, len(resp.AttackPaths))
	for _, path := range resp.AttackPaths {
		projected, keep := projectAttackPath(path, proj)
		if !keep {
			continue
		}
		cp.AttackPaths = append(cp.AttackPaths, projected)
	}
	if !proj.CanReadRuntime {
		cp.Nodes, cp.Edges = rebuildProjectedHostGraph(resp.Nodes, cp.AttackPaths)
		cp.RiskLevel = models.SeverityInfo
		remediations := make(map[string]struct{})
		for _, path := range cp.AttackPaths {
			if models.SeverityRank(path.Severity) > models.SeverityRank(cp.RiskLevel) {
				cp.RiskLevel = path.Severity
			}
			for _, text := range path.Remediation {
				if trimmed := strings.TrimSpace(text); trimmed != "" {
					remediations[trimmed] = struct{}{}
				}
			}
		}
		for i := range cp.Nodes {
			if cp.Nodes[i].Kind == models.GraphNodeHost {
				cp.Nodes[i].Severity = cp.RiskLevel
			}
		}
		cp.TopRemediation = make([]string, 0, len(remediations))
		for text := range remediations {
			cp.TopRemediation = append(cp.TopRemediation, text)
		}
		sort.Strings(cp.TopRemediation)
		if len(cp.TopRemediation) > 8 {
			cp.TopRemediation = cp.TopRemediation[:8]
		}
		if len(cp.AttackPaths) == 0 {
			cp.Summary = fmt.Sprintf("No cross-layer attack paths detected for %s.", cp.Hostname)
		} else {
			cp.Summary = fmt.Sprintf("%d attack path(s) detected on %s; highest risk is %s via %s.", len(cp.AttackPaths), cp.Hostname, cp.RiskLevel, cp.AttackPaths[0].Title)
		}
	}
	return &cp
}

var runtimeMetadataKeys = map[string]struct{}{
	"runtime_signals": {},
	"comm":            {},
	"args":            {},
	"pid":             {},
	"pids":            {},
	"dest_ip":         {},
	"dest_port":       {},
	"mitre_technique": {},
}

func rebuildProjectedHostGraph(origNodes []models.GraphNode, paths []models.AttackPath) ([]models.GraphNode, []models.GraphEdge) {
	nodeMap := make(map[string]models.GraphNode)
	var nodes []models.GraphNode
	addNode := func(n models.GraphNode) {
		if _, exists := nodeMap[n.ID]; exists {
			return
		}
		nodeMap[n.ID] = n
		nodes = append(nodes, n)
	}
	for _, n := range origNodes {
		if n.Kind == models.GraphNodeHost {
			sanitized, _ := redactGraphRuntime([]models.GraphNode{n}, nil)
			for _, sn := range sanitized {
				addNode(sn)
			}
		}
	}
	edgeSeen := make(map[string]struct{})
	var edges []models.GraphEdge
	for _, path := range paths {
		for _, n := range path.Nodes {
			addNode(n)
		}
		for _, e := range path.Edges {
			if _, ok := nodeMap[e.From]; !ok {
				continue
			}
			if _, ok := nodeMap[e.To]; !ok {
				continue
			}
			key := e.From + "\x00" + e.Relation + "\x00" + e.To
			if _, exists := edgeSeen[key]; exists {
				continue
			}
			edgeSeen[key] = struct{}{}
			edges = append(edges, e)
		}
	}
	if nodes == nil {
		nodes = []models.GraphNode{}
	}
	if edges == nil {
		edges = []models.GraphEdge{}
	}
	return nodes, edges
}

func attackPathUsesRuntime(path models.AttackPath) bool {
	if path.Kind == models.AttackPathInternetRuntime || path.Kind == models.AttackPathActiveIntrusion {
		return true
	}
	for _, node := range path.Nodes {
		if node.Kind == models.GraphNodeRuntimeSignal {
			return true
		}
	}
	for _, edge := range path.Edges {
		if edge.Relation == models.GraphEdgeTriggeredBy {
			return true
		}
	}
	return false
}

func projectAttackPath(path models.AttackPath, proj HostDetailProjection) (models.AttackPath, bool) {
	if !proj.CanReadRuntime {
		if attackPathUsesRuntime(path) {
			return models.AttackPath{}, false
		}
		path.Nodes, path.Edges = redactGraphRuntime(path.Nodes, path.Edges)
	}
	path.Reachability = ProjectReachability(path.Reachability, proj)
	return path, true
}

func redactGraphRuntime(nodes []models.GraphNode, edges []models.GraphEdge) ([]models.GraphNode, []models.GraphEdge) {
	removed := make(map[string]struct{})
	if nodes != nil {
		outNodes := make([]models.GraphNode, 0, len(nodes))
		for _, node := range nodes {
			if node.Kind == models.GraphNodeRuntimeSignal {
				removed[node.ID] = struct{}{}
				continue
			}
			cp := node
			if node.Metadata != nil {
				metadata := make(map[string]any, len(node.Metadata))
				for key, value := range node.Metadata {
					if _, scrub := runtimeMetadataKeys[strings.ToLower(key)]; scrub {
						continue
					}
					metadata[key] = value
				}
				cp.Metadata = metadata
			}
			outNodes = append(outNodes, cp)
		}
		nodes = outNodes
	}
	if edges != nil {
		outEdges := make([]models.GraphEdge, 0, len(edges))
		for _, edge := range edges {
			if edge.Relation == models.GraphEdgeTriggeredBy {
				continue
			}
			if _, ok := removed[edge.From]; ok {
				continue
			}
			if _, ok := removed[edge.To]; ok {
				continue
			}
			outEdges = append(outEdges, edge)
		}
		edges = outEdges
	}
	return nodes, edges
}

func redactReachability(source *models.ReachabilityDecision) *models.ReachabilityDecision {
	if source == nil {
		return nil
	}
	cp := *source
	cp.EvidenceHashes = nil
	reasons := make([]string, 0, len(source.Reasons))
	stage := source.HighestStage
	for _, reason := range source.Reasons {
		if strings.Contains(strings.ToLower(reason), "runtime") {
			continue
		}
		reasons = append(reasons, reason)
	}
	if stage == models.ReachabilityStageRuntimeSignal {
		stage = models.ReachabilityStageLoaded
		for _, reason := range reasons {
			text := strings.ToLower(reason)
			switch {
			case strings.Contains(text, "public_exposure") || strings.Contains(text, "exposed"):
				stage = models.ReachabilityStageExposed
			case strings.Contains(text, "listening") && stage != models.ReachabilityStageExposed:
				stage = models.ReachabilityStageListening
			}
		}
	}
	cp.HighestStage = stage
	cp.Reasons = reasons
	return &cp
}

func FilterDrift(drift []models.DriftEvent, proj HostDetailProjection) []models.DriftEvent {
	if !proj.CanReadDrift {
		return nil
	}
	out := make([]models.DriftEvent, 0, len(drift))
	return append(out, drift...)
}

func VisibleFindingCategories(proj HostDetailProjection) []models.FindingCategory {
	if !proj.CanReadFindings {
		return nil
	}
	var visible []models.FindingCategory
	for _, cat := range []models.FindingCategory{models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH, models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE, models.CategoryTLS, models.CategoryCompliance, models.CategoryFIM, models.CategoryLogs, models.CategoryRuntime} {
		if FindingCategoryVisible(cat, proj) {
			visible = append(visible, cat)
		}
	}
	return visible
}

func FindingCategoryVisible(category models.FindingCategory, proj HostDetailProjection) bool {
	if !proj.CanReadFindings {
		return false
	}
	switch category {
	case models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH,
		models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE, models.CategoryTLS:
		return true
	case models.CategoryCompliance:
		return proj.CanReadCompliance
	case models.CategoryFIM:
		return proj.CanReadFIM
	case models.CategoryRuntime:
		return proj.CanReadRuntime
	case models.CategoryLogs:
		return proj.CanReadLogs
	default:
		return false
	}
}
