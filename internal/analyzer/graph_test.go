package analyzer

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func BenchmarkBuildAttackPaths(b *testing.B) {
	inputs := make([]GraphHostInput, 100)
	for i := range inputs {
		id := fmt.Sprintf("web-%d", i)
		finding := graphTestFinding("cve", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
		finding.CVEIDs = []string{"CVE-2024-1111"}
		finding.Evidence["exposed"] = true
		inputs[i] = GraphHostInput{Host: graphTestHost(id, id, nil), Snapshot: graphTestSnapshot(id, []models.ListeningSocket{{Protocol: "tcp", Port: 443, Process: "nginx", Public: true}}, models.FirewallPosture{}), Findings: []models.Finding{finding}}
	}
	opts := GraphOptions{Now: graphTestNow()}
	b.ReportAllocs()
	for b.Loop() {
		BuildAttackPaths("ws", inputs, AttackPathFilter{}, opts)
	}
}

func benchmarkBuildAttackPathsScale(b *testing.B, count int) {
	inputs := make([]GraphHostInput, count)
	for i := range inputs {
		id := fmt.Sprintf("web-%d", i)
		finding := graphTestFinding("cve", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
		finding.CVEIDs = []string{"CVE-2024-1111"}
		finding.Evidence["exposed"] = true
		inputs[i] = GraphHostInput{Host: graphTestHost(id, id, nil), Snapshot: graphTestSnapshot(id, []models.ListeningSocket{{Protocol: "tcp", Port: 443, Process: "nginx", Public: true}}, models.FirewallPosture{}), Findings: []models.Finding{finding}}
	}
	opts := GraphOptions{Now: graphTestNow()}
	b.ReportAllocs()
	for b.Loop() {
		BuildAttackPaths("ws", inputs, AttackPathFilter{}, opts)
	}
}

func BenchmarkBuildAttackPaths10(b *testing.B) {
	benchmarkBuildAttackPathsScale(b, 10)
}

func BenchmarkBuildAttackPaths100(b *testing.B) {
	benchmarkBuildAttackPathsScale(b, 100)
}

func BenchmarkBuildAttackPaths1000(b *testing.B) {
	benchmarkBuildAttackPathsScale(b, 1000)
}

func graphTestNow() time.Time {
	return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
}

func graphTestHost(id, name string, tags map[string]string) models.Host {
	return models.Host{ID: id, WorkspaceID: "ws_1", Hostname: name, Tags: tags, Status: models.HostStatusOnline}
}

func graphTestSnapshot(id string, ports []models.ListeningSocket, firewall models.FirewallPosture) *models.Snapshot {
	return &models.Snapshot{ID: id, WorkspaceID: "ws_1", Facts: models.SnapshotFacts{Ports: ports, Firewall: firewall}}
}

func graphTestFinding(id, rule string, category models.FindingCategory, severity models.Severity, service string, port int) models.Finding {
	return models.Finding{
		ID:          id,
		WorkspaceID: "ws_1",
		Fingerprint: id,
		RuleID:      rule,
		Category:    category,
		Severity:    severity,
		Status:      models.FindingStatusOpen,
		Title:       rule,
		Service:     service,
		Port:        port,
		Remediation: "remediate " + rule,
		Evidence:    map[string]any{},
		FirstSeenAt: graphTestNow(),
		LastSeenAt:  graphTestNow(),
	}
}

func graphPathByKind(paths []models.AttackPath, kind string) (models.AttackPath, bool) {
	for _, path := range paths {
		if path.Kind == kind {
			return path, true
		}
	}
	return models.AttackPath{}, false
}

func graphCountEdges(path models.AttackPath, relation string) int {
	count := 0
	for _, edge := range path.Edges {
		if edge.Relation == relation {
			count++
		}
	}
	return count
}

func graphNodeByKind(path models.AttackPath, kind string) (models.GraphNode, bool) {
	for _, node := range path.Nodes {
		if node.Kind == kind {
			return node, true
		}
	}
	return models.GraphNode{}, false
}

func TestGraphInternetCVEChainDeduplicatesPackage(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_web", "web1", map[string]string{"env": "prod"})
	snap := graphTestSnapshot("snap_1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})

	first := graphTestFinding("f1", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
	first.CVEIDs = []string{"CVE-2024-1111"}
	first.KEV = true
	first.Evidence["exposed"] = true
	second := graphTestFinding("f2", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 443)
	second.CVEIDs = []string{"CVE-2024-2222"}
	second.Evidence["exposed"] = true

	opts := GraphOptions{
		IsKEV:     func(cve string) bool { return cve == "CVE-2024-1111" },
		EPSSScore: func(cve string) float64 { return 0.42 },
		Now:       now,
	}
	response := BuildAttackPaths("ws_1", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{first, second}}}, AttackPathFilter{}, opts)
	if response.TotalPaths != 1 || len(response.Paths) != 1 {
		t.Fatalf("paths = %d/%d, want one deduplicated package path", response.TotalPaths, len(response.Paths))
	}
	path := response.Paths[0]
	if path.Kind != models.AttackPathInternetCVE {
		t.Fatalf("kind = %s", path.Kind)
	}
	if path.Severity != models.SeverityCritical || path.Score < 80 {
		t.Fatalf("severity/score = %s/%d", path.Severity, path.Score)
	}
	if len(path.FindingIDs) != 2 || path.FindingIDs[0] != "f1" || path.FindingIDs[1] != "f2" {
		t.Fatalf("finding ids = %v", path.FindingIDs)
	}
	cves := 0
	for _, node := range path.Nodes {
		if node.Kind == models.GraphNodeCVE {
			cves++
		}
	}
	if cves != 2 {
		t.Fatalf("cve nodes = %d, want 2", cves)
	}
	if graphCountEdges(path, models.GraphEdgeExposes) != 1 ||
		graphCountEdges(path, models.GraphEdgeBinds) != 1 ||
		graphCountEdges(path, models.GraphEdgeRuns) != 1 ||
		graphCountEdges(path, models.GraphEdgeDependsOn) != 1 ||
		graphCountEdges(path, models.GraphEdgeVulnerableTo) != 2 {
		t.Fatalf("unexpected edges: %+v", path.Edges)
	}

	repeat := BuildAttackPaths("ws_1", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{first, second}}}, AttackPathFilter{}, opts)
	if repeat.Paths[0].ID != path.ID {
		t.Fatalf("path id not deterministic: %s != %s", repeat.Paths[0].ID, path.ID)
	}
}

func setGraphStaleOwner(snap *models.Snapshot) {
	snap.CreatedAt = graphTestNow()
	if len(snap.Facts.Ports) > 0 {
		snap.Facts.Ports[0].PID = 10
	}
	snap.Facts.CollectorReports = map[string]models.CollectorReport{
		"ports": lane4aKernelTestReport(snap.CreatedAt), "firewall": lane4aKernelTestReport(snap.CreatedAt), "stale_libraries": lane4aKernelTestReport(snap.CreatedAt),
	}
	snap.Facts.StaleLibraries = []models.StaleLibraryProcess{{PID: 10, Comm: "nginx", DeletedLibs: []string{"/usr/lib/libssl.so.3"}}}
}

func TestGraphStaleLibraryChain(t *testing.T) {
	host := graphTestHost("host_stale", "web1", nil)
	snap := graphTestSnapshot("snap_1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	setGraphStaleOwner(snap)
	finding := graphTestFinding("f_stale", RuleServiceNeedsRestart, models.CategoryExposure, models.SeverityHigh, "nginx", 443)
	finding.Evidence["public_exposed"] = true
	finding.Evidence["deleted_libs"] = []string{"/usr/lib/libssl.so.3", "/usr/lib/libcrypto.so.3"}
	finding.Evidence["security_critical_libs"] = []string{"/usr/lib/libssl.so.3", "/usr/lib/libcrypto.so.3"}
	finding.Evidence["pids"] = []int{10, 11}

	explanation := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}, GraphOptions{Now: graphTestNow()})
	if len(explanation.AttackPaths) != 1 {
		t.Fatalf("paths = %d, want 1", len(explanation.AttackPaths))
	}
	path := explanation.AttackPaths[0]
	if path.Kind != models.AttackPathStaleLibrary || path.Score != 50 {
		t.Fatalf("kind/score = %s/%d", path.Kind, path.Score)
	}
	if graphCountEdges(path, models.GraphEdgeExposes) != 1 || graphCountEdges(path, models.GraphEdgeBinds) != 1 {
		t.Fatalf("stale path missing internet/port edges: %+v", path.Edges)
	}
	hostNode, ok := graphNodeByKind(path, models.GraphNodeHost)
	if !ok {
		t.Fatal("missing host node")
	}
	misconfig, ok := graphNodeByKind(path, models.GraphNodeMisconfig)
	if !ok {
		t.Fatal("missing misconfig node")
	}
	if misconfig.Metadata["rule_id"] != RuleServiceNeedsRestart {
		t.Fatalf("misconfig metadata = %v", misconfig.Metadata)
	}
	if libs, _ := misconfig.Metadata["deleted_libs"].([]string); len(libs) != 2 {
		t.Fatalf("deleted libs metadata = %v", misconfig.Metadata["deleted_libs"])
	}
	linked := false
	for _, edge := range path.Edges {
		if edge.From == hostNode.ID && edge.To == misconfig.ID && edge.Relation == models.GraphEdgeWeakenedBy {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("service not linked to misconfig: %+v", path.Edges)
	}
}

func TestGraphExposedMisconfigAndRuntimeChains(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_ssh", "web1", nil)
	snap := graphTestSnapshot("snap_1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 22, Process: "sshd", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	snap.Facts.SSH = models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"}
	root := graphTestFinding("f_root", RuleSSHRootLogin, models.CategorySSH, models.SeverityHigh, "ssh", 22)
	password := graphTestFinding("f_password", RuleSSHPasswordAuth, models.CategorySSH, models.SeverityMedium, "ssh", 22)

	exposed := BuildAttackPaths("ws_1", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{root, password}}}, AttackPathFilter{}, GraphOptions{Now: now})
	if exposed.TotalPaths != 1 {
		t.Fatalf("exposed paths = %d, want 1 deduplicated ssh path", exposed.TotalPaths)
	}
	path := exposed.Paths[0]
	if path.Kind != models.AttackPathExposedMisconfig {
		t.Fatalf("kind = %s", path.Kind)
	}
	misconfigs := 0
	for _, node := range path.Nodes {
		if node.Kind == models.GraphNodeMisconfig {
			misconfigs++
		}
	}
	if misconfigs != 2 {
		t.Fatalf("misconfig nodes = %d, want 2", misconfigs)
	}
	if graphCountEdges(path, models.GraphEdgeWeakenedBy) != 2 {
		t.Fatalf("weakened_by edges = %d", graphCountEdges(path, models.GraphEdgeWeakenedBy))
	}

	event := models.RuntimeEvent{
		ID: "ev_ssh", HostID: host.ID, Timestamp: now.Add(-time.Hour),
		RuleID: RuleLogsSSHBruteforce, RuleTitle: "SSH brute force", Severity: models.SeverityHigh,
		Comm: "sshd", MITRETechnique: "T1110",
	}
	runtime := BuildAttackPaths("ws_1", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{root, password}, RuntimeEvents: []models.RuntimeEvent{event}}}, AttackPathFilter{}, GraphOptions{Now: now})
	if runtime.TotalPaths != 1 {
		t.Fatalf("runtime paths = %d, want 1", runtime.TotalPaths)
	}
	runtimePath := runtime.Paths[0]
	if runtimePath.Kind != models.AttackPathInternetRuntime {
		t.Fatalf("kind = %s", runtimePath.Kind)
	}
	if graphCountEdges(runtimePath, models.GraphEdgeProbedBy) != 1 {
		t.Fatalf("probed_by edges = %d", graphCountEdges(runtimePath, models.GraphEdgeProbedBy))
	}
	if _, ok := graphNodeByKind(runtimePath, models.GraphNodeRuntimeSignal); !ok {
		t.Fatal("missing runtime signal node")
	}
}

func TestGraphActiveIntrusionChain(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_intrusion", "web1", nil)
	snap := graphTestSnapshot("snap_1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 22, Process: "sshd", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	canary := graphTestFinding("f_canary", RuleRuntimeCanaryAccess, models.CategoryRuntime, models.SeverityCritical, "", 0)
	canary.Evidence["mitre_technique"] = "T1078"

	response := BuildAttackPaths("ws_1", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{canary}}}, AttackPathFilter{}, GraphOptions{Now: now})
	if response.TotalPaths != 1 {
		t.Fatalf("paths = %d, want 1", response.TotalPaths)
	}
	path := response.Paths[0]
	if path.Kind != models.AttackPathActiveIntrusion || path.Severity != models.SeverityCritical {
		t.Fatalf("kind/severity = %s/%s", path.Kind, path.Severity)
	}
	signal, ok := graphNodeByKind(path, models.GraphNodeRuntimeSignal)
	if !ok {
		t.Fatal("missing runtime signal node")
	}
	if signal.Metadata["mitre_technique"] != "T1078" {
		t.Fatalf("signal metadata = %v", signal.Metadata)
	}
	if graphCountEdges(path, models.GraphEdgeTriggeredBy) != 1 {
		t.Fatalf("triggered_by edges = %d", graphCountEdges(path, models.GraphEdgeTriggeredBy))
	}
}

func TestGraphScoringKEVEPSSRuntimeAndDeterminism(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_score", "web1", nil)
	snap := graphTestSnapshot("snap_1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	cve := graphTestFinding("f_cve", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
	cve.CVEIDs = []string{"CVE-2024-9999"}
	cve.KEV = true
	cve.Evidence["exposed"] = true
	uid0 := graphTestFinding("f_uid0", RuleComplianceUID0Extra, models.CategoryCompliance, models.SeverityHigh, "", 0)
	auditd := graphTestFinding("f_audit", RuleComplianceAuditdInactive, models.CategoryCompliance, models.SeverityMedium, "", 0)
	event := models.RuntimeEvent{
		ID: "ev_canary", HostID: host.ID, Timestamp: now.Add(-2 * time.Hour),
		RuleID: RuleRuntimeCanaryAccess, RuleTitle: "Canary token access", Severity: models.SeverityCritical,
		Comm: "curl", MITRETechnique: "T1078",
	}
	input := GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{cve, uid0, auditd}, RuntimeEvents: []models.RuntimeEvent{event}}
	opts := GraphOptions{
		IsKEV:     func(cve string) bool { return true },
		EPSSScore: func(cve string) float64 { return 0.5 },
		Now:       now,
	}

	explanation := BuildHostRiskExplanation(input, opts)
	path, ok := graphPathByKind(explanation.AttackPaths, models.AttackPathInternetCVE)
	if !ok {
		t.Fatalf("missing internet cve path in %+v", explanation.AttackPaths)
	}
	if path.Score != 100 || path.Severity != models.SeverityCritical {
		t.Fatalf("score/severity = %d/%s, want 100/critical", path.Score, path.Severity)
	}

	first := BuildAttackPaths("ws_1", []GraphHostInput{input}, AttackPathFilter{}, opts)
	second := BuildAttackPaths("ws_1", []GraphHostInput{input}, AttackPathFilter{}, opts)
	firstJSON, firstErr := json.Marshal(first.Paths)
	secondJSON, secondErr := json.Marshal(second.Paths)
	if firstErr != nil || secondErr != nil {
		t.Fatalf("marshal attack paths: %v / %v", firstErr, secondErr)
	}
	if string(firstJSON) != string(secondJSON) {
		t.Fatal("attack paths are not deterministic")
	}
	if first.GeneratedAt != now {
		t.Fatalf("generated at = %s, want %s", first.GeneratedAt, now)
	}
}

func TestGraphFiltersLimitAndCleanHost(t *testing.T) {
	now := graphTestNow()
	web1 := graphTestHost("host_web1", "web1", map[string]string{"env": "prod", "tier": "web"})
	web2 := graphTestHost("host_web2", "web2", map[string]string{"env": "prod", "tier": "web"})
	db1 := graphTestHost("host_db1", "db-01", map[string]string{"env": "dev"})

	web1Snap := graphTestSnapshot("snap_web1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	cve := graphTestFinding("f_cve", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
	cve.CVEIDs = []string{"CVE-2024-9999"}
	cve.KEV = true
	cve.Evidence["exposed"] = true

	web2Snap := graphTestSnapshot("snap_web2", []models.ListeningSocket{
		{Protocol: "tcp", Port: 80, Process: "nginx", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	stale := graphTestFinding("f_stale", RuleServiceNeedsRestart, models.CategoryExposure, models.SeverityHigh, "nginx", 80)
	setGraphStaleOwner(web2Snap)
	stale.Evidence["pids"] = []int{10}
	stale.Evidence["public_exposed"] = true
	stale.Evidence["deleted_libs"] = []string{"/usr/lib/libssl.so.3"}
	uid0 := graphTestFinding("f_uid0", RuleComplianceUID0Extra, models.CategoryCompliance, models.SeverityHigh, "", 0)
	auditd := graphTestFinding("f_audit", RuleComplianceAuditdInactive, models.CategoryCompliance, models.SeverityMedium, "", 0)

	dbSnap := graphTestSnapshot("snap_db", []models.ListeningSocket{
		{Protocol: "tcp", Port: 5432, Process: "postgres", Public: false},
	}, models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"})

	inputs := []GraphHostInput{
		{Host: web1, Snapshot: web1Snap, Findings: []models.Finding{cve}},
		{Host: web2, Snapshot: web2Snap, Findings: []models.Finding{stale, uid0, auditd}},
		{Host: db1, Snapshot: dbSnap},
	}
	opts := GraphOptions{Now: now}

	all := BuildAttackPaths("ws_1", inputs, AttackPathFilter{}, opts)
	if all.TotalHosts != 3 || all.AffectedHosts != 2 || all.TotalPaths != 2 || all.CriticalPaths != 1 || all.HighPaths != 1 {
		t.Fatalf("totals = hosts:%d affected:%d paths:%d critical:%d high:%d", all.TotalHosts, all.AffectedHosts, all.TotalPaths, all.CriticalPaths, all.HighPaths)
	}
	if all.Paths[0].Severity != models.SeverityCritical || all.Paths[1].Severity != models.SeverityHigh {
		t.Fatalf("ranking = %s then %s", all.Paths[0].Severity, all.Paths[1].Severity)
	}

	tagged := BuildAttackPaths("ws_1", inputs, AttackPathFilter{Tags: map[string]string{"env": "prod", "tier": "web"}}, opts)
	if tagged.TotalHosts != 2 || tagged.AffectedHosts != 2 || tagged.TotalPaths != 2 {
		t.Fatalf("tag filter totals = %d/%d/%d", tagged.TotalHosts, tagged.AffectedHosts, tagged.TotalPaths)
	}

	byHost := BuildAttackPaths("ws_1", inputs, AttackPathFilter{HostID: "WEB1"}, opts)
	if byHost.TotalHosts != 1 || byHost.TotalPaths != 1 || byHost.Paths[0].Hostname != "web1" {
		t.Fatalf("host filter = %+v", byHost)
	}

	highOnly := BuildAttackPaths("ws_1", inputs, AttackPathFilter{Severity: models.SeverityHigh}, opts)
	if highOnly.TotalHosts != 3 || highOnly.TotalPaths != 1 || highOnly.HighPaths != 1 || highOnly.CriticalPaths != 0 {
		t.Fatalf("severity filter = %+v", highOnly)
	}

	limited := BuildAttackPaths("ws_1", inputs, AttackPathFilter{Limit: 1}, opts)
	if limited.TotalPaths != 2 || len(limited.Paths) != 1 || limited.Paths[0].Severity != models.SeverityCritical {
		t.Fatalf("limit = totals:%d len:%d", limited.TotalPaths, len(limited.Paths))
	}

	clean := BuildHostRiskExplanation(inputs[2], opts)
	if len(clean.AttackPaths) != 0 || clean.RiskLevel != models.SeverityInfo {
		t.Fatalf("clean host = %d paths / %s", len(clean.AttackPaths), clean.RiskLevel)
	}
	if clean.AttackPaths == nil || clean.Nodes == nil || clean.Edges == nil || clean.TopRemediation == nil {
		t.Fatal("clean host slices must be non-nil")
	}
	if len(clean.Nodes) != 1 || clean.Nodes[0].Kind != models.GraphNodeHost {
		t.Fatalf("clean host nodes = %+v", clean.Nodes)
	}
}

func TestGraphStaleServicesKeepDistinctMisconfigNodes(t *testing.T) {
	host := graphTestHost("host_stale_multi", "web1", nil)
	snap := graphTestSnapshot("snap_multi", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
		{Protocol: "tcp", Port: 6379, Process: "redis-server", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})

	nginx := graphTestFinding("f_nginx", RuleServiceNeedsRestart, models.CategoryExposure, models.SeverityHigh, "nginx", 443)
	nginx.Evidence["public_exposed"] = true
	nginx.Evidence["deleted_libs"] = []string{"/usr/lib/libssl.so.3"}
	redis := graphTestFinding("f_redis", RuleServiceNeedsRestart, models.CategoryExposure, models.SeverityHigh, "redis-server", 6379)
	redis.Evidence["public_exposed"] = true
	redis.Evidence["deleted_libs"] = []string{"/usr/lib/libcrypto.so.3"}

	explanation := BuildHostRiskExplanation(
		GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{nginx, redis}},
		GraphOptions{Now: graphTestNow()},
	)
	if len(explanation.AttackPaths) != 2 {
		t.Fatalf("paths = %d, want 2", len(explanation.AttackPaths))
	}
	ids := map[string]struct{}{}
	for _, node := range explanation.Nodes {
		if node.Kind == models.GraphNodeMisconfig && strings.HasPrefix(node.ID, "misconfig:"+RuleServiceNeedsRestart+":") {
			ids[node.ID] = struct{}{}
		}
	}
	for _, want := range []string{
		"misconfig:" + RuleServiceNeedsRestart + ":nginx",
		"misconfig:" + RuleServiceNeedsRestart + ":redis-server",
	} {
		if _, ok := ids[want]; !ok {
			t.Fatalf("misconfig nodes = %v, missing %q", ids, want)
		}
	}
	if len(ids) != 2 {
		t.Fatalf("misconfig nodes = %v, want two distinct nodes", ids)
	}
}

func TestGraphInternetCVEHostFallbackHasNoBindsEdge(t *testing.T) {
	host := graphTestHost("host_openssl", "web1", nil)
	snap := graphTestSnapshot("snap_openssl", []models.ListeningSocket{
		{Protocol: "tcp", Port: 22, Process: "sshd", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})

	finding := graphTestFinding("f_openssl", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "openssl", 0)
	finding.CVEIDs = []string{"CVE-2024-3131"}
	finding.KEV = true

	explanation := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}, GraphOptions{Now: graphTestNow()})
	if _, ok := graphPathByKind(explanation.AttackPaths, models.AttackPathInternetCVE); ok {
		t.Fatalf("unlinked package CVE fabricated internet path: %+v", explanation.AttackPaths)
	}
	if len(explanation.AttackPaths) != 0 {
		t.Fatalf("paths = %+v, want zero fabricated paths without linkage", explanation.AttackPaths)
	}
}

func TestGraphTailscaleOnlyExposureIgnoresUnrelatedPackage(t *testing.T) {
	host := graphTestHost("host_tailscale_only", "mesh1", nil)
	snap := graphTestSnapshot("snap_tailscale_only", []models.ListeningSocket{
		{Protocol: "udp", Port: 41641, Process: "tailscaled", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	finding := graphTestFinding("f_xfs", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "xfsprogs", 0)
	finding.CVEIDs = []string{"CVE-2024-3333"}

	response := BuildAttackPaths("ws_1", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: graphTestNow()})
	if response.TotalPaths != 0 {
		t.Fatalf("paths = %d, want 0 for mesh-only exposure: %+v", response.TotalPaths, response.Paths)
	}
}

func TestGraphWireGuardOnlyExposureIgnoresUnrelatedPackage(t *testing.T) {
	host := graphTestHost("host_wireguard_only", "mesh2", nil)
	snap := graphTestSnapshot("snap_wireguard_only", []models.ListeningSocket{
		{Protocol: "udp", Port: 51820, Process: "wireguard", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	finding := graphTestFinding("f_rsyslog", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "rsyslog", 0)
	finding.CVEIDs = []string{"CVE-2024-5555"}

	response := BuildAttackPaths("ws_1", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: graphTestNow()})
	if response.TotalPaths != 0 {
		t.Fatalf("paths = %d, want 0 for mesh-only exposure: %+v", response.TotalPaths, response.Paths)
	}
}

func TestGraphTailscaleDirectCVEUsesMeshSocket(t *testing.T) {
	host := graphTestHost("host_tailscale_direct", "mesh1", nil)
	snap := graphTestSnapshot("snap_tailscale_direct", []models.ListeningSocket{
		{Protocol: "udp", Port: 41641, Process: "tailscaled", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	finding := graphTestFinding("f_tailscale", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "tailscale", 0)
	finding.CVEIDs = []string{"CVE-2024-4444"}

	explanation := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}, GraphOptions{Now: graphTestNow()})
	path, ok := graphPathByKind(explanation.AttackPaths, models.AttackPathInternetCVE)
	if !ok {
		t.Fatalf("missing internet cve path in %+v", explanation.AttackPaths)
	}
	port, ok := graphNodeByKind(path, models.GraphNodePort)
	if !ok || port.ID != "port:udp/41641" {
		t.Fatalf("port node = %+v, want port:udp/41641", port)
	}
	if graphCountEdges(path, models.GraphEdgeBinds) != 1 {
		t.Fatalf("binds edges = %d, want 1 bound to the mesh socket", graphCountEdges(path, models.GraphEdgeBinds))
	}
}

func TestGraphGenericPublicPortBeatsMeshSocket(t *testing.T) {
	host := graphTestHost("host_mesh_and_ssh", "mixed", nil)
	snap := graphTestSnapshot("snap_mesh_and_ssh", []models.ListeningSocket{
		{Protocol: "udp", Port: 41641, Process: "tailscaled", Public: true},
		{Protocol: "tcp", Port: 22, Process: "sshd", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	finding := graphTestFinding("f_xfs", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "xfsprogs", 0)
	finding.CVEIDs = []string{"CVE-2024-6666"}

	explanation := BuildHostRiskExplanation(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}, GraphOptions{Now: graphTestNow()})
	if _, ok := graphPathByKind(explanation.AttackPaths, models.AttackPathInternetCVE); ok {
		t.Fatalf("unlinked package CVE fabricated internet path: %+v", explanation.AttackPaths)
	}
	if len(explanation.AttackPaths) != 0 {
		t.Fatalf("paths = %+v, want zero fabricated paths for unrelated package", explanation.AttackPaths)
	}
}

func TestGraphMeshVPNSocketRequiresProvenProcess(t *testing.T) {
	notMesh := []struct {
		name   string
		socket models.ListeningSocket
	}{
		{name: "ownerless udp 41641", socket: models.ListeningSocket{Protocol: "udp", Port: 41641, Public: true}},
		{name: "nc owned udp 41641", socket: models.ListeningSocket{Protocol: "udp", Port: 41641, Process: "nc", Public: true}},
		{name: "container owned tailscaled udp 41641", socket: models.ListeningSocket{Protocol: "udp", Port: 41641, Process: "tailscaled", ContainerID: "abc123", ContainerName: "ts", Public: true}},
		{name: "container owned wireguard udp 51820", socket: models.ListeningSocket{Protocol: "udp", Port: 51820, Process: "wireguard", ContainerName: "wg", Public: true}},
	}
	for _, tc := range notMesh {
		t.Run(tc.name, func(t *testing.T) {
			if isMeshVPNSocket(tc.socket) {
				t.Fatalf("isMeshVPNSocket(%+v) = true, want false", tc.socket)
			}
			if meshServiceBindsSocket(tc.socket, "tailscale") {
				t.Fatalf("meshServiceBindsSocket(%+v, tailscale) = true, want false", tc.socket)
			}
		})
	}
	tailscaled := models.ListeningSocket{Protocol: "udp", Port: 41641, Process: "tailscaled", Public: true}
	if !isMeshVPNSocket(tailscaled) {
		t.Fatalf("isMeshVPNSocket(proven tailscaled udp/41641) = false, want true")
	}
	if !meshServiceBindsSocket(tailscaled, "tailscale") {
		t.Fatalf("meshServiceBindsSocket(proven tailscaled udp/41641, tailscale) = false, want true")
	}
	wireguard := models.ListeningSocket{Protocol: "udp", Port: 51820, Process: "wireguard", Public: true}
	if !isMeshVPNSocket(wireguard) {
		t.Fatalf("isMeshVPNSocket(proven wireguard udp/51820) = false, want true")
	}
	if !meshServiceBindsSocket(wireguard, "wireguard") {
		t.Fatalf("meshServiceBindsSocket(proven wireguard udp/51820, wireguard) = false, want true")
	}
}

func TestGraphInfersContainerOwnershipForMeshSocket(t *testing.T) {
	snap := graphTestSnapshot("snap_ts_container", []models.ListeningSocket{
		{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	snap.Facts.Docker.Containers = []models.DockerContainer{{
		ID:    "c_ts",
		Name:  "tailscale",
		Image: "tailscale/tailscale",
		Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 41641, ContainerPort: 41641, Protocol: "udp"}},
	}}
	b := newGraphBuilder(GraphHostInput{Host: graphTestHost("host_ts_container", "ts1", nil), Snapshot: snap}, GraphOptions{Now: graphTestNow()})
	if len(b.exposed) != 1 {
		t.Fatalf("exposed sockets = %d, want 1: %+v", len(b.exposed), b.exposed)
	}
	socket := b.exposed[0]
	if socket.ContainerID != "c_ts" || socket.ContainerName != "tailscale" {
		t.Fatalf("exposed socket = %+v, want inferred container ownership", socket)
	}
	if isMeshVPNSocket(socket) {
		t.Fatalf("isMeshVPNSocket(%+v) = true, want false for container-owned socket", socket)
	}
}

func TestHostRiskExplanationUsesSnapshotAwarePostureScore(t *testing.T) {
	now := graphTestNow()
	snap := &models.Snapshot{
		ID: "snap_node_posture",
		Facts: models.SnapshotFacts{
			CollectionMode: models.CollectionModeNodePosture,
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion},
				"ports":    {Status: models.CollectorStatusUnsupported},
				"firewall": {Status: models.CollectorStatusUnsupported},
				"ssh":      {Status: models.CollectorStatusUnsupported},
			},
		},
	}
	explanation := BuildHostRiskExplanation(GraphHostInput{Host: graphTestHost("host_np", "np1", nil), Snapshot: snap}, GraphOptions{Now: now})
	if explanation.PostureScore != 0 {
		t.Fatalf("node-posture explanation score = %d, want 0", explanation.PostureScore)
	}
	if got := ComputePostureScoreForSnapshot(nil, snap); got != 0 {
		t.Fatalf("ComputePostureScoreForSnapshot = %d, want 0", got)
	}
	noPackages := models.Snapshot{Facts: snap.Facts}
	report := snap.Facts.CollectorReports["packages"]
	report.Authoritative = false
	report.Status = models.CollectorStatusUnavailable
	noPackages.Facts.CollectorReports = map[string]models.CollectorReport{"packages": report}
	explanation = BuildHostRiskExplanation(GraphHostInput{Host: graphTestHost("host_np", "np1", nil), Snapshot: &noPackages}, GraphOptions{Now: now})
	if explanation.PostureScore != 0 {
		t.Fatalf("non-authoritative packages explanation score = %d, want 0", explanation.PostureScore)
	}
	if got := ComputePostureScoreForSnapshot(nil, nil); got != 100 {
		t.Fatalf("nil snapshot base score = %d, want 100", got)
	}
}

func TestGraphInternetCVEPathReachability(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_web", "web1", nil)
	snap := graphTestSnapshot("snap_1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, PID: 100, Process: "nginx", Public: true},
	}, models.FirewallPosture{})
	snap.Facts.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.24.0", Arch: "amd64"}}
	snap.Facts.Processes = []models.ProcessInfo{{PID: 100, Comm: "nginx"}}
	snap.Facts.LoadedLibraries = []models.LoadedLibrary{{PID: 100, ProcessStart: 1, PackageName: "nginx", Version: "1.24.0", Architecture: "amd64", Provenance: "dpkg_owner"}}
	snap.Facts.CollectorReports = map[string]models.CollectorReport{
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
	}
	finding := graphTestFinding("cve", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
	finding.CVEIDs = []string{"CVE-2024-1111"}
	finding.Evidence["exposed"] = true
	finding.Evidence["package"] = "nginx"
	finding.Evidence["version"] = "1.24.0"

	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	path, ok := graphPathByKind(paths, models.AttackPathInternetCVE)
	if !ok {
		t.Fatalf("missing internet CVE path: %+v", paths)
	}
	if path.Reachability == nil {
		t.Fatal("attack path reachability missing")
	}
	if path.Reachability.State != models.Reachable || path.Reachability.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("reachability = %+v, want reachable/exposed", path.Reachability)
	}
	if path.Reachability.VerdictVersion != models.ReachabilityVerdictVersion || len(path.Reachability.EvidenceHashes) != 1 {
		t.Fatalf("reachability metadata = %+v", path.Reachability)
	}
	pkg, ok := graphNodeByKind(path, models.GraphNodePackage)
	if !ok || pkg.Metadata["reachability"] != string(models.Reachable) {
		t.Fatalf("package node = %+v, want reachability metadata", pkg)
	}

	runtimePaths := BuildAttackPaths("ws", []GraphHostInput{{
		Host:          host,
		Snapshot:      snap,
		Findings:      []models.Finding{finding},
		RuntimeEvents: []models.RuntimeEvent{{PID: 100, Comm: "nginx", RuleID: RuleRuntimeReverseShell, Timestamp: now}},
	}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	runtimePath, ok := graphPathByKind(runtimePaths, models.AttackPathInternetCVE)
	if !ok || runtimePath.Reachability == nil || runtimePath.Reachability.HighestStage != models.ReachabilityStageRuntimeSignal {
		t.Fatalf("runtime reachability = %+v", runtimePath.Reachability)
	}

	delete(snap.Facts.CollectorReports, "loaded_libraries")
	snap.Facts.LoadedLibraries = nil
	unknownPaths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	unknownPath, ok := graphPathByKind(unknownPaths, models.AttackPathInternetCVE)
	if !ok || unknownPath.Reachability == nil || unknownPath.Reachability.State != models.Unknown {
		t.Fatalf("unknown reachability path = %+v", unknownPath.Reachability)
	}
	if unknownPath.Severity != path.Severity || unknownPath.Score != path.Score {
		t.Fatalf("unknown reachability changed severity/score: %s/%d vs %s/%d", unknownPath.Severity, unknownPath.Score, path.Severity, path.Score)
	}
}

func TestGraphBuilderSharesFirewallIndex(t *testing.T) {
	postures := []models.FirewallPosture{
		{Active: false},
		{
			Active: true, Backend: "ufw", DefaultInbound: "deny",
			Rules: []models.FirewallRule{
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", From: "10.0.0.0/8"},
				{Action: "deny", Direction: "in", Protocol: "tcp", Port: "8443", From: "anywhere"},
			},
		},
		{
			Active: true, Backend: "ufw", DefaultInbound: "allow",
			Rules: []models.FirewallRule{
				{Action: "deny", Direction: "in", Protocol: "tcp", Port: "8443", From: "anywhere"},
			},
		},
	}
	sockets := []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Public: true, Process: "nginx"},
		{Protocol: "tcp", Port: 8443, BindAddress: "::", Public: true, Process: "app"},
		{Protocol: "tcp", Port: 5432, BindAddress: "10.0.0.5", Public: true, Process: "postgres"},
		{Protocol: "tcp", Port: 8080, BindAddress: "127.0.0.1", Public: true, Process: "dev"},
	}
	host := graphTestHost("host_fw", "fw1", nil)
	for i, posture := range postures {
		snap := graphTestSnapshot(fmt.Sprintf("snap_fw_%d", i), sockets, posture)
		b := newGraphBuilder(GraphHostInput{Host: host, Snapshot: snap}, GraphOptions{Now: graphTestNow()})
		if b.reachIdx == nil {
			t.Fatal("reachability index was not initialized")
		}
		snapIdx := b.snapshotIdx()
		if len(b.fwIdx.rules) > 0 {
			if len(snapIdx.fwIdx.rules) != len(b.fwIdx.rules) || len(b.reachIdx.fwIdx.rules) != len(b.fwIdx.rules) {
				t.Fatalf("posture %d: compiled rule counts differ: builder=%d snapshot=%d reachability=%d", i, len(b.fwIdx.rules), len(snapIdx.fwIdx.rules), len(b.reachIdx.fwIdx.rules))
			}
			if &snapIdx.fwIdx.rules[0] != &b.fwIdx.rules[0] || &b.reachIdx.fwIdx.rules[0] != &b.fwIdx.rules[0] {
				t.Fatalf("posture %d: firewall indexes do not share compiled rule backing slice", i)
			}
		} else if len(posture.Rules) > 0 {
			t.Fatalf("posture %d: expected compiled firewall rules", i)
		}
		wantExposed := 0
		for _, socket := range sockets {
			want := firewallStatusFor(socket, posture)
			if got := b.fwIdx.status(socket); got != want {
				t.Fatalf("posture %d socket %d: builder status %s, want %s", i, socket.Port, got, want)
			}
			if got := b.reachIdx.fwIdx.status(socket); got != want {
				t.Fatalf("posture %d socket %d: reachability status %s, want %s", i, socket.Port, got, want)
			}
			if got := snapIdx.fwIdx.status(socket); got != want {
				t.Fatalf("posture %d socket %d: snapshot status %s, want %s", i, socket.Port, got, want)
			}
			if socket.Public && want == FirewallStatusExposed {
				wantExposed++
			}
		}
		if len(b.exposed) != wantExposed {
			t.Fatalf("posture %d exposed = %d, want %d", i, len(b.exposed), wantExposed)
		}
	}
}

func TestGraphMultiarchCandidatesAggregateReachability(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_multiarch", "multiarch1", nil)
	snap := graphTestSnapshot("snap_multiarch", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, PID: 200, Process: "openssl", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	snap.Facts.Packages = []models.PackageInfo{
		{Name: "openssl", Version: "3.0.12", Arch: "amd64"},
		{Name: "openssl", Version: "3.0.13", Arch: "arm64"},
	}
	snap.Facts.LoadedLibraries = []models.LoadedLibrary{{
		PID: 200, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "arm64", Provenance: "dpkg_owner",
	}}
	snap.Facts.CollectorReports = map[string]models.CollectorReport{
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
	}
	amd64 := graphTestFinding("f_amd64", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "openssl", 443)
	amd64.CVEIDs = []string{"CVE-2024-1111"}
	amd64.Evidence = map[string]any{"exposed": true, "package": "openssl", "version": "3.0.12", "arch": "amd64"}
	arm64 := graphTestFinding("f_arm64", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "openssl", 443)
	arm64.CVEIDs = []string{"CVE-2024-1111"}
	arm64.Evidence = map[string]any{"exposed": true, "package": "openssl", "version": "3.0.13", "arch": "arm64"}

	paths := BuildAttackPaths("ws", []GraphHostInput{{
		Host: host, Snapshot: snap, Findings: []models.Finding{amd64, arm64},
	}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 2 || paths[0].ID == paths[1].ID {
		t.Fatalf("multiarch paths = %+v, want two distinct version/arch paths", paths)
	}
	byFinding := map[string]models.AttackPath{}
	for _, path := range paths {
		if len(path.FindingIDs) != 1 {
			t.Fatalf("multiarch path findings = %v, want one", path.FindingIDs)
		}
		byFinding[path.FindingIDs[0]] = path
	}
	arm64Path, ok := byFinding["f_arm64"]
	if !ok {
		t.Fatalf("missing arm64 path: %+v", paths)
	}
	if arm64Path.Reachability == nil || arm64Path.Reachability.State != models.Reachable {
		t.Fatalf("arm64 reachability = %+v, want reachable", arm64Path.Reachability)
	}
	if len(arm64Path.Reachability.EvidenceHashes) != 1 {
		t.Fatalf("arm64 hashes = %v, want 1", arm64Path.Reachability.EvidenceHashes)
	}
	amd64Path, ok := byFinding["f_amd64"]
	if !ok || amd64Path.Reachability == nil || amd64Path.Reachability.State == models.Reachable {
		t.Fatalf("amd64 reachability = %+v, want non-reachable for unloaded arch", amd64Path.Reachability)
	}

	snap.Facts.LoadedLibraries = nil
	absentPaths := BuildAttackPaths("ws", []GraphHostInput{{
		Host: host, Snapshot: snap, Findings: []models.Finding{amd64, arm64},
	}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(absentPaths) != 2 {
		t.Fatalf("absent multiarch paths = %+v, want two", absentPaths)
	}
	for _, absentPath := range absentPaths {
		if absentPath.Reachability == nil || absentPath.Reachability.State != models.NotObserved {
			t.Fatalf("absent multiarch reachability = %+v, want not_observed", absentPath.Reachability)
		}
	}
}

func TestGraphIsolatesPerCVEAdvisoryMetadata(t *testing.T) {
	host := graphTestHost("host_multi_cve", "web1", nil)
	snap := graphTestSnapshot("snap_multi_cve", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "openssl", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})

	f1 := graphTestFinding("f_kev", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "openssl", 0)
	f1.CVEIDs = []string{"CVE-2024-1111"}
	f1.KEV = true
	f1.Evidence = map[string]any{"kev": true, "epss_score": 0.91}

	f2 := graphTestFinding("f_plain", RuleCVEPackage, models.CategoryCVE, models.SeverityMedium, "openssl", 0)
	f2.CVEIDs = []string{"CVE-2024-2222"}
	f2.Evidence = map[string]any{"epss_score": 0.02}

	explanation := BuildHostRiskExplanation(
		GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{f1, f2}},
		GraphOptions{
			Now: graphTestNow(),
			IsKEV: func(cve string) bool {
				return cve == "CVE-2024-1111"
			},
			EPSSScore: func(cve string) float64 {
				if cve == "CVE-2024-1111" {
					return 0.91
				}
				if cve == "CVE-2024-2222" {
					return 0.02
				}
				return 0
			},
		},
	)

	nodesByCVE := make(map[string]models.GraphNode)
	for _, node := range explanation.Nodes {
		if node.Kind == models.GraphNodeCVE {
			nodesByCVE[node.Label] = node
		}
	}
	kevNode, ok := nodesByCVE["CVE-2024-1111"]
	if !ok {
		t.Fatalf("missing CVE-2024-1111 node: %+v", nodesByCVE)
	}
	if kevNode.Metadata["kev"] != true || kevNode.Metadata["epss_score"] != 0.91 || kevNode.Severity != models.SeverityCritical {
		t.Fatalf("CVE-2024-1111 node = %+v, want kev=true epss=0.91 critical", kevNode)
	}
	plainNode, ok := nodesByCVE["CVE-2024-2222"]
	if !ok {
		t.Fatalf("missing CVE-2024-2222 node: %+v", nodesByCVE)
	}
	if plainNode.Metadata["kev"] == true {
		t.Fatalf("CVE-2024-2222 inherited KEV from sibling CVE: %+v", plainNode)
	}
	if plainNode.Metadata["epss_score"] != 0.02 || plainNode.Severity != models.SeverityMedium {
		t.Fatalf("CVE-2024-2222 node = %+v, want epss=0.02 medium", plainNode)
	}
}

func graphTestNodeIDs(path models.AttackPath) []string {
	out := make([]string, 0, len(path.Nodes))
	for _, node := range path.Nodes {
		out = append(out, node.ID)
	}
	return out
}

func graphTestEdges(path models.AttackPath) []string {
	out := make([]string, 0, len(path.Edges))
	for _, edge := range path.Edges {
		out = append(out, edge.From+">"+edge.Relation+">"+edge.To)
	}
	return out
}

func TestGraphCVEServiceMetadataSingleVsMultiCVE(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_multi_cve_meta", "web1", nil)
	snap := graphTestSnapshot("snap_multi_cve_meta", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "openssl", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "allow"})
	snap.Facts.Host.IPs = []string{"203.0.113.10"}
	snap.Facts.CollectorReports = map[string]models.CollectorReport{
		"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
	}

	singleKEV := graphTestFinding("f_single_kev", RuleCVEPackage, models.CategoryCVE, models.SeverityMedium, "openssl", 443)
	singleKEV.CVEIDs = []string{"CVE-2024-1111"}
	singleKEV.KEV = true
	singleKEV.Evidence["exposed"] = true
	singleKEV.Evidence["epss_score"] = 0.88

	multi := graphTestFinding("f_multi", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "openssl", 443)
	multi.CVEIDs = []string{"CVE-2024-2222", "CVE-2024-3333"}
	multi.KEV = true
	multi.Evidence["exposed"] = true
	multi.Evidence["epss_score"] = 0.70

	singleOption := graphTestFinding("f_single_option", RuleCVEPackage, models.CategoryCVE, models.SeverityLow, "openssl", 443)
	singleOption.CVEIDs = []string{"CVE-2024-4444"}
	singleOption.Evidence["exposed"] = true
	singleOption.Evidence["epss_score"] = 0.05

	singleShared := graphTestFinding("f_single_shared", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 443)
	singleShared.CVEIDs = []string{"CVE-2024-2222"}
	singleShared.Evidence["exposed"] = true
	singleShared.Evidence["epss_score"] = 0.33

	opts := GraphOptions{
		Now:   now,
		IsKEV: func(cve string) bool { return cve == "CVE-2024-4444" },
		EPSSScore: func(cve string) float64 {
			switch cve {
			case "CVE-2024-1111":
				return 0.10
			case "CVE-2024-2222":
				return 0.05
			case "CVE-2024-3333":
				return 0.20
			case "CVE-2024-4444":
				return 0.25
			}
			return 0
		},
	}
	input := []GraphHostInput{{
		Host: host, Snapshot: snap,
		Findings: []models.Finding{singleKEV, multi, singleOption, singleShared},
	}}
	response := BuildAttackPaths("ws_1", input, AttackPathFilter{}, opts)
	if response.TotalPaths != 1 || len(response.Paths) != 1 {
		t.Fatalf("paths = %d/%d, want 1: %+v", response.TotalPaths, len(response.Paths), response.Paths)
	}
	path := response.Paths[0]
	if path.Kind != models.AttackPathInternetCVE || path.Score != 90 || path.Severity != models.SeverityCritical {
		t.Fatalf("path kind/score/severity = %s/%d/%s, want internet_cve/90/critical", path.Kind, path.Score, path.Severity)
	}
	if path.Title != "Internet-exposed openssl has 4 known vulnerabilities" {
		t.Errorf("title = %q", path.Title)
	}
	if path.Summary != "web1 reaches openssl on tcp/443 and depends on package openssl (CISA KEV) (EPSS 0.88)" {
		t.Errorf("summary = %q", path.Summary)
	}
	wantNodes := []string{
		"cve:CVE-2024-1111", "cve:CVE-2024-2222", "cve:CVE-2024-3333", "cve:CVE-2024-4444",
		"host:host_multi_cve_meta", "internet", "package:openssl", "port:tcp/443", "service:openssl",
	}
	if got := graphTestNodeIDs(path); strings.Join(got, "|") != strings.Join(wantNodes, "|") {
		t.Errorf("nodes = %v, want %v", got, wantNodes)
	}
	wantEdges := []string{
		"host:host_multi_cve_meta>" + models.GraphEdgeDependsOn + ">package:openssl",
		"internet>" + models.GraphEdgeExposes + ">port:tcp/443",
		"package:openssl>" + models.GraphEdgeVulnerableTo + ">cve:CVE-2024-1111",
		"package:openssl>" + models.GraphEdgeVulnerableTo + ">cve:CVE-2024-2222",
		"package:openssl>" + models.GraphEdgeVulnerableTo + ">cve:CVE-2024-3333",
		"package:openssl>" + models.GraphEdgeVulnerableTo + ">cve:CVE-2024-4444",
		"port:tcp/443>" + models.GraphEdgeBinds + ">service:openssl",
		"service:openssl>" + models.GraphEdgeRuns + ">host:host_multi_cve_meta",
	}
	if got := graphTestEdges(path); strings.Join(got, "|") != strings.Join(wantEdges, "|") {
		t.Errorf("edges = %v, want %v", got, wantEdges)
	}

	wantCVE := map[string]struct {
		severity models.Severity
		kev      bool
		epss     float64
	}{
		"CVE-2024-1111": {models.SeverityMedium, true, 0.88},
		"CVE-2024-2222": {models.SeverityCritical, false, 0.33},
		"CVE-2024-3333": {models.SeverityCritical, false, 0.20},
		"CVE-2024-4444": {models.SeverityLow, true, 0.25},
	}
	for _, node := range path.Nodes {
		if node.Kind != models.GraphNodeCVE {
			continue
		}
		want, ok := wantCVE[node.Label]
		if !ok {
			t.Fatalf("unexpected CVE node %q", node.Label)
		}
		_, hasKEV := node.Metadata["kev"]
		if node.Severity != want.severity || hasKEV != want.kev || node.Metadata["epss_score"] != want.epss {
			t.Errorf("CVE node %s = severity:%s metadata:%v, want severity:%s kev:%t epss:%.2f", node.Label, node.Severity, node.Metadata, want.severity, want.kev, want.epss)
		}
		delete(wantCVE, node.Label)
	}
	if len(wantCVE) != 0 {
		t.Fatalf("missing CVE nodes: %+v", wantCVE)
	}

	repeat := BuildAttackPaths("ws_1", input, AttackPathFilter{}, opts)
	firstJSON, firstErr := json.Marshal(response.Paths)
	repeatJSON, repeatErr := json.Marshal(repeat.Paths)
	if firstErr != nil || repeatErr != nil || string(firstJSON) != string(repeatJSON) {
		t.Fatalf("attack paths are not deterministic: %v / %v", firstErr, repeatErr)
	}
}

func TestGraphContainerAndPortIndexParity(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_idx", "web1", nil)
	snap := graphTestSnapshot("snap_idx", []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 6379, Process: "cache-idle", Public: false},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, Process: "cache", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8443, Process: "edge", ContainerID: "edgecont", ContainerName: "edge-alias", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9443, Process: "api-proc", ContainerName: "api", Public: true},
		{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 1234, Process: "dev", Public: false},
	}, models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "allow"})
	snap.Facts.Host.IPs = []string{"203.0.113.10"}
	snap.Facts.CollectorReports = map[string]models.CollectorReport{
		"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
	}
	snap.Facts.Docker = models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{
			{ID: "edgecontainer0123456789abcdef", Name: "edge", Image: "edge:1", State: "running"},
			{ID: "api0123456789abcdef", Name: "api", Image: "api:2", State: "running"},
			{
				ID: "cache0123456789abcdef", Name: "cache", Image: "cache:3", State: "running",
				Ports: []models.DockerPortBinding{
					{HostIP: "127.0.0.1", HostPort: 6379, ContainerPort: 6379, Protocol: "tcp"},
					{HostIP: "0.0.0.0", HostPort: 6379, ContainerPort: 6379, Protocol: "tcp"},
				},
			},
		},
	}

	edgeFinding := graphTestFinding("f_edge", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "edge", 8443)
	edgeFinding.CVEIDs = []string{"CVE-2024-AAAA"}
	edgeFinding.Evidence["exposed"] = true
	apiFinding := graphTestFinding("f_api", RuleCVEPackage, models.CategoryCVE, models.SeverityLow, "api", 9443)
	apiFinding.CVEIDs = []string{"CVE-2024-BBBB"}
	apiFinding.Evidence["exposed"] = true
	cacheFinding := graphTestFinding("f_cache", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "cache", 6379)
	cacheFinding.CVEIDs = []string{"CVE-2024-CCCC"}
	cacheFinding.Evidence["exposed"] = true
	findings := []models.Finding{edgeFinding, apiFinding, cacheFinding}
	opts := GraphOptions{Now: now}

	b := newGraphBuilder(GraphHostInput{Host: host, Snapshot: snap, Findings: findings}, opts)
	for _, tc := range []struct {
		port int
		want models.ListeningSocket
	}{
		{6379, snap.Facts.Ports[1]},
		{1234, snap.Facts.Ports[4]},
	} {
		socket, ok := b.entrySocketForPort(tc.port)
		if !ok || socket != tc.want {
			t.Errorf("entrySocketForPort(%d) = (%+v, %t), want %+v", tc.port, socket, ok, tc.want)
		}
	}
	if _, ok := b.entrySocketForPort(0); ok {
		t.Error("entrySocketForPort(0) returned a socket")
	}
	if _, ok := b.entrySocketForPort(5555); ok {
		t.Error("entrySocketForPort(5555) returned a socket")
	}
	for _, tc := range []struct {
		name string
		port int
	}{
		{"edge", 8443}, {"edge-alias", 8443}, {"api", 9443}, {"cache", 6379}, {"", 6379},
	} {
		socket, ok := b.exposedSocketForContainer(tc.name)
		if !ok || socket.Port != tc.port {
			t.Errorf("exposedSocketForContainer(%q) = (%+v, %t), want port %d", tc.name, socket, ok, tc.port)
		}
	}

	input := []GraphHostInput{{Host: host, Snapshot: snap, Findings: findings}}
	response := BuildAttackPaths("ws_1", input, AttackPathFilter{}, opts)
	if response.TotalPaths != 3 || len(response.Paths) != 3 {
		t.Fatalf("paths = %d/%d, want 3: %+v", response.TotalPaths, len(response.Paths), response.Paths)
	}
	byFinding := make(map[string]models.AttackPath)
	for _, path := range response.Paths {
		if len(path.FindingIDs) != 1 {
			t.Fatalf("path finding ids = %v, want one", path.FindingIDs)
		}
		byFinding[path.FindingIDs[0]] = path
	}
	type wantPath struct {
		nodes     []string
		edges     []string
		score     int
		severity  models.Severity
		title     string
		summary   string
		container string
		image     string
	}
	wants := map[string]wantPath{
		"f_edge": {
			nodes: []string{"container:edge", "cve:CVE-2024-AAAA", "host:host_idx", "internet", "package:edge", "port:tcp/8443"},
			edges: []string{
				"container:edge>" + models.GraphEdgeRuns + ">host:host_idx",
				"host:host_idx>" + models.GraphEdgeDependsOn + ">package:edge",
				"internet>" + models.GraphEdgeExposes + ">port:tcp/8443",
				"package:edge>" + models.GraphEdgeVulnerableTo + ">cve:CVE-2024-AAAA",
				"port:tcp/8443>" + models.GraphEdgeBinds + ">container:edge",
			},
			score: 50, severity: models.SeverityMedium,
			title:     "Internet-exposed edge is vulnerable to CVE-2024-AAAA",
			summary:   "web1 reaches edge on tcp/8443 and depends on package edge",
			container: "container:edge", image: "edge:1",
		},
		"f_api": {
			nodes: []string{"container:api", "cve:CVE-2024-BBBB", "host:host_idx", "internet", "package:api", "port:tcp/9443"},
			edges: []string{
				"container:api>" + models.GraphEdgeRuns + ">host:host_idx",
				"host:host_idx>" + models.GraphEdgeDependsOn + ">package:api",
				"internet>" + models.GraphEdgeExposes + ">port:tcp/9443",
				"package:api>" + models.GraphEdgeVulnerableTo + ">cve:CVE-2024-BBBB",
				"port:tcp/9443>" + models.GraphEdgeBinds + ">container:api",
			},
			score: 25, severity: models.SeverityLow,
			title:     "Internet-exposed api is vulnerable to CVE-2024-BBBB",
			summary:   "web1 reaches api on tcp/9443 and depends on package api",
			container: "container:api", image: "api:2",
		},
		"f_cache": {
			nodes: []string{"container:cache", "cve:CVE-2024-CCCC", "host:host_idx", "internet", "package:cache", "port:tcp/6379"},
			edges: []string{
				"container:cache>" + models.GraphEdgeRuns + ">host:host_idx",
				"host:host_idx>" + models.GraphEdgeDependsOn + ">package:cache",
				"internet>" + models.GraphEdgeExposes + ">port:tcp/6379",
				"package:cache>" + models.GraphEdgeVulnerableTo + ">cve:CVE-2024-CCCC",
				"port:tcp/6379>" + models.GraphEdgeBinds + ">container:cache",
			},
			score: 65, severity: models.SeverityHigh,
			title:     "Internet-exposed cache is vulnerable to CVE-2024-CCCC",
			summary:   "web1 reaches cache on tcp/6379 and depends on package cache",
			container: "container:cache", image: "cache:3",
		},
	}
	for id, want := range wants {
		path, ok := byFinding[id]
		if !ok {
			t.Fatalf("missing path for finding %s", id)
		}
		if got := graphTestNodeIDs(path); strings.Join(got, "|") != strings.Join(want.nodes, "|") {
			t.Errorf("%s nodes = %v, want %v", id, got, want.nodes)
		}
		if got := graphTestEdges(path); strings.Join(got, "|") != strings.Join(want.edges, "|") {
			t.Errorf("%s edges = %v, want %v", id, got, want.edges)
		}
		if path.Score != want.score || path.Severity != want.severity || path.Title != want.title || path.Summary != want.summary {
			t.Errorf("%s path = score:%d severity:%s title:%q summary:%q, want %d/%s/%q/%q", id, path.Score, path.Severity, path.Title, path.Summary, want.score, want.severity, want.title, want.summary)
		}
		containerNode, ok := graphNodeByKind(path, models.GraphNodeContainer)
		if !ok || containerNode.ID != want.container || containerNode.Metadata["image"] != want.image {
			t.Errorf("%s container node = (%+v, %t), want %s image %s", id, containerNode, ok, want.container, want.image)
		}
	}

	repeat := BuildAttackPaths("ws_1", input, AttackPathFilter{}, opts)
	firstJSON, firstErr := json.Marshal(response.Paths)
	repeatJSON, repeatErr := json.Marshal(repeat.Paths)
	if firstErr != nil || repeatErr != nil || string(firstJSON) != string(repeatJSON) {
		t.Fatalf("attack paths are not deterministic: %v / %v", firstErr, repeatErr)
	}
}

func TestGraphContainerCVEsUseExactContainerIdentity(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_cc", "web1", nil)
	makeSnap := func(ports []models.ListeningSocket) *models.Snapshot {
		snap := graphTestSnapshot("snap_cc", ports, models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "allow"})
		snap.Facts.Host.IPs = []string{"203.0.113.10"}
		snap.Facts.Docker = models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{ID: "web1234567890", Name: "web", Image: "nginx:1", State: "running", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 80, ContainerPort: 80, Protocol: "tcp"}}},
				{ID: "other1234567890", Name: "other", Image: "nginx:1", State: "running", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 81, ContainerPort: 81, Protocol: "tcp"}}},
			},
		}
		snap.Facts.CollectorReports = map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		}
		return snap
	}
	web := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, Process: "nginx", ContainerName: "web", ContainerID: "web1234567890", Public: true}
	other := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 81, Process: "nginx", ContainerName: "other", ContainerID: "other1234567890", Public: true}
	for _, tc := range []struct {
		name  string
		ports []models.ListeningSocket
	}{
		{"web first", []models.ListeningSocket{web, other}},
		{"other first", []models.ListeningSocket{other, web}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding := graphTestFinding("f_web_cve", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 0)
			finding.CVEIDs = []string{"CVE-2026-8200"}
			finding.Evidence = map[string]any{
				"package": "nginx", "container": "web", "container_id": "web1234567890", "exposed": true,
			}
			paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: makeSnap(tc.ports), Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
			if len(paths) != 1 {
				t.Fatalf("paths = %+v, want one container-attributed path", paths)
			}
			port, ok := graphNodeByKind(paths[0], models.GraphNodePort)
			if !ok || port.ID != "port:tcp/80" {
				t.Fatalf("container CVE port = %+v, want tcp/80 only", port)
			}
			for _, node := range paths[0].Nodes {
				if node.ID == "port:tcp/81" {
					t.Fatalf("container CVE leaked to other container listener: %+v", paths[0].Nodes)
				}
			}
		})
	}

	t.Run("host finding does not bind container listener", func(t *testing.T) {
		finding := graphTestFinding("f_host_cve", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 0)
		finding.CVEIDs = []string{"CVE-2026-8201"}
		finding.Evidence = map[string]any{"package": "nginx", "exposed": true}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: makeSnap([]models.ListeningSocket{web, other}), Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 0 {
			t.Fatalf("host finding bound container listeners: %+v", paths)
		}
	})

	t.Run("container finding does not use host loaded libraries", func(t *testing.T) {
		facts := loadedSocketFacts(now)
		facts.Host.IPs = []string{"203.0.113.10"}
		facts.Ports[0].ContainerName = "web"
		facts.Ports[0].ContainerID = "web1234567890"
		facts.Docker = models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{{
				ID: "web1234567890", Name: "web", Image: "nginx:1", State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443, Protocol: "tcp"}},
			}},
		}
		snap := &models.Snapshot{ID: "snap_cc_lib", Facts: facts}
		finding := graphTestFinding("f_container_lib", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 0)
		finding.CVEIDs = []string{"CVE-2026-8202"}
		finding.Evidence = map[string]any{
			"package": "openssl", "container": "web", "container_id": "web1234567890", "exposed": true,
		}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 0 {
			t.Fatalf("container finding inherited host loaded library: %+v", paths)
		}
	})
}

func TestGraphEntryNodeMergeDoesNotMutateIndividualPaths(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_merge_order", "web1", nil)
	makeInput := func(publicSeverity, privateSeverity models.Severity) GraphHostInput {
		snap := graphTestSnapshot("snap_merge_order", []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true},
			{Protocol: "tcp", BindAddress: "10.0.0.5", Port: 8443, Process: "app", Public: true},
		}, models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny",
			Rules: []models.FirewallRule{
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "8443", From: "anywhere"},
			},
		})
		snap.Facts.Host.IPs = []string{"203.0.113.10"}
		snap.Facts.CollectorReports = map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		}
		publicFinding := graphTestFinding("f_pub", RuleCVEPackage, models.CategoryCVE, publicSeverity, "nginx", 443)
		publicFinding.CVEIDs = []string{"CVE-2026-8301"}
		publicFinding.Evidence = map[string]any{"package": "nginx", "version": "1.0", "arch": "amd64", "exposed": true}
		privateFinding := graphTestFinding("f_priv", RuleCVEPackage, models.CategoryCVE, privateSeverity, "app", 8443)
		privateFinding.CVEIDs = []string{"CVE-2026-8302"}
		privateFinding.Evidence = map[string]any{"package": "app", "version": "1.0", "arch": "amd64", "exposed": true}
		return GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{publicFinding, privateFinding}}
	}
	for _, tc := range []struct {
		name            string
		public, private models.Severity
	}{
		{"public path first", models.SeverityCritical, models.SeverityLow},
		{"private path first", models.SeverityLow, models.SeverityCritical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			explanation := BuildHostRiskExplanation(makeInput(tc.public, tc.private), GraphOptions{Now: now})
			sawPublic, sawPrivate := false, false
			for _, path := range explanation.AttackPaths {
				if path.Kind != models.AttackPathInternetCVE {
					continue
				}
				entry, ok := graphNodeByKind(path, models.GraphNodeInternet)
				if !ok {
					t.Fatalf("path missing entry node: %+v", path)
				}
				switch entry.Metadata["exposure_scope"] {
				case ExposureScopePublicHostIP:
					sawPublic = true
					if entry.Label != "Internet" || entry.Metadata["exposure_scope"] != ExposureScopePublicHostIP {
						t.Fatalf("individual public path mutated by merge: %+v", entry)
					}
				case ExposureScopePrivateBind:
					sawPrivate = true
					if entry.Label != "External/Network" || entry.Metadata["exposure_scope"] != ExposureScopePrivateBind {
						t.Fatalf("individual private path mutated by merge: %+v", entry)
					}
				}
			}
			if !sawPublic || !sawPrivate {
				t.Fatalf("paths public=%t private=%t, want both: %+v", sawPublic, sawPrivate, explanation.AttackPaths)
			}
			var merged *models.GraphNode
			for i := range explanation.Nodes {
				if explanation.Nodes[i].ID == "internet" {
					merged = &explanation.Nodes[i]
				}
			}
			if merged == nil || merged.Label != "External/Network" || merged.Metadata["exposure_scope"] != ExposureScopePrivateBind {
				t.Fatalf("merged entry node = %+v, want conservative private_bind scope", merged)
			}
		})
	}
}

func TestGraphMisconfigVectorsSeparateProtocolAndListenerIdentity(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_mv", "web1", nil)
	t.Run("protocol separation", func(t *testing.T) {
		snap := graphTestSnapshot("snap_mv_proto", []models.ListeningSocket{
			{Protocol: "udp", BindAddress: "10.0.0.5", Port: 2375, PID: 200, Process: "other", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd", Public: true},
		}, models.FirewallPosture{Backend: "ufw", Active: false})
		tcpFinding := graphTestFinding("f_tcp", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "dockerd", 2375)
		tcpFinding.Evidence = map[string]any{"protocol": "tcp", "bind_address": "0.0.0.0", "pid": 100, "process": "dockerd"}
		udpFinding := graphTestFinding("f_udp", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "other", 2375)
		udpFinding.Evidence = map[string]any{"protocol": "udp", "bind_address": "10.0.0.5", "pid": 200, "process": "other"}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{tcpFinding, udpFinding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 2 {
			t.Fatalf("paths = %+v, want separate tcp and udp sensitive vectors", paths)
		}
		byFinding := map[string]string{}
		for _, path := range paths {
			if len(path.FindingIDs) != 1 {
				t.Fatalf("path findings = %v, want one per protocol", path.FindingIDs)
			}
			port, ok := graphNodeByKind(path, models.GraphNodePort)
			if !ok {
				t.Fatalf("path missing port node: %+v", path)
			}
			byFinding[path.FindingIDs[0]] = port.ID
		}
		if byFinding["f_tcp"] != "port:tcp/2375" || byFinding["f_udp"] != "port:udp/2375" {
			t.Fatalf("protocol path ports = %v, want tcp/2375 and udp/2375", byFinding)
		}
	})

	t.Run("bind pid and process identity", func(t *testing.T) {
		snap := graphTestSnapshot("snap_mv_identity", []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "10.0.0.5", Port: 2375, PID: 300, Process: "other", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, PID: 100, Process: "dockerd", Public: true},
		}, models.FirewallPosture{Backend: "ufw", Active: false})
		finding := graphTestFinding("f_identity", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "dockerd", 2375)
		finding.Evidence = map[string]any{"protocol": "tcp", "bind_address": "0.0.0.0", "pid": 100, "process": "dockerd"}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 1 {
			t.Fatalf("paths = %+v, want one sensitive path", paths)
		}
		port, ok := graphNodeByKind(paths[0], models.GraphNodePort)
		if !ok || port.ID != "port:tcp/2375" || port.Metadata["bind_address"] != "0.0.0.0" || port.Metadata["process"] != "dockerd" {
			t.Fatalf("port node = %+v, want matching bind/process listener", port)
		}
	})
}

func TestGraphLoadedLibraryAttributesObservedListener(t *testing.T) {
	now := graphTestNow()
	facts := loadedSocketFacts(now)
	facts.Host.IPs = []string{"203.0.113.10"}
	facts.Firewall = models.FirewallPosture{
		Backend: "ufw", Active: true, DefaultInbound: "deny",
		Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
	}
	snap := &models.Snapshot{ID: "snap_lib_listener", Facts: facts}
	host := graphTestHost("host_lib_listener", "web1", nil)
	finding := graphTestFinding("f_openssl", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 0)
	finding.CVEIDs = []string{"CVE-2026-9100"}
	finding.Evidence = map[string]any{"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true}
	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 1 {
		t.Fatalf("paths = %+v, want one loaded-library path", paths)
	}
	path := paths[0]
	if path.Title != "Internet-exposed nginx loads vulnerable openssl (1 known vulnerabilities)" {
		t.Fatalf("title = %q", path.Title)
	}
	if path.Summary != "web1 reaches nginx on tcp/443 and depends on package openssl" {
		t.Fatalf("summary = %q", path.Summary)
	}
	wantID := "ap_" + Fingerprint(host.ID, models.AttackPathInternetCVE, "openssl")[:16]
	if path.ID != wantID {
		t.Fatalf("path id = %s, want stable %s", path.ID, wantID)
	}
	packageNode, ok := graphNodeByKind(path, models.GraphNodePackage)
	if !ok || packageNode.ID != "package:openssl" {
		t.Fatalf("package node = %+v, want package:openssl", packageNode)
	}
	serviceNode, ok := graphNodeByKind(path, models.GraphNodeService)
	if !ok || serviceNode.ID != "service:nginx" {
		t.Fatalf("service node = %+v, want observed listener service:nginx", serviceNode)
	}
	for _, node := range path.Nodes {
		if node.ID == "service:openssl" {
			t.Fatalf("library package claimed as listener: %+v", path.Nodes)
		}
	}
}

func TestGraphLoadedLibraryPropagatesResolvedVersionArch(t *testing.T) {
	now := graphTestNow()
	facts := loadedSocketFacts(now)
	facts.Host.IPs = []string{"203.0.113.10"}
	facts.Firewall = models.FirewallPosture{
		Backend: "ufw", Active: true, DefaultInbound: "deny",
		Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
	}
	snap := &models.Snapshot{ID: "snap_lib_prop", Facts: facts}
	host := graphTestHost("host_lib_prop", "web1", nil)
	empty := graphTestFinding("f_empty", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 0)
	empty.CVEIDs = []string{"CVE-2026-9200"}
	empty.Evidence = map[string]any{"package": "openssl", "exposed": true}
	b := newGraphBuilder(GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{empty}}, GraphOptions{Now: now})
	resolved := b.resolvedSocketsForFinding(empty, "openssl", "openssl")
	if len(resolved) != 1 || resolved[0].linkage != ExposureLinkageLoadedLibrary || resolved[0].version != "3.0.13" || resolved[0].arch != "amd64" || resolved[0].socket.Port != 443 {
		t.Fatalf("resolved sockets = %+v, want loaded library with propagated version/arch", resolved)
	}
	explicit := graphTestFinding("f_explicit", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "openssl", 0)
	explicit.CVEIDs = []string{"CVE-2026-9201"}
	explicit.Evidence = map[string]any{"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true}
	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{empty, explicit}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 1 || len(paths[0].FindingIDs) != 2 {
		t.Fatalf("paths = %+v, want resolved version/arch to group with explicit finding", paths)
	}
}

func TestGraphHostPackageFindingNeverInheritsContainerOwner(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_alpha", "web1", nil)
	facts := loadedSocketFacts(now)
	facts.Host.IPs = []string{"203.0.113.10"}
	facts.Docker = models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{{
			ID: "alpha1234567890abcdef", Name: "alpha", Image: "nginx:1", State: "running",
		}},
	}
	facts.Ports = append(facts.Ports, models.ListeningSocket{
		Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, PID: 200,
		Process: "docker-proxy", ContainerName: "alpha", ContainerID: "alpha1234567890abcdef", Public: true,
	})
	snap := &models.Snapshot{ID: "snap_alpha", Facts: facts}
	finding := graphTestFinding("f_alpha_host_pkg", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "alpha", 0)
	finding.CVEIDs = []string{"CVE-2026-9100"}
	finding.Evidence = map[string]any{
		"package": "openssl", "version": "3.0.13", "arch": "amd64", "exposed": true, "port": 443, "pid": 100,
	}
	paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	if len(paths) != 1 {
		t.Fatalf("paths = %+v, want one verified host library path", paths)
	}
	port, ok := graphNodeByKind(paths[0], models.GraphNodePort)
	if !ok || port.ID != "port:tcp/443" {
		t.Fatalf("port node = %+v, want host port:tcp/443", port)
	}
	for _, node := range paths[0].Nodes {
		if node.ID == "port:tcp/8080" || node.ID == "container:alpha" {
			t.Fatalf("host package finding inherited container listener: %+v", paths[0].Nodes)
		}
	}
}

func TestGraphDockerFindingsRejectUnverifiedContainerIdentity(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_docker_identity", "web1", nil)
	build := func(containers []models.DockerContainer, socket models.ListeningSocket, finding models.Finding) []models.AttackPath {
		t.Helper()
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Docker:   models.DockerPosture{Available: true, Containers: containers},
			Ports:    []models.ListeningSocket{socket},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := &models.Snapshot{ID: "snap_docker_identity", Facts: facts}
		return BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
	}
	t.Run("conflicting id and name", func(t *testing.T) {
		containers := []models.DockerContainer{
			{ID: "web1234567890abcdef", Name: "web", Image: "nginx:1", State: "running"},
			{ID: "other1234567890abcdef", Name: "other", Image: "nginx:1", State: "running"},
		}
		socket := models.ListeningSocket{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "docker-proxy", Public: true,
			ContainerID: "web1234567890abcdef", ContainerName: "other",
		}
		finding := graphTestFinding("f_conflict", RuleDockerPrivileged, models.CategoryDocker, models.SeverityHigh, "other", 0)
		finding.Evidence = map[string]any{"container": "other", "container_id": "other1234567890abcdef"}
		if paths := build(containers, socket, finding); len(paths) != 0 {
			t.Fatalf("conflicting container identity produced paths: %+v", paths)
		}
	})
	t.Run("ambiguous id prefix", func(t *testing.T) {
		containers := []models.DockerContainer{
			{ID: "abcdef111111", Name: "one", Image: "nginx:1", State: "running"},
			{ID: "abcdef222222", Name: "two", Image: "nginx:1", State: "running"},
		}
		socket := models.ListeningSocket{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "docker-proxy", Public: true,
			ContainerID: "abcdef", ContainerName: "one",
		}
		finding := graphTestFinding("f_ambiguous", RuleDockerPrivileged, models.CategoryDocker, models.SeverityHigh, "one", 0)
		finding.Evidence = map[string]any{"container": "one"}
		if paths := build(containers, socket, finding); len(paths) != 0 {
			t.Fatalf("ambiguous container identity produced paths: %+v", paths)
		}
	})
	t.Run("stale docker finding", func(t *testing.T) {
		containers := []models.DockerContainer{{
			ID: "web1234567890abcdef", Name: "web", Image: "nginx:1", State: "running", Privileged: true,
		}}
		socket := models.ListeningSocket{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "docker-proxy", Public: true,
			ContainerID: "web1234567890abcdef", ContainerName: "web",
		}
		staleID := graphTestFinding("f_stale_id", RuleToxicPublicDocker, models.CategoryToxicCombo, models.SeverityCritical, "web", 9443)
		staleID.Evidence = map[string]any{"container": "web", "container_id": "old1234567890abcdef", "port": 9443}
		if paths := build(containers, socket, staleID); len(paths) != 0 {
			t.Fatalf("stale container id produced paths: %+v", paths)
		}
		stalePort := graphTestFinding("f_stale_port", RuleToxicPublicDocker, models.CategoryToxicCombo, models.SeverityCritical, "web", 9443)
		stalePort.Evidence = map[string]any{"container": "web", "container_id": "web1234567890abcdef", "port": 9443}
		if paths := build(containers, socket, stalePort); len(paths) != 0 {
			t.Fatalf("stale docker port produced paths: %+v", paths)
		}
		valid := graphTestFinding("f_valid_docker", RuleToxicPublicDocker, models.CategoryToxicCombo, models.SeverityCritical, "web", 8080)
		valid.Evidence = map[string]any{"container": "web", "container_id": "web1234567890abcdef", "port": 8080}
		if paths := build(containers, socket, valid); len(paths) != 1 {
			t.Fatalf("valid docker finding paths = %+v, want one", paths)
		}
	})
}

func TestGraphMisconfigVectorsSeparateProcessAndContainerIdentities(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_vector_identity", "web1", nil)
	t.Run("pidless listeners with distinct processes", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, Process: "dockerd", Public: true},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2375, Process: "node", Public: true},
			},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := &models.Snapshot{ID: "snap_sensitive_processes", Facts: facts}
		f1 := graphTestFinding("f_dockerd", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "dockerd", 2375)
		f1.Evidence = map[string]any{"protocol": "tcp", "bind_address": "0.0.0.0", "process": "dockerd"}
		f2 := graphTestFinding("f_node", RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, "node", 2375)
		f2.Evidence = map[string]any{"protocol": "tcp", "bind_address": "0.0.0.0", "process": "node"}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{f1, f2}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 2 || paths[0].ID == paths[1].ID {
			t.Fatalf("paths = %+v, want two distinct sensitive paths", paths)
		}
	})
	t.Run("distinct container owners sharing endpoint", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Docker: models.DockerPosture{
				Available: true,
				Containers: []models.DockerContainer{
					{ID: "web1234567890", Name: "web", Image: "nginx:1", State: "running"},
					{ID: "other1234567890", Name: "other", Image: "nginx:1", State: "running"},
				},
			},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true, ContainerName: "web", ContainerID: "web1234567890"},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true, ContainerName: "other", ContainerID: "other1234567890"},
			},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		}
		snap := &models.Snapshot{ID: "snap_cve_owners", Facts: facts}
		fWeb := graphTestFinding("f_web_owner", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 0)
		fWeb.CVEIDs = []string{"CVE-2026-9301"}
		fWeb.Evidence = map[string]any{
			"package": "nginx", "version": "1.0", "arch": "amd64", "container": "web", "container_id": "web1234567890", "exposed": true,
		}
		fOther := graphTestFinding("f_other_owner", RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "nginx", 0)
		fOther.CVEIDs = []string{"CVE-2026-9302"}
		fOther.Evidence = map[string]any{
			"package": "nginx", "version": "1.0", "arch": "amd64", "container": "other", "container_id": "other1234567890", "exposed": true,
		}
		paths := BuildAttackPaths("ws", []GraphHostInput{{Host: host, Snapshot: snap, Findings: []models.Finding{fWeb, fOther}}}, AttackPathFilter{}, GraphOptions{Now: now}).Paths
		if len(paths) != 2 || paths[0].ID == paths[1].ID {
			t.Fatalf("paths = %+v, want two distinct container CVE paths", paths)
		}
	})
}
