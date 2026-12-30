package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var _ OSVBatchReporter = (*OSVClient)(nil)

func TestPriorityResolveAssetCriticality(t *testing.T) {
	serverHost := func(tags map[string]string) models.Host {
		sources := make(map[string]string, len(tags))
		for key := range tags {
			sources[key] = models.TagSourceServer
		}
		return models.Host{Tags: tags, TagSources: sources}
	}

	primaryKeys := []string{"criticality", "asset_criticality", "tier", "asset_tier", "importance"}
	primaryValues := []struct {
		value string
		tier  string
		delta int
	}{
		{"critical", "critical", 15},
		{"tier0", "critical", 15},
		{"tier-0", "critical", 15},
		{"t0", "critical", 15},
		{"p0", "critical", 15},
		{"crown-jewel", "critical", 15},
		{"crown_jewel", "critical", 15},
		{"mission-critical", "critical", 15},
		{"mission_critical", "critical", 15},
		{"high", "high", 8},
		{"tier1", "high", 8},
		{"tier-1", "high", 8},
		{"t1", "high", 8},
		{"p1", "high", 8},
		{"medium", "medium", 0},
		{"standard", "medium", 0},
		{"tier2", "medium", 0},
		{"tier-2", "medium", 0},
		{"t2", "medium", 0},
		{"p2", "medium", 0},
		{"low", "low", -8},
		{"tier3", "low", -8},
		{"tier-3", "low", -8},
		{"t3", "low", -8},
		{"p3", "low", -8},
	}
	for _, key := range primaryKeys {
		for _, tc := range primaryValues {
			got := ResolveAssetCriticality(serverHost(map[string]string{key: tc.value}))
			if got.Tier != tc.tier || got.Delta != tc.delta || got.Key != key || got.Value != tc.value {
				t.Fatalf("key=%s value=%s => %+v, want tier=%s delta=%d", key, tc.value, got, tc.tier, tc.delta)
			}
		}
	}

	secondaryValues := []struct {
		value string
		tier  string
		delta int
	}{
		{"prod", "high", 8},
		{"production", "high", 8},
		{"staging", "medium", 0},
		{"stage", "medium", 0},
		{"preprod", "medium", 0},
		{"pre-prod", "medium", 0},
		{"uat", "medium", 0},
		{"dev", "low", -8},
		{"development", "low", -8},
		{"test", "low", -8},
		{"testing", "low", -8},
		{"sandbox", "low", -8},
		{"qa", "low", -8},
	}
	for _, key := range []string{"env", "environment"} {
		for _, tc := range secondaryValues {
			got := ResolveAssetCriticality(serverHost(map[string]string{key: tc.value}))
			if got.Tier != tc.tier || got.Delta != tc.delta || got.Key != key || got.Value != tc.value {
				t.Fatalf("secondary key=%s value=%s => %+v, want tier=%s delta=%d", key, tc.value, got, tc.tier, tc.delta)
			}
		}
	}

	trimmed := ResolveAssetCriticality(serverHost(map[string]string{" Criticality ": "  CRITICAL "}))
	if trimmed.Tier != "critical" || trimmed.Delta != 15 || trimmed.Key != "criticality" || trimmed.Value != "critical" {
		t.Fatalf("trimmed criticality = %+v", trimmed)
	}

	precedence := ResolveAssetCriticality(serverHost(map[string]string{"criticality": "low", "env": "prod"}))
	if precedence.Tier != "low" || precedence.Delta != -8 || precedence.Key != "criticality" {
		t.Fatalf("primary precedence = %+v, want low -8", precedence)
	}

	fallback := ResolveAssetCriticality(serverHost(map[string]string{"criticality": "mystery", "env": "prod"}))
	if fallback.Tier != "high" || fallback.Delta != 8 || fallback.Key != "env" {
		t.Fatalf("secondary fallback = %+v, want env high +8", fallback)
	}

	colliding := ResolveAssetCriticality(serverHost(map[string]string{"Tier": "high", "tier": "critical"}))
	if colliding.Tier != "critical" || colliding.Delta != 15 {
		t.Fatalf("case collision delta = %+v, want critical", colliding)
	}
	rawTie := ResolveAssetCriticality(serverHost(map[string]string{"criticality": "high", "Criticality": "tier1"}))
	if rawTie.Tier != "high" || rawTie.Delta != 8 || rawTie.Key != "criticality" || rawTie.Value != "tier1" {
		t.Fatalf("raw key tie = %+v, want Criticality tier1", rawTie)
	}
	normKeyTie := ResolveAssetCriticality(serverHost(map[string]string{"tier": "high", "importance": "high"}))
	if normKeyTie.Key != "importance" || normKeyTie.Tier != "high" || normKeyTie.Delta != 8 {
		t.Fatalf("norm key tie = %+v, want importance", normKeyTie)
	}

	spoofHost := models.Host{
		Tags:       map[string]string{"criticality": "critical", "tier": "tier0", "env": "prod"},
		TagSources: map[string]string{"criticality": models.TagSourceAgent, "tier": models.TagSourceAgent, "env": models.TagSourceAgent},
	}
	if got := ResolveAssetCriticality(spoofHost); got != (AssetCriticality{}) {
		t.Fatalf("agent spoof elevated criticality: %+v", got)
	}
	missingSources := models.Host{Tags: map[string]string{"criticality": "critical", "env": "prod"}}
	if got := ResolveAssetCriticality(missingSources); got != (AssetCriticality{}) {
		t.Fatalf("nil TagSources did not fail closed: %+v", got)
	}
	unknownSource := models.Host{
		Tags:       map[string]string{"criticality": "critical"},
		TagSources: map[string]string{"criticality": "forged"},
	}
	if got := ResolveAssetCriticality(unknownSource); got != (AssetCriticality{}) {
		t.Fatalf("unknown source tag was trusted: %+v", got)
	}
	mixed := models.Host{
		Tags:       map[string]string{"criticality": "critical", "env": "dev"},
		TagSources: map[string]string{"criticality": models.TagSourceAgent, "env": models.TagSourceServer},
	}
	if got := ResolveAssetCriticality(mixed); got.Tier != "low" || got.Delta != -8 || got.Key != "env" {
		t.Fatalf("mixed provenance = %+v, want server env dev low -8", got)
	}
}

func TestPriorityComputeAttackPathPriority(t *testing.T) {
	criticalHost := models.Host{Tags: map[string]string{"criticality": "critical"}, TagSources: map[string]string{"criticality": models.TagSourceServer}}
	lowHost := models.Host{Tags: map[string]string{"criticality": "low"}, TagSources: map[string]string{"criticality": models.TagSourceServer}}
	highHost := models.Host{Tags: map[string]string{"criticality": "high"}, TagSources: map[string]string{"criticality": models.TagSourceServer}}
	untagged := models.Host{Tags: map[string]string{"criticality": "critical"}}

	cases := []struct {
		name      string
		base      int
		host      models.Host
		wantScore int
		wantDelta int
	}{
		{"untagged", 73, untagged, 73, 0},
		{"critical", 10, criticalHost, 25, 15},
		{"critical clamp max", 90, criticalHost, 100, 15},
		{"low clamp min", 5, lowHost, 1, -8},
		{"high", 42, highHost, 50, 8},
		{"zero base", 0, criticalHost, 0, 15},
		{"negative base", -5, criticalHost, 0, 15},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, version, crit := ComputeAttackPathPriority(tc.base, tc.host)
			if score != tc.wantScore || version != PriorityScoreVersion || crit.Delta != tc.wantDelta {
				t.Fatalf("ComputeAttackPathPriority(%d) = (%d, %s, %+v), want score=%d delta=%d", tc.base, score, version, crit, tc.wantScore, tc.wantDelta)
			}
		})
	}
}

func TestPriorityComputeTriageHostPriority(t *testing.T) {
	criticalHost := models.Host{Tags: map[string]string{"criticality": "critical"}, TagSources: map[string]string{"criticality": models.TagSourceServer}}
	lowHost := models.Host{Tags: map[string]string{"criticality": "low"}, TagSources: map[string]string{"criticality": models.TagSourceServer}}
	untagged := models.Host{}

	notAffected, version, crit := ComputeTriageHostPriority(models.VerdictNotAffected, &models.TriageAdvisory{Severity: models.SeverityCritical, KEV: true, EPSSScore: 0.5}, criticalHost)
	if notAffected != 0 || version != PriorityScoreVersion || crit.Tier != "critical" || crit.Delta != 15 {
		t.Fatalf("not affected priority = (%d, %s, %+v), want 0/v1/critical", notAffected, version, crit)
	}

	cases := []struct {
		name      string
		verdict   models.TriageVerdict
		advisory  *models.TriageAdvisory
		host      models.Host
		wantScore int
	}{
		{"exploitable no advisory", models.VerdictExploitableNow, nil, untagged, 55},
		{"internal high", models.VerdictInternalOnly, &models.TriageAdvisory{Severity: models.SeverityHigh}, untagged, 47},
		{"mitigated medium", models.VerdictPresentMitigated, &models.TriageAdvisory{Severity: models.SeverityMedium}, untagged, 21},
		{"max composite clamp", models.VerdictExploitableNow, &models.TriageAdvisory{Severity: models.SeverityCritical, KEV: true, EPSSScore: 0.20}, criticalHost, 100},
		{"epss threshold ten", models.VerdictInternalOnly, &models.TriageAdvisory{Severity: models.SeverityLow, EPSSScore: 0.10}, criticalHost, 57},
		{"epss below threshold", models.VerdictExploitableNow, &models.TriageAdvisory{Severity: models.SeverityHigh, EPSSScore: 0.099}, untagged, 67},
		{"low asset delta", models.VerdictPresentMitigated, nil, lowHost, 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, gotVersion, _ := ComputeTriageHostPriority(tc.verdict, tc.advisory, tc.host)
			if score != tc.wantScore || gotVersion != PriorityScoreVersion {
				t.Fatalf("priority = (%d, %s), want (%d, %s)", score, gotVersion, tc.wantScore, PriorityScoreVersion)
			}
		})
	}
}

func priorityTestGraphInput(id, hostname string, tags, sources map[string]string, ips []string) GraphHostInput {
	now := graphTestNow()
	host := models.Host{
		ID:          id,
		WorkspaceID: "ws_1",
		Hostname:    hostname,
		IPs:         ips,
		Tags:        tags,
		TagSources:  sources,
		Status:      models.HostStatusOnline,
	}
	snap := &models.Snapshot{
		ID:          "snap_" + id,
		WorkspaceID: "ws_1",
		HostID:      id,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: hostname, IPs: ips},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true,
			}},
			Firewall: models.FirewallPosture{
				Backend: "ufw", Active: true, DefaultInbound: "deny",
				Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
			},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {
					Status:          models.CollectorStatusComplete,
					Authoritative:   true,
					CoverageVersion: models.CurrentCoverageVersion,
					CollectedAt:     now,
				},
			},
		},
	}
	finding := models.Finding{
		ID:          "f_" + id,
		WorkspaceID: "ws_1",
		Fingerprint: "f_" + id,
		RuleID:      RuleCVEPackage,
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "vulnerable package",
		Service:     "nginx",
		Port:        443,
		CVEIDs:      []string{"CVE-2024-1111"},
		Remediation: "patch nginx",
		Evidence:    map[string]any{"exposed": true},
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	return GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{finding}}
}

func TestPriorityUntaggedBuildAttackPathsParity(t *testing.T) {
	now := graphTestNow()
	inputs := []GraphHostInput{
		priorityTestGraphInput("host_b", "web2", map[string]string{"criticality": "critical"}, nil, []string{"203.0.113.10"}),
		priorityTestGraphInput("host_a", "web1", map[string]string{"env": "prod"}, nil, []string{"203.0.113.11"}),
	}
	response := BuildAttackPaths("ws_1", inputs, AttackPathFilter{}, GraphOptions{Now: now})
	if len(response.Paths) != 2 {
		t.Fatalf("paths = %d, want 2", len(response.Paths))
	}
	for _, path := range response.Paths {
		if path.PriorityScore != path.Score || path.PriorityVersion != PriorityScoreVersion {
			t.Fatalf("untagged path priority = %d/%s score=%d, want parity", path.PriorityScore, path.PriorityVersion, path.Score)
		}
	}
	if response.Paths[0].Hostname != "web1" || response.Paths[1].Hostname != "web2" {
		t.Fatalf("untagged order = %s, %s; want web1, web2", response.Paths[0].Hostname, response.Paths[1].Hostname)
	}
}

func TestPrioritySaturatedTieBreaksByServerCriticality(t *testing.T) {
	now := graphTestNow()
	opts := GraphOptions{
		IsKEV:     func(string) bool { return true },
		EPSSScore: func(string) float64 { return 0.42 },
		Now:       now,
	}
	saturate := func(input GraphHostInput) GraphHostInput {
		finding := input.Findings[0]
		finding.Severity = models.SeverityCritical
		finding.KEV = true
		finding.Evidence["privileged"] = true
		input.Findings = []models.Finding{finding}
		return input
	}
	critical := saturate(priorityTestGraphInput("host_crit", "z-critical", map[string]string{"criticality": "critical"}, map[string]string{"criticality": models.TagSourceServer}, []string{"203.0.113.10"}))
	plain := saturate(priorityTestGraphInput("host_plain", "a-plain", nil, nil, []string{"203.0.113.11"}))
	response := BuildAttackPaths("ws_1", []GraphHostInput{plain, critical}, AttackPathFilter{}, opts)
	if len(response.Paths) != 2 {
		t.Fatalf("paths = %d, want 2", len(response.Paths))
	}
	for _, path := range response.Paths {
		if path.Score != 100 || path.PriorityScore != 100 {
			t.Fatalf("saturated path score/priority = %d/%d, want 100/100", path.Score, path.PriorityScore)
		}
	}
	if response.Paths[0].Hostname != "z-critical" || response.Paths[1].Hostname != "a-plain" {
		t.Fatalf("saturated tie order = %s, %s; want z-critical then a-plain", response.Paths[0].Hostname, response.Paths[1].Hostname)
	}
}

func TestPriorityCloudNATParity(t *testing.T) {
	now := graphTestNow()
	public := BuildAttackPaths("ws_1", []GraphHostInput{
		priorityTestGraphInput("host_pub", "web1", nil, nil, []string{"203.0.113.10"}),
	}, AttackPathFilter{}, GraphOptions{Now: now})
	nat := BuildAttackPaths("ws_1", []GraphHostInput{
		priorityTestGraphInput("host_nat", "web1", nil, nil, []string{"10.0.0.5"}),
	}, AttackPathFilter{}, GraphOptions{Now: now})
	if len(public.Paths) != 1 || len(nat.Paths) != 1 {
		t.Fatalf("paths public=%d nat=%d, want 1 each", len(public.Paths), len(nat.Paths))
	}
	pubPath, natPath := public.Paths[0], nat.Paths[0]
	if pubPath.Score != natPath.Score || pubPath.Severity != natPath.Severity || pubPath.PriorityScore != natPath.PriorityScore {
		t.Fatalf("cloud-NAT parity mismatch: public=%d/%s/%d nat=%d/%s/%d",
			pubPath.Score, pubPath.Severity, pubPath.PriorityScore,
			natPath.Score, natPath.Severity, natPath.PriorityScore)
	}
	if pubPath.PriorityScore != pubPath.Score || natPath.PriorityVersion != PriorityScoreVersion {
		t.Fatalf("cloud-NAT priority parity = public %d/%d nat %d/%s", pubPath.PriorityScore, pubPath.Score, natPath.PriorityScore, natPath.PriorityVersion)
	}
	scopeOf := func(path models.AttackPath) string {
		for _, node := range path.Nodes {
			if node.Kind == models.GraphNodeInternet {
				scope, _ := node.Metadata["exposure_scope"].(string)
				return scope
			}
		}
		return ""
	}
	if scopeOf(pubPath) != ExposureScopePublicHostIP || scopeOf(natPath) != ExposureScopeWildcardPrivateHostIP {
		t.Fatalf("cloud-NAT scopes public=%s nat=%s", scopeOf(pubPath), scopeOf(natPath))
	}
}

func priorityTestTriageFacts(hostname string, ips []string) models.SnapshotFacts {
	now := time.Now().UTC()
	complete := models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		Authoritative:   true,
		CoverageVersion: models.CurrentCoverageVersion,
		CollectedAt:     now,
	}
	return models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: hostname, IPs: ips},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg", Arch: "amd64"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true}},
		Firewall: models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny",
			Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
		},
		CollectorReports: map[string]models.CollectorReport{
			"firewall": complete,
			"ports":    complete,
			"packages": complete,
		},
	}
}

func priorityTestTriageInput(id, hostname string, tags, sources map[string]string, facts models.SnapshotFacts) TriageHostInput {
	return TriageHostInput{
		Host: models.Host{
			ID:         id,
			Hostname:   hostname,
			Status:     models.HostStatusOnline,
			Tags:       tags,
			TagSources: sources,
		},
		Snapshot: &models.Snapshot{ID: "snap_" + id, Facts: facts},
	}
}

func TestPriorityTriageEvaluateParityAndSorting(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	hosts := []TriageHostInput{
		priorityTestTriageInput("h_z", "dup", nil, nil, priorityTestTriageFacts("dup", []string{"203.0.113.10"})),
		priorityTestTriageInput("h_a", "DUP", map[string]string{"criticality": "low"}, nil, priorityTestTriageFacts("DUP", []string{"203.0.113.11"})),
		priorityTestTriageInput("h_beta", "beta", nil, nil, priorityTestTriageFacts("beta", []string{"203.0.113.12"})),
		priorityTestTriageInput("h_gamma", "gamma", map[string]string{"criticality": "critical"}, map[string]string{"criticality": models.TagSourceServer}, priorityTestTriageFacts("gamma", []string{"203.0.113.13"})),
	}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "2.0"}, hosts)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if len(response.Hosts) != 4 {
		t.Fatalf("hosts = %d, want 4", len(response.Hosts))
	}
	wantOrder := []string{"gamma", "beta", "dup", "DUP"}
	wantIDs := []string{"h_gamma", "h_beta", "h_z", "h_a"}
	for i, result := range response.Hosts {
		if result.Hostname != wantOrder[i] || result.HostID != wantIDs[i] {
			t.Fatalf("host[%d] = %s/%s, want %s/%s", i, result.Hostname, result.HostID, wantOrder[i], wantIDs[i])
		}
		if result.Verdict != models.VerdictExploitableNow || result.PriorityVersion != PriorityScoreVersion {
			t.Fatalf("host %s verdict/version = %s/%s", result.HostID, result.Verdict, result.PriorityVersion)
		}
		wantScore := 67
		if result.HostID == "h_gamma" {
			wantScore = 82
		}
		if result.PriorityScore != wantScore {
			t.Fatalf("host %s priority = %d, want %d", result.HostID, result.PriorityScore, wantScore)
		}
	}

	plain := []TriageHostInput{
		priorityTestTriageInput("plain_2", "alpha", nil, nil, priorityTestTriageFacts("alpha", []string{"203.0.113.20"})),
		priorityTestTriageInput("plain_1", "ALPHA", nil, nil, priorityTestTriageFacts("ALPHA", []string{"203.0.113.21"})),
	}
	plainResp, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "2.0"}, plain)
	if err != nil {
		t.Fatalf("plain Evaluate error: %v", err)
	}
	if len(plainResp.Hosts) != 2 || plainResp.Hosts[0].HostID != "plain_2" || plainResp.Hosts[1].HostID != "plain_1" {
		t.Fatalf("stable folded hostname order = %+v", plainResp.Hosts)
	}
	for _, result := range plainResp.Hosts {
		if result.PriorityScore != 67 || result.PriorityVersion != PriorityScoreVersion {
			t.Fatalf("plain result priority = %d/%s, want 67/v1", result.PriorityScore, result.PriorityVersion)
		}
	}
}

func TestPriorityTriageNotAffectedZeroJSONAndNilSnapshot(t *testing.T) {
	engine := NewTriageEngine(TriageOptions{OfflineOnly: true})
	host := TriageHostInput{
		Host: models.Host{
			ID:         "host_nil",
			Hostname:   "nil-host",
			Status:     models.HostStatusOnline,
			Tags:       map[string]string{"criticality": "critical"},
			TagSources: map[string]string{"criticality": models.TagSourceServer},
		},
	}
	response, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "2.0"}, []TriageHostInput{host})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	result := response.Hosts[0]
	if result.Verdict != models.VerdictUnknown || result.PriorityScore != 0 || result.PriorityVersion != PriorityScoreVersion {
		t.Fatalf("nil snapshot result = %+v, want unknown/0/v1", result)
	}
	if response.Summary.Unknown != 1 || response.Summary.NotAffected != 0 || len(response.Warnings) == 0 {
		t.Fatalf("nil snapshot summary/warnings = (%+v, %v), want unknown=1 not_affected=0 with warning", response.Summary, response.Warnings)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if strings.Contains(string(raw), `"priority_score"`) {
		t.Fatalf("zero priority score must be omitted: %s", raw)
	}
	if !strings.Contains(string(raw), `"priority_version":"v1"`) {
		t.Fatalf("priority_version missing: %s", raw)
	}

	patchedHost := priorityTestTriageInput("host_patched", "patched", map[string]string{"criticality": "critical"}, map[string]string{"criticality": models.TagSourceServer}, priorityTestTriageFacts("patched", []string{"203.0.113.30"}))
	facts := patchedHost.Snapshot.Facts
	facts.Packages[0].Version = "3.0"
	patchedHost.Snapshot.Facts = facts
	patchedResp, err := engine.Evaluate(context.Background(), models.TriageRequest{Package: "nginx", VersionLT: "2.0"}, []TriageHostInput{patchedHost})
	if err != nil {
		t.Fatalf("patched Evaluate error: %v", err)
	}
	patched := patchedResp.Hosts[0]
	if patched.Verdict != models.VerdictNotAffected || patched.PriorityScore != 0 || patched.PriorityVersion != PriorityScoreVersion {
		t.Fatalf("patched result = %+v, want not_affected/0/v1", patched)
	}
}

func priorityTestCompleteOSVVuln(id, pkgName string, aliases ...string) osvVuln {
	return osvVuln{
		ID:               id,
		Summary:          "summary " + id,
		Aliases:          aliases,
		DatabaseSpecific: map[string]any{"severity": "HIGH"},
		Affected: []osvAffected{{
			Package: osvAffectedPackage{Ecosystem: "Ubuntu:24.04", Name: pkgName},
			Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}},
		}},
	}
}

func priorityTestWriteOSVBatch(t *testing.T, w http.ResponseWriter, payload osvBatchRequest, build func(query osvQuerySpec) osvBatchResult) {
	t.Helper()
	results := make([]osvBatchResult, len(payload.Queries))
	for i, query := range payload.Queries {
		results[i] = build(query)
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(osvBatchResponse{Results: results}); err != nil {
		t.Errorf("encode batch response: %v", err)
	}
}

func TestOSVQueryBatchReportBundleErrorAndExpired(t *testing.T) {
	bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
		ID:       "CVE-2025-BUNDLE",
		Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{
			Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
		}},
	}}}
	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}

	t.Run("combined error recorded", func(t *testing.T) {
		client := NewOSVClient("http://127.0.0.1:1", nil)
		client.SetOfflineBundle(bundle, false)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, report, err := client.QueryBatchReport(ctx, []models.PackageInfo{pkg})
		if err == nil {
			t.Fatal("expected canceled context error")
		}
		if !report.BundleEvaluated || report.BundleErr == nil {
			t.Fatalf("combined bundle error was swallowed: %+v", report)
		}
	})

	t.Run("airgap expired", func(t *testing.T) {
		client := NewOSVClient("http://127.0.0.1:1", nil)
		client.SetOfflineBundle(bundle, true)
		client.SetOfflineBundleValidator(func() bool { return false })
		_, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
		if err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("airgap expired error = %v", err)
		}
		if !report.BundleExpired {
			t.Fatalf("report.BundleExpired = false: %+v", report)
		}
	})
}

func TestOSVQueryBatchReportDetailCapSurvivesCacheHit(t *testing.T) {
	var batchCalls atomic.Int32
	var detailCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
				return osvBatchResult{Vulns: []osvVuln{
					priorityTestCompleteOSVVuln("CVE-A-"+query.Package.Name, query.Package.Name),
					{ID: "CVE-B-" + query.Package.Name},
				}}
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			detailCalls.Add(1)
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			name := strings.TrimPrefix(id, "CVE-B-")
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(priorityTestCompleteOSVVuln(id, name)); err != nil {
				t.Errorf("encode detail response: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, 120)
	for i := 0; i < 120; i++ {
		pkgs = append(pkgs, models.PackageInfo{
			Name:      fmt.Sprintf("pkg-%03d", i),
			Version:   "1.0",
			Ecosystem: "Ubuntu:24.04",
		})
	}
	client := NewOSVClient(server.URL, server.Client())
	first, report, err := client.QueryBatchReport(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("first QueryBatchReport error: %v", err)
	}
	if batchCalls.Load() != 2 || detailCalls.Load() != osvDetailLimit {
		t.Fatalf("first calls batch=%d detail=%d", batchCalls.Load(), detailCalls.Load())
	}
	if !report.DetailsTruncated || report.DetailFetchFailed || report.UnconsumedPagination {
		t.Fatalf("first report flags = %+v", report)
	}
	if len(report.PerPackage) != 120 {
		t.Fatalf("first outcomes = %d, want 120", len(report.PerPackage))
	}
	firstOutcome := report.PerPackage[0]
	if len(firstOutcome.Vulns) != 2 {
		t.Fatalf("first pkg vulns = %+v", firstOutcome.Vulns)
	}
	for _, vuln := range firstOutcome.Vulns {
		if vuln.FixUnknown {
			t.Fatalf("detailed pkg vuln unexpectedly FixUnknown: %+v", vuln)
		}
	}
	lastOutcome := report.PerPackage[len(report.PerPackage)-1]
	if len(lastOutcome.Vulns) != 2 || !lastOutcome.Vulns[1].FixUnknown {
		t.Fatalf("truncated detail pkg vulns = %+v, want FixUnknown minimal record", lastOutcome.Vulns)
	}
	if len(first) != 120 {
		t.Fatalf("returned map = %d, want 120", len(first))
	}

	client.mu.RLock()
	firstFlags := client.cacheFlags[osvCacheKey(osvEcosystem(pkgs[0]), pkgs[0])]
	lastFlags := client.cacheFlags[osvCacheKey(osvEcosystem(pkgs[len(pkgs)-1]), pkgs[len(pkgs)-1])]
	cacheCount := len(client.cache.entries)
	flagCount := len(client.cacheFlags)
	client.mu.RUnlock()
	if firstFlags.detailsTruncated {
		t.Fatalf("non-truncated package flagged truncated: %+v", firstFlags)
	}
	if !lastFlags.detailsTruncated {
		t.Fatalf("truncated package cache flag missing: %+v", lastFlags)
	}
	if cacheCount != 120 || flagCount != cacheCount {
		t.Fatalf("cache/flags entries = %d/%d, want 120/120", cacheCount, flagCount)
	}

	_, cachedReport, err := client.QueryBatchReport(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("cached QueryBatchReport error: %v", err)
	}
	if batchCalls.Load() != 2 || detailCalls.Load() != osvDetailLimit {
		t.Fatalf("cached calls batch=%d detail=%d, want zero extra HTTP", batchCalls.Load(), detailCalls.Load())
	}
	if !cachedReport.DetailsTruncated || cachedReport.DetailFetchFailed || cachedReport.UnconsumedPagination {
		t.Fatalf("cached report flags = %+v", cachedReport)
	}
	if len(cachedReport.PerPackage) != 120 {
		t.Fatalf("cached outcomes = %d, want 120", len(cachedReport.PerPackage))
	}
	client.ClearCache()
	client.mu.RLock()
	clearedFlags := len(client.cacheFlags)
	client.mu.RUnlock()
	if clearedFlags != 0 {
		t.Fatalf("cache flags after ClearCache = %d, want 0", clearedFlags)
	}
}

func TestOSVQueryBatchReportFailedDetailNoCache(t *testing.T) {
	var failDetail atomic.Bool
	failDetail.Store(true)
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			priorityTestWriteOSVBatch(t, w, payload, func(osvQuerySpec) osvBatchResult {
				return osvBatchResult{Vulns: []osvVuln{{ID: "CVE-2025-DETAILFAIL"}}}
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2025-DETAILFAIL":
			if failDetail.Load() {
				http.Error(w, "detail unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(priorityTestCompleteOSVVuln("CVE-2025-DETAILFAIL", "openssl")); err != nil {
				t.Errorf("encode detail response: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	client := NewOSVClient(server.URL, server.Client())
	first, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("first QueryBatchReport error: %v", err)
	}
	if !report.DetailFetchFailed || !report.DetailsTruncated {
		t.Fatalf("first report flags = %+v, want detail fetch failed and truncated", report)
	}
	if len(first[pkgKey(pkg)]) != 1 || !first[pkgKey(pkg)][0].FixUnknown {
		t.Fatalf("first vulns = %+v, want FixUnknown record", first[pkgKey(pkg)])
	}
	if len(report.PerPackage) != 1 || len(report.PerPackage[0].Vulns) != 1 || !report.PerPackage[0].Vulns[0].FixUnknown {
		t.Fatalf("first outcomes = %+v", report.PerPackage)
	}
	client.mu.RLock()
	cachedEntries := len(client.cache.entries)
	client.mu.RUnlock()
	if cachedEntries != 0 {
		t.Fatalf("failed detail result was cached: %d entries", cachedEntries)
	}

	failDetail.Store(false)
	second, secondReport, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("second QueryBatchReport error: %v", err)
	}
	if batchCalls.Load() != 2 {
		t.Fatalf("batch calls = %d, want 2 (failed detail must not cache)", batchCalls.Load())
	}
	if secondReport.DetailFetchFailed || secondReport.DetailsTruncated {
		t.Fatalf("second report flags = %+v, want clean", secondReport)
	}
	got := second[pkgKey(pkg)]
	if len(got) != 1 || got[0].ID != "CVE-2025-DETAILFAIL" || got[0].FixUnknown || got[0].Fixed != "2.0" {
		t.Fatalf("second vulns = %+v, want detailed fixed 2.0", got)
	}
}

func TestOSVQueryBatchReportUnconsumedPaginationCacheAndInFlight(t *testing.T) {
	t.Run("cache hit", func(t *testing.T) {
		var batchCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
				return osvBatchResult{
					Vulns:         []osvVuln{priorityTestCompleteOSVVuln("CVE-2025-PAGE", query.Package.Name)},
					NextPageToken: "next-page",
				}
			})
		}))
		defer server.Close()

		pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		client := NewOSVClient(server.URL, server.Client())
		first, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("first QueryBatchReport error: %v", err)
		}
		if !report.UnconsumedPagination || report.DetailsTruncated || report.DetailFetchFailed {
			t.Fatalf("first report flags = %+v", report)
		}
		if len(first[pkgKey(pkg)]) != 1 || len(report.PerPackage) != 1 || len(report.PerPackage[0].Vulns) != 1 {
			t.Fatalf("first results map=%+v outcomes=%+v", first, report.PerPackage)
		}
		_, cachedReport, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("cached QueryBatchReport error: %v", err)
		}
		if !cachedReport.UnconsumedPagination {
			t.Fatalf("cached pagination flag lost: %+v", cachedReport)
		}
		if batchCalls.Load() != 1 {
			t.Fatalf("batch calls = %d, want 1", batchCalls.Load())
		}
	})

	t.Run("shared in-flight", func(t *testing.T) {
		var batchCalls atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		var startOnce sync.Once
		var releaseOnce sync.Once
		releaseNow := func() { releaseOnce.Do(func() { close(release) }) }
		defer releaseNow()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			startOnce.Do(func() { close(started) })
			<-release
			priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
				return osvBatchResult{
					Vulns:         []osvVuln{priorityTestCompleteOSVVuln("CVE-2025-INFLIGHT", query.Package.Name)},
					NextPageToken: "next-page",
				}
			})
		}))
		defer server.Close()

		pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		client := NewOSVClient(server.URL, server.Client())
		type result struct {
			report OSVBatchReport
			err    error
		}
		firstCh := make(chan result, 1)
		secondCh := make(chan result, 1)
		go func() {
			_, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
			firstCh <- result{report: report, err: err}
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("first batch did not start")
		}
		go func() {
			_, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
			secondCh <- result{report: report, err: err}
		}()
		key := osvCacheKey(osvEcosystem(pkg), pkg)
		deadline := time.Now().Add(2 * time.Second)
		for {
			client.mu.RLock()
			flight := client.pkgInFlight[key]
			waiters := 0
			if flight != nil {
				waiters = flight.waiters
			}
			client.mu.RUnlock()
			if flight != nil && waiters >= 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("second caller did not join flight (flight=%v waiters=%d)", flight != nil, waiters)
			}
			time.Sleep(time.Millisecond)
		}
		releaseNow()
		for i, ch := range []chan result{firstCh, secondCh} {
			select {
			case res := <-ch:
				if res.err != nil {
					t.Fatalf("caller %d error: %v", i, res.err)
				}
				if !res.report.UnconsumedPagination || res.report.DetailsTruncated || res.report.DetailFetchFailed {
					t.Fatalf("caller %d flags = %+v", i, res.report)
				}
				if len(res.report.PerPackage) != 1 || len(res.report.PerPackage[0].Vulns) != 1 {
					t.Fatalf("caller %d outcomes = %+v", i, res.report.PerPackage)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("caller %d timed out", i)
			}
		}
		if batchCalls.Load() != 1 {
			t.Fatalf("shared batch calls = %d, want 1", batchCalls.Load())
		}
	})

	t.Run("cache flags stay bounded", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
				return osvBatchResult{Vulns: []osvVuln{priorityTestCompleteOSVVuln("CVE-2025-CACHE", query.Package.Name)}}
			})
		}))
		defer server.Close()
		client := NewOSVClient(server.URL, server.Client())
		client.maxCacheEntries = 1
		pkgOne := models.PackageInfo{Name: "one", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		pkgTwo := models.PackageInfo{Name: "two", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		if _, _, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgOne}); err != nil {
			t.Fatalf("query one: %v", err)
		}
		if _, _, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkgTwo}); err != nil {
			t.Fatalf("query two: %v", err)
		}
		client.mu.RLock()
		defer client.mu.RUnlock()
		if len(client.cache.entries) != 1 || len(client.cacheFlags) > 1 {
			t.Fatalf("cache/flags = %d/%d, want 1/<=1", len(client.cache.entries), len(client.cacheFlags))
		}
		for key := range client.cacheFlags {
			if _, ok := client.cache.entries[key]; !ok {
				t.Fatalf("stale cache flag for evicted key: %+v", key)
			}
		}
	})
}

func TestOSVQueryBatchReportPartialFixUnknownRecord(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		priorityTestWriteOSVBatch(t, w, payload, func(osvQuerySpec) osvBatchResult {
			return osvBatchResult{Vulns: []osvVuln{{ID: "CVE-2025-PARTIAL", Summary: "partial advisory"}}}
		})
	}))
	defer server.Close()

	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
	client := NewOSVClient(server.URL, server.Client())
	out, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("QueryBatchReport error: %v", err)
	}
	if !report.DetailsTruncated || report.DetailFetchFailed || report.UnconsumedPagination {
		t.Fatalf("report flags = %+v, want DetailsTruncated only", report)
	}
	got := out[pkgKey(pkg)]
	if len(got) != 1 || got[0].ID != "CVE-2025-PARTIAL" || !got[0].FixUnknown {
		t.Fatalf("returned vulns = %+v, want FixUnknown partial record", got)
	}
	if len(report.PerPackage) != 1 || len(report.PerPackage[0].Vulns) != 1 || !report.PerPackage[0].Vulns[0].FixUnknown {
		t.Fatalf("outcomes = %+v, want FixUnknown partial record", report.PerPackage)
	}

	cacheClient := NewOSVClient("http://127.0.0.1:1", nil)
	cacheKey := osvCacheKey(osvEcosystem(pkg), pkg)
	cacheClient.mu.Lock()
	cacheClient.cache.put(cacheKey, []Vulnerability{{ID: "CVE-2025-EMPTY"}}, time.Now().Add(time.Hour), cacheClient.cacheLimit())
	cacheClient.mu.Unlock()
	_, cacheReport, err := cacheClient.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("cache QueryBatchReport error: %v", err)
	}
	if !cacheReport.DetailsTruncated {
		t.Fatalf("cached minimal empty record not flagged: %+v", cacheReport)
	}
}

func TestOSVQueryBatchReportCollisionAndFilteredPackages(t *testing.T) {
	var queries atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		var payload osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			return
		}
		queries.Add(int32(len(payload.Queries)))
		priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
			return osvBatchResult{Vulns: []osvVuln{priorityTestCompleteOSVVuln("CVE-2025-"+query.Package.Name, query.Package.Name)}}
		})
	}))
	defer server.Close()

	pkgs := []models.PackageInfo{
		{Name: "pkg", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: "amd64"},
		{Name: "pkg", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: "arm64"},
		{Name: "linux-meta", Version: "1.0", Ecosystem: "Ubuntu:24.04", Source: "linux-meta"},
		{Name: "   ", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
		{Name: "nodejs", Version: "22.0", Ecosystem: "ThirdParty", Manager: "dpkg", Origin: "NodeSource"},
		{Name: "curl", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
	}
	client := NewOSVClient(server.URL, server.Client())
	out, report, err := client.QueryBatchReport(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatchReport error: %v", err)
	}
	if !report.OSVEvaluated {
		t.Fatalf("OSVEvaluated = false: %+v", report)
	}
	if report.FilteredPackageCount != 3 {
		t.Fatalf("FilteredPackageCount = %d, want 3", report.FilteredPackageCount)
	}
	if !report.PackageKeyCollision {
		t.Fatalf("PackageKeyCollision = false, want true for arch collision")
	}
	if queries.Load() != 2 {
		t.Fatalf("batch queries = %d, want 2 unique OSV keys", queries.Load())
	}
	if len(out) != 2 {
		t.Fatalf("returned map keys = %d, want 2: %+v", len(out), out)
	}
	if len(report.PerPackage) != 3 {
		t.Fatalf("outcomes = %d, want 3: %+v", len(report.PerPackage), report.PerPackage)
	}
	var pkgOutcomes []OSVPackageAdvisoryOutcome
	for _, outcome := range report.PerPackage {
		if outcome.Name == "pkg" {
			pkgOutcomes = append(pkgOutcomes, outcome)
		}
	}
	if len(pkgOutcomes) != 2 || pkgOutcomes[0].Arch != "amd64" || pkgOutcomes[1].Arch != "arm64" {
		t.Fatalf("colliding outcomes = %+v, want amd64 and arm64 preserved", pkgOutcomes)
	}
	for _, outcome := range pkgOutcomes {
		if len(outcome.Vulns) != 1 || outcome.Vulns[0].ID != "CVE-2025-pkg" {
			t.Fatalf("outcome %+v missing advisory", outcome)
		}
	}
}

func TestOfflineBundleQueryBatchReport(t *testing.T) {
	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{
			{
				ID:       "ADV-DUP",
				Summary:  "dup first",
				Severity: models.SeverityHigh,
				Aliases:  []string{"ALIAS-1"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "1.5",
				}},
			},
			{
				ID:       "ADV-DUP",
				Summary:  "dup second",
				Severity: models.SeverityCritical,
				Aliases:  []string{"ALIAS-2", "ALIAS-1"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
				}},
			},
			{
				ID:       "ADV-OTHER",
				Summary:  "other",
				Severity: models.SeverityMedium,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0",
				}},
			},
		},
	}
	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: "amd64"},
		{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: "arm64"},
		{Name: "curl", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
		{Name: "curl", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
	}
	out, outcomes, collision, err := bundle.QueryBatchReport(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatchReport error: %v", err)
	}
	if !collision {
		t.Fatal("PackageKeyCollision = false, want true for openssl arch collision")
	}
	if len(outcomes) != 3 {
		t.Fatalf("outcomes = %d, want 3 distinct normalized tuples: %+v", len(outcomes), outcomes)
	}
	if len(out) != 2 {
		t.Fatalf("returned map = %d, want 2 package keys: %+v", len(out), out)
	}
	for _, outcome := range outcomes[:2] {
		if outcome.Name != "openssl" || len(outcome.Vulns) != 1 {
			t.Fatalf("openssl outcome = %+v", outcome)
		}
		vuln := outcome.Vulns[0]
		if vuln.ID != "ADV-DUP" || vuln.Severity != models.SeverityCritical || vuln.Fixed != "2.0" ||
			len(vuln.Aliases) != 2 || vuln.Aliases[0] != "ALIAS-1" || vuln.Aliases[1] != "ALIAS-2" {
			t.Fatalf("lossless duplicate advisory merge = %+v, want critical, fixed 2.0, aliases ALIAS-1 and ALIAS-2", vuln)
		}
	}
	curlOutcome := outcomes[2]
	if curlOutcome.Name != "curl" || len(curlOutcome.Vulns) != 1 || curlOutcome.Vulns[0].ID != "ADV-OTHER" {
		t.Fatalf("curl outcome = %+v", curlOutcome)
	}
	legacy, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}})
	if err != nil {
		t.Fatalf("legacy QueryBatch error: %v", err)
	}
	legacyVulns := legacy[pkgKey(models.PackageInfo{Name: "openssl", Version: "1.0"})]
	if len(legacyVulns) != 1 || legacyVulns[0].ID != "ADV-DUP" || legacyVulns[0].Severity != models.SeverityCritical ||
		!hasAllStrings(legacyVulns[0].Aliases, "ALIAS-1", "ALIAS-2") || len(legacyVulns[0].Aliases) != 2 ||
		legacyVulns[0].Fixed != "2.0" {
		t.Fatalf("QueryBatch duplicate advisory merge = %+v, want critical, merged aliases, and fixed 2.0", legacyVulns)
	}

	plainPkgs := []models.PackageInfo{
		{Name: "curl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: "amd64"},
		{Name: "curl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: " AMD64 "},
	}
	_, plainOutcomes, plainCollision, err := bundle.QueryBatchReport(context.Background(), plainPkgs)
	if err != nil {
		t.Fatalf("plain QueryBatchReport error: %v", err)
	}
	if plainCollision || len(plainOutcomes) != 1 {
		t.Fatalf("normalized duplicate tuple collision=%v outcomes=%d, want false/1", plainCollision, len(plainOutcomes))
	}

	mixedEcoPkgs := []models.PackageInfo{
		{Name: "curl", Version: "1.0", Ecosystem: "Alpine:3.20"},
		{Name: "curl", Version: "1.0", Ecosystem: "Ubuntu:24.04"},
	}
	mixedOut, mixedOutcomes, mixedCollision, err := bundle.QueryBatchReport(context.Background(), mixedEcoPkgs)
	if err != nil {
		t.Fatalf("mixed ecosystem QueryBatchReport error: %v", err)
	}
	if !mixedCollision || len(mixedOutcomes) != 2 {
		t.Fatalf("mixed ecosystem collision=%v outcomes=%d, want true/2", mixedCollision, len(mixedOutcomes))
	}
	if got := mixedOut["curl@1.0"]; len(got) != 1 || got[0].ID != "ADV-OTHER" {
		t.Fatalf("mixed ecosystem out[curl@1.0] = %+v, want ADV-OTHER preserved", got)
	}

	cache := NewOfflineBundleMatchCache()
	cachedCtx := WithOfflineBundleMatchCache(context.Background(), cache)
	_, cachedFirst, _, err := bundle.queryBatchReportWithCache(cachedCtx, pkgs, cache, 1)
	if err != nil {
		t.Fatalf("cached first error: %v", err)
	}
	if cache.Len() != 2 {
		t.Fatalf("cache.Len() = %d, want 2 unique match keys", cache.Len())
	}
	// Empty non-nil index ensures the second call must serve from cache rather than re-matching advisories.
	savedByPackage := bundle.byPackage
	bundle.byPackage = map[string][]int{}
	_, cachedSecond, _, err := bundle.queryBatchReportWithCache(cachedCtx, pkgs, cache, 1)
	bundle.byPackage = savedByPackage
	if err != nil {
		t.Fatalf("cached second error: %v", err)
	}
	if len(cachedFirst) != len(cachedSecond) || len(cachedSecond) != 3 {
		t.Fatalf("cached outcomes = %d/%d, want 3/3", len(cachedFirst), len(cachedSecond))
	}
	for i := range cachedFirst {
		if cachedFirst[i].Name != cachedSecond[i].Name || len(cachedFirst[i].Vulns) != len(cachedSecond[i].Vulns) {
			t.Fatalf("cached outcome %d differs: %+v vs %+v", i, cachedFirst[i], cachedSecond[i])
		}
		if len(cachedFirst[i].Vulns) > 0 {
			if strings.Join(cachedFirst[i].Vulns[0].Aliases, ",") != strings.Join(cachedSecond[i].Vulns[0].Aliases, ",") {
				t.Fatalf("cached aliases differ at %d: %+v vs %+v", i, cachedFirst[i].Vulns[0].Aliases, cachedSecond[i].Vulns[0].Aliases)
			}
		}
	}
}

func TestOSVQueryBatchReportAliasPreservingMerges(t *testing.T) {
	t.Run("batch and detail aliases", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
				var payload osvBatchRequest
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode batch request: %v", err)
					return
				}
				priorityTestWriteOSVBatch(t, w, payload, func(osvQuerySpec) osvBatchResult {
					return osvBatchResult{Vulns: []osvVuln{{ID: "CVE-2025-ALIAS", Aliases: []string{"BATCH-ALIAS"}}}}
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2025-ALIAS":
				detail := priorityTestCompleteOSVVuln("CVE-2025-ALIAS", "openssl", "DETAIL-ALIAS")
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(detail); err != nil {
					t.Errorf("encode detail response: %v", err)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		client := NewOSVClient(server.URL, server.Client())
		out, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("QueryBatchReport error: %v", err)
		}
		if report.DetailsTruncated || report.DetailFetchFailed || report.UnconsumedPagination {
			t.Fatalf("report flags = %+v, want clean", report)
		}
		vulns := out[pkgKey(pkg)]
		if len(vulns) != 1 || vulns[0].Fixed != "2.0" || !hasAllStrings(vulns[0].Aliases, "DETAIL-ALIAS", "BATCH-ALIAS") {
			t.Fatalf("returned vulns = %+v, want unioned batch and detail aliases", vulns)
		}
		if len(report.PerPackage) != 1 || len(report.PerPackage[0].Vulns) != 1 || !hasAllStrings(report.PerPackage[0].Vulns[0].Aliases, "DETAIL-ALIAS", "BATCH-ALIAS") {
			t.Fatalf("outcome = %+v, want unioned aliases", report.PerPackage)
		}
	})

	t.Run("bundle and osv lossless merge", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
				return osvBatchResult{Vulns: []osvVuln{priorityTestCompleteOSVVuln("CVE-2025-MERGE", query.Package.Name, "OSV-ALIAS")}}
			})
		}))
		defer server.Close()

		bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
			ID:       "CVE-2025-MERGE",
			Summary:  "bundle summary",
			Severity: models.SeverityHigh,
			Aliases:  []string{"BUNDLE-ALIAS"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
			}},
		}}}
		pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		client := NewOSVClient(server.URL, server.Client())
		client.SetOfflineBundle(bundle, false)
		_, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
		if err != nil {
			t.Fatalf("QueryBatchReport error: %v", err)
		}
		if !report.BundleEvaluated || !report.OSVEvaluated || report.BundleErr != nil || report.OSVErr != nil {
			t.Fatalf("combined report = %+v", report)
		}
		if len(report.PerPackage) != 1 || len(report.PerPackage[0].Vulns) != 1 {
			t.Fatalf("combined outcomes = %+v, want one merged vuln", report.PerPackage)
		}
		vuln := report.PerPackage[0].Vulns[0]
		if vuln.ID != "CVE-2025-MERGE" || vuln.FixUnknown || !hasAllStrings(vuln.Aliases, "BUNDLE-ALIAS", "OSV-ALIAS") {
			t.Fatalf("merged outcome vuln = %+v, want lossless bundle+osv aliases", vuln)
		}
	})

	t.Run("lossless helper unions aliases and fixunknown", func(t *testing.T) {
		merged := mergeVulnerabilities(
			[]Vulnerability{{ID: "CVE-2025-X", Summary: "first", Aliases: []string{"A"}}},
			[]Vulnerability{{ID: "CVE-2025-X", Summary: "second", Aliases: []string{"B", "A"}, FixUnknown: true}},
		)
		if len(merged) != 1 {
			t.Fatalf("merged count = %d, want 1", len(merged))
		}
		if merged[0].Summary != "first" || !merged[0].FixUnknown || !hasAllStrings(merged[0].Aliases, "A", "B") || len(merged[0].Aliases) != 2 {
			t.Fatalf("merged vuln = %+v", merged[0])
		}
	})
}

func TestOSVQueryBatchLegacyCompatibilityAndReportLossless(t *testing.T) {
	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{
			{
				ID:       "ADV-DUP",
				Summary:  "dup first",
				Severity: models.SeverityHigh,
				Aliases:  []string{"ALIAS-1"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "1.5",
				}},
			},
			{
				ID:       "ADV-DUP",
				Summary:  "dup second",
				Severity: models.SeverityCritical,
				Aliases:  []string{"ALIAS-2", "ALIAS-1"},
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "openssl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
				}},
			},
		},
	}
	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: "amd64"},
		{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", Arch: "arm64"},
	}
	key := pkgKey(pkgs[0])
	checkLegacy := func(t *testing.T, out map[string][]Vulnerability) {
		t.Helper()
		if len(out) != 1 {
			t.Fatalf("legacy map keys = %d, want 1: %+v", len(out), out)
		}
		got := out[key]
		if len(got) != 1 || got[0].ID != "ADV-DUP" || got[0].Summary != "dup first" ||
			got[0].Severity != models.SeverityCritical ||
			!hasAllStrings(got[0].Aliases, "ALIAS-1", "ALIAS-2") || len(got[0].Aliases) != 2 ||
			got[0].Fixed != "2.0" {
			t.Fatalf("QueryBatch vulns = %+v, want critical merged duplicate advisory with both aliases and fixed 2.0", got)
		}
	}
	checkReport := func(t *testing.T, report OSVBatchReport) {
		t.Helper()
		if !report.PackageKeyCollision {
			t.Fatal("PackageKeyCollision = false, want true")
		}
		if len(report.PerPackage) != 2 {
			t.Fatalf("PerPackage outcomes = %d, want 2: %+v", len(report.PerPackage), report.PerPackage)
		}
		archSeen := map[string]bool{}
		for _, outcome := range report.PerPackage {
			if outcome.Name != "openssl" || len(outcome.Vulns) != 1 {
				t.Fatalf("outcome = %+v, want one lossless openssl advisory", outcome)
			}
			vuln := outcome.Vulns[0]
			if vuln.ID != "ADV-DUP" || vuln.Severity != models.SeverityCritical || vuln.Fixed != "2.0" ||
				!hasAllStrings(vuln.Aliases, "ALIAS-1", "ALIAS-2") || len(vuln.Aliases) != 2 {
				t.Fatalf("lossless outcome vuln = %+v, want critical, fixed 2.0, and both duplicate aliases", vuln)
			}
			archSeen[outcome.Arch] = true
		}
		if !archSeen["amd64"] || !archSeen["arm64"] {
			t.Fatalf("lossless outcome arches = %v, want amd64 and arm64", archSeen)
		}
	}

	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(bundle, true)

	out, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	checkLegacy(t, out)

	refreshed, err := client.RefreshBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("RefreshBatch error: %v", err)
	}
	checkLegacy(t, refreshed)

	cache := NewOfflineBundleMatchCache()
	cachedCtx := WithOfflineBundleMatchCache(context.Background(), cache)
	reportOut, report, err := client.QueryBatchReport(cachedCtx, pkgs)
	if err != nil {
		t.Fatalf("QueryBatchReport error: %v", err)
	}
	checkLegacy(t, reportOut)
	checkReport(t, report)

	legacyAfterReport, err := client.QueryBatch(cachedCtx, pkgs)
	if err != nil {
		t.Fatalf("cached QueryBatch error: %v", err)
	}
	checkLegacy(t, legacyAfterReport)

	secondOut, secondReport, err := client.QueryBatchReport(cachedCtx, pkgs)
	if err != nil {
		t.Fatalf("second QueryBatchReport error: %v", err)
	}
	checkLegacy(t, secondOut)
	checkReport(t, secondReport)
}

func TestOSVQueryBatchReportSkippedCountCountsFinalUnresolved(t *testing.T) {
	t.Run("foreign flight skip recovered by retry", func(t *testing.T) {
		var batchCalls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			batchCalls.Add(1)
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
				return osvBatchResult{Vulns: []osvVuln{priorityTestCompleteOSVVuln("CVE-2025-SKIP", query.Package.Name)}}
			})
		}))
		defer server.Close()

		pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04"}
		client := NewOSVClient(server.URL, server.Client())
		key := osvCacheKey(osvEcosystem(pkg), pkg)
		flight := &osvBatchFlight{
			done:   make(chan struct{}),
			cancel: func() {},
			keys:   []osvPackageKey{key},
			results: map[osvPackageKey]osvPackageResult{
				key: {skipped: true},
			},
		}
		close(flight.done)
		client.mu.Lock()
		client.pkgInFlight = map[osvPackageKey]*osvBatchFlight{key: flight}
		client.mu.Unlock()

		out, report, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{pkg})
		client.mu.Lock()
		delete(client.pkgInFlight, key)
		client.mu.Unlock()
		if err != nil {
			t.Fatalf("QueryBatchReport error: %v", err)
		}
		if batchCalls.Load() != 1 {
			t.Fatalf("batch calls = %d, want 1 retry", batchCalls.Load())
		}
		if report.SkippedQueryCount != 0 {
			t.Fatalf("SkippedQueryCount = %d, want 0 after successful retry", report.SkippedQueryCount)
		}
		got := out[pkgKey(pkg)]
		if len(got) != 1 || got[0].ID != "CVE-2025-SKIP" {
			t.Fatalf("returned vulns = %+v, want retried vuln", got)
		}
		if len(report.PerPackage) != 1 || len(report.PerPackage[0].Vulns) != 1 {
			t.Fatalf("PerPackage = %+v, want one resolved outcome", report.PerPackage)
		}
	})

	t.Run("own flight skip remains unresolved", func(t *testing.T) {
		failDone := make(chan struct{})
		var failOnce sync.Once
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
				http.NotFound(w, r)
				return
			}
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
				return
			}
			trigger := false
			for _, query := range payload.Queries {
				if query.Package.Name == "pkg-000" {
					trigger = true
					break
				}
			}
			if trigger {
				failOnce.Do(func() { close(failDone) })
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			select {
			case <-failDone:
			case <-r.Context().Done():
				return
			}
			time.Sleep(150 * time.Millisecond)
			priorityTestWriteOSVBatch(t, w, payload, func(query osvQuerySpec) osvBatchResult {
				return osvBatchResult{Vulns: []osvVuln{priorityTestCompleteOSVVuln("CVE-2025-OWN-"+query.Package.Name, query.Package.Name)}}
			})
		}))
		defer server.Close()

		pkgs := make([]models.PackageInfo, 0, 401)
		for i := 0; i < 401; i++ {
			pkgs = append(pkgs, models.PackageInfo{
				Name:      fmt.Sprintf("pkg-%03d", i),
				Version:   "1.0",
				Ecosystem: "Ubuntu:24.04",
			})
		}
		client := NewOSVClient(server.URL, server.Client())
		_, report, err := client.QueryBatchReport(context.Background(), pkgs)
		if err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("QueryBatchReport error = %v, want HTTP 500", err)
		}
		if report.SkippedQueryCount <= 0 {
			t.Fatalf("SkippedQueryCount = %d, want > 0 for unresolved own-flight skips", report.SkippedQueryCount)
		}
	})
}

type priorityTestCountdownCtx struct {
	context.Context
	checksLeft atomic.Int32
}

func (c *priorityTestCountdownCtx) Err() error {
	if c.checksLeft.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func TestOSVQueryBatchReportPreservesCompletedBundleMatchesOnLosslessCancel(t *testing.T) {
	pkgs := make([]models.PackageInfo, 0, 12)
	advs := make([]models.TriageAdvisory, 0, 12)
	for i := 0; i < 12; i++ {
		name := fmt.Sprintf("pkg-%02d", i)
		pkgs = append(pkgs, models.PackageInfo{Name: name, Version: "1.0", Ecosystem: "Ubuntu:24.04"})
		advs = append(advs, models.TriageAdvisory{
			ID:       fmt.Sprintf("CVE-2026-%04d", i+1),
			Summary:  "test advisory",
			Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: name, Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0",
			}},
		})
	}
	bundle := &OfflineBundle{GeneratedAt: time.Now().UTC(), Advisories: advs}
	client := NewOSVClient("", nil)
	client.SetOfflineBundle(bundle, true)

	// Allow initial check plus 5 package matches before canceling mid-pass.
	ctx := &priorityTestCountdownCtx{Context: context.Background()}
	ctx.checksLeft.Store(6)

	out, report, err := client.QueryBatchReport(ctx, pkgs)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryBatchReport err = %v, want context.Canceled", err)
	}
	if report.BundleErr == nil {
		t.Fatalf("report.BundleErr = nil, want cancellation error")
	}
	if len(out) != 5 || len(report.PerPackage) != 5 {
		t.Fatalf("completed bundle matches = %d, PerPackage = %d, want 5/5 preserved before cancel", len(out), len(report.PerPackage))
	}

	cache := NewOfflineBundleMatchCache()
	cachedCancelCtx := &priorityTestCountdownCtx{Context: WithOfflineBundleMatchCache(context.Background(), cache)}
	cachedCancelCtx.checksLeft.Store(6)
	cachedOut, cachedReport, cachedErr := client.QueryBatchReport(cachedCancelCtx, pkgs)
	if !errors.Is(cachedErr, context.Canceled) || cachedReport.BundleErr == nil {
		t.Fatalf("cached cancel err=%v bundleErr=%v, want context.Canceled", cachedErr, cachedReport.BundleErr)
	}
	if len(cachedOut) != 5 || cache.Len() != 5 {
		t.Fatalf("cached cancel matches=%d cache.Len=%d, want 5/5", len(cachedOut), cache.Len())
	}
	savedIndex := bundle.byPackage
	bundle.byPackage = map[string][]int{}
	hitOut, _, hitErr := client.QueryBatchReport(WithOfflineBundleMatchCache(context.Background(), cache), pkgs[:5])
	bundle.byPackage = savedIndex
	if hitErr != nil || len(hitOut) != 5 {
		t.Fatalf("post-cancel cache reuse err=%v matches=%d, want nil/5", hitErr, len(hitOut))
	}
}

func hasAllStrings(values []string, wants ...string) bool {
	for _, want := range wants {
		found := false
		for _, value := range values {
			if value == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
