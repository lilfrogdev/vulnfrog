package analyzer

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func BenchmarkAnalyze(b *testing.B) {
	var snap models.Snapshot
	f := &snap.Facts
	f.Firewall.Active = true
	var sup []models.Suppression
	var bundle OfflineBundle
	for i := range 500 {
		name := fmt.Sprintf("app-%03d", i)
		f.Packages = append(f.Packages, models.PackageInfo{Name: name, Version: "1.0"})
		sup = append(sup, models.Suppression{HostID: "host", Fingerprint: name})
		if i >= 32 {
			continue
		}
		port := 8000 + i
		f.Ports = append(f.Ports, models.ListeningSocket{Port: port, Protocol: "tcp", Public: true, Process: name})
		f.Firewall.Rules = append(f.Firewall.Rules, models.FirewallRule{Action: "allow", Port: fmt.Sprintf("%d/tcp", port)})
		f.Docker.Containers = append(f.Docker.Containers, models.DockerContainer{Name: name, State: "running", Image: name + ":1.0", Ports: []models.DockerPortBinding{{HostPort: port}}})
		f.Processes = append(f.Processes, models.ProcessInfo{Comm: name})
		f.Services = append(f.Services, models.ServiceInfo{Unit: name + ".service", ActiveState: "active"})
		bundle.Advisories = append(bundle.Advisories, models.TriageAdvisory{ID: fmt.Sprintf("CVE-2025-%04d", 1000+i), AffectedPackages: []models.AdvisoryAffectedPackage{{Name: name, Fixed: "2.0"}}})
	}
	bundle.index()
	a := New(&bundle)
	policy := models.DefaultPolicy("ws")
	policy.EnableOSV = true
	host := models.Host{ID: "host", Hostname: "web"}
	b.ReportAllocs()
	for b.Loop() {
		a.Analyze(b.Context(), "ws", host, snap, nil, policy, sup)
	}
}

func BenchmarkOfflineBundleQueryBatch(b *testing.B) {
	var bundle OfflineBundle
	var packages []models.PackageInfo
	for i := 0; i < 10000; i++ {
		name := fmt.Sprintf("package-%05d", i)
		bundle.Advisories = append(bundle.Advisories, models.TriageAdvisory{ID: fmt.Sprintf("CVE-2025-%05d", i), AffectedPackages: []models.AdvisoryAffectedPackage{{Name: name, Fixed: "2.0"}}})
		if i%100 == 0 {
			packages = append(packages, models.PackageInfo{Name: name, Version: "1.0"})
		}
	}
	bundle.index()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := bundle.QueryBatch(context.Background(), packages); err != nil {
			b.Fatal(err)
		}
	}
}

func ruleFindings(findings []models.Finding, ruleID string) []models.Finding {
	matches := make([]models.Finding, 0)
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			matches = append(matches, finding)
		}
	}
	return matches
}

func mustRule(t *testing.T, findings []models.Finding, ruleID string) models.Finding {
	t.Helper()
	matches := ruleFindings(findings, ruleID)
	if len(matches) == 0 {
		t.Fatalf("expected finding %q, got rules: %v", ruleID, ruleIDs(findings))
	}
	return matches[0]
}

func assertSeverity(t *testing.T, finding models.Finding, want models.Severity) {
	t.Helper()
	if finding.Severity != want {
		t.Fatalf("finding %s severity = %s, want %s", finding.RuleID, finding.Severity, want)
	}
}

func assertNoRule(t *testing.T, findings []models.Finding, ruleID string) {
	t.Helper()
	if matches := ruleFindings(findings, ruleID); len(matches) > 0 {
		t.Fatalf("did not expect finding %q, got %d", ruleID, len(matches))
	}
}

func ruleIDs(findings []models.Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		ids = append(ids, finding.RuleID)
	}
	return ids
}

func baseHost() models.Host {
	return models.Host{ID: "host_1", WorkspaceID: "ws_1", Hostname: "web1", Status: models.HostStatusOnline}
}

func TestAnalyzeCorrelation(t *testing.T) {
	snap := models.Snapshot{
		ID:          "snap_1",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1"},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "app", Public: true},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8081, Process: "nginx", Public: true, ContainerName: "web", ContainerID: "c1"},
			},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
			SSH: models.SSHConfig{
				Present:                true,
				Port:                   22,
				PermitRootLogin:        "yes",
				PasswordAuthentication: "yes",
				PermitEmptyPasswords:   "no",
			},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
				{ID: "c1", Name: "web", Image: "nginx:latest", Privileged: true, RunningAsRoot: true},
				{ID: "c2", Name: "agent", Image: "agent:1", DockerSock: true},
			}},
			TLSCerts: []models.TLSCertInfo{
				{Source: "nginx", Target: "0.0.0.0:443", DaysRemaining: -1, Expired: true},
				{Source: "nginx", Target: "0.0.0.0:8443", DaysRemaining: 5},
				{Source: "nginx", Target: "0.0.0.0:9443", DaysRemaining: 10, SelfSigned: true},
			},
		},
	}
	policy := models.DefaultPolicy("ws_1")
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)

	inactive := mustRule(t, result.Findings, RuleFirewallInactive)
	assertSeverity(t, inactive, models.SeverityCritical)
	assertNoRule(t, result.Findings, RuleFirewallDefaultAllow)

	sensitive := mustRule(t, result.Findings, RuleExposureSensitive)
	assertSeverity(t, sensitive, models.SeverityCritical)
	if sensitive.Port != 5432 {
		t.Fatalf("sensitive port = %d, want 5432", sensitive.Port)
	}

	publicPort := mustRule(t, result.Findings, RuleExposurePublicPort)
	assertSeverity(t, publicPort, models.SeverityMedium)
	if publicPort.Port != 8080 {
		t.Fatalf("public port = %d, want 8080", publicPort.Port)
	}

	assertSeverity(t, mustRule(t, result.Findings, RuleSSHRootLogin), models.SeverityCritical)
	assertSeverity(t, mustRule(t, result.Findings, RuleSSHPasswordAuth), models.SeverityHigh)
	assertSeverity(t, mustRule(t, result.Findings, RuleDockerPrivileged), models.SeverityHigh)
	assertSeverity(t, mustRule(t, result.Findings, RuleDockerRootUser), models.SeverityMedium)
	assertSeverity(t, mustRule(t, result.Findings, RuleDockerSockMount), models.SeverityCritical)
	assertSeverity(t, mustRule(t, result.Findings, RuleTLSExpired), models.SeverityHigh)
	assertSeverity(t, mustRule(t, result.Findings, RuleTLSSelfSigned), models.SeverityLow)

	expiring := ruleFindings(result.Findings, RuleTLSExpiringSoon)
	if len(expiring) != 2 {
		t.Fatalf("expiring findings = %d, want 2", len(expiring))
	}
	expiringSeverities := map[models.Severity]int{}
	for _, finding := range expiring {
		expiringSeverities[finding.Severity]++
	}
	if expiringSeverities[models.SeverityHigh] != 1 || expiringSeverities[models.SeverityMedium] != 1 {
		t.Fatalf("expiring severities = %v, want one high and one medium", expiringSeverities)
	}

	dockerToxic := mustRule(t, result.Findings, RuleToxicPublicDocker)
	assertSeverity(t, dockerToxic, models.SeverityCritical)
	if dockerToxic.Port != 8081 || dockerToxic.Service != "web" {
		t.Fatalf("docker toxic port/service = %d/%s, want 8081/web", dockerToxic.Port, dockerToxic.Service)
	}
	for _, factor := range []string{"public_port", "firewall_allows", "privileged", "root_user"} {
		if !containsString(dockerToxic.ToxicFactors, factor) {
			t.Fatalf("toxic factors %v missing %q", dockerToxic.ToxicFactors, factor)
		}
	}

	sshToxic := mustRule(t, result.Findings, RuleToxicPublicSSH)
	assertSeverity(t, sshToxic, models.SeverityCritical)
	for _, factor := range []string{"public_ssh", "permit_root_login", "password_auth"} {
		if !containsString(sshToxic.ToxicFactors, factor) {
			t.Fatalf("ssh toxic factors %v missing %q", sshToxic.ToxicFactors, factor)
		}
	}
	assertNoRule(t, result.Findings, RuleToxicPublicService)

	for _, finding := range result.Findings {
		if len(finding.Fingerprint) != 24 {
			t.Fatalf("fingerprint %q length = %d, want 24", finding.Fingerprint, len(finding.Fingerprint))
		}
		if _, err := hex.DecodeString(finding.Fingerprint); err != nil {
			t.Fatalf("fingerprint %q is not hex: %v", finding.Fingerprint, err)
		}
		if finding.ID == "" || finding.HostID != "host_1" || finding.SnapshotID != "snap_1" {
			t.Fatalf("finding %s missing identity fields: %+v", finding.RuleID, finding)
		}
	}

	if result.FindingCounts.Critical == 0 || result.FindingCounts.High == 0 || result.PostureScore >= 100 {
		t.Fatalf("unexpected posture result: score=%d counts=%+v", result.PostureScore, result.FindingCounts)
	}
	if len(result.AttackSurface) != 4 {
		t.Fatalf("attack surface entries = %d, want 4", len(result.AttackSurface))
	}
}

func TestAnalyzeFirewallDefaultAllow(t *testing.T) {
	snap := models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 80, Process: "nginx", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "allow"},
		},
	}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	assertSeverity(t, mustRule(t, result.Findings, RuleFirewallDefaultAllow), models.SeverityHigh)
	assertSeverity(t, mustRule(t, result.Findings, RuleExposurePublicPort), models.SeverityLow)
	assertNoRule(t, result.Findings, RuleFirewallInactive)
}

func TestAnalyzeFirewallBlockedDowngrade(t *testing.T) {
	t.Run("blocked", func(t *testing.T) {
		snap := models.Snapshot{
			ID: "snap_1",
			Facts: models.SnapshotFacts{
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true}},
				Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
		finding := mustRule(t, result.Findings, RuleExposureFirewalled)
		assertSeverity(t, finding, models.SeverityLow)
		assertNoRule(t, result.Findings, RuleExposureSensitive)
		if result.FindingCounts.Low != 1 || result.PostureScore != 99 {
			t.Fatalf("counts=%+v score=%d, want low=1 score=99", result.FindingCounts, result.PostureScore)
		}
		if len(result.AttackSurface) != 1 || result.AttackSurface[0].FirewallStatus != FirewallStatusBlocked {
			t.Fatalf("attack surface = %+v, want one blocked entry", result.AttackSurface)
		}
		if result.AttackSurface[0].ExposureRisk != models.SeverityLow {
			t.Fatalf("exposure risk = %s, want low", result.AttackSurface[0].ExposureRisk)
		}
	})

	t.Run("restricted", func(t *testing.T) {
		snap := models.Snapshot{
			ID: "snap_1",
			Facts: models.SnapshotFacts{
				Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true}},
				Firewall: models.FirewallPosture{
					Backend:        "ufw",
					Active:         true,
					DefaultInbound: "deny",
					Rules:          []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", From: "10.0.0.0/8"}},
				},
			},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
		finding := mustRule(t, result.Findings, RuleExposureFirewalled)
		assertSeverity(t, finding, models.SeverityMedium)
		assertNoRule(t, result.Findings, RuleExposureSensitive)
		if len(result.AttackSurface) != 1 || result.AttackSurface[0].FirewallStatus != FirewallStatusRestricted {
			t.Fatalf("attack surface = %+v, want one restricted entry", result.AttackSurface)
		}
	})
}

func TestSuppressionsExcludeFindingsFromPosture(t *testing.T) {
	snap := models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 3000, Process: "devserver"}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		},
	}
	policy := models.DefaultPolicy("ws_1")
	first := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	firewallFinding := mustRule(t, first.Findings, RuleFirewallInactive)
	assertSeverity(t, firewallFinding, models.SeverityHigh)
	if first.FindingCounts.High != 1 {
		t.Fatalf("initial counts = %+v, want high=1", first.FindingCounts)
	}

	expires := time.Now().Add(time.Hour)
	suppressed := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, []models.Suppression{{
		ID:          "sup_1",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: firewallFinding.Fingerprint,
		Reason:      "accepted risk",
		ExpiresAt:   &expires,
	}})
	suppressedFinding := mustRule(t, suppressed.Findings, RuleFirewallInactive)
	if suppressedFinding.Status != models.FindingStatusSuppressed || suppressedFinding.Suppression == nil {
		t.Fatalf("finding status = %s suppression=%v, want suppressed", suppressedFinding.Status, suppressedFinding.Suppression)
	}
	if suppressed.FindingCounts != (models.SeverityCounts{}) {
		t.Fatalf("suppressed counts = %+v, want zero", suppressed.FindingCounts)
	}
	if suppressed.PostureScore != 100 {
		t.Fatalf("suppressed posture = %d, want 100", suppressed.PostureScore)
	}

	expired := time.Now().Add(-time.Hour)
	expiredSuppression := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, []models.Suppression{{
		ID:          "sup_2",
		WorkspaceID: "ws_1",
		Fingerprint: firewallFinding.Fingerprint,
		ExpiresAt:   &expired,
	}})
	expiredFinding := mustRule(t, expiredSuppression.Findings, RuleFirewallInactive)
	if expiredFinding.Status != models.FindingStatusOpen || expiredSuppression.PostureScore != 90 {
		t.Fatalf("expired suppression status=%s score=%d, want open/90", expiredFinding.Status, expiredSuppression.PostureScore)
	}
}

type fakeOSV struct {
	vulns map[string][]Vulnerability
	err   error
	calls int
}

func (f *fakeOSV) QueryBatch(_ context.Context, _ []models.PackageInfo) (map[string][]Vulnerability, error) {
	f.calls++
	return f.vulns, f.err
}

type recordingOSV struct {
	packages []models.PackageInfo
	vulns    map[string][]Vulnerability
}

func (r *recordingOSV) QueryBatch(_ context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error) {
	r.packages = append([]models.PackageInfo(nil), pkgs...)
	return r.vulns, nil
}

func TestToxicPublicServiceCVE(t *testing.T) {
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssh-server@8.9": {{
			ID:       "OSV-2024-1",
			Summary:  "regreSSHion",
			Severity: models.SeverityCritical,
			Aliases:  []string{"CVE-2024-6387"},
			Fixed:    "8.9p1-3ubuntu0.10",
		}},
	}}
	facts := models.SnapshotFacts{
		Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 22, Process: "sshd", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
		SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
		Packages: []models.PackageInfo{{Name: "openssh-server", Version: "8.9", Ecosystem: "Ubuntu"}},
	}
	snap := models.Snapshot{ID: "snap_1", Facts: facts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	assertSeverity(t, cve, models.SeverityCritical)
	if !containsString(cve.CVEIDs, "CVE-2024-6387") {
		t.Fatalf("cve ids = %v, want CVE-2024-6387", cve.CVEIDs)
	}
	if cve.RemediationCmd != "sudo apt-get update && sudo apt-get install --only-upgrade openssh-server" {
		t.Fatalf("remediation cmd = %q", cve.RemediationCmd)
	}

	toxic := mustRule(t, result.Findings, RuleToxicPublicService)
	assertSeverity(t, toxic, models.SeverityCritical)
	if toxic.Port != 22 || toxic.Service != "openssh-server" || !containsString(toxic.CVEIDs, "CVE-2024-6387") {
		t.Fatalf("toxic service finding = %+v", toxic)
	}
	for _, factor := range []string{"public_exposure", "high_or_critical_cve"} {
		if !containsString(toxic.ToxicFactors, factor) {
			t.Fatalf("toxic factors %v missing %q", toxic.ToxicFactors, factor)
		}
	}
	mustRule(t, result.Findings, RuleToxicPublicSSH)

	t.Run("blocked service is not toxic", func(t *testing.T) {
		blockedFacts := facts
		blockedFacts.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"}
		blockedSnap := models.Snapshot{ID: "snap_2", Facts: blockedFacts}
		blocked := New(fake).Analyze(context.Background(), "ws_1", baseHost(), blockedSnap, nil, policy, nil)
		mustRule(t, blocked.Findings, RuleCVEPackage)
		assertNoRule(t, blocked.Findings, RuleToxicPublicService)
		assertNoRule(t, blocked.Findings, RuleToxicPublicSSH)
	})
}

func TestUnfixableCVERemediation(t *testing.T) {
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@3.0.0": {{
			ID:       "CVE-2024-0001",
			Summary:  "unfixed distro CVE",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2024-0001"},
		}},
	}}
	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if cve.RemediationCmd != "" {
		t.Fatalf("unfixable remediation cmd = %q, want empty", cve.RemediationCmd)
	}
	if got, ok := cve.Evidence["fix_available"].(bool); !ok || got {
		t.Fatalf("fix_available = %v, want false", cve.Evidence["fix_available"])
	}
	if _, ok := cve.Evidence["fixed_version"]; ok {
		t.Fatalf("unfixable evidence unexpectedly has fixed_version: %+v", cve.Evidence)
	}
	want := "No distribution patch is available yet for openssl 3.0.0; monitor upstream advisories or restrict exposure."
	if cve.Remediation != want {
		t.Fatalf("remediation = %q, want %q", cve.Remediation, want)
	}

	fake.vulns["openssl@3.0.0"][0].Fixed = "3.0.13-0ubuntu3.2"
	fixable := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_2", Facts: facts}, nil, policy, nil)
	fixed := mustRule(t, fixable.Findings, RuleCVEPackage)
	if fixed.RemediationCmd != "sudo apt-get update && sudo apt-get install --only-upgrade openssl" {
		t.Fatalf("fixable remediation cmd = %q", fixed.RemediationCmd)
	}
	if got, ok := fixed.Evidence["fix_available"].(bool); !ok || !got {
		t.Fatalf("fixable fix_available = %v, want true", fixed.Evidence["fix_available"])
	}
	if fixed.Evidence["fixed_version"] != "3.0.13-0ubuntu3.2" {
		t.Fatalf("fixable fixed_version = %v", fixed.Evidence["fixed_version"])
	}
}

func TestUnknownFixStatusRemediationAndPosture(t *testing.T) {
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@3.0.0": {{
			ID:         "CVE-2025-UNKNOWN",
			Summary:    "detail lookup failed",
			Severity:   models.SeverityHigh,
			Aliases:    []string{"CVE-2025-UNKNOWN"},
			FixUnknown: true,
		}},
	}}
	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if cve.RemediationCmd != "" {
		t.Fatalf("unknown fix remediation cmd = %q, want empty", cve.RemediationCmd)
	}
	if _, ok := cve.Evidence["fix_available"]; ok {
		t.Fatalf("unknown fix evidence unexpectedly has fix_available: %+v", cve.Evidence)
	}
	if cve.Evidence["fix_status"] != "unknown" {
		t.Fatalf("fix_status = %v, want unknown", cve.Evidence["fix_status"])
	}
	want := "Advisory fix information for openssl 3.0.0 could not be fully retrieved; verify distribution advisories or restrict exposure."
	if cve.Remediation != want {
		t.Fatalf("remediation = %q, want %q", cve.Remediation, want)
	}
	fullPenalty := ComputePostureScore([]models.Finding{{
		Category: models.CategoryCVE,
		Severity: models.SeverityHigh,
		Status:   models.FindingStatusOpen,
		Evidence: map[string]any{"fix_available": true, "exposed": false},
	}})
	if result.PostureScore != fullPenalty {
		t.Fatalf("posture score = %d, want full unexposed penalty %d", result.PostureScore, fullPenalty)
	}
}

func TestAnalyzeSkipsThirdPartyDebPackages(t *testing.T) {
	var queried []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode querybatch: %v", err)
		}
		results := make([]map[string]any, len(payload.Queries))
		for i, q := range payload.Queries {
			queried = append(queried, q.Package.Name+"@"+q.Version+"|"+q.Package.Ecosystem)
			if q.Package.Name == "nodejs" && q.Version == "18.19.1+dfsg-6ubuntu5" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id":       "UBUNTU-CVE-2024-0002",
					"aliases":  []string{"CVE-2024-0002"},
					"severity": []map[string]string{{"type": "Ubuntu", "score": "HIGH"}},
					"affected": []map[string]any{{
						"package": map[string]string{"name": "nodejs", "ecosystem": "Ubuntu:24.04"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web1", DistroVersion: "24.04.1 LTS"},
		Packages: []models.PackageInfo{
			{Name: "nodejs", Version: "22.24.0-1nodesource1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "NodeSource"},
			{Name: "nodejs", Version: "18.19.1+dfsg-6ubuntu5", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	result := New(client).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	if len(queried) != 1 || queried[0] != "nodejs@18.19.1+dfsg-6ubuntu5|Ubuntu:24.04" {
		t.Fatalf("live OSV queries = %v, want only Ubuntu nodejs", queried)
	}
	cves := ruleFindings(result.Findings, RuleCVEPackage)
	if len(cves) != 1 || !strings.Contains(cves[0].Title, "18.19.1+dfsg-6ubuntu5") {
		t.Fatalf("cve findings = %+v, want only Ubuntu nodejs", cves)
	}

	bundle, err := ParseOfflineBundle([]byte(`{
		"advisories": [
			{"id":"CVE-2024-0001","severity":"high","affected_packages":[{"name":"nodejs","ecosystem":"Ubuntu:24.04","introduced":"0"}]},
			{"id":"CVE-2025-7777","severity":"critical","affected_packages":[{"name":"nodejs","introduced":"22.0.0","fixed":"22.25.0"}]}
		]
	}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle: %v", err)
	}
	airgapClient := NewOSVClient(server.URL, server.Client())
	airgapClient.SetOfflineBundle(bundle, true)
	airgap := New(airgapClient).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_2", Facts: facts}, nil, policy, nil)
	airgapCVEs := ruleFindings(airgap.Findings, RuleCVEPackage)
	if len(airgapCVEs) != 2 {
		t.Fatalf("airgap cve findings = %+v, want Ubuntu advisory + ecosystem-independent advisory for third-party nodejs", airgapCVEs)
	}
	for _, f := range airgapCVEs {
		if strings.Contains(f.Title, "22.24.0-1nodesource1") && !containsString(f.CVEIDs, "CVE-2025-7777") {
			t.Fatalf("third-party nodejs airgap finding = %+v, want CVE-2025-7777 only", f)
		}
		if strings.Contains(f.Title, "22.24.0-1nodesource1") && containsString(f.CVEIDs, "CVE-2024-0001") {
			t.Fatalf("third-party nodejs matched Ubuntu advisory in airgap bundle: %+v", f)
		}
	}
}

func TestComputePostureScoreUnfixableCalibration(t *testing.T) {
	makeCVEs := func(count int, evidence map[string]any) []models.Finding {
		out := make([]models.Finding, 0, count)
		for i := 0; i < count; i++ {
			ev := make(map[string]any, len(evidence))
			for k, v := range evidence {
				ev[k] = v
			}
			out = append(out, models.Finding{
				Severity: models.SeverityCritical,
				Category: models.CategoryCVE,
				Status:   models.FindingStatusOpen,
				Evidence: ev,
			})
		}
		return out
	}

	unfixableBackground := map[string]any{
		"exposed": false, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
	}
	fixable := map[string]any{
		"exposed": false, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.13-0ubuntu3.2", "epss_score": 0.01,
	}
	highEPSS := map[string]any{
		"exposed": false, "package": "libssl3", "fix_available": false, "epss_score": 0.2,
	}
	kevEvidence := map[string]any{
		"exposed": false, "package": "libssl3", "fix_available": false, "epss_score": 0.01, "kev": true,
	}

	lowUnexposed := ComputePostureScore(makeCVEs(25, unfixableBackground))
	if lowUnexposed >= 100 || lowUnexposed < 94 {
		t.Fatalf("25 unexposed unfixable low-EPSS score = %d, want 94..99", lowUnexposed)
	}

	unfixable := ComputePostureScore(makeCVEs(25, unfixableBackground))
	actionable := ComputePostureScore(makeCVEs(25, fixable))
	if actionable >= unfixable-5 {
		t.Fatalf("fixable score = %d, unfixable score = %d; fixable must penalize significantly more", actionable, unfixable)
	}

	highEPSSCore := ComputePostureScore(makeCVEs(25, highEPSS))
	if highEPSSCore >= unfixable {
		t.Fatalf("high-EPSS unfixable score = %d, low-EPSS unfixable score = %d; high EPSS must penalize more", highEPSSCore, unfixable)
	}
	kevFindings := makeCVEs(25, kevEvidence)
	kevFindings[0].KEV = true
	kevScore := ComputePostureScore(kevFindings)
	if kevScore >= unfixable {
		t.Fatalf("KEV unfixable score = %d, low-EPSS unfixable score = %d; KEV must penalize more", kevScore, unfixable)
	}

	exposedUnfixable := ComputePostureScore([]models.Finding{{
		Severity: models.SeverityCritical,
		Category: models.CategoryCVE,
		Status:   models.FindingStatusOpen,
		Evidence: map[string]any{"exposed": true, "package": "libssl3", "fix_available": false},
	}})
	exposedFixable := ComputePostureScore([]models.Finding{{
		Severity: models.SeverityCritical,
		Category: models.CategoryCVE,
		Status:   models.FindingStatusOpen,
		Evidence: map[string]any{"exposed": true, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.13"},
	}})
	if exposedUnfixable != exposedFixable || exposedUnfixable >= 90 {
		t.Fatalf("exposed unfixable score = %d, exposed fixable score = %d; exposed must keep full penalty", exposedUnfixable, exposedFixable)
	}
}

func TestComputePostureScoreUnfixableCriticalNeverFullScore(t *testing.T) {
	makeCVEs := func(count int, kevFirst bool) []models.Finding {
		out := make([]models.Finding, 0, count)
		for i := 0; i < count; i++ {
			out = append(out, models.Finding{
				Severity: models.SeverityCritical,
				Category: models.CategoryCVE,
				Status:   models.FindingStatusOpen,
				KEV:      kevFirst && i == 0,
				Evidence: map[string]any{
					"exposed": false, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
				},
			})
		}
		return out
	}

	if score := ComputePostureScore(makeCVEs(1, false)); score >= 100 || score > 99 {
		t.Fatalf("1 unexposed unfixable critical CVE score = %d, want <= 99", score)
	}

	prev := 100
	for _, count := range []int{1, 2, 3, 5, 10, 25} {
		score := ComputePostureScore(makeCVEs(count, false))
		if score == 100 {
			t.Fatalf("%d unexposed unfixable critical CVE score = 100, must be < 100", count)
		}
		if score > prev {
			t.Fatalf("score increased from %d to %d at %d critical CVEs", prev, score, count)
		}
		prev = score
	}
	want := map[int]int{1: 99, 2: 98, 3: 97, 25: 95}
	for count, expected := range want {
		if got := ComputePostureScore(makeCVEs(count, false)); got != expected {
			t.Fatalf("%d unexposed unfixable critical CVE score = %d, want %d", count, got, expected)
		}
	}

	for _, count := range []int{1, 2, 3} {
		baseScore := ComputePostureScore(makeCVEs(count, false))
		promotedScore := ComputePostureScore(makeCVEs(count, true))
		if promotedScore > baseScore {
			t.Fatalf("promoting 1 of %d critical unfixable CVEs to KEV raised score from %d to %d", count, baseScore, promotedScore)
		}
	}

	exposedFour := make([]models.Finding, 0, 5)
	for range 4 {
		exposedFour = append(exposedFour, models.Finding{
			Severity: models.SeverityCritical,
			Category: models.CategoryCVE,
			Status:   models.FindingStatusOpen,
			Evidence: map[string]any{"exposed": true, "package": "libssl3", "fix_available": false},
		})
	}
	withFifthUnexposed := append(append([]models.Finding(nil), exposedFour...), makeCVEs(1, false)[0])
	withFifthExposed := append(append([]models.Finding(nil), exposedFour...), models.Finding{
		Severity: models.SeverityCritical,
		Category: models.CategoryCVE,
		Status:   models.FindingStatusOpen,
		Evidence: map[string]any{"exposed": true, "package": "libssl3", "fix_available": false},
	})
	if ComputePostureScore(withFifthExposed) > ComputePostureScore(withFifthUnexposed) {
		t.Fatalf("exposing 5th critical CVE at cap raised score from %d to %d", ComputePostureScore(withFifthUnexposed), ComputePostureScore(withFifthExposed))
	}
}

func TestComputePostureScoreUnexposedPenaltyMonotonic(t *testing.T) {
	cveFinding := func(evidence map[string]any) models.Finding {
		return models.Finding{
			Severity: models.SeverityCritical,
			Category: models.CategoryCVE,
			Status:   models.FindingStatusOpen,
			Evidence: evidence,
		}
	}
	actionable := func() models.Finding {
		return cveFinding(map[string]any{
			"exposed": false, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.13-0ubuntu3.2", "epss_score": 0.01,
		})
	}
	unfixable := func() models.Finding {
		return cveFinding(map[string]any{
			"exposed": false, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
		})
	}
	base := make([]models.Finding, 0, 10)
	for range 8 {
		base = append(base, actionable())
	}
	base = append(base, unfixable(), unfixable())
	baseScore := ComputePostureScore(base)

	promoted := make([]models.Finding, len(base))
	copy(promoted, base)
	promoted[8].KEV = true
	promotedScore := ComputePostureScore(promoted)
	if promotedScore > baseScore {
		t.Fatalf("promoting unfixable CVE to KEV raised posture score from %d to %d", baseScore, promotedScore)
	}
}

func TestComputePostureScoreTierMonotonicity(t *testing.T) {
	dormantReachability := func() *models.ReachabilityDecision {
		return &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}
	}
	cveFinding := func(severity models.Severity, evidence map[string]any, reachability *models.ReachabilityDecision) models.Finding {
		return models.Finding{
			Severity:     severity,
			Category:     models.CategoryCVE,
			Status:       models.FindingStatusOpen,
			Evidence:     evidence,
			Reachability: reachability,
		}
	}
	target := func(severity models.Severity, state string) models.Finding {
		switch state {
		case "dormant_unfixable":
			return cveFinding(severity, map[string]any{
				"exposed": false, "running": false, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
			}, dormantReachability())
		case "dormant_fixable":
			return cveFinding(severity, map[string]any{
				"exposed": false, "running": false, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
			}, dormantReachability())
		case "active_unfixable":
			return cveFinding(severity, map[string]any{
				"exposed": false, "running": true, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
			}, nil)
		case "active_fixable":
			return cveFinding(severity, map[string]any{
				"exposed": false, "running": true, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
			}, nil)
		case "loaded_library_unfixable":
			return cveFinding(severity, map[string]any{
				"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
				"fix_available": false, "epss_score": 0.01,
			}, nil)
		case "exposed_fixable":
			return cveFinding(severity, map[string]any{
				"exposed": true, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
			}, nil)
		case "exposed_direct":
			return cveFinding(severity, map[string]any{
				"exposed": true, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
			}, nil)
		case "exposed_kev":
			finding := cveFinding(severity, map[string]any{
				"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
				"fix_available": false, "epss_score": 0.01,
			}, nil)
			finding.KEV = true
			return finding
		case "exposed_high_epss":
			return cveFinding(severity, map[string]any{
				"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
				"fix_available": false, "epss_score": 0.5,
			}, nil)
		case "exposed_nan_epss":
			return cveFinding(severity, map[string]any{
				"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
				"fix_available": false, "epss_score": math.NaN(),
			}, nil)
		case "exposed_unknown_fix":
			return cveFinding(severity, map[string]any{
				"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
				"fix_available": false, "fix_status": "unknown", "epss_score": 0.01,
			}, nil)
		}
		t.Fatalf("unknown target state %q", state)
		return models.Finding{}
	}
	findings := func(count int, severity models.Severity, state string) []models.Finding {
		out := make([]models.Finding, 0, count)
		for range count {
			out = append(out, target(severity, state))
		}
		return out
	}
	exposedPort := func() models.Finding {
		return models.Finding{
			RuleID:   RuleExposurePublicPort,
			Severity: models.SeverityMedium,
			Category: models.CategoryExposure,
			Status:   models.FindingStatusOpen,
		}
	}

	join := func(groups ...[]models.Finding) []models.Finding {
		var out []models.Finding
		for _, group := range groups {
			out = append(out, group...)
		}
		return out
	}
	backgrounds := map[string][]models.Finding{
		"empty": nil,
		"light": {
			{RuleID: RuleExposurePublicPort, Severity: models.SeverityHigh, Category: models.CategoryExposure, Status: models.FindingStatusOpen},
			{RuleID: RuleRuntimeSuspiciousOutbound, Severity: models.SeverityMedium, Category: models.CategoryRuntime, Status: models.FindingStatusOpen},
			{Severity: models.SeverityMedium, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Evidence: map[string]any{
				"exposed": true, "package": "openssl", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
			}},
		},
		"saturated_tier1_caps": join(
			findings(40, models.SeverityCritical, "exposed_fixable"),
			findings(40, models.SeverityHigh, "exposed_fixable"),
			findings(40, models.SeverityMedium, "exposed_fixable"),
			findings(40, models.SeverityLow, "exposed_fixable"),
		),
		"saturated_tier2_caps": join(
			findings(200, models.SeverityCritical, "loaded_library_unfixable"),
			findings(200, models.SeverityHigh, "loaded_library_unfixable"),
			findings(200, models.SeverityMedium, "loaded_library_unfixable"),
			findings(200, models.SeverityLow, "loaded_library_unfixable"),
			findings(200, models.SeverityHigh, "active_fixable"),
		),
		"saturated_combined_tier2_subcap": join(
			findings(2, models.SeverityCritical, "loaded_library_unfixable"),
			findings(1, models.SeverityHigh, "loaded_library_unfixable"),
			findings(200, models.SeverityHigh, "active_fixable"),
			[]models.Finding{exposedPort()},
		),
		"saturated_unexposed_dormant_curves": join(
			findings(200, models.SeverityHigh, "active_fixable"),
			findings(200, models.SeverityHigh, "dormant_fixable"),
			findings(200, models.SeverityMedium, "dormant_unfixable"),
		),
		"mixed_severities": join(
			findings(1, models.SeverityHigh, "exposed_fixable"),
			findings(2, models.SeverityHigh, "active_fixable"),
			findings(1, models.SeverityMedium, "dormant_fixable"),
			findings(1, models.SeverityHigh, "dormant_unfixable"),
			findings(2, models.SeverityLow, "active_unfixable"),
			findings(1, models.SeverityLow, "exposed_fixable"),
			findings(1, models.SeverityLow, "loaded_library_unfixable"),
		),
	}

	transitions := [][2]string{
		{"dormant_unfixable", "dormant_fixable"},
		{"dormant_fixable", "active_fixable"},
		{"active_fixable", "exposed_fixable"},
		{"dormant_unfixable", "active_unfixable"},
		{"active_unfixable", "loaded_library_unfixable"},
		{"loaded_library_unfixable", "exposed_direct"},
		{"loaded_library_unfixable", "exposed_kev"},
		{"loaded_library_unfixable", "exposed_high_epss"},
		{"loaded_library_unfixable", "exposed_nan_epss"},
		{"loaded_library_unfixable", "exposed_fixable"},
		{"loaded_library_unfixable", "exposed_unknown_fix"},
		{"active_unfixable", "active_fixable"},
		{"dormant_unfixable", "exposed_fixable"},
		{"dormant_fixable", "exposed_fixable"},
		{"active_fixable", "exposed_direct"},
	}
	severities := []models.Severity{models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow}
	for bgName, background := range backgrounds {
		for _, severity := range severities {
			for _, transition := range transitions {
				base := append([]models.Finding(nil), background...)
				before := append(append([]models.Finding(nil), base...), target(severity, transition[0]))
				after := append(append([]models.Finding(nil), base...), target(severity, transition[1]))
				beforeScore := ComputePostureScore(before)
				afterScore := ComputePostureScore(after)
				if afterScore > beforeScore {
					t.Fatalf("background=%s severity=%s transition=%s->%s raised score from %d to %d",
						bgName, severity, transition[0], transition[1], beforeScore, afterScore)
				}
			}
		}
	}

	chain := []string{"dormant_unfixable", "dormant_fixable", "active_fixable", "loaded_library_unfixable", "exposed_fixable"}
	for _, severity := range severities {
		prevScore := 101
		for _, state := range chain {
			score := ComputePostureScore([]models.Finding{target(severity, state)})
			if score > prevScore {
				t.Fatalf("severity=%s single-finding chain at %s raised score from %d to %d", severity, state, prevScore, score)
			}
			prevScore = score
		}
	}

	for _, severity := range severities {
		tier2Score := ComputePostureScore([]models.Finding{target(severity, "loaded_library_unfixable")})
		tier3Score := ComputePostureScore([]models.Finding{target(severity, "active_unfixable")})
		if tier2Score >= tier3Score {
			t.Fatalf("severity=%s Tier 2 loaded-library score %d not below Tier 3 unfixable score %d", severity, tier2Score, tier3Score)
		}
	}

	for _, state := range []string{"dormant_unfixable", "dormant_fixable"} {
		if score := ComputePostureScore([]models.Finding{target(models.SeverityCritical, state)}); score != 99 {
			t.Fatalf("single %s critical score = %d, want 99", state, score)
		}
	}
	for _, state := range []string{"dormant_fixable", "dormant_unfixable"} {
		large := findings(10000, models.SeverityCritical, state)
		if score := ComputePostureScore(large); score < 94 {
			t.Fatalf("10000 %s critical score = %d, want >= 94", state, score)
		}
	}

	rng := rand.New(rand.NewPCG(0x5eed, 0xc0ffee))
	tierStates := []string{"t1", "t2", "af", "au", "df", "du"}
	upgradeTargets := [6][]int{
		{},
		{0},
		{0},
		{2, 1, 0},
		{2, 0},
		{4, 3, 2, 1, 0},
	}
	severityList := []models.Severity{models.SeverityLow, models.SeverityMedium, models.SeverityHigh, models.SeverityCritical}
	var templates [6][4]models.Finding
	for tier := 0; tier < 6; tier++ {
		for sev := 0; sev < 4; sev++ {
			templates[tier][sev] = postureCVEFinding(severityList[sev], tierStates[tier])
		}
	}
	type tierEdge struct {
		tier, sev, target int
	}
	var tierEdges []tierEdge
	for tier := 0; tier < 6; tier++ {
		for sev := 0; sev < 4; sev++ {
			for _, target := range upgradeTargets[tier] {
				tierEdges = append(tierEdges, tierEdge{tier: tier, sev: sev, target: target})
			}
		}
	}
	type sevEdge struct {
		tier, sev int
	}
	var sevEdges []sevEdge
	for tier := 0; tier < 6; tier++ {
		for sev := 0; sev < 3; sev++ {
			sevEdges = append(sevEdges, sevEdge{tier: tier, sev: sev})
		}
	}
	for iter := 0; iter < 50000; iter++ {
		var cells [6][4]int
		dense := iter < 10
		for tier := 0; tier < 6; tier++ {
			for sev := 0; sev < 4; sev++ {
				if dense || rng.IntN(100) < 3 {
					cells[tier][sev] = rng.IntN(7)
				}
			}
		}
		var sEdge sevEdge
		var tEdge tierEdge
		addIndex := 0
		kind := iter % 3
		if iter >= 150 {
			pair := iter / 3
			switch kind {
			case 0:
				sEdge = sevEdges[pair%len(sevEdges)]
				if cells[sEdge.tier][sEdge.sev] == 0 {
					cells[sEdge.tier][sEdge.sev] = 1
				}
			case 1:
				tEdge = tierEdges[pair%len(tierEdges)]
				if cells[tEdge.tier][tEdge.sev] == 0 {
					cells[tEdge.tier][tEdge.sev] = 1
				}
			case 2:
				addIndex = pair % 24
			}
		}
		addTier, addSev := addIndex/4, addIndex%4
		total := 0
		for tier := 0; tier < 6; tier++ {
			for sev := 0; sev < 4; sev++ {
				total += cells[tier][sev]
			}
		}
		findings := make([]models.Finding, 0, total+24)
		var first [6][4]int
		for tier := 0; tier < 6; tier++ {
			for sev := 0; sev < 4; sev++ {
				first[tier][sev] = -1
			}
		}
		for tier := 0; tier < 6; tier++ {
			for sev := 0; sev < 4; sev++ {
				for n := 0; n < cells[tier][sev]; n++ {
					if first[tier][sev] < 0 {
						first[tier][sev] = len(findings)
					}
					findings = append(findings, templates[tier][sev])
				}
			}
		}
		baseScore := ComputePostureScore(findings)
		fail := func(kind string, tier, sev, targetTier, targetSev, score int) {
			t.Fatalf("fuzz iter=%d %s tier=%s sev=%s targetTier=%s targetSev=%s raised score from %d to %d cells=%v",
				iter, kind, tierStates[tier], severityList[sev],
				tierStates[targetTier], severityList[targetSev], baseScore, score, cells)
		}
		var old models.Finding
		if iter < 150 {
			for tier := 0; tier < 6; tier++ {
				for sev := 0; sev < 4; sev++ {
					idx := first[tier][sev]
					if idx < 0 {
						continue
					}
					old = findings[idx]
					if sev < 3 {
						findings[idx] = templates[tier][sev+1]
						if score := ComputePostureScore(findings); score > baseScore {
							fail("severity_upgrade", tier, sev, tier, sev+1, score)
						}
						findings[idx] = old
					}
					for _, target := range upgradeTargets[tier] {
						findings[idx] = templates[target][sev]
						if score := ComputePostureScore(findings); score > baseScore {
							fail("tier_upgrade", tier, sev, target, sev, score)
						}
						findings[idx] = old
					}
				}
			}
			baseLen := len(findings)
			for tier := 0; tier < 6; tier++ {
				for sev := 0; sev < 4; sev++ {
					findings = append(findings, templates[tier][sev])
					if score := ComputePostureScore(findings); score > baseScore {
						fail("add_finding", tier, sev, tier, sev, score)
					}
					findings = findings[:baseLen]
				}
			}
			continue
		}
		switch kind {
		case 0:
			severityIdx := first[sEdge.tier][sEdge.sev]
			old = findings[severityIdx]
			findings[severityIdx] = templates[sEdge.tier][sEdge.sev+1]
			if score := ComputePostureScore(findings); score > baseScore {
				fail("severity_upgrade", sEdge.tier, sEdge.sev, sEdge.tier, sEdge.sev+1, score)
			}
			findings[severityIdx] = old
		case 1:
			tierIdx := first[tEdge.tier][tEdge.sev]
			old = findings[tierIdx]
			findings[tierIdx] = templates[tEdge.target][tEdge.sev]
			if score := ComputePostureScore(findings); score > baseScore {
				fail("tier_upgrade", tEdge.tier, tEdge.sev, tEdge.target, tEdge.sev, score)
			}
			findings[tierIdx] = old
		case 2:
			findings = append(findings, templates[addTier][addSev])
			if score := ComputePostureScore(findings); score > baseScore {
				fail("add_finding", addTier, addSev, addTier, addSev, score)
			}
		}
	}
}

func postureCVEFinding(severity models.Severity, state string) models.Finding {
	dormantReachability := &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}
	switch state {
	case "t1":
		return models.Finding{Severity: severity, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Evidence: map[string]any{
			"exposed": true, "package": "openssl", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
		}}
	case "t2":
		return models.Finding{Severity: severity, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Evidence: map[string]any{
			"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
			"fix_available": false, "epss_score": 0.01,
		}}
	case "af":
		return models.Finding{Severity: severity, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Evidence: map[string]any{
			"exposed": false, "running": true, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
		}}
	case "au":
		return models.Finding{Severity: severity, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Evidence: map[string]any{
			"exposed": false, "running": true, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
		}}
	case "df":
		return models.Finding{Severity: severity, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Reachability: dormantReachability, Evidence: map[string]any{
			"exposed": false, "running": false, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
		}}
	case "du":
		return models.Finding{Severity: severity, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Reachability: dormantReachability, Evidence: map[string]any{
			"exposed": false, "running": false, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
		}}
	}
	panic("unknown CVE state: " + state)
}

func TestComputePostureScoreCVERepros(t *testing.T) {
	type itemSpec struct {
		count int
		sev   models.Severity
		state string
	}
	build := func(specs ...itemSpec) []models.Finding {
		var out []models.Finding
		for _, spec := range specs {
			for range spec.count {
				out = append(out, postureCVEFinding(spec.sev, spec.state))
			}
		}
		return out
	}
	assertNotRaised := func(name string, before, after []models.Finding) {
		t.Helper()
		beforeScore := ComputePostureScore(before)
		afterScore := ComputePostureScore(after)
		if afterScore > beforeScore {
			t.Fatalf("%s raised score from %d to %d", name, beforeScore, afterScore)
		}
	}
	upgrades := map[string][]string{
		"du": {"df", "au", "af", "t2", "t1"},
		"df": {"af", "t1"},
		"au": {"af", "t2", "t1"},
		"af": {"t1"},
		"t2": {"t1"},
	}
	severityNext := map[models.Severity]models.Severity{
		models.SeverityLow:      models.SeverityMedium,
		models.SeverityMedium:   models.SeverityHigh,
		models.SeverityHigh:     models.SeverityCritical,
		models.SeverityCritical: models.SeverityCritical,
	}
	checkAllUpgrades := func(name string, specs []itemSpec) {
		t.Helper()
		baseScore := ComputePostureScore(build(specs...))
		for i, spec := range specs {
			if spec.count == 0 {
				continue
			}
			for _, targetState := range upgrades[spec.state] {
				modified := append([]itemSpec(nil), specs...)
				modified[i].count--
				modified = append(modified, itemSpec{count: 1, sev: spec.sev, state: targetState})
				if score := ComputePostureScore(build(modified...)); score > baseScore {
					t.Fatalf("%s: upgrade %s->%s at %s raised score from %d to %d",
						name, spec.state, targetState, spec.sev, baseScore, score)
				}
			}
			if spec.sev != models.SeverityCritical {
				nextSev := severityNext[spec.sev]
				modified := append([]itemSpec(nil), specs...)
				modified[i].count--
				modified = append(modified, itemSpec{count: 1, sev: nextSev, state: spec.state})
				if score := ComputePostureScore(build(modified...)); score > baseScore {
					t.Fatalf("%s: severity promotion %s->%s on %s raised score from %d to %d",
						name, spec.sev, nextSev, spec.state, baseScore, score)
				}
			}
		}
	}

	before := build(itemSpec{3, models.SeverityCritical, "t1"}, itemSpec{1, models.SeverityCritical, "t2"}, itemSpec{1, models.SeverityCritical, "af"})
	after := build(itemSpec{3, models.SeverityCritical, "t1"}, itemSpec{1, models.SeverityCritical, "t2"}, itemSpec{1, models.SeverityCritical, "t1"})
	assertNotRaised("3 T1 Crit + 1 T2 Crit + 1 AF Crit -> expose AF Crit", before, after)
	checkAllUpgrades("3 T1 Crit + 1 T2 Crit + 1 AF Crit", []itemSpec{
		{3, models.SeverityCritical, "t1"}, {1, models.SeverityCritical, "t2"}, {1, models.SeverityCritical, "af"},
	})

	upgradeCases := []struct {
		name  string
		specs []itemSpec
	}{
		{"2 T1 Crit + 3 T2 Crit + 1 AF Crit", []itemSpec{
			{2, models.SeverityCritical, "t1"}, {3, models.SeverityCritical, "t2"}, {1, models.SeverityCritical, "af"},
		}},
		{"4 T1 High + 1 T2 High + 1 AF High", []itemSpec{
			{4, models.SeverityHigh, "t1"}, {1, models.SeverityHigh, "t2"}, {1, models.SeverityHigh, "af"},
		}},
		{"4 T1 Med + 1 T2 Med + 1 AF Med", []itemSpec{
			{4, models.SeverityMedium, "t1"}, {1, models.SeverityMedium, "t2"}, {1, models.SeverityMedium, "af"},
		}},
		{"2 T1 Low + 1 T2 Low + 2 AF Low", []itemSpec{
			{2, models.SeverityLow, "t1"}, {1, models.SeverityLow, "t2"}, {2, models.SeverityLow, "af"},
		}},
		{"3 T1 Crit + 1 T2 Crit + 1 DF Crit + 1 DF Med", []itemSpec{
			{3, models.SeverityCritical, "t1"}, {1, models.SeverityCritical, "t2"},
			{1, models.SeverityCritical, "df"}, {1, models.SeverityMedium, "df"},
		}},
		{"4 T1 High + 1 T2 High + 1 DF High + 1 AF Low + 2 AU Low", []itemSpec{
			{4, models.SeverityHigh, "t1"}, {1, models.SeverityHigh, "t2"}, {1, models.SeverityHigh, "df"},
			{1, models.SeverityLow, "af"}, {2, models.SeverityLow, "au"},
		}},
		{"2 T2 Crit + 1 T2 High + 1 AU Crit + 1 AF Low", []itemSpec{
			{2, models.SeverityCritical, "t2"}, {1, models.SeverityHigh, "t2"},
			{1, models.SeverityCritical, "au"}, {1, models.SeverityLow, "af"},
		}},
		{"1 T2 Crit + 2 T2 High + 1 T2 Low + 1 AU High + 1 DF Crit", []itemSpec{
			{1, models.SeverityCritical, "t2"}, {2, models.SeverityHigh, "t2"}, {1, models.SeverityLow, "t2"},
			{1, models.SeverityHigh, "au"}, {1, models.SeverityCritical, "df"},
		}},
		{"2 T2 Crit + 1 T2 Med + 1 T2 Low + 1 AU Med + 1 DF Crit", []itemSpec{
			{2, models.SeverityCritical, "t2"}, {1, models.SeverityMedium, "t2"}, {1, models.SeverityLow, "t2"},
			{1, models.SeverityMedium, "au"}, {1, models.SeverityCritical, "df"},
		}},
		{"1 T2 Crit + 2 T2 High + 1 T2 Low + 1 DU High + 1 AF Low + 7 AU Low", []itemSpec{
			{1, models.SeverityCritical, "t2"}, {2, models.SeverityHigh, "t2"}, {1, models.SeverityLow, "t2"},
			{1, models.SeverityHigh, "du"}, {1, models.SeverityLow, "af"}, {7, models.SeverityLow, "au"},
		}},
	}
	for _, tc := range upgradeCases {
		checkAllUpgrades(tc.name, tc.specs)
	}

	auBefore := build(itemSpec{2, models.SeverityCritical, "t2"}, itemSpec{1, models.SeverityHigh, "t2"}, itemSpec{1, models.SeverityCritical, "au"}, itemSpec{1, models.SeverityLow, "af"})
	auAfter := build(itemSpec{3, models.SeverityCritical, "t2"}, itemSpec{1, models.SeverityHigh, "t2"}, itemSpec{1, models.SeverityLow, "af"})
	assertNotRaised("promote AU Crit to T2 Crit", auBefore, auAfter)

	caps := []struct {
		name  string
		specs []itemSpec
		want  int
	}{
		{"5 T1 Crit", []itemSpec{{5, models.SeverityCritical, "t1"}}, 64},
		{"5 T2 Crit", []itemSpec{{5, models.SeverityCritical, "t2"}}, 88},
		{"200 T2 Crit", []itemSpec{{200, models.SeverityCritical, "t2"}}, 88},
		{"200 T2 High", []itemSpec{{200, models.SeverityHigh, "t2"}}, 92},
	}
	for _, tc := range caps {
		if score := ComputePostureScore(build(tc.specs...)); score != tc.want {
			t.Fatalf("%s score = %d, want %d", tc.name, score, tc.want)
		}
	}
}

func TestComputePostureScoreSeverityPromotionMonotonic(t *testing.T) {
	categoryFinding := func(category models.FindingCategory, severity models.Severity) models.Finding {
		return models.Finding{Severity: severity, Category: category, Status: models.FindingStatusOpen}
	}
	checkPromotion := func(name string, before, after []models.Finding) {
		t.Helper()
		beforeScore := ComputePostureScore(before)
		afterScore := ComputePostureScore(after)
		if afterScore > beforeScore {
			t.Fatalf("%s raised score from %d to %d", name, beforeScore, afterScore)
		}
	}
	runtimeBefore := []models.Finding{
		categoryFinding(models.CategoryRuntime, models.SeverityCritical),
		categoryFinding(models.CategoryRuntime, models.SeverityCritical),
		categoryFinding(models.CategoryRuntime, models.SeverityCritical),
		categoryFinding(models.CategoryRuntime, models.SeverityHigh),
	}
	runtimeAfter := []models.Finding{
		categoryFinding(models.CategoryRuntime, models.SeverityCritical),
		categoryFinding(models.CategoryRuntime, models.SeverityCritical),
		categoryFinding(models.CategoryRuntime, models.SeverityCritical),
		categoryFinding(models.CategoryRuntime, models.SeverityCritical),
	}
	checkPromotion("3 runtime Crit + 1 High -> 4 runtime Crit", runtimeBefore, runtimeAfter)
	if ComputePostureScore(runtimeBefore) != ComputePostureScore(runtimeAfter) {
		t.Fatalf("runtime promotion scores differ: %d vs %d", ComputePostureScore(runtimeBefore), ComputePostureScore(runtimeAfter))
	}

	directBefore := []models.Finding{
		categoryFinding(models.CategoryExposure, models.SeverityCritical),
		categoryFinding(models.CategoryExposure, models.SeverityCritical),
		categoryFinding(models.CategoryExposure, models.SeverityCritical),
		categoryFinding(models.CategoryExposure, models.SeverityHigh),
	}
	directAfter := []models.Finding{
		categoryFinding(models.CategoryExposure, models.SeverityCritical),
		categoryFinding(models.CategoryExposure, models.SeverityCritical),
		categoryFinding(models.CategoryExposure, models.SeverityCritical),
		categoryFinding(models.CategoryExposure, models.SeverityCritical),
	}
	checkPromotion("3 direct Crit + 1 High -> 4 direct Crit", directBefore, directAfter)
	if ComputePostureScore(directBefore) != ComputePostureScore(directAfter) {
		t.Fatalf("direct promotion scores differ: %d vs %d", ComputePostureScore(directBefore), ComputePostureScore(directAfter))
	}

	t2Before := []models.Finding{
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityMedium, "t2"),
	}
	t2After := []models.Finding{
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
		postureCVEFinding(models.SeverityHigh, "t2"),
	}
	checkPromotion("5 T2 High + 1 Med -> 6 T2 High", t2Before, t2After)
	if ComputePostureScore(t2Before) != ComputePostureScore(t2After) {
		t.Fatalf("T2 promotion scores differ: %d vs %d", ComputePostureScore(t2Before), ComputePostureScore(t2After))
	}

	rng := rand.New(rand.NewPCG(0xabc, 0xdef))
	severities := []models.Severity{models.SeverityLow, models.SeverityMedium, models.SeverityHigh, models.SeverityCritical}
	for iter := 0; iter < 1500; iter++ {
		var counts [4]int
		for sev := 0; sev < 4; sev++ {
			counts[sev] = rng.IntN(7)
		}
		var candidates []int
		for sev := 0; sev < 3; sev++ {
			if counts[sev] > 0 {
				candidates = append(candidates, sev)
			}
		}
		if len(candidates) == 0 {
			continue
		}
		from := candidates[rng.IntN(len(candidates))]
		buildCategory := func(levelCounts [4]int, kind string) []models.Finding {
			var out []models.Finding
			for sev := 0; sev < 4; sev++ {
				for range levelCounts[sev] {
					switch kind {
					case "runtime":
						out = append(out, categoryFinding(models.CategoryRuntime, severities[sev]))
					case "direct":
						out = append(out, categoryFinding(models.CategoryExposure, severities[sev]))
					case "comp":
						out = append(out, categoryFinding(models.CategoryCompliance, severities[sev]))
					case "t1":
						out = append(out, postureCVEFinding(severities[sev], "t1"))
					case "t2":
						out = append(out, postureCVEFinding(severities[sev], "t2"))
					}
				}
			}
			return out
		}
		for _, kind := range []string{"runtime", "direct", "comp", "t1", "t2"} {
			promoted := counts
			promoted[from]--
			promoted[from+1]++
			beforeScore := ComputePostureScore(buildCategory(counts, kind))
			afterScore := ComputePostureScore(buildCategory(promoted, kind))
			if afterScore > beforeScore {
				t.Fatalf("%s severity promotion %s->%s counts=%v raised score from %d to %d",
					kind, severities[from], severities[from+1], counts, beforeScore, afterScore)
			}
		}
	}
}

func TestComputePostureScoreMalformedEvidenceFailClosed(t *testing.T) {
	dormantEvidence := func() map[string]any {
		return map[string]any{
			"exposed": false, "running": false, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
		}
	}
	reachability := func() *models.ReachabilityDecision {
		return &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}
	}
	dormantBaseline := models.Finding{
		Severity: models.SeverityHigh, Category: models.CategoryCVE, Status: models.FindingStatusOpen,
		Evidence: dormantEvidence(), Reachability: reachability(),
	}
	activeBaseline := models.Finding{
		Severity: models.SeverityHigh, Category: models.CategoryCVE, Status: models.FindingStatusOpen,
		Evidence: dormantEvidence(),
	}
	dormantScore := ComputePostureScore([]models.Finding{dormantBaseline})
	activeScore := ComputePostureScore([]models.Finding{activeBaseline})
	if dormantScore <= activeScore {
		t.Fatalf("dormant baseline score = %d, want above active score %d", dormantScore, activeScore)
	}

	malformedDormant := []struct {
		name  string
		key   string
		value any
	}{
		{"epss string high", "epss_score", "0.5"},
		{"epss json number high", "epss_score", json.Number("0.5")},
		{"epss negative underflow string", "epss_score", "-1e-400"},
		{"epss negative underflow json number", "epss_score", json.Number("-1e-400")},
		{"epss negative zero float", "epss_score", math.Copysign(0, -1)},
		{"epss negative inf", "epss_score", math.Inf(-1)},
		{"epss positive inf", "epss_score", math.Inf(1)},
		{"epss nan", "epss_score", math.NaN()},
		{"epss negative", "epss_score", -0.1},
		{"epss null", "epss_score", nil},
		{"epss invalid string", "epss_score", "invalid"},
		{"epss slice", "epss_score", []any{}},
		{"running unknown", "running", "unknown"},
		{"running null", "running", nil},
		{"running number", "running", 1},
		{"exposed null", "exposed", nil},
		{"exposed slice", "exposed", []any{}},
		{"fixed version slice", "fixed_version", []any{"3.0.14"}},
		{"fixed version null", "fixed_version", nil},
		{"fix available null", "fix_available", nil},
		{"fix available string", "fix_available", "unknown"},
		{"fix status number", "fix_status", 123},
		{"fix status null", "fix_status", nil},
		{"kev unknown", "kev", "unknown"},
		{"kev null", "kev", nil},
		{"kev number", "kev", 1},
	}
	for _, tc := range malformedDormant {
		finding := dormantBaseline
		finding.Evidence = dormantEvidence()
		finding.Reachability = reachability()
		finding.Evidence[tc.key] = tc.value
		if score := ComputePostureScore([]models.Finding{finding}); score != activeScore {
			t.Fatalf("%s score = %d, want fail-closed active score %d", tc.name, score, activeScore)
		}
	}
	for _, offVal := range []string{"off", "OFF", " false ", "No", "0"} {
		finding := dormantBaseline
		finding.Evidence = dormantEvidence()
		finding.Reachability = reachability()
		finding.Evidence["running"] = offVal
		finding.Evidence["exposed"] = offVal
		if score := ComputePostureScore([]models.Finding{finding}); score != dormantScore {
			t.Fatalf("valid false flag %q score = %d, want dormant score %d", offVal, score, dormantScore)
		}
	}

	t2Valid := []models.Finding{postureCVEFinding(models.SeverityHigh, "t2")}
	t1Valid := []models.Finding{postureCVEFinding(models.SeverityHigh, "t1")}
	t2Score := ComputePostureScore(t2Valid)
	t1Score := ComputePostureScore(t1Valid)
	if t2Score <= t1Score {
		t.Fatalf("T2 baseline score = %d, want above T1 score %d", t2Score, t1Score)
	}
	malformedT2 := []struct {
		name  string
		key   string
		value any
	}{
		{"fixed version slice", "fixed_version", []any{"3.0.14"}},
		{"fixed version null", "fixed_version", nil},
		{"fix status number", "fix_status", 123},
		{"fix status null", "fix_status", nil},
		{"fix status unknown", "fix_status", "unknown"},
		{"kev unknown", "kev", "unknown"},
		{"kev null", "kev", nil},
		{"fix available string", "fix_available", "false"},
		{"fix available null", "fix_available", nil},
		{"epss string high", "epss_score", "0.5"},
		{"epss json number high", "epss_score", json.Number("0.5")},
		{"epss negative underflow string", "epss_score", "-1e-400"},
		{"epss negative underflow json number", "epss_score", json.Number("-1e-400")},
		{"epss negative zero float", "epss_score", math.Copysign(0, -1)},
		{"epss negative inf", "epss_score", math.Inf(-1)},
		{"epss null", "epss_score", nil},
		{"epss invalid string", "epss_score", "invalid"},
	}
	for _, tc := range malformedT2 {
		finding := postureCVEFinding(models.SeverityHigh, "t2")
		finding.Evidence[tc.key] = tc.value
		if score := ComputePostureScore([]models.Finding{finding}); score != t1Score {
			t.Fatalf("T2 %s score = %d, want T1 fail-closed score %d", tc.name, score, t1Score)
		}
	}

	contradictory := func() []models.Finding {
		target := postureCVEFinding(models.SeverityHigh, "du")
		target.Evidence["fixed_version"] = "3.0.14"
		return []models.Finding{
			postureCVEFinding(models.SeverityLow, "af"),
			postureCVEFinding(models.SeverityHigh, "du"),
			target,
		}
	}
	baseContradictory := ComputePostureScore(contradictory())
	for _, tc := range []struct {
		name   string
		mutate func(*models.Finding)
	}{
		{"nil reachability", func(f *models.Finding) { f.Reachability = nil }},
		{"reachable", func(f *models.Finding) {
			f.Reachability = &models.ReachabilityDecision{State: models.Reachable, Coverage: models.ReachabilityCoverageComplete}
		}},
		{"running true", func(f *models.Finding) { f.Evidence["running"] = true }},
		{"epss nil", func(f *models.Finding) { f.Evidence["epss_score"] = nil }},
		{"epss neg zero", func(f *models.Finding) { f.Evidence["epss_score"] = math.Copysign(0, -1) }},
		{"epss string high", func(f *models.Finding) { f.Evidence["epss_score"] = "0.5" }},
		{"kev unknown", func(f *models.Finding) { f.Evidence["kev"] = "unknown" }},
	} {
		findings := contradictory()
		tc.mutate(&findings[2])
		if after := ComputePostureScore(findings); after > baseContradictory {
			t.Fatalf("contradictory dormant fix evidence (%s) raised score from %d to %d", tc.name, baseContradictory, after)
		}
	}
}

func TestComputePostureScoreFailClosedReachabilityAndLinkage(t *testing.T) {
	dormantReachability := &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}
	dormantEvidence := func() map[string]any {
		return map[string]any{
			"exposed": false, "running": false, "package": "libssl3", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01,
		}
	}
	dormantBaseline := models.Finding{
		Severity:     models.SeverityHigh,
		Category:     models.CategoryCVE,
		Status:       models.FindingStatusOpen,
		Evidence:     dormantEvidence(),
		Reachability: dormantReachability,
	}
	activeBaseline := models.Finding{
		Severity: models.SeverityHigh,
		Category: models.CategoryCVE,
		Status:   models.FindingStatusOpen,
		Evidence: dormantEvidence(),
	}
	dormantScore := ComputePostureScore([]models.Finding{dormantBaseline})
	activeScore := ComputePostureScore([]models.Finding{activeBaseline})
	if dormantScore <= activeScore {
		t.Fatalf("dormant baseline score = %d, want above active unexposed score %d", dormantScore, activeScore)
	}

	reachabilityDenied := []struct {
		name         string
		reachability *models.ReachabilityDecision
	}{
		{"nil reachability", nil},
		{"unknown state", &models.ReachabilityDecision{State: models.Unknown, Coverage: models.ReachabilityCoverageComplete}},
		{"reachable state", &models.ReachabilityDecision{State: models.Reachable, Coverage: models.ReachabilityCoverageComplete}},
		{"partial coverage", &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoveragePartial}},
		{"unavailable coverage", &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageUnavailable}},
		{"empty coverage", &models.ReachabilityDecision{State: models.NotObserved, Coverage: ""}},
	}
	for _, tc := range reachabilityDenied {
		finding := dormantBaseline
		finding.Evidence = dormantEvidence()
		finding.Reachability = tc.reachability
		if score := ComputePostureScore([]models.Finding{finding}); score != activeScore {
			t.Fatalf("%s score = %d, want active unexposed score %d", tc.name, score, activeScore)
		}
	}
	evidenceDenied := []struct {
		name   string
		mutate func(*models.Finding)
	}{
		{"running true bool", func(f *models.Finding) { f.Evidence["running"] = true }},
		{"running true string", func(f *models.Finding) { f.Evidence["running"] = "true" }},
		{"kev field", func(f *models.Finding) { f.KEV = true }},
		{"kev evidence", func(f *models.Finding) { f.Evidence["kev"] = true }},
		{"epss threshold", func(f *models.Finding) { f.Evidence["epss_score"] = 0.1 }},
		{"epss high", func(f *models.Finding) { f.Evidence["epss_score"] = 0.5 }},
		{"epss nan", func(f *models.Finding) { f.Evidence["epss_score"] = math.NaN() }},
		{"fix status unknown", func(f *models.Finding) { f.Evidence["fix_status"] = "unknown" }},
	}
	for _, tc := range evidenceDenied {
		finding := dormantBaseline
		finding.Evidence = dormantEvidence()
		finding.Reachability = &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}
		tc.mutate(&finding)
		if score := ComputePostureScore([]models.Finding{finding}); score != activeScore {
			t.Fatalf("%s score = %d, want active unexposed score %d", tc.name, score, activeScore)
		}
	}

	loadedEvidence := func() map[string]any {
		return map[string]any{
			"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
			"fix_available": false, "epss_score": 0.01,
		}
	}
	loadedBaseline := models.Finding{
		Severity: models.SeverityHigh,
		Category: models.CategoryCVE,
		Status:   models.FindingStatusOpen,
		Evidence: loadedEvidence(),
	}
	directEvidence := map[string]any{
		"exposed": true, "package": "libssl3", "fix_available": false, "epss_score": 0.01,
	}
	directBaseline := models.Finding{
		Severity: models.SeverityHigh,
		Category: models.CategoryCVE,
		Status:   models.FindingStatusOpen,
		Evidence: directEvidence,
	}
	loadedScore := ComputePostureScore([]models.Finding{loadedBaseline})
	directScore := ComputePostureScore([]models.Finding{directBaseline})
	if loadedScore <= directScore {
		t.Fatalf("loaded library score = %d, want above direct exposed score %d", loadedScore, directScore)
	}

	tier2Denied := []struct {
		name   string
		mutate func(*models.Finding)
	}{
		{"linkage absent", func(f *models.Finding) { delete(f.Evidence, "exposure_linkage") }},
		{"linkage direct", func(f *models.Finding) { f.Evidence["exposure_linkage"] = "direct" }},
		{"fix available absent", func(f *models.Finding) { delete(f.Evidence, "fix_available") }},
		{"fix available true", func(f *models.Finding) { f.Evidence["fix_available"] = true }},
		{"fix status unknown", func(f *models.Finding) { f.Evidence["fix_status"] = "unknown" }},
		{"fixed version present", func(f *models.Finding) { f.Evidence["fixed_version"] = "3.0.14" }},
		{"kev field", func(f *models.Finding) { f.KEV = true }},
		{"kev evidence", func(f *models.Finding) { f.Evidence["kev"] = true }},
		{"epss threshold", func(f *models.Finding) { f.Evidence["epss_score"] = 0.1 }},
		{"epss high", func(f *models.Finding) { f.Evidence["epss_score"] = 0.5 }},
		{"epss nan", func(f *models.Finding) { f.Evidence["epss_score"] = math.NaN() }},
	}
	for _, tc := range tier2Denied {
		finding := loadedBaseline
		finding.Evidence = loadedEvidence()
		tc.mutate(&finding)
		if score := ComputePostureScore([]models.Finding{finding}); score != directScore {
			t.Fatalf("Tier 2 gate denied (%s) score = %d, want full Tier 1 exposed score %d", tc.name, score, directScore)
		}
	}
}

func TestComputePostureScoreRealisticFleetAndCaps(t *testing.T) {
	cve := func(severity models.Severity, evidence map[string]any, reachability *models.ReachabilityDecision) models.Finding {
		return models.Finding{
			Severity:     severity,
			Category:     models.CategoryCVE,
			Status:       models.FindingStatusOpen,
			Evidence:     evidence,
			Reachability: reachability,
		}
	}
	fleet := func(dormantFixable bool) []models.Finding {
		out := make([]models.Finding, 0, 59)
		for range 2 {
			out = append(out, models.Finding{
				RuleID:   RuleExposurePublicPort,
				Severity: models.SeverityMedium,
				Category: models.CategoryExposure,
				Status:   models.FindingStatusOpen,
			})
		}
		for range 5 {
			out = append(out, cve(models.SeverityHigh, map[string]any{
				"exposed": true, "exposure_linkage": ExposureLinkageLoadedLibrary, "package": "libssl3",
				"fix_available": false, "epss_score": 0.01,
			}, nil))
		}
		for range 33 {
			out = append(out, cve(models.SeverityHigh, map[string]any{
				"exposed": false, "running": false, "package": "libssl3",
				"fix_available": dormantFixable, "fixed_version": func() string {
					if dormantFixable {
						return "3.0.14"
					}
					return ""
				}(),
				"epss_score": 0.01,
			}, &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}))
		}
		for range 19 {
			out = append(out, cve(models.SeverityMedium, map[string]any{
				"exposed": false, "running": false, "package": "libssl3",
				"fix_available": dormantFixable, "fixed_version": func() string {
					if dormantFixable {
						return "3.0.14"
					}
					return ""
				}(),
				"epss_score": 0.01,
			}, &models.ReachabilityDecision{State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete}))
		}
		return out
	}

	if score := ComputePostureScore(fleet(true)); score < 74 || score > 88 {
		t.Fatalf("fleet with fixable dormant CVEs score = %d, want 74..88", score)
	}
	if score := ComputePostureScore(fleet(false)); score < 74 || score > 88 {
		t.Fatalf("fleet with unfixable dormant CVEs score = %d, want 74..88", score)
	}

	exposedToxic := []models.Finding{
		{RuleID: RuleToxicPublicService, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen},
		{RuleID: RuleExposureSensitive, Severity: models.SeverityCritical, Category: models.CategoryExposure, Status: models.FindingStatusOpen},
		{RuleID: RuleRuntimeReverseShell, Severity: models.SeverityCritical, Category: models.CategoryRuntime, Status: models.FindingStatusOpen},
		cve(models.SeverityCritical, map[string]any{"exposed": true, "package": "openssl", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01}, nil),
		cve(models.SeverityHigh, map[string]any{"exposed": true, "package": "openssl", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01}, nil),
	}
	if score := ComputePostureScore(exposedToxic); score >= 30 {
		t.Fatalf("genuinely exposed toxic host score = %d, want < 30", score)
	}

	multiToxic := []models.Finding{
		{RuleID: RuleToxicPublicService, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen},
		{RuleID: RuleToxicPublicDocker, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen},
		{RuleID: RuleRuntimeReverseShell, Severity: models.SeverityCritical, Category: models.CategoryRuntime, Status: models.FindingStatusOpen},
		cve(models.SeverityCritical, map[string]any{"exposed": true, "package": "openssl", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01}, nil),
		cve(models.SeverityHigh, map[string]any{"exposed": true, "package": "openssl", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01}, nil),
		cve(models.SeverityMedium, map[string]any{"exposed": true, "package": "openssl", "fix_available": true, "fixed_version": "3.0.14", "epss_score": 0.01}, nil),
		{RuleID: RuleRuntimeSuspiciousOutbound, Severity: models.SeverityHigh, Category: models.CategoryRuntime, Status: models.FindingStatusOpen},
	}
	if score := ComputePostureScore(multiToxic); score != 0 {
		t.Fatalf("multi-toxic exposed host score = %d, want 0", score)
	}
	twoToxic := []models.Finding{
		{RuleID: RuleToxicPublicService, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen},
		{RuleID: RuleToxicPublicDocker, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen},
	}
	threeToxic := append(append([]models.Finding(nil), twoToxic...), models.Finding{
		RuleID: RuleToxicPublicSSH, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen,
	})
	if threeToxicScore, twoToxicScore := ComputePostureScore(threeToxic), ComputePostureScore(twoToxic); threeToxicScore >= twoToxicScore {
		t.Fatalf("toxic combos capped: 3 toxic score %d, 2 toxic score %d", threeToxicScore, twoToxicScore)
	}

	bursts := []struct {
		name     string
		category models.FindingCategory
		severity models.Severity
		want     int
	}{
		{"runtimeCritical", models.CategoryRuntime, models.SeverityCritical, 48},
		{"runtimeHigh", models.CategoryRuntime, models.SeverityHigh, 70},
		{"directCritical", models.CategoryExposure, models.SeverityCritical, 55},
		{"directHigh", models.CategoryExposure, models.SeverityHigh, 72},
	}
	for _, burst := range bursts {
		findings := make([]models.Finding, 0, 100)
		for range 100 {
			findings = append(findings, models.Finding{
				Severity: burst.severity,
				Category: burst.category,
				Status:   models.FindingStatusOpen,
			})
		}
		if score := ComputePostureScore(findings); score != burst.want {
			t.Fatalf("%s burst score = %d, want bounded cap score %d", burst.name, score, burst.want)
		}
	}
}

func TestComputeAttackSurface(t *testing.T) {
	snap := models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1", IPs: []string{"203.0.113.10"}},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", Port: 443, Process: "nginx", Public: true, ContainerName: "web"},
				{Protocol: "tcp", Port: 5432, Process: "postgres", Public: true},
				{Protocol: "tcp", Port: 8080, Process: "app", Public: true},
				{Protocol: "tcp", Port: 3000, Process: "dev", Public: false},
			},
			Firewall: models.FirewallPosture{
				Backend:        "ufw",
				Active:         true,
				DefaultInbound: "deny",
				Rules: []models.FirewallRule{
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"},
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", From: "10.0.0.0/8"},
				},
			},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: time.Now().UTC()},
			},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
				{ID: "c1", Name: "web", Image: "nginx:1.25", Ports: []models.DockerPortBinding{{HostPort: 443, ContainerPort: 443, Protocol: "tcp"}}},
			}},
		},
	}
	findings := []models.Finding{
		{ID: "f_toxic", Port: 443, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen, Service: "web"},
		{ID: "f_cve", Port: 5432, Severity: models.SeverityHigh, Category: models.CategoryCVE, Status: models.FindingStatusOpen},
		{ID: "f_suppressed", Port: 8080, Severity: models.SeverityCritical, Category: models.CategoryExposure, Status: models.FindingStatusSuppressed},
	}

	entries := ComputeAttackSurface(baseHost(), snap, findings)
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4", len(entries))
	}
	ports := []int{entries[0].Port, entries[1].Port, entries[2].Port, entries[3].Port}
	if fmt.Sprint(ports) != "[443 5432 8080 3000]" {
		t.Fatalf("sort order = %v, want [443 5432 8080 3000]", ports)
	}

	first := entries[0]
	if !first.Toxic || first.FirewallStatus != FirewallStatusExposed || first.ExposureRisk != models.SeverityCritical {
		t.Fatalf("first entry = %+v", first)
	}
	if first.ContainerImage != "nginx:1.25" || first.ContainerName != "web" || first.FindingCount != 1 {
		t.Fatalf("first entry container/finding data = %+v", first)
	}
	if !strings.Contains(first.Summary, "exposed to the internet") {
		t.Fatalf("summary = %q", first.Summary)
	}

	second := entries[1]
	if second.FirewallStatus != FirewallStatusRestricted || second.ExposureRisk != models.SeverityHigh {
		t.Fatalf("second entry = %+v", second)
	}
	third := entries[2]
	if third.Toxic || third.FirewallStatus != FirewallStatusBlocked || third.ExposureRisk != models.SeverityLow || third.FindingCount != 0 {
		t.Fatalf("third entry = %+v", third)
	}
	fourth := entries[3]
	if fourth.FirewallStatus != FirewallStatusLoopback || fourth.ExposureRisk != models.SeverityInfo || fourth.Toxic {
		t.Fatalf("fourth entry = %+v", fourth)
	}
}

func TestComputeDrift(t *testing.T) {
	prev := models.Snapshot{
		ID: "snap_prev",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1"},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", Port: 22, Process: "sshd", Public: true},
			},
			Firewall: models.FirewallPosture{
				Backend:        "ufw",
				Active:         true,
				DefaultInbound: "deny",
				Rules:          []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "anywhere"}},
			},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"},
			Docker:   models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "web", Image: "nginx:1"}}},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "1.1.1n", Arch: "amd64", Ecosystem: "Ubuntu"}},
			TLSCerts: []models.TLSCertInfo{{Source: "nginx", Target: "example.com:443", DaysRemaining: 30}},
		},
	}
	curr := models.Snapshot{
		ID: "snap_curr",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1"},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", Port: 22, Process: "sshd", Public: true},
				{Protocol: "tcp", Port: 8080, Process: "app", Public: true},
				{Protocol: "tcp", Port: 3000, Process: "dev", Public: false},
			},
			Firewall: models.FirewallPosture{
				Backend:        "ufw",
				Active:         false,
				DefaultInbound: "allow",
				Rules:          []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "anywhere"}},
			},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
			Docker:   models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "web", Image: "nginx:1", Privileged: true, RunningAsRoot: true}}},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "1.1.1o", Arch: "amd64", Ecosystem: "Ubuntu"}},
			TLSCerts: []models.TLSCertInfo{{Source: "nginx", Target: "example.com:443", DaysRemaining: -1, Expired: true}},
		},
	}

	events := ComputeDrift("ws_1", baseHost(), prev, curr)
	if len(events) != 9 {
		t.Fatalf("drift events = %d, want 9: %+v", len(events), events)
	}

	checks := []struct {
		kind     string
		severity models.Severity
		title    string
	}{
		{"port_added", models.SeverityHigh, "New public listening port tcp/8080"},
		{"port_added", models.SeverityLow, "New listening port tcp/3000"},
		{"firewall_status", models.SeverityCritical, "Host firewall disabled"},
		{"ssh_config", models.SeverityHigh, "SSH root login was enabled"},
		{"ssh_config", models.SeverityHigh, "SSH password authentication was enabled"},
		{"docker_posture", models.SeverityHigh, "Container \"web\" became privileged"},
		{"docker_posture", models.SeverityMedium, "Container \"web\" started running as root"},
		{"package_upgraded", models.SeverityInfo, "Package upgraded"},
		{"tls_cert", models.SeverityHigh, "TLS certificate expired"},
	}
	for _, check := range checks {
		if !hasDriftEvent(events, check.kind, check.severity, check.title) {
			t.Fatalf("missing drift event kind=%s severity=%s title=%q in %+v", check.kind, check.severity, check.title, events)
		}
	}
}

func TestComputeDriftIgnoresMalformedCertErrorEntries(t *testing.T) {
	prev := models.Snapshot{
		ID: "snap_prev_malformed_cert",
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "web1"},
			TLSCerts: []models.TLSCertInfo{{Source: "file", Target: "/etc/ssl/app.pem", DaysRemaining: 90}},
		},
	}
	curr := models.Snapshot{
		ID: "snap_curr_malformed_cert",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "web1"},
			TLSCerts: []models.TLSCertInfo{
				{Source: "file", Target: "/etc/ssl/app.pem", DaysRemaining: 90},
				{Source: "file", Target: "/etc/ssl/app.pem", DaysRemaining: 0, Error: "malformed cert"},
			},
		},
	}
	events := ComputeDrift("ws_1", baseHost(), prev, curr)
	for _, event := range events {
		if event.Kind == "tls_cert" {
			t.Fatalf("unexpected tls_cert drift event from malformed cert entry: %+v", event)
		}
	}
}

func TestFingerprintAndScoring(t *testing.T) {
	first := Fingerprint("host_1", "rule", "port", "22")
	second := Fingerprint("host_1", "rule", "port", "22")
	other := Fingerprint("host_1", "rule", "port", "23")
	if first != second || first == other {
		t.Fatalf("fingerprints not deterministic: %q %q %q", first, second, other)
	}
	if len(first) != 24 {
		t.Fatalf("fingerprint length = %d, want 24", len(first))
	}
	if _, err := hex.DecodeString(first); err != nil {
		t.Fatalf("fingerprint is not hex: %v", err)
	}

	findings := []models.Finding{
		{Severity: models.SeverityCritical, Category: models.CategoryExposure, Status: models.FindingStatusOpen},
		{Severity: models.SeverityHigh, Category: models.CategorySSH, Status: models.FindingStatusOpen},
		{Severity: models.SeverityMedium, Category: models.CategoryDocker, Status: models.FindingStatusOpen},
		{Severity: models.SeverityLow, Category: models.CategoryTLS, Status: models.FindingStatusOpen},
		{Severity: models.SeverityCritical, Category: models.CategoryExposure, Status: models.FindingStatusSuppressed},
		{Severity: models.SeverityHigh, Category: models.CategorySSH, Status: models.FindingStatusResolved},
	}
	counts := CountOpenFindings(findings)
	if counts != (models.SeverityCounts{Critical: 1, High: 1, Medium: 1, Low: 1}) {
		t.Fatalf("counts = %+v", counts)
	}
	// 18 (critical) + 10 (high) + 4 (medium) + 1 (low)
	if score := ComputePostureScore(findings); score != 67 {
		t.Fatalf("score = %d, want 67", score)
	}
	if score := ComputePostureScore([]models.Finding{{Severity: models.SeverityCritical, Category: models.CategoryExposure, Status: models.FindingStatusSuppressed}}); score != 100 {
		t.Fatalf("suppressed-only score = %d, want 100", score)
	}
	if score := ComputePostureScore(nil); score != 100 {
		t.Fatalf("empty score = %d, want 100", score)
	}
}

func TestCalibratedPostureScore(t *testing.T) {
	unexposedCVEs := func(count int) []models.Finding {
		out := make([]models.Finding, 0, count)
		for i := 0; i < count; i++ {
			out = append(out, models.Finding{
				Severity: models.SeverityCritical,
				Category: models.CategoryCVE,
				Status:   models.FindingStatusOpen,
				Evidence: map[string]any{"exposed": false, "running": false},
			})
		}
		return out
	}

	t.Run("hardened ubuntu with background OS CVEs", func(t *testing.T) {
		findings := unexposedCVEs(40)
		score := ComputePostureScore(findings)
		if score < 75 || score > 92 {
			t.Fatalf("hardened score = %d, want 75..92", score)
		}
	})

	t.Run("exposed misconfigured VPS", func(t *testing.T) {
		findings := []models.Finding{
			{Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen},
			{Severity: models.SeverityCritical, Category: models.CategoryExposure, Status: models.FindingStatusOpen},
			{Severity: models.SeverityHigh, Category: models.CategoryFirewall, Status: models.FindingStatusOpen},
			{Severity: models.SeverityHigh, Category: models.CategorySSH, Status: models.FindingStatusOpen},
			{Severity: models.SeverityMedium, Category: models.CategorySSH, Status: models.FindingStatusOpen},
		}
		score := ComputePostureScore(findings)
		if score < 15 || score > 45 {
			t.Fatalf("exposed score = %d, want 15..45", score)
		}
	})

	t.Run("exposed CVE hurts more than background CVEs", func(t *testing.T) {
		exposed := []models.Finding{{
			Severity: models.SeverityCritical,
			Category: models.CategoryCVE,
			Status:   models.FindingStatusOpen,
			Evidence: map[string]any{"exposed": true},
		}}
		background := unexposedCVEs(1)
		exposedScore := ComputePostureScore(exposed)
		backgroundScore := ComputePostureScore(background)
		if exposedScore >= backgroundScore {
			t.Fatalf("exposed CVE score = %d, background score = %d; exposed should hurt more", exposedScore, backgroundScore)
		}
	})

	t.Run("single toxic combo with background CVEs drops below 60", func(t *testing.T) {
		findings := append(unexposedCVEs(12), models.Finding{
			Severity: models.SeverityCritical,
			Category: models.CategoryToxicCombo,
			Status:   models.FindingStatusOpen,
		})
		score := ComputePostureScore(findings)
		if score >= 60 {
			t.Fatalf("score = %d, want < 60", score)
		}
		if score < 45 {
			t.Fatalf("score = %d, want background CVEs to remain visible", score)
		}
	})

	t.Run("score clamps at zero", func(t *testing.T) {
		findings := make([]models.Finding, 0, 20)
		for i := 0; i < 20; i++ {
			findings = append(findings, models.Finding{Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen})
		}
		if score := ComputePostureScore(findings); score != 0 {
			t.Fatalf("score = %d, want 0", score)
		}
	})
}

func TestOSVClientRichBatch(t *testing.T) {
	var batchCalls atomic.Int32
	var detailCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			var payload struct {
				Queries []struct {
					Package struct {
						Name      string `json:"name"`
						Ecosystem string `json:"ecosystem"`
					} `json:"package"`
					Version string `json:"version"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch request: %v", err)
			}
			if len(payload.Queries) != 1 || payload.Queries[0].Package.Name != "openssl" || payload.Queries[0].Package.Ecosystem != "Ubuntu" {
				t.Errorf("unexpected batch payload: %+v", payload)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"GHSA-aaaa-bbbb","summary":"openssl memory corruption","aliases":["CVE-2024-1111"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"ecosystem":"Ubuntu","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2"}]}]}]}]}]}`)
		default:
			detailCalls.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}})
	if err != nil {
		t.Fatalf("QueryBatch error: %v", err)
	}
	list := vulns["openssl@3.0.0"]
	if len(list) != 1 {
		t.Fatalf("vulns = %+v, want 1", vulns)
	}
	vuln := list[0]
	if vuln.Severity != models.SeverityCritical {
		t.Fatalf("severity = %s, want critical", vuln.Severity)
	}
	if vuln.Fixed != "3.0.2" || vuln.Summary == "" || !containsString(vuln.Aliases, "CVE-2024-1111") {
		t.Fatalf("vuln = %+v", vuln)
	}
	if batchCalls.Load() != 1 || detailCalls.Load() != 0 {
		t.Fatalf("batch calls = %d detail calls = %d, want 1/0", batchCalls.Load(), detailCalls.Load())
	}
}

func TestOSVClientMinimalBatchDetailsAndCache(t *testing.T) {
	var batchCalls atomic.Int32
	var detailCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			batchCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"CVE-2024-2222","modified":"2024-01-01T00:00:00Z"}]}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2024-2222":
			detailCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"CVE-2024-2222","summary":"redis remote code execution","database_specific":{"severity":"CRITICAL"},"aliases":["CVE-2024-2222"],"affected":[{"package":{"ecosystem":"Debian","name":"redis-server"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.0.15"}]}]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	pkgs := []models.PackageInfo{{Name: "redis-server", Version: "7.0.14", Ecosystem: "Debian"}}

	first, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("first QueryBatch error: %v", err)
	}
	firstList := first["redis-server@7.0.14"]
	if len(firstList) != 1 {
		t.Fatalf("first vulns = %+v", first)
	}
	if firstList[0].Severity != models.SeverityCritical || firstList[0].Fixed != "7.0.15" || firstList[0].Summary == "" {
		t.Fatalf("first vuln = %+v", firstList[0])
	}
	if batchCalls.Load() != 1 || detailCalls.Load() != 1 {
		t.Fatalf("first calls batch=%d detail=%d, want 1/1", batchCalls.Load(), detailCalls.Load())
	}

	second, err := client.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("second QueryBatch error: %v", err)
	}
	if len(second["redis-server@7.0.14"]) != 1 {
		t.Fatalf("cached vulns = %+v", second)
	}
	if batchCalls.Load() != 1 || detailCalls.Load() != 1 {
		t.Fatalf("cached calls batch=%d detail=%d, want 1/1", batchCalls.Load(), detailCalls.Load())
	}
}

func TestOSVDetailCacheReusedAcrossBatches(t *testing.T) {
	var detailCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"CVE-2024-3333"}]}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/CVE-2024-3333":
			detailCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"CVE-2024-3333","summary":"cached detail","database_specific":{"severity":"HIGH"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{{Name: "redis-server", Version: "7.0.14", Ecosystem: "Debian"}}); err != nil {
		t.Fatalf("first QueryBatch error: %v", err)
	}
	if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{{Name: "redis-server", Version: "7.0.13", Ecosystem: "Debian"}}); err != nil {
		t.Fatalf("second QueryBatch error: %v", err)
	}
	if detailCalls.Load() != 1 {
		t.Fatalf("detail calls = %d, want 1 (raw detail cache)", detailCalls.Load())
	}
}

func TestOSVClientBatchFailurePropagates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}})
	if err == nil {
		t.Fatal("offline QueryBatch error = nil, want batch failure propagated")
	}
	if len(vulns) != 0 {
		t.Fatalf("offline vulns = %+v, want empty", vulns)
	}
}

func TestOSVEcosystemReleaseSuffix(t *testing.T) {
	cases := []struct {
		name     string
		pkg      models.PackageInfo
		version  string
		expected string
	}{
		{"ubuntu", models.PackageInfo{Ecosystem: "Ubuntu"}, "24.04.1 LTS", "Ubuntu:24.04"},
		{"debian", models.PackageInfo{Ecosystem: "Debian"}, "12.5", "Debian:12"},
		{"alpine", models.PackageInfo{Ecosystem: "Alpine"}, "3.20.3", "Alpine:v3.20"},
		{"apk manager", models.PackageInfo{Manager: "apk"}, "3.19.1", "Alpine:v3.19"},
		{"already versioned", models.PackageInfo{Ecosystem: "Ubuntu:22.04"}, "24.04", "Ubuntu:22.04"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := packageEcosystemWithRelease(tc.pkg, tc.version)
			if got != tc.expected {
				t.Fatalf("ecosystem = %q, want %q", got, tc.expected)
			}
			if normalized := normalizeEcosystem(got); normalized != tc.expected {
				t.Fatalf("normalized = %q, want %q", normalized, tc.expected)
			}
		})
	}
}

func TestAnalyzePreservesOriginalEcosystemFingerprint(t *testing.T) {
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"openssl@3.0.0": {{ID: "CVE-2024-0001", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-0001"}}},
	}}
	host := baseHost()
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "web1", DistroVersion: "24.04.1 LTS"},
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	result := New(rec).Analyze(context.Background(), "ws_1", host, models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	if len(rec.packages) != 1 || rec.packages[0].Ecosystem != "Ubuntu:24.04" {
		t.Fatalf("queried packages = %+v, want Ubuntu:24.04", rec.packages)
	}
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	wantFingerprint := Fingerprint(host.ID, RuleCVEPackage, "package", "openssl", "ubuntu")
	if cve.Fingerprint != wantFingerprint {
		t.Fatalf("fingerprint = %s, want %s", cve.Fingerprint, wantFingerprint)
	}
	if cve.Evidence["ecosystem"] != "Ubuntu" {
		t.Fatalf("evidence ecosystem = %v, want Ubuntu", cve.Evidence["ecosystem"])
	}
}

func TestAnalyzeEnrichesOSVEcosystem(t *testing.T) {
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"openssl@3.0.0": {{ID: "CVE-2024-0001", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-0001"}}},
	}}
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "web1", DistroVersion: "24.04.1 LTS"},
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	result := New(rec).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	if len(rec.packages) != 1 || rec.packages[0].Ecosystem != "Ubuntu:24.04" {
		t.Fatalf("queried packages = %+v, want Ubuntu:24.04", rec.packages)
	}
	if len(result.Findings) == 0 {
		t.Fatal("expected CVE finding")
	}
	mustRule(t, result.Findings, RuleCVEPackage)
}

func TestOSVQueryBatchVersionedEcosystem(t *testing.T) {
	var mu sync.Mutex
	var ecosystems []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Queries []struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
		}
		mu.Lock()
		for _, query := range payload.Queries {
			ecosystems = append(ecosystems, query.Package.Ecosystem)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results":[{}]}`)
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04"}}); err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ecosystems) != 1 || ecosystems[0] != "Ubuntu:24.04" {
		t.Fatalf("ecosystems = %v, want [Ubuntu:24.04]", ecosystems)
	}
}

func TestOSVPartialChunkFailureSurvives(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(payload.Queries) == 0 || payload.Queries[0].Package.Name != "pkg-000" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		results := make([]map[string]any, len(payload.Queries))
		for i := range results {
			results[i] = map[string]any{}
		}
		results[0] = map[string]any{"vulns": []map[string]any{{
			"id":                "CVE-2024-5555",
			"summary":           "partial chunk vuln",
			"database_specific": map[string]any{"severity": "HIGH"},
		}}}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer server.Close()

	pkgs := make([]models.PackageInfo, 0, osvBatchSize+1)
	for i := 0; i <= osvBatchSize; i++ {
		pkgs = append(pkgs, models.PackageInfo{Name: fmt.Sprintf("pkg-%03d", i), Version: "1.0", Ecosystem: "Ubuntu"})
	}
	client := NewOSVClient(server.URL, server.Client())
	vulns, err := client.QueryBatch(context.Background(), pkgs)
	if err == nil {
		t.Fatal("QueryBatch error = nil, want failed chunk propagated")
	}
	list := vulns["pkg-000@1.0"]
	if len(list) != 1 || list[0].ID != "CVE-2024-5555" {
		t.Fatalf("surviving chunk vulns = %+v, want CVE-2024-5555", vulns)
	}
}

func TestOSVQueriesDeduplicateByEcosystem(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	var ecosystems []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Queries []struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode batch request: %v", err)
		}
		calls.Add(int32(len(payload.Queries)))
		mu.Lock()
		for _, query := range payload.Queries {
			ecosystems = append(ecosystems, query.Package.Ecosystem)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results":[{},{}]}`)
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Debian"},
		{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"},
	}); err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls.Load() != 2 || len(ecosystems) != 2 {
		t.Fatalf("queries = %d ecosystems = %v, want 2/2", calls.Load(), ecosystems)
	}
}

func TestTruncateUTF8AndCVSSV4(t *testing.T) {
	got := truncate("héllo wörld", 5)
	if !utf8.ValidString(got) {
		t.Fatalf("truncate produced invalid UTF-8: %q", got)
	}
	if got != "héllo..." {
		t.Fatalf("truncate = %q, want %q", got, "héllo...")
	}
	if severity := severityFromCVSS("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"); severity != "" {
		t.Fatalf("CVSS 4.0 severity = %q, want empty", severity)
	}
}

func TestTLSErrorProbeIgnored(t *testing.T) {
	snap := models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{
				Source:        "probe",
				Target:        "203.0.113.10:443",
				DaysRemaining: 0,
				SelfSigned:    true,
				Error:         "dial tcp 203.0.113.10:443: connect: connection refused",
			}},
		},
	}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	assertNoRule(t, result.Findings, RuleTLSExpired)
	assertNoRule(t, result.Findings, RuleTLSExpiringSoon)
	assertNoRule(t, result.Findings, RuleTLSSelfSigned)
}

func TestTLSZeroDaysRemainingIsExpiringSoon(t *testing.T) {
	snap := models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{Source: "nginx", Target: "0.0.0.0:443", DaysRemaining: 0}},
		},
	}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	assertNoRule(t, result.Findings, RuleTLSExpired)
	assertSeverity(t, mustRule(t, result.Findings, RuleTLSExpiringSoon), models.SeverityHigh)
}

func TestIsLegacyTLSVersion(t *testing.T) {
	cases := map[string]bool{
		"TLS 1.0":   true,
		"tls 1.1":   true,
		" TLS 1.0 ": true,
		"TLS 1.2":   false,
		"TLS 1.3":   false,
		"":          false,
	}
	for version, want := range cases {
		if got := IsLegacyTLSVersion(version); got != want {
			t.Fatalf("IsLegacyTLSVersion(%q) = %v, want %v", version, got, want)
		}
	}
}

func TestWeakKeyReason(t *testing.T) {
	weak := []models.TLSCertInfo{
		{PublicKeyAlgo: "RSA", PublicKeyBits: 1024},
		{PublicKeyAlgo: "rsa", PublicKeyBits: 1023},
		{PublicKeyAlgo: "ECDSA", PublicKeyBits: 192},
		{PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA1-RSA"},
		{PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "ECDSA-SHA1"},
		{PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "MD5-RSA"},
		{PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "MD2-RSA"},
	}
	for _, cert := range weak {
		if reason := WeakKeyReason(cert); reason == "" {
			t.Fatalf("WeakKeyReason(%+v) = empty, want a reason", cert)
		}
	}
	strong := []models.TLSCertInfo{
		{PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA"},
		{PublicKeyAlgo: "RSA", PublicKeyBits: 4096, SignatureAlgo: "SHA256-RSA"},
		{PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "ECDSA-SHA256"},
		{PublicKeyAlgo: "Ed25519", PublicKeyBits: 256, SignatureAlgo: "Ed25519"},
	}
	for _, cert := range strong {
		if reason := WeakKeyReason(cert); reason != "" {
			t.Fatalf("WeakKeyReason(%+v) = %q, want empty", cert, reason)
		}
	}
}

func TestAnalyzeLegacyTLSProtocol(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"TLS 1.0", true},
		{"TLS 1.1", true},
		{"TLS 1.2", false},
		{"TLS 1.3", false},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			snap := models.Snapshot{
				ID: "snap_1",
				Facts: models.SnapshotFacts{
					TLSCerts: []models.TLSCertInfo{{
						Source:         "probe",
						Target:         "203.0.113.10:443",
						DaysRemaining:  90,
						TLSVersion:     tc.version,
						CipherSuite:    "TLS_AES_128_GCM_SHA256",
						PQCKeyExchange: true,
					}},
				},
			}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			if !tc.want {
				assertNoRule(t, result.Findings, RuleTLSLegacyProtocol)
				return
			}
			finding := mustRule(t, result.Findings, RuleTLSLegacyProtocol)
			assertSeverity(t, finding, models.SeverityHigh)
			if finding.Category != models.CategoryTLS {
				t.Fatalf("category = %q, want tls", finding.Category)
			}
			if got := finding.Evidence["tls_version"]; got != tc.version {
				t.Fatalf("evidence tls_version = %v, want %q", got, tc.version)
			}
		})
	}
}

func TestAnalyzeWeakTLSKey(t *testing.T) {
	weakCerts := []models.TLSCertInfo{
		{PublicKeyAlgo: "RSA", PublicKeyBits: 1024},
		{PublicKeyAlgo: "ECDSA", PublicKeyBits: 192},
		{PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA1-RSA"},
		{PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "MD5-RSA"},
	}
	for i, cert := range weakCerts {
		t.Run(fmt.Sprintf("weak-%d", i), func(t *testing.T) {
			cert.Source = "file"
			cert.Target = fmt.Sprintf("cert-%d", i)
			cert.DaysRemaining = 90
			snap := models.Snapshot{ID: "snap_1", Facts: models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{cert}}}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			finding := mustRule(t, result.Findings, RuleTLSWeakKey)
			assertSeverity(t, finding, models.SeverityHigh)
			if finding.Evidence["reason"] == "" || finding.Evidence["reason"] == nil {
				t.Fatalf("weak key evidence reason = %v, want non-empty", finding.Evidence["reason"])
			}
		})
	}

	strongCerts := []models.TLSCertInfo{
		{PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA"},
		{PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "ECDSA-SHA256"},
		{PublicKeyAlgo: "Ed25519", PublicKeyBits: 256, SignatureAlgo: "Ed25519"},
	}
	for i, cert := range strongCerts {
		cert.Source = "file"
		cert.Target = fmt.Sprintf("strong-%d", i)
		cert.DaysRemaining = 90
		snap := models.Snapshot{ID: "snap_1", Facts: models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{cert}}}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
		assertNoRule(t, result.Findings, RuleTLSWeakKey)
	}
}

func TestAnalyzeCryptoNoPQCKex(t *testing.T) {
	baselines := []struct {
		name     string
		baseline string
		want     models.Severity
	}{
		{"standard", models.BaselineStandard, models.SeverityInfo},
		{"fedramp_moderate", models.BaselineFedRAMPModerate, models.SeverityInfo},
		{"fedramp_high", models.BaselineFedRAMPHigh, models.SeverityLow},
	}
	tlsCert := models.TLSCertInfo{
		Source:        "probe",
		Target:        "203.0.113.10:443",
		TLSVersion:    "TLS 1.3",
		KeyExchange:   "X25519",
		CipherSuite:   "TLS_AES_128_GCM_SHA256",
		DaysRemaining: 90,
	}
	sshPosture := func() *models.CompliancePosture {
		posture := hardenedCompliancePosture()
		posture.SSHKexAlgorithms = []string{"curve25519-sha256", "diffie-hellman-group14-sha256"}
		return posture
	}

	for _, tc := range baselines {
		t.Run("tls/"+tc.name, func(t *testing.T) {
			policy := models.DefaultPolicy("ws_1")
			policy.ComplianceBaseline = tc.baseline
			snap := models.Snapshot{ID: "snap_1", Facts: models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{tlsCert}}}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
			finding := mustRule(t, result.Findings, RuleCryptoNoPQCKex)
			assertSeverity(t, finding, tc.want)
			if got := finding.Evidence["protocol"]; got != "tls" {
				t.Fatalf("evidence protocol = %v, want tls", got)
			}
		})
		t.Run("ssh/"+tc.name, func(t *testing.T) {
			policy := models.DefaultPolicy("ws_1")
			policy.ComplianceBaseline = tc.baseline
			snap := models.Snapshot{ID: "snap_1", Facts: models.SnapshotFacts{Compliance: sshPosture()}}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
			finding := mustRule(t, result.Findings, RuleCryptoNoPQCKex)
			assertSeverity(t, finding, tc.want)
			if finding.Category != models.CategorySSH {
				t.Fatalf("category = %q, want ssh", finding.Category)
			}
			if got := finding.Evidence["protocol"]; got != "ssh" {
				t.Fatalf("evidence protocol = %v, want ssh", got)
			}
		})
	}

	negative := []struct {
		name  string
		facts models.SnapshotFacts
	}{
		{
			name: "pqc tls",
			facts: models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{{
				Source:         "probe",
				Target:         "203.0.113.10:443",
				TLSVersion:     "TLS 1.3",
				PQCKeyExchange: true,
				DaysRemaining:  90,
			}}},
		},
		{
			name: "file only tls",
			facts: models.SnapshotFacts{TLSCerts: []models.TLSCertInfo{{
				Source:        "file",
				Target:        "/etc/ssl/private/site.pem",
				TLSVersion:    "TLS 1.3",
				DaysRemaining: 90,
			}}},
		},
		{
			name: "pqc ssh",
			facts: func() models.SnapshotFacts {
				posture := sshPosture()
				posture.SSHPQCKex = true
				return models.SnapshotFacts{Compliance: posture}
			}(),
		},
		{
			name:  "uncollected ssh kex",
			facts: models.SnapshotFacts{Compliance: hardenedCompliancePosture()},
		},
	}
	for _, tc := range negative {
		t.Run(tc.name, func(t *testing.T) {
			snap := models.Snapshot{ID: "snap_1", Facts: tc.facts}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			assertNoRule(t, result.Findings, RuleCryptoNoPQCKex)
		})
	}
}

func TestContainerForSocketHostIPAndProtocol(t *testing.T) {
	loopbackContainers := []models.DockerContainer{{
		ID: "c1", Name: "redis", Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 6379, Protocol: "tcp"}},
	}}
	if _, ok := containerForSocket(models.ListeningSocket{Port: 6379, Protocol: "tcp", Public: true}, loopbackContainers); ok {
		t.Fatal("loopback binding should not attribute a public socket")
	}
	if _, ok := containerForSocket(models.ListeningSocket{Port: 6379, Protocol: "tcp", Public: false, BindAddress: "127.0.0.1"}, loopbackContainers); !ok {
		t.Fatal("loopback binding should attribute a loopback socket")
	}

	wildcardContainers := []models.DockerContainer{{
		ID: "c2", Name: "redis", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 6379, Protocol: "tcp"}},
	}}
	if _, ok := containerForSocket(models.ListeningSocket{Port: 6379, Protocol: "tcp", Public: true}, wildcardContainers); !ok {
		t.Fatal("wildcard binding should attribute a public socket")
	}
	if _, ok := containerForSocket(models.ListeningSocket{Port: 6379, Protocol: "udp", Public: true}, wildcardContainers); ok {
		t.Fatal("udp socket should not match a tcp binding")
	}
}

func TestLoopbackSurfaceDoesNotInheritPublicFindings(t *testing.T) {
	snap := models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 8080, Process: "app", Public: false, BindAddress: "127.0.0.1"}},
		},
	}
	findings := []models.Finding{
		{ID: "f_toxic", Port: 8080, Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen},
		{ID: "f_exposure", Port: 8080, Severity: models.SeverityHigh, Category: models.CategoryExposure, Status: models.FindingStatusOpen},
	}
	entries := ComputeAttackSurface(baseHost(), snap, findings)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Toxic || entry.FindingCount != 0 || len(entry.FindingIDs) != 0 {
		t.Fatalf("loopback entry inherited public findings: %+v", entry)
	}
}

func TestDriftSkipsFirewallPolicyWhenInactiveOrUnknown(t *testing.T) {
	prev := models.Snapshot{ID: "snap_prev", Facts: models.SnapshotFacts{
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
	}}
	curr := models.Snapshot{ID: "snap_curr", Facts: models.SnapshotFacts{
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "unknown"},
	}}
	events := ComputeDrift("ws_1", baseHost(), prev, curr)
	if !hasDriftEvent(events, "firewall_status", models.SeverityCritical, "Host firewall disabled") {
		t.Fatalf("missing firewall disabled event: %+v", events)
	}
	if hasDriftEvent(events, "firewall_default_policy", models.SeverityHigh, "Firewall default inbound policy changed") {
		t.Fatalf("unexpected firewall default policy event: %+v", events)
	}
}

func TestDriftDockerRecreateKeepsSameName(t *testing.T) {
	prev := models.Snapshot{ID: "snap_prev", Facts: models.SnapshotFacts{
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "old-id", Name: "web", Image: "nginx:1"}}},
	}}
	curr := models.Snapshot{ID: "snap_curr", Facts: models.SnapshotFacts{
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "new-id", Name: "web", Image: "nginx:1"}}},
	}}
	events := ComputeDrift("ws_1", baseHost(), prev, curr)
	for _, event := range events {
		if event.Kind == "docker_container" {
			t.Fatalf("unexpected docker container drift: %+v", event)
		}
	}
}

func TestCarryForwardUnverifiedFindingsCollectorCompleteness(t *testing.T) {
	cve := models.Finding{Fingerprint: "fp-cve", RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen}
	toxic := models.Finding{Fingerprint: "fp-toxic", RuleID: RuleToxicPublicService, Category: models.CategoryToxicCombo, Severity: models.SeverityCritical, Status: models.FindingStatusOpen}
	previous := map[string]models.Finding{cve.Fingerprint: cve, toxic.Fingerprint: toxic}

	for _, status := range []string{models.CollectorStatusUnavailable, models.CollectorStatusPartial, models.CollectorStatusSkipped, models.CollectorStatusUnsupported} {
		t.Run(status, func(t *testing.T) {
			res := &AnalysisResult{}
			facts := models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: status},
			}}
			CarryForwardUnverifiedFindings(res, facts, previous, false, false)
			if len(res.Findings) != 2 {
				t.Fatalf("carried findings = %d, want 2", len(res.Findings))
			}
			if res.Findings[0].Fingerprint != cve.Fingerprint || res.Findings[1].Fingerprint != toxic.Fingerprint {
				t.Fatalf("carried order = %v, want sorted fingerprints", []string{res.Findings[0].Fingerprint, res.Findings[1].Fingerprint})
			}
			if res.FindingCounts.High != 1 || res.FindingCounts.Critical != 1 {
				t.Fatalf("counts = %+v, want one high and one critical", res.FindingCounts)
			}
			if res.PostureScore >= 100 {
				t.Fatalf("posture score = %d, want recomputed below 100", res.PostureScore)
			}
		})
	}

	t.Run("complete", func(t *testing.T) {
		now := time.Now().UTC()
		res := &AnalysisResult{}
		facts := models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		}}
		CarryForwardUnverifiedFindings(res, facts, previous, false, false)
		if len(res.Findings) != 0 {
			t.Fatalf("carried findings = %d, want 0", len(res.Findings))
		}
	})

	t.Run("missing raw reports fail closed", func(t *testing.T) {
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, models.SnapshotFacts{}, previous, false, false)
		if len(res.Findings) != 2 {
			t.Fatalf("carried findings = %d, want 2 (missing raw reports must not resolve open findings)", len(res.Findings))
		}
	})

	t.Run("osv failed narrows toxic carry-forward", func(t *testing.T) {
		now := time.Now().UTC()
		sshToxic := models.Finding{Fingerprint: "fp-ssh-toxic", RuleID: RuleToxicPublicSSH, Category: models.CategoryToxicCombo, Severity: models.SeverityCritical, Status: models.FindingStatusOpen}
		res := &AnalysisResult{}
		facts := models.SnapshotFacts{CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"ssh":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		}}
		CarryForwardUnverifiedFindings(res, facts, map[string]models.Finding{
			cve.Fingerprint:      cve,
			toxic.Fingerprint:    toxic,
			sshToxic.Fingerprint: sshToxic,
		}, false, true)
		if len(res.Findings) != 2 {
			t.Fatalf("carried findings = %+v, want only CVE and %s", res.Findings, RuleToxicPublicService)
		}
		for _, f := range res.Findings {
			if f.RuleID == RuleToxicPublicSSH {
				t.Fatalf("OSV failure must not carry non-CVE toxic rule %s", f.RuleID)
			}
		}
	})

	t.Run("fim transition", func(t *testing.T) {
		now := time.Now().UTC()
		transition := models.Finding{Fingerprint: "fp-fim-changed", RuleID: RuleFIMCriticalFileChanged, Category: models.CategoryFIM, Severity: models.SeverityHigh, Status: models.FindingStatusOpen}
		preload := models.Finding{Fingerprint: "fp-preload", RuleID: RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM, Severity: models.SeverityCritical, Status: models.FindingStatusOpen}
		facts := models.SnapshotFacts{
			FIM: []models.FIMEntry{{Path: ldSoPreloadPath, Exists: false, MissingReason: "not_found"}},
			CollectorReports: map[string]models.CollectorReport{
				"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			},
		}
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, facts, map[string]models.Finding{
			transition.Fingerprint: transition,
			preload.Fingerprint:    preload,
		}, true, false)
		if len(res.Findings) != 1 || res.Findings[0].RuleID != RuleFIMCriticalFileChanged {
			t.Fatalf("carried findings = %+v, want only %s", res.Findings, RuleFIMCriticalFileChanged)
		}
	})

	t.Run("fim preload omitted or denied carries forward", func(t *testing.T) {
		preload := models.Finding{
			Fingerprint: "fp-preload", RuleID: RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Evidence: map[string]any{"path": ldSoPreloadPath, "evidence_observed_at": "2026-01-01T00:00:00Z", "evidence_snapshot_id": "snap_prev"},
		}
		omitted := models.SnapshotFacts{}
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, omitted, map[string]models.Finding{preload.Fingerprint: preload}, false, false)
		if len(res.Findings) != 1 || res.Findings[0].RuleID != RuleFIMLdSoPreloadPresent {
			t.Fatalf("omitted preload entry findings = %+v, want carried forward", res.Findings)
		}
		if res.Findings[0].Evidence["evidence_carried_forward"] != true || res.Findings[0].Evidence["evidence_snapshot_id"] != "snap_prev" {
			t.Fatalf("carried evidence = %+v", res.Findings[0].Evidence)
		}
		if _, mutated := preload.Evidence["evidence_carried_forward"]; mutated {
			t.Fatalf("previous evidence mutated in place: %+v", preload.Evidence)
		}

		denied := models.SnapshotFacts{FIM: []models.FIMEntry{{
			Path: ldSoPreloadPath, Exists: true, MissingReason: "permission_denied",
			Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied},
		}}}
		res = &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, denied, map[string]models.Finding{preload.Fingerprint: preload}, false, false)
		if len(res.Findings) != 1 || res.Findings[0].RuleID != RuleFIMLdSoPreloadPresent {
			t.Fatalf("denied preload entry findings = %+v, want carried forward", res.Findings)
		}
	})
}

func TestComputeDriftSkipsNonAuthoritativeCollectors(t *testing.T) {
	now := time.Now().UTC()
	prev := models.Snapshot{ID: "snap_prev", CreatedAt: now.Add(-time.Minute), Facts: models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Arch: "amd64", Ecosystem: "Ubuntu"}},
		FIM:      []models.FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: "aaa"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now.Add(-time.Minute)},
			"fim":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now.Add(-time.Minute)},
		},
	}}
	makeCurr := func(packagesStatus, fimStatus string) models.Snapshot {
		return models.Snapshot{ID: "snap_curr", CreatedAt: now, Facts: models.SnapshotFacts{
			FIM: []models.FIMEntry{
				{Path: "/etc/group", Exists: true, SHA256: "bbb"},
				{Path: "/etc/passwd", Exists: false, MissingReason: "not_found"},
			},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: packagesStatus, Authoritative: packagesStatus == models.CollectorStatusComplete, CollectedAt: now},
				"fim":      {Status: fimStatus, Authoritative: fimStatus == models.CollectorStatusComplete, CollectedAt: now},
			},
		}}
	}

	blocked := ComputeDrift("ws_1", baseHost(), prev, makeCurr(models.CollectorStatusUnavailable, models.CollectorStatusUnavailable))
	for _, event := range blocked {
		if event.Kind == "package_removed" || event.Kind == "fim_removed" {
			t.Fatalf("unexpected %s drift from unavailable collector: %+v", event.Kind, event)
		}
	}

	control := ComputeDrift("ws_1", baseHost(), prev, makeCurr(models.CollectorStatusComplete, models.CollectorStatusComplete))
	if !hasDriftKind(control, "package_removed") || !hasDriftKind(control, "fim_removed") {
		t.Fatalf("authoritative control drift missing removal events: %+v", control)
	}

	omitted := models.Snapshot{ID: "snap_omitted", Facts: models.SnapshotFacts{
		FIM: []models.FIMEntry{{Path: "/etc/group", Exists: true, SHA256: "bbb"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete},
			"fim":      {Status: models.CollectorStatusComplete},
		},
	}}
	if events := ComputeDrift("ws_1", baseHost(), prev, omitted); hasDriftKind(events, "fim_removed") {
		t.Fatalf("omitted FIM entry produced fim_removed drift: %+v", events)
	}

	partialPrev := prev
	partialPrev.Facts.CollectorReports = map[string]models.CollectorReport{
		"packages": {Status: models.CollectorStatusPartial},
		"fim":      {Status: models.CollectorStatusPartial},
	}
	fromPartial := ComputeDrift("ws_1", baseHost(), partialPrev, makeCurr(models.CollectorStatusComplete, models.CollectorStatusComplete))
	if hasDriftKind(fromPartial, "package_removed") || hasDriftKind(fromPartial, "fim_removed") {
		t.Fatalf("partial baseline emitted bogus drift: %+v", fromPartial)
	}
}

func TestPackageUpgradeCommand(t *testing.T) {
	cases := []struct {
		pkg  models.PackageInfo
		want string
	}{
		{models.PackageInfo{Name: "openssl", Manager: "apk"}, "sudo apk update && sudo apk upgrade openssl"},
		{models.PackageInfo{Name: "openssl", Manager: "rpm"}, "sudo dnf upgrade -y openssl"},
		{models.PackageInfo{Name: "OpenSSL", Ecosystem: "Oracle Linux:9"}, "sudo dnf upgrade -y OpenSSL"},
		{models.PackageInfo{Name: "OpenSSL", Ecosystem: "sles-sap:15.5", Manager: "rpm"}, "sudo zypper update OpenSSL"},
		{models.PackageInfo{Name: "OpenSSL", Ecosystem: "opensuse-leap"}, "sudo zypper update OpenSSL"},
		{models.PackageInfo{Name: "openssl", Manager: "dpkg"}, "sudo apt-get update && sudo apt-get install --only-upgrade openssl"},
		{models.PackageInfo{Name: "openssl"}, "sudo apt-get update && sudo apt-get install --only-upgrade openssl"},
	}
	for _, tc := range cases {
		if got := packageUpgradeCommand(tc.pkg); got != tc.want {
			t.Fatalf("packageUpgradeCommand(%+v) = %q, want %q", tc.pkg, got, tc.want)
		}
	}
}

func TestCVEDescriptionCapsIDs(t *testing.T) {
	vulns := make([]Vulnerability, 0, 9)
	aliases := make([]string, 0, 9)
	for i := 1; i <= 9; i++ {
		id := fmt.Sprintf("CVE-2024-%04d", i)
		aliases = append(aliases, id)
		vulns = append(vulns, Vulnerability{ID: id, Severity: models.SeverityHigh, Aliases: []string{id}})
	}
	fake := &fakeOSV{vulns: map[string][]Vulnerability{"openssl@3.0.0": vulns}}
	facts := models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu"}}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: facts}, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if !strings.Contains(cve.Description, "(+6 more)") {
		t.Fatalf("description = %q, want (+6 more)", cve.Description)
	}
	if strings.Contains(cve.Description, "CVE-2024-0009") {
		t.Fatalf("description contains capped CVE: %q", cve.Description)
	}
	if len(cve.CVEIDs) != 9 {
		t.Fatalf("cve ids = %d, want 9", len(cve.CVEIDs))
	}
}

func hasDriftKind(events []models.DriftEvent, kind string) bool {
	for _, event := range events {
		if event.Kind == kind {
			return true
		}
	}
	return false
}

func hasDriftEvent(events []models.DriftEvent, kind string, severity models.Severity, title string) bool {
	for _, event := range events {
		if event.Kind == kind && event.Severity == severity && event.Title == title {
			return true
		}
	}
	return false
}

func TestAnalyzeAttachesReachabilityToCVEFindings(t *testing.T) {
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssh-server@8.9": {{
			ID:       "OSV-2024-1",
			Summary:  "regreSSHion",
			Severity: models.SeverityCritical,
			Aliases:  []string{"CVE-2024-6387"},
			Fixed:    "8.9p1-3ubuntu0.10",
		}},
	}}
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 22, PID: 100, Process: "sshd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
			Packages: []models.PackageInfo{{Name: "openssh-server", Version: "8.9", Ecosystem: "Ubuntu", Arch: "amd64"}},
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 100, ProcessStart: 1, PackageName: "openssh-server", Version: "8.9", Architecture: "amd64", Provenance: "dpkg_owner",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: time.Now().UTC()},
			},
		}
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	verified := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_1", Facts: baseFacts()}, nil, policy, nil)
	cve := mustRule(t, verified.Findings, RuleCVEPackage)
	assertSeverity(t, cve, models.SeverityCritical)
	if cve.Status != models.FindingStatusOpen {
		t.Fatalf("verified cve status = %s, want open", cve.Status)
	}
	if cve.Reachability == nil || cve.Reachability.State != models.Reachable ||
		cve.Reachability.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("verified reachability = %+v, want reachable/exposed", cve.Reachability)
	}

	unknownFacts := baseFacts()
	delete(unknownFacts.CollectorReports, "loaded_libraries")
	unknownFacts.LoadedLibraries = nil
	unknown := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_2", Facts: unknownFacts}, nil, policy, nil)
	unknownCVE := mustRule(t, unknown.Findings, RuleCVEPackage)
	assertSeverity(t, unknownCVE, models.SeverityCritical)
	if unknownCVE.Status != models.FindingStatusOpen {
		t.Fatalf("unknown reachability closed finding: %s", unknownCVE.Status)
	}
	if unknownCVE.Reachability == nil || unknownCVE.Reachability.State != models.Unknown {
		t.Fatalf("unknown reachability = %+v", unknownCVE.Reachability)
	}
	if ComputePostureScore(unknown.Findings) != ComputePostureScore(verified.Findings) {
		t.Fatalf("unknown reachability changed posture score %d vs %d", ComputePostureScore(unknown.Findings), ComputePostureScore(verified.Findings))
	}
}

func TestAnalyzeMultiarchFindingReachabilityUsesAnyLoadedArch(t *testing.T) {
	fake := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@3.0.13": {{
			ID:       "OSV-2024-2",
			Summary:  "openssl issue",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2024-2222"},
			Fixed:    "3.0.14",
		}},
	}}
	now := time.Now().UTC()
	facts := models.SnapshotFacts{
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.13", Ecosystem: "Ubuntu", Arch: "amd64"},
			{Name: "openssl", Version: "3.0.13", Ecosystem: "Ubuntu", Arch: "i386"},
		},
		LoadedLibraries: []models.LoadedLibrary{{
			PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "3.0.13", Architecture: "i386", Provenance: "dpkg_owner",
		}},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
		},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(fake).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_multiarch", Facts: facts}, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if cve.Reachability == nil || cve.Reachability.State != models.Reachable {
		t.Fatalf("multiarch reachability = %+v, want reachable via i386 loaded library", cve.Reachability)
	}
	if cve.Reachability.HighestStage != models.ReachabilityStageLoaded {
		t.Fatalf("multiarch stage = %s, want loaded", cve.Reachability.HighestStage)
	}
}

func nodePostureFacts() models.SnapshotFacts {
	return models.SnapshotFacts{
		CollectionMode: models.CollectionModeNodePosture,
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			"ports":    {Status: models.CollectorStatusUnsupported, Authoritative: false},
			"firewall": {Status: models.CollectorStatusUnsupported, Authoritative: false},
			"ssh":      {Status: models.CollectorStatusUnsupported, Authoritative: false},
		},
	}
}

func TestAnalyzeNodePostureHonesty(t *testing.T) {
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true

	snap := models.Snapshot{ID: "snap_np", Facts: nodePostureFacts()}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	if len(result.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", result.Findings)
	}
	if result.PostureScore == 100 || result.PostureScore != 0 {
		t.Fatalf("node-posture score = %d, want 0 when non-package collectors unsupported", result.PostureScore)
	}

	noPackages := nodePostureFacts()
	report := noPackages.CollectorReports["packages"]
	report.Authoritative = false
	report.Status = models.CollectorStatusUnavailable
	noPackages.CollectorReports["packages"] = report
	result = New(nil).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_np2", Facts: noPackages}, nil, policy, nil)
	if result.PostureScore != 0 {
		t.Fatalf("node-posture score without authoritative packages = %d, want 0", result.PostureScore)
	}

	complete := nodePostureFacts()
	complete.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"}
	for _, name := range []string{"ports", "firewall", "ssh", "compliance"} {
		complete.CollectorReports[name] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1}
	}
	result = New(nil).Analyze(context.Background(), "ws_1", baseHost(), models.Snapshot{ID: "snap_np3", Facts: complete}, nil, policy, nil)
	if result.PostureScore != 100 {
		t.Fatalf("node-posture score with authoritative collectors = %d, want 100", result.PostureScore)
	}
}

func TestNodePostureScoreNeverCleanWhenCollectorsUnsupported(t *testing.T) {
	lowFinding := models.Finding{ID: "f_low", Category: models.CategoryCVE, Severity: models.SeverityLow, Status: models.FindingStatusOpen}
	if got := ComputePostureScore([]models.Finding{lowFinding}); got != 100 {
		t.Fatalf("base zero-penalty finding score = %d, want 100", got)
	}
	snap := &models.Snapshot{ID: "snap_np_low", Facts: nodePostureFacts()}
	if got := ComputePostureScoreForSnapshot([]models.Finding{lowFinding}, snap); got != 0 {
		t.Fatalf("node-posture score with unsupported collectors and open finding = %d, want 0", got)
	}
	facts := nodePostureFacts()
	facts.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"}
	for _, name := range []string{"ports", "firewall", "ssh"} {
		facts.CollectorReports[name] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1}
	}
	if got := ComputePostureScoreForSnapshot([]models.Finding{lowFinding}, &models.Snapshot{Facts: facts}); got != 0 {
		t.Fatalf("node-posture score with unsupported compliance = %d, want 0", got)
	}
	facts.CollectorReports["compliance"] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1}
	if got := ComputePostureScoreForSnapshot(nil, &models.Snapshot{Facts: facts}); got != 100 {
		t.Fatalf("node-posture score with all authoritative collectors = %d, want 100", got)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestOSVCachesStayBoundedUnderHighCardinality(t *testing.T) {
	const limit = 8
	const inserts = 64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			var payload osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode batch: %v", err)
				return
			}
			results := make([]map[string]any, 0, len(payload.Queries))
			for _, query := range payload.Queries {
				results = append(results, map[string]any{
					"vulns": []map[string]any{{"id": "GHSA-" + query.Package.Name}},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "summary": "detail " + id})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewOSVClient(server.URL, server.Client())
	client.maxCacheEntries = limit
	for i := 0; i < inserts; i++ {
		pkg := models.PackageInfo{Name: fmt.Sprintf("pkg-%02d", i), Version: "1.0.0", Ecosystem: "Go"}
		if _, err := client.QueryBatch(context.Background(), []models.PackageInfo{pkg}); err != nil {
			t.Fatalf("QueryBatch %d: %v", i, err)
		}
		if _, err := client.GetAdvisory(context.Background(), fmt.Sprintf("ADV-%02d", i)); err != nil {
			t.Fatalf("GetAdvisory %d: %v", i, err)
		}
	}

	client.mu.RLock()
	defer client.mu.RUnlock()
	if len(client.cache.entries) > limit {
		t.Errorf("cache entries = %d, want <= %d", len(client.cache.entries), limit)
	}
	if len(client.rawDetails.entries) > limit {
		t.Errorf("rawDetails entries = %d, want <= %d", len(client.rawDetails.entries), limit)
	}
	if len(client.advisoryCache.entries) > limit {
		t.Errorf("advisoryCache entries = %d, want <= %d", len(client.advisoryCache.entries), limit)
	}
}

func TestOSVCacheSweepsExpiredBeforeEvictingLive(t *testing.T) {
	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.maxCacheEntries = 2
	now := time.Now()
	stale := osvPackageKey{ecosystem: "go", name: "stale", version: "1.0.0"}
	live := osvPackageKey{ecosystem: "go", name: "live", version: "1.0.0"}
	fresh := osvPackageKey{ecosystem: "go", name: "fresh", version: "1.0.0"}
	client.mu.Lock()
	client.cache.put(stale, nil, now.Add(-time.Hour), client.cacheLimit())
	client.cache.put(live, nil, now.Add(time.Hour), client.cacheLimit())
	client.mu.Unlock()

	client.cache.put(fresh, nil, now.Add(osvCacheTTL), client.cacheLimit())

	client.mu.RLock()
	defer client.mu.RUnlock()
	if _, ok := client.cache.entries[stale]; ok {
		t.Error("expired entry was not swept")
	}
	if _, ok := client.cache.entries[live]; !ok {
		t.Error("live entry was evicted before the expired one")
	}
	if _, ok := client.cache.entries[fresh]; !ok {
		t.Error("fresh entry was not stored")
	}
	if len(client.cache.entries) > 2 {
		t.Errorf("cache entries = %d, want <= 2", len(client.cache.entries))
	}
}

func staleLibrarySnapshot(facts models.SnapshotFacts) models.Snapshot {
	now := time.Now().UTC()
	facts.CollectorReports = map[string]models.CollectorReport{
		"ports": lane4aKernelTestReport(now), "firewall": lane4aKernelTestReport(now), "stale_libraries": lane4aKernelTestReport(now),
	}
	return models.Snapshot{ID: "snap_stale", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
}

func TestStaleLibraryFindings(t *testing.T) {
	policy := models.DefaultPolicy("ws_1")

	t.Run("public critical library is high", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 443, PID: 100, Process: "nginx", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			StaleLibraries: []models.StaleLibraryProcess{{
				PID: 100, Comm: "nginx", User: "www-data", Service: "nginx.service",
				ListeningPorts: []int{443},
				DeletedLibs:    []string{"/usr/lib/x86_64-linux-gnu/libssl.so.3"},
			}},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), staleLibrarySnapshot(facts), nil, policy, nil)
		finding := mustRule(t, result.Findings, RuleServiceNeedsRestart)
		assertSeverity(t, finding, models.SeverityHigh)
		if finding.Category != models.CategoryExposure || finding.Port != 443 || finding.Service != "nginx" {
			t.Fatalf("finding = %+v, want exposure/443/nginx", finding)
		}
		if !evidenceBool(finding.Evidence, "public_exposed") {
			t.Fatalf("evidence public_exposed = %v", finding.Evidence["public_exposed"])
		}
		if finding.RemediationCmd != "sudo systemctl restart nginx.service" {
			t.Fatalf("remediation cmd = %q", finding.RemediationCmd)
		}
		for _, control := range []string{"SI-2", "RA-5"} {
			if !containsString(finding.Controls, control) {
				t.Fatalf("controls %v missing %q", finding.Controls, control)
			}
		}
		if libs, _ := finding.Evidence["security_critical_libs"].([]string); len(libs) != 1 {
			t.Fatalf("security critical libs = %v", finding.Evidence["security_critical_libs"])
		}
	})

	t.Run("local listener is medium", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 8080, PID: 200, Process: "api", Public: false}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			StaleLibraries: []models.StaleLibraryProcess{{
				PID: 200, Comm: "api", Service: "api.service", ListeningPorts: []int{8080},
				DeletedLibs: []string{"/usr/lib/libcrypto.so.3"},
			}},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), staleLibrarySnapshot(facts), nil, policy, nil)
		finding := mustRule(t, result.Findings, RuleServiceNeedsRestart)
		assertSeverity(t, finding, models.SeverityMedium)
		if finding.Port != 8080 || evidenceBool(finding.Evidence, "public_exposed") {
			t.Fatalf("finding = %+v, want local port 8080", finding)
		}
	})

	t.Run("background daemon is low", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			StaleLibraries: []models.StaleLibraryProcess{{
				PID: 300, Comm: "crond", Service: "cron.service",
				DeletedLibs: []string{"/usr/lib/libfoo.so.1"},
			}},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), staleLibrarySnapshot(facts), nil, policy, nil)
		finding := mustRule(t, result.Findings, RuleServiceNeedsRestart)
		assertSeverity(t, finding, models.SeverityLow)
		if finding.Port != 0 {
			t.Fatalf("port = %d, want 0", finding.Port)
		}
	})

	t.Run("public non-critical library is medium", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 8000, PID: 400, Process: "app", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			StaleLibraries: []models.StaleLibraryProcess{{
				PID: 400, Comm: "app", Service: "app.service", ListeningPorts: []int{8000},
				DeletedLibs: []string{"/usr/lib/libfoo.so.1"},
			}},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), staleLibrarySnapshot(facts), nil, policy, nil)
		assertSeverity(t, mustRule(t, result.Findings, RuleServiceNeedsRestart), models.SeverityMedium)
	})

	t.Run("worker pids deduplicate into one finding", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 80, PID: 101, Process: "nginx", Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			StaleLibraries: []models.StaleLibraryProcess{
				{PID: 101, Comm: "nginx", Service: "nginx.service", ListeningPorts: []int{80}, DeletedLibs: []string{"/usr/lib/libssl.so.3"}},
				{PID: 102, Comm: "nginx", Service: "nginx.service", ListeningPorts: []int{80}, DeletedLibs: []string{"/usr/lib/libssl.so.3"}},
				{PID: 103, Comm: "nginx", Service: "nginx.service", ListeningPorts: []int{80}, DeletedLibs: []string{"/usr/lib/libcrypto.so.3"}},
				{PID: 104, Comm: "nginx", Service: "nginx.service", ListeningPorts: []int{80}, DeletedLibs: []string{"/usr/lib/libssl.so.3"}},
			},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), staleLibrarySnapshot(facts), nil, policy, nil)
		stale := ruleFindings(result.Findings, RuleServiceNeedsRestart)
		if len(stale) != 1 {
			t.Fatalf("stale findings = %d, want 1", len(stale))
		}
		pids, _ := stale[0].Evidence["pids"].([]int)
		if fmt.Sprint(pids) != "[101 102 103 104]" {
			t.Fatalf("pids = %v", pids)
		}
		libs, _ := stale[0].Evidence["deleted_libs"].([]string)
		if len(libs) != 2 {
			t.Fatalf("deleted libs = %v, want 2 deduplicated", libs)
		}
		if len(stale[0].Fingerprint) != 24 {
			t.Fatalf("fingerprint length = %d", len(stale[0].Fingerprint))
		}
	})

	t.Run("different PID same comm does not inherit public port", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 8080, Process: "python3", PID: 500, Public: true}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: false},
			StaleLibraries: []models.StaleLibraryProcess{{
				PID: 600, Comm: "python3", Service: "python3.service",
				DeletedLibs: []string{"/usr/lib/libssl.so.3"},
			}},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), staleLibrarySnapshot(facts), nil, policy, nil)
		finding := mustRule(t, result.Findings, RuleServiceNeedsRestart)
		assertSeverity(t, finding, models.SeverityLow)
		if finding.Port != 0 || evidenceBool(finding.Evidence, "public_exposed") {
			t.Fatalf("finding = %+v, want no exposure from another PID's port", finding)
		}
	})

	t.Run("non-systemd process uses process-level remediation", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			StaleLibraries: []models.StaleLibraryProcess{{
				PID: 700, Comm: "java", User: "app",
				DeletedLibs: []string{"/usr/lib/libssl.so.3"},
			}},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), staleLibrarySnapshot(facts), nil, policy, nil)
		finding := mustRule(t, result.Findings, RuleServiceNeedsRestart)
		if finding.RemediationCmd != "" {
			t.Fatalf("remediation cmd = %q, want empty without a systemd unit", finding.RemediationCmd)
		}
		if !strings.Contains(finding.Remediation, "java process") || !strings.Contains(finding.Remediation, "PIDs 700") {
			t.Fatalf("remediation = %q, want process-level restart guidance", finding.Remediation)
		}
	})
}

func TestOfflineBundleQueryBatchDuplicateEmptyIDOrdering(t *testing.T) {
	advisories := make([]models.TriageAdvisory, 0, 240)
	for i := range 240 {
		id := fmt.Sprintf("CVE-2026-%04d", i)
		switch {
		case i == 13 || i == 127:
			id = ""
		case i == 41:
			id = "   "
		case i > 0 && i%4 == 0:
			id = fmt.Sprintf("CVE-2026-DUP-%02d", i%9)
		}
		fixed := "2.0"
		severity := models.SeverityMedium
		if i%13 == 0 {
			fixed = "0.5"
			severity = models.SeverityHigh
		} else if i%5 == 0 {
			severity = models.SeverityCritical
		}
		advisories = append(advisories, models.TriageAdvisory{
			ID:       id,
			Summary:  fmt.Sprintf("advisory-%03d", i),
			Severity: severity,
			Aliases:  []string{fmt.Sprintf("ALIAS-%03d", i)},
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name:       []string{"openssl", "libssl3", "libssl3t64"}[i%3],
				Introduced: "0",
				Fixed:      fixed,
			}},
		})
	}
	bundle := &OfflineBundle{Advisories: advisories}
	bundle.index()
	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "1.0", Manager: "dpkg"},
		{Name: "libssl3t64", Version: "1.0", Manager: "dpkg"},
		{Name: "openssl", Version: "1.0", Manager: "dpkg"},
		{Name: "   ", Version: "1.0", Manager: "dpkg"},
		{Name: "curl", Version: "1.0", Manager: "dpkg"},
	}
	got, err := bundle.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("package keys = %d, want 2: %v", len(got), got)
	}
	if _, ok := got[pkgKey(pkgs[4])]; ok {
		t.Fatalf("unrelated package got results: %v", got[pkgKey(pkgs[4])])
	}
	for _, pkg := range []models.PackageInfo{pkgs[0], pkgs[1]} {
		var want []Vulnerability
		aliasesByID := make(map[string][]string)
		for _, adv := range advisories {
			if er, ar := bundleAdvisoryVersionRanges(adv, pkg); len(er) > 0 || len(ar) > 0 {
				cid := strings.ToUpper(strings.TrimSpace(adv.ID))
				aliasesByID[cid] = append(aliasesByID[cid], adv.Aliases...)
			}
			if v, ok := matchBundleAdvisory(adv, pkg); ok {
				want = mergeVulnerabilitiesForEcosystem(osvEcosystem(pkg), want, []Vulnerability{v})
			}
		}
		for i := range want {
			cid := strings.ToUpper(strings.TrimSpace(want[i].ID))
			want[i].Aliases = unionSortedAliases(want[i].Aliases, aliasesByID[cid])
		}
		gotVulns := got[pkgKey(pkg)]
		if len(gotVulns) != len(want) {
			t.Fatalf("pkg %s: got %d vulns, want %d", pkg.Name, len(gotVulns), len(want))
		}
		if len(want) < 100 {
			t.Fatalf("pkg %s: only %d matched advisories, want many", pkg.Name, len(want))
		}
		for i := range want {
			g, w := gotVulns[i], want[i]
			if g.ID == "" {
				t.Fatalf("pkg %s[%d]: empty vulnerability ID", pkg.Name, i)
			}
			if g.ID != w.ID || g.Summary != w.Summary || g.Severity != w.Severity || g.Fixed != w.Fixed || strings.Join(g.Aliases, "\x00") != strings.Join(w.Aliases, "\x00") {
				t.Fatalf("pkg %s[%d]: got %+v, want %+v", pkg.Name, i, g, w)
			}
		}
	}
}

func TestAnalyzeLazyReachabilityIndexParity(t *testing.T) {
	now := time.Now().UTC()
	snap := models.Snapshot{
		ID: "snap_lazy",
		Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: "openssl", Version: "1.0", Arch: "amd64"}},
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 100, ProcessStart: 1, PackageName: "openssl", Version: "1.0", Architecture: "amd64", Provenance: "dpkg_owner",
			}},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true,
			}},
			Firewall: models.FirewallPosture{
				Active: true, Backend: "ufw", DefaultInbound: "deny",
				Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}},
			},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1, CollectedAt: now},
			},
		},
	}
	bundle := &OfflineBundle{Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9000", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Introduced: "0", Fixed: "2.0"}},
	}}}
	bundle.index()
	policy := models.DefaultPolicy("ws_lazy")
	policy.EnableOSV = true
	result := New(bundle).Analyze(context.Background(), "ws_lazy", baseHost(), snap, nil, policy, nil)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if cve.Reachability == nil || cve.Reachability.State != models.Reachable || cve.Reachability.HighestStage != models.ReachabilityStageExposed {
		t.Fatalf("analyze reachability = %+v, want reachable/exposed", cve.Reachability)
	}
	direct := EvaluateReachability(ReachabilityRequest{
		Snapshot: &snap, PackageName: "openssl", PackageVersion: "1.0", Architecture: "amd64",
		Service: "openssl", Ports: []int{443}, Now: time.Now().UTC(),
	})
	if direct.State != cve.Reachability.State || direct.HighestStage != cve.Reachability.HighestStage ||
		direct.Coverage != cve.Reachability.Coverage ||
		strings.Join(direct.Reasons, ",") != strings.Join(cve.Reachability.Reasons, ",") ||
		len(direct.EvidenceHashes) != len(cve.Reachability.EvidenceHashes) {
		t.Fatalf("direct reachability = %+v, analyze = %+v", direct, cve.Reachability)
	}
	for i := range direct.EvidenceHashes {
		if direct.EvidenceHashes[i] != cve.Reachability.EvidenceHashes[i] {
			t.Fatalf("evidence hashes direct=%v analyze=%v", direct.EvidenceHashes, cve.Reachability.EvidenceHashes)
		}
	}

	policy.EnableOSV = false
	noOSV := New(bundle).Analyze(context.Background(), "ws_lazy", baseHost(), snap, nil, policy, nil)
	if findings := ruleFindings(noOSV.Findings, RuleCVEPackage); len(findings) != 0 {
		t.Fatalf("OSV-disabled analysis emitted CVE findings: %+v", findings)
	}
}

func TestOfflineBundleIndexMatchesLinearScan(t *testing.T) {
	raw := []byte(`{
		"advisories": [
			{"id":"CVE-2026-0001","severity":"high","affected_packages":[{"name":"openssl","ecosystem":"Debian","fixed":"3.0.15"}]},
			{"id":"CVE-2026-0002","severity":"critical","affected_packages":[{"name":"libssl3","ecosystem":"Debian","fixed":"3.0.15"}]},
			{"id":"CVE-2026-0003","severity":"medium","affected_packages":[{"name":"openssh-server","ecosystem":"Debian","fixed":"9.6p1"}]},
			{"id":"CVE-2026-0004","severity":"high","affected_packages":[{"name":"nginx-core","ecosystem":"Debian","fixed":"1.26.0"}]},
			{"id":"CVE-2026-0005","severity":"low","affected_packages":[{"name":"curl","ecosystem":"Debian","fixed":"8.6.0"}]}
		]
	}`)
	bundle, err := ParseOfflineBundle(raw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle: %v", err)
	}
	pkgs := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.11", Manager: "dpkg"},
		{Name: "libssl3t64", Version: "3.0.11", Manager: "dpkg"},
		{Name: "openssh", Version: "9.2p1", Manager: "dpkg"},
		{Name: "nginx", Version: "1.24.0", Manager: "dpkg"},
		{Name: "libcurl4", Version: "8.5.0", Manager: "dpkg"},
		{Name: "unrelated-pkg", Version: "1.0.0", Manager: "dpkg"},
	}
	indexed, err := bundle.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("indexed QueryBatch: %v", err)
	}
	for _, pkg := range pkgs {
		var want []Vulnerability
		for _, adv := range bundle.Advisories {
			if v, ok := matchBundleAdvisory(adv, pkg); ok {
				want = mergeVulnerabilities(want, []Vulnerability{v})
			}
		}
		got := indexed[pkgKey(pkg)]
		if len(got) != len(want) {
			t.Fatalf("pkg %s: indexed=%v, linear=%v", pkg.Name, got, want)
		}
		for i := range want {
			if got[i].ID != want[i].ID {
				t.Fatalf("pkg %s[%d]: got %s, want %s", pkg.Name, i, got[i].ID, want[i].ID)
			}
		}
	}
}

func TestAnalyzeWithOptionsSkipFlagsAndParity(t *testing.T) {
	a := New(nil)
	host := baseHost()
	policy := models.DefaultPolicy("ws_1")
	prev := &models.Snapshot{
		ID: "snap_prev",
		Facts: models.SnapshotFacts{
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 22}},
			FIM:   []models.FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: "aaa"}},
		},
	}
	curr := models.Snapshot{
		ID: "snap_curr",
		Facts: models.SnapshotFacts{
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Public: true, Process: "app"}},
			FIM:   []models.FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: "bbb"}},
		},
	}

	full := a.Analyze(context.Background(), "ws_1", host, curr, prev, policy, nil)
	same := a.AnalyzeWithOptions(context.Background(), "ws_1", host, curr, prev, policy, nil, AnalyzeOptions{})
	if len(full.Findings) != len(same.Findings) || len(full.Drift) != len(same.Drift) || len(full.AttackSurface) != len(same.AttackSurface) {
		t.Fatalf("AnalyzeWithOptions(zero) diverged from Analyze: full=%+v same=%+v", full, same)
	}

	skipped := a.AnalyzeWithOptions(context.Background(), "ws_1", host, curr, prev, policy, nil, AnalyzeOptions{
		SkipAttackSurface: true,
		SkipDrift:         true,
		SkipFIM:           true,
	})
	if len(skipped.AttackSurface) != 0 {
		t.Fatalf("SkipAttackSurface still populated AttackSurface: %+v", skipped.AttackSurface)
	}
	if len(skipped.Drift) != 0 {
		t.Fatalf("SkipDrift still populated Drift: %+v", skipped.Drift)
	}
	for _, f := range skipped.Findings {
		if f.Category == models.CategoryFIM {
			t.Fatalf("SkipFIM still produced FIM finding: %+v", f)
		}
	}
}

func TestComputeAttackSurfaceTailscaleLabeling(t *testing.T) {
	port := models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true}
	withoutTailscale := models.Snapshot{
		ID: "snap_no_ts",
		Facts: models.SnapshotFacts{
			Host:  models.HostMetadata{Hostname: "vps"},
			Ports: []models.ListeningSocket{port},
		},
	}
	entries := ComputeAttackSurface(baseHost(), withoutTailscale, nil)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Process != "" || !strings.Contains(entries[0].Summary, "unknown-service") {
		t.Fatalf("entry without tailscale = %+v", entries[0])
	}

	withTailscale := models.Snapshot{
		ID: "snap_ts",
		Facts: models.SnapshotFacts{
			Host:      models.HostMetadata{Hostname: "vps", IPs: []string{"100.64.0.2"}},
			Ports:     []models.ListeningSocket{port},
			Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
		},
	}
	entries = ComputeAttackSurface(baseHost(), withTailscale, nil)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].Process != "" || !strings.Contains(entries[0].Summary, "unknown-service") {
		t.Fatalf("ownerless entry on tailscale host must not be relabeled: %+v", entries[0])
	}

	ownedSnapshot := models.Snapshot{
		ID: "snap_ts_owned",
		Facts: models.SnapshotFacts{
			Host:      models.HostMetadata{Hostname: "vps", IPs: []string{"100.64.0.2"}},
			Ports:     []models.ListeningSocket{{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true}},
			Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
		},
	}
	entries = ComputeAttackSurface(baseHost(), ownedSnapshot, nil)
	if len(entries) != 1 || entries[0].Process != "tailscaled" || !strings.Contains(entries[0].Summary, "udp/41641 tailscaled") {
		t.Fatalf("owned tailscaled entry = %+v", entries)
	}

	cgnatOnly := models.Snapshot{
		ID: "snap_cgnat_only",
		Facts: models.SnapshotFacts{
			Host:  models.HostMetadata{Hostname: "vps", IPs: []string{"100.64.0.2"}},
			Ports: []models.ListeningSocket{port},
		},
	}
	entries = ComputeAttackSurface(baseHost(), cgnatOnly, nil)
	if len(entries) != 1 || entries[0].Process != "" || !strings.Contains(entries[0].Summary, "unknown-service") {
		t.Fatalf("entry with cgnat only = %+v", entries)
	}
}

func TestComputeAttackSurfaceMixedTailscaleOwners(t *testing.T) {
	facts := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "vps", IPs: []string{"203.0.113.10", "100.64.0.5"}},
		Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
		Ports: []models.ListeningSocket{
			{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true},
			{Protocol: "udp", BindAddress: "::", Port: 41641, Process: "nc", Public: true},
		},
	}
	snap := models.Snapshot{ID: "snap_ts_surface_mixed", WorkspaceID: "ws_1", Facts: facts}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	if findings := ruleFindings(result.Findings, RuleExposurePublicPort); len(findings) != 1 {
		t.Fatalf("expected one public port finding, got %v", ruleIDs(result.Findings))
	}
	entries := ComputeAttackSurface(baseHost(), snap, result.Findings)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	for _, entry := range entries {
		switch entry.Process {
		case "tailscaled":
			if entry.ExposureRisk != models.SeverityInfo || entry.FindingCount != 0 || len(entry.FindingIDs) != 0 {
				t.Fatalf("tailscaled entry linked findings: %+v", entry)
			}
		case "nc":
			if entry.FindingCount != 1 || len(entry.FindingIDs) != 1 {
				t.Fatalf("nc entry did not link finding: %+v", entry)
			}
		default:
			t.Fatalf("unexpected entry process: %+v", entry)
		}
	}
}

func TestCarryForwardKernelFindingsLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	prevObserved := "2026-12-28T12:00:00Z"
	rebootFP := Fingerprint("host_1", RuleKernelRebootRequired)
	cveFP := Fingerprint("host_1", RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian:12")
	reboot := models.Finding{
		Fingerprint: rebootFP, RuleID: RuleKernelRebootRequired, Category: models.CategoryExposure,
		Severity: models.SeverityMedium, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"installed_kernel_version": "6.1.120-1",
			"evidence_observed_at":     prevObserved,
			"evidence_snapshot_id":     "snap_prev",
		},
	}
	cve := models.Finding{
		Fingerprint: cveFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"package":              "linux-image-6.1.0-27-amd64",
			"kernel_package":       true,
			"evidence_observed_at": prevObserved,
			"evidence_snapshot_id": "snap_prev",
		},
	}
	previous := map[string]models.Finding{rebootFP: reboot, cveFP: cve}
	rebootedPackages := []models.PackageInfo{lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1")}
	rebootedFacts := lane4aKernelTestFacts(now, "6.1.0-28-amd64", "6.1.120-1", rebootedPackages)

	res := &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, rebootedFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		OSVEvaluated: false, OSVFailed: false, KernelQuerySucceeded: false,
	})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != RuleCVEPackage {
		t.Fatalf("disabled OSV carried = %+v, want only running-kernel CVE", res.Findings)
	}
	carried := res.Findings[0]
	if carried.Evidence["evidence_carried_forward"] != true ||
		carried.Evidence["evidence_observed_at"] != prevObserved ||
		carried.Evidence["evidence_snapshot_id"] != "snap_prev" {
		t.Fatalf("carried kernel evidence = %+v", carried.Evidence)
	}
	if _, mutated := cve.Evidence["evidence_carried_forward"]; mutated {
		t.Fatalf("previous kernel evidence mutated: %+v", cve.Evidence)
	}

	oldFacts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	})
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, oldFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		OSVEvaluated: true, OSVFailed: true, KernelQuerySucceeded: false,
	})
	if len(res.Findings) != 2 {
		t.Fatalf("OSV failure carried = %+v, want reboot and kernel CVE", res.Findings)
	}

	livepatchFacts := oldFacts
	livepatchFacts.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: true, State: models.ObservationStatePresent}
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, livepatchFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		OSVEvaluated: true, OSVFailed: false, KernelQuerySucceeded: true,
	})
	if len(res.Findings) != 2 {
		t.Fatalf("livepatched carried = %+v, want reboot and kernel CVE", res.Findings)
	}

	emitted := models.Finding{
		Fingerprint: cveFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"package":              "linux-image-6.1.0-28-amd64",
			"kernel_package":       true,
			"evidence_observed_at": now.Format(time.RFC3339Nano),
			"evidence_snapshot_id": "snap_curr",
		},
	}
	res = &AnalysisResult{Findings: []models.Finding{emitted}}
	CarryForwardUnverifiedFindingsWithOptions(res, rebootedFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		OSVEvaluated: true, OSVFailed: true, KernelQuerySucceeded: false,
	})
	if len(res.Findings) != 1 || res.Findings[0].Evidence["evidence_snapshot_id"] != "snap_prev" ||
		res.Findings[0].Evidence["evidence_carried_forward"] != true {
		t.Fatalf("same-fingerprint kernel CVE protection = %+v", res.Findings)
	}
	if _, mutated := cve.Evidence["evidence_carried_forward"]; mutated {
		t.Fatalf("previous kernel evidence mutated on same-fingerprint protection: %+v", cve.Evidence)
	}
}

func TestCarryForwardPreloadAndProcessPIDFirst(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	prevPreload := models.Finding{
		Fingerprint: Fingerprint("host_1", RuleFIMLdSoPreloadPresent, ldSoPreloadPath), RuleID: RuleFIMLdSoPreloadPresent,
		Category: models.CategoryFIM, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"path": ldSoPreloadPath, "evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		CollectorReports:      map[string]models.CollectorReport{"fim": lane4aKernelTestReport(now)},
		FIM: []models.FIMEntry{{
			Path: ldSoPreloadPath, Exists: true, MissingReason: "permission_denied",
			Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
		}},
	}
	emitted := models.Finding{
		Fingerprint: prevPreload.Fingerprint, RuleID: RuleFIMLdSoPreloadPresent,
		Category: models.CategoryFIM, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{"path": ldSoPreloadPath, "evidence_observed_at": now.Format(time.RFC3339Nano), "evidence_snapshot_id": "snap_curr"},
	}
	res := &AnalysisResult{Findings: []models.Finding{emitted}}
	CarryForwardUnverifiedFindingsWithOptions(res, facts, map[string]models.Finding{prevPreload.Fingerprint: prevPreload}, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 1 || res.Findings[0].Evidence["evidence_snapshot_id"] != "snap_prev" ||
		res.Findings[0].Evidence["evidence_carried_forward"] != true {
		t.Fatalf("FIM preload protection = %+v", res.Findings)
	}

	procFP := Fingerprint("host_1", RuleProcessMasquerade, "55", "100")
	prevProc := models.Finding{
		Fingerprint: procFP, RuleID: RuleProcessMasquerade, Category: models.CategoryFIM,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Evidence: map[string]any{"pid": 55, "start_time_ticks": uint64(100), "comm": "sshd", "exe": "/tmp/evil"},
	}
	processFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		AgentCapabilities:     []string{models.CapabilityProcessExeInspection},
		CollectorReports: map[string]models.CollectorReport{
			"processes": lane4aKernelTestReport(now, models.CapabilityProcessExeInspection),
		},
		Processes: []models.ProcessInfo{{
			PID: 55, StartTimeTicks: 0, Comm: "sshd", Exe: "/tmp/evil",
			ExeObservation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
		}},
	}
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, processFacts, map[string]models.Finding{procFP: prevProc}, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 1 || res.Findings[0].Fingerprint != procFP {
		t.Fatalf("live PID with unknown identity carried = %+v, want carried", res.Findings)
	}

	processFacts.Processes = nil
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, processFacts, map[string]models.Finding{procFP: prevProc}, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 0 {
		t.Fatalf("exited PID carried = %+v, want closed", res.Findings)
	}
}

func TestCarryForwardContainerPreloadStrictIdentity(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	fullID := "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
	fp := Fingerprint("host_1", RuleContainerLdSoPreload, "docker:"+fullID, ldSoPreloadPath)
	prev := models.Finding{
		Fingerprint: fp, RuleID: RuleContainerLdSoPreload, Category: models.CategoryDocker,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"container_full_id": fullID, "container_runtime": "docker", "path": ldSoPreloadPath,
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	obsAt := now.Add(-30 * time.Second)
	baseFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		CollectorReports: map[string]models.CollectorReport{
			"docker": lane4aKernelTestReport(now, models.CapabilityContainerPreloadCheck),
		},
	}
	container := models.DockerContainer{
		ID: fullID[:12], FullID: fullID, Runtime: "docker", Name: "web", State: "running",
		PreloadObservation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt},
	}
	previous := map[string]models.Finding{fp: prev}

	closedFacts := baseFacts
	closedFacts.Docker.Containers = []models.DockerContainer{container}
	res := &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, closedFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 0 {
		t.Fatalf("verified absent container preload carried = %+v, want closed", res.Findings)
	}

	stopped := container
	stopped.State = "exited"
	stoppedFacts := baseFacts
	stoppedFacts.Docker.Containers = []models.DockerContainer{stopped}
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, stoppedFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 1 {
		t.Fatalf("stopped container carried = %+v, want carried forward", res.Findings)
	}

	unknown := container
	unknown.PreloadObservation = &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonPartial, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt}
	unknownFacts := baseFacts
	unknownFacts.Docker.Containers = []models.DockerContainer{unknown}
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, unknownFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 1 {
		t.Fatalf("unknown container preload carried = %+v, want carried forward", res.Findings)
	}

	duplicateFacts := baseFacts
	duplicateFacts.Docker.Containers = []models.DockerContainer{container, container}
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, duplicateFacts, previous, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 1 {
		t.Fatalf("duplicate container identity carried = %+v, want carried forward", res.Findings)
	}

	shortPrev := prev
	shortPrev.Evidence = map[string]any{"container_full_id": "", "container_runtime": "docker", "path": ldSoPreloadPath}
	res = &AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(res, closedFacts, map[string]models.Finding{fp: shortPrev}, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
	})
	if len(res.Findings) != 1 {
		t.Fatalf("missing full id carried = %+v, want carried forward", res.Findings)
	}

	res = &AnalysisResult{Findings: []models.Finding{{Fingerprint: "fp-open", RuleID: RuleProcessMasquerade, Status: models.FindingStatusSuppressed}}}
	CarryForwardUnverifiedFindingsWithOptions(res, models.SnapshotFacts{}, nil, CarryForwardOptions{
		Host: baseHost(), ApplySuppressions: true, Suppressions: nil, SuppressionNow: now,
	})
	if len(res.Findings) != 1 || res.Findings[0].Status != models.FindingStatusOpen {
		t.Fatalf("empty suppressions did not reopen finding: %+v", res.Findings)
	}
}

func TestComputeAttackSurfaceDualStackWildcardFamilyIsolation(t *testing.T) {
	snap := models.Snapshot{
		ID:          "snap_dual_stack_unattributed",
		WorkspaceID: "ws_1",
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "db-01", IPs: []string{"203.0.113.10"}},
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Public: true},
				{Protocol: "tcp", BindAddress: "::", Port: 5432, Public: true},
			},
		},
	}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	entries := ComputeAttackSurface(baseHost(), snap, result.Findings)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	for _, entry := range entries {
		switch entry.BindAddress {
		case "0.0.0.0":
			if entry.FindingCount == 0 || len(entry.FindingIDs) == 0 || entry.ExposureRisk == models.SeverityInfo {
				t.Fatalf("ipv4 listener %s:%d dropped exposure finding: %+v", entry.BindAddress, entry.Port, entry)
			}
		case "::":
			if entry.FindingCount != 0 || len(entry.FindingIDs) != 0 {
				t.Fatalf("ipv6 listener inherited ipv4 wildcard finding: %+v", entry)
			}
		default:
			t.Fatalf("unexpected bind address: %+v", entry)
		}
	}
}

func TestAnalyzeStaleFIMObservationsEmitNoTransitions(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	staleAt := now.Add(-time.Hour)
	freshAt := now.Add(-30 * time.Second)
	obs := func(at time.Time) *models.Observation {
		return &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at}
	}
	prev := models.Snapshot{
		ID: "snap_prev", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now,
		Facts: models.SnapshotFacts{FIM: []models.FIMEntry{{
			Path: "/etc/passwd", Exists: true, SHA256: "aaaa", Mode: "0644", Observation: obs(staleAt),
		}}},
	}
	curr := models.Snapshot{
		ID: "snap_curr", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now,
		Facts: models.SnapshotFacts{FIM: []models.FIMEntry{{
			Path: "/etc/passwd", Exists: true, SHA256: "bbbb", Mode: "0644", Observation: obs(freshAt),
		}}},
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = false
	result := New(nil).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), curr, &prev, policy, nil, AnalyzeOptions{ReferenceNow: now})
	assertNoRule(t, result.Findings, RuleFIMCriticalFileChanged)
	if len(result.FIMLogEvents) != 0 {
		t.Fatalf("stale FIM log events = %+v, want none", result.FIMLogEvents)
	}
	for _, event := range result.Drift {
		if strings.HasPrefix(event.Kind, "fim_") {
			t.Fatalf("stale FIM drift = %+v, want none", event)
		}
	}
}

func TestCarryForwardFIMTransitionProtection(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	obsAt := now.Add(-30 * time.Second)
	staleAt := now.Add(-time.Hour)
	path := "/etc/passwd"
	fp := Fingerprint("host_1", RuleFIMCriticalFileChanged, path)
	prev := models.Finding{
		Fingerprint: fp, RuleID: RuleFIMCriticalFileChanged, Category: models.CategoryFIM,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"path": path, "change": "modified",
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	makeFacts := func(entry *models.FIMEntry, report models.CollectorReport) models.SnapshotFacts {
		facts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			CollectorReports:      map[string]models.CollectorReport{"fim": report},
		}
		if entry != nil {
			facts.FIM = []models.FIMEntry{*entry}
		}
		return facts
	}
	complete := lane4aKernelTestReport(now)
	presentObs := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt}
	staleObs := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &staleAt}
	unknownObs := &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt}
	freshEntry := &models.FIMEntry{Path: path, Exists: true, SHA256: "bbbb", Observation: presentObs}
	staleEntry := &models.FIMEntry{Path: path, Exists: true, SHA256: "bbbb", Observation: staleObs}
	unknownEntry := &models.FIMEntry{Path: path, Exists: true, SHA256: "bbbb", Observation: unknownObs}
	partialReport := complete
	partialReport.Authoritative = false
	partialReport.Status = models.CollectorStatusPartial

	carry := func(res *AnalysisResult, facts models.SnapshotFacts, opts CarryForwardOptions) {
		t.Helper()
		opts.Host = baseHost()
		opts.ReferenceNow = now
		opts.CheckFreshness = true
		CarryForwardUnverifiedFindingsWithOptions(res, facts, map[string]models.Finding{fp: prev}, opts)
	}
	for _, tc := range []struct {
		name  string
		entry *models.FIMEntry
		extra models.SnapshotFacts
		opts  CarryForwardOptions
	}{
		{"missing entry", nil, makeFacts(nil, complete), CarryForwardOptions{}},
		{"stale entry", staleEntry, makeFacts(staleEntry, complete), CarryForwardOptions{}},
		{"unknown entry", unknownEntry, makeFacts(unknownEntry, complete), CarryForwardOptions{}},
		{"carried fim", freshEntry, makeFacts(freshEntry, complete), CarryForwardOptions{CarriedCollectors: map[string]bool{"fim": true}}},
		{"non-authoritative fim", freshEntry, makeFacts(freshEntry, partialReport), CarryForwardOptions{}},
	} {
		t.Run(tc.name+" closure", func(t *testing.T) {
			res := &AnalysisResult{}
			carry(res, tc.extra, tc.opts)
			if len(res.Findings) != 1 || res.Findings[0].Fingerprint != fp || res.Findings[0].Evidence["evidence_snapshot_id"] != "snap_prev" || res.Findings[0].Evidence["evidence_carried_forward"] != true {
				t.Fatalf("carried FIM finding = %+v, want preserved provenance", res.Findings)
			}
		})
	}

	freshFacts := makeFacts(freshEntry, complete)
	res := &AnalysisResult{}
	carry(res, freshFacts, CarryForwardOptions{})
	if len(res.Findings) != 0 {
		t.Fatalf("fresh authoritative FIM finding carried = %+v, want closed", res.Findings)
	}
	emitted := models.Finding{
		Fingerprint: fp, RuleID: RuleFIMCriticalFileChanged, Category: models.CategoryFIM,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"path": path, "change": "modified",
			"evidence_observed_at": now.Format(time.RFC3339Nano), "evidence_snapshot_id": "snap_curr",
		},
	}
	for _, tc := range []struct {
		name  string
		facts models.SnapshotFacts
		opts  CarryForwardOptions
	}{
		{"stale overwrite", makeFacts(staleEntry, complete), CarryForwardOptions{}},
		{"unknown overwrite", makeFacts(unknownEntry, complete), CarryForwardOptions{}},
		{"missing overwrite", makeFacts(nil, complete), CarryForwardOptions{}},
		{"carried overwrite", freshFacts, CarryForwardOptions{CarriedCollectors: map[string]bool{"fim": true}}},
		{"non-authoritative overwrite", makeFacts(freshEntry, partialReport), CarryForwardOptions{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &AnalysisResult{Findings: []models.Finding{emitted}}
			carry(res, tc.facts, tc.opts)
			if len(res.Findings) != 1 || res.Findings[0].Evidence["evidence_snapshot_id"] != "snap_prev" || res.Findings[0].Evidence["evidence_carried_forward"] != true {
				t.Fatalf("FIM overwrite protection = %+v, want previous provenance", res.Findings)
			}
		})
	}
	res = &AnalysisResult{Findings: []models.Finding{emitted}}
	carry(res, freshFacts, CarryForwardOptions{})
	if len(res.Findings) != 1 || res.Findings[0].Evidence["evidence_snapshot_id"] != "snap_curr" || res.Findings[0].Evidence["evidence_carried_forward"] != nil {
		t.Fatalf("fresh FIM overwrite = %+v, want emitted provenance", res.Findings)
	}
}

func TestCarryForwardModernFIMUntimestampedObservationsDoNotCloseFindings(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	preloadFP := Fingerprint("host_1", RuleFIMLdSoPreloadPresent, ldSoPreloadPath)
	transitionFP := Fingerprint("host_1", RuleFIMCriticalFileChanged, "/etc/passwd")
	preload := models.Finding{
		Fingerprint: preloadFP, RuleID: RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"path": ldSoPreloadPath, "evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	transition := models.Finding{
		Fingerprint: transitionFP, RuleID: RuleFIMCriticalFileChanged, Category: models.CategoryFIM,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"path": "/etc/passwd", "change": "modified",
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	previous := map[string]models.Finding{preloadFP: preload, transitionFP: transition}

	cases := []struct {
		name string
		fim  func() []models.FIMEntry
	}{
		{
			name: "nil observations",
			fim: func() []models.FIMEntry {
				return []models.FIMEntry{
					{Path: ldSoPreloadPath, Exists: false, MissingReason: "not_found"},
					{Path: "/etc/passwd", Exists: true, SHA256: "bbbb"},
				}
			},
		},
		{
			name: "missing observed_at",
			fim: func() []models.FIMEntry {
				absent := &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion}
				present := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion}
				return []models.FIMEntry{
					{Path: ldSoPreloadPath, Exists: false, MissingReason: "not_found", Observation: absent},
					{Path: "/etc/passwd", Exists: true, SHA256: "bbbb", Observation: present},
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
				CollectorReports:      map[string]models.CollectorReport{"fim": lane4aKernelTestReport(now)},
				FIM:                   tc.fim(),
			}
			res := &AnalysisResult{}
			CarryForwardUnverifiedFindingsWithOptions(res, facts, previous, CarryForwardOptions{
				Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
			})
			if len(res.Findings) != 2 {
				t.Fatalf("carried findings = %+v, want both FIM findings preserved", res.Findings)
			}
			for _, finding := range res.Findings {
				if finding.Evidence["evidence_carried_forward"] != true {
					t.Fatalf("carried finding = %+v, want carried marker", finding)
				}
			}

			res = &AnalysisResult{Findings: []models.Finding{
				{
					ID: "fnd_new_preload", Fingerprint: preloadFP, RuleID: RuleFIMLdSoPreloadPresent,
					Category: models.CategoryFIM, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
					Evidence: map[string]any{"path": ldSoPreloadPath},
				},
				{
					ID: "fnd_new_transition", Fingerprint: transitionFP, RuleID: RuleFIMCriticalFileChanged,
					Category: models.CategoryFIM, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
					Evidence: map[string]any{"path": "/etc/passwd", "change": "modified"},
				},
			}}
			CarryForwardUnverifiedFindingsWithOptions(res, facts, previous, CarryForwardOptions{
				Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
			})
			if len(res.Findings) != 2 {
				t.Fatalf("overwrite protected findings = %+v, want both preserved", res.Findings)
			}
			for _, finding := range res.Findings {
				prev, ok := previous[finding.Fingerprint]
				if !ok || finding.ID != prev.ID || finding.Evidence["evidence_carried_forward"] != true {
					t.Fatalf("overwrite protection failed: got %+v, want previous %+v", finding, prev)
				}
			}
		})
	}
}

func TestCarryForwardKernelCVESeverityRequiresMatchingRunningKernel(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	rebootFP := Fingerprint("host_1", RuleKernelRebootRequired)
	cveFP := Fingerprint("host_1", RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian")
	reboot := models.Finding{
		Fingerprint: rebootFP, RuleID: RuleKernelRebootRequired, Category: models.CategoryExposure,
		Severity: models.SeverityMedium, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"running_kernel": "6.1.0-27-amd64", "running_kernel_version": "6.1.123-1",
			"installed_kernel_version": "6.1.124-1",
		},
	}
	cve := models.Finding{
		Fingerprint: cveFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-4242"},
		Evidence: map[string]any{
			"package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1",
			"kernel_package": true, "running": true,
			"running_kernel": "6.1.0-27-amd64", "running_kernel_version": "6.1.119-1", "running_kernel_build": "6.1.119-1",
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	previous := map[string]models.Finding{rebootFP: reboot, cveFP: cve}
	outage := CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		OSVEvaluated: false, OSVFailed: true, KernelQuerySucceeded: false,
	}

	t.Run("different running kernel version does not elevate", func(t *testing.T) {
		packages := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.123-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.124-1"),
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.123-1", packages)
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(res, facts, previous, outage)
		gotReboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
		assertSeverity(t, gotReboot, models.SeverityMedium)
		mustRule(t, res.Findings, RuleCVEPackage)
	})

	t.Run("matching running kernel elevates", func(t *testing.T) {
		packages := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(res, facts, previous, outage)
		gotReboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
		assertSeverity(t, gotReboot, models.SeverityHigh)
	})

	t.Run("missing current build does not elevate", func(t *testing.T) {
		packages := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "", packages)
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(res, facts, previous, outage)
		gotReboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
		assertSeverity(t, gotReboot, models.SeverityMedium)
	})

	t.Run("case different build does not elevate", func(t *testing.T) {
		packages := []models.PackageInfo{
			lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1+b1"),
			lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		}
		cveUpper := cve
		cveUpper.Evidence = map[string]any{
			"package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1+b1",
			"kernel_package": true, "running": true,
			"running_kernel": "6.1.0-27-amd64", "running_kernel_version": "6.1.119-1+b1", "running_kernel_build": "6.1.119-1+B1",
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		}
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1+b1", packages)
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(res, facts, map[string]models.Finding{rebootFP: reboot, cveFP: cveUpper}, outage)
		gotReboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
		assertSeverity(t, gotReboot, models.SeverityMedium)
	})

	t.Run("unresolved running kernel package does not elevate", func(t *testing.T) {
		facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", nil)
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(res, facts, previous, outage)
		gotReboot := mustRule(t, res.Findings, RuleKernelRebootRequired)
		assertSeverity(t, gotReboot, models.SeverityMedium)
	})
}

func TestCarryForwardContainerPreloadProvenanceProtection(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	obsAt := now.Add(-30 * time.Second)
	staleAt := now.Add(-time.Hour)
	fullID := "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
	fp := Fingerprint("host_1", RuleContainerLdSoPreload, "docker:"+fullID, ldSoPreloadPath)
	prev := models.Finding{
		Fingerprint: fp, RuleID: RuleContainerLdSoPreload, Category: models.CategoryDocker,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"container_full_id": fullID, "container_runtime": "docker", "path": ldSoPreloadPath,
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	baseFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		CollectorReports: map[string]models.CollectorReport{
			"docker": lane4aKernelTestReport(now, models.CapabilityContainerPreloadCheck),
		},
	}
	container := models.DockerContainer{
		ID: fullID[:12], FullID: fullID, Runtime: "docker", Name: "web", State: "running",
		PreloadObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt},
	}
	emitted := models.Finding{
		Fingerprint: fp, RuleID: RuleContainerLdSoPreload, Category: models.CategoryDocker,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Evidence: map[string]any{
			"container_full_id": fullID, "container_runtime": "docker", "path": ldSoPreloadPath,
			"evidence_observed_at": now.Format(time.RFC3339Nano), "evidence_snapshot_id": "snap_curr",
		},
	}
	for _, tc := range []struct {
		name       string
		containers []models.DockerContainer
		carried    map[string]bool
	}{
		{"stopped", []models.DockerContainer{func() models.DockerContainer { c := container; c.State = "exited"; return c }()}, nil},
		{"stale observation", []models.DockerContainer{func() models.DockerContainer {
			c := container
			c.PreloadObservation = &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &staleAt}
			return c
		}()}, nil},
		{"duplicate identity", []models.DockerContainer{container, container}, nil},
		{"invalid short id", []models.DockerContainer{func() models.DockerContainer { c := container; c.FullID = "shortid"; return c }()}, nil},
		{"carried docker", []models.DockerContainer{container}, map[string]bool{"docker": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts
			facts.Docker.Containers = tc.containers
			res := &AnalysisResult{Findings: []models.Finding{emitted}}
			CarryForwardUnverifiedFindingsWithOptions(res, facts, map[string]models.Finding{fp: prev}, CarryForwardOptions{
				Host: baseHost(), ReferenceNow: now, CheckFreshness: true, CarriedCollectors: tc.carried,
			})
			if len(res.Findings) != 1 || res.Findings[0].Evidence["evidence_snapshot_id"] != "snap_prev" || res.Findings[0].Evidence["evidence_carried_forward"] != true {
				t.Fatalf("container preload overwrite protection = %+v, want previous provenance", res.Findings)
			}
		})
	}
	t.Run("equal short ids cannot close", func(t *testing.T) {
		shortFP := Fingerprint("host_1", RuleContainerLdSoPreload, "shortid", ldSoPreloadPath)
		shortPrev := models.Finding{
			Fingerprint: shortFP, RuleID: RuleContainerLdSoPreload, Category: models.CategoryDocker,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Evidence: map[string]any{"container_full_id": "shortid", "container_runtime": "docker", "path": ldSoPreloadPath},
		}
		absentAt := now.Add(-30 * time.Second)
		facts := baseFacts
		facts.Docker.Containers = []models.DockerContainer{{
			ID: "shortid", FullID: "shortid", Runtime: "docker", Name: "web", State: "running",
			PreloadObservation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &absentAt},
		}}
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindingsWithOptions(res, facts, map[string]models.Finding{shortFP: shortPrev}, CarryForwardOptions{
			Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		})
		if len(res.Findings) != 1 || res.Findings[0].Fingerprint != shortFP || res.Findings[0].Evidence["evidence_carried_forward"] != true {
			t.Fatalf("short-ID container closed = %+v, want carried forward", res.Findings)
		}
	})
}

func TestAnalyzePreservesLegacyKernelFingerprintAndSuppression(t *testing.T) {
	host := baseHost()
	host.DistroVersion = "12"
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "web1", DistroVersion: "12"},
		Packages: []models.PackageInfo{{
			Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64",
			Ecosystem: "Debian", Manager: "dpkg", Source: "linux",
		}},
	}
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux-image-6.1.0-27-amd64@6.1.119-1": {{
			ID: "DSA-1234-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1000"}, Fixed: "6.1.120-1",
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	baselineFP := Fingerprint(host.ID, RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian")
	suppressions := []models.Suppression{{Fingerprint: baselineFP, HostID: host.ID}}
	result := New(rec).Analyze(context.Background(), "ws_1", host, models.Snapshot{ID: "snap_legacy", Facts: facts}, nil, policy, suppressions)
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	if cve.Fingerprint != baselineFP {
		t.Fatalf("legacy kernel fingerprint = %q, want %q", cve.Fingerprint, baselineFP)
	}
	if cve.Status != models.FindingStatusSuppressed || cve.Suppression == nil {
		t.Fatalf("legacy suppression not preserved: %+v", cve)
	}
	if cve.Evidence["ecosystem"] != "Debian" {
		t.Fatalf("evidence ecosystem = %v, want raw Debian", cve.Evidence["ecosystem"])
	}
	fixes, ok := cve.Evidence["advisory_fixes"].([]models.PackageFixRequirement)
	if !ok || len(fixes) != 2 {
		t.Fatalf("advisory fixes = %#v", cve.Evidence["advisory_fixes"])
	}
	for _, fix := range fixes {
		if fix.Ecosystem != "Debian:12" {
			t.Fatalf("advisory fix ecosystem = %q, want normalized Debian:12", fix.Ecosystem)
		}
	}
}

func TestAnalyzeSynthesizedRunningKernelFingerprintMatchesLegacyInventory(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1+deb12u1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"},
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_inplace", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	rec := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux-image-6.1.0-27-amd64@6.1.119-1": {{
			ID: "DSA-1234-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2024-1000"}, Fixed: "6.1.120-1",
		}},
	}}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(rec).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	cve := mustRule(t, result.Findings, RuleCVEPackage)
	wantFP := Fingerprint("host_1", RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian")
	if cve.Fingerprint != wantFP {
		t.Fatalf("synthesized running kernel fingerprint = %q, want %q", cve.Fingerprint, wantFP)
	}
	if cve.Evidence["version"] != "6.1.119-1" {
		t.Fatalf("synthesized running kernel version = %v", cve.Evidence["version"])
	}
}

func TestAnalyzeOSVMixedPartialErrorPreservesValidatedKernelEvidence(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_partial", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	stub := &fakeOSV{
		vulns: map[string][]Vulnerability{
			"linux-image-6.1.0-27-amd64@6.1.119-1": {{
				ID: "CVE-2024-9999", Severity: models.SeverityCritical, Aliases: []string{"CVE-2024-9999"},
			}},
		},
		err: fmt.Errorf("osv partial batch failure"),
	}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(stub).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	if !result.OSVFailed || result.OSVEvaluated || result.KernelQuerySucceeded {
		t.Fatalf("mixed-result flags = failed:%t evaluated:%t kernel:%t", result.OSVFailed, result.OSVEvaluated, result.KernelQuerySucceeded)
	}
	fp := Fingerprint("host_1", RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian")
	prev := models.Finding{
		Fingerprint: fp, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2024-0001"},
		Evidence: map[string]any{
			"package": "linux-image-6.1.0-27-amd64", "version": "6.1.119-1",
			"kernel_package": true, "running": true,
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	CarryForwardUnverifiedFindingsWithOptions(&result, facts, map[string]models.Finding{fp: prev}, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		OSVFailed: result.OSVFailed, OSVEvaluated: result.OSVEvaluated, KernelQuerySucceeded: result.KernelQuerySucceeded,
	})
	cves := ruleFindings(result.Findings, RuleCVEPackage)
	if len(cves) != 1 {
		t.Fatalf("mixed-result kernel CVE findings = %+v, want one preserved finding", cves)
	}
	cve := cves[0]
	if cve.Evidence["evidence_snapshot_id"] != "snap_prev" || cve.Evidence["evidence_carried_forward"] != true {
		t.Fatalf("mixed-result overwritten provenance = %+v", cve.Evidence)
	}
	if cve.Severity != models.SeverityHigh || len(cve.CVEIDs) != 1 || cve.CVEIDs[0] != "CVE-2024-0001" {
		t.Fatalf("mixed-result overwritten evidence = severity:%s cves:%v", cve.Severity, cve.CVEIDs)
	}
}

func TestAnalyzeProductionAirgapOSVClientPreservesKernelCVE(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	packages := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	facts := lane4aKernelTestFacts(now, "6.1.0-27-amd64", "6.1.119-1", packages)
	snap := models.Snapshot{ID: "snap_airgap", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(nil, true)
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = true
	result := New(client).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	if result.OSVFailed || result.OSVEvaluated || result.KernelQuerySucceeded {
		t.Fatalf("airgap flags = failed:%t evaluated:%t kernel:%t, want all false", result.OSVFailed, result.OSVEvaluated, result.KernelQuerySucceeded)
	}
	fp := Fingerprint("host_1", RuleCVEPackage, "package", "linux-image-6.1.0-27-amd64", "debian")
	prev := models.Finding{
		Fingerprint: fp, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2024-0001"},
		Evidence: map[string]any{
			"package": "linux-image-6.1.0-27-amd64", "kernel_package": true, "running": true,
			"evidence_observed_at": "2026-12-28T00:00:00Z", "evidence_snapshot_id": "snap_prev",
		},
	}
	CarryForwardUnverifiedFindingsWithOptions(&result, facts, map[string]models.Finding{fp: prev}, CarryForwardOptions{
		Host: baseHost(), ReferenceNow: now, CheckFreshness: true,
		OSVEvaluated: result.OSVEvaluated, OSVFailed: result.OSVFailed, KernelQuerySucceeded: result.KernelQuerySucceeded,
	})
	carried := mustRule(t, result.Findings, RuleCVEPackage)
	if carried.Fingerprint != fp || carried.Evidence["evidence_snapshot_id"] != "snap_prev" || carried.Evidence["evidence_carried_forward"] != true {
		t.Fatalf("airgap kernel CVE not carried forward = %+v", carried)
	}
}
