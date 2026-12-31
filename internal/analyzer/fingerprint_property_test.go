package analyzer

import (
	"context"
	"encoding/hex"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	fpPropertyHostID      = "host_gate3_property"
	fpPropertyWorkspaceID = "ws_gate3_property"
	fpPropertySnapshotID  = "snap_gate3_property"
)

type fpPropertyOSV struct {
	advisories map[string][]Vulnerability
}

func (o *fpPropertyOSV) QueryBatch(_ context.Context, pkgs []models.PackageInfo) (map[string][]Vulnerability, error) {
	out := make(map[string][]Vulnerability, len(o.advisories))
	for _, pkg := range pkgs {
		key := pkgKey(pkg)
		if vulns, ok := o.advisories[key]; ok {
			out[key] = append([]Vulnerability(nil), vulns...)
		}
	}
	return out, nil
}

func fpCompleteReports(now time.Time, names ...string) map[string]models.CollectorReport {
	reports := make(map[string]models.CollectorReport, len(names))
	for _, name := range names {
		reports[name] = models.CollectorReport{
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			CoverageVersion: models.CurrentCoverageVersion,
			CollectedAt:     now,
		}
	}
	return reports
}

func newFPGoldenFixture(now time.Time) (models.Host, models.Snapshot, models.Policy, map[string][]Vulnerability) {
	fixedNow := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	host := models.Host{
		ID:          fpPropertyHostID,
		WorkspaceID: fpPropertyWorkspaceID,
		Hostname:    "gate3-fp-host",
		IPs:         []string{"198.51.100.10"},
		Status:      models.HostStatusOnline,
	}
	reports := fpCompleteReports(now, "firewall", "ports", "packages", "ssh", "docker", "tls", "stale_libraries")
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: host.Hostname, IPs: append([]string(nil), host.IPs...)},
		Firewall: models.FirewallPosture{
			Backend:        "ufw",
			Active:         true,
			DefaultInbound: "allow",
			Rules: []models.FirewallRule{
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", From: "anywhere"},
				{Action: "deny", Direction: "in", Protocol: "tcp", Port: "6379", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "9090", From: "anywhere"},
			},
		},
		SSH: models.SSHConfig{
			Present:                true,
			Port:                   22,
			PermitRootLogin:        "yes",
			PasswordAuthentication: "yes",
			PermitEmptyPasswords:   "yes",
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, PID: 100, Process: "postgres", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, PID: 200, Process: "redis-server", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 300, Process: "sshd", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9090, PID: 400, Process: "app", Public: true, ContainerID: "ctr_gate3_1", ContainerName: "risky-web"},
		},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{
					ID:            "ctr_gate3_1",
					Name:          "risky-web",
					Image:         "example/risky:1.0",
					State:         "running",
					RunningAsRoot: true,
					Privileged:    true,
					DockerSock:    true,
					HostNetwork:   true,
					Ports:         []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 9090, ContainerPort: 8080, Protocol: "tcp"}},
				},
				{
					ID:    "ctr_gate3_2",
					Name:  "safe-api",
					Image: "example/safe:1.0",
					State: "running",
					User:  "1000",
				},
			},
		},
		Packages: []models.PackageInfo{
			{Name: "postgresql", Version: "16.1", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "apt"},
			{Name: "curl", Version: "8.5.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "apt"},
		},
		TLSCerts: []models.TLSCertInfo{
			{
				Source:        "file",
				Target:        "/etc/ssl/expired.pem",
				Subject:       "CN=expired",
				Issuer:        "CN=ca",
				NotBefore:     fixedNow.Add(-400 * 24 * time.Hour),
				NotAfter:      fixedNow.Add(-5 * 24 * time.Hour),
				DaysRemaining: -5,
				Expired:       true,
			},
			{
				Source:        "file",
				Target:        "/etc/ssl/soon.pem",
				Subject:       "CN=soon",
				Issuer:        "CN=ca",
				NotBefore:     fixedNow.Add(-80 * 24 * time.Hour),
				NotAfter:      fixedNow.Add(5 * 24 * time.Hour),
				DaysRemaining: 5,
				PublicKeyAlgo: "RSA",
				PublicKeyBits: 2048,
				SignatureAlgo: "SHA256-RSA",
			},
			{
				Source:        "file",
				Target:        "/etc/ssl/self.pem",
				Subject:       "CN=self",
				Issuer:        "CN=self",
				NotBefore:     fixedNow.Add(-10 * 24 * time.Hour),
				NotAfter:      fixedNow.Add(90 * 24 * time.Hour),
				DaysRemaining: 90,
				SelfSigned:    true,
				PublicKeyAlgo: "RSA",
				PublicKeyBits: 2048,
				SignatureAlgo: "SHA256-RSA",
			},
			{
				Source:         "probe",
				Target:         "198.51.100.10:443",
				Subject:        "CN=legacy",
				Issuer:         "CN=ca",
				NotBefore:      fixedNow.Add(-10 * 24 * time.Hour),
				NotAfter:       fixedNow.Add(90 * 24 * time.Hour),
				DaysRemaining:  90,
				TLSVersion:     "TLS 1.1",
				CipherSuite:    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
				KeyExchange:    "X25519",
				PQCKeyExchange: false,
				PublicKeyAlgo:  "RSA",
				PublicKeyBits:  2048,
				SignatureAlgo:  "SHA256-RSA",
			},
			{
				Source:        "file",
				Target:        "/etc/ssl/weak.pem",
				Subject:       "CN=weak",
				Issuer:        "CN=ca",
				NotBefore:     fixedNow.Add(-10 * 24 * time.Hour),
				NotAfter:      fixedNow.Add(90 * 24 * time.Hour),
				DaysRemaining: 90,
				PublicKeyAlgo: "RSA",
				PublicKeyBits: 1024,
				SignatureAlgo: "SHA256-RSA",
			},
		},
		StaleLibraries: []models.StaleLibraryProcess{
			{
				PID:     500,
				Comm:    "nginx",
				User:    "www-data",
				Service: "nginx.service",
				DeletedLibs: []string{
					"/usr/lib/x86_64-linux-gnu/libssl.so.3",
					"/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
					"/lib/x86_64-linux-gnu/libc.so.6",
				},
			},
		},
		CollectorReports: reports,
	}
	snap := models.Snapshot{
		ID:          fpPropertySnapshotID,
		WorkspaceID: fpPropertyWorkspaceID,
		HostID:      fpPropertyHostID,
		CollectedAt: now,
		Facts:       facts,
	}
	policy := models.DefaultPolicy(fpPropertyWorkspaceID)
	policy.EnableOSV = true
	advisories := map[string][]Vulnerability{
		"postgresql@16.1": {
			{
				ID:       "OSV-GATE3-1",
				Summary:  "first advisory",
				Severity: models.SeverityHigh,
				Aliases:  []string{"GHSA-gate3-1", "CVE-2026-1001"},
				Fixed:    "16.2",
			},
			{
				ID:       "OSV-GATE3-2",
				Summary:  "second advisory",
				Severity: models.SeverityCritical,
				Aliases:  []string{"CVE-2026-1002", "GHSA-gate3-2"},
				Fixed:    "16.2",
			},
		},
	}
	return host, snap, policy, advisories
}

func newCloudNATParityFixture(now time.Time, ips []string) (models.Host, models.Snapshot, models.Policy, map[string][]Vulnerability) {
	host := models.Host{
		ID:          fpPropertyHostID,
		WorkspaceID: fpPropertyWorkspaceID,
		Hostname:    "gate3-nat-host",
		IPs:         append([]string(nil), ips...),
		Status:      models.HostStatusOnline,
	}
	reports := fpCompleteReports(now, "firewall", "ports", "packages", "ssh", "docker")
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: host.Hostname, IPs: append([]string(nil), ips...)},
		Firewall: models.FirewallPosture{
			Backend:        "ufw",
			Active:         true,
			DefaultInbound: "deny",
			Rules: []models.FirewallRule{
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "8080", From: "anywhere"},
				{Action: "allow", Direction: "in", Protocol: "tcp", Port: "9090", From: "anywhere"},
			},
		},
		SSH: models.SSHConfig{
			Present:                true,
			Port:                   22,
			PermitRootLogin:        "yes",
			PasswordAuthentication: "yes",
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, PID: 100, Process: "postgres", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 200, Process: "nginx", Public: true},
			{Protocol: "tcp", BindAddress: "::", Port: 8080, PID: 300, Process: "app", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 400, Process: "sshd", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9090, PID: 500, Process: "app", Public: true, ContainerID: "ctr_nat_1", ContainerName: "risky-web"},
		},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{
					ID:            "ctr_nat_1",
					Name:          "risky-web",
					Image:         "example/risky:2.0",
					State:         "running",
					RunningAsRoot: true,
					Privileged:    true,
					Ports:         []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 9090, ContainerPort: 8080, Protocol: "tcp"}},
				},
			},
		},
		Packages: []models.PackageInfo{
			{Name: "postgresql", Version: "16.1", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "apt"},
		},
		CollectorReports: reports,
	}
	snap := models.Snapshot{
		ID:          fpPropertySnapshotID,
		WorkspaceID: fpPropertyWorkspaceID,
		HostID:      fpPropertyHostID,
		CollectedAt: now,
		Facts:       facts,
	}
	policy := models.DefaultPolicy(fpPropertyWorkspaceID)
	policy.EnableOSV = true
	advisories := map[string][]Vulnerability{
		"postgresql@16.1": {
			{
				ID:       "OSV-NAT-1",
				Summary:  "network exposed advisory",
				Severity: models.SeverityHigh,
				Aliases:  []string{"CVE-2026-2001"},
				Fixed:    "16.2",
			},
		},
	}
	return host, snap, policy, advisories
}

func fpRunAnalysis(host models.Host, snap models.Snapshot, policy models.Policy, advisories map[string][]Vulnerability) AnalysisResult {
	return New(&fpPropertyOSV{advisories: advisories}).AnalyzeWithOptions(
		context.Background(), fpPropertyWorkspaceID, host, snap, nil, policy, nil, AnalyzeOptions{},
	)
}

func fpCloneFacts(f models.SnapshotFacts) models.SnapshotFacts {
	out := f
	out.Ports = append([]models.ListeningSocket(nil), f.Ports...)
	out.Packages = append([]models.PackageInfo(nil), f.Packages...)
	out.TLSCerts = make([]models.TLSCertInfo, len(f.TLSCerts))
	for i, cert := range f.TLSCerts {
		out.TLSCerts[i] = cert
		out.TLSCerts[i].SANs = append([]string(nil), cert.SANs...)
	}
	out.Firewall = f.Firewall
	out.Firewall.Rules = append([]models.FirewallRule(nil), f.Firewall.Rules...)
	out.Docker = f.Docker
	out.Docker.Containers = make([]models.DockerContainer, len(f.Docker.Containers))
	for i, container := range f.Docker.Containers {
		out.Docker.Containers[i] = container
		out.Docker.Containers[i].Mounts = append([]string(nil), container.Mounts...)
		out.Docker.Containers[i].Ports = append([]models.DockerPortBinding(nil), container.Ports...)
	}
	out.StaleLibraries = make([]models.StaleLibraryProcess, len(f.StaleLibraries))
	for i, proc := range f.StaleLibraries {
		out.StaleLibraries[i] = proc
		out.StaleLibraries[i].ListeningPorts = append([]int(nil), proc.ListeningPorts...)
		out.StaleLibraries[i].DeletedLibs = append([]string(nil), proc.DeletedLibs...)
	}
	return out
}

func fpCloneAdvisories(in map[string][]Vulnerability) map[string][]Vulnerability {
	out := make(map[string][]Vulnerability, len(in))
	for key, vulns := range in {
		clone := make([]Vulnerability, len(vulns))
		for i, vuln := range vulns {
			clone[i] = vuln
			clone[i].Aliases = append([]string(nil), vuln.Aliases...)
		}
		out[key] = clone
	}
	return out
}

func fpSortedRuleTuples(findings []models.Finding) []string {
	keys := make([]string, 0, len(findings))
	for _, f := range findings {
		keys = append(keys, strings.Join([]string{f.RuleID, f.Fingerprint, string(f.Severity), string(f.Category)}, "\x00"))
	}
	sort.Strings(keys)
	return keys
}

func fpSortedParityTuples(findings []models.Finding) []string {
	keys := make([]string, 0, len(findings))
	for _, f := range findings {
		keys = append(keys, strings.Join([]string{f.Fingerprint, f.RuleID, string(f.Severity), string(f.Category)}, "\x00"))
	}
	sort.Strings(keys)
	return keys
}

func TestGate3FingerprintAndCloudNATParity(t *testing.T) {
	t.Run("golden fingerprints", func(t *testing.T) {
		now := time.Now().UTC()
		host, snap, policy, advisories := newFPGoldenFixture(now)
		result := fpRunAnalysis(host, snap, policy, advisories)

		golden := map[string]string{
			RuleFirewallDefaultAllow: "581235257fd4aed48328120d",
			RuleExposureSensitive:    "816f02feb90975aa6d4612d7",
			RuleExposureFirewalled:   "0b7e2e60cec579179a9934d8",
			RuleExposurePublicPort:   "d15fd7aa621d83be513458dc",
			RuleSSHRootLogin:         "cc8458fbeefb53fd1d66ba22",
			RuleSSHPasswordAuth:      "ab00c6c66a2a530bed581778",
			RuleSSHEmptyPasswords:    "071c0e0390d56bfa3a4d7bb5",
			RuleDockerPrivileged:     "cc48f67213ab13c18f6c5179",
			RuleDockerSockMount:      "41a4193af1b290575864daa3",
			RuleDockerRootUser:       "793e649dc871a214a5f2ebcc",
			RuleDockerHostNamespace:  "18a6ee028408d27f1f96e5f6",
			RuleTLSExpired:           "207d44fd87762afef72804eb",
			RuleTLSExpiringSoon:      "5c2347fd25f8e268f309a781",
			RuleTLSSelfSigned:        "ff4939817d4ef8c41a94883c",
			RuleTLSLegacyProtocol:    "4107d48e6894adb1d4d830c5",
			RuleTLSWeakKey:           "e16ab9973f2fa3acef91d5ad",
			RuleCryptoNoPQCKex:       "a61f3c3909c5ce9a93a8c4ef",
			RuleCVEPackage:           "f33426e71946aaea76eb2842",
			RuleToxicPublicDocker:    "5e962d79b01f7fbf40ab63fe",
			RuleToxicPublicService:   "2f5786085e0b6b7f50db39ce",
			RuleToxicPublicSSH:       "cecea21a912a18983644920a",
			RuleServiceNeedsRestart:  "bdccdf03ca483959a96c317d",
		}

		byRule := make(map[string][]string, len(result.Findings))
		seen := make(map[string]string, len(result.Findings))
		for _, finding := range result.Findings {
			if len(finding.Fingerprint) != 24 {
				t.Fatalf("%s fingerprint %q length = %d, want 24", finding.RuleID, finding.Fingerprint, len(finding.Fingerprint))
			}
			if finding.Fingerprint != strings.ToLower(finding.Fingerprint) {
				t.Fatalf("%s fingerprint %q is not lowercase", finding.RuleID, finding.Fingerprint)
			}
			if _, err := hex.DecodeString(finding.Fingerprint); err != nil {
				t.Fatalf("%s fingerprint %q is not hex: %v", finding.RuleID, finding.Fingerprint, err)
			}
			if other, ok := seen[finding.Fingerprint]; ok {
				t.Fatalf("duplicate fingerprint %q for %s and %s", finding.Fingerprint, other, finding.RuleID)
			}
			seen[finding.Fingerprint] = finding.RuleID
			byRule[finding.RuleID] = append(byRule[finding.RuleID], finding.Fingerprint)
		}
		if len(result.Findings) != len(golden) {
			t.Fatalf("findings = %d, want %d golden rules; tuples=%v", len(result.Findings), len(golden), fpSortedRuleTuples(result.Findings))
		}
		for rule, want := range golden {
			got := byRule[rule]
			if len(got) != 1 {
				t.Fatalf("%s finding count = %d, want 1", rule, len(got))
			}
			if got[0] != want {
				t.Fatalf("%s fingerprint = %s, want %s", rule, got[0], want)
			}
		}
		for rule := range byRule {
			if _, ok := golden[rule]; !ok {
				t.Fatalf("unexpected finding rule %s not pinned in golden map", rule)
			}
		}
		if len(golden) != 22 {
			t.Fatalf("golden map size = %d, want 22", len(golden))
		}
	})

	t.Run("permutation invariance", func(t *testing.T) {
		now := time.Now().UTC()
		host, snap, policy, advisories := newFPGoldenFixture(now)
		baseline := fpRunAnalysis(host, snap, policy, fpCloneAdvisories(advisories))
		if len(baseline.Findings) == 0 {
			t.Fatal("baseline produced no findings")
		}
		baselineTuples := fpSortedRuleTuples(baseline.Findings)
		baselineScore := ComputePostureScore(baseline.Findings)

		rng := rand.New(rand.NewSource(0x5eed2026))
		const trials = 24
		for trial := 0; trial < trials; trial++ {
			facts := fpCloneFacts(snap.Facts)
			rng.Shuffle(len(facts.Packages), func(i, j int) {
				facts.Packages[i], facts.Packages[j] = facts.Packages[j], facts.Packages[i]
			})
			rng.Shuffle(len(facts.Ports), func(i, j int) {
				facts.Ports[i], facts.Ports[j] = facts.Ports[j], facts.Ports[i]
			})
			rng.Shuffle(len(facts.Docker.Containers), func(i, j int) {
				facts.Docker.Containers[i], facts.Docker.Containers[j] = facts.Docker.Containers[j], facts.Docker.Containers[i]
			})
			rng.Shuffle(len(facts.TLSCerts), func(i, j int) {
				facts.TLSCerts[i], facts.TLSCerts[j] = facts.TLSCerts[j], facts.TLSCerts[i]
			})
			rng.Shuffle(len(facts.Firewall.Rules), func(i, j int) {
				facts.Firewall.Rules[i], facts.Firewall.Rules[j] = facts.Firewall.Rules[j], facts.Firewall.Rules[i]
			})
			for i := range facts.StaleLibraries {
				libs := facts.StaleLibraries[i].DeletedLibs
				rng.Shuffle(len(libs), func(a, b int) {
					libs[a], libs[b] = libs[b], libs[a]
				})
			}
			permutedAdvisories := fpCloneAdvisories(advisories)
			for _, vulns := range permutedAdvisories {
				rng.Shuffle(len(vulns), func(i, j int) {
					vulns[i], vulns[j] = vulns[j], vulns[i]
				})
				for i := range vulns {
					aliases := vulns[i].Aliases
					rng.Shuffle(len(aliases), func(a, b int) {
						aliases[a], aliases[b] = aliases[b], aliases[a]
					})
				}
			}

			got := fpRunAnalysis(host, models.Snapshot{
				ID:          snap.ID,
				WorkspaceID: snap.WorkspaceID,
				HostID:      snap.HostID,
				CollectedAt: snap.CollectedAt,
				Facts:       facts,
			}, policy, permutedAdvisories)
			if len(got.Findings) != len(baseline.Findings) {
				t.Fatalf("trial %d findings = %d, want %d", trial, len(got.Findings), len(baseline.Findings))
			}
			if tuples := fpSortedRuleTuples(got.Findings); !slices.Equal(tuples, baselineTuples) {
				t.Fatalf("trial %d tuples = %v, want %v", trial, tuples, baselineTuples)
			}
			if score := ComputePostureScore(got.Findings); score != baselineScore {
				t.Fatalf("trial %d score = %d, want %d", trial, score, baselineScore)
			}
		}
	})

	t.Run("cloud NAT parity", func(t *testing.T) {
		now := time.Now().UTC()
		publicHost, publicSnap, publicPolicy, publicAdvisories := newCloudNATParityFixture(now, []string{"198.51.100.10"})
		natHost, natSnap, natPolicy, natAdvisories := newCloudNATParityFixture(now, []string{"10.0.1.15"})
		publicResult := fpRunAnalysis(publicHost, publicSnap, publicPolicy, publicAdvisories)
		natResult := fpRunAnalysis(natHost, natSnap, natPolicy, natAdvisories)

		publicScoped, natScoped := map[string]int{}, map[string]int{}
		for _, finding := range publicResult.Findings {
			if scope, ok := finding.Evidence["exposure_scope"].(string); ok {
				if scope != ExposureScopePublicHostIP {
					t.Fatalf("public fixture %s scope = %q, want %q", finding.RuleID, scope, ExposureScopePublicHostIP)
				}
				publicScoped[finding.RuleID]++
			}
		}
		for _, finding := range natResult.Findings {
			if scope, ok := finding.Evidence["exposure_scope"].(string); ok {
				if scope != ExposureScopeWildcardPrivateHostIP {
					t.Fatalf("NAT fixture %s scope = %q, want %q", finding.RuleID, scope, ExposureScopeWildcardPrivateHostIP)
				}
				natScoped[finding.RuleID]++
			}
		}
		for _, rule := range []string{
			RuleExposureSensitive,
			RuleExposurePublicPort,
			RuleCVEPackage,
			RuleToxicPublicDocker,
			RuleToxicPublicService,
			RuleToxicPublicSSH,
		} {
			if publicScoped[rule] == 0 {
				t.Fatalf("public fixture never exercised %s", rule)
			}
			if natScoped[rule] == 0 {
				t.Fatalf("NAT fixture never exercised %s", rule)
			}
		}

		if len(publicResult.Findings) != len(natResult.Findings) {
			t.Fatalf("finding count = %d public vs %d NAT", len(publicResult.Findings), len(natResult.Findings))
		}
		if p, n := fpSortedParityTuples(publicResult.Findings), fpSortedParityTuples(natResult.Findings); !slices.Equal(p, n) {
			t.Fatalf("parity tuples public=%v NAT=%v", p, n)
		}
		if p, n := ComputePostureScore(publicResult.Findings), ComputePostureScore(natResult.Findings); p != n {
			t.Fatalf("posture score public=%d NAT=%d", p, n)
		}
		if p, n := ComputePostureScoreForSnapshot(publicResult.Findings, &publicSnap), ComputePostureScoreForSnapshot(natResult.Findings, &natSnap); p != n {
			t.Fatalf("snapshot posture score public=%d NAT=%d", p, n)
		}
		if publicResult.PostureScore != natResult.PostureScore {
			t.Fatalf("analysis posture score public=%d NAT=%d", publicResult.PostureScore, natResult.PostureScore)
		}
		if publicResult.FindingCounts != natResult.FindingCounts {
			t.Fatalf("finding counts public=%+v NAT=%+v", publicResult.FindingCounts, natResult.FindingCounts)
		}
	})
}
