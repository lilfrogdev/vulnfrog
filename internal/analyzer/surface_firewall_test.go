package analyzer

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func fwTestPorts() []models.ListeningSocket {
	return []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "app", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9090, Process: "prometheus", Public: true},
	}
}

func fwTestAnalyze(t *testing.T, posture models.FirewallPosture, ports []models.ListeningSocket) AnalysisResult {
	t.Helper()
	snap := models.Snapshot{
		ID:          "snap_fw",
		WorkspaceID: "ws_1",
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "web1"},
			Ports:    ports,
			Firewall: posture,
		},
	}
	return New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
}

func fwTestStatuses(t *testing.T, entries []models.AttackSurfaceEntry) map[int]string {
	t.Helper()
	statuses := map[int]string{}
	for _, entry := range entries {
		statuses[entry.Port] = entry.FirewallStatus
	}
	return statuses
}

func TestFirewallIndexConcurrentStatusAndReachability(t *testing.T) {
	posture := collectors.ParseIPTablesSave(`-P INPUT DROP
-P OUTPUT ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
`)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	collected := now.Add(-time.Minute)
	reports := map[string]models.CollectorReport{}
	for _, name := range []string{"loaded_libraries", "packages", "ports", "firewall"} {
		reports[name] = models.CollectorReport{
			Status: models.CollectorStatusComplete, Authoritative: true,
			CoverageVersion: models.CurrentCoverageVersion, CollectedAt: collected,
		}
	}
	sockets := []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 100, Process: "sshd", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 100, Process: "nginx", Public: true},
		{Protocol: "tcp", BindAddress: "::", Port: 8080, PID: 100, Process: "nginx", Public: true},
	}
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "web1"},
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64"}},
		LoadedLibraries: []models.LoadedLibrary{{
			PID: 100, ProcessStart: 1, SONAME: "libssl.so.3", PackageName: "openssl",
			Version: "3.0.13", Architecture: "amd64", Provenance: "dpkg_owner", Device: "8:1",
		}},
		Ports:            sockets,
		Firewall:         posture,
		CollectorReports: reports,
	}
	snap := &models.Snapshot{ID: "snap_concurrent_fw", CreatedAt: now, CollectedAt: collected, Facts: facts}
	fwIdx := newFirewallIndex(posture)
	idx := newReachabilityIndexWithFirewall(facts, fwIdx)
	want := map[int]string{
		22:   FirewallStatusExposed,
		443:  FirewallStatusExposed,
		80:   FirewallStatusBlocked,
		8080: FirewallStatusBlocked,
	}
	const workers = 8
	const iterations = 40
	errs := make(chan string, workers*2)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				for _, socket := range sockets {
					if got := fwIdx.status(socket); got != want[socket.Port] {
						errs <- fmt.Sprintf("fwIdx port %d status = %q, want %q", socket.Port, got, want[socket.Port])
						return
					}
					if got := idx.fwIdx.status(socket); got != want[socket.Port] {
						errs <- fmt.Sprintf("reachability fwIdx port %d status = %q, want %q", socket.Port, got, want[socket.Port])
						return
					}
				}
				decision := EvaluateReachability(ReachabilityRequest{
					Snapshot: snap, Index: idx, PackageName: "openssl", PackageVersion: "3.0.13",
					Architecture: "amd64", Now: now.Add(time.Minute),
				})
				if decision.State != models.Reachable || decision.HighestStage != models.ReachabilityStageExposed {
					errs <- fmt.Sprintf("reachability decision = state %q stage %q", decision.State, decision.HighestStage)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}

func TestOracleIPTablesCatchAllBlocksExposure(t *testing.T) {
	posture := collectors.ParseIPTablesSave(`*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
COMMIT
`)
	result := fwTestAnalyze(t, posture, fwTestPorts())
	statuses := fwTestStatuses(t, result.AttackSurface)
	want := map[int]string{
		22:   FirewallStatusExposed,
		5432: FirewallStatusBlocked,
		8080: FirewallStatusBlocked,
		9090: FirewallStatusBlocked,
	}
	for port, status := range want {
		if statuses[port] != status {
			t.Errorf("port %d status = %q, want %q", port, statuses[port], status)
		}
	}
	assertNoRule(t, result.Findings, RuleFirewallDefaultAllow)
	assertNoRule(t, result.Findings, RuleExposureSensitive)
	firewalled := mustRule(t, result.Findings, RuleExposureFirewalled)
	if firewalled.Port != 5432 {
		t.Fatalf("firewalled port = %d, want 5432", firewalled.Port)
	}
	assertSeverity(t, firewalled, models.SeverityLow)
}

func TestOracleNftCatchAllBlocksExposure(t *testing.T) {
	cases := []struct {
		name    string
		ruleset string
	}{
		{
			name: "reject icmpx",
			ruleset: `table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		ct state established,related accept
		iif "lo" accept
		meta l4proto icmp accept
		tcp dport 22 accept
		counter packets 0 bytes 0 reject with icmpx type host-prohibited
	}
}`,
		},
		{
			name: "drop",
			ruleset: `table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		ct state established,related accept
		iifname "lo" accept
		meta l4proto ipv6-icmp accept
		tcp dport 22 counter packets 5 bytes 300 accept
		counter packets 0 bytes 0 drop
	}
}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			posture := collectors.ParseNftRuleset(tc.ruleset)
			result := fwTestAnalyze(t, posture, fwTestPorts())
			statuses := fwTestStatuses(t, result.AttackSurface)
			if statuses[22] != FirewallStatusExposed {
				t.Errorf("port 22 status = %q, want exposed", statuses[22])
			}
			for _, port := range []int{5432, 8080, 9090} {
				if statuses[port] != FirewallStatusBlocked {
					t.Errorf("port %d status = %q, want blocked", port, statuses[port])
				}
			}
			assertNoRule(t, result.Findings, RuleFirewallDefaultAllow)
			assertNoRule(t, result.Findings, RuleExposureSensitive)
			firewalled := mustRule(t, result.Findings, RuleExposureFirewalled)
			if firewalled.Port != 5432 {
				t.Fatalf("firewalled port = %d, want 5432", firewalled.Port)
			}
			assertSeverity(t, firewalled, models.SeverityLow)
		})
	}
}

func TestOrderedFirewallPrecedence(t *testing.T) {
	t.Run("scoped allow before catch-all reject is restricted", func(t *testing.T) {
		posture := collectors.ParseIPTablesSave(`-P INPUT ACCEPT
-P OUTPUT ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
`)
		result := fwTestAnalyze(t, posture, fwTestPorts())
		statuses := fwTestStatuses(t, result.AttackSurface)
		if statuses[5432] != FirewallStatusRestricted {
			t.Fatalf("port 5432 status = %q, want restricted", statuses[5432])
		}
		if statuses[22] != FirewallStatusBlocked {
			t.Fatalf("port 22 status = %q, want blocked", statuses[22])
		}
		assertNoRule(t, result.Findings, RuleFirewallDefaultAllow)
		firewalled := mustRule(t, result.Findings, RuleExposureFirewalled)
		assertSeverity(t, firewalled, models.SeverityMedium)
	})

	t.Run("deny before allow is blocked", func(t *testing.T) {
		posture := collectors.ParseNftRuleset(`table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 5432 drop
		tcp dport 5432 accept
	}
}`)
		result := fwTestAnalyze(t, posture, fwTestPorts())
		statuses := fwTestStatuses(t, result.AttackSurface)
		if statuses[5432] != FirewallStatusBlocked {
			t.Fatalf("port 5432 status = %q, want blocked", statuses[5432])
		}
	})

	t.Run("scoped drops with default allow still report default allow", func(t *testing.T) {
		cases := []struct {
			name      string
			rule      string
			wantTCP   string
			wantOther string
		}{
			{name: "subnet drop", rule: "-A INPUT -s 10.0.0.0/8 -j DROP", wantTCP: FirewallStatusExposed, wantOther: FirewallStatusExposed},
			{name: "interface drop", rule: "-A INPUT -i eth1 -j DROP", wantTCP: FirewallStatusExposed, wantOther: FirewallStatusExposed},
			{name: "protocol drop", rule: "-A INPUT -p tcp -j DROP", wantTCP: FirewallStatusBlocked, wantOther: FirewallStatusExposed},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				posture := collectors.ParseIPTablesSave("-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n" + tc.rule + "\n")
				ports := []models.ListeningSocket{
					{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
					{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "app", Public: true},
					{Protocol: "udp", BindAddress: "0.0.0.0", Port: 53, Process: "dns", Public: true},
				}
				result := fwTestAnalyze(t, posture, ports)
				statuses := fwTestStatuses(t, result.AttackSurface)
				if statuses[22] != tc.wantTCP {
					t.Errorf("port 22 status = %q, want %q", statuses[22], tc.wantTCP)
				}
				if statuses[8080] != tc.wantTCP {
					t.Errorf("port 8080 status = %q, want %q", statuses[8080], tc.wantTCP)
				}
				if statuses[53] != tc.wantOther {
					t.Errorf("port 53 status = %q, want %q", statuses[53], tc.wantOther)
				}
				mustRule(t, result.Findings, RuleFirewallDefaultAllow)
			})
		}
	})

	t.Run("catch-all allow before catch-all reject stays exposed", func(t *testing.T) {
		posture := collectors.ParseIPTablesSave(`-P INPUT ACCEPT
-P OUTPUT ACCEPT
-A INPUT -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
`)
		result := fwTestAnalyze(t, posture, fwTestPorts())
		statuses := fwTestStatuses(t, result.AttackSurface)
		for _, port := range []int{22, 5432, 8080, 9090} {
			if statuses[port] != FirewallStatusExposed {
				t.Errorf("port %d status = %q, want exposed", port, statuses[port])
			}
		}
		mustRule(t, result.Findings, RuleFirewallDefaultAllow)
	})
}

func TestUFWFamilyAwareFirewallEvaluation(t *testing.T) {
	posture := collectors.ParseUFWStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
Anywhere                   DENY IN     Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
`)
	idx := newFirewallIndex(posture)
	cases := []struct {
		name   string
		socket models.ListeningSocket
		want   string
	}{
		{name: "ipv4 port 22 blocked by v4 deny", socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Public: true}, want: FirewallStatusBlocked},
		{name: "dual stack port 22 exposed by v6 allow", socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "::", Port: 22, Public: true}, want: FirewallStatusExposed},
		{name: "ipv6 port 22 exposed by v6 allow", socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "2001:db8::1", Port: 22, Public: true}, want: FirewallStatusExposed},
		{name: "dual stack other port blocked", socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "::", Port: 5432, Public: true}, want: FirewallStatusBlocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := idx.status(tc.socket); got != tc.want {
				t.Errorf("status = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDefaultDenyCatchAllAllowTriggersDefaultAllow(t *testing.T) {
	posture := collectors.ParseIPTablesSave(`-P INPUT DROP
-P OUTPUT ACCEPT
-A INPUT -j ACCEPT
`)
	idx := newFirewallIndex(posture)
	if !idx.effectiveDefaultAllow() {
		t.Fatalf("effectiveDefaultAllow = false, want true")
	}
	result := fwTestAnalyze(t, posture, fwTestPorts())
	mustRule(t, result.Findings, RuleFirewallDefaultAllow)

	reversed := collectors.ParseIPTablesSave(`-P INPUT ACCEPT
-P OUTPUT ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
`)
	if newFirewallIndex(reversed).effectiveDefaultAllow() {
		t.Fatalf("effectiveDefaultAllow = true for catch-all reject, want false")
	}
	reversedResult := fwTestAnalyze(t, reversed, fwTestPorts())
	assertNoRule(t, reversedResult.Findings, RuleFirewallDefaultAllow)
}

func TestNftTableFamilyScopedEvaluation(t *testing.T) {
	posture := collectors.ParseNftRuleset(`table ip filter {
	chain input {
		type filter hook input priority 0; policy accept;
		drop
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority 0; policy accept;
		tcp dport 22 accept
	}
}
`)
	idx := newFirewallIndex(posture)
	cases := []struct {
		name   string
		socket models.ListeningSocket
		want   string
	}{
		{name: "ipv4 port 22 blocked by table ip drop", socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Public: true}, want: FirewallStatusBlocked},
		{name: "ipv6 port 22 exposed by table ip6 allow", socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "2001:db8::1", Port: 22, Public: true}, want: FirewallStatusExposed},
		{name: "dual-stack port 22 exposed via ipv6", socket: models.ListeningSocket{Protocol: "tcp", BindAddress: "::", Port: 22, Public: true}, want: FirewallStatusExposed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := idx.status(tc.socket); got != tc.want {
				t.Errorf("status = %q, want %q", got, tc.want)
			}
		})
	}
	if !idx.effectiveDefaultAllow() {
		t.Fatalf("effectiveDefaultAllow = false, want true because table ip6 defaults to accept")
	}

	ipv4OnlyDrop := collectors.ParseNftRuleset(`table ip filter {
	chain input {
		type filter hook input priority 0; policy accept;
		drop
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority 0; policy accept;
	}
}
`)
	v4Idx := newFirewallIndex(ipv4OnlyDrop)
	if got := v4Idx.status(models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Public: true}); got != FirewallStatusBlocked {
		t.Errorf("ipv4 port 5432 = %q, want blocked", got)
	}
	if got := v4Idx.status(models.ListeningSocket{Protocol: "tcp", BindAddress: "::", Port: 5432, Public: true}); got != FirewallStatusExposed {
		t.Errorf("dual-stack port 5432 = %q, want exposed via open ip6", got)
	}
	if !v4Idx.effectiveDefaultAllow() {
		t.Fatalf("effectiveDefaultAllow = false for ipv4-only drop + open ipv6, want true")
	}
}

func TestSSHExposureNotSocketOrderDependent(t *testing.T) {
	posture := collectors.ParseUFWStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
Anywhere                   DENY IN     Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
`)
	blockedV4 := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}
	exposedV6 := models.ListeningSocket{Protocol: "tcp", BindAddress: "2001:db8::1", Port: 22, Process: "sshd", Public: true}
	cases := []struct {
		name  string
		ports []models.ListeningSocket
	}{
		{name: "blocked first", ports: []models.ListeningSocket{blockedV4, exposedV6}},
		{name: "exposed first", ports: []models.ListeningSocket{exposedV6, blockedV4}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := models.Snapshot{
				ID:          "snap_ssh_order",
				WorkspaceID: "ws_1",
				Facts: models.SnapshotFacts{
					Host:     models.HostMetadata{Hostname: "web1"},
					Ports:    tc.ports,
					Firewall: posture,
					SSH: models.SSHConfig{
						Present:                true,
						Port:                   22,
						PermitRootLogin:        "yes",
						PasswordAuthentication: "yes",
					},
				},
			}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			mustRule(t, result.Findings, RuleToxicPublicSSH)
			assertSeverity(t, mustRule(t, result.Findings, RuleSSHRootLogin), models.SeverityCritical)
			assertSeverity(t, mustRule(t, result.Findings, RuleSSHPasswordAuth), models.SeverityHigh)
		})
	}
}

func TestLegacyBridgeAllowDistinguishesWANFromDockerBridge(t *testing.T) {
	posture := models.FirewallPosture{
		Backend:        "ufw",
		Active:         true,
		DefaultInbound: "deny",
		Rules: []models.FirewallRule{
			{Action: "ALLOW", Direction: "in", Protocol: "tcp", Port: "5432", From: "on br-wan"},
			{Action: "ALLOW", Direction: "in", Protocol: "tcp", Port: "8080", From: "on br-0123456789ab"},
		},
	}
	idx := newFirewallIndex(posture)
	wan := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Public: true}
	if got := idx.status(wan); got != FirewallStatusExposed {
		t.Errorf("br-wan allow status = %q, want %q", got, FirewallStatusExposed)
	}
	dockerBridge := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Public: true}
	if got := idx.status(dockerBridge); got != FirewallStatusRestricted {
		t.Errorf("br-0123456789ab allow status = %q, want %q", got, FirewallStatusRestricted)
	}
}

func assertNotRelabeledTailscaled(t *testing.T, entries []models.AttackSurfaceEntry, port int) {
	t.Helper()
	for _, entry := range entries {
		if entry.Port == port && entry.Process == "tailscaled" {
			t.Fatalf("ownerless udp/%d relabeled as tailscaled: %+v", port, entry)
		}
	}
}

func TestTailscaleMixedSocketOwners(t *testing.T) {
	tailscaledSocket := models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true}
	ncSocket := models.ListeningSocket{Protocol: "udp", BindAddress: "::", Port: 41641, Process: "nc", Public: true}
	cases := []struct {
		name  string
		ports []models.ListeningSocket
	}{
		{name: "tailscaled first", ports: []models.ListeningSocket{tailscaledSocket, ncSocket}},
		{name: "nc first", ports: []models.ListeningSocket{ncSocket, tailscaledSocket}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := models.SnapshotFacts{
				Host:      models.HostMetadata{Hostname: "vps", IPs: []string{"203.0.113.10", "100.64.0.5"}},
				Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
				Ports:     tc.ports,
			}
			snap := models.Snapshot{ID: "snap_ts_mixed", WorkspaceID: "ws_1", Facts: facts}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			findings := ruleFindings(result.Findings, RuleExposurePublicPort)
			if len(findings) != 1 {
				t.Fatalf("expected one public port finding, got %v", ruleIDs(result.Findings))
			}
			assertSeverity(t, findings[0], models.SeverityMedium)
			if findings[0].Port != 41641 || findings[0].Service != "nc" {
				t.Fatalf("finding = %+v, want nc on udp/41641", findings[0])
			}
		})
	}

	emptySocket := models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true}
	emptyV6Socket := models.ListeningSocket{Protocol: "udp", BindAddress: "::", Port: 41641, Public: true}
	facts := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "vps", IPs: []string{"203.0.113.10", "100.64.0.5"}},
		Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
		Ports:     []models.ListeningSocket{emptySocket, emptyV6Socket},
	}
	snap := models.Snapshot{ID: "snap_ts_empty", WorkspaceID: "ws_1", Facts: facts}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	findings := ruleFindings(result.Findings, RuleExposurePublicPort)
	if len(findings) != 1 {
		t.Fatalf("expected one public port finding for ownerless udp/41641, got %v", ruleIDs(result.Findings))
	}
	assertSeverity(t, findings[0], models.SeverityMedium)
	assertNotRelabeledTailscaled(t, result.AttackSurface, 41641)
}

func TestTailscaleUDP41641Exposure(t *testing.T) {
	tailscaleHostFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "vps", IPs: []string{"203.0.113.10", "100.64.0.5"}},
			Processes: []models.ProcessInfo{
				{Comm: "tailscaled"},
			},
			Services: []models.ServiceInfo{
				{Unit: "tailscaled.service", Process: "tailscaled"},
			},
		}
	}
	cases := []struct {
		name        string
		facts       models.SnapshotFacts
		socket      models.ListeningSocket
		wantFinding bool
	}{
		{
			name:   "tailscaled owned udp 41641 is mesh traffic",
			facts:  models.SnapshotFacts{Host: models.HostMetadata{Hostname: "vps"}},
			socket: models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true},
		},
		{
			name:        "empty process with tailscaled process on host still exposes",
			facts:       tailscaleHostFacts(),
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name: "empty process with tailscaled service unit only still exposes",
			facts: models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: "vps"},
				Services: []models.ServiceInfo{{Unit: "tailscaled.service"}},
			},
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "::", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name: "empty process with tailscale cgnat ip alone does not suppress",
			facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "vps", IPs: []string{"100.100.1.20"}},
			},
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name: "empty process with tailscale ipv6 prefix still exposes",
			facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "vps", IPs: []string{"fd7a:115c:a1e0::42"}},
			},
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "::", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name: "empty process with tailscale0 firewall rule alone does not suppress",
			facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "vps"},
				Firewall: models.FirewallPosture{
					Backend:        "ufw",
					Active:         true,
					DefaultInbound: "allow",
					Rules: []models.FirewallRule{
						{Action: "allow", Direction: "in", Protocol: "udp", Port: "41641", From: "tailscale0"},
					},
				},
			},
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name: "empty process with cgnat ip and tailscale0 firewall rule still exposes",
			facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "vps", IPs: []string{"100.64.0.5"}},
				Firewall: models.FirewallPosture{
					Backend:        "ufw",
					Active:         true,
					DefaultInbound: "allow",
					Rules: []models.FirewallRule{
						{Action: "allow", Direction: "in", Protocol: "udp", Port: "41641", From: "tailscale0"},
					},
				},
			},
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name: "cgnat ip with near-miss interface token does not suppress",
			facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "vps", IPs: []string{"100.64.0.5"}},
				Firewall: models.FirewallPosture{
					Backend:        "ufw",
					Active:         true,
					DefaultInbound: "allow",
					Rules: []models.FirewallRule{
						{Action: "allow", Direction: "in", Protocol: "udp", Port: "41641", From: "nottailscale0"},
						{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", Raw: "allow in on eth0 # tailscale0"},
					},
				},
			},
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name:        "container-owned udp 41641 still exposes",
			facts:       tailscaleHostFacts(),
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", ContainerName: "ts", Public: true},
			wantFinding: true,
		},
		{
			name:        "empty process with non-zero pid still exposes",
			facts:       tailscaleHostFacts(),
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, PID: 4242, Public: true},
			wantFinding: true,
		},
		{
			name:        "tailscaled on non-41641 udp port still exposes",
			facts:       tailscaleHostFacts(),
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 5555, Process: "tailscaled", Public: true},
			wantFinding: true,
		},
		{
			name:        "empty process without tailscale still exposes",
			facts:       models.SnapshotFacts{Host: models.HostMetadata{Hostname: "vps", IPs: []string{"203.0.113.10"}}},
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
			wantFinding: true,
		},
		{
			name:        "other process on tailscale host still exposes",
			facts:       tailscaleHostFacts(),
			socket:      models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "nc", Public: true},
			wantFinding: true,
		},
		{
			name:        "tcp 41641 still exposes",
			facts:       tailscaleHostFacts(),
			socket:      models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true},
			wantFinding: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := tc.facts
			facts.Ports = []models.ListeningSocket{tc.socket}
			snap := models.Snapshot{ID: "snap_ts", WorkspaceID: "ws_1", Facts: facts}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			findings := ruleFindings(result.Findings, RuleExposurePublicPort)
			if tc.wantFinding {
				if len(findings) != 1 {
					t.Fatalf("expected one public port finding, got %v", ruleIDs(result.Findings))
				}
				assertSeverity(t, findings[0], models.SeverityMedium)
				if findings[0].Port != tc.socket.Port {
					t.Fatalf("finding port = %d, want %d", findings[0].Port, tc.socket.Port)
				}
				if tc.socket.Process == "" {
					assertNotRelabeledTailscaled(t, result.AttackSurface, tc.socket.Port)
				}
			} else if len(findings) != 0 {
				t.Fatalf("unexpected public port finding: %v", ruleIDs(result.Findings))
			}
		})
	}
}

func TestTailscaleDockerPublishedUDP41641Exposes(t *testing.T) {
	facts := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "vps", IPs: []string{"203.0.113.10", "100.64.0.5"}},
		Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
		Ports: []models.ListeningSocket{
			{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
		},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{
					ID:         "abc123",
					Name:       "ts-relay",
					Image:      "tailscale/tailscale",
					State:      "running",
					Privileged: true,
					Ports: []models.DockerPortBinding{
						{HostIP: "0.0.0.0", HostPort: 41641, ContainerPort: 41641, Protocol: "udp"},
					},
				},
			},
		},
	}
	snap := models.Snapshot{ID: "snap_ts_docker", WorkspaceID: "ws_1", Facts: facts}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	toxic := ruleFindings(result.Findings, RuleToxicPublicDocker)
	if len(toxic) != 1 {
		t.Fatalf("expected toxic public docker finding, got %v", ruleIDs(result.Findings))
	}
	assertSeverity(t, toxic[0], models.SeverityCritical)
	public := ruleFindings(result.Findings, RuleExposurePublicPort)
	if len(public) != 1 {
		t.Fatalf("expected public port finding for docker-published udp/41641, got %v", ruleIDs(result.Findings))
	}
	assertSeverity(t, public[0], models.SeverityMedium)
	for _, entry := range result.AttackSurface {
		if entry.Port == 41641 && entry.Process == "tailscaled" {
			t.Fatalf("docker-published udp/41641 relabeled as tailscaled: %+v", entry)
		}
	}
}

func TestAttackSurfaceExcludesResolvedFindingIDs(t *testing.T) {
	snap := models.Snapshot{
		ID:          "snap_surface_resolved",
		WorkspaceID: "ws_1",
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "web1"},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "allow"},
		},
	}
	findings := []models.Finding{
		{
			ID: "fnd_open_ssh", Category: models.CategoryExposure, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Port: 22, Service: "ssh", Evidence: map[string]any{"protocol": "tcp", "process": "sshd"},
		},
		{
			ID: "fnd_resolved_ssh", Category: models.CategoryExposure, Severity: models.SeverityHigh,
			Status: models.FindingStatusResolved, Port: 22, Service: "ssh", Evidence: map[string]any{"protocol": "tcp", "process": "sshd"},
		},
	}
	entries := ComputeAttackSurface(baseHost(), snap, findings)
	var sshEntry *models.AttackSurfaceEntry
	for i := range entries {
		if entries[i].Port == 22 {
			sshEntry = &entries[i]
			break
		}
	}
	if sshEntry == nil {
		t.Fatal("missing port 22 attack surface entry")
	}
	hasOpen, hasResolved := false, false
	for _, id := range sshEntry.FindingIDs {
		switch id {
		case "fnd_open_ssh":
			hasOpen = true
		case "fnd_resolved_ssh":
			hasResolved = true
		}
	}
	if !hasOpen {
		t.Fatalf("port 22 FindingIDs = %v, want open finding included", sshEntry.FindingIDs)
	}
	if hasResolved {
		t.Fatalf("port 22 FindingIDs = %v, must exclude resolved findings", sshEntry.FindingIDs)
	}
	if sshEntry.FindingCount != 1 {
		t.Fatalf("port 22 FindingCount = %d, want 1", sshEntry.FindingCount)
	}
}

func TestIsSSHPubliclyExposed(t *testing.T) {
	openFirewall := models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "allow"}
	closedFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Ports:    nil,
			Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny"},
			SSH:      models.SSHConfig{Present: false},
		}
	}
	cases := []struct {
		name          string
		facts         models.SnapshotFacts
		wantExposed   bool
		wantAuthority bool
	}{
		{
			name: "public port 22 on open host",
			facts: models.SnapshotFacts{
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
				Firewall: openFirewall,
				SSH:      models.SSHConfig{Present: true, Port: 22},
			},
			wantExposed:   true,
			wantAuthority: true,
		},
		{
			name: "custom ssh port 2222 exposed",
			facts: models.SnapshotFacts{
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 2222, Process: "sshd", Public: true}},
				Firewall: openFirewall,
				SSH:      models.SSHConfig{Present: true, Port: 2222},
			},
			wantExposed:   true,
			wantAuthority: true,
		},
		{
			name: "ufw deny blocks port 22",
			facts: models.SnapshotFacts{
				Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
				Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{
					{Action: "deny", Direction: "in", Protocol: "tcp", Port: "22", From: "anywhere"},
				}},
				SSH: models.SSHConfig{Present: true, Port: 22},
			},
			wantExposed:   false,
			wantAuthority: true,
		},
		{
			name: "tailscale-only allow restricts port 22",
			facts: models.SnapshotFacts{
				Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true}},
				Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{
					{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "tailscale0"},
				}},
				SSH: models.SSHConfig{Present: true, Port: 22},
			},
			wantExposed:   false,
			wantAuthority: true,
		},
		{
			name: "loopback-only listener is not exposed",
			facts: models.SnapshotFacts{
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 22, Process: "sshd", Public: false}},
				Firewall: openFirewall,
				SSH:      models.SSHConfig{Present: true, Port: 22},
			},
			wantExposed:   false,
			wantAuthority: true,
		},
		{
			name:          "sshd stopped",
			facts:         closedFacts(),
			wantExposed:   false,
			wantAuthority: true,
		},
		{
			name: "non-authoritative ports",
			facts: func() models.SnapshotFacts {
				f := closedFacts()
				f.CollectorReports = map[string]models.CollectorReport{"ports": {Status: models.CollectorStatusPartial}}
				return f
			}(),
			wantExposed:   false,
			wantAuthority: false,
		},
		{
			name: "non-authoritative firewall",
			facts: func() models.SnapshotFacts {
				f := closedFacts()
				f.CollectorReports = map[string]models.CollectorReport{"firewall": {Status: models.CollectorStatusUnavailable}}
				return f
			}(),
			wantExposed:   false,
			wantAuthority: false,
		},
		{
			name: "non-authoritative ssh",
			facts: func() models.SnapshotFacts {
				f := closedFacts()
				f.CollectorReports = map[string]models.CollectorReport{"ssh": {Status: models.CollectorStatusPartial}}
				return f
			}(),
			wantExposed:   false,
			wantAuthority: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exposed, authoritative := IsSSHPubliclyExposed(tc.facts)
			if exposed != tc.wantExposed || authoritative != tc.wantAuthority {
				t.Fatalf("IsSSHPubliclyExposed = (%t, %t), want (%t, %t)", exposed, authoritative, tc.wantExposed, tc.wantAuthority)
			}
		})
	}
}

func TestTailscaleOwnerlessUDP41641NeverSuppressed(t *testing.T) {
	cases := []struct {
		name  string
		facts models.SnapshotFacts
	}{
		{
			name: "inactive tailscaled service",
			facts: models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: "vps"},
				Services: []models.ServiceInfo{{Unit: "tailscaled.service", Process: "tailscaled", ActiveState: "inactive"}},
			},
		},
		{
			name: "cli process tailscale",
			facts: models.SnapshotFacts{
				Host:      models.HostMetadata{Hostname: "vps"},
				Processes: []models.ProcessInfo{{Comm: "tailscale"}},
			},
		},
		{
			name: "non-authoritative processes collector",
			facts: models.SnapshotFacts{
				Host:             models.HostMetadata{Hostname: "vps"},
				Processes:        []models.ProcessInfo{{Comm: "tailscaled"}},
				CollectorReports: map[string]models.CollectorReport{"processes": {Status: models.CollectorStatusUnavailable}},
			},
		},
		{
			name: "non-authoritative services collector",
			facts: models.SnapshotFacts{
				Host:             models.HostMetadata{Hostname: "vps"},
				Services:         []models.ServiceInfo{{Unit: "tailscaled.service", Process: "tailscaled", ActiveState: "active"}},
				CollectorReports: map[string]models.CollectorReport{"services": {Status: models.CollectorStatusUnavailable}},
			},
		},
		{
			name: "iptables comment containing tailscale0",
			facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "vps", IPs: []string{"100.64.0.5"}},
				Firewall: models.FirewallPosture{
					Backend:        "iptables",
					Active:         true,
					DefaultInbound: "allow",
					Rules: []models.FirewallRule{
						{Action: "accept", Direction: "in", Protocol: "udp", Port: "41641", Raw: `-A INPUT -p udp --dport 41641 -m comment --comment "tailscale0" -j ACCEPT`},
					},
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := tc.facts
			facts.Ports = []models.ListeningSocket{
				{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
			}
			snap := models.Snapshot{ID: "snap_ts_detail", WorkspaceID: "ws_1", Facts: facts}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			findings := ruleFindings(result.Findings, RuleExposurePublicPort)
			if len(findings) != 1 {
				t.Fatalf("expected public port finding, got %v", ruleIDs(result.Findings))
			}
			assertSeverity(t, findings[0], models.SeverityMedium)
			assertNotRelabeledTailscaled(t, result.AttackSurface, 41641)
		})
	}
}

func TestFirewallInterfaceScopedAllowsExpose(t *testing.T) {
	cases := []struct {
		name    string
		posture models.FirewallPosture
	}{
		{
			name: "nftables eth0 allows",
			posture: collectors.ParseNftRuleset(`table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "eth0" tcp dport 5432 accept
		iifname "eth0" tcp dport 8080 accept
	}
}`),
		},
		{
			name: "iptables eth0 allows",
			posture: collectors.ParseIPTablesSave(`-P INPUT DROP
-P OUTPUT ACCEPT
-A INPUT -i eth0 -p tcp --dport 5432 -j ACCEPT
-A INPUT -i eth0 -p tcp --dport 8080 -j ACCEPT
`),
		},
		{
			name: "legacy on eth0 allow",
			posture: models.FirewallPosture{
				Backend:        "ufw",
				Active:         true,
				DefaultInbound: "deny",
				Rules: []models.FirewallRule{
					{Action: "ACCEPT", Direction: "in", Protocol: "tcp", Port: "5432", From: "on eth0"},
					{Action: "ACCEPT", Direction: "in", Protocol: "tcp", Port: "8080", From: "on eth0"},
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := fwTestAnalyze(t, tc.posture, fwTestPorts())
			statuses := fwTestStatuses(t, result.AttackSurface)
			if statuses[5432] != FirewallStatusExposed {
				t.Errorf("port 5432 status = %q, want exposed", statuses[5432])
			}
			if statuses[8080] != FirewallStatusExposed {
				t.Errorf("port 8080 status = %q, want exposed", statuses[8080])
			}
			sensitive := ruleFindings(result.Findings, RuleExposureSensitive)
			if len(sensitive) != 1 || sensitive[0].Port != 5432 {
				t.Fatalf("sensitive findings = %+v, want one on port 5432", sensitive)
			}
			assertSeverity(t, sensitive[0], models.SeverityCritical)
			public := ruleFindings(result.Findings, RuleExposurePublicPort)
			found8080 := false
			for _, finding := range public {
				if finding.Port == 8080 {
					found8080 = true
				}
			}
			if !found8080 {
				t.Fatalf("expected public port finding on 8080, got %v", ruleIDs(result.Findings))
			}
		})
	}
}

func TestFirewallInterfaceDropIsNotGlobalCatchAll(t *testing.T) {
	posture := collectors.ParseIPTablesSave(`-P INPUT DROP
-P OUTPUT ACCEPT
-A INPUT -i eth1 -j DROP
-A INPUT -p tcp --dport 8080 -j ACCEPT
`)
	result := fwTestAnalyze(t, posture, fwTestPorts())
	statuses := fwTestStatuses(t, result.AttackSurface)
	if statuses[8080] != FirewallStatusExposed {
		t.Fatalf("port 8080 status = %q, want exposed", statuses[8080])
	}
	if statuses[5432] != FirewallStatusBlocked {
		t.Fatalf("port 5432 status = %q, want blocked", statuses[5432])
	}
}

func TestDualStackSocketGroupingOrderedByFirewallExposure(t *testing.T) {
	posture := collectors.ParseNftRuleset(`table ip filter {
	chain input {
		type filter hook input priority 0; policy drop;
		tcp dport 5432 drop
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority 0; policy accept;
		tcp dport 5432 accept
	}
}
`)
	v4 := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true}
	v6 := models.ListeningSocket{Protocol: "tcp", BindAddress: "2001:db8::1", Port: 5432, Process: "postgres", Public: true}
	cases := []struct {
		name  string
		ports []models.ListeningSocket
	}{
		{name: "v4 blocked first", ports: []models.ListeningSocket{v4, v6}},
		{name: "v6 exposed first", ports: []models.ListeningSocket{v6, v4}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := fwTestAnalyze(t, posture, tc.ports)
			sensitive := ruleFindings(result.Findings, RuleExposureSensitive)
			if len(sensitive) != 1 || sensitive[0].Port != 5432 {
				t.Fatalf("sensitive findings = %+v, want one critical on 5432", sensitive)
			}
			assertSeverity(t, sensitive[0], models.SeverityCritical)
		})
	}
}

func TestTailscaleDockerPublishedSocketLinksAttackSurfaceFinding(t *testing.T) {
	facts := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "vps", IPs: []string{"203.0.113.10", "100.64.0.5"}},
		Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
		Ports: []models.ListeningSocket{
			{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true},
		},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{
					ID:    "abc123",
					Name:  "ts-relay",
					Image: "tailscale/tailscale",
					State: "running",
					Ports: []models.DockerPortBinding{
						{HostIP: "0.0.0.0", HostPort: 41641, ContainerPort: 41641, Protocol: "udp"},
					},
				},
			},
		},
	}
	snap := models.Snapshot{ID: "snap_ts_docker_link", WorkspaceID: "ws_1", Facts: facts}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	public := ruleFindings(result.Findings, RuleExposurePublicPort)
	if len(public) != 1 {
		t.Fatalf("expected one public port finding, got %v", ruleIDs(result.Findings))
	}
	assertSeverity(t, public[0], models.SeverityMedium)
	for _, entry := range result.AttackSurface {
		if entry.Port != 41641 {
			continue
		}
		if entry.FindingCount < 1 || len(entry.FindingIDs) < 1 {
			t.Fatalf("attack surface entry did not link public finding: %+v", entry)
		}
		found := false
		for _, id := range entry.FindingIDs {
			if id == public[0].ID {
				found = true
			}
		}
		if !found {
			t.Fatalf("attack surface FindingIDs = %v, want %s", entry.FindingIDs, public[0].ID)
		}
		return
	}
	t.Fatalf("missing attack surface entry for udp/41641")
}

func TestLegacyEmptyInterfaceQualifier(t *testing.T) {
	allowPosture := models.FirewallPosture{
		Backend:        "ufw",
		Active:         true,
		DefaultInbound: "deny",
		Rules: []models.FirewallRule{
			{Action: "ALLOW", Direction: "in", Protocol: "tcp", Port: "5432", From: "on "},
		},
	}
	result := fwTestAnalyze(t, allowPosture, fwTestPorts())
	statuses := fwTestStatuses(t, result.AttackSurface)
	if statuses[5432] != FirewallStatusExposed {
		t.Fatalf("port 5432 status = %q, want exposed for allow from empty interface qualifier", statuses[5432])
	}

	denyPosture := models.FirewallPosture{
		Backend:        "ufw",
		Active:         true,
		DefaultInbound: "allow",
		Rules: []models.FirewallRule{
			{Action: "DENY", Direction: "in", From: "on "},
		},
	}
	if ruleFromOpenAll("on ", false) {
		t.Fatalf("deny from empty interface qualifier must not be a global block")
	}
	denyIdx := newFirewallIndex(denyPosture)
	if got := denyIdx.status(models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Public: true}); got != FirewallStatusExposed {
		t.Fatalf("port 5432 status = %q, want exposed because deny from empty interface qualifier is not a global block", got)
	}
}

func TestTailscaleAndUnresolvedUDP41641BothOrdersExpose(t *testing.T) {
	tailscaled := models.ListeningSocket{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true}
	unresolved := models.ListeningSocket{Protocol: "udp", BindAddress: "::", Port: 41641, PID: 0, Public: true}
	cases := []struct {
		name  string
		ports []models.ListeningSocket
	}{
		{name: "tailscaled first", ports: []models.ListeningSocket{tailscaled, unresolved}},
		{name: "unresolved first", ports: []models.ListeningSocket{unresolved, tailscaled}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := models.SnapshotFacts{
				Host:      models.HostMetadata{Hostname: "vps"},
				Processes: []models.ProcessInfo{{Comm: "tailscaled"}},
				Ports:     tc.ports,
			}
			snap := models.Snapshot{ID: "snap_ts_unresolved", WorkspaceID: "ws_1", Facts: facts}
			result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
			public := ruleFindings(result.Findings, RuleExposurePublicPort)
			if len(public) != 1 || public[0].Port != 41641 {
				t.Fatalf("expected one public port finding on udp/41641, got %v", ruleIDs(result.Findings))
			}
			assertSeverity(t, public[0], models.SeverityMedium)
		})
	}
}

func TestFirewallPrivateInterfaceAllowsRestricted(t *testing.T) {
	cases := []struct {
		name    string
		posture models.FirewallPosture
	}{
		{
			name: "nftables tailscale0 allow",
			posture: collectors.ParseNftRuleset(`table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "tailscale0" tcp dport 5432 accept
		iifname "tailscale0" tcp dport 8080 accept
	}
}`),
		},
		{
			name: "iptables wg0 allow",
			posture: collectors.ParseIPTablesSave(`-P INPUT DROP
-P OUTPUT ACCEPT
-A INPUT -i wg0 -p tcp --dport 5432 -j ACCEPT
-A INPUT -i wg0 -p tcp --dport 8080 -j ACCEPT
`),
		},
		{
			name: "legacy on docker0 allow",
			posture: models.FirewallPosture{
				Backend:        "ufw",
				Active:         true,
				DefaultInbound: "deny",
				Rules: []models.FirewallRule{
					{Action: "ACCEPT", Direction: "in", Protocol: "tcp", Port: "5432", From: "on docker0"},
					{Action: "ACCEPT", Direction: "in", Protocol: "tcp", Port: "8080", From: "on docker0"},
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := fwTestAnalyze(t, tc.posture, fwTestPorts())
			statuses := fwTestStatuses(t, result.AttackSurface)
			if statuses[5432] != FirewallStatusRestricted {
				t.Errorf("port 5432 status = %q, want restricted", statuses[5432])
			}
			if statuses[8080] != FirewallStatusRestricted {
				t.Errorf("port 8080 status = %q, want restricted", statuses[8080])
			}
			assertNoRule(t, result.Findings, RuleExposureSensitive)
			assertNoRule(t, result.Findings, RuleExposurePublicPort)
			firewalled := mustRule(t, result.Findings, RuleExposureFirewalled)
			if firewalled.Port != 5432 {
				t.Fatalf("firewalled port = %d, want 5432", firewalled.Port)
			}
			assertSeverity(t, firewalled, models.SeverityMedium)
		})
	}
}

func TestUFWCommentWithV6DoesNotHideIPv4Exposure(t *testing.T) {
	posture := collectors.ParseUFWStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
5432/tcp                   ALLOW IN    Anywhere # also allow (v6)
`)
	idx := newFirewallIndex(posture)
	if got := idx.status(models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Public: true}); got != FirewallStatusExposed {
		t.Fatalf("ipv4 port 5432 status = %q, want exposed", got)
	}
}

func TestSSWildcardBindEvaluatesDualStack(t *testing.T) {
	posture := collectors.ParseNftRuleset(`table ip filter {
	chain input {
		type filter hook input priority 0; policy drop;
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority 0; policy drop;
		tcp dport 5432 accept
	}
}
`)
	idx := newFirewallIndex(posture)
	if got := idx.status(models.ListeningSocket{Protocol: "tcp", BindAddress: "*", Port: 5432, Public: true}); got != FirewallStatusExposed {
		t.Fatalf("wildcard *:5432 status = %q, want exposed via ipv6", got)
	}
}

func TestSSHIgnoresUDP22AndDualStackSurfaceLinksMatchStatus(t *testing.T) {
	posture := collectors.ParseNftRuleset(`table ip filter {
	chain input {
		type filter hook input priority 0; policy drop;
		udp dport 22 accept
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority 0; policy drop;
		tcp dport 5432 accept
	}
}
`)
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "web1"},
		Firewall: posture,
		SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
			{Protocol: "udp", BindAddress: "0.0.0.0", Port: 22, Process: "udp22", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true},
			{Protocol: "tcp", BindAddress: "2001:db8::1", Port: 5432, Process: "postgres", Public: true},
		},
	}
	if exposed, auth := IsSSHPubliclyExposed(facts); exposed || !auth {
		t.Fatalf("IsSSHPubliclyExposed = (%t, %t), want (false, true)", exposed, auth)
	}
	snap := models.Snapshot{ID: "snap_ssh_udp_dual", WorkspaceID: "ws_1", Facts: facts}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	assertNoRule(t, result.Findings, RuleToxicPublicSSH)
	for _, entry := range result.AttackSurface {
		if entry.Port == 5432 && entry.BindAddress == "0.0.0.0" {
			if entry.FirewallStatus != FirewallStatusBlocked {
				t.Fatalf("ipv4 5432 status = %q, want blocked", entry.FirewallStatus)
			}
			if entry.ExposureRisk == models.SeverityCritical || entry.FindingCount != 0 {
				t.Fatalf("blocked ipv4 5432 inherited exposed ipv6 finding: %+v", entry)
			}
		}
		if entry.Port == 5432 && entry.BindAddress == "2001:db8::1" {
			if entry.FirewallStatus != FirewallStatusExposed || entry.ExposureRisk != models.SeverityCritical || entry.FindingCount == 0 {
				t.Fatalf("exposed ipv6 5432 missing critical finding link: %+v", entry)
			}
		}
	}
}

func TestSurfaceLinkageIsolatesBlockedSSHSiblingsAndContainerPorts(t *testing.T) {
	posture := collectors.ParseNftRuleset(`table ip filter {
	chain input {
		type filter hook input priority 0; policy drop;
		udp dport 22 accept
		tcp dport 8080 accept
	}
}
table ip6 filter {
	chain input {
		type filter hook input priority 0; policy drop;
		tcp dport 22 accept
	}
}
`)
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "web1"},
		Firewall: posture,
		SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{{
				ID: "ctr1", Name: "web", Image: "nginx", State: "running", Privileged: true,
				Ports: []models.DockerPortBinding{
					{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
					{HostIP: "0.0.0.0", HostPort: 8443, ContainerPort: 443, Protocol: "tcp"},
				},
			}},
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
			{Protocol: "tcp", BindAddress: "2001:db8::1", Port: 22, Process: "sshd", Public: true},
			{Protocol: "udp", BindAddress: "0.0.0.0", Port: 22, Process: "udp22", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, ContainerID: "ctr1", ContainerName: "web", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8443, ContainerID: "ctr1", ContainerName: "web", Public: true},
		},
	}
	snap := models.Snapshot{ID: "snap_link_iso", WorkspaceID: "ws_1", Facts: facts}
	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	for _, entry := range result.AttackSurface {
		switch {
		case entry.Port == 22 && entry.Protocol == "tcp" && entry.BindAddress == "0.0.0.0":
			if entry.ExposureRisk == models.SeverityCritical || entry.Toxic {
				t.Fatalf("blocked ipv4 ssh inherited exposed ssh finding: %+v", entry)
			}
		case entry.Port == 22 && entry.Protocol == "udp":
			if entry.ExposureRisk == models.SeverityCritical || entry.Toxic {
				t.Fatalf("udp/22 inherited ssh finding: %+v", entry)
			}
		case entry.Port == 22 && entry.Protocol == "tcp" && entry.BindAddress == "2001:db8::1":
			if entry.ExposureRisk != models.SeverityCritical || !entry.Toxic {
				t.Fatalf("exposed ipv6 ssh missing critical/toxic link: %+v", entry)
			}
		case entry.Port == 8443:
			if entry.FirewallStatus != FirewallStatusBlocked || entry.Toxic {
				t.Fatalf("blocked container port 8443 inherited toxic finding from exposed 8080: %+v", entry)
			}
		case entry.Port == 8080:
			if !entry.Toxic {
				t.Fatalf("exposed container port 8080 missing toxic finding link: %+v", entry)
			}
		}
	}
}

func TestAttackSurfaceFindingIndexParity(t *testing.T) {
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "web1"},
		Firewall: models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "allow"},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{
					ID: "ctrweb1234567890", Name: "web", Image: "nginx:latest", State: "running",
					Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 22, ContainerPort: 80, Protocol: "tcp"}},
				},
				{
					ID: "ctrdb1234567890", Name: "db", Image: "postgres:16", State: "running",
					Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"}},
				},
			},
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", ContainerID: "ctrweb", ContainerName: "web", Public: true},
			{Protocol: "tcp", BindAddress: "::", Port: 22, Process: "sshd", ContainerID: "ctrweb1234567890", ContainerName: "Web", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, Process: "postgres", Public: true},
			{Protocol: "udp", BindAddress: "0.0.0.0", Port: 22, Process: "udp22", Public: true},
			{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "tailscaled", Public: true},
			{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 8080, Process: "app", Public: false},
		},
	}
	findings := []models.Finding{
		{ID: "f_resolved_22", Category: models.CategoryExposure, Status: models.FindingStatusResolved, Severity: models.SeverityCritical, Port: 22, Service: "ssh", Evidence: map[string]any{"protocol": "tcp", "process": "sshd"}},
		{ID: "f_open_22", Category: models.CategoryExposure, Status: models.FindingStatusOpen, Severity: models.SeverityMedium, Port: 22, Service: "ssh", Evidence: map[string]any{"protocol": "tcp", "process": "sshd"}},
		{ID: "f_suppressed_22", Category: models.CategoryToxicCombo, Status: models.FindingStatusSuppressed, Severity: models.SeverityCritical, Port: 22, Service: "ssh", Evidence: map[string]any{"protocol": "tcp", "process": "sshd"}},
		{ID: "f_open_web_toxic", Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen, Severity: models.SeverityHigh, Service: "Web", Evidence: map[string]any{"protocol": "tcp", "process": "sshd"}},
		{ID: "f_open_22_high", Category: models.CategoryExposure, Status: models.FindingStatusOpen, Severity: models.SeverityHigh, Port: 22, Service: "web", Evidence: map[string]any{"protocol": "tcp", "process": "sshd", "container": "web"}},
		{ID: "f_suppressed_web", Category: models.CategoryExposure, Status: models.FindingStatusSuppressed, Severity: models.SeverityLow, Service: "web", Evidence: map[string]any{"protocol": "tcp", "process": "sshd"}},
		{ID: "f_open_db", Category: models.CategoryExposure, Status: models.FindingStatusOpen, Severity: models.SeverityHigh, Service: "db", Evidence: map[string]any{"protocol": "tcp", "process": "postgres"}},
		{ID: "f_open_5432", Category: models.CategoryExposure, Status: models.FindingStatusOpen, Severity: models.SeverityCritical, Port: 5432, Service: "postgres", Evidence: map[string]any{"protocol": "tcp", "process": "postgres"}},
		{ID: "f_tailscale_port", Category: models.CategoryExposure, RuleID: RuleExposurePublicPort, Status: models.FindingStatusOpen, Severity: models.SeverityMedium, Port: 41641, Service: "tailscale", Evidence: map[string]any{"protocol": "udp", "process": "tailscaled"}},
	}
	entries := ComputeAttackSurface(baseHost(), models.Snapshot{ID: "snap_surface_index", WorkspaceID: "ws_1", Facts: facts}, findings)
	if len(entries) != 6 {
		t.Fatalf("entries = %d, want 6: %+v", len(entries), entries)
	}
	type wantEntry struct {
		ids    string
		count  int
		risk   models.Severity
		toxic  bool
		status string
	}
	want := map[string]wantEntry{
		"tcp/22/0.0.0.0/sshd": {
			ids:   "f_open_22,f_suppressed_22,f_open_web_toxic,f_open_22_high,f_suppressed_web",
			count: 3, risk: models.SeverityHigh, toxic: true, status: FirewallStatusExposed,
		},
		"tcp/22/::/sshd": {
			ids:   "f_open_22,f_suppressed_22,f_open_web_toxic,f_open_22_high,f_suppressed_web",
			count: 3, risk: models.SeverityHigh, toxic: true, status: FirewallStatusExposed,
		},
		"tcp/5432/0.0.0.0/postgres": {
			ids:   "f_open_db,f_open_5432",
			count: 2, risk: models.SeverityCritical, toxic: false, status: FirewallStatusExposed,
		},
		"udp/22/0.0.0.0/udp22": {
			ids: "", count: 0, risk: models.SeverityInfo, toxic: false, status: FirewallStatusExposed,
		},
		"udp/41641/0.0.0.0/tailscaled": {
			ids: "", count: 0, risk: models.SeverityInfo, toxic: false, status: FirewallStatusExposed,
		},
		"tcp/8080/127.0.0.1/app": {
			ids: "", count: 0, risk: models.SeverityInfo, toxic: false, status: FirewallStatusLoopback,
		},
	}
	for _, entry := range entries {
		key := fmt.Sprintf("%s/%d/%s/%s", entry.Protocol, entry.Port, entry.BindAddress, entry.Process)
		expected, ok := want[key]
		if !ok {
			t.Fatalf("unexpected entry %q: %+v", key, entry)
		}
		if got := strings.Join(entry.FindingIDs, ","); got != expected.ids {
			t.Errorf("%s FindingIDs = %q, want %q", key, got, expected.ids)
		}
		if entry.FindingCount != expected.count || entry.ExposureRisk != expected.risk || entry.Toxic != expected.toxic || entry.FirewallStatus != expected.status {
			t.Errorf("%s entry = %+v, want count=%d risk=%s toxic=%t status=%s", key, entry, expected.count, expected.risk, expected.toxic, expected.status)
		}
	}
}
