package analyzer

import (
	"context"
	"testing"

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
