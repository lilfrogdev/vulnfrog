package ebpf

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestEBPFNoYAMLImport(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		path := filepath.Join(".", entry.Name())
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("unquote import in %s: %v", path, err)
			}
			if p == "gopkg.in/yaml.v3" || strings.HasPrefix(p, "gopkg.in/yaml.v3/") {
				t.Errorf("%s imports forbidden package %q", path, p)
			}
		}
	}
}

func TestRuleMetadataExtendedSignals(t *testing.T) {
	tests := map[string]struct {
		severity models.Severity
		mitre    string
	}{
		RuleSuspiciousDNS:      {models.SeverityHigh, "T1048.003"},
		RuleUnexpectedBind:     {models.SeverityHigh, "T1571"},
		RuleProcessMasquerade:  {models.SeverityCritical, "T1036.004"},
		RulePreloadPersistence: {models.SeverityCritical, "T1574.006"},
	}
	for id, want := range tests {
		got, ok := RuleMetadata(id)
		if !ok {
			t.Fatalf("RuleMetadata(%q) not found", id)
		}
		if got.RuleID != id || got.Severity != want.severity || got.MITRETechnique != want.mitre {
			t.Errorf("RuleMetadata(%q) = %+v", id, got)
		}
		if got.Title == "" || got.Description == "" || got.Remediation == "" {
			t.Errorf("RuleMetadata(%q) missing text: %+v", id, got)
		}
	}
}

func TestSuspiciousDNSPriorityOverlap(t *testing.T) {
	evt := models.RuntimeEvent{
		Kind:     models.RuntimeKindNetConnect,
		Comm:     "nginx",
		DestIP:   "8.8.8.8",
		DestPort: 53,
	}
	v := newEvalView(&evt)
	if !v.isSuspiciousOutbound() || !v.isSuspiciousDNS() {
		t.Fatalf("fixture should match both outbound and dns rules: outbound=%v dns=%v", v.isSuspiciousOutbound(), v.isSuspiciousDNS())
	}
	got, ok := EvaluateEvent(&evt)
	if !ok || got.RuleID != RuleSuspiciousOutbound {
		t.Fatalf("overlap priority = (%q, %v), want %s", got.RuleID, ok, RuleSuspiciousOutbound)
	}
	allowed := models.RuntimeEvent{
		Kind:     models.RuntimeKindNetConnect,
		Comm:     "nginx",
		DestIP:   "8.8.8.8",
		DestPort: 53,
	}
	got, ok = EvaluateEventWithAllowlist(&allowed, []string{RuleSuspiciousOutbound + ":nginx"})
	if !ok || got.RuleID != RuleSuspiciousDNS {
		t.Fatalf("allowlisted outbound should fall through to dns, got (%q, %v)", got.RuleID, ok)
	}
}

func TestSuspiciousDNSTrustedResolversNegative(t *testing.T) {
	resolvers := []string{
		"systemd-resolved", "systemd-resolve", "dnsmasq", "unbound", "named", "bind9",
		"coredns", "chronyd", "ntpd", "networkmanager", "systemd-networkd", "systemd-network", "vulnfrog-agent",
	}
	for _, name := range resolvers {
		for _, evt := range []models.RuntimeEvent{
			{Kind: models.RuntimeKindNetConnect, Comm: name, DestIP: "8.8.8.8", DestPort: 53},
			{Kind: models.RuntimeKindNetConnect, Comm: "resolver", Exe: "/usr/sbin/" + name, DestIP: "1.1.1.1", DestPort: 53},
			{Kind: models.RuntimeKindNetConnect, Comm: strings.ToUpper(name), DestIP: "9.9.9.9", DestPort: 53},
		} {
			if got, ok := EvaluateEvent(&evt); ok {
				t.Errorf("trusted resolver %q matched %q for comm=%q exe=%q", name, got.RuleID, evt.Comm, evt.Exe)
			}
		}
	}
}

func TestSuspiciousDNSNonResolverPositive(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindNetConnect, Comm: "bash", DestIP: "8.8.8.8", DestPort: 53},
		{Kind: models.RuntimeKindNetConnect, Comm: "python3", Exe: "/usr/bin/python3", DestIP: "1.1.1.1", DestPort: 53},
		{Kind: models.RuntimeKindNetConnect, Comm: "beacon", Exe: "/opt/custom/beacon", DestIP: "2606:4700:4700::1111", DestPort: 53},
		{Kind: models.RuntimeKindNetConnect, Comm: "curl", DestIP: "185.220.101.47", DestPort: 53},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleSuspiciousDNS {
			t.Errorf("expected suspicious dns for %+v, got (%q, %v)", evt, got.RuleID, ok)
		}
	}
}

func TestSuspiciousDNSPrivateIPNegative(t *testing.T) {
	for _, ip := range []string{"10.0.0.53", "192.168.1.1", "172.16.0.53", "127.0.0.1", "fe80::1", "fc00::1", ""} {
		evt := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "python3", DestIP: ip, DestPort: 53}
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("private/empty IP %q matched %q", ip, got.RuleID)
		}
	}
}

func TestSuspiciousDNSScopedAllowlist(t *testing.T) {
	evt := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "python3", Exe: "/usr/bin/python3", DestIP: "8.8.8.8", DestPort: 53}
	if got, ok := EvaluateEventWithAllowlist(&evt, []string{RuleSuspiciousDNS + ":python3"}); ok {
		t.Fatalf("scoped allowlist did not suppress dns rule: %q", got.RuleID)
	}
	evt = models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "python3", Exe: "/usr/bin/python3", DestIP: "8.8.8.8", DestPort: 53}
	if got, ok := EvaluateEventWithAllowlist(&evt, []string{RuleUnexpectedBind + ":python3"}); !ok || got.RuleID != RuleSuspiciousDNS {
		t.Fatalf("other-rule scoped allowlist suppressed dns: (%q, %v)", got.RuleID, ok)
	}
	evt = models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "python3", Exe: "/usr/bin/python3", DestIP: "8.8.8.8", DestPort: 53}
	if got, ok := EvaluateEventWithAllowlist(&evt, []string{"python3"}); ok {
		t.Fatalf("unscoped allowlist did not suppress: %q", got.RuleID)
	}
}

func TestSuspiciousDNSTunnelingTools(t *testing.T) {
	tools := []string{"iodine", "iodined", "dnscat", "dnscat2", "dns2tcp", "dns2tcpc", "godoh"}
	for _, tool := range tools {
		for _, evt := range []models.RuntimeEvent{
			{Kind: models.RuntimeKindExec, Comm: tool, Args: tool + " --help"},
			{Kind: models.RuntimeKindExec, Comm: "sh", Exe: "/usr/bin/" + tool},
		} {
			got, ok := EvaluateEvent(&evt)
			if !ok || got.RuleID != RuleSuspiciousDNS {
				t.Errorf("tunneling tool %q (%+v) = (%q, %v), want %s", tool, evt, got.RuleID, ok, RuleSuspiciousDNS)
			}
		}
	}
}

func TestUnexpectedBindRule(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindNetBind, Comm: "bash", DestIP: "0.0.0.0", DestPort: 4444},
		{Kind: models.RuntimeKindNetBind, Comm: "python3", Exe: "/usr/bin/python3", DestIP: "0.0.0.0", DestPort: 8080},
		{Kind: models.RuntimeKindNetBind, Comm: "nc", DestIP: "127.0.0.1", DestPort: 9001},
		{Kind: models.RuntimeKindNetBind, Comm: "socat", DestPort: 1234},
		{Kind: models.RuntimeKindNetBind, Comm: "busybox", Exe: "/bin/bash", DestIP: "::", DestPort: 4444},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleUnexpectedBind {
			t.Errorf("expected unexpected bind for %+v, got (%q, %v)", evt, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindNetBind, Comm: "bash", DestIP: "0.0.0.0", DestPort: 0},
		{Kind: models.RuntimeKindNetBind, Comm: "python3", DestPort: 0},
		{Kind: models.RuntimeKindNetBind, Comm: "nginx", Exe: "/usr/sbin/nginx", DestIP: "0.0.0.0", DestPort: 443},
		{Kind: models.RuntimeKindNetBind, Comm: "sshd", DestPort: 22},
		{Kind: models.RuntimeKindNetConnect, Comm: "bash", DestIP: "8.8.8.8", DestPort: 4444},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected bind match for %+v: %q", evt, got.RuleID)
		}
	}
}

func TestRicherContainerEscape(t *testing.T) {
	const containerID = "abcdef123456"
	positives := map[string]models.RuntimeEvent{
		"unshare r":                  {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare -r true"},
		"unshare map root":           {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare --map-root-user true"},
		"unshare user":               {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare -U true"},
		"unshare mount":              {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare -m true"},
		"unshare pid":                {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare -p true"},
		"unshare net":                {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare -n true"},
		"unshare long user":          {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare --user true"},
		"unshare long mount":         {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare --mount true"},
		"unshare long pid":           {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare --pid true"},
		"unshare long net":           {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare --net true"},
		"unshare combined":           {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare -Ur true"},
		"release_agent file":         {Kind: models.RuntimeKindFileOpen, Comm: "sh", FilePath: "/sys/fs/cgroup/release_agent"},
		"notify_on_release file":     {Kind: models.RuntimeKindFileOpen, Comm: "sh", FilePath: "/sys/fs/cgroup/notify_on_release"},
		"proc1 ns file":              {Kind: models.RuntimeKindFileOpen, Comm: "cat", FilePath: "/proc/1/ns/mnt"},
		"proc1 root file":            {Kind: models.RuntimeKindFileOpen, Comm: "cat", FilePath: "/proc/1/root/bin/sh"},
		"core_pattern file":          {Kind: models.RuntimeKindFileOpen, Comm: "sh", FilePath: "/proc/sys/kernel/core_pattern"},
		"uevent_helper file":         {Kind: models.RuntimeKindFileOpen, Comm: "sh", FilePath: "/sys/kernel/uevent_helper"},
		"core_pattern exec args":     {Kind: models.RuntimeKindExec, Comm: "sh", Args: "sh -c 'echo x > /proc/sys/kernel/core_pattern'"},
		"nsenter container context":  {Kind: models.RuntimeKindExec, Comm: "nsenter", Args: "nsenter --target 2 --mount"},
		"unshare long map root user": {Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare --map-root-user true"},
	}
	for name, baseEvt := range positives {
		inContainer := baseEvt
		inContainer.ContainerID = containerID
		if got, ok := EvaluateEvent(&inContainer); !ok || got.RuleID != RuleContainerEscape {
			t.Errorf("%s in container = (%q, %v), want %s", name, got.RuleID, ok, RuleContainerEscape)
		}
		outside := baseEvt
		if got, ok := EvaluateEvent(&outside); ok {
			t.Errorf("%s outside container unexpectedly matched %q", name, got.RuleID)
		}
	}

	unshareNoFlags := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare true", ContainerID: containerID}
	if got, ok := EvaluateEvent(&unshareNoFlags); ok {
		t.Errorf("unshare without namespace flags matched %q", got.RuleID)
	}

	for _, evt := range []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "nsenter", Args: "nsenter -t 1 -m"},
		{Kind: models.RuntimeKindExec, Comm: "mount", Args: "mount -o bind /proc/1/root /mnt"},
	} {
		if got, ok := EvaluateEvent(&evt); !ok || got.RuleID != RuleContainerEscape {
			t.Errorf("existing non-container escape case regressed for %+v: (%q, %v)", evt, got.RuleID, ok)
		}
	}
}

func TestContainerEscapeHostSentinelContainerID(t *testing.T) {
	events := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "nsenter", Args: "nsenter --target 2 --mount"},
		{Kind: models.RuntimeKindExec, Comm: "unshare", Args: "unshare -m true"},
		{Kind: models.RuntimeKindFileOpen, Comm: "sh", FilePath: "/sys/fs/cgroup/release_agent"},
	}
	for _, id := range []string{"host", "HOST", " host "} {
		for _, evt := range events {
			evt.ContainerID = id
			if got, ok := EvaluateEvent(&evt); ok && got.RuleID == RuleContainerEscape {
				t.Errorf("ContainerID %q event %+v matched %s", id, evt, RuleContainerEscape)
			}
		}
	}
	for _, id := range []string{"abcdef123456", " container:abc "} {
		if !hasRealContainerID(id) {
			t.Errorf("hasRealContainerID(%q) = false, want true", id)
		}
	}
	for _, id := range []string{"", " ", "host", " HOST "} {
		if hasRealContainerID(id) {
			t.Errorf("hasRealContainerID(%q) = true, want false", id)
		}
	}
}

func TestParseFieldUintTrimsWhitespace(t *testing.T) {
	cases := map[string]uint64{
		" 1000 ":   1000,
		"\t1000\n": 1000,
		"1000":     1000,
		"":         0,
		"   ":      0,
		"nope":     0,
	}
	for raw, want := range cases {
		if got := parseFieldUint(raw, 32); got != want {
			t.Errorf("parseFieldUint(%q, 32) = %d, want %d", raw, got, want)
		}
	}
}

func TestRuntimeEventMessageNetBind(t *testing.T) {
	msg := runtimeEventMessage(models.RuntimeEvent{Kind: models.RuntimeKindNetBind, Comm: "bash", DestIP: "0.0.0.0", DestPort: 4444})
	if !strings.Contains(msg, " bind 0.0.0.0:4444") || strings.Contains(msg, " -> ") {
		t.Errorf("net_bind message = %q", msg)
	}
	conn := runtimeEventMessage(models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "curl", DestIP: "1.2.3.4", DestPort: 443})
	if !strings.Contains(conn, " -> 1.2.3.4:443") {
		t.Errorf("net_connect message = %q", conn)
	}
}

func TestStageForRuleAndExtendedKillChainCorrelation(t *testing.T) {
	wantStages := map[string]string{
		RuleSuspiciousDNS:      StageOutboundC2,
		RuleSuspiciousOutbound: StageOutboundC2,
		RuleUnexpectedBind:     StageReverseShell,
		RuleReverseShell:       StageReverseShell,
		RuleContainerEscape:    StageContainerEscape,
	}
	for ruleID, want := range wantStages {
		got, ok := StageForRule(ruleID)
		if !ok || got != want {
			t.Errorf("StageForRule(%q) = (%q, %v), want %q", ruleID, got, ok, want)
		}
	}
	if stage, ok := StageForRule("runtime-unknown-rule"); ok || stage != "" {
		t.Errorf("StageForRule unknown = (%q, %v)", stage, ok)
	}

	engine := NewBehavioralEngine()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dnsEvt := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "beacon", RuleID: RuleSuspiciousDNS, Timestamp: base}
	if alerts := engine.ObserveRuntime("host-1", dnsEvt, nil, nil, base); len(alerts) != 0 {
		t.Fatalf("single stage produced alerts: %+v", alerts)
	}
	bindEvt := models.RuntimeEvent{Kind: models.RuntimeKindNetBind, Comm: "beacon", RuleID: RuleUnexpectedBind, Timestamp: base.Add(time.Second)}
	alerts := engine.ObserveRuntime("host-1", bindEvt, nil, nil, base.Add(time.Second))
	chain, ok := alertByRule(alerts, RuleAgenticAttackChain)
	if !ok {
		t.Fatalf("correlated stages did not produce chain alert: %+v", alerts)
	}
	stages, _ := chain.Evidence["stages"].([]string)
	seen := map[string]bool{}
	for _, stage := range stages {
		seen[stage] = true
	}
	if !seen[StageOutboundC2] || !seen[StageReverseShell] {
		t.Errorf("chain stages = %v, want %s and %s", stages, StageOutboundC2, StageReverseShell)
	}
}

func TestCorroboratedStratumNetworkHeuristic(t *testing.T) {
	for _, port := range []uint16{3333, 4444, 5555, 14433, 14444, 45700} {
		evt := models.RuntimeEvent{
			Kind:     models.RuntimeKindNetConnect,
			Comm:     "worker",
			Exe:      "/tmp/worker",
			DestIP:   "185.220.101.47",
			DestPort: port,
		}
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleCryptoMiner || got.Severity != models.SeverityHigh || got.MITRETechnique != "T1496" {
			t.Errorf("stratum port %d = (%+v, %v), want %s high T1496", port, got, ok, RuleCryptoMiner)
		}
	}
	deleted := models.RuntimeEvent{
		Kind:       models.RuntimeKindNetConnect,
		Comm:       "worker",
		Exe:        "/opt/bin/worker (deleted)",
		ExeDeleted: true,
		DestIP:     "185.220.101.47",
		DestPort:   14444,
	}
	if got, ok := EvaluateEvent(&deleted); !ok || got.RuleID != RuleCryptoMiner {
		t.Errorf("deleted suspicious exe stratum event = (%+v, %v), want %s", got, ok, RuleCryptoMiner)
	}
	memfd := models.RuntimeEvent{
		Kind:     models.RuntimeKindNetConnect,
		Comm:     "worker",
		Exe:      "/memfd:worker",
		DestIP:   "185.220.101.47",
		DestPort: 3333,
	}
	if got, ok := EvaluateEvent(&memfd); !ok || got.RuleID != RuleCryptoMiner {
		t.Errorf("memfd stratum event = (%+v, %v), want %s", got, ok, RuleCryptoMiner)
	}
	masq := models.RuntimeEvent{
		Kind:     models.RuntimeKindNetConnect,
		Comm:     "sshd",
		Exe:      "/tmp/sshd",
		DestIP:   "185.220.101.47",
		DestPort: 4444,
	}
	matches := EvaluateAllMatchesWithAllowlist(&masq, nil)
	if len(matches) != 2 || matches[0].RuleID != RuleProcessMasquerade || matches[1].RuleID != RuleCryptoMiner {
		t.Errorf("masquerade-corroborated stratum matches = %+v, want [%s %s]", matches, RuleProcessMasquerade, RuleCryptoMiner)
	}
}

func TestCorroboratedTorNetworkHeuristic(t *testing.T) {
	for _, port := range []uint16{9001, 9030} {
		evt := models.RuntimeEvent{
			Kind:     models.RuntimeKindNetConnect,
			Comm:     "proxy",
			Exe:      "/tmp/proxy",
			DestIP:   "185.220.101.47",
			DestPort: port,
		}
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleSuspiciousOutbound || got.Severity != models.SeverityHigh || got.MITRETechnique != "T1071" {
			t.Errorf("tor port %d = (%+v, %v), want %s high T1071", port, got, ok, RuleSuspiciousOutbound)
		}
	}
	deleted := models.RuntimeEvent{
		Kind:       models.RuntimeKindNetConnect,
		Comm:       "proxy",
		Exe:        "/opt/bin/proxy (deleted)",
		ExeDeleted: true,
		DestIP:     "185.220.101.47",
		DestPort:   9001,
	}
	if got, ok := EvaluateEvent(&deleted); !ok || got.RuleID != RuleSuspiciousOutbound {
		t.Errorf("deleted suspicious exe tor event = (%+v, %v), want %s", got, ok, RuleSuspiciousOutbound)
	}
	daemon := models.RuntimeEvent{
		Kind:     models.RuntimeKindNetConnect,
		Comm:     "nginx",
		Exe:      "/usr/sbin/nginx",
		DestIP:   "185.220.101.47",
		DestPort: 443,
	}
	if got, ok := EvaluateEvent(&daemon); !ok || got.RuleID != RuleSuspiciousOutbound {
		t.Errorf("existing suspicious daemon rule regressed: (%+v, %v)", got, ok)
	}
}

func TestCorroboratedNetworkNegativeFalsePositives(t *testing.T) {
	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindNetConnect, Comm: "java", Exe: "/usr/bin/java", DestIP: "185.220.101.47", DestPort: 4444},
		{Kind: models.RuntimeKindNetConnect, Comm: "java", Exe: "/opt/selenium/java", DestIP: "185.220.101.47", DestPort: 4444},
		{Kind: models.RuntimeKindNetConnect, Comm: "node", Exe: "/usr/bin/node", DestIP: "185.220.101.47", DestPort: 3333},
		{Kind: models.RuntimeKindNetConnect, Comm: "python3", Exe: "/usr/bin/python3", DestIP: "185.220.101.47", DestPort: 5555},
		{Kind: models.RuntimeKindNetConnect, Comm: "squid", Exe: "/usr/sbin/squid", DestIP: "185.220.101.47", DestPort: 9001},
		{Kind: models.RuntimeKindNetConnect, Comm: "haproxy", Exe: "/usr/sbin/haproxy", DestIP: "185.220.101.47", DestPort: 9030},
		{Kind: models.RuntimeKindNetConnect, Comm: "tor", DestIP: "185.220.101.47", DestPort: 9001},
		{Kind: models.RuntimeKindNetConnect, Comm: "tor", Exe: "/usr/bin/tor", DestIP: "185.220.101.47", DestPort: 9030},
		{Kind: models.RuntimeKindNetConnect, Comm: "tor", Exe: "/usr/sbin/tor (deleted)", ExeDeleted: true, DestIP: "185.220.101.47", DestPort: 9001},
		{Kind: models.RuntimeKindNetConnect, Comm: "relay", Exe: "/usr/bin/tor", DestIP: "185.220.101.47", DestPort: 9030},
		{Kind: models.RuntimeKindNetConnect, Comm: "curl", Exe: "/usr/bin/curl (deleted)", ExeDeleted: true, DestIP: "185.220.101.47", DestPort: 4444},
		{Kind: models.RuntimeKindNetConnect, Comm: "socat", Exe: "/usr/bin/socat (deleted)", ExeDeleted: true, DestIP: "185.220.101.47", DestPort: 9001},
		{Kind: models.RuntimeKindNetConnect, Comm: "worker", Exe: "/tmp/worker", DestIP: "10.0.0.5", DestPort: 4444},
		{Kind: models.RuntimeKindNetConnect, Comm: "proxy", Exe: "/tmp/proxy", DestIP: "192.168.1.10", DestPort: 9001},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected network heuristic match %q for %+v", got.RuleID, evt)
		}
	}
}

func TestPreloadPersistenceScopedAllowlist(t *testing.T) {
	base := models.RuntimeEvent{
		Kind:      models.RuntimeKindFileOpen,
		Comm:      "sshd",
		Exe:       "/tmp/sshd",
		FilePath:  "/etc/ld.so.preload",
		OpenFlags: OpenFlagWrOnly,
	}
	evt := base
	if got, ok := EvaluateEventWithAllowlist(&evt, []string{RulePreloadPersistence + ":/etc/ld.so.preload"}); !ok || got.RuleID != RuleProcessMasquerade {
		t.Errorf("scoped preload allowlist fallthrough = (%+v, %v), want %s", got, ok, RuleProcessMasquerade)
	}
	evt = base
	if got, ok := EvaluateEventWithAllowlist(&evt, []string{RuleProcessMasquerade + ":sshd"}); !ok || got.RuleID != RulePreloadPersistence || got.Severity != models.SeverityCritical {
		t.Errorf("scoped masquerade allowlist with preload primary = (%+v, %v), want %s critical", got, ok, RulePreloadPersistence)
	}
}
