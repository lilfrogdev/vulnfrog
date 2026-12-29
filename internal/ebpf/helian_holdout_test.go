package ebpf

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestHelianExeDeletedPreservationAndLogRoundTrip(t *testing.T) {
	procRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procRoot, "4242"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/sbin/sshd (deleted)", filepath.Join(procRoot, "4242", "exe")); err != nil {
		t.Fatal(err)
	}
	evt := models.RuntimeEvent{PID: 4242}
	EnrichFromProc(procRoot, &evt)
	if !evt.ExeDeleted || evt.Exe != "/usr/sbin/sshd" {
		t.Fatalf("deleted exe enrichment = exe %q deleted %v", evt.Exe, evt.ExeDeleted)
	}

	memfdRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(memfdRoot, "5151"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/memfd:evil (deleted)", filepath.Join(memfdRoot, "5151", "exe")); err != nil {
		t.Fatal(err)
	}
	memfdEvt := models.RuntimeEvent{PID: 5151}
	EnrichFromProc(memfdRoot, &memfdEvt)
	if !memfdEvt.ExeDeleted || memfdEvt.Exe != "/memfd:evil (deleted)" {
		t.Fatalf("memfd deleted exe enrichment = exe %q deleted %v", memfdEvt.Exe, memfdEvt.ExeDeleted)
	}

	original := models.RuntimeEvent{
		ID:             "rte_helian",
		WorkspaceID:    "ws-helian",
		HostID:         "helian-1",
		Kind:           models.RuntimeKindFileOpen,
		Severity:       models.SeverityCritical,
		Comm:           "sh",
		Exe:            "/usr/sbin/sshd",
		ExeDeleted:     true,
		FilePath:       "/etc/ld.so.preload",
		OpenFlags:      OpenFlagWrOnly | OpenFlagCreat,
		RuleID:         RulePreloadPersistence,
		RuleTitle:      "Persistence file write attempt detected",
		MITRETechnique: "T1574.006",
	}
	logEvt := EventToLogEvent(original)
	if logEvt.Fields["exe_deleted"] != "true" {
		t.Errorf("exe_deleted field = %q", logEvt.Fields["exe_deleted"])
	}
	if logEvt.Fields["open_flags"] != "65" {
		t.Errorf("open_flags field = %q", logEvt.Fields["open_flags"])
	}
	roundTripped := LogEventToRuntimeEvent(logEvt)
	if !roundTripped.ExeDeleted || roundTripped.OpenFlags != original.OpenFlags {
		t.Errorf("round-trip exe_deleted=%v open_flags=%d", roundTripped.ExeDeleted, roundTripped.OpenFlags)
	}
	if roundTripped.Exe != original.Exe || roundTripped.FilePath != original.FilePath {
		t.Errorf("round-trip fields = %+v", roundTripped)
	}
}

func TestHelianCorroboratedMasquerade(t *testing.T) {
	kworker := models.RuntimeEvent{
		Kind: models.RuntimeKindExec,
		Comm: "[kworker/u16:2]",
		Exe:  "/var/lib/.kworkerd/guard",
		PID:  9001,
		PPID: 1,
	}
	got, ok := EvaluateEvent(&kworker)
	if !ok || got.RuleID != RuleProcessMasquerade || got.Severity != models.SeverityCritical || got.MITRETechnique != "T1036.004" {
		t.Fatalf("kworker masquerade = (%+v, %v)", got, ok)
	}

	redisNet := models.RuntimeEvent{
		Kind:     models.RuntimeKindNetConnect,
		Comm:     "redis-server",
		Exe:      "/memfd:xmrig",
		DestIP:   "185.220.101.47",
		DestPort: 9001,
	}
	got, ok = EvaluateEvent(&redisNet)
	if !ok || got.RuleID != RuleProcessMasquerade || got.Severity != models.SeverityCritical || got.MITRETechnique != "T1036.004" {
		t.Fatalf("redis-server masquerade = (%+v, %v)", got, ok)
	}
	redisExec := models.RuntimeEvent{
		Kind: models.RuntimeKindExec,
		Comm: "redis-server",
		Exe:  "/memfd:xmrig",
	}
	if matches := EvaluateAllMatchesWithAllowlist(&redisExec, nil); len(matches) < 2 || matches[0].RuleID != RuleMemfdExec || matches[1].RuleID != RuleProcessMasquerade {
		t.Fatalf("redis-server exec matches = %+v", matches)
	}

	trusted := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "redis-server", Exe: "/usr/bin/redis-server"}
	if match, matched := EvaluateEvent(&trusted); matched && match.RuleID == RuleProcessMasquerade {
		t.Fatalf("trusted redis-server flagged as masquerade: %+v", match)
	}

	engine := NewBehavioralEngine()
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	engine.ObserveRuntime("helian-1", kworker, nil, nil, base)
	engine.ObserveRuntime("helian-1", redisNet, nil, nil, base.Add(time.Second))
	engine.mu.RLock()
	host := engine.hosts["helian-1"]
	engine.mu.RUnlock()
	host.mu.Lock()
	_, hasMasq := host.stages[StageMasquerade]
	_, hasOutbound := host.stages[StageOutboundC2]
	host.mu.Unlock()
	if !hasMasq || !hasOutbound {
		t.Fatalf("masquerade behavioral stages missing: masq=%v outbound=%v", hasMasq, hasOutbound)
	}
}

func TestHelianPersistenceWriteAttempts(t *testing.T) {
	writes := []struct {
		name     string
		path     string
		severity models.Severity
		mitre    string
	}{
		{"preload", "/etc/ld.so.preload", models.SeverityCritical, "T1574.006"},
		{"cron.d", "/etc/cron.d/helian", models.SeverityHigh, "T1053.003"},
		{"crontab", "/etc/crontab", models.SeverityHigh, "T1053.003"},
		{"rc.local", "/etc/rc.local", models.SeverityHigh, "T1037.004"},
		{"systemd", "/etc/systemd/system/helian.service", models.SeverityHigh, "T1543.002"},
	}
	for _, tc := range writes {
		evt := models.RuntimeEvent{
			Kind:      models.RuntimeKindFileOpen,
			Comm:      "sh",
			Exe:       "/bin/sh",
			FilePath:  tc.path,
			OpenFlags: OpenFlagWrOnly | OpenFlagCreat,
		}
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RulePreloadPersistence || got.Severity != tc.severity || got.MITRETechnique != tc.mitre {
			t.Errorf("%s = (%+v, %v), want %s %q %q", tc.name, got, ok, RulePreloadPersistence, tc.severity, tc.mitre)
		}
	}

	rec := RingRecord{
		EventType: RingEventFileOpen,
		Flags:     OpenFlagWrOnly | OpenFlagCreat,
		PID:       4242,
		PPID:      1,
		UID:       1000,
	}
	copy(rec.Comm[:], "sh")
	copy(rec.Aux[:], "/etc/ld.so.preload")
	decoded, err := DecodeRingRecord(EncodeRingRecord(rec))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.FilePath != "/etc/ld.so.preload" || decoded.OpenFlags != (OpenFlagWrOnly|OpenFlagCreat) {
		t.Fatalf("decoded open record = %+v", decoded)
	}
	decoded.HostID = "helian-1"
	evt := decoded
	match, ok := EvaluateEvent(&evt)
	if !ok || match.RuleID != RulePreloadPersistence || match.Severity != models.SeverityCritical || match.MITRETechnique != "T1574.006" {
		t.Fatalf("decoded preload write = (%+v, %v)", match, ok)
	}
	engine := NewBehavioralEngine()
	engine.ObserveRuntime("helian-1", evt, nil, nil, decoded.Timestamp)
	engine.mu.RLock()
	host := engine.hosts["helian-1"]
	engine.mu.RUnlock()
	host.mu.Lock()
	_, hasPersistence := host.stages[StagePersistence]
	host.mu.Unlock()
	if !hasPersistence {
		t.Error("persistence stage missing")
	}

	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, Comm: "ld.so", Exe: "/lib64/ld-linux-x86-64.so.2", FilePath: "/etc/ld.so.preload"},
		{Kind: models.RuntimeKindFileOpen, Comm: "ld.so", Exe: "/lib64/ld-linux-x86-64.so.2", FilePath: "/etc/ld.so.preload", OpenFlags: OpenFlagAccMode},
		{Kind: models.RuntimeKindFileOpen, Comm: "sh", Exe: "/bin/sh", FilePath: "/etc/ld.so.preload", OpenFlags: OpenFlagPath | OpenFlagWrOnly},
		{Kind: models.RuntimeKindFileOpen, Comm: "sh", Exe: "/bin/sh", FilePath: "/etc/ld.so.preload", OpenFlags: OpenFlagPath | OpenFlagCreat},
		{Kind: models.RuntimeKindFileOpen, Comm: "dpkg", Exe: "/usr/bin/dpkg", FilePath: "/etc/ld.so.preload", OpenFlags: OpenFlagWrOnly | OpenFlagCreat},
		{Kind: models.RuntimeKindFileOpen, Comm: "apt-get", Exe: "/usr/bin/apt-get", FilePath: "/etc/cron.d/pkg", OpenFlags: OpenFlagWrOnly},
		{Kind: models.RuntimeKindFileOpen, Comm: "systemd", Exe: "/lib/systemd/systemd", FilePath: "/etc/systemd/system/unit.service", OpenFlags: OpenFlagWrOnly},
		{Kind: models.RuntimeKindFileOpen, Comm: "sh", Exe: "/bin/sh", FilePath: "etc/ld.so.preload", OpenFlags: OpenFlagWrOnly},
	}
	for i, evt := range negatives {
		if match, ok := EvaluateEvent(&evt); ok && match.RuleID == RulePreloadPersistence {
			t.Errorf("negative[%d] matched persistence: %+v", i, match)
		}
	}
}

func TestHelianCorroboratedStratumAndTor(t *testing.T) {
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
			t.Errorf("stratum port %d = (%+v, %v)", port, got, ok)
		}
	}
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
			t.Errorf("tor port %d = (%+v, %v)", port, got, ok)
		}
	}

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
		{Kind: models.RuntimeKindNetConnect, Comm: "worker", Exe: "/tmp/worker", DestIP: "10.0.0.5", DestPort: 4444},
	}
	for i, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("negative[%d] matched %q: %+v", i, got.RuleID, evt)
		}
	}
}

func TestHelianAttackChainStagesExplicit(t *testing.T) {
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	runChain := func(t *testing.T, outbound models.RuntimeEvent, wantPrimary string, exactTwo bool) BehavioralAlert {
		t.Helper()
		engine := NewBehavioralEngine()
		fileless := models.RuntimeEvent{
			Kind:      models.RuntimeKindExec,
			HostID:    "helian-1",
			UID:       0,
			Comm:      "helper",
			Exe:       "/memfd:helian",
			Timestamp: base,
		}
		if m, ok := EvaluateEvent(&fileless); !ok || m.RuleID != RuleMemfdExec {
			t.Fatalf("fileless event primary = (%+v, %v)", m, ok)
		}
		if alerts := engine.ObserveRuntime("helian-1", fileless, nil, nil, base); len(alerts) != 0 {
			t.Fatalf("single fileless stage alerted: %+v", alerts)
		}
		outbound.HostID = "helian-1"
		outbound.Timestamp = base.Add(time.Second)
		primary, ok := EvaluateEvent(&outbound)
		if !ok || primary.RuleID != wantPrimary {
			t.Fatalf("outbound primary = (%q, %v), want %s", primary.RuleID, ok, wantPrimary)
		}
		alerts := engine.ObserveRuntime("helian-1", outbound, nil, nil, outbound.Timestamp)
		chain, found := alertByRule(alerts, RuleAgenticAttackChain)
		if !found {
			t.Fatalf("helian two-stage chain missing: %+v", alerts)
		}
		stages, _ := chain.Evidence["stages"].([]string)
		hasFileless := false
		hasOutbound := false
		for _, stage := range stages {
			if stage == StageFilelessExec || stage == "fileless_exec" {
				hasFileless = true
			}
			if stage == StageOutboundC2 || stage == "outbound_c2" {
				hasOutbound = true
			}
		}
		if !hasFileless || !hasOutbound {
			t.Fatalf("chain stages = %v, want %q and %q", stages, StageFilelessExec, StageOutboundC2)
		}
		if exactTwo && len(stages) != 2 {
			t.Fatalf("chain stages = %v, want exact 2 stages", stages)
		}
		return chain
	}

	t.Run("exact two stage chain", func(t *testing.T) {
		outbound := models.RuntimeEvent{
			Kind:     models.RuntimeKindNetConnect,
			Comm:     "redis-server",
			Exe:      "/usr/sbin/redis-server",
			DestIP:   "185.220.101.47",
			DestPort: 443,
		}
		runChain(t, outbound, RuleSuspiciousOutbound, true)
	})

	t.Run("crypto miner primary", func(t *testing.T) {
		outbound := models.RuntimeEvent{
			Kind:     models.RuntimeKindNetConnect,
			Comm:     "worker",
			Exe:      "/tmp/worker",
			Args:     "xmrig stratum+tcp://pool.example:3333",
			DestIP:   "185.220.101.47",
			DestPort: 9001,
		}
		runChain(t, outbound, RuleCryptoMiner, false)
	})

	t.Run("process masquerade primary", func(t *testing.T) {
		outbound := models.RuntimeEvent{
			Kind:     models.RuntimeKindNetConnect,
			Comm:     "redis-server",
			Exe:      "/memfd:xmrig",
			DestIP:   "185.220.101.47",
			DestPort: 9001,
		}
		runChain(t, outbound, RuleProcessMasquerade, false)
	})
}
