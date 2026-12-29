package ebpf

import (
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// TestHelianV021Regression pins v0.22.0 Helian memfd + masquerade + outbound chain behavior.
func TestHelianV021Regression(t *testing.T) {
	if models.RuntimeKindNetConnect != "net_connect" {
		t.Fatalf("RuntimeKindNetConnect = %q, want net_connect", models.RuntimeKindNetConnect)
	}

	t0 := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(10 * time.Second)
	hostID := "host-helian"

	execEvt := models.RuntimeEvent{
		Kind:      models.RuntimeKindExec,
		HostID:    hostID,
		Hostname:  hostID + ".test",
		Timestamp: t0,
		Exe:       "/memfd:kworker (deleted)",
		Comm:      "kworker/u16:2",
	}
	execMatch, ok := EvaluateEvent(&execEvt)
	if !ok {
		t.Fatal("EvaluateEvent(execEvt) = false, want true")
	}
	if execMatch.RuleID != RuleMemfdExec || execMatch.Severity != models.SeverityCritical || execMatch.MITRETechnique != "T1620" {
		t.Fatalf("exec match = %+v, want %s/%s/T1620", execMatch, RuleMemfdExec, models.SeverityCritical)
	}
	if execEvt.RuleID != RuleMemfdExec || execEvt.Severity != models.SeverityCritical {
		t.Fatalf("execEvt mutation: rule=%q severity=%q", execEvt.RuleID, execEvt.Severity)
	}

	connectEvt := models.RuntimeEvent{
		Kind:      models.RuntimeKindNetConnect,
		HostID:    hostID,
		Hostname:  hostID + ".test",
		Timestamp: t1,
		Comm:      "redis-server",
		DestIP:    "198.51.100.42",
		DestPort:  443,
	}
	connectMatch, ok := EvaluateEvent(&connectEvt)
	if !ok {
		t.Fatal("EvaluateEvent(connectEvt) = false, want true")
	}
	if connectMatch.RuleID != RuleSuspiciousOutbound || connectMatch.Severity != models.SeverityHigh || connectMatch.MITRETechnique != "T1071" {
		t.Fatalf("connect match = %+v, want %s/%s/T1071", connectMatch, RuleSuspiciousOutbound, models.SeverityHigh)
	}
	if connectEvt.RuleID != RuleSuspiciousOutbound || connectEvt.Severity != models.SeverityHigh {
		t.Fatalf("connectEvt mutation: rule=%q severity=%q", connectEvt.RuleID, connectEvt.Severity)
	}

	if stage, ok := StageForRule(RuleMemfdExec); stage != StageFilelessExec || !ok {
		t.Fatalf("StageForRule(%s) = (%q, %v), want (%q, true)", RuleMemfdExec, stage, ok, StageFilelessExec)
	}
	if stage, ok := StageForRule(RuleSuspiciousOutbound); stage != StageOutboundC2 || !ok {
		t.Fatalf("StageForRule(%s) = (%q, %v), want (%q, true)", RuleSuspiciousOutbound, stage, ok, StageOutboundC2)
	}

	// Helian kworker memfd exec records fileless_exec + masquerade, chaining to 3 stages on outbound C2.
	helianEngine := NewBehavioralEngine()
	helianAlerts1 := helianEngine.ObserveRuntime(hostID, execEvt, nil, nil, t0)
	if _, ok := alertByRule(helianAlerts1, RuleAgenticAttackChain); ok {
		t.Fatalf("unexpected %s alert on single observation: %+v", RuleAgenticAttackChain, helianAlerts1)
	}
	helianAlerts2 := helianEngine.ObserveRuntime(hostID, connectEvt, nil, nil, t1)
	helianChain, ok := alertByRule(helianAlerts2, RuleAgenticAttackChain)
	if !ok {
		t.Fatalf("expected 3-stage %s alert on Helian sequence, got %+v", RuleAgenticAttackChain, helianAlerts2)
	}
	wantHelianStages := []string{StageFilelessExec, StageMasquerade, StageOutboundC2}
	if !reflect.DeepEqual(helianChain.Evidence["stages"], wantHelianStages) {
		t.Fatalf("helian chain stages = %#v, want %#v", helianChain.Evidence["stages"], wantHelianStages)
	}

	// Neutral-comm memfd exec contributes only fileless_exec, forming a strict 2-stage chain on outbound.
	neutralExec := models.RuntimeEvent{
		Kind:      models.RuntimeKindExec,
		HostID:    "host-neutral",
		Hostname:  "host-neutral.test",
		Timestamp: t0,
		Exe:       "/memfd:payload (deleted)",
		Comm:      "app-worker",
	}
	neutralConnect := connectEvt
	neutralConnect.HostID = "host-neutral"
	neutralConnect.Hostname = "host-neutral.test"
	neutralEngine := NewBehavioralEngine()
	neutralAlerts1 := neutralEngine.ObserveRuntime("host-neutral", neutralExec, nil, nil, t0)
	if _, ok := alertByRule(neutralAlerts1, RuleAgenticAttackChain); ok {
		t.Fatalf("unexpected %s alert on single fileless stage: %+v", RuleAgenticAttackChain, neutralAlerts1)
	}
	neutralAlerts2 := neutralEngine.ObserveRuntime("host-neutral", neutralConnect, nil, nil, t1)
	neutralChain, ok := alertByRule(neutralAlerts2, RuleAgenticAttackChain)
	if !ok {
		t.Fatalf("expected 2-stage %s alert on neutral memfd + outbound, got %+v", RuleAgenticAttackChain, neutralAlerts2)
	}
	wantNeutralStages := []string{StageFilelessExec, StageOutboundC2}
	if !reflect.DeepEqual(neutralChain.Evidence["stages"], wantNeutralStages) {
		t.Fatalf("neutral chain stages = %#v, want %#v", neutralChain.Evidence["stages"], wantNeutralStages)
	}
}
