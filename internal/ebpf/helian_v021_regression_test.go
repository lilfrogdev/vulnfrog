package ebpf

import (
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// TestHelianV021Regression pins exact v0.21.x behavior for Helian runtime signals.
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

	if stage, ok := StageForRule(RuleMemfdExec); stage != "" || ok {
		t.Fatalf("StageForRule(%s) = (%q, %v), want (\"\", false)", RuleMemfdExec, stage, ok)
	}
	if stage, ok := StageForRule(RuleSuspiciousOutbound); stage != StageOutboundC2 || !ok {
		t.Fatalf("StageForRule(%s) = (%q, %v), want (%q, true)", RuleSuspiciousOutbound, stage, ok, StageOutboundC2)
	}

	engine := NewBehavioralEngine()
	alerts1 := engine.ObserveRuntime(hostID, execEvt, nil, nil, t0)
	alerts2 := engine.ObserveRuntime(hostID, connectEvt, nil, nil, t1)
	for _, alerts := range [][]BehavioralAlert{alerts1, alerts2} {
		if _, ok := alertByRule(alerts, RuleAgenticAttackChain); ok {
			t.Fatalf("unexpected %s alert in v0.21.x: %+v", RuleAgenticAttackChain, alerts)
		}
	}
}
