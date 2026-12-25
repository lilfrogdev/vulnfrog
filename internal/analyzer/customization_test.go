package analyzer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestSLADaysAndDueSoonWithPolicy(t *testing.T) {
	cases := []struct {
		name    string
		policy  *models.Policy
		sev     models.Severity
		kev     bool
		want    int
		dueSoon time.Duration
	}{
		{
			name:    "custom critical lower than kev caps kev deadline",
			policy:  policyWithSLA(models.SLAPolicy{KEV: 15, Critical: 10, High: 30, Medium: 90, Low: 180, DueSoon: 2}),
			sev:     models.SeverityCritical,
			kev:     true,
			want:    10,
			dueSoon: 2 * 24 * time.Hour,
		},
		{
			name:    "kev shorter than severity deadline wins",
			policy:  policyWithSLA(models.SLAPolicy{KEV: 15, Critical: 30, High: 30, Medium: 90, Low: 180, DueSoon: 7}),
			sev:     models.SeverityCritical,
			kev:     true,
			want:    15,
			dueSoon: 7 * 24 * time.Hour,
		},
		{
			name:    "custom high non kev",
			policy:  policyWithSLA(models.SLAPolicy{KEV: 5, Critical: 10, High: 12, Medium: 20, Low: 30, DueSoon: 3}),
			sev:     models.SeverityHigh,
			want:    12,
			dueSoon: 3 * 24 * time.Hour,
		},
		{
			name:    "info has no ordinary deadline even with custom policy",
			policy:  policyWithSLA(models.SLAPolicy{KEV: 5, Critical: 10, High: 12, Medium: 20, Low: 30, DueSoon: 3}),
			sev:     models.SeverityInfo,
			want:    0,
			dueSoon: 3 * 24 * time.Hour,
		},
		{
			name:    "info kev falls back to kev deadline",
			policy:  policyWithSLA(models.SLAPolicy{KEV: 4, Critical: 10, High: 12, Medium: 20, Low: 30, DueSoon: 3}),
			sev:     models.SeverityInfo,
			kev:     true,
			want:    4,
			dueSoon: 3 * 24 * time.Hour,
		},
		{
			name:    "default policy",
			policy:  nil,
			sev:     models.SeverityHigh,
			want:    30,
			dueSoon: 7 * 24 * time.Hour,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SLADaysForFindingWithPolicy(tc.sev, tc.kev, tc.policy); got != tc.want {
				t.Fatalf("SLADaysForFindingWithPolicy = %d, want %d", got, tc.want)
			}
			if got := SLADueSoonWindow(tc.policy); got != tc.dueSoon {
				t.Fatalf("SLADueSoonWindow = %v, want %v", got, tc.dueSoon)
			}
		})
	}
}

func policyWithSLA(sla models.SLAPolicy) *models.Policy {
	policy := models.DefaultPolicy("ws_1")
	policy.SLADays = &sla
	return &policy
}

func TestEnrichFindingComplianceWithPolicyDueSoonWindow(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	policy := policyWithSLA(models.SLAPolicy{KEV: 15, Critical: 10, High: 30, Medium: 90, Low: 180, DueSoon: 2})

	dueSoonWindow := models.Finding{
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		RuleID:      RuleComplianceEmptyPassword,
		Category:    models.CategoryCompliance,
		FirstSeenAt: now.Add(-9 * 24 * time.Hour),
	}
	EnrichFindingComplianceWithPolicy(&dueSoonWindow, policy, now, nil)
	if dueSoonWindow.SLADays != 10 {
		t.Fatalf("custom SLA days = %d, want 10", dueSoonWindow.SLADays)
	}
	if dueSoonWindow.SLAStatus != models.SLAStatusDueSoon {
		t.Fatalf("custom due soon status = %q, want %q", dueSoonWindow.SLAStatus, models.SLAStatusDueSoon)
	}
	if dueSoonWindow.SLADueAt == nil || !dueSoonWindow.SLADueAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("custom due at = %v, want %v", dueSoonWindow.SLADueAt, now.Add(24*time.Hour))
	}

	onTrack := models.Finding{
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		RuleID:      RuleComplianceEmptyPassword,
		Category:    models.CategoryCompliance,
		FirstSeenAt: now.Add(-5 * 24 * time.Hour),
	}
	EnrichFindingComplianceWithPolicy(&onTrack, policy, now, nil)
	if onTrack.SLAStatus != models.SLAStatusOnTrack {
		t.Fatalf("custom on track status = %q, want %q", onTrack.SLAStatus, models.SLAStatusOnTrack)
	}

	defaultFinding := models.Finding{
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		RuleID:      RuleComplianceEmptyPassword,
		Category:    models.CategoryCompliance,
		FirstSeenAt: now.Add(-9 * 24 * time.Hour),
	}
	EnrichFindingCompliance(&defaultFinding, now, nil)
	if defaultFinding.SLAStatus != models.SLAStatusOnTrack || defaultFinding.SLADays != 30 {
		t.Fatalf("default finding = days %d status %q, want 30/on_track", defaultFinding.SLADays, defaultFinding.SLAStatus)
	}

	info := models.Finding{
		Severity:    models.SeverityInfo,
		Status:      models.FindingStatusOpen,
		RuleID:      RuleComplianceMACDisabled,
		Category:    models.CategoryCompliance,
		FirstSeenAt: now.Add(-24 * time.Hour),
	}
	EnrichFindingComplianceWithPolicy(&info, policy, now, nil)
	if info.SLADays != 0 || info.SLADueAt != nil || info.SLAStatus != "" {
		t.Fatalf("info finding got sla days=%d due=%v status=%q, want none", info.SLADays, info.SLADueAt, info.SLAStatus)
	}
}

func TestAdditionalSensitivePortsAreAdditive(t *testing.T) {
	extra := sensitivePortSet([]int{0, -1, 65536, 8888})
	for _, port := range []int{3306, 5432, 6379, 27017, 9200, 2375, 11211, 5900} {
		if !isSensitivePortWithAdditional(port, extra) {
			t.Fatalf("built-in sensitive port %d lost coverage", port)
		}
	}
	if !isSensitivePortWithAdditional(8888, extra) {
		t.Fatal("additional port 8888 not treated as sensitive")
	}
	for _, port := range []int{0, -1, 65536, 8080} {
		if isSensitivePortWithAdditional(port, extra) {
			t.Fatalf("port %d unexpectedly treated as sensitive", port)
		}
	}
}

func TestAnalyzeAdditionalSensitivePortsInactiveFirewall(t *testing.T) {
	snap := models.Snapshot{
		ID:          "snap_1",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Facts: models.SnapshotFacts{
			Host:  models.HostMetadata{Hostname: "web1"},
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8888, Public: true}},
			Firewall: models.FirewallPosture{
				Backend:        "ufw",
				Active:         false,
				DefaultInbound: "allow",
			},
		},
	}

	defaultResult := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil)
	inactiveDefault := mustRule(t, defaultResult.Findings, RuleFirewallInactive)
	assertSeverity(t, inactiveDefault, models.SeverityHigh)
	assertNoRule(t, defaultResult.Findings, RuleExposureSensitive)
	if public := mustRule(t, defaultResult.Findings, RuleExposurePublicPort); public.Port != 8888 {
		t.Fatalf("default public finding port = %d, want 8888", public.Port)
	}

	policy := models.DefaultPolicy("ws_1")
	policy.AdditionalSensitivePorts = []int{8888}
	customResult := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
	inactiveCustom := mustRule(t, customResult.Findings, RuleFirewallInactive)
	assertSeverity(t, inactiveCustom, models.SeverityCritical)
	sensitivePorts, ok := inactiveCustom.Evidence["sensitive_ports"].([]string)
	if !ok || len(sensitivePorts) != 1 || sensitivePorts[0] != "8888/tcp" {
		t.Fatalf("sensitive ports evidence = %#v, want [8888/tcp]", inactiveCustom.Evidence["sensitive_ports"])
	}
	sensitive := mustRule(t, customResult.Findings, RuleExposureSensitive)
	assertSeverity(t, sensitive, models.SeverityCritical)
	if sensitive.Port != 8888 || sensitive.Service != "port-8888" {
		t.Fatalf("sensitive finding port/service = %d/%q, want 8888/port-8888", sensitive.Port, sensitive.Service)
	}
	if !strings.Contains(sensitive.Title, "8888") || !strings.Contains(sensitive.Description, "port-8888") {
		t.Fatalf("sensitive title/description missing sane port name: %q / %q", sensitive.Title, sensitive.Description)
	}
}

func TestAnalyzeAdditionalSensitivePortsExposureRules(t *testing.T) {
	policy := models.DefaultPolicy("ws_1")
	policy.AdditionalSensitivePorts = []int{8888}

	t.Run("exposed by firewall", func(t *testing.T) {
		snap := models.Snapshot{
			ID:          "snap_exposed",
			WorkspaceID: "ws_1",
			HostID:      "host_1",
			Facts: models.SnapshotFacts{
				Host:  models.HostMetadata{Hostname: "web1"},
				Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8888, Public: true}},
				Firewall: models.FirewallPosture{
					Backend:        "ufw",
					Active:         true,
					DefaultInbound: "deny",
					Rules: []models.FirewallRule{{
						Action: "allow", Direction: "in", Protocol: "tcp", Port: "8888", From: "0.0.0.0/0",
					}},
				},
			},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		sensitive := mustRule(t, result.Findings, RuleExposureSensitive)
		if sensitive.Port != 8888 || sensitive.Service != "port-8888" {
			t.Fatalf("sensitive finding = port %d service %q", sensitive.Port, sensitive.Service)
		}
		assertSeverity(t, sensitive, models.SeverityCritical)
		assertNoRule(t, result.Findings, RuleExposurePublicPort)
	})

	t.Run("bound publicly but blocked", func(t *testing.T) {
		snap := models.Snapshot{
			ID:          "snap_blocked",
			WorkspaceID: "ws_1",
			HostID:      "host_1",
			Facts: models.SnapshotFacts{
				Host:  models.HostMetadata{Hostname: "web1"},
				Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8888, Public: true}},
				Firewall: models.FirewallPosture{
					Backend:        "ufw",
					Active:         true,
					DefaultInbound: "deny",
				},
			},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		firewalled := mustRule(t, result.Findings, RuleExposureFirewalled)
		if firewalled.Port != 8888 || firewalled.Service != "port-8888" {
			t.Fatalf("firewalled finding = port %d service %q", firewalled.Port, firewalled.Service)
		}
		assertSeverity(t, firewalled, models.SeverityLow)
	})

	t.Run("bound publicly restricted to trusted network", func(t *testing.T) {
		snap := models.Snapshot{
			ID:          "snap_restricted",
			WorkspaceID: "ws_1",
			HostID:      "host_1",
			Facts: models.SnapshotFacts{
				Host:  models.HostMetadata{Hostname: "web1"},
				Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8888, Public: true}},
				Firewall: models.FirewallPosture{
					Backend:        "ufw",
					Active:         true,
					DefaultInbound: "deny",
					Rules: []models.FirewallRule{{
						Action: "allow", Direction: "in", Protocol: "tcp", Port: "8888", From: "10.0.0.0/8",
					}},
				},
			},
		}
		result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil)
		firewalled := mustRule(t, result.Findings, RuleExposureFirewalled)
		assertSeverity(t, firewalled, models.SeverityMedium)
	})
}

func TestDetectLogAnomaliesWithPolicyThreshold(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	events := func(count int) []models.SecurityLogEvent {
		out := make([]models.SecurityLogEvent, 0, count)
		for i := 0; i < count; i++ {
			out = append(out, models.SecurityLogEvent{Category: "ssh_failed", SrcIP: "203.0.113.9", Actor: "root"})
		}
		return out
	}

	threshold := 3
	policy := models.DefaultPolicy("ws_1")
	policy.SSHFailedThreshold = &threshold

	if findings := DetectLogAnomaliesWithPolicy("ws_1", baseHost(), events(2), &policy, now); len(findings) != 0 {
		t.Fatalf("2 failures produced findings with threshold 3: %+v", findings)
	}
	findings := DetectLogAnomaliesWithPolicy("ws_1", baseHost(), events(3), &policy, now)
	if len(findings) != 1 || findings[0].Evidence["failed_count"] != 3 {
		t.Fatalf("threshold 3 findings = %+v, want one with count 3", findings)
	}
	if len(DetectLogAnomalies("ws_1", baseHost(), events(3), now)) != 0 {
		t.Fatal("default threshold 10 should not flag 3 failures")
	}
}

func TestSSHBruteforceQuietWindowForPolicy(t *testing.T) {
	if got := SSHBruteforceQuietWindowForPolicy(nil); got != 24*time.Hour {
		t.Fatalf("default quiet window = %v, want 24h", got)
	}
	quiet := 48
	policy := models.DefaultPolicy("ws_1")
	policy.SSHQuietHours = &quiet
	if got := SSHBruteforceQuietWindowForPolicy(&policy); got != 48*time.Hour {
		t.Fatalf("custom quiet window = %v, want 48h", got)
	}
	invalid := 500
	policy.SSHQuietHours = &invalid
	if got := SSHBruteforceQuietWindowForPolicy(&policy); got != 24*time.Hour {
		t.Fatalf("invalid quiet window = %v, want default 24h", got)
	}
}
