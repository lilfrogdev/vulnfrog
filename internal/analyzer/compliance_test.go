package analyzer

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func complianceInt(value int) *int { return &value }

func TestControlsForRule(t *testing.T) {
	cases := []struct {
		rule     string
		category string
		want     []string
	}{
		{RuleFirewallInactive, "", []string{"SC-7", "CM-7"}},
		{RuleFirewallDefaultAllow, "", []string{"SC-7", "CM-7"}},
		{RuleExposureSensitive, "", []string{"SC-7", "CM-7", "AC-3"}},
		{RuleExposureFirewalled, "", []string{"CM-7", "SC-7"}},
		{RuleExposurePublicPort, "", []string{"CM-7", "SC-7"}},
		{RuleSSHRootLogin, "", []string{"IA-2", "AC-6", "CM-6"}},
		{RuleSSHPasswordAuth, "", []string{"IA-2", "IA-5"}},
		{RuleSSHEmptyPasswords, "", []string{"IA-5", "IA-2"}},
		{RuleDockerPrivileged, "", []string{"AC-6", "CM-7", "SC-39"}},
		{RuleDockerSockMount, "", []string{"AC-6", "SC-39"}},
		{RuleDockerRootUser, "", []string{"AC-6", "CM-6"}},
		{RuleDockerHostNamespace, "", []string{"SC-39", "CM-7"}},
		{RuleTLSExpired, "", []string{"SC-8", "SC-12"}},
		{RuleTLSExpiringSoon, "", []string{"SC-12", "SC-8"}},
		{RuleTLSSelfSigned, "", []string{"SC-12", "IA-3"}},
		{RuleTLSLegacyProtocol, "", []string{"SC-8", "SC-13"}},
		{RuleTLSWeakKey, "", []string{"SC-12", "SC-13"}},
		{RuleCryptoNoPQCKex, "", []string{"SC-13", "SC-8"}},
		{RuleCVEPackage, "", []string{"RA-5", "SI-2"}},
		{RuleToxicPublicDocker, "", []string{"AC-6", "SC-7", "SC-39", "RA-5"}},
		{RuleToxicPublicService, "", []string{"RA-5", "SI-2", "SC-7"}},
		{RuleToxicPublicSSH, "", []string{"IA-2", "AC-6", "SC-7"}},
		{RuleComplianceFIPSDisabled, "", []string{"SC-13"}},
		{RuleComplianceAuditdInactive, "", []string{"AU-2", "AU-12"}},
		{RuleComplianceASLRWeak, "", []string{"SI-16", "CM-6"}},
		{RuleComplianceMACDisabled, "", []string{"AC-3", "CM-6"}},
		{RuleComplianceTimeSyncMissing, "", []string{"AU-8"}},
		{RuleComplianceUID0Extra, "", []string{"AC-2", "IA-2"}},
		{RuleComplianceEmptyPassword, "", []string{"IA-5"}},
		{RuleComplianceSSHWeakCrypto, "", []string{"SC-13", "SC-8"}},
		{RuleComplianceAutoUpdatesMissing, "", []string{"SI-2"}},
		{RuleComplianceFapolicydInactive, "", []string{"CM-7(5)", "CM-7"}},
		{RuleComplianceFapolicydPermissive, "", []string{"CM-7(5)", "CM-7"}},
		{RuleRuntimeReverseShell, "", []string{"SI-4", "SC-7"}},
		{RuleRuntimeContainerEscape, "", []string{"SI-4", "AC-6", "SC-39"}},
		{RuleRuntimeMemfdExec, "", []string{"SI-4", "SI-7"}},
		{RuleRuntimeCryptoMiner, "", []string{"SI-4"}},
		{RuleRuntimeCredentialAccess, "", []string{"SI-4", "IA-5", "AC-6"}},
		{RuleRuntimeUnexpectedPrivEsc, "", []string{"SI-4", "AC-6"}},
		{RuleRuntimeSuspiciousOutbound, "", []string{"SI-4", "SC-7"}},
		{RuleRuntimeAgenticReconBurst, "", []string{"SI-4", "AU-6"}},
		{RuleRuntimeAgenticExploitLoop, "", []string{"SI-4", "IR-4"}},
		{RuleRuntimeOffensiveTooling, "", []string{"SI-4", "IR-4"}},
		{RuleRuntimeAgenticAttackChain, "", []string{"SI-4", "IR-4", "AU-6"}},
		{RuleRuntimeCanaryAccess, "", []string{"SI-4", "AC-6", "IR-4"}},
	}
	for _, tc := range cases {
		if got := ControlsForRule(tc.rule, tc.category); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ControlsForRule(%q) = %v, want %v", tc.rule, got, tc.want)
		}
	}

	fallbacks := []struct {
		category string
		want     []string
	}{
		{"exposure", []string{"SC-7", "CM-7"}},
		{"firewall", []string{"SC-7"}},
		{"ssh", []string{"IA-2", "AC-6"}},
		{"docker", []string{"AC-6", "SC-39"}},
		{"tls", []string{"SC-8", "SC-12"}},
		{"cve", []string{"RA-5", "SI-2"}},
		{"toxic_combo", []string{"RA-5", "SC-7"}},
		{"compliance", []string{"CM-6"}},
		{"runtime", []string{"SI-4"}},
	}
	for _, tc := range fallbacks {
		if got := ControlsForRule("some-new-rule", tc.category); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("category fallback %q = %v, want %v", tc.category, got, tc.want)
		}
	}
	if got := ControlsForRule("unknown", "unknown"); len(got) != 0 {
		t.Errorf("unknown controls = %v, want empty", got)
	}

	first := ControlsForRule(RuleFirewallInactive, "")
	first[0] = "tampered"
	if got := ControlsForRule(RuleFirewallInactive, ""); got[0] != "SC-7" {
		t.Fatalf("ControlsForRule returns shared slice: %v", got)
	}
}

func weakCompliancePosture() *models.CompliancePosture {
	return &models.CompliancePosture{
		FIPSEnabled:           false,
		AuditdActive:          false,
		MACFramework:          "none",
		MACMode:               "disabled",
		Sysctls:               models.SysctlHardening{ASLR: complianceInt(0)},
		ExtraUID0Accounts:     []string{"toor"},
		EmptyPasswordAccounts: 2,
		WeakSSHCrypto:         []string{"diffie-hellman-group1-sha1"},
		TimeSyncActive:        false,
		AutoUpdatesEnabled:    false,
	}
}

func hardenedCompliancePosture() *models.CompliancePosture {
	return &models.CompliancePosture{
		FIPSEnabled:        true,
		AuditdActive:       true,
		MACFramework:       "selinux",
		MACMode:            "enforcing",
		Sysctls:            models.SysctlHardening{ASLR: complianceInt(2)},
		TimeSyncActive:     true,
		AutoUpdatesEnabled: true,
	}
}

func complianceSeverities(findings []models.Finding) map[string]models.Severity {
	out := make(map[string]models.Severity, len(findings))
	for _, finding := range findings {
		out[finding.RuleID] = finding.Severity
	}
	return out
}

func TestEvaluateComplianceFindings(t *testing.T) {
	host := models.Host{ID: "host_1", Hostname: "web1"}
	snap := models.Snapshot{ID: "snap_1", Facts: models.SnapshotFacts{Compliance: weakCompliancePosture()}}

	if got := EvaluateComplianceFindings("ws", host, models.Snapshot{ID: "snap"}, models.DefaultPolicy("ws"), nil); got != nil {
		t.Fatalf("nil compliance posture = %v, want nil", got)
	}

	standard := EvaluateComplianceFindings("ws", host, snap, models.DefaultPolicy("ws"), nil)
	wantStandard := map[string]models.Severity{
		RuleComplianceFIPSDisabled:       models.SeverityInfo,
		RuleComplianceAuditdInactive:     models.SeverityMedium,
		RuleComplianceASLRWeak:           models.SeverityHigh,
		RuleComplianceMACDisabled:        models.SeverityLow,
		RuleComplianceTimeSyncMissing:    models.SeverityLow,
		RuleComplianceUID0Extra:          models.SeverityHigh,
		RuleComplianceEmptyPassword:      models.SeverityCritical,
		RuleComplianceSSHWeakCrypto:      models.SeverityMedium,
		RuleComplianceAutoUpdatesMissing: models.SeverityLow,
	}
	if got := complianceSeverities(standard); !reflect.DeepEqual(got, wantStandard) {
		t.Fatalf("standard severities = %v, want %v", got, wantStandard)
	}
	for _, finding := range standard {
		if finding.Category != models.CategoryCompliance {
			t.Fatalf("category = %q, want compliance", finding.Category)
		}
		if finding.RemediationCmd != "" {
			t.Fatalf("%s remediation command = %q, want empty", finding.RuleID, finding.RemediationCmd)
		}
		if !reflect.DeepEqual(finding.Controls, ControlsForRule(finding.RuleID, string(models.CategoryCompliance))) {
			t.Fatalf("%s controls = %v", finding.RuleID, finding.Controls)
		}
		if finding.Fingerprint != Fingerprint(host.ID, finding.RuleID) {
			t.Fatalf("%s fingerprint = %q, want host+rule", finding.RuleID, finding.Fingerprint)
		}
	}

	fedRAMP := models.DefaultPolicy("ws")
	fedRAMP.FedRAMPMode = true
	strict := complianceSeverities(EvaluateComplianceFindings("ws", host, snap, fedRAMP, nil))
	wantStrict := map[string]models.Severity{
		RuleComplianceFIPSDisabled:       models.SeverityMedium,
		RuleComplianceAuditdInactive:     models.SeverityHigh,
		RuleComplianceASLRWeak:           models.SeverityHigh,
		RuleComplianceMACDisabled:        models.SeverityMedium,
		RuleComplianceTimeSyncMissing:    models.SeverityMedium,
		RuleComplianceUID0Extra:          models.SeverityHigh,
		RuleComplianceEmptyPassword:      models.SeverityCritical,
		RuleComplianceSSHWeakCrypto:      models.SeverityHigh,
		RuleComplianceAutoUpdatesMissing: models.SeverityLow,
	}
	if !reflect.DeepEqual(strict, wantStrict) {
		t.Fatalf("fedramp severities = %v, want %v", strict, wantStrict)
	}

	high := models.DefaultPolicy("ws")
	high.ComplianceBaseline = models.BaselineFedRAMPHigh
	if got := complianceSeverities(EvaluateComplianceFindings("ws", host, snap, high, nil))[RuleComplianceFIPSDisabled]; got != models.SeverityHigh {
		t.Fatalf("fedramp high FIPS severity = %q, want high", got)
	}

	hardenedSnap := models.Snapshot{ID: "snap_2", Facts: models.SnapshotFacts{Compliance: hardenedCompliancePosture()}}
	if got := EvaluateComplianceFindings("ws", host, hardenedSnap, models.DefaultPolicy("ws"), nil); len(got) != 0 {
		t.Fatalf("hardened findings = %+v, want none", got)
	}

	partial := &models.CompliancePosture{FIPSEnabled: true, AuditdActive: true, MACFramework: "apparmor", MACMode: "enforcing", Sysctls: models.SysctlHardening{ASLR: complianceInt(1)}, TimeSyncActive: true, AutoUpdatesEnabled: true}
	partialSnap := models.Snapshot{ID: "snap_3", Facts: models.SnapshotFacts{Compliance: partial}}
	partialFindings := complianceSeverities(EvaluateComplianceFindings("ws", host, partialSnap, models.DefaultPolicy("ws"), nil))
	if len(partialFindings) != 1 || partialFindings[RuleComplianceASLRWeak] != models.SeverityMedium {
		t.Fatalf("partial ASLR findings = %v, want single medium ASLR", partialFindings)
	}

	now := time.Now().UTC()
	suppressions := []models.Suppression{
		{Fingerprint: Fingerprint(host.ID, RuleComplianceAuditdInactive)},
		{Fingerprint: Fingerprint("other_host", RuleComplianceMACDisabled)},
		{Fingerprint: Fingerprint(host.ID, RuleComplianceAutoUpdatesMissing), ExpiresAt: &now},
	}
	suppressed := EvaluateComplianceFindings("ws", host, snap, models.DefaultPolicy("ws"), suppressions)
	statuses := make(map[string]models.FindingStatus, len(suppressed))
	for _, finding := range suppressed {
		statuses[finding.RuleID] = finding.Status
	}
	if statuses[RuleComplianceAuditdInactive] != models.FindingStatusSuppressed {
		t.Fatalf("auditd status = %q, want suppressed", statuses[RuleComplianceAuditdInactive])
	}
	if statuses[RuleComplianceMACDisabled] != models.FindingStatusOpen {
		t.Fatalf("mac status = %q, want open (other host)", statuses[RuleComplianceMACDisabled])
	}
	if statuses[RuleComplianceAutoUpdatesMissing] != models.FindingStatusOpen {
		t.Fatalf("auto updates status = %q, want open (expired)", statuses[RuleComplianceAutoUpdatesMissing])
	}

	again := EvaluateComplianceFindings("ws", host, snap, models.DefaultPolicy("ws"), nil)
	firstPrints := make(map[string]string, len(standard))
	for _, finding := range standard {
		firstPrints[finding.RuleID] = finding.Fingerprint
	}
	for _, finding := range again {
		if firstPrints[finding.RuleID] != finding.Fingerprint {
			t.Fatalf("%s fingerprint not deterministic", finding.RuleID)
		}
	}
}

func fapolicydPolicy(fapolicy, baseline string) models.Policy {
	policy := models.DefaultPolicy("ws")
	policy.FapolicydPolicy = fapolicy
	policy.ComplianceBaseline = baseline
	return policy
}

func evaluateFapolicyd(t *testing.T, host models.Host, policy models.Policy, mode, integrity string) map[string]models.Finding {
	t.Helper()
	posture := hardenedCompliancePosture()
	posture.FapolicydMode = mode
	posture.FapolicydIntegrity = integrity
	snap := models.Snapshot{ID: "snap", Facts: models.SnapshotFacts{Compliance: posture}}
	out := make(map[string]models.Finding)
	for _, finding := range EvaluateComplianceFindings("ws", host, snap, policy, nil) {
		if strings.HasPrefix(finding.RuleID, "compliance-fapolicyd-") {
			out[finding.RuleID] = finding
		}
	}
	return out
}

func TestFapolicydHelpers(t *testing.T) {
	if got := effectiveFapolicydPolicy(models.Policy{}); got != models.FapolicydPolicyAuto {
		t.Fatalf("empty policy = %q, want auto", got)
	}
	if got := effectiveFapolicydPolicy(models.Policy{FapolicydPolicy: "  REQUIRED  "}); got != models.FapolicydPolicyRequired {
		t.Fatalf("normalized policy = %q, want required", got)
	}

	if !isLinuxComplianceHost(models.Host{}, models.Snapshot{}) {
		t.Fatal("unset OS should be treated as Linux")
	}
	if isLinuxComplianceHost(models.Host{OS: "darwin"}, models.Snapshot{}) {
		t.Fatal("darwin host should not be Linux")
	}
	linuxSnap := models.Snapshot{Facts: models.SnapshotFacts{Host: models.HostMetadata{OS: "Linux"}}}
	if !isLinuxComplianceHost(models.Host{OS: "darwin"}, linuxSnap) {
		t.Fatal("snapshot Linux OS should override host OS")
	}

	for _, distro := range []string{"rhel", "Red Hat Enterprise Linux", "redhat", "rocky", "almalinux", "alma", "centos", "oracle", "ol", "ol8", "OL9"} {
		if !isRHELFamilyHost(models.Host{Distro: distro}, models.Snapshot{}) {
			t.Errorf("%q not recognized as RHEL family", distro)
		}
	}
	for _, distro := range []string{"ubuntu", "debian", "solaris", "darwin", "windows"} {
		if isRHELFamilyHost(models.Host{Distro: distro}, models.Snapshot{}) {
			t.Errorf("%q incorrectly recognized as RHEL family", distro)
		}
	}
}

func TestEvaluateFapolicydFindings(t *testing.T) {
	rhel := models.Host{ID: "h-rhel", Hostname: "rhel", OS: "linux", Distro: "rhel"}
	ubuntu := models.Host{ID: "h-ubuntu", Hostname: "ubuntu", OS: "linux", Distro: "ubuntu"}
	darwin := models.Host{ID: "h-mac", Hostname: "mac", OS: "darwin"}

	cases := []struct {
		name      string
		host      models.Host
		mode      string
		integrity string
		policy    models.Policy
		wantRule  string
		wantSev   models.Severity
	}{
		{"off suppresses inactive", rhel, "absent", "", fapolicydPolicy(models.FapolicydPolicyOff, models.BaselineFedRAMPHigh), "", ""},
		{"off suppresses permissive", rhel, "permissive", "none", fapolicydPolicy(models.FapolicydPolicyOff, models.BaselineFedRAMPHigh), "", ""},

		{"auto standard rhel absent", rhel, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineStandard), "", ""},
		{"auto standard ubuntu absent", ubuntu, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineStandard), "", ""},

		{"auto moderate rhel absent", rhel, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"auto moderate rhel disabled", rhel, "disabled", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"auto moderate rocky", models.Host{Distro: "rocky", OS: "linux"}, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"auto moderate almalinux", models.Host{Distro: "almalinux", OS: "linux"}, "disabled", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"auto moderate centos", models.Host{Distro: "centos", OS: "linux"}, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"auto moderate oracle", models.Host{Distro: "oracle", OS: "linux"}, "", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"auto moderate ol8", models.Host{Distro: "ol8", OS: "linux"}, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"auto high rhel absent", rhel, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPHigh), RuleComplianceFapolicydInactive, models.SeverityHigh},
		{"auto high rhel disabled", rhel, "disabled", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPHigh), RuleComplianceFapolicydInactive, models.SeverityHigh},

		{"auto moderate ubuntu absent", ubuntu, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), "", ""},
		{"auto moderate debian disabled", models.Host{Distro: "debian", OS: "linux"}, "disabled", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), "", ""},
		{"auto high ubuntu absent", ubuntu, "absent", "", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPHigh), "", ""},

		{"auto rhel enforcing sha256", rhel, "enforcing", "sha256", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), "", ""},
		{"auto rhel enforcing size", rhel, "enforcing", "size", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPModerate), "", ""},

		{"auto standard ubuntu permissive", ubuntu, "permissive", "sha256", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineStandard), RuleComplianceFapolicydPermissive, models.SeverityMedium},
		{"auto high rhel permissive", rhel, "permissive", "sha256", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPHigh), RuleComplianceFapolicydPermissive, models.SeverityMedium},
		{"auto high rhel enforcing none", rhel, "enforcing", "none", fapolicydPolicy(models.FapolicydPolicyAuto, models.BaselineFedRAMPHigh), RuleComplianceFapolicydPermissive, models.SeverityMedium},

		{"required ubuntu absent", ubuntu, "absent", "", fapolicydPolicy(models.FapolicydPolicyRequired, models.BaselineStandard), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"required ubuntu disabled", ubuntu, "disabled", "", fapolicydPolicy(models.FapolicydPolicyRequired, models.BaselineStandard), RuleComplianceFapolicydInactive, models.SeverityMedium},
		{"required ubuntu high absent", ubuntu, "absent", "", fapolicydPolicy(models.FapolicydPolicyRequired, models.BaselineFedRAMPHigh), RuleComplianceFapolicydInactive, models.SeverityHigh},
		{"required darwin absent", darwin, "absent", "", fapolicydPolicy(models.FapolicydPolicyRequired, models.BaselineFedRAMPHigh), "", ""},
		{"required rhel permissive", rhel, "permissive", "size", fapolicydPolicy(models.FapolicydPolicyRequired, models.BaselineFedRAMPModerate), RuleComplianceFapolicydPermissive, models.SeverityMedium},
		{"required rhel enforcing none", rhel, "enforcing", "none", fapolicydPolicy(models.FapolicydPolicyRequired, models.BaselineFedRAMPModerate), RuleComplianceFapolicydPermissive, models.SeverityMedium},
		{"required rhel enforcing sha256", rhel, "enforcing", "sha256", fapolicydPolicy(models.FapolicydPolicyRequired, models.BaselineFedRAMPHigh), "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateFapolicyd(t, tc.host, tc.policy, tc.mode, tc.integrity)
			if tc.wantRule == "" {
				if len(got) != 0 {
					t.Fatalf("findings = %v, want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("findings = %v, want only %s", got, tc.wantRule)
			}
			finding, ok := got[tc.wantRule]
			if !ok {
				t.Fatalf("missing %s in %v", tc.wantRule, got)
			}
			if finding.Severity != tc.wantSev {
				t.Errorf("severity = %q, want %q", finding.Severity, tc.wantSev)
			}
			if !reflect.DeepEqual(finding.Controls, []string{"CM-7(5)", "CM-7"}) {
				t.Errorf("controls = %v, want CM-7(5)/CM-7", finding.Controls)
			}
			if finding.RemediationCmd != "" {
				t.Errorf("remediation cmd = %q, want empty", finding.RemediationCmd)
			}
			for _, key := range []string{"fapolicyd_mode", "fapolicyd_integrity", "fapolicyd_policy", "baseline"} {
				if _, ok := finding.Evidence[key]; !ok {
					t.Errorf("evidence missing %q: %v", key, finding.Evidence)
				}
			}
			if !strings.Contains(finding.Remediation, "fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && fapolicyd-cli --update") {
				t.Errorf("remediation does not mention trusting the agent: %q", finding.Remediation)
			}
		})
	}
}

func TestCompliancePostureScoreCalibration(t *testing.T) {
	findings := []models.Finding{
		{Severity: models.SeverityInfo, Category: models.CategoryCompliance, Status: models.FindingStatusOpen},
		{Severity: models.SeverityLow, Category: models.CategoryCompliance, Status: models.FindingStatusOpen},
		{Severity: models.SeverityMedium, Category: models.CategoryCompliance, Status: models.FindingStatusOpen},
	}
	if score := ComputePostureScore(findings); score < 90 {
		t.Fatalf("hardened non-FIPS score = %d, want >= 90", score)
	}
	if score := ComputePostureScore(nil); score != 100 {
		t.Fatalf("empty score = %d, want 100", score)
	}
	var criticals []models.Finding
	for i := 0; i < 6; i++ {
		criticals = append(criticals, models.Finding{Severity: models.SeverityCritical, Category: models.CategoryCompliance, Status: models.FindingStatusOpen})
	}
	if score := ComputePostureScore(criticals); score != 75 {
		t.Fatalf("compliance critical cap score = %d, want 75", score)
	}
}

func TestComputePostureScoreRuntimeCapsBounded(t *testing.T) {
	cases := []struct {
		name     string
		severity models.Severity
		want     int
	}{
		{"runtime critical burst", models.SeverityCritical, 48},
		{"runtime high burst", models.SeverityHigh, 70},
	}
	for _, tc := range cases {
		findings := make([]models.Finding, 0, 100)
		for range 100 {
			findings = append(findings, models.Finding{
				RuleID:   RuleRuntimeReverseShell,
				Severity: tc.severity,
				Category: models.CategoryRuntime,
				Status:   models.FindingStatusOpen,
			})
		}
		if score := ComputePostureScore(findings); score != tc.want {
			t.Fatalf("%s score = %d, want bounded runtime cap score %d", tc.name, score, tc.want)
		}
	}
}

func TestComputePostureScoreRuntimeImpact(t *testing.T) {
	staticCritical := []models.Finding{{Severity: models.SeverityCritical, Category: models.CategoryExposure, Status: models.FindingStatusOpen}}
	runtimeCritical := []models.Finding{{RuleID: RuleRuntimeReverseShell, Severity: models.SeverityCritical, Category: models.CategoryRuntime, Status: models.FindingStatusOpen}}
	if got, want := ComputePostureScore(runtimeCritical), ComputePostureScore(staticCritical); got >= want {
		t.Fatalf("runtime critical score = %d, want below static direct score %d", got, want)
	}

	staticHigh := []models.Finding{{Severity: models.SeverityHigh, Category: models.CategoryExposure, Status: models.FindingStatusOpen}}
	runtimeHigh := []models.Finding{{RuleID: RuleRuntimeSuspiciousOutbound, Severity: models.SeverityHigh, Category: models.CategoryRuntime, Status: models.FindingStatusOpen}}
	if got, want := ComputePostureScore(runtimeHigh), ComputePostureScore(staticHigh); got >= want {
		t.Fatalf("runtime high score = %d, want below static direct score %d", got, want)
	}

	ignored := []models.Finding{
		{RuleID: RuleRuntimeReverseShell, Severity: models.SeverityCritical, Category: models.CategoryRuntime, Status: models.FindingStatusSuppressed},
		{RuleID: RuleRuntimeCryptoMiner, Severity: models.SeverityHigh, Category: models.CategoryRuntime, Status: models.FindingStatusResolved},
	}
	if score := ComputePostureScore(ignored); score != 100 {
		t.Fatalf("suppressed/resolved runtime score = %d, want 100", score)
	}
}

func TestAnalyzeComplianceFindings(t *testing.T) {
	analyzer := New(nil)
	host := models.Host{ID: "host_1", Hostname: "web1"}
	policy := models.DefaultPolicy("ws")

	plain := analyzer.Analyze(context.Background(), "ws", host, models.Snapshot{ID: "snap_1"}, nil, policy, nil)
	for _, finding := range plain.Findings {
		if finding.Category == models.CategoryCompliance {
			t.Fatalf("unexpected compliance finding without posture: %s", finding.RuleID)
		}
	}
	firewall := ruleFindings(plain.Findings, RuleFirewallInactive)
	if len(firewall) != 1 || !reflect.DeepEqual(firewall[0].Controls, []string{"SC-7", "CM-7"}) {
		t.Fatalf("firewall finding controls = %+v", firewall)
	}

	posture := hardenedCompliancePosture()
	posture.FIPSEnabled = false
	posture.AuditdActive = false
	snap := models.Snapshot{ID: "snap_2", Facts: models.SnapshotFacts{Compliance: posture}}
	result := analyzer.Analyze(context.Background(), "ws", host, snap, nil, policy, nil)
	if len(ruleFindings(result.Findings, RuleComplianceFIPSDisabled)) != 1 {
		t.Fatalf("compliance findings missing: %+v", result.Findings)
	}
	if result.PostureScore >= plain.PostureScore {
		t.Fatalf("compliance penalty did not apply: %d vs %d", result.PostureScore, plain.PostureScore)
	}
}

func TestEnrichFindingCompliance(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		finding    models.Finding
		wantDays   int
		wantStatus string
		wantDue    bool
	}{
		{
			name:       "kev urgent",
			finding:    models.Finding{Severity: models.SeverityCritical, KEV: true, FirstSeenAt: now.Add(-time.Hour)},
			wantDays:   15,
			wantStatus: models.SLAStatusKEVUrgent,
			wantDue:    true,
		},
		{
			name:       "critical overdue",
			finding:    models.Finding{Severity: models.SeverityCritical, FirstSeenAt: now.Add(-40 * 24 * time.Hour)},
			wantDays:   30,
			wantStatus: models.SLAStatusOverdue,
			wantDue:    true,
		},
		{
			name:       "high due soon",
			finding:    models.Finding{Severity: models.SeverityHigh, FirstSeenAt: now.Add(-28 * 24 * time.Hour)},
			wantDays:   30,
			wantStatus: models.SLAStatusDueSoon,
			wantDue:    true,
		},
		{
			name:       "medium on track",
			finding:    models.Finding{Severity: models.SeverityMedium, FirstSeenAt: now.Add(-time.Hour)},
			wantDays:   90,
			wantStatus: models.SLAStatusOnTrack,
			wantDue:    true,
		},
		{
			name:       "low on track",
			finding:    models.Finding{Severity: models.SeverityLow, FirstSeenAt: now.Add(-time.Hour)},
			wantDays:   180,
			wantStatus: models.SLAStatusOnTrack,
			wantDue:    true,
		},
		{
			name:       "info clears",
			finding:    models.Finding{Severity: models.SeverityInfo, SLADays: 30, SLAStatus: models.SLAStatusOnTrack, FirstSeenAt: now.Add(-time.Hour)},
			wantDays:   0,
			wantStatus: "",
			wantDue:    false,
		},
		{
			name:       "zero first seen clears",
			finding:    models.Finding{Severity: models.SeverityCritical, SLADays: 30, SLAStatus: models.SLAStatusOverdue},
			wantDays:   0,
			wantStatus: "",
			wantDue:    false,
		},
		{
			name:       "resolved clears status",
			finding:    models.Finding{Severity: models.SeverityCritical, Status: models.FindingStatusResolved, FirstSeenAt: now.Add(-40 * 24 * time.Hour)},
			wantDays:   30,
			wantStatus: "",
			wantDue:    true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			finding := tc.finding
			EnrichFindingCompliance(&finding, now, nil)
			if finding.SLADays != tc.wantDays {
				t.Fatalf("SLADays = %d, want %d", finding.SLADays, tc.wantDays)
			}
			if finding.SLAStatus != tc.wantStatus {
				t.Fatalf("SLAStatus = %q, want %q", finding.SLAStatus, tc.wantStatus)
			}
			if tc.wantDue {
				if finding.SLADueAt == nil {
					t.Fatal("SLADueAt = nil, want value")
				}
				wantDue := finding.FirstSeenAt.UTC().Add(time.Duration(tc.wantDays) * 24 * time.Hour)
				if !finding.SLADueAt.Equal(wantDue) {
					t.Fatalf("SLADueAt = %v, want %v", finding.SLADueAt, wantDue)
				}
			} else if finding.SLADueAt != nil {
				t.Fatalf("SLADueAt = %v, want nil", finding.SLADueAt)
			}
		})
	}

	evidenceKEV := models.Finding{Severity: models.SeverityMedium, Evidence: map[string]any{"kev": true}, FirstSeenAt: now}
	EnrichFindingCompliance(&evidenceKEV, now, nil)
	if !evidenceKEV.KEV || evidenceKEV.SLADays != 15 {
		t.Fatalf("evidence KEV = %+v, want KEV with 15 day SLA", evidenceKEV)
	}

	var checked []string
	cveKEV := models.Finding{Severity: models.SeverityHigh, CVEIDs: []string{"CVE-2024-1111"}, FirstSeenAt: now}
	EnrichFindingCompliance(&cveKEV, now, func(cveID string) bool {
		checked = append(checked, cveID)
		return cveID == "CVE-2024-1111"
	})
	if !cveKEV.KEV || cveKEV.SLADays != 15 || len(checked) != 1 {
		t.Fatalf("cve KEV = %+v (checked %v), want KEV with 15 day SLA", cveKEV, checked)
	}

	controlled := models.Finding{RuleID: RuleSSHRootLogin, Category: models.CategorySSH, Severity: models.SeverityHigh, FirstSeenAt: now}
	EnrichFindingCompliance(&controlled, now, nil)
	if !reflect.DeepEqual(controlled.Controls, []string{"IA-2", "AC-6", "CM-6"}) {
		t.Fatalf("controls = %v", controlled.Controls)
	}

	already := models.Finding{Severity: models.SeverityHigh, Controls: []string{"XX-1"}, FirstSeenAt: now}
	EnrichFindingCompliance(&already, now, nil)
	if !reflect.DeepEqual(already.Controls, []string{"XX-1"}) {
		t.Fatalf("existing controls overwritten: %v", already.Controls)
	}

	batch := []models.Finding{
		{RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityCritical, FirstSeenAt: now},
		{RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityLow, FirstSeenAt: now},
	}
	EnrichFindingsCompliance(batch, now, nil)
	if batch[0].SLADays != 30 || batch[1].SLADays != 180 {
		t.Fatalf("batch SLA days = %d, %d", batch[0].SLADays, batch[1].SLADays)
	}
}

const offlineBundleArrayJSON = `{
  "generated_at": "2026-01-01T00:00:00Z",
  "advisories": [
    {
      "id": "CVE-2024-3094",
      "aliases": ["GHSA-aaaa-bbbb"],
      "summary": "xz-utils backdoor",
      "severity": "critical",
      "fixed_versions": ["5.6.1"],
      "affected_packages": [
        {"name": "xz-utils", "ecosystem": "Debian", "introduced": "5.6.0", "fixed": "5.6.1"}
      ]
    },
    {
      "id": "CVE-2024-1111",
      "summary": "openssl flaw",
      "severity": "high",
      "affected_packages": [
        {"name": "openssl", "ecosystem": "Ubuntu:24.04", "introduced": "3.0.0", "fixed": "3.0.2"}
      ]
    }
  ],
  "kev_cves": ["cve-2024-3094"],
  "epss_scores": {"cve-2024-3094": 0.94}
}`

const offlineBundleMapJSON = `{
  "advisories": [
    {
      "id": "cve-2024-3094",
      "summary": "xz-utils backdoor",
      "severity": "critical",
      "affected_packages": [
        {"name": "xz-utils", "ecosystem": "Debian", "introduced": "5.6.0", "fixed": "5.6.1"}
      ]
    }
  ],
  "kev_cves": {"CVE-2024-3094": "2024-03-29"},
  "epss_scores": {"CVE-2024-3094": {"score": 0.94, "percentile": 0.99}}
}`

func mustParseBundle(t *testing.T, data string) *OfflineBundle {
	t.Helper()
	bundle, err := ParseOfflineBundle([]byte(data))
	if err != nil {
		t.Fatalf("ParseOfflineBundle error = %v", err)
	}
	return bundle
}

func TestOfflineBundleParsing(t *testing.T) {
	arrayBundle := mustParseBundle(t, offlineBundleArrayJSON)
	date, ok := arrayBundle.LookupKEV("cve-2024-3094")
	if !ok || date != "" {
		t.Fatalf("array KEV = %q, %v", date, ok)
	}
	score, percentile, ok := arrayBundle.LookupEPSS("CVE-2024-3094")
	if !ok || score != 0.94 || percentile != 0 {
		t.Fatalf("float EPSS = %v, %v, %v", score, percentile, ok)
	}

	mapBundle := mustParseBundle(t, offlineBundleMapJSON)
	date, ok = mapBundle.LookupKEV("CVE-2024-3094")
	if !ok || date != "2024-03-29" {
		t.Fatalf("map KEV = %q, %v", date, ok)
	}
	score, percentile, ok = mapBundle.LookupEPSS("cve-2024-3094")
	if !ok || score != 0.94 || percentile != 0.99 {
		t.Fatalf("struct EPSS = %v, %v, %v", score, percentile, ok)
	}

	advisory, err := mapBundle.GetAdvisory(context.Background(), "cve-2024-3094")
	if err != nil {
		t.Fatalf("GetAdvisory error = %v", err)
	}
	if !advisory.KEV || advisory.KEVDateAdded != "2024-03-29" || advisory.EPSSScore != 0.94 || advisory.EPSSPercentile != 0.99 {
		t.Fatalf("enriched advisory = %+v", advisory)
	}
	if advisory.Source != "offline_bundle" {
		t.Fatalf("source = %q, want offline_bundle", advisory.Source)
	}
	advisory.Summary = "mutated"
	again, err := mapBundle.GetAdvisory(context.Background(), "CVE-2024-3094")
	if err != nil || again.Summary == "mutated" {
		t.Fatalf("GetAdvisory returns shared advisory: %v %+v", err, again)
	}
	if _, err := mapBundle.GetAdvisory(context.Background(), "CVE-9999-0001"); err == nil {
		t.Fatal("GetAdvisory unknown = nil error, want error")
	}

	if _, err := ParseOfflineBundle([]byte(`{"kev_cves": "nope"}`)); err == nil {
		t.Fatal("ParseOfflineBundle invalid kev_cves = nil error, want error")
	}
	if _, err := ParseOfflineBundle([]byte(`not json`)); err == nil {
		t.Fatal("ParseOfflineBundle invalid JSON = nil error, want error")
	}

	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, []byte(offlineBundleArrayJSON), 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	loaded, err := LoadOfflineBundle(path)
	if err != nil {
		t.Fatalf("LoadOfflineBundle error = %v", err)
	}
	if len(loaded.Advisories) != 2 {
		t.Fatalf("loaded advisories = %d, want 2", len(loaded.Advisories))
	}
	if _, err := LoadOfflineBundle(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("LoadOfflineBundle missing file = nil error, want error")
	}
}

func TestOfflineBundleQueryBatch(t *testing.T) {
	bundle := mustParseBundle(t, offlineBundleArrayJSON)
	packages := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu:24.04"},
		{Name: "openssl", Version: "3.0.2", Ecosystem: "Ubuntu:24.04"},
		{Name: "openssl", Version: "3.0.1", Ecosystem: "Debian:12"},
		{Name: "xz-utils", Version: "5.6.0", Ecosystem: "Debian:12"},
		{Name: "xz-utils", Version: "5.6.1", Ecosystem: "Debian:12"},
	}
	vulns, err := bundle.QueryBatch(context.Background(), packages)
	if err != nil {
		t.Fatalf("QueryBatch error = %v", err)
	}
	if got := vulns["openssl@3.0.1"]; len(got) != 1 || got[0].ID != "CVE-2024-1111" || got[0].Fixed != "3.0.2" {
		t.Fatalf("openssl vulnerable = %+v", got)
	}
	if _, ok := vulns["openssl@3.0.2"]; ok {
		t.Fatal("patched openssl matched")
	}
	if _, ok := vulns["xz-utils@5.6.1"]; ok {
		t.Fatal("patched xz-utils matched")
	}
	if got := vulns["xz-utils@5.6.0"]; len(got) != 1 || got[0].ID != "CVE-2024-3094" {
		t.Fatalf("xz vulnerable = %+v", got)
	}

	debian := models.PackageInfo{Name: "openssl", Version: "3.0.1", Ecosystem: "Debian:12"}
	got, err := bundle.QueryBatch(context.Background(), []models.PackageInfo{debian})
	if err != nil {
		t.Fatalf("QueryBatch error = %v", err)
	}
	if _, ok := got[pkgKey(debian)]; ok {
		t.Fatalf("Ubuntu advisory matched Debian package: %+v", got)
	}

	releaseBundle := mustParseBundle(t, `{
		"advisories": [{
			"id": "CVE-2024-9999",
			"summary": "Ubuntu 24.04 only advisory",
			"severity": "high",
			"affected_packages": [{"name": "openssl", "ecosystem": "Ubuntu:24.04", "introduced": "3.0.0", "fixed": "3.0.2"}]
		}]
	}`)
	oldUbuntu := models.PackageInfo{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu:22.04"}
	if res, err := releaseBundle.QueryBatch(context.Background(), []models.PackageInfo{oldUbuntu}); err != nil || len(res) != 0 {
		t.Fatalf("Ubuntu:24.04 advisory matched Ubuntu:22.04 package: %+v, %v", res, err)
	}
	newUbuntu := models.PackageInfo{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu:24.04"}
	if res, err := releaseBundle.QueryBatch(context.Background(), []models.PackageInfo{newUbuntu}); err != nil || len(res[pkgKey(newUbuntu)]) != 1 {
		t.Fatalf("Ubuntu:24.04 advisory did not match Ubuntu:24.04 package: %+v, %v", res, err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := bundle.QueryBatch(cancelled, packages); err == nil {
		t.Fatal("cancelled QueryBatch = nil error, want context error")
	}
}

type blockingTransport struct {
	calls atomic.Int32
}

func (b *blockingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	b.calls.Add(1)
	return nil, fmt.Errorf("network access blocked")
}

func TestOSVClientAirgap(t *testing.T) {
	transport := &blockingTransport{}
	client := NewOSVClient("https://osv.invalid", &http.Client{Transport: transport})
	client.SetOfflineBundle(mustParseBundle(t, offlineBundleArrayJSON), true)

	vulns, err := client.QueryBatch(context.Background(), []models.PackageInfo{
		{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu:24.04"},
	})
	if err != nil {
		t.Fatalf("QueryBatch error = %v", err)
	}
	if got := vulns["openssl@3.0.1"]; len(got) != 1 || got[0].ID != "CVE-2024-1111" {
		t.Fatalf("airgap vulns = %+v", vulns)
	}

	advisory, err := client.GetAdvisory(context.Background(), "cve-2024-1111")
	if err != nil {
		t.Fatalf("GetAdvisory error = %v", err)
	}
	if advisory.ID != "CVE-2024-1111" || advisory.Source != "offline_bundle" {
		t.Fatalf("airgap advisory = %+v", advisory)
	}
	if _, err := client.GetAdvisory(context.Background(), "CVE-9999-0001"); err == nil {
		t.Fatal("airgap unknown advisory = nil error, want error")
	}
	if calls := transport.calls.Load(); calls != 0 {
		t.Fatalf("airgap made %d HTTP calls, want 0", calls)
	}

	naked := NewOSVClient("https://osv.invalid", &http.Client{Transport: transport})
	naked.SetOfflineBundle(nil, true)
	if vulns, err := naked.QueryBatch(context.Background(), []models.PackageInfo{{Name: "openssl", Version: "3.0.1"}}); err != nil || len(vulns) != 0 {
		t.Fatalf("airgap without bundle = %v, %v", vulns, err)
	}
	if _, err := naked.GetAdvisory(context.Background(), "CVE-2024-1111"); err == nil {
		t.Fatal("airgap without bundle = nil error, want error")
	}
	if calls := transport.calls.Load(); calls != 0 {
		t.Fatalf("airgap without bundle made %d HTTP calls, want 0", calls)
	}
}

func TestTriageEngineOfflineBundle(t *testing.T) {
	transport := &blockingTransport{}
	bundle := mustParseBundle(t, offlineBundleMapJSON)
	engine := NewTriageEngine(TriageOptions{
		HTTPClient:    &http.Client{Transport: transport},
		OfflineOnly:   true,
		OfflineBundle: bundle,
	})

	response, err := engine.Evaluate(context.Background(), models.TriageRequest{CVEID: "cve-2024-3094"}, nil)
	if err != nil {
		t.Fatalf("Evaluate error = %v", err)
	}
	if response.Advisory == nil {
		t.Fatal("advisory = nil")
	}
	advisory := response.Advisory
	if !advisory.KEV || advisory.KEVDateAdded != "2024-03-29" || advisory.EPSSScore != 0.94 || advisory.EPSSPercentile != 0.99 {
		t.Fatalf("offline advisory = %+v", advisory)
	}
	if advisory.Source != "offline_bundle" {
		t.Fatalf("source = %q, want offline_bundle", advisory.Source)
	}
	if calls := transport.calls.Load(); calls != 0 {
		t.Fatalf("offline Evaluate made %d HTTP calls, want 0", calls)
	}

	if !engine.IsKEV("CVE-2024-3094") {
		t.Fatal("IsKEV bundled CVE = false, want true")
	}
	if engine.IsKEV("CVE-9999-0001") {
		t.Fatal("IsKEV unknown CVE = true, want false")
	}
	if engine.IsKEV("") {
		t.Fatal("IsKEV empty = true, want false")
	}
	var nilEngine *TriageEngine
	if nilEngine.IsKEV("CVE-2024-3094") {
		t.Fatal("nil engine IsKEV = true, want false")
	}

	staticEngine := NewTriageEngine(TriageOptions{
		HTTPClient:       &http.Client{Transport: transport},
		OfflineOnly:      true,
		StaticAdvisories: testStaticAdvisories(),
	})
	if !staticEngine.IsKEV("CVE-2024-3094") {
		t.Fatal("static IsKEV = false, want true")
	}
	if calls := transport.calls.Load(); calls != 0 {
		t.Fatalf("IsKEV made %d HTTP calls, want 0", calls)
	}
}
