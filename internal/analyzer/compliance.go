package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

const (
	RuleComplianceFIPSDisabled        = "compliance-fips-disabled"
	RuleComplianceAuditdInactive      = "compliance-auditd-inactive"
	RuleComplianceASLRWeak            = "compliance-aslr-weak"
	RuleComplianceMACDisabled         = "compliance-mac-disabled"
	RuleComplianceTimeSyncMissing     = "compliance-time-sync-missing"
	RuleComplianceUID0Extra           = "compliance-uid0-extra"
	RuleComplianceEmptyPassword       = "compliance-empty-password"
	RuleComplianceSSHWeakCrypto       = "compliance-ssh-weak-crypto"
	RuleComplianceAutoUpdatesMissing  = "compliance-auto-updates-missing"
	RuleComplianceFapolicydInactive   = "compliance-fapolicyd-inactive"
	RuleComplianceFapolicydPermissive = "compliance-fapolicyd-permissive"

	RuleFIMCriticalFileChanged = "fim-critical-file-changed"
	RuleFIMLdSoPreloadPresent  = "fim-ld-so-preload-present"
	RuleLogsSSHBruteforce      = "logs-ssh-bruteforce"

	RuleRuntimeReverseShell       = "runtime-reverse-shell"
	RuleRuntimeContainerEscape    = "runtime-container-escape"
	RuleRuntimeMemfdExec          = "runtime-memfd-exec"
	RuleRuntimeCryptoMiner        = "runtime-crypto-miner"
	RuleRuntimeCredentialAccess   = "runtime-credential-access"
	RuleRuntimeUnexpectedPrivEsc  = "runtime-unexpected-privesc"
	RuleRuntimeSuspiciousOutbound = "runtime-suspicious-outbound"

	RuleRuntimeAgenticReconBurst  = "runtime-agentic-recon-burst"
	RuleRuntimeAgenticExploitLoop = "runtime-agentic-exploit-loop"
	RuleRuntimeOffensiveTooling   = "runtime-offensive-tooling"
	RuleRuntimeAgenticAttackChain = "runtime-agentic-attack-chain"
	RuleRuntimeCanaryAccess       = "runtime-canary-access"
)

var ruleControls = map[string][]string{
	RuleFirewallInactive:     {"SC-7", "CM-7"},
	RuleFirewallDefaultAllow: {"SC-7", "CM-7"},
	RuleExposureSensitive:    {"SC-7", "CM-7", "AC-3"},
	RuleExposureFirewalled:   {"CM-7", "SC-7"},
	RuleExposurePublicPort:   {"CM-7", "SC-7"},
	RuleSSHRootLogin:         {"IA-2", "AC-6", "CM-6"},
	RuleSSHPasswordAuth:      {"IA-2", "IA-5"},
	RuleSSHEmptyPasswords:    {"IA-5", "IA-2"},
	RuleDockerPrivileged:     {"AC-6", "CM-7", "SC-39"},
	RuleDockerSockMount:      {"AC-6", "SC-39"},
	RuleDockerRootUser:       {"AC-6", "CM-6"},
	RuleDockerHostNamespace:  {"SC-39", "CM-7"},
	RuleTLSExpired:           {"SC-8", "SC-12"},
	RuleTLSExpiringSoon:      {"SC-12", "SC-8"},
	RuleTLSSelfSigned:        {"SC-12", "IA-3"},
	RuleTLSLegacyProtocol:    {"SC-8", "SC-13"},
	RuleTLSWeakKey:           {"SC-12", "SC-13"},
	RuleCryptoNoPQCKex:       {"SC-13", "SC-8"},
	RuleCVEPackage:           {"RA-5", "SI-2"},
	RuleToxicPublicDocker:    {"AC-6", "SC-7", "SC-39", "RA-5"},
	RuleToxicPublicService:   {"RA-5", "SI-2", "SC-7"},
	RuleToxicPublicSSH:       {"IA-2", "AC-6", "SC-7"},
	RuleServiceNeedsRestart:  {"SI-2", "RA-5"},

	RuleProcessMasquerade:    {"SI-4", "SI-7"},
	RuleProcessFileless:      {"SI-4", "SI-7"},
	RuleContainerLdSoPreload: {"SI-7", "SC-39", "CM-6"},
	RuleKernelRebootRequired: {"SI-2", "RA-5"},

	RuleComplianceFIPSDisabled:        {"SC-13"},
	RuleComplianceAuditdInactive:      {"AU-2", "AU-12"},
	RuleComplianceASLRWeak:            {"SI-16", "CM-6"},
	RuleComplianceMACDisabled:         {"AC-3", "CM-6"},
	RuleComplianceTimeSyncMissing:     {"AU-8"},
	RuleComplianceUID0Extra:           {"AC-2", "IA-2"},
	RuleComplianceEmptyPassword:       {"IA-5"},
	RuleComplianceSSHWeakCrypto:       {"SC-13", "SC-8"},
	RuleComplianceAutoUpdatesMissing:  {"SI-2"},
	RuleComplianceFapolicydInactive:   {"CM-7(5)", "CM-7"},
	RuleComplianceFapolicydPermissive: {"CM-7(5)", "CM-7"},

	RuleFIMCriticalFileChanged: {"SI-7"},
	RuleFIMLdSoPreloadPresent:  {"SI-7", "CM-6"},
	RuleLogsSSHBruteforce:      {"AC-7", "AU-6"},

	RuleRuntimeReverseShell:       {"SI-4", "SC-7"},
	RuleRuntimeContainerEscape:    {"SI-4", "AC-6", "SC-39"},
	RuleRuntimeMemfdExec:          {"SI-4", "SI-7"},
	RuleRuntimeCryptoMiner:        {"SI-4"},
	RuleRuntimeCredentialAccess:   {"SI-4", "IA-5", "AC-6"},
	RuleRuntimeUnexpectedPrivEsc:  {"SI-4", "AC-6"},
	RuleRuntimeSuspiciousOutbound: {"SI-4", "SC-7"},

	RuleRuntimeAgenticReconBurst:  {"SI-4", "AU-6"},
	RuleRuntimeAgenticExploitLoop: {"SI-4", "IR-4"},
	RuleRuntimeOffensiveTooling:   {"SI-4", "IR-4"},
	RuleRuntimeAgenticAttackChain: {"SI-4", "IR-4", "AU-6"},
	RuleRuntimeCanaryAccess:       {"SI-4", "AC-6", "IR-4"},
}

var categoryControls = map[string][]string{
	"exposure":    {"SC-7", "CM-7"},
	"firewall":    {"SC-7"},
	"ssh":         {"IA-2", "AC-6"},
	"docker":      {"AC-6", "SC-39"},
	"tls":         {"SC-8", "SC-12"},
	"cve":         {"RA-5", "SI-2"},
	"toxic_combo": {"RA-5", "SC-7"},
	"compliance":  {"CM-6"},
	"fim":         {"SI-7"},
	"logs":        {"AU-6"},
	"runtime":     {"SI-4"},
}

// ControlsForRule maps a finding rule (or category fallback) to NIST SP 800-53 Rev 5 controls.
func ControlsForRule(ruleID, category string) []string {
	if controls, ok := ruleControls[ruleID]; ok {
		return append([]string(nil), controls...)
	}
	if controls, ok := categoryControls[category]; ok {
		return append([]string(nil), controls...)
	}
	return []string{}
}

func SLADaysForFinding(sev models.Severity, kev bool) int {
	return SLADaysForFindingWithPolicy(sev, kev, nil)
}

func SLADaysForFindingWithPolicy(sev models.Severity, kev bool, policy *models.Policy) int {
	sla := notification.EffectiveSLAPolicy(policy)
	var sevDays int
	switch sev {
	case models.SeverityCritical:
		sevDays = sla.Critical
	case models.SeverityHigh:
		sevDays = sla.High
	case models.SeverityMedium:
		sevDays = sla.Medium
	case models.SeverityLow:
		sevDays = sla.Low
	}
	if kev {
		if sevDays > 0 {
			return min(sla.KEV, sevDays)
		}
		return sla.KEV
	}
	return sevDays
}

func SLADueSoonWindow(policy *models.Policy) time.Duration {
	return time.Duration(notification.EffectiveSLAPolicy(policy).DueSoon) * 24 * time.Hour
}

func EnrichFindingCompliance(f *models.Finding, now time.Time, isKEV func(cveID string) bool) {
	EnrichFindingComplianceWithPolicy(f, nil, now, isKEV)
}

func EnrichFindingComplianceWithPolicy(f *models.Finding, policy *models.Policy, now time.Time, isKEV func(cveID string) bool) {
	if f == nil {
		return
	}
	if len(f.Controls) == 0 {
		f.Controls = ControlsForRule(f.RuleID, string(f.Category))
	}
	if !f.KEV {
		if evidenceBool(f.Evidence, "kev") {
			f.KEV = true
		} else if isKEV != nil {
			for _, cve := range f.CVEIDs {
				if isKEV(cve) {
					f.KEV = true
					break
				}
			}
		}
	}
	slaDays := SLADaysForFindingWithPolicy(f.Severity, f.KEV, policy)
	if slaDays <= 0 || f.FirstSeenAt.IsZero() {
		f.SLADays = 0
		f.SLADueAt = nil
		f.SLAStatus = ""
		return
	}
	f.SLADays = slaDays
	due := f.FirstSeenAt.UTC().Add(time.Duration(slaDays) * 24 * time.Hour)
	f.SLADueAt = &due
	if f.Status == models.FindingStatusResolved {
		f.SLAStatus = ""
		return
	}
	remaining := due.Sub(now)
	switch {
	case remaining < 0:
		f.SLAStatus = models.SLAStatusOverdue
	case f.KEV:
		f.SLAStatus = models.SLAStatusKEVUrgent
	case remaining <= SLADueSoonWindow(policy):
		f.SLAStatus = models.SLAStatusDueSoon
	default:
		f.SLAStatus = models.SLAStatusOnTrack
	}
}

func EnrichFindingsCompliance(findings []models.Finding, now time.Time, isKEV func(cveID string) bool) {
	EnrichFindingsComplianceWithPolicy(findings, nil, now, isKEV)
}

func EnrichFindingsComplianceWithPolicy(findings []models.Finding, policy *models.Policy, now time.Time, isKEV func(cveID string) bool) {
	for i := range findings {
		EnrichFindingComplianceWithPolicy(&findings[i], policy, now, isKEV)
	}
}

func complianceStrict(policy models.Policy) bool {
	return policy.FedRAMPMode ||
		policy.ComplianceBaseline == models.BaselineFedRAMPModerate ||
		policy.ComplianceBaseline == models.BaselineFedRAMPHigh ||
		policy.ComplianceBaseline == models.BaselineSTIG
}

// effectiveBaseline returns the configured baseline, defaulting to standard.
func effectiveBaseline(policy models.Policy) string {
	if baseline := strings.TrimSpace(policy.ComplianceBaseline); baseline != "" {
		return baseline
	}
	return models.BaselineStandard
}

// pqcKexSeverity keeps the post-quantum readiness advisory low-impact.
func pqcKexSeverity(policy models.Policy) models.Severity {
	if effectiveBaseline(policy) == models.BaselineFedRAMPHigh {
		return models.SeverityLow
	}
	return models.SeverityInfo
}

// effectiveFapolicydPolicy returns the normalized fapolicyd enforcement policy, defaulting unrecognized values to auto.
func effectiveFapolicydPolicy(policy models.Policy) string {
	value := strings.ToLower(strings.TrimSpace(policy.FapolicydPolicy))
	if !models.ValidFapolicydPolicy(value) {
		return models.FapolicydPolicyAuto
	}
	return value
}

// isLinuxComplianceHost treats an unset OS as Linux for partial or legacy snapshots.
func isLinuxComplianceHost(host models.Host, snap models.Snapshot) bool {
	os := strings.ToLower(strings.TrimSpace(snap.Facts.Host.OS))
	if os == "" {
		os = strings.ToLower(strings.TrimSpace(host.OS))
	}
	return os == "" || os == "linux"
}

func isRHELFamilyHost(host models.Host, snap models.Snapshot) bool {
	candidates := []string{
		snap.Facts.Host.Distro,
		snap.Facts.Host.DistroVersion,
		snap.Facts.Host.OS,
		host.Distro,
		host.DistroVersion,
		host.OS,
	}
	substrings := []string{"rhel", "red hat", "redhat", "rocky", "almalinux", "alma", "centos", "oracle"}
	for _, candidate := range candidates {
		value := strings.ToLower(strings.TrimSpace(candidate))
		if value == "" {
			continue
		}
		for _, marker := range substrings {
			if strings.Contains(value, marker) {
				return true
			}
		}
		for _, token := range strings.FieldsFunc(value, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}) {
			if isOracleLinuxToken(token) {
				return true
			}
		}
	}
	return false
}

func isOracleLinuxToken(token string) bool {
	if token == "ol" {
		return true
	}
	if !strings.HasPrefix(token, "ol") {
		return false
	}
	for _, r := range token[2:] {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func complianceFIPSSeverity(policy models.Policy) models.Severity {
	switch {
	case policy.ComplianceBaseline == models.BaselineFedRAMPHigh:
		return models.SeverityHigh
	case complianceStrict(policy):
		return models.SeverityMedium
	default:
		return models.SeverityInfo
	}
}

func EvaluateComplianceFindings(workspaceID string, host models.Host, snap models.Snapshot, policy models.Policy, suppressions []models.Suppression) []models.Finding {
	c := snap.Facts.Compliance
	if c == nil {
		return nil
	}
	now := time.Now().UTC()
	hostname := host.Hostname
	if hostname == "" {
		hostname = snap.Facts.Host.Hostname
	}
	strict := complianceStrict(policy)

	findings := make([]models.Finding, 0, 11)
	add := func(ruleID string, severity models.Severity, title, description, remediation string, evidence map[string]any) {
		findings = append(findings, models.Finding{
			WorkspaceID: workspaceID,
			HostID:      host.ID,
			Hostname:    hostname,
			SnapshotID:  snap.ID,
			Fingerprint: Fingerprint(host.ID, ruleID),
			RuleID:      ruleID,
			Category:    models.CategoryCompliance,
			Severity:    severity,
			Status:      models.FindingStatusOpen,
			Title:       title,
			Description: description,
			Evidence:    evidence,
			Remediation: remediation,
			Controls:    ControlsForRule(ruleID, string(models.CategoryCompliance)),
			FirstSeenAt: now,
			LastSeenAt:  now,
		})
	}

	if !c.FIPSEnabled {
		add(
			RuleComplianceFIPSDisabled,
			complianceFIPSSeverity(policy),
			"FIPS 140 cryptographic mode is not enabled",
			"The host is not running in FIPS 140 validated cryptographic mode, so cryptographic modules may not meet mandated assurance requirements.",
			"Enable the operating system FIPS mode and validated cryptographic policy, then reboot or restart affected services.",
			map[string]any{
				"fips_enabled":  c.FIPSEnabled,
				"crypto_policy": c.CryptoPolicy,
				"baseline":      policy.ComplianceBaseline,
				"fedramp_mode":  policy.FedRAMPMode,
			},
		)
	}

	if !c.AuditdActive {
		severity := models.SeverityMedium
		if strict {
			severity = models.SeverityHigh
		}
		add(
			RuleComplianceAuditdInactive,
			severity,
			"System audit daemon is not active",
			"auditd is not running, so security-relevant system events are not being recorded for accountability or investigation.",
			"Install and enable auditd, and load a baseline audit ruleset covering privileged actions and system changes.",
			map[string]any{
				"auditd_active":           c.AuditdActive,
				"audit_rule_count":        c.AuditRuleCount,
				"audit_max_log_action":    c.AuditMaxLogAction,
				"audit_space_left_action": c.AuditSpaceLeftAction,
			},
		)
	}

	if c.Sysctls.ASLR != nil && *c.Sysctls.ASLR < 2 {
		severity := models.SeverityMedium
		if *c.Sysctls.ASLR == 0 {
			severity = models.SeverityHigh
		}
		add(
			RuleComplianceASLRWeak,
			severity,
			"Address space layout randomization is weakened",
			"Kernel ASLR is disabled or partial, making memory-corruption exploits more reliable.",
			"Set kernel.randomize_va_space to 2 in the system sysctl configuration and apply it at runtime.",
			map[string]any{"aslr": *c.Sysctls.ASLR},
		)
	}

	if c.MACFramework == "" || c.MACFramework == "none" || c.MACMode != "enforcing" {
		severity := models.SeverityLow
		if strict {
			severity = models.SeverityMedium
		}
		add(
			RuleComplianceMACDisabled,
			severity,
			"Mandatory access control is not enforcing",
			"No mandatory access control framework (SELinux or AppArmor) is enforcing confined execution on the host.",
			"Enable the platform MAC framework and set it to enforcing with an appropriate baseline policy.",
			map[string]any{
				"mac_framework": c.MACFramework,
				"mac_mode":      c.MACMode,
			},
		)
	}

	if !c.TimeSyncActive {
		severity := models.SeverityLow
		if strict {
			severity = models.SeverityMedium
		}
		add(
			RuleComplianceTimeSyncMissing,
			severity,
			"System time synchronization is inactive",
			"The host is not synchronizing its clock with a trusted time source, undermining log integrity and audit correlation.",
			"Enable a time synchronization service (chrony, systemd-timesyncd, or ntpd) against an approved time source.",
			map[string]any{
				"time_sync_active":  c.TimeSyncActive,
				"time_sync_service": c.TimeSyncService,
			},
		)
	}

	if len(c.ExtraUID0Accounts) > 0 {
		add(
			RuleComplianceUID0Extra,
			models.SeverityHigh,
			"Additional UID 0 accounts exist",
			fmt.Sprintf("%d account(s) besides root share UID 0, bypassing accountability and least privilege.", len(c.ExtraUID0Accounts)),
			"Remove or reassign UID 0 from non-root accounts and require sudo for administrative actions.",
			map[string]any{"accounts": append([]string(nil), c.ExtraUID0Accounts...)},
		)
	}

	if c.EmptyPasswordAccounts > 0 {
		add(
			RuleComplianceEmptyPassword,
			models.SeverityCritical,
			"Accounts with empty passwords are present",
			fmt.Sprintf("%d account(s) have empty password hashes, allowing authentication without a credential.", c.EmptyPasswordAccounts),
			"Lock or set strong passwords for all accounts with empty password hashes.",
			map[string]any{"account_count": c.EmptyPasswordAccounts},
		)
	}

	if len(c.WeakSSHCrypto) > 0 {
		severity := models.SeverityMedium
		if strict {
			severity = models.SeverityHigh
		}
		add(
			RuleComplianceSSHWeakCrypto,
			severity,
			"SSH permits weak cryptographic algorithms",
			"The SSH daemon offers deprecated ciphers, MACs, or key exchange algorithms that do not meet current cryptographic standards.",
			"Disable the weak algorithms in the SSH daemon configuration and reload sshd.",
			map[string]any{"algorithms": append([]string(nil), c.WeakSSHCrypto...)},
		)
	}

	if !c.AutoUpdatesEnabled {
		add(
			RuleComplianceAutoUpdatesMissing,
			models.SeverityLow,
			"Automatic security updates are not enabled",
			"Unattended security updates are disabled, so published patches may not be applied within a defined remediation window.",
			"Enable the distribution's unattended security update mechanism or an approved patch management pipeline.",
			map[string]any{
				"auto_updates_enabled": c.AutoUpdatesEnabled,
				"auto_updates_service": c.AutoUpdatesService,
			},
		)
	}

	fapPolicy := effectiveFapolicydPolicy(policy)
	if fapPolicy != models.FapolicydPolicyOff && isLinuxComplianceHost(host, snap) {
		mode := strings.ToLower(strings.TrimSpace(c.FapolicydMode))
		integrity := strings.ToLower(strings.TrimSpace(c.FapolicydIntegrity))
		baseline := effectiveBaseline(policy)
		inactive := mode == "" || mode == "absent" || mode == "disabled"
		permissiveOrWeak := mode == "permissive" || (mode == "enforcing" && integrity == "none")
		evidence := func() map[string]any {
			return map[string]any{
				"fapolicyd_mode":      mode,
				"fapolicyd_integrity": integrity,
				"fapolicyd_policy":    fapPolicy,
				"baseline":            baseline,
			}
		}
		addInactive := func(severity models.Severity) {
			add(
				RuleComplianceFapolicydInactive,
				severity,
				"fapolicyd file access policy is inactive",
				"fapolicyd is absent or disabled, so application allow-listing is not enforced and untrusted binaries may execute on the host.",
				"Install and enable fapolicyd in enforcing mode, then trust the agent binary: fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && fapolicyd-cli --update.",
				evidence(),
			)
		}
		addPermissive := func() {
			add(
				RuleComplianceFapolicydPermissive,
				models.SeverityMedium,
				"fapolicyd enforces a permissive or integrity-free policy",
				"fapolicyd is permissive or enforcing without size/SHA-256 integrity checking, so untrusted binaries may still run without reliable measurement.",
				"Set fapolicyd to enforcing mode with SHA-256 integrity checking, then trust the agent binary: fapolicyd-cli --file add /usr/local/bin/vulnfrog-agent && fapolicyd-cli --update.",
				evidence(),
			)
		}

		switch fapPolicy {
		case models.FapolicydPolicyAuto:
			switch {
			case permissiveOrWeak:
				addPermissive()
			case inactive && (baseline == models.BaselineFedRAMPModerate || baseline == models.BaselineFedRAMPHigh) && isRHELFamilyHost(host, snap):
				severity := models.SeverityMedium
				if baseline == models.BaselineFedRAMPHigh {
					severity = models.SeverityHigh
				}
				addInactive(severity)
			}
		case models.FapolicydPolicyRequired:
			switch {
			case inactive:
				severity := models.SeverityMedium
				if baseline == models.BaselineFedRAMPHigh {
					severity = models.SeverityHigh
				}
				addInactive(severity)
			case permissiveOrWeak:
				addPermissive()
			}
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		left := models.SeverityRank(findings[i].Severity)
		right := models.SeverityRank(findings[j].Severity)
		if left != right {
			return left > right
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	for i := range findings {
		finding := &findings[i]
		for j := range suppressions {
			suppression := suppressions[j]
			if suppression.Fingerprint != finding.Fingerprint {
				continue
			}
			if suppression.HostID != "" && suppression.HostID != host.ID {
				continue
			}
			if suppression.ExpiresAt != nil && !suppression.ExpiresAt.After(now) {
				continue
			}
			finding.Status = models.FindingStatusSuppressed
			finding.Suppression = &suppression
			break
		}
	}
	return findings
}
