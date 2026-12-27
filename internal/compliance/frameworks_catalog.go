package compliance

type fwControlDef struct {
	ControlID      string
	Section        string
	Title          string
	Description    string
	EvidenceMode   string
	Check          fwCheckFunc
	ManualGuidance string
	Remediation    string
}

type fwCatalogDef struct {
	Info     FrameworkInfo
	Controls []fwControlDef
}

var fwAllCatalogs = buildFWCatalogs()
var fwCachedInfos = buildFWInfos(fwAllCatalogs)
var fwCatalogByID = buildFWCatalogIndex(fwAllCatalogs)
var fwListCatalogs = applyFWCachedInfos(fwAllCatalogs, fwCachedInfos)

func fwAutomatedControl(id, section, title, description, remediation string, check fwCheckFunc) fwControlDef {
	return fwControlDef{
		ControlID:    id,
		Section:      section,
		Title:        title,
		Description:  description,
		EvidenceMode: EvidenceModeAutomated,
		Check:        check,
		Remediation:  remediation,
	}
}

func fwPartialControl(id, section, title, description, guidance, remediation string, check fwCheckFunc) fwControlDef {
	return fwControlDef{
		ControlID:      id,
		Section:        section,
		Title:          title,
		Description:    description,
		EvidenceMode:   EvidenceModePartial,
		Check:          check,
		ManualGuidance: guidance,
		Remediation:    remediation,
	}
}

func fwManualControl(id, section, title, description, guidance, remediation string) fwControlDef {
	return fwControlDef{
		ControlID:      id,
		Section:        section,
		Title:          title,
		Description:    description,
		EvidenceMode:   EvidenceModeManual,
		ManualGuidance: guidance,
		Remediation:    remediation,
	}
}

func fwBuildFrameworkDef(id, name, version, description string, targetDistros []string, controls []fwControlDef) fwCatalogDef {
	info := FrameworkInfo{
		ID:            id,
		Name:          name,
		Version:       version,
		Description:   description,
		TargetDistros: append([]string(nil), targetDistros...),
		ControlCount:  len(controls),
	}
	for _, control := range controls {
		switch control.EvidenceMode {
		case EvidenceModeAutomated:
			info.AutomatedCount++
		case EvidenceModePartial:
			info.PartialCount++
		case EvidenceModeManual:
			info.ManualCount++
		}
	}
	return fwCatalogDef{Info: info, Controls: controls}
}

func buildFWCatalogs() []fwCatalogDef {
	return []fwCatalogDef{
		fwCISUbuntuDefinition(),
		fwCISRHELDefinition(),
		fwCISDebianDefinition(),
		fwSOC2Definition(),
		fwISO27001Definition(),
		fwPCIDSSDefinition(),
		fwHIPAADefinition(),
	}
}

func buildFWCatalogIndex(catalogs []fwCatalogDef) map[string]fwCatalogDef {
	index := make(map[string]fwCatalogDef, len(catalogs))
	for _, def := range catalogs {
		index[def.Info.ID] = def
	}
	return index
}

func buildFWInfos(catalogs []fwCatalogDef) []FrameworkInfo {
	infos := make([]FrameworkInfo, 0, len(catalogs))
	for _, def := range catalogs {
		info := def.Info
		info.TargetDistros = append([]string(nil), def.Info.TargetDistros...)
		infos = append(infos, info)
	}
	return infos
}

func applyFWCachedInfos(catalogs []fwCatalogDef, infos []FrameworkInfo) []fwCatalogDef {
	out := make([]fwCatalogDef, len(catalogs))
	for i, def := range catalogs {
		if i < len(infos) {
			info := infos[i]
			info.TargetDistros = append([]string(nil), info.TargetDistros...)
			def.Info = info
		}
		out[i] = def
	}
	return out
}

func fwFrameworkDefinitions() []fwCatalogDef {
	return fwListCatalogs
}

func fwFrameworkByID(id string) (fwCatalogDef, bool) {
	def, ok := fwCatalogByID[id]
	return def, ok
}

func fwCISUbuntuDefinition() fwCatalogDef {
	controls := []fwControlDef{
		fwAutomatedControl(
			"1.5.1", "SSH Server Configuration",
			"Ensure SSH server is hardened",
			"Checks SSH root login, password authentication, empty passwords, authentication attempts, and X11 forwarding.",
			"Set PermitRootLogin no, PasswordAuthentication no, PermitEmptyPasswords no, MaxAuthTries 4, and X11Forwarding no in sshd_config, then reload sshd.",
			fwCheckSSHHardening,
		),
		fwAutomatedControl(
			"3.5.2", "Firewall Configuration",
			"Ensure host firewall is active with default inbound deny",
			"Checks that an active firewall enforces a deny or drop default inbound policy.",
			"Enable the host firewall backend and set the default inbound policy to deny or drop.",
			fwCheckFirewall,
		),
		fwAutomatedControl(
			"4.1.1", "System Auditing",
			"Ensure auditd is active with rules and log actions configured",
			"Checks auditd active state, observed loaded audit rules, auditd.conf observation, and non-ignore log actions.",
			"Enable auditd, load a baseline audit ruleset, and configure max_log_file_action and space_left_action in auditd.conf.",
			fwCheckAuditLogging,
		),
		fwAutomatedControl(
			"1.5.3", "Kernel Hardening",
			"Ensure kernel sysctl hardening values are applied",
			"Checks observed kernel sysctl hardening values including ASLR and network hardening settings.",
			"Apply kernel sysctl hardening settings including kernel.randomize_va_space=2 and persist them in sysctl.d.",
			fwCheckSysctls,
		),
		fwAutomatedControl(
			"5.3.1", "Authentication Policy",
			"Ensure password and account policy is enforced",
			"Checks observed shadow and passwd account state plus login.defs password maximum age and minimum length.",
			"Remove empty password hashes, eliminate extra UID 0 accounts, and configure PASS_MAX_DAYS and PASS_MIN_LEN in login.defs.",
			fwCheckPasswordAccountPolicy,
		),
		fwAutomatedControl(
			"2.1.1", "Time Synchronization",
			"Ensure system time synchronization is active",
			"Checks that an observed time synchronization service is active.",
			"Enable chrony or systemd-timesyncd and verify the service is active.",
			fwCheckTimeSync,
		),
		fwAutomatedControl(
			"1.2.1", "Package Updates",
			"Ensure automatic security updates are enabled",
			"Checks that unattended security updates are observed as enabled on the host.",
			"Enable unattended-upgrades and configure periodic security package updates.",
			fwCheckAutoUpdates,
		),
		fwAutomatedControl(
			"1.9.1", "Vulnerability Management",
			"Ensure installed packages have no critical or high vulnerabilities",
			"Checks for absent open critical or high CVE findings with authoritative package and completed OSV analysis evidence.",
			"Apply security updates for packages with critical or high CVE findings and rerun analysis.",
			fwCheckNoCVEFindings,
		),
		fwPartialControl(
			"1.6.1", "Mandatory Access Control",
			"Ensure AppArmor profile enforcement is configured",
			"Checks observed AppArmor module enablement; profile enforcement status is not collected automatically and requires manual review.",
			"Review AppArmor profile load and enforce status for confined services on the host.",
			"Enable the AppArmor module and load enforcing profiles for required services.",
			fwCheckAppArmorProfiles,
		),
		fwManualControl(
			"1.1.1", "Filesystem Configuration",
			"Ensure partition mount options are hardened",
			"Requires manual verification of nodev, nosuid, and noexec mount options on separate partitions.",
			"Review findmnt output and /etc/fstab for nodev, nosuid, and noexec options on /tmp, /var/tmp, /var, and /home.",
			"Configure separate partitions with nodev, nosuid, and noexec mount options in /etc/fstab.",
		),
		fwManualControl(
			"1.4.1", "Bootloader Configuration",
			"Ensure GRUB bootloader password is configured",
			"Requires manual verification that a GRUB bootloader password protects boot entries.",
			"Verify grub.cfg contains a password_pbkdf2 entry and that /boot/grub permissions restrict unauthorized edits.",
			"Generate a PBKDF2 GRUB password hash and configure password_pbkdf2 and restricted boot entries.",
		),
	}
	return fwBuildFrameworkDef(
		"cis_ubuntu",
		"CIS Ubuntu Linux 24.04",
		"24.04-v1.0.0",
		"CIS Ubuntu Linux 24.04 benchmark controls evaluated from host compliance, SSH, firewall, package, and analysis evidence.",
		[]string{"ubuntu"},
		controls,
	)
}

func fwCISRHELDefinition() fwCatalogDef {
	controls := []fwControlDef{
		fwAutomatedControl(
			"1.1.1", "Mandatory Access Control",
			"Ensure SELinux is enforcing",
			"Checks that SELinux is observed in enforcing mode; AppArmor module enablement does not prove SELinux enforcement.",
			"Set SELINUX=enforcing in /etc/selinux/config and enable enforcing mode at runtime.",
			fwCheckSELinuxEnforcing,
		),
		fwAutomatedControl(
			"1.1.2", "Application Allow Listing",
			"Ensure fapolicyd is enforcing",
			"Checks that the observed fapolicyd mode is enforcing.",
			"Enable fapolicyd and set permissive=0 in fapolicyd.conf so the allow list is enforced.",
			fwCheckFapolicyd,
		),
		fwAutomatedControl(
			"1.1.3", "Cryptographic Policy",
			"Ensure system-wide crypto policy is non-legacy",
			"Checks observed system cryptographic policy or FIPS mode.",
			"Select a non-legacy system crypto policy such as DEFAULT, FUTURE, or FIPS with update-crypto-policies.",
			fwCheckCryptoPolicy,
		),
		fwAutomatedControl(
			"1.1.4", "FIPS Mode",
			"Ensure FIPS mode is enabled",
			"Checks that FIPS mode is observed as enabled on the host.",
			"Enable FIPS mode with fips-mode-setup --enable and reboot the host.",
			fwCheckFIPS,
		),
		fwAutomatedControl(
			"4.1.1", "System Auditing",
			"Ensure auditd is active with rules and log actions configured",
			"Checks auditd active state, observed loaded audit rules, auditd.conf observation, and non-ignore log actions.",
			"Enable auditd, load a baseline audit ruleset, and configure max_log_file_action and space_left_action in auditd.conf.",
			fwCheckAuditLogging,
		),
		fwAutomatedControl(
			"1.5.1", "SSH Server Configuration",
			"Ensure SSH server is hardened",
			"Checks SSH root login, password authentication, empty passwords, authentication attempts, and X11 forwarding.",
			"Set PermitRootLogin no, PasswordAuthentication no, PermitEmptyPasswords no, MaxAuthTries 4, and X11Forwarding no in sshd_config, then reload sshd.",
			fwCheckSSHHardening,
		),
		fwAutomatedControl(
			"3.5.2", "Firewall Configuration",
			"Ensure host firewall is active with default inbound deny",
			"Checks that an active firewall enforces a deny or drop default inbound policy.",
			"Enable the host firewall backend and set the default inbound policy to deny or drop.",
			fwCheckFirewall,
		),
		fwAutomatedControl(
			"1.5.3", "Kernel Hardening",
			"Ensure kernel sysctl hardening values are applied",
			"Checks observed kernel sysctl hardening values including ASLR and network hardening settings.",
			"Apply kernel sysctl hardening settings including kernel.randomize_va_space=2 and persist them in sysctl.d.",
			fwCheckSysctls,
		),
		fwAutomatedControl(
			"5.3.1", "Authentication Policy",
			"Ensure password and account policy is enforced",
			"Checks observed shadow and passwd account state plus login.defs password maximum age and minimum length.",
			"Remove empty password hashes, eliminate extra UID 0 accounts, and configure PASS_MAX_DAYS and PASS_MIN_LEN in login.defs.",
			fwCheckPasswordAccountPolicy,
		),
		fwAutomatedControl(
			"2.1.1", "Time Synchronization",
			"Ensure system time synchronization is active",
			"Checks that an observed time synchronization service is active.",
			"Enable chrony or systemd-timesyncd and verify the service is active.",
			fwCheckTimeSync,
		),
		fwManualControl(
			"1.1.5", "System Auditing",
			"Ensure /var/log/audit is on a separate partition",
			"Requires manual verification that /var/log/audit resides on a dedicated partition or logical volume.",
			"Review findmnt /var/log/audit and confirm it is a separate partition with appropriate mount options.",
			"Create a dedicated /var/log/audit partition and mount it with nodev, nosuid, and noexec options.",
		),
		fwManualControl(
			"1.4.1", "Bootloader Configuration",
			"Ensure GRUB2 bootloader password is configured",
			"Requires manual verification that a GRUB2 bootloader password protects boot entries.",
			"Verify grub.cfg contains password_pbkdf2 and that /boot/grub2 permissions restrict unauthorized edits.",
			"Generate a PBKDF2 GRUB2 password hash and configure password_pbkdf2 and restricted boot entries.",
		),
		fwManualControl(
			"1.3.1", "Filesystem Integrity",
			"Ensure AIDE is scheduled by cron",
			"Requires manual verification that AIDE file integrity checks are scheduled and results are reviewed.",
			"Verify an AIDE cron job or systemd timer exists and that baseline and log files are protected.",
			"Install AIDE, initialize the database, and schedule recurring integrity checks.",
		),
	}
	return fwBuildFrameworkDef(
		"cis_rhel",
		"CIS Red Hat Enterprise Linux 9",
		"9-v2.0.0",
		"CIS Red Hat Enterprise Linux 9 controls for RHEL and compatible distributions evaluated from host evidence.",
		[]string{"rhel", "redhat", "rocky", "almalinux", "alma", "centos", "ol", "oracle"},
		controls,
	)
}

func fwCISDebianDefinition() fwCatalogDef {
	controls := []fwControlDef{
		fwAutomatedControl(
			"1.5.1", "SSH Server Configuration",
			"Ensure SSH server is hardened",
			"Checks SSH root login, password authentication, empty passwords, authentication attempts, and X11 forwarding.",
			"Set PermitRootLogin no, PasswordAuthentication no, PermitEmptyPasswords no, MaxAuthTries 4, and X11Forwarding no in sshd_config, then reload sshd.",
			fwCheckSSHHardening,
		),
		fwAutomatedControl(
			"3.5.2", "Firewall Configuration",
			"Ensure host firewall is active with default inbound deny",
			"Checks that an active firewall enforces a deny or drop default inbound policy.",
			"Enable the host firewall backend and set the default inbound policy to deny or drop.",
			fwCheckFirewall,
		),
		fwAutomatedControl(
			"4.1.1", "System Auditing",
			"Ensure auditd is active with rules and log actions configured",
			"Checks auditd active state, observed loaded audit rules, auditd.conf observation, and non-ignore log actions.",
			"Enable auditd, load a baseline audit ruleset, and configure max_log_file_action and space_left_action in auditd.conf.",
			fwCheckAuditLogging,
		),
		fwAutomatedControl(
			"1.5.3", "Kernel Hardening",
			"Ensure kernel sysctl hardening values are applied",
			"Checks observed kernel sysctl hardening values including ASLR and network hardening settings.",
			"Apply kernel sysctl hardening settings including kernel.randomize_va_space=2 and persist them in sysctl.d.",
			fwCheckSysctls,
		),
		fwAutomatedControl(
			"5.3.1", "Authentication Policy",
			"Ensure password and account policy is enforced",
			"Checks observed shadow and passwd account state plus login.defs password maximum age and minimum length.",
			"Remove empty password hashes, eliminate extra UID 0 accounts, and configure PASS_MAX_DAYS and PASS_MIN_LEN in login.defs.",
			fwCheckPasswordAccountPolicy,
		),
		fwAutomatedControl(
			"2.1.1", "Time Synchronization",
			"Ensure system time synchronization is active",
			"Checks that an observed time synchronization service is active.",
			"Enable chrony or systemd-timesyncd and verify the service is active.",
			fwCheckTimeSync,
		),
		fwAutomatedControl(
			"1.2.1", "Package Updates",
			"Ensure automatic security updates are enabled",
			"Checks that unattended security updates are observed as enabled on the host.",
			"Enable unattended-upgrades and configure periodic security package updates.",
			fwCheckAutoUpdates,
		),
		fwAutomatedControl(
			"1.9.1", "Vulnerability Management",
			"Ensure installed packages have no critical or high vulnerabilities",
			"Checks for absent open critical or high CVE findings with authoritative package and completed OSV analysis evidence.",
			"Apply security updates for packages with critical or high CVE findings and rerun analysis.",
			fwCheckNoCVEFindings,
		),
		fwPartialControl(
			"1.6.1", "Mandatory Access Control",
			"Ensure AppArmor profile enforcement is configured",
			"Checks observed AppArmor module enablement; profile enforcement status is not collected automatically and requires manual review.",
			"Review AppArmor profile load and enforce status for confined services on the host.",
			"Enable the AppArmor module and load enforcing profiles for required services.",
			fwCheckAppArmorProfiles,
		),
		fwManualControl(
			"1.1.1", "Filesystem Configuration",
			"Ensure partition mount options are hardened",
			"Requires manual verification of nodev, nosuid, and noexec mount options on separate partitions.",
			"Review findmnt output and /etc/fstab for nodev, nosuid, and noexec options on /tmp, /var/tmp, /var, and /home.",
			"Configure separate partitions with nodev, nosuid, and noexec mount options in /etc/fstab.",
		),
		fwManualControl(
			"1.4.1", "Bootloader Configuration",
			"Ensure GRUB bootloader password is configured",
			"Requires manual verification that a GRUB bootloader password protects boot entries.",
			"Verify grub.cfg contains a password_pbkdf2 entry and that /boot/grub permissions restrict unauthorized edits.",
			"Generate a PBKDF2 GRUB password hash and configure password_pbkdf2 and restricted boot entries.",
		),
	}
	return fwBuildFrameworkDef(
		"cis_debian",
		"CIS Debian Linux 12",
		"12-v1.1.0",
		"CIS Debian Linux 12 benchmark controls evaluated from host compliance, SSH, firewall, package, and analysis evidence.",
		[]string{"debian"},
		controls,
	)
}

func fwSOC2Definition() fwCatalogDef {
	controls := []fwControlDef{
		fwPartialControl(
			"CC6.1", "Logical and Physical Access Controls",
			"Implement logical access security controls",
			"Technical check covers SSH hardening and host account and password policy; access provisioning and review require manual evidence.",
			"Provide access provisioning, least privilege, and periodic access review evidence.",
			"Harden SSH access and enforce host account and password policy controls.",
			fwCheckSSHAndPasswordPolicy,
		),
		fwPartialControl(
			"CC6.6", "Logical and Physical Access Controls",
			"Implement boundary protection controls",
			"Technical check covers host firewall enforcement and absence of open critical or high exposure findings; boundary architecture requires manual evidence.",
			"Provide network boundary diagrams, firewall rule review, and segmentation evidence.",
			"Enable firewall default deny inbound policy and remediate open critical or high exposure findings.",
			fwCheckFirewallAndExposures,
		),
		fwAutomatedControl(
			"CC6.7", "Logical and Physical Access Controls",
			"Implement transmission encryption controls",
			"Technical check evaluates observed TLS certificate validity and SSH cryptographic algorithm posture on the host.",
			"Renew expired TLS certificates, remove legacy TLS protocol versions, and disable weak SSH ciphers and MACs.",
			fwCheckTransportEncryption,
		),
		fwPartialControl(
			"CC6.8", "Logical and Physical Access Controls",
			"Prevent and detect unauthorized software and malicious activity",
			"Technical check evaluates observed mandatory access control enforcement; AppArmor profile enforcement remains uncollected and requires manual review.",
			"Provide endpoint protection, application allow list, and malicious software monitoring evidence.",
			"Enable an enforcing mandatory access control framework and deploy endpoint protection monitoring.",
			fwCheckMACEnforcement,
		),
		fwPartialControl(
			"CC7.1", "System Operations",
			"Detect configuration changes and control vulnerabilities",
			"Technical check evaluates absence of open critical or high CVE findings with authoritative package and OSV analysis evidence; vulnerability management process requires manual evidence.",
			"Provide vulnerability scanning schedule, remediation SLAs, and change detection evidence.",
			"Remediate critical and high CVE findings and maintain vulnerability scanning coverage.",
			fwCheckNoCVEFindings,
		),
		fwPartialControl(
			"CC7.2", "System Operations",
			"Monitor system components for anomalies",
			"Technical check covers host auditd logging and time synchronization evidence; monitoring operations require manual evidence.",
			"Provide monitoring alerts, escalation procedures, and log review evidence.",
			"Enable auditd with loaded rules and active time synchronization.",
			fwCheckAuditAndTimeSync,
		),
		fwManualControl(
			"CC8.1", "Change Management",
			"Implement authorized change management controls",
			"Requires manual verification of change authorization, testing, approval, and deployment controls.",
			"Provide change tickets, approvals, testing results, and deployment records for in-scope systems.",
			"Establish documented change approval, testing, and rollback procedures.",
		),
	}
	return fwBuildFrameworkDef(
		"soc2",
		"SOC 2 Trust Services Criteria",
		"2017-2022",
		"SOC 2 Trust Services Criteria security controls with explicit automated, partial, and manual evidence classification.",
		nil,
		controls,
	)
}

func fwISO27001Definition() fwCatalogDef {
	controls := []fwControlDef{
		fwPartialControl(
			"A.8.8", "Technological Controls",
			"Manage technical vulnerabilities",
			"Technical check evaluates absence of open critical or high CVE findings with authoritative package and OSV analysis evidence; vulnerability management process requires manual evidence.",
			"Provide vulnerability management policy, scanning reports, and remediation records.",
			"Remediate critical and high CVE findings and maintain vulnerability scanning coverage.",
			fwCheckNoCVEFindings,
		),
		fwPartialControl(
			"A.8.9", "Technological Controls",
			"Manage configuration",
			"Technical check covers SSH, firewall, and kernel sysctl hardening; configuration management process requires manual evidence.",
			"Provide hardening baseline documentation, configuration review records, and exception approvals.",
			"Harden SSH, enable firewall default deny inbound, and apply kernel sysctl hardening.",
			fwCheckSystemHardening,
		),
		fwAutomatedControl(
			"A.8.15", "Technological Controls",
			"Implement logging",
			"Technical check evaluates host auditd logging and time synchronization evidence.",
			"Enable auditd with loaded rules and auditd.conf log actions, and enable active time synchronization.",
			fwCheckAuditAndTimeSync,
		),
		fwPartialControl(
			"A.8.16", "Technological Controls",
			"Monitor activities",
			"Technical check covers host auditd logging and time synchronization; monitoring activities require manual evidence.",
			"Provide monitoring coverage, alert triage, and log review records.",
			"Enable auditd logging with loaded rules and active time synchronization.",
			fwCheckAuditAndTimeSync,
		),
		fwPartialControl(
			"A.8.20", "Technological Controls",
			"Secure networks",
			"Technical check covers host firewall enforcement and absence of open critical or high exposure findings; network security architecture requires manual evidence.",
			"Provide network segmentation, firewall rule review, and network monitoring evidence.",
			"Enable firewall default deny inbound policy and remediate open critical or high exposure findings.",
			fwCheckFirewallAndExposures,
		),
		fwAutomatedControl(
			"A.8.24", "Technological Controls",
			"Use cryptography",
			"Technical check evaluates TLS certificate validity, SSH cryptographic algorithm posture, and system crypto policy evidence.",
			"Renew expired TLS certificates, remove legacy TLS protocol versions, disable weak SSH algorithms, and select a non-legacy crypto policy.",
			fwCheckCryptoPolicyAndTransport,
		),
		fwManualControl(
			"A.8.26", "Technological Controls",
			"Apply application security requirements",
			"Requires manual verification of application security requirements and secure development controls.",
			"Provide secure development policy, security requirements, and application testing records.",
			"Document and enforce application security requirements across the development lifecycle.",
		),
	}
	return fwBuildFrameworkDef(
		"iso27001",
		"ISO/IEC 27001",
		"2022",
		"ISO/IEC 27001:2022 Annex A technological and organizational controls with explicit evidence classification.",
		nil,
		controls,
	)
}

func fwPCIDSSDefinition() fwCatalogDef {
	controls := []fwControlDef{
		fwPartialControl(
			"Req-1", "Network Security Controls",
			"Install and maintain network security controls",
			"Technical check covers host firewall enforcement and absence of open critical or high exposure findings; network security control processes require manual evidence.",
			"Provide firewall configuration standards, rule review records, and network diagrams.",
			"Enable firewall default deny inbound policy and remediate open critical or high exposure findings.",
			fwCheckFirewallAndExposures,
		),
		fwPartialControl(
			"Req-2", "Secure Configuration",
			"Apply secure configurations to all system components",
			"Technical check covers SSH hardening, firewall enforcement, and kernel sysctl hardening; configuration standards require manual evidence.",
			"Provide hardening standards, configuration inventories, and change control records.",
			"Harden SSH, enable firewall default deny inbound, and apply kernel sysctl hardening.",
			fwCheckSystemHardening,
		),
		fwAutomatedControl(
			"Req-4", "Transmission Security",
			"Protect cardholder data with strong cryptography during transmission",
			"Technical check evaluates host TLS certificate validity and SSH cryptographic algorithm posture.",
			"Renew expired TLS certificates, remove legacy TLS protocol versions, and disable weak SSH ciphers and MACs.",
			fwCheckTransportEncryption,
		),
		fwPartialControl(
			"Req-6", "Secure Software",
			"Develop and maintain secure systems and software",
			"Technical check evaluates absence of open critical or high CVE findings with authoritative package and OSV analysis evidence; secure development processes require manual evidence.",
			"Provide secure development standards, code review records, and patch management evidence.",
			"Remediate critical and high CVE findings and maintain patch management coverage.",
			fwCheckNoCVEFindings,
		),
		fwPartialControl(
			"Req-8", "Authentication",
			"Identify users and authenticate access to system components",
			"Technical check covers SSH hardening and host account and password policy; identity management processes require manual evidence.",
			"Provide authentication policy, MFA configuration, and account lifecycle review evidence.",
			"Harden SSH authentication and enforce host account and password policy.",
			fwCheckSSHAndPasswordPolicy,
		),
		fwAutomatedControl(
			"Req-10", "Logging and Monitoring",
			"Log and monitor all access to system components",
			"Technical check evaluates host auditd logging and time synchronization evidence.",
			"Enable auditd with loaded rules and auditd.conf log actions, and enable active time synchronization.",
			fwCheckAuditAndTimeSync,
		),
		fwPartialControl(
			"Req-11", "Security Testing",
			"Test security of systems and networks regularly",
			"Technical check evaluates absence of open critical or high CVE findings with authoritative package and OSV analysis evidence; security testing processes require manual evidence.",
			"Provide vulnerability scan schedules, penetration test reports, and remediation tracking.",
			"Remediate critical and high CVE findings and maintain regular security testing coverage.",
			fwCheckNoCVEFindings,
		),
	}
	return fwBuildFrameworkDef(
		"pci_dss_v4",
		"PCI DSS v4.0.1",
		"4.0.1",
		"PCI DSS v4.0.1 requirements with explicit automated, partial, and manual evidence classification.",
		nil,
		controls,
	)
}

func fwHIPAADefinition() fwCatalogDef {
	controls := []fwControlDef{
		fwPartialControl(
			"164.312(a)(1)", "Technical Safeguards",
			"Implement access control",
			"Technical check covers SSH hardening, password and account policy, and mandatory access control enforcement; access control policy requires manual evidence.",
			"Provide access control policy, unique user identification, and access review evidence.",
			"Harden SSH, enforce password and account policy, and enable an enforcing mandatory access control framework.",
			fwCheckAccessControl,
		),
		fwAutomatedControl(
			"164.312(b)", "Technical Safeguards",
			"Implement audit controls",
			"Technical check evaluates host auditd logging and time synchronization evidence.",
			"Enable auditd with loaded rules and auditd.conf log actions, and enable active time synchronization.",
			fwCheckAuditAndTimeSync,
		),
		fwPartialControl(
			"164.312(c)(1)", "Technical Safeguards",
			"Implement integrity controls",
			"Technical check evaluates absence of open critical or high CVE findings with authoritative package and OSV analysis evidence; integrity policy requires manual evidence.",
			"Provide integrity policy, patch management records, and integrity monitoring evidence.",
			"Remediate critical and high CVE findings and maintain integrity monitoring coverage.",
			fwCheckNoCVEFindings,
		),
		fwPartialControl(
			"164.312(d)", "Technical Safeguards",
			"Implement person or entity authentication",
			"Technical check covers SSH hardening and host account and password policy; authentication policy requires manual evidence.",
			"Provide authentication policy, credential management, and identity verification evidence.",
			"Harden SSH authentication and enforce host account and password policy.",
			fwCheckSSHAndPasswordPolicy,
		),
		fwAutomatedControl(
			"164.312(e)(1)", "Technical Safeguards",
			"Implement transmission security",
			"Technical check evaluates host TLS certificate validity and SSH cryptographic algorithm posture.",
			"Renew expired TLS certificates, remove legacy TLS protocol versions, and disable weak SSH ciphers and MACs.",
			fwCheckTransportEncryption,
		),
	}
	return fwBuildFrameworkDef(
		"hipaa",
		"HIPAA Security Rule Technical Safeguards",
		"45 CFR 164.312",
		"HIPAA Security Rule technical safeguard requirements with explicit automated, partial, and manual evidence classification.",
		nil,
		controls,
	)
}
