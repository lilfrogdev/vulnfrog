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
