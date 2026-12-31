package compliance

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var fwTestNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func fwTestIntPtr(value int) *int { return &value }

func fwTestFreshReport(now time.Time) models.CollectorReport {
	observed := now.Add(-1 * time.Hour)
	return models.CollectorReport{
		Status:          models.CollectorStatusComplete,
		StartedAt:       now.Add(-61 * time.Minute),
		CollectedAt:     now.Add(-1 * time.Hour),
		Authoritative:   true,
		CoverageVersion: models.CurrentCoverageVersion,
		SchemaVersion:   models.CurrentObservationSchemaVersion,
		Observation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observed,
		},
	}
}

func fwTestKernelReport(now time.Time) models.CollectorReport {
	report := fwTestFreshReport(now)
	observed := now.Add(-5 * time.Minute)
	report.StartedAt = now.Add(-11 * time.Minute)
	report.CollectedAt = now.Add(-10 * time.Minute)
	report.Observation = &models.Observation{
		State:         models.ObservationStatePresent,
		SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt:    &observed,
	}
	return report
}

func fwTestAllReports(now time.Time) map[string]models.CollectorReport {
	report := fwTestFreshReport(now)
	kernelReport := fwTestKernelReport(now)
	completeFamilies := true
	portsReport := report
	portsReport.PortsCompleteFamilies = &completeFamilies
	return map[string]models.CollectorReport{
		"compliance":      report,
		"ssh":             report,
		"firewall":        report,
		"tls":             report,
		"packages":        kernelReport,
		"ports":           portsReport,
		"host":            kernelReport,
		"fim":             report,
		"stale_libraries": report,
	}
}

func fwTestHealthyCompliance() *models.CompliancePosture {
	return &models.CompliancePosture{
		FIPSEnabled:          true,
		CryptoPolicy:         "DEFAULT",
		WeakSSHCrypto:        []string{},
		SSHCryptoObserved:    true,
		AuditdActive:         true,
		AuditRuleCount:       12,
		AuditMaxLogAction:    "keep_logs",
		AuditSpaceLeftAction: "email",
		AuditdConfObserved:   true,
		AuditRulesObserved:   true,
		MACFramework:         "selinux",
		MACMode:              "enforcing",
		Sysctls: models.SysctlHardening{
			ASLR:            fwTestIntPtr(2),
			IPForward:       fwTestIntPtr(0),
			RPFilter:        fwTestIntPtr(1),
			AcceptRedirects: fwTestIntPtr(0),
			TCPSyncookies:   fwTestIntPtr(1),
			SUIDDumpable:    fwTestIntPtr(0),
			DmesgRestrict:   fwTestIntPtr(1),
		},
		ExtraUID0Accounts:     []string{},
		EmptyPasswordAccounts: 0,
		PassMaxDays:           90,
		PassMinLen:            14,
		PasswdObserved:        true,
		ShadowObserved:        true,
		LoginDefsObserved:     true,
		TimeSyncActive:        true,
		TimeSyncService:       "chronyd",
		AutoUpdatesEnabled:    true,
		AutoUpdatesService:    "unattended-upgrades",
		FapolicydMode:         "enforcing",
		FapolicydIntegrity:    "sha256",
	}
}

func fwTestHealthyFIM(now time.Time) []models.FIMEntry {
	observed := now.Add(-5 * time.Minute)
	observedAt := func() *time.Time { return &observed }
	entry := func(path string, exists bool, missingReason, mode string) models.FIMEntry {
		state := models.ObservationStatePresent
		if !exists {
			state = models.ObservationStateAbsent
		}
		return models.FIMEntry{
			Path:          path,
			Exists:        exists,
			MissingReason: missingReason,
			UID:           0,
			GID:           0,
			Mode:          mode,
			Observation: &models.Observation{
				State:         state,
				SchemaVersion: models.CurrentObservationSchemaVersion,
				ObservedAt:    observedAt(),
			},
		}
	}
	return []models.FIMEntry{
		entry("/etc/ld.so.preload", false, "not_found", ""),
		entry("/etc/passwd", true, "", "0644"),
		entry("/etc/sudoers", true, "", "0440"),
		entry("/etc/ssh/sshd_config", true, "", "0600"),
		entry("/etc/audit/auditd.conf", true, "", "0640"),
	}
}

func fwTestHealthyKernelFacts(host models.Host, distro string, now time.Time) (models.HostMetadata, []models.PackageInfo) {
	observed := now.Add(-5 * time.Minute)
	meta := models.HostMetadata{
		Hostname: host.Hostname,
		Distro:   distro,
		Arch:     "amd64",
		KernelObservation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observed,
		},
		KernelLivepatch: &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
	}
	switch distro {
	case "ubuntu":
		meta.Kernel = "6.8.0-31-generic"
		meta.KernelVersion = meta.Kernel
		meta.KernelBuild = "31~22.04.1"
		return meta, []models.PackageInfo{{
			Name: "linux-image-6.8.0-31-generic", Version: "6.8.0-31.31~22.04.1",
			Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}}
	case "debian":
		meta.Kernel = "6.1.0-27-amd64"
		meta.KernelVersion = meta.Kernel
		meta.KernelBuild = "6.1.119-1"
		return meta, []models.PackageInfo{{
			Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1",
			Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg",
		}}
	default:
		meta.Kernel = "5.14.0-427.el9.x86_64"
		meta.KernelVersion = meta.Kernel
		return meta, []models.PackageInfo{
			{Name: "kernel-core", Version: "5.14.0-427.el9", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
			{Name: "kernel", Version: "5.14.0-427.el9", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
		}
	}
}

func fwTestHealthySnapshot(host models.Host, now time.Time) *models.Snapshot {
	distro := host.Distro
	if distro == "" {
		distro = "ubuntu"
	}
	hostMeta, packages := fwTestHealthyKernelFacts(host, distro, now)
	return &models.Snapshot{
		ID:     "snap-" + host.ID,
		HostID: host.ID,
		Facts: models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
			Host:                  hostMeta,
			Packages:              packages,
			FIM:                   fwTestHealthyFIM(now),
			StaleLibraries:        []models.StaleLibraryProcess{},
			SSH: models.SSHConfig{
				Present:                true,
				Port:                   22,
				PermitRootLogin:        "no",
				PasswordAuthentication: "no",
				PermitEmptyPasswords:   "no",
				PubkeyAuthentication:   "yes",
				MaxAuthTries:           4,
				X11Forwarding:          "no",
				EffectiveObserved:      true,
			},
			Firewall: models.FirewallPosture{
				Backend:        "nftables",
				Active:         true,
				DefaultInbound: "deny",
			},
			Compliance: fwTestHealthyCompliance(),
			TLSCerts: []models.TLSCertInfo{{
				Source:        "nginx",
				Target:        "example.internal",
				NotBefore:     now.Add(-24 * time.Hour),
				NotAfter:      now.Add(48 * time.Hour),
				TLSVersion:    "TLS1.3",
				SelfSigned:    false,
				Expired:       false,
				TrustVerified: func() *bool { v := true; return &v }(),
			}},
			CollectorReports: fwTestAllReports(now),
		},
	}
}

func fwTestOpts(now time.Time, hosts ...models.Host) FrameworkEvalOptions {
	analysis := map[string]HostAnalysisEvidence{}
	for _, host := range hosts {
		analysis[host.ID] = HostAnalysisEvidence{
			SnapshotID:         "snap-" + host.ID,
			AnalysisCompleted:  true,
			OSVOutcomeRecorded: true,
			OSVFailed:          false,
		}
	}
	return FrameworkEvalOptions{
		Now:             now,
		FindingsVisible: true,
		AnalysisByHost:  analysis,
	}
}

func fwTestCC67Control() fwControlDef {
	return fwAutomatedControl("CC6.7", "Access", "Encryption", "desc", "remediation", fwCheckTransportEncryption)
}

func fwTestControl(t *testing.T, eval FrameworkEvaluation, id string) FrameworkControlResult {
	t.Helper()
	for _, control := range eval.Controls {
		if control.ControlID == id {
			return control
		}
	}
	t.Fatalf("control %q not found", id)
	return FrameworkControlResult{}
}

func fwTestEvaluate(t *testing.T, frameworkID string, hosts []models.Host, snapshots map[string]*models.Snapshot, findings []models.Finding, opts FrameworkEvalOptions) FrameworkEvaluation {
	t.Helper()
	eval, err := EvaluateFramework(frameworkID, hosts, snapshots, findings, opts)
	if err != nil {
		t.Fatalf("EvaluateFramework(%s): %v", frameworkID, err)
	}
	return eval
}

func fwTestEvalControl(t *testing.T, ctl fwControlDef, hosts []models.Host, snapshots map[string]*models.Snapshot, findings []models.Finding, opts FrameworkEvalOptions) FrameworkControlResult {
	t.Helper()
	if opts.MaxFreshnessAge <= 0 {
		opts.MaxFreshnessAge = DefaultFrameworkMaxFreshnessAge
	}
	if opts.MaxClockSkew <= 0 {
		opts.MaxClockSkew = models.DefaultMaxClockSkew
	}
	entries := make([]fwHostEntry, 0, len(hosts))
	observed := 0
	for _, host := range hosts {
		snap := snapshots[host.ID]
		entries = append(entries, fwHostEntry{Host: host, Snapshot: snap, Distro: fwHostDistro(host, snap), Eligible: true})
		if snap != nil {
			observed++
		}
	}
	byHost := make(map[string][]models.Finding, len(hosts))
	for _, finding := range findings {
		byHost[finding.HostID] = append(byHost[finding.HostID], finding)
	}
	return fwEvaluateControl(ctl, entries, byHost, opts, opts.Now, len(hosts), observed)
}

func TestFrameworksCatalogMetadata(t *testing.T) {
	frameworks := ListFrameworks()
	wantIDs := []string{"cis_ubuntu", "cis_rhel", "cis_debian"}
	if len(frameworks) != len(wantIDs) {
		t.Fatalf("frameworks = %d, want %d", len(frameworks), len(wantIDs))
	}
	wantVersions := map[string]string{
		"cis_ubuntu": "24.04-v1.0.0",
		"cis_rhel":   "9-v2.0.0",
		"cis_debian": "12-v1.1.0",
	}
	for i, info := range frameworks {
		if info.ID != wantIDs[i] {
			t.Errorf("framework %d = %q, want %q", i, info.ID, wantIDs[i])
		}
		if info.Version != wantVersions[info.ID] {
			t.Errorf("framework %s version = %q, want %q", info.ID, info.Version, wantVersions[info.ID])
		}
		if info.Name == "" || info.Description == "" {
			t.Errorf("framework %s missing metadata", info.ID)
		}
		if info.ControlCount != info.AutomatedCount+info.PartialCount+info.ManualCount {
			t.Errorf("framework %s counts inconsistent: %+v", info.ID, info)
		}
		if !ValidFrameworkID(info.ID) {
			t.Errorf("ValidFrameworkID(%q) = false", info.ID)
		}
		def, ok := fwFrameworkByID(info.ID)
		if !ok {
			t.Fatalf("definition missing for %s", info.ID)
		}
		if info.ControlCount != len(def.Controls) {
			t.Errorf("framework %s control count = %d, want %d", info.ID, info.ControlCount, len(def.Controls))
		}
		if len(info.TargetDistros) != len(def.Info.TargetDistros) {
			t.Errorf("framework %s target distros mismatch", info.ID)
		}
	}
	if ValidFrameworkID("unknown") || ValidFrameworkID("") {
		t.Fatal("unknown framework id validated")
	}
	cisUbuntu := frameworks[0]
	if !reflect.DeepEqual(cisUbuntu.TargetDistros, []string{"ubuntu"}) {
		t.Errorf("cis_ubuntu targets = %v", cisUbuntu.TargetDistros)
	}
	cisRHEL := frameworks[1]
	wantRHELTargets := []string{"rhel", "redhat", "rocky", "almalinux", "alma", "centos", "ol", "oracle"}
	if !reflect.DeepEqual(cisRHEL.TargetDistros, wantRHELTargets) {
		t.Errorf("cis_rhel targets = %v", cisRHEL.TargetDistros)
	}
	cisDebian := frameworks[2]
	if !reflect.DeepEqual(cisDebian.TargetDistros, []string{"debian"}) {
		t.Errorf("cis_debian targets = %v", cisDebian.TargetDistros)
	}
	for _, removed := range []string{"soc2", "iso27001", "pci_dss_v4", "hipaa"} {
		if ValidFrameworkID(removed) {
			t.Errorf("removed framework %q is still valid", removed)
		}
		if _, err := EvaluateFramework(removed, nil, nil, nil, FrameworkEvalOptions{}); err == nil {
			t.Errorf("removed framework %q did not return error", removed)
		}
	}

	frameworks[0].TargetDistros[0] = "mutated"
	fresh := ListFrameworks()
	if fresh[0].TargetDistros[0] != "ubuntu" {
		t.Fatal("ListFrameworks returned aliased target distros")
	}

	expectedControls := map[string][]string{
		"cis_ubuntu": {"1.5.1", "3.5.2", "4.1.1", "1.5.3", "5.3.1", "2.1.1", "1.2.1", "1.9.1", "1.6.1", "1.1.1", "1.4.1", "1.5.2", "1.9.2", "1.3.2", "1.9.3", "3.5.3"},
		"cis_rhel":   {"1.1.1", "1.1.2", "1.1.3", "1.1.4", "4.1.1", "1.5.1", "3.5.2", "1.5.3", "5.3.1", "2.1.1", "1.1.5", "1.4.1", "1.3.1", "1.9.1", "1.5.2", "1.9.2", "1.3.2", "1.9.3", "3.5.3"},
		"cis_debian": {"1.5.1", "3.5.2", "4.1.1", "1.5.3", "5.3.1", "2.1.1", "1.2.1", "1.9.1", "1.6.1", "1.1.1", "1.4.1", "1.5.2", "1.9.2", "1.3.2", "1.9.3", "3.5.3"},
	}
	expectedModes := map[string]map[string]string{
		"cis_ubuntu": {"1.6.1": EvidenceModePartial, "1.1.1": EvidenceModeManual, "1.4.1": EvidenceModeManual},
		"cis_rhel":   {"1.1.5": EvidenceModeManual, "1.4.1": EvidenceModeManual, "1.3.1": EvidenceModeManual},
		"cis_debian": {"1.6.1": EvidenceModePartial, "1.1.1": EvidenceModeManual, "1.4.1": EvidenceModeManual},
	}
	for _, info := range frameworks {
		eval := fwTestEvaluate(t, info.ID, nil, nil, nil, FrameworkEvalOptions{Now: fwTestNow})
		gotIDs := make([]string, 0, len(eval.Controls))
		for _, control := range eval.Controls {
			gotIDs = append(gotIDs, control.ControlID)
			if control.Title == "" || control.Description == "" {
				t.Errorf("%s/%s missing title or description", info.ID, control.ControlID)
			}
			if control.EvidenceMode == EvidenceModeManual && (control.ManualGuidance == "" || control.Remediation == "") {
				t.Errorf("%s/%s manual control missing guidance or remediation", info.ID, control.ControlID)
			}
			if control.EvidenceMode != EvidenceModeManual && control.Remediation == "" {
				t.Errorf("%s/%s missing remediation", info.ID, control.ControlID)
			}
			if wantMode, ok := expectedModes[info.ID][control.ControlID]; ok && control.EvidenceMode != wantMode {
				t.Errorf("%s/%s mode = %q, want %q", info.ID, control.ControlID, control.EvidenceMode, wantMode)
			}
		}
		if !reflect.DeepEqual(gotIDs, expectedControls[info.ID]) {
			t.Errorf("%s controls = %v, want %v", info.ID, gotIDs, expectedControls[info.ID])
		}
	}

	if _, err := EvaluateFramework("does_not_exist", nil, nil, nil, FrameworkEvalOptions{}); err == nil {
		t.Fatal("unknown framework did not return error")
	}
}

func TestFrameworkEvidenceHonesty(t *testing.T) {
	ubuntu := models.Host{ID: "h-ubuntu", Hostname: "ubuntu-01", Distro: "ubuntu"}
	snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
	opts := fwTestOpts(fwTestNow, ubuntu)

	eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
	for _, control := range eval.Controls {
		if control.EvidenceMode == EvidenceModeManual {
			if control.Status != FrameworkStatusManualReview {
				t.Errorf("manual control %s status = %q, want manual_review", control.ControlID, control.Status)
			}
			for _, host := range control.HostEvidence {
				if host.Status != FrameworkStatusManualReview {
					t.Errorf("manual control %s host status = %q", control.ControlID, host.Status)
				}
			}
		}
		if control.EvidenceMode == EvidenceModePartial && control.Status == FrameworkStatusPass {
			t.Errorf("partial control %s returned pass", control.ControlID)
		}
		if control.AutomatedSubstatus == FrameworkStatusPass && control.Status == FrameworkStatusPass {
			t.Errorf("partial control %s reported pass substatus and pass status", control.ControlID)
		}
	}

	// Healthy CIS Ubuntu automated controls should pass with complete authoritative evidence.
	for _, id := range []string{"1.5.1", "3.5.2", "4.1.1", "1.5.3", "5.3.1", "2.1.1", "1.2.1", "1.9.1", "1.5.2", "1.9.2", "1.3.2", "1.9.3", "3.5.3"} {
		control := fwTestControl(t, eval, id)
		if control.Status != FrameworkStatusPass {
			t.Errorf("healthy automated control %s status = %q, want pass", id, control.Status)
		}
	}
	if eval.AutomatedPassRate == nil || *eval.AutomatedPassRate != 100 {
		t.Errorf("healthy automated pass rate = %v, want 100", eval.AutomatedPassRate)
	}

	// AppArmor module enabled is not profile enforcement proof and never passes.
	apparmorHost := ubuntu
	apparmorSnap := fwTestHealthySnapshot(apparmorHost, fwTestNow)
	apparmorSnap.Facts.Compliance.MACFramework = "apparmor"
	apparmorSnap.Facts.Compliance.MACMode = "enforcing"
	apparmorEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{apparmorHost}, map[string]*models.Snapshot{apparmorHost.ID: apparmorSnap}, nil, fwTestOpts(fwTestNow, apparmorHost))
	apparmorControl := fwTestControl(t, apparmorEval, "1.6.1")
	if apparmorControl.Status == FrameworkStatusPass || apparmorControl.AutomatedSubstatus != FrameworkStatusUnknown {
		t.Fatalf("apparmor partial control status=%q substatus=%q, want unknown/unknown", apparmorControl.Status, apparmorControl.AutomatedSubstatus)
	}
	if len(apparmorControl.HostEvidence) != 1 || apparmorControl.HostEvidence[0].Status != FrameworkStatusUnknown {
		t.Fatalf("apparmor host evidence = %+v", apparmorControl.HostEvidence)
	}
	if apparmorControl.HostEvidence[0].ObservedFields["facts.compliance.apparmor_profile_enforcement"] != "uncollected" {
		t.Fatalf("apparmor host fields = %+v", apparmorControl.HostEvidence[0].ObservedFields)
	}
	cc68Ctl := fwPartialControl("CC6.8", "Access", "MAC", "desc", "guidance", "remediation", fwCheckMACEnforcement)
	cc68 := fwTestEvalControl(t, cc68Ctl, []models.Host{apparmorHost}, map[string]*models.Snapshot{apparmorHost.ID: apparmorSnap}, nil, fwTestOpts(fwTestNow, apparmorHost))
	if cc68.Status == FrameworkStatusPass || cc68.AutomatedSubstatus != FrameworkStatusUnknown {
		t.Fatalf("CC6.8 apparmor status=%q substatus=%q, want unknown/unknown", cc68.Status, cc68.AutomatedSubstatus)
	}

	// Partial control technical pass maps to manual_review, technical fail to fail, missing evidence to unknown.
	cc61Ctl := fwPartialControl("CC6.1", "Access", "Access", "desc", "guidance", "remediation", fwCheckSSHAndPasswordPolicy)
	cc61 := fwTestEvalControl(t, cc61Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
	if cc61.Status != FrameworkStatusManualReview || cc61.AutomatedSubstatus != FrameworkStatusPass {
		t.Errorf("CC6.1 healthy status=%q substatus=%q, want manual_review/pass", cc61.Status, cc61.AutomatedSubstatus)
	}
	if cc61.ManualHosts != 1 || cc61.PassedHosts != 0 {
		t.Errorf("CC6.1 healthy counts = %+v", cc61)
	}

	sshFailSnap := fwTestHealthySnapshot(ubuntu, fwTestNow)
	sshFailSnap.Facts.SSH.PermitRootLogin = "yes"
	cc61Fail := fwTestEvalControl(t, cc61Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: sshFailSnap}, nil, opts)
	if cc61Fail.Status != FrameworkStatusFail || cc61Fail.AutomatedSubstatus != FrameworkStatusFail || cc61Fail.FailedHosts != 1 {
		t.Errorf("CC6.1 ssh violation status=%q substatus=%q counts=%+v", cc61Fail.Status, cc61Fail.AutomatedSubstatus, cc61Fail)
	}

	missingShadowSnap := fwTestHealthySnapshot(ubuntu, fwTestNow)
	missingShadowSnap.Facts.Compliance.ShadowObserved = false
	missingShadowSnap.Facts.Compliance.EmptyPasswordAccounts = 0
	missingShadowEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missingShadowSnap}, nil, opts)
	passPolicy := fwTestControl(t, missingShadowEval, "5.3.1")
	if passPolicy.Status != FrameworkStatusUnknown {
		t.Errorf("shadow unobserved status = %q, want unknown", passPolicy.Status)
	}

	emptyPasswordSnap := fwTestHealthySnapshot(ubuntu, fwTestNow)
	emptyPasswordSnap.Facts.Compliance.ShadowObserved = false
	emptyPasswordSnap.Facts.Compliance.EmptyPasswordAccounts = 2
	emptyPasswordEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: emptyPasswordSnap}, nil, opts)
	if got := fwTestControl(t, emptyPasswordEval, "5.3.1").Status; got != FrameworkStatusFail {
		t.Errorf("empty passwords observed status = %q, want fail", got)
	}

	extraUIDSnap := fwTestHealthySnapshot(ubuntu, fwTestNow)
	extraUIDSnap.Facts.Compliance.PasswdObserved = false
	extraUIDSnap.Facts.Compliance.ExtraUID0Accounts = []string{"root2"}
	extraUIDEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: extraUIDSnap}, nil, opts)
	if got := fwTestControl(t, extraUIDEval, "5.3.1").Status; got != FrameworkStatusFail {
		t.Errorf("extra uid0 status = %q, want fail", got)
	}

	loginDefsUnobserved := fwTestHealthySnapshot(ubuntu, fwTestNow)
	loginDefsUnobserved.Facts.Compliance.LoginDefsObserved = false
	loginDefsEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: loginDefsUnobserved}, nil, opts)
	if got := fwTestControl(t, loginDefsEval, "5.3.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("login.defs unobserved status = %q, want unknown", got)
	}

	zeroMaxDays := fwTestHealthySnapshot(ubuntu, fwTestNow)
	zeroMaxDays.Facts.Compliance.PassMaxDays = 0
	zeroMaxDaysEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: zeroMaxDays}, nil, opts)
	if got := fwTestControl(t, zeroMaxDaysEval, "5.3.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("pass max days zero status = %q, want unknown", got)
	}

	weakMinLen := fwTestHealthySnapshot(ubuntu, fwTestNow)
	weakMinLen.Facts.Compliance.PassMinLen = 4
	weakMinLenEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: weakMinLen}, nil, opts)
	if got := fwTestControl(t, weakMinLenEval, "5.3.1").Status; got != FrameworkStatusFail {
		t.Errorf("weak password length status = %q, want fail", got)
	}

	sshCryptoUnobserved := fwTestHealthySnapshot(ubuntu, fwTestNow)
	sshCryptoUnobserved.Facts.Compliance.SSHCryptoObserved = false
	sshCryptoUnobserved.Facts.Compliance.WeakSSHCrypto = nil
	cc67Ctl := fwAutomatedControl("CC6.7", "Access", "Encryption", "desc", "remediation", fwCheckTransportEncryption)
	sshCryptoEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: sshCryptoUnobserved}, nil, opts)
	if got := sshCryptoEval.Status; got != FrameworkStatusUnknown {
		t.Errorf("ssh crypto unobserved CC6.7 status = %q, want unknown", got)
	}

	weakSSHCrypto := fwTestHealthySnapshot(ubuntu, fwTestNow)
	weakSSHCrypto.Facts.Compliance.SSHCryptoObserved = false
	weakSSHCrypto.Facts.Compliance.WeakSSHCrypto = []string{"cipher:3des-cbc"}
	weakSSHCryptoEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: weakSSHCrypto}, nil, opts)
	if got := weakSSHCryptoEval.Status; got != FrameworkStatusFail {
		t.Errorf("weak ssh crypto CC6.7 status = %q, want fail", got)
	}

	// Stale/future/inverted/missing/non-authoritative/truncated reports must yield unknown.
	reportCases := []struct {
		name   string
		mutate func(*models.CollectorReport)
		remove bool
	}{
		{name: "missing", remove: true},
		{name: "partial_status", mutate: func(r *models.CollectorReport) { r.Status = models.CollectorStatusPartial }},
		{name: "non_authoritative", mutate: func(r *models.CollectorReport) { r.Authoritative = false }},
		{name: "truncated", mutate: func(r *models.CollectorReport) { r.Truncated = true }},
		{name: "zero_collected", mutate: func(r *models.CollectorReport) { r.CollectedAt = time.Time{} }},
		{name: "stale", mutate: func(r *models.CollectorReport) {
			r.StartedAt = fwTestNow.Add(-26 * time.Hour)
			r.CollectedAt = fwTestNow.Add(-25 * time.Hour)
		}},
		{name: "future", mutate: func(r *models.CollectorReport) { r.CollectedAt = fwTestNow.Add(10 * time.Minute) }},
		{name: "inverted", mutate: func(r *models.CollectorReport) {
			r.StartedAt = fwTestNow.Add(-30 * time.Minute)
			r.CollectedAt = fwTestNow.Add(-2 * time.Hour)
		}},
	}
	for _, tc := range reportCases {
		t.Run("compliance_report_"+tc.name, func(t *testing.T) {
			badSnap := fwTestHealthySnapshot(ubuntu, fwTestNow)
			reports := map[string]models.CollectorReport{}
			for name, report := range badSnap.Facts.CollectorReports {
				reports[name] = report
			}
			if tc.remove {
				delete(reports, "compliance")
			} else {
				report := reports["compliance"]
				tc.mutate(&report)
				reports["compliance"] = report
			}
			badSnap.Facts.CollectorReports = reports
			badEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: badSnap}, nil, opts)
			if got := fwTestControl(t, badEval, "4.1.1").Status; got != FrameworkStatusUnknown {
				t.Errorf("compliance report %s audit status = %q, want unknown", tc.name, got)
			}
		})
	}

	// Custom freshness budget is respected.
	tightOpts := opts
	tightOpts.MaxFreshnessAge = 30 * time.Minute
	tightEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, tightOpts)
	if got := fwTestControl(t, tightEval, "4.1.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("tight freshness status = %q, want unknown", got)
	}

	// Non-compliance collectors are enforced for their underlying controls.
	for _, tc := range []struct {
		collector string
		control   string
		present   bool
	}{
		{collector: "ssh", control: "1.5.1", present: true},
		{collector: "firewall", control: "3.5.2", present: true},
		{collector: "tls", control: "CC6.7", present: false},
	} {
		t.Run("collector_"+tc.collector, func(t *testing.T) {
			badSnap := fwTestHealthySnapshot(ubuntu, fwTestNow)
			delete(badSnap.Facts.CollectorReports, tc.collector)
			if !tc.present {
				result := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: badSnap}, nil, opts)
				if result.Status != FrameworkStatusUnknown {
					t.Errorf("missing %s collector control status = %q, want unknown", tc.collector, result.Status)
				}
				return
			}
			badEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: badSnap}, nil, opts)
			if got := fwTestControl(t, badEval, tc.control).Status; got != FrameworkStatusUnknown {
				t.Errorf("missing %s collector control status = %q, want unknown", tc.collector, got)
			}
		})
	}

	// TLS certificate expiry is recomputed from NotAfter at evaluation time.
	expiredCertSnap := fwTestHealthySnapshot(ubuntu, fwTestNow)
	expiredCertSnap.Facts.TLSCerts[0].NotAfter = fwTestNow.Add(-2 * time.Hour)
	expiredCertSnap.Facts.TLSCerts[0].Expired = false
	expiredCertEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: expiredCertSnap}, nil, opts)
	if got := expiredCertEval.Status; got != FrameworkStatusFail {
		t.Errorf("expired certificate status = %q, want fail", got)
	}

	// Auditd rules and auditd.conf observation honesty.
	noAuditRules := fwTestHealthySnapshot(ubuntu, fwTestNow)
	noAuditRules.Facts.Compliance.AuditRulesObserved = false
	noAuditRules.Facts.Compliance.AuditRuleCount = 0
	noAuditRulesEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: noAuditRules}, nil, opts)
	if got := fwTestControl(t, noAuditRulesEval, "4.1.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("audit rules unobserved status = %q, want unknown", got)
	}
	noAuditConf := fwTestHealthySnapshot(ubuntu, fwTestNow)
	noAuditConf.Facts.Compliance.AuditdConfObserved = false
	noAuditConfEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: noAuditConf}, nil, opts)
	if got := fwTestControl(t, noAuditConfEval, "4.1.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("auditd conf unobserved status = %q, want unknown", got)
	}
	zeroRules := fwTestHealthySnapshot(ubuntu, fwTestNow)
	zeroRules.Facts.Compliance.AuditRuleCount = 0
	zeroRulesEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: zeroRules}, nil, opts)
	if got := fwTestControl(t, zeroRulesEval, "4.1.1").Status; got != FrameworkStatusFail {
		t.Errorf("zero audit rules status = %q, want fail", got)
	}
}

func TestFrameworkFindingHonesty(t *testing.T) {
	ubuntu := models.Host{ID: "h-ubuntu", Hostname: "ubuntu-01", Distro: "ubuntu"}
	snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
	snaps := map[string]*models.Snapshot{ubuntu.ID: snap}
	opts := fwTestOpts(fwTestNow, ubuntu)

	openCVE := models.Finding{
		ID: "f-1", HostID: ubuntu.ID, SnapshotID: snap.ID,
		Category: models.CategoryCVE, Severity: models.SeverityCritical,
		Status: models.FindingStatusOpen, Title: "Critical CVE",
	}
	noVisibility := opts
	noVisibility.FindingsVisible = false
	eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, []models.Finding{openCVE}, noVisibility)
	control := fwTestControl(t, eval, "1.9.1")
	if control.Status != FrameworkStatusFail || control.FailedHosts != 1 {
		t.Errorf("open critical cve with hidden findings status = %q counts=%+v", control.Status, control)
	}

	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, nil, noVisibility)
	if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("cve absence with hidden findings status = %q, want unknown", got)
	}

	noAnalysis := opts
	noAnalysis.AnalysisByHost = nil
	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, nil, noAnalysis)
	if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("cve absence with no analysis status = %q, want unknown", got)
	}

	wrongSnapshot := opts
	wrongSnapshot.AnalysisByHost = map[string]HostAnalysisEvidence{
		ubuntu.ID: {SnapshotID: "other-snap", AnalysisCompleted: true, OSVOutcomeRecorded: true},
	}
	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, nil, wrongSnapshot)
	if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("cve absence with mismatched snapshot status = %q, want unknown", got)
	}

	incomplete := opts
	incomplete.AnalysisByHost = map[string]HostAnalysisEvidence{
		ubuntu.ID: {SnapshotID: snap.ID, AnalysisCompleted: false, OSVOutcomeRecorded: true},
	}
	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, nil, incomplete)
	if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("cve absence incomplete analysis status = %q, want unknown", got)
	}

	noOSV := opts
	noOSV.AnalysisByHost = map[string]HostAnalysisEvidence{
		ubuntu.ID: {SnapshotID: snap.ID, AnalysisCompleted: true, OSVOutcomeRecorded: false},
	}
	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, nil, noOSV)
	if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("cve absence missing osv outcome status = %q, want unknown", got)
	}

	failedOSV := opts
	failedOSV.AnalysisByHost = map[string]HostAnalysisEvidence{
		ubuntu.ID: {SnapshotID: snap.ID, AnalysisCompleted: true, OSVOutcomeRecorded: true, OSVFailed: true},
	}
	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, nil, failedOSV)
	if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("cve absence failed osv status = %q, want unknown", got)
	}

	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, snaps, nil, opts)
	if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusPass {
		t.Errorf("cve absence with full evidence status = %q, want pass", got)
	}

	openExposure := models.Finding{
		ID: "f-2", HostID: ubuntu.ID, SnapshotID: snap.ID,
		Category: models.CategoryExposure, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "Exposure",
	}
	cc66Ctl := fwPartialControl("CC6.6", "Access", "Boundary", "desc", "guidance", "remediation", fwCheckFirewallAndExposures)
	cc66 := fwTestEvalControl(t, cc66Ctl, []models.Host{ubuntu}, snaps, []models.Finding{openExposure}, opts)
	if cc66.Status != FrameworkStatusFail || cc66.AutomatedSubstatus != FrameworkStatusFail {
		t.Errorf("open exposure CC6.6 status=%q substatus=%q, want fail/fail", cc66.Status, cc66.AutomatedSubstatus)
	}

	cc66 = fwTestEvalControl(t, cc66Ctl, []models.Host{ubuntu}, snaps, nil, noVisibility)
	if cc66.Status != FrameworkStatusUnknown || cc66.AutomatedSubstatus != FrameworkStatusUnknown {
		t.Errorf("exposure absence hidden findings CC6.6 status=%q substatus=%q, want unknown/unknown", cc66.Status, cc66.AutomatedSubstatus)
	}

	cc66 = fwTestEvalControl(t, cc66Ctl, []models.Host{ubuntu}, snaps, nil, noAnalysis)
	if cc66.Status != FrameworkStatusUnknown || cc66.AutomatedSubstatus != FrameworkStatusUnknown {
		t.Errorf("exposure absence no analysis CC6.6 status=%q substatus=%q", cc66.Status, cc66.AutomatedSubstatus)
	}

	missingPorts := fwTestHealthySnapshot(ubuntu, fwTestNow)
	delete(missingPorts.Facts.CollectorReports, "ports")
	cc66 = fwTestEvalControl(t, cc66Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missingPorts}, nil, opts)
	if cc66.Status != FrameworkStatusUnknown || cc66.AutomatedSubstatus != FrameworkStatusUnknown {
		t.Errorf("exposure absence missing ports CC6.6 status=%q substatus=%q", cc66.Status, cc66.AutomatedSubstatus)
	}

	cc66 = fwTestEvalControl(t, cc66Ctl, []models.Host{ubuntu}, snaps, nil, opts)
	if cc66.Status != FrameworkStatusManualReview || cc66.AutomatedSubstatus != FrameworkStatusPass {
		t.Errorf("exposure absence full evidence CC6.6 status=%q substatus=%q, want manual_review/pass", cc66.Status, cc66.AutomatedSubstatus)
	}
}

func TestFrameworkCISDistroFiltering(t *testing.T) {
	ubuntu := models.Host{ID: "h-ubuntu", Hostname: "ubuntu-01", Distro: "ubuntu"}
	rhel := models.Host{ID: "h-rhel", Hostname: "rhel-01", Distro: "rhel"}
	hosts := []models.Host{ubuntu, rhel}
	snaps := map[string]*models.Snapshot{
		ubuntu.ID: fwTestHealthySnapshot(ubuntu, fwTestNow),
		rhel.ID:   fwTestHealthySnapshot(rhel, fwTestNow),
	}
	eval := fwTestEvaluate(t, "cis_ubuntu", hosts, snaps, nil, fwTestOpts(fwTestNow, hosts...))
	if eval.TotalHosts != 2 || eval.EligibleHosts != 1 || eval.ExcludedHosts != 1 || eval.ObservedHosts != 1 {
		t.Fatalf("distro counts = total=%d eligible=%d excluded=%d observed=%d", eval.TotalHosts, eval.EligibleHosts, eval.ExcludedHosts, eval.ObservedHosts)
	}
	sshControl := fwTestControl(t, eval, "1.5.1")
	if sshControl.Status != FrameworkStatusPass {
		t.Errorf("eligible ubuntu ssh control status = %q, want pass", sshControl.Status)
	}
	if len(sshControl.HostEvidence) != 1 || sshControl.HostEvidence[0].HostID != ubuntu.ID {
		t.Errorf("eligible host evidence = %+v", sshControl.HostEvidence)
	}
	manualControl := fwTestControl(t, eval, "1.1.1")
	if len(manualControl.HostEvidence) != 1 || manualControl.HostEvidence[0].HostID != ubuntu.ID || manualControl.ManualHosts != 1 {
		t.Errorf("manual host evidence = %+v", manualControl)
	}

	eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{rhel}, map[string]*models.Snapshot{rhel.ID: snaps[rhel.ID]}, nil, fwTestOpts(fwTestNow, rhel))
	if eval.EligibleHosts != 0 || eval.ExcludedHosts != 1 || eval.ObservedHosts != 0 {
		t.Fatalf("excluded-only counts = %+v", eval)
	}
	if eval.AutomatedPassRate != nil {
		t.Errorf("excluded-only pass rate = %v, want nil", *eval.AutomatedPassRate)
	}
	for _, control := range eval.Controls {
		if control.EvidenceMode == EvidenceModeManual {
			if control.Status != FrameworkStatusManualReview {
				t.Errorf("excluded-only manual control %s status = %q", control.ControlID, control.Status)
			}
			continue
		}
		if control.Status != FrameworkStatusUnknown {
			t.Errorf("excluded-only control %s status = %q, want unknown", control.ControlID, control.Status)
		}
		if control.EvidenceMode == EvidenceModePartial && control.AutomatedSubstatus != FrameworkStatusUnknown {
			t.Errorf("excluded-only partial control %s substatus = %q", control.ControlID, control.AutomatedSubstatus)
		}
	}

	noSnapEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{}, nil, fwTestOpts(fwTestNow, ubuntu))
	if noSnapEval.EligibleHosts != 1 || noSnapEval.ObservedHosts != 0 || noSnapEval.AutomatedPassRate != nil {
		t.Fatalf("unobserved counts = %+v rate=%v", noSnapEval, noSnapEval.AutomatedPassRate)
	}
	if got := fwTestControl(t, noSnapEval, "1.5.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("unobserved automated control status = %q, want unknown", got)
	}
	if got := fwTestControl(t, noSnapEval, "1.6.1").Status; got != FrameworkStatusUnknown {
		t.Errorf("unobserved partial control status = %q, want unknown", got)
	}
	if got := fwTestControl(t, noSnapEval, "1.1.1"); got.Status != FrameworkStatusManualReview || got.ManualHosts != 1 {
		t.Errorf("unobserved manual control = %+v", got)
	}

	for _, distro := range []string{"rhel", "redhat", "rocky", "almalinux", "alma", "centos", "ol", "oracle"} {
		host := models.Host{ID: "h-" + distro, Hostname: distro, Distro: distro}
		eval := fwTestEvaluate(t, "cis_rhel", []models.Host{host}, map[string]*models.Snapshot{host.ID: fwTestHealthySnapshot(host, fwTestNow)}, nil, fwTestOpts(fwTestNow, host))
		if eval.EligibleHosts != 1 {
			t.Errorf("cis_rhel distro %q eligible = %d, want 1", distro, eval.EligibleHosts)
		}
	}
	ubuntuOnRHEL := fwTestEvaluate(t, "cis_rhel", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snaps[ubuntu.ID]}, nil, fwTestOpts(fwTestNow, ubuntu))
	if ubuntuOnRHEL.EligibleHosts != 0 || ubuntuOnRHEL.ExcludedHosts != 1 {
		t.Errorf("ubuntu on cis_rhel eligible=%d excluded=%d", ubuntuOnRHEL.EligibleHosts, ubuntuOnRHEL.ExcludedHosts)
	}
	fallbackHost := models.Host{ID: "h-fallback", Hostname: "debian-fallback"}
	fallbackSnap := fwTestHealthySnapshot(fallbackHost, fwTestNow)
	fallbackSnap.Facts.Host.Distro = "debian"
	eval = fwTestEvaluate(t, "cis_debian", []models.Host{fallbackHost}, map[string]*models.Snapshot{fallbackHost.ID: fallbackSnap}, nil, fwTestOpts(fwTestNow, fallbackHost))
	if eval.EligibleHosts != 1 {
		t.Errorf("snapshot distro fallback eligible = %d, want 1", eval.EligibleHosts)
	}
}

func TestFrameworkRound1Regressions(t *testing.T) {
	ubuntu := models.Host{ID: "h-ubuntu", Hostname: "ubuntu-01", Distro: "ubuntu"}
	opts := fwTestOpts(fwTestNow, ubuntu)

	aslrOnly := fwTestHealthySnapshot(ubuntu, fwTestNow)
	aslrOnly.Facts.Compliance.Sysctls = models.SysctlHardening{ASLR: fwTestIntPtr(2)}
	aslrEval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: aslrOnly}, nil, opts)
	if got := fwTestControl(t, aslrEval, "1.5.3").Status; got != FrameworkStatusUnknown {
		t.Errorf("aslr-only sysctl status = %q, want unknown", got)
	}

	rhel := models.Host{ID: "h-rhel", Hostname: "rhel-01", Distro: "rhel"}
	for _, policy := range []string{"LEGACY", "DEFAULT:NO-FIPS", "DEFAULT:SHA1"} {
		t.Run("fips_"+policy, func(t *testing.T) {
			snap := fwTestHealthySnapshot(rhel, fwTestNow)
			snap.Facts.Compliance.FIPSEnabled = true
			snap.Facts.Compliance.CryptoPolicy = policy
			eval := fwTestEvaluate(t, "cis_rhel", []models.Host{rhel}, map[string]*models.Snapshot{rhel.ID: snap}, nil, fwTestOpts(fwTestNow, rhel))
			if got := fwTestControl(t, eval, "1.1.3").Status; got != FrameworkStatusFail {
				t.Errorf("fips with weak crypto policy %q status = %q, want fail", policy, got)
			}
		})
	}

	fileOnly := fwTestHealthySnapshot(ubuntu, fwTestNow)
	fileOnly.Facts.TLSCerts[0].Source = "nginx"
	fileOnly.Facts.TLSCerts[0].TLSVersion = ""
	fileOnlyCtx := fwHostContext{
		Host:     ubuntu,
		Snapshot: fileOnly,
		Opts:     opts,
		Now:      fwTestNow,
		MaxAge:   DefaultFrameworkMaxFreshnessAge,
		MaxSkew:  models.DefaultMaxClockSkew,
	}
	if got := fwCheckTLSCertificates(fileOnlyCtx).Status; got != FrameworkStatusUnknown {
		t.Errorf("file-only tls cert protocol status = %q, want unknown", got)
	}
	fileOnly.Facts.Compliance.SSHCryptoObserved = false
	fileOnly.Facts.Compliance.WeakSSHCrypto = nil
	cc67Ctl := fwTestCC67Control()
	fileOnlyEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: fileOnly}, nil, opts)
	if got := fileOnlyEval.Status; got != FrameworkStatusUnknown {
		t.Errorf("file-only tls cert CC6.7 status = %q, want unknown", got)
	}

	unknownVersion := fwTestHealthySnapshot(ubuntu, fwTestNow)
	unknownVersion.Facts.TLSCerts[0].Source = "probe"
	unknownVersion.Facts.TLSCerts[0].TLSVersion = "TLS 9.9"
	unknownVersionEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: unknownVersion}, nil, opts)
	if got := unknownVersionEval.Status; got != FrameworkStatusUnknown {
		t.Errorf("unrecognized live tls version CC6.7 status = %q, want unknown", got)
	}

	futureCert := fwTestHealthySnapshot(ubuntu, fwTestNow)
	futureCert.Facts.TLSCerts[0].NotBefore = fwTestNow.Add(time.Hour)
	futureEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: futureCert}, nil, opts)
	if got := futureEval.Status; got != FrameworkStatusFail {
		t.Errorf("future not_before certificate CC6.7 status = %q, want fail", got)
	}
}

func TestFrameworkRound2Regressions(t *testing.T) {
	ubuntu := models.Host{ID: "h-ubuntu", Hostname: "ubuntu-01", Distro: "ubuntu"}
	opts := fwTestOpts(fwTestNow, ubuntu)

	rhel := models.Host{ID: "h-rhel", Hostname: "rhel-01", Distro: "rhel"}
	for _, policy := range []string{"DEFAULT", "DEFAULT:NO-SHA1", "FUTURE", "FUTURE:NO-SHA1"} {
		t.Run("crypto_policy_"+policy, func(t *testing.T) {
			snap := fwTestHealthySnapshot(rhel, fwTestNow)
			snap.Facts.Compliance.FIPSEnabled = true
			snap.Facts.Compliance.CryptoPolicy = policy
			eval := fwTestEvaluate(t, "cis_rhel", []models.Host{rhel}, map[string]*models.Snapshot{rhel.ID: snap}, nil, fwTestOpts(fwTestNow, rhel))
			if got := fwTestControl(t, eval, "1.1.3").Status; got != FrameworkStatusPass {
				t.Errorf("crypto policy %q status = %q, want pass", policy, got)
			}
		})
	}

	cc67Ctl := fwTestCC67Control()
	emptyCerts := fwTestHealthySnapshot(ubuntu, fwTestNow)
	emptyCerts.Facts.TLSCerts = nil
	emptyCertsEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: emptyCerts}, nil, opts)
	if got := emptyCertsEval.Status; got != FrameworkStatusPass {
		t.Errorf("empty tls certs with authoritative ssh crypto CC6.7 status = %q, want pass", got)
	}

	fileOnlyCert := fwTestHealthySnapshot(ubuntu, fwTestNow)
	fileOnlyCert.Facts.TLSCerts = []models.TLSCertInfo{{
		Source:     "nginx",
		Target:     "example.internal",
		NotBefore:  fwTestNow.Add(-24 * time.Hour),
		NotAfter:   fwTestNow.Add(48 * time.Hour),
		TLSVersion: "",
	}}
	fileOnlyCertEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: fileOnlyCert}, nil, opts)
	if got := fileOnlyCertEval.Status; got != FrameworkStatusPass {
		t.Errorf("file-only tls cert with authoritative ssh crypto CC6.7 status = %q, want pass", got)
	}

	expiredFileOnly := fwTestHealthySnapshot(ubuntu, fwTestNow)
	expiredFileOnly.Facts.TLSCerts = []models.TLSCertInfo{{
		Source:     "nginx",
		Target:     "example.internal",
		NotBefore:  fwTestNow.Add(-48 * time.Hour),
		NotAfter:   fwTestNow.Add(-1 * time.Hour),
		TLSVersion: "",
	}}
	expiredFileOnlyEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: expiredFileOnly}, nil, opts)
	if got := expiredFileOnlyEval.Status; got != FrameworkStatusFail {
		t.Errorf("expired file-only tls cert with authoritative ssh crypto CC6.7 status = %q, want fail", got)
	}

	emptyNoSSH := fwTestHealthySnapshot(ubuntu, fwTestNow)
	emptyNoSSH.Facts.TLSCerts = nil
	emptyNoSSH.Facts.Compliance.SSHCryptoObserved = false
	emptyNoSSH.Facts.Compliance.WeakSSHCrypto = nil
	emptyNoSSHEval := fwTestEvalControl(t, cc67Ctl, []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: emptyNoSSH}, nil, opts)
	if got := emptyNoSSHEval.Status; got != FrameworkStatusUnknown {
		t.Errorf("empty tls certs without authoritative ssh crypto CC6.7 status = %q, want unknown", got)
	}
}

func TestFrameworkDeterministicOrdering(t *testing.T) {
	hostB := models.Host{ID: "h-b", Hostname: "beta", Distro: "ubuntu"}
	hostA := models.Host{ID: "h-a", Hostname: "alpha", Distro: "ubuntu"}
	hosts := []models.Host{hostB, hostA}
	snaps := map[string]*models.Snapshot{
		hostB.ID: fwTestHealthySnapshot(hostB, fwTestNow),
		hostA.ID: fwTestHealthySnapshot(hostA, fwTestNow),
	}
	opts := fwTestOpts(fwTestNow, hosts...)
	first := fwTestEvaluate(t, "cis_ubuntu", hosts, snaps, nil, opts)
	second := fwTestEvaluate(t, "cis_ubuntu", hosts, snaps, nil, opts)
	if !reflect.DeepEqual(first, second) {
		t.Fatal("evaluation output is not deterministic")
	}
	firstHostEvidence := first.Controls[0].HostEvidence
	if len(firstHostEvidence) != 2 || firstHostEvidence[0].HostID != hostA.ID || firstHostEvidence[1].HostID != hostB.ID {
		t.Errorf("host evidence order = %+v", firstHostEvidence)
	}
	for _, control := range first.Controls {
		if !sort.StringsAreSorted(control.EvidenceFields) {
			t.Errorf("control %s evidence fields not sorted: %v", control.ControlID, control.EvidenceFields)
		}
	}
	if first.EvaluatedAt != fwTestNow {
		t.Errorf("evaluated_at = %v, want %v", first.EvaluatedAt, fwTestNow)
	}
	// Default reference time path should not panic.
	if _, err := EvaluateFramework("cis_ubuntu", nil, nil, nil, FrameworkEvalOptions{}); err != nil {
		t.Errorf("default options evaluation error: %v", err)
	}
}

func TestFrameworkDeepenedLinuxControls(t *testing.T) {
	ubuntu := models.Host{ID: "h-ubuntu", Hostname: "ubuntu-01", Distro: "ubuntu"}
	opts := fwTestOpts(fwTestNow, ubuntu)

	t.Run("ssh_crypto", func(t *testing.T) {
		snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
		eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
		if got := fwTestControl(t, eval, "1.5.2").Status; got != FrameworkStatusPass {
			t.Errorf("healthy ssh crypto status = %q, want pass", got)
		}
		weak := fwTestHealthySnapshot(ubuntu, fwTestNow)
		weak.Facts.Compliance.SSHCryptoObserved = true
		weak.Facts.Compliance.WeakSSHCrypto = []string{"cipher:3des-cbc"}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: weak}, nil, opts)
		if got := fwTestControl(t, eval, "1.5.2").Status; got != FrameworkStatusFail {
			t.Errorf("weak ssh crypto status = %q, want fail", got)
		}
		unobserved := fwTestHealthySnapshot(ubuntu, fwTestNow)
		unobserved.Facts.Compliance.SSHCryptoObserved = false
		unobserved.Facts.Compliance.WeakSSHCrypto = nil
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: unobserved}, nil, opts)
		if got := fwTestControl(t, eval, "1.5.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("unobserved ssh crypto status = %q, want unknown", got)
		}
		nonAuth := fwTestHealthySnapshot(ubuntu, fwTestNow)
		delete(nonAuth.Facts.CollectorReports, "compliance")
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: nonAuth}, nil, opts)
		if got := fwTestControl(t, eval, "1.5.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("missing compliance collector ssh crypto status = %q, want unknown", got)
		}
	})

	t.Run("kernel_reboot_posture", func(t *testing.T) {
		snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
		eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusPass {
			t.Errorf("up-to-date kernel status = %q, want pass", got)
		}

		reboot := fwTestHealthySnapshot(ubuntu, fwTestNow)
		reboot.Facts.Packages = append(reboot.Facts.Packages, models.PackageInfo{
			Name: "linux-image-6.8.0-32-generic", Version: "6.8.0-32.33~24.04.1",
			Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		})
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: reboot}, nil, opts)
		control := fwTestControl(t, eval, "1.9.2")
		if control.Status != FrameworkStatusFail || control.FailedHosts != 1 {
			t.Errorf("pending kernel reboot status = %q counts=%+v", control.Status, control)
		}
		if len(control.HostEvidence) != 1 {
			t.Fatalf("pending kernel reboot evidence = %+v", control.HostEvidence)
		}
		fields := control.HostEvidence[0].ObservedFields
		if fields["running_release"] != "6.8.0-31-generic" || fields["installed_latest"] != "6.8.0-32.33~24.04.1" || fields["livepatched"] != "false" {
			t.Errorf("kernel reboot fields = %+v", fields)
		}

		livepatched := fwTestHealthySnapshot(ubuntu, fwTestNow)
		livepatched.Facts.Host.KernelLivepatch = &models.KernelLivepatchInfo{Active: true, State: models.ObservationStatePresent}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: livepatched}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusPass {
			t.Errorf("livepatched kernel status = %q, want pass", got)
		}

		openFinding := models.Finding{
			ID: "f-reboot", HostID: ubuntu.ID, RuleID: "kernel-reboot-required",
			Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		}
		missingPackages := fwTestHealthySnapshot(ubuntu, fwTestNow)
		delete(missingPackages.Facts.CollectorReports, "packages")
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missingPackages}, []models.Finding{openFinding}, opts)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusFail {
			t.Errorf("open kernel reboot finding with missing packages status = %q, want fail", got)
		}

		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missingPackages}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("missing packages kernel status = %q, want unknown", got)
		}

		unknownObservation := fwTestHealthySnapshot(ubuntu, fwTestNow)
		unknownObservation.Facts.Host.KernelObservation = &models.Observation{
			State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied,
			SchemaVersion: models.CurrentObservationSchemaVersion,
		}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: unknownObservation}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("unknown kernel observation status = %q, want unknown", got)
		}

		hourOld := fwTestHealthySnapshot(ubuntu, fwTestNow)
		hourAt := fwTestNow.Add(-1 * time.Hour)
		hourRep := fwTestFreshReport(fwTestNow)
		hourRep.Capabilities = []string{models.CapabilityKernelPosture}
		hourOld.Facts.CollectorReports["host"] = hourRep
		hourOld.Facts.CollectorReports["packages"] = fwTestFreshReport(fwTestNow)
		hourOld.Facts.Host.KernelObservation = &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &hourAt,
		}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: hourOld}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusPass {
			t.Errorf("1h-old healthy kernel snapshot status = %q, want pass", got)
		}

		hourOldReboot := fwTestHealthySnapshot(ubuntu, fwTestNow)
		hourOldReboot.Facts.CollectorReports["host"] = hourRep
		hourOldReboot.Facts.CollectorReports["packages"] = fwTestFreshReport(fwTestNow)
		hourOldReboot.Facts.Host.KernelObservation = &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &hourAt,
		}
		hourOldReboot.Facts.Packages = append(hourOldReboot.Facts.Packages, models.PackageInfo{
			Name: "linux-image-6.8.0-35-generic", Version: "6.8.0-35.35~22.04.1",
			Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		})
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: hourOldReboot}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusFail {
			t.Errorf("1h-old reboot-required kernel snapshot status = %q, want fail", got)
		}

		tight := opts
		tight.MaxFreshnessAge = 5 * time.Minute
		staleHost := fwTestHealthySnapshot(ubuntu, fwTestNow)
		pkgFresh := fwTestKernelReport(fwTestNow)
		pkgFresh.StartedAt = fwTestNow.Add(-3 * time.Minute)
		pkgFresh.CollectedAt = fwTestNow.Add(-2 * time.Minute)
		staleHost.Facts.CollectorReports["packages"] = pkgFresh
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: staleHost}, nil, tight)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("host older than custom MaxFreshnessAge status = %q, want unknown", got)
		}

		// Hidden findings must fail closed to unknown on 1.9.2 when no reboot mismatch is observed.
		hidden := opts
		hidden.FindingsVisible = false
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: hourOld}, nil, hidden)
		if got := fwTestControl(t, eval, "1.9.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("hidden findings kernel reboot status = %q, want unknown", got)
		}

		// Collector Observation.ObservedAt stale relative to custom 5m budget must fail closed even if CollectedAt is recent.
		obsStaleAt := fwTestNow.Add(-10 * time.Minute)
		obsStale := fwTestHealthySnapshot(ubuntu, fwTestNow)
		recentAt := fwTestNow.Add(-2 * time.Minute)
		for _, col := range []string{"host", "packages", "compliance", "ssh", "fim", "stale_libraries"} {
			rep := obsStale.Facts.CollectorReports[col]
			rep.StartedAt = recentAt.Add(-time.Minute)
			rep.CollectedAt = recentAt
			rep.Observation = &models.Observation{
				State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsStaleAt,
			}
			obsStale.Facts.CollectorReports[col] = rep
		}
		obsStale.Facts.Host.KernelObservation = &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &recentAt,
		}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: obsStale}, nil, tight)
		for _, ctlID := range []string{"1.5.1", "1.5.2", "1.9.2", "1.3.2", "1.9.3"} {
			if got := fwTestControl(t, eval, ctlID).Status; got != FrameworkStatusUnknown {
				t.Errorf("stale collector Observation.ObservedAt %s status = %q, want unknown", ctlID, got)
			}
		}

		// 25h-old FIM entry Observation.ObservedAt must fail closed even if collector report is fresh.
		staleFIMAt := fwTestNow.Add(-25 * time.Hour)
		staleFIM := fwTestHealthySnapshot(ubuntu, fwTestNow)
		staleFIM.Facts.FIM[1].Observation = &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &staleFIMAt,
		}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: staleFIM}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("25h-old FIM entry observation status = %q, want unknown", got)
		}
	})

	t.Run("host_fim_integrity", func(t *testing.T) {
		snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
		eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusPass {
			t.Errorf("healthy fim status = %q, want pass", got)
		}

		preload := fwTestHealthySnapshot(ubuntu, fwTestNow)
		preload.Facts.FIM[0].Exists = true
		preload.Facts.FIM[0].MissingReason = ""
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: preload}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusFail {
			t.Errorf("ld.so.preload present status = %q, want fail", got)
		}

		for name, fim := range map[string][]models.FIMEntry{
			"nil":   nil,
			"empty": {},
		} {
			scrubbed := fwTestHealthySnapshot(ubuntu, fwTestNow)
			scrubbed.Facts.FIM = fim
			eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: scrubbed}, nil, opts)
			if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusUnknown {
				t.Errorf("%s fim status = %q, want unknown", name, got)
			}
		}

		missingPreload := fwTestHealthySnapshot(ubuntu, fwTestNow)
		missingPreload.Facts.FIM = missingPreload.Facts.FIM[1:]
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missingPreload}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("missing ld.so.preload observation status = %q, want unknown", got)
		}

		unknownPreload := fwTestHealthySnapshot(ubuntu, fwTestNow)
		unknownPreload.Facts.FIM[0].Observation = &models.Observation{
			State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied,
			SchemaVersion: models.CurrentObservationSchemaVersion,
		}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: unknownPreload}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("unknown ld.so.preload observation status = %q, want unknown", got)
		}

		missingCollector := fwTestHealthySnapshot(ubuntu, fwTestNow)
		delete(missingCollector.Facts.CollectorReports, "fim")
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missingCollector}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("missing fim collector status = %q, want unknown", got)
		}

		permissionCases := []struct {
			name   string
			path   string
			mutate func(*models.FIMEntry)
		}{
			{name: "passwd_world_writable", path: "/etc/passwd", mutate: func(e *models.FIMEntry) { e.Mode = "0666" }},
			{name: "passwd_group_writable", path: "/etc/passwd", mutate: func(e *models.FIMEntry) { e.Mode = "0664" }},
			{name: "passwd_executable", path: "/etc/passwd", mutate: func(e *models.FIMEntry) { e.Mode = "0744" }},
			{name: "passwd_non_root_uid", path: "/etc/passwd", mutate: func(e *models.FIMEntry) { e.UID = 1000 }},
			{name: "sudoers_world_read", path: "/etc/sudoers", mutate: func(e *models.FIMEntry) { e.Mode = "0644" }},
			{name: "sudoers_group_write", path: "/etc/sudoers", mutate: func(e *models.FIMEntry) { e.Mode = "0660" }},
			{name: "sudoers_world_exec", path: "/etc/sudoers", mutate: func(e *models.FIMEntry) { e.Mode = "0441" }},
			{name: "sshd_group_write_world_read", path: "/etc/ssh/sshd_config", mutate: func(e *models.FIMEntry) { e.Mode = "0664" }},
			{name: "sshd_group_exec", path: "/etc/ssh/sshd_config", mutate: func(e *models.FIMEntry) { e.Mode = "0650" }},
			{name: "sshd_setuid", path: "/etc/ssh/sshd_config", mutate: func(e *models.FIMEntry) { e.Mode = "4600" }},
			{name: "sshd_world_writable", path: "/etc/ssh/sshd_config", mutate: func(e *models.FIMEntry) { e.Mode = "0666" }},
			{name: "auditd_world_read", path: "/etc/audit/auditd.conf", mutate: func(e *models.FIMEntry) { e.Mode = "0644" }},
			{name: "auditd_group_write", path: "/etc/audit/auditd.conf", mutate: func(e *models.FIMEntry) { e.Mode = "0660" }},
			{name: "auditd_group_exec", path: "/etc/audit/auditd.conf", mutate: func(e *models.FIMEntry) { e.Mode = "0650" }},
			{name: "auditd_world_exec", path: "/etc/audit/auditd.conf", mutate: func(e *models.FIMEntry) { e.Mode = "0641" }},
		}
		for _, tc := range permissionCases {
			t.Run(tc.name, func(t *testing.T) {
				bad := fwTestHealthySnapshot(ubuntu, fwTestNow)
				found := false
				for i := range bad.Facts.FIM {
					if bad.Facts.FIM[i].Path == tc.path {
						tc.mutate(&bad.Facts.FIM[i])
						found = true
					}
				}
				if !found {
					t.Fatalf("fim entry %s missing", tc.path)
				}
				eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: bad}, nil, opts)
				if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusFail {
					t.Errorf("%s status = %q, want fail", tc.name, got)
				}
			})
		}

		// Omitting critical files or reporting denied/unsupported observations must fail closed to unknown.
		preloadOnly := fwTestHealthySnapshot(ubuntu, fwTestNow)
		preloadOnly.Facts.FIM = preloadOnly.Facts.FIM[:1]
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: preloadOnly}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("preload-only fim status = %q, want unknown", got)
		}

		for _, tc := range []struct {
			name   string
			path   string
			reason string
			obs    string
		}{
			{name: "sudoers_denied", path: "/etc/sudoers", reason: "permission_denied", obs: models.ObservationReasonDenied},
			{name: "sshd_is_directory", path: "/etc/ssh/sshd_config", reason: "is_directory", obs: models.ObservationReasonUnsupported},
			{name: "passwd_not_found", path: "/etc/passwd", reason: "not_found", obs: ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
				for i := range snap.Facts.FIM {
					if snap.Facts.FIM[i].Path == tc.path {
						snap.Facts.FIM[i].Exists = false
						snap.Facts.FIM[i].MissingReason = tc.reason
						if tc.obs != "" {
							snap.Facts.FIM[i].Observation = &models.Observation{
								State: models.ObservationStateUnknown, Reason: tc.obs, SchemaVersion: models.CurrentObservationSchemaVersion,
							}
						} else {
							snap.Facts.FIM[i].Observation = &models.Observation{
								State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion,
							}
						}
					}
				}
				eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
				if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusUnknown {
					t.Errorf("%s status = %q, want unknown", tc.name, got)
				}
			})
		}

		optionalAbsent := fwTestHealthySnapshot(ubuntu, fwTestNow)
		for i := range optionalAbsent.Facts.FIM {
			if optionalAbsent.Facts.FIM[i].Path == "/etc/audit/auditd.conf" {
				optionalAbsent.Facts.FIM[i].Exists = false
				optionalAbsent.Facts.FIM[i].MissingReason = "not_found"
				optionalAbsent.Facts.FIM[i].Observation = &models.Observation{
					State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion,
				}
			}
		}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: optionalAbsent}, nil, opts)
		if got := fwTestControl(t, eval, "1.3.2").Status; got != FrameworkStatusPass {
			t.Errorf("verified absent optional auditd.conf status = %q, want pass", got)
		}
	})

	t.Run("stale_libraries", func(t *testing.T) {
		snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
		eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.3").Status; got != FrameworkStatusPass {
			t.Errorf("healthy stale libraries status = %q, want pass", got)
		}
		stale := fwTestHealthySnapshot(ubuntu, fwTestNow)
		stale.Facts.StaleLibraries = []models.StaleLibraryProcess{{PID: 42, Comm: "nginx", DeletedLibs: []string{"/usr/lib/libfoo.so"}}}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: stale}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.3").Status; got != FrameworkStatusFail {
			t.Errorf("stale library process status = %q, want fail", got)
		}
		missing := fwTestHealthySnapshot(ubuntu, fwTestNow)
		delete(missing.Facts.CollectorReports, "stale_libraries")
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missing}, nil, opts)
		if got := fwTestControl(t, eval, "1.9.3").Status; got != FrameworkStatusUnknown {
			t.Errorf("missing stale_libraries collector status = %q, want unknown", got)
		}
	})

	t.Run("exposure_boundary", func(t *testing.T) {
		snap := fwTestHealthySnapshot(ubuntu, fwTestNow)
		eval := fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, opts)
		if got := fwTestControl(t, eval, "3.5.3").Status; got != FrameworkStatusPass {
			t.Errorf("healthy exposure boundary status = %q, want pass", got)
		}
		openExposure := models.Finding{
			ID: "f-exp", HostID: ubuntu.ID, SnapshotID: snap.ID,
			Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		}
		hidden := opts
		hidden.FindingsVisible = false
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, []models.Finding{openExposure}, hidden)
		if got := fwTestControl(t, eval, "3.5.3").Status; got != FrameworkStatusFail {
			t.Errorf("open exposure finding with hidden findings status = %q, want fail", got)
		}
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, hidden)
		if got := fwTestControl(t, eval, "3.5.3").Status; got != FrameworkStatusUnknown {
			t.Errorf("exposure absence hidden findings status = %q, want unknown", got)
		}
		noAnalysis := opts
		noAnalysis.AnalysisByHost = nil
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: snap}, nil, noAnalysis)
		if got := fwTestControl(t, eval, "3.5.3").Status; got != FrameworkStatusUnknown {
			t.Errorf("exposure absence no analysis status = %q, want unknown", got)
		}
		for _, collector := range []string{"ports", "firewall"} {
			missing := fwTestHealthySnapshot(ubuntu, fwTestNow)
			delete(missing.Facts.CollectorReports, collector)
			eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: missing}, nil, opts)
			if got := fwTestControl(t, eval, "3.5.3").Status; got != FrameworkStatusUnknown {
				t.Errorf("exposure absence missing %s status = %q, want unknown", collector, got)
			}
		}
		incompleteFam := false
		incompletePorts := fwTestHealthySnapshot(ubuntu, fwTestNow)
		pr := incompletePorts.Facts.CollectorReports["ports"]
		pr.PortsCompleteFamilies = &incompleteFam
		incompletePorts.Facts.CollectorReports["ports"] = pr
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: incompletePorts}, nil, opts)
		if got := fwTestControl(t, eval, "3.5.3").Status; got != FrameworkStatusUnknown {
			t.Errorf("ports complete_families=false status = %q, want unknown", got)
		}
		omittedPorts := fwTestHealthySnapshot(ubuntu, fwTestNow)
		prNil := omittedPorts.Facts.CollectorReports["ports"]
		prNil.PortsCompleteFamilies = nil
		omittedPorts.Facts.CollectorReports["ports"] = prNil
		eval = fwTestEvaluate(t, "cis_ubuntu", []models.Host{ubuntu}, map[string]*models.Snapshot{ubuntu.ID: omittedPorts}, nil, opts)
		if got := fwTestControl(t, eval, "3.5.3").Status; got != FrameworkStatusUnknown {
			t.Errorf("ports complete_families=nil on current schema status = %q, want unknown", got)
		}
	})

	t.Run("rhel_parity", func(t *testing.T) {
		rhel := models.Host{ID: "h-rhel", Hostname: "rhel-01", Distro: "rhel"}
		snap := fwTestHealthySnapshot(rhel, fwTestNow)
		rhelOpts := fwTestOpts(fwTestNow, rhel)
		eval := fwTestEvaluate(t, "cis_rhel", []models.Host{rhel}, map[string]*models.Snapshot{rhel.ID: snap}, nil, rhelOpts)
		for _, id := range []string{"1.9.1", "1.5.2", "1.9.2", "1.3.2", "1.9.3", "3.5.3"} {
			if got := fwTestControl(t, eval, id).Status; got != FrameworkStatusPass {
				t.Errorf("healthy cis_rhel control %s status = %q, want pass", id, got)
			}
		}
		openCVE := models.Finding{
			ID: "f-cve", HostID: rhel.ID, SnapshotID: snap.ID,
			Category: models.CategoryCVE, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		}
		eval = fwTestEvaluate(t, "cis_rhel", []models.Host{rhel}, map[string]*models.Snapshot{rhel.ID: snap}, []models.Finding{openCVE}, rhelOpts)
		if got := fwTestControl(t, eval, "1.9.1").Status; got != FrameworkStatusFail {
			t.Errorf("cis_rhel open critical cve status = %q, want fail", got)
		}
		debian := models.Host{ID: "h-debian", Hostname: "debian-01", Distro: "debian"}
		debianSnap := fwTestHealthySnapshot(debian, fwTestNow)
		debianEval := fwTestEvaluate(t, "cis_debian", []models.Host{debian}, map[string]*models.Snapshot{debian.ID: debianSnap}, nil, fwTestOpts(fwTestNow, debian))
		for _, id := range []string{"1.5.2", "1.9.2", "1.3.2", "1.9.3", "3.5.3"} {
			if got := fwTestControl(t, debianEval, id).Status; got != FrameworkStatusPass {
				t.Errorf("healthy cis_debian control %s status = %q, want pass", id, got)
			}
		}
	})
}

func fwTestK8sSnapshot(t *testing.T, cluster string, evaluatedAt time.Time, complete bool, posture k8s.PostureReport, audit *k8s.AuditReport) store.K8sPostureSnapshot {
	t.Helper()
	posture.ClusterName = cluster
	posture.EvaluatedAt = evaluatedAt
	if posture.Findings == nil {
		posture.Findings = []k8s.PostureFinding{}
	}
	postureJSON, err := json.Marshal(posture)
	if err != nil {
		t.Fatalf("marshal posture: %v", err)
	}
	rec := store.K8sPostureSnapshot{
		ID:                   1,
		ClusterName:          cluster,
		CloudProvider:        "aws",
		Complete:             complete,
		PostureFindingsCount: len(posture.Findings),
		EvaluatedAt:          evaluatedAt,
		PostureJSON:          postureJSON,
	}
	if audit != nil {
		cp := *audit
		if cp.Findings == nil {
			cp.Findings = []k8s.AuditFinding{}
		}
		auditJSON, err := json.Marshal(cp)
		if err != nil {
			t.Fatalf("marshal audit: %v", err)
		}
		rec.AuditJSON = auditJSON
		rec.AuditFindingsCount = len(cp.Findings)
	}
	return rec
}

func fwTestK8sHealthyPosture() k8s.PostureReport {
	return k8s.PostureReport{Complete: true, Findings: []k8s.PostureFinding{}}
}

func fwTestK8sHealthyAudit() k8s.AuditReport {
	return k8s.AuditReport{LinesScanned: 50, MalformedLines: 0, Truncated: false, Findings: []k8s.AuditFinding{}}
}

func fwTestK8sControl(t *testing.T, eval FrameworkEvaluation, id string) FrameworkControlResult {
	t.Helper()
	for _, control := range eval.Controls {
		if control.ControlID == id {
			return control
		}
	}
	t.Fatalf("kubernetes control %q not found", id)
	return FrameworkControlResult{}
}

func TestFrameworkKubernetesCatalog(t *testing.T) {
	hostIDs := make([]string, 0, len(ListFrameworks()))
	for _, info := range ListFrameworks() {
		hostIDs = append(hostIDs, info.ID)
	}
	if !reflect.DeepEqual(hostIDs, []string{"cis_ubuntu", "cis_rhel", "cis_debian"}) {
		t.Fatalf("ListFrameworks = %v, want exact host CIS frameworks", hostIDs)
	}
	if !ValidFrameworkID(FrameworkCISKubernetes) {
		t.Fatal("ValidFrameworkID(cis_kubernetes) = false")
	}
	k8sFrameworks := ListKubernetesFrameworks()
	if len(k8sFrameworks) != 1 {
		t.Fatalf("ListKubernetesFrameworks = %+v, want 1", k8sFrameworks)
	}
	info := k8sFrameworks[0]
	if info.ID != FrameworkCISKubernetes || info.Name != "CIS Kubernetes Benchmark" || info.Version != "1.9.0" {
		t.Fatalf("cis_kubernetes metadata = %+v", info)
	}
	if info.Description == "" || info.ControlCount != info.AutomatedCount+info.PartialCount+info.ManualCount {
		t.Fatalf("cis_kubernetes counts = %+v", info)
	}
	all := ListAllFrameworks()
	if len(all) != 4 {
		t.Fatalf("ListAllFrameworks = %d, want 4", len(all))
	}
	allIDs := make([]string, 0, len(all))
	for _, fw := range all {
		allIDs = append(allIDs, fw.ID)
	}
	if !reflect.DeepEqual(allIDs, []string{"cis_ubuntu", "cis_rhel", "cis_debian", FrameworkCISKubernetes}) {
		t.Fatalf("ListAllFrameworks ids = %v", allIDs)
	}

	eval, err := EvaluateKubernetesFramework(nil, FrameworkEvalOptions{Now: fwTestNow})
	if err != nil {
		t.Fatalf("EvaluateKubernetesFramework: %v", err)
	}
	expectedIDs := []string{"5.2.1", "5.2.2", "5.2.3", "5.2.5", "5.1.1", "5.1.3", "5.1.5", "5.3.2", "1.2.1", "3.2.1"}
	gotIDs := make([]string, 0, len(eval.Controls))
	for _, control := range eval.Controls {
		gotIDs = append(gotIDs, control.ControlID)
		if control.Title == "" || control.Description == "" || control.Remediation == "" {
			t.Errorf("cis_kubernetes/%s missing title, description, or remediation", control.ControlID)
		}
		wantMode := EvidenceModeAutomated
		if control.ControlID == "5.3.2" {
			wantMode = EvidenceModePartial
		}
		if control.EvidenceMode != wantMode {
			t.Errorf("cis_kubernetes/%s mode = %q, want %q", control.ControlID, control.EvidenceMode, wantMode)
		}
		if control.Status != FrameworkStatusUnknown {
			t.Errorf("zero-cluster control %s status = %q, want unknown", control.ControlID, control.Status)
		}
		if control.EvidenceMode == EvidenceModePartial && control.AutomatedSubstatus != FrameworkStatusUnknown {
			t.Errorf("zero-cluster partial control substatus = %q, want unknown", control.AutomatedSubstatus)
		}
		if control.ControlID == "5.3.2" && control.ManualGuidance == "" {
			t.Error("partial kubernetes control missing manual guidance")
		}
	}
	if !reflect.DeepEqual(gotIDs, expectedIDs) {
		t.Fatalf("cis_kubernetes controls = %v, want %v", gotIDs, expectedIDs)
	}
	if eval.TotalHosts != 0 || eval.EligibleHosts != 0 || eval.ObservedHosts != 0 || eval.AutomatedPassRate != nil {
		t.Fatalf("zero-cluster eval counts = %+v", eval)
	}
	if _, err := EvaluateFramework("does_not_exist", nil, nil, nil, FrameworkEvalOptions{}); err == nil {
		t.Fatal("unknown framework did not return error")
	}
}

func TestFrameworkKubernetesCleanAndViolations(t *testing.T) {
	healthyAudit := fwTestK8sHealthyAudit()
	clean := fwTestK8sSnapshot(t, "prod", fwTestNow, true, fwTestK8sHealthyPosture(), &healthyAudit)
	eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{clean}, FrameworkEvalOptions{Now: fwTestNow})
	if err != nil {
		t.Fatalf("EvaluateKubernetesFramework: %v", err)
	}
	if eval.TotalHosts != 1 || eval.EligibleHosts != 1 || eval.ObservedHosts != 1 || eval.ExcludedHosts != 0 {
		t.Fatalf("clean cluster counts = %+v", eval)
	}
	for _, id := range []string{"5.2.1", "5.2.2", "5.2.3", "5.2.5", "5.1.1", "5.1.3", "5.1.5", "1.2.1", "3.2.1"} {
		control := fwTestK8sControl(t, eval, id)
		if control.Status != FrameworkStatusPass || control.PassedHosts != 1 {
			t.Errorf("clean control %s status=%q passed=%d", id, control.Status, control.PassedHosts)
		}
		if len(control.HostEvidence) != 1 {
			t.Fatalf("clean control %s host evidence = %+v", id, control.HostEvidence)
		}
		ev := control.HostEvidence[0]
		if ev.HostID != "prod" || ev.Hostname != "prod" || ev.Distro != "aws" || ev.Status != FrameworkStatusPass {
			t.Errorf("clean control %s host evidence = %+v", id, ev)
		}
	}
	partial := fwTestK8sControl(t, eval, "5.3.2")
	if partial.Status != FrameworkStatusManualReview || partial.AutomatedSubstatus != FrameworkStatusPass || partial.ManualHosts != 1 || partial.PassedHosts != 0 {
		t.Errorf("clean partial control = %+v", partial)
	}
	if len(partial.HostEvidence) != 1 || partial.HostEvidence[0].Status != FrameworkStatusManualReview {
		t.Errorf("clean partial host evidence = %+v", partial.HostEvidence)
	}
	if eval.AutomatedPassRate == nil || *eval.AutomatedPassRate != 100 {
		t.Errorf("clean automated pass rate = %v, want 100", eval.AutomatedPassRate)
	}
	viaDispatch, err := EvaluateFramework(FrameworkCISKubernetes, nil, nil, nil, FrameworkEvalOptions{Now: fwTestNow, K8sSnapshots: []store.K8sPostureSnapshot{clean}})
	if err != nil {
		t.Fatalf("EvaluateFramework cis_kubernetes: %v", err)
	}
	if !reflect.DeepEqual(eval, viaDispatch) {
		t.Fatal("EvaluateFramework cis_kubernetes differs from EvaluateKubernetesFramework")
	}

	postureCases := []struct {
		rule    string
		control string
	}{
		{"K8S-001", "5.2.1"},
		{"K8S-002", "5.2.2"},
		{"K8S-003", "5.2.3"},
		{"K8S-004", "5.2.5"},
		{"K8S-010", "5.2.5"},
		{"K8S-007", "5.1.1"},
		{"K8S-008", "5.1.3"},
		{"K8S-005", "5.1.5"},
		{"K8S-006", "5.1.5"},
		{"K8S-009", "5.3.2"},
	}
	for _, tc := range postureCases {
		t.Run("posture_"+tc.rule, func(t *testing.T) {
			posture := fwTestK8sHealthyPosture()
			posture.Findings = []k8s.PostureFinding{{
				RuleID: tc.rule, Severity: models.SeverityHigh, Title: "violation",
				Description: "violation", Resource: "pod-a", Kind: "Pod",
			}}
			snap := fwTestK8sSnapshot(t, "prod", fwTestNow, true, posture, &healthyAudit)
			eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			control := fwTestK8sControl(t, eval, tc.control)
			if control.Status != FrameworkStatusFail || control.FailedHosts != 1 {
				t.Errorf("%s control status=%q failed=%d, want fail/1", tc.rule, control.Status, control.FailedHosts)
			}
			if tc.control == "5.3.2" && control.AutomatedSubstatus != FrameworkStatusFail {
				t.Errorf("%s partial substatus = %q, want fail", tc.rule, control.AutomatedSubstatus)
			}
			if tc.control == "5.3.2" {
				if got := fwTestK8sControl(t, eval, "5.2.1").Status; got != FrameworkStatusPass {
					t.Errorf("unrelated control 5.2.1 status = %q, want pass", got)
				}
			}
		})
	}

	t.Run("violation_fails_even_incomplete_or_stale", func(t *testing.T) {
		posture := fwTestK8sHealthyPosture()
		posture.Complete = false
		posture.Truncated = true
		posture.Findings = []k8s.PostureFinding{{RuleID: "K8S-001", Severity: models.SeverityCritical, Title: "privileged"}}
		snap := fwTestK8sSnapshot(t, "prod", fwTestNow.Add(-48*time.Hour), false, posture, nil)
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if got := fwTestK8sControl(t, eval, "5.2.1").Status; got != FrameworkStatusFail {
			t.Errorf("incomplete snapshot violation status = %q, want fail", got)
		}
		posture9 := fwTestK8sHealthyPosture()
		posture9.Complete = false
		posture9.Findings = []k8s.PostureFinding{{RuleID: "K8S-009", Severity: models.SeverityHigh, Title: "exposed"}}
		snap9 := fwTestK8sSnapshot(t, "prod", fwTestNow, false, posture9, nil)
		eval, err = EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap9}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		control := fwTestK8sControl(t, eval, "5.3.2")
		if control.Status != FrameworkStatusFail || control.AutomatedSubstatus != FrameworkStatusFail {
			t.Errorf("incomplete exposed violation status=%q substatus=%q, want fail/fail", control.Status, control.AutomatedSubstatus)
		}
	})

	auditCases := []struct {
		rule         string
		control      string
		otherControl string
	}{
		{"K8S-AUDIT-004", "1.2.1", "3.2.1"},
		{"K8S-AUDIT-001", "3.2.1", "1.2.1"},
		{"K8S-AUDIT-003", "3.2.1", "1.2.1"},
		{"K8S-AUDIT-005", "3.2.1", "1.2.1"},
		{"K8S-AUDIT-006", "3.2.1", "1.2.1"},
	}
	for _, tc := range auditCases {
		t.Run("audit_"+tc.rule, func(t *testing.T) {
			audit := fwTestK8sHealthyAudit()
			audit.Findings = []k8s.AuditFinding{{
				RuleID: tc.rule, Severity: models.SeverityHigh, Title: "audit violation",
				Verb: "create", User: "alice", Resource: "pods",
			}}
			snap := fwTestK8sSnapshot(t, "prod", fwTestNow, true, fwTestK8sHealthyPosture(), &audit)
			eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if got := fwTestK8sControl(t, eval, tc.control).Status; got != FrameworkStatusFail {
				t.Errorf("%s control %s status = %q, want fail", tc.rule, tc.control, got)
			}
			if got := fwTestK8sControl(t, eval, tc.otherControl).Status; got != FrameworkStatusPass {
				t.Errorf("%s unrelated control %s status = %q, want pass", tc.rule, tc.otherControl, got)
			}
		})
	}

	t.Run("audit_violation_fails_even_truncated", func(t *testing.T) {
		audit := fwTestK8sHealthyAudit()
		audit.Truncated = true
		audit.LinesScanned = 0
		audit.MalformedLines = 1
		audit.Findings = []k8s.AuditFinding{{RuleID: "K8S-AUDIT-004", Severity: models.SeverityMedium, Title: "anonymous"}}
		snap := fwTestK8sSnapshot(t, "prod", fwTestNow, false, fwTestK8sHealthyPosture(), &audit)
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if got := fwTestK8sControl(t, eval, "1.2.1").Status; got != FrameworkStatusFail {
			t.Errorf("truncated audit violation status = %q, want fail", got)
		}
	})
}

func TestFrameworkKubernetesFailClosedAndOrdering(t *testing.T) {
	healthyAudit := fwTestK8sHealthyAudit()
	postureControlIDs := []string{"5.2.1", "5.2.2", "5.2.3", "5.2.5", "5.1.1", "5.1.3", "5.1.5", "5.3.2"}
	auditControlIDs := []string{"1.2.1", "3.2.1"}

	expectStatuses := func(t *testing.T, eval FrameworkEvaluation, ids []string, want string) {
		t.Helper()
		for _, id := range ids {
			control := fwTestK8sControl(t, eval, id)
			if control.Status != want {
				t.Errorf("control %s status = %q, want %q", id, control.Status, want)
			}
			if control.EvidenceMode == EvidenceModePartial && want == FrameworkStatusUnknown && control.AutomatedSubstatus != FrameworkStatusUnknown {
				t.Errorf("partial control %s substatus = %q, want unknown", id, control.AutomatedSubstatus)
			}
		}
	}

	t.Run("malformed_posture", func(t *testing.T) {
		snap := fwTestK8sSnapshot(t, "prod", fwTestNow, true, fwTestK8sHealthyPosture(), &healthyAudit)
		snap.PostureJSON = []byte("{not-json")
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		expectStatuses(t, eval, postureControlIDs, FrameworkStatusUnknown)
		expectStatuses(t, eval, auditControlIDs, FrameworkStatusPass)
	})

	t.Run("missing_posture", func(t *testing.T) {
		snap := fwTestK8sSnapshot(t, "prod", fwTestNow, true, fwTestK8sHealthyPosture(), &healthyAudit)
		snap.PostureJSON = nil
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		expectStatuses(t, eval, postureControlIDs, FrameworkStatusUnknown)
	})

	absenceCases := []struct {
		name   string
		mutate func(*k8s.PostureReport, *store.K8sPostureSnapshot)
	}{
		{"snapshot_incomplete", func(_ *k8s.PostureReport, s *store.K8sPostureSnapshot) { s.Complete = false }},
		{"report_incomplete", func(p *k8s.PostureReport, _ *store.K8sPostureSnapshot) { p.Complete = false }},
		{"report_truncated", func(p *k8s.PostureReport, _ *store.K8sPostureSnapshot) { p.Truncated = true }},
		{"evaluated_at_zero", func(_ *k8s.PostureReport, s *store.K8sPostureSnapshot) { s.EvaluatedAt = time.Time{} }},
		{"stale", func(_ *k8s.PostureReport, s *store.K8sPostureSnapshot) {
			s.EvaluatedAt = fwTestNow.Add(-25 * time.Hour)
		}},
		{"future_beyond_skew", func(_ *k8s.PostureReport, s *store.K8sPostureSnapshot) {
			s.EvaluatedAt = fwTestNow.Add(10 * time.Minute)
		}},
	}
	for _, tc := range absenceCases {
		t.Run("posture_"+tc.name, func(t *testing.T) {
			posture := fwTestK8sHealthyPosture()
			snap := fwTestK8sSnapshot(t, "prod", fwTestNow, true, posture, &healthyAudit)
			tc.mutate(&posture, &snap)
			postureJSON, err := json.Marshal(posture)
			if err != nil {
				t.Fatal(err)
			}
			snap.PostureJSON = postureJSON
			eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			expectStatuses(t, eval, postureControlIDs, FrameworkStatusUnknown)
		})
	}

	t.Run("future_within_skew", func(t *testing.T) {
		snap := fwTestK8sSnapshot(t, "prod", fwTestNow.Add(2*time.Minute), true, fwTestK8sHealthyPosture(), &healthyAudit)
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		expectStatuses(t, eval, []string{"5.2.1", "5.2.2", "5.2.3", "5.2.5", "5.1.1", "5.1.3", "5.1.5", "1.2.1", "3.2.1"}, FrameworkStatusPass)
	})

	auditAbsenceCases := []struct {
		name   string
		mutate func(*store.K8sPostureSnapshot)
	}{
		{"missing", func(s *store.K8sPostureSnapshot) { s.AuditJSON = nil }},
		{"whitespace", func(s *store.K8sPostureSnapshot) { s.AuditJSON = json.RawMessage(" \n\t ") }},
		{"malformed_json", func(s *store.K8sPostureSnapshot) { s.AuditJSON = json.RawMessage("{oops") }},
		{"not_object", func(s *store.K8sPostureSnapshot) { s.AuditJSON = json.RawMessage("[]") }},
		{"zero_lines", func(s *store.K8sPostureSnapshot) {
			s.AuditJSON = json.RawMessage(`{"lines_scanned":0,"findings":[]}`)
		}},
		{"truncated", func(s *store.K8sPostureSnapshot) {
			s.AuditJSON = json.RawMessage(`{"lines_scanned":10,"truncated":true,"findings":[]}`)
		}},
		{"malformed_lines", func(s *store.K8sPostureSnapshot) {
			s.AuditJSON = json.RawMessage(`{"lines_scanned":10,"malformed_lines":1,"findings":[]}`)
		}},
		{"stale", func(s *store.K8sPostureSnapshot) { s.EvaluatedAt = fwTestNow.Add(-25 * time.Hour) }},
		{"future_beyond_skew", func(s *store.K8sPostureSnapshot) { s.EvaluatedAt = fwTestNow.Add(10 * time.Minute) }},
		{"evaluated_at_zero", func(s *store.K8sPostureSnapshot) { s.EvaluatedAt = time.Time{} }},
	}
	for _, tc := range auditAbsenceCases {
		t.Run("audit_"+tc.name, func(t *testing.T) {
			snap := fwTestK8sSnapshot(t, "prod", fwTestNow, true, fwTestK8sHealthyPosture(), &healthyAudit)
			tc.mutate(&snap)
			eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{snap}, FrameworkEvalOptions{Now: fwTestNow})
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			expectStatuses(t, eval, auditControlIDs, FrameworkStatusUnknown)
		})
	}

	t.Run("deterministic_order_and_mixed_clusters", func(t *testing.T) {
		postureZeta := fwTestK8sHealthyPosture()
		postureZeta.Findings = []k8s.PostureFinding{{RuleID: "K8S-001", Severity: models.SeverityCritical, Title: "privileged"}}
		zeta := fwTestK8sSnapshot(t, "zeta", fwTestNow, true, postureZeta, &healthyAudit)
		alpha := fwTestK8sSnapshot(t, "alpha", fwTestNow, true, fwTestK8sHealthyPosture(), &healthyAudit)
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{zeta, alpha}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		if eval.TotalHosts != 2 || eval.EligibleHosts != 2 || eval.ObservedHosts != 2 {
			t.Fatalf("multi-cluster counts = %+v", eval)
		}
		for _, control := range eval.Controls {
			if len(control.HostEvidence) != 2 {
				t.Fatalf("control %s host evidence = %+v", control.ControlID, control.HostEvidence)
			}
			if control.HostEvidence[0].HostID != "alpha" || control.HostEvidence[1].HostID != "zeta" {
				t.Errorf("control %s host evidence order = %+v", control.ControlID, control.HostEvidence)
			}
			if !sort.StringsAreSorted(control.EvidenceFields) {
				t.Errorf("control %s evidence fields not sorted: %v", control.ControlID, control.EvidenceFields)
			}
		}
		privileged := fwTestK8sControl(t, eval, "5.2.1")
		if privileged.Status != FrameworkStatusFail || privileged.PassedHosts != 1 || privileged.FailedHosts != 1 {
			t.Errorf("mixed cluster 5.2.1 = %+v", privileged)
		}
		if got := fwTestK8sControl(t, eval, "5.2.2").Status; got != FrameworkStatusPass {
			t.Errorf("mixed cluster 5.2.2 status = %q, want pass", got)
		}
		first, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{zeta, alpha}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		second, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{alpha, zeta}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(first, second) {
			t.Fatal("kubernetes evaluation is not deterministic")
		}
	})

	t.Run("deduplicates_historical_snapshots_to_latest_per_cluster", func(t *testing.T) {
		auditOK := &k8s.AuditReport{LinesScanned: 100, Findings: []k8s.AuditFinding{}}
		older := fwTestK8sSnapshot(t, "prod", fwTestNow.Add(-2*time.Hour), true, k8s.PostureReport{
			Complete: true,
			Findings: []k8s.PostureFinding{{RuleID: "K8S-001", Severity: models.SeverityCritical, Resource: "bad-pod"}},
		}, auditOK)
		older.ID = 1
		newer := fwTestK8sSnapshot(t, "prod", fwTestNow.Add(-10*time.Minute), true, fwTestK8sHealthyPosture(), auditOK)
		newer.ID = 2
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{older, newer}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		if eval.TotalHosts != 1 || eval.ObservedHosts != 1 {
			t.Fatalf("deduplicated cluster count = %d/%d, want 1/1", eval.TotalHosts, eval.ObservedHosts)
		}
		if got := fwTestControl(t, eval, "5.2.1").Status; got != FrameworkStatusPass {
			t.Errorf("resolved historical violation 5.2.1 status = %q, want pass", got)
		}
	})

	t.Run("malformed_inconsistent_and_truncated_k8s_evidence_fails_closed", func(t *testing.T) {
		cleanAudit := fwTestK8sHealthyAudit()
		freshAt := fwTestNow.Add(-10 * time.Minute)
		missingFindings := store.K8sPostureSnapshot{
			ID: 1, ClusterName: "missing-findings", Complete: true, EvaluatedAt: freshAt,
			PostureJSON: []byte(`{"complete":true,"evaluated_at":"` + freshAt.Format(time.RFC3339) + `"}`),
			AuditJSON:   []byte(`{"lines_scanned":10}`),
		}
		eval, err := EvaluateKubernetesFramework([]store.K8sPostureSnapshot{missingFindings}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"5.2.1", "1.2.1"} {
			if got := fwTestControl(t, eval, id).Status; got != FrameworkStatusUnknown {
				t.Errorf("missing findings %s status = %q, want unknown", id, got)
			}
		}

		mismatchCount := fwTestK8sSnapshot(t, "mismatch", freshAt, true, fwTestK8sHealthyPosture(), &cleanAudit)
		mismatchCount.PostureFindingsCount = 2
		mismatchCount.AuditFindingsCount = 1
		eval, err = EvaluateKubernetesFramework([]store.K8sPostureSnapshot{mismatchCount}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"5.2.1", "1.2.1"} {
			if got := fwTestControl(t, eval, id).Status; got != FrameworkStatusUnknown {
				t.Errorf("mismatched count %s status = %q, want unknown", id, got)
			}
		}

		emptyRule := fwTestK8sSnapshot(t, "empty-rule", freshAt, true, k8s.PostureReport{
			Complete: true,
			Findings: []k8s.PostureFinding{{RuleID: "", Resource: "mystery"}},
		}, &k8s.AuditReport{LinesScanned: 10, Findings: []k8s.AuditFinding{{RuleID: ""}}})
		eval, err = EvaluateKubernetesFramework([]store.K8sPostureSnapshot{emptyRule}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"5.2.1", "1.2.1"} {
			if got := fwTestControl(t, eval, id).Status; got != FrameworkStatusUnknown {
				t.Errorf("empty rule id %s status = %q, want unknown", id, got)
			}
		}

		staleEmbedded := fwTestK8sSnapshot(t, "stale-embedded", freshAt, true, fwTestK8sHealthyPosture(), &cleanAudit)
		staleEmbedded.PostureJSON = []byte(`{"complete":true,"evaluated_at":"` + fwTestNow.Add(-48*time.Hour).Format(time.RFC3339) + `","findings":[]}`)
		eval, err = EvaluateKubernetesFramework([]store.K8sPostureSnapshot{staleEmbedded}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		if got := fwTestControl(t, eval, "5.2.1").Status; got != FrameworkStatusUnknown {
			t.Errorf("stale embedded posture evaluated_at 5.2.1 status = %q, want unknown", got)
		}

		incompleteSnap := fwTestK8sSnapshot(t, "incomplete-snap", freshAt, false, fwTestK8sHealthyPosture(), &cleanAudit)
		eval, err = EvaluateKubernetesFramework([]store.K8sPostureSnapshot{incompleteSnap}, FrameworkEvalOptions{Now: fwTestNow})
		if err != nil {
			t.Fatal(err)
		}
		if got := fwTestControl(t, eval, "1.2.1").Status; got != FrameworkStatusUnknown {
			t.Errorf("incomplete snapshot audit 1.2.1 status = %q, want unknown", got)
		}

		healthy := fwTestK8sSnapshot(t, "healthy", freshAt, true, fwTestK8sHealthyPosture(), &cleanAudit)
		eval, err = EvaluateKubernetesFramework([]store.K8sPostureSnapshot{healthy}, FrameworkEvalOptions{Now: fwTestNow, K8sSnapshotsTruncated: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"5.2.1", "5.3.2", "1.2.1"} {
			if got := fwTestControl(t, eval, id).Status; got != FrameworkStatusUnknown {
				t.Errorf("truncated workspace %s status = %q, want unknown", id, got)
			}
		}
		failing := fwTestK8sSnapshot(t, "failing", freshAt, true, k8s.PostureReport{
			Complete: true,
			Findings: []k8s.PostureFinding{{RuleID: "K8S-001", Severity: models.SeverityCritical, Resource: "priv"}},
		}, &cleanAudit)
		eval, err = EvaluateKubernetesFramework([]store.K8sPostureSnapshot{healthy, failing}, FrameworkEvalOptions{Now: fwTestNow, K8sSnapshotsTruncated: true})
		if err != nil {
			t.Fatal(err)
		}
		if got := fwTestControl(t, eval, "5.2.1").Status; got != FrameworkStatusFail {
			t.Errorf("truncated workspace with observed K8S-001 status = %q, want fail", got)
		}
		if got := fwTestControl(t, eval, "5.2.2").Status; got != FrameworkStatusUnknown {
			t.Errorf("truncated workspace without observed K8S-002 status = %q, want unknown", got)
		}
	})
}

func TestControlCrosswalksCatalog(t *testing.T) {
	crosswalks := ControlCrosswalks()
	if len(crosswalks) != 19 || len(crosswalks) != len(TrackedControls) {
		t.Fatalf("crosswalks = %d, want 19", len(crosswalks))
	}
	for i, crosswalk := range crosswalks {
		if crosswalk.ControlID != TrackedControls[i] {
			t.Errorf("crosswalk %d control = %q, want %q", i, crosswalk.ControlID, TrackedControls[i])
		}
		if crosswalk.Family == "" || len(crosswalk.CrosswalkTags) == 0 {
			t.Errorf("crosswalk %s missing family or tags: %+v", crosswalk.ControlID, crosswalk)
		}
		seen := map[string]bool{}
		for _, tag := range crosswalk.CrosswalkTags {
			if tag == "" || seen[tag] {
				t.Errorf("crosswalk %s has empty or duplicate tag %q", crosswalk.ControlID, tag)
			}
			seen[tag] = true
		}
	}
	tagsByControl := map[string][]string{}
	for _, crosswalk := range crosswalks {
		tagsByControl[crosswalk.ControlID] = crosswalk.CrosswalkTags
	}
	for control, want := range map[string]string{
		"CM-6": "PCI-DSS-2.2",
		"IA-2": "ISO27001-A.8.5",
		"SI-2": "SOC2-CC7.1",
		"SC-8": "HIPAA-164.312(e)(1)",
	} {
		found := false
		for _, tag := range tagsByControl[control] {
			if tag == want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s crosswalk tags = %v, missing %q", control, tagsByControl[control], want)
		}
	}
}
