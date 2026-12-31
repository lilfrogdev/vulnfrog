package compliance

import (
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var fwTestNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func fwTestIntPtr(value int) *int { return &value }

func fwTestFreshReport(now time.Time) models.CollectorReport {
	return models.CollectorReport{
		Status:        models.CollectorStatusComplete,
		StartedAt:     now.Add(-61 * time.Minute),
		CollectedAt:   now.Add(-1 * time.Hour),
		Authoritative: true,
	}
}

func fwTestAllReports(now time.Time) map[string]models.CollectorReport {
	report := fwTestFreshReport(now)
	return map[string]models.CollectorReport{
		"compliance": report,
		"ssh":        report,
		"firewall":   report,
		"tls":        report,
		"packages":   report,
		"ports":      report,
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

func fwTestHealthySnapshot(host models.Host, now time.Time) *models.Snapshot {
	distro := host.Distro
	if distro == "" {
		distro = "ubuntu"
	}
	return &models.Snapshot{
		ID:     "snap-" + host.ID,
		HostID: host.ID,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: host.Hostname, Distro: distro},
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
		"cis_ubuntu": {"1.5.1", "3.5.2", "4.1.1", "1.5.3", "5.3.1", "2.1.1", "1.2.1", "1.9.1", "1.6.1", "1.1.1", "1.4.1"},
		"cis_rhel":   {"1.1.1", "1.1.2", "1.1.3", "1.1.4", "4.1.1", "1.5.1", "3.5.2", "1.5.3", "5.3.1", "2.1.1", "1.1.5", "1.4.1", "1.3.1"},
		"cis_debian": {"1.5.1", "3.5.2", "4.1.1", "1.5.3", "5.3.1", "2.1.1", "1.2.1", "1.9.1", "1.6.1", "1.1.1", "1.4.1"},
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
	for _, id := range []string{"1.5.1", "3.5.2", "4.1.1", "1.5.3", "5.3.1", "2.1.1", "1.2.1", "1.9.1"} {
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
