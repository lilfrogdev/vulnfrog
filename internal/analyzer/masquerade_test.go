package analyzer

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func lane4aMasqueradeFacts(now time.Time) models.SnapshotFacts {
	obs := now.Add(-30 * time.Second)
	report := func(caps ...string) models.CollectorReport {
		return models.CollectorReport{
			Status:          models.CollectorStatusComplete,
			StartedAt:       now.Add(-2 * time.Minute),
			CollectedAt:     now.Add(-time.Minute),
			Authoritative:   true,
			CoverageVersion: models.CurrentCoverageVersion,
			SchemaVersion:   models.CurrentObservationSchemaVersion,
			Capabilities:    caps,
			Observation: &models.Observation{
				State:         models.ObservationStatePresent,
				SchemaVersion: models.CurrentObservationSchemaVersion,
				ObservedAt:    &obs,
			},
		}
	}
	return models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityProcessExeInspection, models.CapabilityContainerPreloadCheck, models.CapabilityKernelPosture},
		Host:                  models.HostMetadata{Hostname: "web1"},
		Firewall:              models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		CollectorReports: map[string]models.CollectorReport{
			"ports":     report(),
			"fim":       report(),
			"processes": report(models.CapabilityProcessExeInspection),
			"docker":    report(models.CapabilityContainerPreloadCheck),
			"host":      report(models.CapabilityKernelPosture),
			"packages":  report(),
		},
	}
}

func lane4aMasqueradeProc(now time.Time, pid int, ticks uint64, comm, exe string) models.ProcessInfo {
	observed := now.Add(-30 * time.Second)
	return models.ProcessInfo{
		PID:            pid,
		Comm:           comm,
		Args:           "-",
		StartTimeTicks: ticks,
		Exe:            exe,
		ExeObservation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    &observed,
		},
	}
}

func lane4aAnalyzeMasquerade(t *testing.T, now time.Time, facts models.SnapshotFacts) []models.Finding {
	t.Helper()
	snap := models.Snapshot{ID: "snap_masq", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = false
	return New(nil).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, AnalyzeOptions{ReferenceNow: now}).Findings
}

func TestMasqueradeBenignExclusions(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	proc := func(pid int, comm, exe string) models.ProcessInfo {
		return lane4aMasqueradeProc(now, pid, uint64(1000+pid), comm, exe)
	}
	trustedDeleted := proc(20, "nginx", "/usr/sbin/nginx")
	trustedDeleted.ExeDeleted = true
	runc := proc(21, "runc:[2:init]", "/memfd:runc_cloned:1234 (deleted)")
	runc.ExeMemfd = true
	runc.ExeDeleted = true
	container := proc(22, "nginx", "/app/server")
	container.InContainerNS = true
	container.NamespaceObserved = true
	argsOnly := proc(23, "worker", "/usr/sbin/worker")
	argsOnly.Args = "/proc/self/fd/7 (deleted)"
	noTicks := proc(24, "sshd", "/tmp/payload")
	noTicks.StartTimeTicks = 0
	unknownExe := proc(25, "sshd", "/tmp/payload")
	unknownExe.ExeObservation = &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied}
	truncatedComm := proc(26, "systemd-journal", "/usr/lib/systemd/systemd-journald")
	worker := proc(27, "Web Content", "/usr/lib/firefox/firefox")
	interpreter := proc(28, "python3", "/usr/bin/python3.11")
	sdPam := proc(29, "(sd-pam)", "/usr/lib/systemd/systemd")
	sshdTitle := proc(30, "sshd: user@pts/0", "/usr/sbin/sshd")
	multicall := proc(31, "ls", "/usr/bin/busybox")
	memfdRunc := proc(32, "containerd-shim-runc-v2", "/memfd:runc_cloned:99 (deleted)")
	memfdRunc.ExeMemfd = true
	pythonScriptDaemon := proc(33, "redis-server", "/usr/bin/python3")
	pythonScriptHelper := proc(34, "nginx-helper", "/usr/bin/python3.11")

	facts := lane4aMasqueradeFacts(now)
	facts.Processes = []models.ProcessInfo{
		proc(1, "sshd", "/usr/sbin/sshd"),
		trustedDeleted, runc, container, argsOnly, noTicks, unknownExe,
		truncatedComm, worker, interpreter, sdPam, sshdTitle, multicall, memfdRunc,
		pythonScriptDaemon, pythonScriptHelper,
	}
	findings := lane4aAnalyzeMasquerade(t, now, facts)
	assertNoRule(t, findings, RuleProcessMasquerade)
	assertNoRule(t, findings, RuleProcessFileless)
}

func TestMasqueradeSingleSignalHighAndCorroboratedCritical(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	facts := lane4aMasqueradeFacts(now)
	facts.Processes = []models.ProcessInfo{
		lane4aMasqueradeProc(now, 101, 5001, "sshd", "/usr/bin/curl"),
	}
	findings := lane4aAnalyzeMasquerade(t, now, facts)
	high := mustRule(t, findings, RuleProcessMasquerade)
	assertSeverity(t, high, models.SeverityHigh)
	if high.Category != models.CategoryFIM {
		t.Fatalf("category = %s, want fim", high.Category)
	}
	if !reflect.DeepEqual(high.Controls, []string{"SI-4", "SI-7"}) {
		t.Fatalf("controls = %v, want [SI-4 SI-7]", high.Controls)
	}
	if high.Fingerprint != Fingerprint("host_1", RuleProcessMasquerade, "101", "5001") {
		t.Fatalf("fingerprint = %q", high.Fingerprint)
	}
	if corroborators, ok := high.Evidence["corroborators"].([]string); !ok || len(corroborators) != 0 {
		t.Fatalf("corroborators = %#v, want empty", high.Evidence["corroborators"])
	}
	if high.Evidence["evidence_snapshot_id"] != "snap_masq" || high.Evidence["evidence_observed_at"] == "" {
		t.Fatalf("missing provenance evidence: %+v", high.Evidence)
	}

	facts.Processes = []models.ProcessInfo{
		lane4aMasqueradeProc(now, 102, 5002, "nginx", "/tmp/payload"),
	}
	findings = lane4aAnalyzeMasquerade(t, now, facts)
	critical := mustRule(t, findings, RuleProcessMasquerade)
	assertSeverity(t, critical, models.SeverityCritical)
	corroborators, _ := critical.Evidence["corroborators"].([]string)
	if !reflect.DeepEqual(corroborators, []string{corroboratorUntrustedOrHiddenPath}) {
		t.Fatalf("corroborators = %v, want [%s]", corroborators, corroboratorUntrustedOrHiddenPath)
	}
}

func TestMasqueradeSocketAndHostPreloadCorroborators(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	facts := lane4aMasqueradeFacts(now)
	proc := lane4aMasqueradeProc(now, 201, 7001, "sshd", "/usr/bin/curl")
	proc.NamespaceObserved = true
	facts.Processes = []models.ProcessInfo{proc}
	facts.Ports = []models.ListeningSocket{{
		Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 201, Process: "curl", Public: true,
	}}
	facts.FIM = []models.FIMEntry{{
		Path: ldSoPreloadPath, Exists: true, SHA256: "aabbcc",
		Observation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    lane4aTimePtr(now.Add(-30 * time.Second)),
		},
	}}
	findings := lane4aAnalyzeMasquerade(t, now, facts)
	finding := mustRule(t, findings, RuleProcessMasquerade)
	assertSeverity(t, finding, models.SeverityCritical)
	corroborators, _ := finding.Evidence["corroborators"].([]string)
	if !reflect.DeepEqual(corroborators, []string{corroboratorUnexpectedListenSocket, corroboratorHostPreloadPresent}) {
		t.Fatalf("corroborators = %v", corroborators)
	}

	for _, tc := range []struct {
		name string
		edit func(*models.SnapshotFacts, *models.ProcessInfo)
	}{
		{"namespace not observed", func(f *models.SnapshotFacts, p *models.ProcessInfo) {
			p.NamespaceObserved = false
			f.Ports = nil
		}},
		{"stale preload observation", func(f *models.SnapshotFacts, p *models.ProcessInfo) {
			f.Ports = nil
			f.FIM[0].Observation.ObservedAt = lane4aTimePtr(now.Add(-time.Hour))
		}},
		{"stale ports report", func(f *models.SnapshotFacts, p *models.ProcessInfo) {
			f.FIM = nil
			rep := f.CollectorReports["ports"]
			rep.CollectedAt = now.Add(-time.Hour)
			f.CollectorReports["ports"] = rep
		}},
		{"non-authoritative ports report", func(f *models.SnapshotFacts, p *models.ProcessInfo) {
			f.FIM = nil
			rep := f.CollectorReports["ports"]
			rep.Authoritative = false
			rep.Status = models.CollectorStatusPartial
			f.CollectorReports["ports"] = rep
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variant := facts
			variant.FIM = append([]models.FIMEntry(nil), facts.FIM...)
			if len(variant.FIM) > 0 {
				obs := *variant.FIM[0].Observation
				variant.FIM[0].Observation = &obs
			}
			variant.Ports = append([]models.ListeningSocket(nil), facts.Ports...)
			variant.Processes = []models.ProcessInfo{proc}
			reports := make(map[string]models.CollectorReport, len(facts.CollectorReports))
			for key, value := range facts.CollectorReports {
				reports[key] = value
			}
			variant.CollectorReports = reports
			tc.edit(&variant, &variant.Processes[0])
			finding := mustRule(t, lane4aAnalyzeMasquerade(t, now, variant), RuleProcessMasquerade)
			if finding.Severity != models.SeverityHigh {
				t.Fatalf("severity = %s, want high without corroboration", finding.Severity)
			}
		})
	}
}

func TestMasqueradeContainerAndFakeKernelThread(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	facts := lane4aMasqueradeFacts(now)
	fake := lane4aMasqueradeProc(now, 301, 9001, "[kworker/0:1]", "/memfd:worker (deleted)")
	fake.ExeMemfd = true
	fake.ExeDeleted = true
	fake.InContainerNS = true
	fake.NamespaceObserved = true
	facts.Processes = []models.ProcessInfo{fake}
	findings := lane4aAnalyzeMasquerade(t, now, facts)
	finding := mustRule(t, findings, RuleProcessMasquerade)
	assertSeverity(t, finding, models.SeverityCritical)
	corroborators, _ := finding.Evidence["corroborators"].([]string)
	if !reflect.DeepEqual(corroborators, []string{corroboratorMemfdExe}) {
		t.Fatalf("corroborators = %v, want [%s]", corroborators, corroboratorMemfdExe)
	}
}

func TestFilelessProcessFindings(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	facts := lane4aMasqueradeFacts(now)
	proc := lane4aMasqueradeProc(now, 401, 11001, "helper", "/memfd:helper (deleted)")
	proc.ExeMemfd = true
	proc.ExeDeleted = true
	proc.NamespaceObserved = true
	facts.Processes = []models.ProcessInfo{proc}
	findings := lane4aAnalyzeMasquerade(t, now, facts)
	finding := mustRule(t, findings, RuleProcessFileless)
	assertSeverity(t, finding, models.SeverityHigh)
	assertNoRule(t, findings, RuleProcessMasquerade)
	if finding.Fingerprint != Fingerprint("host_1", RuleProcessFileless, "401", "11001") {
		t.Fatalf("fingerprint = %q", finding.Fingerprint)
	}

	facts.FIM = []models.FIMEntry{{
		Path: ldSoPreloadPath, Exists: true, SHA256: "dead",
		Observation: &models.Observation{
			State:         models.ObservationStatePresent,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    lane4aTimePtr(now.Add(-30 * time.Second)),
		},
	}}
	findings = lane4aAnalyzeMasquerade(t, now, facts)
	finding = mustRule(t, findings, RuleProcessFileless)
	assertSeverity(t, finding, models.SeverityCritical)
	corroborators, _ := finding.Evidence["corroborators"].([]string)
	if !reflect.DeepEqual(corroborators, []string{corroboratorHostPreloadPresent}) {
		t.Fatalf("corroborators = %v, want [%s]", corroborators, corroboratorHostPreloadPresent)
	}

	facts.Processes = []models.ProcessInfo{lane4aMasqueradeProc(now, 402, 11002, "sshd", "/tmp/evil")}
	facts.Processes[0].ExeMemfd = true
	findings = lane4aAnalyzeMasquerade(t, now, facts)
	assertNoRule(t, findings, RuleProcessFileless)
	mustRule(t, findings, RuleProcessMasquerade)
}

func lane4aTimePtr(t time.Time) *time.Time {
	return &t
}

func TestMasqueradeHostPreloadUntrustedDoesNotCorroborate(t *testing.T) {
	now := time.Now().UTC()
	baseFacts := lane4aMasqueradeFacts(now)
	proc := lane4aMasqueradeProc(now, 501, 9001, "sshd", "/usr/bin/curl")
	proc.NamespaceObserved = true
	baseFacts.Processes = []models.ProcessInfo{proc}
	presentObs := &models.Observation{
		State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion,
		ObservedAt: lane4aTimePtr(now.Add(-30 * time.Second)),
	}
	baseFacts.FIM = []models.FIMEntry{{
		Path: ldSoPreloadPath, Exists: true, SHA256: "aabbcc", Observation: presentObs,
	}}
	analyze := func(facts models.SnapshotFacts, opts AnalyzeOptions) models.Finding {
		t.Helper()
		snap := models.Snapshot{ID: "snap_masq", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now, Facts: facts}
		policy := models.DefaultPolicy("ws_1")
		policy.EnableOSV = false
		result := New(nil).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, policy, nil, opts)
		return mustRule(t, result.Findings, RuleProcessMasquerade)
	}

	finding := analyze(baseFacts, AnalyzeOptions{})
	assertSeverity(t, finding, models.SeverityCritical)
	corroborators, _ := finding.Evidence["corroborators"].([]string)
	if !reflect.DeepEqual(corroborators, []string{corroboratorHostPreloadPresent}) {
		t.Fatalf("fresh preload corroborators = %v", corroborators)
	}

	if finding := analyze(baseFacts, AnalyzeOptions{CarriedCollectors: map[string]bool{"fim": true}}); finding.Severity != models.SeverityHigh {
		t.Fatalf("carried fim severity = %s, want high", finding.Severity)
	}

	staleReportFacts := baseFacts
	reports := make(map[string]models.CollectorReport, len(baseFacts.CollectorReports))
	for key, value := range baseFacts.CollectorReports {
		reports[key] = value
	}
	staleReport := reports["fim"]
	staleReport.CollectedAt = now.Add(-time.Hour)
	reports["fim"] = staleReport
	staleReportFacts.CollectorReports = reports
	if finding := analyze(staleReportFacts, AnalyzeOptions{}); finding.Severity != models.SeverityHigh {
		t.Fatalf("stale fim report severity = %s, want high", finding.Severity)
	}

	deniedFacts := baseFacts
	deniedFacts.FIM = []models.FIMEntry{{
		Path: ldSoPreloadPath, Exists: true, SHA256: "aabbcc",
		Observation: &models.Observation{
			State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied,
			SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt:    lane4aTimePtr(now.Add(-30 * time.Second)),
		},
	}}
	if finding := analyze(deniedFacts, AnalyzeOptions{}); finding.Severity != models.SeverityHigh {
		t.Fatalf("denied preload severity = %s, want high", finding.Severity)
	}

	stalePreloadFacts := baseFacts
	stalePreloadFacts.FIM = []models.FIMEntry{{
		Path: ldSoPreloadPath, Exists: true, SHA256: "aabbcc",
		Observation: &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion,
			ObservedAt: lane4aTimePtr(now.Add(-time.Hour)),
		},
	}}
	if finding := analyze(stalePreloadFacts, AnalyzeOptions{}); finding.Severity != models.SeverityHigh {
		t.Fatalf("stale preload severity = %s, want high", finding.Severity)
	}

	modernNilObsFacts := baseFacts
	modernNilObsFacts.FIM = []models.FIMEntry{{Path: ldSoPreloadPath, Exists: true, SHA256: "aabbcc"}}
	if finding := analyze(modernNilObsFacts, AnalyzeOptions{}); finding.Severity != models.SeverityHigh {
		t.Fatalf("modern nil observation preload severity = %s, want high", finding.Severity)
	}

	modernNoTsFacts := baseFacts
	modernNoTsFacts.FIM = []models.FIMEntry{{
		Path: ldSoPreloadPath, Exists: true, SHA256: "aabbcc",
		Observation: &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion,
		},
	}}
	snapNoTs := models.Snapshot{ID: "snap_nots", WorkspaceID: "ws_1", HostID: "host_1", Facts: modernNoTsFacts}
	policy := models.DefaultPolicy("ws_1")
	policy.EnableOSV = false
	resNoTs := New(nil).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snapNoTs, nil, policy, nil, AnalyzeOptions{})
	if finding := mustRule(t, resNoTs.Findings, RuleProcessMasquerade); finding.Severity != models.SeverityHigh {
		t.Fatalf("modern untimestamped preload with zero ref severity = %s, want high", finding.Severity)
	}

	legacyFacts := modernNilObsFacts
	legacyFacts.EvidenceSchemaVersion = 0
	legacyFacts.CollectorReports = nil
	if finding := analyze(legacyFacts, AnalyzeOptions{}); finding.Severity != models.SeverityCritical {
		t.Fatalf("legacy preload severity = %s, want critical", finding.Severity)
	}
}
