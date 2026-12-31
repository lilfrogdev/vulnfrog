package analyzer

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func fimEntry(path, sha, mode string, uid, gid int) models.FIMEntry {
	return models.FIMEntry{Path: path, SHA256: sha, Mode: mode, UID: uid, GID: gid, Exists: true}
}

func missingFIMEntry(path string) models.FIMEntry {
	return models.FIMEntry{Path: path, Exists: false, MissingReason: "not found"}
}

func snapshotWithFIM(id string, entries ...models.FIMEntry) models.Snapshot {
	now := time.Now().UTC()
	return models.Snapshot{
		ID:          id,
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		CreatedAt:   now,
		CollectedAt: now,
		Facts: models.SnapshotFacts{
			FIM: entries,
			CollectorReports: map[string]models.CollectorReport{
				"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			},
		},
	}
}

func TestEvaluateFIMModifiedFile(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/ssh/sshd_config", "aaaa", "0600", 0, 0))
	curr := snapshotWithFIM("snap_curr", fimEntry("/etc/ssh/sshd_config", "bbbb", "0600", 0, 0))

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)

	if len(drift) != 1 || drift[0].Kind != "fim_modified" || drift[0].Severity != models.SeverityHigh {
		t.Fatalf("drift = %+v, want one fim_modified high event", drift)
	}
	if drift[0].Metadata["path"] != "/etc/ssh/sshd_config" || drift[0].Metadata["prev_sha256"] != "aaaa" || drift[0].Metadata["curr_sha256"] != "bbbb" {
		t.Fatalf("drift metadata = %+v", drift[0].Metadata)
	}

	finding := mustRule(t, findings, RuleFIMCriticalFileChanged)
	assertSeverity(t, finding, models.SeverityHigh)
	if !reflect.DeepEqual(finding.Controls, []string{"SI-7"}) {
		t.Fatalf("controls = %v, want [SI-7]", finding.Controls)
	}
	if finding.Category != models.CategoryFIM || finding.Service != "/etc/ssh/sshd_config" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.Evidence["change"] != "modified" || finding.Evidence["prev_sha256"] != "aaaa" || finding.Evidence["curr_sha256"] != "bbbb" {
		t.Fatalf("evidence = %+v", finding.Evidence)
	}

	if len(logs) != 1 || logs[0].Source != "fim" || logs[0].Category != "fim_change" || logs[0].Fields["change"] != "modified" {
		t.Fatalf("logs = %+v", logs)
	}
	if logs[0].Severity != models.SeverityHigh {
		t.Fatalf("log severity = %s, want high", logs[0].Severity)
	}
}

func TestEvaluateFIMModeChange(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/ssh/sshd_config", "aaaa", "0600", 0, 0))
	curr := snapshotWithFIM("snap_curr", fimEntry("/etc/ssh/sshd_config", "aaaa", "0666", 0, 0))

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)

	if len(drift) != 1 || drift[0].Kind != "fim_mode_changed" || drift[0].Severity != models.SeverityHigh {
		t.Fatalf("drift = %+v, want one fim_mode_changed high event", drift)
	}
	finding := mustRule(t, findings, RuleFIMCriticalFileChanged)
	if finding.Evidence["change"] != "mode_changed" || finding.Evidence["prev_mode"] != "0600" || finding.Evidence["curr_mode"] != "0666" {
		t.Fatalf("evidence = %+v", finding.Evidence)
	}
	if len(logs) != 1 || logs[0].Fields["change"] != "mode_changed" {
		t.Fatalf("logs = %+v", logs)
	}

	uidPrev := snapshotWithFIM("snap_prev", fimEntry("/etc/passwd", "cccc", "0644", 0, 0))
	uidCurr := snapshotWithFIM("snap_curr", fimEntry("/etc/passwd", "cccc", "0644", 1000, 0))
	_, uidDrift, _ := EvaluateFIM("ws_1", baseHost(), uidCurr, &uidPrev, nil)
	if len(uidDrift) != 1 || uidDrift[0].Kind != "fim_mode_changed" || uidDrift[0].Severity != models.SeverityMedium {
		t.Fatalf("uid drift = %+v, want one fim_mode_changed medium event", uidDrift)
	}
}

func TestEvaluateFIMLdSoPreloadWithoutPreviousSnapshot(t *testing.T) {
	curr := snapshotWithFIM("snap_curr", fimEntry(ldSoPreloadPath, "deadbeef", "0644", 0, 0))

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, nil, nil)

	if len(drift) != 0 || len(logs) != 0 {
		t.Fatalf("first snapshot produced drift/logs: %+v %+v", drift, logs)
	}
	finding := mustRule(t, findings, RuleFIMLdSoPreloadPresent)
	assertSeverity(t, finding, models.SeverityCritical)
	if !reflect.DeepEqual(finding.Controls, []string{"SI-7", "CM-6"}) {
		t.Fatalf("controls = %v, want [SI-7 CM-6]", finding.Controls)
	}
	if finding.Fingerprint != Fingerprint("host_1", RuleFIMLdSoPreloadPresent, ldSoPreloadPath) {
		t.Fatalf("fingerprint = %q", finding.Fingerprint)
	}
	if finding.Evidence["sha256"] != "deadbeef" {
		t.Fatalf("evidence = %+v", finding.Evidence)
	}
}

func TestEvaluateFIMLdSoPreloadAdded(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/passwd", "cccc", "0644", 0, 0))
	curr := snapshotWithFIM("snap_curr",
		fimEntry("/etc/passwd", "cccc", "0644", 0, 0),
		fimEntry(ldSoPreloadPath, "deadbeef", "0644", 0, 0),
	)

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)

	if len(drift) != 1 || drift[0].Kind != "fim_added" || drift[0].Severity != models.SeverityCritical {
		t.Fatalf("drift = %+v, want one critical fim_added event", drift)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want only the ld.so.preload finding", findings)
	}
	assertNoRule(t, findings, RuleFIMCriticalFileChanged)
	mustRule(t, findings, RuleFIMLdSoPreloadPresent)
	if len(logs) != 1 || logs[0].Fields["change"] != "added" {
		t.Fatalf("logs = %+v", logs)
	}
}

func TestEvaluateFIMRemovedFile(t *testing.T) {
	prev := snapshotWithFIM("snap_prev",
		fimEntry("/etc/sudoers", "aaaa", "0440", 0, 0),
		fimEntry("/etc/passwd", "cccc", "0644", 0, 0),
	)
	curr := snapshotWithFIM("snap_curr",
		missingFIMEntry("/etc/sudoers"),
		fimEntry("/etc/passwd", "cccc", "0644", 0, 0),
	)

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)

	if len(drift) != 1 || drift[0].Kind != "fim_removed" || drift[0].Severity != models.SeverityHigh {
		t.Fatalf("drift = %+v, want one fim_removed high event", drift)
	}
	finding := mustRule(t, findings, RuleFIMCriticalFileChanged)
	if finding.Evidence["change"] != "removed" || finding.Service != "/etc/sudoers" {
		t.Fatalf("finding = %+v", finding)
	}
	if len(logs) != 1 || logs[0].Fields["change"] != "removed" || logs[0].Message == "" {
		t.Fatalf("logs = %+v", logs)
	}
}

func TestEvaluateFIMNoChanges(t *testing.T) {
	prev := snapshotWithFIM("snap_prev",
		fimEntry("/etc/passwd", "cccc", "0644", 0, 0),
		fimEntry("/etc/shadow", "dddd", "0600", 0, 0),
	)
	curr := snapshotWithFIM("snap_curr",
		fimEntry("/etc/passwd", "cccc", "0644", 0, 0),
		fimEntry("/etc/shadow", "dddd", "0600", 0, 0),
	)

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)
	if len(findings) != 0 || len(drift) != 0 || len(logs) != 0 {
		t.Fatalf("clean snapshot produced changes: findings=%+v drift=%+v logs=%+v", findings, drift, logs)
	}
	if events := ComputeDrift("ws_1", baseHost(), prev, curr); len(events) != 0 {
		t.Fatalf("ComputeDrift produced events for clean FIM: %+v", events)
	}
}

func TestAnalyzeFIMDoesNotDuplicateDrift(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/ssh/sshd_config", "aaaa", "0600", 0, 0))
	prev.Facts.Firewall = models.FirewallPosture{Active: true, DefaultInbound: "deny"}
	curr := snapshotWithFIM("snap_curr", fimEntry("/etc/ssh/sshd_config", "bbbb", "0600", 0, 0))
	curr.Facts.Firewall = models.FirewallPosture{Active: true, DefaultInbound: "deny"}

	result := New(nil).Analyze(context.Background(), "ws_1", baseHost(), curr, &prev, models.DefaultPolicy("ws_1"), nil)

	modifiedDrift := 0
	for _, event := range result.Drift {
		if event.Kind == "fim_modified" {
			modifiedDrift++
		}
	}
	if modifiedDrift != 1 {
		t.Fatalf("fim_modified drift count = %d, want 1: %+v", modifiedDrift, result.Drift)
	}
	if len(ruleFindings(result.Findings, RuleFIMCriticalFileChanged)) != 1 {
		t.Fatalf("fim findings duplicated: %+v", ruleFindings(result.Findings, RuleFIMCriticalFileChanged))
	}
	if len(result.FIMLogEvents) != 1 || result.FIMLogEvents[0].Category != "fim_change" {
		t.Fatalf("FIMLogEvents = %+v", result.FIMLogEvents)
	}
}

func TestEvaluateFIMCriticalPathSeverity(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/sudoers", "aaaa", "0440", 0, 0))
	curr := snapshotWithFIM("snap_curr", fimEntry("/etc/sudoers", "bbbb", "0440", 0, 0))

	findings, drift, _ := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)

	if len(drift) != 1 || drift[0].Severity != models.SeverityCritical {
		t.Fatalf("drift = %+v, want one critical event", drift)
	}
	assertSeverity(t, mustRule(t, findings, RuleFIMCriticalFileChanged), models.SeverityCritical)
}

func TestEvaluateFIMAppliesSuppression(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/passwd", "aaaa", "0644", 0, 0))
	curr := snapshotWithFIM("snap_curr", fimEntry("/etc/passwd", "bbbb", "0644", 0, 0))
	suppressions := []models.Suppression{{
		Fingerprint: Fingerprint("host_1", RuleFIMCriticalFileChanged, "/etc/passwd"),
		HostID:      "host_1",
	}}

	findings, _, _ := EvaluateFIM("ws_1", baseHost(), curr, &prev, suppressions)

	finding := mustRule(t, findings, RuleFIMCriticalFileChanged)
	if finding.Status != models.FindingStatusSuppressed || finding.Suppression == nil {
		t.Fatalf("finding = %+v, want suppressed", finding)
	}
}

func TestEvaluateFIMEmptyCurrentSnapshotNoRemovals(t *testing.T) {
	prev := snapshotWithFIM("snap_prev",
		fimEntry("/etc/passwd", "cccc", "0644", 0, 0),
		fimEntry("/etc/sudoers", "aaaa", "0440", 0, 0),
	)
	curr := snapshotWithFIM("snap_curr") // packed snapshot omitted FIM entirely

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)

	if len(drift) != 0 || len(findings) != 0 || len(logs) != 0 {
		t.Fatalf("empty current FIM produced removals: findings=%+v drift=%+v logs=%+v", findings, drift, logs)
	}
}

func TestEvaluateFIMRemovedWhenCurrentSnapshotHasFIM(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/sudoers", "aaaa", "0440", 0, 0))
	curr := snapshotWithFIM("snap_curr", missingFIMEntry("/etc/sudoers"))

	_, drift, _ := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)
	if len(drift) != 1 || drift[0].Kind != "fim_removed" {
		t.Fatalf("drift = %+v, want one fim_removed event", drift)
	}
}

func TestEvaluateFIMModifiedEvidenceIncludesPreviousOwnership(t *testing.T) {
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/passwd", "aaaa", "0644", 0, 0))
	curr := snapshotWithFIM("snap_curr", fimEntry("/etc/passwd", "bbbb", "0644", 1000, 1000))

	findings, _, _ := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)
	finding := mustRule(t, findings, RuleFIMCriticalFileChanged)
	if finding.Evidence["prev_mode"] != "0644" || finding.Evidence["prev_uid"] != 0 || finding.Evidence["prev_gid"] != 0 {
		t.Fatalf("evidence missing previous ownership: %+v", finding.Evidence)
	}
	if finding.RemediationCmd != "sudo stat '/etc/passwd'" {
		t.Fatalf("remediation cmd = %q", finding.RemediationCmd)
	}
}

func TestFimFindingShellQuotesPath(t *testing.T) {
	got := shellQuote("/tmp/it's here; rm -rf /")
	want := `'/tmp/it'\''s here; rm -rf /'`
	if got != want {
		t.Fatalf("shellQuote = %q, want %q", got, want)
	}
}

func TestDetectLogAnomaliesExactThreshold(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	events := make([]models.SecurityLogEvent, 0, SSHBruteforceThreshold)
	for i := 0; i < SSHBruteforceThreshold; i++ {
		events = append(events, models.SecurityLogEvent{Category: "ssh_failed", SrcIP: "203.0.113.9", Actor: "root"})
	}
	findings := DetectLogAnomalies("ws_1", baseHost(), events, now)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 at exact threshold", len(findings))
	}
	if findings[0].Evidence["failed_count"] != SSHBruteforceThreshold {
		t.Fatalf("failed_count = %v, want %d", findings[0].Evidence["failed_count"], SSHBruteforceThreshold)
	}
}

func TestDetectLogAnomaliesMultiIPOrderingAndActorCap(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	var events []models.SecurityLogEvent
	for i := 0; i < SSHBruteforceThreshold+2; i++ {
		events = append(events, models.SecurityLogEvent{Category: "ssh_failed", SrcIP: "203.0.113.20", Actor: fmt.Sprintf("user%02d", i)})
	}
	for i := 0; i < SSHBruteforceThreshold+1; i++ {
		events = append(events, models.SecurityLogEvent{Category: "ssh_failed", SrcIP: "203.0.113.10", Actor: fmt.Sprintf("acct%02d", i)})
	}

	findings := DetectLogAnomalies("ws_1", baseHost(), events, now)
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	if findings[0].Evidence["src_ip"] != "203.0.113.10" || findings[1].Evidence["src_ip"] != "203.0.113.20" {
		t.Fatalf("IP ordering = %v then %v, want ascending", findings[0].Evidence["src_ip"], findings[1].Evidence["src_ip"])
	}
	actors, ok := findings[0].Evidence["actors"].([]string)
	if !ok {
		t.Fatalf("actors evidence type = %T", findings[0].Evidence["actors"])
	}
	if len(actors) != sshActorCap {
		t.Fatalf("actors = %v, want capped at %d", actors, sshActorCap)
	}
	if actors[0] != "acct00" || actors[len(actors)-1] != "acct04" {
		t.Fatalf("actors = %v, want deterministic acct00..acct04", actors)
	}
}

func TestDetectLogAnomalies(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	events := func(srcIP string, count int, actor string) []models.SecurityLogEvent {
		out := make([]models.SecurityLogEvent, 0, count)
		for i := 0; i < count; i++ {
			out = append(out, models.SecurityLogEvent{
				Category: "ssh_failed",
				SrcIP:    srcIP,
				Actor:    actor,
				Severity: models.SeverityMedium,
			})
		}
		return out
	}

	if findings := DetectLogAnomalies("ws_1", baseHost(), events("203.0.113.9", 9, "root"), now); len(findings) != 0 {
		t.Fatalf("9 failures produced findings: %+v", findings)
	}

	findings := DetectLogAnomalies("ws_1", baseHost(), events("203.0.113.9", 12, "root"), now)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	finding := findings[0]
	if finding.RuleID != RuleLogsSSHBruteforce || finding.Category != models.CategoryLogs || finding.Severity != models.SeverityHigh {
		t.Fatalf("finding = %+v", finding)
	}
	if !reflect.DeepEqual(finding.Controls, []string{"AC-7", "AU-6"}) {
		t.Fatalf("controls = %v, want [AC-7 AU-6]", finding.Controls)
	}
	if finding.Fingerprint != Fingerprint("host_1", RuleLogsSSHBruteforce, "203.0.113.9") {
		t.Fatalf("fingerprint = %q", finding.Fingerprint)
	}
	if finding.Evidence["failed_count"] != 12 || finding.Evidence["src_ip"] != "203.0.113.9" {
		t.Fatalf("evidence = %+v", finding.Evidence)
	}
	if finding.Service != "ssh" || finding.Port != 22 {
		t.Fatalf("service/port = %s/%d", finding.Service, finding.Port)
	}
	if !finding.FirstSeenAt.Equal(now) || !finding.LastSeenAt.Equal(now) {
		t.Fatalf("timestamps = %v / %v", finding.FirstSeenAt, finding.LastSeenAt)
	}
}

func TestEvaluateFIMFlagsUnhashableTransition(t *testing.T) {
	prev := snapshotWithFIM("snp_1",
		models.FIMEntry{Path: "/root/.ssh/authorized_keys", SHA256: "aaa111", Mode: "0600", UID: 0, GID: 0, Exists: true},
	)
	curr := snapshotWithFIM("snp_2",
		models.FIMEntry{Path: "/root/.ssh/authorized_keys", SHA256: "", Size: 5 << 20, Mode: "0600", UID: 0, GID: 0, Exists: true, MissingReason: "exceeds_max_size"},
	)

	findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)
	if len(findings) != 1 || findings[0].RuleID != RuleFIMCriticalFileChanged || findings[0].Severity != models.SeverityCritical {
		t.Fatalf("expected critical FIM finding on unhashable transition, got %+v", findings)
	}
	if len(drift) != 1 || drift[0].Kind != "fim_modified" {
		t.Fatalf("expected fim_modified drift, got %+v", drift)
	}
	if len(logs) != 1 || logs[0].Category != "fim_change" {
		t.Fatalf("expected fim_change log event, got %+v", logs)
	}
}

func TestEvaluateFIMStampsEvidenceProvenance(t *testing.T) {
	created := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	preloadSnap := snapshotWithFIM("snap_preload", fimEntry(ldSoPreloadPath, "deadbeef", "0644", 0, 0))
	preloadSnap.CreatedAt = created
	preloadSnap.CollectedAt = created
	preloadSnap.Facts.CollectorReports = map[string]models.CollectorReport{
		"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: created},
	}
	findings, _, _ := EvaluateFIM("ws_1", baseHost(), preloadSnap, nil, nil)
	preload := mustRule(t, findings, RuleFIMLdSoPreloadPresent)
	if preload.Evidence["evidence_snapshot_id"] != "snap_preload" || preload.Evidence["evidence_observed_at"] != created.Format(time.RFC3339Nano) {
		t.Fatalf("preload provenance = %+v", preload.Evidence)
	}

	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/ssh/sshd_config", "aaaa", "0600", 0, 0))
	prev.CreatedAt = created.Add(-time.Minute)
	prev.Facts.CollectorReports = map[string]models.CollectorReport{
		"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: created.Add(-time.Minute)},
	}
	curr := snapshotWithFIM("snap_curr", fimEntry("/etc/ssh/sshd_config", "bbbb", "0600", 0, 0))
	curr.CreatedAt = created
	curr.CollectedAt = created
	curr.Facts.CollectorReports = map[string]models.CollectorReport{
		"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: created},
	}
	findings, _, _ = EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)
	changed := mustRule(t, findings, RuleFIMCriticalFileChanged)
	if changed.Evidence["evidence_snapshot_id"] != "snap_curr" || changed.Evidence["evidence_observed_at"] != created.Format(time.RFC3339Nano) {
		t.Fatalf("transition provenance = %+v", changed.Evidence)
	}
}

func TestFIMChangesSafeMigrationAndAuthority(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	obs := func(state, reason string, at time.Time) *models.Observation {
		return &models.Observation{State: state, Reason: reason, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at}
	}
	prev := snapshotWithFIM("snap_prev", fimEntry("/etc/passwd", "cccc", "0644", 0, 0))
	curr := snapshotWithFIM("snap_curr",
		fimEntry("/etc/passwd", "cccc", "0644", 0, 0),
		fimEntry("/etc/rc.local", "eeee", "0755", 0, 0),
	)
	if changes := fimChanges(&prev, curr); len(changes) != 0 {
		t.Fatalf("rc.local first observation changes = %+v, want none", changes)
	}

	prevWithUnknown := snapshotWithFIM("snap_prev",
		models.FIMEntry{Path: "/etc/rc.local", Exists: false, Observation: obs(models.ObservationStateUnknown, models.ObservationReasonDenied, now)},
	)
	currReadable := snapshotWithFIM("snap_curr",
		models.FIMEntry{Path: "/etc/rc.local", Exists: true, SHA256: "eeee", Mode: "0755", Observation: obs(models.ObservationStatePresent, "", now)},
	)
	if changes := fimChanges(&prevWithUnknown, currReadable); len(changes) != 0 {
		t.Fatalf("denied to readable changes = %+v, want none", changes)
	}

	prevReadable := snapshotWithFIM("snap_prev",
		models.FIMEntry{Path: "/etc/rc.local", Exists: true, SHA256: "eeee", Mode: "0755", Observation: obs(models.ObservationStatePresent, "", now)},
	)
	prevReadable.CreatedAt = now
	prevReadable.CollectedAt = now
	currDenied := snapshotWithFIM("snap_curr",
		models.FIMEntry{Path: "/etc/rc.local", Exists: false, Observation: obs(models.ObservationStateUnknown, models.ObservationReasonDenied, now)},
	)
	currDenied.CreatedAt = now
	currDenied.CollectedAt = now
	if changes := fimChanges(&prevReadable, currDenied); len(changes) != 0 {
		t.Fatalf("readable to denied changes = %+v, want none", changes)
	}

	currTampered := snapshotWithFIM("snap_curr",
		models.FIMEntry{Path: "/etc/rc.local", Exists: true, SHA256: "ffff", Mode: "0755", Observation: obs(models.ObservationStatePresent, "", now)},
	)
	currTampered.CreatedAt = now
	currTampered.CollectedAt = now
	changes := fimChanges(&prevReadable, currTampered)
	if len(changes) != 1 || changes[0].Kind != "fim_modified" || changes[0].Path != "/etc/rc.local" {
		t.Fatalf("tampered rc.local changes = %+v, want one fim_modified", changes)
	}

	prevLd := snapshotWithFIM("snap_prev", fimEntry("/etc/ld.so.preload", "aaaa", "0644", 0, 0))
	currLd := snapshotWithFIM("snap_curr",
		models.FIMEntry{Path: "/etc/ld.so.preload", Exists: true, SHA256: "bbbb", Mode: "0644", Observation: obs(models.ObservationStateUnknown, models.ObservationReasonDenied, now)},
	)
	if changes := fimChanges(&prevLd, currLd); len(changes) != 0 {
		t.Fatalf("hash denied transition changes = %+v, want none", changes)
	}
}

func TestFilterAuthoritativePreAcceptFIMFindings(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	obs := func(state, reason string, at time.Time) *models.Observation {
		return &models.Observation{State: state, Reason: reason, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at}
	}
	report := models.CollectorReport{
		Status: models.CollectorStatusComplete, Authoritative: true,
		CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now.Add(-time.Minute),
	}
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		CollectorReports:      map[string]models.CollectorReport{"fim": report},
		FIM: []models.FIMEntry{
			{Path: "/etc/passwd", Exists: true, SHA256: "aa", Observation: obs(models.ObservationStatePresent, "", now.Add(-time.Minute))},
			{Path: ldSoPreloadPath, Exists: true, MissingReason: "permission_denied", Observation: obs(models.ObservationStateUnknown, models.ObservationReasonDenied, now.Add(-time.Minute))},
			{Path: "/etc/sudoers", Exists: true, SHA256: "bb", Observation: obs(models.ObservationStatePresent, "", now.Add(-time.Hour))},
		},
	}
	findings := []models.Finding{
		{RuleID: RuleFIMCriticalFileChanged, Evidence: map[string]any{"path": "/etc/passwd"}},
		{RuleID: RuleFIMLdSoPreloadPresent, Evidence: map[string]any{"path": ldSoPreloadPath}},
		{RuleID: RuleFIMCriticalFileChanged, Evidence: map[string]any{"path": "/etc/sudoers"}},
	}
	filtered := FilterAuthoritativePreAcceptFIMFindings(findings, facts, now, nil)
	if len(filtered) != 1 || filtered[0].Evidence["path"] != "/etc/passwd" {
		t.Fatalf("filtered = %+v, want only fresh /etc/passwd finding", filtered)
	}
	if got := FilterAuthoritativePreAcceptFIMFindings(findings, facts, now, map[string]bool{"fim": true}); len(got) != 0 {
		t.Fatalf("carried fim filtered = %+v, want none", got)
	}
	partial := facts
	partial.CollectorReports = map[string]models.CollectorReport{"fim": {
		Status: models.CollectorStatusPartial, Authoritative: false,
		CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now.Add(-time.Minute),
	}}
	if got := FilterAuthoritativePreAcceptFIMFindings(findings, partial, now, nil); len(got) != 0 {
		t.Fatalf("non-authoritative fim filtered = %+v, want none", got)
	}
	legacyMissingRep := models.SnapshotFacts{FIM: []models.FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: "aa"}}}
	if got := FilterAuthoritativePreAcceptFIMFindings(findings[:1], legacyMissingRep, now, nil); len(got) != 0 {
		t.Fatalf("legacy fim without raw report filtered = %+v, want none", got)
	}
	legacy := models.SnapshotFacts{
		FIM: []models.FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: "aa"}},
		CollectorReports: map[string]models.CollectorReport{
			"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now.Add(-time.Minute)},
		},
	}
	if got := FilterAuthoritativePreAcceptFIMFindings(findings[:1], legacy, now, nil); len(got) != 1 {
		t.Fatalf("legacy fim filtered = %+v, want one", got)
	}
	legacyUnavailable := legacy
	legacyUnavailable.CollectorReports = map[string]models.CollectorReport{"fim": {Status: models.CollectorStatusUnavailable}}
	if got := FilterAuthoritativePreAcceptFIMFindings(findings[:1], legacyUnavailable, now, nil); len(got) != 0 {
		t.Fatalf("unavailable legacy fim filtered = %+v, want none", got)
	}
}

func TestEvaluateContainerPreloadFindings(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	snap := models.Snapshot{ID: "snap_ctr", WorkspaceID: "ws_1", HostID: "host_1", CreatedAt: now}
	facts := models.SnapshotFacts{
		Firewall: models.FirewallPosture{Active: true, DefaultInbound: "deny"},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			{
				ID: "abcdef123456", FullID: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
				Runtime: "Docker", Name: "web", Image: "nginx:1", State: "running",
				PreloadObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
				PreloadSHA256:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
			{
				ID: "shortid", Runtime: "podman", Name: "edges", Image: "alpine:3", State: "running",
				PreloadObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
				PreloadTruncated:   true,
			},
			{
				ID: "absent1", FullID: "absent-full", Runtime: "docker", Name: "clean", Image: "nginx:1", State: "running",
				PreloadObservation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &now},
			},
		}},
	}
	snap.Facts = facts
	result := New(nil).AnalyzeWithOptions(context.Background(), "ws_1", baseHost(), snap, nil, models.DefaultPolicy("ws_1"), nil, AnalyzeOptions{ReferenceNow: now})
	matches := ruleFindings(result.Findings, RuleContainerLdSoPreload)
	if len(matches) != 1 {
		t.Fatalf("container preload findings = %d, want 1: %+v", len(matches), matches)
	}
	first := matches[0]
	if first.Evidence["container"] != "web" {
		t.Fatalf("unexpected container preload finding = %+v", first)
	}
	if first.RuleID != RuleContainerLdSoPreload || first.Category != models.CategoryDocker || first.Severity != models.SeverityCritical {
		t.Fatalf("first = %+v", first)
	}
	if !reflect.DeepEqual(first.Controls, []string{"SI-7", "SC-39", "CM-6"}) {
		t.Fatalf("controls = %v", first.Controls)
	}
	wantFP := Fingerprint("host_1", RuleContainerLdSoPreload, "docker:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890", ldSoPreloadPath)
	if first.Fingerprint != wantFP {
		t.Fatalf("fingerprint = %q, want %q", first.Fingerprint, wantFP)
	}
	if first.Evidence["container_full_id"] == "" || first.Evidence["container_runtime"] != "Docker" || first.Evidence["container_id"] != "abcdef123456" || first.Evidence["image"] != "nginx:1" {
		t.Fatalf("evidence = %+v", first.Evidence)
	}
	if first.Evidence["sha256"] != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Fatalf("sha256 = %v", first.Evidence["sha256"])
	}
	if first.Evidence["evidence_snapshot_id"] != "snap_ctr" || first.Evidence["evidence_observed_at"] != now.Format(time.RFC3339Nano) {
		t.Fatalf("provenance = %+v", first.Evidence)
	}
}

func TestEvaluateContainerPreloadRequiresStrictIdentityAndFreshness(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	fullID := "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
	makeContainer := func() models.DockerContainer {
		obsAt := now.Add(-30 * time.Second)
		return models.DockerContainer{
			ID: "abcdef123456", FullID: fullID, Runtime: "docker", Name: "web", Image: "nginx:1", State: "running",
			PreloadObservation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt},
			PreloadSHA256:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}
	}
	run := func(containers []models.DockerContainer, carried map[string]bool) int {
		t.Helper()
		snap := models.Snapshot{ID: "snap_ctr", CreatedAt: now}
		count := 0
		evaluateContainerPreloadFindings(baseHost(), snap, containers, now, carried, func(spec findingSpec) models.Finding {
			if spec.RuleID != RuleContainerLdSoPreload {
				t.Fatalf("unexpected rule %s", spec.RuleID)
			}
			count++
			return models.Finding{}
		})
		return count
	}
	if got := run([]models.DockerContainer{makeContainer()}, nil); got != 1 {
		t.Fatalf("valid container findings = %d, want 1", got)
	}
	stopped := makeContainer()
	stopped.State = "exited"
	if got := run([]models.DockerContainer{stopped}, nil); got != 0 {
		t.Fatalf("stopped container findings = %d, want 0", got)
	}
	stale := makeContainer()
	old := now.Add(-time.Hour)
	stale.PreloadObservation = &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &old}
	if got := run([]models.DockerContainer{stale}, nil); got != 0 {
		t.Fatalf("stale observation findings = %d, want 0", got)
	}
	unknown := makeContainer()
	unknown.PreloadObservation = &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &old}
	if got := run([]models.DockerContainer{unknown}, nil); got != 0 {
		t.Fatalf("unknown observation findings = %d, want 0", got)
	}
	if got := run([]models.DockerContainer{makeContainer(), makeContainer()}, nil); got != 0 {
		t.Fatalf("duplicate container findings = %d, want 0", got)
	}
	short := makeContainer()
	short.FullID = "shortid"
	if got := run([]models.DockerContainer{short}, nil); got != 0 {
		t.Fatalf("short id fallback findings = %d, want 0", got)
	}
	badRuntime := makeContainer()
	badRuntime.Runtime = "containerd"
	if got := run([]models.DockerContainer{badRuntime}, nil); got != 0 {
		t.Fatalf("non-canonical runtime findings = %d, want 0", got)
	}
	if got := run([]models.DockerContainer{makeContainer()}, map[string]bool{"docker": true}); got != 0 {
		t.Fatalf("carried docker findings = %d, want 0", got)
	}
}

func TestEvaluateFIMStaleObservationsProduceNoTransitions(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	obs := func(state string, at time.Time) *models.Observation {
		return &models.Observation{State: state, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at}
	}
	staleAt := now.Add(-time.Hour)
	freshAt := now.Add(-30 * time.Second)
	futureAt := now.Add(time.Hour)

	cases := []struct {
		name string
		prev time.Time
		curr time.Time
	}{
		{"stale previous observation", staleAt, freshAt},
		{"stale current observation", freshAt, staleAt},
		{"skewed current observation", freshAt, futureAt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := snapshotWithFIM("snap_prev", models.FIMEntry{
				Path: "/etc/passwd", Exists: true, SHA256: "aaaa", Mode: "0644",
				Observation: obs(models.ObservationStatePresent, tc.prev),
			})
			prev.CreatedAt = now
			curr := snapshotWithFIM("snap_curr", models.FIMEntry{
				Path: "/etc/passwd", Exists: true, SHA256: "bbbb", Mode: "0644",
				Observation: obs(models.ObservationStatePresent, tc.curr),
			})
			curr.CreatedAt = now
			findings, drift, logs := EvaluateFIM("ws_1", baseHost(), curr, &prev, nil)
			if len(findings) != 0 || len(drift) != 0 || len(logs) != 0 {
				t.Fatalf("stale FIM produced transitions: findings=%+v drift=%+v logs=%+v", findings, drift, logs)
			}
			if events := ComputeDrift("ws_1", baseHost(), prev, curr); len(events) != 0 {
				t.Fatalf("stale FIM drift = %+v, want none", events)
			}
		})
	}
}

func TestEvaluateFIMWithOptionsSuppressesUntrustedTransitions(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	obsAt := now.Add(-30 * time.Second)
	report := models.CollectorReport{
		Status: models.CollectorStatusComplete, Authoritative: true,
		CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now.Add(-time.Minute),
	}
	prev := snapshotWithFIM("snap_prev", models.FIMEntry{
		Path: "/etc/passwd", Exists: true, SHA256: "aaaa", Mode: "0644",
		Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt},
	})
	prev.CreatedAt = now.Add(-time.Minute)
	prev.Facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
	prev.Facts.CollectorReports = map[string]models.CollectorReport{"fim": report}
	curr := snapshotWithFIM("snap_curr", models.FIMEntry{
		Path: "/etc/passwd", Exists: true, SHA256: "bbbb", Mode: "0644",
		Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsAt},
	})
	curr.CreatedAt = now
	curr.Facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
	curr.Facts.CollectorReports = map[string]models.CollectorReport{"fim": report}

	findings, drift, logs := EvaluateFIMWithOptions("ws_1", baseHost(), curr, &prev, nil, now, nil)
	if len(findings) != 1 || len(drift) != 1 || len(logs) != 1 {
		t.Fatalf("authoritative FIM transitions = findings:%d drift:%d logs:%d, want 1/1/1", len(findings), len(drift), len(logs))
	}
	findings, drift, logs = EvaluateFIMWithOptions("ws_1", baseHost(), curr, &prev, nil, now, map[string]bool{"fim": true})
	if len(findings) != 0 || len(drift) != 0 || len(logs) != 0 {
		t.Fatalf("carried FIM transitions = findings:%+v drift:%+v logs:%+v, want none", findings, drift, logs)
	}
	partialFacts := curr.Facts
	partialReport := report
	partialReport.Authoritative = false
	partialReport.Status = models.CollectorStatusPartial
	partialFacts.CollectorReports = map[string]models.CollectorReport{"fim": partialReport}
	partial := curr
	partial.Facts = partialFacts
	findings, drift, logs = EvaluateFIMWithOptions("ws_1", baseHost(), partial, &prev, nil, now, nil)
	if len(findings) != 0 || len(drift) != 0 || len(logs) != 0 {
		t.Fatalf("non-authoritative FIM transitions = findings:%+v drift:%+v logs:%+v, want none", findings, drift, logs)
	}
}

func TestFIMStaleOrUnknownCollectorReportsProduceNoTransitions(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	prevAt := now.Add(-time.Minute)
	obsAt := func(at time.Time) *models.Observation {
		return &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at,
		}
	}
	freshReport := func(at time.Time) models.CollectorReport {
		obsTime := at.Add(-30 * time.Second)
		return models.CollectorReport{
			Status: models.CollectorStatusComplete, StartedAt: at.Add(-5 * time.Second), CollectedAt: at,
			Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion,
			Observation: &models.Observation{
				State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &obsTime,
			},
		}
	}
	staleReport := func(at time.Time) models.CollectorReport {
		old := at.Add(-time.Hour)
		rep := freshReport(at)
		rep.CollectedAt = old
		rep.StartedAt = old.Add(-5 * time.Second)
		rep.Observation = &models.Observation{
			State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &old,
		}
		return rep
	}
	unknownReport := func(at time.Time) models.CollectorReport {
		return models.CollectorReport{
			Status: models.CollectorStatusPartial, StartedAt: at.Add(-5 * time.Second), CollectedAt: at,
			Authoritative: false, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion,
			Observation: &models.Observation{
				State: models.ObservationStateUnknown, Reason: models.ObservationReasonDenied,
				SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &at,
			},
		}
	}
	makeSnapshots := func(prevReport, currReport models.CollectorReport) (models.Snapshot, models.Snapshot) {
		prev := snapshotWithFIM("snap_prev", models.FIMEntry{
			Path: "/etc/passwd", Exists: true, SHA256: "aaaa", Mode: "0644", Observation: obsAt(prevAt.Add(-30 * time.Second)),
		})
		prev.CreatedAt = prevAt
		prev.Facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		prev.Facts.CollectorReports = map[string]models.CollectorReport{"fim": prevReport}
		curr := snapshotWithFIM("snap_curr", models.FIMEntry{
			Path: "/etc/passwd", Exists: true, SHA256: "bbbb", Mode: "0644", Observation: obsAt(now.Add(-30 * time.Second)),
		})
		curr.CreatedAt = now
		curr.Facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		curr.Facts.CollectorReports = map[string]models.CollectorReport{"fim": currReport}
		return prev, curr
	}

	prev, curr := makeSnapshots(freshReport(prevAt), freshReport(now))
	findings, drift, logs := EvaluateFIMWithOptions("ws_1", baseHost(), curr, &prev, nil, now, nil)
	if len(findings) != 1 || len(drift) != 1 || len(logs) != 1 {
		t.Fatalf("authoritative FIM control = findings:%+v drift:%+v logs:%+v, want one transition", findings, drift, logs)
	}
	if events := ComputeDrift("ws_1", baseHost(), prev, curr); len(events) != 1 || events[0].Kind != "fim_modified" {
		t.Fatalf("authoritative FIM drift control = %+v, want one fim_modified", events)
	}

	cases := []struct {
		name       string
		prevReport models.CollectorReport
		currReport models.CollectorReport
	}{
		{"stale previous report", staleReport(prevAt), freshReport(now)},
		{"unknown previous report", unknownReport(prevAt), freshReport(now)},
		{"stale current report", freshReport(prevAt), staleReport(now)},
		{"unknown current report", freshReport(prevAt), unknownReport(now)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev, curr := makeSnapshots(tc.prevReport, tc.currReport)
			findings, drift, logs := EvaluateFIMWithOptions("ws_1", baseHost(), curr, &prev, nil, now, nil)
			if len(findings) != 0 || len(drift) != 0 || len(logs) != 0 {
				t.Fatalf("FIM transitions = findings:%+v drift:%+v logs:%+v, want none", findings, drift, logs)
			}
			if events := ComputeDrift("ws_1", baseHost(), prev, curr); len(events) != 0 {
				t.Fatalf("FIM drift = %+v, want none", events)
			}
		})
	}

	t.Run("zero refNow matches ComputeDrift on stale current report", func(t *testing.T) {
		prev, curr := makeSnapshots(freshReport(prevAt), staleReport(now))
		findings, drift, logs := EvaluateFIMWithOptions("ws_1", baseHost(), curr, &prev, nil, time.Time{}, nil)
		if len(findings) != 0 || len(drift) != 0 || len(logs) != 0 {
			t.Fatalf("zero refNow stale FIM = findings:%+v drift:%+v logs:%+v, want none", findings, drift, logs)
		}
		if events := ComputeDrift("ws_1", baseHost(), prev, curr); len(events) != 0 {
			t.Fatalf("ComputeDrift stale FIM = %+v, want none", events)
		}
	})

	t.Run("schema v2 rejects nil and untimestamped observations across emission and carry forward", func(t *testing.T) {
		nilObsSnap := snapshotWithFIM("snap_nil", models.FIMEntry{
			Path: ldSoPreloadPath, Exists: true, SHA256: "aaaa", Mode: "0644",
		})
		nilObsSnap.CreatedAt = now
		nilObsSnap.Facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		nilObsSnap.Facts.CollectorReports = map[string]models.CollectorReport{"fim": freshReport(now)}
		findings, _, _ := EvaluateFIMWithOptions("ws_1", baseHost(), nilObsSnap, nil, nil, now, nil)
		if len(findings) != 0 {
			t.Fatalf("schema v2 nil observation preload findings = %+v, want none", findings)
		}

		noTsSnap := snapshotWithFIM("snap_nots", models.FIMEntry{
			Path: ldSoPreloadPath, Exists: true, SHA256: "aaaa", Mode: "0644",
			Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion},
		})
		noTsSnap.CreatedAt = now
		noTsSnap.Facts.EvidenceSchemaVersion = models.CurrentEvidenceSchemaVersion
		noTsSnap.Facts.CollectorReports = map[string]models.CollectorReport{"fim": freshReport(now)}
		findings, _, _ = EvaluateFIMWithOptions("ws_1", baseHost(), noTsSnap, nil, nil, time.Time{}, nil)
		if len(findings) != 0 {
			t.Fatalf("schema v2 untimestamped preload findings = %+v, want none", findings)
		}

		absentNoTs := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			CollectorReports:      map[string]models.CollectorReport{"fim": freshReport(now)},
			FIM: []models.FIMEntry{
				{
					Path: ldSoPreloadPath, Exists: false, MissingReason: "not_found",
					Observation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion},
				},
				{
					Path: "/etc/passwd", Exists: false, MissingReason: "not_found",
					Observation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion},
				},
			},
		}
		prevPreload := models.Finding{
			Fingerprint: Fingerprint("host_1", RuleFIMLdSoPreloadPresent, ldSoPreloadPath),
			RuleID:      RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Evidence: map[string]any{"path": ldSoPreloadPath, "evidence_snapshot_id": "snap_prev"},
		}
		prevChanged := models.Finding{
			Fingerprint: Fingerprint("host_1", RuleFIMCriticalFileChanged, "/etc/passwd", "modified"),
			RuleID:      RuleFIMCriticalFileChanged, Category: models.CategoryFIM,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Evidence: map[string]any{"path": "/etc/passwd", "evidence_snapshot_id": "snap_prev"},
		}
		res := &AnalysisResult{}
		CarryForwardUnverifiedFindings(res, absentNoTs, map[string]models.Finding{
			prevPreload.Fingerprint: prevPreload,
			prevChanged.Fingerprint: prevChanged,
		}, false, false)
		if len(res.Findings) != 2 {
			t.Fatalf("public CarryForwardUnverifiedFindings preserved %d of 2 untimestamped FIM findings: %+v", len(res.Findings), res.Findings)
		}
	})
}
