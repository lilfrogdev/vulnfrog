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
	return models.Snapshot{
		ID:          id,
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Facts:       models.SnapshotFacts{FIM: entries},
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
