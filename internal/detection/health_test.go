package detection

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ingest"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const dnsHelianRuleYAML = `id: dns-helian-pattern
title: Helian DNS pattern
severity: high
source: logs
condition:
  any:
    - field: fields.dns_qname
      op: endswith
      value: .turbo-gateway.com
    - field: fields.dns_qname
      op: endswith
      value: .r2.dev
    - field: fields.dns_looks_base32_or_hex
      op: eq
      value: "true"
    - all:
        - field: fields.dns_max_label_len
          op: gte
          value: 16
        - field: fields.dns_consonant_ratio_pct
          op: gte
          value: 75
`

func healthTestJSONL(t *testing.T, events ...any) string {
	t.Helper()
	lines := make([]string, 0, len(events))
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		lines = append(lines, string(b))
	}
	return strings.Join(lines, "\n") + "\n"
}

func healthTestFinding(id, host, fingerprint string, cves ...string) models.Finding {
	return models.Finding{ID: id, HostID: host, Fingerprint: fingerprint, CVEIDs: cves}
}

func healthTestAcceptance(id string, typ models.RiskAcceptanceTargetType, value string, now time.Time) models.RiskAcceptance {
	return models.RiskAcceptance{
		ID:          id,
		TargetType:  typ,
		TargetValue: value,
		Status:      models.RiskAcceptanceStatusActive,
		ExpiresAt:   now.Add(time.Hour),
	}
}

func healthTestNear(t *testing.T, name string, got, want float64) {
	t.Helper()
	if got < want-1e-9 || got > want+1e-9 {
		t.Fatalf("%s = %v, want %v", name, got, want)
	}
}

func healthTestContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func healthTestEventsJSONL(t *testing.T, events []models.SecurityLogEvent) string {
	t.Helper()
	anyEvents := make([]any, len(events))
	for i := range events {
		anyEvents[i] = events[i]
	}
	return healthTestJSONL(t, anyEvents...)
}

func TestEvaluateHealthSuppressionCountsAndRatios(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	engine := mustCompile(t, Rule{
		ID: "rt-exec", Title: "Runtime exec", Severity: models.SeverityHigh, Source: SourceRuntime,
		Condition: Condition{Field: "kind", Op: OpEq, Value: models.RuntimeKindExec},
	})
	findings := []models.Finding{
		healthTestFinding("f1", "h1", "fp1"),
		healthTestFinding("f2", "h1", "fp2"),
		healthTestFinding("f3", "h1", "fp3"),
		healthTestFinding("f4", "h1", "fp4"),
	}
	acceptances := []models.RiskAcceptance{
		healthTestAcceptance("acc1", models.RiskAcceptanceTargetFingerprint, "fp1", now),
		healthTestAcceptance("acc2", models.RiskAcceptanceTargetFingerprint, "fp2", now),
	}
	coverages := []models.RiskAcceptanceCoverage{
		{AcceptanceID: "acc1", HostID: "h1", Fingerprint: "fp1"},
		{AcceptanceID: "acc2", HostID: "h1", Fingerprint: "fp2"},
	}
	manual := []models.Suppression{
		{ID: "sup1", HostID: "h1", Fingerprint: "fp3", ExpiresAt: &expires},
	}
	mkEvent := func(id, comm, findingID, fp string) models.SecurityLogEvent {
		return models.SecurityLogEvent{
			ID: id, HostID: "h1", Source: "ebpf", Category: "exec", Process: comm,
			Timestamp: now,
			Fields: map[string]string{
				"kind": "exec", "comm": comm, "uid": "0",
				"finding_id": findingID, "fingerprint": fp,
			},
		}
	}
	ls := &scriptedLogStore{fallback: models.LogQueryResult{Events: []models.SecurityLogEvent{
		mkEvent("e1", "bash", "f1", "fp1"),
		mkEvent("e2", "curl", "f2", "fp2"),
		mkEvent("e3", "wget", "f3", "fp3"),
		mkEvent("e4", "python", "f4", "fp4"),
	}}}
	rep, err := EvaluateHealthLogStore(context.Background(), engine, ls, "ws", HealthOptions{
		Backtest:                BacktestOptions{AllowRuntimeEvents: true},
		Now:                     now,
		RuntimeAllowlist:        []string{"bash"},
		WorkspaceFindings:       findings,
		RiskAcceptances:         acceptances,
		RiskAcceptanceCoverages: coverages,
		ManualSuppressions:      manual,
	})
	if err != nil {
		t.Fatalf("EvaluateHealthLogStore: %v", err)
	}
	if rep.EventsScanned != 4 || rep.MatchedEvents != 4 || rep.RulesEvaluated != 1 {
		t.Fatalf("scan counters wrong: %+v", rep)
	}
	if rep.AllowlistSuppressedCount != 1 || rep.RiskAcceptanceSuppressedCount != 2 || rep.ManualSuppressedCount != 1 {
		t.Fatalf("separate suppression counts wrong: %+v", rep)
	}
	if rep.TotalSuppressedCount != 3 || rep.SuppressionUnknownCount != 0 || rep.EffectiveAlertCount != 1 {
		t.Fatalf("deduplicated suppression counts wrong: %+v", rep)
	}
	healthTestNear(t, "allowlist ratio", rep.AllowlistSuppressionRatio, 0.25)
	healthTestNear(t, "risk ratio", rep.RiskAcceptanceSuppressionRatio, 0.5)
	healthTestNear(t, "manual ratio", rep.ManualSuppressionRatio, 0.25)
	healthTestNear(t, "total ratio", rep.SuppressionRatio, 0.75)
	if len(rep.PerRule) != 1 {
		t.Fatalf("per rule length = %d", len(rep.PerRule))
	}
	entry := rep.PerRule[0]
	if entry.MatchedEvents != 4 || entry.AllowlistSuppressedCount != 1 || entry.RiskAcceptanceSuppressedCount != 2 ||
		entry.ManualSuppressedCount != 1 || entry.TotalSuppressedCount != 3 || entry.SuppressionUnknownCount != 0 ||
		entry.EffectiveAlertCount != 1 || entry.Stale {
		t.Fatalf("per rule entry wrong: %+v", entry)
	}
	healthTestNear(t, "per rule total ratio", entry.SuppressionRatio, 0.75)
	if rep.ZeroHitStaleRules == nil || len(rep.ZeroHitStaleRules) != 0 {
		t.Fatalf("zero hit stale rules must be non-nil empty: %#v", rep.ZeroHitStaleRules)
	}
	if rep.ObservedSignalKinds == nil || rep.UncoveredObservedSignals == nil ||
		rep.UnobservedSignalKinds == nil || rep.UnauthorizedSignalKinds == nil || rep.UncoveredSignalKinds == nil {
		t.Fatalf("signal slices must be non-nil: %+v", rep)
	}
}

func TestEvaluateHealthRiskAcceptanceMatchingSemantics(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	engine := mustCompile(t, Rule{
		ID: "log-root", Title: "root actor", Severity: models.SeverityHigh, Source: SourceLogs,
		Condition: Condition{Field: "actor", Op: OpEq, Value: "root"},
	})
	run := func(t *testing.T, finding models.Finding, fields map[string]string, accs []models.RiskAcceptance, covs []models.RiskAcceptanceCoverage) HealthReport {
		t.Helper()
		if _, ok := fields["finding_id"]; !ok && finding.ID != "" {
			fields["finding_id"] = finding.ID
		}
		if _, ok := fields["fingerprint"]; !ok && finding.Fingerprint != "" {
			fields["fingerprint"] = finding.Fingerprint
		}
		line := healthTestJSONL(t, models.SecurityLogEvent{
			ID: "e1", HostID: "h1", Source: "auth", Actor: "root", Timestamp: now, Fields: fields,
		})
		rep, err := EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(line), HealthOptions{
			Backtest:                BacktestOptions{},
			Now:                     now,
			WorkspaceFindings:       []models.Finding{finding},
			RiskAcceptances:         accs,
			RiskAcceptanceCoverages: covs,
		})
		if err != nil {
			t.Fatalf("EvaluateHealthJSONL: %v", err)
		}
		return rep
	}

	baseFinding := healthTestFinding("f1", "h1", "fp1")
	t.Run("fingerprint target rejects finding id", func(t *testing.T) {
		acc := healthTestAcceptance("a1", models.RiskAcceptanceTargetFingerprint, "f1", now)
		cov := models.RiskAcceptanceCoverage{AcceptanceID: "a1", Fingerprint: "fp1"}
		rep := run(t, baseFinding, map[string]string{}, []models.RiskAcceptance{acc}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 0 || rep.TotalSuppressedCount != 0 || rep.SuppressionUnknownCount != 0 || rep.EffectiveAlertCount != 1 {
			t.Fatalf("finding id must not match fingerprint target: %+v", rep)
		}
	})
	t.Run("fingerprint target matches trimmed fingerprint", func(t *testing.T) {
		acc := healthTestAcceptance("a1", models.RiskAcceptanceTargetFingerprint, "  fp1  ", now)
		cov := models.RiskAcceptanceCoverage{AcceptanceID: "a1", Fingerprint: "fp1"}
		rep := run(t, baseFinding, map[string]string{}, []models.RiskAcceptance{acc}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 1 || rep.TotalSuppressedCount != 1 || rep.EffectiveAlertCount != 0 {
			t.Fatalf("trimmed fingerprint target should match: %+v", rep)
		}
	})
	t.Run("finding target matches finding id", func(t *testing.T) {
		acc := healthTestAcceptance("a1", models.RiskAcceptanceTargetFinding, "f1", now)
		cov := models.RiskAcceptanceCoverage{AcceptanceID: "a1", Fingerprint: "fp1"}
		rep := run(t, baseFinding, map[string]string{}, []models.RiskAcceptance{acc}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 1 || rep.EffectiveAlertCount != 0 {
			t.Fatalf("finding target should match finding id: %+v", rep)
		}
	})
	t.Run("empty trimmed target with coverage pins", func(t *testing.T) {
		finding := models.Finding{
			ID: "f-pin", HostID: "h1", Fingerprint: "fp-pin",
			Evidence: map[string]any{
				"package_name": "openssl", "package_version": "3.0.1",
				"ecosystem": "deb", "product_id": "pkg:deb/openssl@3.0.1",
			},
		}
		acc := healthTestAcceptance("a1", models.RiskAcceptanceTargetFingerprint, "   ", now)
		cov := models.RiskAcceptanceCoverage{
			AcceptanceID: "a1", HostID: "h1", Fingerprint: "fp-pin",
			PackageName: "openssl", PackageVersion: "3.0.1", Ecosystem: "DEB",
			ProductID: "pkg:DEB/openssl@3.0.1",
		}
		rep := run(t, finding, map[string]string{}, []models.RiskAcceptance{acc}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 1 || rep.EffectiveAlertCount != 0 {
			t.Fatalf("empty target with matching pins should suppress: %+v", rep)
		}
		cov.PackageVersion = "3.0.2"
		rep = run(t, finding, map[string]string{}, []models.RiskAcceptance{acc}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 0 || rep.EffectiveAlertCount != 1 {
			t.Fatalf("mismatched pins must not suppress: %+v", rep)
		}
	})
	t.Run("expired and revoked acceptances ignored", func(t *testing.T) {
		cov := models.RiskAcceptanceCoverage{AcceptanceID: "a1", Fingerprint: "fp1"}
		expired := healthTestAcceptance("a1", models.RiskAcceptanceTargetFingerprint, "fp1", now)
		expired.ExpiresAt = now
		rep := run(t, baseFinding, map[string]string{}, []models.RiskAcceptance{expired}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 0 || rep.TotalSuppressedCount != 0 {
			t.Fatalf("expired acceptance must be ignored: %+v", rep)
		}
		revokedAt := now.Add(-time.Minute)
		revoked := healthTestAcceptance("a1", models.RiskAcceptanceTargetFingerprint, "fp1", now)
		revoked.RevokedAt = &revokedAt
		rep = run(t, baseFinding, map[string]string{}, []models.RiskAcceptance{revoked}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 0 || rep.TotalSuppressedCount != 0 {
			t.Fatalf("revoked acceptance must be ignored: %+v", rep)
		}
		inactive := healthTestAcceptance("a1", models.RiskAcceptanceTargetFingerprint, "fp1", now)
		inactive.Status = models.RiskAcceptanceStatusExpired
		rep = run(t, baseFinding, map[string]string{}, []models.RiskAcceptance{inactive}, []models.RiskAcceptanceCoverage{cov})
		if rep.RiskAcceptanceSuppressedCount != 0 || rep.TotalSuppressedCount != 0 {
			t.Fatalf("non-active acceptance must be ignored: %+v", rep)
		}
	})
	t.Run("cve acceptance requires complete coverage", func(t *testing.T) {
		finding := healthTestFinding("f-cve", "h1", "fp-cve", "CVE-2026-0001", "CVE-2026-0002")
		acc1 := healthTestAcceptance("c1", models.RiskAcceptanceTargetCVE, "CVE-2026-0001", now)
		cov1 := models.RiskAcceptanceCoverage{AcceptanceID: "c1", CVEID: "CVE-2026-0001"}
		rep := run(t, finding, map[string]string{}, []models.RiskAcceptance{acc1}, []models.RiskAcceptanceCoverage{cov1})
		if rep.RiskAcceptanceSuppressedCount != 0 || rep.EffectiveAlertCount != 1 {
			t.Fatalf("partial multi-cve coverage must not suppress: %+v", rep)
		}
		acc2 := healthTestAcceptance("c2", models.RiskAcceptanceTargetCVE, "CVE-2026-0002", now)
		cov2 := models.RiskAcceptanceCoverage{AcceptanceID: "c2", CVEID: "CVE-2026-0002"}
		rep = run(t, finding, map[string]string{}, []models.RiskAcceptance{acc1, acc2}, []models.RiskAcceptanceCoverage{cov1, cov2})
		if rep.RiskAcceptanceSuppressedCount != 1 || rep.TotalSuppressedCount != 1 || rep.EffectiveAlertCount != 0 {
			t.Fatalf("complete multi-cve coverage must suppress: %+v", rep)
		}
		rep = run(t, finding, map[string]string{}, []models.RiskAcceptance{acc1}, []models.RiskAcceptanceCoverage{cov1})
		if rep.SuppressionUnknownCount != 0 {
			t.Fatalf("resolved finding must not count unknown: %+v", rep)
		}
	})
}

func TestEvaluateHealthSuppressionUnknownCount(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	logEngine := mustCompile(t, Rule{
		ID: "log-root", Title: "root actor", Severity: models.SeverityHigh, Source: SourceLogs,
		Condition: Condition{Field: "actor", Op: OpEq, Value: "root"},
	})
	line := healthTestJSONL(t, models.SecurityLogEvent{
		ID: "e1", HostID: "h1", Source: "auth", Actor: "root", Timestamp: now,
	})
	acc := healthTestAcceptance("a1", models.RiskAcceptanceTargetFingerprint, "fp1", now)
	rep, err := EvaluateHealthJSONL(context.Background(), logEngine, strings.NewReader(line), HealthOptions{
		Backtest:                BacktestOptions{},
		Now:                     now,
		RiskAcceptances:         []models.RiskAcceptance{acc},
		RiskAcceptanceCoverages: []models.RiskAcceptanceCoverage{{AcceptanceID: "a1", Fingerprint: "fp1"}},
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL: %v", err)
	}
	if rep.MatchedEvents != 1 || rep.SuppressionUnknownCount != 1 || rep.RiskAcceptanceSuppressedCount != 0 ||
		rep.TotalSuppressedCount != 0 || rep.EffectiveAlertCount != 1 || rep.SuppressionRatio != 0 {
		t.Fatalf("unresolved finding with active acceptance must be unknown: %+v", rep)
	}

	rep, err = EvaluateHealthJSONL(context.Background(), logEngine, strings.NewReader(line), HealthOptions{
		Backtest:           BacktestOptions{},
		Now:                now,
		ManualSuppressions: []models.Suppression{{ID: "s1", HostID: "h1", Fingerprint: "fp1"}},
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL manual unknown: %v", err)
	}
	if rep.SuppressionUnknownCount != 1 || rep.ManualSuppressedCount != 0 || rep.EffectiveAlertCount != 1 {
		t.Fatalf("missing fingerprint with active manual suppression must be unknown: %+v", rep)
	}

	rtEngine := mustCompile(t, Rule{
		ID: "rt-exec", Title: "Runtime exec", Severity: models.SeverityHigh, Source: SourceRuntime,
		Condition: Condition{Field: "comm", Op: OpEq, Value: "bash"},
	})
	rtLine := healthTestJSONL(t, models.SecurityLogEvent{
		ID: "e-rt", HostID: "h1", Source: "ebpf", Category: "exec", Process: "bash", Timestamp: now,
		Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"},
	})
	rep, err = EvaluateHealthJSONL(context.Background(), rtEngine, strings.NewReader(rtLine), HealthOptions{
		Backtest:            BacktestOptions{AllowRuntimeEvents: true},
		Now:                 now,
		RuntimeAllowlist:    []string{"bash"},
		RiskAcceptances:     []models.RiskAcceptance{acc},
		ExpectedSignalKinds: []string{"host:exec"},
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL allowlist unknown: %v", err)
	}
	if rep.AllowlistSuppressedCount != 1 || rep.TotalSuppressedCount != 1 || rep.SuppressionUnknownCount != 0 || rep.EffectiveAlertCount != 0 {
		t.Fatalf("allowlist suppressed match must not count unknown: %+v", rep)
	}
}

func TestEvaluateHealthSignalTaxonomyAndStaleRules(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	disabled := false
	engine := mustCompile(t,
		Rule{ID: "a-stale", Title: "stale", Severity: models.SeverityLow, Source: SourceLogs,
			Condition: Condition{Field: "actor", Op: OpEq, Value: "nobody"}},
		Rule{ID: "b-runtime", Title: "runtime", Severity: models.SeverityHigh, Source: SourceRuntime,
			Condition: Condition{Field: "kind", Op: OpNe, Value: "none"}},
		Rule{ID: "c-log", Title: "auth root", Severity: models.SeverityMedium, Source: SourceLogs,
			Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}},
		Rule{ID: "d-disabled", Title: "disabled", Severity: models.SeverityLow, Source: SourceLogs, Enabled: &disabled,
			Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}},
	)
	lines := healthTestJSONL(t,
		models.RuntimeEvent{ID: "r1", Kind: models.RuntimeKindNetConnect, Comm: "curl", HostID: "h1", Timestamp: now},
		models.RuntimeEvent{ID: "r2", Kind: models.RuntimeKindPrivEsc, Comm: "sudo", HostID: "h1", Timestamp: now},
		models.RuntimeEvent{ID: "r3", Kind: models.RuntimeKindNetBind, Comm: "nc", HostID: "h1", Timestamp: now},
		models.SecurityLogEvent{ID: "l1", Source: "auth", Actor: "root", HostID: "h1", Timestamp: now},
		models.SecurityLogEvent{ID: "l2", Source: "dns", HostID: "h1", Timestamp: now},
	)
	rep, err := EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(lines), HealthOptions{
		Backtest:            BacktestOptions{AllowRuntimeEvents: true},
		Now:                 now,
		ExpectedSignalKinds: []string{"host:net_connect", "log:auth", "log:suricata", "k8s:audit"},
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL signals: %v", err)
	}
	wantObserved := []string{"host:net_bind", "host:net_connect", "host:priv_esc", "log:auth", "log:dns"}
	if !reflect.DeepEqual(rep.ObservedSignalKinds, wantObserved) {
		t.Fatalf("observed = %#v, want %#v", rep.ObservedSignalKinds, wantObserved)
	}
	wantUncoveredObserved := []string{"log:dns"}
	if !reflect.DeepEqual(rep.UncoveredObservedSignals, wantUncoveredObserved) {
		t.Fatalf("uncovered observed = %#v, want %#v", rep.UncoveredObservedSignals, wantUncoveredObserved)
	}
	wantUnobserved := []string{"k8s:audit", "log:suricata"}
	if !reflect.DeepEqual(rep.UnobservedSignalKinds, wantUnobserved) {
		t.Fatalf("unobserved = %#v, want %#v", rep.UnobservedSignalKinds, wantUnobserved)
	}
	wantUncovered := []string{"k8s:audit", "log:dns", "log:suricata"}
	if !reflect.DeepEqual(rep.UncoveredSignalKinds, wantUncovered) {
		t.Fatalf("uncovered = %#v, want %#v", rep.UncoveredSignalKinds, wantUncovered)
	}
	if rep.UnauthorizedSignalKinds == nil || len(rep.UnauthorizedSignalKinds) != 0 {
		t.Fatalf("authorized report unauthorized = %#v", rep.UnauthorizedSignalKinds)
	}
	if !reflect.DeepEqual(rep.ZeroHitStaleRules, []string{"a-stale"}) {
		t.Fatalf("zero hit stale rules = %#v", rep.ZeroHitStaleRules)
	}
	if len(rep.PerRule) != 3 {
		t.Fatalf("enabled rule entries = %d, want 3: %+v", len(rep.PerRule), rep.PerRule)
	}
	var staleEntry RuleHealthEntry
	for _, entry := range rep.PerRule {
		if entry.RuleID == "a-stale" {
			staleEntry = entry
		}
		if entry.RuleID == "d-disabled" {
			t.Fatalf("disabled rule must not be reported: %+v", entry)
		}
	}
	if !staleEntry.Stale || staleEntry.MatchedEvents != 0 || staleEntry.SuppressionRatio != 0 {
		t.Fatalf("stale entry wrong: %+v", staleEntry)
	}

	linesNoRuntime := healthTestJSONL(t,
		models.RuntimeEvent{ID: "r1", Kind: models.RuntimeKindNetConnect, Comm: "curl", HostID: "h1", Timestamp: now},
		models.SecurityLogEvent{ID: "l1", Source: "auth", Actor: "root", HostID: "h1", Timestamp: now},
	)
	rep, err = EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(linesNoRuntime), HealthOptions{
		Backtest: BacktestOptions{AllowRuntimeEvents: false},
		Now:      now,
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL unauthorized: %v", err)
	}
	wantUnauthorized := []string{"host:exec", "host:file_open", "host:net_bind", "host:net_connect", "host:priv_esc"}
	if !reflect.DeepEqual(rep.UnauthorizedSignalKinds, wantUnauthorized) {
		t.Fatalf("unauthorized = %#v, want %#v", rep.UnauthorizedSignalKinds, wantUnauthorized)
	}
	if !reflect.DeepEqual(rep.ObservedSignalKinds, []string{"log:auth"}) {
		t.Fatalf("observed no runtime = %#v", rep.ObservedSignalKinds)
	}
	if rep.UncoveredObservedSignals == nil || len(rep.UncoveredObservedSignals) != 0 {
		t.Fatalf("uncovered observed no runtime = %#v", rep.UncoveredObservedSignals)
	}
	wantUncoveredNoRuntime := []string{"k8s:audit", "k8s:posture", "log:dns", "log:suricata", "oci:image"}
	if !reflect.DeepEqual(rep.UncoveredSignalKinds, wantUncoveredNoRuntime) {
		t.Fatalf("uncovered no runtime = %#v, want %#v", rep.UncoveredSignalKinds, wantUncoveredNoRuntime)
	}
	if !reflect.DeepEqual(rep.UnobservedSignalKinds, wantUncoveredNoRuntime) {
		t.Fatalf("unobserved no runtime = %#v, want %#v", rep.UnobservedSignalKinds, wantUncoveredNoRuntime)
	}
	for _, kind := range rep.UncoveredSignalKinds {
		if strings.HasPrefix(kind, "host:") {
			t.Fatalf("unauthorized kind %q leaked into uncovered_signal_kinds", kind)
		}
	}
}

func TestEvaluateHealthUIDPresenceParity(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	engine := mustCompile(t, Rule{
		ID: "rt-root", Title: "root uid", Severity: models.SeverityHigh, Source: SourceRuntime,
		Condition: Condition{Field: "uid", Op: OpEq, Value: 0},
	})
	noUID := `{"id":"r1","kind":"exec","comm":"bash","host_id":"h1","timestamp":"2026-12-28T12:00:00Z"}`
	withUID := `{"id":"r2","kind":"exec","comm":"bash","uid":0,"host_id":"h1","timestamp":"2026-12-28T12:00:00Z"}`
	rep, err := EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(noUID+"\n"+withUID+"\n"), HealthOptions{
		Backtest: BacktestOptions{AllowRuntimeEvents: true},
		Now:      now,
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL uid: %v", err)
	}
	if rep.EventsScanned != 2 || rep.MatchedEvents != 1 || rep.EffectiveAlertCount != 1 {
		t.Fatalf("jsonl uid presence mismatch: %+v", rep)
	}

	ls := &scriptedLogStore{fallback: models.LogQueryResult{Events: []models.SecurityLogEvent{
		{ID: "l1", HostID: "h1", Source: "ebpf", Category: "exec", Process: "bash", Timestamp: now,
			Fields: map[string]string{"kind": "exec", "comm": "bash"}},
		{ID: "l2", HostID: "h1", Source: "ebpf", Category: "exec", Process: "bash", Timestamp: now,
			Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"}},
	}}}
	rep, err = EvaluateHealthLogStore(context.Background(), engine, ls, "ws", HealthOptions{
		Backtest: BacktestOptions{AllowRuntimeEvents: true},
		Now:      now,
	})
	if err != nil {
		t.Fatalf("EvaluateHealthLogStore uid: %v", err)
	}
	if rep.EventsScanned != 2 || rep.MatchedEvents != 1 || rep.EffectiveAlertCount != 1 {
		t.Fatalf("log store uid presence mismatch: %+v", rep)
	}
}

func TestEvaluateHealthSignalCoverageTracksRuleMatches(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	engine := mustCompile(t, Rule{
		ID: "custom-match", Title: "custom matched", Severity: models.SeverityMedium, Source: SourceLogs,
		Condition: Condition{Field: "fields.custom_flag", Op: OpEq, Value: "yes"},
	})
	lines := healthTestJSONL(t,
		models.SecurityLogEvent{ID: "dns-unmatched", HostID: "h1", Source: "dns", Timestamp: now},
		models.SecurityLogEvent{ID: "custom-matched", HostID: "h1", Source: "custom_app", Timestamp: now,
			Fields: map[string]string{"custom_flag": "yes"}},
		models.SecurityLogEvent{ID: "custom-unmatched", HostID: "h1", Source: "custom_quiet", Timestamp: now},
	)
	rep, err := EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(lines), HealthOptions{
		Backtest:            BacktestOptions{},
		Now:                 now,
		ExpectedSignalKinds: []string{"log:dns"},
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL: %v", err)
	}
	if rep.MatchedEvents != 1 || rep.EffectiveAlertCount != 1 {
		t.Fatalf("matched events = %d effective = %d", rep.MatchedEvents, rep.EffectiveAlertCount)
	}
	wantObserved := []string{"log:custom_app", "log:custom_quiet", "log:dns"}
	if !reflect.DeepEqual(rep.ObservedSignalKinds, wantObserved) {
		t.Fatalf("observed = %#v, want %#v", rep.ObservedSignalKinds, wantObserved)
	}
	wantUncoveredObserved := []string{"log:custom_quiet", "log:dns"}
	if !reflect.DeepEqual(rep.UncoveredObservedSignals, wantUncoveredObserved) {
		t.Fatalf("uncovered observed = %#v, want %#v", rep.UncoveredObservedSignals, wantUncoveredObserved)
	}
	if rep.UnobservedSignalKinds == nil || len(rep.UnobservedSignalKinds) != 0 {
		t.Fatalf("unobserved = %#v, want empty", rep.UnobservedSignalKinds)
	}
	if !reflect.DeepEqual(rep.UncoveredSignalKinds, wantUncoveredObserved) {
		t.Fatalf("uncovered = %#v, want %#v", rep.UncoveredSignalKinds, wantUncoveredObserved)
	}
	if !healthTestContains(rep.UncoveredObservedSignals, "log:dns") || !healthTestContains(rep.UncoveredSignalKinds, "log:dns") {
		t.Fatalf("expected log:dns without matches must be uncovered: %+v", rep)
	}
	if !healthTestContains(rep.ObservedSignalKinds, "log:custom_app") ||
		healthTestContains(rep.UncoveredObservedSignals, "log:custom_app") ||
		healthTestContains(rep.UncoveredSignalKinds, "log:custom_app") {
		t.Fatalf("matched log:custom_app must be observed and covered: %+v", rep)
	}
	if !healthTestContains(rep.UncoveredObservedSignals, "log:custom_quiet") ||
		!healthTestContains(rep.UncoveredSignalKinds, "log:custom_quiet") {
		t.Fatalf("unmatched log:custom_quiet must be uncovered: %+v", rep)
	}
}

func TestEvaluateHealthDNSRuleParity(t *testing.T) {
	rules, err := ParseRulesYAML([]byte(dnsHelianRuleYAML))
	if err != nil {
		t.Fatalf("ParseRulesYAML: %v", err)
	}
	engine, err := CompileRules(rules)
	if err != nil {
		t.Fatalf("CompileRules: %v", err)
	}
	now := time.Date(2025, 12, 2, 14, 22, 31, 0, time.UTC)
	mkDNS := func(id, qname, looksBase32, maxLabel, consonant string) models.SecurityLogEvent {
		return models.SecurityLogEvent{
			ID: id, HostID: "h1", Source: "dns", Hostname: "gw", Timestamp: now, Message: qname,
			Fields: map[string]string{
				"dns_qname":               qname,
				"dns_looks_base32_or_hex": looksBase32,
				"dns_max_label_len":       maxLabel,
				"dns_consonant_ratio_pct": consonant,
			},
		}
	}
	lines := healthTestJSONL(t,
		mkDNS("d1", "cfg.turbo-gateway.com", "false", "13", "57"),
		mkDNS("d2", "nonexistent.r2.dev", "false", "11", "50"),
		mkDNS("d3", "benign.example.com", "false", "7", "56"),
		mkDNS("d4", "zxcvbnmasdfghjkl.example.com", "false", "16", "75"),
		mkDNS("d5", "abc.example.com", "false", "7", "53"),
	)
	backtest, err := BacktestJSONL(context.Background(), engine, strings.NewReader(lines), BacktestOptions{})
	if err != nil {
		t.Fatalf("BacktestJSONL: %v", err)
	}
	if backtest.EventsScanned != 5 || backtest.TotalMatches != 3 {
		t.Fatalf("backtest dns rule mismatch: %+v", backtest)
	}
	if !hasRuleSummary(backtest.PerRule, "dns-helian-pattern", 3) {
		t.Fatalf("backtest per rule mismatch: %+v", backtest.PerRule)
	}
	health, err := EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(lines), HealthOptions{
		Backtest: BacktestOptions{},
		Now:      now,
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL: %v", err)
	}
	if health.EventsScanned != 5 || health.MatchedEvents != 3 || health.EffectiveAlertCount != 3 {
		t.Fatalf("health dns rule mismatch: %+v", health)
	}
	if len(health.PerRule) != 1 || health.PerRule[0].RuleID != "dns-helian-pattern" ||
		health.PerRule[0].MatchedEvents != 3 || health.PerRule[0].Stale {
		t.Fatalf("health per rule mismatch: %+v", health.PerRule)
	}
	if !reflect.DeepEqual(health.ObservedSignalKinds, []string{"log:dns"}) {
		t.Fatalf("dns observed signal kind = %#v", health.ObservedSignalKinds)
	}
	if health.UncoveredObservedSignals == nil || len(health.UncoveredObservedSignals) != 0 {
		t.Fatalf("dns uncovered observed = %#v, want empty", health.UncoveredObservedSignals)
	}
}

func TestDNSIngestToDetectionIntegration(t *testing.T) {
	rules, err := ParseRulesYAML([]byte(dnsHelianRuleYAML))
	if err != nil {
		t.Fatalf("ParseRulesYAML: %v", err)
	}
	engine, err := CompileRules(rules)
	if err != nil {
		t.Fatalf("CompileRules: %v", err)
	}
	now := time.Date(2025, 12, 2, 14, 22, 31, 0, time.UTC)
	adguardInput := strings.Join([]string{
		`{"T":"2025-12-02T14:22:31.123456Z","QH":"cfg.turbo-gateway.com","QT":"A","QC":"IN","CP":"","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":14250000,"Result":{}}`,
		`{"T":"2025-12-02T14:22:32.000000Z","QH":"pub-a9f8c7d6e5b4a3c2.r2.dev","QT":"A","QC":"IN","CP":"doh","IP":"10.0.1.16","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":5100000,"Cached":true,"Result":{"IsFiltered":true,"Reason":3},"CID":"cid-1"}`,
		`{"T":"2025-12-02T14:22:33.000000Z","QH":"deadbeefcafe1234.example.com","QT":"AAAA","QC":"IN","CP":"udp","IP":"10.0.1.17","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":3000000,"Result":{}}`,
		`{"T":"2025-12-02T14:22:34.000000Z","QH":"xqzvtbknmwrphglfdq.com","QT":"A","QC":"IN","CP":"udp","IP":"10.0.1.18","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":3000000,"Result":{}}`,
		`{"T":"2025-12-02T14:22:35.000000Z","QH":"api.github.com","QT":"AAAA","QC":"IN","CP":"udp","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":3000000,"Result":{},"Status":"NOERROR"}`,
		`{"T":"2025-12-02T14:22:36.000000Z","QH":"benign.example.com","QT":"A","QC":"IN","CP":"udp","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":3000000,"Result":{}}`,
	}, "\n") + "\n"
	corednsInput := strings.Join([]string{
		`[INFO] {"remote":"10.0.1.15","proto":"udp","name":"cfg.turbo-gateway.com.","type":"A","class":"IN","rcode":"NOERROR","size":62,"duration":"0.001234s"}`,
		`[WARNING] {"remote":"10.0.1.18","proto":"udp","name":"api.github.com.","type":"A","class":"IN","rcode":"NOERROR","size":55,"duration":"0.000500s"}`,
		`[ERROR] {"remote":"10.0.1.19","proto":"udp","name":"api.github.com.","type":"A","class":"IN","rcode":"SERVFAIL","size":55,"duration":"0.000500s"}`,
		`{"time":"2025-12-02T14:22:31.123456Z","remote":"10.0.1.15:52144","proto":"udp","name":"api.github.com.","type":"A","class":"IN","rcode":"NOERROR","size":55,"duration":"0.000500s"}`,
		`{"ts":"2025-12-02T14:22:31Z","client_ip":"10.0.1.16:5353","qname":"pub-a9f8c7d6e5b4a3c2.r2.dev","qtype":"A","class":"IN","rcode":"NXDOMAIN","proto":"tcp"}`,
		`{"__REALTIME_TIMESTAMP":"1764685351123456","_HOSTNAME":"dns-node","SYSLOG_IDENTIFIER":"coredns","MESSAGE":"[INFO] {\"remote\":\"10.0.1.17:40000\",\"proto\":\"udp\",\"name\":\"api.github.com.\",\"type\":\"A\",\"class\":\"IN\",\"rcode\":\"NOERROR\",\"size\":55,\"duration\":\"0.0001s\"}"}`,
		`[INFO] {"remote":"10.0.1.17","proto":"udp","name":"deadbeefcafe1234.example.com.","type":"AAAA","class":"IN","rcode":"NOERROR","size":62,"duration":"0.001200s"}`,
		`[INFO] {"remote":"10.0.1.18","proto":"udp","name":"xqzvtbknmwrphglfdq.com.","type":"A","class":"IN","rcode":"NOERROR","size":62,"duration":"0.001300s"}`,
		`[INFO] {"remote":"10.0.1.19","proto":"udp","name":"benign.example.com.","type":"A","class":"IN","rcode":"NOERROR","size":62,"duration":"0.001400s"}`,
	}, "\n") + "\n"
	systemdInput := strings.Join([]string{
		`{"__REALTIME_TIMESTAMP":"1764685351123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","_SYSTEMD_UNIT":"systemd-resolved.service","MESSAGE":"Regular transaction 16320 for <cfg.turbo-gateway.com IN A> on scope dns on enp3s0/* now complete with <success> from network (unsigned; non-confidential)."}`,
		`{"__REALTIME_TIMESTAMP":"1764685352123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Regular transaction 16321 for <nonexistent.r2.dev IN A> on scope dns on enp3s0/* now complete with <rcode-failure> from network (unsigned; non-confidential)."}`,
		`{"__REALTIME_TIMESTAMP":"1764685353123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Looking up RR for pub-a9f8c7d6e5b4a3c2.r2.dev IN A."}`,
		`{"__REALTIME_TIMESTAMP":"1764685354123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Flushed 12 resolver caches."}`,
		`{"__REALTIME_TIMESTAMP":"1764685355123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Regular transaction 16322 for <deadbeefcafe1234.example.com IN AAAA> on scope dns on enp3s0/* now complete with <success> from network (unsigned; non-confidential)."}`,
		`{"__REALTIME_TIMESTAMP":"1764685356123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Looking up RR for xqzvtbknmwrphglfdq.com IN A."}`,
		`{"__REALTIME_TIMESTAMP":"1764685357123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Regular transaction 16323 for <api.github.com IN A> on scope dns on enp3s0/* now complete with <success> from network (unsigned; non-confidential)."}`,
		`{"__REALTIME_TIMESTAMP":"1764685358123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Regular transaction 16324 for <benign.example.com IN A> on scope dns on enp3s0/* now complete with <success> from network (unsigned; non-confidential)."}`,
	}, "\n") + "\n"
	suricataInput := strings.Join([]string{
		`{"timestamp":"2025-12-02T14:22:31.123456+0000","flow_id":1923374056181492,"in_iface":"enp3s0","vlan":[100],"event_type":"alert","src_ip":"10.0.1.15","src_port":52144,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","alert":{"action":"allowed","gid":1,"signature_id":2031234,"rev":3,"signature":"ET MALWARE Helian C2 Activity","category":"A Network Trojan was detected","severity":1}}`,
		`{"timestamp":"2025-12-02T14:22:32.123456-0700","flow_id":1923374056181493,"event_type":"dns","src_ip":"10.0.1.15","src_port":52145,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"type":"query","id":42123,"rrname":"cfg.turbo-gateway.com","rrtype":"A","tx_id":0}}`,
		`{"timestamp":"2025-12-02T14:22:33.500000+0000","flow_id":1923374056181494,"event_type":"tls","src_ip":"10.0.1.15","src_port":52146,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","tls":{"subject":"CN=cfg.turbo-gateway.com","issuerdn":"CN=Example CA","serial":"01A2","fingerprint":"aa:bb","sni":"cfg.turbo-gateway.com","version":"TLS 1.3","ja3":{"hash":"abc123","string":"771,4865-4866"},"ja3s":{"hash":"def456","string":"771,4865"},"notbefore":"2025-11-01T00:00:00Z","notafter":"2026-02-01T00:00:00Z","session_resumed":false}}`,
		`{"timestamp":"2025-12-02T14:22:34.000000+0000","flow_id":1923374056181495,"event_type":"http","src_ip":"10.0.1.15","src_port":52147,"dest_ip":"203.0.113.20","dest_port":80,"proto":"TCP","app_proto":"http","host":"sensor-01","http":{"hostname":"example.com","url":"/api/v1/beacon?id=7","http_user_agent":"Mozilla/5.0","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":128}}`,
		`{"timestamp":"2025-12-02T14:22:35.000000+0000","flow_id":1923374056181496,"event_type":"flow","src_ip":"10.0.1.15","src_port":52148,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","flow":{"pkts_toserver":12,"pkts_toclient":9,"bytes_toserver":1840,"bytes_toclient":1296,"start":"2025-12-02T14:22:30.000000+0000","end":"2025-12-02T14:22:35.000000+0000","age":5,"state":"closed","reason":"timeout","alerted":false}}`,
		`{"timestamp":"2025-12-02T14:22:36.123456+0000","flow_id":1923374056181497,"event_type":"dns","src_ip":"10.0.1.15","src_port":52149,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"type":"query","id":42124,"rrname":"pub-a9f8c7d6e5b4a3c2.r2.dev","rrtype":"A","tx_id":1}}`,
		`{"timestamp":"2025-12-02T14:22:37.123456+0000","flow_id":1923374056181498,"event_type":"dns","src_ip":"10.0.1.15","src_port":52150,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"type":"query","id":42125,"rrname":"deadbeefcafe1234.example.com","rrtype":"AAAA","tx_id":2}}`,
		`{"timestamp":"2025-12-02T14:22:38.123456+0000","flow_id":1923374056181499,"event_type":"dns","src_ip":"10.0.1.15","src_port":52151,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"type":"query","id":42126,"rrname":"xqzvtbknmwrphglfdq.com","rrtype":"A","tx_id":3}}`,
		`{"timestamp":"2025-12-02T14:22:39.123456+0000","flow_id":1923374056181500,"event_type":"dns","src_ip":"10.0.1.15","src_port":52152,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"type":"query","id":42127,"rrname":"api.github.com","rrtype":"A","tx_id":4}}`,
		`{"timestamp":"2025-12-02T14:22:40.123456+0000","flow_id":1923374056181501,"event_type":"dns","src_ip":"10.0.1.15","src_port":52153,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"type":"query","id":42128,"rrname":"benign.example.com","rrtype":"A","tx_id":5}}`,
	}, "\n") + "\n"

	parseOpts := ingest.ParseOptions{
		Now:           now,
		WorkspaceID:   models.DefaultWorkspaceID,
		DefaultHostID: "host_integration",
		DefaultHost:   "dns-gw",
		MaxEvents:     1000,
	}
	fixtures := []struct {
		name   string
		format ingest.Format
		input  string
		events int
		hits   int
	}{
		{"adguard", ingest.FormatDNS, adguardInput, 6, 4},
		{"coredns", ingest.FormatDNS, corednsInput, 9, 4},
		{"systemd-resolved", ingest.FormatDNS, systemdInput, 7, 5},
		{"suricata", ingest.FormatSuricata, suricataInput, 10, 4},
	}
	var allEvents []models.SecurityLogEvent
	totalEvents := 0
	totalMatches := 0
	for _, fx := range fixtures {
		res, err := ingest.Parse(fx.format, strings.NewReader(fx.input), parseOpts)
		if err != nil {
			t.Fatalf("%s parse: %v", fx.name, err)
		}
		if res.ParseErrors != 0 || len(res.Events) != fx.events {
			t.Fatalf("%s parsed events = %d parse errors = %d, want events = %d", fx.name, len(res.Events), res.ParseErrors, fx.events)
		}
		lines := healthTestEventsJSONL(t, res.Events)
		backtest, err := BacktestJSONL(context.Background(), engine, strings.NewReader(lines), BacktestOptions{})
		if err != nil {
			t.Fatalf("%s BacktestJSONL: %v", fx.name, err)
		}
		if backtest.EventsScanned != fx.events || backtest.TotalMatches != fx.hits {
			t.Fatalf("%s backtest events/matches = %d/%d, want %d/%d", fx.name, backtest.EventsScanned, backtest.TotalMatches, fx.events, fx.hits)
		}
		allEvents = append(allEvents, res.Events...)
		totalEvents += fx.events
		totalMatches += fx.hits
	}
	combined := healthTestEventsJSONL(t, allEvents)
	backtest, err := BacktestJSONL(context.Background(), engine, strings.NewReader(combined), BacktestOptions{})
	if err != nil {
		t.Fatalf("combined BacktestJSONL: %v", err)
	}
	if backtest.EventsScanned != totalEvents || backtest.TotalMatches != totalMatches {
		t.Fatalf("combined backtest events/matches = %d/%d, want %d/%d", backtest.EventsScanned, backtest.TotalMatches, totalEvents, totalMatches)
	}
	if !hasRuleSummary(backtest.PerRule, "dns-helian-pattern", totalMatches) {
		t.Fatalf("combined backtest per rule mismatch: %+v", backtest.PerRule)
	}
	health, err := EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(combined), HealthOptions{
		Backtest:            BacktestOptions{},
		Now:                 now,
		ExpectedSignalKinds: []string{"log:dns", "log:suricata"},
	})
	if err != nil {
		t.Fatalf("combined EvaluateHealthJSONL: %v", err)
	}
	if health.EventsScanned != totalEvents || health.MatchedEvents != totalMatches || health.EffectiveAlertCount != totalMatches {
		t.Fatalf("combined health events/matched/effective = %d/%d/%d, want %d/%d", health.EventsScanned, health.MatchedEvents, health.EffectiveAlertCount, totalEvents, totalMatches)
	}
	if len(health.PerRule) != 1 || health.PerRule[0].RuleID != "dns-helian-pattern" ||
		health.PerRule[0].MatchedEvents != totalMatches || health.PerRule[0].Stale {
		t.Fatalf("combined health per rule mismatch: %+v", health.PerRule)
	}
	if !reflect.DeepEqual(health.ObservedSignalKinds, []string{"log:dns", "log:suricata"}) {
		t.Fatalf("combined observed signal kinds = %#v", health.ObservedSignalKinds)
	}
	if len(health.UncoveredObservedSignals) != 0 || len(health.UnobservedSignalKinds) != 0 ||
		len(health.UncoveredSignalKinds) != 0 || len(health.UnauthorizedSignalKinds) != 0 {
		t.Fatalf("combined signal coverage mismatch: %+v", health)
	}
}

func TestEvaluateHealthSourceRuntimeDoesNotCoverHostExec(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	rulesYAML := `
rules:
  - id: log-runtime-msg
    title: Logs rule matching source runtime
    severity: medium
    source: logs
    condition:
      field: message
      op: contains
      value: fake-exec
`
	rules, err := ParseRulesYAML([]byte(rulesYAML))
	if err != nil {
		t.Fatalf("ParseRulesYAML: %v", err)
	}
	engine, err := CompileRules(rules)
	if err != nil {
		t.Fatalf("CompileRules: %v", err)
	}
	jsonl := `{"id":"e1","host_id":"h1","timestamp":"2026-03-01T11:55:00Z","source":"runtime","category":"exec","message":"fake-exec","fields":{"kind":"exec"}}` + "\n"
	report, err := EvaluateHealthJSONL(context.Background(), engine, strings.NewReader(jsonl), HealthOptions{
		Backtest:            BacktestOptions{AllowRuntimeEvents: false},
		Now:                 now,
		ExpectedSignalKinds: []string{"host:exec", "log:dns"},
	})
	if err != nil {
		t.Fatalf("EvaluateHealthJSONL: %v", err)
	}
	if report.MatchedEvents != 1 {
		t.Fatalf("matched_events = %d, want 1", report.MatchedEvents)
	}
	if !reflect.DeepEqual(report.ObservedSignalKinds, []string{"log:runtime"}) {
		t.Fatalf("observed_signal_kinds = %#v, want [log:runtime]", report.ObservedSignalKinds)
	}
	if !reflect.DeepEqual(report.UnauthorizedSignalKinds, []string{"host:exec"}) {
		t.Fatalf("unauthorized_signal_kinds = %#v, want [host:exec]", report.UnauthorizedSignalKinds)
	}
	if len(report.UncoveredObservedSignals) != 0 {
		t.Fatalf("uncovered_observed_signals = %#v, want empty", report.UncoveredObservedSignals)
	}
}
