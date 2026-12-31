package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestCompactFleetOverviewCutsPayloadAndHonorsDriftLimit(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	host, _ := seedHost(t, st)
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID

	findings := make([]models.Finding, 0, 7)
	for i := range 7 {
		findings = append(findings, models.Finding{
			ID:             "fnd_rich_" + string(rune('a'+i)),
			Fingerprint:    "fp-rich-" + string(rune('a'+i)),
			RuleID:         "exposure.rich",
			Category:       models.CategoryExposure,
			Severity:       models.SeverityCritical,
			Status:         models.FindingStatusOpen,
			Title:          "Rich finding " + string(rune('a'+i)),
			Description:    strings.Repeat("description ", 100),
			Evidence:       map[string]any{"payload": strings.Repeat("evidence ", 200)},
			Remediation:    strings.Repeat("remediation ", 60),
			RemediationCmd: "systemctl restart service",
			CVEIDs:         []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6", "CVE-7"},
			ToxicFactors:   []string{"public", "root", "privileged", "kev", "epss", "extra"},
			Port:           6379,
			Service:        "redis-server",
			FirstSeenAt:    now,
			LastSeenAt:     now,
		})
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, findings, now); err != nil {
		t.Fatalf("replace findings: %v", err)
	}
	drifts := make([]models.DriftEvent, 0, 12)
	for i := range 12 {
		drifts = append(drifts, models.DriftEvent{
			ID:             "drift_rich_" + string(rune('a'+i)),
			WorkspaceID:    ws,
			HostID:         host.ID,
			Hostname:       host.Hostname,
			PrevSnapshotID: "snap_prev",
			CurrSnapshotID: "snap_curr",
			Kind:           "package_changed",
			Severity:       models.SeverityHigh,
			Title:          "Rich drift",
			Detail:         strings.Repeat("drift detail ", 200),
			Metadata:       map[string]any{"prev": "x", "curr": "y"},
			CreatedAt:      now.Add(time.Duration(12-i) * time.Minute),
		})
	}
	if err := st.CreateDriftEvents(ctx, drifts); err != nil {
		t.Fatalf("seed drift: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	full, fullText, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{})
	if isErr {
		t.Fatalf("full get_fleet_overview error: %s", fullText)
	}
	if got := len(asSlice(t, full["top_toxic_findings"])); got != 7 {
		t.Fatalf("full top_toxic_findings = %d, want 7", got)
	}
	if got := len(asSlice(t, full["recent_drift"])); got != 13 {
		t.Fatalf("full recent_drift = %d, want 13", got)
	}

	compact, compactText, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"compact": true})
	if isErr {
		t.Fatalf("compact get_fleet_overview error: %s", compactText)
	}
	if compact["compact"] != true {
		t.Fatalf("compact flag = %v", compact["compact"])
	}
	if len(compactText)*2 >= len(fullText) {
		t.Fatalf("compact payload %d bytes is not significantly smaller than full %d bytes", len(compactText), len(fullText))
	}
	top := asSlice(t, compact["top_toxic_findings"])
	if len(top) != 5 || compact["top_toxic_findings_truncated"] != true {
		t.Fatalf("compact top findings = len %d truncated %v", len(top), compact["top_toxic_findings_truncated"])
	}
	if _, ok := compact["top_toxic_findings_total"]; ok {
		t.Errorf("compact top findings emitted misleading total: %v", compact["top_toxic_findings_total"])
	}
	for _, raw := range top {
		f := asMap(t, raw)
		for _, hidden := range []string{"evidence", "description", "remediation", "remediation_cmd"} {
			if _, ok := f[hidden]; ok {
				t.Errorf("compact finding leaked %q: %v", hidden, f)
			}
		}
		if ids := asSlice(t, f["cve_ids"]); len(ids) != 5 {
			t.Errorf("compact finding cve_ids = %d, want capped 5", len(ids))
		}
		if factors := asSlice(t, f["toxic_factors"]); len(factors) != 5 {
			t.Errorf("compact finding toxic_factors = %d, want capped 5", len(factors))
		}
	}
	drift := asSlice(t, compact["recent_drift"])
	if len(drift) != 5 {
		t.Fatalf("compact recent_drift = %d, want 5", len(drift))
	}
	for _, raw := range drift {
		d := asMap(t, raw)
		for _, hidden := range []string{"metadata", "prev_snapshot_id", "curr_snapshot_id"} {
			if _, ok := d[hidden]; ok {
				t.Errorf("compact drift leaked %q: %v", hidden, d)
			}
		}
		detail, _ := d["detail"].(string)
		if !strings.HasSuffix(detail, "...") || len([]rune(detail)) != compactDriftDetailRunes+3 {
			t.Errorf("compact drift detail length = %d suffix ellipsis = %v", len([]rune(detail)), strings.HasSuffix(detail, "..."))
		}
	}

	zero, zeroText, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"compact": true, "drift_limit": 0})
	if isErr {
		t.Fatalf("compact drift_limit 0 error: %s", zeroText)
	}
	if len(asSlice(t, zero["recent_drift"])) != 0 {
		t.Fatalf("drift_limit 0 recent_drift = %v, want empty", zero["recent_drift"])
	}
	seven, sevenText, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"compact": true, "drift_limit": 7})
	if isErr {
		t.Fatalf("compact drift_limit 7 error: %s", sevenText)
	}
	if got := len(asSlice(t, seven["recent_drift"])); got != 7 {
		t.Fatalf("drift_limit 7 recent_drift = %d, want 7", got)
	}
	if _, text, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"drift_limit": -1}); !isErr || !strings.Contains(text, "drift_limit must be zero or greater") {
		t.Fatalf("negative drift_limit error = %q isError = %v", text, isErr)
	}
}

func TestCompactHostDetailSummariesAndRBAC(t *testing.T) {
	t.Parallel()
	s, st, a, counting := newProjectionTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID

	host := models.Host{
		ID: "hst_compact", WorkspaceID: ws, Hostname: "compact-1", OS: "linux", Distro: "Ubuntu",
		Status: models.HostStatusOnline, Tags: map[string]string{"env": "prod"},
		LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	pkgs := make([]models.PackageInfo, 686)
	for i := range pkgs {
		pkgs[i] = models.PackageInfo{Name: "pkg-" + string(rune('a'+i%26)), Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"}
	}
	oldSnap := models.Snapshot{
		ID: "snap_compact_old", WorkspaceID: ws, HostID: host.ID, CollectedAt: now.Add(-time.Hour), CreatedAt: now.Add(-time.Hour),
		Facts: models.SnapshotFacts{
			Host:              models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			Packages:          make([]models.PackageInfo, 10),
			ContainerPackages: make([]models.ContainerPackageInfo, 2),
			Processes:         make([]models.ProcessInfo, 3),
			Services:          make([]models.ServiceInfo, 4),
			Ports: []models.ListeningSocket{
				{Public: true}, {Public: true}, {Public: false}, {Public: false}, {Public: false},
			},
			Docker:         models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1"}, {ID: "c2"}}},
			TLSCerts:       make([]models.TLSCertInfo, 3),
			StaleLibraries: make([]models.StaleLibraryProcess, 1),
			Firewall:       models.FirewallPosture{Active: false},
			SSH:            models.SSHConfig{Present: true},
			Compliance:     &models.CompliancePosture{},
			FIM:            []models.FIMEntry{{Path: "/etc/passwd"}},
			RuntimeSensor:  &models.RuntimeSensorStatus{Enabled: true, Active: false},
			SnapshotMode:   models.SnapshotModeFast,
			InventoryHash:  "hash-old",
		},
	}
	newSnap := models.Snapshot{
		ID: "snap_compact_new", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:              models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			Packages:          pkgs,
			ContainerPackages: make([]models.ContainerPackageInfo, 4),
			Processes:         make([]models.ProcessInfo, 7),
			Services:          make([]models.ServiceInfo, 6),
			Ports: []models.ListeningSocket{
				{Protocol: "tcp", Port: 8080, Public: true}, {Public: true}, {Public: true}, {Public: false}, {Public: false}, {Public: false}, {Public: false}, {Public: false},
			},
			Docker:         models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1"}, {ID: "c2"}}},
			TLSCerts:       make([]models.TLSCertInfo, 2),
			StaleLibraries: make([]models.StaleLibraryProcess, 1),
			Firewall:       models.FirewallPosture{Active: true},
			SSH:            models.SSHConfig{Present: true},
			Compliance:     &models.CompliancePosture{FIPSEnabled: true},
			FIM:            []models.FIMEntry{{Path: "/etc/passwd"}, {Path: "/etc/ssh/sshd_config"}},
			RuntimeSensor:  &models.RuntimeSensorStatus{Enabled: true, Active: true},
			SnapshotMode:   models.SnapshotModeFull,
			InventoryHash:  "hash-new",
		},
	}
	for _, snap := range []models.Snapshot{oldSnap, newSnap} {
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("create snapshot %s: %v", snap.ID, err)
		}
	}
	host.LatestSnapshotID = newSnap.ID
	host.LastSnapshotAt = &newSnap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update host: %v", err)
	}

	if err := st.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_compact", WorkspaceID: ws, HostID: host.ID, Fingerprint: "fp-suppressed",
		Reason: "accepted risk", CreatedBy: "usr_test", CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed suppression: %v", err)
	}
	findings := make([]models.Finding, 0, 27)
	for i := range 26 {
		findings = append(findings, models.Finding{
			ID:             "fnd_compact_open_" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			Fingerprint:    "fp-open-" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			RuleID:         "exposure.test",
			Category:       models.CategoryExposure,
			Severity:       models.SeverityHigh,
			Status:         models.FindingStatusOpen,
			Title:          "Open finding",
			Description:    strings.Repeat("description ", 30),
			Evidence:       map[string]any{"payload": strings.Repeat("evidence ", 50)},
			Remediation:    strings.Repeat("remediation ", 20),
			RemediationCmd: "systemctl restart test",
			FirstSeenAt:    now,
			LastSeenAt:     now,
		})
	}
	findings[0].Port = 8080
	findings = append(findings, models.Finding{
		ID: "fnd_compact_suppressed", Fingerprint: "fp-suppressed", RuleID: "exposure.test",
		Category: models.CategoryExposure, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title: "Suppressed finding", Description: "suppressed", FirstSeenAt: now, LastSeenAt: now,
	})
	resolved := models.Finding{
		ID: "fnd_compact_resolved", Fingerprint: "fp-resolved", RuleID: "exposure.test",
		Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Port: 8080, Title: "Resolved finding", Description: "resolved", FirstSeenAt: now, LastSeenAt: now,
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, append(findings, resolved), now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, findings, now); err != nil {
		t.Fatalf("resolve finding: %v", err)
	}
	drifts := make([]models.DriftEvent, 0, 12)
	for i := range 12 {
		drifts = append(drifts, models.DriftEvent{
			ID: "drift_host_" + string(rune('a'+i)), WorkspaceID: ws, HostID: host.ID, Hostname: host.Hostname,
			Kind: "service_changed", Severity: models.SeverityMedium, Title: "Service changed",
			Detail: strings.Repeat("drift ", 100), Metadata: map[string]any{"k": "v"}, CreatedAt: now.Add(-time.Duration(i) * time.Minute),
		})
	}
	if err := st.CreateDriftEvents(ctx, drifts); err != nil {
		t.Fatalf("seed drift: %v", err)
	}

	fullToken := createKey(t, a, "compact-full", models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead, models.PermFIMRead, models.PermRuntimeRead)
	fullRes, fullText, isErr := callTool(t, s, fullToken, "get_host_detail", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("full get_host_detail error: %s", fullText)
	}
	for _, key := range []string{"latest_snapshot", "previous_snapshot", "findings", "attack_surface", "drift"} {
		if _, ok := fullRes[key]; !ok {
			t.Errorf("full host detail missing %q", key)
		}
	}

	compact, compactText, isErr := callTool(t, s, fullToken, "get_host_detail", map[string]any{"host_id": host.ID, "compact": true})
	if isErr {
		t.Fatalf("compact get_host_detail error: %s", compactText)
	}
	if len(compactText)*2 >= len(fullText) {
		t.Fatalf("compact host detail %d bytes not smaller than full %d bytes", len(compactText), len(fullText))
	}
	if compact["compact"] != true {
		t.Fatalf("compact flag = %v", compact["compact"])
	}
	for _, key := range []string{"latest_snapshot", "previous_snapshot"} {
		if _, ok := compact[key]; ok {
			t.Errorf("compact host detail kept full %q", key)
		}
	}
	summary := asMap(t, compact["latest_snapshot_summary"])
	for key, want := range map[string]any{
		"id": "snap_compact_new", "package_count": float64(686), "container_package_count": float64(4),
		"process_count": float64(7), "service_count": float64(6), "port_count": float64(8),
		"public_port_count": float64(3), "container_count": float64(2), "tls_cert_count": float64(2),
		"stale_library_count": float64(1), "firewall_active": true, "ssh_present": true,
		"compliance_collected": true, "fim_count": float64(2), "runtime_sensor_active": true,
	} {
		if summary[key] != want {
			t.Errorf("latest_snapshot_summary[%s] = %v, want %v", key, summary[key], want)
		}
	}
	if _, ok := compact["previous_snapshot_summary"]; ok {
		t.Errorf("compact host detail emitted previous_snapshot_summary for undecoded previous snapshot: %v", compact["previous_snapshot_summary"])
	}
	compactFindings := asSlice(t, compact["findings"])
	if len(compactFindings) != 25 || compact["findings_total"] != float64(27) || compact["findings_truncated"] != true {
		t.Fatalf("compact findings len=%d total=%v truncated=%v", len(compactFindings), compact["findings_total"], compact["findings_truncated"])
	}
	if _, ok := compact["resolved_findings_count"]; ok {
		t.Errorf("compact host detail emitted resolved_findings_count: %v", compact["resolved_findings_count"])
	}
	first := asMap(t, compactFindings[0])
	if first["id"] != "fnd_compact_suppressed" || first["status"] != "suppressed" || first["suppression_reason"] != "accepted risk" {
		t.Errorf("suppressed compact finding = %+v", first)
	}
	for _, raw := range compactFindings {
		f := asMap(t, raw)
		if f["id"] == resolved.ID {
			t.Errorf("compact host detail included resolved finding %s", resolved.ID)
		}
		for _, hidden := range []string{"evidence", "description", "remediation", "remediation_cmd"} {
			if _, ok := f[hidden]; ok {
				t.Errorf("compact host finding leaked %q", hidden)
			}
		}
	}
	sawActiveSurfaceFinding := false
	for _, raw := range asSlice(t, compact["attack_surface"]) {
		entry := asMap(t, raw)
		ids := asStrings(t, entry["finding_ids"])
		if containsValue(ids, resolved.ID) {
			t.Errorf("compact attack_surface leaked resolved finding %s: %v", resolved.ID, ids)
		}
		if containsValue(ids, findings[0].ID) {
			sawActiveSurfaceFinding = true
		}
	}
	if !sawActiveSurfaceFinding {
		t.Errorf("compact attack_surface missing active finding %s", findings[0].ID)
	}
	compactDrift := asSlice(t, compact["drift"])
	if len(compactDrift) != 10 || compact["drift_truncated"] != true {
		t.Fatalf("compact drift len=%d truncated=%v", len(compactDrift), compact["drift_truncated"])
	}
	if _, ok := compact["drift_total"]; ok {
		t.Errorf("compact host detail emitted bounded drift_total: %v", compact["drift_total"])
	}
	for _, raw := range compactDrift {
		d := asMap(t, raw)
		if _, ok := d["metadata"]; ok {
			t.Errorf("compact drift leaked metadata: %v", d)
		}
	}

	noSnaps, _, isErr := callTool(t, s, fullToken, "get_host_detail", map[string]any{"host_id": host.ID, "include_snapshots": false})
	if isErr {
		t.Fatalf("get_host_detail include_snapshots false error")
	}
	for _, key := range []string{"latest_snapshot", "previous_snapshot"} {
		if _, ok := noSnaps[key]; ok {
			t.Errorf("include_snapshots false kept full %q", key)
		}
	}
	if asMap(t, noSnaps["latest_snapshot_summary"])["package_count"] != float64(686) {
		t.Errorf("include_snapshots false summary = %+v", noSnaps["latest_snapshot_summary"])
	}
	if _, ok := noSnaps["compact"]; ok {
		t.Errorf("include_snapshots false should not imply compact")
	}
	if got := len(asSlice(t, noSnaps["drift"])); got != 12 {
		t.Errorf("non-compact include_snapshots false drift = %d, want full 12", got)
	}

	narrowToken := createKey(t, a, "compact-narrow", models.PermHostsRead, models.PermFindingsRead)
	narrowRes, narrowText, isErr := callTool(t, s, narrowToken, "get_host_detail", map[string]any{"host_id": host.ID, "compact": true})
	if isErr {
		t.Fatalf("narrow compact get_host_detail error: %s", narrowText)
	}
	narrowSummary := asMap(t, narrowRes["latest_snapshot_summary"])
	if narrowSummary["package_count"] != float64(686) {
		t.Errorf("narrow summary package_count = %v", narrowSummary["package_count"])
	}
	for _, hidden := range []string{"compliance_collected", "fim_count", "runtime_sensor_active"} {
		if _, ok := narrowSummary[hidden]; ok {
			t.Errorf("narrow summary leaked %q: %v", hidden, narrowSummary)
		}
	}

	hostsOnlyToken := createKey(t, a, "compact-hosts-only", models.PermHostsRead)
	for _, args := range []map[string]any{
		{"host_id": host.ID, "compact": true},
		{"host_id": host.ID},
	} {
		*counting = countingStore{Store: st}
		hostOnly, hostOnlyText, isErr := callTool(t, s, hostsOnlyToken, "get_host_detail", args)
		if isErr {
			t.Fatalf("hosts-only get_host_detail error: %s", hostOnlyText)
		}
		if _, ok := hostOnly["host"]; !ok {
			t.Errorf("hosts-only result missing host: %v", hostOnly)
		}
		for _, hidden := range []string{"latest_snapshot", "previous_snapshot", "latest_snapshot_summary", "previous_snapshot_summary", "findings", "attack_surface", "drift"} {
			if _, ok := hostOnly[hidden]; ok {
				t.Errorf("hosts-only leaked %q for args %v", hidden, args)
			}
		}
		if counting.snapshots != 0 || counting.findings != 0 || counting.drift != 0 {
			t.Errorf("hosts-only queried snapshots=%d findings=%d drift=%d, want 0", counting.snapshots, counting.findings, counting.drift)
		}
	}
}

func TestCompactComplianceSummaryFiltersAndCaps(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID

	host := models.Host{
		ID: "hst_comp", WorkspaceID: ws, Hostname: "comp-1", OS: "linux", Distro: "Ubuntu",
		Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	aslr := 2
	snap := models.Snapshot{
		ID: "snap_comp", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			Compliance: &models.CompliancePosture{
				FIPSEnabled: true, AuditdActive: true, MACFramework: "apparmor", MACMode: "enforcing",
				Sysctls: models.SysctlHardening{ASLR: &aslr}, TimeSyncActive: true, AutoUpdatesEnabled: true,
			},
			CollectorReports: map[string]models.CollectorReport{
				"tls":    {Status: models.CollectorStatusUnavailable},
				"docker": {Status: models.CollectorStatusUnsupported},
			},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update host: %v", err)
	}
	findings := make([]models.Finding, 0, 12)
	for i := range 12 {
		findings = append(findings, models.Finding{
			ID:          "fnd_sla_" + string(rune('a'+i)),
			Fingerprint: "fp-sla-" + string(rune('a'+i)),
			RuleID:      analyzer.RuleComplianceUID0Extra,
			Category:    models.CategoryCompliance,
			Severity:    models.SeverityHigh,
			Status:      models.FindingStatusOpen,
			Title:       "Compliance finding " + string(rune('a'+i)),
			Description: strings.Repeat("finding description ", 30),
			Remediation: strings.Repeat("remediation steps ", 40),
			FirstSeenAt: now,
			LastSeenAt:  now,
		})
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, findings, now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}

	token := createKey(t, a, "read", auth.ScopeRead)
	full, fullText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if isErr {
		t.Fatalf("full get_compliance_summary error: %s", fullText)
	}
	fullAssessments := asSlice(t, full["control_assessments"])
	if len(asSlice(t, full["sla_items"])) != 12 {
		t.Fatalf("full sla_items = %d, want 12", len(asSlice(t, full["sla_items"])))
	}

	compact, compactText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{"compact": true})
	if isErr {
		t.Fatalf("compact get_compliance_summary error: %s", compactText)
	}
	if compact["compact"] != true {
		t.Fatalf("compact flag = %v", compact["compact"])
	}
	if len(compactText) >= len(fullText) {
		t.Fatalf("compact compliance %d bytes not smaller than full %d bytes", len(compactText), len(fullText))
	}
	for _, key := range []string{"baseline", "fedramp_mode", "readiness_score", "control_pass_rate", "passed_controls", "failed_controls", "unknown_controls", "not_applicable_controls", "sla", "generated_at"} {
		if _, ok := compact[key]; !ok {
			t.Errorf("compact compliance missing top-level %q", key)
		}
	}

	assessments := asSlice(t, compact["control_assessments"])
	if len(assessments) >= len(fullAssessments) {
		t.Fatalf("compact assessments = %d, want fewer than full %d", len(assessments), len(fullAssessments))
	}
	statuses := map[string]bool{}
	sawAC2 := false
	for _, raw := range assessments {
		a := asMap(t, raw)
		status, _ := a["status"].(string)
		if status == models.ControlOutcomePass || status == models.ControlOutcomeNotApplicable {
			t.Errorf("compact assessments kept passing/NA control %v", a)
		}
		statuses[status] = true
		if a["control_id"] == "AC-2" && status == models.ControlOutcomeFail {
			sawAC2 = true
		}
	}
	if !statuses[models.ControlOutcomeFail] || !statuses[models.ControlOutcomeUnknown] || !sawAC2 {
		t.Errorf("compact assessment statuses = %v sawAC2 = %v", statuses, sawAC2)
	}

	fullStatusByControl := map[string]string{}
	fullNonPassingByFamily := map[string][]string{}
	for _, raw := range fullAssessments {
		a := asMap(t, raw)
		controlID, _ := a["control_id"].(string)
		status, _ := a["status"].(string)
		fullStatusByControl[controlID] = status
		if status != models.ControlOutcomePass && status != models.ControlOutcomeNotApplicable {
			family, _ := a["family"].(string)
			fullNonPassingByFamily[family] = append(fullNonPassingByFamily[family], controlID)
		}
	}

	families := asSlice(t, compact["control_families"])
	if len(families) != 7 {
		t.Fatalf("compact control_families = %d, want 7", len(families))
	}
	sawPassOmitted, sawFailControls := false, false
	for _, raw := range families {
		fam := asMap(t, raw)
		status, _ := fam["status"].(string)
		family, _ := fam["family"].(string)
		controls, hasControls := fam["controls"]
		if status == models.ControlOutcomePass || status == models.ControlOutcomeNotApplicable {
			if hasControls {
				t.Errorf("compact family %v with status %s kept controls", fam["family"], status)
			}
			sawPassOmitted = true
			continue
		}
		if !hasControls {
			t.Errorf("compact non-passing family %v missing controls", fam["family"])
			continue
		}
		list := asStrings(t, controls)
		for _, controlID := range list {
			if st := fullStatusByControl[controlID]; st == models.ControlOutcomePass || st == models.ControlOutcomeNotApplicable {
				t.Errorf("compact family %s leaked %s control %s", family, st, controlID)
			}
		}
		want := fullNonPassingByFamily[family]
		if len(list) != len(want) {
			t.Errorf("compact family %s controls = %v, want only non-passing %v", family, list, want)
		} else {
			for _, controlID := range want {
				if !containsValue(list, controlID) {
					t.Errorf("compact family %s controls = %v, missing non-passing %s", family, list, controlID)
				}
			}
		}
		if family == "AC" && containsValue(list, "AC-2") {
			sawFailControls = true
		}
	}
	if !sawPassOmitted || !sawFailControls {
		t.Errorf("sawPassOmitted=%v sawFailControls=%v", sawPassOmitted, sawFailControls)
	}

	slaItems := asSlice(t, compact["sla_items"])
	if len(slaItems) != 10 || compact["sla_items_total"] != float64(12) || compact["sla_items_truncated"] != true {
		t.Fatalf("compact sla_items len=%d total=%v truncated=%v", len(slaItems), compact["sla_items_total"], compact["sla_items_truncated"])
	}
	for _, raw := range slaItems {
		item := asMap(t, raw)
		for _, hidden := range []string{"remediation", "deviation_note"} {
			if _, ok := item[hidden]; ok {
				t.Errorf("compact sla item leaked %q: %v", hidden, item)
			}
		}
		for _, key := range []string{"poam_id", "finding_id", "host_id", "hostname", "rule_id", "severity", "status", "title", "controls", "kev", "sla_status", "days_remaining"} {
			if _, ok := item[key]; !ok {
				t.Errorf("compact sla item missing %q: %v", key, item)
			}
		}
	}
	matrix := asSlice(t, compact["host_matrix"])
	if len(matrix) != 1 {
		t.Fatalf("compact host_matrix = %d, want 1", len(matrix))
	}
	row := asMap(t, matrix[0])
	if row["host_id"] != host.ID || row["collected"] != true || row["fips_enabled"] != true || row["auditd_active"] != true || row["mac_mode"] != "enforcing" || row["total_checks"] != float64(6) {
		t.Errorf("compact host_matrix row = %+v", row)
	}
}

func TestCompactHostDetailBoundsFindingsAtFetchLimit(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	host, _ := seedHost(t, st)
	ws := models.DefaultWorkspaceID

	findings := make([]models.Finding, 0, 511)
	for i := range 511 {
		findings = append(findings, models.Finding{
			ID:          "fnd_bound_" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			Fingerprint: "fp-bound-" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			RuleID:      "exposure.test",
			Category:    models.CategoryExposure,
			Severity:    models.SeverityHigh,
			Status:      models.FindingStatusOpen,
			Title:       "Bounded finding",
			FirstSeenAt: now,
			LastSeenAt:  now,
		})
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, findings, now); err != nil {
		t.Fatalf("seed bound findings: %v", err)
	}
	resolvedID := findings[0].ID
	if _, _, err := st.ResolveFinding(ctx, ws, resolvedID, now.Add(time.Minute)); err != nil {
		t.Fatalf("resolve finding: %v", err)
	}

	token := createKey(t, a, "bound-read", models.PermHostsRead, models.PermFindingsRead)
	compact, text, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID, "compact": true})
	if isErr {
		t.Fatalf("compact get_host_detail error: %s", text)
	}
	compactFindings := asSlice(t, compact["findings"])
	if len(compactFindings) != compactHostFindingCap || compact["findings_truncated"] != true {
		t.Fatalf("compact findings len=%d truncated=%v", len(compactFindings), compact["findings_truncated"])
	}
	if _, ok := compact["findings_total"]; ok {
		t.Errorf("compact findings emitted total across fetch cap: %v", compact["findings_total"])
	}
	if compact["attack_surface_incomplete"] != true {
		t.Errorf("attack_surface_incomplete = %v, want true when fetch cap hit", compact["attack_surface_incomplete"])
	}
	for _, raw := range compactFindings {
		if asMap(t, raw)["id"] == resolvedID {
			t.Errorf("compact findings included resolved finding %s", resolvedID)
		}
	}
}

func TestCompactSnapshotSummaryReportsNonAuthoritativeCollectors(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID

	host := models.Host{ID: "hst_collector_gap", WorkspaceID: ws, Hostname: "gap-1", OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	snap := models.Snapshot{
		ID: "snap_collector_gap", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:         models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			SnapshotMode: models.SnapshotModeFast,
			Compliance:   &models.CompliancePosture{},
			CollectorReports: map[string]models.CollectorReport{
				"compliance": {Status: models.CollectorStatusUnavailable, Authoritative: false},
				"logs":       {Status: models.CollectorStatusUnavailable, Authoritative: false},
			},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update host: %v", err)
	}

	authorized := createKey(t, a, "collector-authorized", models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead, models.PermLogsRead)
	res, text, isErr := callTool(t, s, authorized, "get_host_detail", map[string]any{"host_id": host.ID, "compact": true})
	if isErr {
		t.Fatalf("authorized get_host_detail error: %s", text)
	}
	summary := asMap(t, res["latest_snapshot_summary"])
	if summary["compliance_collected"] != false {
		t.Errorf("compliance_collected = %v, want false", summary["compliance_collected"])
	}
	names := asStrings(t, summary["non_authoritative_collectors"])
	for _, want := range []string{"compliance", "logs", "packages", "tls", "container_packages", "stale_libraries"} {
		if !containsValue(names, want) {
			t.Errorf("non_authoritative_collectors = %v, want %q", names, want)
		}
	}

	narrow := createKey(t, a, "collector-narrow", models.PermHostsRead, models.PermFindingsRead)
	narrowRes, narrowText, isErr := callTool(t, s, narrow, "get_host_detail", map[string]any{"host_id": host.ID, "compact": true})
	if isErr {
		t.Fatalf("narrow get_host_detail error: %s", narrowText)
	}
	narrowSummary := asMap(t, narrowRes["latest_snapshot_summary"])
	if _, ok := narrowSummary["compliance_collected"]; ok {
		t.Errorf("narrow summary leaked compliance_collected: %v", narrowSummary)
	}
	narrowNames := asStrings(t, narrowSummary["non_authoritative_collectors"])
	for _, hidden := range []string{"compliance", "logs"} {
		if containsValue(narrowNames, hidden) {
			t.Errorf("narrow summary leaked %q in non_authoritative_collectors: %v", hidden, narrowNames)
		}
	}
	if !containsValue(narrowNames, "packages") {
		t.Errorf("narrow summary missing implicitly skipped fast collector packages: %v", narrowNames)
	}
}

func TestUpdatePolicyPreservesLogsAndRuntimeFindings(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-2 * time.Hour)
	ws := models.DefaultWorkspaceID

	host := models.Host{ID: "hst_reconcile", WorkspaceID: ws, Hostname: "reconcile-1", OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	snap := models.Snapshot{
		ID: "snap_reconcile", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:       models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			Compliance: &models.CompliancePosture{},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update host: %v", err)
	}

	logsOpen := models.Finding{
		ID: "fnd_logs_open", Fingerprint: "fp-logs-open", RuleID: analyzer.RuleLogsSSHBruteforce,
		Category: models.CategoryLogs, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "SSH brute force", Description: "open logs finding", FirstSeenAt: old, LastSeenAt: old,
	}
	logsResolved := models.Finding{
		ID: "fnd_logs_resolved", Fingerprint: "fp-logs-resolved", RuleID: analyzer.RuleLogsSSHBruteforce,
		Category: models.CategoryLogs, Severity: models.SeverityMedium, Status: models.FindingStatusOpen,
		Title: "Resolved SSH brute force", Description: "resolved logs finding", FirstSeenAt: old, LastSeenAt: old,
	}
	runtimeResolved := models.Finding{
		ID: "fnd_runtime_resolved", Fingerprint: "fp-runtime-resolved", RuleID: analyzer.RuleRuntimeReverseShell,
		Category: models.CategoryRuntime, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Resolved reverse shell", Description: "resolved runtime finding", FirstSeenAt: old, LastSeenAt: old,
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, []models.Finding{logsOpen, logsResolved, runtimeResolved}, old); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	resolvedAt := old.Add(time.Minute)
	for _, id := range []string{logsResolved.ID, runtimeResolved.ID} {
		if _, _, err := st.ResolveFinding(ctx, ws, id, resolvedAt); err != nil {
			t.Fatalf("resolve %s: %v", id, err)
		}
	}

	writer := createKey(t, a, "reconcile-writer", auth.ScopeRead, auth.ScopeWrite)
	if _, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{
		"fedramp_mode":        true,
		"compliance_baseline": models.BaselineFedRAMPHigh,
	}); isErr {
		t.Fatalf("update_policy error: %s", text)
	}

	stored, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: host.ID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	byID := make(map[string]models.Finding, len(stored))
	for _, f := range stored {
		byID[f.ID] = f
	}
	if got := byID[logsOpen.ID]; !got.LastSeenAt.Equal(old) {
		t.Errorf("open logs finding last_seen_at = %v, want preserved %v", got.LastSeenAt, old)
	}
	for _, id := range []string{logsResolved.ID, runtimeResolved.ID} {
		got, ok := byID[id]
		if !ok {
			t.Errorf("resolved finding %s missing after policy update", id)
			continue
		}
		if got.Status != models.FindingStatusResolved || got.ResolvedAt == nil || !got.ResolvedAt.Equal(resolvedAt) {
			t.Errorf("finding %s reopened after policy update: status=%s resolved_at=%v", id, got.Status, got.ResolvedAt)
		}
	}
}

func TestCompactComplianceSummaryOmitsPassingControlsFromSLAItems(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID

	host := models.Host{ID: "hst_pass_sla", WorkspaceID: ws, Hostname: "pass-sla-1", OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	aslr := 2
	snap := models.Snapshot{
		ID: "snap_pass_sla", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "Ubuntu"},
			Compliance: &models.CompliancePosture{
				FIPSEnabled: true, AuditdActive: true, MACFramework: "apparmor", MACMode: "enforcing",
				Sysctls: models.SysctlHardening{ASLR: &aslr}, TimeSyncActive: true, AutoUpdatesEnabled: true,
			},
		},
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	host.LatestSnapshotID = snap.ID
	host.LastSnapshotAt = &snap.CollectedAt
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("update host: %v", err)
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, host.ID, []models.Finding{{
		ID: "fnd_kev_info", Fingerprint: "fp-kev-info", RuleID: analyzer.RuleCVEPackage,
		Category: models.CategoryCVE, Severity: models.SeverityInfo, Status: models.FindingStatusOpen,
		Title: "Informational KEV match", Description: "kev info", Evidence: map[string]any{"kev": true},
		FirstSeenAt: now, LastSeenAt: now,
	}}, now); err != nil {
		t.Fatalf("seed finding: %v", err)
	}

	token := createKey(t, a, "sla-read", auth.ScopeRead)
	full, fullText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if isErr {
		t.Fatalf("full get_compliance_summary error: %s", fullText)
	}
	assessed := map[string]string{}
	for _, raw := range asSlice(t, full["control_assessments"]) {
		a := asMap(t, raw)
		controlID, _ := a["control_id"].(string)
		status, _ := a["status"].(string)
		assessed[controlID] = status
	}
	for _, controlID := range []string{"RA-5", "SI-2"} {
		if assessed[controlID] != models.ControlOutcomePass {
			t.Fatalf("control %s status = %q, want %s", controlID, assessed[controlID], models.ControlOutcomePass)
		}
	}
	fullItems := asSlice(t, full["sla_items"])
	if len(fullItems) != 1 {
		t.Fatalf("full sla_items = %d, want 1", len(fullItems))
	}
	if got := asStrings(t, asMap(t, fullItems[0])["controls"]); !containsValue(got, "RA-5") || !containsValue(got, "SI-2") {
		t.Fatalf("full sla item controls = %v, want RA-5 and SI-2", got)
	}

	compact, compactText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{"compact": true})
	if isErr {
		t.Fatalf("compact get_compliance_summary error: %s", compactText)
	}
	compactItems := asSlice(t, compact["sla_items"])
	if len(compactItems) != 1 {
		t.Fatalf("compact sla_items = %d, want 1", len(compactItems))
	}
	item := asMap(t, compactItems[0])
	if item["finding_id"] != "fnd_kev_info" {
		t.Errorf("compact sla item finding_id = %v, want fnd_kev_info", item["finding_id"])
	}
	if controls := asStrings(t, item["controls"]); len(controls) != 0 {
		t.Errorf("compact sla item leaked passing controls: %v", controls)
	}
}

func TestOtherWorkspacesHintsOnOverviewAndListHosts(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	seedHost(t, st)

	for _, ws := range []models.Workspace{
		{ID: "ws_other", Name: "Other", CreatedAt: now},
		{ID: "ws_locked", Name: "Locked", CreatedAt: now},
		{ID: "ws_secret", Name: "Secret", CreatedAt: now},
	} {
		if err := st.EnsureWorkspace(ctx, ws); err != nil {
			t.Fatalf("ensure workspace %s: %v", ws.ID, err)
		}
	}
	for i := range 2 {
		if err := st.UpsertHost(ctx, models.Host{
			ID: "hst_other_hint_" + string(rune('a'+i)), WorkspaceID: "ws_other",
			Hostname: "other-hint-" + string(rune('a'+i)), Status: models.HostStatusOnline, CreatedAt: now,
		}); err != nil {
			t.Fatalf("seed other host: %v", err)
		}
	}
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_secret_hint", WorkspaceID: "ws_secret", Hostname: "secret-hint", Status: models.HostStatusOnline, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed secret host: %v", err)
	}

	createWorkspaceUser(t, st, "usr_hint", models.DefaultWorkspaceID, "hint@example.com", models.SystemRoleMember)
	addWorkspaceMember(t, st, models.DefaultWorkspaceID, "usr_hint", models.SystemRoleMember)
	addWorkspaceMember(t, st, "ws_other", "usr_hint", models.SystemRoleViewer)
	if err := st.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		ID: "rol_hint_findings", WorkspaceID: "ws_locked", Name: "findings-only", Permissions: []string{models.PermFindingsRead},
	}); err != nil {
		t.Fatalf("create restricted role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_locked", "usr_hint", "rol_hint_findings"); err != nil {
		t.Fatalf("add restricted member: %v", err)
	}
	multiToken := createOAuthToken(t, st, a, "usr_hint", "", models.AllPermissions())

	overview, text, isErr := callTool(t, s, multiToken, "get_fleet_overview", map[string]any{"compact": true})
	if isErr {
		t.Fatalf("multi-workspace get_fleet_overview error: %s", text)
	}
	assertOtherHint := func(label string, result map[string]any, wantID string, wantHosts float64) {
		t.Helper()
		raw, ok := result["other_workspaces"]
		if !ok {
			t.Fatalf("%s missing other_workspaces: %v", label, result)
		}
		hints := asSlice(t, raw)
		if len(hints) != 1 {
			t.Fatalf("%s other_workspaces = %v, want exactly [%s]", label, hints, wantID)
		}
		hint := asMap(t, hints[0])
		if hint["id"] != wantID || hint["host_count"] != wantHosts {
			t.Fatalf("%s hint = %+v, want id=%s host_count=%v", label, hint, wantID, wantHosts)
		}
	}
	assertOtherHint("overview", overview, "ws_other", 2)

	hostsRes, text, isErr := callTool(t, s, multiToken, "list_hosts", map[string]any{})
	if isErr {
		t.Fatalf("multi-workspace list_hosts error: %s", text)
	}
	assertOtherHint("list_hosts", hostsRes, "ws_other", 2)
	if hint := asMap(t, asSlice(t, hostsRes["other_workspaces"])[0]); hint["name"] != "Other" {
		t.Errorf("list_hosts hint name = %v, want Other", hint["name"])
	}

	switched, text, isErr := callTool(t, s, multiToken, "list_hosts", map[string]any{"workspace": "ws_other"})
	if isErr {
		t.Fatalf("switched list_hosts error: %s", text)
	}
	assertOtherHint("switched list_hosts", switched, models.DefaultWorkspaceID, 1)

	apiKey := createKey(t, a, "api-hosts-read", models.PermHostsRead, models.PermFindingsRead)
	pinnedToken := createOAuthToken(t, st, a, "usr_hint", models.DefaultWorkspaceID, models.AllPermissions())
	createWorkspaceUser(t, st, "usr_single", models.DefaultWorkspaceID, "single@example.com", models.SystemRoleMember)
	addWorkspaceMember(t, st, models.DefaultWorkspaceID, "usr_single", models.SystemRoleMember)
	singleToken := createOAuthToken(t, st, a, "usr_single", "", models.AllPermissions())
	for _, tc := range []struct {
		label string
		token string
	}{
		{"api key", apiKey},
		{"pinned oauth", pinnedToken},
		{"single workspace user", singleToken},
	} {
		for _, tool := range []string{"get_fleet_overview", "list_hosts"} {
			args := map[string]any{}
			if tool == "get_fleet_overview" {
				args["compact"] = true
			}
			res, text, isErr := callTool(t, s, tc.token, tool, args)
			if isErr {
				t.Fatalf("%s %s error: %s", tc.label, tool, text)
			}
			if _, ok := res["other_workspaces"]; ok {
				t.Errorf("%s %s leaked other_workspaces: %v", tc.label, tool, res)
			}
		}
	}
}

func TestErgonomicsToolCountAndSchemas(t *testing.T) {
	t.Parallel()
	s, _, _ := newTestServer(t)
	tools := s.toolList()
	if len(tools) != 48 {
		t.Fatalf("MCP tool count = %d, want 48", len(tools))
	}
	byName := map[string]map[string]any{}
	for _, tool := range tools {
		byName[tool["name"].(string)] = tool
	}
	wantProps := map[string][]string{
		"get_fleet_overview":     {"compact", "drift_limit", "detail"},
		"get_host_detail":        {"compact", "include_snapshots", "detail"},
		"get_compliance_summary": {"compact", "detail"},
		"get_attack_paths":       {"compact", "detail"},
		"upsert_webhook": {
			"id", "name", "url", "enabled", "payload_format", "signing_secret", "headers", "min_severity",
			"events", "cooldown_minutes", "max_per_hour", "repeat_mode", "include_mcp_token", "prompt_template", "route_options",
		},
		"delete_webhook":          {"id"},
		"test_webhook":            {"id"},
		"list_webhook_deliveries": {"webhook_id", "limit"},
	}
	for name, props := range wantProps {
		tool, ok := byName[name]
		if !ok {
			t.Fatalf("missing tool %s", name)
		}
		schema := tool["inputSchema"].(map[string]any)
		properties := schema["properties"].(map[string]any)
		for _, prop := range props {
			if _, ok := properties[prop]; !ok {
				t.Errorf("%s inputSchema missing %q", name, prop)
			}
		}
	}
}

func TestDetailModeAliasesAndConflictsAcrossTools(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	host, _ := seedHost(t, st)
	graphHost := seedGraphHost(t, st, "hst_detail_graph", "detail-graph", map[string]string{"env": "prod"}, true)
	seedGraphCVEFinding(t, st, graphHost.ID, "fnd_detail_graph", models.SeverityCritical, "CVE-2024-3094")
	token := createKey(t, a, "detail-reader", auth.ScopeRead)

	// get_host_detail
	fullKeys := map[string]bool{"host": true, "latest_snapshot": true, "previous_snapshot": true, "findings": true, "attack_surface": true, "drift": true}
	omitted, omittedText, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID})
	if isErr {
		t.Fatalf("get_host_detail omitted error: %s", omittedText)
	}
	for key := range fullKeys {
		if _, ok := omitted[key]; !ok {
			t.Fatalf("get_host_detail omitted missing %q: %+v", key, omitted)
		}
	}
	if _, ok := omitted["compact"]; ok {
		t.Fatalf("get_host_detail omitted unexpectedly compact: %+v", omitted)
	}
	summary, summaryText, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID, "detail": "summary"})
	if isErr {
		t.Fatalf("get_host_detail detail=summary error: %s", summaryText)
	}
	if summary["compact"] != true {
		t.Fatalf("get_host_detail detail=summary compact = %v", summary["compact"])
	}
	if _, ok := summary["latest_snapshot"]; ok {
		t.Fatalf("get_host_detail detail=summary kept latest_snapshot")
	}
	if _, ok := summary["latest_snapshot_summary"]; !ok {
		t.Fatalf("get_host_detail detail=summary missing latest_snapshot_summary")
	}
	compactAlias, compactAliasText, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID, "compact": true})
	if isErr || compactAlias["compact"] != true {
		t.Fatalf("get_host_detail compact alias mismatch isErr=%v result=%+v text=%s", isErr, compactAlias, compactAliasText)
	}
	if _, ok := compactAlias["latest_snapshot"]; ok {
		t.Fatalf("get_host_detail compact alias kept latest_snapshot")
	}
	detailFull, _, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID, "detail": "full"})
	if isErr {
		t.Fatalf("get_host_detail detail=full error")
	}
	for key := range fullKeys {
		if _, ok := detailFull[key]; !ok {
			t.Fatalf("get_host_detail detail=full missing %q", key)
		}
	}
	if _, ok := detailFull["compact"]; ok {
		t.Fatalf("get_host_detail detail=full unexpectedly compact: %+v", detailFull)
	}
	compactFalse, _, isErr := callTool(t, s, token, "get_host_detail", map[string]any{"host_id": host.ID, "compact": false})
	if isErr {
		t.Fatalf("get_host_detail compact=false error")
	}
	if _, ok := compactFalse["latest_snapshot"]; !ok {
		t.Fatal("get_host_detail compact=false missing latest_snapshot")
	}
	if _, ok := compactFalse["compact"]; ok {
		t.Fatalf("get_host_detail compact=false unexpectedly compact")
	}

	// get_fleet_overview
	overviewFull, overviewFullText, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{})
	if isErr {
		t.Fatalf("get_fleet_overview omitted error: %s", overviewFullText)
	}
	if _, ok := overviewFull["compact"]; ok {
		t.Fatalf("get_fleet_overview omitted unexpectedly compact")
	}
	overviewSummary, overviewSummaryText, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"detail": "summary"})
	if isErr || overviewSummary["compact"] != true {
		t.Fatalf("get_fleet_overview detail=summary error=%v result=%+v text=%s", isErr, overviewSummary, overviewSummaryText)
	}
	if _, ok := overviewSummary["top_toxic_findings_total"]; ok {
		t.Fatalf("get_fleet_overview detail=summary emitted misleading total")
	}
	overviewAlias, _, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"compact": true})
	if isErr || overviewAlias["compact"] != true {
		t.Fatalf("get_fleet_overview compact alias mismatch isErr=%v result=%+v", isErr, overviewAlias)
	}
	overviewDetailFull, _, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{"detail": "full"})
	if isErr {
		t.Fatalf("get_fleet_overview detail=full error")
	}
	if _, ok := overviewDetailFull["compact"]; ok {
		t.Fatalf("get_fleet_overview detail=full unexpectedly compact")
	}
	if _, ok := overviewDetailFull["hosts"]; !ok {
		t.Fatalf("get_fleet_overview detail=full missing hosts")
	}

	// get_compliance_summary
	compFull, compFullText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{})
	if isErr {
		t.Fatalf("get_compliance_summary omitted error: %s", compFullText)
	}
	if _, ok := compFull["compact"]; ok {
		t.Fatalf("get_compliance_summary omitted unexpectedly compact")
	}
	compSummary, compSummaryText, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{"detail": "summary"})
	if isErr || compSummary["compact"] != true {
		t.Fatalf("get_compliance_summary detail=summary error=%v result=%+v text=%s", isErr, compSummary, compSummaryText)
	}
	compAlias, _, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{"compact": true})
	if isErr || compAlias["compact"] != true {
		t.Fatalf("get_compliance_summary compact alias mismatch isErr=%v result=%+v", isErr, compAlias)
	}
	compDetailFull, _, isErr := callTool(t, s, token, "get_compliance_summary", map[string]any{"detail": "full"})
	if isErr {
		t.Fatalf("get_compliance_summary detail=full error")
	}
	if _, ok := compDetailFull["compact"]; ok {
		t.Fatalf("get_compliance_summary detail=full unexpectedly compact")
	}
	if _, ok := compDetailFull["control_families"]; !ok {
		t.Fatalf("get_compliance_summary detail=full missing control_families")
	}

	// get_attack_paths
	pathsFull, pathsFullText, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{})
	if isErr {
		t.Fatalf("get_attack_paths omitted error: %s", pathsFullText)
	}
	if paths := asSlice(t, pathsFull["paths"]); len(paths) == 0 {
		t.Fatal("get_attack_paths omitted returned no paths")
	} else if _, ok := asMap(t, paths[0])["nodes"]; !ok {
		t.Fatalf("get_attack_paths omitted path missing nodes: %+v", paths[0])
	}
	pathsSummary, pathsSummaryText, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{"detail": "summary"})
	if isErr {
		t.Fatalf("get_attack_paths detail=summary error: %s", pathsSummaryText)
	}
	if pathsSummary["detail"] != "summary" || pathsSummary["graph_epoch"] == "" {
		t.Fatalf("get_attack_paths summary metadata = %+v", pathsSummary)
	}
	if len(pathsSummaryText)*2 >= len(pathsFullText) {
		t.Fatalf("summary attack paths %d bytes not smaller than full %d bytes", len(pathsSummaryText), len(pathsFullText))
	}
	for _, raw := range asSlice(t, pathsSummary["paths"]) {
		path := asMap(t, raw)
		for _, hidden := range []string{"nodes", "edges"} {
			if _, ok := path[hidden]; ok {
				t.Errorf("summary attack path leaked %q", hidden)
			}
		}
		if len(asSlice(t, path["remediation"])) > 3 {
			t.Errorf("summary attack path remediation = %d, want <= 3", len(asSlice(t, path["remediation"])))
		}
	}
	pathsAlias, pathsAliasText, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{"compact": true})
	if isErr || pathsAlias["detail"] != "summary" || pathsAlias["graph_epoch"] != pathsSummary["graph_epoch"] {
		t.Fatalf("get_attack_paths compact alias mismatch isErr=%v result=%+v text=%s", isErr, pathsAlias, pathsAliasText)
	}
	pathsSummaryAgain, _, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{"detail": "summary"})
	if isErr || pathsSummaryAgain["graph_epoch"] != pathsSummary["graph_epoch"] {
		t.Fatalf("get_attack_paths graph_epoch not deterministic: %v vs %v", pathsSummary["graph_epoch"], pathsSummaryAgain["graph_epoch"])
	}
	pathsDetailFull, _, isErr := callTool(t, s, token, "get_attack_paths", map[string]any{"detail": "full"})
	if isErr {
		t.Fatalf("get_attack_paths detail=full error")
	}
	if paths := asSlice(t, pathsDetailFull["paths"]); len(paths) == 0 {
		t.Fatal("get_attack_paths detail=full returned no paths")
	} else if _, ok := asMap(t, paths[0])["nodes"]; !ok {
		t.Fatalf("get_attack_paths detail=full path missing nodes")
	}
	if _, ok := pathsDetailFull["detail"]; ok {
		t.Fatalf("get_attack_paths detail=full unexpectedly set detail: %+v", pathsDetailFull)
	}

	conflicts := []struct {
		tool string
		args map[string]any
		want string
	}{
		{"get_host_detail", map[string]any{"host_id": host.ID, "detail": "full", "compact": true}, "conflicting parameters: compact=true cannot be combined with detail=full"},
		{"get_host_detail", map[string]any{"host_id": host.ID, "detail": "summary", "compact": false}, "conflicting parameters: compact=false cannot be combined with detail=summary"},
		{"get_host_detail", map[string]any{"host_id": host.ID, "detail": "brief"}, "invalid detail: must be 'summary' or 'full'"},
		{"get_fleet_overview", map[string]any{"detail": "full", "compact": true}, "conflicting parameters: compact=true cannot be combined with detail=full"},
		{"get_fleet_overview", map[string]any{"detail": "summary", "compact": false}, "conflicting parameters: compact=false cannot be combined with detail=summary"},
		{"get_fleet_overview", map[string]any{"detail": "brief"}, "invalid detail: must be 'summary' or 'full'"},
		{"get_compliance_summary", map[string]any{"detail": "full", "compact": true}, "conflicting parameters: compact=true cannot be combined with detail=full"},
		{"get_compliance_summary", map[string]any{"detail": "summary", "compact": false}, "conflicting parameters: compact=false cannot be combined with detail=summary"},
		{"get_compliance_summary", map[string]any{"detail": "brief"}, "invalid detail: must be 'summary' or 'full'"},
		{"get_attack_paths", map[string]any{"detail": "full", "compact": true}, "conflicting parameters: compact=true cannot be combined with detail=full"},
		{"get_attack_paths", map[string]any{"detail": "summary", "compact": false}, "conflicting parameters: compact=false cannot be combined with detail=summary"},
		{"get_attack_paths", map[string]any{"detail": "brief"}, "invalid detail: must be 'summary' or 'full'"},
	}
	for _, tc := range conflicts {
		if _, text, isErr := callTool(t, s, token, tc.tool, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("%s %v error = %q isError = %v, want %q", tc.tool, tc.args, text, isErr, tc.want)
		}
	}
}
