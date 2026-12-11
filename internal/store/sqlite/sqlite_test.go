package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func newTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "vulnfrog.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = s.Close()
	})
	return s
}

func ts(year int, month time.Month, day, hour, min, sec int) time.Time {
	return time.Date(year, month, day, hour, min, sec, 0, time.UTC)
}

func mustHost(t *testing.T, s *SQLiteStore, workspaceID, hostID, hostname string) {
	t.Helper()
	err := s.UpsertHost(context.Background(), models.Host{
		ID:          hostID,
		WorkspaceID: workspaceID,
		Hostname:    hostname,
		Status:      models.HostStatusOnline,
	})
	if err != nil {
		t.Fatalf("upsert host %s: %v", hostID, err)
	}
}

func assertTime(t *testing.T, label string, got, want time.Time) {
	t.Helper()
	if !got.Equal(want) {
		t.Fatalf("%s = %s, want %s", label, got, want)
	}
}

func assertNotFound(t *testing.T, label string, err error) {
	t.Helper()
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("%s error = %v, want ErrNotFound", label, err)
	}
}

func TestOpenMigrationsAndBootstrap(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "dir", "vulnfrog.db")

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	ws, err := s.GetWorkspace(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get default workspace: %v", err)
	}
	if ws.Name != "Default" {
		t.Fatalf("default workspace name = %q, want Default", ws.Name)
	}

	policy, err := s.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get default policy: %v", err)
	}
	if policy.MinAlertSeverity != models.SeverityHigh || policy.AlertCooldownMinutes != 60 || !policy.EnableOSV {
		t.Fatalf("unexpected default policy: %+v", policy)
	}
	if policy.FedRAMPMode || policy.ComplianceBaseline != models.BaselineStandard {
		t.Fatalf("unexpected default compliance policy: %+v", policy)
	}
	if policy.FapolicydPolicy != models.FapolicydPolicyAuto {
		t.Fatalf("default fapolicyd policy = %q, want %q", policy.FapolicydPolicy, models.FapolicydPolicyAuto)
	}

	var migrationCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migrationCount); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	if migrationCount != len(migrations) {
		t.Fatalf("migration count = %d, want %d", migrationCount, len(migrations))
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	var workspaceCount int
	if err := s2.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&workspaceCount); err != nil {
		t.Fatalf("count workspaces: %v", err)
	}
	if workspaceCount != 1 {
		t.Fatalf("workspace count after reopen = %d, want 1", workspaceCount)
	}
}

func TestOpenMemory(t *testing.T) {
	ctx := context.Background()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open memory: %v", err)
	}
	defer s.Close()

	if _, err := s.GetWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("get default workspace: %v", err)
	}

	s2, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open second memory store: %v", err)
	}
	defer s2.Close()

	mustHost(t, s, models.DefaultWorkspaceID, "host_1", "alpha")
	hosts, err := s2.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts in second memory store: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("memory stores are not isolated: %+v", hosts)
	}
}

func TestCrossWorkspaceIsolation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws1 = models.DefaultWorkspaceID
	const ws2 = "ws_second"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Second"}); err != nil {
		t.Fatalf("ensure second workspace: %v", err)
	}

	if err := s.CreateUser(ctx, models.User{ID: "usr_1", WorkspaceID: ws1, Email: "same@example.com", Role: "admin"}); err != nil {
		t.Fatalf("create user ws1: %v", err)
	}
	if err := s.CreateUser(ctx, models.User{ID: "usr_2", WorkspaceID: ws2, Email: "same@example.com", Role: "admin"}); err != nil {
		t.Fatalf("create same email in ws2: %v", err)
	}
	u1, err := s.GetUserByEmail(ctx, ws1, "same@example.com")
	if err != nil || u1.ID != "usr_1" {
		t.Fatalf("get user ws1 = %+v, %v", u1, err)
	}
	u2, err := s.GetUserByEmail(ctx, ws2, "same@example.com")
	if err != nil || u2.ID != "usr_2" {
		t.Fatalf("get user ws2 = %+v, %v", u2, err)
	}
	if err := s.CreateUser(ctx, models.User{WorkspaceID: ws1, Email: "same@example.com"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate user email error = %v, want ErrConflict", err)
	}

	if err := s.CreateAPIKey(ctx, models.APIKey{ID: "key_1", WorkspaceID: ws1, Name: "one", KeyHash: "hash-1", Scopes: []string{"read"}}); err != nil {
		t.Fatalf("create key ws1: %v", err)
	}
	if err := s.CreateAPIKey(ctx, models.APIKey{ID: "key_2", WorkspaceID: ws2, Name: "two", KeyHash: "hash-2"}); err != nil {
		t.Fatalf("create key ws2: %v", err)
	}
	k2, err := s.GetAPIKeyByHash(ctx, "hash-2")
	if err != nil || k2.WorkspaceID != ws2 {
		t.Fatalf("get key by hash = %+v, %v", k2, err)
	}
	keys, err := s.ListAPIKeys(ctx, ws1)
	if err != nil || len(keys) != 1 || keys[0].ID != "key_1" {
		t.Fatalf("list keys ws1 = %+v, %v", keys, err)
	}

	mustHost(t, s, ws1, "host_1", "alpha")
	mustHost(t, s, ws2, "host_2", "beta")

	if _, err := s.GetHost(ctx, ws2, "host_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace get host error = %v, want ErrNotFound", err)
	}
	hosts, err := s.ListHosts(ctx, ws2)
	if err != nil || len(hosts) != 1 || hosts[0].ID != "host_2" {
		t.Fatalf("list hosts ws2 = %+v, %v", hosts, err)
	}
	if hosts[0].IPs == nil || hosts[0].Tags == nil {
		t.Fatalf("host JSON fields were not initialized: %+v", hosts[0])
	}

	if err := s.UpsertHost(ctx, models.Host{ID: "host_1", WorkspaceID: ws2, Hostname: "hijack"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("cross-workspace upsert host error = %v, want ErrConflict", err)
	}
	if err := s.UpdateHostHeartbeat(ctx, ws2, "host_1", ts(2026, 1, 1, 0, 0, 0), models.HostStatusOffline); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace heartbeat error = %v, want ErrNotFound", err)
	}
	if err := s.DeleteHost(ctx, ws2, "host_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace delete host error = %v, want ErrNotFound", err)
	}

	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_1", WorkspaceID: ws1, HostID: "host_1", CollectedAt: ts(2026, 1, 1, 0, 0, 0)}); err != nil {
		t.Fatalf("create snapshot ws1: %v", err)
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_2", WorkspaceID: ws2, HostID: "host_2", CollectedAt: ts(2026, 1, 1, 0, 0, 0)}); err != nil {
		t.Fatalf("create snapshot ws2: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws2, "snap_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace get snapshot error = %v, want ErrNotFound", err)
	}
	snap1, err := s.GetSnapshot(ctx, ws1, "snap_1")
	if err != nil {
		t.Fatalf("get snapshot ws1: %v", err)
	}
	if snap1.Facts.Ports == nil || snap1.Facts.Packages == nil || snap1.Facts.Host.IPs == nil || snap1.Facts.Firewall.Rules == nil {
		t.Fatalf("snapshot facts not initialized: %+v", snap1.Facts)
	}

	now := ts(2026, 2, 1, 0, 0, 0)
	ws1Findings, err := s.ReplaceHostFindings(ctx, ws1, "host_1", []models.Finding{{Fingerprint: "shared-fp", Title: "ws1 finding", Severity: models.SeverityHigh}}, now)
	if err != nil || len(ws1Findings) != 1 {
		t.Fatalf("replace findings ws1 = %+v, %v", ws1Findings, err)
	}
	ws2Findings, err := s.ReplaceHostFindings(ctx, ws2, "host_2", []models.Finding{{Fingerprint: "shared-fp", Title: "ws2 finding", Severity: models.SeverityHigh}}, now)
	if err != nil || len(ws2Findings) != 1 {
		t.Fatalf("replace findings ws2 = %+v, %v", ws2Findings, err)
	}
	list1, err := s.ListFindings(ctx, ws1, store.FindingFilter{})
	if err != nil || len(list1) != 1 || list1[0].Hostname != "alpha" {
		t.Fatalf("list findings ws1 = %+v, %v", list1, err)
	}
	list2, err := s.ListFindings(ctx, ws2, store.FindingFilter{})
	if err != nil || len(list2) != 1 || list2[0].Hostname != "beta" {
		t.Fatalf("list findings ws2 = %+v, %v", list2, err)
	}
	if _, err := s.GetFinding(ctx, ws1, ws2Findings[0].ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace get finding error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetFinding(ctx, ws2, ws1Findings[0].ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace get finding error = %v, want ErrNotFound", err)
	}

	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{ID: "chan_1", WorkspaceID: ws1, Name: "one", Type: models.AlertChannelDiscord, MinSeverity: models.SeverityHigh}); err != nil {
		t.Fatalf("create channel ws1: %v", err)
	}
	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{ID: "chan_2", WorkspaceID: ws2, Name: "two", Type: models.AlertChannelSlack, MinSeverity: models.SeverityLow}); err != nil {
		t.Fatalf("create channel ws2: %v", err)
	}
	if _, err := s.GetAlertChannel(ctx, ws2, "chan_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace get channel error = %v, want ErrNotFound", err)
	}
	channels, err := s.ListAlertChannels(ctx, ws2)
	if err != nil || len(channels) != 1 || channels[0].ID != "chan_2" {
		t.Fatalf("list channels ws2 = %+v, %v", channels, err)
	}
	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{ID: "chan_1", WorkspaceID: ws2, Name: "hijack", Type: models.AlertChannelWebhook}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("cross-workspace upsert channel error = %v, want ErrConflict", err)
	}

	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws2, Fingerprint: "shared-fp", Reason: "noise"}); err != nil {
		t.Fatalf("upsert suppression ws2: %v", err)
	}
	sups1, err := s.ListSuppressions(ctx, ws1)
	if err != nil || len(sups1) != 0 {
		t.Fatalf("list suppressions ws1 = %+v, %v", sups1, err)
	}
	ws1Finding, err := s.GetFindingByFingerprint(ctx, ws1, "shared-fp")
	if err != nil || ws1Finding.Status != models.FindingStatusOpen {
		t.Fatalf("ws1 finding affected by ws2 suppression: %+v, %v", ws1Finding, err)
	}
	ws2Finding, err := s.GetFindingByFingerprint(ctx, ws2, "shared-fp")
	if err != nil || ws2Finding.Status != models.FindingStatusSuppressed {
		t.Fatalf("ws2 finding not suppressed: %+v, %v", ws2Finding, err)
	}

	driftEvents := []models.DriftEvent{
		{ID: "drift_1", WorkspaceID: ws1, HostID: "host_1", Kind: "port_opened", Severity: models.SeverityHigh, Title: "opened", CreatedAt: now},
		{ID: "drift_2", WorkspaceID: ws2, HostID: "host_2", Kind: "port_closed", Severity: models.SeverityLow, Title: "closed", CreatedAt: now},
	}
	if err := s.CreateDriftEvents(ctx, driftEvents); err != nil {
		t.Fatalf("create drift events: %v", err)
	}
	ws1Drift, err := s.ListDriftEvents(ctx, ws1, "", 0)
	if err != nil || len(ws1Drift) != 1 || ws1Drift[0].ID != "drift_1" || ws1Drift[0].Hostname != "alpha" {
		t.Fatalf("list drift ws1 = %+v, %v", ws1Drift, err)
	}
	ws2Drift, err := s.ListDriftEvents(ctx, ws2, "host_2", 10)
	if err != nil || len(ws2Drift) != 1 || ws2Drift[0].ID != "drift_2" {
		t.Fatalf("list drift ws2 = %+v, %v", ws2Drift, err)
	}

	if err := s.DeleteHost(ctx, ws1, "host_1"); err != nil {
		t.Fatalf("delete host: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws1, "snap_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("snapshot after delete host error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetFinding(ctx, ws1, ws1Findings[0].ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("finding after delete host error = %v, want ErrNotFound", err)
	}
	ws1Drift, err = s.ListDriftEvents(ctx, ws1, "", 0)
	if err != nil || len(ws1Drift) != 0 {
		t.Fatalf("drift after delete host = %+v, %v", ws1Drift, err)
	}
	if err := s.DeleteHost(ctx, ws1, "host_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete host error = %v, want ErrNotFound", err)
	}
}

func findFingerprint(t *testing.T, findings []models.Finding, fingerprint string) models.Finding {
	t.Helper()
	for _, f := range findings {
		if f.Fingerprint == fingerprint {
			return f
		}
	}
	t.Fatalf("fingerprint %q missing from %d findings", fingerprint, len(findings))
	return models.Finding{}
}

func TestReplaceHostFindings(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	t0 := ts(2026, 1, 1, 10, 0, 0)
	t1 := ts(2026, 1, 2, 10, 0, 0)
	t2 := ts(2026, 1, 3, 10, 0, 0)

	first := []models.Finding{
		{Fingerprint: "fp-1", Title: "first", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-2", Title: "second", Severity: models.SeverityLow, Category: models.CategoryCVE},
	}
	out, err := s.ReplaceHostFindings(ctx, ws, "host_1", first, t0)
	if err != nil {
		t.Fatalf("replace initial findings: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("initial findings = %d, want 2", len(out))
	}
	fp1 := findFingerprint(t, out, "fp-1")
	fp2 := findFingerprint(t, out, "fp-2")
	if fp1.ID == "" || fp2.ID == "" || fp1.ID == fp2.ID {
		t.Fatalf("unexpected generated IDs: %q %q", fp1.ID, fp2.ID)
	}
	for _, f := range out {
		if f.Status != models.FindingStatusOpen {
			t.Fatalf("initial status = %q, want open", f.Status)
		}
		if f.WorkspaceID != ws || f.HostID != "host_1" {
			t.Fatalf("initial scoping = %q/%q", f.WorkspaceID, f.HostID)
		}
		assertTime(t, "first seen initial", f.FirstSeenAt, t0)
		assertTime(t, "last seen initial", f.LastSeenAt, t0)
		if f.ToxicFactors == nil || f.CVEIDs == nil {
			t.Fatalf("list fields not initialized: %+v", f)
		}
	}

	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, Fingerprint: "fp-1", Reason: "accepted", CreatedBy: "tester"}); err != nil {
		t.Fatalf("upsert suppression: %v", err)
	}

	next := []models.Finding{
		{Fingerprint: "fp-1", Title: "first updated", Severity: models.SeverityCritical, Category: models.CategoryExposure},
		{Fingerprint: "fp-3", Title: "third", Severity: models.SeverityMedium, Category: models.CategoryDocker},
	}
	out, err = s.ReplaceHostFindings(ctx, ws, "host_1", next, t1)
	if err != nil {
		t.Fatalf("replace second findings: %v", err)
	}
	updated := findFingerprint(t, out, "fp-1")
	if updated.ID != fp1.ID {
		t.Fatalf("preserved ID = %q, want %q", updated.ID, fp1.ID)
	}
	if updated.Title != "first updated" || updated.Severity != models.SeverityCritical {
		t.Fatalf("finding fields not updated: %+v", updated)
	}
	assertTime(t, "first seen preserved", updated.FirstSeenAt, t0)
	assertTime(t, "last seen updated", updated.LastSeenAt, t1)
	if updated.Status != models.FindingStatusSuppressed || updated.Suppression == nil {
		t.Fatalf("finding not suppressed: %+v", updated)
	}
	fp3 := findFingerprint(t, out, "fp-3")
	if fp3.ID == "" || fp3.ID == fp1.ID || fp3.Status != models.FindingStatusOpen {
		t.Fatalf("unexpected third finding: %+v", fp3)
	}
	assertTime(t, "third first seen", fp3.FirstSeenAt, t1)

	resolved, err := s.GetFindingByFingerprint(ctx, ws, "fp-2")
	if err != nil {
		t.Fatalf("get resolved finding: %v", err)
	}
	if resolved.Status != models.FindingStatusResolved || resolved.ResolvedAt == nil {
		t.Fatalf("vanished finding not resolved: %+v", resolved)
	}
	assertTime(t, "resolved at", *resolved.ResolvedAt, t1)
	assertTime(t, "resolved first seen", resolved.FirstSeenAt, t0)

	reopen := []models.Finding{
		{Fingerprint: "fp-1", Title: "first", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-2", Title: "second", Severity: models.SeverityLow, Category: models.CategoryCVE},
		{Fingerprint: "fp-3", Title: "third", Severity: models.SeverityMedium, Category: models.CategoryDocker},
	}
	out, err = s.ReplaceHostFindings(ctx, ws, "host_1", reopen, t2)
	if err != nil {
		t.Fatalf("replace third findings: %v", err)
	}
	reopened := findFingerprint(t, out, "fp-2")
	if reopened.ID != fp2.ID {
		t.Fatalf("reopened ID = %q, want %q", reopened.ID, fp2.ID)
	}
	if reopened.Status != models.FindingStatusOpen || reopened.ResolvedAt != nil {
		t.Fatalf("finding did not reopen: %+v", reopened)
	}
	assertTime(t, "reopened first seen", reopened.FirstSeenAt, t2)
	assertTime(t, "reopened last seen", reopened.LastSeenAt, t2)

	got, err := s.GetFindingByFingerprint(ctx, ws, "fp-1")
	if err != nil {
		t.Fatalf("get suppressed finding: %v", err)
	}
	if got.Hostname != "alpha" || got.Suppression == nil || got.Status != models.FindingStatusSuppressed {
		t.Fatalf("unexpected suppressed finding: %+v", got)
	}

	if err := s.DeleteSuppressionByFingerprint(ctx, ws, "fp-1"); err != nil {
		t.Fatalf("delete suppression: %v", err)
	}
	got, err = s.GetFinding(ctx, ws, fp1.ID)
	if err != nil {
		t.Fatalf("get finding after suppression delete: %v", err)
	}
	if got.Status != models.FindingStatusOpen || got.Suppression != nil {
		t.Fatalf("finding still suppressed after delete: %+v", got)
	}
}

func TestReplaceHostFindingsPreservesLogs(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	t0 := ts(2026, 1, 1, 10, 0, 0)
	t1 := ts(2026, 1, 2, 10, 0, 0)

	if _, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-scan-old", Title: "old scan finding", Severity: models.SeverityHigh, Category: models.CategoryExposure},
	}, t0); err != nil {
		t.Fatalf("seed scan finding: %v", err)
	}
	if _, err := s.UpsertFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-log", Title: "ssh brute-force", Severity: models.SeverityHigh, Category: models.CategoryLogs},
	}, t0); err != nil {
		t.Fatalf("upsert log finding: %v", err)
	}

	if _, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-scan-new", Title: "new scan finding", Severity: models.SeverityLow, Category: models.CategoryExposure},
	}, t1); err != nil {
		t.Fatalf("replace findings: %v", err)
	}

	logFinding, err := s.GetFindingByFingerprint(ctx, ws, "fp-log")
	if err != nil {
		t.Fatalf("get log finding: %v", err)
	}
	if logFinding.Status != models.FindingStatusOpen || logFinding.ResolvedAt != nil {
		t.Fatalf("log finding resolved by snapshot replace: %+v", logFinding)
	}
	assertTime(t, "log first seen", logFinding.FirstSeenAt, t0)

	scanOld, err := s.GetFindingByFingerprint(ctx, ws, "fp-scan-old")
	if err != nil {
		t.Fatalf("get omitted scan finding: %v", err)
	}
	if scanOld.Status != models.FindingStatusResolved || scanOld.ResolvedAt == nil {
		t.Fatalf("omitted scan finding not resolved: %+v", scanOld)
	}
	assertTime(t, "scan resolved at", *scanOld.ResolvedAt, t1)
}

func TestReplaceHostFindingsPreservesRuntime(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	t0 := ts(2026, 1, 1, 10, 0, 0)
	t1 := ts(2026, 1, 2, 10, 0, 0)

	if _, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-scan-old", Title: "old scan finding", Severity: models.SeverityHigh, Category: models.CategoryExposure},
	}, t0); err != nil {
		t.Fatalf("seed scan finding: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: "host_1", Fingerprint: "fp-runtime-sup", Reason: "accepted", CreatedBy: "tester"}); err != nil {
		t.Fatalf("upsert suppression: %v", err)
	}
	if _, err := s.UpsertFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-log", Title: "ssh brute-force", Severity: models.SeverityHigh, Category: models.CategoryLogs},
		{Fingerprint: "fp-runtime-open", Title: "reverse shell exec", Severity: models.SeverityCritical, Category: models.CategoryRuntime},
		{Fingerprint: "fp-runtime-sup", Title: "suspicious connect", Severity: models.SeverityMedium, Category: models.CategoryRuntime},
	}, t0); err != nil {
		t.Fatalf("upsert non-snapshot findings: %v", err)
	}

	if _, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-scan-new", Title: "new scan finding", Severity: models.SeverityLow, Category: models.CategoryExposure},
	}, t1); err != nil {
		t.Fatalf("replace findings: %v", err)
	}

	runtimeOpen, err := s.GetFindingByFingerprint(ctx, ws, "fp-runtime-open")
	if err != nil {
		t.Fatalf("get open runtime finding: %v", err)
	}
	if runtimeOpen.Status != models.FindingStatusOpen || runtimeOpen.ResolvedAt != nil {
		t.Fatalf("runtime finding resolved by snapshot replace: %+v", runtimeOpen)
	}
	assertTime(t, "runtime first seen", runtimeOpen.FirstSeenAt, t0)

	logFinding, err := s.GetFindingByFingerprint(ctx, ws, "fp-log")
	if err != nil {
		t.Fatalf("get log finding: %v", err)
	}
	if logFinding.Status != models.FindingStatusOpen || logFinding.ResolvedAt != nil {
		t.Fatalf("log finding resolved by snapshot replace: %+v", logFinding)
	}

	runtimeSup, err := s.GetFindingByFingerprint(ctx, ws, "fp-runtime-sup")
	if err != nil {
		t.Fatalf("get suppressed runtime finding: %v", err)
	}
	if runtimeSup.Status != models.FindingStatusSuppressed || runtimeSup.ResolvedAt != nil {
		t.Fatalf("suppressed runtime finding resolved by snapshot replace: %+v", runtimeSup)
	}

	scanOld, err := s.GetFindingByFingerprint(ctx, ws, "fp-scan-old")
	if err != nil {
		t.Fatalf("get omitted scan finding: %v", err)
	}
	if scanOld.Status != models.FindingStatusResolved || scanOld.ResolvedAt == nil {
		t.Fatalf("omitted scan finding not resolved: %+v", scanOld)
	}
	assertTime(t, "scan resolved at", *scanOld.ResolvedAt, t1)

	sensor := &models.RuntimeSensorStatus{
		Enabled:        true,
		Active:         true,
		Mode:           models.RuntimeModeCoreEBPF,
		KernelVersion:  "6.6.0",
		BTFAvailable:   true,
		ProbesAttached: []string{"sys_enter_execve", "tcp_connect"},
		EventsCaptured: 42,
		EventsDropped:  3,
		UpdatedAt:      t0,
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_rt", WorkspaceID: ws, HostID: "host_1", CollectedAt: t0,
		Facts: models.SnapshotFacts{RuntimeSensor: sensor},
	}); err != nil {
		t.Fatalf("create snapshot with runtime sensor: %v", err)
	}
	snap, err := s.GetSnapshot(ctx, ws, "snap_rt")
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if snap.Facts.RuntimeSensor == nil {
		t.Fatalf("runtime sensor not persisted")
	}
	got := snap.Facts.RuntimeSensor
	if got.Mode != sensor.Mode || !got.Active || got.EventsCaptured != sensor.EventsCaptured || got.EventsDropped != sensor.EventsDropped {
		t.Fatalf("runtime sensor round-trip mismatch: %+v", got)
	}
	if len(got.ProbesAttached) != len(sensor.ProbesAttached) {
		t.Fatalf("probes attached = %v, want %v", got.ProbesAttached, sensor.ProbesAttached)
	}
}

func TestSuppressionStatusSync(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	mustHost(t, s, ws, "host_2", "beta")

	now := ts(2026, 3, 1, 0, 0, 0)
	host1Findings, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{{Fingerprint: "fp-x", Title: "x"}}, now)
	if err != nil {
		t.Fatalf("replace host_1: %v", err)
	}
	host2Findings, err := s.ReplaceHostFindings(ctx, ws, "host_2", []models.Finding{{Fingerprint: "fp-x", Title: "x"}}, now)
	if err != nil {
		t.Fatalf("replace host_2: %v", err)
	}

	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, Fingerprint: "fp-x", Reason: "global"}); err != nil {
		t.Fatalf("upsert global suppression: %v", err)
	}
	suppressed, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusSuppressed})
	if err != nil || len(suppressed) != 2 {
		t.Fatalf("suppressed findings = %+v, %v", suppressed, err)
	}
	for _, f := range suppressed {
		if f.Suppression == nil {
			t.Fatalf("missing attached suppression: %+v", f)
		}
	}

	if err := s.DeleteSuppressionByFingerprint(ctx, ws, "fp-x"); err != nil {
		t.Fatalf("delete global suppression: %v", err)
	}
	open, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusOpen})
	if err != nil || len(open) != 2 {
		t.Fatalf("open findings after delete = %+v, %v", open, err)
	}
	for _, f := range open {
		if f.Suppression != nil {
			t.Fatalf("suppression still attached after delete: %+v", f)
		}
	}

	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: "host_1", Fingerprint: "fp-x", Reason: "host only"}); err != nil {
		t.Fatalf("upsert host suppression: %v", err)
	}
	suppressed, err = s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusSuppressed})
	if err != nil || len(suppressed) != 1 || suppressed[0].HostID != "host_1" {
		t.Fatalf("host-scoped suppressed findings = %+v, %v", suppressed, err)
	}
	host2, err := s.GetFinding(ctx, ws, host2Findings[0].ID)
	if err != nil {
		t.Fatalf("get host_2 finding: %v", err)
	}
	if host2.Status != models.FindingStatusOpen {
		t.Fatalf("host_2 unexpectedly suppressed: %+v", host2)
	}
	host1, err := s.GetFinding(ctx, ws, host1Findings[0].ID)
	if err != nil {
		t.Fatalf("get host_1 finding: %v", err)
	}
	if host1.Status != models.FindingStatusSuppressed || host1.Suppression == nil {
		t.Fatalf("host_1 not suppressed: %+v", host1)
	}

	if err := s.DeleteSuppressionByFingerprint(ctx, ws, "fp-x"); err != nil {
		t.Fatalf("delete host suppression: %v", err)
	}

	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO suppressions(id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		"sup_expired", ws, "", "fp-expired", "expired", "tester", formatTime(now.Add(-time.Hour)), formatTime(now.Add(-2*time.Hour))); err != nil {
		t.Fatalf("insert expired suppression: %v", err)
	}
	out, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{{Fingerprint: "fp-expired", Title: "expired"}}, now)
	if err != nil {
		t.Fatalf("replace expired suppression finding: %v", err)
	}
	if out[0].Status != models.FindingStatusOpen || out[0].Suppression != nil {
		t.Fatalf("expired suppression applied: %+v", out[0])
	}
}

func TestEnrollmentTokens(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws1 = models.DefaultWorkspaceID
	const ws2 = "ws_second"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Second"}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}

	expires := ts(2026, 4, 1, 0, 0, 0)
	tok := models.EnrollmentToken{WorkspaceID: ws1, Label: "laptop", TokenHash: "tok-hash-1", TokenPrefix: "vf_enr_abc", ExpiresAt: expires}
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("create token: %v", err)
	}
	got, err := s.GetEnrollmentTokenByHash(ctx, "tok-hash-1")
	if err != nil {
		t.Fatalf("get token by hash: %v", err)
	}
	if got.ID == "" || got.CreatedAt.IsZero() || got.WorkspaceID != ws1 {
		t.Fatalf("token defaults not applied: %+v", got)
	}
	assertTime(t, "token expires", got.ExpiresAt, expires)

	if err := s.CreateEnrollmentToken(ctx, models.EnrollmentToken{WorkspaceID: ws2, Label: "server", TokenHash: "tok-hash-2", TokenPrefix: "vf_enr_def", ExpiresAt: expires}); err != nil {
		t.Fatalf("create token ws2: %v", err)
	}
	list, err := s.ListEnrollmentTokens(ctx, ws1)
	if err != nil || len(list) != 1 || list[0].TokenHash != "tok-hash-1" {
		t.Fatalf("list tokens ws1 = %+v, %v", list, err)
	}
	usedAt := ts(2026, 3, 15, 12, 0, 0)
	if err := s.MarkEnrollmentTokenUsed(ctx, ws1, got.ID, "host_1", usedAt); err != nil {
		t.Fatalf("mark token used: %v", err)
	}
	got, err = s.GetEnrollmentTokenByHash(ctx, "tok-hash-1")
	if err != nil {
		t.Fatalf("get used token: %v", err)
	}
	if got.UsedAt == nil || got.UsedByHost != "host_1" {
		t.Fatalf("token usage not recorded: %+v", got)
	}
	assertTime(t, "token used at", *got.UsedAt, usedAt)

	if err := s.MarkEnrollmentTokenUsed(ctx, ws2, got.ID, "host_2", usedAt); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace mark used error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetEnrollmentTokenByHash(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing token error = %v, want ErrNotFound", err)
	}
}

func TestAlertChannelsEventsAndCooldown(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws1 = models.DefaultWorkspaceID
	const ws2 = "ws_second"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Second"}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	mustHost(t, s, ws1, "host_1", "alpha")

	channel := models.AlertChannel{
		ID:          "chan_primary",
		WorkspaceID: ws1,
		Name:        "Primary Discord",
		Type:        models.AlertChannelDiscord,
		Enabled:     true,
		MinSeverity: models.SeverityHigh,
		Config:      map[string]string{"webhook_url": "https://example.invalid/hook"},
	}
	if err := s.UpsertAlertChannel(ctx, channel); err != nil {
		t.Fatalf("upsert channel: %v", err)
	}
	got, err := s.GetAlertChannel(ctx, ws1, channel.ID)
	if err != nil {
		t.Fatalf("get channel: %v", err)
	}
	if got.ID == "" || got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatalf("channel defaults not applied: %+v", got)
	}
	if got.Config["webhook_url"] != "https://example.invalid/hook" || !got.Enabled {
		t.Fatalf("channel config not persisted: %+v", got)
	}

	channel.Name = "Renamed"
	channel.Enabled = false
	if err := s.UpsertAlertChannel(ctx, channel); err != nil {
		t.Fatalf("update channel: %v", err)
	}
	got, err = s.GetAlertChannel(ctx, ws1, channel.ID)
	if err != nil {
		t.Fatalf("get updated channel: %v", err)
	}
	if got.Name != "Renamed" || got.Enabled {
		t.Fatalf("channel not updated: %+v", got)
	}

	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{WorkspaceID: ws2, Name: "Slack", Type: models.AlertChannelSlack, MinSeverity: models.SeverityLow}); err != nil {
		t.Fatalf("upsert channel ws2: %v", err)
	}
	list, err := s.ListAlertChannels(ctx, ws1)
	if err != nil || len(list) != 1 || list[0].ID != channel.ID {
		t.Fatalf("list channels ws1 = %+v, %v", list, err)
	}

	t1 := ts(2026, 5, 1, 0, 0, 0)
	t2 := ts(2026, 5, 1, 1, 0, 0)
	t3 := ts(2026, 5, 1, 2, 0, 0)
	t4 := ts(2026, 5, 1, 3, 0, 0)

	last, err := s.GetLastAlertSentAt(ctx, ws1, channel.ID, "fp-alert")
	if err != nil || last != nil {
		t.Fatalf("initial cooldown lookup = %v, %v", last, err)
	}

	events := []models.AlertEvent{
		{WorkspaceID: ws1, ChannelID: channel.ID, HostID: "host_1", Fingerprint: "fp-alert", Severity: models.SeverityHigh, Title: "one", Status: "sent", SentAt: t1},
		{WorkspaceID: ws1, ChannelID: channel.ID, HostID: "host_1", Fingerprint: "fp-alert", Severity: models.SeverityHigh, Title: "two", Status: "sent", SentAt: t2},
		{WorkspaceID: ws1, ChannelID: channel.ID, HostID: "host_1", Fingerprint: "fp-alert", Severity: models.SeverityHigh, Title: "failed", Status: "failed", SentAt: t4},
		{WorkspaceID: ws1, ChannelID: channel.ID, HostID: "host_1", Fingerprint: "fp-other", Severity: models.SeverityLow, Title: "other", Status: "sent", SentAt: t3},
	}
	for _, ev := range events {
		if err := s.CreateAlertEvent(ctx, ev); err != nil {
			t.Fatalf("create alert event: %v", err)
		}
	}

	last, err = s.GetLastAlertSentAt(ctx, ws1, channel.ID, "fp-alert")
	if err != nil || last == nil {
		t.Fatalf("cooldown lookup = %v, %v", last, err)
	}
	assertTime(t, "last alert sent", *last, t2)

	if last, err := s.GetLastAlertSentAt(ctx, ws2, channel.ID, "fp-alert"); err != nil || last != nil {
		t.Fatalf("cross-workspace cooldown lookup = %v, %v", last, err)
	}

	eventsOut, err := s.ListAlertEvents(ctx, ws1, 10)
	if err != nil || len(eventsOut) != 4 {
		t.Fatalf("list alert events = %+v, %v", eventsOut, err)
	}
	for _, ev := range eventsOut {
		if ev.ChannelName != "Renamed" || ev.Hostname != "alpha" {
			t.Fatalf("alert event joins missing: %+v", ev)
		}
	}
	if !eventsOut[0].SentAt.Equal(t4) || !eventsOut[1].SentAt.Equal(t3) {
		t.Fatalf("alert events not ordered by sent_at desc: %+v", eventsOut)
	}
	limited, err := s.ListAlertEvents(ctx, ws1, 2)
	if err != nil || len(limited) != 2 {
		t.Fatalf("limited alert events = %+v, %v", limited, err)
	}

	if err := s.DeleteAlertChannel(ctx, ws1, channel.ID); err != nil {
		t.Fatalf("delete channel: %v", err)
	}
	if _, err := s.GetAlertChannel(ctx, ws1, channel.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted channel lookup error = %v, want ErrNotFound", err)
	}
	if err := s.DeleteAlertChannel(ctx, ws1, channel.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second channel delete error = %v, want ErrNotFound", err)
	}
}

func TestListFindingsFilters(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	mustHost(t, s, ws, "host_2", "beta")

	now := ts(2026, 6, 1, 0, 0, 0)
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-crit", Title: "Critical SSH exposure", Description: "root login enabled", RuleID: "ssh-root", Service: "ssh", Severity: models.SeverityCritical, Category: models.CategorySSH, CVEIDs: []string{"CVE-2026-0001"}},
		{Fingerprint: "fp-high", Title: "High firewall gap", Severity: models.SeverityHigh, Category: models.CategoryFirewall},
	}, now); err != nil {
		t.Fatalf("replace host_1 findings: %v", err)
	}
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_2", []models.Finding{
		{Fingerprint: "fp-low", Title: "Low docker note", Severity: models.SeverityLow, Category: models.CategoryDocker},
	}, now); err != nil {
		t.Fatalf("replace host_2 findings: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, Fingerprint: "fp-low", Reason: "known"}); err != nil {
		t.Fatalf("suppress fp-low: %v", err)
	}

	bySeverity, err := s.ListFindings(ctx, ws, store.FindingFilter{Severity: models.SeverityHigh})
	if err != nil || len(bySeverity) != 1 || bySeverity[0].Fingerprint != "fp-high" {
		t.Fatalf("severity filter = %+v, %v", bySeverity, err)
	}
	byStatus, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusSuppressed})
	if err != nil || len(byStatus) != 1 || byStatus[0].Fingerprint != "fp-low" {
		t.Fatalf("status filter = %+v, %v", byStatus, err)
	}
	byCategory, err := s.ListFindings(ctx, ws, store.FindingFilter{Category: models.CategoryDocker})
	if err != nil || len(byCategory) != 1 || byCategory[0].Fingerprint != "fp-low" {
		t.Fatalf("category filter = %+v, %v", byCategory, err)
	}
	byHost, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_1"})
	if err != nil || len(byHost) != 2 {
		t.Fatalf("host filter = %+v, %v", byHost, err)
	}
	byQueryTitle, err := s.ListFindings(ctx, ws, store.FindingFilter{Query: "ssh"})
	if err != nil || len(byQueryTitle) != 1 || byQueryTitle[0].Fingerprint != "fp-crit" {
		t.Fatalf("query title filter = %+v, %v", byQueryTitle, err)
	}
	byQueryCVE, err := s.ListFindings(ctx, ws, store.FindingFilter{Query: "cve-2026"})
	if err != nil || len(byQueryCVE) != 1 || byQueryCVE[0].Fingerprint != "fp-crit" {
		t.Fatalf("query cve filter = %+v, %v", byQueryCVE, err)
	}
	if byQueryCVE[0].Hostname != "alpha" {
		t.Fatalf("hostname not joined: %+v", byQueryCVE[0])
	}

	ordered, err := s.ListFindings(ctx, ws, store.FindingFilter{})
	if err != nil || len(ordered) != 3 {
		t.Fatalf("ordered findings = %+v, %v", ordered, err)
	}
	if ordered[0].Severity != models.SeverityCritical || ordered[1].Severity != models.SeverityHigh || ordered[2].Severity != models.SeverityLow {
		t.Fatalf("findings not ordered by severity: %+v", ordered)
	}
	limited, err := s.ListFindings(ctx, ws, store.FindingFilter{Limit: 1})
	if err != nil || len(limited) != 1 || limited[0].Fingerprint != "fp-crit" {
		t.Fatalf("limited findings = %+v, %v", limited, err)
	}
}

func TestMarkEnrollmentTokenUsedIsSingleUse(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	tok := models.EnrollmentToken{WorkspaceID: ws, Label: "laptop", TokenHash: "tok-single", TokenPrefix: "vf_enr_single", ExpiresAt: ts(2027, 1, 1, 0, 0, 0)}
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("create token: %v", err)
	}
	got, err := s.GetEnrollmentTokenByHash(ctx, "tok-single")
	if err != nil {
		t.Fatalf("get token: %v", err)
	}

	usedAt := time.Now().UTC()
	if err := s.MarkEnrollmentTokenUsed(ctx, ws, got.ID, "host_1", usedAt); err != nil {
		t.Fatalf("first redemption: %v", err)
	}
	if err := s.MarkEnrollmentTokenUsed(ctx, ws, got.ID, "host_2", usedAt); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second redemption error = %v, want ErrConflict", err)
	}

	after, err := s.GetEnrollmentTokenByHash(ctx, "tok-single")
	if err != nil {
		t.Fatalf("get token after redemption: %v", err)
	}
	if after.UsedByHost != "host_1" {
		t.Fatalf("token holder overwritten: %+v", after)
	}
}

func TestExpiredSuppressionReadNormalization(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	now := time.Now().UTC()
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{{Fingerprint: "fp-stale", Title: "stale"}}, now); err != nil {
		t.Fatalf("replace findings: %v", err)
	}
	expires := now.Add(time.Hour)
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, Fingerprint: "fp-stale", Reason: "temporary", ExpiresAt: &expires}); err != nil {
		t.Fatalf("upsert suppression: %v", err)
	}

	filtered, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusSuppressed})
	if err != nil || len(filtered) != 1 {
		t.Fatalf("suppressed before expiry = %+v, %v", filtered, err)
	}

	if _, err := s.db.ExecContext(ctx,
		`UPDATE suppressions SET expires_at = ? WHERE workspace_id = ? AND fingerprint = ?`,
		formatTime(now.Add(-time.Minute)), ws, "fp-stale"); err != nil {
		t.Fatalf("expire suppression: %v", err)
	}

	open, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusOpen})
	if err != nil || len(open) != 1 || open[0].Status != models.FindingStatusOpen || open[0].Suppression != nil {
		t.Fatalf("open after expiry = %+v, %v", open, err)
	}
	if suppressed, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusSuppressed}); err != nil || len(suppressed) != 0 {
		t.Fatalf("stale suppressed results = %+v, %v", suppressed, err)
	}

	byID, err := s.GetFinding(ctx, ws, open[0].ID)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if byID.Status != models.FindingStatusOpen || byID.Suppression != nil {
		t.Fatalf("get finding after expiry = %+v", byID)
	}
	byFingerprint, err := s.GetFindingByFingerprint(ctx, ws, "fp-stale")
	if err != nil {
		t.Fatalf("get finding by fingerprint: %v", err)
	}
	if byFingerprint.Status != models.FindingStatusOpen || byFingerprint.Suppression != nil {
		t.Fatalf("get fingerprint after expiry = %+v", byFingerprint)
	}
}

func TestReplaceHostFindingsDeduplicatesFingerprints(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	now := ts(2026, 7, 1, 0, 0, 0)
	out, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-dup", Title: "first", Severity: models.SeverityLow},
		{Fingerprint: "fp-other", Title: "other", Severity: models.SeverityMedium},
		{Fingerprint: "fp-dup", Title: "last", Severity: models.SeverityHigh},
	}, now)
	if err != nil {
		t.Fatalf("replace findings: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("deduplicated findings = %d, want 2", len(out))
	}
	dup := findFingerprint(t, out, "fp-dup")
	if dup.Title != "last" || dup.Severity != models.SeverityHigh {
		t.Fatalf("last duplicate did not win: %+v", dup)
	}

	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE workspace_id = ? AND host_id = ?`, ws, "host_1").Scan(&count); err != nil {
		t.Fatalf("count findings: %v", err)
	}
	if count != 2 {
		t.Fatalf("stored findings = %d, want 2", count)
	}
}

func TestCreateSnapshotMaterializesInventory(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	collected := ts(2026, 8, 1, 9, 0, 0)
	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.1", Arch: "amd64", Ecosystem: "deb", Manager: "apt"},
			{Name: "", Version: "skip-me"},
		},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "web", Image: "nginx:1.25", Name: "lodash", Version: "4.17.21", Ecosystem: "npm", Manager: "npm"},
		},
		Docker: models.DockerPosture{
			Available: true,
			Containers: []models.DockerContainer{
				{ID: "c1", Name: "web", Image: "nginx:1.25", State: "running", RunningAsRoot: true, Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}}},
				{ID: "c2", Name: "db", Image: "postgres:16", State: "running", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"}}},
				{ID: "c3", Name: "cache", Image: "redis:7", State: "running", Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 6379, ContainerPort: 6379, Protocol: "tcp"}}},
			},
		},
		Services: []models.ServiceInfo{
			{Unit: "ssh.service", ActiveState: "active", PID: 100, Process: "/usr/sbin/sshd"},
			{Unit: "node-app.service", ActiveState: "active", Process: "/usr/bin/node"},
			{Unit: "redis-server.service", ActiveState: "inactive"},
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 100, Process: "sshd", Public: true},
			{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "docker-proxy", Public: true, ContainerID: "c1", ContainerName: "web"},
			{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 3000, Process: "node", Public: false},
			{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 6379, Process: "redis-server", Public: false},
		},
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_1", WorkspaceID: ws, HostID: "host_1", CollectedAt: collected, Facts: facts}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}

	packages, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_1"})
	if err != nil || len(packages) != 2 {
		t.Fatalf("materialized packages = %+v, %v", packages, err)
	}
	if packages[0].Name != "lodash" || packages[0].Source != "container" || packages[0].ContainerName != "web" {
		t.Fatalf("unexpected container package: %+v", packages[0])
	}
	if packages[0].Hostname != "alpha" {
		t.Fatalf("hostname fallback not applied: %+v", packages[0])
	}
	if packages[1].Name != "openssl" || packages[1].Source != "host" || packages[1].Version != "3.0.1" {
		t.Fatalf("unexpected host package: %+v", packages[1])
	}
	assertTime(t, "package updated_at", packages[1].UpdatedAt, collected)

	containers, err := s.SearchInventoryContainers(ctx, ws, store.InventoryFilter{})
	if err != nil || len(containers) != 3 {
		t.Fatalf("materialized containers = %+v, %v", containers, err)
	}
	byName := map[string]models.InventoryContainer{}
	for _, c := range containers {
		byName[c.Name] = c
		if c.Ports == nil {
			t.Fatalf("container ports not initialized: %+v", c)
		}
	}
	if !byName["web"].Public {
		t.Fatalf("web container not public despite public matching socket: %+v", byName["web"])
	}
	if !byName["db"].Public || len(byName["db"].Ports) != 1 || byName["db"].Ports[0].HostIP != "0.0.0.0" {
		t.Fatalf("db container public/ports wrong: %+v", byName["db"])
	}
	if byName["cache"].Public {
		t.Fatalf("loopback container marked public: %+v", byName["cache"])
	}
	if !byName["web"].RunningAsRoot {
		t.Fatalf("container flags not persisted: %+v", byName["web"])
	}

	publicContainers, err := s.SearchInventoryContainers(ctx, ws, store.InventoryFilter{PublicOnly: true})
	if err != nil || len(publicContainers) != 2 {
		t.Fatalf("public containers = %+v, %v", publicContainers, err)
	}

	services, err := s.SearchInventoryServices(ctx, ws, store.InventoryFilter{})
	if err != nil || len(services) != 3 {
		t.Fatalf("materialized services = %+v, %v", services, err)
	}
	if services[0].UnitName != "ssh.service" || !services[0].Public || !services[0].Active {
		t.Fatalf("ssh service wrong: %+v", services[0])
	}
	if services[0].ProcessName != "sshd" || len(services[0].Ports) != 1 || services[0].Ports[0] != 22 {
		t.Fatalf("ssh service port correlation wrong: %+v", services[0])
	}
	if services[1].UnitName != "node-app.service" || len(services[1].Ports) != 1 || services[1].Ports[0] != 3000 {
		t.Fatalf("node service port correlation wrong: %+v", services[1])
	}
	if services[2].UnitName != "redis-server.service" || len(services[2].Ports) != 1 || services[2].Ports[0] != 6379 || services[2].Active {
		t.Fatalf("redis service unit correlation wrong: %+v", services[2])
	}
	publicServices, err := s.SearchInventoryServices(ctx, ws, store.InventoryFilter{PublicOnly: true})
	if err != nil || len(publicServices) != 1 || publicServices[0].UnitName != "ssh.service" {
		t.Fatalf("public services = %+v, %v", publicServices, err)
	}

	next := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "curl", Version: "8.0.1", Ecosystem: "deb", Manager: "apt"}},
		Services: []models.ServiceInfo{{Unit: "nginx.service", ActiveState: "active"}},
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_2", WorkspaceID: ws, HostID: "host_1", CollectedAt: collected.Add(time.Hour), Facts: next}); err != nil {
		t.Fatalf("create second snapshot: %v", err)
	}
	packages, err = s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_1"})
	if err != nil || len(packages) != 1 || packages[0].Name != "curl" {
		t.Fatalf("packages after replacement = %+v, %v", packages, err)
	}
	containers, err = s.SearchInventoryContainers(ctx, ws, store.InventoryFilter{HostID: "host_1"})
	if err != nil || len(containers) != 0 {
		t.Fatalf("containers after replacement = %+v, %v", containers, err)
	}
	services, err = s.SearchInventoryServices(ctx, ws, store.InventoryFilter{HostID: "host_1"})
	if err != nil || len(services) != 1 || services[0].UnitName != "nginx.service" {
		t.Fatalf("services after replacement = %+v, %v", services, err)
	}
	var snapshotCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshots WHERE workspace_id = ? AND host_id = ?`, ws, "host_1").Scan(&snapshotCount); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	if snapshotCount != 2 {
		t.Fatalf("snapshots retained = %d, want 2", snapshotCount)
	}
}

func TestInventoryServicesFromListeningPorts(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	facts := models.SnapshotFacts{
		Ports: []models.ListeningSocket{
			{Port: 80, Process: "/usr/sbin/nginx", User: "www-data", Public: true},
			{Port: 443, Process: "nginx", User: "www-data", Public: true},
			{Port: 25, Process: "postfix", User: "postfix", Public: false},
		},
	}
	if err := s.ReplaceHostInventory(ctx, ws, "host_1", "alpha", facts, ts(2026, 8, 2, 0, 0, 0)); err != nil {
		t.Fatalf("replace inventory: %v", err)
	}

	services, err := s.SearchInventoryServices(ctx, ws, store.InventoryFilter{})
	if err != nil || len(services) != 2 {
		t.Fatalf("derived services = %+v, %v", services, err)
	}
	if services[0].UnitName != "nginx" || !services[0].Active || !services[0].Public {
		t.Fatalf("derived nginx service = %+v", services[0])
	}
	if len(services[0].Ports) != 2 || services[0].Ports[0] != 80 || services[0].Ports[1] != 443 {
		t.Fatalf("derived nginx ports = %+v", services[0].Ports)
	}
	if services[0].UserName != "www-data" {
		t.Fatalf("derived nginx user = %q", services[0].UserName)
	}
	if services[1].UnitName != "postfix" || services[1].Public || len(services[1].Ports) != 1 || services[1].Ports[0] != 25 {
		t.Fatalf("derived postfix service = %+v", services[1])
	}
}

func TestInventorySearchFiltersAndWorkspaceIsolation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws1 = models.DefaultWorkspaceID
	const ws2 = "ws_second"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Second"}); err != nil {
		t.Fatalf("ensure second workspace: %v", err)
	}
	mustHost(t, s, ws1, "host_1", "alpha")
	mustHost(t, s, ws2, "host_2", "beta")

	ws1Facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.1", Ecosystem: "deb", Manager: "apt"}},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "web", Name: "lodash", Version: "4.17.21", Ecosystem: "npm", Manager: "npm"},
		},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			{ID: "c1", Name: "web", Image: "nginx:1.25", State: "running", Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443, Protocol: "tcp"}}},
			{ID: "c2", Name: "db", Image: "postgres:16", State: "running", Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"}}},
		}},
		Services: []models.ServiceInfo{{Unit: "ssh.service", ActiveState: "active", Process: "sshd"}},
		Ports:    []models.ListeningSocket{{Port: 22, Process: "sshd", Public: true}},
	}
	ws2Facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "nginx", Version: "1.25.3", Ecosystem: "deb", Manager: "apt"}},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			{ID: "c9", Name: "internal", Image: "redis:7", State: "running", Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 6379, ContainerPort: 6379, Protocol: "tcp"}}},
		}},
		Services: []models.ServiceInfo{{Unit: "cron.service", ActiveState: "active"}},
	}
	if err := s.ReplaceHostInventory(ctx, ws1, "host_1", "alpha", ws1Facts, ts(2026, 8, 3, 0, 0, 0)); err != nil {
		t.Fatalf("replace ws1 inventory: %v", err)
	}
	if err := s.ReplaceHostInventory(ctx, ws2, "host_2", "beta", ws2Facts, ts(2026, 8, 3, 0, 0, 0)); err != nil {
		t.Fatalf("replace ws2 inventory: %v", err)
	}

	ws1Packages, err := s.SearchInventoryPackages(ctx, ws1, store.InventoryFilter{})
	if err != nil || len(ws1Packages) != 2 {
		t.Fatalf("ws1 packages = %+v, %v", ws1Packages, err)
	}
	ws2Packages, err := s.SearchInventoryPackages(ctx, ws2, store.InventoryFilter{})
	if err != nil || len(ws2Packages) != 1 || ws2Packages[0].Name != "nginx" {
		t.Fatalf("ws2 packages = %+v, %v", ws2Packages, err)
	}
	byQuery, err := s.SearchInventoryPackages(ctx, ws1, store.InventoryFilter{Query: "LODASH"})
	if err != nil || len(byQuery) != 1 || byQuery[0].Source != "container" {
		t.Fatalf("package query filter = %+v, %v", byQuery, err)
	}
	byHostname, err := s.SearchInventoryPackages(ctx, ws1, store.InventoryFilter{Query: "ALPHA"})
	if err != nil || len(byHostname) != 2 {
		t.Fatalf("package hostname query filter = %+v, %v", byHostname, err)
	}
	if cross, err := s.SearchInventoryPackages(ctx, ws1, store.InventoryFilter{HostID: "host_2"}); err != nil || len(cross) != 0 {
		t.Fatalf("cross-workspace package host filter = %+v, %v", cross, err)
	}
	limited, err := s.SearchInventoryPackages(ctx, ws1, store.InventoryFilter{Limit: 1})
	if err != nil || len(limited) != 1 || limited[0].Name != "lodash" {
		t.Fatalf("package limit = %+v, %v", limited, err)
	}

	if cs, err := s.SearchInventoryContainers(ctx, ws1, store.InventoryFilter{PublicOnly: true}); err != nil || len(cs) != 1 || cs[0].Name != "web" {
		t.Fatalf("ws1 public containers = %+v, %v", cs, err)
	}
	if cs, err := s.SearchInventoryContainers(ctx, ws2, store.InventoryFilter{PublicOnly: true}); err != nil || len(cs) != 0 {
		t.Fatalf("ws2 public containers = %+v, %v", cs, err)
	}
	if cs, err := s.SearchInventoryContainers(ctx, ws2, store.InventoryFilter{Query: "INTERNAL"}); err != nil || len(cs) != 1 || cs[0].Name != "internal" {
		t.Fatalf("ws2 container query = %+v, %v", cs, err)
	}
	if cs, err := s.SearchInventoryContainers(ctx, ws1, store.InventoryFilter{Query: "internal"}); err != nil || len(cs) != 0 {
		t.Fatalf("ws1 leaked ws2 containers = %+v, %v", cs, err)
	}

	if svcs, err := s.SearchInventoryServices(ctx, ws1, store.InventoryFilter{PublicOnly: true}); err != nil || len(svcs) != 1 || svcs[0].UnitName != "ssh.service" {
		t.Fatalf("ws1 public services = %+v, %v", svcs, err)
	}
	if svcs, err := s.SearchInventoryServices(ctx, ws2, store.InventoryFilter{Query: "cron"}); err != nil || len(svcs) != 1 || svcs[0].UnitName != "cron.service" {
		t.Fatalf("ws2 service query = %+v, %v", svcs, err)
	}
	if svcs, err := s.SearchInventoryServices(ctx, ws1, store.InventoryFilter{Query: "cron"}); err != nil || len(svcs) != 0 {
		t.Fatalf("ws1 leaked ws2 services = %+v, %v", svcs, err)
	}

	at := ts(2026, 8, 3, 12, 0, 0)
	if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws1, RecordedAt: at, PostureScore: 90}); err != nil {
		t.Fatalf("record ws1 posture: %v", err)
	}
	if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws2, RecordedAt: at, PostureScore: 50}); err != nil {
		t.Fatalf("record ws2 posture: %v", err)
	}
	ws1History, err := s.ListPostureHistory(ctx, ws1, time.Time{}, 0)
	if err != nil || len(ws1History) != 1 || ws1History[0].PostureScore != 90 {
		t.Fatalf("ws1 posture history = %+v, %v", ws1History, err)
	}
	ws2History, err := s.ListPostureHistory(ctx, ws2, time.Time{}, 0)
	if err != nil || len(ws2History) != 1 || ws2History[0].PostureScore != 50 {
		t.Fatalf("ws2 posture history = %+v, %v", ws2History, err)
	}
}

func TestDeleteHostCascadesInventory(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	mustHost(t, s, ws, "host_2", "beta")

	facts := func(name string) models.SnapshotFacts {
		return models.SnapshotFacts{
			Packages: []models.PackageInfo{{Name: name + "-pkg", Version: "1.0", Ecosystem: "deb", Manager: "apt"}},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
				{ID: name + "-c1", Name: name + "-container", Image: name + ":1", State: "running"},
			}},
			Services: []models.ServiceInfo{{Unit: name + ".service", ActiveState: "active"}},
		}
	}
	now := ts(2026, 8, 4, 0, 0, 0)
	if err := s.ReplaceHostInventory(ctx, ws, "host_1", "alpha", facts("alpha"), now); err != nil {
		t.Fatalf("replace host_1 inventory: %v", err)
	}
	if err := s.ReplaceHostInventory(ctx, ws, "host_2", "beta", facts("beta"), now); err != nil {
		t.Fatalf("replace host_2 inventory: %v", err)
	}

	if err := s.DeleteHost(ctx, ws, "host_1"); err != nil {
		t.Fatalf("delete host_1: %v", err)
	}
	for _, table := range []string{"inventory_packages", "inventory_containers", "inventory_services"} {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE workspace_id = ? AND host_id = ?`, ws, "host_1").Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n != 0 {
			t.Fatalf("%s rows for deleted host = %d, want 0", table, n)
		}
	}

	packages, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_2"})
	if err != nil || len(packages) != 1 || packages[0].Name != "beta-pkg" {
		t.Fatalf("host_2 packages after cascade = %+v, %v", packages, err)
	}
	containers, err := s.SearchInventoryContainers(ctx, ws, store.InventoryFilter{HostID: "host_2"})
	if err != nil || len(containers) != 1 || containers[0].Name != "beta-container" {
		t.Fatalf("host_2 containers after cascade = %+v, %v", containers, err)
	}
	services, err := s.SearchInventoryServices(ctx, ws, store.InventoryFilter{HostID: "host_2"})
	if err != nil || len(services) != 1 || services[0].UnitName != "beta.service" {
		t.Fatalf("host_2 services after cascade = %+v, %v", services, err)
	}
}

func TestCrossWorkspaceSnapshotAndInventoryOwnership(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws1 = models.DefaultWorkspaceID
	const ws2 = "ws_second"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Second"}); err != nil {
		t.Fatalf("ensure second workspace: %v", err)
	}
	mustHost(t, s, ws1, "host_1", "alpha")

	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.1", Ecosystem: "deb", Manager: "apt"}},
	}
	err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_cross", WorkspaceID: ws2, HostID: "host_1",
		CollectedAt: ts(2026, 8, 1, 0, 0, 0), Facts: facts,
	})
	assertNotFound(t, "cross-workspace create snapshot", err)

	var snapshots, inventory int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshots WHERE workspace_id = ?`, ws2).Scan(&snapshots); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	if snapshots != 0 {
		t.Fatalf("cross-workspace snapshot was persisted: %d", snapshots)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM inventory_packages WHERE workspace_id = ?`, ws2).Scan(&inventory); err != nil {
		t.Fatalf("count inventory: %v", err)
	}
	if inventory != 0 {
		t.Fatalf("cross-workspace inventory was published: %d", inventory)
	}

	err = s.ReplaceHostInventory(ctx, ws2, "host_1", "alpha", facts, ts(2026, 8, 1, 0, 0, 0))
	assertNotFound(t, "cross-workspace replace inventory", err)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM inventory_packages WHERE workspace_id = ?`, ws2).Scan(&inventory); err != nil {
		t.Fatalf("count inventory after replace: %v", err)
	}
	if inventory != 0 {
		t.Fatalf("cross-workspace inventory replace published rows: %d", inventory)
	}
}

func TestCreateSnapshotDefaultsCollectedAt(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_default", WorkspaceID: ws, HostID: "host_1"}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	snap, err := s.GetSnapshot(ctx, ws, "snap_default")
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if snap.CollectedAt.IsZero() || !snap.CollectedAt.Equal(snap.CreatedAt) {
		t.Fatalf("collected_at = %s, created_at = %s; want equal non-zero", snap.CollectedAt, snap.CreatedAt)
	}
}

func TestCreateSnapshotDedupesInventory(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")

	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.1", Ecosystem: "deb", Manager: "apt"},
			{Name: "openssl", Version: "3.0.1", Ecosystem: "deb", Manager: "apt"},
		},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "web", Name: "openssl", Version: "1.0.0", Ecosystem: "Debian", Manager: "dpkg"},
			{ContainerID: "c1", ContainerName: "web", Name: "openssl", Version: "1.0.0", Ecosystem: "Debian", Manager: "dpkg"},
		},
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "c1", Name: "web", State: "running"},
			{ID: "c1", Name: "web", State: "running"},
		}},
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_dedupe", WorkspaceID: ws, HostID: "host_1",
		CollectedAt: ts(2026, 8, 1, 0, 0, 0), Facts: facts,
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}

	packages, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_1"})
	if err != nil || len(packages) != 2 {
		t.Fatalf("deduped packages = %+v, %v; want 2", packages, err)
	}
	containers, err := s.SearchInventoryContainers(ctx, ws, store.InventoryFilter{HostID: "host_1"})
	if err != nil || len(containers) != 1 {
		t.Fatalf("deduped containers = %+v, %v; want 1", containers, err)
	}
}

func TestPostureHistoryBucketsRangeAndOrder(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	first := ts(2026, 8, 5, 10, 7, 0)
	second := ts(2026, 8, 5, 10, 14, 0)
	third := ts(2026, 8, 5, 10, 15, 0)
	fourth := ts(2026, 8, 5, 10, 30, 0)

	if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: first, PostureScore: 80, CriticalCount: 2, HostsOnline: 3, HostsTotal: 4, ToxicCount: 1}); err != nil {
		t.Fatalf("record first point: %v", err)
	}
	if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: second, PostureScore: 72, CriticalCount: 1, HighCount: 3, HostsOnline: 2, HostsTotal: 4, ToxicCount: 2}); err != nil {
		t.Fatalf("record coalesced point: %v", err)
	}

	history, err := s.ListPostureHistory(ctx, ws, time.Time{}, 0)
	if err != nil || len(history) != 1 {
		t.Fatalf("coalesced history = %+v, %v", history, err)
	}
	if history[0].ID == "" || history[0].PostureScore != 72 || history[0].CriticalCount != 1 || history[0].HighCount != 3 || history[0].ToxicCount != 2 {
		t.Fatalf("coalesced point values = %+v", history[0])
	}
	assertTime(t, "coalesced recorded_at", history[0].RecordedAt, second)

	if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: third, PostureScore: 90}); err != nil {
		t.Fatalf("record third point: %v", err)
	}
	if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: fourth, PostureScore: 60}); err != nil {
		t.Fatalf("record fourth point: %v", err)
	}

	history, err = s.ListPostureHistory(ctx, ws, time.Time{}, 0)
	if err != nil || len(history) != 3 {
		t.Fatalf("distinct bucket history = %+v, %v", history, err)
	}
	if !history[0].RecordedAt.Equal(second) || !history[1].RecordedAt.Equal(third) || !history[2].RecordedAt.Equal(fourth) {
		t.Fatalf("history not chronological ascending: %+v", history)
	}
	if history[0].PostureScore != 72 || history[1].PostureScore != 90 || history[2].PostureScore != 60 {
		t.Fatalf("history scores = %+v", history)
	}

	sinceHistory, err := s.ListPostureHistory(ctx, ws, third, 0)
	if err != nil || len(sinceHistory) != 2 || !sinceHistory[0].RecordedAt.Equal(third) {
		t.Fatalf("since filter history = %+v, %v", sinceHistory, err)
	}
	limited, err := s.ListPostureHistory(ctx, ws, time.Time{}, 2)
	if err != nil || len(limited) != 2 || !limited[0].RecordedAt.Equal(third) || !limited[1].RecordedAt.Equal(fourth) {
		t.Fatalf("limited history = %+v, %v", limited, err)
	}
	if empty, err := s.ListPostureHistory(ctx, "ws_missing", time.Time{}, 0); err != nil || len(empty) != 0 {
		t.Fatalf("cross-workspace history = %+v, %v", empty, err)
	}
}

func TestPolicyComplianceRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws1 = models.DefaultWorkspaceID
	const ws2 = "ws_compliance"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Compliance"}); err != nil {
		t.Fatalf("ensure second workspace: %v", err)
	}

	base, err := s.GetPolicy(ctx, ws1)
	if err != nil {
		t.Fatalf("get default policy: %v", err)
	}
	if base.FedRAMPMode || base.ComplianceBaseline != models.BaselineStandard {
		t.Fatalf("default compliance fields = %+v", base)
	}

	base.FedRAMPMode = true
	base.ComplianceBaseline = models.BaselineFedRAMPHigh
	if err := s.UpsertPolicy(ctx, *base); err != nil {
		t.Fatalf("upsert ws1 policy: %v", err)
	}
	got, err := s.GetPolicy(ctx, ws1)
	if err != nil {
		t.Fatalf("get ws1 policy: %v", err)
	}
	if !got.FedRAMPMode || got.ComplianceBaseline != models.BaselineFedRAMPHigh {
		t.Fatalf("ws1 compliance fields = %+v", got)
	}

	other, err := s.GetPolicy(ctx, ws2)
	if err != nil {
		t.Fatalf("get ws2 policy: %v", err)
	}
	if other.FedRAMPMode || other.ComplianceBaseline != models.BaselineStandard {
		t.Fatalf("ws2 leaked compliance fields = %+v", other)
	}

	other.ComplianceBaseline = ""
	if err := s.UpsertPolicy(ctx, *other); err != nil {
		t.Fatalf("upsert ws2 policy: %v", err)
	}
	other, err = s.GetPolicy(ctx, ws2)
	if err != nil {
		t.Fatalf("reget ws2 policy: %v", err)
	}
	if other.ComplianceBaseline != models.BaselineStandard {
		t.Fatalf("empty baseline not defaulted: %+v", other)
	}
}

func TestPolicyMigrationV3OnPreV3Database(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 3 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	now := formatTime(time.Now().UTC())
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, "ws_legacy", "Legacy", now); err != nil {
		raw.Close()
		t.Fatalf("insert legacy workspace: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO policies(workspace_id, min_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		"ws_legacy", string(models.SeverityHigh), 60, 14, 7, 5, 1, now); err != nil {
		raw.Close()
		t.Fatalf("insert legacy policy: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 3`).Scan(&applied); err != nil {
		t.Fatalf("count v3 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v3 applied = %d, want 1", applied)
	}

	p, err := s.GetPolicy(ctx, "ws_legacy")
	if err != nil {
		t.Fatalf("get legacy policy: %v", err)
	}
	if p.FedRAMPMode || p.ComplianceBaseline != models.BaselineStandard {
		t.Fatalf("legacy compliance defaults = %+v", p)
	}
	if p.MinAlertSeverity != models.SeverityHigh || p.AlertCooldownMinutes != 60 || !p.EnableOSV {
		t.Fatalf("legacy policy values lost = %+v", p)
	}
}

func TestPolicyMigrationV8OnV7Database(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 8 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	now := formatTime(time.Now().UTC())
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, "ws_v7", "V7", now); err != nil {
		raw.Close()
		t.Fatalf("insert v7 workspace: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO policies(workspace_id, min_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		"ws_v7", string(models.SeverityHigh), 60, 14, 7, 5, 1, now); err != nil {
		raw.Close()
		t.Fatalf("insert v7 policy: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 8`).Scan(&applied); err != nil {
		t.Fatalf("count v8 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v8 applied = %d, want 1", applied)
	}

	var migratedDefault string
	if err := s.db.QueryRowContext(ctx, `SELECT fapolicyd_policy FROM policies WHERE workspace_id = ?`, "ws_v7").Scan(&migratedDefault); err != nil {
		t.Fatalf("read migrated fapolicyd_policy: %v", err)
	}
	if migratedDefault != models.FapolicydPolicyAuto {
		t.Fatalf("migrated fapolicyd_policy = %q, want %q", migratedDefault, models.FapolicydPolicyAuto)
	}

	for _, want := range []string{models.FapolicydPolicyOff, models.FapolicydPolicyAuto, models.FapolicydPolicyRequired} {
		p, err := s.GetPolicy(ctx, "ws_v7")
		if err != nil {
			t.Fatalf("get policy: %v", err)
		}
		p.FapolicydPolicy = want
		if err := s.UpsertPolicy(ctx, *p); err != nil {
			t.Fatalf("upsert %q: %v", want, err)
		}
		got, err := s.GetPolicy(ctx, "ws_v7")
		if err != nil {
			t.Fatalf("reget %q: %v", want, err)
		}
		if got.FapolicydPolicy != want {
			t.Fatalf("fapolicyd policy round-trip = %q, want %q", got.FapolicydPolicy, want)
		}
	}
}

func TestPolicyMigrationV11DefaultAlertSeverity(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 11 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	now := formatTime(time.Now().UTC())
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, "ws_v10", "V10", now); err != nil {
		raw.Close()
		t.Fatalf("insert v10 workspace: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO policies(workspace_id, min_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		"ws_v10", string(models.SeverityHigh), 60, 14, 7, 5, 1, now); err != nil {
		raw.Close()
		t.Fatalf("insert v10 policy: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 11`).Scan(&applied); err != nil {
		t.Fatalf("count v11 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v11 applied = %d, want 1", applied)
	}

	var migratedDefault string
	if err := s.db.QueryRowContext(ctx, `SELECT default_alert_severity FROM policies WHERE workspace_id = ?`, "ws_v10").Scan(&migratedDefault); err != nil {
		t.Fatalf("read migrated default_alert_severity: %v", err)
	}
	if migratedDefault != string(models.SeverityHigh) {
		t.Fatalf("migrated default_alert_severity = %q, want %q", migratedDefault, models.SeverityHigh)
	}

	p, err := s.GetPolicy(ctx, "ws_v10")
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if p.DefaultAlertSeverity != models.SeverityHigh {
		t.Fatalf("legacy default alert severity = %q, want %q", p.DefaultAlertSeverity, models.SeverityHigh)
	}

	for _, want := range []models.Severity{models.SeverityCritical, models.SeverityMedium, models.SeverityLow, models.SeverityHigh} {
		p.DefaultAlertSeverity = want
		if err := s.UpsertPolicy(ctx, *p); err != nil {
			t.Fatalf("upsert %q: %v", want, err)
		}
		got, err := s.GetPolicy(ctx, "ws_v10")
		if err != nil {
			t.Fatalf("reget %q: %v", want, err)
		}
		if got.DefaultAlertSeverity != want {
			t.Fatalf("default alert severity round-trip = %q, want %q", got.DefaultAlertSeverity, want)
		}
	}

	p.DefaultAlertSeverity = ""
	if err := s.UpsertPolicy(ctx, *p); err != nil {
		t.Fatalf("upsert empty default alert severity: %v", err)
	}
	got, err := s.GetPolicy(ctx, "ws_v10")
	if err != nil {
		t.Fatalf("reget empty default alert severity: %v", err)
	}
	if got.DefaultAlertSeverity != models.SeverityHigh {
		t.Fatalf("empty default alert severity = %q, want %q", got.DefaultAlertSeverity, models.SeverityHigh)
	}
}

func TestHostTagsMigrationV9Backfill(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 9 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	now := formatTime(time.Now().UTC())
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, "ws_v8", "V8", now); err != nil {
		raw.Close()
		t.Fatalf("insert v8 workspace: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO hosts(id, workspace_id, hostname, tags_json, created_at) VALUES(?, ?, ?, ?, ?)`,
		"host_v8", "ws_v8", "legacy", `{"env":"prod","owner":"ops","bad key":"x","other":"bad\nvalue"}`, now); err != nil {
		raw.Close()
		t.Fatalf("insert v8 host: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 9`).Scan(&applied); err != nil {
		t.Fatalf("count v9 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v9 applied = %d, want 1", applied)
	}

	tags, err := s.GetHostTags(ctx, "ws_v8", "host_v8")
	if err != nil {
		t.Fatalf("get backfilled tags: %v", err)
	}
	if len(tags) != 2 || tags["env"] != "prod" || tags["owner"] != "ops" {
		t.Fatalf("backfilled tags = %+v, want env=prod owner=ops", tags)
	}

	host, err := s.GetHost(ctx, "ws_v8", "host_v8")
	if err != nil {
		t.Fatalf("get backfilled host: %v", err)
	}
	if len(host.Tags) != 2 || host.Tags["env"] != "prod" || host.Tags["owner"] != "ops" {
		t.Fatalf("host tags = %+v, want backfilled agent tags", host.Tags)
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT workspace_id, source FROM host_tags WHERE host_id = ?`, "host_v8")
	if err != nil {
		t.Fatalf("query backfilled rows: %v", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var workspaceID, source string
		if err := rows.Scan(&workspaceID, &source); err != nil {
			t.Fatalf("scan backfilled row: %v", err)
		}
		count++
		if workspaceID != "ws_v8" || source != models.TagSourceAgent {
			t.Fatalf("backfilled row = %q/%q, want ws_v8/agent", workspaceID, source)
		}
	}
	if err := rows.Err(); err != nil || count != 2 {
		t.Fatalf("backfilled rows = %d, err = %v; want 2", count, err)
	}
}

func TestUpsertHostSyncsAgentTagsWithoutClobberingServer(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 9, 1, 0, 0, 0)

	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_1", WorkspaceID: ws, Hostname: "alpha", Status: models.HostStatusOnline,
		Tags: map[string]string{"env": "prod", "owner": "platform", "team": "core"},
	}); err != nil {
		t.Fatalf("insert host: %v", err)
	}
	tags, err := s.GetHostTags(ctx, ws, "host_1")
	if err != nil || len(tags) != 3 || tags["env"] != "prod" || tags["owner"] != "platform" || tags["team"] != "core" {
		t.Fatalf("seeded tags = %+v, %v; want env=prod owner=platform team=core", tags, err)
	}

	if _, err := s.SetHostTags(ctx, ws, "host_1", map[string]string{"owner": "sec"}, now); err != nil {
		t.Fatalf("set server override: %v", err)
	}
	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_1", WorkspaceID: ws, Hostname: "alpha-renamed", Status: models.HostStatusOnline, CreatedAt: now,
		Tags: map[string]string{"env": "stage", "owner": "agent", "role": "api"},
	}); err != nil {
		t.Fatalf("update host: %v", err)
	}

	tags, err = s.GetHostTags(ctx, ws, "host_1")
	if err != nil {
		t.Fatalf("get tags after host update: %v", err)
	}
	want := map[string]string{"env": "stage", "owner": "sec", "role": "api", "team": "core"}
	if len(tags) != len(want) {
		t.Fatalf("tags after host update = %+v, want %+v", tags, want)
	}
	for k, v := range want {
		if tags[k] != v {
			t.Fatalf("tags after host update = %+v, want %+v", tags, want)
		}
	}
	host, err := s.GetHost(ctx, ws, "host_1")
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	if host.Hostname != "alpha-renamed" || len(host.Tags) != len(want) || host.Tags["owner"] != "sec" {
		t.Fatalf("updated host tags = %+v, hostname = %q", host.Tags, host.Hostname)
	}
}

func TestHostTagsAgentSyncAndServerOverrides(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	now := ts(2026, 9, 2, 0, 0, 0)

	merged, err := s.SyncAgentHostTags(ctx, ws, "host_1", map[string]string{"env": "prod", "role": "api"}, now)
	if err != nil {
		t.Fatalf("sync agent tags: %v", err)
	}
	if len(merged) != 2 || merged["env"] != "prod" || merged["role"] != "api" {
		t.Fatalf("merged after sync = %+v", merged)
	}

	merged, err = s.SetHostTags(ctx, ws, "host_1", map[string]string{"owner": "sec"}, now)
	if err != nil {
		t.Fatalf("set server tags: %v", err)
	}
	if len(merged) != 3 || merged["owner"] != "sec" || merged["env"] != "prod" {
		t.Fatalf("merged after server override = %+v", merged)
	}

	merged, err = s.SyncAgentHostTags(ctx, ws, "host_1", map[string]string{"env": "stage", "owner": "agent", "team": "core"}, now)
	if err != nil {
		t.Fatalf("resync agent tags: %v", err)
	}
	if merged["env"] != "stage" || merged["team"] != "core" {
		t.Fatalf("stale agent tags not updated: %+v", merged)
	}
	if merged["owner"] != "sec" {
		t.Fatalf("server override clobbered by agent sync: %+v", merged)
	}
	if _, ok := merged["role"]; ok {
		t.Fatalf("stale agent key not pruned: %+v", merged)
	}

	merged, err = s.SyncAgentHostTags(ctx, ws, "host_1", map[string]string{"env": "stage"}, now)
	if err != nil {
		t.Fatalf("final agent sync: %v", err)
	}
	if len(merged) != 2 || merged["env"] != "stage" || merged["owner"] != "sec" {
		t.Fatalf("merged after pruning = %+v, want env=stage owner=sec", merged)
	}

	host, err := s.GetHost(ctx, ws, "host_1")
	if err != nil {
		t.Fatalf("get host tags: %v", err)
	}
	if host.Tags["env"] != "stage" || host.Tags["owner"] != "sec" || len(host.Tags) != 2 {
		t.Fatalf("host tags = %+v, want merged tags", host.Tags)
	}

	var ownerSource string
	if err := s.db.QueryRowContext(ctx,
		`SELECT source FROM host_tags WHERE workspace_id = ? AND host_id = ? AND key = ?`, ws, "host_1", "owner").
		Scan(&ownerSource); err != nil {
		t.Fatalf("query owner source: %v", err)
	}
	if ownerSource != models.TagSourceServer {
		t.Fatalf("owner source = %q, want server", ownerSource)
	}
	var envSource string
	if err := s.db.QueryRowContext(ctx,
		`SELECT source FROM host_tags WHERE workspace_id = ? AND host_id = ? AND key = ?`, ws, "host_1", "env").
		Scan(&envSource); err != nil {
		t.Fatalf("query env source: %v", err)
	}
	if envSource != models.TagSourceAgent {
		t.Fatalf("env source = %q, want agent", envSource)
	}

	if _, err := s.SyncAgentHostTags(ctx, ws, "host_1", map[string]string{"bad key": "v"}, now); err == nil {
		t.Fatal("sync invalid agent tag = nil error, want error")
	}
	if _, err := s.SyncAgentHostTags(ctx, "ws_missing", "host_1", nil, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("sync missing host error = %v, want ErrNotFound", err)
	}
}

func TestSetHostTagsReplacesServerTags(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	now := ts(2026, 9, 3, 0, 0, 0)

	if _, err := s.SyncAgentHostTags(ctx, ws, "host_1", map[string]string{"agentkey": "agentval"}, now); err != nil {
		t.Fatalf("sync agent tags: %v", err)
	}
	if _, err := s.SetHostTags(ctx, ws, "host_1", map[string]string{"env": "prod", "role": "api"}, now); err != nil {
		t.Fatalf("set server tags: %v", err)
	}

	merged, err := s.SetHostTags(ctx, ws, "host_1", map[string]string{"env": "staging"}, now)
	if err != nil {
		t.Fatalf("replace server tags: %v", err)
	}
	if len(merged) != 2 || merged["env"] != "staging" || merged["agentkey"] != "agentval" {
		t.Fatalf("merged after server replace = %+v, want env=staging plus agent tag", merged)
	}
	if _, ok := merged["role"]; ok {
		t.Fatalf("old server tag not removed: %+v", merged)
	}

	if _, err := s.SetHostTags(ctx, ws, "host_1", map[string]string{"env": "bad\nvalue"}, now); err == nil {
		t.Fatal("set invalid server tag = nil error, want error")
	}
	if _, err := s.SetHostTags(ctx, "ws_missing", "host_1", map[string]string{"env": "prod"}, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("set tags missing host error = %v, want ErrNotFound", err)
	}
}

func TestUpdateHostTagsSetUnsetAndLimit(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	now := ts(2026, 9, 4, 0, 0, 0)

	merged, err := s.UpdateHostTags(ctx, ws, "host_1", map[string]string{"env": "prod", "tier": "web"}, nil, now)
	if err != nil {
		t.Fatalf("update tags: %v", err)
	}
	if len(merged) != 2 || merged["env"] != "prod" || merged["tier"] != "web" {
		t.Fatalf("merged after set = %+v", merged)
	}

	merged, err = s.UpdateHostTags(ctx, ws, "host_1", map[string]string{"owner": "ops"}, []string{"env"}, now)
	if err != nil {
		t.Fatalf("update tags with unset: %v", err)
	}
	if len(merged) != 2 || merged["owner"] != "ops" || merged["tier"] != "web" {
		t.Fatalf("merged after unset = %+v", merged)
	}
	if _, ok := merged["env"]; ok {
		t.Fatalf("unset key still present: %+v", merged)
	}

	full := make(map[string]string, models.MaxHostTags)
	for i := 0; i < models.MaxHostTags; i++ {
		full[fmt.Sprintf("k%d", i)] = "v"
	}
	mustHost(t, s, ws, "host_2", "beta")
	if _, err := s.SyncAgentHostTags(ctx, ws, "host_2", full, now); err != nil {
		t.Fatalf("sync max tags: %v", err)
	}
	if _, err := s.UpdateHostTags(ctx, ws, "host_2", map[string]string{"overflow": "x"}, nil, now); err == nil {
		t.Fatal("update beyond max tags = nil error, want error")
	}
	tags, err := s.GetHostTags(ctx, ws, "host_2")
	if err != nil {
		t.Fatalf("get tags after overflow: %v", err)
	}
	if len(tags) != models.MaxHostTags {
		t.Fatalf("tags after rejected overflow = %d, want %d", len(tags), models.MaxHostTags)
	}
	if _, ok := tags["overflow"]; ok {
		t.Fatalf("overflow tag persisted despite rollback: %+v", tags)
	}

	if _, err := s.DeleteHostTag(ctx, ws, "host_2", "k0"); err != nil {
		t.Fatalf("delete tag before retry: %v", err)
	}
	if _, err := s.UpdateHostTags(ctx, ws, "host_2", map[string]string{"overflow": "x"}, nil, now); err != nil {
		t.Fatalf("update at max boundary: %v", err)
	}

	if _, err := s.UpdateHostTags(ctx, ws, "host_1", map[string]string{"ok": "bad\nvalue"}, nil, now); err == nil {
		t.Fatal("update invalid value = nil error, want error")
	}
	if _, err := s.UpdateHostTags(ctx, ws, "host_1", nil, []string{"bad key"}, now); err == nil {
		t.Fatal("update invalid unset key = nil error, want error")
	}
	if _, err := s.UpdateHostTags(ctx, "ws_missing", "host_1", map[string]string{"env": "prod"}, nil, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update missing host error = %v, want ErrNotFound", err)
	}
}

func TestDeleteHostTag(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	now := ts(2026, 9, 5, 0, 0, 0)

	if _, err := s.SetHostTags(ctx, ws, "host_1", map[string]string{"env": "prod", "role": "api"}, now); err != nil {
		t.Fatalf("set tags: %v", err)
	}
	merged, err := s.DeleteHostTag(ctx, ws, "host_1", "env")
	if err != nil {
		t.Fatalf("delete tag: %v", err)
	}
	if len(merged) != 1 || merged["role"] != "api" {
		t.Fatalf("remaining tags = %+v, want role=api", merged)
	}
	if _, err := s.DeleteHostTag(ctx, ws, "host_1", "env"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete missing tag error = %v, want ErrNotFound", err)
	}
	if _, err := s.DeleteHostTag(ctx, ws, "host_1", "bad key"); err == nil {
		t.Fatal("delete invalid key = nil error, want error")
	}
	if _, err := s.DeleteHostTag(ctx, "ws_missing", "host_1", "role"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete cross-workspace tag error = %v, want ErrNotFound", err)
	}
}

func TestListFindingsTagFilters(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_1", "alpha")
	mustHost(t, s, ws, "host_2", "beta")
	now := ts(2026, 9, 6, 0, 0, 0)

	if _, err := s.SetHostTags(ctx, ws, "host_1", map[string]string{"env": "prod", "role": "api", "owner": "platform"}, now); err != nil {
		t.Fatalf("set host_1 tags: %v", err)
	}
	if _, err := s.SetHostTags(ctx, ws, "host_2", map[string]string{"env": "prod", "role": "db"}, now); err != nil {
		t.Fatalf("set host_2 tags: %v", err)
	}
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_1", []models.Finding{
		{Fingerprint: "fp-api", Title: "api finding", Severity: models.SeverityHigh},
	}, now); err != nil {
		t.Fatalf("replace host_1 findings: %v", err)
	}
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_2", []models.Finding{
		{Fingerprint: "fp-db", Title: "db finding", Severity: models.SeverityLow},
	}, now); err != nil {
		t.Fatalf("replace host_2 findings: %v", err)
	}

	cases := []struct {
		name   string
		filter map[string]string
		want   []string
	}{
		{"key only", map[string]string{"env": ""}, []string{"fp-api", "fp-db"}},
		{"exact value", map[string]string{"role": "api"}, []string{"fp-api"}},
		{"and match", map[string]string{"env": "prod", "role": "db"}, []string{"fp-db"}},
		{"and mismatch", map[string]string{"env": "prod", "owner": "platform", "role": "db"}, nil},
		{"missing", map[string]string{"team": ""}, nil},
		{"value mismatch", map[string]string{"env": "staging"}, nil},
	}
	for _, tc := range cases {
		findings, err := s.ListFindings(ctx, ws, store.FindingFilter{Tags: tc.filter})
		if err != nil {
			t.Fatalf("%s: list findings: %v", tc.name, err)
		}
		if len(findings) != len(tc.want) {
			t.Fatalf("%s: findings = %+v, want %v", tc.name, findings, tc.want)
		}
		for i, want := range tc.want {
			if findings[i].Fingerprint != want {
				t.Fatalf("%s: findings[%d] = %q, want %q", tc.name, i, findings[i].Fingerprint, want)
			}
		}
	}
}

func TestMoveHostMovesTags(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws1 = models.DefaultWorkspaceID
	const ws2 = "ws_second"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Second"}); err != nil {
		t.Fatalf("ensure second workspace: %v", err)
	}
	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_1", WorkspaceID: ws1, Hostname: "alpha", Status: models.HostStatusOnline,
		Tags: map[string]string{"env": "prod", "owner": "ops"},
	}); err != nil {
		t.Fatalf("insert host: %v", err)
	}

	if err := s.MoveHost(ctx, ws1, ws2, "host_1"); err != nil {
		t.Fatalf("move host: %v", err)
	}
	tags, err := s.GetHostTags(ctx, ws2, "host_1")
	if err != nil || len(tags) != 2 || tags["env"] != "prod" || tags["owner"] != "ops" {
		t.Fatalf("tags after move = %+v, %v", tags, err)
	}
	if _, err := s.GetHostTags(ctx, ws1, "host_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tags left in source workspace: %v", err)
	}
	var moved int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM host_tags WHERE workspace_id = ? AND host_id = ?`, ws2, "host_1").Scan(&moved); err != nil {
		t.Fatalf("count moved tags: %v", err)
	}
	if moved != 2 {
		t.Fatalf("moved tag rows = %d, want 2", moved)
	}
}

func TestDeleteHostCascadesTags(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_1", WorkspaceID: ws, Hostname: "alpha", Status: models.HostStatusOnline,
		Tags: map[string]string{"env": "prod"},
	}); err != nil {
		t.Fatalf("insert host: %v", err)
	}

	if err := s.DeleteHost(ctx, ws, "host_1"); err != nil {
		t.Fatalf("delete host: %v", err)
	}
	var remaining int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM host_tags WHERE workspace_id = ? AND host_id = ?`, ws, "host_1").Scan(&remaining); err != nil {
		t.Fatalf("count tags after delete: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("tag rows after host delete = %d, want 0", remaining)
	}
	if _, err := s.GetHostTags(ctx, ws, "host_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get tags after host delete error = %v, want ErrNotFound", err)
	}
}

func TestIdentityLinkingMigrationV10(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 10 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	now := formatTime(time.Now().UTC())
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, "ws_v9", "V9", now); err != nil {
		raw.Close()
		t.Fatalf("insert v9 workspace: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO users(id, workspace_id, email, password_hash, role, created_at) VALUES(?, ?, ?, ?, ?, ?)`,
		"usr_v9", "ws_v9", "legacy@example.com", "hash-legacy", "admin", now); err != nil {
		raw.Close()
		t.Fatalf("insert v9 user: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 10`).Scan(&applied); err != nil {
		t.Fatalf("count v10 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v10 applied = %d, want 1", applied)
	}

	u, err := s.GetUserByIDGlobal(ctx, "usr_v9")
	if err != nil {
		t.Fatalf("get migrated user: %v", err)
	}
	if u.AuthProvider != "local" || u.OIDCIssuer != "" || u.OIDCSubject != "" {
		t.Fatalf("migrated identity fields = %+v", u)
	}
	if u.PasswordHash != "hash-legacy" {
		t.Fatalf("migrated password hash = %q, want preserved", u.PasswordHash)
	}
}

func TestOIDCIdentityLinking(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	for _, u := range []models.User{
		{ID: "usr_local_1", WorkspaceID: ws, Email: "local1@example.com", PasswordHash: "hash-1", Role: "admin"},
		{ID: "usr_local_2", WorkspaceID: ws, Email: "local2@example.com", PasswordHash: "hash-2", Role: "viewer"},
	} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatalf("create local user %s: %v", u.ID, err)
		}
	}

	local, err := s.GetUserByID(ctx, ws, "usr_local_1")
	if err != nil {
		t.Fatalf("get local user: %v", err)
	}
	if local.AuthProvider != "local" || local.OIDCIssuer != "" || local.OIDCSubject != "" {
		t.Fatalf("local user identity fields = %+v", local)
	}

	oidcUser := models.User{
		ID: "usr_oidc", WorkspaceID: ws, Email: "oidc@example.com", Role: "viewer",
		AuthProvider: "oidc", OIDCIssuer: "https://issuer.example.com", OIDCSubject: "sub-1",
	}
	if err := s.CreateUser(ctx, oidcUser); err != nil {
		t.Fatalf("create oidc user: %v", err)
	}
	got, err := s.GetUserByOIDCIdentity(ctx, "https://issuer.example.com", "sub-1")
	if err != nil {
		t.Fatalf("get user by oidc identity: %v", err)
	}
	if got.ID != "usr_oidc" || got.AuthProvider != "oidc" || got.OIDCSubject != "sub-1" {
		t.Fatalf("oidc user round-trip = %+v", got)
	}

	if _, err := s.GetUserByOIDCIdentity(ctx, " ", "sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("blank issuer error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetUserByOIDCIdentity(ctx, "https://issuer.example.com", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("blank subject error = %v, want ErrNotFound", err)
	}

	dup := models.User{
		ID: "usr_dup", WorkspaceID: ws, Email: "dup@example.com", Role: "viewer",
		AuthProvider: "oidc", OIDCIssuer: "https://issuer.example.com", OIDCSubject: "sub-1",
	}
	if err := s.CreateUser(ctx, dup); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate oidc identity error = %v, want ErrConflict", err)
	}

	if err := s.LinkUserOIDCIdentity(ctx, "usr_local_1", "https://issuer.example.com", "sub-linked"); err != nil {
		t.Fatalf("link oidc identity: %v", err)
	}
	linked, err := s.GetUserByID(ctx, ws, "usr_local_1")
	if err != nil {
		t.Fatalf("get linked user: %v", err)
	}
	if linked.PasswordHash != "hash-1" || linked.AuthProvider != "local" {
		t.Fatalf("link clobbered credentials: %+v", linked)
	}
	if linked.OIDCIssuer != "https://issuer.example.com" || linked.OIDCSubject != "sub-linked" {
		t.Fatalf("linked identity fields = %+v", linked)
	}
	if found, err := s.GetUserByOIDCIdentity(ctx, "https://issuer.example.com", "sub-linked"); err != nil || found.ID != "usr_local_1" {
		t.Fatalf("get linked user by identity = %+v, %v", found, err)
	}

	if err := s.LinkUserOIDCIdentity(ctx, "usr_local_2", "https://issuer.example.com", "sub-linked"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("link duplicate identity error = %v, want ErrConflict", err)
	}
	if err := s.LinkUserOIDCIdentity(ctx, "usr_missing", "https://issuer.example.com", "sub-x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("link missing user error = %v, want ErrNotFound", err)
	}
}

func TestHostTagsSyncCapsExcessAgentKeys(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC()
	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_cap", WorkspaceID: ws, Hostname: "cap-1", Status: models.HostStatusOnline,
	}); err != nil {
		t.Fatalf("insert host: %v", err)
	}
	if _, err := s.SetHostTags(ctx, ws, "host_cap", map[string]string{
		"srv-1": "keep1",
		"srv-2": "keep2",
	}, now); err != nil {
		t.Fatalf("set server tags: %v", err)
	}
	agentTags := make(map[string]string, models.MaxHostTags)
	for i := 0; i < models.MaxHostTags; i++ {
		agentTags[fmt.Sprintf("agent-%02d", i)] = "v"
	}
	merged, err := s.SyncAgentHostTags(ctx, ws, "host_cap", agentTags, now.Add(time.Second))
	if err != nil {
		t.Fatalf("SyncAgentHostTags failed under server+agent cap: %v", err)
	}
	if len(merged) != models.MaxHostTags {
		t.Fatalf("merged tag count = %d, want %d", len(merged), models.MaxHostTags)
	}
	if merged["srv-1"] != "keep1" || merged["srv-2"] != "keep2" {
		t.Fatalf("server overrides lost under cap: %+v", merged)
	}
}

func TestPruneExpiredHistory(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	for _, hostID := range []string{"host_active", "host_latest", "host_fresh"} {
		mustHost(t, s, ws, hostID, hostID)
	}

	now := ts(2026, 6, 1, 0, 0, 0)
	daysAgo := func(days int) time.Time { return now.AddDate(0, 0, -days) }

	snaps := []models.Snapshot{
		{ID: "snap_active_old", WorkspaceID: ws, HostID: "host_active", CollectedAt: daysAgo(60), CreatedAt: daysAgo(60)},
		{ID: "snap_active_new", WorkspaceID: ws, HostID: "host_active", CollectedAt: daysAgo(45), CreatedAt: daysAgo(45)},
		{ID: "snap_latest_old", WorkspaceID: ws, HostID: "host_latest", CollectedAt: daysAgo(70), CreatedAt: daysAgo(70)},
		{ID: "snap_latest_new", WorkspaceID: ws, HostID: "host_latest", CollectedAt: daysAgo(50), CreatedAt: daysAgo(50)},
		{ID: "snap_fresh_old", WorkspaceID: ws, HostID: "host_fresh", CollectedAt: daysAgo(40), CreatedAt: daysAgo(40)},
		{ID: "snap_fresh_new", WorkspaceID: ws, HostID: "host_fresh", CollectedAt: daysAgo(1), CreatedAt: daysAgo(1)},
	}
	for _, snap := range snaps {
		if err := s.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("create %s: %v", snap.ID, err)
		}
	}
	// Pin the older snapshot as the offline host's active snapshot.
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = ? WHERE id = ?`, "snap_active_old", "host_active"); err != nil {
		t.Fatalf("pin active snapshot: %v", err)
	}

	if err := s.CreateDriftEvents(ctx, []models.DriftEvent{
		{ID: "drift_old", WorkspaceID: ws, HostID: "host_fresh", Kind: "port_opened", Severity: models.SeverityHigh, Title: "old", CreatedAt: daysAgo(40)},
		{ID: "drift_fresh", WorkspaceID: ws, HostID: "host_fresh", Kind: "port_opened", Severity: models.SeverityHigh, Title: "fresh", CreatedAt: daysAgo(1)},
	}); err != nil {
		t.Fatalf("create drift events: %v", err)
	}
	for i, recorded := range []time.Time{daysAgo(40), daysAgo(1)} {
		if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: recorded, PostureScore: 100 - i}); err != nil {
			t.Fatalf("record posture %d: %v", i, err)
		}
	}

	count := func(table string) int {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}
	before := map[string]int{
		"snapshots":       count("snapshots"),
		"drift_events":    count("drift_events"),
		"posture_history": count("posture_history"),
	}

	for _, retention := range []int{0, -7} {
		pruned, err := s.PruneExpiredHistory(ctx, retention, now)
		if err != nil || pruned != 0 {
			t.Fatalf("prune retention %d = %d, %v; want 0, nil", retention, pruned, err)
		}
		for table, want := range before {
			if got := count(table); got != want {
				t.Fatalf("retention %d deleted from %s: %d rows, want %d", retention, table, got, want)
			}
		}
	}

	pruned, err := s.PruneExpiredHistory(ctx, 30, now)
	if err != nil {
		t.Fatalf("prune expired history: %v", err)
	}
	if pruned != 4 {
		t.Fatalf("pruned rows = %d, want 4", pruned)
	}

	preserved := map[string]bool{
		"snap_active_old": true,
		"snap_active_new": true,
		"snap_latest_new": true,
		"snap_fresh_new":  true,
	}
	for _, snap := range snaps {
		_, err := s.GetSnapshot(ctx, ws, snap.ID)
		if present := err == nil; present != preserved[snap.ID] {
			t.Fatalf("snapshot %s present = %v, want %v (err = %v)", snap.ID, present, preserved[snap.ID], err)
		}
	}
	if got := count("drift_events"); got != 1 {
		t.Fatalf("drift_events rows = %d, want 1", got)
	}
	if got := count("posture_history"); got != 1 {
		t.Fatalf("posture_history rows = %d, want 1", got)
	}
}
