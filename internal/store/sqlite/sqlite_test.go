package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

var sqliteTestTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) {
	return Open(path)
})

const expectedSchemaVersion = 34

func newFreshTestStore(t *testing.T) *SQLiteStore {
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

func requiresFreshSQLiteStore(testName string) bool {
	lower := strings.ToLower(testName)
	for _, token := range []string{"migration", "bootstrap", "wal"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return strings.Contains(strings.ReplaceAll(lower, "refresh", ""), "fresh")
}

func newTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	if requiresFreshSQLiteStore(t.Name()) {
		return newFreshTestStore(t)
	}
	s := testdb.OpenMemory(t, sqliteTestTemplate, Open)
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

	if err := s.UpsertWebhook(ctx, models.Webhook{ID: "chan_1", WorkspaceID: ws1, Name: "one", URL: "https://example.invalid/hook", MinSeverity: models.SeverityHigh}); err != nil {
		t.Fatalf("create channel ws1: %v", err)
	}
	if err := s.UpsertWebhook(ctx, models.Webhook{ID: "chan_2", WorkspaceID: ws2, Name: "two", URL: "https://example.invalid/hook", MinSeverity: models.SeverityLow}); err != nil {
		t.Fatalf("create channel ws2: %v", err)
	}
	if _, err := s.GetWebhook(ctx, ws2, "chan_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace get channel error = %v, want ErrNotFound", err)
	}
	channels, err := s.ListWebhooks(ctx, ws2)
	if err != nil || len(channels) != 1 || channels[0].ID != "chan_2" {
		t.Fatalf("list channels ws2 = %+v, %v", channels, err)
	}
	if err := s.UpsertWebhook(ctx, models.Webhook{ID: "chan_1", WorkspaceID: ws2, Name: "hijack", URL: "https://example.invalid/hook"}); !errors.Is(err, store.ErrConflict) {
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestListFindingsFilters(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	s.invalidateSuppressionExpiry(ws)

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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws1, models.Host{ID: "host_1"}, models.Snapshot{ID: "snap_mv"}, nil, nil, true, "", 0); err != nil {
		t.Fatalf("enqueue job before move: %v", err)
	}

	if err := s.MoveHost(ctx, ws1, ws2, "host_1"); err != nil {
		t.Fatalf("move host: %v", err)
	}
	movedJob, err := s.GetHostAnalysisJob(ctx, ws2, "host_1")
	if err != nil || movedJob.WorkspaceID != ws2 || movedJob.SnapshotID != "snap_mv" {
		t.Fatalf("job after move = %+v, %v", movedJob, err)
	}
	if _, err := s.GetHostAnalysisJob(ctx, ws1, "host_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("source workspace job after move = %v, want ErrNotFound", err)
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestMigrationV32HAFencingFromV31(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "fencing.db")
	raw := openLegacyEnterpriseDB(t, path, 31)
	_, err := raw.Exec(`
		INSERT INTO workspaces(id, name, created_at) VALUES ('ws', 'Upgrade', CURRENT_TIMESTAMP);
		INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES ('h', 'ws', 'host', CURRENT_TIMESTAMP);
		INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, created_at, updated_at)
			VALUES ('job', 'ws', 'h', 'snap', 3, 'running', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
		INSERT INTO governance_chain_meta(workspace_id, chain_enabled_at_ms, pruned_before_ms, pruned_through_seq, pruned_at_ms, updated_at)
			VALUES ('ws', 10, 20, 2, 30, CURRENT_TIMESTAMP)`)
	if closeErr := raw.Close(); err != nil || closeErr != nil {
		t.Fatalf("seed v31: %v, close: %v", err, closeErr)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var version, jobs, meta, leases, indexes int
	err = s.db.QueryRow(`SELECT (SELECT MAX(version) FROM schema_migrations),
		(SELECT COUNT(*) FROM analysis_jobs WHERE id = 'job' AND snapshot_id = 'snap' AND host_revision = 3
			AND status = 'running' AND attempts = 1 AND lease_token = ''),
		(SELECT COUNT(*) FROM governance_chain_meta WHERE workspace_id = 'ws' AND chain_enabled_at_ms = 10
			AND pruned_before_ms = 20 AND pruned_through_seq = 2 AND pruned_at_ms = 30 AND prune_token = ''),
		(SELECT COUNT(*) FROM governance_prune_leases),
		(SELECT COUNT(*) FROM sqlite_schema WHERE type = 'index' AND name = 'idx_governance_prune_leases_started')`).
		Scan(&version, &jobs, &meta, &leases, &indexes)
	if err != nil || version != expectedSchemaVersion || jobs != 1 || meta != 1 || leases != 0 || indexes != 1 {
		t.Fatalf("v%d jobs=%d meta=%d leases=%d indexes=%d err=%v", version, jobs, meta, leases, indexes, err)
	}
	ctx := t.Context()
	now := time.Now().UTC()
	job, err := s.LeaseAnalysisJob(ctx, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := s.BeginGovernancePrune(ctx, "ws", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM schema_migrations WHERE version = 32`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	if got, err := s.GetHostAnalysisJob(ctx, "ws", "h"); err != nil || got.LeaseToken != job.LeaseToken || got.LeaseToken == "" {
		t.Fatalf("repeated migration lost analysis lease: %v", err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM governance_prune_leases WHERE workspace_id = 'ws' AND prune_token = ?`,
		token).Scan(&leases); err != nil || leases != 1 {
		t.Fatalf("repeated migration lost prune lease: %d, %v", leases, err)
	}
}

func TestMigrationV12HostRevisionAndAnalysisJobs(t *testing.T) {
	t.Parallel()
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
		if m.version >= 12 {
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
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, "ws_v11", "V11", now); err != nil {
		raw.Close()
		t.Fatalf("insert v11 workspace: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES(?, ?, ?, ?)`, "host_v11", "ws_v11", "legacy", now); err != nil {
		raw.Close()
		t.Fatalf("insert v11 host: %v", err)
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 12`).Scan(&applied); err != nil {
		t.Fatalf("count v12 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v12 applied = %d, want 1", applied)
	}

	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(hosts)`)
	if err != nil {
		t.Fatalf("table_info hosts: %v", err)
	}
	revisionFound := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			t.Fatalf("scan table_info hosts: %v", err)
		}
		if name == "revision" {
			revisionFound = true
			if notNull != 1 || !dflt.Valid || dflt.String != "0" {
				t.Fatalf("hosts.revision definition = notnull %d default %q, want notnull 1 default 0", notNull, dflt.String)
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("table_info hosts rows: %v", err)
	}
	if !revisionFound {
		t.Fatal("hosts.revision column missing after migration v12")
	}

	var legacyRevision int64
	if err := s.db.QueryRowContext(ctx, `SELECT revision FROM hosts WHERE id = ?`, "host_v11").Scan(&legacyRevision); err != nil {
		t.Fatalf("read legacy host revision: %v", err)
	}
	if legacyRevision != 0 {
		t.Fatalf("legacy host revision = %d, want 0", legacyRevision)
	}

	var jobsTable int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'analysis_jobs'`).Scan(&jobsTable); err != nil {
		t.Fatalf("find analysis_jobs table: %v", err)
	}
	if jobsTable != 1 {
		t.Fatal("analysis_jobs table missing after migration v12")
	}
	jobColumns := map[string]bool{}
	jobRows, err := s.db.QueryContext(ctx, `PRAGMA table_info(analysis_jobs)`)
	if err != nil {
		t.Fatalf("table_info analysis_jobs: %v", err)
	}
	for jobRows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := jobRows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			jobRows.Close()
			t.Fatalf("scan table_info analysis_jobs: %v", err)
		}
		jobColumns[name] = true
	}
	jobRows.Close()
	if err := jobRows.Err(); err != nil {
		t.Fatalf("table_info analysis_jobs rows: %v", err)
	}
	for _, column := range []string{"snapshot_id", "host_revision", "lease_until", "max_attempts"} {
		if !jobColumns[column] {
			t.Fatalf("analysis_jobs.%s column missing", column)
		}
	}
	if jobColumns["facts_json"] {
		t.Fatal("analysis_jobs must not store snapshot facts")
	}
	tableRows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer tableRows.Close()
	for tableRows.Next() {
		var name string
		if err := tableRows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		lower := strings.ToLower(name)
		if strings.Contains(lower, "log") || strings.Contains(lower, "audit") {
			t.Fatalf("unexpected raw log/audit table %q", name)
		}
	}
	if err := tableRows.Err(); err != nil {
		t.Fatalf("list tables rows: %v", err)
	}
}

func TestRecordHostHeartbeatNarrowUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_beat", WorkspaceID: ws, Hostname: "beat", Status: models.HostStatusAwaitingFirstSnapshot,
		PostureScore: 73, FindingCounts: models.SeverityCounts{Critical: 2, High: 1},
		LatestSnapshotID: "snap_pinned", Revision: 5, Tags: map[string]string{"env": "prod"},
	}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}

	at := ts(2026, 7, 1, 12, 0, 0)
	uptime := int64(4242)
	host, err := s.RecordHostHeartbeat(ctx, ws, "host_beat", at, "1.9.0", &uptime)
	if err != nil {
		t.Fatalf("record heartbeat: %v", err)
	}
	assertTime(t, "last heartbeat", host.LastHeartbeatAt, at)
	if host.Status != models.HostStatusOnline {
		t.Fatalf("status = %q, want online", host.Status)
	}
	if host.AgentVersion != "1.9.0" || host.UptimeSeconds != uptime {
		t.Fatalf("agent version/uptime = %q/%d", host.AgentVersion, host.UptimeSeconds)
	}
	if host.PostureScore != 73 || host.FindingCounts.Critical != 2 || host.FindingCounts.High != 1 {
		t.Fatalf("heartbeat clobbered posture/counts: %+v", host)
	}
	if host.LatestSnapshotID != "snap_pinned" || host.Revision != 5 {
		t.Fatalf("heartbeat clobbered snapshot/revision: %+v", host)
	}
	if host.Tags["env"] != "prod" {
		t.Fatalf("heartbeat lost tags: %+v", host.Tags)
	}

	at2 := at.Add(time.Minute)
	host, err = s.RecordHostHeartbeat(ctx, ws, "host_beat", at2, "", nil)
	if err != nil {
		t.Fatalf("record bare heartbeat: %v", err)
	}
	if host.AgentVersion != "1.9.0" || host.UptimeSeconds != uptime {
		t.Fatalf("bare heartbeat clobbered version/uptime: %+v", host)
	}
	assertTime(t, "last heartbeat 2", host.LastHeartbeatAt, at2)

	if err := s.UpsertHost(ctx, models.Host{ID: "host_new", WorkspaceID: ws, Hostname: "new"}); err != nil {
		t.Fatalf("upsert fresh host: %v", err)
	}
	host, err = s.RecordHostHeartbeat(ctx, ws, "host_new", at2, "2.0.0", nil)
	if err != nil {
		t.Fatalf("record heartbeat for fresh host: %v", err)
	}
	if host.Status != models.HostStatusAwaitingFirstSnapshot {
		t.Fatalf("fresh host status = %q, want awaiting_first_snapshot", host.Status)
	}

	if _, err := s.RecordHostHeartbeat(ctx, ws, "host_missing", at, "", nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing host heartbeat error = %v, want ErrNotFound", err)
	}

	if err := s.UpsertHost(ctx, models.Host{ID: "host_beat", WorkspaceID: ws, Hostname: "beat", Revision: 2}); err != nil {
		t.Fatalf("upsert stale revision: %v", err)
	}
	stale, err := s.GetHost(ctx, ws, "host_beat")
	if err != nil {
		t.Fatalf("get host after stale upsert: %v", err)
	}
	if stale.Revision != 5 {
		t.Fatalf("revision regressed to %d, want 5", stale.Revision)
	}
	if err := s.UpsertHost(ctx, models.Host{ID: "host_beat", WorkspaceID: ws, Hostname: "beat", Revision: 9}); err != nil {
		t.Fatalf("upsert newer revision: %v", err)
	}
	bumped, err := s.GetHost(ctx, ws, "host_beat")
	if err != nil {
		t.Fatalf("get host after revision bump: %v", err)
	}
	if bumped.Revision != 9 {
		t.Fatalf("revision = %d, want 9", bumped.Revision)
	}
}

func TestAcceptSnapshotAtomicQueueAndRevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_atomic", WorkspaceID: ws, Hostname: "old-name", Status: models.HostStatusAwaitingFirstSnapshot,
		AgentTokenHash: "tokhash_keep",
		PostureScore:   81, FindingCounts: models.SeverityCounts{High: 3}, Revision: 2,
		Tags: map[string]string{"role": "web"},
	}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}

	created := ts(2026, 7, 2, 9, 0, 0)
	host := models.Host{ID: "host_atomic", Hostname: "new-name", OS: "linux", Distro: "ubuntu", AgentVersion: "1.4.0"}
	drift := []models.DriftEvent{{
		WorkspaceID: ws, HostID: "host_atomic", Kind: "port_opened", Severity: models.SeverityHigh, Title: "opened 22/tcp",
	}}
	fim := []models.Finding{{Fingerprint: "fim-fp", Category: models.CategoryFIM, Severity: models.SeverityMedium, Title: "binary changed"}}
	updated, job, err := s.AcceptSnapshotAtomic(ctx, ws, host, models.Snapshot{ID: "snap_a", CreatedAt: created}, drift, fim, true, "https://hub.example", 1)
	if err != nil {
		t.Fatalf("accept snapshot: %v", err)
	}
	if job == nil || job.Status != models.AnalysisJobStatusPending || job.SnapshotID != "snap_a" || job.HostRevision != 3 {
		t.Fatalf("job = %+v, want pending snap_a revision 3", job)
	}
	if updated.Revision != 3 {
		t.Fatalf("host revision = %d, want 3", updated.Revision)
	}
	if updated.LatestSnapshotID != "snap_a" || updated.Status != models.HostStatusOnline || updated.Hostname != "new-name" {
		t.Fatalf("host snapshot pointer/metadata = %+v", updated)
	}
	if updated.PostureScore != 81 || updated.FindingCounts.High != 3 {
		t.Fatalf("accept clobbered posture/counts: %+v", updated)
	}
	if updated.AgentTokenHash != "tokhash_keep" {
		t.Fatalf("accept clobbered agent token hash: %q", updated.AgentTokenHash)
	}
	if updated.Tags["role"] != "web" {
		t.Fatalf("accept clobbered tags: %+v", updated.Tags)
	}
	assertTime(t, "last snapshot", *updated.LastSnapshotAt, created)
	assertTime(t, "last heartbeat", updated.LastHeartbeatAt, created)

	if _, err := s.GetSnapshot(ctx, ws, "snap_a"); err != nil {
		t.Fatalf("snapshot not persisted: %v", err)
	}
	events, err := s.ListDriftEvents(ctx, ws, "host_atomic", 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("drift events = %d, %v; want 1", len(events), err)
	}
	findings, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_atomic"})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %d, %v; want 1", len(findings), err)
	}

	created2 := created.Add(time.Minute)
	updated, coalesced, err := s.AcceptSnapshotAtomic(ctx, ws, host, models.Snapshot{ID: "snap_b", CreatedAt: created2}, nil, nil, true, "https://hub.example", 1)
	if err != nil {
		t.Fatalf("coalesce snapshot: %v", err)
	}
	if coalesced.ID != job.ID {
		t.Fatalf("coalesced job id = %q, want %q", coalesced.ID, job.ID)
	}
	if !coalesced.CreatedAt.Equal(job.CreatedAt) {
		t.Fatalf("coalesced job created_at = %s, want %s", coalesced.CreatedAt, job.CreatedAt)
	}
	if coalesced.SnapshotID != "snap_b" || coalesced.HostRevision != 4 || coalesced.Attempts != 0 {
		t.Fatalf("coalesced job = %+v", coalesced)
	}
	if updated.Revision != 4 {
		t.Fatalf("host revision after coalesce = %d, want 4", updated.Revision)
	}

	if err := s.UpsertHost(ctx, models.Host{ID: "host_full", WorkspaceID: ws, Hostname: "full"}); err != nil {
		t.Fatalf("upsert second host: %v", err)
	}
	_, _, err = s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "host_full"}, models.Snapshot{ID: "snap_c", CreatedAt: created2}, nil, nil, true, "", 1)
	if !errors.Is(err, store.ErrQueueFull) {
		t.Fatalf("queue full error = %v, want ErrQueueFull", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_c"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("queue-full snapshot error = %v, want ErrNotFound", err)
	}
	fullHost, err := s.GetHost(ctx, ws, "host_full")
	if err != nil {
		t.Fatalf("get queue-full host: %v", err)
	}
	if fullHost.Revision != 0 || fullHost.LatestSnapshotID != "" {
		t.Fatalf("queue-full host mutated: %+v", fullHost)
	}

	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "host_missing"}, models.Snapshot{}, nil, nil, false, "", 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing host accept error = %v, want ErrNotFound", err)
	}
}

func TestCommitHostAnalysisIfRevision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	if err := s.UpsertHost(ctx, models.Host{ID: "host_commit", WorkspaceID: ws, Hostname: "commit"}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	created := ts(2026, 7, 3, 8, 0, 0)
	host := models.Host{ID: "host_commit", Hostname: "commit"}
	updated, _, err := s.AcceptSnapshotAtomic(ctx, ws, host, models.Snapshot{ID: "snap_1", CreatedAt: created}, nil, nil, false, "", 0)
	if err != nil {
		t.Fatalf("accept snapshot: %v", err)
	}
	if updated.Revision != 1 {
		t.Fatalf("revision = %d, want 1", updated.Revision)
	}

	findings := []models.Finding{
		{Fingerprint: "fp-critical", Severity: models.SeverityCritical, Title: "critical issue"},
		{Fingerprint: "fp-low", Severity: models.SeverityLow, Title: "low issue"},
	}
	drift := []models.DriftEvent{{WorkspaceID: ws, HostID: "host_commit", Kind: "pkg_added", Severity: models.SeverityLow, Title: "added"}}
	now := created.Add(time.Minute)
	persisted, committed, err := s.CommitHostAnalysisIfRevision(ctx, ws, "host_commit", 1, findings, drift, now)
	if err != nil {
		t.Fatalf("commit analysis: %v", err)
	}
	if len(persisted) != 2 || committed.Tags == nil {
		t.Fatalf("commit result persisted=%d tags=%v", len(persisted), committed.Tags)
	}
	if committed.Revision != 1 || committed.Status != models.HostStatusOnline {
		t.Fatalf("committed host = %+v", committed)
	}
	if committed.FindingCounts.Critical != 1 || committed.FindingCounts.Low != 1 {
		t.Fatalf("committed counts = %+v", committed.FindingCounts)
	}

	all, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_commit"})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	wantCounts := analyzer.CountOpenFindings(all)
	wantScore := analyzer.ComputePostureScore(all)
	if committed.FindingCounts != wantCounts || committed.PostureScore != wantScore {
		t.Fatalf("committed posture = %d/%+v, want %d/%+v", committed.PostureScore, committed.FindingCounts, wantScore, wantCounts)
	}
	stored, err := s.GetHost(ctx, ws, "host_commit")
	if err != nil {
		t.Fatalf("get committed host: %v", err)
	}
	if stored.PostureScore != wantScore || stored.FindingCounts != wantCounts {
		t.Fatalf("stored posture = %d/%+v, want %d/%+v", stored.PostureScore, stored.FindingCounts, wantScore, wantCounts)
	}

	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, host, models.Snapshot{ID: "snap_2", CreatedAt: created.Add(2 * time.Minute)}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept newer snapshot: %v", err)
	}
	_, _, err = s.CommitHostAnalysisIfRevision(ctx, ws, "host_commit", 1, []models.Finding{{Fingerprint: "fp-stale", Severity: models.SeverityHigh, Title: "stale"}}, nil, now.Add(time.Minute))
	if !errors.Is(err, store.ErrStaleRevision) {
		t.Fatalf("stale commit error = %v, want ErrStaleRevision", err)
	}
	after, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_commit"})
	if err != nil {
		t.Fatalf("list findings after stale commit: %v", err)
	}
	if len(after) != 2 {
		t.Fatalf("stale commit mutated findings: %d rows", len(after))
	}
	stored, err = s.GetHost(ctx, ws, "host_commit")
	if err != nil {
		t.Fatalf("get host after stale commit: %v", err)
	}
	if stored.PostureScore != wantScore || stored.Revision != 2 {
		t.Fatalf("stale commit mutated host: %+v", stored)
	}

	if _, _, err := s.CommitHostAnalysisIfRevision(ctx, ws, "host_missing", 1, nil, nil, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing host commit error = %v, want ErrNotFound", err)
	}

	if err := s.RecalculateHostPosture(ctx, ws, "host_commit", 42, models.SeverityCounts{High: 4}); err != nil {
		t.Fatalf("recalculate posture: %v", err)
	}
	recalc, err := s.GetHost(ctx, ws, "host_commit")
	if err != nil {
		t.Fatalf("get host after posture recalculation: %v", err)
	}
	if recalc.PostureScore != 42 || recalc.FindingCounts.High != 4 {
		t.Fatalf("recalculated posture = %d/%+v", recalc.PostureScore, recalc.FindingCounts)
	}
	if err := s.RecalculateHostPosture(ctx, ws, "host_missing", 0, models.SeverityCounts{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing host posture error = %v, want ErrNotFound", err)
	}
}

func acceptJobForTest(t *testing.T, s *SQLiteStore, ws, hostID, snapID string, at time.Time) *models.AnalysisJob {
	t.Helper()
	ctx := context.Background()
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: hostID}); err != nil {
		t.Fatalf("upsert host %s: %v", hostID, err)
	}
	_, job, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID}, models.Snapshot{ID: snapID, CreatedAt: at}, nil, nil, true, "", 0)
	if err != nil {
		t.Fatalf("accept snapshot %s: %v", snapID, err)
	}
	if job == nil {
		t.Fatal("expected analysis job")
	}
	return job
}

func TestAnalysisJobLeaseBackoffAndRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	t0 := ts(2026, 7, 4, 10, 0, 0)
	job := acceptJobForTest(t, s, ws, "host_lease", "snap_lease", t0)
	snapID := job.SnapshotID

	leased, err := s.LeaseAnalysisJob(ctx, t0, 30*time.Second)
	if err != nil {
		t.Fatalf("lease job: %v", err)
	}
	if leased.ID != job.ID || leased.Status != models.AnalysisJobStatusRunning || leased.Attempts != 1 {
		t.Fatalf("leased job = %+v", leased)
	}
	if leased.LeaseUntil == nil || !leased.LeaseUntil.Equal(t0.Add(30*time.Second)) {
		t.Fatalf("lease until = %v, want %v", leased.LeaseUntil, t0.Add(30*time.Second))
	}

	if _, err := s.LeaseAnalysisJob(ctx, t0.Add(10*time.Second), 30*time.Second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("early rele lease error = %v, want ErrNotFound", err)
	}

	if err := s.FailAnalysisJob(ctx, job.ID, snapID, leased.LeaseToken, "collector boom", 60*time.Second, t0.Add(10*time.Second)); err != nil {
		t.Fatalf("fail job: %v", err)
	}
	backoff, err := s.GetHostAnalysisJob(ctx, ws, "host_lease")
	if err != nil {
		t.Fatalf("get backed-off job: %v", err)
	}
	if backoff.Status != models.AnalysisJobStatusPending || backoff.Attempts != 1 || backoff.LastError != "collector boom" {
		t.Fatalf("backoff job = %+v", backoff)
	}
	if backoff.LeaseUntil == nil || !backoff.LeaseUntil.Equal(t0.Add(70*time.Second)) {
		t.Fatalf("backoff lease until = %v, want %v", backoff.LeaseUntil, t0.Add(70*time.Second))
	}

	leased, err = s.LeaseAnalysisJob(ctx, t0.Add(71*time.Second), 30*time.Second)
	if err != nil || leased.Attempts != 2 {
		t.Fatalf("second lease = %+v, %v", leased, err)
	}
	if err := s.FailAnalysisJob(ctx, job.ID, snapID, leased.LeaseToken, "still failing", time.Minute, t0.Add(80*time.Second)); err != nil {
		t.Fatalf("second fail: %v", err)
	}
	leased, err = s.LeaseAnalysisJob(ctx, t0.Add(3*time.Minute), 30*time.Second)
	if err != nil || leased.Attempts != 3 {
		t.Fatalf("third lease = %+v, %v", leased, err)
	}
	if err := s.FailAnalysisJob(ctx, job.ID, snapID, leased.LeaseToken, "fatal", time.Minute, t0.Add(3*time.Minute)); err != nil {
		t.Fatalf("third fail: %v", err)
	}
	failed, err := s.GetHostAnalysisJob(ctx, ws, "host_lease")
	if err != nil {
		t.Fatalf("get failed job: %v", err)
	}
	if failed.Status != models.AnalysisJobStatusFailed || failed.LastError != "fatal" || failed.LeaseUntil != nil {
		t.Fatalf("failed job = %+v", failed)
	}
	if _, err := s.LeaseAnalysisJob(ctx, t0.Add(4*time.Minute), 30*time.Second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed job lease error = %v, want ErrNotFound", err)
	}

	recoverAt := t0.Add(5 * time.Minute)
	job2 := acceptJobForTest(t, s, ws, "host_recover", "snap_recover", recoverAt)
	if _, err := s.LeaseAnalysisJob(ctx, recoverAt, time.Minute); err != nil {
		t.Fatalf("lease job for recovery: %v", err)
	}
	recovered, err := s.RecoverRunningAnalysisJobs(ctx, recoverAt.Add(10*time.Second))
	if err != nil || recovered != 1 {
		t.Fatalf("recover running jobs = %d, %v; want 1", recovered, err)
	}
	recoveredJob, err := s.GetHostAnalysisJob(ctx, ws, "host_recover")
	if err != nil {
		t.Fatalf("get recovered job: %v", err)
	}
	if recoveredJob.ID != job2.ID || recoveredJob.Status != models.AnalysisJobStatusPending || recoveredJob.LeaseUntil != nil {
		t.Fatalf("recovered job = %+v", recoveredJob)
	}

	released, err := s.LeaseAnalysisJob(ctx, recoverAt.Add(20*time.Second), time.Minute)
	if err != nil || released.Attempts != 2 {
		t.Fatalf("released-job lease = %+v, %v", released, err)
	}
	if err := s.ReleaseAnalysisJob(ctx, released.ID, released.SnapshotID, released.LeaseToken, recoverAt.Add(30*time.Second)); err != nil {
		t.Fatalf("release job: %v", err)
	}
	released, err = s.GetHostAnalysisJob(ctx, ws, "host_recover")
	if err != nil {
		t.Fatalf("get released job: %v", err)
	}
	if released.Status != models.AnalysisJobStatusPending || released.Attempts != 1 || released.LeaseUntil != nil {
		t.Fatalf("released job = %+v", released)
	}

	count, err := s.CountPendingAnalysisJobs(ctx, ws, nil)
	if err != nil || count != 1 {
		t.Fatalf("pending count = %d, %v; want 1", count, err)
	}
	count, err = s.CountPendingAnalysisJobs(ctx, ws, []string{"host_lease"})
	if err != nil || count != 0 {
		t.Fatalf("pending count for failed host = %d, %v; want 0", count, err)
	}
	count, err = s.CountPendingAnalysisJobs(ctx, ws, []string{})
	if err != nil || count != 0 {
		t.Fatalf("pending count for empty host list = %d, %v; want 0", count, err)
	}
}

func TestLeaseAnalysisJobTokenFencing(t *testing.T) {
	t.Parallel()
	ctx, s := t.Context(), newTestStore(t)
	now := ts(2026, 7, 5, 9, 0, 0)
	job := acceptJobForTest(t, s, models.DefaultWorkspaceID, "host_fence", "snap_fence", now)
	lease := func(at time.Time) *models.AnalysisJob {
		t.Helper()
		j, err := s.LeaseAnalysisJob(ctx, at, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		b, err := hex.DecodeString(j.LeaseToken)
		if err != nil || len(b) != 16 || j.LeaseToken != hex.EncodeToString(b) || j.ID != job.ID || j.SnapshotID != job.SnapshotID {
			t.Fatalf("invalid lease for %s: %v", job.ID, err)
		}
		raw, err := json.Marshal(j)
		if err != nil || strings.Contains(string(raw), j.LeaseToken) || strings.Contains(string(raw), "LeaseToken") || strings.Contains(string(raw), "lease_token") {
			t.Fatalf("lease token exposed in job JSON or marshal failed: %v", err)
		}
		return j
	}
	assertRunning := func(want *models.AnalysisJob) {
		t.Helper()
		got, err := s.GetHostAnalysisJob(ctx, job.WorkspaceID, job.HostID)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("active lease changed: %+v, %v", got, err)
		}
	}
	old := lease(now)
	current := lease(*old.LeaseUntil)
	if old.LeaseToken == current.LeaseToken || current.Attempts != 2 {
		t.Fatal("reclaim did not rotate the lease")
	}
	at := current.UpdatedAt.Add(time.Second)
	for _, token := range []string{"", "wrong", old.LeaseToken} {
		if err := s.CompleteAnalysisJob(ctx, job.ID, job.SnapshotID, token, at); err != nil {
			t.Fatal(err)
		}
		if err := s.FailAnalysisJob(ctx, job.ID, job.SnapshotID, token, "stale", time.Hour, at); err != nil {
			t.Fatal(err)
		}
		if err := s.ReleaseAnalysisJob(ctx, job.ID, job.SnapshotID, token, at); err != nil {
			t.Fatal(err)
		}
		assertRunning(current)
	}
	for i := range 2 {
		if err := s.ReleaseAnalysisJob(ctx, job.ID, job.SnapshotID, current.LeaseToken, at.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	var token string
	var attempts int
	if err := s.db.QueryRowContext(ctx, `SELECT attempts, lease_token FROM analysis_jobs WHERE id = ? AND status = 'pending'`,
		job.ID).Scan(&attempts, &token); err != nil || attempts != 1 || token != "" {
		t.Fatalf("double release: attempts=%d, token cleared=%t, err=%v", attempts, token == "", err)
	}
	next := lease(at.Add(2 * time.Second))
	if next.Attempts != current.Attempts || next.LeaseToken == current.LeaseToken {
		t.Fatal("re-leasing a released attempt must rotate its token")
	}
	if err := s.ReleaseAnalysisJob(ctx, job.ID, job.SnapshotID, current.LeaseToken, at.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	assertRunning(next)
	recovered, err := s.RecoverRunningAnalysisJobs(ctx, at.Add(4*time.Second))
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverRunningAnalysisJobs = (%d, %v), want (1, nil)", recovered, err)
	}
	for _, fn := range []func() error{
		func() error {
			return s.CompleteAnalysisJob(ctx, job.ID, job.SnapshotID, next.LeaseToken, at.Add(5*time.Second))
		},
		func() error {
			return s.FailAnalysisJob(ctx, job.ID, job.SnapshotID, next.LeaseToken, "stale", time.Hour, at.Add(5*time.Second))
		},
		func() error {
			return s.ReleaseAnalysisJob(ctx, job.ID, job.SnapshotID, next.LeaseToken, at.Add(5*time.Second))
		},
	} {
		if err := fn(); err != nil {
			t.Fatal(err)
		}
	}
	reclaimed := lease(at.Add(6 * time.Second))
	if reclaimed.LeaseToken == next.LeaseToken {
		t.Fatal("re-lease after recovery must rotate token")
	}
	if err := s.CompleteAnalysisJob(ctx, job.ID, job.SnapshotID, reclaimed.LeaseToken, at.Add(7*time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []func() error{
		func() error {
			return s.FailAnalysisJob(ctx, job.ID, job.SnapshotID, reclaimed.LeaseToken, "replay", time.Hour, at.Add(8*time.Second))
		},
		func() error {
			return s.ReleaseAnalysisJob(ctx, job.ID, job.SnapshotID, reclaimed.LeaseToken, at.Add(8*time.Second))
		},
	} {
		if err := fn(); err != nil {
			t.Fatal(err)
		}
	}
	done, err := s.GetHostAnalysisJob(ctx, job.WorkspaceID, job.HostID)
	if err != nil || done.Status != models.AnalysisJobStatusCompleted || done.LeaseToken != "" {
		t.Fatalf("replayed completed token mutated job: %+v, %v", done, err)
	}
}

func TestLeaseAnalysisJobMoveClearsToken(t *testing.T) {
	t.Parallel()
	ctx, s := t.Context(), newTestStore(t)
	now := ts(2026, 7, 5, 9, 0, 0)
	const dst = "ws_move"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: dst, Name: "Move"}); err != nil {
		t.Fatal(err)
	}
	job := acceptJobForTest(t, s, models.DefaultWorkspaceID, "host_move", "snap_move", now)
	leased, err := s.LeaseAnalysisJob(ctx, now, time.Minute)
	if err != nil || leased.LeaseToken == "" {
		t.Fatalf("lease before move: %v", err)
	}
	if err := s.MoveHost(ctx, job.WorkspaceID, dst, job.HostID); err != nil {
		t.Fatal(err)
	}
	var token string
	if err := s.db.QueryRowContext(ctx, `SELECT lease_token FROM analysis_jobs
		WHERE workspace_id = ? AND host_id = ? AND status = 'pending'`, dst, job.HostID).Scan(&token); err != nil || token != "" {
		t.Fatalf("moved job did not clear lease: %v", err)
	}
}

func TestLeaseAnalysisJobExpiredLeaseReclamation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	t0 := ts(2026, 7, 5, 10, 0, 0)
	job := acceptJobForTest(t, s, ws, "host_expire", "snap_expire", t0)

	for attempt := int64(1); attempt <= int64(job.MaxAttempts); attempt++ {
		leased, err := s.LeaseAnalysisJob(ctx, t0.Add(time.Duration(attempt)*time.Minute), 30*time.Second)
		if err != nil {
			t.Fatalf("lease attempt %d: %v", attempt, err)
		}
		if int64(leased.Attempts) != attempt {
			t.Fatalf("lease attempt = %d, want %d", leased.Attempts, attempt)
		}
	}

	if _, err := s.LeaseAnalysisJob(ctx, t0.Add(10*time.Minute), 30*time.Second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("exhausted lease error = %v, want ErrNotFound", err)
	}
	failed, err := s.GetHostAnalysisJob(ctx, ws, "host_expire")
	if err != nil {
		t.Fatalf("get exhausted job: %v", err)
	}
	if failed.Status != models.AnalysisJobStatusFailed || failed.LastError != "lease expired after max attempts" {
		t.Fatalf("exhausted job = %+v", failed)
	}

	crashAt := t0.Add(20 * time.Minute)
	crashed := acceptJobForTest(t, s, ws, "host_crash_final", "snap_crash_final", crashAt)
	for attempt := 1; attempt <= crashed.MaxAttempts; attempt++ {
		if _, err := s.LeaseAnalysisJob(ctx, crashAt.Add(time.Duration(attempt)*time.Minute), 30*time.Second); err != nil {
			t.Fatalf("crash lease attempt %d: %v", attempt, err)
		}
	}
	recovered, err := s.RecoverRunningAnalysisJobs(ctx, crashAt.Add(time.Duration(crashed.MaxAttempts)*time.Minute+5*time.Second))
	if err != nil || recovered != 0 {
		t.Fatalf("recover final-attempt running job = %d, %v; want 0", recovered, err)
	}
	finalJob, err := s.GetHostAnalysisJob(ctx, ws, "host_crash_final")
	if err != nil {
		t.Fatalf("get final-attempt job: %v", err)
	}
	if finalJob.Status != models.AnalysisJobStatusFailed || finalJob.Attempts != crashed.MaxAttempts {
		t.Fatalf("final-attempt crashed job = %+v, want failed at %d attempts", finalJob, crashed.MaxAttempts)
	}
	if _, err := s.LeaseAnalysisJob(ctx, crashAt.Add(30*time.Minute), 30*time.Second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("re-lease of failed crash job = %v, want ErrNotFound", err)
	}
}

func TestCompleteAnalysisJobIgnoresSupersededSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	t0 := ts(2026, 7, 6, 10, 0, 0)
	job := acceptJobForTest(t, s, ws, "host_complete", "snap_old", t0)
	old, err := s.LeaseAnalysisJob(ctx, t0, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, coalesced, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "host_complete"}, models.Snapshot{ID: "snap_new", CreatedAt: t0.Add(time.Minute)}, nil, nil, true, "", 0)
	if err != nil {
		t.Fatalf("accept newer snapshot: %v", err)
	}
	if coalesced.ID != job.ID || coalesced.SnapshotID != "snap_new" {
		t.Fatalf("coalesced job = %+v", coalesced)
	}

	var token string
	if err := s.db.QueryRowContext(ctx, `SELECT lease_token FROM analysis_jobs WHERE id = ?`, job.ID).Scan(&token); err != nil || token != "" {
		t.Fatalf("superseded token persisted: %v", err)
	}
	if err := s.CompleteAnalysisJob(ctx, job.ID, "snap_old", old.LeaseToken, t0.Add(2*time.Minute)); err != nil {
		t.Fatalf("complete superseded job: %v", err)
	}
	pending, err := s.GetHostAnalysisJob(ctx, ws, "host_complete")
	if err != nil {
		t.Fatalf("get job after superseded complete: %v", err)
	}
	if pending.Status != models.AnalysisJobStatusPending || pending.SnapshotID != "snap_new" {
		t.Fatalf("superseded complete changed job: %+v", pending)
	}

	current, err := s.LeaseAnalysisJob(ctx, t0.Add(2*time.Minute), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAnalysisJob(ctx, job.ID, "snap_old", current.LeaseToken, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetHostAnalysisJob(ctx, ws, "host_complete"); err != nil || got.Status != models.AnalysisJobStatusRunning {
		t.Fatalf("wrong snapshot completed job: %+v, %v", got, err)
	}
	if err := s.CompleteAnalysisJob(ctx, job.ID, "snap_new", current.LeaseToken, t0.Add(3*time.Minute)); err != nil {
		t.Fatalf("complete current job: %v", err)
	}
	done, err := s.GetHostAnalysisJob(ctx, ws, "host_complete")
	if err != nil {
		t.Fatalf("get completed job: %v", err)
	}
	if done.Status != models.AnalysisJobStatusCompleted || done.LeaseUntil != nil || done.LeaseToken != "" {
		t.Fatalf("completed job = %+v", done)
	}
}

func TestPruneExpiredHistoryKeepsActiveJobSnapshots(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	now := ts(2026, 8, 1, 0, 0, 0)
	old := now.AddDate(0, 0, -90)
	acceptJobForTest(t, s, ws, "host_prune_job", "snap_job_old", old)
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "host_prune_job"}, models.Snapshot{ID: "snap_job_new", CreatedAt: now.AddDate(0, 0, -1)}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept newer snapshot: %v", err)
	}

	if _, err := s.PruneExpiredHistory(ctx, 30, now); err != nil {
		t.Fatalf("prune with active job: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_job_old"); err != nil {
		t.Fatalf("active job snapshot pruned: %v", err)
	}

	job, err := s.LeaseAnalysisJob(ctx, now, time.Minute)
	if err != nil {
		t.Fatalf("lease prune job: %v", err)
	}
	if err := s.CompleteAnalysisJob(ctx, "missing", "snap_job_old", job.LeaseToken, now); err != nil {
		t.Fatalf("complete placeholder: %v", err)
	}
	if err := s.CompleteAnalysisJob(ctx, job.ID, "snap_job_old", job.LeaseToken, now); err != nil {
		t.Fatalf("complete prune job: %v", err)
	}
	if _, err := s.PruneExpiredHistory(ctx, 30, now); err != nil {
		t.Fatalf("prune after completion: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_job_old"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("completed job snapshot error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_job_new"); err != nil {
		t.Fatalf("latest snapshot pruned: %v", err)
	}
}

func TestReplaceHostInventorySkipsUnchangedPackagesAndUpdatesOnChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_inv", "alpha")

	t1 := ts(2026, 9, 1, 10, 0, 0)
	t2 := ts(2026, 9, 1, 11, 0, 0)
	t3 := ts(2026, 9, 1, 12, 0, 0)
	t4 := ts(2026, 9, 1, 13, 0, 0)

	base := models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"},
			{Name: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "api", Image: "app:1", Name: "musl", Version: "1.2.4", Ecosystem: "Alpine", Manager: "apk"},
		},
		Docker: models.DockerPosture{
			Available:  true,
			Containers: []models.DockerContainer{{ID: "c1", Name: "api", Image: "app:1", State: "running"}},
		},
	}
	if err := s.ReplaceHostInventory(ctx, ws, "host_inv", "alpha", base, t1); err != nil {
		t.Fatalf("initial replace: %v", err)
	}
	pkgs, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_inv"})
	if err != nil || len(pkgs) != 3 {
		t.Fatalf("initial packages = %+v, %v", pkgs, err)
	}
	for _, p := range pkgs {
		if !p.UpdatedAt.Equal(t1) {
			t.Fatalf("initial package updated_at = %v, want %v", p.UpdatedAt, t1)
		}
	}

	// Same packages in different order + new container: inventory_packages must skip rewrite while containers update.
	changedContainer := base
	changedContainer.Packages = []models.PackageInfo{base.Packages[1], base.Packages[0]}
	changedContainer.Docker.Containers = append(append([]models.DockerContainer(nil), base.Docker.Containers...),
		models.DockerContainer{ID: "c2", Name: "worker", Image: "worker:1", State: "running"})
	if err := s.ReplaceHostInventory(ctx, ws, "host_inv", "alpha", changedContainer, t2); err != nil {
		t.Fatalf("unchanged packages replace: %v", err)
	}
	pkgsAfter, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_inv"})
	if err != nil || len(pkgsAfter) != 3 {
		t.Fatalf("packages after unchanged = %+v, %v", pkgsAfter, err)
	}
	for _, p := range pkgsAfter {
		if !p.UpdatedAt.Equal(t1) {
			t.Fatalf("unchanged package was rewritten: updated_at = %v, want %v", p.UpdatedAt, t1)
		}
	}
	containers, err := s.SearchInventoryContainers(ctx, ws, store.InventoryFilter{HostID: "host_inv"})
	if err != nil || len(containers) != 2 {
		t.Fatalf("containers after update = %+v, %v", containers, err)
	}

	// Changed host package version must rewrite inventory_packages accurately.
	upgraded := changedContainer
	upgraded.Packages = []models.PackageInfo{
		{Name: "openssl", Version: "3.0.2", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	if err := s.ReplaceHostInventory(ctx, ws, "host_inv", "alpha", upgraded, t3); err != nil {
		t.Fatalf("changed package replace: %v", err)
	}
	pkgsUpgraded, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_inv", Query: "openssl"})
	if err != nil || len(pkgsUpgraded) != 1 || pkgsUpgraded[0].Version != "3.0.2" || !pkgsUpgraded[0].UpdatedAt.Equal(t3) {
		t.Fatalf("upgraded openssl = %+v, %v", pkgsUpgraded, err)
	}

	// Changed container package must also rewrite inventory_packages.
	upgraded.ContainerPackages = []models.ContainerPackageInfo{
		{ContainerID: "c1", ContainerName: "api", Image: "app:1", Name: "musl", Version: "1.2.5", Ecosystem: "Alpine", Manager: "apk"},
	}
	if err := s.ReplaceHostInventory(ctx, ws, "host_inv", "alpha", upgraded, t4); err != nil {
		t.Fatalf("changed container package replace: %v", err)
	}
	musl, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_inv", Query: "musl"})
	if err != nil || len(musl) != 1 || musl[0].Version != "1.2.5" || !musl[0].UpdatedAt.Equal(t4) {
		t.Fatalf("upgraded container package = %+v, %v", musl, err)
	}

	// Hostname-only change must rewrite packages with the new hostname.
	t5 := ts(2026, 9, 1, 14, 0, 0)
	if err := s.ReplaceHostInventory(ctx, ws, "host_inv", "alpha-renamed", upgraded, t5); err != nil {
		t.Fatalf("hostname change replace: %v", err)
	}
	renamed, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{HostID: "host_inv", Query: "musl"})
	if err != nil || len(renamed) != 1 || renamed[0].Hostname != "alpha-renamed" || !renamed[0].UpdatedAt.Equal(t5) {
		t.Fatalf("renamed package = %+v, %v", renamed, err)
	}
}

func TestGetLatestSnapshotsBatchedAndFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const ws2 = "ws_batch_other"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Other"}); err != nil {
		t.Fatalf("ensure ws2: %v", err)
	}

	t0 := ts(2026, 9, 2, 10, 0, 0)
	// h_atomic has hosts.latest_snapshot_id set via AcceptSnapshotAtomic.
	mustHost(t, s, ws, "h_atomic", "atomic-1")
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_atomic", Hostname: "atomic-1"}, models.Snapshot{ID: "s_old", CollectedAt: t0, CreatedAt: t0}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept old: %v", err)
	}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_atomic", Hostname: "atomic-1"}, models.Snapshot{ID: "s_new", CollectedAt: t0.Add(time.Minute), CreatedAt: t0.Add(time.Minute)}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept new: %v", err)
	}
	// h_fallback uses CreateSnapshot directly without setting hosts.latest_snapshot_id.
	mustHost(t, s, ws, "h_fallback", "fallback-1")
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "s_fb_1", WorkspaceID: ws, HostID: "h_fallback", CollectedAt: t0}); err != nil {
		t.Fatalf("create fb 1: %v", err)
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "s_fb_2", WorkspaceID: ws, HostID: "h_fallback", CollectedAt: t0.Add(time.Minute)}); err != nil {
		t.Fatalf("create fb 2: %v", err)
	}
	// h_empty has no snapshots.
	mustHost(t, s, ws, "h_empty", "empty-1")
	// Foreign workspace host.
	mustHost(t, s, ws2, "h_other", "other-1")
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "s_other", WorkspaceID: ws2, HostID: "h_other", CollectedAt: t0}); err != nil {
		t.Fatalf("create other: %v", err)
	}

	emptyMap, err := s.GetLatestSnapshots(ctx, ws, []string{})
	if err != nil || len(emptyMap) != 0 {
		t.Fatalf("empty hostIDs = %+v, %v", emptyMap, err)
	}

	all, err := s.GetLatestSnapshots(ctx, ws, nil)
	if err != nil {
		t.Fatalf("GetLatestSnapshots all: %v", err)
	}
	if len(all) != 2 || all["h_atomic"].ID != "s_new" || all["h_fallback"].ID != "s_fb_2" {
		t.Fatalf("all snapshots = %+v", all)
	}

	subset, err := s.GetLatestSnapshots(ctx, ws, []string{"h_fallback", "h_empty", "h_other"})
	if err != nil {
		t.Fatalf("GetLatestSnapshots subset: %v", err)
	}
	if len(subset) != 1 || subset["h_fallback"].ID != "s_fb_2" {
		t.Fatalf("subset snapshots = %+v", subset)
	}
}

func TestAnalysisJobStatsListHostsPageAndPing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const ws2 = "ws_stats_2"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Stats2"}); err != nil {
		t.Fatalf("ensure ws2: %v", err)
	}

	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping healthy db: %v", err)
	}

	t0 := ts(2026, 9, 3, 10, 0, 0)
	// h1: pending (oldest), h2: running, h3: failed, h4 (ws2): pending.
	acceptJobForTest(t, s, ws, "h_page_1", "s1", t0)
	acceptJobForTest(t, s, ws, "h_page_2", "s2", t0.Add(time.Minute))
	acceptJobForTest(t, s, ws, "h_page_3", "s3", t0.Add(2*time.Minute))
	acceptJobForTest(t, s, ws2, "h_page_4", "s4", t0.Add(3*time.Minute))

	if _, err := s.SetHostTags(ctx, ws, "h_page_2", map[string]string{"env": "prod"}, t0); err != nil {
		t.Fatalf("set tags: %v", err)
	}

	// Lease h_page_1 (now running), fail h_page_1 max attempts -> failed, then lease h_page_2 (now running).
	job1, err := s.LeaseAnalysisJob(ctx, t0.Add(4*time.Minute), time.Minute)
	if err != nil || job1.HostID != "h_page_1" {
		t.Fatalf("lease job1 = %+v, %v", job1, err)
	}
	for i := 0; i < 3; i++ {
		if i > 0 {
			job1, err = s.LeaseAnalysisJob(ctx, t0.Add(time.Duration(4+i)*time.Minute), time.Minute)
			if err != nil {
				t.Fatalf("re-lease job1: %v", err)
			}
		}
		if err := s.FailAnalysisJob(ctx, job1.ID, job1.SnapshotID, job1.LeaseToken, "boom", 0, t0.Add(time.Duration(4+i)*time.Minute)); err != nil {
			t.Fatalf("fail job1: %v", err)
		}
	}
	job2, err := s.LeaseAnalysisJob(ctx, t0.Add(7*time.Minute), 5*time.Minute)
	if err != nil || job2.HostID != "h_page_2" {
		t.Fatalf("lease job2 = %+v, %v", job2, err)
	}

	now := t0.Add(10 * time.Minute)
	wsStats, err := s.AnalysisJobStats(ctx, ws, nil, now)
	if err != nil {
		t.Fatalf("AnalysisJobStats ws: %v", err)
	}
	if wsStats.Pending != 1 || wsStats.Running != 1 || wsStats.Failed != 1 || wsStats.OldestPendingSeconds != 480 {
		t.Fatalf("wsStats = %+v, want pending=1 running=1 failed=1 oldest=480s", wsStats)
	}
	// Re-queuing a previously failed host uses updated_at rather than the original created_at.
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_page_1", Hostname: "h_page_1"}, models.Snapshot{ID: "s1_requeue", CreatedAt: t0.Add(9 * time.Minute), CollectedAt: t0.Add(9 * time.Minute)}, nil, nil, true, "", 10); err != nil {
		t.Fatalf("requeue h_page_1: %v", err)
	}
	requeuedStats, err := s.AnalysisJobStats(ctx, ws, []string{"h_page_1"}, now)
	if err != nil {
		t.Fatalf("AnalysisJobStats requeued: %v", err)
	}
	if requeuedStats.Pending != 1 || requeuedStats.Failed != 0 || requeuedStats.OldestPendingSeconds != 60 {
		t.Fatalf("requeuedStats = %+v, want pending=1 failed=0 oldest=60s", requeuedStats)
	}
	globalStats, err := s.AnalysisJobStats(ctx, "", nil, now)
	if err != nil {
		t.Fatalf("AnalysisJobStats global: %v", err)
	}
	if globalStats.Pending != 3 || globalStats.Running != 1 || globalStats.Failed != 0 {
		t.Fatalf("globalStats = %+v, want pending=3 running=1 failed=0", globalStats)
	}

	// ListHostsPage deterministic pagination + scoped tags.
	p1, err := s.ListHostsPage(ctx, ws, "", 2)
	if err != nil || len(p1) != 2 || p1[0].ID != "h_page_1" || p1[1].ID != "h_page_2" || p1[1].Tags["env"] != "prod" {
		t.Fatalf("page 1 = %+v, %v", p1, err)
	}
	p2, err := s.ListHostsPage(ctx, ws, p1[len(p1)-1].ID, 2)
	if err != nil || len(p2) != 1 || p2[0].ID != "h_page_3" {
		t.Fatalf("page 2 = %+v, %v", p2, err)
	}
	p3, err := s.ListHostsPage(ctx, ws, p2[len(p2)-1].ID, 2)
	if err != nil || len(p3) != 0 {
		t.Fatalf("page 3 = %+v, %v", p3, err)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping on closed db should return error")
	}
}

func TestWALReadPoolPostureSummaryAndMoveHostSuppressionCache(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newFreshTestStore(t)
	if s.readDB == nil {
		t.Fatal("file-backed SQLiteStore should initialize readDB")
	}
	var queryOnly int
	if err := s.reader().QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly); err != nil || queryOnly != 1 {
		t.Fatalf("reader PRAGMA query_only = %d, err=%v, want 1", queryOnly, err)
	}
	mem, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open memory: %v", err)
	}
	defer mem.Close()
	if mem.readDB != nil {
		t.Fatal("in-memory SQLiteStore must not split readDB")
	}

	const ws = models.DefaultWorkspaceID
	empty, err := s.GetWorkspacePostureSummary(ctx, ws)
	if err != nil || empty.HostsTotal != 0 || empty.PostureScore != 100 {
		t.Fatalf("empty posture summary = %+v, %v", empty, err)
	}

	now := time.Now().UTC()
	for _, h := range []models.Host{
		{ID: "h_scored_1", WorkspaceID: ws, Hostname: "s1", Status: models.HostStatusOnline, PostureScore: 80, LatestSnapshotID: "snap1", CreatedAt: now},
		{ID: "h_scored_2", WorkspaceID: ws, Hostname: "s2", Status: models.HostStatusOffline, PostureScore: 60, LatestSnapshotID: "snap2", CreatedAt: now},
		{ID: "h_awaiting", WorkspaceID: ws, Hostname: "a1", Status: models.HostStatusOnline, PostureScore: 100, CreatedAt: now},
	} {
		if err := s.UpsertHost(ctx, h); err != nil {
			t.Fatalf("upsert host %s: %v", h.ID, err)
		}
	}
	if n, err := s.CountHosts(ctx, ws); err != nil || n != 3 {
		t.Fatalf("CountHosts = %d, %v, want 3", n, err)
	}
	if _, err := s.ReplaceHostFindings(ctx, ws, "h_scored_1", []models.Finding{
		{ID: "f1", Fingerprint: "fp1", RuleID: "r1", Severity: models.SeverityCritical, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen, Title: "t1"},
		{ID: "f2", Fingerprint: "fp2", RuleID: "r2", Severity: models.SeverityHigh, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Title: "t2"},
	}, now); err != nil {
		t.Fatalf("replace findings: %v", err)
	}
	summary, err := s.GetWorkspacePostureSummary(ctx, ws)
	if err != nil {
		t.Fatalf("GetWorkspacePostureSummary: %v", err)
	}
	if summary.HostsTotal != 3 || summary.HostsOnline != 1 || summary.PostureScore != 70 || summary.CriticalCount != 1 || summary.HighCount != 1 || summary.ToxicCount != 1 {
		t.Fatalf("summary = %+v", summary)
	}

	// MoveHost must invalidate destination workspace's suppression expiry cache.
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: "ws_dst", Name: "Dst"}); err != nil {
		t.Fatalf("ensure ws_dst: %v", err)
	}
	if _, err := s.ListFindings(ctx, "ws_dst", store.FindingFilter{}); err != nil {
		t.Fatalf("prime ws_dst cache: %v", err)
	}
	past := now.Add(-time.Hour)
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: "h_scored_1", Fingerprint: "fp2", Reason: "temp", ExpiresAt: &past}); err != nil {
		t.Fatalf("upsert suppression: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'suppressed' WHERE workspace_id = ? AND id = 'f2'`, ws); err != nil {
		t.Fatalf("force suppressed: %v", err)
	}
	if err := s.MoveHost(ctx, ws, "ws_dst", "h_scored_1"); err != nil {
		t.Fatalf("MoveHost: %v", err)
	}
	moved, err := s.ListFindings(ctx, "ws_dst", store.FindingFilter{HostID: "h_scored_1", Status: models.FindingStatusOpen})
	if err != nil || len(moved) != 2 {
		t.Fatalf("moved open findings = %d (err=%v), want 2 after expired suppression reopened", len(moved), err)
	}
}

func explainPlanDetails(t *testing.T, s *SQLiteStore, query string, args ...any) string {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("explain query plan: %v", err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatalf("scan query plan: %v", err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate query plan: %v", err)
	}
	return strings.Join(details, " | ")
}

func listFindingsPlanQuery(filter store.FindingFilter) (string, []any) {
	whereOrder, args := listFindingsWhereOrder(models.DefaultWorkspaceID, filter)
	return selectFindingRowsSQL(whereOrder, 10), append(args, 10)
}

func TestListFindingsQueryPlans(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testdb.OpenFile(t, sqliteTestTemplate, "vulnfrog.db", Open)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_plan_1", "plan-1")
	mustHost(t, s, ws, "h_plan_2", "plan-2")
	for i := 3; i <= 12; i++ {
		id := fmt.Sprintf("h_plan_%d", i)
		mustHost(t, s, ws, id, "plan-"+fmt.Sprint(i))
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin seed: %v", err)
	}
	now := ts(2026, 5, 1, 10, 0, 0)
	for i := 0; i < 240; i++ {
		hostID := fmt.Sprintf("h_plan_%d", i%12+1)
		category := string(models.CategoryExposure)
		if i%6 == 0 {
			category = string(models.CategoryToxicCombo)
		}
		severity := models.SeverityHigh
		if i%8 == 0 {
			severity = models.SeverityCritical
		}
		status := string(models.FindingStatusResolved)
		if i%4 == 0 {
			status = string(models.FindingStatusOpen)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO findings(id, workspace_id, host_id, snapshot_id, fingerprint, rule_id, category, severity, severity_rank, status, title, description, evidence_json, remediation, remediation_cmd, toxic_factors_json, cve_ids_json, port, service, first_seen_at, last_seen_at, resolved_at)
			 VALUES(?, ?, ?, '', ?, 'rule', ?, ?, ?, ?, 'title', '', '{}', '', '', '[]', '[]', 0, '', ?, ?, NULL)`,
			fmt.Sprintf("f_plan_%03d", i), ws, hostID, fmt.Sprintf("fp_plan_%03d", i), category, severity, models.SeverityRank(severity), status, formatTime(now), formatTime(now)); err != nil {
			t.Fatalf("seed finding %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}

	checkPlans := func(phase string) {
		t.Helper()
		singleStatus := store.FindingFilter{HostID: "h_plan_1", Status: models.FindingStatusOpen}
		query, args := listFindingsPlanQuery(singleStatus)
		plan := explainPlanDetails(t, s, query, args...)
		if !strings.Contains(plan, "idx_findings_ws_host_status_rank_last") || strings.Contains(plan, "TEMP B-TREE") {
			t.Fatalf("%s single-host status plan = %s", phase, plan)
		}

		singleHostID := store.FindingFilter{HostIDs: []string{"h_plan_1"}}
		where, _ := findingWhere(ws, singleHostID)
		if strings.Contains(where, " IN ") || !strings.Contains(where, "f.host_id = ?") {
			t.Fatalf("%s single HostIDs where = %s, want equality predicate", phase, where)
		}
		query, args = listFindingsPlanQuery(singleHostID)
		plan = explainPlanDetails(t, s, query, args...)
		if !strings.Contains(plan, "idx_findings_ws_host_rank_last") || strings.Contains(plan, "TEMP B-TREE") {
			t.Fatalf("%s single-host all-status plan = %s", phase, plan)
		}

		workspaceWide := store.FindingFilter{Status: models.FindingStatusOpen}
		query, args = listFindingsPlanQuery(workspaceWide)
		plan = explainPlanDetails(t, s, query, args...)
		if !strings.Contains(plan, "idx_findings_ws_status_rank") {
			t.Fatalf("%s workspace-wide plan = %s, want idx_findings_ws_status_rank", phase, plan)
		}

		overviewWhereOrder, overviewArgs := fleetFindingOverviewTopWhereOrder(ws, store.FindingFilter{})
		overviewQuery := selectFindingRowsSQL(overviewWhereOrder, 10)
		overviewArgs = append(overviewArgs, 10)
		plan = explainPlanDetails(t, s, overviewQuery, overviewArgs...)
		if !strings.Contains(plan, "idx_findings_overview_top") {
			t.Fatalf("%s overview top plan = %s, want idx_findings_overview_top", phase, plan)
		}
		if strings.Contains(plan, "TEMP B-TREE") {
			t.Fatalf("%s overview top plan = %s, want no temp B-tree", phase, plan)
		}

		singleOverviewWhereOrder, singleOverviewArgs := fleetFindingOverviewTopWhereOrder(ws, store.FindingFilter{HostID: "h_plan_1"})
		singleOverviewQuery := selectFindingRowsSQL(singleOverviewWhereOrder, 10)
		singleOverviewArgs = append(singleOverviewArgs, 10)
		plan = explainPlanDetails(t, s, singleOverviewQuery, singleOverviewArgs...)
		if (!strings.Contains(plan, "idx_findings_ws_status") && !strings.Contains(plan, "idx_findings_ws_host_status_rank_last")) || strings.Contains(plan, "idx_findings_overview_top") {
			t.Fatalf("%s single-host overview top plan = %s, want host and status index", phase, plan)
		}
	}

	checkPlans("before ANALYZE")
	if _, err := s.db.ExecContext(ctx, `ANALYZE`); err != nil {
		t.Fatalf("ANALYZE: %v", err)
	}
	checkPlans("after ANALYZE")

	// Verify single-host and workspace-wide overview return identical top-8 findings on ties.
	tieWS := "ws_overview_tie"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: tieWS, Name: "Tie"}); err != nil {
		t.Fatalf("ensure tie ws: %v", err)
	}
	mustHost(t, s, tieWS, "h_tie", "tie-host")
	tieAt := ts(2026, 5, 2, 12, 0, 0)
	tieFindings := make([]models.Finding, 0, 16)
	for i := 0; i < 8; i++ {
		tieFindings = append(tieFindings, models.Finding{
			ID: fmt.Sprintf("f_ssh_%02d", i), Fingerprint: fmt.Sprintf("fp_ssh_%02d", i),
			RuleID: "ssh-rule", Category: models.CategorySSH, Severity: models.SeverityHigh, Title: "ssh",
		})
	}
	for i := 0; i < 8; i++ {
		tieFindings = append(tieFindings, models.Finding{
			ID: fmt.Sprintf("f_cve_%02d", i), Fingerprint: fmt.Sprintf("fp_cve_%02d", i),
			RuleID: "cve-rule", Category: models.CategoryCVE, Severity: models.SeverityHigh, Title: "cve",
		})
	}
	if _, err := s.ReplaceHostFindings(ctx, tieWS, "h_tie", tieFindings, tieAt); err != nil {
		t.Fatalf("seed tie findings: %v", err)
	}
	wsOv, err := s.GetFleetFindingOverview(ctx, tieWS, store.FindingFilter{}, 8)
	if err != nil {
		t.Fatalf("workspace overview: %v", err)
	}
	hostOv, err := s.GetFleetFindingOverview(ctx, tieWS, store.FindingFilter{HostID: "h_tie"}, 8)
	if err != nil {
		t.Fatalf("host overview: %v", err)
	}
	if len(wsOv.TopToxicFindings) != 8 || len(hostOv.TopToxicFindings) != 8 {
		t.Fatalf("tie overview lens = %d, %d; want 8, 8", len(wsOv.TopToxicFindings), len(hostOv.TopToxicFindings))
	}
	for i := range wsOv.TopToxicFindings {
		if wsOv.TopToxicFindings[i].ID != hostOv.TopToxicFindings[i].ID {
			t.Fatalf("tie overview mismatch at %d: ws=%s host=%s", i, wsOv.TopToxicFindings[i].ID, hostOv.TopToxicFindings[i].ID)
		}
	}
	sameTimePlan := explainPlanDetails(t, s, snapshotPruneCandidateSameTimeQuery, formatTime(tieAt), 0, 500)
	if !strings.Contains(sameTimePlan, "idx_snapshots_created_at") || !strings.Contains(sameTimePlan, "rowid>?") {
		t.Fatalf("same-time prune plan = %s, want idx_snapshots_created_at with rowid>? seek", sameTimePlan)
	}
}

func TestSnapshotEvidenceMetaCascadeDeletesWithIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_cascade", "cascade")
	now := ts(2026, 5, 2, 10, 0, 0)
	meta := &models.SnapshotEvidenceMeta{
		EvidenceEpoch:  "epoch-1",
		CollectorsJSON: "{}",
		CreatedMs:      now.UnixMilli(),
	}
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws,
		models.Host{ID: "h_cascade", Hostname: "cascade"},
		models.Snapshot{ID: "snap_cascade", CreatedAt: now, CollectedAt: now},
		nil, nil, meta, false, "", 0); err != nil {
		t.Fatalf("accept snapshot with evidence: %v", err)
	}
	plan := explainPlanDetails(t, s,
		`SELECT workspace_id FROM snapshot_evidence_meta WHERE snapshot_id = ?`, "snap_cascade")
	if !strings.Contains(plan, "idx_snapshot_evidence_meta_snapshot") {
		t.Fatalf("snapshot evidence lookup plan = %s, want idx_snapshot_evidence_meta_snapshot", plan)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_evidence_meta WHERE snapshot_id = ?`, "snap_cascade").Scan(&count); err != nil || count != 1 {
		t.Fatalf("evidence meta count before delete = %d, err=%v, want 1", count, err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM snapshots WHERE workspace_id = ? AND id = ?`, ws, "snap_cascade"); err != nil {
		t.Fatalf("delete snapshot: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_evidence_meta WHERE snapshot_id = ?`, "snap_cascade").Scan(&count); err != nil || count != 0 {
		t.Fatalf("evidence meta count after cascade delete = %d, err=%v, want 0", count, err)
	}
}

func TestSelectiveFindingPreloadParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_parity", "parity")

	t0 := ts(2026, 4, 1, 10, 0, 0)
	t1 := ts(2026, 4, 2, 10, 0, 0)
	t2 := ts(2026, 4, 3, 10, 0, 0)
	t3 := ts(2026, 4, 4, 10, 0, 0)
	t4 := ts(2026, 4, 5, 10, 0, 0)

	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, Fingerprint: "fp-sup-wild", Reason: "global", CreatedBy: "tester"}); err != nil {
		t.Fatalf("upsert wildcard suppression: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: "host_parity", Fingerprint: "fp-sup-host", Reason: "host", CreatedBy: "tester"}); err != nil {
		t.Fatalf("upsert host suppression: %v", err)
	}

	byFP := func(list []models.Finding) map[string]models.Finding {
		out := make(map[string]models.Finding, len(list))
		for _, f := range list {
			out[f.Fingerprint] = f
		}
		return out
	}

	initial := []models.Finding{
		{Fingerprint: "fp-reopen", Title: "reopen", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-keep", Title: "keep", Severity: models.SeverityMedium, Category: models.CategoryExposure},
		{Fingerprint: "fp-kev", Title: "kev", Severity: models.SeverityHigh, Category: models.CategoryCVE, Evidence: map[string]any{"kev": false}},
		{Fingerprint: "fp-log", Title: "log", Severity: models.SeverityHigh, Category: models.CategoryLogs},
		{Fingerprint: "fp-runtime", Title: "runtime", Severity: models.SeverityHigh, Category: models.CategoryRuntime},
		{Fingerprint: "fp-sup-wild", Title: "wild", Severity: models.SeverityLow, Category: models.CategoryExposure},
		{Fingerprint: "fp-sup-host", Title: "host", Severity: models.SeverityLow, Category: models.CategoryExposure},
	}
	out, err := s.ReplaceHostFindings(ctx, ws, "host_parity", initial, t0)
	if err != nil {
		t.Fatalf("initial replace: %v", err)
	}
	initByFP := byFP(out)
	for _, fp := range []string{"fp-reopen", "fp-keep", "fp-kev", "fp-log", "fp-runtime"} {
		f := initByFP[fp]
		if f.ID == "" || f.Status != models.FindingStatusOpen || f.Suppression != nil {
			t.Fatalf("initial %s = %+v", fp, f)
		}
		assertTime(t, fp+" initial first seen", f.FirstSeenAt, t0)
		assertTime(t, fp+" initial last seen", f.LastSeenAt, t0)
	}
	for _, fp := range []string{"fp-sup-wild", "fp-sup-host"} {
		f := initByFP[fp]
		if f.Status != models.FindingStatusSuppressed || f.Suppression == nil {
			t.Fatalf("initial suppressed %s = %+v", fp, f)
		}
	}

	out, err = s.ReplaceHostFindings(ctx, ws, "host_parity", []models.Finding{
		{Fingerprint: "fp-keep", Title: "keep", Severity: models.SeverityMedium, Category: models.CategoryExposure},
		{Fingerprint: "fp-kev", Title: "kev", Severity: models.SeverityHigh, Category: models.CategoryCVE, Evidence: map[string]any{"kev": false}},
		{Fingerprint: "fp-sup-wild", Title: "wild", Severity: models.SeverityLow, Category: models.CategoryExposure},
		{Fingerprint: "fp-sup-host", Title: "host", Severity: models.SeverityLow, Category: models.CategoryExposure},
	}, t1)
	if err != nil {
		t.Fatalf("second replace: %v", err)
	}
	secondByFP := byFP(out)
	resolved, err := s.GetFindingByFingerprint(ctx, ws, "fp-reopen")
	if err != nil || resolved.Status != models.FindingStatusResolved || resolved.ID != initByFP["fp-reopen"].ID || resolved.ResolvedAt == nil {
		t.Fatalf("fp-reopen after omission = %+v, err=%v", resolved, err)
	}
	assertTime(t, "fp-reopen resolved at", *resolved.ResolvedAt, t1)
	if got := secondByFP["fp-keep"]; got.ID != initByFP["fp-keep"].ID || got.Status != models.FindingStatusOpen {
		t.Fatalf("fp-keep after second replace = %+v", got)
	}
	assertTime(t, "fp-keep first seen", secondByFP["fp-keep"].FirstSeenAt, t0)
	assertTime(t, "fp-keep last seen", secondByFP["fp-keep"].LastSeenAt, t1)
	for _, fp := range []string{"fp-log", "fp-runtime"} {
		got, err := s.GetFindingByFingerprint(ctx, ws, fp)
		if err != nil || got.Status != models.FindingStatusOpen || got.ResolvedAt != nil || got.ID != initByFP[fp].ID {
			t.Fatalf("%s exemption broken: %+v, err=%v", fp, got, err)
		}
		assertTime(t, fp+" first seen", got.FirstSeenAt, t0)
		assertTime(t, fp+" last seen", got.LastSeenAt, t0)
	}
	for _, fp := range []string{"fp-sup-wild", "fp-sup-host"} {
		got := secondByFP[fp]
		if got.Status != models.FindingStatusSuppressed || got.Suppression == nil || got.ID != initByFP[fp].ID {
			t.Fatalf("suppressed %s after second replace = %+v", fp, got)
		}
	}

	out, err = s.ReplaceHostFindings(ctx, ws, "host_parity", []models.Finding{
		{Fingerprint: "fp-keep", Title: "keep", Severity: models.SeverityMedium, Category: models.CategoryExposure},
		{Fingerprint: "fp-kev", Title: "kev", Severity: models.SeverityHigh, Category: models.CategoryCVE, KEV: true},
		{Fingerprint: "fp-reopen", Title: "reopen", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-sup-wild", Title: "wild", Severity: models.SeverityLow, Category: models.CategoryExposure},
		{Fingerprint: "fp-sup-host", Title: "host", Severity: models.SeverityLow, Category: models.CategoryExposure},
	}, t2)
	if err != nil {
		t.Fatalf("third replace: %v", err)
	}
	thirdByFP := byFP(out)
	reopened := thirdByFP["fp-reopen"]
	if reopened.ID != initByFP["fp-reopen"].ID || reopened.Status != models.FindingStatusOpen || reopened.ResolvedAt != nil {
		t.Fatalf("reopened fp-reopen = %+v", reopened)
	}
	assertTime(t, "reopened first seen", reopened.FirstSeenAt, t2)
	assertTime(t, "reopened last seen", reopened.LastSeenAt, t2)
	kev := thirdByFP["fp-kev"]
	if ev, _ := kev.Evidence["kev"].(bool); !ev {
		t.Fatalf("kev promotion not persisted in evidence: %+v", kev.Evidence)
	}
	signals := readSignals(t, s, ws, store.SignalKindCVEKEV)
	promoted := false
	for _, rec := range signals {
		if rec.FindingID == initByFP["fp-kev"].ID && rec.ChangeKind == store.SignalChangeKEVPromoted {
			promoted = true
		}
	}
	if !promoted {
		t.Fatalf("kev promotion signal missing from %+v", signals)
	}
	for _, fp := range []string{"fp-log", "fp-runtime"} {
		got, err := s.GetFindingByFingerprint(ctx, ws, fp)
		if err != nil || got.Status != models.FindingStatusOpen || got.ID != initByFP[fp].ID {
			t.Fatalf("%s after full replace = %+v, err=%v", fp, got, err)
		}
	}

	if _, err := s.ReplaceHostFindings(ctx, ws, "host_parity", []models.Finding{
		{Fingerprint: "fp-reopen", Title: "reopen", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-kev", Title: "kev", Severity: models.SeverityHigh, Category: models.CategoryCVE, KEV: true},
		{Fingerprint: "fp-sup-wild", Title: "wild", Severity: models.SeverityLow, Category: models.CategoryExposure},
		{Fingerprint: "fp-sup-host", Title: "host", Severity: models.SeverityLow, Category: models.CategoryExposure},
	}, t3); err != nil {
		t.Fatalf("fourth replace: %v", err)
	}
	keepResolved, err := s.GetFindingByFingerprint(ctx, ws, "fp-keep")
	if err != nil || keepResolved.Status != models.FindingStatusResolved || keepResolved.ID != initByFP["fp-keep"].ID {
		t.Fatalf("fp-keep after omission = %+v, err=%v", keepResolved, err)
	}

	out, err = s.UpsertFindings(ctx, ws, "host_parity", []models.Finding{
		{Fingerprint: "fp-keep", Title: "keep", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-kev", Title: "kev", Severity: models.SeverityHigh, Category: models.CategoryCVE, KEV: true},
		{Fingerprint: "fp-new", Title: "new", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-sup-wild", Title: "wild", Severity: models.SeverityLow, Category: models.CategoryExposure},
		{Fingerprint: "fp-sup-host", Title: "host", Severity: models.SeverityLow, Category: models.CategoryExposure},
	}, t4)
	if err != nil {
		t.Fatalf("partial upsert: %v", err)
	}
	upsertByFP := byFP(out)
	keepReopened := upsertByFP["fp-keep"]
	if keepReopened.ID != initByFP["fp-keep"].ID || keepReopened.Status != models.FindingStatusOpen || keepReopened.ResolvedAt != nil {
		t.Fatalf("reopened fp-keep after upsert = %+v", keepReopened)
	}
	assertTime(t, "fp-keep reopened first seen", keepReopened.FirstSeenAt, t4)
	assertTime(t, "fp-keep reopened last seen", keepReopened.LastSeenAt, t4)
	keepAgain := upsertByFP["fp-kev"]
	if keepAgain.ID != initByFP["fp-kev"].ID || keepAgain.Status != models.FindingStatusOpen {
		t.Fatalf("fp-kev partial upsert = %+v", keepAgain)
	}
	assertTime(t, "fp-kev first seen", keepAgain.FirstSeenAt, t0)
	assertTime(t, "fp-kev last seen", keepAgain.LastSeenAt, t4)
	newFinding := upsertByFP["fp-new"]
	if newFinding.ID == "" || newFinding.Status != models.FindingStatusOpen {
		t.Fatalf("fp-new = %+v", newFinding)
	}
	assertTime(t, "fp-new first seen", newFinding.FirstSeenAt, t4)
	for _, fp := range []string{"fp-sup-wild", "fp-sup-host"} {
		got := upsertByFP[fp]
		if got.Status != models.FindingStatusSuppressed || got.Suppression == nil || got.ID != initByFP[fp].ID {
			t.Fatalf("suppressed %s after partial upsert = %+v", fp, got)
		}
		assertTime(t, fp+" suppressed first seen", got.FirstSeenAt, t0)
		assertTime(t, fp+" suppressed last seen", got.LastSeenAt, t4)
	}

	earlierOut, err := s.UpsertFindings(ctx, ws, "host_parity", []models.Finding{
		{Fingerprint: "fp-kev", Title: "kev", Severity: models.SeverityHigh, Category: models.CategoryCVE, KEV: true},
	}, t4.Add(-time.Hour))
	if err != nil || len(earlierOut) != 1 {
		t.Fatalf("monotonic upsert = %+v, err=%v", earlierOut, err)
	}
	assertTime(t, "fp-kev monotonic first seen", earlierOut[0].FirstSeenAt, t0)
	assertTime(t, "fp-kev monotonic last seen", earlierOut[0].LastSeenAt, t4)
}

func TestSelectiveFindingPreloadChunking(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_chunk", "chunk")

	const total = 520
	findings := make([]models.Finding, total)
	for i := range findings {
		findings[i] = models.Finding{
			Fingerprint: fmt.Sprintf("fp-chunk-%04d", i),
			Title:       fmt.Sprintf("chunk-%d", i),
			Severity:    models.SeverityHigh,
			Category:    models.CategoryExposure,
		}
	}
	t0 := ts(2026, 4, 10, 10, 0, 0)
	t1 := ts(2026, 4, 11, 10, 0, 0)
	t2 := ts(2026, 4, 12, 10, 0, 0)

	out, err := s.ReplaceHostFindings(ctx, ws, "host_chunk", findings, t0)
	if err != nil || len(out) != total {
		t.Fatalf("initial chunk replace len=%d err=%v", len(out), err)
	}
	ids := make(map[string]string, total)
	for _, f := range out {
		ids[f.Fingerprint] = f.ID
		assertTime(t, "chunk initial first seen", f.FirstSeenAt, t0)
		assertTime(t, "chunk initial last seen", f.LastSeenAt, t0)
	}

	out, err = s.UpsertFindings(ctx, ws, "host_chunk", findings, t1)
	if err != nil || len(out) != total {
		t.Fatalf("partial chunk upsert len=%d err=%v", len(out), err)
	}
	for _, f := range out {
		if f.ID != ids[f.Fingerprint] {
			t.Fatalf("chunk partial upsert ID changed for %s: %q != %q", f.Fingerprint, f.ID, ids[f.Fingerprint])
		}
		assertTime(t, "chunk partial first seen", f.FirstSeenAt, t0)
		assertTime(t, "chunk partial last seen", f.LastSeenAt, t1)
	}

	if _, err := s.ReplaceHostFindings(ctx, ws, "host_chunk", nil, t1.Add(time.Hour)); err != nil {
		t.Fatalf("resolve all chunks: %v", err)
	}
	out, err = s.ReplaceHostFindings(ctx, ws, "host_chunk", findings, t2)
	if err != nil || len(out) != total {
		t.Fatalf("reopen chunk replace len=%d err=%v", len(out), err)
	}
	for _, f := range out {
		if f.ID != ids[f.Fingerprint] || f.Status != models.FindingStatusOpen {
			t.Fatalf("chunk reopen mismatch for %s: %+v want ID %q", f.Fingerprint, f, ids[f.Fingerprint])
		}
		assertTime(t, "chunk reopen first seen", f.FirstSeenAt, t2)
		assertTime(t, "chunk reopen last seen", f.LastSeenAt, t2)
	}
}

func TestAdaptiveSuppressionLookup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_adaptive_1", "adaptive-1")
	mustHost(t, s, ws, "host_adaptive_2", "adaptive-2")
	t0 := ts(2026, 4, 20, 10, 0, 0)

	insertSup := func(workspaceID, hostID, fp string, expires *time.Time) {
		t.Helper()
		var exp any
		if expires != nil {
			exp = formatTime(*expires)
		}
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO suppressions(id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at) VALUES(?, ?, ?, ?, 'reason', 'tester', ?, ?)`,
			"sup_"+workspaceID+"_"+fp, workspaceID, hostID, fp, exp, formatTime(t0)); err != nil {
			t.Fatalf("insert suppression %s: %v", fp, err)
		}
	}
	expired := t0.Add(-time.Hour)
	insertSup(ws, "", "fp-adaptive-wild", nil)
	insertSup(ws, "host_adaptive_1", "fp-adaptive-host1", nil)
	insertSup(ws, "host_adaptive_2", "fp-adaptive-host2", nil)
	insertSup(ws, "", "fp-adaptive-exp", &expired)

	setOf := func(sups []models.Suppression) map[string]models.Suppression {
		out := make(map[string]models.Suppression, len(sups))
		for _, sup := range sups {
			out[sup.Fingerprint] = sup
		}
		return out
	}

	fps := []string{"fp-adaptive-wild", "fp-adaptive-host1", "fp-adaptive-host2", "fp-adaptive-exp", "fp-adaptive-wild"}
	sups, err := loadActiveSuppressionsAdaptive(ctx, s.reader(), ws, "host_adaptive_1", fps, t0)
	if err != nil {
		t.Fatalf("adaptive small host lookup: %v", err)
	}
	got := setOf(sups)
	if len(got) != 2 || got["fp-adaptive-wild"].HostID != "" || got["fp-adaptive-host1"].HostID != "host_adaptive_1" {
		t.Fatalf("adaptive small host lookup = %+v", got)
	}
	sups, err = loadActiveSuppressionsAdaptive(ctx, s.reader(), ws, "", fps, t0)
	if err != nil {
		t.Fatalf("adaptive small all-hosts lookup: %v", err)
	}
	got = setOf(sups)
	if len(got) != 3 || got["fp-adaptive-wild"].HostID != "" || got["fp-adaptive-host1"].HostID == "" || got["fp-adaptive-host2"].HostID == "" {
		t.Fatalf("adaptive small all-hosts lookup = %+v", got)
	}
	sups, err = loadActiveSuppressionsAdaptive(ctx, s.reader(), ws, "host_adaptive_1", nil, t0)
	if err != nil || len(sups) != 0 {
		t.Fatalf("adaptive empty lookup = %+v, err=%v", sups, err)
	}

	seeded, err := s.UpsertFindings(ctx, ws, "host_adaptive_1", []models.Finding{
		{Fingerprint: "fp-adaptive-wild", Title: "wild", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-adaptive-host1", Title: "host1", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-adaptive-host2", Title: "host2", Severity: models.SeverityHigh, Category: models.CategoryExposure},
		{Fingerprint: "fp-adaptive-exp", Title: "exp", Severity: models.SeverityHigh, Category: models.CategoryExposure},
	}, t0)
	if err != nil {
		t.Fatalf("upsert findings for adaptive lookup: %v", err)
	}
	seedByFP := map[string]models.Finding{}
	for _, f := range seeded {
		seedByFP[f.Fingerprint] = f
	}
	for _, fp := range []string{"fp-adaptive-wild", "fp-adaptive-host1"} {
		f := seedByFP[fp]
		if f.Status != models.FindingStatusSuppressed || f.Suppression == nil {
			t.Fatalf("upsert finding %s = %+v, want suppressed", fp, f)
		}
	}
	for _, fp := range []string{"fp-adaptive-host2", "fp-adaptive-exp"} {
		f := seedByFP[fp]
		if f.Status != models.FindingStatusOpen || f.Suppression != nil {
			t.Fatalf("upsert finding %s = %+v, want open", fp, f)
		}
	}
	listed, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_adaptive_1"})
	if err != nil || len(listed) != 4 {
		t.Fatalf("ListFindings adaptive = %d, err=%v", len(listed), err)
	}
	for _, f := range listed {
		switch f.Fingerprint {
		case "fp-adaptive-wild", "fp-adaptive-host1":
			if f.Suppression == nil {
				t.Fatalf("ListFindings missing suppression for %s: %+v", f.Fingerprint, f)
			}
		default:
			if f.Suppression != nil {
				t.Fatalf("ListFindings unexpected suppression for %s: %+v", f.Fingerprint, f)
			}
		}
	}
	if _, err := s.UpsertFindings(ctx, ws, "host_adaptive_2", []models.Finding{
		{Fingerprint: "fp-adaptive-host2", Title: "host2", Severity: models.SeverityHigh, Category: models.CategoryExposure},
	}, t0); err != nil {
		t.Fatalf("upsert host2 finding: %v", err)
	}
	host2List, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_adaptive_2"})
	if err != nil || len(host2List) != 1 || host2List[0].Suppression == nil || host2List[0].Status != models.FindingStatusSuppressed {
		t.Fatalf("host2 ListFindings = %+v, err=%v", host2List, err)
	}
	allIDs := make([]string, 0, len(seeded)+1)
	for _, f := range seeded {
		allIDs = append(allIDs, f.ID)
	}
	allIDs = append(allIDs, host2List[0].ID)
	byIDs, err := s.GetFindingsByIDs(ctx, ws, allIDs)
	if err != nil || len(byIDs) != 5 {
		t.Fatalf("GetFindingsByIDs adaptive len=%d err=%v", len(byIDs), err)
	}
	if f := byIDs[host2List[0].ID]; f.Suppression == nil || f.Status != models.FindingStatusSuppressed {
		t.Fatalf("GetFindingsByIDs host2 finding = %+v", f)
	}

	const wsLarge = "ws_large_adaptive"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsLarge, Name: "Large"}); err != nil {
		t.Fatalf("ensure large workspace: %v", err)
	}
	expectedHost1 := map[string]bool{}
	expectedAny := map[string]bool{}
	for i := 0; i < 140; i++ {
		fp := fmt.Sprintf("fp-big-%03d", i)
		hostID := ""
		if i%5 != 0 {
			if i%2 == 0 {
				hostID = "host_adaptive_1"
			} else {
				hostID = "host_adaptive_2"
			}
		}
		var exp *time.Time
		if i == 2 {
			e := t0.Add(-time.Hour)
			exp = &e
		}
		insertSup(wsLarge, hostID, fp, exp)
		if i < 65 && i != 2 {
			expectedAny[fp] = true
			if hostID == "" || hostID == "host_adaptive_1" {
				expectedHost1[fp] = true
			}
		}
	}
	bigFPS := make([]string, 65)
	for i := range bigFPS {
		bigFPS[i] = fmt.Sprintf("fp-big-%03d", i)
	}
	sups, err = loadActiveSuppressionsAdaptive(ctx, s.reader(), wsLarge, "host_adaptive_1", bigFPS, t0)
	if err != nil {
		t.Fatalf("adaptive large host lookup: %v", err)
	}
	got = setOf(sups)
	if len(got) != len(expectedHost1) {
		t.Fatalf("adaptive large host lookup len=%d, want %d", len(got), len(expectedHost1))
	}
	for fp := range expectedHost1 {
		if _, ok := got[fp]; !ok {
			t.Fatalf("adaptive large host lookup missing %s", fp)
		}
	}
	sups, err = loadActiveSuppressionsAdaptive(ctx, s.reader(), wsLarge, "", bigFPS, t0)
	if err != nil {
		t.Fatalf("adaptive large all-hosts lookup: %v", err)
	}
	got = setOf(sups)
	if len(got) != len(expectedAny) {
		t.Fatalf("adaptive large all-hosts lookup len=%d, want %d", len(got), len(expectedAny))
	}
	for fp := range expectedAny {
		if _, ok := got[fp]; !ok {
			t.Fatalf("adaptive large all-hosts lookup missing %s", fp)
		}
	}

	const wsSmall = "ws_small_adaptive"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsSmall, Name: "Small"}); err != nil {
		t.Fatalf("ensure small workspace: %v", err)
	}
	for i := 0; i < 5; i++ {
		insertSup(wsSmall, "", fmt.Sprintf("fp-fallback-%03d", i), nil)
	}
	fallbackFPS := make([]string, 70)
	for i := range fallbackFPS {
		fallbackFPS[i] = fmt.Sprintf("fp-fallback-%03d", i)
	}
	sups, err = loadActiveSuppressionsAdaptive(ctx, s.reader(), wsSmall, "host_adaptive_1", fallbackFPS, t0)
	if err != nil || len(sups) != 5 {
		t.Fatalf("adaptive small-table fallback = %d, err=%v, want 5", len(sups), err)
	}
}

func TestSelectiveSuppressionLookupSingleJSONEachQuery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = "ws_many_suppressions"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Many Suppressions"}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	t0 := ts(2026, 6, 5, 8, 0, 0)
	const targetCount = 650
	const totalRows = 1400

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin suppression insert: %v", err)
	}
	for i := 0; i < totalRows; i++ {
		var fp, hostID string
		var expires any
		if i < targetCount {
			fp = fmt.Sprintf("fp-many-%04d", i)
			switch i % 3 {
			case 0:
				hostID = "h_other"
			case 1:
				hostID = "h_many"
			default:
				hostID = ""
			}
			if i%17 == 0 {
				expires = formatTime(t0.Add(-time.Hour))
			}
		} else {
			fp = fmt.Sprintf("fp-filler-%04d", i)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO suppressions(id, workspace_id, host_id, fingerprint, reason, created_by, expires_at, created_at) VALUES(?, ?, ?, ?, 'reason', 'tester', ?, ?)`,
			fmt.Sprintf("sup_many_%04d", i), ws, hostID, fp, expires, formatTime(t0)); err != nil {
			tx.Rollback()
			t.Fatalf("insert suppression %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit suppression insert: %v", err)
	}

	fps := make([]string, targetCount)
	expectedHost := map[string]bool{}
	expectedAll := map[string]bool{}
	for i := 0; i < targetCount; i++ {
		fp := fmt.Sprintf("fp-many-%04d", i)
		fps[i] = fp
		if i%17 == 0 {
			continue
		}
		expectedAll[fp] = true
		if i%3 != 0 {
			expectedHost[fp] = true
		}
	}
	matches := func(sups []models.Suppression) map[string]bool {
		out := make(map[string]bool, len(sups))
		for _, sup := range sups {
			out[sup.Fingerprint] = true
		}
		return out
	}
	sups, err := loadActiveSuppressionsAdaptive(ctx, s.reader(), ws, "h_many", fps, t0)
	if err != nil {
		t.Fatalf("many-fingerprint host lookup: %v", err)
	}
	if got := matches(sups); !reflect.DeepEqual(got, expectedHost) {
		t.Fatalf("many-fingerprint host lookup len=%d, want %d", len(got), len(expectedHost))
	}
	sups, err = loadActiveSuppressionsAdaptive(ctx, s.reader(), ws, "", fps, t0)
	if err != nil {
		t.Fatalf("many-fingerprint all-host lookup: %v", err)
	}
	if got := matches(sups); !reflect.DeepEqual(got, expectedAll) {
		t.Fatalf("many-fingerprint all-host lookup len=%d, want %d", len(got), len(expectedAll))
	}

	rows, err := s.db.QueryContext(ctx,
		`EXPLAIN QUERY PLAN SELECT s.id, s.workspace_id, s.host_id, s.fingerprint, s.reason, s.created_by, s.expires_at, s.created_at
		FROM json_each(?) req
		CROSS JOIN suppressions s ON s.workspace_id = ? AND s.fingerprint = req.value
		WHERE (s.expires_at IS NULL OR s.expires_at > ?)`,
		encodeJSON(fps), ws, formatTime(t0))
	if err != nil {
		t.Fatalf("explain suppression query: %v", err)
	}
	var planLines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			rows.Close()
			t.Fatalf("scan explain row: %v", err)
		}
		planLines = append(planLines, detail)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("explain rows: %v", err)
	}
	plan := strings.Join(planLines, "\n")
	if !strings.Contains(plan, "sqlite_autoindex_suppressions_2") {
		t.Fatalf("suppression lookup plan does not use unique workspace/fingerprint index:\n%s", plan)
	}
}

func TestGetDBStatsOptimizeAndByteBudgetedPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testdb.OpenFile(t, sqliteTestTemplate, "stats.db", Open)
	if s.dbPath == "" || !filepath.IsAbs(s.dbPath) {
		t.Fatalf("dbPath = %q, want absolute path", s.dbPath)
	}
	if s.optimizeInterval != 6*time.Hour || s.snapshotPruneByteBudget.Load() != 16*1024*1024 {
		t.Fatalf("defaults optimizeInterval=%v snapshotPruneByteBudget=%d", s.optimizeInterval, s.snapshotPruneByteBudget.Load())
	}
	uriPath := sqliteTestTemplate.CloneFile(t, "space name.db")
	uriFile, err := filepath.EvalSymlinks(uriPath)
	if err != nil {
		uriFile = uriPath
	}
	uriStore, err := Open("file:" + strings.ReplaceAll(filepath.ToSlash(uriPath), " ", "%20") + "?mode=rwc")
	if err != nil {
		t.Fatalf("open escaped file uri: %v", err)
	}
	defer uriStore.Close()
	if uriStore.dbPath != uriFile {
		t.Fatalf("escaped uri dbPath = %q, want %q", uriStore.dbPath, uriFile)
	}
	if _, err := uriStore.db.ExecContext(ctx, `INSERT INTO workspaces(id, name, created_at) VALUES('ws_uri', 'URI', ?)`, formatTime(time.Now().UTC())); err != nil {
		t.Fatalf("write escaped uri db: %v", err)
	}
	uriStats, err := uriStore.GetDBStats(ctx)
	if err != nil {
		t.Fatalf("uri GetDBStats: %v", err)
	}
	if info, err := os.Stat(uriFile + "-wal"); err == nil && uriStats.WALBytes != info.Size() {
		t.Fatalf("uri WALBytes = %d, want %d", uriStats.WALBytes, info.Size())
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat uri wal: %v", err)
	}
	stats, err := s.GetDBStats(ctx)
	if err != nil {
		t.Fatalf("GetDBStats: %v", err)
	}
	if stats.PageCount <= 0 || stats.PageSize <= 0 || stats.FreelistCount < 0 || stats.WALBytes < 0 {
		t.Fatalf("stats = %+v", stats)
	}
	if info, err := os.Stat(s.dbPath + "-wal"); err == nil {
		if stats.WALBytes != info.Size() {
			t.Fatalf("WALBytes = %d, want %d", stats.WALBytes, info.Size())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat wal: %v", err)
	}

	mem, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open memory: %v", err)
	}
	defer mem.Close()
	if mem.dbPath != "" {
		t.Fatalf("memory dbPath = %q, want empty", mem.dbPath)
	}
	memStats, err := mem.GetDBStats(ctx)
	if err != nil || memStats.PageCount <= 0 || memStats.PageSize <= 0 || memStats.WALBytes != 0 {
		t.Fatalf("memory stats = %+v, err=%v", memStats, err)
	}

	t0 := ts(2026, 7, 1, 0, 0, 0)
	ran, err := s.OptimizeIfDue(ctx, t0)
	if err != nil || !ran {
		t.Fatalf("OptimizeIfDue first = %v, %v; want true", ran, err)
	}
	ran, err = s.OptimizeIfDue(ctx, t0.Add(time.Minute))
	if err != nil || ran {
		t.Fatalf("OptimizeIfDue early = %v, %v; want false", ran, err)
	}
	ran, err = s.OptimizeIfDue(ctx, t0.Add(6*time.Hour))
	if err != nil || !ran {
		t.Fatalf("OptimizeIfDue due = %v, %v; want true", ran, err)
	}

	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_budget", "budget")
	now := ts(2026, 8, 1, 0, 0, 0)
	older := now.AddDate(0, 0, -60)
	sizes := []int{10, 20, 30, 40, 50, 100, 200, 500}

	jobOld := acceptJobForTest(t, s, ws, "h_budget_job", "snap_budget_job_old", older)
	if jobOld.SnapshotID != "snap_budget_job_old" {
		t.Fatalf("job snapshot = %s", jobOld.SnapshotID)
	}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_budget_job", Hostname: "h_budget_job"},
		models.Snapshot{ID: "snap_budget_job_new", CreatedAt: now, CollectedAt: now}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept newer job host snapshot: %v", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin budget insert: %v", err)
	}
	for i, size := range sizes {
		id := fmt.Sprintf("snap_budget_old_%d", i)
		at := formatTime(older.Add(time.Duration(i) * time.Minute))
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, ?)`,
			id, ws, "h_budget", at, at, strings.Repeat("x", size)); err != nil {
			tx.Rollback()
			t.Fatalf("insert old snapshot %d: %v", i, err)
		}
	}
	pinnedAt := formatTime(older.Add(-time.Hour))
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, '{}')`,
		"snap_budget_pinned", ws, "h_budget", pinnedAt, pinnedAt); err != nil {
		tx.Rollback()
		t.Fatalf("insert pinned snapshot: %v", err)
	}
	freshAt := formatTime(now)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, '{}')`,
		"snap_budget_fresh", ws, "h_budget", freshAt, freshAt); err != nil {
		tx.Rollback()
		t.Fatalf("insert fresh snapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = 'snap_budget_pinned' WHERE workspace_id = ? AND id = 'h_budget'`, ws); err != nil {
		tx.Rollback()
		t.Fatalf("pin latest snapshot: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit budget insert: %v", err)
	}

	s.snapshotPruneByteBudget.Store(32)
	pruned, err := s.PruneExpiredHistory(ctx, 30, now)
	if err != nil {
		t.Fatalf("PruneExpiredHistory: %v", err)
	}
	if pruned != int64(len(sizes)) {
		t.Fatalf("pruned = %d, want %d", pruned, len(sizes))
	}
	for i := range sizes {
		id := fmt.Sprintf("snap_budget_old_%d", i)
		if _, err := s.GetSnapshot(ctx, ws, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("old snapshot %s error = %v, want ErrNotFound", id, err)
		}
	}
	for _, id := range []string{"snap_budget_pinned", "snap_budget_fresh", "snap_budget_job_old", "snap_budget_job_new"} {
		if _, err := s.GetSnapshot(ctx, ws, id); err != nil {
			t.Fatalf("preserved snapshot %s: %v", id, err)
		}
	}
	ran, err = s.OptimizeIfDue(ctx, now.Add(time.Hour))
	if err != nil || ran {
		t.Fatalf("OptimizeIfDue after prune = %v, %v; want false", ran, err)
	}
}

func TestSnapshotProjectionsNarrowAndFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_proj", "proj-host")
	mustHost(t, s, ws, "h_empty", "empty-host")

	t0 := ts(2026, 6, 1, 12, 0, 0)
	reports := map[string]models.CollectorReport{
		"ssh": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: t0},
		"tls": {Status: models.CollectorStatusPartial, Error: "timeout"},
	}
	full := models.Snapshot{
		ID:          "snap_proj",
		WorkspaceID: ws,
		HostID:      "h_proj",
		CollectedAt: t0,
		CreatedAt:   t0,
		Facts: models.SnapshotFacts{
			Host:             models.HostMetadata{Hostname: "proj-host", OS: "linux", IPs: []string{"10.0.0.1"}},
			SnapshotMode:     "deep",
			CollectionMode:   models.CollectionModeNodePosture,
			CollectorReports: reports,
			Collectors:       []models.CollectorStatus{{Name: "ssh", OK: true, DurationMs: 12}},
			RuntimeSensor: &models.RuntimeSensorStatus{
				Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, KernelVersion: "6.6",
				BTFAvailable: true, ProbesAttached: []string{"sys_enter_execve"}, EventsCaptured: 42,
				EventsDropped: 3, UpdatedAt: t0,
			},
			FIM: []models.FIMEntry{{Path: "/etc/passwd", SHA256: "abc", Size: 123, Mode: "0644", UID: 0, GID: 0, ModTime: t0, Exists: true}},
			Compliance: &models.CompliancePosture{
				FIPSEnabled: true, CryptoPolicy: "FUTURE", SSHKexAlgorithms: []string{"mlkem768x25519-sha256"},
				SSHPQCKex: true, AuditdActive: true, MACFramework: "selinux",
			},
			SSH: models.SSHConfig{Present: true, Port: 22},
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "localhost:443", Subject: "CN=example", Issuer: "CN=issuer",
				SANs: []string{"example.com"}, NotBefore: t0, NotAfter: t0.Add(24 * time.Hour),
				DaysRemaining: 1, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
				KeyExchange: "X25519MLKEM768", PQCKeyExchange: true, PublicKeyAlgo: "ML-DSA-65", SignatureAlgo: "ML-DSA-65",
			}},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.5.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "OpenSSL-Libs", Version: "3.0.1", Ecosystem: "rpm", Manager: "rpm"},
				{Name: "golang-1.24", Version: "1.24.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "golang-1.24-go", Version: "1.24.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "go", Version: "1.25.0", Ecosystem: "Upstream", Manager: "tarball"},
				{Name: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "golang-tools", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "libssl3", Version: "3.0.13", Ecosystem: "Ubuntu", Manager: "dpkg"},
				{Name: "golang-1.24-x", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
			},
			Processes: []models.ProcessInfo{
				{PID: 1, PPID: 0, User: "root", Comm: "systemd", Args: "/sbin/init"},
				{PID: 42, PPID: 1, User: "www", Comm: "nginx", Args: "nginx"},
			},
		},
	}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_proj", Hostname: "proj-host"}, full, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept full projection snapshot: %v", err)
	}
	fullMap, err := s.GetLatestSnapshots(ctx, ws, []string{"h_proj", "h_empty"})
	if err != nil || len(fullMap) != 1 {
		t.Fatalf("GetLatestSnapshots = %d, err=%v", len(fullMap), err)
	}
	gotFull := fullMap["h_proj"]
	if gotFull == nil {
		t.Fatal("full snapshot missing")
	}

	runtimeMap, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj", "h_empty"}, store.SnapshotProjectionRuntime)
	if err != nil || len(runtimeMap) != 1 {
		t.Fatalf("runtime projections = %d, err=%v", len(runtimeMap), err)
	}
	runtimeSnap := runtimeMap["h_proj"]
	if runtimeSnap.ID != gotFull.ID || runtimeSnap.WorkspaceID != ws || runtimeSnap.HostID != "h_proj" || !runtimeSnap.CollectedAt.Equal(gotFull.CollectedAt) {
		t.Fatalf("runtime projection header = %+v", runtimeSnap)
	}
	if !reflect.DeepEqual(runtimeSnap.Facts.RuntimeSensor, gotFull.Facts.RuntimeSensor) {
		t.Fatalf("runtime projection sensor = %+v, want %+v", runtimeSnap.Facts.RuntimeSensor, gotFull.Facts.RuntimeSensor)
	}
	if runtimeSnap.Facts.Compliance != nil || len(runtimeSnap.Facts.Packages) != 0 || len(runtimeSnap.Facts.FIM) != 0 || len(runtimeSnap.Facts.Processes) != 0 {
		t.Fatalf("runtime projection not narrow: %+v", runtimeSnap.Facts)
	}

	fimMap, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionFIM)
	if err != nil || len(fimMap) != 1 {
		t.Fatalf("fim projections = %d, err=%v", len(fimMap), err)
	}
	if !reflect.DeepEqual(fimMap["h_proj"].Facts.FIM, gotFull.Facts.FIM) || fimMap["h_proj"].Facts.RuntimeSensor != nil {
		t.Fatalf("fim projection = %+v, want %+v", fimMap["h_proj"].Facts.FIM, gotFull.Facts.FIM)
	}

	complianceMap, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionCompliance)
	if err != nil || len(complianceMap) != 1 {
		t.Fatalf("compliance projections = %d, err=%v", len(complianceMap), err)
	}
	complianceSnap := complianceMap["h_proj"]
	if complianceSnap.Facts.SnapshotMode != gotFull.Facts.SnapshotMode ||
		!reflect.DeepEqual(complianceSnap.Facts.Compliance, gotFull.Facts.Compliance) ||
		!reflect.DeepEqual(complianceSnap.Facts.Collectors, gotFull.Facts.Collectors) ||
		!reflect.DeepEqual(complianceSnap.Facts.CollectorReports, gotFull.Facts.CollectorReports) {
		t.Fatalf("compliance projection mismatch: %+v", complianceSnap.Facts)
	}
	if complianceSnap.Facts.RuntimeSensor != nil || len(complianceSnap.Facts.Packages) != 0 {
		t.Fatalf("compliance projection not narrow: %+v", complianceSnap.Facts)
	}

	cryptoMap, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionCrypto)
	if err != nil || len(cryptoMap) != 1 {
		t.Fatalf("crypto projections = %d, err=%v", len(cryptoMap), err)
	}
	cryptoSnap := cryptoMap["h_proj"]
	expectedCryptoPkgs := []models.PackageInfo{
		{Name: "openssl", Version: "3.5.0"},
		{Name: "OpenSSL-Libs", Version: "3.0.1"},
		{Name: "golang-1.24", Version: "1.24.0"},
		{Name: "golang-1.24-go", Version: "1.24.0"},
		{Name: "go", Version: "1.25.0"},
		{Name: "libssl3", Version: "3.0.13"},
	}
	if cryptoSnap.Facts.SnapshotMode != gotFull.Facts.SnapshotMode ||
		!reflect.DeepEqual(cryptoSnap.Facts.Compliance, gotFull.Facts.Compliance) ||
		cryptoSnap.Facts.SSH.Present != gotFull.Facts.SSH.Present ||
		!reflect.DeepEqual(cryptoSnap.Facts.TLSCerts, gotFull.Facts.TLSCerts) ||
		!reflect.DeepEqual(cryptoSnap.Facts.Packages, expectedCryptoPkgs) ||
		!reflect.DeepEqual(cryptoSnap.Facts.Collectors, gotFull.Facts.Collectors) ||
		!reflect.DeepEqual(cryptoSnap.Facts.CollectorReports, gotFull.Facts.CollectorReports) {
		t.Fatalf("crypto projection mismatch: %+v", cryptoSnap.Facts)
	}
	if cryptoSnap.Facts.RuntimeSensor != nil || len(cryptoSnap.Facts.FIM) != 0 || len(cryptoSnap.Facts.Processes) != 0 {
		t.Fatalf("crypto projection not narrow: %+v", cryptoSnap.Facts)
	}

	processMap, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionProcesses)
	if err != nil || len(processMap) != 1 {
		t.Fatalf("processes projections = %d, err=%v", len(processMap), err)
	}
	processSnap := processMap["h_proj"]
	if processSnap.Facts.Host.Hostname != gotFull.Facts.Host.Hostname ||
		!reflect.DeepEqual(processSnap.Facts.Processes, gotFull.Facts.Processes) ||
		processSnap.Facts.RuntimeSensor != nil || len(processSnap.Facts.Packages) != 0 {
		t.Fatalf("processes projection mismatch: %+v", processSnap.Facts)
	}

	unknownMap, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionKind("unknown"))
	if err != nil || len(unknownMap) != 1 || unknownMap["h_proj"].ID != gotFull.ID || len(unknownMap["h_proj"].Facts.Packages) != len(gotFull.Facts.Packages) {
		t.Fatalf("unknown projection kind fallback = %+v, err=%v", unknownMap, err)
	}

	restoreProjection := func() {
		t.Helper()
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin restore projection: %v", err)
		}
		if err := upsertSnapshotProjection(ctx, tx, ws, "h_proj", gotFull.ID, gotFull.CollectedAt, buildSnapshotProjection(*gotFull)); err != nil {
			tx.Rollback()
			t.Fatalf("restore projection: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit restore projection: %v", err)
		}
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM host_snapshot_projections WHERE host_id = 'h_proj'`); err != nil {
		t.Fatalf("delete projection row: %v", err)
	}
	deletedFallback, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionRuntime)
	if err != nil || len(deletedFallback) != 1 || deletedFallback["h_proj"].ID != gotFull.ID || len(deletedFallback["h_proj"].Facts.Packages) != len(gotFull.Facts.Packages) {
		t.Fatalf("deleted projection fallback = %+v, err=%v", deletedFallback, err)
	}

	restoreProjection()
	if _, err := s.db.ExecContext(ctx, `UPDATE host_snapshot_projections SET projection_version = 0 WHERE host_id = 'h_proj'`); err != nil {
		t.Fatalf("stale projection version: %v", err)
	}
	versionFallback, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionRuntime)
	if err != nil || len(versionFallback) != 1 || versionFallback["h_proj"].ID != gotFull.ID || len(versionFallback["h_proj"].Facts.Packages) != len(gotFull.Facts.Packages) {
		t.Fatalf("version fallback = %+v, err=%v", versionFallback, err)
	}

	restoreProjection()
	if _, err := s.db.ExecContext(ctx, `UPDATE host_snapshot_projections SET runtime_json = '{bad' WHERE host_id = 'h_proj'`); err != nil {
		t.Fatalf("corrupt projection json: %v", err)
	}
	corruptFallback, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionRuntime)
	if err != nil || len(corruptFallback) != 1 || corruptFallback["h_proj"].ID != gotFull.ID || len(corruptFallback["h_proj"].Facts.Packages) != len(gotFull.Facts.Packages) {
		t.Fatalf("corrupt projection fallback = %+v, err=%v", corruptFallback, err)
	}
	restoreProjection()

	const wsDest = "ws_proj_dest"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsDest, Name: "Projection Dest"}); err != nil {
		t.Fatalf("ensure dest workspace: %v", err)
	}
	if err := s.MoveHost(ctx, ws, wsDest, "h_proj"); err != nil {
		t.Fatalf("move projection host: %v", err)
	}
	var projectionWS string
	if err := s.db.QueryRowContext(ctx, `SELECT workspace_id FROM host_snapshot_projections WHERE host_id = 'h_proj'`).Scan(&projectionWS); err != nil || projectionWS != wsDest {
		t.Fatalf("projection workspace after move = %q, err=%v, want %q", projectionWS, err, wsDest)
	}
	oldWorkspaceProj, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_proj"}, store.SnapshotProjectionRuntime)
	if err != nil || len(oldWorkspaceProj) != 0 {
		t.Fatalf("moved host visible in old workspace = %+v, err=%v", oldWorkspaceProj, err)
	}
	movedProj, err := s.GetLatestSnapshotProjections(ctx, wsDest, []string{"h_proj"}, store.SnapshotProjectionRuntime)
	if err != nil || len(movedProj) != 1 || movedProj["h_proj"].ID != gotFull.ID ||
		!reflect.DeepEqual(movedProj["h_proj"].Facts.RuntimeSensor, gotFull.Facts.RuntimeSensor) {
		t.Fatalf("moved host projection = %+v, err=%v", movedProj, err)
	}

	mustHost(t, s, ws, "h_posture_node", "posture-node")
	nodeReports := map[string]models.CollectorReport{"ssh": {Status: models.CollectorStatusComplete, Authoritative: true}}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_posture_node", Hostname: "posture-node"},
		models.Snapshot{ID: "snap_posture_node", CreatedAt: t0, CollectedAt: t0, Facts: models.SnapshotFacts{
			CollectionMode: models.CollectionModeNodePosture, CollectorReports: nodeReports,
		}}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept node posture snapshot: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_json = '{corrupt' WHERE workspace_id = ? AND id = 'snap_posture_node'`, ws); err != nil {
		t.Fatalf("corrupt node posture facts: %v", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin posture load: %v", err)
	}
	postureSnap, err := loadSnapshotForPostureTx(ctx, tx, ws, "snap_posture_node")
	tx.Rollback()
	if err != nil || postureSnap == nil {
		t.Fatalf("loadSnapshotForPostureTx projection = %+v, err=%v", postureSnap, err)
	}
	if postureSnap.Facts.CollectionMode != models.CollectionModeNodePosture || postureSnap.Facts.CollectorReports["ssh"].Status != models.CollectorStatusComplete {
		t.Fatalf("node posture projection facts = %+v", postureSnap.Facts)
	}

	mustHost(t, s, ws, "h_posture_std", "posture-std")
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_posture_std", Hostname: "posture-std"},
		models.Snapshot{ID: "snap_posture_std", CreatedAt: t0, CollectedAt: t0, Facts: models.SnapshotFacts{
			CollectionMode: models.CollectionModeStandard, Host: models.HostMetadata{Hostname: "posture-std"},
		}}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept standard posture snapshot: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_json = '{corrupt' WHERE workspace_id = ? AND id = 'snap_posture_std'`, ws); err != nil {
		t.Fatalf("corrupt standard facts: %v", err)
	}
	tx, err = s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin standard posture load: %v", err)
	}
	stdPosture, err := loadSnapshotForPostureTx(ctx, tx, ws, "snap_posture_std")
	tx.Rollback()
	if err != nil || stdPosture != nil {
		t.Fatalf("standard posture projection = %+v, err=%v, want nil", stdPosture, err)
	}

	mustHost(t, s, ws, "h_posture_legacy", "posture-legacy")
	legacyFacts := encodeJSON(models.SnapshotFacts{
		CollectionMode:   models.CollectionModeNodePosture,
		CollectorReports: map[string]models.CollectorReport{"tls": {Status: models.CollectorStatusComplete, Authoritative: true}},
	})
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES('snap_posture_legacy', ?, 'h_posture_legacy', ?, ?, ?)`,
		ws, formatTime(t0), formatTime(t0), legacyFacts); err != nil {
		t.Fatalf("insert legacy posture snapshot: %v", err)
	}
	tx, err = s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin legacy posture load: %v", err)
	}
	legacySnap, err := loadSnapshotForPostureTx(ctx, tx, ws, "snap_posture_legacy")
	tx.Rollback()
	if err != nil || legacySnap == nil || legacySnap.Facts.CollectionMode != models.CollectionModeNodePosture || legacySnap.Facts.CollectorReports["tls"].Status != models.CollectorStatusComplete {
		t.Fatalf("legacy posture fallback = %+v, err=%v", legacySnap, err)
	}

	mustHost(t, s, ws, "h_create_proj", "create-proj")
	tCreateNew := ts(2026, 6, 2, 12, 0, 0)
	tCreateOld := ts(2026, 6, 1, 12, 0, 0)
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_create_new", WorkspaceID: ws, HostID: "h_create_proj", CollectedAt: tCreateNew, CreatedAt: tCreateNew}); err != nil {
		t.Fatalf("create newer snapshot: %v", err)
	}
	var projSnapID string
	if err := s.db.QueryRowContext(ctx, `SELECT snapshot_id FROM host_snapshot_projections WHERE host_id = 'h_create_proj'`).Scan(&projSnapID); err != nil || projSnapID != "snap_create_new" {
		t.Fatalf("create projection snapshot = %q, err=%v, want snap_create_new", projSnapID, err)
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_create_old", WorkspaceID: ws, HostID: "h_create_proj", CollectedAt: tCreateOld, CreatedAt: tCreateOld}); err != nil {
		t.Fatalf("create older snapshot: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT snapshot_id FROM host_snapshot_projections WHERE host_id = 'h_create_proj'`).Scan(&projSnapID); err != nil || projSnapID != "snap_create_new" {
		t.Fatalf("create older overwrote projection snapshot = %q, err=%v", projSnapID, err)
	}

	mustHost(t, s, ws, "h_accept_proj", "accept-proj")
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_accept_proj", Hostname: "accept-proj"},
		models.Snapshot{ID: "snap_accept_new", CreatedAt: tCreateNew, CollectedAt: tCreateNew}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept newer snapshot: %v", err)
	}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_accept_proj", Hostname: "accept-proj"},
		models.Snapshot{ID: "snap_accept_old", CreatedAt: tCreateOld, CollectedAt: tCreateOld}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept older snapshot: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT snapshot_id FROM host_snapshot_projections WHERE host_id = 'h_accept_proj'`).Scan(&projSnapID); err != nil || projSnapID != "snap_accept_old" {
		t.Fatalf("accept projection snapshot = %q, err=%v, want snap_accept_old", projSnapID, err)
	}
}

func TestSnapshotProjectionDeletedLatestFallsBackToCanonicalLatest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_deleted_latest"
	mustHost(t, s, ws, hostID, "deleted-latest")

	t0 := ts(2026, 6, 1, 12, 0, 0)
	t1 := t0.Add(time.Hour)
	surviving := models.Snapshot{
		ID: "snap_surviving", CreatedAt: t0, CollectedAt: t0,
		Facts: models.SnapshotFacts{
			CollectionMode:   models.CollectionModeNodePosture,
			CollectorReports: map[string]models.CollectorReport{"ssh": {Status: models.CollectorStatusComplete}},
			RuntimeSensor:    &models.RuntimeSensorStatus{Enabled: true, Active: true, EventsCaptured: 7},
			Packages:         []models.PackageInfo{{Name: "curl", Version: "8.0.0"}},
		},
	}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "deleted-latest"}, surviving, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept surviving snapshot: %v", err)
	}
	latest := models.Snapshot{ID: "snap_latest", CreatedAt: t1, CollectedAt: t1}
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "deleted-latest"}, latest, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept latest snapshot: %v", err)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM snapshots WHERE workspace_id = ? AND id = 'snap_latest'`, ws); err != nil {
		t.Fatalf("delete latest snapshot: %v", err)
	}
	var projCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_snapshot_projections WHERE host_id = ?`, hostID).Scan(&projCount); err != nil || projCount != 0 {
		t.Fatalf("cascaded projections = %d, err=%v, want 0", projCount, err)
	}
	var latestSnapshotID string
	if err := s.db.QueryRowContext(ctx, `SELECT latest_snapshot_id FROM hosts WHERE workspace_id = ? AND id = ?`, ws, hostID).Scan(&latestSnapshotID); err != nil || latestSnapshotID != "snap_latest" {
		t.Fatalf("host latest_snapshot_id = %q, err=%v, want snap_latest", latestSnapshotID, err)
	}

	canonical, err := s.GetLatestSnapshots(ctx, ws, []string{hostID})
	if err != nil || canonical[hostID] == nil || canonical[hostID].ID != "snap_surviving" {
		t.Fatalf("canonical latest = %+v, err=%v", canonical, err)
	}
	projected, err := s.GetLatestSnapshotProjections(ctx, ws, []string{hostID}, store.SnapshotProjectionRuntime)
	if err != nil || projected[hostID] == nil || projected[hostID].ID != canonical[hostID].ID {
		t.Fatalf("projection fallback = %+v, err=%v, want ID %s", projected, err, canonical[hostID].ID)
	}
	if !reflect.DeepEqual(projected[hostID].Facts.RuntimeSensor, canonical[hostID].Facts.RuntimeSensor) {
		t.Fatalf("projection runtime facts = %+v, want %+v", projected[hostID].Facts.RuntimeSensor, canonical[hostID].Facts.RuntimeSensor)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin projection restore: %v", err)
	}
	if err := upsertSnapshotProjection(ctx, tx, ws, hostID, canonical[hostID].ID, canonical[hostID].CollectedAt, buildSnapshotProjection(*canonical[hostID])); err != nil {
		tx.Rollback()
		t.Fatalf("upsert surviving projection: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit surviving projection: %v", err)
	}
	projected, err = s.GetLatestSnapshotProjections(ctx, ws, []string{hostID}, store.SnapshotProjectionRuntime)
	if err != nil || projected[hostID] == nil || projected[hostID].ID != canonical[hostID].ID {
		t.Fatalf("projection after restore = %+v, err=%v, want ID %s", projected, err, canonical[hostID].ID)
	}
	if len(projected[hostID].Facts.Packages) != 0 {
		t.Fatalf("projection did not use narrow row for surviving snapshot: %+v", projected[hostID].Facts)
	}
}

func TestSnapshotProjectionCorruptJSONFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	t0 := ts(2026, 6, 3, 9, 0, 0)

	proj := buildSnapshotProjection(models.Snapshot{Facts: models.SnapshotFacts{CollectionMode: models.CollectionModeNodePosture}})
	if proj.nodeReportsJSON != "{}" {
		t.Fatalf("nil node posture reports projection = %q, want {}", proj.nodeReportsJSON)
	}

	mustHost(t, s, ws, "h_posture_fallback", "posture-fallback")
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_posture_fallback", Hostname: "posture-fallback"},
		models.Snapshot{ID: "snap_posture_fallback", CreatedAt: t0, CollectedAt: t0, Facts: models.SnapshotFacts{
			CollectionMode: models.CollectionModeNodePosture,
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		}}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept node posture snapshot: %v", err)
	}
	for _, corrupt := range []string{"{bad", "null", ""} {
		if _, err := s.db.ExecContext(ctx, `UPDATE host_snapshot_projections SET node_reports_json = ? WHERE host_id = 'h_posture_fallback'`, corrupt); err != nil {
			t.Fatalf("corrupt posture projection %q: %v", corrupt, err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin posture tx: %v", err)
		}
		snap, err := loadSnapshotForPostureTx(ctx, tx, ws, "snap_posture_fallback")
		tx.Rollback()
		if err != nil || snap == nil || snap.Facts.CollectionMode != models.CollectionModeNodePosture {
			t.Fatalf("posture fallback %q = %+v, err=%v", corrupt, snap, err)
		}
		rep, ok := snap.Facts.CollectorReports["ssh"]
		if !ok || rep.Status != models.CollectorStatusComplete || !rep.Authoritative {
			t.Fatalf("posture fallback %q reports = %+v", corrupt, snap.Facts.CollectorReports)
		}
	}
	for _, tc := range []struct {
		mode    string
		reports string
	}{
		{"bogus", ""},
		{models.CollectionModeStandard, `{"ssh":{"status":"complete"}}`},
	} {
		if _, err := s.db.ExecContext(ctx, `UPDATE host_snapshot_projections SET collection_mode = ?, node_reports_json = ? WHERE host_id = 'h_posture_fallback'`, tc.mode, tc.reports); err != nil {
			t.Fatalf("corrupt posture mode %q: %v", tc.mode, err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin posture tx: %v", err)
		}
		snap, err := loadSnapshotForPostureTx(ctx, tx, ws, "snap_posture_fallback")
		tx.Rollback()
		if err != nil || snap == nil || snap.Facts.CollectionMode != models.CollectionModeNodePosture {
			t.Fatalf("posture mode fallback (%q,%q) = %+v, err=%v", tc.mode, tc.reports, snap, err)
		}
	}

	mustHost(t, s, ws, "h_null_proj", "null-proj")
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_null_proj", Hostname: "null-proj"},
		models.Snapshot{ID: "snap_null_proj", CreatedAt: t0, CollectedAt: t0, Facts: models.SnapshotFacts{
			RuntimeSensor: &models.RuntimeSensorStatus{Enabled: true, Active: true, EventsCaptured: 11},
			Compliance:    &models.CompliancePosture{FIPSEnabled: true},
			Packages:      []models.PackageInfo{{Name: "openssl", Version: "3.5.0"}},
		}}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept null projection snapshot: %v", err)
	}
	for _, tc := range []struct {
		column string
		kind   store.SnapshotProjectionKind
	}{
		{"runtime_json", store.SnapshotProjectionRuntime},
		{"compliance_json", store.SnapshotProjectionCompliance},
	} {
		if _, err := s.db.ExecContext(ctx, `UPDATE host_snapshot_projections SET `+tc.column+` = 'null' WHERE host_id = 'h_null_proj'`); err != nil {
			t.Fatalf("set %s null: %v", tc.column, err)
		}
		got, err := s.GetLatestSnapshotProjections(ctx, ws, []string{"h_null_proj"}, tc.kind)
		snap := got["h_null_proj"]
		if err != nil || snap == nil || snap.ID != "snap_null_proj" {
			t.Fatalf("%s null fallback = %+v, err=%v", tc.column, got, err)
		}
		if len(snap.Facts.Packages) != 1 || snap.Facts.Packages[0].Name != "openssl" {
			t.Fatalf("%s null fallback did not use canonical snapshot: %+v", tc.column, snap.Facts)
		}
	}
}

func TestMigrationV15SummariesIndexesChunkedPruneAndSQLRBAC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "v15.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	// Verify idx_findings_host is kept, idx_snapshots_host is dropped, and no raw log tables exist.
	var hasFindingsHost, hasSnapshotsHost, hasRankIdx, rawTables int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_findings_host'`).Scan(&hasFindingsHost)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_snapshots_host'`).Scan(&hasSnapshotsHost)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_findings_ws_status_rank'`).Scan(&hasRankIdx)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('security_logs','runtime_events','audit_logs','raw_logs')`).Scan(&rawTables)
	if hasFindingsHost != 1 || hasSnapshotsHost != 0 || hasRankIdx != 1 || rawTables != 0 {
		t.Fatalf("schema invariants violated: findings_host=%d snapshots_host=%d rank_idx=%d raw_tables=%d",
			hasFindingsHost, hasSnapshotsHost, hasRankIdx, rawTables)
	}

	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{ID: "h_v15", WorkspaceID: ws, Hostname: "edge-01", Status: models.HostStatusOnline, CreatedAt: now}
	if err := s.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	newer := models.Snapshot{
		ID:          "snap_new",
		WorkspaceID: ws,
		HostID:      host.ID,
		CollectedAt: now,
		CreatedAt:   now,
		Facts: models.SnapshotFacts{
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true, Process: "nginx"}},
			RuntimeSensor: &models.RuntimeSensorStatus{
				Active:          true,
				EventsDropped:   7,
				DeliveryDropped: 2,
			},
		},
	}
	if err := s.CreateSnapshot(ctx, newer); err != nil {
		t.Fatalf("CreateSnapshot newer: %v", err)
	}
	// Inserting an older snapshot must not overwrite the newer compact summary.
	older := models.Snapshot{
		ID:          "snap_old",
		WorkspaceID: ws,
		HostID:      host.ID,
		CollectedAt: now.Add(-time.Hour),
		CreatedAt:   now.Add(-time.Hour),
		Facts: models.SnapshotFacts{
			Ports: []models.ListeningSocket{},
		},
	}
	if err := s.CreateSnapshot(ctx, older); err != nil {
		t.Fatalf("CreateSnapshot older: %v", err)
	}

	noSurf, err := s.GetHostSnapshotSummaries(ctx, ws, []string{host.ID}, false)
	if err != nil {
		t.Fatalf("GetHostSnapshotSummaries(false): %v", err)
	}
	sum := noSurf[host.ID]
	if sum.ExposedPortCount != 1 || sum.RuntimeEventsDropped != 7 || sum.RuntimeDeliveryDropped != 2 || sum.SurfaceJSON != "" {
		t.Fatalf("summary(false) = %+v", sum)
	}
	withSurf, err := s.GetHostSnapshotSummaries(ctx, ws, []string{host.ID}, true)
	if err != nil || !strings.Contains(withSurf[host.ID].SurfaceJSON, `"ports"`) {
		t.Fatalf("summary(true) = %+v, err=%v", withSurf[host.ID], err)
	}

	// Verify SyncAgentHostTags no-ops cleanly and RecordHostHeartbeat updates via RETURNING.
	if _, err := s.SyncAgentHostTags(ctx, ws, host.ID, map[string]string{"env": "prod"}, now); err != nil {
		t.Fatalf("SyncAgentHostTags first: %v", err)
	}
	if _, err := s.SyncAgentHostTags(ctx, ws, host.ID, map[string]string{"env": "prod"}, now.Add(time.Minute)); err != nil {
		t.Fatalf("SyncAgentHostTags noop: %v", err)
	}
	uptime, agentUptime := int64(500), int64(120)
	hbHost, err := s.RecordHostHeartbeat(ctx, ws, host.ID, now.Add(2*time.Minute), "0.16.0", &uptime, &agentUptime)
	if err != nil || hbHost.AgentVersion != "0.16.0" || hbHost.AgentUptimeSeconds != 120 {
		t.Fatalf("RecordHostHeartbeat = %+v, err=%v", hbHost, err)
	}

	// Verify GetFleetFindingOverview respects Categories + Tags + topLimit ordering.
	if _, err := s.ReplaceHostFindings(ctx, ws, host.ID, []models.Finding{
		{ID: "f_tox", Fingerprint: "fp_tox", RuleID: "r1", Severity: models.SeverityHigh, Category: models.CategoryToxicCombo, Status: models.FindingStatusOpen, Title: "toxic"},
		{ID: "f_fim", Fingerprint: "fp_fim", RuleID: "r2", Severity: models.SeverityCritical, Category: models.CategoryFIM, Status: models.FindingStatusOpen, Title: "fim"},
		{ID: "f_cve", Fingerprint: "fp_cve", RuleID: "r3", Severity: models.SeverityHigh, Category: models.CategoryCVE, Status: models.FindingStatusOpen, Title: "cve"},
	}, now); err != nil {
		t.Fatalf("ReplaceHostFindings: %v", err)
	}
	ov, err := s.GetFleetFindingOverview(ctx, ws, store.FindingFilter{
		Categories: []models.FindingCategory{models.CategoryToxicCombo, models.CategoryCVE},
		Tags:       map[string]string{"env": "prod"},
	}, 2)
	if err != nil {
		t.Fatalf("GetFleetFindingOverview: %v", err)
	}
	if ov.Counts.Critical != 0 || ov.Counts.High != 2 || ov.ToxicComboCount != 1 || len(ov.TopToxicFindings) != 2 || ov.TopToxicFindings[0].ID != "f_tox" {
		t.Fatalf("overview = %+v", ov)
	}

	// Verify chunked PruneExpiredHistory (>500 rows) deletes expired snapshots while keeping latest.
	expiredAt := now.AddDate(0, 0, -60)
	bulkHost := models.Host{ID: "h_v15_bulk", WorkspaceID: ws, Hostname: "edge-bulk", CreatedAt: now}
	if err := s.UpsertHost(ctx, bulkHost); err != nil {
		t.Fatalf("UpsertHost bulk: %v", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin bulk insert: %v", err)
	}
	anchor := formatTime(now.Add(-time.Minute))
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES('snap_exp_anchor', ?, ?, ?, ?, '{}')`,
		ws, bulkHost.ID, anchor, anchor); err != nil {
		tx.Rollback()
		t.Fatalf("insert bulk anchor: %v", err)
	}
	for i := 0; i < 540; i++ {
		ts := formatTime(expiredAt.Add(time.Duration(i) * time.Second))
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, '{}')`,
			fmt.Sprintf("snap_exp_%04d", i), ws, bulkHost.ID, ts, ts); err != nil {
			tx.Rollback()
			t.Fatalf("insert expired %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit bulk insert: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = 'snap_new' WHERE id = ?`, host.ID); err != nil {
		t.Fatalf("set latest_snapshot_id: %v", err)
	}
	pruned, err := s.PruneExpiredHistory(ctx, 30, now)
	if err != nil {
		t.Fatalf("PruneExpiredHistory: %v", err)
	}
	if pruned != 540 {
		t.Fatalf("pruned rows = %d, want 540", pruned)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_new"); err != nil {
		t.Fatalf("latest snapshot was pruned: %v", err)
	}
}

func TestResolveFindingUpdatesStatusAndHostPosture(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_resolve", "resolve")

	t0 := ts(2026, 8, 1, 10, 0, 0)
	persisted, err := s.UpsertFindings(ctx, ws, "host_resolve", []models.Finding{
		{Fingerprint: "fp-resolve-logs", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "SSH brute force"},
		{Fingerprint: "fp-resolve-runtime", RuleID: "runtime.reverse_shell", Category: models.CategoryRuntime, Severity: models.SeverityCritical, Title: "Reverse shell"},
	}, t0)
	if err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	var logsID string
	for _, f := range persisted {
		if f.Category == models.CategoryLogs {
			logsID = f.ID
		}
	}
	if logsID == "" {
		t.Fatalf("seeded findings missing logs finding: %+v", persisted)
	}
	initialCounts := analyzer.CountOpenFindings(persisted)
	initialScore := analyzer.ComputePostureScore(persisted)
	if err := s.RecalculateHostPosture(ctx, ws, "host_resolve", initialScore, initialCounts); err != nil {
		t.Fatalf("set initial posture: %v", err)
	}

	now := t0.Add(time.Hour)
	resolved, host, err := s.ResolveFinding(ctx, ws, logsID, now)
	if err != nil {
		t.Fatalf("ResolveFinding: %v", err)
	}
	if resolved.Status != models.FindingStatusResolved || resolved.ResolvedAt == nil || !resolved.ResolvedAt.Equal(now) {
		t.Fatalf("resolved finding = %+v", resolved)
	}
	if host == nil {
		t.Fatal("ResolveFinding returned nil host")
	}
	remaining, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_resolve", Status: models.FindingStatusOpen})
	if err != nil {
		t.Fatalf("list remaining findings: %v", err)
	}
	wantCounts := analyzer.CountOpenFindings(remaining)
	wantScore := analyzer.ComputePostureScore(remaining)
	if host.FindingCounts != wantCounts {
		t.Fatalf("host counts = %+v, want %+v", host.FindingCounts, wantCounts)
	}
	if host.PostureScore != wantScore || host.PostureScore == initialScore {
		t.Fatalf("host posture = %d, want %d (initial %d)", host.PostureScore, wantScore, initialScore)
	}
	stored, err := s.GetFinding(ctx, ws, logsID)
	if err != nil {
		t.Fatalf("reload finding: %v", err)
	}
	if stored.Status != models.FindingStatusResolved || stored.ResolvedAt == nil || !stored.ResolvedAt.Equal(now) {
		t.Fatalf("stored finding = %+v", stored)
	}

	again, _, err := s.ResolveFinding(ctx, ws, logsID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("ResolveFinding again: %v", err)
	}
	if again.ResolvedAt == nil || !again.ResolvedAt.Equal(now) {
		t.Fatalf("idempotent resolve changed resolved_at: %+v", again)
	}
	if _, _, err := s.ResolveFinding(ctx, ws, "fnd_missing", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing ResolveFinding error = %v, want ErrNotFound", err)
	}
}

func TestResolveStaleHostFindingsGuardsAndPosture(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_stale", "stale")

	t0 := ts(2026, 8, 2, 10, 0, 0)
	if err := s.UpsertSuppression(ctx, models.Suppression{
		WorkspaceID: ws, HostID: "host_stale", Fingerprint: "fp-stale-suppressed", Reason: "accepted", CreatedBy: "tester",
	}); err != nil {
		t.Fatalf("seed suppression: %v", err)
	}
	seeded, err := s.UpsertFindings(ctx, ws, "host_stale", []models.Finding{
		{Fingerprint: "fp-stale-open", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "stale brute force"},
		{Fingerprint: "fp-stale-suppressed", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "suppressed brute force"},
	}, t0)
	if err != nil {
		t.Fatalf("seed stale findings: %v", err)
	}
	refreshed, err := s.UpsertFindings(ctx, ws, "host_stale", []models.Finding{
		{Fingerprint: "fp-stale-refreshed", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "refreshed brute force"},
	}, t0.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("seed refreshed finding: %v", err)
	}
	var staleID, suppressedID string
	for _, f := range seeded {
		switch f.Fingerprint {
		case "fp-stale-open":
			staleID = f.ID
		case "fp-stale-suppressed":
			suppressedID = f.ID
		}
	}
	if staleID == "" || suppressedID == "" || len(refreshed) != 1 {
		t.Fatalf("seeded IDs stale=%q suppressed=%q refreshed=%+v", staleID, suppressedID, refreshed)
	}
	refreshedID := refreshed[0].ID
	initialOpen, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_stale", Status: models.FindingStatusOpen})
	if err != nil {
		t.Fatalf("list initial open: %v", err)
	}
	initialScore := analyzer.ComputePostureScore(initialOpen)
	if err := s.RecalculateHostPosture(ctx, ws, "host_stale", initialScore, analyzer.CountOpenFindings(initialOpen)); err != nil {
		t.Fatalf("set initial posture: %v", err)
	}

	maxLastSeen := t0.Add(time.Hour)
	now := t0.Add(3 * time.Hour)
	count, host, err := s.ResolveStaleHostFindings(ctx, ws, "host_stale", 0, now, []string{staleID, refreshedID, suppressedID}, maxLastSeen, now)
	if err != nil {
		t.Fatalf("ResolveStaleHostFindings: %v", err)
	}
	if count != 1 {
		t.Fatalf("resolved count = %d, want 1", count)
	}
	if host == nil {
		t.Fatal("ResolveStaleHostFindings returned nil host")
	}
	stale, err := s.GetFinding(ctx, ws, staleID)
	if err != nil {
		t.Fatalf("get stale finding: %v", err)
	}
	if stale.Status != models.FindingStatusResolved || stale.ResolvedAt == nil || !stale.ResolvedAt.Equal(now) {
		t.Fatalf("stale finding = %+v", stale)
	}
	stillRefreshed, err := s.GetFinding(ctx, ws, refreshedID)
	if err != nil {
		t.Fatalf("get refreshed finding: %v", err)
	}
	if stillRefreshed.Status != models.FindingStatusOpen || stillRefreshed.ResolvedAt != nil {
		t.Fatalf("refreshed finding was resolved: %+v", stillRefreshed)
	}
	stillSuppressed, err := s.GetFinding(ctx, ws, suppressedID)
	if err != nil {
		t.Fatalf("get suppressed finding: %v", err)
	}
	if stillSuppressed.Status != models.FindingStatusSuppressed || stillSuppressed.ResolvedAt != nil {
		t.Fatalf("suppressed finding changed: %+v", stillSuppressed)
	}
	remaining, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_stale", Status: models.FindingStatusOpen})
	if err != nil {
		t.Fatalf("list remaining open: %v", err)
	}
	if host.FindingCounts != analyzer.CountOpenFindings(remaining) {
		t.Fatalf("host counts = %+v, want %+v", host.FindingCounts, analyzer.CountOpenFindings(remaining))
	}
	if host.PostureScore != analyzer.ComputePostureScore(remaining) || host.PostureScore == initialScore {
		t.Fatalf("host posture = %d, want %d (initial %d)", host.PostureScore, analyzer.ComputePostureScore(remaining), initialScore)
	}
	if count, host, err := s.ResolveStaleHostFindings(ctx, ws, "host_stale", 0, now, nil, maxLastSeen, now); err != nil || count != 0 || host != nil {
		t.Fatalf("empty ids = (%d, %v, %v), want (0, nil, nil)", count, host, err)
	}

	raceSeeded, err := s.UpsertFindings(ctx, ws, "host_stale", []models.Finding{
		{Fingerprint: "fp-stale-race", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "raced brute force"},
	}, t0)
	if err != nil || len(raceSeeded) != 1 {
		t.Fatalf("seed raced finding: %+v, %v", raceSeeded, err)
	}
	raceFinding := raceSeeded[0]
	currentHost, err := s.GetHost(ctx, ws, "host_stale")
	if err != nil {
		t.Fatalf("load current host: %v", err)
	}
	count, staleHost, err := s.ResolveStaleHostFindings(ctx, ws, "host_stale", currentHost.Revision+1, now, []string{raceFinding.ID}, maxLastSeen, now)
	if !errors.Is(err, store.ErrStaleRevision) {
		t.Fatalf("stale revision error = %v, want ErrStaleRevision", err)
	}
	if count != 0 || staleHost != nil {
		t.Fatalf("stale revision result = (%d, %+v), want (0, nil)", count, staleHost)
	}
	stillOpen, err := s.GetFinding(ctx, ws, raceFinding.ID)
	if err != nil {
		t.Fatalf("get raced finding: %v", err)
	}
	if stillOpen.Status != models.FindingStatusOpen || stillOpen.ResolvedAt != nil {
		t.Fatalf("raced finding resolved on stale revision: %+v", stillOpen)
	}
}

func TestListDriftEventsByHostsFiltersBeforeLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "host_drift_selected", "selected")
	mustHost(t, s, ws, "host_drift_noisy", "noisy")

	base := ts(2026, 8, 2, 10, 0, 0)
	events := make([]models.DriftEvent, 0, 201)
	events = append(events, models.DriftEvent{
		ID: "drift_selected", WorkspaceID: ws, HostID: "host_drift_selected", Kind: "port_opened",
		Severity: models.SeverityHigh, Title: "selected host drift", CreatedAt: base,
	})
	for i := 0; i < 205; i++ {
		events = append(events, models.DriftEvent{
			ID: fmt.Sprintf("drift_noisy_%03d", i), WorkspaceID: ws, HostID: "host_drift_noisy", Kind: "port_opened",
			Severity: models.SeverityLow, Title: "newer noisy drift", CreatedAt: base.Add(time.Duration(i+1) * time.Minute),
		})
	}
	if err := s.CreateDriftEvents(ctx, events); err != nil {
		t.Fatalf("create drift events: %v", err)
	}
	got, err := s.ListDriftEventsByHosts(ctx, ws, []string{"host_drift_selected"}, 10)
	if err != nil {
		t.Fatalf("ListDriftEventsByHosts: %v", err)
	}
	if len(got) != 1 || got[0].ID != "drift_selected" {
		t.Fatalf("selected host drift = %+v, want drift_selected", got)
	}
}

func seedTagProvenanceHost(t *testing.T, s *SQLiteStore, ws, hostID, tokenHash string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := s.UpsertHost(ctx, models.Host{
		ID: hostID, WorkspaceID: ws, Hostname: hostID, Status: models.HostStatusOnline,
		AgentTokenHash: tokenHash,
		Tags:           map[string]string{"env": "prod", "role": "api"},
	}); err != nil {
		t.Fatalf("seed host %s: %v", hostID, err)
	}
	if _, err := s.SetHostTags(ctx, ws, hostID, map[string]string{"owner": "platform"}, now); err != nil {
		t.Fatalf("set server tags %s: %v", hostID, err)
	}
}

func assertHostTagSources(t *testing.T, label string, host *models.Host, want map[string]string) {
	t.Helper()
	if host == nil {
		t.Fatalf("%s: nil host", label)
	}
	if !reflect.DeepEqual(host.TagSources, want) {
		t.Fatalf("%s: TagSources = %v, want %v", label, host.TagSources, want)
	}
}

func TestHostTagProvenanceReadPathsAndSerialization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 10, 1, 10, 0, 0)
	wantSources := map[string]string{
		"env":   models.TagSourceAgent,
		"role":  models.TagSourceAgent,
		"owner": models.TagSourceServer,
	}

	seedTagProvenanceHost(t, s, ws, "a_tag_host", "tok_tag_host", now)
	seedTagProvenanceHost(t, s, ws, "b_tag_host", "", now)
	if err := s.UpsertHost(ctx, models.Host{
		ID: "c_tag_untagged", WorkspaceID: ws, Hostname: "c_tag_untagged", Status: models.HostStatusOnline,
	}); err != nil {
		t.Fatalf("seed untagged host: %v", err)
	}

	host, err := s.GetHost(ctx, ws, "a_tag_host")
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	assertHostTagSources(t, "GetHost", host, wantSources)
	if got := host.ServerOriginTags(); !reflect.DeepEqual(got, map[string]string{"owner": "platform"}) {
		t.Fatalf("ServerOriginTags = %v, want owner=platform", got)
	}
	raw, err := json.Marshal(host)
	if err != nil {
		t.Fatalf("json.Marshal host: %v", err)
	}
	if strings.Contains(string(raw), "tag_sources") || strings.Contains(string(raw), "TagSources") {
		t.Fatalf("host JSON leaked tag provenance: %s", raw)
	}

	byToken, err := s.GetHostByAgentTokenHash(ctx, "tok_tag_host")
	if err != nil {
		t.Fatalf("GetHostByAgentTokenHash: %v", err)
	}
	assertHostTagSources(t, "GetHostByAgentTokenHash", byToken, wantSources)

	tags, sources, err := loadHostTagsWithSources(ctx, s.reader(), ws, "a_tag_host")
	if err != nil {
		t.Fatalf("loadHostTagsWithSources: %v", err)
	}
	if len(tags) != 3 || tags["env"] != "prod" || tags["owner"] != "platform" {
		t.Fatalf("loadHostTagsWithSources tags = %v", tags)
	}
	if !reflect.DeepEqual(sources, wantSources) {
		t.Fatalf("loadHostTagsWithSources sources = %v, want %v", sources, wantSources)
	}
	delegated, err := loadHostTags(ctx, s.reader(), ws, "a_tag_host")
	if err != nil || !reflect.DeepEqual(delegated, tags) {
		t.Fatalf("loadHostTags = %v, err=%v; want %v", delegated, err, tags)
	}

	listed, err := s.ListHosts(ctx, ws)
	if err != nil {
		t.Fatalf("ListHosts: %v", err)
	}
	found := map[string]models.Host{}
	for _, h := range listed {
		found[h.ID] = h
	}
	a := found["a_tag_host"]
	b := found["b_tag_host"]
	assertHostTagSources(t, "ListHosts a", &a, wantSources)
	assertHostTagSources(t, "ListHosts b", &b, wantSources)
	untagged := found["c_tag_untagged"]
	if untagged.TagSources != nil {
		t.Fatalf("ListHosts untagged TagSources = %v, want nil", untagged.TagSources)
	}

	page, err := s.ListHostsPage(ctx, ws, "a_tag_host", 10)
	if err != nil {
		t.Fatalf("ListHostsPage: %v", err)
	}
	if len(page) != 2 || page[0].ID != "b_tag_host" || page[1].ID != "c_tag_untagged" {
		t.Fatalf("ListHostsPage = %+v, want b_tag_host then c_tag_untagged", page)
	}
	assertHostTagSources(t, "ListHostsPage", &page[0], wantSources)
	if page[1].TagSources != nil {
		t.Fatalf("ListHostsPage untagged TagSources = %v, want nil", page[1].TagSources)
	}

	seedTagProvenanceHost(t, s, ws, "d_tag_upgrade", "", now)
	if _, err := s.UpdateHostTags(ctx, ws, "d_tag_upgrade", map[string]string{"env": "staging", "tier": "critical"}, nil, now); err != nil {
		t.Fatalf("UpdateHostTags: %v", err)
	}
	upgraded, err := s.GetHost(ctx, ws, "d_tag_upgrade")
	if err != nil {
		t.Fatalf("GetHost upgraded: %v", err)
	}
	assertHostTagSources(t, "updated sources", upgraded, map[string]string{
		"env":   models.TagSourceServer,
		"role":  models.TagSourceAgent,
		"owner": models.TagSourceServer,
		"tier":  models.TagSourceServer,
	})
	if upgraded.Tags["env"] != "staging" {
		t.Fatalf("upgraded env = %q, want staging", upgraded.Tags["env"])
	}
}

func TestHostTagProvenanceMutationPaths(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 10, 2, 10, 0, 0)
	wantSources := map[string]string{
		"env":   models.TagSourceAgent,
		"role":  models.TagSourceAgent,
		"owner": models.TagSourceServer,
	}

	seedTagProvenanceHost(t, s, ws, "h_compliance", "", now)
	current, err := s.GetHost(ctx, ws, "h_compliance")
	if err != nil {
		t.Fatalf("GetHost compliance: %v", err)
	}
	_, complianceHost, err := s.CommitHostComplianceIfRevision(ctx, ws, "h_compliance", current.Revision, []models.Finding{{
		Fingerprint: "fp-compliance", Category: models.CategoryCompliance,
		Severity: models.SeverityMedium, Title: "compliance issue",
	}}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("CommitHostComplianceIfRevision: %v", err)
	}
	assertHostTagSources(t, "CommitHostComplianceIfRevision", complianceHost, wantSources)

	seedTagProvenanceHost(t, s, ws, "h_resolve", "", now)
	seeded, err := s.UpsertFindings(ctx, ws, "h_resolve", []models.Finding{{
		Fingerprint: "fp-resolve", RuleID: "r-resolve", Category: models.CategoryLogs,
		Severity: models.SeverityHigh, Title: "resolve me",
	}}, now)
	if err != nil || len(seeded) != 1 {
		t.Fatalf("seed resolve finding: %+v, %v", seeded, err)
	}
	_, resolvedHost, err := s.ResolveFinding(ctx, ws, seeded[0].ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("ResolveFinding: %v", err)
	}
	assertHostTagSources(t, "ResolveFinding", resolvedHost, wantSources)

	seedTagProvenanceHost(t, s, ws, "h_stale", "", now)
	staleSeeded, err := s.UpsertFindings(ctx, ws, "h_stale", []models.Finding{{
		Fingerprint: "fp-stale", RuleID: analyzer.RuleLogsSSHBruteforce, Category: models.CategoryLogs,
		Severity: models.SeverityHigh, Title: "stale",
	}}, now)
	if err != nil || len(staleSeeded) != 1 {
		t.Fatalf("seed stale finding: %+v, %v", staleSeeded, err)
	}
	count, staleHost, err := s.ResolveStaleHostFindings(ctx, ws, "h_stale", 0, now.Add(2*time.Hour),
		[]string{staleSeeded[0].ID}, now.Add(time.Hour), now.Add(2*time.Hour))
	if err != nil || count != 1 {
		t.Fatalf("ResolveStaleHostFindings count = %d, err = %v", count, err)
	}
	assertHostTagSources(t, "ResolveStaleHostFindings", staleHost, wantSources)

	seedTagProvenanceHost(t, s, ws, "h_analysis", "", now)
	accepted, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_analysis", Hostname: "h_analysis"},
		models.Snapshot{ID: "snap_analysis", CreatedAt: now.Add(3 * time.Minute)}, nil, nil, false, "", 0)
	if err != nil {
		t.Fatalf("accept snapshot for analysis: %v", err)
	}
	_, analyzedHost, err := s.CommitHostAnalysisWithEvidence(ctx, ws, "h_analysis", accepted.Revision,
		models.OriginPolicy, "", false, false, []models.Finding{{
			Fingerprint: "fp-analysis", Severity: models.SeverityLow, Title: "analysis",
		}}, nil, now.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("CommitHostAnalysisWithEvidence: %v", err)
	}
	assertHostTagSources(t, "CommitHostAnalysisWithEvidence", analyzedHost, wantSources)
}

func TestHostTagProvenanceHeartbeatAndAcceptPaths(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 10, 3, 10, 0, 0)
	wantSources := map[string]string{
		"env":   models.TagSourceAgent,
		"role":  models.TagSourceAgent,
		"owner": models.TagSourceServer,
	}

	seedTagProvenanceHost(t, s, ws, "h_heartbeat", "", now)
	hbHost, err := s.RecordHostHeartbeat(ctx, ws, "h_heartbeat", now.Add(time.Minute), "1.0.0", nil)
	if err != nil {
		t.Fatalf("RecordHostHeartbeat: %v", err)
	}
	assertHostTagSources(t, "RecordHostHeartbeat", hbHost, wantSources)

	tokenHash := hostTokenHex("tag-confirm")
	seedHostWithToken(t, s, ws, "h_confirm", "h_confirm", tokenHash)
	if _, err := s.SyncAgentHostTags(ctx, ws, "h_confirm", map[string]string{"env": "prod", "role": "api"}, now); err != nil {
		t.Fatalf("sync agent tags h_confirm: %v", err)
	}
	if _, err := s.SetHostTags(ctx, ws, "h_confirm", map[string]string{"owner": "platform"}, now); err != nil {
		t.Fatalf("set server tags h_confirm: %v", err)
	}
	at := now.Add(2 * time.Minute)
	confirmHost, _, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_confirm", at, "1.0.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: tokenHash,
		NowFunc:       func() time.Time { return at },
		BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return hostTokenAuditParams(workspaceID, fmt.Sprintf("host.token.confirm:%s:%d", hostID, generation), now), nil
		},
	})
	if err != nil {
		t.Fatalf("RecordHostHeartbeatWithTokenConfirm: %v", err)
	}
	assertHostTagSources(t, "RecordHostHeartbeatWithTokenConfirm", confirmHost, wantSources)

	seedTagProvenanceHost(t, s, ws, "h_accept", "", now)
	accepted, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_accept", Hostname: "h_accept"},
		models.Snapshot{ID: "snap_accept", CreatedAt: now.Add(3 * time.Minute)}, nil, nil, false, "", 0)
	if err != nil {
		t.Fatalf("AcceptSnapshotAtomic: %v", err)
	}
	assertHostTagSources(t, "AcceptSnapshotAtomic", accepted, wantSources)
	evidenceAccepted, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: "h_accept", Hostname: "h_accept"},
		models.Snapshot{ID: "snap_accept_evidence", CreatedAt: now.Add(4 * time.Minute)}, nil, nil, nil, false, "", 0)
	if err != nil {
		t.Fatalf("AcceptSnapshotWithEvidenceAtomic: %v", err)
	}
	assertHostTagSources(t, "AcceptSnapshotWithEvidenceAtomic", evidenceAccepted, wantSources)

	tokenConfirmAccepted, _, _, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_confirm", Hostname: "h_confirm"},
		models.Snapshot{ID: "snap_confirm_tags", CreatedAt: now.Add(5 * time.Minute)}, nil, nil, nil, false, "", 0,
		store.AgentTokenConfirmation{
			PresentedHash: tokenHash,
			NowFunc:       func() time.Time { return now.Add(5 * time.Minute) },
			BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
				return hostTokenAuditParams(workspaceID, fmt.Sprintf("host.token.confirm:%s:%d", hostID, generation), now), nil
			},
		})
	if err != nil {
		t.Fatalf("AcceptSnapshotWithEvidenceAndTokenConfirmAtomic: %v", err)
	}
	assertHostTagSources(t, "AcceptSnapshotWithEvidenceAndTokenConfirmAtomic", tokenConfirmAccepted, wantSources)
}

func TestHostTagSourcesFailClosedOnTamperedTagsJSON(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 10, 4, 10, 0, 0)

	seedTagProvenanceHost(t, s, ws, "h_tamper", "", now)
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET tags_json = ? WHERE workspace_id = ? AND id = ?`,
		`{"env":"prod","role":"api","owner":"attacker","forged":"yes"}`, ws, "h_tamper"); err != nil {
		t.Fatalf("tamper tags_json: %v", err)
	}
	host, err := s.GetHost(ctx, ws, "h_tamper")
	if err != nil {
		t.Fatalf("GetHost tampered: %v", err)
	}
	if host.Tags["owner"] != "attacker" || host.Tags["forged"] != "yes" {
		t.Fatalf("tampered host tags = %v", host.Tags)
	}
	if _, ok := host.TagSources["owner"]; ok {
		t.Fatalf("tampered owner received source %v", host.TagSources["owner"])
	}
	if _, ok := host.TagSources["forged"]; ok {
		t.Fatalf("forged key received source %v", host.TagSources["forged"])
	}
	if host.TagSources["env"] != models.TagSourceAgent || host.TagSources["role"] != models.TagSourceAgent {
		t.Fatalf("legitimate sources = %v, want env/role agent", host.TagSources)
	}
	if got := host.ServerOriginTags(); len(got) != 0 {
		t.Fatalf("tampered ServerOriginTags = %v, want empty", got)
	}

	seedTagProvenanceHost(t, s, ws, "h_extra_row", "", now)
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET tags_json = ? WHERE workspace_id = ? AND id = ?`,
		`{"env":"prod","role":"api","owner":"platform"}`, ws, "h_extra_row"); err != nil {
		t.Fatalf("reset h_extra_row tags_json: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES(?, ?, ?, ?, ?, ?)`,
		"h_extra_row", ws, "ghost", "yes", models.TagSourceServer, formatTime(now)); err != nil {
		t.Fatalf("insert extra host_tags row: %v", err)
	}
	extraHost, err := s.GetHost(ctx, ws, "h_extra_row")
	if err != nil {
		t.Fatalf("GetHost extra row: %v", err)
	}
	if _, ok := extraHost.TagSources["ghost"]; ok {
		t.Fatalf("extra host_tags row leaked source %q", extraHost.TagSources["ghost"])
	}
	if extraHost.TagSources["env"] != models.TagSourceAgent || extraHost.TagSources["owner"] != models.TagSourceServer {
		t.Fatalf("extra row host sources = %v", extraHost.TagSources)
	}
}

type tagSourceCountingQuerier struct {
	querier
	queries int
}

func (c *tagSourceCountingQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	c.queries++
	return c.querier.QueryContext(ctx, query, args...)
}

func TestHostTagSourcesUntaggedGuardAndBatching(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 10, 5, 10, 0, 0)

	counter := &tagSourceCountingQuerier{querier: s.reader()}
	untagged := []models.Host{
		{ID: "h_untagged_nil", WorkspaceID: ws},
		{ID: "h_untagged_empty", WorkspaceID: ws, Tags: map[string]string{}},
	}
	if err := attachHostTagSources(ctx, counter, ws, untagged); err != nil {
		t.Fatalf("attachHostTagSources untagged: %v", err)
	}
	if counter.queries != 0 {
		t.Fatalf("untagged attach executed %d queries, want 0", counter.queries)
	}
	if untagged[0].TagSources != nil || untagged[1].TagSources != nil {
		t.Fatalf("untagged TagSources = %v, %v; want nil", untagged[0].TagSources, untagged[1].TagSources)
	}

	const hostCount = 501
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin chunk seed: %v", err)
	}
	for i := 0; i < hostCount; i++ {
		hostID := fmt.Sprintf("h_chunk_%03d", i)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO hosts(id, workspace_id, hostname, tags_json, created_at) VALUES(?, ?, ?, ?, ?)`,
			hostID, ws, hostID, `{"env":"prod"}`, formatTime(now)); err != nil {
			tx.Rollback()
			t.Fatalf("insert chunk host %d: %v", i, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES(?, ?, ?, ?, ?, ?)`,
			hostID, ws, "env", "prod", models.TagSourceServer, formatTime(now)); err != nil {
			tx.Rollback()
			t.Fatalf("insert chunk tag %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit chunk seed: %v", err)
	}

	hosts := make([]models.Host, hostCount)
	for i := range hosts {
		hosts[i] = models.Host{
			ID: fmt.Sprintf("h_chunk_%03d", i), WorkspaceID: ws,
			Tags: map[string]string{"env": "prod"},
		}
	}
	counter = &tagSourceCountingQuerier{querier: s.reader()}
	if err := attachHostTagSources(ctx, counter, ws, hosts); err != nil {
		t.Fatalf("attachHostTagSources batched: %v", err)
	}
	if counter.queries != 2 {
		t.Fatalf("batched attach executed %d queries, want 2", counter.queries)
	}
	for i := range hosts {
		if hosts[i].TagSources["env"] != models.TagSourceServer {
			t.Fatalf("host %d sources = %v, want env=server", i, hosts[i].TagSources)
		}
	}

	listHosts, err := s.ListHosts(ctx, ws)
	if err != nil {
		t.Fatalf("ListHosts chunked: %v", err)
	}
	if len(listHosts) != hostCount {
		t.Fatalf("ListHosts chunked count = %d, want %d", len(listHosts), hostCount)
	}
	if listHosts[hostCount-1].TagSources["env"] != models.TagSourceServer {
		t.Fatalf("ListHosts last host sources = %v, want env=server", listHosts[hostCount-1].TagSources)
	}
}

func TestHostTagProvenanceSchemaVersion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatalf("query schema version: %v", err)
	}
	if version != expectedSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, expectedSchemaVersion)
	}
}

func TestR103SurfaceSummaryPreservesAuthority(t *testing.T) {
	now := time.Now().UTC()
	snap := models.Snapshot{CreatedAt: now, CollectedAt: now, Facts: models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Ports:                 []models.ListeningSocket{{PID: 100, Port: 443, Process: "nginx", Public: true}},
		StaleLibraries:        []models.StaleLibraryProcess{{PID: 100, Comm: "nginx", Service: "nginx.service", DeletedLibs: []string{"libssl.so.3"}}},
		Processes:             []models.ProcessInfo{{PID: 100, InContainerNS: true, NamespaceObserved: true, Args: "private-args"}},
		CollectorReports: map[string]models.CollectorReport{"stale_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now,
			Observation: &models.Observation{State: models.ObservationStatePresent, ObservedAt: &now, Detail: models.FormatCarriedInventoryDetail("old", now)}}},
	}}
	raw := snapshotSummary(snap).SurfaceJSON
	var got struct {
		models.SnapshotFacts
		CreatedAt time.Time `json:"created_at"`
	}
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	if !got.CreatedAt.Equal(now) || got.EvidenceSchemaVersion != snap.Facts.EvidenceSchemaVersion || len(got.Processes) != 1 || !got.Processes[0].InContainerNS || got.Processes[0].PID != 100 ||
		len(got.StaleLibraries) != 1 || got.StaleLibraries[0].Service != "nginx.service" || !got.CollectorReports["stale_libraries"].Observation.IsCarriedInventory() || strings.Contains(raw, "private-args") {
		t.Fatalf("bad surface projection: %s", raw)
	}
}
