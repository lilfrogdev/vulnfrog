package service_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

const (
	policyHostNoSnapshot = iota
	policyHostNoCompliance
	policyHostCompliance
)

type policyCountingStore struct {
	store.Store
	mu                 sync.Mutex
	listSuppressions   int
	listHostsPage      int
	listHosts          int
	getLatestSnapshots int
	getLatestSnapshot  int
	listFindings       int
	commits            int
	snapshotBatches    []int
	hostPageLimits     []int
}

func (c *policyCountingStore) ListSuppressions(ctx context.Context, workspaceID string) ([]models.Suppression, error) {
	c.mu.Lock()
	c.listSuppressions++
	c.mu.Unlock()
	return c.Store.ListSuppressions(ctx, workspaceID)
}

func (c *policyCountingStore) ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error) {
	c.mu.Lock()
	c.listHosts++
	c.mu.Unlock()
	return c.Store.ListHosts(ctx, workspaceID)
}

func (c *policyCountingStore) ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error) {
	c.mu.Lock()
	c.listHostsPage++
	c.hostPageLimits = append(c.hostPageLimits, limit)
	c.mu.Unlock()
	return c.Store.ListHostsPage(ctx, workspaceID, afterHostID, limit)
}

func (c *policyCountingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.mu.Lock()
	c.getLatestSnapshots++
	c.snapshotBatches = append(c.snapshotBatches, len(hostIDs))
	c.mu.Unlock()
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func (c *policyCountingStore) GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error) {
	c.mu.Lock()
	c.getLatestSnapshot++
	c.mu.Unlock()
	return c.Store.GetLatestSnapshot(ctx, workspaceID, hostID)
}

func (c *policyCountingStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	c.mu.Lock()
	c.listFindings++
	c.mu.Unlock()
	return c.Store.ListFindings(ctx, workspaceID, filter)
}

func (c *policyCountingStore) CommitHostComplianceIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, now time.Time) ([]models.Finding, *models.Host, error) {
	c.mu.Lock()
	c.commits++
	c.mu.Unlock()
	return c.Store.CommitHostComplianceIfRevision(ctx, workspaceID, hostID, expectedRevision, findings, now)
}

func policyTestFacts(hostname string, compliance bool) models.SnapshotFacts {
	facts := models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostname}}
	if compliance {
		facts.Compliance = &models.CompliancePosture{
			FIPSEnabled: false, AuditdActive: false, TimeSyncActive: false, AutoUpdatesEnabled: false,
		}
	}
	return facts
}

func policyTestFinding(id, fingerprint string, category models.FindingCategory) models.Finding {
	return models.Finding{
		ID: id, Fingerprint: fingerprint, RuleID: string(category) + "." + id,
		Category: category, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: id, Description: id,
	}
}

func seedPolicyHost(t *testing.T, ctx context.Context, st store.Store, id string, mode int, findings []models.Finding, at time.Time) {
	t.Helper()
	ws := models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{ID: id, WorkspaceID: ws, Hostname: id, Status: models.HostStatusOnline, CreatedAt: at}); err != nil {
		t.Fatalf("upsert host %s: %v", id, err)
	}
	if mode != policyHostNoSnapshot {
		err := st.CreateSnapshot(ctx, models.Snapshot{
			ID: id + "_snap", WorkspaceID: ws, HostID: id, CollectedAt: at, CreatedAt: at,
			Facts: policyTestFacts(id, mode == policyHostCompliance),
		})
		if err != nil {
			t.Fatalf("create snapshot %s: %v", id, err)
		}
	}
	if len(findings) > 0 {
		for i := range findings {
			findings[i].WorkspaceID = ws
			findings[i].HostID = id
			findings[i].Hostname = id
			if findings[i].SnapshotID == "" {
				findings[i].SnapshotID = id + "_snap"
			}
		}
		if _, err := st.ReplaceHostFindings(ctx, ws, id, findings, at); err != nil {
			t.Fatalf("seed findings %s: %v", id, err)
		}
	}
}

func TestReconcileCompliancePolicyBatchesPaginationAndDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("one snapshot batch and no finding scan per page", func(t *testing.T) {
		st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
		counted := &policyCountingStore{Store: st}
		for i := 0; i < 5; i++ {
			seedPolicyHost(t, ctx, st, fmt.Sprintf("hst_page_%d", i), policyHostCompliance, nil, now)
		}
		svc := service.NewPolicyService(counted, service.PolicyReconcileOptions{
			PageSize: 2,
			Now:      func() time.Time { return now },
		})
		res, err := svc.ReconcileCompliancePolicy(ctx, ws, models.DefaultPolicy(ws))
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if res.HostsScanned != 5 || res.HostsReconciled != 5 || res.HostsSkipped != 0 || res.StaleConflicts != 0 || len(res.Errors) != 0 {
			t.Fatalf("result = %+v", res)
		}
		if counted.listSuppressions != 1 || counted.listHostsPage != 4 || counted.getLatestSnapshots != 3 || counted.listFindings != 0 {
			t.Fatalf("calls suppressions=%d hostsPage=%d snapshots=%d findings=%d", counted.listSuppressions, counted.listHostsPage, counted.getLatestSnapshots, counted.listFindings)
		}
		if counted.getLatestSnapshot != 0 || counted.listHosts != 0 || counted.commits != 5 {
			t.Fatalf("single calls snapshots=%d hosts=%d commits=%d", counted.getLatestSnapshot, counted.listHosts, counted.commits)
		}
		if !slices.Equal(counted.snapshotBatches, []int{2, 2, 1}) {
			t.Fatalf("batches snapshots=%v", counted.snapshotBatches)
		}
		for i := 0; i < 5; i++ {
			rows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: fmt.Sprintf("hst_page_%d", i), Category: models.CategoryCompliance})
			if err != nil || len(rows) == 0 {
				t.Fatalf("host %d compliance findings=%d err=%v", i, len(rows), err)
			}
		}
	})

	t.Run("default page size is fifty and capped at max", func(t *testing.T) {
		st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
		counted := &policyCountingStore{Store: st}
		for i := 0; i < 51; i++ {
			seedPolicyHost(t, ctx, st, fmt.Sprintf("hst_default_%03d", i), policyHostNoSnapshot, nil, now)
		}
		res, err := service.ReconcileCompliancePolicy(ctx, counted, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
			Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if res.HostsScanned != 51 || res.HostsSkipped != 51 || res.HostsReconciled != 0 {
			t.Fatalf("result = %+v", res)
		}
		if counted.listHostsPage != 3 || counted.listFindings != 0 || !slices.Equal(counted.snapshotBatches, []int{50, 1}) {
			t.Fatalf("page calls=%d findings=%d snapshotBatches=%v", counted.listHostsPage, counted.listFindings, counted.snapshotBatches)
		}

		capped := &policyCountingStore{Store: st}
		if _, err := service.ReconcileCompliancePolicy(ctx, capped, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
			PageSize: 5000,
			Now:      func() time.Time { return now },
		}); err != nil {
			t.Fatalf("reconcile capped page size: %v", err)
		}
		if len(capped.hostPageLimits) == 0 || capped.hostPageLimits[0] != service.MaxPolicyReconcilePageSize {
			t.Fatalf("capped page limits = %v, want first %d", capped.hostPageLimits, service.MaxPolicyReconcilePageSize)
		}
		for _, limit := range capped.hostPageLimits {
			if limit > service.MaxPolicyReconcilePageSize {
				t.Fatalf("ListHostsPage limit = %d, want <= %d", limit, service.MaxPolicyReconcilePageSize)
			}
		}
	})
}

func TestReconcileCompliancePolicyPreservesFindingsAndResolvesStaleCompliance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	seedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	now := seedAt.Add(2 * time.Hour)
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	hostID := "hst_preserve"
	seedPolicyHost(t, ctx, st, hostID, policyHostCompliance, nil, seedAt)
	if err := st.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_ssh", WorkspaceID: ws, HostID: hostID, Fingerprint: "fp-suppressed",
		Reason: "accepted", CreatedBy: "tester", CreatedAt: seedAt,
	}); err != nil {
		t.Fatalf("upsert suppression: %v", err)
	}
	findings := []models.Finding{
		policyTestFinding("fnd_open", "fp-open", models.CategoryExposure),
		policyTestFinding("fnd_suppressed", "fp-suppressed", models.CategorySSH),
		policyTestFinding("fnd_resolved", "fp-resolved", models.CategoryFIM),
		policyTestFinding("fnd_stale_compliance", "fp-stale-compliance", models.CategoryCompliance),
		policyTestFinding("fnd_logs", "fp-logs", models.CategoryLogs),
		policyTestFinding("fnd_runtime", "fp-runtime", models.CategoryRuntime),
	}
	for i := range findings {
		findings[i].WorkspaceID = ws
		findings[i].HostID = hostID
		findings[i].Hostname = hostID
		findings[i].SnapshotID = hostID + "_snap"
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, hostID, findings, seedAt); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	if _, _, err := st.ResolveFinding(ctx, ws, "fnd_resolved", seedAt.Add(time.Minute)); err != nil {
		t.Fatalf("resolve finding: %v", err)
	}
	res, err := service.ReconcileCompliancePolicy(ctx, st, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.HostsScanned != 1 || res.HostsReconciled != 1 || res.StaleConflicts != 0 || len(res.Errors) != 0 {
		t.Fatalf("result = %+v", res)
	}
	rows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	byFP := map[string]models.Finding{}
	for _, f := range rows {
		byFP[f.Fingerprint] = f
	}
	mustStatus := func(fp string, want models.FindingStatus) models.Finding {
		t.Helper()
		f, ok := byFP[fp]
		if !ok {
			t.Fatalf("missing finding %s", fp)
		}
		if f.Status != want {
			t.Fatalf("finding %s status = %s, want %s", fp, f.Status, want)
		}
		return f
	}
	mustStatus("fp-open", models.FindingStatusOpen)
	mustStatus("fp-suppressed", models.FindingStatusSuppressed)
	mustStatus("fp-resolved", models.FindingStatusResolved)
	mustStatus("fp-stale-compliance", models.FindingStatusResolved)
	logs := mustStatus("fp-logs", models.FindingStatusOpen)
	runtime := mustStatus("fp-runtime", models.FindingStatusOpen)
	if !logs.LastSeenAt.Equal(seedAt) || !runtime.LastSeenAt.Equal(seedAt) {
		t.Fatalf("logs/runtime mutated last seen logs=%s runtime=%s", logs.LastSeenAt, runtime.LastSeenAt)
	}
	newCompliance := false
	for _, f := range rows {
		if f.Category == models.CategoryCompliance && f.Status == models.FindingStatusOpen && f.Fingerprint != "fp-stale-compliance" {
			newCompliance = true
			break
		}
	}
	if !newCompliance {
		t.Fatal("expected freshly evaluated compliance finding")
	}
}

func TestReconcileCompliancePolicyDoesNotTouchInterleavedNonComplianceFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	seedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	now := seedAt.Add(3 * time.Minute)
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	hostID := "hst_interleave"
	seedPolicyHost(t, ctx, st, hostID, policyHostCompliance, nil, seedAt)
	findings := []models.Finding{
		policyTestFinding("fnd_fim", "fp-fim", models.CategoryFIM),
		policyTestFinding("fnd_exposure", "fp-exposure", models.CategoryExposure),
	}
	for i := range findings {
		findings[i].WorkspaceID = ws
		findings[i].HostID = hostID
		findings[i].Hostname = hostID
		findings[i].SnapshotID = hostID + "_snap"
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, hostID, findings, seedAt); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	resolveAt := seedAt.Add(time.Minute)
	cveAt := seedAt.Add(2 * time.Minute)
	interleaved := false
	evaluate := func(workspaceID string, host models.Host, snap models.Snapshot, policy models.Policy, suppressions []models.Suppression) []models.Finding {
		if !interleaved {
			interleaved = true
			if _, _, err := st.ResolveFinding(ctx, workspaceID, "fnd_fim", resolveAt); err != nil {
				t.Errorf("resolve interleaved finding: %v", err)
			}
			cve := policyTestFinding("fnd_cve_new", "fp-cve-new", models.CategoryCVE)
			cve.SnapshotID = snap.ID
			if _, err := st.UpsertFindings(ctx, workspaceID, host.ID, []models.Finding{cve}, cveAt); err != nil {
				t.Errorf("insert interleaved CVE: %v", err)
			}
		}
		return analyzer.EvaluateComplianceFindings(workspaceID, host, snap, policy, suppressions)
	}
	res, err := service.ReconcileCompliancePolicy(ctx, st, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
		Now:      func() time.Time { return now },
		Evaluate: evaluate,
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.HostsScanned != 1 || res.HostsReconciled != 1 || res.StaleConflicts != 0 || len(res.Errors) != 0 {
		t.Fatalf("result = %+v", res)
	}
	rows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	byFP := map[string]models.Finding{}
	for _, f := range rows {
		byFP[f.Fingerprint] = f
	}
	fim, ok := byFP["fp-fim"]
	if !ok || fim.Status != models.FindingStatusResolved || fim.ResolvedAt == nil || !fim.ResolvedAt.Equal(resolveAt) {
		t.Fatalf("interleaved resolved finding = %+v", fim)
	}
	cve, ok := byFP["fp-cve-new"]
	if !ok || cve.Status != models.FindingStatusOpen || !cve.LastSeenAt.Equal(cveAt) {
		t.Fatalf("interleaved CVE finding = %+v", cve)
	}
	exposure, ok := byFP["fp-exposure"]
	if !ok || exposure.Status != models.FindingStatusOpen || !exposure.LastSeenAt.Equal(seedAt) {
		t.Fatalf("unrelated finding = %+v, want open with last_seen %s", exposure, seedAt)
	}
}

func TestReconcileCompliancePolicySkipsHostsWithoutSnapshotsOrCompliance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	seedPolicyHost(t, ctx, st, "hst_skip_a", policyHostNoSnapshot, nil, now)
	seedPolicyHost(t, ctx, st, "hst_skip_b", policyHostNoCompliance, nil, now)
	seedPolicyHost(t, ctx, st, "hst_skip_c", policyHostCompliance, nil, now)
	counted := &policyCountingStore{Store: st}
	res, err := service.ReconcileCompliancePolicy(ctx, counted, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.HostsScanned != 3 || res.HostsSkipped != 2 || res.HostsReconciled != 1 || res.StaleConflicts != 0 || len(res.Errors) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if counted.commits != 1 {
		t.Fatalf("commits = %d, want 1", counted.commits)
	}
	for _, id := range []string{"hst_skip_a", "hst_skip_b"} {
		rows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: id})
		if err != nil || len(rows) != 0 {
			t.Fatalf("skipped host %s findings=%d err=%v", id, len(rows), err)
		}
	}
	rows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: "hst_skip_c", Category: models.CategoryCompliance})
	if err != nil || len(rows) == 0 {
		t.Fatalf("reconciled host compliance findings=%d err=%v", len(rows), err)
	}
}

func TestReconcileCompliancePolicyCountsStaleRevisionConflicts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	const staleHost = "hst_stale"
	const okHost = "hst_ok"
	seedPolicyHost(t, ctx, st, staleHost, policyHostCompliance, nil, now)
	seedPolicyHost(t, ctx, st, okHost, policyHostCompliance, nil, now)
	bumped := false
	evaluate := func(workspaceID string, host models.Host, snap models.Snapshot, policy models.Policy, suppressions []models.Suppression) []models.Finding {
		if host.ID == staleHost && !bumped {
			bumped = true
			next := snap
			next.ID = staleHost + "_snap2"
			next.CollectedAt = now.Add(time.Minute)
			next.CreatedAt = now.Add(time.Minute)
			if _, _, err := st.AcceptSnapshotAtomic(ctx, workspaceID, models.Host{ID: host.ID, Hostname: host.Hostname}, next, nil, nil, false, "", 0); err != nil {
				t.Errorf("bump host revision: %v", err)
			}
		}
		return analyzer.EvaluateComplianceFindings(workspaceID, host, snap, policy, suppressions)
	}
	res, err := service.ReconcileCompliancePolicy(ctx, st, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
		Now:      func() time.Time { return now },
		Evaluate: evaluate,
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.HostsScanned != 2 || res.StaleConflicts != 1 || res.HostsReconciled != 1 || res.HostsSkipped != 0 || len(res.Errors) != 0 {
		t.Fatalf("result = %+v", res)
	}
	staleRows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: staleHost})
	if err != nil {
		t.Fatalf("list stale host findings: %v", err)
	}
	if len(staleRows) != 0 {
		t.Fatalf("stale host findings = %d, want 0", len(staleRows))
	}
	okRows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: okHost, Category: models.CategoryCompliance})
	if err != nil || len(okRows) == 0 {
		t.Fatalf("ok host compliance findings=%d err=%v", len(okRows), err)
	}
}

func TestReconcileCompliancePolicyHostErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	seedThree := func(t *testing.T) *sqlite.SQLiteStore {
		t.Helper()
		st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
		for i := 1; i <= 3; i++ {
			seedPolicyHost(t, ctx, st, fmt.Sprintf("hst_err_%d", i), policyHostCompliance, nil, now)
		}
		return st
	}
	t.Run("fail fast stops on first error", func(t *testing.T) {
		st := seedThree(t)
		boom := errors.New("commit boom")
		var attempted []string
		res, err := service.ReconcileCompliancePolicy(ctx, st, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
			Now: func() time.Time { return now },
			Commit: func(_ context.Context, _ string, host models.Host, _ models.Snapshot, _ []models.Finding, _ time.Time) error {
				attempted = append(attempted, host.ID)
				return fmt.Errorf("host %s: %w", host.ID, boom)
			},
		})
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v, want boom", err)
		}
		if !slices.Equal(attempted, []string{"hst_err_1"}) {
			t.Fatalf("attempted = %v", attempted)
		}
		if res.HostsScanned != 1 || res.HostsReconciled != 0 || len(res.Errors) != 1 || res.Errors[0].HostID != "hst_err_1" || !errors.Is(res.Errors[0].Err, boom) {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("continue on error joins partial failures", func(t *testing.T) {
		st := seedThree(t)
		err1 := errors.New("err one")
		err3 := errors.New("err three")
		var attempted []string
		res, err := service.ReconcileCompliancePolicy(ctx, st, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
			Now:             func() time.Time { return now },
			ContinueOnError: true,
			Commit: func(_ context.Context, _ string, host models.Host, _ models.Snapshot, _ []models.Finding, _ time.Time) error {
				attempted = append(attempted, host.ID)
				switch host.ID {
				case "hst_err_1":
					return err1
				case "hst_err_3":
					return err3
				}
				return nil
			},
		})
		if !errors.Is(err, err1) || !errors.Is(err, err3) {
			t.Fatalf("err = %v, want both failures", err)
		}
		if !slices.Equal(attempted, []string{"hst_err_1", "hst_err_2", "hst_err_3"}) {
			t.Fatalf("attempted = %v", attempted)
		}
		if res.HostsScanned != 3 || res.HostsReconciled != 1 || len(res.Errors) != 2 {
			t.Fatalf("result = %+v", res)
		}
		if res.Errors[0].HostID != "hst_err_1" || res.Errors[1].HostID != "hst_err_3" {
			t.Fatalf("errors = %+v", res.Errors)
		}
	})
	t.Run("context cancellation stops at next page", func(t *testing.T) {
		st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
		seedPolicyHost(t, ctx, st, "hst_err_1", policyHostCompliance, nil, now)
		seedPolicyHost(t, ctx, st, "hst_err_2", policyHostCompliance, nil, now)
		counted := &policyCountingStore{Store: st}
		runCtx, cancel := context.WithCancel(ctx)
		var commits int
		res, err := service.ReconcileCompliancePolicy(runCtx, counted, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
			PageSize: 1,
			Now:      func() time.Time { return now },
			Commit: func(_ context.Context, _ string, _ models.Host, _ models.Snapshot, _ []models.Finding, _ time.Time) error {
				commits++
				cancel()
				return nil
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if commits != 1 || res.HostsScanned != 1 || res.HostsReconciled != 1 || counted.listHostsPage != 1 {
			t.Fatalf("commits=%d result=%+v hostPages=%d", commits, res, counted.listHostsPage)
		}
	})
	t.Run("context cancellation stops before host commit", func(t *testing.T) {
		st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
		seedPolicyHost(t, ctx, st, "hst_err_1", policyHostCompliance, nil, now)
		seedPolicyHost(t, ctx, st, "hst_err_2", policyHostCompliance, nil, now)
		counted := &policyCountingStore{Store: st}
		runCtx, cancel := context.WithCancel(ctx)
		res, err := service.ReconcileCompliancePolicy(runCtx, counted, ws, models.DefaultPolicy(ws), service.PolicyReconcileOptions{
			Now: func() time.Time { return now },
			Evaluate: func(workspaceID string, host models.Host, snap models.Snapshot, policy models.Policy, suppressions []models.Suppression) []models.Finding {
				cancel()
				return analyzer.EvaluateComplianceFindings(workspaceID, host, snap, policy, suppressions)
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if counted.commits != 0 || res.HostsScanned != 1 || res.HostsReconciled != 0 {
			t.Fatalf("commits=%d result=%+v", counted.commits, res)
		}
	})
}

func TestReconcileCompliancePolicyValidatesInputs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	policy := models.DefaultPolicy(ws)
	if _, err := service.ReconcileCompliancePolicy(ctx, nil, ws, policy, service.PolicyReconcileOptions{}); err == nil {
		t.Fatal("expected error for nil store")
	}
	if _, err := service.ReconcileCompliancePolicy(ctx, st, "", policy, service.PolicyReconcileOptions{}); err == nil {
		t.Fatal("expected error for empty workspace id")
	}
	if _, err := service.NewPolicyService(nil, service.PolicyReconcileOptions{}).ReconcileCompliancePolicy(ctx, ws, policy); err == nil {
		t.Fatal("expected error for nil service store")
	}
	var nilService *service.PolicyService
	if _, err := nilService.ReconcileCompliancePolicy(ctx, ws, policy); err == nil {
		t.Fatal("expected error for nil service")
	}
}

func TestReconcileCompliancePolicyConcurrent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	for i := 0; i < 6; i++ {
		seedPolicyHost(t, ctx, st, fmt.Sprintf("hst_conc_%d", i), policyHostCompliance, nil, now)
	}
	svc := service.NewPolicyService(st, service.PolicyReconcileOptions{
		PageSize: 2,
		Now:      func() time.Time { return now },
	})
	const workers = 4
	results := make([]service.PolicyReconcileResult, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = svc.ReconcileCompliancePolicy(ctx, ws, models.DefaultPolicy(ws))
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		res := results[i]
		if res.HostsScanned != 6 || res.HostsReconciled != 6 || res.HostsSkipped != 0 || res.StaleConflicts != 0 || len(res.Errors) != 0 {
			t.Fatalf("worker %d result = %+v", i, res)
		}
	}
	rows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: "hst_conc_0", Category: models.CategoryCompliance})
	if err != nil || len(rows) == 0 {
		t.Fatalf("compliance findings=%d err=%v", len(rows), err)
	}
}
