package sqlite

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func wave1PlanContains(t *testing.T, label, plan string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(plan, want) {
			t.Fatalf("%s plan missing %q: %s", label, want, plan)
		}
	}
}

func wave1PlanExcludes(t *testing.T, label, plan string, unwanted ...string) {
	t.Helper()
	for _, bad := range unwanted {
		if strings.Contains(plan, bad) {
			t.Fatalf("%s plan unexpectedly contains %q: %s", label, bad, plan)
		}
	}
}

func wave1SeedInventoryPlans(t *testing.T, s *SQLiteStore, ws string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	for h := 0; h < 110; h++ {
		hostID := fmt.Sprintf("host_%03d", h)
		hostname := fmt.Sprintf("host-%03d", h)
		mustHost(t, s, ws, hostID, hostname)
		facts := models.SnapshotFacts{}
		for p := 0; p < 16; p++ {
			facts.Packages = append(facts.Packages, models.PackageInfo{
				Name: fmt.Sprintf("pkg-%02d", p), Version: fmt.Sprintf("1.%d", p), Ecosystem: "Ubuntu", Manager: "dpkg",
			})
		}
		for p := 0; p < 4; p++ {
			facts.ContainerPackages = append(facts.ContainerPackages, models.ContainerPackageInfo{
				ContainerID:   fmt.Sprintf("c%d", p%2),
				ContainerName: fmt.Sprintf("ctr-%d", p%2),
				Name:          fmt.Sprintf("cpkg-%02d", p),
				Version:       "2.0",
				Ecosystem:     "Alpine",
				Manager:       "apk",
			})
		}
		facts.Docker = models.DockerPosture{Available: true, Containers: []models.DockerContainer{
			{ID: "c1", Name: "api", Image: "app:1", State: "running"},
			{ID: "c2", Name: "worker", Image: "worker:1", State: "running"},
		}}
		facts.Services = []models.ServiceInfo{
			{Unit: "sshd.service", Process: "sshd", ActiveState: "active"},
			{Unit: "cron.service", Process: "cron", ActiveState: "active"},
		}
		if err := s.ReplaceHostInventory(ctx, ws, hostID, hostname, facts, now); err != nil {
			t.Fatalf("seed inventory host %s: %v", hostID, err)
		}
	}
}

func wave1SeedOutboxPlans(t *testing.T, s *SQLiteStore, ws string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	kinds := []string{models.DeliveryKindWebhook, models.DeliveryKindAudit, models.DeliveryKindCaseWebhook}
	seed := func(id, kind, status string, next, created time.Time, leaseUntil *time.Time) {
		item := models.DeliveryOutboxItem{
			ID:            id,
			WorkspaceID:   ws,
			Kind:          kind,
			DedupeKey:     id,
			PayloadJSON:   `{"seed":true}`,
			Status:        status,
			Attempts:      1,
			MaxAttempts:   5,
			NextAttemptAt: next,
			LeaseUntil:    leaseUntil,
			CreatedAt:     created,
			UpdatedAt:     created,
		}
		if status == models.DeliveryStatusDelivered {
			delivered := created
			item.DeliveredAt = &delivered
		}
		inserted, err := s.EnqueueDelivery(ctx, item)
		if err != nil || !inserted {
			t.Fatalf("seed outbox %s: inserted=%v err=%v", id, inserted, err)
		}
	}
	for i := 0; i < 220; i++ {
		seed(fmt.Sprintf("pending_%03d", i), kinds[i%len(kinds)], models.DeliveryStatusPending,
			now.Add(-time.Duration(i+1)*time.Minute), now.Add(-time.Duration(220-i)*time.Second), nil)
	}
	for i := 0; i < 20; i++ {
		seed(fmt.Sprintf("pending_future_%02d", i), models.DeliveryKindWebhook, models.DeliveryStatusPending,
			now.Add(time.Hour), now, nil)
	}
	for i := 0; i < 30; i++ {
		active := now.Add(time.Hour)
		seed(fmt.Sprintf("leased_active_%02d", i), models.DeliveryKindWebhook, models.DeliveryStatusLeased,
			now.Add(-time.Hour), now.Add(-time.Hour), &active)
	}
	for i := 0; i < 10; i++ {
		expired := now.Add(-time.Duration(i+1) * time.Minute)
		seed(fmt.Sprintf("leased_expired_%02d", i), models.DeliveryKindAudit, models.DeliveryStatusLeased,
			now.Add(-2*time.Hour), now.Add(-2*time.Hour), &expired)
	}
	for i := 0; i < 5; i++ {
		seed(fmt.Sprintf("leased_null_%02d", i), models.DeliveryKindCaseWebhook, models.DeliveryStatusLeased,
			now.Add(-3*time.Hour), now.Add(-3*time.Hour), nil)
	}
	for i := 0; i < 50; i++ {
		seed(fmt.Sprintf("delivered_%02d", i), models.DeliveryKindWebhook, models.DeliveryStatusDelivered,
			now.Add(-4*time.Hour), now.Add(-4*time.Hour), nil)
	}
	for i := 0; i < 10; i++ {
		seed(fmt.Sprintf("dead_%02d", i), models.DeliveryKindWebhook, models.DeliveryStatusDeadLetter,
			now.Add(-4*time.Hour), now.Add(-4*time.Hour), nil)
	}
}

func TestInventoryWave1QueryPlans(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 10, 1, 12, 0, 0)
	wave1SeedInventoryPlans(t, s, ws, now)
	for _, analyze := range []bool{false, true} {
		if analyze {
			if _, err := s.db.ExecContext(ctx, `ANALYZE`); err != nil {
				t.Fatalf("analyze: %v", err)
			}
		}
		label := "before analyze"
		if analyze {
			label = "after analyze"
		}

		hostFilter := store.InventoryFilter{HostID: "host_000"}
		q, args := searchInventoryPackagesQuery(ws, hostFilter)
		plan := explainPlanDetails(t, s, q, args...)
		wave1PlanContains(t, label+" single-host packages", plan, "idx_inv_packages_ws_host")
		wave1PlanExcludes(t, label+" single-host packages", plan, "idx_inv_packages_ws_sort")

		q, args = searchInventoryPackagesQuery(ws, store.InventoryFilter{})
		plan = explainPlanDetails(t, s, q, args...)
		wave1PlanContains(t, label+" workspace packages", plan, "idx_inv_packages_ws_sort")
		wave1PlanExcludes(t, label+" workspace packages", plan, "USE TEMP B-TREE FOR ORDER BY", "idx_inv_packages_ws_host")

		q, args = searchInventoryContainersQuery(ws, hostFilter)
		plan = explainPlanDetails(t, s, q, args...)
		wave1PlanContains(t, label+" single-host containers", plan, "idx_inv_containers_ws_host")

		q, args = searchInventoryServicesQuery(ws, hostFilter)
		plan = explainPlanDetails(t, s, q, args...)
		wave1PlanContains(t, label+" single-host services", plan, "idx_inv_services_ws_host")

		q, args = searchInventoryContainersQuery(ws, store.InventoryFilter{})
		plan = explainPlanDetails(t, s, q, args...)
		wave1PlanContains(t, label+" workspace containers", plan, "idx_inv_containers_ws_sort")
		wave1PlanExcludes(t, label+" workspace containers", plan, "USE TEMP B-TREE FOR ORDER BY")

		q, args = searchInventoryServicesQuery(ws, store.InventoryFilter{})
		plan = explainPlanDetails(t, s, q, args...)
		wave1PlanContains(t, label+" workspace services", plan, "idx_inv_services_ws_sort")
		wave1PlanExcludes(t, label+" workspace services", plan, "USE TEMP B-TREE FOR ORDER BY")
	}
}

func TestOutboxWave1ClaimQueryPlans(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 10, 1, 12, 0, 0)
	wave1SeedOutboxPlans(t, s, ws, now)
	for _, analyze := range []bool{false, true} {
		if analyze {
			if _, err := s.db.ExecContext(ctx, `ANALYZE`); err != nil {
				t.Fatalf("analyze: %v", err)
			}
		}
		label := "before analyze"
		if analyze {
			label = "after analyze"
		}
		cases := []struct {
			name  string
			kinds []string
		}{
			{name: "unfiltered"},
			{name: "kind-filtered", kinds: []string{models.DeliveryKindWebhook, models.DeliveryKindAudit}},
		}
		for _, tc := range cases {
			q, args := claimPendingDeliveriesQuery(tc.kinds, now, 10)
			plan := explainPlanDetails(t, s, q, args...)
			label2 := label + " " + tc.name
			wave1PlanContains(t, label2, plan,
				"idx_delivery_outbox_pending_ready",
				"idx_delivery_outbox_leased_null",
				"idx_delivery_outbox_leased_expired")
			wave1PlanExcludes(t, label2, plan,
				"idx_delivery_outbox_status_updated",
				"idx_delivery_outbox_ready")
			pendingAt := strings.Index(plan, "idx_delivery_outbox_pending_ready")
			nullAt := strings.Index(plan, "idx_delivery_outbox_leased_null")
			expiredAt := strings.Index(plan, "idx_delivery_outbox_leased_expired")
			if pendingAt < 0 || pendingAt >= nullAt || nullAt >= expiredAt {
				t.Fatalf("%s branch order unexpected: %s", label2, plan)
			}
			if strings.Contains(plan[pendingAt:nullAt], "USE TEMP B-TREE") {
				t.Fatalf("%s pending branch uses temp b-tree: %s", label2, plan)
			}
			if strings.Contains(plan[nullAt:expiredAt], "USE TEMP B-TREE") {
				t.Fatalf("%s leased-null branch uses temp b-tree: %s", label2, plan)
			}
		}
	}
}

type wave1PackageRow struct {
	rowid     int64
	version   string
	updatedAt string
}

func wave1PackageRowState(t *testing.T, s *SQLiteStore, ws, hostID string) map[string]wave1PackageRow {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(), `SELECT rowid, name, version, updated_at FROM inventory_packages WHERE workspace_id = ? AND host_id = ?`, ws, hostID)
	if err != nil {
		t.Fatalf("query package rows: %v", err)
	}
	defer rows.Close()
	out := map[string]wave1PackageRow{}
	for rows.Next() {
		var name string
		var row wave1PackageRow
		if err := rows.Scan(&row.rowid, &name, &row.version, &row.updatedAt); err != nil {
			t.Fatalf("scan package row: %v", err)
		}
		out[name] = row
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate package rows: %v", err)
	}
	return out
}

func wave1HostPkgUpdatedAt(t *testing.T, s *SQLiteStore, ws, hostID string) string {
	t.Helper()
	var updated string
	if err := s.db.QueryRowContext(context.Background(), `SELECT inventory_packages_updated_at FROM hosts WHERE workspace_id = ? AND id = ?`, ws, hostID).Scan(&updated); err != nil {
		t.Fatalf("query host package updated_at: %v", err)
	}
	return updated
}

func wave1SearchPackages(t *testing.T, s *SQLiteStore, ws string, filter store.InventoryFilter) []models.InventoryPackage {
	t.Helper()
	pkgs, err := s.SearchInventoryPackages(context.Background(), ws, filter)
	if err != nil {
		t.Fatalf("search packages: %v", err)
	}
	return pkgs
}

func TestReplaceHostInventoryWave1Semantics(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	t1 := ts(2026, 9, 1, 10, 0, 0)
	t2 := ts(2026, 9, 1, 11, 0, 0)
	t3 := ts(2026, 9, 1, 12, 0, 0)
	t4 := ts(2026, 9, 1, 13, 0, 0)
	t5 := ts(2026, 9, 1, 14, 0, 0)
	mustHost(t, s, ws, "host_inc", "alpha")

	makeFacts := func(version string, changedIndex int, extraRuntime bool) models.SnapshotFacts {
		facts := models.SnapshotFacts{
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
				{ID: "c1", Name: "api", Image: "app:1", State: "running"},
			}},
			Services: []models.ServiceInfo{{Unit: "sshd.service", Process: "sshd", ActiveState: "active"}},
		}
		if extraRuntime {
			facts.Docker.Containers = append(facts.Docker.Containers,
				models.DockerContainer{ID: "c2", Name: "worker", Image: "worker:1", State: "running"})
		}
		for i := 0; i < 20; i++ {
			v := version
			if i == changedIndex {
				v = "2.0"
			}
			facts.Packages = append(facts.Packages, models.PackageInfo{
				Name: fmt.Sprintf("pkg-%02d", i), Version: v, Ecosystem: "Ubuntu", Manager: "dpkg",
			})
		}
		return facts
	}

	base := makeFacts("1.0", -1, false)
	if err := s.ReplaceHostInventory(ctx, ws, "host_inc", "alpha", base, t1); err != nil {
		t.Fatalf("initial replace: %v", err)
	}
	if got := wave1HostPkgUpdatedAt(t, s, ws, "host_inc"); got != formatTime(t1) {
		t.Fatalf("initial host package timestamp = %q, want %q", got, formatTime(t1))
	}
	beforeRuntime := wave1PackageRowState(t, s, ws, "host_inc")
	if len(beforeRuntime) != 20 {
		t.Fatalf("initial package rows = %d, want 20", len(beforeRuntime))
	}
	for _, p := range wave1SearchPackages(t, s, ws, store.InventoryFilter{HostID: "host_inc"}) {
		if !p.UpdatedAt.Equal(t1) {
			t.Fatalf("initial package %s updated_at = %v, want %v", p.Name, p.UpdatedAt, t1)
		}
	}

	runtimeOnly := makeFacts("1.0", -1, true)
	if err := s.ReplaceHostInventory(ctx, ws, "host_inc", "alpha", runtimeOnly, t2); err != nil {
		t.Fatalf("runtime-only replace: %v", err)
	}
	if got := wave1HostPkgUpdatedAt(t, s, ws, "host_inc"); got != formatTime(t1) {
		t.Fatalf("runtime-only host package timestamp = %q, want %q", got, formatTime(t1))
	}
	afterRuntime := wave1PackageRowState(t, s, ws, "host_inc")
	for name, want := range beforeRuntime {
		if got := afterRuntime[name]; got != want {
			t.Fatalf("runtime-only replace rewrote package %s: got %+v, want %+v", name, got, want)
		}
	}
	for _, p := range wave1SearchPackages(t, s, ws, store.InventoryFilter{HostID: "host_inc"}) {
		if !p.UpdatedAt.Equal(t1) {
			t.Fatalf("runtime-only package %s updated_at = %v, want %v", p.Name, p.UpdatedAt, t1)
		}
	}

	lowChurn := makeFacts("1.0", 5, true)
	if err := s.ReplaceHostInventory(ctx, ws, "host_inc", "alpha", lowChurn, t3); err != nil {
		t.Fatalf("low-churn replace: %v", err)
	}
	if got := wave1HostPkgUpdatedAt(t, s, ws, "host_inc"); got != formatTime(t3) {
		t.Fatalf("low-churn host package timestamp = %q, want %q", got, formatTime(t3))
	}
	afterLowChurn := wave1PackageRowState(t, s, ws, "host_inc")
	for name, prev := range beforeRuntime {
		got := afterLowChurn[name]
		if name == "pkg-05" {
			if got.version != "2.0" || got.updatedAt != formatTime(t3) {
				t.Fatalf("changed package %s row = %+v, want version 2.0 updated %q", name, got, formatTime(t3))
			}
			continue
		}
		if got != prev {
			t.Fatalf("low-churn replace rewrote unchanged package %s: got %+v, want %+v", name, got, prev)
		}
	}
	for _, p := range wave1SearchPackages(t, s, ws, store.InventoryFilter{HostID: "host_inc"}) {
		if !p.UpdatedAt.Equal(t3) {
			t.Fatalf("low-churn package %s reported updated_at = %v, want %v", p.Name, p.UpdatedAt, t3)
		}
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET inventory_packages_updated_at = '' WHERE workspace_id = ? AND id = ?`, ws, "host_inc"); err != nil {
		t.Fatalf("clear host package timestamp: %v", err)
	}
	for _, p := range wave1SearchPackages(t, s, ws, store.InventoryFilter{HostID: "host_inc"}) {
		want := t1
		if p.Name == "pkg-05" {
			want = t3
		}
		if !p.UpdatedAt.Equal(want) {
			t.Fatalf("legacy fallback package %s updated_at = %v, want %v", p.Name, p.UpdatedAt, want)
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET inventory_packages_updated_at = ? WHERE workspace_id = ? AND id = ?`, formatTime(t3), ws, "host_inc"); err != nil {
		t.Fatalf("restore host package timestamp: %v", err)
	}

	highChurn := makeFacts("3.0", -1, true)
	if err := s.ReplaceHostInventory(ctx, ws, "host_inc", "alpha", highChurn, t4); err != nil {
		t.Fatalf("high-churn replace: %v", err)
	}
	if got := wave1HostPkgUpdatedAt(t, s, ws, "host_inc"); got != formatTime(t4) {
		t.Fatalf("high-churn host package timestamp = %q, want %q", got, formatTime(t4))
	}
	afterHighChurn := wave1PackageRowState(t, s, ws, "host_inc")
	for name, row := range afterHighChurn {
		if row.version != "3.0" || row.updatedAt != formatTime(t4) {
			t.Fatalf("high-churn package %s row = %+v, want version 3.0 updated %q", name, row, formatTime(t4))
		}
	}
	for _, p := range wave1SearchPackages(t, s, ws, store.InventoryFilter{HostID: "host_inc"}) {
		if !p.UpdatedAt.Equal(t4) {
			t.Fatalf("high-churn package %s reported updated_at = %v, want %v", p.Name, p.UpdatedAt, t4)
		}
	}

	if err := s.ReplaceHostInventory(ctx, ws, "host_inc", "alpha-renamed", highChurn, t5); err != nil {
		t.Fatalf("hostname replace: %v", err)
	}
	if got := wave1HostPkgUpdatedAt(t, s, ws, "host_inc"); got != formatTime(t5) {
		t.Fatalf("hostname host package timestamp = %q, want %q", got, formatTime(t5))
	}
	renamed := wave1SearchPackages(t, s, ws, store.InventoryFilter{HostID: "host_inc"})
	if len(renamed) != 20 {
		t.Fatalf("renamed packages = %d, want 20", len(renamed))
	}
	for _, p := range renamed {
		if p.Hostname != "alpha-renamed" || !p.UpdatedAt.Equal(t5) {
			t.Fatalf("renamed package %s = hostname %q updated_at %v, want alpha-renamed %v", p.Name, p.Hostname, p.UpdatedAt, t5)
		}
	}
	for name, row := range wave1PackageRowState(t, s, ws, "host_inc") {
		if row.updatedAt != formatTime(t5) {
			t.Fatalf("renamed package %s row updated_at = %q, want %q", name, row.updatedAt, formatTime(t5))
		}
	}
}

func wave1PackageSignatures(pkgs []models.InventoryPackage) []string {
	out := make([]string, len(pkgs))
	for i, p := range pkgs {
		out[i] = fmt.Sprintf("%s|%s|%s|%s|%s", p.Name, p.Hostname, p.Source, p.ContainerName, p.Version)
	}
	return out
}

func TestInventoryWave1LowChurnOrderingParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	wsLow := "ws_order_low"
	wsFresh := "ws_order_fresh"
	lowHost := "host_det_low"
	freshHost := "host_det_fresh"
	now := ts(2026, 9, 2, 0, 0, 0)
	for ws, hostID := range map[string]string{wsLow: lowHost, wsFresh: freshHost} {
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws, CreatedAt: now}); err != nil {
			t.Fatalf("ensure workspace %s: %v", ws, err)
		}
		mustHost(t, s, ws, hostID, "det-host")
	}

	containerPackages := []models.ContainerPackageInfo{
		{ContainerID: "c_alpha", ContainerName: "alpha", Name: "tool", Version: "1.0", Ecosystem: "apk", Manager: "apk"},
		{ContainerID: "c_alpha", ContainerName: "alpha", Name: "tool", Version: "2.0", Ecosystem: "apk", Manager: "apk"},
		{ContainerID: "c_beta", ContainerName: "beta", Name: "tool", Version: "1.0", Ecosystem: "apk", Manager: "apk"},
	}
	target := models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "a", Version: "1.0", Ecosystem: "deb", Manager: "apt"},
			{Name: "Alpha", Version: "1.0", Ecosystem: "deb", Manager: "apt"},
			{Name: "alpha", Version: "1.0", Ecosystem: "deb", Manager: "apt"},
			{Name: "B", Version: "2.0", Ecosystem: "deb", Manager: "apt"},
			{Name: "c", Version: "1.0", Ecosystem: "deb", Manager: "apt"},
			{Name: "tool", Version: "1.0", Ecosystem: "deb", Manager: "apt"},
			{Name: "tool", Version: "2.0", Ecosystem: "deb", Manager: "apt"},
		},
		ContainerPackages: containerPackages,
	}
	initial := target
	initial.Packages = append([]models.PackageInfo(nil), target.Packages...)
	initial.Packages[1] = models.PackageInfo{Name: "Alpha", Version: "0.9", Ecosystem: "deb", Manager: "apt"}
	initial.Packages[6] = models.PackageInfo{Name: "tool", Version: "0.9", Ecosystem: "deb", Manager: "apt"}
	tA := ts(2026, 9, 2, 10, 0, 0)
	tB := ts(2026, 9, 2, 11, 0, 0)
	tC := ts(2026, 9, 2, 12, 0, 0)
	if err := s.ReplaceHostInventory(ctx, wsLow, lowHost, "det-host", initial, tA); err != nil {
		t.Fatalf("low initial replace: %v", err)
	}
	if err := s.ReplaceHostInventory(ctx, wsLow, lowHost, "det-host", target, tB); err != nil {
		t.Fatalf("low churn replace: %v", err)
	}
	if err := s.ReplaceHostInventory(ctx, wsFresh, freshHost, "det-host", target, tC); err != nil {
		t.Fatalf("fresh replace: %v", err)
	}

	expected := []string{
		"a|det-host|host||1.0",
		"Alpha|det-host|host||1.0",
		"alpha|det-host|host||1.0",
		"B|det-host|host||2.0",
		"c|det-host|host||1.0",
		"tool|det-host|container|alpha|1.0",
		"tool|det-host|container|alpha|2.0",
		"tool|det-host|container|beta|1.0",
		"tool|det-host|host||1.0",
		"tool|det-host|host||2.0",
	}
	for _, limit := range []int{500, 4, 2, 1} {
		for _, hostScoped := range []bool{true, false} {
			lowFilter := store.InventoryFilter{Limit: limit}
			freshFilter := store.InventoryFilter{Limit: limit}
			if limit == 1 {
				lowFilter.Query = "alpha"
				freshFilter.Query = "alpha"
			}
			if hostScoped {
				lowFilter.HostID = lowHost
				freshFilter.HostID = freshHost
			}
			lowSigs := wave1PackageSignatures(wave1SearchPackages(t, s, wsLow, lowFilter))
			freshSigs := wave1PackageSignatures(wave1SearchPackages(t, s, wsFresh, freshFilter))
			if !slices.Equal(lowSigs, freshSigs) {
				t.Fatalf("ordering mismatch hostScoped=%v limit=%d: low=%v fresh=%v", hostScoped, limit, lowSigs, freshSigs)
			}
			if limit == 1 {
				if want := []string{"Alpha|det-host|host||1.0"}; !slices.Equal(lowSigs, want) {
					t.Fatalf("case-only tie-break hostScoped=%v = %v, want %v", hostScoped, lowSigs, want)
				}
				continue
			}
			want := expected
			if limit > 0 && limit < len(expected) {
				want = expected[:limit]
			}
			if !slices.Equal(lowSigs, want) {
				t.Fatalf("ordering hostScoped=%v limit=%d = %v, want %v", hostScoped, limit, lowSigs, want)
			}
		}
	}

	lowRows := wave1PackageRowState(t, s, wsLow, lowHost)
	if lowRows["a"].updatedAt != formatTime(tA) {
		t.Fatalf("low-churn unchanged row a updated_at = %q, want %q", lowRows["a"].updatedAt, formatTime(tA))
	}
	var toolUpdated string
	if err := s.db.QueryRowContext(ctx, `SELECT updated_at FROM inventory_packages WHERE workspace_id = ? AND host_id = ? AND name = 'tool' AND source = 'host' AND version = '2.0'`, wsLow, lowHost).Scan(&toolUpdated); err != nil {
		t.Fatalf("query changed tool row: %v", err)
	}
	if toolUpdated != formatTime(tB) {
		t.Fatalf("low-churn changed row updated_at = %q, want %q", toolUpdated, formatTime(tB))
	}
	for _, p := range wave1SearchPackages(t, s, wsLow, store.InventoryFilter{HostID: lowHost, Limit: 500}) {
		if !p.UpdatedAt.Equal(tB) {
			t.Fatalf("low-churn package %s reported updated_at = %v, want %v", p.Name, p.UpdatedAt, tB)
		}
	}
}

type wave1OutboxState struct {
	status      string
	attempts    int
	maxAttempts int
	leaseUntil  string
	lastError   string
}

func wave1ReadOutboxState(t *testing.T, s *SQLiteStore, id string) wave1OutboxState {
	t.Helper()
	var st wave1OutboxState
	if err := s.db.QueryRowContext(context.Background(), `SELECT status, attempts, max_attempts, COALESCE(lease_until, ''), last_error FROM delivery_outbox WHERE id = ?`, id).
		Scan(&st.status, &st.attempts, &st.maxAttempts, &st.leaseUntil, &st.lastError); err != nil {
		t.Fatalf("read outbox state %s: %v", id, err)
	}
	return st
}

func wave1SeedClaimRows(t *testing.T, s *SQLiteStore, ws, prefix string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	activeLease := now.Add(time.Hour)
	expiredLease := now.Add(-time.Minute)
	expiredBoundary := now
	rows := []struct {
		id, kind, status      string
		next, created         time.Time
		lease                 *time.Time
		attempts, maxAttempts int
	}{
		{id: "p_future", kind: models.DeliveryKindWebhook, status: models.DeliveryStatusPending, next: now.Add(5 * time.Minute), created: now.Add(-time.Hour), attempts: 0, maxAttempts: 3},
		{id: "u1", kind: models.DeliveryKindWebhook, status: models.DeliveryStatusLeased, next: now.Add(-10 * time.Minute), created: now.Add(-10 * time.Minute), lease: &activeLease, attempts: 1, maxAttempts: 3},
		{id: "d1", kind: models.DeliveryKindWebhook, status: models.DeliveryStatusDelivered, next: now.Add(-10 * time.Minute), created: now.Add(-10 * time.Minute), attempts: 1, maxAttempts: 3},
		{id: "dl1", kind: models.DeliveryKindAudit, status: models.DeliveryStatusDeadLetter, next: now.Add(-10 * time.Minute), created: now.Add(-10 * time.Minute), attempts: 3, maxAttempts: 3},
		{id: "e1", kind: models.DeliveryKindAudit, status: models.DeliveryStatusLeased, next: now.Add(-5 * time.Minute), created: now.Add(-10 * time.Minute), lease: &expiredLease, attempts: 1, maxAttempts: 3},
		{id: "p1", kind: models.DeliveryKindWebhook, status: models.DeliveryStatusPending, next: now.Add(-5 * time.Minute), created: now.Add(-10 * time.Minute), attempts: 0, maxAttempts: 3},
		{id: "n0", kind: models.DeliveryKindWebhook, status: models.DeliveryStatusLeased, next: now.Add(-4 * time.Minute), created: now.Add(-9 * time.Minute), attempts: 1, maxAttempts: 3},
		{id: "n1", kind: models.DeliveryKindCaseWebhook, status: models.DeliveryStatusLeased, next: now.Add(-4 * time.Minute), created: now.Add(-9 * time.Minute), attempts: 1, maxAttempts: 3},
		{id: "p2", kind: models.DeliveryKindAudit, status: models.DeliveryStatusPending, next: now.Add(-1 * time.Minute), created: now.Add(-2 * time.Minute), attempts: 0, maxAttempts: 3},
		{id: "e2", kind: models.DeliveryKindWebhook, status: models.DeliveryStatusLeased, next: now, created: now.Add(-20 * time.Minute), lease: &expiredBoundary, attempts: 1, maxAttempts: 3},
	}
	for _, row := range rows {
		id := prefix + row.id
		item := models.DeliveryOutboxItem{
			ID:            id,
			WorkspaceID:   ws,
			Kind:          row.kind,
			DedupeKey:     id,
			PayloadJSON:   fmt.Sprintf(`{"id":%q}`, id),
			Status:        row.status,
			Attempts:      row.attempts,
			MaxAttempts:   row.maxAttempts,
			NextAttemptAt: row.next,
			LeaseUntil:    row.lease,
			CreatedAt:     row.created,
			UpdatedAt:     row.created,
		}
		if row.status == models.DeliveryStatusDelivered {
			delivered := row.created
			item.DeliveredAt = &delivered
		}
		inserted, err := s.EnqueueDelivery(ctx, item)
		if err != nil || !inserted {
			t.Fatalf("seed claim row %s in %s: inserted=%v err=%v", id, ws, inserted, err)
		}
	}
}

func wave1DeliveryIDs(items []models.DeliveryOutboxItem) []string {
	ids := make([]string, len(items))
	for i, item := range items {
		ids[i] = item.ID
	}
	return ids
}

func TestClaimPendingDeliveriesWave1Ordering(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := ts(2026, 10, 2, 12, 0, 0)
	leaseDuration := 2 * time.Minute
	ws := "ws_claim_order"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws, CreatedAt: now}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	wave1SeedClaimRows(t, s, ws, "o_", now)
	claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, nil, now, leaseDuration, 100)
	if err != nil {
		t.Fatalf("claim ordered rows: %v", err)
	}
	wantOrder := []string{"o_e1", "o_p1", "o_n0", "o_n1", "o_p2", "o_e2"}
	if got := wave1DeliveryIDs(claimed); !slices.Equal(got, wantOrder) {
		t.Fatalf("claimed order = %v, want %v", got, wantOrder)
	}
	wantAttempts := map[string]int{"o_e1": 2, "o_p1": 1, "o_n0": 2, "o_n1": 2, "o_p2": 1, "o_e2": 2}
	for _, item := range claimed {
		if item.Status != models.DeliveryStatusLeased || item.LeaseUntil == nil || !item.LeaseUntil.Equal(now.Add(leaseDuration)) {
			t.Fatalf("claimed item %s = status %q lease %v, want leased until %v", item.ID, item.Status, item.LeaseUntil, now.Add(leaseDuration))
		}
		if item.Attempts != wantAttempts[item.ID] {
			t.Fatalf("claimed item %s attempts = %d, want %d", item.ID, item.Attempts, wantAttempts[item.ID])
		}
	}
	for id, wantStatus := range map[string]string{
		"o_p_future": models.DeliveryStatusPending,
		"o_u1":       models.DeliveryStatusLeased,
		"o_d1":       models.DeliveryStatusDelivered,
		"o_dl1":      models.DeliveryStatusDeadLetter,
	} {
		if got := wave1ReadOutboxState(t, s, id); got.status != wantStatus {
			t.Fatalf("unclaimed row %s status = %q, want %q", id, got.status, wantStatus)
		}
	}
}

func TestClaimPendingDeliveriesWave1Limit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := ts(2026, 10, 2, 12, 0, 0)
	leaseDuration := 2 * time.Minute
	ws := "ws_claim_limit"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws, CreatedAt: now}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	wave1SeedClaimRows(t, s, ws, "l_", now)
	claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, nil, now, leaseDuration, 3)
	if err != nil {
		t.Fatalf("claim limited rows: %v", err)
	}
	if got, want := wave1DeliveryIDs(claimed), []string{"l_e1", "l_p1", "l_n0"}; !slices.Equal(got, want) {
		t.Fatalf("limited claimed order = %v, want %v", got, want)
	}
	if st := wave1ReadOutboxState(t, s, "l_n1"); st.status != models.DeliveryStatusLeased || st.attempts != 1 || st.leaseUntil != "" {
		t.Fatalf("n1 after limited claim = %+v, want untouched leased null", st)
	}
	if st := wave1ReadOutboxState(t, s, "l_p2"); st.status != models.DeliveryStatusPending || st.attempts != 0 {
		t.Fatalf("p2 after limited claim = %+v, want untouched pending", st)
	}
	if st := wave1ReadOutboxState(t, s, "l_e2"); st.status != models.DeliveryStatusLeased || st.attempts != 1 || st.leaseUntil != formatTime(now) {
		t.Fatalf("e2 after limited claim = %+v, want untouched expired leased", st)
	}
}

func TestClaimPendingDeliveriesWave1KindFilter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := ts(2026, 10, 2, 12, 0, 0)
	leaseDuration := 2 * time.Minute
	ws := "ws_claim_kind"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws, CreatedAt: now}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	wave1SeedClaimRows(t, s, ws, "k_", now)
	claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindWebhook, models.DeliveryKindAudit}, now, leaseDuration, 100)
	if err != nil {
		t.Fatalf("claim kind-filtered rows: %v", err)
	}
	if got, want := wave1DeliveryIDs(claimed), []string{"k_e1", "k_p1", "k_n0", "k_p2", "k_e2"}; !slices.Equal(got, want) {
		t.Fatalf("kind-filtered claimed order = %v, want %v", got, want)
	}
	if st := wave1ReadOutboxState(t, s, "k_n1"); st.status != models.DeliveryStatusLeased || st.attempts != 1 || st.leaseUntil != "" {
		t.Fatalf("case webhook n1 after kind-filtered claim = %+v, want untouched", st)
	}
}

func TestClaimPendingDeliveriesWave1Exhaustion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := ts(2026, 10, 2, 12, 0, 0)
	leaseDuration := 2 * time.Minute
	ws := "ws_claim_exhaust"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws, CreatedAt: now}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	auditRes := appendTestAudit(t, s, ws, "aud_exhaust", 1000, now)
	if _, err := s.db.ExecContext(ctx, `UPDATE delivery_outbox SET status = 'leased', attempts = 5, max_attempts = 5, next_attempt_at = ?, lease_until = ?, last_error = '' WHERE id = ?`,
		formatTime(now.Add(-2*time.Minute)), formatTime(now.Add(-time.Minute)), auditRes.OutboxID); err != nil {
		t.Fatalf("prepare exhausted audit outbox row: %v", err)
	}
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID: "webhook_exhaust", WorkspaceID: ws, Kind: models.DeliveryKindWebhook, DedupeKey: "webhook_exhaust",
		PayloadJSON: `{}`, Status: models.DeliveryStatusPending, Attempts: 2, MaxAttempts: 2,
		NextAttemptAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("seed exhausted webhook: %v", err)
	}
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID: "webhook_ok", WorkspaceID: ws, Kind: models.DeliveryKindWebhook, DedupeKey: "webhook_ok",
		PayloadJSON: `{}`, Status: models.DeliveryStatusPending, Attempts: 0, MaxAttempts: 3,
		NextAttemptAt: now.Add(-30 * time.Second), CreatedAt: now.Add(-30 * time.Second), UpdatedAt: now.Add(-30 * time.Second),
	}); err != nil {
		t.Fatalf("seed normal webhook: %v", err)
	}
	claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, nil, now, leaseDuration, 10)
	if err != nil {
		t.Fatalf("claim with exhausted rows: %v", err)
	}
	if got, want := wave1DeliveryIDs(claimed), []string{"webhook_ok"}; !slices.Equal(got, want) {
		t.Fatalf("exhaustion claim IDs = %v, want %v", got, want)
	}
	auditState := wave1ReadOutboxState(t, s, auditRes.OutboxID)
	if auditState.status != models.DeliveryStatusDeadLetter || auditState.attempts != 5 || auditState.maxAttempts != 5 || auditState.leaseUntil != "" || auditState.lastError != "retry budget exhausted" {
		t.Fatalf("exhausted audit outbox state = %+v", auditState)
	}
	webhookState := wave1ReadOutboxState(t, s, "webhook_exhaust")
	if webhookState.status != models.DeliveryStatusDeadLetter || webhookState.attempts != 2 || webhookState.lastError != "retry budget exhausted" {
		t.Fatalf("exhausted webhook outbox state = %+v", webhookState)
	}
	var markerSeq, markerEventTime int64
	var markerReason, markerRecorded string
	if err := s.db.QueryRowContext(ctx,
		`SELECT seq, event_time_ms, reason, recorded_at FROM governance_chain_dead_letters WHERE workspace_id = ? AND event_id = ?`,
		ws, "aud_exhaust").Scan(&markerSeq, &markerEventTime, &markerReason, &markerRecorded); err != nil {
		t.Fatalf("query audit dead letter marker: %v", err)
	}
	if markerSeq != auditRes.Entry.Seq || markerEventTime != 1000 || markerReason != "retry budget exhausted" || markerRecorded != formatTime(now) {
		t.Fatalf("audit dead letter marker = (seq=%d time=%d reason=%q recorded=%q)", markerSeq, markerEventTime, markerReason, markerRecorded)
	}
	var markerCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain_dead_letters WHERE workspace_id = ?`, ws).Scan(&markerCount); err != nil || markerCount != 1 {
		t.Fatalf("dead letter marker count = %d, err=%v, want 1", markerCount, err)
	}
}
