package postgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustErrIs(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v does not match %v", err, want)
	}
}

func postgresSchemaDSN(t *testing.T, s *PostgresStore) string {
	t.Helper()
	dsn := os.Getenv("VULNFROG_POSTGRES_TEST_URL")
	if dsn == "" {
		dsn = os.Getenv("VULNFROG_TEST_POSTGRES_DSN")
	}
	if dsn == "" {
		t.Fatal("postgres test DSN not set")
	}
	var schema string
	mustNoErr(t, s.db.QueryRowContext(t.Context(), `SELECT current_schema()`).Scan(&schema))
	if isURI(dsn) {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "search_path=" + schema
	}
	return dsn + " search_path=" + schema
}

func openReplica(t *testing.T, base *PostgresStore) *PostgresStore {
	t.Helper()
	replica, err := OpenWithConfig(t.Context(), Config{DSN: postgresSchemaDSN(t, base)})
	mustNoErr(t, err)
	t.Cleanup(func() {
		if err := replica.Close(); err != nil {
			t.Error(err)
		}
	})
	return replica
}

func governanceAuditParams(workspaceID, eventID string, at time.Time) store.GovernanceAuditAppendParams {
	payload := []byte(`{"id":"` + eventID + `"}`)
	return store.GovernanceAuditAppendParams{
		WorkspaceID: workspaceID,
		EventID:     eventID,
		EventTimeMs: at.UnixMilli(),
		PayloadHash: sha256.Sum256(payload),
		PayloadJSON: string(payload),
		Now:         at,
	}
}

func fixedClock(at time.Time) func() time.Time {
	return func() time.Time { return at }
}

func TestPostgresMigrationIdempotencyAndConcurrentBoot(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	dsn := postgresSchemaDSN(t, s)
	// Recreate Lane D's v29 schema with a live HA nonce before concurrent upgrades.
	_, err := s.db.ExecContext(ctx, `DROP TABLE delegation_receipts, delegated_grants, decoy_replay_nonces, decoy_integrations, governance_prune_leases, ebpf_workload_baselines,
		cloud_assets, cloud_posture_snapshots;
		DROP TRIGGER trg_hosts_clear_ebpf_workload_baselines ON hosts;
		DROP FUNCTION clear_host_ebpf_workload_baselines();
		DROP TRIGGER trg_analysis_jobs_clear_lease_token ON analysis_jobs;
		ALTER TABLE analysis_jobs DROP COLUMN lease_token;
		ALTER TABLE governance_chain_meta DROP COLUMN prune_token;
		ALTER TABLE findings DROP COLUMN reachability_json;
		DELETE FROM schema_migrations WHERE version > 29;
		INSERT INTO ha_replay_nonces VALUES ('upgrade', 'nonce', '2099-01-01T00:00:00Z')`)
	mustNoErr(t, err)
	type result struct {
		store *PostgresStore
		err   error
	}
	results := make(chan result, 4)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			<-start
			r, err := OpenWithConfig(ctx, Config{DSN: dsn})
			results <- result{r, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)

	var replicas []*PostgresStore
	for r := range results {
		mustNoErr(t, r.err)
		replicas = append(replicas, r.store)
	}
	for _, replica := range replicas {
		r := replica
		t.Cleanup(func() {
			if err := r.Close(); err != nil {
				t.Error(err)
			}
		})
		stats, err := r.GetDBStats(ctx)
		mustNoErr(t, err)
		if stats.PageSize <= 0 || stats.PageCount <= 0 {
			t.Fatalf("invalid db stats %+v", stats)
		}
	}

	var maxVersion, versionCount int
	mustNoErr(t, s.db.QueryRowContext(ctx,
		`SELECT MAX(version), COUNT(*) FILTER (WHERE version BETWEEN 28 AND 35) FROM schema_migrations`).Scan(&maxVersion, &versionCount))
	if schemaVersion != 35 || maxVersion != schemaVersion || versionCount != 8 {
		t.Fatalf("schema version max=%d count=%d constant=%d", maxVersion, versionCount, schemaVersion)
	}
	var tables, nonces int
	mustNoErr(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*), (SELECT COUNT(*) FROM ha_replay_nonces WHERE scope='upgrade')
		FROM pg_tables WHERE schemaname=current_schema() AND tablename IN
		('delegated_grants','delegation_receipts','decoy_integrations','decoy_replay_nonces','governance_prune_leases','ebpf_workload_baselines',
		 'cloud_assets','cloud_posture_snapshots')`).Scan(&tables, &nonces))
	if tables != 8 || nonces != 1 {
		t.Fatalf("upgrade tables=%d nonces=%d", tables, nonces)
	}
	ws := models.DefaultWorkspaceID
	_, err = s.db.ExecContext(ctx, `INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES ('upgrade', $1, 'host', now())`, ws)
	mustNoErr(t, err)
	var token string
	mustNoErr(t, s.db.QueryRowContext(ctx, `INSERT INTO analysis_jobs
		(id, workspace_id, host_id, snapshot_id, host_revision, status, lease_token, created_at, updated_at)
		VALUES ('job', $1, 'upgrade', 'snap', 1, 'pending', 'stale', now(), now()) RETURNING lease_token`, ws).Scan(&token))
	if token != "" {
		t.Fatal("upgraded schema retained a token on a pending job")
	}
	now := time.Now().UTC()
	_, pruneToken, err := replicas[0].BeginGovernancePrune(ctx, ws, now)
	mustNoErr(t, err)
	mustNoErr(t, replicas[1].FinishGovernancePrune(ctx, ws, pruneToken, 0, 0, false, now))
	var workspaces, policies, roles, distinctRoles int
	mustNoErr(t, s.db.QueryRowContext(ctx,
		`SELECT (SELECT COUNT(*) FROM workspaces WHERE id = $1),
		        (SELECT COUNT(*) FROM policies WHERE workspace_id = $1),
		        (SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = $1 AND is_system),
		        (SELECT COUNT(DISTINCT name) FROM workspace_roles WHERE workspace_id = $1 AND is_system)`, ws).
		Scan(&workspaces, &policies, &roles, &distinctRoles))
	expectedRoles := len(models.SystemRoleSpecs())
	if workspaces != 1 || policies != 1 || roles != expectedRoles || distinctRoles != expectedRoles {
		t.Fatalf("bootstrap counts ws=%d policy=%d roles=%d distinct=%d want=%d", workspaces, policies, roles, distinctRoles, expectedRoles)
	}
	stats, err := s.GetDBStats(ctx)
	mustNoErr(t, err)
	if stats.PageSize <= 0 || stats.PageCount <= 0 {
		t.Fatalf("invalid db stats %+v", stats)
	}
}

func TestPostgresFleetSnapshotInventoryAndHostTokenLifecycle(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	t0 := time.Unix(1000, 0).UTC()

	// Workspaces and policy
	mustErrIs(t, s.DeleteWorkspace(ctx, ws), store.ErrLastWorkspace)
	extra := models.Workspace{ID: "ws-extra", Name: "Extra Workspace", CreatedAt: t0}
	mustNoErr(t, s.EnsureWorkspace(ctx, extra))
	gotWS, err := s.GetWorkspace(ctx, extra.ID)
	mustNoErr(t, err)
	if gotWS.Name != extra.Name || !gotWS.CreatedAt.Equal(t0) {
		t.Fatalf("workspace mismatch %+v", gotWS)
	}
	byName, err := s.GetWorkspaceByName(ctx, "extra workspace")
	mustNoErr(t, err)
	if byName.ID != extra.ID {
		t.Fatalf("workspace by name %q", byName.ID)
	}
	list, err := s.ListWorkspaces(ctx)
	mustNoErr(t, err)
	if len(list) != 2 {
		t.Fatalf("workspaces len=%d", len(list))
	}
	count, err := s.CountWorkspaces(ctx)
	mustNoErr(t, err)
	if count != 2 {
		t.Fatalf("workspace count=%d", count)
	}
	_, err = s.GetPolicy(ctx, "missing-workspace")
	mustErrIs(t, err, store.ErrNotFound)
	policy := models.DefaultPolicy(ws)
	policy.MinAlertSeverity = models.SeverityCritical
	policy.DefaultAlertSeverity = models.SeverityCritical
	policy.AlertCooldownMinutes = 42
	policy.CertWarnDays = 11
	policy.CertHighDays = 4
	policy.HeartbeatOfflineMins = 7
	policy.EnableOSV = false
	policy.FedRAMPMode = true
	policy.ComplianceBaseline = models.BaselineFedRAMPModerate
	policy.FapolicydPolicy = models.FapolicydPolicyRequired
	policy.RuntimeAllowlist = []string{"alpha"}
	policy.CanaryPaths = []string{"/etc/shadow"}
	policy.DefaultTriagePrompt = "triage prompt"
	policy.UpdatedAt = t0
	mustNoErr(t, s.UpsertPolicy(ctx, policy))
	gotPolicy, err := s.GetPolicy(ctx, ws)
	mustNoErr(t, err)
	if gotPolicy.MinAlertSeverity != models.SeverityCritical || gotPolicy.AlertCooldownMinutes != 42 ||
		gotPolicy.EnableOSV || !gotPolicy.FedRAMPMode || gotPolicy.ComplianceBaseline != models.BaselineFedRAMPModerate ||
		gotPolicy.FapolicydPolicy != models.FapolicydPolicyRequired || len(gotPolicy.RuntimeAllowlist) != 1 ||
		len(gotPolicy.CanaryPaths) != 1 || gotPolicy.DefaultTriagePrompt != "triage prompt" {
		t.Fatalf("policy mismatch %+v", gotPolicy)
	}
	delAudit := governanceAuditParams(ws, "evt-ws-delete", t0)
	delRes, err := s.DeleteWorkspaceWithAudit(ctx, extra.ID, delAudit)
	mustNoErr(t, err)
	if delRes == nil || delRes.Entry.EventID != "evt-ws-delete" {
		t.Fatalf("workspace delete audit %+v", delRes)
	}
	entry, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "evt-ws-delete")
	mustNoErr(t, err)
	if entry.Seq != delRes.Entry.Seq || !bytes.Equal(entry.EntryHash, delRes.Entry.EntryHash) {
		t.Fatal("workspace delete audit chain mismatch")
	}
	_, err = s.GetWorkspace(ctx, extra.ID)
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.DeleteWorkspaceWithAudit(ctx, ws, delAudit)
	mustErrIs(t, err, store.ErrLastWorkspace)

	// Host, tags and token lifecycle
	tokenA := strings.Repeat("a", 64)
	tokenB := strings.Repeat("b", 64)
	tokenC := strings.Repeat("c", 64)
	tokenD := strings.Repeat("d", 64)
	host := models.Host{
		ID: "host-a", WorkspaceID: ws, Hostname: "host-a.example", OS: "linux", Distro: "ubuntu",
		DistroVersion: "24.04", Kernel: "6.8", Arch: "amd64", AgentVersion: "1.0.0",
		AgentTokenHash: tokenA, Status: models.HostStatusAwaitingFirstSnapshot, CreatedAt: t0,
	}
	mustNoErr(t, s.UpsertHost(ctx, host))
	gotHost, err := s.GetHost(ctx, ws, host.ID)
	mustNoErr(t, err)
	if gotHost.AgentTokenHash != tokenA || gotHost.Hostname != host.Hostname {
		t.Fatalf("host mismatch %+v", gotHost)
	}
	tags, err := s.SyncAgentHostTags(ctx, ws, host.ID, map[string]string{"env": "prod"}, t0)
	mustNoErr(t, err)
	if len(tags) != 1 || tags["env"] != "prod" {
		t.Fatalf("sync tags %+v", tags)
	}
	tags, err = s.SetHostTags(ctx, ws, host.ID, map[string]string{"role": "web"}, t0)
	mustNoErr(t, err)
	if tags["env"] != "prod" || tags["role"] != "web" {
		t.Fatalf("set tags %+v", tags)
	}
	tags, err = s.UpdateHostTags(ctx, ws, host.ID, map[string]string{"tier": "gold"}, []string{"role"}, t0)
	mustNoErr(t, err)
	if tags["env"] != "prod" || tags["tier"] != "gold" || tags["role"] != "" {
		t.Fatalf("update tags %+v", tags)
	}
	tags, err = s.DeleteHostTag(ctx, ws, host.ID, "tier")
	mustNoErr(t, err)
	if len(tags) != 1 || tags["env"] != "prod" {
		t.Fatalf("delete tag %+v", tags)
	}
	_, err = s.DeleteHostTag(ctx, ws, host.ID, "tier")
	mustErrIs(t, err, store.ErrNotFound)
	readTags, err := s.GetHostTags(ctx, ws, host.ID)
	mustNoErr(t, err)
	if readTags["env"] != "prod" {
		t.Fatalf("read tags %+v", readTags)
	}

	grace := 2 * time.Minute
	_, err = s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: host.ID, ExpectedGeneration: 9, NewHash: tokenB,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap,
		Audit: governanceAuditParams(ws, "evt-rot-bad", t0), NowFunc: fixedClock(t0),
	})
	mustErrIs(t, err, store.ErrHostTokenStaleGeneration)
	rot1, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: host.ID, ExpectedGeneration: 0, NewHash: tokenB,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap,
		Audit: governanceAuditParams(ws, "evt-rot-1", t0), NowFunc: fixedClock(t0),
	})
	mustNoErr(t, err)
	if rot1.Generation != 1 || rot1.PreviousValidUntil == nil || !rot1.PreviousValidUntil.Equal(t0.Add(grace)) || rot1.AuditResult == nil {
		t.Fatalf("rotate result %+v", rot1)
	}
	matchB, err := s.MatchHostByAgentTokenHash(ctx, tokenB, t0)
	mustNoErr(t, err)
	if matchB.HostID != host.ID || matchB.Previous || matchB.Generation != 1 {
		t.Fatalf("primary token match %+v", matchB)
	}
	matchA, err := s.MatchHostByAgentTokenHash(ctx, tokenA, t0)
	mustNoErr(t, err)
	if !matchA.Previous || matchA.PreviousExpiresAt == nil || !matchA.PreviousExpiresAt.Equal(t0.Add(grace)) {
		t.Fatalf("previous token match %+v", matchA)
	}
	_, err = s.MatchHostByAgentTokenHash(ctx, tokenA, t0.Add(grace))
	mustErrIs(t, err, store.ErrNotFound)
	revPrev, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: host.ID, ExpectedGeneration: 1, Target: store.HostTokenRevokeTargetPrevious,
		Audit: governanceAuditParams(ws, "evt-revoke-prev", t0), NowFunc: fixedClock(t0),
	})
	mustNoErr(t, err)
	if !revPrev.Changed || revPrev.Generation != 1 || revPrev.AuditResult == nil {
		t.Fatalf("revoke previous %+v", revPrev)
	}
	_, err = s.MatchHostByAgentTokenHash(ctx, tokenA, t0)
	mustErrIs(t, err, store.ErrNotFound)

	rot2, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: host.ID, ExpectedGeneration: 1, NewHash: tokenC,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap,
		Audit: governanceAuditParams(ws, "evt-rot-2", t0), NowFunc: fixedClock(t0),
	})
	mustNoErr(t, err)
	if rot2.Generation != 2 {
		t.Fatalf("second rotate %+v", rot2)
	}
	confirmAt := t0.Add(30 * time.Second)
	confirmedHost, confirmRes, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, host.ID, confirmAt, "2.0.0", nil, nil,
		store.AgentTokenConfirmation{
			PresentedHash: tokenC,
			NowFunc:       fixedClock(confirmAt),
			BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
				return governanceAuditParams(workspaceID, fmt.Sprintf("evt-confirm-%d", generation), now), nil
			},
		})
	mustNoErr(t, err)
	if confirmRes == nil || !confirmRes.Confirmed || confirmRes.Generation != 2 || confirmRes.AuditResult == nil {
		t.Fatalf("confirm result %+v", confirmRes)
	}
	if confirmedHost.AgentVersion != "2.0.0" || !confirmedHost.LastHeartbeatAt.Equal(confirmAt) {
		t.Fatalf("confirmed host %+v", confirmedHost)
	}
	_, err = s.MatchHostByAgentTokenHash(ctx, tokenB, confirmAt)
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.MatchHostByAgentTokenHash(ctx, tokenC, confirmAt)
	mustNoErr(t, err)

	rot3, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: host.ID, ExpectedGeneration: 2, NewHash: tokenD,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap,
		Audit: governanceAuditParams(ws, "evt-rot-3", t0), NowFunc: fixedClock(t0),
	})
	mustNoErr(t, err)
	if rot3.Generation != 3 {
		t.Fatalf("third rotate %+v", rot3)
	}
	prunedTokens, err := s.PruneExpiredHostPreviousTokens(ctx, t0.Add(grace+time.Second))
	mustNoErr(t, err)
	if prunedTokens != 1 {
		t.Fatalf("pruned previous tokens=%d", prunedTokens)
	}
	_, err = s.MatchHostByAgentTokenHash(ctx, tokenC, t0.Add(grace+time.Second))
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.MatchHostByAgentTokenHash(ctx, tokenD, t0.Add(grace+time.Second))
	mustNoErr(t, err)
	revAll, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: host.ID, ExpectedGeneration: 3, Target: store.HostTokenRevokeTargetAll,
		Audit: governanceAuditParams(ws, "evt-revoke-all", t0), NowFunc: fixedClock(t0),
	})
	mustNoErr(t, err)
	if !revAll.Changed || revAll.Generation != 4 || revAll.AuditResult == nil {
		t.Fatalf("revoke all %+v", revAll)
	}
	tokenStatus, err := s.GetHostTokenStatus(ctx, ws, host.ID, t0.Add(grace+2*time.Second))
	mustNoErr(t, err)
	if tokenStatus.Active || tokenStatus.OverlapActive || tokenStatus.Generation != 4 {
		t.Fatalf("token status %+v", tokenStatus)
	}
	_, err = s.MatchHostByAgentTokenHash(ctx, tokenD, t0.Add(grace+2*time.Second))
	mustErrIs(t, err, store.ErrNotFound)

	// Snapshot with evidence, inventory and projections
	packages := []models.PackageInfo{
		{Name: "openssl", Version: "3.0.1", Arch: "amd64", Ecosystem: "Debian", Manager: "apt"},
		{Name: "weird_100%pkg", Version: "1.0", Ecosystem: "Debian", Manager: "apt"},
		{Name: "axb", Version: "2.0", Ecosystem: "Debian", Manager: "apt"},
		{Name: "a_b", Version: "3.0", Ecosystem: "Debian", Manager: "apt"},
	}
	containerPackages := []models.ContainerPackageInfo{
		{ContainerID: "cid-web", ContainerName: "web", Image: "registry.example/web:1.2", Name: "curl", Version: "8.5", Ecosystem: "Alpine", Manager: "apk"},
	}
	snap := models.Snapshot{
		ID: "snap-1", CollectedAt: t0, CreatedAt: t0,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "host-a.example", OS: "linux", Distro: "ubuntu", Kernel: "6.8", Arch: "amd64", AgentVersion: "2.0.0"},
			Packages: packages, ContainerPackages: containerPackages,
			Services: []models.ServiceInfo{{Unit: "nginx.service", ActiveState: "active", Process: "nginx", User: "www-data", PID: 100}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 100, Process: "nginx", User: "root", Public: true, ContainerID: "cid-web", ContainerName: "web"}},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "cid-web", Name: "web", Image: "registry.example/web:1.2", State: "running", User: "1000",
				Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443, Protocol: "tcp"}},
			}}},
			Collectors: []models.CollectorStatus{
				{Name: "host", OK: true, DurationMs: 5},
				{Name: "packages", OK: true, DurationMs: 10},
				{Name: "container_packages", OK: true, DurationMs: 8},
			},
			CollectorReports: map[string]models.CollectorReport{
				"host":               {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: t0},
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: t0},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: t0},
				"ports":              {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: t0},
			},
			EvidenceSchemaVersion: 1,
		},
	}
	evidenceMeta := &models.SnapshotEvidenceMeta{
		WorkspaceID: ws, SnapshotID: snap.ID, HostID: host.ID, EvidenceEpoch: "epoch-1",
		CollectorsJSON:     `{"host":{"status":"complete","authoritative":true}}`,
		CollectedAtPresent: true, CreatedMs: t0.UnixMilli(),
	}
	updated, job, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: host.ID, Hostname: host.Hostname}, snap, nil, nil, evidenceMeta, false, "", 0)
	mustNoErr(t, err)
	if job != nil || updated.Revision != 1 || updated.LatestSnapshotID != snap.ID || updated.Status != models.HostStatusOnline {
		t.Fatalf("snapshot host %+v job=%+v", updated, job)
	}
	latest, err := s.GetLatestSnapshot(ctx, ws, host.ID)
	mustNoErr(t, err)
	if latest.ID != snap.ID || len(latest.Facts.Packages) != len(packages) || len(latest.Facts.ContainerPackages) != 1 ||
		len(latest.Facts.Services) != 1 || latest.Facts.CollectorReports["packages"].Status != models.CollectorStatusComplete {
		t.Fatalf("latest snapshot %+v", latest)
	}
	_, pkgDigest, err := models.CanonicalPackagesJSON(packages)
	mustNoErr(t, err)
	blkPkgs, err := s.GetSnapshotInventoryPackages(ctx, ws, host.ID, pkgDigest)
	mustNoErr(t, err)
	if len(blkPkgs) != len(packages) {
		t.Fatalf("inventory packages len=%d", len(blkPkgs))
	}
	_, cpkgDigest, err := models.CanonicalContainerPackagesJSON(containerPackages)
	mustNoErr(t, err)
	blkCPkgs, err := s.GetSnapshotInventoryContainerPackages(ctx, ws, host.ID, cpkgDigest)
	mustNoErr(t, err)
	if len(blkCPkgs) != 1 || blkCPkgs[0].Name != "curl" {
		t.Fatalf("inventory container packages %+v", blkCPkgs)
	}
	_, err = s.GetSnapshotInventoryPackages(ctx, ws, host.ID, "bad-digest")
	mustErrIs(t, err, store.ErrNotFound)
	summaries, err := s.GetHostSnapshotSummaries(ctx, ws, []string{host.ID}, true)
	mustNoErr(t, err)
	summary := summaries[host.ID]
	if summary.HostID != host.ID || summary.HasCollectorGap || !summary.LatestCollectedAt.Equal(t0) ||
		summary.SurfaceJSON == "" || !strings.Contains(summary.SurfaceJSON, `"ports"`) {
		t.Fatalf("snapshot summary %+v", summary)
	}
	noSurface, err := s.GetHostSnapshotSummaries(ctx, ws, []string{host.ID}, false)
	mustNoErr(t, err)
	if noSurface[host.ID].SurfaceJSON != "" {
		t.Fatal("surface returned without includeSurface")
	}
	proj, err := s.GetLatestSnapshotProjections(ctx, ws, []string{host.ID}, store.SnapshotProjectionRuntime)
	mustNoErr(t, err)
	if proj[host.ID] == nil || proj[host.ID].ID != snap.ID {
		t.Fatalf("runtime projection %+v", proj[host.ID])
	}

	foundPkgs, err := s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{Query: "a_b"})
	mustNoErr(t, err)
	if len(foundPkgs) != 1 || foundPkgs[0].Name != "a_b" {
		t.Fatalf("escaped underscore search %+v", foundPkgs)
	}
	foundPkgs, err = s.SearchInventoryPackages(ctx, ws, store.InventoryFilter{Query: "100%"})
	mustNoErr(t, err)
	if len(foundPkgs) != 1 || foundPkgs[0].Name != "weird_100%pkg" {
		t.Fatalf("escaped percent search %+v", foundPkgs)
	}
	foundContainers, err := s.SearchInventoryContainers(ctx, ws, store.InventoryFilter{Query: "web", PublicOnly: true})
	mustNoErr(t, err)
	if len(foundContainers) != 1 || foundContainers[0].Name != "web" || !foundContainers[0].Public || foundContainers[0].Image != "registry.example/web:1.2" {
		t.Fatalf("inventory containers %+v", foundContainers)
	}
	foundServices, err := s.SearchInventoryServices(ctx, ws, store.InventoryFilter{Query: "nginx"})
	mustNoErr(t, err)
	if len(foundServices) != 1 || foundServices[0].UnitName != "nginx.service" {
		t.Fatalf("inventory services %+v", foundServices)
	}

	mustNoErr(t, s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: t0, PostureScore: 80, CriticalCount: 1, HostsOnline: 1, HostsTotal: 1}))
	mustNoErr(t, s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: t0.Add(15 * time.Minute), PostureScore: 90, CriticalCount: 0, HostsOnline: 1, HostsTotal: 1}))
	history, err := s.ListPostureHistory(ctx, ws, t0.Add(-time.Second), 10)
	mustNoErr(t, err)
	if len(history) != 2 || history[0].PostureScore != 80 || history[1].PostureScore != 90 {
		t.Fatalf("posture history %+v", history)
	}
	pruned, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{HistoryDays: 1, SnapshotDays: 0}, t0.Add(31*24*time.Hour))
	mustNoErr(t, err)
	if pruned < 2 {
		t.Fatalf("pruned history=%d", pruned)
	}
	history, err = s.ListPostureHistory(ctx, ws, time.Time{}, 0)
	mustNoErr(t, err)
	if len(history) != 0 {
		t.Fatalf("posture history after prune %+v", history)
	}

	// Host analysis commit with stale revision and evidence
	analysisFindings := []models.Finding{{
		ID: "fnd-ssh", Fingerprint: "fp-ssh", RuleID: "ssh-root-login", Category: models.CategorySSH,
		Severity: models.SeverityCritical, Title: "Root login", Description: "permit root", Remediation: "set no", LastSeenAt: t0,
	}}
	drift := []models.DriftEvent{{
		ID: "drift-1", WorkspaceID: ws, HostID: host.ID, PrevSnapshotID: snap.ID, CurrSnapshotID: snap.ID,
		Kind: "port.opened", Severity: models.SeverityHigh, Title: "Port opened", Detail: "443", CreatedAt: t0,
	}}
	_, _, err = s.CommitHostAnalysisWithEvidence(ctx, ws, host.ID, 0, models.OriginSnapshot, snap.ID, false, true, analysisFindings, drift, t0.Add(time.Minute))
	mustErrIs(t, err, store.ErrStaleRevision)
	persisted, committedHost, err := s.CommitHostAnalysisWithEvidence(ctx, ws, host.ID, 1, models.OriginSnapshot, snap.ID, false, true, analysisFindings, drift, t0.Add(time.Minute))
	mustNoErr(t, err)
	if len(persisted) != 1 || persisted[0].Fingerprint != "fp-ssh" || persisted[0].Status != models.FindingStatusOpen {
		t.Fatalf("persisted findings %+v", persisted)
	}
	if committedHost == nil || committedHost.FindingCounts.Critical != 1 {
		t.Fatalf("committed host %+v", committedHost)
	}
	reloadedHost, err := s.GetHost(ctx, ws, host.ID)
	mustNoErr(t, err)
	if reloadedHost.FindingCounts.Critical != 1 || reloadedHost.PostureScore != committedHost.PostureScore {
		t.Fatalf("host posture not persisted %+v", reloadedHost)
	}
	driftEvents, err := s.ListDriftEvents(ctx, ws, host.ID, 10)
	mustNoErr(t, err)
	if len(driftEvents) != 1 || driftEvents[0].Kind != "port.opened" {
		t.Fatalf("drift events %+v", driftEvents)
	}
	meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, snap.ID)
	mustNoErr(t, err)
	if meta.HostID != host.ID || meta.EvidenceEpoch != "epoch-1" || !meta.OSVOutcomeRecorded || meta.OSVFailed ||
		!meta.CollectedAtPresent || !strings.Contains(meta.CollectorsJSON, `"status":"complete"`) {
		t.Fatalf("snapshot evidence meta %+v", meta)
	}
}

func TestPostgresFindingsSuppressionsDriftAndSignals(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	t0 := time.Unix(1200, 0).UTC()

	for _, h := range []models.Host{
		{ID: "host-1", WorkspaceID: ws, Hostname: "host-1.example", CreatedAt: t0, Revision: 1},
		{ID: "host-2", WorkspaceID: ws, Hostname: "host-2.example", CreatedAt: t0, Revision: 1},
	} {
		mustNoErr(t, s.UpsertHost(ctx, h))
	}
	tags, err := s.SetHostTags(ctx, ws, "host-1", map[string]string{"env": "prod", "team": "sec"}, t0)
	mustNoErr(t, err)
	if tags["env"] != "prod" || tags["team"] != "sec" {
		t.Fatalf("host tags %+v", tags)
	}

	host1Findings := []models.Finding{
		{ID: "fnd-cve", Fingerprint: "fp-cve", RuleID: "cve-pkg", Category: models.CategoryCVE, Severity: models.SeverityCritical,
			Title: "Critical OpenSSL flaw", Description: "OpenSSL vulnerability", Evidence: map[string]any{"package_name": "openssl"}, KEV: true, CVEIDs: []string{"CVE-2024-0001"}},
		{ID: "fnd-ssh", Fingerprint: "fp-ssh", RuleID: "ssh-root-login", Category: models.CategorySSH, Severity: models.SeverityHigh,
			Title: "Root login permitted", Description: "sshd allows root"},
		{ID: "fnd-100pct", Fingerprint: "fp-percent", RuleID: "exp-public-port", Category: models.CategoryExposure, Severity: models.SeverityHigh,
			Title: "Literal 100% exposed", Description: "port exposure"},
		{ID: "fnd-under", Fingerprint: "fp-under", RuleID: "exp-public-port", Category: models.CategoryExposure, Severity: models.SeverityMedium,
			Title: "Underscore package", Description: "a_b package"},
		{ID: "fnd-axb", Fingerprint: "fp-axb", RuleID: "exp-public-port", Category: models.CategoryExposure, Severity: models.SeverityLow,
			Title: "axb marker", Description: "axb text"},
		{ID: "fnd-1000", Fingerprint: "fp-1000", RuleID: "exp-public-port", Category: models.CategoryExposure, Severity: models.SeverityLow,
			Title: "1000 units", Description: "many units"},
	}
	upserted, err := s.UpsertFindings(ctx, ws, "host-1", host1Findings, t0)
	mustNoErr(t, err)
	if len(upserted) != len(host1Findings) {
		t.Fatalf("upserted findings len=%d", len(upserted))
	}
	sshFinding := upserted[1]
	logFinding := models.Finding{ID: "fnd-log", Fingerprint: "fp-log", RuleID: "logs-ssh-bruteforce", Category: models.CategoryLogs,
		Severity: models.SeverityHigh, Title: "SSH brute force", Description: "many failures"}
	host2Finding := models.Finding{ID: "fnd-h2", Fingerprint: "fp-h2", RuleID: "ssh-password-auth", Category: models.CategorySSH,
		Severity: models.SeverityMedium, Title: "Host two password auth", Description: "password login"}
	replaced, err := s.ReplaceHostFindings(ctx, ws, "host-2", []models.Finding{logFinding, host2Finding}, t0)
	mustNoErr(t, err)
	if len(replaced) != 2 {
		t.Fatalf("replaced findings len=%d", len(replaced))
	}
	replaced, err = s.ReplaceHostFindings(ctx, ws, "host-2", []models.Finding{logFinding}, t0)
	mustNoErr(t, err)
	if len(replaced) != 1 {
		t.Fatalf("second replace len=%d", len(replaced))
	}
	gotH2, err := s.GetFinding(ctx, ws, "fnd-h2")
	mustNoErr(t, err)
	if gotH2.Status != models.FindingStatusResolved || gotH2.ResolvedAt == nil {
		t.Fatalf("stale finding not resolved %+v", gotH2)
	}

	byQuery, err := s.ListFindings(ctx, ws, store.FindingFilter{Query: "100%"})
	mustNoErr(t, err)
	if len(byQuery) != 1 || byQuery[0].Fingerprint != "fp-percent" {
		t.Fatalf("query 100%% %+v", byQuery)
	}
	byQuery, err = s.ListFindings(ctx, ws, store.FindingFilter{Query: "a_b"})
	mustNoErr(t, err)
	if len(byQuery) != 1 || byQuery[0].Fingerprint != "fp-under" {
		t.Fatalf("query a_b %+v", byQuery)
	}
	bySeverity, err := s.ListFindings(ctx, ws, store.FindingFilter{Severity: models.SeverityHigh, Status: models.FindingStatusOpen})
	mustNoErr(t, err)
	if len(bySeverity) != 3 {
		t.Fatalf("severity high open len=%d %+v", len(bySeverity), bySeverity)
	}
	byCategory, err := s.ListFindings(ctx, ws, store.FindingFilter{Category: models.CategorySSH, Status: models.FindingStatusOpen})
	mustNoErr(t, err)
	if len(byCategory) != 1 || byCategory[0].Fingerprint != "fp-ssh" {
		t.Fatalf("category ssh open %+v", byCategory)
	}
	byTags, err := s.ListFindings(ctx, ws, store.FindingFilter{Tags: map[string]string{"env": "prod", "team": "sec"}, Status: models.FindingStatusOpen})
	mustNoErr(t, err)
	if len(byTags) != 6 {
		t.Fatalf("tag filtered len=%d", len(byTags))
	}
	byTags, err = s.ListFindings(ctx, ws, store.FindingFilter{Tags: map[string]string{"env": "staging"}})
	mustNoErr(t, err)
	if len(byTags) != 0 {
		t.Fatalf("tag staging len=%d", len(byTags))
	}
	overview, err := s.GetFleetFindingOverview(ctx, ws, store.FindingFilter{}, 5)
	mustNoErr(t, err)
	if overview.Counts.Critical != 1 || overview.Counts.High != 3 || overview.Counts.Medium != 1 || overview.Counts.Low != 2 ||
		len(overview.TopToxicFindings) == 0 || overview.TopToxicFindings[0].Fingerprint != "fp-cve" {
		t.Fatalf("overview %+v", overview)
	}

	// Suppressions
	mustNoErr(t, s.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-1", WorkspaceID: ws, HostID: "host-1", Fingerprint: "fp-ssh",
		Reason: "accepted risk", CreatedBy: "alice", CreatedAt: t0,
	}))
	sups, err := s.ListSuppressions(ctx, ws)
	mustNoErr(t, err)
	if len(sups) != 1 || sups[0].ID != "sup-1" {
		t.Fatalf("suppressions %+v", sups)
	}
	suppressedFinding, err := s.GetFinding(ctx, ws, sshFinding.ID)
	mustNoErr(t, err)
	if suppressedFinding.Status != models.FindingStatusSuppressed || suppressedFinding.Suppression == nil {
		t.Fatalf("suppressed finding %+v", suppressedFinding)
	}
	supList, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusSuppressed})
	mustNoErr(t, err)
	if len(supList) != 1 || supList[0].Fingerprint != "fp-ssh" {
		t.Fatalf("suppressed list %+v", supList)
	}
	mustNoErr(t, s.DeleteSuppressionByFingerprint(ctx, ws, "fp-ssh"))
	sups, err = s.ListSuppressions(ctx, ws)
	mustNoErr(t, err)
	if len(sups) != 0 {
		t.Fatalf("suppressions after delete %+v", sups)
	}
	reopened, err := s.GetFinding(ctx, ws, sshFinding.ID)
	mustNoErr(t, err)
	if reopened.Status != models.FindingStatusOpen || reopened.Suppression != nil {
		t.Fatalf("reopened finding %+v", reopened)
	}

	// Resolve finding and stale host findings
	resolved, resolvedHost, err := s.ResolveFinding(ctx, ws, sshFinding.ID, t0.Add(time.Minute))
	mustNoErr(t, err)
	if resolved.Status != models.FindingStatusResolved || resolved.ResolvedAt == nil || resolvedHost == nil {
		t.Fatalf("resolve finding %+v host=%+v", resolved, resolvedHost)
	}
	resolvedList, err := s.ListFindings(ctx, ws, store.FindingFilter{Status: models.FindingStatusResolved, Fingerprints: []string{"fp-ssh"}})
	mustNoErr(t, err)
	if len(resolvedList) != 1 {
		t.Fatalf("resolved list %+v", resolvedList)
	}
	staleCount, staleHost, err := s.ResolveStaleHostFindings(ctx, ws, "host-2", 1, t0, []string{"fnd-log"}, t0.Add(time.Minute), t0.Add(2*time.Minute))
	mustNoErr(t, err)
	if staleCount != 1 || staleHost == nil {
		t.Fatalf("stale resolved=%d host=%+v", staleCount, staleHost)
	}
	staleFinding, err := s.GetFinding(ctx, ws, "fnd-log")
	mustNoErr(t, err)
	if staleFinding.Status != models.FindingStatusResolved {
		t.Fatalf("stale finding status %+v", staleFinding)
	}

	// Drift events
	mustNoErr(t, s.CreateDriftEvents(ctx, []models.DriftEvent{
		{ID: "drift-1", WorkspaceID: ws, HostID: "host-1", Kind: "package.installed", Severity: models.SeverityMedium, Title: "installed", Detail: "openssl", CreatedAt: t0},
		{ID: "drift-2", WorkspaceID: ws, HostID: "host-2", Kind: "port.closed", Severity: models.SeverityLow, Title: "closed", Detail: "443", CreatedAt: t0.Add(time.Second)},
	}))
	hostDrift, err := s.ListDriftEvents(ctx, ws, "host-1", 10)
	mustNoErr(t, err)
	if len(hostDrift) != 1 || hostDrift[0].ID != "drift-1" {
		t.Fatalf("host drift %+v", hostDrift)
	}
	allDrift, err := s.ListDriftEventsByHosts(ctx, ws, []string{"host-1", "host-2"}, 10)
	mustNoErr(t, err)
	if len(allDrift) != 2 {
		t.Fatalf("drift by hosts len=%d", len(allDrift))
	}

	// Signals
	cveHead, err := s.GetSignalHead(ctx, ws, store.SignalKindCVEKEV)
	mustNoErr(t, err)
	if cveHead.HeadSeq != 1 {
		t.Fatalf("cve signal head %+v", cveHead)
	}
	cvePage, err := s.PollSignals(ctx, store.SignalQuery{WorkspaceID: ws, Kind: store.SignalKindCVEKEV, HasCursor: true, AfterSeq: 0, Limit: 10})
	mustNoErr(t, err)
	if len(cvePage.Records) != 1 || cvePage.Records[0].FindingID != "fnd-cve" || cvePage.HeadSeq != 1 || cvePage.NextSeq != 1 {
		t.Fatalf("cve signal page %+v", cvePage)
	}
	emptyPage, err := s.PollSignals(ctx, store.SignalQuery{WorkspaceID: ws, Kind: store.SignalKindCVEKEV, Limit: 10})
	mustNoErr(t, err)
	if len(emptyPage.Records) != 0 || emptyPage.NextSeq != 1 {
		t.Fatalf("signal snapshot page %+v", emptyPage)
	}
	notifications := make(chan store.SignalNotification, 8)
	unsubscribe := s.OnSignalCommitted(func(n store.SignalNotification) { notifications <- n })
	_, err = s.UpsertFindings(ctx, ws, "host-1", []models.Finding{{
		ID: "fnd-sig", Fingerprint: "fp-sig", RuleID: "ssh-password-auth", Category: models.CategorySSH,
		Severity: models.SeverityCritical, Title: "Password auth enabled", Description: "critical ssh",
	}}, t0)
	mustNoErr(t, err)
	select {
	case n := <-notifications:
		if n.Kind != store.SignalKindFindingCritical || n.HeadSeq != 1 {
			t.Fatalf("signal notification %+v", n)
		}
	default:
		t.Fatal("missing signal notification")
	}
	unsubscribe()
	_, err = s.UpsertFindings(ctx, ws, "host-1", []models.Finding{{
		ID: "fnd-sig2", Fingerprint: "fp-sig2", RuleID: "ssh-password-auth", Category: models.CategorySSH,
		Severity: models.SeverityCritical, Title: "Password auth enabled two", Description: "critical ssh two",
	}}, t0)
	mustNoErr(t, err)
	select {
	case n := <-notifications:
		t.Fatalf("unsubscribed observer received %+v", n)
	default:
	}
	wsPage, err := s.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{WorkspaceID: ws, Kinds: []string{store.SignalKindFindingCritical}, Limit: 1})
	mustNoErr(t, err)
	if len(wsPage.Records) != 1 || !wsPage.HasMore || wsPage.NextAfterID == "" {
		t.Fatalf("workspace signal first page %+v", wsPage)
	}
	wsPage2, err := s.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{WorkspaceID: ws, Kinds: []string{store.SignalKindFindingCritical}, AfterID: wsPage.NextAfterID, MinSeverityRank: 5, Limit: 10})
	mustNoErr(t, err)
	if len(wsPage2.Records) != 1 || wsPage2.HasMore {
		t.Fatalf("workspace signal second page %+v", wsPage2)
	}
	prunedSignals, err := s.PruneExpiredSignals(ctx, t0.Add(25*time.Hour))
	mustNoErr(t, err)
	if prunedSignals != 3 {
		t.Fatalf("pruned signals=%d", prunedSignals)
	}
	afterPrune, err := s.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{WorkspaceID: ws, Limit: 10})
	mustNoErr(t, err)
	if len(afterPrune.Records) != 0 {
		t.Fatalf("signals after prune %+v", afterPrune)
	}
	head, err := s.GetSignalHead(ctx, ws, store.SignalKindFindingCritical)
	mustNoErr(t, err)
	if head.FloorSeq < 2 || head.HeadSeq != 2 {
		t.Fatalf("signal head after prune %+v", head)
	}
}

func TestPostgresCasesVerificationProofsLinksAndMaintenance(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	t0 := time.Unix(2000, 0).UTC()
	t0ms := t0.UnixMilli()
	hostID := "host-case"
	hostname := "case-host"
	host := models.Host{ID: hostID, WorkspaceID: ws, Hostname: hostname, CreatedAt: t0, Status: models.HostStatusAwaitingFirstSnapshot}
	mustNoErr(t, s.UpsertHost(ctx, host))
	evidenceMeta := &models.SnapshotEvidenceMeta{
		WorkspaceID: ws, SnapshotID: "snap-deploy", HostID: hostID, EvidenceEpoch: "epoch-deploy-1",
		CollectorsJSON: `{"host":{"status":"complete","authoritative":true}}`, CollectedAtPresent: true, CreatedMs: t0ms,
	}
	snap := models.Snapshot{ID: "snap-deploy", CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostname}}}
	updatedHost, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, host, snap, nil, nil, evidenceMeta, false, "", 0)
	mustNoErr(t, err)
	if updatedHost.Revision != 1 || updatedHost.LatestSnapshotID != "snap-deploy" {
		t.Fatalf("initial snapshot host %+v", updatedHost)
	}
	caseFinding := models.Finding{
		ID: "fnd-case-1", Fingerprint: "fp-case-1", RuleID: "ssh-root-login", Category: models.CategorySSH,
		Severity: models.SeverityHigh, Title: "Root login allowed", Description: "permit root", Evidence: map[string]any{"note": "x"},
	}
	findings, err := s.UpsertFindings(ctx, ws, hostID, []models.Finding{caseFinding}, t0)
	mustNoErr(t, err)
	if len(findings) != 1 {
		t.Fatalf("case finding len=%d", len(findings))
	}
	capturedFinding := findings[0]
	var hostRev, caseGen int64
	var latestSnapshot, verificationSnapshot string
	mustNoErr(t, s.db.QueryRowContext(ctx,
		`SELECT revision, case_generation, latest_snapshot_id, verification_snapshot_id FROM hosts WHERE workspace_id = $1 AND id = $2`, ws, hostID).
		Scan(&hostRev, &caseGen, &latestSnapshot, &verificationSnapshot))
	if hostRev != 1 || latestSnapshot != "snap-deploy" || verificationSnapshot != "" {
		t.Fatalf("host preconditions rev=%d gen=%d snap=%q verify=%q", hostRev, caseGen, latestSnapshot, verificationSnapshot)
	}
	caseMemberHash := bytes.Repeat([]byte{0x44}, 32)
	caseKey := bytes.Repeat([]byte{0x45}, 32)
	targetHash := bytes.Repeat([]byte{0x46}, 32)
	mustNoErr(t, s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: hostID, ExpectedCaseGeneration: caseGen, ExpectedHostRevision: hostRev,
		ExpectedSnapshotID: "snap-deploy", NowMs: t0ms,
		UpsertCases: []models.Case{{
			WorkspaceID: ws, ID: "case-1", HostID: hostID, CaseKey: caseKey, Kind: models.CaseKindSSH,
			Target: models.CaseTarget{Kind: models.CaseKindSSH, Fingerprint: "fp-case-1"}, State: models.CaseStateOpen,
			Severity: models.SeverityHigh, MemberHash: caseMemberHash, CreatedMs: t0ms, LastSeenMs: t0ms,
		}},
		CaseFindings: map[string][]models.CaseFinding{"case-1": {{
			WorkspaceID: ws, CaseID: "case-1", FindingID: capturedFinding.ID, Fingerprint: "fp-case-1",
			RuleID: "ssh-root-login", Category: models.CategorySSH, TargetHash: targetHash,
			FirstSeenMs: t0ms, LastSeenMs: t0ms, Active: true,
		}}},
	}))
	cases, err := s.ListCases(ctx, ws, store.CaseFilter{HostID: hostID})
	mustNoErr(t, err)
	if len(cases) != 1 || cases[0].ID != "case-1" || cases[0].Version != 1 || cases[0].ActiveFindingCount != 1 {
		t.Fatalf("cases %+v", cases)
	}
	gotCase, err := s.GetCase(ctx, ws, "case-1")
	mustNoErr(t, err)
	if gotCase.State != models.CaseStateOpen || gotCase.Kind != models.CaseKindSSH || !bytes.Equal(gotCase.MemberHash, caseMemberHash) {
		t.Fatalf("case %+v", gotCase)
	}
	hostCases, err := s.ListHostCases(ctx, ws, hostID, false)
	mustNoErr(t, err)
	if len(hostCases) != 1 {
		t.Fatalf("host cases len=%d", len(hostCases))
	}
	links, err := s.ListCaseFindings(ctx, ws, "case-1", true)
	mustNoErr(t, err)
	if len(links) != 1 || links[0].FindingID != capturedFinding.ID || !links[0].Active {
		t.Fatalf("case findings %+v", links)
	}
	openFindings, err := s.LoadOpenCaseFindings(ctx, ws, "case-1")
	mustNoErr(t, err)
	if openFindings.ActiveLinkCount != 1 || len(openFindings.Findings) != 1 || openFindings.MaxSeverity != models.SeverityHigh {
		t.Fatalf("open case findings %+v", openFindings)
	}
	activeCases, err := s.GetActiveCasesForFindings(ctx, ws, []string{capturedFinding.ID})
	mustNoErr(t, err)
	if activeCases[capturedFinding.ID].ID != "case-1" {
		t.Fatalf("active cases %+v", activeCases)
	}

	ackCase, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case-1", ExpectedCaseVersion: 1, Actor: "alice", NowMs: t0ms + 1000,
	})
	mustNoErr(t, err)
	if ackCase.State != models.CaseStateInvestigating || ackCase.AcknowledgedBy != "alice" || ackCase.Version != 2 {
		t.Fatalf("ack case %+v", ackCase)
	}
	channelState, err := s.SetCaseChannelDesiredActionWithOutbox(ctx, ws, "case-1", "slack", "acknowledge", "dedup-slack-1", t0ms+1500,
		&models.DeliveryOutboxItem{ID: "dlv-chan-1", WorkspaceID: ws, Kind: models.DeliveryKindCaseWebhook, DedupeKey: "case-chan:dedup-slack-1", PayloadJSON: `{"case_id":"case-1"}`})
	mustNoErr(t, err)
	if channelState.DesiredAction != "acknowledge" || channelState.DedupKey != "dedup-slack-1" {
		t.Fatalf("channel state %+v", channelState)
	}
	hasOutbox, err := s.HasDeliveryDedupeKey(ctx, ws, "case-chan:dedup-slack-1")
	mustNoErr(t, err)
	if !hasOutbox {
		t.Fatal("channel outbox item missing")
	}

	requestHash1 := bytes.Repeat([]byte{0x51}, 32)
	proposed := models.CaseChange{
		ID: "chg-proposed", IdempotencyKey: "idem-proposed", RequestHash: requestHash1, Kind: models.CaseChangeKindCommit,
		RepositoryRef: "org/repo", ChangeRef: "refs/heads/main", CommitDigest: "sha1:" + strings.Repeat("a", 40),
		Phase: models.CaseChangePhaseProposed, ActorKind: "user", ActorID: "alice", CreatedMs: t0ms + 2000,
	}
	changeRes, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case-1", ExpectedCaseVersion: 2, ExpectedCaseGeneration: caseGen,
		Change: proposed, NowMs: t0ms + 2000,
	})
	mustNoErr(t, err)
	if changeRes.IdempotentHit || changeRes.Case.State != models.CaseStateChangeProposed || changeRes.Case.Version != 3 || changeRes.EvidenceEpoch != "" {
		t.Fatalf("proposed change %+v", changeRes)
	}
	changeHit, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case-1", ExpectedCaseVersion: 2, ExpectedCaseGeneration: caseGen,
		Change: proposed, NowMs: t0ms + 2100,
	})
	mustNoErr(t, err)
	if !changeHit.IdempotentHit || changeHit.Change.ID != "chg-proposed" || changeHit.Case.Version != 3 {
		t.Fatalf("idempotent change %+v", changeHit)
	}
	conflictChange := proposed
	conflictChange.RequestHash = bytes.Repeat([]byte{0x52}, 32)
	_, err = s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case-1", ExpectedCaseVersion: 2, ExpectedCaseGeneration: caseGen,
		Change: conflictChange, NowMs: t0ms + 2200,
	})
	mustErrIs(t, err, store.ErrIdempotencyConflict)

	predicateVersion := 1
	deploymentRevision := int64(1)
	frozenJSON, err := json.Marshal(models.FrozenPredicateSet{
		Version: 1, CaseKind: models.CaseKindSSH,
		Predicates: []models.FrozenPredicate{{
			ID: "pred-ssh-1", Family: "ssh", FindingID: capturedFinding.ID,
			SSH: &models.SSHPredicateSpec{Directive: "PermitRootLogin", Expected: "no"},
		}},
	})
	mustNoErr(t, err)
	deployedChange := models.CaseChange{
		ID: "chg-deployed", IdempotencyKey: "idem-deployed", RequestHash: bytes.Repeat([]byte{0x53}, 32),
		Kind: models.CaseChangeKindCommit, RepositoryRef: "org/repo", ChangeRef: "refs/heads/main",
		CommitDigest: "sha1:" + strings.Repeat("b", 40), Phase: models.CaseChangePhaseDeployed,
		ActorKind: "user", ActorID: "alice", CreatedMs: t0ms + 2500, DeploymentRevision: &deploymentRevision,
		BaselineSnapshotID: "snap-deploy", BaselineMemberHash: caseMemberHash, PredicateVersion: &predicateVersion,
		PredicatesJSON: string(frozenJSON),
	}
	deployedRes, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case-1", ExpectedCaseVersion: 3, ExpectedCaseGeneration: caseGen,
		Change: deployedChange, NewEvidenceEpoch: "epoch-deployed", NowMs: t0ms + 2500,
	})
	mustNoErr(t, err)
	if deployedRes.Case.State != models.CaseStateDeployed || deployedRes.Case.ActiveChangeID != "chg-deployed" ||
		deployedRes.Case.Version != 4 || deployedRes.EvidenceEpoch != "epoch-deployed" {
		t.Fatalf("deployed change %+v", deployedRes)
	}

	verifyTime := t0.Add(2 * time.Second)
	verifyMeta := &models.SnapshotEvidenceMeta{
		WorkspaceID: ws, SnapshotID: "snap-verify", HostID: hostID, EvidenceEpoch: "epoch-deployed",
		CollectorsJSON: `{"host":{"status":"complete","authoritative":true}}`, CollectedAtPresent: true, CreatedMs: verifyTime.UnixMilli(),
	}
	verifySnap := models.Snapshot{ID: "snap-verify", CollectedAt: verifyTime, CreatedAt: verifyTime, Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostname}}}
	updatedHost2, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: hostname}, verifySnap, nil, nil, verifyMeta, false, "", 0)
	mustNoErr(t, err)
	if updatedHost2.Revision != 2 || updatedHost2.LatestSnapshotID != "snap-verify" {
		t.Fatalf("verify snapshot host %+v", updatedHost2)
	}
	commitNow := t0.Add(3 * time.Second)
	_, committedVerifyHost, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, 2, models.OriginSnapshot, "snap-verify", false, true,
		[]models.Finding{capturedFinding}, nil, commitNow)
	mustNoErr(t, err)
	if committedVerifyHost == nil || committedVerifyHost.FindingCounts.High != 1 {
		t.Fatalf("verification host %+v", committedVerifyHost)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, err)
	evidenceHash := bytes.Repeat([]byte{0x47}, 32)
	observedMs := t0.Add(1500 * time.Millisecond).UnixMilli()
	verifiedMs := commitNow.UnixMilli()
	payload := proof.Payload{
		Schema: proof.SchemaVersion, WorkspaceID: ws, CaseID: "case-1", ChangeID: "chg-deployed", HostID: hostID,
		SnapshotID: "snap-verify", HostRevision: 2, MemberHash: "sha256:" + hex.EncodeToString(caseMemberHash),
		EvidenceHash: "sha256:" + hex.EncodeToString(evidenceHash), PredicateVersion: 1,
		VerifierVersion: "vulnfrog-verifier/1.0", ObservedAtMs: observedMs, VerifiedAtMs: verifiedMs,
		GovernanceEventID: "evt-verify-1", Result: "passed",
		Predicates: []proof.PredicateResult{{
			ID: "pred-ssh-1", Family: "ssh", Status: "passed",
			EvidenceRefs: []proof.EvidenceRef{{Kind: "config", Collector: "ssh", ID: "sshd", Hash: "sha256:" + hex.EncodeToString(evidenceHash)}},
		}},
	}
	signed, err := proof.Sign(payload, priv)
	mustNoErr(t, err)
	closureJSON, err := json.Marshal([]models.CaseProofClosureFinding{{
		FindingID: capturedFinding.ID, Fingerprint: capturedFinding.Fingerprint, RuleID: capturedFinding.RuleID,
		Category: capturedFinding.Category, Title: capturedFinding.Title, Severity: capturedFinding.Severity,
		FirstSeenAt: t0, HostID: hostID, Hostname: hostname,
	}})
	mustNoErr(t, err)
	proofModel := models.CaseProof{
		WorkspaceID: ws, ID: "proof-1", CaseID: "case-1", ChangeID: "chg-deployed", SnapshotID: "snap-verify",
		HostRevision: 2, PredicateVersion: 1, VerifierVersion: "vulnfrog-verifier/1.0",
		ObservedMs: observedMs, VerifiedMs: verifiedMs, MemberHash: caseMemberHash, EvidenceHash: evidenceHash,
		PayloadJSON: signed.PayloadJSON, PayloadHash: signed.PayloadHash[:], SignatureDER: signed.SignatureDER,
		SigningKeyID: signed.SigningKeyID, GovernanceEventID: "evt-verify-1", ClosureFindingsJSON: string(closureJSON),
	}
	commitRes, err := s.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
		WorkspaceID: ws, SigningPublicKey: &priv.PublicKey, CaseID: "case-1", ExpectedCaseVersion: 4,
		ExpectedHostRev: 2, ExpectedSnapshotID: "snap-verify", ExpectedChangeID: "chg-deployed",
		ExpectedCaseGeneration: caseGen, ExpectedEvidenceEpoch: "epoch-deployed", ExpectedMemberHash: caseMemberHash,
		Proof: proofModel, GovernanceAudit: governanceAuditParams(ws, "evt-verify-1", commitNow),
		AutoClose: false, NowMs: verifiedMs,
	})
	mustNoErr(t, err)
	if commitRes.Case.State != models.CaseStateVerified || commitRes.Case.Version != 5 ||
		commitRes.Proof.GovernanceSeq <= 0 || len(commitRes.Proof.GovernanceEntryHash) != 32 ||
		commitRes.GovernanceEntry.EventID != "evt-verify-1" {
		t.Fatalf("commit verification %+v", commitRes)
	}
	chainEntry, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "evt-verify-1")
	mustNoErr(t, err)
	if chainEntry.Seq != commitRes.GovernanceEntry.Seq || !bytes.Equal(chainEntry.EntryHash, commitRes.Proof.GovernanceEntryHash) {
		t.Fatal("verification governance chain mismatch")
	}
	caseProofs, err := s.ListCaseProofs(ctx, ws, "case-1")
	mustNoErr(t, err)
	if len(caseProofs) != 1 || caseProofs[0].ID != "proof-1" || caseProofs[0].VerifiedMs != verifiedMs ||
		!bytes.Equal(caseProofs[0].PayloadHash, signed.PayloadHash[:]) || caseProofs[0].SigningKeyID != signed.SigningKeyID {
		t.Fatalf("case proofs %+v", caseProofs)
	}
	wsProofs, err := s.ListWorkspaceVerifiedProofs(ctx, ws, 10)
	mustNoErr(t, err)
	if len(wsProofs) != 1 || wsProofs[0].ID != "proof-1" {
		t.Fatalf("workspace proofs %+v", wsProofs)
	}
	page, err := s.ListWorkspaceVerifiedProofsPage(ctx, ws, 0, "", 10)
	mustNoErr(t, err)
	if len(page) != 1 || page[0].ID != "proof-1" {
		t.Fatalf("proof page %+v", page)
	}
	pageAfter, err := s.ListWorkspaceVerifiedProofsPage(ctx, ws, verifiedMs, "proof-1", 10)
	mustNoErr(t, err)
	if len(pageAfter) != 0 {
		t.Fatalf("proof page after cursor %+v", pageAfter)
	}
	for _, query := range []string{
		`UPDATE case_proofs SET verified_ms = verified_ms + 1 WHERE workspace_id = '` + ws + `' AND id = 'proof-1'`,
		`DELETE FROM case_proofs WHERE workspace_id = '` + ws + `' AND id = 'proof-1'`,
	} {
		_, err := s.db.ExecContext(ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "P0001" {
			t.Fatalf("proof mutation allowed for %s: %v", query, err)
		}
	}

	// External links
	mustNoErr(t, s.CreateCaseExternalLink(ctx, models.CaseExternalLink{
		ID: "link-1", WorkspaceID: ws, CaseID: "case-1", Provider: "github", ExternalID: "#42",
		ExternalURL: "https://example.com/issues/42", Title: "Issue", Status: "open",
		Metadata: map[string]string{"repo": "org/repo"}, CreatedBy: "alice", CreatedAt: t0, UpdatedAt: t0,
	}))
	link, err := s.GetCaseExternalLink(ctx, ws, "case-1", "link-1")
	mustNoErr(t, err)
	if link.Provider != "github" || link.Metadata["repo"] != "org/repo" {
		t.Fatalf("external link %+v", link)
	}
	linkList, err := s.ListCaseExternalLinks(ctx, ws, "case-1")
	mustNoErr(t, err)
	if len(linkList) != 1 {
		t.Fatalf("external links len=%d", len(linkList))
	}
	mustNoErr(t, s.DeleteCaseExternalLink(ctx, ws, "case-1", "link-1"))
	_, err = s.GetCaseExternalLink(ctx, ws, "case-1", "link-1")
	mustErrIs(t, err, store.ErrNotFound)

	// Maintenance windows
	winBase := t0.Add(10 * time.Second).UnixMilli()
	mustNoErr(t, s.CreateMaintenanceWindow(ctx, models.MaintenanceWindow{
		WorkspaceID: ws, ID: "win-1", Scope: models.MaintenanceScopeWorkspace,
		StartsMs: winBase - 60000, EndsMs: winBase + 3600000, Reason: "upgrade", CreatedBy: "alice", CreatedMs: winBase,
	}))
	mustNoErr(t, s.CreateMaintenanceWindow(ctx, models.MaintenanceWindow{
		WorkspaceID: ws, ID: "win-2", Scope: models.MaintenanceScopeHost, HostID: hostID,
		StartsMs: winBase + 7200000, EndsMs: winBase + 10800000, Reason: "planned", CreatedBy: "alice", CreatedMs: winBase,
	}))
	windows, err := s.ListMaintenanceWindows(ctx, ws, false)
	mustNoErr(t, err)
	if len(windows) != 2 {
		t.Fatalf("maintenance windows len=%d", len(windows))
	}
	activeWindows, err := s.ListActiveMaintenanceWindows(ctx, ws, time.UnixMilli(winBase))
	mustNoErr(t, err)
	if len(activeWindows) != 1 || activeWindows[0].ID != "win-1" {
		t.Fatalf("active windows %+v", activeWindows)
	}
	mustNoErr(t, s.CancelMaintenanceWindow(ctx, ws, "win-1", time.UnixMilli(winBase+1000)))
	cancelledWin, err := s.GetMaintenanceWindow(ctx, ws, "win-1")
	mustNoErr(t, err)
	if cancelledWin.CancelledMs == nil {
		t.Fatal("maintenance window not cancelled")
	}
	activeWindows, err = s.ListActiveMaintenanceWindows(ctx, ws, time.UnixMilli(winBase))
	mustNoErr(t, err)
	if len(activeWindows) != 0 {
		t.Fatalf("active windows after cancel %+v", activeWindows)
	}
	windows, err = s.ListMaintenanceWindows(ctx, ws, false)
	mustNoErr(t, err)
	if len(windows) != 1 || windows[0].ID != "win-2" {
		t.Fatalf("windows excluding cancelled %+v", windows)
	}
	windows, err = s.ListMaintenanceWindows(ctx, ws, true)
	mustNoErr(t, err)
	if len(windows) != 2 {
		t.Fatalf("windows including cancelled len=%d", len(windows))
	}

	// Snapshot evidence metadata maintenance
	saveMeta := models.SnapshotEvidenceMeta{
		WorkspaceID: ws, SnapshotID: "snap-deploy", HostID: hostID, EvidenceEpoch: "epoch-meta",
		CollectorsJSON:     `{"packages":{"status":"partial","authoritative":false}}`,
		CollectedAtPresent: true, CreatedMs: t0ms,
	}
	mustNoErr(t, s.SaveSnapshotEvidenceMeta(ctx, saveMeta))
	mustNoErr(t, s.UpdateSnapshotEvidenceOSVFailed(ctx, ws, "snap-deploy", true))
	gotMeta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap-deploy")
	mustNoErr(t, err)
	if gotMeta.EvidenceEpoch != "epoch-meta" || !gotMeta.OSVFailed || !gotMeta.OSVOutcomeRecorded ||
		!strings.Contains(gotMeta.CollectorsJSON, `"partial"`) || !gotMeta.CollectedAtPresent {
		t.Fatalf("saved evidence meta %+v", gotMeta)
	}
	err = s.UpdateSnapshotEvidenceOSVFailed(ctx, ws, "missing-snapshot", true)
	mustErrIs(t, err, store.ErrNotFound)
}

func TestPostgresAuthRBACOAuthSessionsAndPairings(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	base := time.Now().UTC().Truncate(time.Microsecond)

	owner := models.User{ID: "usr-owner", Email: "owner@example.com", PasswordHash: "hash-owner", Role: models.SystemRoleOwner, CreatedAt: base}
	mustNoErr(t, s.BootstrapInitialAdmin(ctx, ws, owner))
	mustErrIs(t, s.BootstrapInitialAdmin(ctx, ws, models.User{ID: "usr-owner2", Email: "owner2@example.com", Role: models.SystemRoleOwner}), store.ErrAlreadyInitialized)
	countUsers, err := s.CountUsers(ctx, ws)
	mustNoErr(t, err)
	if countUsers != 1 {
		t.Fatalf("user count=%d", countUsers)
	}

	oidcUser, err := s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: ws, Issuer: "https://idp.example/", Subject: "sub-1", Email: "OIDC@Example.com",
		EmailVerified: true, RoleName: models.SystemRoleMember, AutoProvision: true, NewUserID: "usr-oidc", Now: base,
	})
	mustNoErr(t, err)
	if !oidcUser.Provisioned || oidcUser.User.ID != "usr-oidc" || oidcUser.User.Email != "oidc@example.com" || oidcUser.User.OIDCIssuer != "https://idp.example" {
		t.Fatalf("oidc provision %+v", oidcUser)
	}
	oidcAgain, err := s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: ws, Issuer: "https://idp.example", Subject: "sub-1", Email: "oidc@example.com",
		EmailVerified: true, RoleName: models.SystemRoleMember, AutoProvision: false, Now: base,
	})
	mustNoErr(t, err)
	if oidcAgain.Provisioned || oidcAgain.User.ID != "usr-oidc" {
		t.Fatalf("oidc reconcile existing %+v", oidcAgain)
	}
	_, err = s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: ws, Issuer: "https://idp.example", Subject: "missing", Email: "missing@example.com",
		EmailVerified: true, RoleName: models.SystemRoleMember, AutoProvision: false, Now: base,
	})
	mustErrIs(t, err, store.ErrOIDCUserNotProvisioned)
	byOIDC, err := s.GetUserByOIDCIdentity(ctx, "https://idp.example", "sub-1")
	mustNoErr(t, err)
	if byOIDC.ID != "usr-oidc" {
		t.Fatalf("oidc lookup %+v", byOIDC)
	}

	// API keys, sessions, enrollment tokens
	mustNoErr(t, s.CreateAPIKey(ctx, models.APIKey{
		ID: "key-1", WorkspaceID: ws, UserID: owner.ID, Name: "ci", KeyHash: "kh-1", KeyPrefix: "vf_abc",
		Scopes: []string{"read"}, CreatedAt: base,
	}))
	apiKey, err := s.GetAPIKeyByHash(ctx, "kh-1")
	mustNoErr(t, err)
	if apiKey.ID != "key-1" || len(apiKey.Scopes) != 1 || apiKey.LastUsedAt != nil {
		t.Fatalf("api key %+v", apiKey)
	}
	mustNoErr(t, s.TouchAPIKey(ctx, ws, "key-1", base.Add(time.Minute)))
	apiKey, err = s.GetAPIKeyByHash(ctx, "kh-1")
	mustNoErr(t, err)
	if apiKey.LastUsedAt == nil || !apiKey.LastUsedAt.Equal(base.Add(time.Minute)) {
		t.Fatalf("touched api key %+v", apiKey)
	}
	keys, err := s.ListAPIKeys(ctx, ws)
	mustNoErr(t, err)
	if len(keys) != 1 {
		t.Fatalf("api keys len=%d", len(keys))
	}
	mustNoErr(t, s.DeleteAPIKey(ctx, ws, "key-1"))
	_, err = s.GetAPIKeyByHash(ctx, "kh-1")
	mustErrIs(t, err, store.ErrNotFound)

	mustNoErr(t, s.CreateAuthSession(ctx, models.AuthSession{
		ID: "sess-1", UserID: owner.ID, WorkspaceID: ws, WorkspaceBound: true, CreatedAt: base, ExpiresAt: base.Add(time.Hour),
	}))
	sess, err := s.GetAuthSession(ctx, "sess-1")
	mustNoErr(t, err)
	if sess.UserID != owner.ID || !sess.WorkspaceBound || sess.RevokedAt != nil {
		t.Fatalf("auth session %+v", sess)
	}
	mustNoErr(t, s.RevokeAuthSession(ctx, "sess-1", base.Add(time.Minute)))
	sess, err = s.GetAuthSession(ctx, "sess-1")
	mustNoErr(t, err)
	if sess.RevokedAt == nil {
		t.Fatal("session not revoked")
	}
	mustNoErr(t, s.CreateAuthSession(ctx, models.AuthSession{ID: "sess-exp", UserID: owner.ID, WorkspaceID: ws, CreatedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(-time.Hour)}))
	oldRevoked := base.Add(-25 * time.Hour)
	mustNoErr(t, s.CreateAuthSession(ctx, models.AuthSession{ID: "sess-rev", UserID: owner.ID, WorkspaceID: ws, CreatedAt: base.Add(-26 * time.Hour), ExpiresAt: base.Add(time.Hour), RevokedAt: &oldRevoked}))
	mustNoErr(t, s.PruneAuthSessions(ctx, base))
	_, err = s.GetAuthSession(ctx, "sess-exp")
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetAuthSession(ctx, "sess-rev")
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetAuthSession(ctx, "sess-1")
	mustNoErr(t, err)

	mustNoErr(t, s.CreateEnrollmentToken(ctx, models.EnrollmentToken{
		ID: "enr-1", WorkspaceID: ws, Label: "batch", TokenHash: "eth-1", TokenPrefix: "vf_", ExpiresAt: base.Add(time.Hour), CreatedAt: base,
	}))
	enrToken, err := s.GetEnrollmentTokenByHash(ctx, "eth-1")
	mustNoErr(t, err)
	if enrToken.ID != "enr-1" || enrToken.UsedAt != nil {
		t.Fatalf("enrollment token %+v", enrToken)
	}
	mustNoErr(t, s.MarkEnrollmentTokenUsed(ctx, ws, "enr-1", "host-enr", base.Add(2*time.Minute)))
	enrToken, err = s.GetEnrollmentTokenByHash(ctx, "eth-1")
	mustNoErr(t, err)
	if enrToken.UsedAt == nil || enrToken.UsedByHost != "host-enr" {
		t.Fatalf("used enrollment token %+v", enrToken)
	}
	mustErrIs(t, s.MarkEnrollmentTokenUsed(ctx, ws, "enr-1", "host-other", base.Add(3*time.Minute)), store.ErrConflict)
	enrList, err := s.ListEnrollmentTokens(ctx, ws)
	mustNoErr(t, err)
	if len(enrList) != 1 {
		t.Fatalf("enrollment tokens len=%d", len(enrList))
	}

	// RBAC
	mustNoErr(t, s.CreateAuthSession(ctx, models.AuthSession{
		ID: "sess-owner", UserID: owner.ID, WorkspaceID: ws, WorkspaceBound: true, CreatedAt: base, ExpiresAt: base.Add(time.Hour),
	}))
	actor := store.MutationActor{Kind: store.MutationActorUser, ID: owner.ID, SessionID: "sess-owner", UserID: owner.ID, WorkspaceID: ws}
	auditorRole, err := s.CreateWorkspaceRoleAuthorized(ctx, actor, models.WorkspaceRole{
		WorkspaceID: ws, Name: "auditor", Description: "read audit", Permissions: []string{models.PermHostsRead, models.PermFindingsRead},
	})
	mustNoErr(t, err)
	if auditorRole.ID == "" || auditorRole.IsSystem || len(auditorRole.Permissions) != 2 {
		t.Fatalf("auditor role %+v", auditorRole)
	}
	_, err = s.CreateWorkspaceRoleAuthorized(ctx, actor, models.WorkspaceRole{WorkspaceID: ws, Name: "owner", Permissions: []string{models.PermHostsRead}})
	mustErrIs(t, err, store.ErrConflict)
	invite, err := s.CreateWorkspaceInviteAuthorized(ctx, actor, models.WorkspaceInvite{
		WorkspaceID: ws, Email: "invitee@example.com", RoleID: auditorRole.ID, TokenHash: "inv-hash-1",
		TokenPrefix: "vf_inv", InvitedBy: owner.ID, ExpiresAt: base.Add(24 * time.Hour),
	})
	mustNoErr(t, err)
	if invite.ID == "" || invite.RoleName != "auditor" {
		t.Fatalf("invite %+v", invite)
	}
	expandedPerms := []string{models.PermHostsRead, models.PermFindingsRead, models.PermMembersRead}
	_, err = s.UpdateWorkspaceRoleAuthorized(ctx, actor, ws, auditorRole.ID, store.RolePatch{Permissions: &expandedPerms})
	mustErrIs(t, err, store.ErrRoleHasPendingInvites)
	mustNoErr(t, s.CreateUser(ctx, models.User{
		ID: "usr-invitee", WorkspaceID: ws, Email: "invitee@example.com", PasswordHash: "hash-invitee", Role: "auditor", CreatedAt: base,
	}))
	mustNoErr(t, s.AcceptWorkspaceInvite(ctx, invite.ID, ws, "usr-invitee", auditorRole.ID, base))
	inviteeMember, err := s.GetWorkspaceMember(ctx, ws, "usr-invitee")
	mustNoErr(t, err)
	if inviteeMember.RoleID != auditorRole.ID || inviteeMember.RoleName != "auditor" || len(inviteeMember.Permissions) != 2 {
		t.Fatalf("invitee member %+v", inviteeMember)
	}
	expandedRole, err := s.UpdateWorkspaceRoleAuthorized(ctx, actor, ws, auditorRole.ID, store.RolePatch{Description: strPtr("expanded"), Permissions: &expandedPerms})
	mustNoErr(t, err)
	if len(expandedRole.Permissions) != 3 || expandedRole.Description != "expanded" {
		t.Fatalf("expanded role %+v", expandedRole)
	}
	inv2, err := s.CreateWorkspaceInviteAuthorized(ctx, actor, models.WorkspaceInvite{
		WorkspaceID: ws, Email: "temp@example.com", RoleID: auditorRole.ID, TokenHash: "inv-hash-2",
		TokenPrefix: "vf_inv", InvitedBy: owner.ID, ExpiresAt: base.Add(time.Hour),
	})
	mustNoErr(t, err)
	mustNoErr(t, s.DeleteWorkspaceInviteAuthorized(ctx, actor, ws, inv2.ID))
	invites, err := s.ListWorkspaceInvites(ctx, ws)
	mustNoErr(t, err)
	if len(invites) != 1 || invites[0].ID != invite.ID || invites[0].AcceptedAt == nil {
		t.Fatalf("invites %+v", invites)
	}
	members, err := s.ListWorkspaceMembers(ctx, ws)
	mustNoErr(t, err)
	if len(members) < 3 {
		t.Fatalf("members len=%d", len(members))
	}
	userWorkspaces, err := s.ListUserWorkspaces(ctx, "usr-invitee")
	mustNoErr(t, err)
	if len(userWorkspaces) != 1 || userWorkspaces[0].ID != ws {
		t.Fatalf("user workspaces %+v", userWorkspaces)
	}
	mustErrIs(t, s.DeleteWorkspaceMemberAuthorized(ctx, actor, ws, owner.ID), store.ErrLastOwner)
	mustNoErr(t, s.DeleteWorkspaceMemberAuthorized(ctx, actor, ws, "usr-invitee"))
	_, err = s.GetWorkspaceMember(ctx, ws, "usr-invitee")
	mustErrIs(t, err, store.ErrNotFound)
	roles, err := s.ListWorkspaceRoles(ctx, ws)
	mustNoErr(t, err)
	if len(roles) < len(models.SystemRoleSpecs())+1 {
		t.Fatalf("roles len=%d", len(roles))
	}
	memberRole, err := s.GetWorkspaceRoleByName(ctx, ws, models.SystemRoleMember)
	mustNoErr(t, err)
	_, err = s.GetWorkspaceRole(ctx, ws, memberRole.ID)
	mustNoErr(t, err)

	// OAuth 2.1 and device flow
	staleCutoff := base.Add(-24 * time.Hour)
	for _, c := range []models.OAuthClient{
		{ClientID: "dyn-1", ClientName: "Dynamic One", RedirectURIs: []string{"http://localhost/cb"}, GrantTypes: []string{"authorization_code", "refresh_token"}, CreatedAt: base},
		{ClientID: "dyn-2", ClientName: "Dynamic Two", RedirectURIs: []string{"http://localhost/cb2"}, GrantTypes: []string{"authorization_code"}, CreatedAt: base},
	} {
		mustNoErr(t, s.RegisterDynamicOAuthClient(ctx, c, 2, staleCutoff, base))
	}
	mustErrIs(t, s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{
		ClientID: "dyn-3", ClientName: "Dynamic Three", RedirectURIs: []string{"http://localhost/cb3"},
		GrantTypes: []string{"authorization_code"}, CreatedAt: base,
	}, 2, staleCutoff, base), store.ErrOAuthClientLimitReached)
	dynClient, err := s.GetOAuthClient(ctx, "dyn-1")
	mustNoErr(t, err)
	if !dynClient.Dynamic || dynClient.ClientName != "Dynamic One" {
		t.Fatalf("dynamic client %+v", dynClient)
	}
	mustNoErr(t, s.CreateOAuthClient(ctx, models.OAuthClient{
		ClientID: "cli-1", ClientName: "CLI", RedirectURIs: []string{"http://localhost/cb"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none", CreatedAt: base,
	}))
	cfgClient, err := s.GetOAuthClient(ctx, "cli-1")
	mustNoErr(t, err)
	if cfgClient.Dynamic || cfgClient.ClientName != "CLI" {
		t.Fatalf("static client %+v", cfgClient)
	}
	mustNoErr(t, s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "code-1", ClientID: "cli-1", UserID: owner.ID, WorkspaceID: ws, RedirectURI: "http://localhost/cb",
		Scope: "read", Permissions: []string{models.PermHostsRead}, CodeChallenge: "challenge-1",
		CodeChallengeMethod: "S256", ExpiresAt: base.Add(5 * time.Minute), CreatedAt: base,
	}))
	code, err := s.GetOAuthAuthCode(ctx, "code-1")
	mustNoErr(t, err)
	if code.ClientID != "cli-1" || code.UserID != owner.ID || code.UsedAt != nil {
		t.Fatalf("auth code %+v", code)
	}
	refreshExp := base.Add(24 * time.Hour)
	tok1 := models.OAuthToken{
		ID: "tok-1", TokenHash: "th-1", RefreshTokenHash: "rh-1", ClientID: "cli-1", UserID: owner.ID,
		WorkspaceID: ws, Scope: "read", Permissions: []string{models.PermHostsRead}, ExpiresAt: base.Add(time.Hour),
		RefreshExpiresAt: &refreshExp, CreatedAt: base, FamilyID: "fam-1", AuthCodeHash: "code-1",
	}
	mustNoErr(t, s.ExchangeOAuthAuthCode(ctx, "code-1", base.Add(time.Minute), tok1))
	code, err = s.GetOAuthAuthCode(ctx, "code-1")
	mustNoErr(t, err)
	if code.UsedAt == nil {
		t.Fatal("auth code not marked used")
	}
	gotTok1, err := s.GetOAuthTokenByAccessHash(ctx, "th-1")
	mustNoErr(t, err)
	if gotTok1.ID != "tok-1" || gotTok1.FamilyID != "fam-1" || gotTok1.AuthCodeHash != "code-1" || gotTok1.RefreshTokenHash != "rh-1" {
		t.Fatalf("exchanged token %+v", gotTok1)
	}
	err = s.ExchangeOAuthAuthCode(ctx, "code-1", base.Add(2*time.Minute), models.OAuthToken{
		ID: "tok-dup", TokenHash: "th-dup", ClientID: "cli-1", UserID: owner.ID, WorkspaceID: ws,
		ExpiresAt: base.Add(time.Hour), CreatedAt: base.Add(2 * time.Minute),
	})
	mustErrIs(t, err, store.ErrConflict)

	mustNoErr(t, s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{
		DeviceCodeHash: "dc-1", UserCode: "ABCD-1234", ClientID: "cli-1", Scope: "read",
		ExpiresAt: base.Add(10 * time.Minute), CreatedAt: base, IntervalSeconds: 5,
	}))
	dc, err := s.GetOAuthDeviceCodeByUserCode(ctx, "abcd-1234")
	mustNoErr(t, err)
	if dc.DeviceCodeHash != "dc-1" || dc.Status != models.DeviceCodeStatusPending {
		t.Fatalf("device code %+v", dc)
	}
	mustNoErr(t, s.ApproveOAuthDeviceCode(ctx, "ABCD-1234", owner.ID, ws, []string{models.PermHostsRead}))
	dc, err = s.GetOAuthDeviceCodeByHash(ctx, "dc-1")
	mustNoErr(t, err)
	if dc.Status != models.DeviceCodeStatusApproved || dc.UserID != owner.ID || dc.WorkspaceID != ws {
		t.Fatalf("approved device code %+v", dc)
	}
	refreshExp2 := base.Add(24 * time.Hour)
	tok2 := models.OAuthToken{
		ID: "tok-2", TokenHash: "th-2", RefreshTokenHash: "rh-2", ClientID: "cli-1", UserID: owner.ID,
		WorkspaceID: ws, Scope: "read", Permissions: []string{models.PermHostsRead}, ExpiresAt: base.Add(time.Hour),
		RefreshExpiresAt: &refreshExp2, CreatedAt: base.Add(time.Minute), FamilyID: "fam-2",
	}
	exchangedDC, err := s.ExchangeOAuthDeviceCode(ctx, "dc-1", base.Add(time.Minute), tok2)
	mustNoErr(t, err)
	if exchangedDC.Status != models.DeviceCodeStatusConsumed {
		t.Fatalf("exchanged device code %+v", exchangedDC)
	}
	gotTok2, err := s.GetOAuthTokenByAccessHash(ctx, "th-2")
	mustNoErr(t, err)
	if gotTok2.ID != "tok-2" || gotTok2.FamilyID != "fam-2" {
		t.Fatalf("device token %+v", gotTok2)
	}
	_, err = s.ExchangeOAuthDeviceCode(ctx, "dc-1", base.Add(2*time.Minute), models.OAuthToken{
		ID: "tok-dup2", TokenHash: "th-dup2", ClientID: "cli-1", UserID: owner.ID, WorkspaceID: ws,
		ExpiresAt: base.Add(time.Hour), CreatedAt: base.Add(2 * time.Minute),
	})
	mustErrIs(t, err, store.ErrConflict)

	refreshExp2b := base.Add(48 * time.Hour)
	tok2b := models.OAuthToken{
		ID: "tok-2b", TokenHash: "th-2b", RefreshTokenHash: "rh-2b", ClientID: "cli-1", UserID: owner.ID,
		WorkspaceID: ws, Scope: "read", Permissions: []string{models.PermHostsRead}, ExpiresAt: base.Add(2 * time.Hour),
		RefreshExpiresAt: &refreshExp2b, CreatedAt: base.Add(2 * time.Minute), FamilyID: "fam-2",
	}
	mustNoErr(t, s.RotateOAuthRefreshToken(ctx, "tok-2", tok2b, base.Add(2*time.Minute)))
	oldTok, err := s.GetOAuthTokenByAccessHash(ctx, "th-2")
	mustNoErr(t, err)
	if oldTok.RevokedAt == nil {
		t.Fatal("old refresh token not revoked")
	}
	mustErrIs(t, s.RotateOAuthRefreshToken(ctx, "tok-2", models.OAuthToken{
		ID: "tok-2c", TokenHash: "th-2c", RefreshTokenHash: "rh-2c", ClientID: "cli-1", UserID: owner.ID,
		WorkspaceID: ws, ExpiresAt: base.Add(3 * time.Hour), RefreshExpiresAt: &refreshExp2b, CreatedAt: base.Add(3 * time.Minute), FamilyID: "fam-2",
	}, base.Add(3*time.Minute)), store.ErrTokenAlreadyRevoked)
	newTok, err := s.GetOAuthTokenByRefreshHash(ctx, "rh-2b")
	mustNoErr(t, err)
	if newTok.ID != "tok-2b" || newTok.RevokedAt != nil {
		t.Fatalf("rotated token %+v", newTok)
	}
	mustNoErr(t, s.RevokeOAuthTokenFamily(ctx, "fam-2", base.Add(4*time.Minute)))
	newTok, err = s.GetOAuthTokenByAccessHash(ctx, "th-2b")
	mustNoErr(t, err)
	if newTok.RevokedAt == nil {
		t.Fatal("family revocation missed rotated token")
	}

	mustNoErr(t, s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "tok-case", TokenHash: "th-case", ClientID: "cli-1", UserID: owner.ID, WorkspaceID: ws,
		Scope: "read", ExpiresAt: base.Add(time.Hour), CreatedAt: base, CaseID: "case-x",
	}))
	mustNoErr(t, s.RevokeCaseOAuthTokens(ctx, ws, "case-x", base.Add(5*time.Minute)))
	caseTok, err := s.GetOAuthTokenByAccessHash(ctx, "th-case")
	mustNoErr(t, err)
	if caseTok.RevokedAt == nil {
		t.Fatal("case oauth token not revoked")
	}

	mustNoErr(t, s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "code-exp", ClientID: "cli-1", UserID: owner.ID, WorkspaceID: ws,
		ExpiresAt: base.Add(-time.Hour), CreatedAt: base.Add(-2 * time.Hour),
	}))
	mustNoErr(t, s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{
		DeviceCodeHash: "dc-exp", UserCode: "EXPD-0000", ClientID: "cli-1", ExpiresAt: base.Add(-time.Hour), CreatedAt: base.Add(-2 * time.Hour),
	}))
	mustNoErr(t, s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "tok-old", TokenHash: "th-old", ClientID: "cli-1", UserID: owner.ID, WorkspaceID: ws,
		ExpiresAt: base.Add(-10 * 24 * time.Hour), CreatedAt: base.Add(-11 * 24 * time.Hour),
	}))
	revTime := base.Add(-10 * 24 * time.Hour)
	mustNoErr(t, s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "tok-rev", TokenHash: "th-rev", ClientID: "cli-1", UserID: owner.ID, WorkspaceID: ws,
		ExpiresAt: base.Add(24 * time.Hour), RefreshExpiresAt: &refreshExp, CreatedAt: base.Add(-11 * 24 * time.Hour), RevokedAt: &revTime,
	}))
	mustNoErr(t, s.PruneExpiredOAuthArtifacts(ctx, base.Add(30*24*time.Hour)))
	_, err = s.GetOAuthAuthCode(ctx, "code-exp")
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetOAuthDeviceCodeByHash(ctx, "dc-exp")
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetOAuthTokenByAccessHash(ctx, "th-old")
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetOAuthTokenByAccessHash(ctx, "th-rev")
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetOAuthClient(ctx, "dyn-1")
	mustErrIs(t, err, store.ErrNotFound)

	// Host pairings
	mustNoErr(t, s.CreateHostPairingForCaller(ctx, models.HostPairing{
		ID: "pair-1", PairingCode: "AbC123", SecretHash: "secret-1", Hostname: "pair-host", OS: "linux",
		Distro: "ubuntu", Arch: "amd64", IPs: []string{"10.0.0.5"}, AgentVersion: "1.0",
		WorkspaceID: ws, Status: models.PairingStatusPending, ExpiresAt: base.Add(time.Hour), CreatedAt: base, UpdatedAt: base,
	}, true))
	byCode, err := s.GetHostPairing(ctx, "abc123")
	mustNoErr(t, err)
	if byCode.ID != "pair-1" || byCode.Status != models.PairingStatusPending {
		t.Fatalf("pairing by code %+v", byCode)
	}
	pendingPairings, err := s.ListHostPairings(ctx, ws, models.PairingStatusPending, base, 10)
	mustNoErr(t, err)
	if len(pendingPairings) != 1 || pendingPairings[0].ID != "pair-1" {
		t.Fatalf("pending pairings %+v", pendingPairings)
	}
	approved, err := s.ApproveHostPairing(ctx, "abc123", ws, "usr-owner", base.Add(time.Minute))
	mustNoErr(t, err)
	if approved.Status != models.PairingStatusApproved || approved.ApprovedBy != "usr-owner" {
		t.Fatalf("approved pairing %+v", approved)
	}
	consumed, err := s.ConsumeHostPairing(ctx, "pair-1", "secret-1", "host-paired", base.Add(time.Minute))
	mustNoErr(t, err)
	if consumed.Status != models.PairingStatusConsumed || consumed.HostID != "host-paired" {
		t.Fatalf("consumed pairing %+v", consumed)
	}
	_, err = s.ConsumeHostPairing(ctx, "pair-1", "secret-1", "host-other", base.Add(2*time.Minute))
	mustErrIs(t, err, store.ErrConflict)
	mustNoErr(t, s.CreateHostPairingForCaller(ctx, models.HostPairing{
		ID: "pair-2", PairingCode: "ReJ456", SecretHash: "secret-2", Hostname: "reject-host", OS: "linux",
		WorkspaceID: ws, Status: models.PairingStatusPending, ExpiresAt: base.Add(time.Hour), CreatedAt: base, UpdatedAt: base,
	}, true))
	rejected, err := s.RejectHostPairing(ctx, "rej456", ws, "usr-owner", base.Add(time.Minute))
	mustNoErr(t, err)
	if rejected.Status != models.PairingStatusRejected {
		t.Fatalf("rejected pairing %+v", rejected)
	}
	mustNoErr(t, s.CreateHostPairingForCaller(ctx, models.HostPairing{
		ID: "pair-3", PairingCode: "EXP789", SecretHash: "secret-3", Hostname: "expired-host", OS: "linux",
		WorkspaceID: ws, Status: models.PairingStatusPending, ExpiresAt: base.Add(-time.Hour), CreatedAt: base.Add(-2 * time.Hour), UpdatedAt: base.Add(-2 * time.Hour),
	}, true))
	mustNoErr(t, s.PruneExpiredHostPairings(ctx, base))
	_, err = s.GetHostPairing(ctx, "pair-3")
	mustErrIs(t, err, store.ErrNotFound)
}

func strPtr(s string) *string { return &s }

func TestPostgresEnterpriseSCIMRiskAcceptanceWebhooksK8sOCI(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	base := time.Now().UTC().Truncate(time.Microsecond)
	baseMs := base.UnixMilli()

	host := models.Host{ID: "host-e", WorkspaceID: ws, Hostname: "enterprise-host", CreatedAt: base, Revision: 1, Status: models.HostStatusAwaitingFirstSnapshot}
	mustNoErr(t, s.UpsertHost(ctx, host))
	supFinding := models.Finding{
		ID: "fnd-sup", Fingerprint: "fp-sup", RuleID: "ssh-root-login", Category: models.CategorySSH,
		Severity: models.SeverityHigh, Title: "Suppressible finding", Description: "root login",
	}
	upserted, err := s.UpsertFindings(ctx, ws, host.ID, []models.Finding{supFinding}, base)
	mustNoErr(t, err)
	if len(upserted) != 1 {
		t.Fatalf("upserted finding len=%d", len(upserted))
	}
	supFinding = upserted[0]

	// Suppression with atomic audit
	upAudit := governanceAuditParams(ws, "evt-sup-add", base)
	upRes, err := s.UpsertSuppressionWithAuditAtomic(ctx, store.SuppressionWithAuditParams{
		Suppression: models.Suppression{
			ID: "sup-1", WorkspaceID: ws, HostID: host.ID, Fingerprint: "fp-sup",
			Reason: "false positive", CreatedBy: "tester", CreatedAt: base,
		},
		Audit: upAudit,
	})
	mustNoErr(t, err)
	if upRes == nil || upRes.Entry.EventID != "evt-sup-add" {
		t.Fatalf("suppression upsert audit %+v", upRes)
	}
	sups, err := s.ListSuppressions(ctx, ws)
	mustNoErr(t, err)
	if len(sups) != 1 || sups[0].ID != "sup-1" {
		t.Fatalf("suppressions %+v", sups)
	}
	suppressed, err := s.GetFinding(ctx, ws, supFinding.ID)
	mustNoErr(t, err)
	if suppressed.Status != models.FindingStatusSuppressed {
		t.Fatalf("finding not suppressed %+v", suppressed)
	}
	_, err = s.GetGovernanceChainEntryByEventID(ctx, ws, "evt-sup-add")
	mustNoErr(t, err)
	delRes, err := s.DeleteSuppressionWithAuditAtomic(ctx, store.DeleteSuppressionWithAuditParams{
		WorkspaceID: ws, Fingerprint: "fp-sup", Audit: governanceAuditParams(ws, "evt-sup-del", base),
	})
	mustNoErr(t, err)
	if delRes == nil || delRes.Entry.EventID != "evt-sup-del" {
		t.Fatalf("suppression delete audit %+v", delRes)
	}
	reopened, err := s.GetFinding(ctx, ws, supFinding.ID)
	mustNoErr(t, err)
	if reopened.Status != models.FindingStatusOpen {
		t.Fatalf("finding not reopened %+v", reopened)
	}
	sups, err = s.ListSuppressions(ctx, ws)
	mustNoErr(t, err)
	if len(sups) != 0 {
		t.Fatalf("suppressions after delete %+v", sups)
	}

	// SCIM tokens
	mustNoErr(t, s.CreateSCIMToken(ctx, models.SCIMToken{
		ID: "scim-tok-1", WorkspaceID: ws, Name: "okta", TokenHash: "sh-1", TokenPrefix: "vf_scim", CreatedBy: "admin", CreatedAt: base,
	}))
	scimTok, err := s.GetSCIMTokenByHash(ctx, "sh-1")
	mustNoErr(t, err)
	if scimTok.ID != "scim-tok-1" || scimTok.RevokedAt != nil {
		t.Fatalf("scim token %+v", scimTok)
	}
	tokens, err := s.ListSCIMTokens(ctx, ws)
	mustNoErr(t, err)
	if len(tokens) != 1 {
		t.Fatalf("scim tokens len=%d", len(tokens))
	}
	mustNoErr(t, s.TouchSCIMToken(ctx, ws, "scim-tok-1", base.Add(time.Minute)))
	scimTok, err = s.GetSCIMTokenByHash(ctx, "sh-1")
	mustNoErr(t, err)
	if scimTok.LastUsedAt == nil || !scimTok.LastUsedAt.Equal(base.Add(time.Minute)) {
		t.Fatalf("scim token touch %+v", scimTok)
	}
	mustNoErr(t, s.RevokeSCIMToken(ctx, ws, "scim-tok-1", base.Add(2*time.Minute)))
	scimTok, err = s.GetSCIMTokenByHash(ctx, "sh-1")
	mustNoErr(t, err)
	if scimTok.RevokedAt == nil {
		t.Fatal("scim token not revoked")
	}
	mustErrIs(t, s.RevokeSCIMToken(ctx, ws, "missing-scim-token", base), store.ErrNotFound)

	// SCIM users, CAS and credential revocation
	u1Res, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu-1", UserID: "usr-scim-1", ExternalID: "ext-1",
		UserName: "alice", Email: "alice@example.com", DisplayName: "Alice", Active: true,
		RoleName: models.SystemRoleMember, IsCreate: true, Now: base,
	})
	mustNoErr(t, err)
	if u1Res.User.ID != "scu-1" || u1Res.User.UserID != "usr-scim-1" || !u1Res.User.Active || u1Res.Deleted {
		t.Fatalf("scim create %+v", u1Res)
	}
	gotSCIM, err := s.GetSCIMUser(ctx, ws, "scu-1")
	mustNoErr(t, err)
	if gotSCIM.ID != "scu-1" || gotSCIM.Email != "alice@example.com" {
		t.Fatalf("scim lookup %+v", gotSCIM)
	}
	scimUsers, total, err := s.ListSCIMUsers(ctx, ws, store.SCIMUserFilter{UserName: "alice"})
	mustNoErr(t, err)
	if total != 1 || len(scimUsers) != 1 {
		t.Fatalf("scim list total=%d users=%+v", total, scimUsers)
	}
	member1, err := s.GetWorkspaceMember(ctx, ws, "usr-scim-1")
	mustNoErr(t, err)
	if member1.RoleName != models.SystemRoleMember {
		t.Fatalf("scim member %+v", member1)
	}
	mustNoErr(t, s.CreateAuthSession(ctx, models.AuthSession{
		ID: "sess-scim", UserID: "usr-scim-1", WorkspaceID: ws, CreatedAt: base, ExpiresAt: base.Add(time.Hour),
	}))
	mustNoErr(t, s.CreateAPIKey(ctx, models.APIKey{
		ID: "key-scim", WorkspaceID: ws, UserID: "usr-scim-1", Name: "scim key", KeyHash: "kh-scim",
		KeyPrefix: "vf_", Scopes: []string{"read"}, CreatedAt: base,
	}))
	mustNoErr(t, s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "tok-scim", TokenHash: "th-scim", ClientID: "cli-scim", UserID: "usr-scim-1", WorkspaceID: ws,
		ExpiresAt: base.Add(time.Hour), CreatedAt: base, FamilyID: "fam-scim",
	}))
	mustNoErr(t, s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "code-scim", ClientID: "cli-scim", UserID: "usr-scim-1", WorkspaceID: ws,
		RedirectURI: "http://localhost", Scope: "read", Permissions: []string{models.PermHostsRead},
		CodeChallenge: "chal", ExpiresAt: base.Add(time.Hour), CreatedAt: base,
	}))
	wrongUpdated := u1Res.User.UpdatedAt.Add(time.Second)
	activeFalse := false
	_, err = s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu-1", IsCreate: false, ActiveSet: &activeFalse,
		ExpectedUpdatedAt: &wrongUpdated, Now: base.Add(time.Minute),
	})
	mustErrIs(t, err, store.ErrConflict)
	expectedUpdated := u1Res.User.UpdatedAt
	deactivateRes, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu-1", IsCreate: false, ActiveSet: &activeFalse,
		ExpectedUpdatedAt: &expectedUpdated, Now: base.Add(time.Minute),
	})
	mustNoErr(t, err)
	if deactivateRes.User.Active || deactivateRes.Revocation.SessionsRevoked < 1 ||
		deactivateRes.Revocation.OAuthTokensRevoked < 1 || deactivateRes.Revocation.APIKeysRevoked < 1 ||
		deactivateRes.Revocation.OAuthCodesRevoked < 1 {
		t.Fatalf("scim deactivate %+v", deactivateRes)
	}
	revokedSess, err := s.GetAuthSession(ctx, "sess-scim")
	mustNoErr(t, err)
	if revokedSess.RevokedAt == nil {
		t.Fatal("scim deactivation did not revoke session")
	}
	revokedTok, err := s.GetOAuthTokenByAccessHash(ctx, "th-scim")
	mustNoErr(t, err)
	if revokedTok.RevokedAt == nil {
		t.Fatal("scim deactivation did not revoke oauth token")
	}
	_, err = s.GetAPIKeyByHash(ctx, "kh-scim")
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetOAuthAuthCode(ctx, "code-scim")
	mustErrIs(t, err, store.ErrNotFound)
	denied, err := s.IsSCIMDeniedInWorkspace(ctx, ws, "usr-scim-1", "alice@example.com")
	mustNoErr(t, err)
	if !denied {
		t.Fatal("deactivated scim user not denied")
	}
	_, err = s.GetWorkspaceMember(ctx, ws, "usr-scim-1")
	mustErrIs(t, err, store.ErrNotFound)

	u2Res, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu-2", UserID: "usr-scim-2", UserName: "bob@example.com",
		Email: "bob@example.com", DisplayName: "Bob", Active: true, RoleName: models.SystemRoleViewer,
		IsCreate: true, Now: base,
	})
	mustNoErr(t, err)
	if u2Res.User.ID != "scu-2" || !u2Res.User.Active {
		t.Fatalf("scim user two %+v", u2Res)
	}

	// SCIM groups and mapped role authorization
	groupRes, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: ws, SCIMGroupID: "scg-1", ExternalID: "grp-ext", DisplayName: "Engineers",
		IsCreate: true, MemberIDs: []string{"scu-2"}, Now: base,
	})
	mustNoErr(t, err)
	if groupRes.Group.ID != "scg-1" || len(groupRes.Group.MemberIDs) != 1 || groupRes.Group.MemberIDs[0] != "scu-2" {
		t.Fatalf("scim group %+v", groupRes)
	}
	mustNoErr(t, s.CreateAPIKey(ctx, models.APIKey{
		ID: "key-admin", WorkspaceID: ws, Name: "admin key", KeyHash: "kh-admin", KeyPrefix: "vf_",
		Scopes: []string{"admin"}, CreatedAt: base,
	}))
	apiActor := store.MutationActor{Kind: store.MutationActorAPIKey, ID: "key-admin", WorkspaceID: ws}
	roleRes, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, apiActor, store.SCIMGroupRoleParams{
		WorkspaceID: ws, SCIMGroupID: "scg-1", MappedRole: models.SystemRoleAdmin, Now: base.Add(time.Minute),
	})
	mustNoErr(t, err)
	if roleRes.Group.MappedRole != models.SystemRoleAdmin {
		t.Fatalf("scim mapped role %+v", roleRes)
	}
	groupAfter, err := s.GetSCIMGroup(ctx, ws, "scg-1")
	mustNoErr(t, err)
	if groupAfter.MappedRole != models.SystemRoleAdmin {
		t.Fatalf("scim group after role %+v", groupAfter)
	}
	member2, err := s.GetWorkspaceMember(ctx, ws, "usr-scim-2")
	mustNoErr(t, err)
	if member2.RoleName != models.SystemRoleAdmin {
		t.Fatalf("scim mapped role not applied %+v", member2)
	}
	deleteRes, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{
		WorkspaceID: ws, SCIMUserID: "scu-2", Now: base.Add(2 * time.Minute),
	})
	mustNoErr(t, err)
	if !deleteRes.Deleted || deleteRes.User.Active || deleteRes.User.DeletedAt == nil {
		t.Fatalf("scim delete %+v", deleteRes)
	}
	denied, err = s.IsSCIMDeniedInWorkspace(ctx, ws, "usr-scim-2", "bob@example.com")
	mustNoErr(t, err)
	if !denied {
		t.Fatal("deleted scim user not denied")
	}
	_, err = s.GetSCIMUser(ctx, ws, "scu-2")
	mustErrIs(t, err, store.ErrSCIMNotFound)
	_, err = s.GetWorkspaceMember(ctx, ws, "usr-scim-2")
	mustErrIs(t, err, store.ErrNotFound)
	groupAfter, err = s.GetSCIMGroup(ctx, ws, "scg-1")
	mustNoErr(t, err)
	if len(groupAfter.MemberIDs) != 0 {
		t.Fatalf("deleted scim user still in group %+v", groupAfter)
	}

	// Risk acceptances
	ra1, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID: "ra-1", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint, TargetValue: "fp-sup",
			HostID: host.ID, Owner: "owner", ApproverID: "approver", Justification: "accepted", VEXStatus: "not_affected",
			Status: models.RiskAcceptanceStatusActive, ExpiresAt: base.Add(24 * time.Hour), CreatedAt: base, UpdatedAt: base,
		},
		Coverages: []models.RiskAcceptanceCoverage{{WorkspaceID: ws, HostID: host.ID, Fingerprint: "fp-sup"}},
		Now:       base,
	})
	mustNoErr(t, err)
	if ra1.Acceptance.ID != "ra-1" || len(ra1.AffectedHosts) != 1 || ra1.AffectedHosts[0] != host.ID {
		t.Fatalf("risk acceptance create %+v", ra1)
	}
	suppressed, err = s.GetFinding(ctx, ws, supFinding.ID)
	mustNoErr(t, err)
	if suppressed.Status != models.FindingStatusSuppressed {
		t.Fatalf("risk acceptance did not suppress finding %+v", suppressed)
	}
	gotRA, err := s.GetRiskAcceptance(ctx, ws, "ra-1")
	mustNoErr(t, err)
	if gotRA.Status != models.RiskAcceptanceStatusActive {
		t.Fatalf("risk acceptance lookup %+v", gotRA)
	}
	coverages, err := s.ListRiskAcceptanceCoverages(ctx, ws, "ra-1")
	mustNoErr(t, err)
	if len(coverages) != 1 || coverages[0].Fingerprint != "fp-sup" {
		t.Fatalf("risk acceptance coverages %+v", coverages)
	}
	activeFPs, err := s.ListActiveRiskAcceptanceFingerprints(ctx, ws, host.ID, base.Add(time.Hour))
	mustNoErr(t, err)
	if len(activeFPs) != 1 || activeFPs[0].AcceptanceID != "ra-1" || activeFPs[0].Fingerprint != "fp-sup" {
		t.Fatalf("active fingerprints %+v", activeFPs)
	}
	otherFPs, err := s.ListActiveRiskAcceptanceFingerprints(ctx, ws, "other-host", base.Add(time.Hour))
	mustNoErr(t, err)
	if len(otherFPs) != 0 {
		t.Fatalf("other host fingerprints %+v", otherFPs)
	}
	batchRes, err := s.CreateRiskAcceptancesBatchAtomic(ctx, store.RiskAcceptanceBatchCreateParams{
		Items: []store.RiskAcceptanceBatchItem{
			{
				Acceptance: models.RiskAcceptance{
					ID: "ra-2", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint, TargetValue: "fp-batch",
					Owner: "owner", ApproverID: "approver", Justification: "batch", VEXStatus: "not_affected",
					Status: models.RiskAcceptanceStatusActive, ExpiresAt: base.Add(48 * time.Hour), CreatedAt: base, UpdatedAt: base,
				},
				Coverages: []models.RiskAcceptanceCoverage{{WorkspaceID: ws, HostID: host.ID, Fingerprint: "fp-batch"}},
			},
			{
				Acceptance: models.RiskAcceptance{
					ID: "ra-3", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2024-9999",
					Owner: "owner", ApproverID: "approver", Justification: "cve", VEXStatus: "not_affected",
					Status: models.RiskAcceptanceStatusActive, ExpiresAt: base.Add(48 * time.Hour), CreatedAt: base, UpdatedAt: base,
				},
				Coverages: []models.RiskAcceptanceCoverage{{WorkspaceID: ws, HostID: host.ID, CVEID: "CVE-2024-9999"}},
			},
		},
		Now: base,
	})
	mustNoErr(t, err)
	if len(batchRes.Acceptances) != 2 || len(batchRes.AffectedHosts) != 1 {
		t.Fatalf("risk acceptance batch %+v", batchRes)
	}
	activeFPs, err = s.ListActiveRiskAcceptanceFingerprints(ctx, ws, host.ID, base.Add(time.Hour))
	mustNoErr(t, err)
	if len(activeFPs) != 3 {
		t.Fatalf("active fingerprints after batch len=%d", len(activeFPs))
	}
	revoked, err := s.RevokeRiskAcceptanceAtomic(ctx, store.RiskAcceptanceRevokeParams{
		WorkspaceID: ws, AcceptanceID: "ra-1", RevokedBy: "approver", RevokeReason: "remediated", Now: base.Add(time.Hour),
	})
	mustNoErr(t, err)
	if revoked.Acceptance.Status != models.RiskAcceptanceStatusRevoked || revoked.Acceptance.RevokedAt == nil {
		t.Fatalf("revoked risk acceptance %+v", revoked)
	}
	reopened, err = s.GetFinding(ctx, ws, supFinding.ID)
	mustNoErr(t, err)
	if reopened.Status != models.FindingStatusOpen {
		t.Fatalf("finding not reopened after revoke %+v", reopened)
	}
	activeFPs, err = s.ListActiveRiskAcceptanceFingerprints(ctx, ws, host.ID, base.Add(2*time.Hour))
	mustNoErr(t, err)
	if len(activeFPs) != 2 {
		t.Fatalf("active fingerprints after revoke len=%d", len(activeFPs))
	}
	expiredCount, err := s.ExpireStaleRiskAcceptances(ctx, base.Add(72*time.Hour))
	mustNoErr(t, err)
	if expiredCount != 2 {
		t.Fatalf("expired risk acceptances=%d", expiredCount)
	}
	ra2, err := s.GetRiskAcceptance(ctx, ws, "ra-2")
	mustNoErr(t, err)
	if ra2.Status != models.RiskAcceptanceStatusExpired {
		t.Fatalf("ra-2 status %+v", ra2)
	}
	activeFPs, err = s.ListActiveRiskAcceptanceFingerprints(ctx, ws, host.ID, base.Add(72*time.Hour))
	mustNoErr(t, err)
	if len(activeFPs) != 0 {
		t.Fatalf("active fingerprints after expiry %+v", activeFPs)
	}
	expiredAgain, err := s.ExpireStaleRiskAcceptances(ctx, base.Add(72*time.Hour))
	mustNoErr(t, err)
	if expiredAgain != 0 {
		t.Fatalf("expired again=%d", expiredAgain)
	}
	allRA, err := s.ListRiskAcceptances(ctx, ws)
	mustNoErr(t, err)
	if len(allRA) != 3 {
		t.Fatalf("risk acceptances len=%d", len(allRA))
	}

	// Case and webhook token lifecycle with microsecond timestamps
	var hostRev, hostCaseGen int64
	var latestSnap, verifySnap string
	mustNoErr(t, s.db.QueryRowContext(ctx,
		`SELECT revision, case_generation, latest_snapshot_id, verification_snapshot_id FROM hosts WHERE workspace_id = $1 AND id = $2`, ws, host.ID).
		Scan(&hostRev, &hostCaseGen, &latestSnap, &verifySnap))
	mustNoErr(t, s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: host.ID, ExpectedCaseGeneration: hostCaseGen, ExpectedHostRevision: hostRev,
		ExpectedSnapshotID: latestSnap, NowMs: baseMs,
		UpsertCases: []models.Case{{
			WorkspaceID: ws, ID: "case-wh", HostID: host.ID, CaseKey: bytes.Repeat([]byte{0x5a}, 32),
			Kind: models.CaseKindFallback, Target: models.CaseTarget{Kind: models.CaseKindFallback}, State: models.CaseStateOpen,
			Severity: models.SeverityHigh, MemberHash: bytes.Repeat([]byte{0x6b}, 32), CreatedMs: baseMs, LastSeenMs: baseMs,
		}},
		CaseFindings: map[string][]models.CaseFinding{"case-wh": {{
			WorkspaceID: ws, CaseID: "case-wh", FindingID: supFinding.ID, Fingerprint: "fp-sup",
			RuleID: "ssh-root-login", Category: models.CategorySSH, TargetHash: bytes.Repeat([]byte{0x7c}, 32),
			FirstSeenMs: baseMs, LastSeenMs: baseMs, Active: true,
		}}},
	}))
	webhookTime := base.Add(123456789 * time.Nanosecond)
	webhook := models.Webhook{
		ID: "wh-1", WorkspaceID: ws, Name: "Enterprise Hook", URL: "https://example.com/hook", Enabled: true,
		PayloadFormat: models.WebhookFormatNative, MinSeverity: models.SeverityHigh,
		Events: []string{models.WebhookEventCaseOpened, models.WebhookEventCaseVerified}, IncludeMCPToken: true,
		DelegatedByType: models.WebhookDelegatorDeclarative, DelegatedPerms: models.ReadOnlyPermissions(),
		CreatedAt: base, UpdatedAt: webhookTime,
	}
	mustErrIs(t, s.UpsertWebhookIfAuthorized(ctx, webhook, false), store.ErrForbidden)
	mustNoErr(t, s.UpsertWebhookIfAuthorized(ctx, webhook, true))
	gotWebhook, err := s.GetWebhook(ctx, ws, "wh-1")
	mustNoErr(t, err)
	if !gotWebhook.IncludeMCPToken || gotWebhook.DelegatedByType != models.WebhookDelegatorDeclarative {
		t.Fatalf("webhook %+v", gotWebhook)
	}
	if gotWebhook.UpdatedAt.Nanosecond()%1000 != 0 || !gotWebhook.UpdatedAt.Equal(base.Add(123456*time.Microsecond)) {
		t.Fatalf("webhook microsecond timestamp %v", gotWebhook.UpdatedAt)
	}
	mustNoErr(t, s.CreateWebhookDelivery(ctx, models.WebhookDelivery{
		ID: "wd-1", WorkspaceID: ws, WebhookID: "wh-1", WebhookName: "Enterprise Hook",
		EventType: models.WebhookEventCaseOpened, PayloadFormat: models.WebhookFormatNative, CaseID: "case-wh",
		HostID: host.ID, Fingerprint: "fp-sup", Severity: models.SeverityHigh, Title: "Case opened",
		Status: models.WebhookDeliveryStatusSent, HTTPStatus: 200, SentAt: base.Add(time.Minute),
	}))
	mustNoErr(t, s.CreateWebhookDelivery(ctx, models.WebhookDelivery{
		ID: "wd-2", WorkspaceID: ws, WebhookID: "wh-1", WebhookName: "Enterprise Hook",
		EventType: models.WebhookEventCaseOpened, PayloadFormat: models.WebhookFormatNative, CaseID: "case-wh",
		HostID: host.ID, Fingerprint: "fp-sup", Severity: models.SeverityHigh, Title: "Case opened failed",
		Status: models.WebhookDeliveryStatusFailed, HTTPStatus: 500, Error: "boom", SentAt: base.Add(2 * time.Minute),
	}))
	deliveries, err := s.ListWebhookDeliveries(ctx, ws, "wh-1", 10)
	mustNoErr(t, err)
	if len(deliveries) != 2 || deliveries[0].ID != "wd-2" || deliveries[1].ID != "wd-1" {
		t.Fatalf("webhook deliveries %+v", deliveries)
	}
	lastSent, err := s.GetLastWebhookSentAt(ctx, ws, "wh-1", "fp-sup")
	mustNoErr(t, err)
	if lastSent == nil || !lastSent.Equal(base.Add(time.Minute)) {
		t.Fatalf("last sent %v", lastSent)
	}
	noSent, err := s.GetLastWebhookSentAt(ctx, ws, "wh-1", "unknown-fp")
	mustNoErr(t, err)
	if noSent != nil {
		t.Fatalf("unexpected last sent %v", noSent)
	}
	sentCount, err := s.CountWebhookDeliveriesSince(ctx, ws, "wh-1", base.Add(30*time.Second))
	mustNoErr(t, err)
	if sentCount != 1 {
		t.Fatalf("webhook sent count=%d", sentCount)
	}
	sentCount, err = s.CountWebhookDeliveriesSince(ctx, ws, "wh-1", base.Add(90*time.Second))
	mustNoErr(t, err)
	if sentCount != 0 {
		t.Fatalf("webhook sent count after=%d", sentCount)
	}

	stormAt := base.Add(3 * time.Minute)
	paused, justPaused, stormState, err := s.RecordWebhookStorm(ctx, ws, "wh-1", stormAt, time.Minute, 2, 5*time.Minute)
	mustNoErr(t, err)
	if paused || justPaused || stormState.StormCount != 1 {
		t.Fatalf("storm first %v %v %+v", paused, justPaused, stormState)
	}
	stormAtSecond := stormAt.Add(time.Second)
	paused, justPaused, stormState, err = s.RecordWebhookStorm(ctx, ws, "wh-1", stormAtSecond, time.Minute, 2, 5*time.Minute)
	mustNoErr(t, err)
	if !paused || !justPaused || stormState.StormCount != 2 || stormState.StormPausedUntilMs != stormAtSecond.Add(5*time.Minute).UnixMilli() {
		t.Fatalf("storm second %v %v %+v", paused, justPaused, stormState)
	}
	paused, justPaused, stormState, err = s.RecordWebhookStorm(ctx, ws, "wh-1", stormAtSecond.Add(10*time.Second), time.Minute, 2, 5*time.Minute)
	mustNoErr(t, err)
	if !paused || justPaused || stormState.StormCount != 2 {
		t.Fatalf("storm during pause %v %v %+v", paused, justPaused, stormState)
	}
	lang, err := s.GetWebhookStorm(ctx, ws, "wh-1")
	mustNoErr(t, err)
	if lang != stormState {
		t.Fatalf("storm state mismatch %+v %+v", lang, stormState)
	}
	paused, justPaused, stormState, err = s.RecordWebhookStorm(ctx, ws, "wh-1", stormAtSecond.Add(5*time.Minute+time.Second), time.Minute, 2, 5*time.Minute)
	mustNoErr(t, err)
	if paused || justPaused || stormState.StormCount != 1 {
		t.Fatalf("storm after pause %v %v %+v", paused, justPaused, stormState)
	}

	nowWeb := base.Add(10 * time.Minute)
	mintToken := models.OAuthToken{
		ID: "wh-tok-1", TokenHash: "wh-th-1", ClientID: "cli-wh", UserID: "", WorkspaceID: ws,
		Scope: "read", Permissions: []string{models.PermHostsRead}, ExpiresAt: nowWeb.Add(10 * time.Minute), CreatedAt: nowWeb,
	}
	mustNoErr(t, s.MintWebhookOAuthTokenAtomic(ctx, store.WebhookTokenMintParams{
		WorkspaceID: ws, WebhookID: "wh-1", ExpectedUpdatedAt: gotWebhook.UpdatedAt, ExpectedURL: gotWebhook.URL,
		CaseID: "case-wh", ExpectedCaseVersion: 1, TriggerFindingID: supFinding.ID,
		TriggerEvent: models.WebhookEventCaseOpened, Resource: "https://example.com/resource",
		Token: mintToken, Now: nowWeb,
	}))
	minted, err := s.GetOAuthTokenByAccessHash(ctx, "wh-th-1")
	mustNoErr(t, err)
	if minted.CaseID != "case-wh" || minted.WakeupID != "wh-1" || minted.Resource != "https://example.com/resource" {
		t.Fatalf("minted webhook token %+v", minted)
	}
	if minted.WakeupUpdatedAt != formatTime(pgTime(gotWebhook.UpdatedAt)) {
		t.Fatalf("wakeup updated at %q want %q", minted.WakeupUpdatedAt, formatTime(pgTime(gotWebhook.UpdatedAt)))
	}
	expectedBinding := store.ComputeWebhookBindingHash(ws, "wh-1", minted.WakeupUpdatedAt, strings.TrimSpace(gotWebhook.URL),
		gotWebhook.DelegatedByType, gotWebhook.DelegatedByUserID, gotWebhook.DelegatedByKeyID, "case-wh", minted.Resource)
	if !bytes.Equal(minted.WakeupBindingHash, expectedBinding) {
		t.Fatal("webhook binding hash mismatch")
	}
	mustNoErr(t, s.RevalidateCaseWebhookToken(ctx, *minted, nowWeb.Add(time.Minute)))
	badBinding := *minted
	badBinding.WakeupBindingHash = append([]byte(nil), minted.WakeupBindingHash...)
	badBinding.WakeupBindingHash[0] ^= 0xff
	mustErrIs(t, s.RevalidateCaseWebhookToken(ctx, badBinding, nowWeb.Add(time.Minute)), store.ErrWebhookDelegationDenied)
	badResource := *minted
	badResource.Resource = "https://example.com/other"
	mustErrIs(t, s.RevalidateCaseWebhookToken(ctx, badResource, nowWeb.Add(time.Minute)), store.ErrWebhookDelegationDenied)
	mustErrIs(t, s.MintWebhookOAuthTokenAtomic(ctx, store.WebhookTokenMintParams{
		WorkspaceID: ws, WebhookID: "wh-1", ExpectedUpdatedAt: gotWebhook.UpdatedAt, ExpectedURL: "https://evil.example/hook",
		CaseID: "case-wh", ExpectedCaseVersion: 1, TriggerFindingID: supFinding.ID,
		TriggerEvent: models.WebhookEventCaseOpened, Resource: "https://example.com/resource",
		Token: models.OAuthToken{
			ID: "wh-tok-bad", TokenHash: "wh-th-bad", ClientID: "cli-wh", WorkspaceID: ws,
			ExpiresAt: nowWeb.Add(10 * time.Minute), CreatedAt: nowWeb,
		},
		Now: nowWeb,
	}), store.ErrWebhookDelegationDenied)

	updatedWebhook := *gotWebhook
	updatedWebhook.URL = "https://example.com/hook2"
	updatedWebhook.UpdatedAt = base.Add(2 * time.Second)
	mustNoErr(t, s.UpsertWebhookIfAuthorized(ctx, updatedWebhook, true))
	freshToken, err := s.GetOAuthTokenByAccessHash(ctx, "wh-th-1")
	mustNoErr(t, err)
	if freshToken.RevokedAt == nil {
		t.Fatal("webhook update did not revoke previous token")
	}
	mustErrIs(t, s.RevalidateCaseWebhookToken(ctx, *freshToken, nowWeb.Add(2*time.Minute)), store.ErrTokenAlreadyRevoked)
	mustErrIs(t, s.RevalidateCaseWebhookToken(ctx, *minted, nowWeb.Add(2*time.Minute)), store.ErrWebhookDelegationDenied)

	// K8s posture snapshots
	k8sBase := base.Add(20 * time.Minute)
	for _, rec := range []store.K8sPostureSnapshot{
		{WorkspaceID: ws, ClusterName: "prod-cluster", CloudProvider: "aws", Complete: true, PostureScore: 75,
			PostureFindingsCount: 2, AuditFindingsCount: 1, AttackPathsCount: 1,
			PostureJSON: json.RawMessage(`{"score":75}`), AuditJSON: json.RawMessage(`{"ok":false}`),
			AttackPathsJSON: json.RawMessage(`[{"id":"ap-1"}]`), WarningsJSON: json.RawMessage(`[]`), EvaluatedAt: k8sBase},
		{WorkspaceID: ws, ClusterName: "prod-cluster", CloudProvider: "aws", Complete: true, PostureScore: 85,
			PostureFindingsCount: 1, AuditFindingsCount: 0, AttackPathsCount: 1,
			PostureJSON: json.RawMessage(`{"score":85}`), AuditJSON: json.RawMessage(`{"ok":true}`),
			AttackPathsJSON: json.RawMessage(`[{"id":"ap-2"}]`), WarningsJSON: json.RawMessage(`[]`), EvaluatedAt: k8sBase.Add(time.Hour)},
		{WorkspaceID: ws, ClusterName: "dev-cluster", CloudProvider: "gcp", Complete: false, PostureScore: 60,
			AttackPathsCount: 1, PostureJSON: json.RawMessage(`{"score":60}`), AuditJSON: json.RawMessage(`null`),
			AttackPathsJSON: json.RawMessage(`[{"id":"ap-dev"}]`), WarningsJSON: json.RawMessage(`["partial"]`), EvaluatedAt: k8sBase.Add(30 * time.Minute)},
	} {
		mustNoErr(t, s.SaveK8sPostureSnapshot(ctx, rec))
	}
	clusters, err := s.ListK8sClusters(ctx, ws, 10)
	mustNoErr(t, err)
	if len(clusters) != 2 || clusters[0].ClusterName != "prod-cluster" || clusters[0].PostureScore != 85 || clusters[1].ClusterName != "dev-cluster" {
		t.Fatalf("k8s clusters %+v", clusters)
	}
	latestProd, err := s.GetLatestK8sPostureSnapshot(ctx, ws, "prod-cluster")
	mustNoErr(t, err)
	if latestProd.PostureScore != 85 || !strings.Contains(string(latestProd.AttackPathsJSON), "ap-2") {
		t.Fatalf("latest k8s prod %+v", latestProd)
	}
	prodSnapshots, err := s.ListK8sPostureSnapshots(ctx, ws, "prod-cluster", 10)
	mustNoErr(t, err)
	if len(prodSnapshots) != 2 || prodSnapshots[0].PostureScore != 85 || prodSnapshots[1].PostureScore != 75 {
		t.Fatalf("k8s prod snapshots %+v", prodSnapshots)
	}
	var visitedPaths []string
	mustNoErr(t, s.VisitLatestK8sAttackPaths(ctx, ws, func(raw json.RawMessage) (bool, error) {
		visitedPaths = append(visitedPaths, string(raw))
		return true, nil
	}))
	if len(visitedPaths) != 2 || !strings.Contains(visitedPaths[0], "ap-2") || !strings.Contains(visitedPaths[1], "ap-dev") {
		t.Fatalf("visited attack paths %+v", visitedPaths)
	}
	stopCount := 0
	mustNoErr(t, s.VisitLatestK8sAttackPaths(ctx, ws, func(raw json.RawMessage) (bool, error) {
		stopCount++
		return false, nil
	}))
	if stopCount != 1 {
		t.Fatalf("visit stop count=%d", stopCount)
	}

	// OCI scan metadata
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	digestC := strings.Repeat("c", 64)
	ociBase := base.Add(30 * time.Minute)
	for _, rec := range []store.OCIScanMetadata{
		{WorkspaceID: ws, ImageDigest: strings.ToUpper(digestA), Platform: "Linux/AMD64", Registry: "registry.example",
			Repository: "team/app", ImageRef: "registry.example/team/app:1.0", Complete: true, TotalPackages: 10,
			TotalVulns: 2, CriticalVulns: 1, HighVulns: 1, ReportJSON: json.RawMessage(`{"vulns":2}`), ScannedAt: ociBase},
		{WorkspaceID: ws, ImageDigest: digestA, Platform: "linux/arm64", Registry: "registry.example",
			Repository: "team/app", ImageRef: "registry.example/team/app:1.0", Complete: true, TotalPackages: 10,
			TotalVulns: 3, CriticalVulns: 1, HighVulns: 2, ReportJSON: json.RawMessage(`{"vulns":3}`), ScannedAt: ociBase},
		{WorkspaceID: ws, ImageDigest: digestB, Platform: "linux/amd64", Registry: "registry.example",
			Repository: "team/app_100%", ImageRef: "registry.example/team/app_100%:2.0", Complete: true, TotalPackages: 5,
			TotalVulns: 1, LowVulns: 1, ReportJSON: json.RawMessage(`{"vulns":1}`), ScannedAt: ociBase},
		{WorkspaceID: ws, ImageDigest: digestC, Platform: "linux/amd64", Registry: "registry.example",
			Repository: "team/appX100Y", ImageRef: "registry.example/team/appX100Y:3.0", Complete: true, TotalPackages: 2,
			ReportJSON: json.RawMessage(`{"vulns":0}`), ScannedAt: ociBase},
	} {
		mustNoErr(t, s.UpsertOCIScanMetadata(ctx, rec))
	}
	escapedOCI, err := s.ListOCIScanMetadata(ctx, ws, store.OCIScanFilter{Query: "app_100%", Limit: 10})
	mustNoErr(t, err)
	if len(escapedOCI) != 1 || escapedOCI[0].ImageDigest != digestB || escapedOCI[0].Repository != "team/app_100%" {
		t.Fatalf("escaped oci query %+v", escapedOCI)
	}
	byDigest, err := s.ListOCIScanMetadata(ctx, ws, store.OCIScanFilter{Digest: strings.ToUpper(digestA), Limit: 10})
	mustNoErr(t, err)
	if len(byDigest) != 2 {
		t.Fatalf("oci by digest len=%d", len(byDigest))
	}
	byPlatform, err := s.ListOCIScanMetadata(ctx, ws, store.OCIScanFilter{Platform: "linux/arm64", Limit: 10})
	mustNoErr(t, err)
	if len(byPlatform) != 1 || byPlatform[0].TotalVulns != 3 {
		t.Fatalf("oci by platform %+v", byPlatform)
	}
	ociRec, err := s.GetOCIScanMetadata(ctx, ws, strings.ToUpper(digestA), "LINUX/AMD64")
	mustNoErr(t, err)
	if ociRec.TotalVulns != 2 || string(ociRec.ReportJSON) != `{"vulns":2}` {
		t.Fatalf("oci get %+v", ociRec)
	}
	ociRef, err := s.GetOCIScanMetadataByRef(ctx, ws, "registry.example/team/app:1.0", digestA, "linux/arm64")
	mustNoErr(t, err)
	if ociRef.TotalVulns != 3 {
		t.Fatalf("oci by ref %+v", ociRef)
	}
	mustNoErr(t, s.UpsertOCIScanMetadata(ctx, store.OCIScanMetadata{
		WorkspaceID: ws, ImageDigest: digestA, Platform: "linux/amd64", Registry: "registry.example",
		Repository: "team/app", ImageRef: "registry.example/team/app:1.0", Complete: true, TotalPackages: 10,
		TotalVulns: 99, ReportJSON: json.RawMessage(`{"vulns":99}`), ScannedAt: ociBase.Add(-time.Hour),
	}))
	staleOCI, err := s.GetOCIScanMetadata(ctx, ws, digestA, "linux/amd64")
	mustNoErr(t, err)
	if staleOCI.TotalVulns != 2 {
		t.Fatalf("stale oci update overwrote %+v", staleOCI)
	}
	mustNoErr(t, s.UpsertOCIScanMetadata(ctx, store.OCIScanMetadata{
		WorkspaceID: ws, ImageDigest: digestA, Platform: "linux/amd64", Registry: "registry.example",
		Repository: "team/app", ImageRef: "registry.example/team/app:1.0", Complete: true, TotalPackages: 10,
		TotalVulns: 5, ReportJSON: json.RawMessage(`{"vulns":5}`), ScannedAt: ociBase.Add(time.Hour),
	}))
	freshOCI, err := s.GetOCIScanMetadata(ctx, ws, digestA, "linux/amd64")
	mustNoErr(t, err)
	if freshOCI.TotalVulns != 5 || string(freshOCI.ReportJSON) != `{"vulns":5}` {
		t.Fatalf("fresh oci update %+v", freshOCI)
	}
}

func TestPostgresMultiReplicaConcurrencyHAAndSkipLocked(t *testing.T) {
	ctx, replicaA := t.Context(), testPostgres(t)
	replicaB := openReplica(t, replicaA)
	ws := models.DefaultWorkspaceID
	now := time.Unix(10000, 0).UTC()

	// Concurrent governance chain append
	const chainCount = 16
	chainResults := make([]*store.GovernanceAuditAppendResult, chainCount)
	chainErrs := make(chan error, chainCount)
	start := make(chan struct{})
	var chainWG sync.WaitGroup
	for i := range chainCount {
		chainWG.Go(func() {
			<-start
			replica := replicaA
			if i%2 == 1 {
				replica = replicaB
			}
			res, err := replica.AppendGovernanceAudit(ctx, governanceAuditParams(ws, fmt.Sprintf("evt-ha-%02d", i), now.Add(time.Duration(i)*time.Millisecond)))
			if err != nil {
				chainErrs <- err
				return
			}
			chainResults[i] = res
		})
	}
	close(start)
	chainWG.Wait()
	close(chainErrs)
	for err := range chainErrs {
		mustNoErr(t, err)
	}
	entries, err := replicaA.ListGovernanceChainPage(ctx, ws, 0, 1000, 100)
	mustNoErr(t, err)
	if len(entries) != chainCount {
		t.Fatalf("governance entries len=%d", len(entries))
	}
	prev := store.GovernanceGenesisPrevHash
	seenSeqs := map[int64]struct{}{}
	for i, entry := range entries {
		if entry.Seq != int64(i+1) {
			t.Fatalf("governance seq %d at index %d", entry.Seq, i)
		}
		if _, dup := seenSeqs[entry.Seq]; dup {
			t.Fatalf("duplicate governance seq %d", entry.Seq)
		}
		seenSeqs[entry.Seq] = struct{}{}
		if !bytes.Equal(entry.PrevHash, prev[:]) || len(entry.EntryHash) != 32 || len(entry.PayloadHash) != 32 {
			t.Fatalf("governance hash linkage broken at seq %d", entry.Seq)
		}
		var payloadHash [32]byte
		copy(payloadHash[:], entry.PayloadHash)
		expected := store.ComputeGovernanceEntryHash(ws, entry.Seq, prev, entry.EventID, entry.EventTimeMs, payloadHash)
		if !bytes.Equal(entry.EntryHash, expected[:]) {
			t.Fatalf("governance entry hash mismatch at seq %d", entry.Seq)
		}
		copy(prev[:], entry.EntryHash)
	}
	for i, res := range chainResults {
		if res == nil || res.Entry.Seq < 1 || res.Entry.Seq > chainCount || res.Entry.EventID != fmt.Sprintf("evt-ha-%02d", i) {
			t.Fatalf("governance result %d %+v", i, res)
		}
	}

	// Governance prune ref-count and abandoned lease recovery
	pruneAt := now.Add(time.Hour)
	headSeq, tokenA, err := replicaA.BeginGovernancePrune(ctx, ws, pruneAt)
	mustNoErr(t, err)
	if headSeq != chainCount {
		t.Fatalf("prune head seq=%d", headSeq)
	}
	_, tokenB, err := replicaB.BeginGovernancePrune(ctx, ws, pruneAt)
	mustNoErr(t, err)
	pruneActive, pruneStarted := governancePruneState(t, ctx, replicaA, ws)
	if pruneActive != 2 || pruneStarted != pruneAt.UnixMilli() {
		t.Fatalf("prune refcount active=%d started=%d", pruneActive, pruneStarted)
	}
	mustNoErr(t, replicaB.FinishGovernancePrune(ctx, ws, tokenB, 0, 0, false, pruneAt.Add(time.Minute)))
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, ws, tokenB, pruneAt.UnixMilli(), headSeq, true, pruneAt.Add(time.Minute)))
	pruneActive, pruneStarted = governancePruneState(t, ctx, replicaA, ws)
	if pruneActive != 1 || pruneStarted != pruneAt.UnixMilli() {
		t.Fatalf("prune refcount after first finish active=%d started=%d", pruneActive, pruneStarted)
	}
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, ws, tokenA, 0, 0, false, pruneAt.Add(2*time.Minute)))
	pruneActive, pruneStarted = governancePruneState(t, ctx, replicaA, ws)
	if pruneActive != 0 || pruneStarted != 0 {
		t.Fatalf("prune refcount after second finish active=%d started=%d", pruneActive, pruneStarted)
	}
	recoveryWorkspace := "ws-ha-2"
	mustNoErr(t, replicaA.EnsureWorkspace(ctx, models.Workspace{ID: recoveryWorkspace, Name: "HA Two", CreatedAt: now}))
	recoveryBase := time.Unix(20000, 0).UTC()
	_, _, err = replicaA.BeginGovernancePrune(ctx, ws, recoveryBase)
	mustNoErr(t, err)
	recentStart := recoveryBase.Add(store.GovernancePruneLeaseTTL + 10*time.Minute)
	_, _, err = replicaB.BeginGovernancePrune(ctx, recoveryWorkspace, recentStart)
	mustNoErr(t, err)
	recovered, err := replicaA.RecoverAbandonedGovernancePrunes(ctx, recoveryBase.Add(2*store.GovernancePruneLeaseTTL))
	mustNoErr(t, err)
	if recovered != 1 {
		t.Fatalf("recovered abandoned prunes=%d", recovered)
	}
	pruneActive, pruneStarted = governancePruneState(t, ctx, replicaA, ws)
	if pruneActive != 0 || pruneStarted != 0 {
		t.Fatalf("expired prune lease not cleared active=%d started=%d", pruneActive, pruneStarted)
	}
	pruneActive, pruneStarted = governancePruneState(t, ctx, replicaA, recoveryWorkspace)
	if pruneActive != 1 || pruneStarted != recentStart.UnixMilli() {
		t.Fatalf("active prune lease not preserved active=%d started=%d", pruneActive, pruneStarted)
	}

	// Outbox SKIP LOCKED across replicas
	const outboxCount = 24
	for i := range outboxCount {
		replica := replicaA
		if i%2 == 1 {
			replica = replicaB
		}
		inserted, err := replica.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
			ID: fmt.Sprintf("ha-outbox-%02d", i), WorkspaceID: ws, Kind: "webhook",
			DedupeKey: fmt.Sprintf("ha-outbox-dedupe-%02d", i), PayloadJSON: fmt.Sprintf(`{"i":%d}`, i),
			CreatedAt: now, NextAttemptAt: now, MaxAttempts: 5,
		})
		if err != nil || !inserted {
			t.Fatalf("enqueue outbox %d inserted=%v err=%v", i, inserted, err)
		}
	}
	type claimedItem struct {
		attempts int
		status   string
	}
	claimed := make(map[string]int)
	claimedMeta := make(map[string]claimedItem)
	var claimedMu sync.Mutex
	var outboxWG sync.WaitGroup
	outboxStart := make(chan struct{})
	outboxErrs := make(chan error, 8)
	for i := range 8 {
		outboxWG.Go(func() {
			<-outboxStart
			replica := replicaA
			if i%2 == 1 {
				replica = replicaB
			}
			items, err := replica.ClaimPendingDeliveries(ctx, now, time.Minute, 3)
			if err != nil {
				outboxErrs <- err
				return
			}
			claimedMu.Lock()
			for _, item := range items {
				claimed[item.ID]++
				claimedMeta[item.ID] = claimedItem{attempts: item.Attempts, status: item.Status}
			}
			claimedMu.Unlock()
		})
	}
	close(outboxStart)
	outboxWG.Wait()
	close(outboxErrs)
	for err := range outboxErrs {
		mustNoErr(t, err)
	}
	if len(claimed) != outboxCount {
		t.Fatalf("claimed outbox unique=%d", len(claimed))
	}
	for i := range outboxCount {
		id := fmt.Sprintf("ha-outbox-%02d", i)
		if claimed[id] != 1 {
			t.Fatalf("outbox %s claimed %d times", id, claimed[id])
		}
		if meta := claimedMeta[id]; meta.attempts != 1 || meta.status != models.DeliveryStatusLeased {
			t.Fatalf("outbox %s meta %+v", id, meta)
		}
	}

	// Analysis jobs SKIP LOCKED across replicas
	const jobCount = 12
	for i := range jobCount {
		hostID := fmt.Sprintf("ha-host-%02d", i)
		mustNoErr(t, replicaA.UpsertHost(ctx, models.Host{
			ID: hostID, WorkspaceID: ws, Hostname: hostID + ".example", CreatedAt: now,
			Status: models.HostStatusAwaitingFirstSnapshot,
		}))
		snapID := fmt.Sprintf("ha-snap-%02d", i)
		_, job, err := replicaB.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: hostID + ".example"}, models.Snapshot{
			ID: snapID, CollectedAt: now, CreatedAt: now, Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID + ".example"}},
		}, nil, nil, nil, true, "http://local", 100)
		if err != nil || job == nil || job.Status != models.AnalysisJobStatusPending || job.SnapshotID != snapID {
			t.Fatalf("enqueue analysis job %d job=%+v err=%v", i, job, err)
		}
	}
	leased := make(map[string]int)
	var leasedMu sync.Mutex
	var jobWG sync.WaitGroup
	jobStart := make(chan struct{})
	jobErrs := make(chan error, 8)
	for i := range 8 {
		jobWG.Go(func() {
			<-jobStart
			replica := replicaA
			if i%2 == 1 {
				replica = replicaB
			}
			for {
				job, err := replica.LeaseAnalysisJob(ctx, now, time.Minute)
				if errors.Is(err, store.ErrNotFound) {
					return
				}
				if err != nil {
					jobErrs <- err
					return
				}
				if job.Status != models.AnalysisJobStatusRunning || job.Attempts != 1 || job.LeaseUntil == nil || len(job.LeaseToken) != 32 {
					jobErrs <- fmt.Errorf("unexpected leased job %+v", job)
					return
				}
				leasedMu.Lock()
				leased[job.ID]++
				leasedMu.Unlock()
			}
		})
	}
	close(jobStart)
	jobWG.Wait()
	close(jobErrs)
	for err := range jobErrs {
		mustNoErr(t, err)
	}
	if len(leased) != jobCount {
		t.Fatalf("leased jobs unique=%d", len(leased))
	}
	for id, count := range leased {
		if count != 1 {
			t.Fatalf("analysis job %s leased %d times", id, count)
		}
	}
	recoveredJobs, err := replicaB.RecoverRunningAnalysisJobs(ctx, now)
	mustNoErr(t, err)
	if recoveredJobs != 0 {
		t.Fatalf("recovered live analysis jobs=%d", recoveredJobs)
	}
	firstJob, err := replicaA.GetHostAnalysisJob(ctx, ws, "ha-host-00")
	mustNoErr(t, err)
	if firstJob.Status != models.AnalysisJobStatusRunning || firstJob.Attempts != 1 || firstJob.LeaseUntil == nil || firstJob.LeaseToken == "" {
		t.Fatalf("live job status changed %+v", firstJob)
	}
	recoveredExpired, err := replicaA.RecoverRunningAnalysisJobs(ctx, now.Add(2*time.Minute))
	mustNoErr(t, err)
	if recoveredExpired != jobCount {
		t.Fatalf("recovered expired jobs=%d", recoveredExpired)
	}
	var retained int
	mustNoErr(t, replicaB.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM analysis_jobs WHERE lease_token <> ''`).Scan(&retained))
	if retained != 0 {
		t.Fatalf("expired jobs retained %d lease tokens", retained)
	}

	// HA rate limit across replicas
	var rateAllowed, rateDenied atomic.Int32
	var rateWG sync.WaitGroup
	rateStart := make(chan struct{})
	rateErrs := make(chan error, 30)
	for i := range 30 {
		rateWG.Go(func() {
			<-rateStart
			replica := replicaA
			if i%2 == 1 {
				replica = replicaB
			}
			ok, _, reset, err := replica.AllowRateLimit(ctx, "ha-rate-key", 10, time.Minute, now)
			if err != nil {
				rateErrs <- err
				return
			}
			if !reset.Equal(now.Add(time.Minute)) {
				rateErrs <- fmt.Errorf("unexpected reset %v", reset)
				return
			}
			if ok {
				rateAllowed.Add(1)
			} else {
				rateDenied.Add(1)
			}
		})
	}
	close(rateStart)
	rateWG.Wait()
	close(rateErrs)
	for err := range rateErrs {
		mustNoErr(t, err)
	}
	if rateAllowed.Load() != 10 || rateDenied.Load() != 20 {
		t.Fatalf("rate allowed=%d denied=%d", rateAllowed.Load(), rateDenied.Load())
	}

	// HA stream leases across replicas
	const streamCount = 16
	var acquiredMu sync.Mutex
	acquired := map[string]bool{}
	var streamDenied atomic.Int32
	var streamWG sync.WaitGroup
	streamStart := make(chan struct{})
	streamErrs := make(chan error, streamCount)
	for i := range streamCount {
		streamWG.Go(func() {
			<-streamStart
			replica := replicaA
			if i%2 == 1 {
				replica = replicaB
			}
			streamID := fmt.Sprintf("ha-stream-%02d", i)
			ok, err := replica.AcquireStreamLease(ctx, ws, "principal-ha", streamID, 4, time.Minute, now)
			if err != nil {
				streamErrs <- err
				return
			}
			if ok {
				acquiredMu.Lock()
				acquired[streamID] = true
				acquiredMu.Unlock()
			} else {
				streamDenied.Add(1)
			}
		})
	}
	close(streamStart)
	streamWG.Wait()
	close(streamErrs)
	for err := range streamErrs {
		mustNoErr(t, err)
	}
	if len(acquired) != 4 || streamDenied.Load() != 12 {
		t.Fatalf("streams acquired=%d denied=%d", len(acquired), streamDenied.Load())
	}
	acquiredIDs := make([]string, 0, len(acquired))
	for id := range acquired {
		acquiredIDs = append(acquiredIDs, id)
	}
	sort.Strings(acquiredIDs)
	mustNoErr(t, replicaA.ReleaseStreamLease(ctx, ws, "principal-ha", acquiredIDs[0]))
	mustNoErr(t, replicaA.ReleaseStreamLease(ctx, ws, "principal-ha", acquiredIDs[1]))
	for _, id := range []string{"ha-stream-new-1", "ha-stream-new-2"} {
		ok, err := replicaB.AcquireStreamLease(ctx, ws, "principal-ha", id, 4, time.Minute, now)
		mustNoErr(t, err)
		if !ok {
			t.Fatalf("replacement stream %s not acquired", id)
		}
	}
	ok, err := replicaB.AcquireStreamLease(ctx, ws, "principal-ha", "ha-stream-new-3", 4, time.Minute, now)
	mustNoErr(t, err)
	if ok {
		t.Fatal("stream lease exceeded maxStreams")
	}

	// HA replay nonce across replicas
	var nonceClaimed atomic.Int32
	var nonceWG sync.WaitGroup
	nonceStart := make(chan struct{})
	nonceErrs := make(chan error, 16)
	for i := range 16 {
		nonceWG.Go(func() {
			<-nonceStart
			replica := replicaA
			if i%2 == 1 {
				replica = replicaB
			}
			ok, err := replica.ClaimReplayNonce(ctx, "ha-scope", "ha-nonce", now.Add(time.Minute), now)
			if err != nil {
				nonceErrs <- err
				return
			}
			if ok {
				nonceClaimed.Add(1)
			}
		})
	}
	close(nonceStart)
	nonceWG.Wait()
	close(nonceErrs)
	for err := range nonceErrs {
		mustNoErr(t, err)
	}
	if nonceClaimed.Load() != 1 {
		t.Fatalf("claimed nonce count=%d", nonceClaimed.Load())
	}
	reclaimed, err := replicaB.ClaimReplayNonce(ctx, "ha-scope", "ha-nonce", now.Add(3*time.Minute), now.Add(2*time.Minute))
	mustNoErr(t, err)
	if !reclaimed {
		t.Fatal("expired nonce was not reclaimable")
	}
}

func governancePruneState(t *testing.T, ctx context.Context, s *PostgresStore, workspaceID string) (int, int64) {
	t.Helper()
	var active int
	var started int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT prune_active, prune_started_at_ms FROM governance_chain_meta WHERE workspace_id = $1`, workspaceID).
		Scan(&active, &started); err != nil {
		t.Fatal(SanitizeError(err))
	}
	return active, started
}

func TestPostgresMoveHostSuppressionAndRiskAcceptanceRegression(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	src := models.DefaultWorkspaceID
	dst := "ws-move-dst"
	base := time.Now().UTC().Truncate(time.Microsecond)
	mustNoErr(t, s.EnsureWorkspace(ctx, models.Workspace{ID: dst, Name: "Move Dst", CreatedAt: base}))

	host := models.Host{ID: "host-move", WorkspaceID: src, Hostname: "move-host.example", CreatedAt: base, Revision: 1, Status: models.HostStatusAwaitingFirstSnapshot}
	mustNoErr(t, s.UpsertHost(ctx, host))

	findings := []models.Finding{
		{ID: "fnd-move-hostsup", Fingerprint: "fp-move-hostsup", RuleID: "ssh-root-login", Category: models.CategorySSH, Severity: models.SeverityHigh,
			Title: "Host suppressed finding", Description: "host scoped suppression"},
		{ID: "fnd-move-cve-match", Fingerprint: "fp-move-cve-match", RuleID: "cve-pkg", Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Title: "CVE pinned version", Description: "destination acceptance match", CVEIDs: []string{"CVE-2024-7777"},
			Evidence: map[string]any{"package_name": "openssl", "package_version": "3.0.1"}},
		{ID: "fnd-move-cve-other", Fingerprint: "fp-move-cve-other", RuleID: "cve-pkg", Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Title: "CVE other version", Description: "destination acceptance pin mismatch", CVEIDs: []string{"CVE-2024-7777"},
			Evidence: map[string]any{"package_name": "openssl", "package_version": "3.0.2"}},
	}
	_, err := s.UpsertFindings(ctx, src, host.ID, findings, base)
	mustNoErr(t, err)

	mustNoErr(t, s.UpsertSuppression(ctx, models.Suppression{
		ID: "sup-move-host", WorkspaceID: src, HostID: host.ID, Fingerprint: "fp-move-hostsup",
		Reason: "host scoped", CreatedBy: "tester", CreatedAt: base,
	}))
	beforeHostSup, err := s.GetFinding(ctx, src, "fnd-move-hostsup")
	mustNoErr(t, err)
	if beforeHostSup.Status != models.FindingStatusSuppressed {
		t.Fatalf("host suppression not applied before move %+v", beforeHostSup)
	}

	_, err = s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID: "ra-move-cve", WorkspaceID: dst, TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2024-7777",
			Owner: "owner", ApproverID: "approver", Justification: "destination acceptance", VEXStatus: "not_affected",
			Status: models.RiskAcceptanceStatusActive, ExpiresAt: base.Add(24 * time.Hour), CreatedAt: base, UpdatedAt: base,
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: dst, CVEID: "CVE-2024-7777", PackageName: "openssl", PackageVersion: "3.0.1",
		}},
		Now: base,
	})
	mustNoErr(t, err)

	mustNoErr(t, s.MoveHost(ctx, src, dst, host.ID))

	srcSups, err := s.ListSuppressions(ctx, src)
	mustNoErr(t, err)
	if len(srcSups) != 0 {
		t.Fatalf("source suppressions not moved %+v", srcSups)
	}
	dstSups, err := s.ListSuppressions(ctx, dst)
	mustNoErr(t, err)
	if len(dstSups) != 1 || dstSups[0].ID != "sup-move-host" || dstSups[0].HostID != host.ID {
		t.Fatalf("destination suppressions %+v", dstSups)
	}
	movedHostSup, err := s.GetFinding(ctx, dst, "fnd-move-hostsup")
	mustNoErr(t, err)
	if movedHostSup.WorkspaceID != dst || movedHostSup.Status != models.FindingStatusSuppressed {
		t.Fatalf("moved host suppression finding %+v", movedHostSup)
	}
	movedCVEMatch, err := s.GetFinding(ctx, dst, "fnd-move-cve-match")
	mustNoErr(t, err)
	if movedCVEMatch.WorkspaceID != dst || movedCVEMatch.Status != models.FindingStatusSuppressed {
		t.Fatalf("destination CVE acceptance did not suppress moved finding %+v", movedCVEMatch)
	}
	movedCVEOther, err := s.GetFinding(ctx, dst, "fnd-move-cve-other")
	mustNoErr(t, err)
	if movedCVEOther.WorkspaceID != dst || movedCVEOther.Status != models.FindingStatusOpen {
		t.Fatalf("package version pin ignored for moved finding %+v", movedCVEOther)
	}
}

func TestPostgresStaleAnalysisJobFencingRegression(t *testing.T) {
	ctx, replicaA := t.Context(), testPostgres(t)
	replicaB := openReplica(t, replicaA)
	ws := models.DefaultWorkspaceID
	now := time.Unix(30000, 0).UTC()
	hostID := "job-fence-host"
	snapID := "job-fence-snap"
	mustNoErr(t, replicaA.UpsertHost(ctx, models.Host{
		ID: hostID, WorkspaceID: ws, Hostname: hostID + ".example", CreatedAt: now,
		Status: models.HostStatusAwaitingFirstSnapshot,
	}))
	_, job, err := replicaB.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: hostID + ".example"}, models.Snapshot{
		ID: snapID, CollectedAt: now, CreatedAt: now, Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID + ".example"}},
	}, nil, nil, nil, true, "http://local", 100)
	mustNoErr(t, err)
	if job == nil || job.Status != models.AnalysisJobStatusPending || job.SnapshotID != snapID {
		t.Fatalf("enqueued job %+v", job)
	}

	leaseA, err := replicaA.LeaseAnalysisJob(ctx, now, time.Minute)
	mustNoErr(t, err)
	if leaseA == nil || leaseA.ID != job.ID || leaseA.Attempts != 1 || leaseA.Status != models.AnalysisJobStatusRunning {
		t.Fatalf("replica A lease %+v", leaseA)
	}
	reclaimAt := now.Add(2 * time.Minute)
	leaseB, err := replicaB.LeaseAnalysisJob(ctx, reclaimAt, time.Minute)
	mustNoErr(t, err)
	if leaseB == nil || leaseB.ID != leaseA.ID || leaseB.Attempts != 2 || leaseB.Status != models.AnalysisJobStatusRunning || leaseB.LeaseUntil == nil {
		t.Fatalf("replica B lease %+v", leaseB)
	}
	checkFenced := func(worker *PostgresStore, old, active *models.AnalysisJob) {
		t.Helper()
		b, err := hex.DecodeString(active.LeaseToken)
		if err != nil || len(b) != 16 || active.LeaseToken != hex.EncodeToString(b) || old.LeaseToken == "" ||
			old.LeaseToken == active.LeaseToken || active.ID != old.ID || active.SnapshotID != old.SnapshotID {
			t.Fatal("expected a fresh lease token for the same job and snapshot")
		}
		at := active.UpdatedAt.Add(time.Second)
		for _, token := range []string{"", "unknown", old.LeaseToken} {
			mustNoErr(t, worker.FailAnalysisJob(ctx, old.ID, old.SnapshotID, token, "stale worker failure", time.Minute, at))
			mustNoErr(t, worker.CompleteAnalysisJob(ctx, old.ID, old.SnapshotID, token, at))
			mustNoErr(t, worker.ReleaseAnalysisJob(ctx, old.ID, old.SnapshotID, token, at))
			got, err := replicaA.GetHostAnalysisJob(ctx, ws, hostID)
			mustNoErr(t, err)
			if !reflect.DeepEqual(got, active) {
				t.Fatalf("stale worker mutated active attempt %d: %+v", active.Attempts, got)
			}
		}
	}
	checkFenced(replicaA, leaseA, leaseB)
	leaseC, err := replicaB.LeaseAnalysisJob(ctx, *leaseB.LeaseUntil, time.Minute)
	mustNoErr(t, err)
	checkFenced(replicaB, leaseB, leaseC)
	at := leaseC.UpdatedAt.Add(2 * time.Second)
	mustNoErr(t, replicaA.ReleaseAnalysisJob(ctx, job.ID, snapID, leaseC.LeaseToken, at))
	mustNoErr(t, replicaB.ReleaseAnalysisJob(ctx, job.ID, snapID, leaseC.LeaseToken, at))
	leaseD, err := replicaA.LeaseAnalysisJob(ctx, at, time.Minute)
	mustNoErr(t, err)
	if leaseD.Attempts != leaseC.Attempts {
		t.Fatalf("replayed release changed attempt: %d, want %d", leaseD.Attempts, leaseC.Attempts)
	}
	checkFenced(replicaB, leaseC, leaseD)
	mustNoErr(t, replicaB.CompleteAnalysisJob(ctx, job.ID, snapID, leaseD.LeaseToken, at.Add(2*time.Second)))
	got, err := replicaA.GetHostAnalysisJob(ctx, ws, hostID)
	mustNoErr(t, err)
	if got.Status != models.AnalysisJobStatusCompleted || got.LeaseUntil != nil || got.LeaseToken != "" {
		t.Fatalf("replica B completion not applied %+v", got)
	}
}

func TestPostgresExpiredGovernancePruneFencingRegression(t *testing.T) {
	ctx, replicaA := t.Context(), testPostgres(t)
	replicaB := openReplica(t, replicaA)
	ws := models.DefaultWorkspaceID
	t0 := time.Unix(40000, 0).UTC()
	head, expired, err := replicaA.BeginGovernancePrune(ctx, ws, t0)
	mustNoErr(t, err)
	reclaimAt := t0.Add(store.GovernancePruneLeaseTTL + time.Minute)
	nextHead, current, err := replicaB.BeginGovernancePrune(ctx, ws, reclaimAt)
	mustNoErr(t, err)
	if head != 0 || nextHead != head || len(expired) != 32 || len(current) != 32 || expired == current {
		t.Fatal("expected different tokens for identical empty heads")
	}
	for _, token := range []string{expired, "", "unknown"} {
		mustNoErr(t, replicaA.FinishGovernancePrune(ctx, ws, token, 9000, head, true, reclaimAt.Add(time.Second)))
	}

	snap, err := replicaA.GetGovernanceChainSnapshot(ctx, ws)
	mustNoErr(t, err)
	if !snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != reclaimAt.UnixMilli() || snap.Meta.PrunedBeforeMs != 0 || !snap.Meta.UpdatedAt.Equal(reclaimAt) {
		t.Fatalf("expired prune changed replica B state %+v", snap.Meta)
	}

	mustNoErr(t, replicaB.FinishGovernancePrune(ctx, ws, current, 0, 0, false, reclaimAt.Add(time.Minute)))
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, ws, current, 9000, head, true, reclaimAt.Add(2*time.Minute)))
	snap, err = replicaA.GetGovernanceChainSnapshot(ctx, ws)
	mustNoErr(t, err)
	if snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != 0 || snap.Meta.PrunedBeforeMs != 0 {
		t.Fatalf("replica B finish did not clear prune state %+v", snap.Meta)
	}

	t1 := reclaimAt.Add(time.Hour)
	_, expired, err = replicaA.BeginGovernancePrune(ctx, ws, t1)
	mustNoErr(t, err)
	t2 := t1.Add(store.GovernancePruneLeaseTTL + time.Minute)
	_, current, err = replicaA.BeginGovernancePrune(ctx, ws, t2)
	mustNoErr(t, err)
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, ws, expired, 9000, 0, true, t2.Add(time.Second)))
	snap, err = replicaA.GetGovernanceChainSnapshot(ctx, ws)
	mustNoErr(t, err)
	if !snap.Meta.PruneActive || snap.Meta.PrunedBeforeMs != 0 {
		t.Fatalf("same-store expired finish changed active prune %+v", snap.Meta)
	}
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, ws, current, 0, 0, false, t2.Add(2*time.Second)))
	snap, err = replicaA.GetGovernanceChainSnapshot(ctx, ws)
	mustNoErr(t, err)
	if snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != 0 {
		t.Fatalf("same-store active finish did not clear prune state %+v", snap.Meta)
	}

	wsSeq := "ws-prune-head-zero"
	mustNoErr(t, replicaA.EnsureWorkspace(ctx, models.Workspace{ID: wsSeq, Name: "Prune Head Zero", CreatedAt: t2}))
	t3 := t2.Add(time.Hour)
	head0, crashed, err := replicaA.BeginGovernancePrune(ctx, wsSeq, t3)
	mustNoErr(t, err)
	if head0 != 0 {
		t.Fatalf("initial head = %d, want 0", head0)
	}
	t4 := t3.Add(store.GovernancePruneLeaseTTL + time.Minute)
	recovered, err := replicaB.RecoverAbandonedGovernancePrunes(ctx, t4)
	mustNoErr(t, err)
	if recovered != 1 {
		t.Fatalf("recovered = %d, want 1", recovered)
	}
	headAgain, restarted, err := replicaA.BeginGovernancePrune(ctx, wsSeq, t4)
	mustNoErr(t, err)
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, wsSeq, crashed, 9000, head0, true, t4.Add(time.Second)))
	snapSeq, err := replicaB.GetGovernanceChainSnapshot(ctx, wsSeq)
	mustNoErr(t, err)
	if headAgain != head0 || !snapSeq.Meta.PruneActive || snapSeq.Meta.PrunedBeforeMs != 0 {
		t.Fatalf("recovered token changed new prune at identical head %+v", snapSeq.Meta)
	}
	mustNoErr(t, replicaB.FinishGovernancePrune(ctx, wsSeq, restarted, 0, headAgain, false, t4.Add(time.Second)))
	_, err = replicaA.AppendGovernanceAudit(ctx, governanceAuditParams(wsSeq, "evt-head-1", t4.Add(time.Second)))
	mustNoErr(t, err)
	head1, active, err := replicaA.BeginGovernancePrune(ctx, wsSeq, t4.Add(2*time.Second))
	mustNoErr(t, err)
	if head1 != 1 {
		t.Fatalf("second head = %d, want 1", head1)
	}
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, wsSeq, crashed, 9000, head0, true, t4.Add(3*time.Second)))
	snapSeq, err = replicaA.GetGovernanceChainSnapshot(ctx, wsSeq)
	mustNoErr(t, err)
	if !snapSeq.Meta.PruneActive || snapSeq.Meta.PrunedBeforeMs != 0 {
		t.Fatalf("stale Finish(head=0) cleared active head=1 prune %+v", snapSeq.Meta)
	}
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, wsSeq, active, t4.Add(3*time.Second).UnixMilli(), head1, true, t4.Add(4*time.Second)))
	snapSeq, err = replicaA.GetGovernanceChainSnapshot(ctx, wsSeq)
	mustNoErr(t, err)
	if snapSeq.Meta.PruneActive || snapSeq.Meta.PruneStartedAtMs != 0 || snapSeq.Meta.PrunedThroughSeq != 1 {
		t.Fatalf("active Finish(head=1) did not clear prune state %+v", snapSeq.Meta)
	}

	// Expired finish without intervening reclamation or recovery must not advance cutoff.
	wsExp := "ws-prune-expired-no-reclaim"
	mustNoErr(t, replicaA.EnsureWorkspace(ctx, models.Workspace{ID: wsExp, Name: "Prune Expired", CreatedAt: t4}))
	tExp := t4.Add(time.Hour)
	_, expTok, err := replicaA.BeginGovernancePrune(ctx, wsExp, tExp)
	mustNoErr(t, err)
	mustNoErr(t, replicaA.FinishGovernancePrune(ctx, wsExp, expTok, 1000, 0, true, tExp.Add(store.GovernancePruneLeaseTTL+time.Second)))
	snapExp, err := replicaA.GetGovernanceChainSnapshot(ctx, wsExp)
	mustNoErr(t, err)
	if snapExp.Meta.PrunedBeforeMs != 0 || !snapExp.Meta.PruneActive {
		t.Fatalf("expired Finish advanced cutoff without reclaim: %+v", snapExp.Meta)
	}
}

func TestPostgresGovernancePruneRecoveryPreservesLiveLeases(t *testing.T) {
	ctx, a := t.Context(), testPostgres(t)
	b := openReplica(t, a)
	ws := models.DefaultWorkspaceID
	start := time.Unix(50000, 0).UTC()
	later := start.Add(time.Minute)
	recoverAt := start.Add(store.GovernancePruneLeaseTTL)
	_, stale, err := a.BeginGovernancePrune(ctx, ws, start)
	mustNoErr(t, err)
	_, live, err := b.BeginGovernancePrune(ctx, ws, later)
	mustNoErr(t, err)
	_, err = a.db.ExecContext(ctx, `INSERT INTO governance_chain_meta
		(workspace_id, prune_active, prune_started_at_ms, pruned_before_ms, updated_at)
		VALUES ('legacy', 1, 0, 1000, $1)`, start)
	mustNoErr(t, err)
	mustNoErr(t, a.RecordGovernancePruneBoundary(ctx, ws, 2000, -1, later))
	check := func(workspace string, count int, started int64, token string, cutoff int64) {
		t.Helper()
		var active, leases int
		var stamp, boundary int64
		var current string
		mustNoErr(t, b.db.QueryRowContext(ctx, `SELECT prune_active, prune_started_at_ms, prune_token, pruned_before_ms,
			(SELECT COUNT(*) FROM governance_prune_leases WHERE workspace_id = $1)
			FROM governance_chain_meta WHERE workspace_id = $1`, workspace).
			Scan(&active, &stamp, &current, &boundary, &leases))
		if count != active || count != leases || stamp != started || current != token || cutoff != boundary {
			t.Fatalf("%s active=%d leases=%d started=%d token match=%t boundary=%d", workspace, active, leases, stamp, current == token, boundary)
		}
	}
	check(ws, 2, later.UnixMilli(), live, 2000)
	if n, err := a.RecoverAbandonedGovernancePrunes(ctx, recoverAt); err != nil || n != 2 {
		t.Fatalf("initial recovery: %d workspaces, %v", n, err)
	}
	if n, err := b.RecoverAbandonedGovernancePrunes(ctx, recoverAt); err != nil || n != 0 {
		t.Fatalf("repeat recovery: %d workspaces, %v", n, err)
	}
	check("legacy", 0, 0, "", 1000)
	mustNoErr(t, a.FinishGovernancePrune(ctx, ws, stale, 9000, 0, true, recoverAt))
	mustNoErr(t, b.FinishGovernancePrune(ctx, "legacy", live, 9000, 0, true, recoverAt))
	check("legacy", 0, 0, "", 1000)
	check(ws, 1, later.UnixMilli(), live, 2000)
	_, newest, err := a.BeginGovernancePrune(ctx, ws, recoverAt)
	mustNoErr(t, err)
	check(ws, 2, recoverAt.UnixMilli(), newest, 2000)
	mustNoErr(t, b.FinishGovernancePrune(ctx, ws, newest, 3000, 0, true, recoverAt))
	mustNoErr(t, a.FinishGovernancePrune(ctx, ws, newest, 9000, 0, true, recoverAt))
	check(ws, 1, later.UnixMilli(), live, 3000)
	mustNoErr(t, a.FinishGovernancePrune(ctx, ws, live, 2500, 0, true, recoverAt))
	check(ws, 0, 0, "", 3000)
}

func TestPostgresCaseExpiredRiskAcceptanceReopensAndAuditsRegression(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)
	host := models.Host{
		ID: "ra-exp-host", WorkspaceID: ws, Hostname: "ra-exp.example",
		CreatedAt: now.Add(-2 * time.Hour), Revision: 1, Status: models.HostStatusOnline,
	}
	mustNoErr(t, s.UpsertHost(ctx, host))
	snap := models.Snapshot{ID: "ra-exp-snap", WorkspaceID: ws, HostID: host.ID, CollectedAt: now.Add(-2 * time.Hour), CreatedAt: now.Add(-2 * time.Hour)}
	mustNoErr(t, s.CreateSnapshot(ctx, snap))
	finding := models.Finding{
		ID: "ra-exp-fnd", Fingerprint: "fp-ra-exp", RuleID: "cve.package", Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Title: "Expiring RA finding", Description: "d",
		CVEIDs:   []string{"CVE-2026-4444"},
		Evidence: map[string]any{"package_name": "openssl", "package_version": "3.0.1"},
	}
	_, err := s.UpsertFindings(ctx, ws, host.ID, []models.Finding{finding}, now.Add(-2*time.Hour))
	mustNoErr(t, err)
	memberHash := bytes.Repeat([]byte{0x61}, 32)
	caseKey := bytes.Repeat([]byte{0x62}, 32)
	targetHash := bytes.Repeat([]byte{0x63}, 32)
	stBefore, err := s.GetHostCaseState(ctx, ws, host.ID)
	mustNoErr(t, err)
	t0ms := now.Add(-2 * time.Hour).UnixMilli()
	mustNoErr(t, s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: host.ID, ExpectedCaseGeneration: stBefore.CaseGeneration, ExpectedHostRevision: stBefore.Revision,
		NowMs: t0ms,
		UpsertCases: []models.Case{{
			WorkspaceID: ws, ID: "ra-exp-case", HostID: host.ID, CaseKey: caseKey, Kind: models.CaseKindPackage,
			Target: models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"}, State: models.CaseStateOpen,
			Severity: models.SeverityHigh, MemberHash: memberHash, CreatedMs: t0ms, LastSeenMs: t0ms,
		}},
		CaseFindings: map[string][]models.CaseFinding{"ra-exp-case": {{
			WorkspaceID: ws, CaseID: "ra-exp-case", FindingID: finding.ID, Fingerprint: "fp-ra-exp",
			RuleID: "cve.package", Category: models.CategoryCVE, TargetHash: targetHash,
			FirstSeenMs: t0ms, LastSeenMs: t0ms, Active: true,
		}}},
	}))
	raRes, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID: "ra-exp-1", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2026-4444",
			Owner: "sec@example", ApproverID: "usr-ra", ApproverEmail: "sec@example",
			JustificationCode: "mitigated", Justification: "temporary",
			VEXStatus: "not_affected", Status: models.RiskAcceptanceStatusActive,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
		},
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: ws, HostID: host.ID, CVEID: "CVE-2026-4444", PackageName: "openssl", PackageVersion: "3.0.1",
		}},
		Now: now.Add(-time.Hour),
	})
	mustNoErr(t, err)
	supFnd, err := s.GetFinding(ctx, ws, finding.ID)
	mustNoErr(t, err)
	if supFnd.Status != models.FindingStatusSuppressed {
		t.Fatalf("expected suppressed finding before expiry, got %s", supFnd.Status)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE risk_acceptances SET expires_at = $1 WHERE workspace_id = $2 AND id = $3`, now.Add(-time.Minute), ws, raRes.Acceptance.ID)
	mustNoErr(t, err)
	beforeHost, err := s.GetHostCaseState(ctx, ws, host.ID)
	mustNoErr(t, err)

	cats, err := s.ListCaseFindingCategories(ctx, ws, []string{"ra-exp-case"})
	mustNoErr(t, err)
	if len(cats["ra-exp-case"]) != 1 || cats["ra-exp-case"][0].FindingCategory != models.CategoryCVE {
		t.Fatalf("unexpected case categories after RA expiry: %+v", cats)
	}
	reopened, err := s.GetFinding(ctx, ws, finding.ID)
	mustNoErr(t, err)
	if reopened.Status != models.FindingStatusOpen {
		t.Fatalf("expired RA did not reopen finding, status = %s", reopened.Status)
	}
	afterHost, err := s.GetHostCaseState(ctx, ws, host.ID)
	mustNoErr(t, err)
	if afterHost.CaseGeneration <= beforeHost.CaseGeneration || !afterHost.CasePending {
		t.Fatalf("expired RA did not invalidate host case state: before=%+v after=%+v", beforeHost, afterHost)
	}
	auditEntry, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "aud_ra_exp_"+raRes.Acceptance.ID)
	mustNoErr(t, err)
	if auditEntry == nil || auditEntry.EventID != "aud_ra_exp_"+raRes.Acceptance.ID {
		t.Fatalf("missing risk_acceptance.expired governance audit entry: %+v", auditEntry)
	}
}

func TestPostgresDetachedCaseContractsRegression(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	now := time.Unix(50000, 0).UTC()
	host := models.Host{
		ID: "detach-host", WorkspaceID: ws, Hostname: "detach.example",
		CreatedAt: now, Revision: 1, Status: models.HostStatusOnline,
	}
	mustNoErr(t, s.UpsertHost(ctx, host))
	snap := models.Snapshot{ID: "detach-snap", WorkspaceID: ws, HostID: host.ID, CollectedAt: now, CreatedAt: now}
	mustNoErr(t, s.CreateSnapshot(ctx, snap))
	finding := models.Finding{
		ID: "detach-fnd", Fingerprint: "fp-detach", RuleID: "ssh.root", Category: models.CategorySSH,
		Severity: models.SeverityHigh, Title: "Detach finding", Description: "d",
	}
	_, err := s.UpsertFindings(ctx, ws, host.ID, []models.Finding{finding}, now)
	mustNoErr(t, err)
	memberHash := bytes.Repeat([]byte{0x71}, 32)
	caseKey := bytes.Repeat([]byte{0x72}, 32)
	targetHash := bytes.Repeat([]byte{0x73}, 32)
	stBefore, err := s.GetHostCaseState(ctx, ws, host.ID)
	mustNoErr(t, err)
	mustNoErr(t, s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: host.ID, ExpectedCaseGeneration: stBefore.CaseGeneration, ExpectedHostRevision: stBefore.Revision,
		NowMs: now.UnixMilli(),
		UpsertCases: []models.Case{{
			WorkspaceID: ws, ID: "detach-case", HostID: host.ID, CaseKey: caseKey, Kind: models.CaseKindSSH,
			Target: models.CaseTarget{Kind: models.CaseKindSSH, Fingerprint: "fp-detach"}, State: models.CaseStateOpen,
			Severity: models.SeverityHigh, MemberHash: memberHash, CreatedMs: now.UnixMilli(), LastSeenMs: now.UnixMilli(),
		}},
		CaseFindings: map[string][]models.CaseFinding{"detach-case": {{
			WorkspaceID: ws, CaseID: "detach-case", FindingID: finding.ID, Fingerprint: "fp-detach",
			RuleID: "ssh.root", Category: models.CategorySSH, TargetHash: targetHash,
			FirstSeenMs: now.UnixMilli(), LastSeenMs: now.UnixMilli(), Active: true,
		}}},
	}))
	reqHash1 := sha256.Sum256([]byte("req-1"))
	reqHash2 := sha256.Sum256([]byte("req-2"))
	commitDigest := "sha1:" + strings.Repeat("c", 40)
	chRes, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "detach-case", ExpectedCaseVersion: 1, NowMs: now.Add(time.Second).UnixMilli(),
		Change: models.CaseChange{
			ID: "detach-chg-1", IdempotencyKey: "k1", RequestHash: reqHash1[:],
			Kind: models.CaseChangeKindPullRequest, RepositoryRef: "org/repo", ChangeRef: "refs/pull/1",
			CommitDigest: commitDigest, Phase: models.CaseChangePhaseProposed,
			ActorKind: "user", ActorID: "usr-1",
		},
	})
	mustNoErr(t, err)
	if chRes.IdempotentHit {
		t.Fatal("first change should not be idempotent hit")
	}
	mustNoErr(t, s.DeleteHost(ctx, ws, host.ID))

	hit, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "detach-case", ExpectedCaseVersion: 1, NowMs: now.Add(2 * time.Second).UnixMilli(),
		Change: models.CaseChange{
			ID: "detach-chg-replay", IdempotencyKey: "k1", RequestHash: reqHash1[:],
			Kind: models.CaseChangeKindPullRequest, RepositoryRef: "org/repo", ChangeRef: "refs/pull/1",
			CommitDigest: commitDigest, Phase: models.CaseChangePhaseProposed,
			ActorKind: "user", ActorID: "usr-1",
		},
	})
	mustNoErr(t, err)
	if !hit.IdempotentHit || hit.Change.ID != "detach-chg-1" {
		t.Fatalf("detached idempotent replay = %+v", hit)
	}
	if _, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "detach-case", ExpectedCaseVersion: 1, NowMs: now.Add(3 * time.Second).UnixMilli(),
		Change: models.CaseChange{
			ID: "detach-chg-conflict", IdempotencyKey: "k1", RequestHash: reqHash2[:],
			Kind: models.CaseChangeKindPullRequest, RepositoryRef: "org/repo", ChangeRef: "refs/pull/1",
			CommitDigest: commitDigest, Phase: models.CaseChangePhaseProposed,
			ActorKind: "user", ActorID: "usr-1",
		},
	}); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("detached idempotency conflict err = %v, want ErrIdempotencyConflict", err)
	}
	if _, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "detach-case", ExpectedCaseVersion: 2, NowMs: now.Add(4 * time.Second).UnixMilli(),
		Change: models.CaseChange{
			ID: "detach-chg-new", IdempotencyKey: "k2", RequestHash: reqHash2[:],
			Kind: models.CaseChangeKindPullRequest, RepositoryRef: "org/repo", ChangeRef: "refs/pull/1",
			CommitDigest: commitDigest, Phase: models.CaseChangePhaseProposed,
			ActorKind: "user", ActorID: "usr-1",
		},
	}); !errors.Is(err, store.ErrCaseDetached) {
		t.Fatalf("detached new change err = %v, want ErrCaseDetached", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, err)
	evidenceHash := bytes.Repeat([]byte{0x74}, 32)
	verifiedMs := now.Add(5 * time.Second).UnixMilli()
	payload := proof.Payload{
		Schema: proof.SchemaVersion, WorkspaceID: ws, CaseID: "detach-case", ChangeID: "detach-chg-1", HostID: host.ID,
		SnapshotID: snap.ID, HostRevision: 1, MemberHash: "sha256:" + hex.EncodeToString(memberHash),
		EvidenceHash: "sha256:" + hex.EncodeToString(evidenceHash), PredicateVersion: 1,
		VerifierVersion: "vulnfrog-verifier/1.0", ObservedAtMs: verifiedMs - 1000, VerifiedAtMs: verifiedMs,
		GovernanceEventID: "evt-detach-verify", Result: "passed",
		Predicates: []proof.PredicateResult{{
			ID: "pred-ssh-1", Family: "ssh", Status: "passed",
			EvidenceRefs: []proof.EvidenceRef{{Kind: "config", Collector: "ssh", ID: "sshd", Hash: "sha256:" + hex.EncodeToString(evidenceHash)}},
		}},
	}
	signed, err := proof.Sign(payload, priv)
	mustNoErr(t, err)
	closureJSON, err := json.Marshal([]models.CaseProofClosureFinding{{
		FindingID: finding.ID, Fingerprint: finding.Fingerprint, RuleID: finding.RuleID,
		Category: finding.Category, Title: finding.Title, Severity: finding.Severity,
		FirstSeenAt: now, HostID: host.ID, Hostname: host.Hostname,
	}})
	mustNoErr(t, err)
	if _, err := s.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
		WorkspaceID: ws, SigningPublicKey: &priv.PublicKey, CaseID: "detach-case", ExpectedCaseVersion: 2,
		ExpectedHostRev: 1, ExpectedSnapshotID: snap.ID, ExpectedChangeID: "detach-chg-1",
		ExpectedCaseGeneration: 1, ExpectedEvidenceEpoch: "ep-1", ExpectedMemberHash: memberHash,
		GovernanceAudit: governanceAuditParams(ws, "evt-detach-verify", time.UnixMilli(verifiedMs)),
		NowMs:           verifiedMs,
		Proof: models.CaseProof{
			WorkspaceID: ws, ID: "detach-proof", CaseID: "detach-case", ChangeID: "detach-chg-1", SnapshotID: snap.ID,
			HostRevision: 1, PredicateVersion: 1, VerifierVersion: "vulnfrog-verifier/1.0",
			ObservedMs: verifiedMs - 1000, VerifiedMs: verifiedMs, MemberHash: memberHash, EvidenceHash: evidenceHash,
			PayloadJSON: signed.PayloadJSON, PayloadHash: signed.PayloadHash[:], SignatureDER: signed.SignatureDER,
			SigningKeyID: signed.SigningKeyID, GovernanceEventID: "evt-detach-verify", ClosureFindingsJSON: string(closureJSON),
		},
	}); !errors.Is(err, store.ErrCaseDetached) {
		t.Fatalf("detached CommitCaseVerification err = %v, want ErrCaseDetached", err)
	}
}

func TestPostgresAtomicMaxIdleConnsRegression(t *testing.T) {
	ctx := t.Context()
	base := testPostgres(t)
	st, err := OpenWithConfig(ctx, Config{DSN: postgresSchemaDSN(t, base), MaxConns: 6, MaxIdleConns: 2})
	mustNoErr(t, err)
	defer st.Close()

	const workers = 6
	ready := make(chan struct{}, workers)
	release := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := st.db.BeginTx(ctx, nil)
			if err != nil {
				ready <- struct{}{}
				errCh <- err
				return
			}
			var one int
			if err := tx.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
				_ = tx.Rollback()
				ready <- struct{}{}
				errCh <- err
				return
			}
			ready <- struct{}{}
			<-release
			errCh <- tx.Commit()
		}()
	}
	for range workers {
		<-ready
	}
	close(release)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		mustNoErr(t, err)
	}
	if got := st.db.Stats().Idle; got > 2 {
		t.Fatalf("idle connections = %d, want <= 2", got)
	}
}
