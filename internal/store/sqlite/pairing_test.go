package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestMigrationV5Upgrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer func() { _ = raw.Close() }()

	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	apply := func(m migration) {
		t.Helper()
		tx, err := raw.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin v%d: %v", m.version, err)
		}
		defer tx.Rollback()
		for _, stmt := range m.statements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if m.postMigrate != nil {
			if err := m.postMigrate(ctx, tx); err != nil {
				t.Fatalf("v%d post-migrate: %v", m.version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			t.Fatalf("record v%d: %v", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit v%d: %v", m.version, err)
		}
	}

	for _, m := range migrations {
		if m.version >= 4 {
			break
		}
		apply(m)
	}

	now := formatTime(time.Now().UTC())
	legacyInserts := []string{
		`INSERT INTO workspaces(id, name, created_at) VALUES('ws_legacy', 'Legacy', '` + now + `')`,
		`INSERT INTO policies(workspace_id, min_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, updated_at) VALUES('ws_legacy', 'high', 60, 14, 7, 5, 1, 0, 'standard', '` + now + `')`,
		`INSERT INTO users(id, workspace_id, email, password_hash, role, created_at) VALUES('usr_legacy', 'ws_legacy', 'legacy@example.com', 'hash', 'admin', '` + now + `')`,
		`INSERT INTO hosts(id, workspace_id, hostname, status, created_at) VALUES('host_legacy', 'ws_legacy', 'legacy-host', 'online', '` + now + `')`,
		`INSERT INTO findings(id, workspace_id, host_id, fingerprint, title, first_seen_at, last_seen_at) VALUES('fnd_legacy', 'ws_legacy', 'host_legacy', 'fp-legacy', 'legacy finding', '` + now + `', '` + now + `')`,
	}
	for _, stmt := range legacyInserts {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("legacy insert %q: %v", stmt, err)
		}
	}

	for _, m := range migrations {
		if m.version == 4 {
			apply(m)
		}
	}

	expires := formatTime(time.Now().UTC().Add(time.Hour))
	revokedAt := formatTime(time.Now().UTC().Add(-time.Minute))
	lastUsedAt := formatTime(time.Now().UTC().Add(-2 * time.Minute))
	if _, err := raw.Exec(
		`INSERT INTO oauth_tokens(id, token_hash, refresh_token_hash, client_id, user_id, workspace_id, scope, permissions_json, expires_at, revoked_at, created_at, last_used_at) VALUES('otok_legacy', 'legacy-access', 'legacy-refresh', 'client_legacy', 'usr_legacy', 'ws_legacy', 'read', '["hosts:read"]', ?, ?, ?, ?)`,
		expires, revokedAt, now, lastUsedAt); err != nil {
		t.Fatalf("insert legacy oauth token: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open upgraded store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 5`).Scan(&applied); err != nil {
		t.Fatalf("count v5 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v5 applied = %d, want 1", applied)
	}

	var userNullable int
	if err := s.db.QueryRowContext(ctx, `SELECT "notnull" FROM pragma_table_info('oauth_tokens') WHERE name = 'user_id'`).Scan(&userNullable); err != nil {
		t.Fatalf("inspect oauth_tokens.user_id: %v", err)
	}
	if userNullable != 0 {
		t.Fatalf("oauth_tokens.user_id notnull = %d, want 0", userNullable)
	}

	ws, err := s.GetWorkspace(ctx, "ws_legacy")
	if err != nil || ws.Name != "Legacy" {
		t.Fatalf("legacy workspace = %+v, %v", ws, err)
	}
	user, err := s.GetUserByIDGlobal(ctx, "usr_legacy")
	if err != nil || user.Email != "legacy@example.com" {
		t.Fatalf("legacy user = %+v, %v", user, err)
	}
	host, err := s.GetHost(ctx, "ws_legacy", "host_legacy")
	if err != nil || host.Hostname != "legacy-host" {
		t.Fatalf("legacy host = %+v, %v", host, err)
	}
	finding, err := s.GetFindingByFingerprint(ctx, "ws_legacy", "fp-legacy")
	if err != nil || finding.Title != "legacy finding" {
		t.Fatalf("legacy finding = %+v, %v", finding, err)
	}
	tok, err := s.GetOAuthTokenByAccessHash(ctx, "legacy-access")
	if err != nil || tok.UserID != "usr_legacy" || tok.WorkspaceID != "ws_legacy" {
		t.Fatalf("legacy oauth token = %+v, %v", tok, err)
	}

	serviceToken := models.OAuthToken{
		ID: "otok_service", TokenHash: "service-access", ClientID: "client_service",
		WorkspaceID: "ws_legacy", Scope: "read", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := s.CreateOAuthToken(ctx, serviceToken); err != nil {
		t.Fatalf("create service token without user: %v", err)
	}
	gotService, err := s.GetOAuthTokenByAccessHash(ctx, "service-access")
	if err != nil || gotService.UserID != "" || gotService.WorkspaceID != "ws_legacy" {
		t.Fatalf("service token = %+v, %v", gotService, err)
	}

	fkViolations := 0
	fkRows, err := s.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatalf("foreign_key_check: %v", err)
	}
	for fkRows.Next() {
		fkViolations++
	}
	if err := fkRows.Err(); err != nil {
		fkRows.Close()
		t.Fatalf("foreign_key_check rows: %v", err)
	}
	fkRows.Close()
	if fkViolations != 0 {
		t.Fatalf("foreign_key_check violations = %d, want 0", fkViolations)
	}

	var refreshHash, permissionsJSON string
	var migratedRevokedAt, migratedLastUsedAt sql.NullString
	if err := s.db.QueryRowContext(ctx,
		`SELECT refresh_token_hash, permissions_json, revoked_at, last_used_at FROM oauth_tokens WHERE id = 'otok_legacy'`).
		Scan(&refreshHash, &permissionsJSON, &migratedRevokedAt, &migratedLastUsedAt); err != nil {
		t.Fatalf("inspect migrated oauth token: %v", err)
	}
	if refreshHash != "legacy-refresh" {
		t.Errorf("refresh_token_hash = %q, want legacy-refresh", refreshHash)
	}
	if permissionsJSON != `["hosts:read"]` {
		t.Errorf("permissions_json = %q, want preserved permissions", permissionsJSON)
	}
	if !migratedRevokedAt.Valid || migratedRevokedAt.String != revokedAt {
		t.Errorf("revoked_at = %+v, want %q", migratedRevokedAt, revokedAt)
	}
	if !migratedLastUsedAt.Valid || migratedLastUsedAt.String != lastUsedAt {
		t.Errorf("last_used_at = %+v, want %q", migratedLastUsedAt, lastUsedAt)
	}
}

func TestMigrationV6UpgradePreservesDataAndDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer func() { _ = raw.Close() }()

	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version > 5 {
			break
		}
		tx, err := raw.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin v%d: %v", m.version, err)
		}
		for _, stmt := range m.statements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				tx.Rollback()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if m.postMigrate != nil {
			if err := m.postMigrate(ctx, tx); err != nil {
				tx.Rollback()
				t.Fatalf("v%d post-migrate: %v", m.version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			tx.Rollback()
			t.Fatalf("record v%d: %v", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit v%d: %v", m.version, err)
		}
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	expires := formatTime(now.Add(time.Hour))
	inserts := []struct {
		name string
		sql  string
		args []any
	}{
		{"workspace", `INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, []any{"ws_legacy", "Legacy", nowStr}},
		{"policy", `INSERT INTO policies(workspace_id, min_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, runtime_allowlist_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, []any{"ws_legacy", "high", 60, 14, 7, 5, 1, 0, "standard", `["/tmp/exec"]`, nowStr}},
		{"user", `INSERT INTO users(id, workspace_id, email, password_hash, role, created_at) VALUES(?, ?, ?, ?, ?, ?)`, []any{"usr_legacy", "ws_legacy", "legacy@example.com", "hash", "admin", nowStr}},
		{"role", `INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, []any{"role_legacy", "ws_legacy", "Owner", "legacy role", `["*"]`, 1, nowStr, nowStr}},
		{"member", `INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)`, []any{"ws_legacy", "usr_legacy", "role_legacy", nowStr}},
		{"host", `INSERT INTO hosts(id, workspace_id, hostname, status, created_at) VALUES(?, ?, ?, ?, ?)`, []any{"host_legacy", "ws_legacy", "legacy-host", "online", nowStr}},
		{"oauth token", `INSERT INTO oauth_tokens(id, token_hash, refresh_token_hash, client_id, user_id, workspace_id, scope, permissions_json, expires_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, []any{"otok_legacy", "legacy-access", "legacy-refresh", "client_legacy", "usr_legacy", "ws_legacy", "read", `["hosts:read"]`, expires, nowStr}},
	}
	for _, ins := range inserts {
		if _, err := raw.Exec(ins.sql, ins.args...); err != nil {
			t.Fatalf("insert %s: %v", ins.name, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open upgraded store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 6`).Scan(&applied); err != nil {
		t.Fatalf("count v6 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v6 applied = %d, want 1", applied)
	}

	ws, err := s.GetWorkspace(ctx, "ws_legacy")
	if err != nil || ws.Name != "Legacy" {
		t.Fatalf("legacy workspace = %+v, %v", ws, err)
	}
	user, err := s.GetUserByIDGlobal(ctx, "usr_legacy")
	if err != nil || user.Email != "legacy@example.com" {
		t.Fatalf("legacy user = %+v, %v", user, err)
	}
	host, err := s.GetHost(ctx, "ws_legacy", "host_legacy")
	if err != nil || host.Hostname != "legacy-host" {
		t.Fatalf("legacy host = %+v, %v", host, err)
	}
	var roleName string
	if err := s.db.QueryRowContext(ctx, `SELECT name FROM workspace_roles WHERE id = 'role_legacy'`).Scan(&roleName); err != nil || roleName != "Owner" {
		t.Fatalf("legacy role = %q, %v", roleName, err)
	}
	var memberCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_members WHERE workspace_id = 'ws_legacy' AND user_id = 'usr_legacy'`).Scan(&memberCount); err != nil || memberCount != 1 {
		t.Fatalf("legacy member count = %d, %v", memberCount, err)
	}
	tok, err := s.GetOAuthTokenByAccessHash(ctx, "legacy-access")
	if err != nil || tok.UserID != "usr_legacy" || tok.WorkspaceID != "ws_legacy" {
		t.Fatalf("legacy oauth token = %+v, %v", tok, err)
	}

	policy, err := s.GetPolicy(ctx, "ws_legacy")
	if err != nil {
		t.Fatalf("get legacy policy: %v", err)
	}
	if policy.DefaultTriagePrompt != "" || policy.CanaryPaths == nil || len(policy.CanaryPaths) != 0 {
		t.Fatalf("legacy policy v6 defaults = %+v", policy)
	}
	if policy.MinAlertSeverity != models.SeverityHigh || policy.AlertCooldownMinutes != 60 || !policy.EnableOSV {
		t.Fatalf("legacy policy values lost = %+v", policy)
	}
	policy.DefaultTriagePrompt = "Investigate the canary hit"
	policy.CanaryPaths = []string{"/etc/vulnfrog/canary", "/opt/traps"}
	if err := s.UpsertPolicy(ctx, *policy); err != nil {
		t.Fatalf("upsert policy v6 fields: %v", err)
	}
	gotPolicy, err := s.GetPolicy(ctx, "ws_legacy")
	if err != nil {
		t.Fatalf("reget policy: %v", err)
	}
	if gotPolicy.DefaultTriagePrompt != "Investigate the canary hit" || len(gotPolicy.CanaryPaths) != 2 || gotPolicy.CanaryPaths[1] != "/opt/traps" {
		t.Fatalf("policy v6 fields not persisted: %+v", gotPolicy)
	}

	tableRows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("list sqlite tables: %v", err)
	}
	defer tableRows.Close()
	for tableRows.Next() {
		var name string
		if err := tableRows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		lower := strings.ToLower(name)
		if strings.Contains(lower, "audit") || strings.Contains(lower, "log") {
			t.Fatalf("unexpected raw log/audit table %q", name)
		}
	}
	if err := tableRows.Err(); err != nil {
		t.Fatalf("iterate sqlite tables: %v", err)
	}
}

func TestHostPairingLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	base := time.Now().UTC().Truncate(time.Second)

	if err := s.CreateHostPairing(ctx, models.HostPairing{
		PairingCode: "ABCD-1234", SecretHash: "secret-a", Hostname: "web-1", OS: "linux",
		IPs: []string{"10.0.0.5"}, Tags: map[string]string{"env": "prod"},
		ExpiresAt: base.Add(time.Hour), CreatedAt: base,
	}); err != nil {
		t.Fatalf("create pairing: %v", err)
	}
	if err := s.CreateHostPairing(ctx, models.HostPairing{
		PairingCode: "ABCD-1234", SecretHash: "secret-b", ExpiresAt: base.Add(time.Hour),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate pairing code error = %v, want ErrConflict", err)
	}

	got, err := s.GetHostPairing(ctx, "abcd-1234")
	if err != nil {
		t.Fatalf("get pairing by lowercase code: %v", err)
	}
	if got.Status != models.PairingStatusPending || got.Hostname != "web-1" || got.ID == "" {
		t.Fatalf("pairing = %+v", got)
	}
	if len(got.IPs) != 1 || got.IPs[0] != "10.0.0.5" || got.Tags["env"] != "prod" {
		t.Fatalf("pairing metadata = %+v", got)
	}
	if _, err := s.GetHostPairing(ctx, "pair_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing pairing error = %v, want ErrNotFound", err)
	}

	if err := s.CreateHostPairing(ctx, models.HostPairing{
		PairingCode: "WXYZ-9999", SecretHash: "secret-c", ExpiresAt: base.Add(time.Hour), CreatedAt: base.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("create older pairing: %v", err)
	}

	pending, err := s.ListHostPairings(ctx, models.DefaultWorkspaceID, models.PairingStatusPending, base, 0)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending pairings = %+v, %v", pending, err)
	}
	if pending[0].PairingCode != "ABCD-1234" {
		t.Fatalf("pending order = %+v, want newest first", pending)
	}
	limited, err := s.ListHostPairings(ctx, models.DefaultWorkspaceID, "", base, 1)
	if err != nil || len(limited) != 1 || limited[0].PairingCode != "ABCD-1234" {
		t.Fatalf("limited pairings = %+v, %v", limited, err)
	}
	approvedList, err := s.ListHostPairings(ctx, models.DefaultWorkspaceID, models.PairingStatusApproved, base, 0)
	if err != nil || approvedList == nil || len(approvedList) != 0 {
		t.Fatalf("approved pairings = %+v, %v", approvedList, err)
	}

	approved, err := s.ApproveHostPairing(ctx, "abcd-1234", models.DefaultWorkspaceID, "usr_admin", base.Add(time.Minute))
	if err != nil {
		t.Fatalf("approve pairing: %v", err)
	}
	if approved.Status != models.PairingStatusApproved || approved.WorkspaceID != models.DefaultWorkspaceID || approved.ApprovedBy != "usr_admin" {
		t.Fatalf("approved pairing = %+v", approved)
	}
	if _, err := s.ApproveHostPairing(ctx, got.ID, models.DefaultWorkspaceID, "usr_admin", base.Add(time.Minute)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("re-approve error = %v, want ErrConflict", err)
	}

	if _, err := s.ConsumeHostPairing(ctx, approved.ID, "wrong-secret", "host_1", base.Add(2*time.Minute)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("wrong secret consume error = %v, want ErrConflict", err)
	}
	consumed, err := s.ConsumeHostPairing(ctx, approved.ID, "secret-a", "host_1", base.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("consume pairing: %v", err)
	}
	if consumed.Status != models.PairingStatusConsumed || consumed.HostID != "host_1" {
		t.Fatalf("consumed pairing = %+v", consumed)
	}
	if _, err := s.ConsumeHostPairing(ctx, approved.ID, "secret-a", "host_1", base.Add(3*time.Minute)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second consume error = %v, want ErrConflict", err)
	}
	if _, err := s.ConsumeHostPairing(ctx, "pair_missing", "secret-a", "host_1", base); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("consume missing pairing error = %v, want ErrNotFound", err)
	}

	if err := s.CreateHostPairing(ctx, models.HostPairing{
		PairingCode: "REJ-0001", SecretHash: "secret-rej", ExpiresAt: base.Add(time.Hour), CreatedAt: base,
	}); err != nil {
		t.Fatalf("create rejected pairing: %v", err)
	}
	rejected, err := s.RejectHostPairing(ctx, "rej-0001", models.DefaultWorkspaceID, "usr_admin", base.Add(time.Minute))
	if err != nil || rejected.Status != models.PairingStatusRejected || rejected.ApprovedBy != "usr_admin" {
		t.Fatalf("rejected pairing = %+v, %v", rejected, err)
	}
	if _, err := s.ApproveHostPairing(ctx, "REJ-0001", models.DefaultWorkspaceID, "usr_admin", base.Add(2*time.Minute)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("approve rejected pairing error = %v, want ErrConflict", err)
	}
	if _, err := s.ConsumeHostPairing(ctx, rejected.ID, "secret-rej", "host_2", base.Add(2*time.Minute)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("consume rejected pairing error = %v, want ErrConflict", err)
	}

	if err := s.CreateHostPairing(ctx, models.HostPairing{
		PairingCode: "EXP-0001", SecretHash: "secret-exp", ExpiresAt: base.Add(-time.Minute), CreatedAt: base.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("create expired pairing: %v", err)
	}
	if _, err := s.ApproveHostPairing(ctx, "EXP-0001", models.DefaultWorkspaceID, "usr_admin", base); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("approve expired pairing error = %v, want ErrConflict", err)
	}

	if err := s.CreateHostPairing(ctx, models.HostPairing{
		PairingCode: "EXP-0002", SecretHash: "secret-exp2", ExpiresAt: base.Add(time.Hour), CreatedAt: base,
	}); err != nil {
		t.Fatalf("create soon-expired pairing: %v", err)
	}
	expPairing, err := s.ApproveHostPairing(ctx, "EXP-0002", models.DefaultWorkspaceID, "usr_admin", base)
	if err != nil {
		t.Fatalf("approve soon-expired pairing: %v", err)
	}
	if _, err := s.ConsumeHostPairing(ctx, expPairing.ID, "secret-exp2", "host_3", base.Add(2*time.Hour)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("consume expired pairing error = %v, want ErrConflict", err)
	}
}

func TestLegacyUnboundPairingRequiresMatchingWorkspace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.CreateHostPairing(ctx, models.HostPairing{
		ID: "pair_unbound", PairingCode: "UNBN-0001", SecretHash: "secret-unbound",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create unbound pairing: %v", err)
	}

	const missingWS = "ws_nonexistent"
	if pending, err := s.ListHostPairings(ctx, missingWS, models.PairingStatusPending, now, 10); err != nil || len(pending) != 0 {
		t.Fatalf("ListHostPairings(%q, pending) = %+v, %v, want empty", missingWS, pending, err)
	}
	if all, err := s.ListHostPairings(ctx, missingWS, "", now, 10); err != nil || len(all) != 0 {
		t.Fatalf("ListHostPairings(%q, all) = %+v, %v, want empty", missingWS, all, err)
	}
	if _, err := s.ApproveHostPairing(ctx, "pair_unbound", missingWS, "admin", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ApproveHostPairing(%q) error = %v, want ErrNotFound", missingWS, err)
	}
	if _, err := s.RejectHostPairing(ctx, "pair_unbound", missingWS, "admin", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RejectHostPairing(%q) error = %v, want ErrNotFound", missingWS, err)
	}
	stored, err := s.GetHostPairing(ctx, "pair_unbound")
	if err != nil || stored.Status != models.PairingStatusPending || stored.WorkspaceID != "" {
		t.Fatalf("unbound pairing after denied transitions = %+v, %v", stored, err)
	}
}

func TestApproveHostPairingRejectsWorkspaceRebind(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()
	const boundWS = "ws_bound"

	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: boundWS, Name: "Bound"}); err != nil {
		t.Fatalf("ensure bound workspace: %v", err)
	}
	if err := s.CreateHostPairing(ctx, models.HostPairing{
		ID: "pair_bound", PairingCode: "BOUND-0001", SecretHash: "secret-bound",
		WorkspaceID: boundWS, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create bound pairing: %v", err)
	}

	if _, err := s.ApproveHostPairing(ctx, "pair_bound", models.DefaultWorkspaceID, "usr_admin", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace approval error = %v, want ErrNotFound", err)
	}
	pending, err := s.GetHostPairing(ctx, "pair_bound")
	if err != nil || pending.Status != models.PairingStatusPending || pending.WorkspaceID != boundWS {
		t.Fatalf("pairing after rejected approval = %+v, %v", pending, err)
	}

	approved, err := s.ApproveHostPairing(ctx, "pair_bound", boundWS, "usr_admin", now)
	if err != nil {
		t.Fatalf("approve in bound workspace: %v", err)
	}
	if approved.Status != models.PairingStatusApproved || approved.WorkspaceID != boundWS {
		t.Fatalf("approved pairing = %+v", approved)
	}
}

func TestHostPairingWorkspaceIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: "ws_a", Name: "A"}); err != nil {
		t.Fatalf("ensure ws_a: %v", err)
	}
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: "ws_b", Name: "B"}); err != nil {
		t.Fatalf("ensure ws_b: %v", err)
	}
	pairings := []models.HostPairing{
		{ID: "pair_a_pending", PairingCode: "AAAA-0001", SecretHash: "s-a-p", WorkspaceID: "ws_a", ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-5 * time.Minute)},
		{ID: "pair_a_approved", PairingCode: "AAAA-0002", SecretHash: "s-a-a", Status: models.PairingStatusApproved, WorkspaceID: "ws_a", ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-6 * time.Minute)},
		{ID: "pair_b_pending", PairingCode: "BBBB-0001", SecretHash: "s-b-p", WorkspaceID: "ws_b", ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-time.Minute)},
		{ID: "pair_b_approved", PairingCode: "BBBB-0002", SecretHash: "s-b-a", Status: models.PairingStatusApproved, WorkspaceID: "ws_b", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
		{ID: "pair_unbound", PairingCode: "UNBD-0001", SecretHash: "s-u", ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(time.Minute)},
	}
	for _, p := range pairings {
		if err := s.CreateHostPairing(ctx, p); err != nil {
			t.Fatalf("create pairing %s: %v", p.ID, err)
		}
	}
	ids := func(list []models.HostPairing) map[string]bool {
		out := map[string]bool{}
		for _, p := range list {
			out[p.ID] = true
		}
		return out
	}

	if _, err := s.ListHostPairings(ctx, "  ", "", now, 0); err == nil {
		t.Fatal("ListHostPairings accepted empty workspace")
	}
	pendingA, err := s.ListHostPairings(ctx, "ws_a", models.PairingStatusPending, now, 10)
	if err != nil {
		t.Fatalf("list ws_a pending: %v", err)
	}
	if got := ids(pendingA); len(got) != 1 || !got["pair_a_pending"] {
		t.Fatalf("ws_a pending = %+v", pendingA)
	}
	allA, err := s.ListHostPairings(ctx, "ws_a", "", now, 1)
	if err != nil || len(allA) != 1 || allA[0].ID != "pair_a_pending" {
		t.Fatalf("ws_a all limit 1 = %+v, %v (ws_b must not starve ws_a)", allA, err)
	}
	pendingB, err := s.ListHostPairings(ctx, "ws_b", models.PairingStatusPending, now, 10)
	if err != nil || len(pendingB) != 1 || pendingB[0].ID != "pair_b_pending" {
		t.Fatalf("ws_b pending = %+v, %v", pendingB, err)
	}
	approvedA, err := s.ListHostPairings(ctx, "ws_a", models.PairingStatusApproved, now, 10)
	if err != nil || len(approvedA) != 1 || approvedA[0].ID != "pair_a_approved" {
		t.Fatalf("ws_a approved = %+v, %v", approvedA, err)
	}
	approvedB, err := s.ListHostPairings(ctx, "ws_b", models.PairingStatusApproved, now, 10)
	if err != nil || len(approvedB) != 1 || approvedB[0].ID != "pair_b_approved" {
		t.Fatalf("ws_b approved = %+v, %v", approvedB, err)
	}

	crossCases := []struct {
		label string
		run   func() error
		want  error
	}{
		{"approve unbound in ws_a", func() error {
			_, err := s.ApproveHostPairing(ctx, "pair_unbound", "ws_a", "admin", now)
			return err
		}, store.ErrNotFound},
		{"reject unbound in ws_a", func() error {
			_, err := s.RejectHostPairing(ctx, "pair_unbound", "ws_a", "admin", now)
			return err
		}, store.ErrNotFound},
		{"approve ws_b pairing in ws_a", func() error {
			_, err := s.ApproveHostPairing(ctx, "pair_b_pending", "ws_a", "admin", now)
			return err
		}, store.ErrNotFound},
		{"reject ws_b pairing in ws_a", func() error {
			_, err := s.RejectHostPairing(ctx, "pair_b_pending", "ws_a", "admin", now)
			return err
		}, store.ErrNotFound},
		{"approve ws_a pairing in ws_b", func() error {
			_, err := s.ApproveHostPairing(ctx, "pair_a_pending", "ws_b", "admin", now)
			return err
		}, store.ErrNotFound},
		{"reject ws_a pairing in ws_b", func() error {
			_, err := s.RejectHostPairing(ctx, "pair_a_pending", "ws_b", "admin", now)
			return err
		}, store.ErrNotFound},
	}
	for _, tc := range crossCases {
		if err := tc.run(); !errors.Is(err, tc.want) {
			t.Errorf("%s error = %v, want %v", tc.label, err, tc.want)
		}
	}
	if _, err := s.ApproveHostPairing(ctx, "pair_unbound", " ", "admin", now); err == nil {
		t.Error("approve with empty workspace error = nil, want error")
	}
	if _, err := s.RejectHostPairing(ctx, "pair_unbound", "", "admin", now); err == nil {
		t.Error("reject with empty workspace error = nil, want error")
	}
	unbound, err := s.GetHostPairing(ctx, "pair_unbound")
	if err != nil || unbound.Status != models.PairingStatusPending || unbound.WorkspaceID != "" {
		t.Fatalf("unbound pairing after cross-workspace attempts = %+v, %v", unbound, err)
	}
	boundB, err := s.GetHostPairing(ctx, "pair_b_pending")
	if err != nil || boundB.Status != models.PairingStatusPending || boundB.WorkspaceID != "ws_b" {
		t.Fatalf("ws_b pairing after cross-workspace attempts = %+v, %v", boundB, err)
	}

	rejected, err := s.RejectHostPairing(ctx, "pair_a_pending", "ws_a", "admin", now)
	if err != nil || rejected.Status != models.PairingStatusRejected || rejected.WorkspaceID != "ws_a" {
		t.Fatalf("reject ws_a pairing = %+v, %v", rejected, err)
	}
}

func TestApproveHostPairingConcurrentRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()
	if err := s.CreateHostPairing(ctx, models.HostPairing{
		ID: "pair_race", PairingCode: "RACE-0001", SecretHash: "secret-race", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create pairing: %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	conflicts := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ApproveHostPairing(ctx, "RACE-0001", models.DefaultWorkspaceID, "admin", now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
			case errors.Is(err, store.ErrConflict):
				conflicts++
			default:
				t.Errorf("unexpected approval error: %v", err)
			}
		}()
	}
	wg.Wait()
	if successes != 1 || conflicts != workers-1 {
		t.Fatalf("race results: successes=%d conflicts=%d, want 1/%d", successes, conflicts, workers-1)
	}
	stored, err := s.GetHostPairing(ctx, "pair_race")
	if err != nil || stored.Status != models.PairingStatusApproved || stored.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("stored pairing after race = %+v, %v", stored, err)
	}
}

func TestPruneExpiredHostPairings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()

	pairings := []models.HostPairing{
		{ID: "pair_stale", PairingCode: "STAL-0001", SecretHash: "secret-stale", Status: models.PairingStatusPending, ExpiresAt: now.Add(-time.Minute)},
		{ID: "pair_live", PairingCode: "LIVE-0001", SecretHash: "secret-live", Status: models.PairingStatusPending, ExpiresAt: now.Add(time.Hour)},
		{ID: "pair_approved", PairingCode: "APPR-0001", SecretHash: "secret-approved", Status: models.PairingStatusApproved, ExpiresAt: now.Add(-time.Minute)},
	}
	for _, p := range pairings {
		if err := s.CreateHostPairing(ctx, p); err != nil {
			t.Fatalf("create pairing %s: %v", p.ID, err)
		}
	}

	if err := s.PruneExpiredHostPairings(ctx, now); err != nil {
		t.Fatalf("prune pairings: %v", err)
	}

	if _, err := s.GetHostPairing(ctx, "pair_stale"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired pending pairing still present: %v", err)
	}
	live, err := s.GetHostPairing(ctx, "pair_live")
	if err != nil || live.Status != models.PairingStatusPending {
		t.Fatalf("live pending pairing = %+v, %v", live, err)
	}
	approved, err := s.GetHostPairing(ctx, "pair_approved")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired approved pairing still present: %+v, %v", approved, err)
	}
}
