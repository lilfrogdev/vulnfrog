package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func hostTokenHex(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return fmt.Sprintf("%x", sum[:])
}

func seedHostWithToken(t *testing.T, s *SQLiteStore, ws, hostID, hostname, tokenHash string) {
	t.Helper()
	err := s.UpsertHost(context.Background(), models.Host{
		ID:             hostID,
		WorkspaceID:    ws,
		Hostname:       hostname,
		AgentTokenHash: tokenHash,
		Status:         models.HostStatusOnline,
	})
	if err != nil {
		t.Fatalf("upsert host %s: %v", hostID, err)
	}
}

func readHostTokenState(t *testing.T, s *SQLiteStore, ws, hostID string) (string, sql.NullString, sql.NullString, int64) {
	t.Helper()
	var primary string
	var prev, prevExp sql.NullString
	var gen int64
	err := s.db.QueryRowContext(context.Background(),
		`SELECT agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, agent_token_generation
		 FROM hosts WHERE workspace_id = ? AND id = ?`, ws, hostID).Scan(&primary, &prev, &prevExp, &gen)
	if err != nil {
		t.Fatalf("read host token state %s: %v", hostID, err)
	}
	return primary, prev, prevExp, gen
}

func hostTokenAuditParams(ws, eventID string, now time.Time) store.GovernanceAuditAppendParams {
	return store.GovernanceAuditAppendParams{
		WorkspaceID:   ws,
		EventID:       eventID,
		EventTimeMs:   now.UnixMilli(),
		PayloadHash:   testHash("payload:" + eventID),
		PayloadJSON:   fmt.Sprintf(`{"id":%q}`, eventID),
		LeaseDuration: time.Minute,
		Now:           now,
	}
}

func countGovernanceEvent(t *testing.T, s *SQLiteStore, ws, eventID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM governance_chain WHERE workspace_id = ? AND event_id = ?`, ws, eventID).Scan(&n); err != nil {
		t.Fatalf("count governance event %s: %v", eventID, err)
	}
	return n
}

func countGovernanceEvents(t *testing.T, s *SQLiteStore, ws string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM governance_chain WHERE workspace_id = ?`, ws).Scan(&n); err != nil {
		t.Fatalf("count governance events: %v", err)
	}
	return n
}

func roleHasPermission(role *models.WorkspaceRole, perm string) bool {
	for _, p := range role.Permissions {
		if p == perm {
			return true
		}
	}
	return false
}

func TestHostTokenMigrationV20FreshUpgradeAndRoleBackfill(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fresh := newTestStore(t)
	var version int
	if err := fresh.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("fresh schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	columns := map[string]bool{}
	rows, err := fresh.db.QueryContext(ctx, `PRAGMA table_info(hosts)`)
	if err != nil {
		t.Fatalf("table_info hosts: %v", err)
	}
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			t.Fatalf("scan table_info hosts: %v", err)
		}
		columns[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("table_info hosts rows: %v", err)
	}
	for _, col := range []string{"previous_agent_token_hash", "previous_agent_token_expires_at", "agent_token_generation"} {
		if !columns[col] {
			t.Fatalf("hosts.%s missing after migration 20", col)
		}
	}
	var schemaObjects int
	if err := fresh.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE name IN ('ux_hosts_previous_agent_token','trg_hosts_agent_token_cross_slot_insert','trg_hosts_agent_token_cross_slot_update')`).Scan(&schemaObjects); err != nil || schemaObjects != 3 {
		t.Fatalf("migration 20 trigger/index count = %d (err=%v), want 3", schemaObjects, err)
	}
	for _, tc := range []struct {
		name     string
		role     string
		expected bool
	}{
		{"owner", models.SystemRoleOwner, true},
		{"admin", models.SystemRoleAdmin, true},
		{"member", models.SystemRoleMember, false},
		{"viewer", models.SystemRoleViewer, false},
	} {
		role, err := fresh.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, tc.role)
		if err != nil {
			t.Fatalf("fresh %s role: %v", tc.name, err)
		}
		if got := roleHasPermission(role, models.PermHostsRotateToken); got != tc.expected {
			t.Fatalf("fresh %s has %s = %v, want %v", tc.name, models.PermHostsRotateToken, got, tc.expected)
		}
	}

	path := filepath.Join(t.TempDir(), "v18.db")
	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw v18: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 19 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if m.postMigrate != nil {
			tx, err := raw.BeginTx(ctx, nil)
			if err != nil {
				raw.Close()
				t.Fatalf("begin post-migrate v%d: %v", m.version, err)
			}
			if err := m.postMigrate(ctx, tx); err != nil {
				tx.Rollback()
				raw.Close()
				t.Fatalf("post-migrate v%d: %v", m.version, err)
			}
			if err := tx.Commit(); err != nil {
				raw.Close()
				t.Fatalf("commit post-migrate v%d: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}
	nowStr := formatTime(time.Now().UTC())
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES('ws_v18', 'Legacy', ?)`, nowStr); err != nil {
		raw.Close()
		t.Fatalf("insert workspace: %v", err)
	}
	for _, role := range []struct {
		id, name string
		system   int
	}{
		{"role_owner", "Owner", 1},
		{"role_admin", "admin", 1},
		{"role_member", "member", 1},
		{"role_viewer", "viewer", 1},
		{"role_custom", "operator", 0},
	} {
		if _, err := raw.Exec(`INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES(?, 'ws_v18', ?, '', '["hosts:read"]', ?, ?, ?)`,
			role.id, role.name, role.system, nowStr, nowStr); err != nil {
			raw.Close()
			t.Fatalf("insert role %s: %v", role.name, err)
		}
	}
	legacyToken := hostTokenHex("legacy-v18-primary")
	if _, err := raw.Exec(`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, created_at) VALUES('host_v18', 'ws_v18', 'legacy-host', ?, ?)`,
		legacyToken, nowStr); err != nil {
		raw.Close()
		t.Fatalf("insert legacy host: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw v18: %v", err)
	}

	upgraded, err := Open(path)
	if err != nil {
		t.Fatalf("open upgraded: %v", err)
	}
	defer upgraded.Close()
	if err := upgraded.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("upgraded schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	legacyHost, err := upgraded.GetHost(ctx, "ws_v18", "host_v18")
	if err != nil {
		t.Fatalf("get legacy host: %v", err)
	}
	if legacyHost.AgentTokenHash != legacyToken {
		t.Fatalf("legacy primary hash = %q, want preserved %q", legacyHost.AgentTokenHash, legacyToken)
	}
	primary, prev, prevExp, gen := readHostTokenState(t, upgraded, "ws_v18", "host_v18")
	if primary != legacyToken || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("legacy token state = (%q, %v, %v, %d), want preserved primary with null previous and generation 0", primary, prev, prevExp, gen)
	}
	for _, tc := range []struct {
		name     string
		role     string
		expected bool
	}{
		{"owner", "Owner", true},
		{"admin", "admin", true},
		{"member", "member", false},
		{"viewer", "viewer", false},
		{"custom", "operator", false},
	} {
		role, err := upgraded.GetWorkspaceRoleByName(ctx, "ws_v18", tc.role)
		if err != nil {
			t.Fatalf("upgraded role %s: %v", tc.name, err)
		}
		if got := roleHasPermission(role, models.PermHostsRotateToken); got != tc.expected {
			t.Fatalf("upgraded %s has %s = %v, want %v", tc.name, models.PermHostsRotateToken, got, tc.expected)
		}
	}
}

func TestHostTokenConstraintsTriggersAndUpsertPreservation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	t1 := hostTokenHex("primary-1")
	t2 := hostTokenHex("primary-2")
	seedHostWithToken(t, s, ws, "h1", "host-1", t1)
	seedHostWithToken(t, s, ws, "h2", "host-2", t2)
	expiry := formatTime(ts(2026, 12, 23, 10, 0, 0))
	p0 := hostTokenHex("previous-1")
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h1'`,
		p0, expiry, ws); err != nil {
		t.Fatalf("set valid previous token: %v", err)
	}

	invalidUpdates := []struct {
		name string
		sql  string
		args []any
	}{
		{"missing expiry", `UPDATE hosts SET previous_agent_token_hash = ? WHERE workspace_id = ? AND id = 'h2'`, []any{hostTokenHex("x1"), ws}},
		{"expiry without hash", `UPDATE hosts SET previous_agent_token_hash = NULL, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h2'`, []any{expiry, ws}},
		{"uppercase hash", `UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h2'`, []any{strings.ToUpper(p0), expiry, ws}},
		{"short hash", `UPDATE hosts SET previous_agent_token_hash = 'abcd', previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h2'`, []any{expiry, ws}},
		{"same as primary", `UPDATE hosts SET previous_agent_token_hash = agent_token_hash, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h2'`, []any{expiry, ws}},
		{"negative generation", `UPDATE hosts SET agent_token_generation = -1 WHERE workspace_id = ? AND id = 'h2'`, []any{ws}},
	}
	for _, tc := range invalidUpdates {
		if _, err := s.db.ExecContext(ctx, tc.sql, tc.args...); err == nil {
			t.Fatalf("invalid update %s unexpectedly succeeded", tc.name)
		}
	}

	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, created_at)
		 VALUES('h_inactive', ?, 'inactive', '', ?, ?, ?)`, ws, hostTokenHex("inactive-prev"), expiry, expiry); err == nil {
		t.Fatal("previous token on inactive host unexpectedly succeeded")
	}

	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h2'`,
		p0, expiry, ws); err == nil {
		t.Fatal("duplicate previous hash across hosts unexpectedly succeeded")
	}

	insertConflict := hostTokenHex("new")
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, created_at)
		 VALUES('h_conflict', ?, 'conflict', ?, ?, ?, ?)`, ws, p0, hostTokenHex("unrelated-prev"), expiry, expiry); err == nil || !strings.Contains(strings.ToLower(err.Error()), "agent token hash conflict across slots") {
		t.Fatalf("insert primary into other previous err = %v, want cross-slot conflict", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, created_at)
		 VALUES('h_conflict', ?, 'conflict', ?, ?, ?, ?)`, ws, insertConflict, t1, expiry, expiry); err == nil || !strings.Contains(strings.ToLower(err.Error()), "agent token hash conflict across slots") {
		t.Fatalf("insert other primary into previous err = %v, want cross-slot conflict", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET agent_token_hash = ? WHERE workspace_id = ? AND id = 'h2'`, p0, ws); err == nil || !strings.Contains(strings.ToLower(err.Error()), "agent token hash conflict across slots") {
		t.Fatalf("update primary to other previous err = %v, want cross-slot conflict", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h2'`, t1, expiry, ws); err == nil || !strings.Contains(strings.ToLower(err.Error()), "agent token hash conflict across slots") {
		t.Fatalf("update previous to other primary err = %v, want cross-slot conflict", err)
	}
	if err := s.UpsertHost(ctx, models.Host{
		ID: "h_upsert_conflict", WorkspaceID: ws, Hostname: "conflict", AgentTokenHash: p0, Status: models.HostStatusOnline,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("UpsertHost cross-slot conflict err = %v, want ErrConflict", err)
	}

	if err := s.UpsertHost(ctx, models.Host{
		ID: "h1", WorkspaceID: ws, Hostname: "host-1-renamed", AgentTokenHash: hostTokenHex("replacement"), Status: models.HostStatusOnline, Revision: 7,
	}); err != nil {
		t.Fatalf("UpsertHost update: %v", err)
	}
	host, err := s.GetHost(ctx, ws, "h1")
	if err != nil {
		t.Fatalf("GetHost after update: %v", err)
	}
	if host.Hostname != "host-1-renamed" {
		t.Fatalf("hostname = %q, want renamed", host.Hostname)
	}
	if host.AgentTokenHash != t1 {
		t.Fatalf("agent_token_hash overwritten to %q, want preserved %q", host.AgentTokenHash, t1)
	}
}

func TestDualSlotMatchingExpiryBoundaryAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 10, 0, 0)
	grace := 5 * time.Minute
	expiry := base.Add(grace)
	oldHash := hostTokenHex("dual-old")
	newHash := hostTokenHex("dual-new")
	seedHostWithToken(t, s, ws, "h_dual", "dual-host", oldHash)
	rot, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_dual", ExpectedGeneration: 0, NewHash: newHash,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "dual-slot:rotate:1", base),
	})
	if err != nil {
		t.Fatalf("RotateHostToken overlap: %v", err)
	}
	if rot.Generation != 1 || rot.PreviousValidUntil == nil || !rot.PreviousValidUntil.Equal(expiry) {
		t.Fatalf("rotate result = %+v, want generation 1 and previous valid until %s", rot, expiry)
	}

	matchOld, err := s.MatchHostByAgentTokenHash(ctx, oldHash, base.Add(30*time.Second))
	if err != nil {
		t.Fatalf("match old token inside overlap: %v", err)
	}
	if matchOld.HostID != "h_dual" || matchOld.WorkspaceID != ws || matchOld.Hostname != "dual-host" || matchOld.Generation != 1 || !matchOld.Previous {
		t.Fatalf("old token match = %+v, want previous match on h_dual generation 1", matchOld)
	}
	if matchOld.PreviousExpiresAt == nil || !matchOld.PreviousExpiresAt.Equal(expiry) {
		t.Fatalf("old token PreviousExpiresAt = %v, want %s", matchOld.PreviousExpiresAt, expiry)
	}
	matchNew, err := s.MatchHostByAgentTokenHash(ctx, newHash, base.Add(30*time.Second))
	if err != nil {
		t.Fatalf("match new token: %v", err)
	}
	if matchNew.HostID != "h_dual" || matchNew.Generation != 1 || matchNew.Previous {
		t.Fatalf("new token match = %+v, want primary match", matchNew)
	}

	if _, err := s.MatchHostByAgentTokenHash(ctx, oldHash, expiry); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("match old token at exact expiry err = %v, want ErrNotFound", err)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_dual", oldHash, expiry); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("validate old token at exact expiry err = %v, want ErrHostTokenUnauthorized", err)
	}
	beforeExpiry := expiry.Add(-time.Nanosecond)
	if match, err := s.MatchHostByAgentTokenHash(ctx, oldHash, beforeExpiry); err != nil || !match.Previous {
		t.Fatalf("match old token just before expiry = %+v, %v; want success", match, err)
	}
	if match, err := s.ValidateHostAgentToken(ctx, ws, "h_dual", oldHash, beforeExpiry); err != nil || !match.Previous || match.Generation != 1 {
		t.Fatalf("validate old token just before expiry = %+v, %v; want success", match, err)
	}

	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_dual", oldHash, expiry.Add(-time.Second)); err != nil {
		t.Fatalf("validate old token inside overlap: %v", err)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_dual", newHash, base.Add(time.Minute)); err != nil {
		t.Fatalf("validate new token: %v", err)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_dual", hostTokenHex("wrong"), base.Add(time.Minute)); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("validate wrong token err = %v, want ErrHostTokenUnauthorized", err)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_dual", "not-a-valid-hash", base.Add(time.Minute)); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("validate invalid hash err = %v, want ErrHostTokenUnauthorized", err)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "missing_host", newHash, base.Add(time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("validate missing host err = %v, want ErrNotFound", err)
	}
	if _, err := s.MatchHostByAgentTokenHash(ctx, "not-a-valid-hash", base); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("match invalid hash err = %v, want ErrNotFound", err)
	}
	if _, err := s.MatchHostByAgentTokenHash(ctx, hostTokenHex("unknown"), base); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("match unknown hash err = %v, want ErrNotFound", err)
	}

	status, err := s.GetHostTokenStatus(ctx, ws, "h_dual", base.Add(time.Minute))
	if err != nil {
		t.Fatalf("GetHostTokenStatus active overlap: %v", err)
	}
	if !status.Active || !status.OverlapActive || status.Generation != 1 || status.PreviousValidUntil == nil || !status.PreviousValidUntil.Equal(expiry) {
		t.Fatalf("active status = %+v, want active overlap until %s", status, expiry)
	}
	expiredStatus, err := s.GetHostTokenStatus(ctx, ws, "h_dual", expiry)
	if err != nil {
		t.Fatalf("GetHostTokenStatus at expiry: %v", err)
	}
	if !expiredStatus.Active || expiredStatus.OverlapActive || expiredStatus.PreviousValidUntil != nil || expiredStatus.Generation != 1 {
		t.Fatalf("expiry status = %+v, want active without overlap", expiredStatus)
	}
	if _, err := s.GetHostTokenStatus(ctx, ws, "missing_host", base); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetHostTokenStatus missing host err = %v, want ErrNotFound", err)
	}
}

func TestRotateHostTokenModesValidationAndAuditAtomicity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 11, 0, 0)
	p0 := hostTokenHex("rot-p0")
	p1 := hostTokenHex("rot-p1")
	p2 := hostTokenHex("rot-p2")
	p3 := hostTokenHex("rot-p3")
	seedHostWithToken(t, s, ws, "h_rot", "rot-host", p0)

	invalidParams := []store.RotateHostTokenParams{
		{WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: "ABC", Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap},
		{WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: -1, NewHash: p1, Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap},
		{WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: p1, Grace: time.Minute, Mode: "bogus"},
		{WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: p1, Grace: store.MinHostTokenGrace - time.Second, Mode: store.HostTokenRotateModeOverlap},
		{WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: p1, Grace: store.MaxHostTokenGrace + time.Second, Mode: store.HostTokenRotateModeOverlap},
		{WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: p1, Grace: time.Minute, Mode: store.HostTokenRotateModeImmediate},
		{WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: p1, Grace: time.Minute, Mode: store.HostTokenRotateModeReplacePending},
	}
	for i, params := range invalidParams {
		params.Audit = hostTokenAuditParams(ws, fmt.Sprintf("invalid-rotate:%d", i), base)
		if _, err := s.RotateHostToken(ctx, params); err == nil {
			t.Fatalf("invalid rotate params %d unexpectedly succeeded", i)
		}
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_rot")
	if primary != p0 || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("state changed after invalid rotations = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}

	buildCalls := 0
	var gotGen int64
	var gotPrev *time.Time
	builder := func(next int64, prevUntil *time.Time, now time.Time) (store.GovernanceAuditAppendParams, error) {
		buildCalls++
		gotGen = next
		gotPrev = prevUntil
		return hostTokenAuditParams(ws, fmt.Sprintf("host.token.rotate:%d", next), now), nil
	}
	rot, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: p1,
		Grace: 5 * time.Minute, Mode: store.HostTokenRotateModeOverlap, BuildAudit: builder, NowFunc: func() time.Time { return base },
	})
	if err != nil {
		t.Fatalf("overlap rotate: %v", err)
	}
	expiry := base.Add(5 * time.Minute)
	if rot.Generation != 1 || rot.PreviousValidUntil == nil || !rot.PreviousValidUntil.Equal(expiry) || rot.AuditResult == nil {
		t.Fatalf("overlap rotate result = %+v, want gen 1, expiry %s, audit", rot, expiry)
	}
	if buildCalls != 1 || gotGen != 1 || gotPrev == nil || !gotPrev.Equal(expiry) {
		t.Fatalf("overlap BuildAudit calls=%d gen=%d prev=%v, want 1/1/%s", buildCalls, gotGen, gotPrev, expiry)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_rot")
	if primary != p1 || !prev.Valid || prev.String != p0 || prevExp.String != formatTime(expiry) || gen != 1 {
		t.Fatalf("after overlap state = (%q, %v, %v, %d), want primary %s previous %s expiry %s gen 1", primary, prev, prevExp, gen, p1, p0, formatTime(expiry))
	}
	if countGovernanceEvent(t, s, ws, "host.token.rotate:1") != 1 {
		t.Fatal("overlap rotate audit missing")
	}

	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 1, NewHash: p2,
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, BuildAudit: builder, NowFunc: func() time.Time { return base.Add(time.Minute) },
	}); !errors.Is(err, store.ErrHostTokenOverlapActive) {
		t.Fatalf("overlap with active overlap err = %v, want ErrHostTokenOverlapActive", err)
	}
	if buildCalls != 1 {
		t.Fatalf("BuildAudit called on rejected overlap: %d", buildCalls)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 0, NewHash: p2,
		Grace: 0, Mode: store.HostTokenRotateModeImmediate, NowFunc: func() time.Time { return base.Add(time.Minute) },
		Audit: hostTokenAuditParams(ws, "rotate:stale-generation", base.Add(time.Minute)),
	}); !errors.Is(err, store.ErrHostTokenStaleGeneration) {
		t.Fatalf("stale generation rotate err = %v, want ErrHostTokenStaleGeneration", err)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 1, NewHash: p1,
		Grace: 0, Mode: store.HostTokenRotateModeImmediate, NowFunc: func() time.Time { return base.Add(time.Minute) },
		Audit: hostTokenAuditParams(ws, "rotate:same-hash", base.Add(time.Minute)),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("same hash rotate err = %v, want ErrConflict", err)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 1, NewHash: p0,
		Grace: 0, Mode: store.HostTokenRotateModeReplacePending, NowFunc: func() time.Time { return base.Add(time.Minute) },
		Audit: hostTokenAuditParams(ws, "rotate:replace-equal-prev", base.Add(time.Minute)),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("replace pending equal to previous err = %v, want ErrConflict", err)
	}

	replaced, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 1, NewHash: p2,
		Grace: 0, Mode: store.HostTokenRotateModeReplacePending, BuildAudit: builder, NowFunc: func() time.Time { return base.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("replace_pending rotate: %v", err)
	}
	if replaced.Generation != 2 || replaced.PreviousValidUntil == nil || !replaced.PreviousValidUntil.Equal(expiry) {
		t.Fatalf("replace_pending result = %+v, want gen 2 and original expiry %s", replaced, expiry)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_rot")
	if primary != p2 || !prev.Valid || prev.String != p0 || prevExp.String != formatTime(expiry) || gen != 2 {
		t.Fatalf("after replace_pending state = (%q, %v, %v, %d), want primary %s previous %s original expiry gen 2", primary, prev, prevExp, gen, p2, p0)
	}
	if buildCalls != 2 || gotGen != 2 || gotPrev == nil || !gotPrev.Equal(expiry) {
		t.Fatalf("replace_pending BuildAudit calls=%d gen=%d prev=%v, want 2/2/%s", buildCalls, gotGen, gotPrev, expiry)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 2, NewHash: p3,
		Grace: 0, Mode: store.HostTokenRotateModeReplacePending, NowFunc: func() time.Time { return expiry },
		Audit: hostTokenAuditParams(ws, "rotate:replace-no-overlap", expiry),
	}); !errors.Is(err, store.ErrHostTokenNoOverlap) {
		t.Fatalf("replace_pending when overlap inactive err = %v, want ErrHostTokenNoOverlap", err)
	}

	immediate, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rot", ExpectedGeneration: 2, NewHash: p3,
		Grace: 0, Mode: store.HostTokenRotateModeImmediate,
		Audit:   hostTokenAuditParams(ws, "host.token.rotate:immediate:3", base.Add(2*time.Minute)),
		NowFunc: func() time.Time { return base.Add(2 * time.Minute) },
	})
	if err != nil {
		t.Fatalf("immediate rotate: %v", err)
	}
	if immediate.Generation != 3 || immediate.PreviousValidUntil != nil || immediate.AuditResult == nil {
		t.Fatalf("immediate rotate result = %+v, want gen 3, no previous, audit", immediate)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_rot")
	if primary != p3 || prev.Valid || prevExp.Valid || gen != 3 {
		t.Fatalf("after immediate state = (%q, %v, %v, %d), want primary %s and null previous", primary, prev, prevExp, gen, p3)
	}
	if countGovernanceEvent(t, s, ws, "host.token.rotate:immediate:3") != 1 {
		t.Fatal("immediate rotate audit missing")
	}
	if _, err := s.MatchHostByAgentTokenHash(ctx, p0, base.Add(2*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("dropped previous token still matches: %v", err)
	}
	if _, err := s.MatchHostByAgentTokenHash(ctx, p2, base.Add(2*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("replaced primary token still matches: %v", err)
	}

	if err := s.UpsertHost(ctx, models.Host{ID: "h_inactive_rot", WorkspaceID: ws, Hostname: "inactive", Status: models.HostStatusOnline}); err != nil {
		t.Fatalf("seed inactive host: %v", err)
	}
	for _, tc := range []struct {
		mode  string
		grace time.Duration
	}{
		{store.HostTokenRotateModeOverlap, store.MinHostTokenGrace},
		{store.HostTokenRotateModeImmediate, 0},
		{store.HostTokenRotateModeReplacePending, 0},
	} {
		if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
			WorkspaceID: ws, HostID: "h_inactive_rot", ExpectedGeneration: 0, NewHash: hostTokenHex("inactive-new"),
			Grace: tc.grace, Mode: tc.mode, NowFunc: func() time.Time { return base },
			Audit: hostTokenAuditParams(ws, "rotate:inactive:"+tc.mode, base),
		}); !errors.Is(err, store.ErrHostTokenInactive) {
			t.Fatalf("rotate inactive mode %s err = %v, want ErrHostTokenInactive", tc.mode, err)
		}
	}

	seedHostWithToken(t, s, ws, "h_audit_rollback", "audit-host", hostTokenHex("rollback-a"))
	eventsBefore := countGovernanceEvents(t, s, ws)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rollback", ExpectedGeneration: 0, NewHash: hostTokenHex("rollback-b"),
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		BuildAudit: func(next int64, prevUntil *time.Time, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return store.GovernanceAuditAppendParams{}, errors.New("audit build failed")
		},
	}); err == nil {
		t.Fatal("rotate with failing audit builder unexpectedly succeeded")
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_audit_rollback")
	if primary != hostTokenHex("rollback-a") || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("state after audit build failure = (%q, %v, %v, %d), want rolled back", primary, prev, prevExp, gen)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rollback", ExpectedGeneration: 0, NewHash: hostTokenHex("rollback-b"),
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		BuildAudit: func(next int64, prevUntil *time.Time, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return tokenAuditParamsWithEmptyEvent(ws, now), nil
		},
	}); err == nil {
		t.Fatal("rotate with invalid audit params unexpectedly succeeded")
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_audit_rollback")
	if primary != hostTokenHex("rollback-a") || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("state after audit append failure = (%q, %v, %v, %d), want rolled back", primary, prev, prevExp, gen)
	}
	if countGovernanceEvents(t, s, ws) != eventsBefore {
		t.Fatalf("governance event count changed after rolled back rotations")
	}
}

func tokenAuditParamsWithEmptyEvent(ws string, now time.Time) store.GovernanceAuditAppendParams {
	return store.GovernanceAuditAppendParams{
		WorkspaceID: ws,
		EventTimeMs: now.UnixMilli(),
		PayloadHash: testHash("payload:empty"),
		PayloadJSON: `{}`,
		Now:         now,
	}
}

func TestRevokeHostTokenTargetsFencingAndRetention(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 12, 0, 0)
	p0 := hostTokenHex("rev-p0")
	p1 := hostTokenHex("rev-p1")
	p2 := hostTokenHex("rev-p2")
	seedHostWithToken(t, s, ws, "h_rev", "rev-host", p0)
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_rev", Hostname: "rev-host"},
		models.Snapshot{ID: "snap_rev", CreatedAt: base}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	if _, err := s.UpsertFindings(ctx, ws, "h_rev", []models.Finding{
		{Fingerprint: "fp_rev", RuleID: "rule_rev", Category: models.CategoryExposure, Severity: models.SeverityHigh, Title: "rev finding"},
	}, base); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 0, NewHash: p1,
		Grace: 10 * time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "rev:rotate:1", base),
	}); err != nil {
		t.Fatalf("rotate overlap rev: %v", err)
	}

	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetPrevious,
		Audit: hostTokenAuditParams(ws, "rev:stale-prev", base),
	}); !errors.Is(err, store.ErrHostTokenStaleGeneration) {
		t.Fatalf("stale revoke previous err = %v, want ErrHostTokenStaleGeneration", err)
	}
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 1, Target: "invalid",
	}); err == nil {
		t.Fatal("invalid revoke target unexpectedly succeeded")
	}
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: -1, Target: store.HostTokenRevokeTargetAll,
	}); err == nil {
		t.Fatal("negative expected generation unexpectedly succeeded")
	}
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "missing", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetPrevious,
		Audit: hostTokenAuditParams(ws, "rev:missing-host", base),
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing host revoke err = %v, want ErrNotFound", err)
	}

	auditCalls := 0
	var auditGen int64
	var auditChanged bool
	builder := func(newGen int64, changed bool, now time.Time) (store.GovernanceAuditAppendParams, error) {
		auditCalls++
		auditGen = newGen
		auditChanged = changed
		return hostTokenAuditParams(ws, fmt.Sprintf("host.token.revoke:%d:%t", newGen, changed), now), nil
	}
	revokedPrev, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 1, Target: store.HostTokenRevokeTargetPrevious,
		BuildAudit: builder, NowFunc: func() time.Time { return base.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("revoke previous active: %v", err)
	}
	if revokedPrev.Generation != 1 || !revokedPrev.Changed || revokedPrev.AuditResult == nil {
		t.Fatalf("revoke previous result = %+v, want unchanged generation 1, changed true, audit", revokedPrev)
	}
	if auditCalls != 1 || auditGen != 1 || !auditChanged {
		t.Fatalf("revoke previous audit args calls=%d gen=%d changed=%v", auditCalls, auditGen, auditChanged)
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_rev")
	if primary != p1 || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("after revoke previous state = (%q, %v, %v, %d), want primary %s with cleared previous", primary, prev, prevExp, gen, p1)
	}
	if countGovernanceEvent(t, s, ws, "host.token.revoke:1:true") != 1 {
		t.Fatal("revoke previous audit missing")
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_rev", p0, base.Add(time.Minute)); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("revoked previous token still validates: %v", err)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_rev", p1, base.Add(time.Minute)); err != nil {
		t.Fatalf("primary token invalid after revoke previous: %v", err)
	}

	revokedPrevAgain, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 1, Target: store.HostTokenRevokeTargetPrevious,
		BuildAudit: builder, NowFunc: func() time.Time { return base.Add(2 * time.Minute) },
	})
	if err != nil {
		t.Fatalf("idempotent revoke previous: %v", err)
	}
	if revokedPrevAgain.Generation != 1 || revokedPrevAgain.Changed || revokedPrevAgain.AuditResult == nil {
		t.Fatalf("second revoke previous result = %+v, want generation 1, changed false, audit", revokedPrevAgain)
	}
	if auditCalls != 2 || auditGen != 1 || auditChanged {
		t.Fatalf("second revoke previous audit args calls=%d gen=%d changed=%v", auditCalls, auditGen, auditChanged)
	}

	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 1, NewHash: p2,
		Grace: 5 * time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base.Add(3 * time.Minute) },
		Audit: hostTokenAuditParams(ws, "rev:rotate:2", base.Add(3*time.Minute)),
	}); err != nil {
		t.Fatalf("second overlap rotate: %v", err)
	}
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 1, Target: store.HostTokenRevokeTargetAll,
		Audit: hostTokenAuditParams(ws, "rev:stale-all", base.Add(4*time.Minute)),
	}); !errors.Is(err, store.ErrHostTokenStaleGeneration) {
		t.Fatalf("stale revoke all err = %v, want ErrHostTokenStaleGeneration", err)
	}
	revokedAll, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev", ExpectedGeneration: 2, Target: store.HostTokenRevokeTargetAll,
		BuildAudit: builder, NowFunc: func() time.Time { return base.Add(4 * time.Minute) },
	})
	if err != nil {
		t.Fatalf("revoke all: %v", err)
	}
	if revokedAll.Generation != 3 || !revokedAll.Changed || revokedAll.AuditResult == nil {
		t.Fatalf("revoke all result = %+v, want generation 3, changed true, audit", revokedAll)
	}
	if auditCalls != 3 || auditGen != 3 || !auditChanged {
		t.Fatalf("revoke all audit args calls=%d gen=%d changed=%v", auditCalls, auditGen, auditChanged)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_rev")
	if primary != "" || prev.Valid || prevExp.Valid || gen != 3 {
		t.Fatalf("after revoke all state = (%q, %v, %v, %d), want cleared credentials generation 3", primary, prev, prevExp, gen)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_rev", p2, base.Add(4*time.Minute)); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("revoked primary token still validates: %v", err)
	}
	if _, err := s.MatchHostByAgentTokenHash(ctx, p2, base.Add(4*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked primary token still matches: %v", err)
	}
	status, err := s.GetHostTokenStatus(ctx, ws, "h_rev", base.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("status after revoke all: %v", err)
	}
	if status.Active || status.OverlapActive || status.Generation != 3 {
		t.Fatalf("status after revoke all = %+v, want inactive generation 3", status)
	}
	if _, err := s.GetHost(ctx, ws, "h_rev"); err != nil {
		t.Fatalf("host deleted by revoke all: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_rev"); err != nil {
		t.Fatalf("snapshot deleted by revoke all: %v", err)
	}
	if _, err := s.GetFindingByFingerprint(ctx, ws, "fp_rev"); err != nil {
		t.Fatalf("finding deleted by revoke all: %v", err)
	}

	seedHostWithToken(t, s, ws, "h_rev_fail", "rev-fail", hostTokenHex("rev-fail-a"))
	eventsBefore := countGovernanceEvents(t, s, ws)
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_rev_fail", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetAll,
		BuildAudit: func(newGen int64, changed bool, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return store.GovernanceAuditAppendParams{}, errors.New("revoke audit failed")
		},
	}); err == nil {
		t.Fatal("revoke all with failing audit unexpectedly succeeded")
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_rev_fail")
	if primary != hostTokenHex("rev-fail-a") || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("state after failed revoke audit = (%q, %v, %v, %d), want unchanged", primary, prev, prevExp, gen)
	}
	if countGovernanceEvents(t, s, ws) != eventsBefore {
		t.Fatal("governance event count changed after failed revoke audit")
	}
}

func TestHostTokenConfirmOnHeartbeatAndSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 13, 0, 0)
	grace := 10 * time.Minute
	expiry := base.Add(grace)
	oldHash := hostTokenHex("confirm-old")
	newHash := hostTokenHex("confirm-new")
	seedHostWithToken(t, s, ws, "h_confirm", "confirm-host", oldHash)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_confirm", ExpectedGeneration: 0, NewHash: newHash,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "confirm:rotate:1", base),
	}); err != nil {
		t.Fatalf("rotate overlap confirm host: %v", err)
	}

	hbBuildCalls := 0
	hbBuilder := func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
		hbBuildCalls++
		return hostTokenAuditParams(workspaceID, fmt.Sprintf("host.token.confirm:%s:%d", hostID, generation), now), nil
	}
	atOld := base.Add(time.Minute)
	hbHost, confirmRes, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_confirm", atOld, "1.0.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: oldHash, NowFunc: func() time.Time { return atOld }, BuildAudit: hbBuilder,
	})
	if err != nil {
		t.Fatalf("heartbeat with old token: %v", err)
	}
	if hbHost == nil || confirmRes == nil || confirmRes.Confirmed || confirmRes.Generation != 1 || confirmRes.AuditResult != nil {
		t.Fatalf("old token heartbeat = (%+v, %+v), want unconfirmed generation 1", hbHost, confirmRes)
	}
	if !hbHost.LastHeartbeatAt.Equal(atOld) || hbHost.AgentVersion != "1.0.0" {
		t.Fatalf("heartbeat host fields = heartbeat %s version %q, want %s/1.0.0", hbHost.LastHeartbeatAt, hbHost.AgentVersion, atOld)
	}
	if hbBuildCalls != 0 {
		t.Fatalf("old token heartbeat emitted %d confirm audits", hbBuildCalls)
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_confirm")
	if primary != newHash || !prev.Valid || prev.String != oldHash || prevExp.String != formatTime(expiry) || gen != 1 {
		t.Fatalf("old token heartbeat mutated credential state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}

	atSnapOld := base.Add(90 * time.Second)
	snapHost, snapJob, snapConfirm, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_confirm", Hostname: "confirm-host"}, models.Snapshot{ID: "snap_old_confirm", CreatedAt: atSnapOld},
		nil, nil, nil, false, "", 0, store.AgentTokenConfirmation{
			PresentedHash: oldHash, NowFunc: func() time.Time { return atSnapOld }, BuildAudit: hbBuilder,
		})
	if err != nil {
		t.Fatalf("snapshot with old token: %v", err)
	}
	if snapHost == nil || snapJob != nil || snapConfirm == nil || snapConfirm.Confirmed || snapConfirm.Generation != 1 || snapConfirm.AuditResult != nil {
		t.Fatalf("old token snapshot = (%+v, %+v, %+v), want unconfirmed generation 1", snapHost, snapJob, snapConfirm)
	}
	if hbBuildCalls != 0 {
		t.Fatalf("old token snapshot emitted %d confirm audits", hbBuildCalls)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_confirm")
	if primary != newHash || !prev.Valid || prev.String != oldHash || prevExp.String != formatTime(expiry) || gen != 1 {
		t.Fatalf("old token snapshot mutated credential state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}

	hostBeforeExpiry, err := s.GetHost(ctx, ws, "h_confirm")
	if err != nil {
		t.Fatalf("get host before expiry rejection: %v", err)
	}
	var snapsBefore int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshots WHERE workspace_id = ? AND host_id = ?`, ws, "h_confirm").Scan(&snapsBefore); err != nil {
		t.Fatalf("count snapshots before expiry: %v", err)
	}
	if _, _, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_confirm", expiry.Add(time.Second), "9.9.9", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: oldHash, NowFunc: func() time.Time { return expiry }, BuildAudit: hbBuilder,
	}); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("heartbeat with expired old token err = %v, want ErrHostTokenUnauthorized", err)
	}
	hostAfterReject, err := s.GetHost(ctx, ws, "h_confirm")
	if err != nil {
		t.Fatalf("get host after expired heartbeat reject: %v", err)
	}
	if hostAfterReject.Revision != hostBeforeExpiry.Revision || !hostAfterReject.LastHeartbeatAt.Equal(hostBeforeExpiry.LastHeartbeatAt) || hostAfterReject.AgentVersion != hostBeforeExpiry.AgentVersion || hostAfterReject.Status != hostBeforeExpiry.Status {
		t.Fatalf("expired heartbeat made writes: before=%+v after=%+v", hostBeforeExpiry, hostAfterReject)
	}
	if _, _, snapConfirm, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_confirm", Hostname: "confirm-host"}, models.Snapshot{ID: "snap_expired_reject", CreatedAt: expiry},
		nil, nil, nil, false, "", 0, store.AgentTokenConfirmation{
			PresentedHash: oldHash, NowFunc: func() time.Time { return expiry }, BuildAudit: hbBuilder,
		}); !errors.Is(err, store.ErrHostTokenUnauthorized) || snapConfirm != nil {
		t.Fatalf("snapshot with expired old token = (%+v, %v), want ErrHostTokenUnauthorized and nil result", snapConfirm, err)
	}
	var snapsAfter int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshots WHERE workspace_id = ? AND host_id = ?`, ws, "h_confirm").Scan(&snapsAfter); err != nil {
		t.Fatalf("count snapshots after expiry reject: %v", err)
	}
	if snapsAfter != snapsBefore {
		t.Fatalf("expired snapshot wrote rows: before=%d after=%d", snapsBefore, snapsAfter)
	}
	hostAfterSnapReject, err := s.GetHost(ctx, ws, "h_confirm")
	if err != nil {
		t.Fatalf("get host after expired snapshot reject: %v", err)
	}
	if hostAfterSnapReject.Revision != hostBeforeExpiry.Revision || hostAfterSnapReject.LatestSnapshotID != hostBeforeExpiry.LatestSnapshotID {
		t.Fatalf("expired snapshot mutated host: before=%+v after=%+v", hostBeforeExpiry, hostAfterSnapReject)
	}
	if hbBuildCalls != 0 {
		t.Fatalf("rejected expired token emitted %d confirm audits", hbBuildCalls)
	}

	atNew := base.Add(2 * time.Minute)
	newHbHost, newConfirm, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_confirm", atNew, "2.0.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: newHash, NowFunc: func() time.Time { return atNew }, BuildAudit: hbBuilder,
	})
	if err != nil {
		t.Fatalf("heartbeat with new token: %v", err)
	}
	if newHbHost == nil || newConfirm == nil || !newConfirm.Confirmed || newConfirm.Generation != 1 || newConfirm.AuditResult == nil {
		t.Fatalf("new token heartbeat = (%+v, %+v), want confirmed generation 1 with audit", newHbHost, newConfirm)
	}
	if hbBuildCalls != 1 {
		t.Fatalf("new token heartbeat audit calls = %d, want 1", hbBuildCalls)
	}
	if countGovernanceEvent(t, s, ws, "host.token.confirm:h_confirm:1") != 1 {
		t.Fatal("new token heartbeat confirm audit missing")
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_confirm")
	if primary != newHash || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("after new token confirm state = (%q, %v, %v, %d), want cleared previous", primary, prev, prevExp, gen)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_confirm", oldHash, atNew); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("previous token still validates after confirm: %v", err)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_confirm", newHash, atNew); err != nil {
		t.Fatalf("new token invalid after confirm: %v", err)
	}
	atSecond := base.Add(3 * time.Minute)
	secondHost, secondConfirm, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_confirm", atSecond, "2.1.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: newHash, NowFunc: func() time.Time { return atSecond }, BuildAudit: hbBuilder,
	})
	if err != nil {
		t.Fatalf("second heartbeat with new token: %v", err)
	}
	if secondHost == nil || secondConfirm == nil || secondConfirm.Confirmed || secondConfirm.Generation != 1 || secondConfirm.AuditResult != nil {
		t.Fatalf("second heartbeat = (%+v, %+v), want unconfirmed generation 1 without audit", secondHost, secondConfirm)
	}
	if hbBuildCalls != 1 || countGovernanceEvent(t, s, ws, "host.token.confirm:h_confirm:1") != 1 {
		t.Fatalf("second heartbeat emitted duplicate confirm: calls=%d count=%d", hbBuildCalls, countGovernanceEvent(t, s, ws, "host.token.confirm:h_confirm:1"))
	}

	snapOldHash := hostTokenHex("snap-confirm-old")
	snapNewHash := hostTokenHex("snap-confirm-new")
	seedHostWithToken(t, s, ws, "h_snap_confirm", "snap-confirm-host", snapOldHash)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_snap_confirm", ExpectedGeneration: 0, NewHash: snapNewHash,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "snap-confirm:rotate:1", base),
	}); err != nil {
		t.Fatalf("rotate snap confirm host: %v", err)
	}
	snapBuildCalls := 0
	snapBuilder := func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
		snapBuildCalls++
		return hostTokenAuditParams(workspaceID, fmt.Sprintf("host.token.confirm:%s:%d", hostID, generation), now), nil
	}
	atSnapConfirm := base.Add(time.Minute)
	updatedSnapHost, _, snapConfirmRes, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_snap_confirm", Hostname: "snap-confirm-host"}, models.Snapshot{ID: "snap_confirm_primary", CreatedAt: atSnapConfirm},
		nil, nil, nil, false, "", 0, store.AgentTokenConfirmation{
			PresentedHash: snapNewHash, NowFunc: func() time.Time { return atSnapConfirm }, BuildAudit: snapBuilder,
		})
	if err != nil {
		t.Fatalf("snapshot with new token: %v", err)
	}
	if updatedSnapHost == nil || snapConfirmRes == nil || !snapConfirmRes.Confirmed || snapConfirmRes.Generation != 1 || snapConfirmRes.AuditResult == nil {
		t.Fatalf("new token snapshot = (%+v, %+v), want confirmed generation 1 with audit", updatedSnapHost, snapConfirmRes)
	}
	if snapBuildCalls != 1 || countGovernanceEvent(t, s, ws, "host.token.confirm:h_snap_confirm:1") != 1 {
		t.Fatalf("snapshot confirm audit mismatch calls=%d count=%d", snapBuildCalls, countGovernanceEvent(t, s, ws, "host.token.confirm:h_snap_confirm:1"))
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_snap_confirm")
	if primary != snapNewHash || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("after snapshot confirm state = (%q, %v, %v, %d), want cleared previous", primary, prev, prevExp, gen)
	}
	if _, err := s.ValidateHostAgentToken(ctx, ws, "h_snap_confirm", snapOldHash, atSnapConfirm); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("snapshot previous token still validates after confirm: %v", err)
	}
	atSnapSecond := base.Add(2 * time.Minute)
	_, _, snapSecondConfirm, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_snap_confirm", Hostname: "snap-confirm-host"}, models.Snapshot{ID: "snap_confirm_second", CreatedAt: atSnapSecond},
		nil, nil, nil, false, "", 0, store.AgentTokenConfirmation{
			PresentedHash: snapNewHash, NowFunc: func() time.Time { return atSnapSecond }, BuildAudit: snapBuilder,
		})
	if err != nil {
		t.Fatalf("second snapshot with new token: %v", err)
	}
	if snapSecondConfirm == nil || snapSecondConfirm.Confirmed || snapSecondConfirm.AuditResult != nil || snapSecondConfirm.Generation != 1 {
		t.Fatalf("second snapshot confirm = %+v, want unconfirmed without audit", snapSecondConfirm)
	}
	if snapBuildCalls != 1 || countGovernanceEvent(t, s, ws, "host.token.confirm:h_snap_confirm:1") != 1 {
		t.Fatalf("second snapshot emitted duplicate confirm: calls=%d count=%d", snapBuildCalls, countGovernanceEvent(t, s, ws, "host.token.confirm:h_snap_confirm:1"))
	}

	failOld := hostTokenHex("snap-fail-old")
	failNew := hostTokenHex("snap-fail-new")
	seedHostWithToken(t, s, ws, "h_snap_fail", "snap-fail-host", failOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_snap_fail", ExpectedGeneration: 0, NewHash: failNew,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "snap-fail:rotate:1", base),
	}); err != nil {
		t.Fatalf("rotate snap fail host: %v", err)
	}
	hostFailBefore, err := s.GetHost(ctx, ws, "h_snap_fail")
	if err != nil {
		t.Fatalf("get snap fail host: %v", err)
	}
	if _, _, _, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_snap_fail", Hostname: "snap-fail-host"}, models.Snapshot{ID: "snap_audit_fail", CreatedAt: base.Add(time.Minute)},
		nil, nil, nil, false, "", 0, store.AgentTokenConfirmation{
			PresentedHash: failNew, NowFunc: func() time.Time { return base.Add(time.Minute) },
			BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
				return store.GovernanceAuditAppendParams{}, errors.New("snapshot confirm audit failed")
			},
		}); err == nil {
		t.Fatal("snapshot confirm with failing audit unexpectedly succeeded")
	}
	failPrimary, failPrev, failPrevExp, failGen := readHostTokenState(t, s, ws, "h_snap_fail")
	if failPrimary != failNew || !failPrev.Valid || failPrev.String != failOld || failPrevExp.String != formatTime(expiry) || failGen != 1 {
		t.Fatalf("failed snapshot confirm mutated credentials = (%q, %v, %v, %d)", failPrimary, failPrev, failPrevExp, failGen)
	}
	hostFailAfter, err := s.GetHost(ctx, ws, "h_snap_fail")
	if err != nil {
		t.Fatalf("get snap fail host after failure: %v", err)
	}
	if hostFailAfter.Revision != hostFailBefore.Revision || hostFailAfter.LatestSnapshotID != hostFailBefore.LatestSnapshotID {
		t.Fatalf("failed snapshot confirm mutated host: before=%+v after=%+v", hostFailBefore, hostFailAfter)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_audit_fail"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed snapshot confirm left snapshot behind: %v", err)
	}

	revHash := hostTokenHex("revoked-token")
	seedHostWithToken(t, s, ws, "h_revoked_confirm", "revoked-confirm", revHash)
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_revoked_confirm", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetAll,
		Audit: hostTokenAuditParams(ws, "revoked-confirm:revoke-all", base),
	}); err != nil {
		t.Fatalf("revoke confirm host: %v", err)
	}
	revHostBefore, err := s.GetHost(ctx, ws, "h_revoked_confirm")
	if err != nil {
		t.Fatalf("get revoked host: %v", err)
	}
	if _, _, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_revoked_confirm", base, "3.0.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: revHash, NowFunc: func() time.Time { return base },
	}); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("heartbeat with revoked token err = %v, want ErrHostTokenUnauthorized", err)
	}
	if _, _, _, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_revoked_confirm", Hostname: "revoked-confirm"}, models.Snapshot{ID: "snap_revoked_reject", CreatedAt: base},
		nil, nil, nil, false, "", 0, store.AgentTokenConfirmation{
			PresentedHash: revHash, NowFunc: func() time.Time { return base },
		}); !errors.Is(err, store.ErrHostTokenUnauthorized) {
		t.Fatalf("snapshot with revoked token err = %v, want ErrHostTokenUnauthorized", err)
	}
	revHostAfter, err := s.GetHost(ctx, ws, "h_revoked_confirm")
	if err != nil {
		t.Fatalf("get revoked host after rejects: %v", err)
	}
	if revHostAfter.Revision != revHostBefore.Revision || !revHostAfter.LastHeartbeatAt.Equal(revHostBefore.LastHeartbeatAt) || revHostAfter.AgentVersion != revHostBefore.AgentVersion {
		t.Fatalf("revoked token rejection wrote host fields: before=%+v after=%+v", revHostBefore, revHostAfter)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_revoked_reject"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked token snapshot rejection left snapshot: %v", err)
	}
}

func TestPruneExpiredHostPreviousTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 14, 0, 0)
	expOld := hostTokenHex("prune-exp-old")
	expNew := hostTokenHex("prune-exp-new")
	actOld := hostTokenHex("prune-act-old")
	actNew := hostTokenHex("prune-act-new")
	noneOld := hostTokenHex("prune-none-old")
	noneNew := hostTokenHex("prune-none-new")
	seedHostWithToken(t, s, ws, "h_exp", "exp-host", expOld)
	seedHostWithToken(t, s, ws, "h_act", "act-host", actOld)
	seedHostWithToken(t, s, ws, "h_none", "none-host", noneOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_exp", ExpectedGeneration: 0, NewHash: expNew,
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "prune:rotate:exp", base),
	}); err != nil {
		t.Fatalf("rotate exp host: %v", err)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_act", ExpectedGeneration: 0, NewHash: actNew,
		Grace: time.Hour, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "prune:rotate:act", base),
	}); err != nil {
		t.Fatalf("rotate act host: %v", err)
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_none", ExpectedGeneration: 0, NewHash: noneNew,
		Grace: 0, Mode: store.HostTokenRotateModeImmediate, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "prune:rotate:none", base),
	}); err != nil {
		t.Fatalf("rotate none host: %v", err)
	}

	beforeExpiry := base.Add(time.Minute).Add(-time.Second)
	n, err := s.PruneExpiredHostPreviousTokens(ctx, beforeExpiry)
	if err != nil || n != 0 {
		t.Fatalf("prune before expiry = (%d, %v), want (0, nil)", n, err)
	}
	if _, prev, _, _ := readHostTokenState(t, s, ws, "h_exp"); !prev.Valid || prev.String != expOld {
		t.Fatalf("prune before expiry cleared h_exp previous: %v", prev)
	}

	atExpiry := base.Add(time.Minute)
	n, err = s.PruneExpiredHostPreviousTokens(ctx, atExpiry)
	if err != nil || n != 1 {
		t.Fatalf("prune at expiry = (%d, %v), want (1, nil)", n, err)
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_exp")
	if primary != expNew || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("h_exp after prune = (%q, %v, %v, %d), want cleared previous", primary, prev, prevExp, gen)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_act")
	if primary != actNew || !prev.Valid || prev.String != actOld || prevExp.String != formatTime(base.Add(time.Hour)) || gen != 1 {
		t.Fatalf("h_act after prune = (%q, %v, %v, %d), want unexpired previous preserved", primary, prev, prevExp, gen)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_none")
	if primary != noneNew || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("h_none after prune = (%q, %v, %v, %d), want unchanged", primary, prev, prevExp, gen)
	}
	if _, err := s.MatchHostByAgentTokenHash(ctx, expOld, atExpiry); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pruned previous token still matches: %v", err)
	}
	n, err = s.PruneExpiredHostPreviousTokens(ctx, atExpiry)
	if err != nil || n != 0 {
		t.Fatalf("repeat prune = (%d, %v), want (0, nil)", n, err)
	}

	atHourExpiry := base.Add(time.Hour)
	n, err = s.PruneExpiredHostPreviousTokens(ctx, atHourExpiry)
	if err != nil || n != 1 {
		t.Fatalf("prune at hour expiry = (%d, %v), want (1, nil)", n, err)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_act")
	if primary != actNew || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("h_act after hour prune = (%q, %v, %v, %d), want cleared previous", primary, prev, prevExp, gen)
	}
}

func TestMoveHostRejectsActiveTokenOverlapAndClearsExpiredSecondary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	const wsDest = "ws_move_dest"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsDest, Name: "Move Dest"}); err != nil {
		t.Fatalf("ensure destination workspace: %v", err)
	}
	activeOld := hostTokenHex("move-active-old")
	activeNew := hostTokenHex("move-active-new")
	seedHostWithToken(t, s, ws, "h_move_active", "move-active", activeOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_move_active", ExpectedGeneration: 0, NewHash: activeNew,
		Grace: 10 * time.Minute, Mode: store.HostTokenRotateModeOverlap,
		NowFunc: func() time.Time { return time.Now().UTC() },
		Audit:   hostTokenAuditParams(ws, "move:rotate:active", time.Now().UTC()),
	}); err != nil {
		t.Fatalf("rotate active move host: %v", err)
	}
	if err := s.MoveHost(ctx, ws, wsDest, "h_move_active"); !errors.Is(err, store.ErrHostTokenOverlapActive) {
		t.Fatalf("MoveHost with active overlap err = %v, want ErrHostTokenOverlapActive", err)
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_move_active")
	if primary != activeNew || !prev.Valid || prev.String != activeOld || !prevExp.Valid || gen != 1 {
		t.Fatalf("rejected move mutated host = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	if _, err := s.GetHost(ctx, wsDest, "h_move_active"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rejected move placed host in destination: %v", err)
	}
	if err := s.MoveHost(ctx, ws, ws, "h_move_active"); err != nil {
		t.Fatalf("MoveHost same workspace with active overlap: %v", err)
	}

	expiredOld := hostTokenHex("move-expired-old")
	expiredNew := hostTokenHex("move-expired-new")
	seedHostWithToken(t, s, ws, "h_move_expired", "move-expired", expiredOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_move_expired", ExpectedGeneration: 0, NewHash: expiredNew,
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap,
		NowFunc: func() time.Time { return time.Now().UTC().Add(-2 * time.Hour) },
		Audit:   hostTokenAuditParams(ws, "move:rotate:expired", time.Now().UTC().Add(-2*time.Hour)),
	}); err != nil {
		t.Fatalf("rotate expired move host: %v", err)
	}
	if err := s.MoveHost(ctx, ws, wsDest, "h_move_expired"); err != nil {
		t.Fatalf("MoveHost with expired overlap: %v", err)
	}
	moved, err := s.GetHost(ctx, wsDest, "h_move_expired")
	if err != nil {
		t.Fatalf("get moved host: %v", err)
	}
	if moved.AgentTokenHash != expiredNew {
		t.Fatalf("moved host token hash = %q, want %q", moved.AgentTokenHash, expiredNew)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, wsDest, "h_move_expired")
	if primary != expiredNew || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("moved host token state = (%q, %v, %v, %d), want cleared expired secondary", primary, prev, prevExp, gen)
	}
	if _, err := s.MatchHostByAgentTokenHash(ctx, expiredOld, time.Now().UTC()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("moved host expired previous token still matches: %v", err)
	}
	if match, err := s.MatchHostByAgentTokenHash(ctx, expiredNew, time.Now().UTC()); err != nil || match.HostID != "h_move_expired" {
		t.Fatalf("moved host primary token match = %+v, %v; want success", match, err)
	}
}

func TestMatchHostByAgentTokenHashQueryPlanUsesPartialIndexes(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	rows, err := s.db.QueryContext(context.Background(),
		"EXPLAIN QUERY PLAN "+matchHostByAgentTokenHashQuery, hostTokenHex("plan-primary"), hostTokenHex("plan-previous"))
	if err != nil {
		t.Fatalf("explain query plan: %v", err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan query plan: %v", err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("query plan rows: %v", err)
	}
	joined := strings.Join(details, "\n")
	if strings.Contains(strings.ToLower(joined), "scan hosts") {
		t.Fatalf("query plan contains full hosts scan:\n%s", joined)
	}
	if !strings.Contains(joined, "SEARCH hosts USING INDEX ux_hosts_agent_token") {
		t.Fatalf("primary branch missing ux_hosts_agent_token in plan:\n%s", joined)
	}
	if !strings.Contains(joined, "SEARCH hosts USING INDEX ux_hosts_previous_agent_token") {
		t.Fatalf("previous branch missing ux_hosts_previous_agent_token in plan:\n%s", joined)
	}
}

func TestHostTokenPreviousHashRejectsBlobAndNulSuffix(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	primary := hostTokenHex("check-primary")
	seedHostWithToken(t, s, ws, "h_check", "check-host", primary)
	expiry := formatTime(ts(2026, 12, 23, 15, 0, 0))
	blobHash := []byte(hostTokenHex("check-blob-previous"))
	nulSuffixHash := hostTokenHex("check-nul-previous") + "\x00"
	for _, tc := range []struct {
		name string
		hash any
	}{
		{"blob", blobHash},
		{"nul suffix", nulSuffixHash},
	} {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h_check'`,
			tc.hash, expiry, ws); err == nil || !strings.Contains(strings.ToLower(err.Error()), "check constraint failed") {
			t.Fatalf("%s previous hash update err = %v, want check constraint failure", tc.name, err)
		}
		statePrimary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_check")
		if statePrimary != primary || prev.Valid || prevExp.Valid || gen != 0 {
			t.Fatalf("%s previous hash update mutated state = (%q, %v, %v, %d)", tc.name, statePrimary, prev, prevExp, gen)
		}
	}
}

func TestHostTokenCrossSlotTriggersRejectNullHostIDConflicts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	expiry := formatTime(ts(2026, 12, 23, 15, 0, 0))
	nullPrimary := hostTokenHex("null-id-primary")
	nullPrevious := hostTokenHex("null-id-previous")
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, created_at)
		 VALUES(NULL, ?, 'null-id-host', ?, ?, ?, ?)`,
		ws, nullPrimary, nullPrevious, expiry, expiry); err != nil {
		t.Fatalf("insert null-id host: %v", err)
	}
	otherPrimary := hostTokenHex("null-trigger-h1")
	seedHostWithToken(t, s, ws, "h_null_trigger", "null-trigger", otherPrimary)

	cases := []struct {
		name string
		sql  string
		args []any
	}{
		{
			"insert primary collides with null-id previous",
			`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, created_at) VALUES('h_null_ins_primary', ?, 'x', ?, ?)`,
			[]any{ws, nullPrevious, expiry},
		},
		{
			"insert previous collides with null-id primary",
			`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, created_at) VALUES('h_null_ins_prev', ?, 'x', ?, ?, ?, ?)`,
			[]any{ws, hostTokenHex("null-ins-prev-primary"), nullPrimary, expiry, expiry},
		},
		{
			"null id insert primary collides with previous",
			`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, created_at) VALUES(NULL, ?, 'x', ?, ?)`,
			[]any{ws, nullPrevious, expiry},
		},
		{
			"null id insert previous collides with primary",
			`INSERT INTO hosts(id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, created_at) VALUES(NULL, ?, 'x', ?, ?, ?, ?)`,
			[]any{ws, hostTokenHex("null-ins-new-primary"), otherPrimary, expiry, expiry},
		},
		{
			"update primary collides with null-id previous",
			`UPDATE hosts SET agent_token_hash = ? WHERE workspace_id = ? AND id = 'h_null_trigger'`,
			[]any{nullPrevious, ws},
		},
		{
			"update previous collides with null-id primary",
			`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h_null_trigger'`,
			[]any{nullPrimary, expiry, ws},
		},
	}
	for _, tc := range cases {
		if _, err := s.db.ExecContext(ctx, tc.sql, tc.args...); err == nil || !strings.Contains(strings.ToLower(err.Error()), "agent token hash conflict across slots") {
			t.Fatalf("%s err = %v, want cross-slot conflict", tc.name, err)
		}
	}
}

func TestCredentialTransitionsRequireValidWorkspaceScopedAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	const otherWS = "ws_audit_other"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Audit Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	base := ts(2026, 12, 23, 16, 0, 0)
	grace := 10 * time.Minute
	nowFn := func(at time.Time) func() time.Time { return func() time.Time { return at } }

	rotHash := hostTokenHex("audit-rot-a")
	rotNew := hostTokenHex("audit-rot-b")
	seedHostWithToken(t, s, ws, "h_audit_rot", "audit-rot", rotHash)
	eventsBefore := countGovernanceEvents(t, s, ws)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rot", ExpectedGeneration: 0, NewHash: rotNew,
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: nowFn(base),
	}); err == nil {
		t.Fatal("rotate without audit unexpectedly succeeded")
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rot", ExpectedGeneration: 0, NewHash: rotNew,
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: nowFn(base),
		Audit: hostTokenAuditParams(otherWS, "rotate-direct-wrong-ws", base),
	}); err == nil {
		t.Fatal("rotate with wrong-workspace direct audit unexpectedly succeeded")
	}
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rot", ExpectedGeneration: 0, NewHash: rotNew,
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: nowFn(base),
		BuildAudit: func(next int64, prevUntil *time.Time, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return hostTokenAuditParams(otherWS, "rotate-build-wrong-ws", now), nil
		},
	}); err == nil {
		t.Fatal("rotate with wrong-workspace built audit unexpectedly succeeded")
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_audit_rot")
	if primary != rotHash || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("rejected rotate mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}

	revHash := hostTokenHex("audit-revoke-a")
	seedHostWithToken(t, s, ws, "h_audit_rev", "audit-rev", revHash)
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rev", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetAll,
	}); err == nil {
		t.Fatal("revoke without audit unexpectedly succeeded")
	}
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rev", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetAll,
		Audit: hostTokenAuditParams(otherWS, "revoke-direct-wrong-ws", base),
	}); err == nil {
		t.Fatal("revoke with wrong-workspace direct audit unexpectedly succeeded")
	}
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_rev", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetAll,
		BuildAudit: func(next int64, changed bool, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return hostTokenAuditParams(otherWS, "revoke-build-wrong-ws", now), nil
		},
	}); err == nil {
		t.Fatal("revoke with wrong-workspace built audit unexpectedly succeeded")
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_audit_rev")
	if primary != revHash || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("rejected revoke mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	if countGovernanceEvents(t, s, ws) != eventsBefore || countGovernanceEvents(t, s, otherWS) != 0 {
		t.Fatalf("rejected rotate/revoke changed governance events")
	}

	hbOld := hostTokenHex("audit-hb-old")
	hbNew := hostTokenHex("audit-hb-new")
	seedHostWithToken(t, s, ws, "h_audit_hb", "audit-hb", hbOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_hb", ExpectedGeneration: 0, NewHash: hbNew,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: nowFn(base),
		Audit: hostTokenAuditParams(ws, "audit-hb-rotate", base),
	}); err != nil {
		t.Fatalf("setup heartbeat rotate: %v", err)
	}
	eventsBefore = countGovernanceEvents(t, s, ws)
	hbAt := base.Add(time.Minute)
	hbHostBefore, err := s.GetHost(ctx, ws, "h_audit_hb")
	if err != nil {
		t.Fatalf("get heartbeat audit host: %v", err)
	}
	if _, _, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_audit_hb", hbAt, "9.9.9", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: hbNew, NowFunc: nowFn(hbAt),
	}); err == nil {
		t.Fatal("heartbeat confirm without audit unexpectedly succeeded")
	}
	if _, _, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_audit_hb", hbAt, "9.9.9", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: hbNew, NowFunc: nowFn(hbAt),
		BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return hostTokenAuditParams(otherWS, "hb-wrong-ws", now), nil
		},
	}); err == nil {
		t.Fatal("heartbeat confirm with wrong-workspace audit unexpectedly succeeded")
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_audit_hb")
	if primary != hbNew || !prev.Valid || prev.String != hbOld || prevExp.String != formatTime(base.Add(grace)) || gen != 1 {
		t.Fatalf("rejected heartbeat confirm mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	hbHostAfter, err := s.GetHost(ctx, ws, "h_audit_hb")
	if err != nil {
		t.Fatalf("get heartbeat audit host after reject: %v", err)
	}
	if !hbHostAfter.LastHeartbeatAt.Equal(hbHostBefore.LastHeartbeatAt) || hbHostAfter.AgentVersion != hbHostBefore.AgentVersion {
		t.Fatalf("rejected heartbeat confirm mutated host")
	}
	if countGovernanceEvents(t, s, ws) != eventsBefore || countGovernanceEvents(t, s, otherWS) != 0 {
		t.Fatalf("rejected heartbeat confirm changed governance events")
	}

	snapOld := hostTokenHex("audit-snap-old")
	snapNew := hostTokenHex("audit-snap-new")
	seedHostWithToken(t, s, ws, "h_audit_snap", "audit-snap", snapOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_audit_snap", ExpectedGeneration: 0, NewHash: snapNew,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: nowFn(base),
		Audit: hostTokenAuditParams(ws, "audit-snap-rotate", base),
	}); err != nil {
		t.Fatalf("setup snapshot rotate: %v", err)
	}
	eventsBefore = countGovernanceEvents(t, s, ws)
	snapHostBefore, err := s.GetHost(ctx, ws, "h_audit_snap")
	if err != nil {
		t.Fatalf("get snapshot audit host: %v", err)
	}
	snapAt := base.Add(time.Minute)
	if _, _, _, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_audit_snap", Hostname: "audit-snap"},
		models.Snapshot{ID: "snap_audit_missing", CreatedAt: snapAt}, nil, nil, nil, false, "", 0,
		store.AgentTokenConfirmation{PresentedHash: snapNew, NowFunc: nowFn(snapAt)}); err == nil {
		t.Fatal("snapshot confirm without audit unexpectedly succeeded")
	}
	if _, _, _, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_audit_snap", Hostname: "audit-snap"},
		models.Snapshot{ID: "snap_audit_wrong_ws", CreatedAt: snapAt}, nil, nil, nil, false, "", 0,
		store.AgentTokenConfirmation{
			PresentedHash: snapNew, NowFunc: nowFn(snapAt),
			BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
				return hostTokenAuditParams(otherWS, "snap-wrong-ws", now), nil
			},
		}); err == nil {
		t.Fatal("snapshot confirm with wrong-workspace audit unexpectedly succeeded")
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_audit_snap")
	if primary != snapNew || !prev.Valid || prev.String != snapOld || prevExp.String != formatTime(base.Add(grace)) || gen != 1 {
		t.Fatalf("rejected snapshot confirm mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	snapHostAfter, err := s.GetHost(ctx, ws, "h_audit_snap")
	if err != nil {
		t.Fatalf("get snapshot audit host after reject: %v", err)
	}
	if snapHostAfter.Revision != snapHostBefore.Revision || snapHostAfter.LatestSnapshotID != snapHostBefore.LatestSnapshotID {
		t.Fatalf("rejected snapshot confirm mutated host")
	}
	for _, snapshotID := range []string{"snap_audit_missing", "snap_audit_wrong_ws"} {
		if _, err := s.GetSnapshot(ctx, ws, snapshotID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("rejected snapshot confirm left snapshot %s behind: %v", snapshotID, err)
		}
	}
	if countGovernanceEvents(t, s, ws) != eventsBefore || countGovernanceEvents(t, s, otherWS) != 0 {
		t.Fatalf("rejected snapshot confirm changed governance events")
	}
}

func TestCredentialAuditParamsRejectMalformedValuesAndRollBack(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 17, 0, 0)
	p0 := hostTokenHex("audit-malformed-p0")
	p1 := hostTokenHex("audit-malformed-p1")
	seedHostWithToken(t, s, ws, "h_audit_malformed", "audit-malformed", p0)
	eventsBefore := countGovernanceEvents(t, s, ws)
	validParams := hostTokenAuditParams(ws, "audit-malformed:valid-shape", base)

	cases := []struct {
		name   string
		mutate func(*store.GovernanceAuditAppendParams)
	}{
		{"empty payload json", func(p *store.GovernanceAuditAppendParams) { p.PayloadJSON = "" }},
		{"whitespace payload json", func(p *store.GovernanceAuditAppendParams) { p.PayloadJSON = "   " }},
		{"invalid json", func(p *store.GovernanceAuditAppendParams) { p.PayloadJSON = `{"id":` }},
		{"missing id", func(p *store.GovernanceAuditAppendParams) { p.PayloadJSON = `{}` }},
		{"mismatched id", func(p *store.GovernanceAuditAppendParams) { p.PayloadJSON = `{"id":"other"}` }},
		{"zero event time", func(p *store.GovernanceAuditAppendParams) { p.EventTimeMs = 0 }},
		{"negative event time", func(p *store.GovernanceAuditAppendParams) { p.EventTimeMs = -1 }},
		{"zero payload hash", func(p *store.GovernanceAuditAppendParams) { p.PayloadHash = [32]byte{} }},
	}
	for _, tc := range cases {
		params := validParams
		tc.mutate(&params)
		if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
			WorkspaceID: ws, HostID: "h_audit_malformed", ExpectedGeneration: 0, NewHash: p1,
			Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
			BuildAudit: func(next int64, prevUntil *time.Time, now time.Time) (store.GovernanceAuditAppendParams, error) {
				return params, nil
			},
		}); err == nil {
			t.Fatalf("rotate with %s audit unexpectedly succeeded", tc.name)
		}
		primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_audit_malformed")
		if primary != p0 || prev.Valid || prevExp.Valid || gen != 0 {
			t.Fatalf("rotate with %s audit mutated state = (%q, %v, %v, %d)", tc.name, primary, prev, prevExp, gen)
		}
		if got := countGovernanceEvents(t, s, ws); got != eventsBefore {
			t.Fatalf("rotate with %s audit changed governance count to %d, want %d", tc.name, got, eventsBefore)
		}
	}
}

func TestCredentialAuditRejectsReusedEventIDAndRollsBack(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 18, 0, 0)
	reusedID := "audit-reuse:seed"
	seedHostWithToken(t, s, ws, "h_reuse_seed", "reuse-seed", hostTokenHex("reuse-seed-p0"))
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_reuse_seed", ExpectedGeneration: 0, NewHash: hostTokenHex("reuse-seed-p1"),
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, reusedID, base),
	}); err != nil {
		t.Fatalf("seed governance event: %v", err)
	}
	if countGovernanceEvent(t, s, ws, reusedID) != 1 {
		t.Fatal("seed governance event missing")
	}

	rotP0 := hostTokenHex("reuse-rot-p0")
	rotP1 := hostTokenHex("reuse-rot-p1")
	seedHostWithToken(t, s, ws, "h_reuse_rot", "reuse-rot", rotP0)
	eventsBefore := countGovernanceEvents(t, s, ws)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_reuse_rot", ExpectedGeneration: 0, NewHash: rotP1,
		Grace: time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, reusedID, base),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rotate with reused event_id err = %v, want ErrConflict", err)
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_reuse_rot")
	if primary != rotP0 || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("rotate with reused event_id mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	if got := countGovernanceEvents(t, s, ws); got != eventsBefore || countGovernanceEvent(t, s, ws, reusedID) != 1 {
		t.Fatalf("rotate with reused event_id changed governance events: count=%d want=%d", got, eventsBefore)
	}

	revP0 := hostTokenHex("reuse-rev-p0")
	seedHostWithToken(t, s, ws, "h_reuse_rev", "reuse-rev", revP0)
	eventsBefore = countGovernanceEvents(t, s, ws)
	if _, err := s.RevokeHostToken(ctx, store.RevokeHostTokenParams{
		WorkspaceID: ws, HostID: "h_reuse_rev", ExpectedGeneration: 0, Target: store.HostTokenRevokeTargetAll,
		Audit: hostTokenAuditParams(ws, reusedID, base),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("revoke with reused event_id err = %v, want ErrConflict", err)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_reuse_rev")
	if primary != revP0 || prev.Valid || prevExp.Valid || gen != 0 {
		t.Fatalf("revoke with reused event_id mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	if got := countGovernanceEvents(t, s, ws); got != eventsBefore {
		t.Fatalf("revoke with reused event_id changed governance count to %d, want %d", got, eventsBefore)
	}

	hbOld := hostTokenHex("reuse-hb-old")
	hbNew := hostTokenHex("reuse-hb-new")
	seedHostWithToken(t, s, ws, "h_reuse_hb", "reuse-hb", hbOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_reuse_hb", ExpectedGeneration: 0, NewHash: hbNew,
		Grace: 10 * time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "reuse:hb:seed", base),
	}); err != nil {
		t.Fatalf("setup heartbeat rotate: %v", err)
	}
	hbBefore, err := s.GetHost(ctx, ws, "h_reuse_hb")
	if err != nil {
		t.Fatalf("get reuse heartbeat host: %v", err)
	}
	eventsBefore = countGovernanceEvents(t, s, ws)
	hbAt := base.Add(time.Minute)
	if _, _, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_reuse_hb", hbAt, "4.0.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: hbNew, NowFunc: func() time.Time { return hbAt },
		BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
			return hostTokenAuditParams(workspaceID, reusedID, now), nil
		},
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("heartbeat confirm with reused event_id err = %v, want ErrConflict", err)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_reuse_hb")
	if primary != hbNew || !prev.Valid || prev.String != hbOld || prevExp.String != formatTime(base.Add(10*time.Minute)) || gen != 1 {
		t.Fatalf("heartbeat confirm with reused event_id mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	hbAfter, err := s.GetHost(ctx, ws, "h_reuse_hb")
	if err != nil {
		t.Fatalf("get reuse heartbeat host after reject: %v", err)
	}
	if hbAfter.Revision != hbBefore.Revision || !hbAfter.LastHeartbeatAt.Equal(hbBefore.LastHeartbeatAt) || hbAfter.AgentVersion != hbBefore.AgentVersion {
		t.Fatalf("heartbeat confirm with reused event_id mutated host: before=%+v after=%+v", hbBefore, hbAfter)
	}
	if got := countGovernanceEvents(t, s, ws); got != eventsBefore {
		t.Fatalf("heartbeat confirm with reused event_id changed governance count to %d, want %d", got, eventsBefore)
	}

	snapOld := hostTokenHex("reuse-snap-old")
	snapNew := hostTokenHex("reuse-snap-new")
	seedHostWithToken(t, s, ws, "h_reuse_snap", "reuse-snap", snapOld)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_reuse_snap", ExpectedGeneration: 0, NewHash: snapNew,
		Grace: 10 * time.Minute, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "reuse:snap:seed", base),
	}); err != nil {
		t.Fatalf("setup snapshot rotate: %v", err)
	}
	snapBefore, err := s.GetHost(ctx, ws, "h_reuse_snap")
	if err != nil {
		t.Fatalf("get reuse snapshot host: %v", err)
	}
	eventsBefore = countGovernanceEvents(t, s, ws)
	snapAt := base.Add(time.Minute)
	if _, _, _, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_reuse_snap", Hostname: "reuse-snap"},
		models.Snapshot{ID: "snap_reuse_event", CreatedAt: snapAt}, nil, nil, nil, false, "", 0,
		store.AgentTokenConfirmation{
			PresentedHash: snapNew, NowFunc: func() time.Time { return snapAt },
			BuildAudit: func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
				return hostTokenAuditParams(workspaceID, reusedID, now), nil
			},
		}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("snapshot confirm with reused event_id err = %v, want ErrConflict", err)
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_reuse_snap")
	if primary != snapNew || !prev.Valid || prev.String != snapOld || prevExp.String != formatTime(base.Add(10*time.Minute)) || gen != 1 {
		t.Fatalf("snapshot confirm with reused event_id mutated state = (%q, %v, %v, %d)", primary, prev, prevExp, gen)
	}
	snapAfter, err := s.GetHost(ctx, ws, "h_reuse_snap")
	if err != nil {
		t.Fatalf("get reuse snapshot host after reject: %v", err)
	}
	if snapAfter.Revision != snapBefore.Revision || snapAfter.LatestSnapshotID != snapBefore.LatestSnapshotID {
		t.Fatalf("snapshot confirm with reused event_id mutated host: before=%+v after=%+v", snapBefore, snapAfter)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_reuse_event"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("snapshot confirm with reused event_id left snapshot behind: %v", err)
	}
	if got := countGovernanceEvents(t, s, ws); got != eventsBefore {
		t.Fatalf("snapshot confirm with reused event_id changed governance count to %d, want %d", got, eventsBefore)
	}
}

func TestHostTokenMigrationV20RejectsMalformedCredentialState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	primary := hostTokenHex("malformed-migration-primary")
	previous := hostTokenHex("malformed-migration-previous")
	seedHostWithToken(t, s, ws, "h_malformed_v20", "malformed-v20", primary)
	expiry := formatTime(ts(2026, 12, 23, 19, 0, 0))

	for _, tc := range []struct {
		name  string
		value any
	}{
		{"text", "invalid"},
		{"real", 1.5},
	} {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE hosts SET agent_token_generation = ? WHERE workspace_id = ? AND id = 'h_malformed_v20'`,
			tc.value, ws); err == nil || !strings.Contains(strings.ToLower(err.Error()), "check constraint failed") {
			t.Fatalf("agent_token_generation %s err = %v, want check constraint failure", tc.name, err)
		}
	}

	for _, tc := range []struct {
		name  string
		value any
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"integer", 12345},
		{"blob", []byte("2026-12-23T19:00:00.000000000Z")},
		{"junk suffix", "2026-12-22T13:45:12junkZ"},
		{"alpha fraction", "2026-12-22T13:45:12.abcZ"},
		{"nul suffix", "2026-12-22T13:45:12Z\x00"},
		{"impossible day", "2026-02-30T12:00:00Z"},
		{"impossible month", "2026-13-01T12:00:00Z"},
		{"impossible hour", "2026-12-22T25:00:00Z"},
		{"hour 24", "2026-12-22T24:00:00Z"},
	} {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h_malformed_v20'`,
			previous, tc.value, ws); err == nil || !strings.Contains(strings.ToLower(err.Error()), "check constraint failed") {
			t.Fatalf("previous_agent_token_expires_at %s err = %v, want check constraint failure", tc.name, err)
		}
		statePrimary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_malformed_v20")
		if statePrimary != primary || prev.Valid || prevExp.Valid || gen != 0 {
			t.Fatalf("previous_agent_token_expires_at %s mutated state = (%q, %v, %v, %d)", tc.name, statePrimary, prev, prevExp, gen)
		}
	}

	for _, valid := range []string{
		"2026-12-22T13:45:12Z",
		"2026-12-22T13:45:12.5Z",
		"2026-12-22T13:45:12.000000000Z",
	} {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h_malformed_v20'`,
			previous, valid, ws); err != nil {
			t.Fatalf("previous_agent_token_expires_at valid %q rejected: %v", valid, err)
		}
		statePrimary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_malformed_v20")
		if statePrimary != primary || !prev.Valid || prev.String != previous || prevExp.String != valid || gen != 0 {
			t.Fatalf("previous_agent_token_expires_at valid %q mutated unexpected state = (%q, %v, %v, %d)", valid, statePrimary, prev, prevExp, gen)
		}
	}

	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET previous_agent_token_hash = ?, previous_agent_token_expires_at = ? WHERE workspace_id = ? AND id = 'h_malformed_v20'`,
		previous, expiry, ws); err != nil {
		t.Fatalf("valid previous token after malformed rejects: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET agent_token_generation = 2 WHERE workspace_id = ? AND id = 'h_malformed_v20'`, ws); err != nil {
		t.Fatalf("valid generation after malformed rejects: %v", err)
	}
}

func TestHostTokenConfirmClearsExpiredUnprunedPreviousSlot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	base := ts(2026, 12, 23, 20, 0, 0)
	grace := time.Minute
	expiry := base.Add(grace)
	atExpired := expiry.Add(time.Second)

	oldHash := hostTokenHex("expired-unpruned-hb-old")
	newHash := hostTokenHex("expired-unpruned-hb-new")
	seedHostWithToken(t, s, ws, "h_expired_hb", "expired-hb-host", oldHash)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_expired_hb", ExpectedGeneration: 0, NewHash: newHash,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "expired-hb:rotate:1", base),
	}); err != nil {
		t.Fatalf("rotate expired unpruned heartbeat host: %v", err)
	}
	hbBuildCalls := 0
	hbBuilder := func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
		hbBuildCalls++
		return hostTokenAuditParams(workspaceID, fmt.Sprintf("host.token.confirm:%s:%d", hostID, generation), now), nil
	}
	hbHost, hbConfirm, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_expired_hb", atExpired, "5.0.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: newHash, NowFunc: func() time.Time { return atExpired }, BuildAudit: hbBuilder,
	})
	if err != nil {
		t.Fatalf("heartbeat clearing expired unpruned previous: %v", err)
	}
	if hbHost == nil || hbConfirm == nil || !hbConfirm.Confirmed || hbConfirm.Generation != 1 || hbConfirm.AuditResult == nil {
		t.Fatalf("heartbeat clearing expired unpruned previous = (%+v, %+v), want confirmed generation 1 with audit", hbHost, hbConfirm)
	}
	if hbBuildCalls != 1 || countGovernanceEvent(t, s, ws, "host.token.confirm:h_expired_hb:1") != 1 {
		t.Fatalf("expired unpruned heartbeat confirm audit mismatch calls=%d count=%d", hbBuildCalls, countGovernanceEvent(t, s, ws, "host.token.confirm:h_expired_hb:1"))
	}
	primary, prev, prevExp, gen := readHostTokenState(t, s, ws, "h_expired_hb")
	if primary != newHash || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("expired unpruned heartbeat state = (%q, %v, %v, %d), want cleared previous", primary, prev, prevExp, gen)
	}
	atSecond := atExpired.Add(time.Second)
	_, secondHbConfirm, err := s.RecordHostHeartbeatWithTokenConfirm(ctx, ws, "h_expired_hb", atSecond, "5.1.0", nil, nil, store.AgentTokenConfirmation{
		PresentedHash: newHash, NowFunc: func() time.Time { return atSecond }, BuildAudit: hbBuilder,
	})
	if err != nil {
		t.Fatalf("second heartbeat after expired unpruned clear: %v", err)
	}
	if secondHbConfirm == nil || secondHbConfirm.Confirmed || secondHbConfirm.AuditResult != nil || secondHbConfirm.Generation != 1 {
		t.Fatalf("second heartbeat after expired unpruned clear = %+v, want unconfirmed without audit", secondHbConfirm)
	}
	if hbBuildCalls != 1 || countGovernanceEvent(t, s, ws, "host.token.confirm:h_expired_hb:1") != 1 {
		t.Fatalf("second heartbeat emitted duplicate confirm: calls=%d count=%d", hbBuildCalls, countGovernanceEvent(t, s, ws, "host.token.confirm:h_expired_hb:1"))
	}

	snapOldHash := hostTokenHex("expired-unpruned-snap-old")
	snapNewHash := hostTokenHex("expired-unpruned-snap-new")
	seedHostWithToken(t, s, ws, "h_expired_snap", "expired-snap-host", snapOldHash)
	if _, err := s.RotateHostToken(ctx, store.RotateHostTokenParams{
		WorkspaceID: ws, HostID: "h_expired_snap", ExpectedGeneration: 0, NewHash: snapNewHash,
		Grace: grace, Mode: store.HostTokenRotateModeOverlap, NowFunc: func() time.Time { return base },
		Audit: hostTokenAuditParams(ws, "expired-snap:rotate:1", base),
	}); err != nil {
		t.Fatalf("rotate expired unpruned snapshot host: %v", err)
	}
	snapBuildCalls := 0
	snapBuilder := func(workspaceID, hostID string, generation int64, now time.Time) (store.GovernanceAuditAppendParams, error) {
		snapBuildCalls++
		return hostTokenAuditParams(workspaceID, fmt.Sprintf("host.token.confirm:%s:%d", hostID, generation), now), nil
	}
	snapHost, snapJob, snapConfirm, err := s.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, ws,
		models.Host{ID: "h_expired_snap", Hostname: "expired-snap-host"},
		models.Snapshot{ID: "snap_expired_unpruned", CreatedAt: atExpired},
		nil, nil, nil, false, "", 0, store.AgentTokenConfirmation{
			PresentedHash: snapNewHash, NowFunc: func() time.Time { return atExpired }, BuildAudit: snapBuilder,
		})
	if err != nil {
		t.Fatalf("snapshot clearing expired unpruned previous: %v", err)
	}
	if snapHost == nil || snapJob != nil || snapConfirm == nil || !snapConfirm.Confirmed || snapConfirm.Generation != 1 || snapConfirm.AuditResult == nil {
		t.Fatalf("snapshot clearing expired unpruned previous = (%+v, %+v, %+v), want confirmed generation 1 with audit", snapHost, snapJob, snapConfirm)
	}
	if snapBuildCalls != 1 || countGovernanceEvent(t, s, ws, "host.token.confirm:h_expired_snap:1") != 1 {
		t.Fatalf("expired unpruned snapshot confirm audit mismatch calls=%d count=%d", snapBuildCalls, countGovernanceEvent(t, s, ws, "host.token.confirm:h_expired_snap:1"))
	}
	primary, prev, prevExp, gen = readHostTokenState(t, s, ws, "h_expired_snap")
	if primary != snapNewHash || prev.Valid || prevExp.Valid || gen != 1 {
		t.Fatalf("expired unpruned snapshot state = (%q, %v, %v, %d), want cleared previous", primary, prev, prevExp, gen)
	}
}
