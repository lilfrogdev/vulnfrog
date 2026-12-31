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

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func openEnterpriseStore(t *testing.T) (*SQLiteStore, context.Context) {
	t.Helper()
	return newTestStore(t), context.Background()
}

func seedEnterpriseWorkspace(t *testing.T, s *SQLiteStore, workspaceID string) {
	t.Helper()
	ctx := context.Background()
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: workspaceID, Name: workspaceID}); err != nil {
		t.Fatalf("ensure workspace %s: %v", workspaceID, err)
	}
	if err := s.EnsureSystemRoles(ctx, workspaceID); err != nil {
		t.Fatalf("seed roles %s: %v", workspaceID, err)
	}
}

func enterpriseRoleID(t *testing.T, s *SQLiteStore, workspaceID, name string) string {
	t.Helper()
	role, err := s.GetWorkspaceRoleByName(context.Background(), workspaceID, name)
	if err != nil {
		t.Fatalf("get role %s: %v", name, err)
	}
	return role.ID
}

func seedEnterpriseUser(t *testing.T, s *SQLiteStore, workspaceID, userID, email, roleName string) {
	t.Helper()
	ctx := context.Background()
	if err := s.CreateUser(ctx, models.User{ID: userID, WorkspaceID: workspaceID, Email: email, PasswordHash: "hash", Role: roleName}); err != nil {
		t.Fatalf("create user %s: %v", userID, err)
	}
	if err := s.UpsertWorkspaceMember(ctx, workspaceID, userID, enterpriseRoleID(t, s, workspaceID, roleName)); err != nil {
		t.Fatalf("upsert member %s: %v", userID, err)
	}
}

func seedEnterpriseActor(t *testing.T, s *SQLiteStore, workspaceID, userID, email, roleName string) store.MutationActor {
	t.Helper()
	seedEnterpriseUser(t, s, workspaceID, userID, email, roleName)
	now := time.Now().UTC()
	sess := models.AuthSession{
		ID:             "sess_" + userID,
		UserID:         userID,
		WorkspaceID:    workspaceID,
		WorkspaceBound: true,
		CreatedAt:      now,
		ExpiresAt:      now.Add(time.Hour),
	}
	if err := s.CreateAuthSession(context.Background(), sess); err != nil {
		t.Fatalf("create actor session: %v", err)
	}
	return store.MutationActor{
		Kind:        store.MutationActorUser,
		ID:          userID,
		UserID:      userID,
		SessionID:   sess.ID,
		WorkspaceID: workspaceID,
	}
}

func openLegacyEnterpriseDB(t *testing.T, path string, version int) *sql.DB {
	t.Helper()
	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open v%d raw: %v", version, err)
	}
	raw.SetMaxOpenConns(1)
	raw.SetMaxIdleConns(1)
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	ctx := context.Background()
	for _, m := range migrations {
		if m.version > version {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d: %v", m.version, err)
			}
		}
		if m.postMigrate != nil {
			tx, err := raw.BeginTx(ctx, nil)
			if err != nil {
				raw.Close()
				t.Fatalf("begin post migrate v%d: %v", m.version, err)
			}
			if err := m.postMigrate(ctx, tx); err != nil {
				tx.Rollback()
				raw.Close()
				t.Fatalf("post migrate v%d: %v", m.version, err)
			}
			if err := tx.Commit(); err != nil {
				raw.Close()
				t.Fatalf("commit post migrate v%d: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}
	return raw
}

func TestEnterpriseMigrationV27FreshAndPopulatedUpgrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fresh, err := Open(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatalf("open fresh: %v", err)
	}
	defer fresh.Close()
	var version int
	if err := fresh.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("fresh schema version = %d err=%v, want %d", version, err, expectedSchemaVersion)
	}
	for _, table := range []string{
		"scim_tokens", "scim_users",
		"scim_workspace_denials", "scim_groups", "scim_group_members", "risk_acceptances",
		"risk_acceptance_coverages", "webhooks", "webhook_deliveries", "case_external_links",
		"k8s_posture_snapshots", "oci_digest_scans",
		"delegated_grants", "delegation_receipts", "decoy_integrations", "decoy_replay_nonces",
		"ha_rate_limits", "ha_replay_nonces", "ha_stream_leases",
		"governance_prune_leases", "ebpf_workload_baselines", "cloud_posture_snapshots", "cloud_assets",
	} {
		var count int
		if err := fresh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("table %s count=%d err=%v, want 1", table, count, err)
		}
	}
	for _, dropped := range []string{
		"alert_channels", "alert_events", "agent_wakeups", "wakeup_events", "siem_export_sinks",
		"ticket_links", "ticket_integrations", "chatops_integrations", "chatops_user_links", "chatops_replay_cache",
		"saml_providers", "saml_authn_requests", "saml_identities", "saml_assertion_replays",
	} {
		var count int
		if err := fresh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, dropped).Scan(&count); err != nil || count != 0 {
			t.Fatalf("dropped table %s count=%d err=%v, want 0", dropped, count, err)
		}
	}
	var apiUserIDCol, sessionBoundCol int
	if err := fresh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('api_keys') WHERE name = 'user_id'`).Scan(&apiUserIDCol); err != nil || apiUserIDCol != 1 {
		t.Fatalf("api_keys.user_id column = %d err=%v", apiUserIDCol, err)
	}
	if err := fresh.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('auth_sessions') WHERE name = 'workspace_bound'`).Scan(&sessionBoundCol); err != nil || sessionBoundCol != 1 {
		t.Fatalf("auth_sessions.workspace_bound column = %d err=%v", sessionBoundCol, err)
	}

	path := filepath.Join(t.TempDir(), "populated-v24.db")
	raw := openLegacyEnterpriseDB(t, path, 24)
	stamp := formatTime(ts(2026, 5, 1, 10, 0, 0).UTC())
	future := formatTime(time.Now().UTC().Add(24 * time.Hour))
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES('ws_upgrade', 'Upgrade', ?)`, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert workspace: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES('usr_upgrade', 'ws_upgrade', 'upgrade@example.test', 'hash', 'owner', 'local', '', '', ?)`, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert user: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO api_keys(id, workspace_id, name, key_hash, key_prefix, scopes_json, created_at) VALUES('key_legacy', 'ws_upgrade', 'Legacy', 'hash_legacy', 'vf_leg', '["read"]', ?)`, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert api key: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO auth_sessions(id, user_id, workspace_id, created_at, expires_at, revoked_at) VALUES('sess_legacy', 'usr_upgrade', 'ws_upgrade', ?, ?, NULL)`, stamp, future); err != nil {
		raw.Close()
		t.Fatalf("insert auth session: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	upgraded, err := Open(path)
	if err != nil {
		t.Fatalf("open upgraded: %v", err)
	}
	defer upgraded.Close()
	if err := upgraded.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("upgraded schema version = %d err=%v, want %d", version, err, expectedSchemaVersion)
	}
	legacyKey, err := upgraded.GetAPIKeyByHash(ctx, "hash_legacy")
	if err != nil || legacyKey.UserID != "" {
		t.Fatalf("legacy key = %+v err=%v, want empty user id", legacyKey, err)
	}
	legacySession, err := upgraded.GetAuthSession(ctx, "sess_legacy")
	if err != nil || legacySession.WorkspaceBound {
		t.Fatalf("legacy session = %+v err=%v, want workspace_bound false", legacySession, err)
	}
	now := time.Now().UTC()
	if err := upgraded.CreateAPIKey(ctx, models.APIKey{ID: "key_bound", WorkspaceID: "ws_upgrade", UserID: "usr_upgrade", Name: "Bound", KeyHash: "hash_bound", KeyPrefix: "vf_bnd", Scopes: []string{"read"}, CreatedAt: now}); err != nil {
		t.Fatalf("create bound api key: %v", err)
	}
	boundKey, err := upgraded.GetAPIKeyByHash(ctx, "hash_bound")
	if err != nil || boundKey.UserID != "usr_upgrade" {
		t.Fatalf("bound key = %+v err=%v", boundKey, err)
	}
	if err := upgraded.CreateAuthSession(ctx, models.AuthSession{ID: "sess_bound", UserID: "usr_upgrade", WorkspaceID: "ws_upgrade", WorkspaceBound: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("create bound session: %v", err)
	}
	boundSession, err := upgraded.GetAuthSession(ctx, "sess_bound")
	if err != nil || !boundSession.WorkspaceBound {
		t.Fatalf("bound session = %+v err=%v", boundSession, err)
	}
}

func TestMigrationV27PreservesSCIM(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		version, tableDelta int
	}{{25, 12}, {26, 2}, {27, 13}, {28, 11}, {29, 9}, {30, 7}, {31, 4}, {32, 3}, {33, 2}} {
		t.Run(fmt.Sprintf("v%d", tc.version), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "scim.db")
			raw := openLegacyEnterpriseDB(t, path, tc.version)
			defer raw.Close()
			for _, stmt := range []string{
				`INSERT INTO workspaces(id, name, created_at) VALUES('ws', 'Upgrade', CURRENT_TIMESTAMP)`,
				`INSERT INTO users(id, workspace_id, email, password_hash, role, created_at) VALUES('usr', 'ws', 'user@example.test', 'hash', 'member', CURRENT_TIMESTAMP)`,
				`INSERT INTO scim_tokens(id, workspace_id, name, token_hash, token_prefix, created_at) VALUES('tok', 'ws', 'Token', 'hash', 'prefix', CURRENT_TIMESTAMP)`,
				`INSERT INTO scim_users(id, workspace_id, user_id, user_name, created_at, updated_at) VALUES('su', 'ws', 'usr', 'user', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
				`INSERT INTO scim_workspace_denials(id, workspace_id, email_lower, denied_at) VALUES('deny', 'ws', 'denied@example.test', CURRENT_TIMESTAMP)`,
				`INSERT INTO scim_groups(id, workspace_id, display_name, created_at, updated_at) VALUES('sg', 'ws', 'Group', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
				`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES('ws', 'sg', 'su', CURRENT_TIMESTAMP)`,
			} {
				if _, err := raw.Exec(stmt); err != nil {
					t.Fatalf("seed v%d: %v", tc.version, err)
				}
			}
			tableCount := func(db *sql.DB) int {
				t.Helper()
				var count int
				if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name NOT GLOB 'sqlite_*'`).Scan(&count); err != nil {
					t.Fatal(err)
				}
				return count
			}
			before := tableCount(raw)
			if err := raw.Close(); err != nil {
				t.Fatal(err)
			}
			upgraded, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer upgraded.Close()
			after := tableCount(upgraded.db)
			if after-before != tc.tableDelta {
				t.Fatalf("table count changed by %d, want %d", after-before, tc.tableDelta)
			}
			for _, table := range []string{"scim_tokens", "scim_users", "scim_workspace_denials", "scim_groups", "scim_group_members"} {
				var count int
				if err := upgraded.db.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE workspace_id='ws'`).Scan(&count); err != nil || count != 1 {
					t.Fatalf("after upgrade %s count=%d err=%v, want 1", table, count, err)
				}
			}
		})
	}
}

func TestEnterpriseCrossWorkspaceFKAndBatchRollback(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_fk_a")
	seedEnterpriseWorkspace(t, s, "ws_fk_b")
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO risk_acceptances(id, workspace_id, target_type, target_value, owner, approver_id, justification, expires_at, created_at, updated_at)
		 VALUES('ra_a', 'ws_fk_a', 'cve', 'CVE-2026-0001', 'owner', 'approver', 'justification', ?, ?, ?)`,
		formatTime(time.Now().UTC().Add(time.Hour)), formatTime(time.Now().UTC()), formatTime(time.Now().UTC())); err != nil {
		t.Fatalf("insert acceptance: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO risk_acceptance_coverages(workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id)
		 VALUES('ws_fk_b', 'ra_a', 'fp', 'h', 'CVE-2026-0001', 'openssl', '1.0', 'Ubuntu', 'prod')`); err == nil {
		t.Fatal("cross-workspace risk coverage FK insert unexpectedly succeeded")
	}

	now := time.Now().UTC()
	item := store.RiskAcceptanceBatchItem{
		Acceptance: models.RiskAcceptance{
			ID: "ra_batch_dup", WorkspaceID: "ws_fk_a", TargetType: models.RiskAcceptanceTargetCVE,
			TargetValue: "CVE-2026-0002", Owner: "owner", ApproverID: "approver",
			Justification: "batch rollback", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
		},
		Coverages: []models.RiskAcceptanceCoverage{{WorkspaceID: "ws_fk_a", AcceptanceID: "ra_batch_dup", Fingerprint: "fp_batch", CVEID: "CVE-2026-0002"}},
	}
	_, err := s.CreateRiskAcceptancesBatchAtomic(ctx, store.RiskAcceptanceBatchCreateParams{Items: []store.RiskAcceptanceBatchItem{item, item}, Now: now})
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("batch duplicate err = %v, want ErrConflict", err)
	}
	if _, err := s.GetRiskAcceptance(ctx, "ws_fk_a", "ra_batch_dup"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rolled back acceptance err = %v, want ErrNotFound", err)
	}
}

type enterpriseCredSet struct {
	sessionID, tokenID, unscopedTokenID, authCodeHash, deviceHash, apiKeyID string
}

func seedEnterpriseCredentials(t *testing.T, s *SQLiteStore, workspaceID, userID, suffix string) enterpriseCredSet {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	out := enterpriseCredSet{
		sessionID:       "sess_" + suffix,
		tokenID:         "otok_" + suffix,
		unscopedTokenID: "otok_uns_" + suffix,
		authCodeHash:    "ach_" + suffix,
		deviceHash:      "dch_" + suffix,
		apiKeyID:        "key_" + suffix,
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: out.sessionID, UserID: userID, WorkspaceID: workspaceID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("seed session %s: %v", suffix, err)
	}
	if err := s.CreateOAuthToken(ctx, models.OAuthToken{ID: out.tokenID, TokenHash: "th_" + suffix, ClientID: "cli_x", UserID: userID, WorkspaceID: workspaceID, Permissions: []string{models.PermHostsRead}, ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatalf("seed token %s: %v", suffix, err)
	}
	if err := s.CreateOAuthToken(ctx, models.OAuthToken{ID: out.unscopedTokenID, TokenHash: "thu_" + suffix, ClientID: "cli_x", UserID: userID, WorkspaceID: "", Permissions: []string{models.PermHostsRead}, ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatalf("seed unscoped token %s: %v", suffix, err)
	}
	if err := s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{CodeHash: out.authCodeHash, ClientID: "cli_x", UserID: userID, WorkspaceID: workspaceID, RedirectURI: "http://localhost/cb", CodeChallenge: "c", ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatalf("seed auth code %s: %v", suffix, err)
	}
	if err := s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{DeviceCodeHash: out.deviceHash, UserCode: "UC-" + suffix, ClientID: "cli_x", WorkspaceID: "", UserID: userID, Permissions: []string{models.PermHostsRead}, Status: models.DeviceCodeStatusPending, ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatalf("seed device code %s: %v", suffix, err)
	}
	if err := s.CreateAPIKey(ctx, models.APIKey{ID: out.apiKeyID, WorkspaceID: workspaceID, UserID: userID, Name: "key " + suffix, KeyHash: "kh_" + suffix, KeyPrefix: "vf_k", Scopes: []string{"read"}, CreatedAt: now}); err != nil {
		t.Fatalf("seed api key %s: %v", suffix, err)
	}
	return out
}

func (c enterpriseCredSet) assertRevoked(t *testing.T, s *SQLiteStore, workspaceID, userID string) {
	t.Helper()
	ctx := context.Background()
	for _, id := range []string{c.sessionID} {
		sess, err := s.GetAuthSession(ctx, id)
		if err != nil || sess.RevokedAt == nil {
			t.Fatalf("session %s revoked=%v err=%v", id, sess, err)
		}
	}
	for _, tokID := range []string{c.tokenID, c.unscopedTokenID} {
		var revoked sql.NullString
		if err := s.db.QueryRowContext(ctx, `SELECT revoked_at FROM oauth_tokens WHERE id = ?`, tokID).Scan(&revoked); err != nil || !revoked.Valid {
			t.Fatalf("token %s revoked=%v err=%v", tokID, revoked, err)
		}
	}
	for _, table := range []string{"oauth_auth_codes", "oauth_device_codes"} {
		var count int
		col := "code_hash"
		if table == "oauth_device_codes" {
			col = "device_code_hash"
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE `+col+` IN (?, ?)`, c.authCodeHash, c.deviceHash).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s remaining=%d err=%v, want 0", table, count, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `SELECT 1`); err != nil {
		t.Fatal(err)
	}
	var keyCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_keys WHERE id = ? AND workspace_id = ? AND user_id = ?`, c.apiKeyID, workspaceID, userID).Scan(&keyCount); err != nil || keyCount != 0 {
		t.Fatalf("api key remaining=%d err=%v", keyCount, err)
	}
}

func (c enterpriseCredSet) assertIntact(t *testing.T, s *SQLiteStore, workspaceID string) {
	t.Helper()
	ctx := context.Background()
	sess, err := s.GetAuthSession(ctx, c.sessionID)
	if err != nil || sess.RevokedAt != nil {
		t.Fatalf("unrelated session %s = %+v err=%v, want unrevoked", c.sessionID, sess, err)
	}
	for _, tokID := range []string{c.tokenID, c.unscopedTokenID} {
		var revoked sql.NullString
		if err := s.db.QueryRowContext(ctx, `SELECT revoked_at FROM oauth_tokens WHERE id = ?`, tokID).Scan(&revoked); err != nil || revoked.Valid {
			t.Fatalf("unrelated token %s revoked=%v err=%v, want active", tokID, revoked, err)
		}
	}
	for _, table := range []string{"oauth_auth_codes", "oauth_device_codes"} {
		col := "code_hash"
		if table == "oauth_device_codes" {
			col = "device_code_hash"
		}
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE `+col+` IN (?, ?)`, c.authCodeHash, c.deviceHash).Scan(&count); err != nil || count != 1 {
			t.Fatalf("unrelated %s count=%d err=%v, want 1", table, count, err)
		}
	}
	var keyCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_keys WHERE id = ? AND workspace_id = ?`, c.apiKeyID, workspaceID).Scan(&keyCount); err != nil || keyCount != 1 {
		t.Fatalf("unrelated api key count=%d err=%v", keyCount, err)
	}
}

func TestEnterpriseSCIMAtomicDeactivationDeletionIsolation(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_rev")
	now := time.Now().UTC()
	created, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_rev", SCIMUserID: "scu_rev", UserName: "rev@example.test", Email: "rev@example.test",
		DisplayName: "Revoke Me", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create scim user: %v", err)
	}
	otherUserID := "usr_scim_other"
	seedEnterpriseUser(t, s, "ws_scim_rev", otherUserID, "other@example.test", models.SystemRoleMember)
	revokedCreds := seedEnterpriseCredentials(t, s, "ws_scim_rev", created.User.UserID, "victim")
	otherCreds := seedEnterpriseCredentials(t, s, "ws_scim_rev", otherUserID, "other")

	deactivated, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_rev", SCIMUserID: created.User.ID, UserName: created.User.UserName,
		Email: created.User.Email, DisplayName: created.User.DisplayName, ActiveSet: enterpriseBoolPtr(false), Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("deactivate scim user: %v", err)
	}
	if deactivated.User.Active {
		t.Fatal("deactivated scim user still active")
	}
	if deactivated.Revocation.SessionsRevoked != 1 || deactivated.Revocation.OAuthTokensRevoked != 2 ||
		deactivated.Revocation.OAuthCodesRevoked != 2 || deactivated.Revocation.APIKeysRevoked != 1 {
		t.Fatalf("revocation summary = %+v", deactivated.Revocation)
	}
	revokedCreds.assertRevoked(t, s, "ws_scim_rev", created.User.UserID)
	otherCreds.assertIntact(t, s, "ws_scim_rev")
	denied, err := s.IsSCIMDeniedInWorkspace(ctx, "ws_scim_rev", created.User.UserID, created.User.Email)
	if err != nil || !denied {
		t.Fatalf("denied after deactivation = %v err=%v", denied, err)
	}
	if _, err := s.GetWorkspaceMember(ctx, "ws_scim_rev", created.User.UserID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("membership after deactivation err = %v, want ErrNotFound", err)
	}
	var tombstoneCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_workspace_denials WHERE workspace_id = ? AND user_id = ? AND cleared_at IS NULL`, "ws_scim_rev", created.User.UserID).Scan(&tombstoneCount); err != nil || tombstoneCount == 0 {
		t.Fatalf("tombstone count=%d err=%v", tombstoneCount, err)
	}

	deleted, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{WorkspaceID: "ws_scim_rev", SCIMUserID: created.User.ID, Now: now.Add(2 * time.Minute)})
	if err != nil || !deleted.Deleted || deleted.User.DeletedAt == nil {
		t.Fatalf("delete scim user = %+v err=%v", deleted, err)
	}
	if _, err := s.GetSCIMUser(ctx, "ws_scim_rev", created.User.ID); !errors.Is(err, store.ErrSCIMNotFound) {
		t.Fatalf("deleted scim user lookup err = %v, want ErrSCIMNotFound", err)
	}
	users, total, err := s.ListSCIMUsers(ctx, "ws_scim_rev", store.SCIMUserFilter{HasLimit: true, Limit: 0})
	if err != nil || total != 0 || len(users) != 0 {
		t.Fatalf("list scim users after delete = %d/%d err=%v", len(users), total, err)
	}

	reprovisioned, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_rev", UserName: created.User.UserName, Email: created.User.Email,
		DisplayName: "Reprovisioned", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now.Add(3 * time.Minute),
	})
	if err != nil {
		t.Fatalf("reprovision: %v", err)
	}
	if reprovisioned.User.ID == created.User.ID || !reprovisioned.User.Active {
		t.Fatalf("reprovisioned user = %+v, want new distinct active id", reprovisioned.User)
	}
	if denied, err := s.IsSCIMDeniedInWorkspace(ctx, "ws_scim_rev", reprovisioned.User.UserID, reprovisioned.User.Email); err != nil || denied {
		t.Fatalf("denied after reprovision = %v err=%v, want cleared", denied, err)
	}
	if err := s.UpsertWorkspaceMember(ctx, "ws_scim_rev", reprovisioned.User.UserID, enterpriseRoleID(t, s, "ws_scim_rev", "member")); err != nil {
		t.Fatalf("unexpected member upsert: %v", err)
	}
	if _, err := s.GetSCIMUser(ctx, "ws_scim_rev", created.User.ID); !errors.Is(err, store.ErrSCIMNotFound) {
		t.Fatalf("old scim id resurrected err = %v", err)
	}

	third, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_rev", SCIMUserID: "scu_third", UserName: "third@example.test", Email: "third@example.test", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create third scim user: %v", err)
	}
	thirdCreds := seedEnterpriseCredentials(t, s, "ws_scim_rev", third.User.UserID, "third")
	deleteSummary, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{WorkspaceID: "ws_scim_rev", SCIMUserID: third.User.ID, Now: now.Add(time.Minute)})
	if err != nil {
		t.Fatalf("delete third: %v", err)
	}
	if deleteSummary.Revocation.SessionsRevoked != 1 || deleteSummary.Revocation.OAuthTokensRevoked != 2 || deleteSummary.Revocation.APIKeysRevoked != 1 {
		t.Fatalf("delete revocation = %+v", deleteSummary.Revocation)
	}
	thirdCreds.assertRevoked(t, s, "ws_scim_rev", third.User.UserID)
	otherCreds.assertIntact(t, s, "ws_scim_rev")
}

func TestEnterpriseSCIMGroupRolesZeroGroupDemotionAndCeilings(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_roles")
	now := time.Now().UTC()
	ownerActor := seedEnterpriseActor(t, s, "ws_scim_roles", "usr_roles_owner", "roles-owner@example.test", models.SystemRoleOwner)
	adminActor := seedEnterpriseActor(t, s, "ws_scim_roles", "usr_roles_admin", "roles-admin@example.test", models.SystemRoleAdmin)

	viewerUser, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMUserID: "scu_group_viewer", UserName: "group-viewer@example.test", Email: "group-viewer@example.test",
		Active: true, RoleName: models.SystemRoleViewer, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create viewer scim user: %v", err)
	}
	viewerCreds := seedEnterpriseCredentials(t, s, "ws_scim_roles", viewerUser.User.UserID, "groupviewer")
	group, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_viewers", DisplayName: "Viewers", IsCreate: true,
		MemberIDs: []string{viewerUser.User.ID}, Now: now,
	})
	if err != nil || len(group.Group.MemberIDs) != 1 {
		t.Fatalf("create group = %+v err=%v", group, err)
	}
	ownerScim, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMUserID: "scu_group_owner", UserName: "group-owner@example.test", Email: "group-owner@example.test",
		Active: true, RoleName: models.SystemRoleOwner, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create owner scim user: %v", err)
	}
	if _, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_viewers", AddMemberIDs: []string{ownerScim.User.ID}, Now: now,
	}); err != nil {
		t.Fatalf("add owner to group: %v", err)
	}
	if _, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, ownerActor, store.SCIMGroupRoleParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_viewers", MappedRole: models.SystemRoleOwner, Now: now,
	}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("owner mapping err = %v, want ErrForbidden", err)
	}
	if _, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, adminActor, store.SCIMGroupRoleParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_viewers", MappedRole: models.SystemRoleViewer, Now: now,
	}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin member ceiling err = %v, want ErrForbidden", err)
	}
	mapped, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, ownerActor, store.SCIMGroupRoleParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_viewers", MappedRole: models.SystemRoleViewer, Now: now,
	})
	if err != nil || mapped.Group.MappedRole != models.SystemRoleViewer {
		t.Fatalf("owner set mapped role = %+v err=%v", mapped, err)
	}
	removed, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_viewers", ReplaceMembers: true, MemberIDs: []string{}, Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("remove group member: %v", err)
	}
	if rev, ok := removed.Revocations[viewerUser.User.UserID]; !ok || rev.SessionsRevoked != 1 {
		t.Fatalf("zero-group revocations = %+v", removed.Revocations)
	}
	viewerCreds.assertRevoked(t, s, "ws_scim_roles", viewerUser.User.UserID)
	if denied, err := s.IsSCIMDeniedInWorkspace(ctx, "ws_scim_roles", viewerUser.User.UserID, viewerUser.User.Email); err != nil || !denied {
		t.Fatalf("zero-group denial = %v err=%v", denied, err)
	}
	if _, err := s.GetWorkspaceMember(ctx, "ws_scim_roles", viewerUser.User.UserID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("zero-group membership err = %v, want ErrNotFound", err)
	}

	demoteUser, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMUserID: "scu_demote", UserName: "demote@example.test", Email: "demote@example.test",
		Active: true, RoleName: models.SystemRoleAdmin, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create demote user: %v", err)
	}
	demoteCreds := seedEnterpriseCredentials(t, s, "ws_scim_roles", demoteUser.User.UserID, "demote")
	demoted, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMUserID: demoteUser.User.ID, UserName: demoteUser.User.UserName, Email: demoteUser.User.Email,
		Active: true, RoleName: models.SystemRoleViewer, Now: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("demote scim user: %v", err)
	}
	if demoted.User.Active {
		t.Fatal("demoted scim user still active")
	}
	if demoted.Revocation.SessionsRevoked != 1 {
		t.Fatalf("demotion revocation = %+v", demoted.Revocation)
	}
	demoteCreds.assertRevoked(t, s, "ws_scim_roles", demoteUser.User.UserID)
	if denied, err := s.IsSCIMDeniedInWorkspace(ctx, "ws_scim_roles", demoteUser.User.UserID, demoteUser.User.Email); err != nil || !denied {
		t.Fatalf("demotion denial = %v err=%v", denied, err)
	}

	if err := s.CreateWorkspaceRole(ctx, models.WorkspaceRole{ID: "rol_mapper", WorkspaceID: "ws_scim_roles", Name: "mapper", Permissions: []string{models.PermMembersManage}}); err != nil {
		t.Fatalf("create mapper role: %v", err)
	}
	mapperActor := store.MutationActor{Kind: store.MutationActorUser, ID: "usr_roles_mapper", UserID: "usr_roles_mapper", SessionID: "sess_usr_roles_mapper", WorkspaceID: "ws_scim_roles"}
	if err := s.CreateUser(ctx, models.User{ID: "usr_roles_mapper", WorkspaceID: "ws_scim_roles", Email: "mapper@example.test", Role: "mapper"}); err != nil {
		t.Fatalf("create mapper user: %v", err)
	}
	if err := s.UpsertWorkspaceMember(ctx, "ws_scim_roles", "usr_roles_mapper", "rol_mapper"); err != nil {
		t.Fatalf("add mapper member: %v", err)
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "sess_usr_roles_mapper", UserID: "usr_roles_mapper", WorkspaceID: "ws_scim_roles", WorkspaceBound: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("create mapper session: %v", err)
	}
	if _, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_empty", DisplayName: "Empty Group", IsCreate: true, Now: now,
	}); err != nil {
		t.Fatalf("create empty group: %v", err)
	}
	if _, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, mapperActor, store.SCIMGroupRoleParams{
		WorkspaceID: "ws_scim_roles", SCIMGroupID: "scg_empty", MappedRole: models.SystemRoleAdmin, Now: now,
	}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("mapper role ceiling err = %v, want ErrForbidden", err)
	}
	groups, totalGroups, err := s.ListSCIMGroups(ctx, "ws_scim_roles", store.SCIMGroupFilter{HasLimit: true, Limit: 0})
	if err != nil || len(groups) != 0 || totalGroups < 2 {
		t.Fatalf("list groups limit 0 = %d/%d err=%v", len(groups), totalGroups, err)
	}

	seedEnterpriseWorkspace(t, s, "ws_scim_last_owner")
	onlyOwner, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_last_owner", SCIMUserID: "scu_owner", UserName: "last-owner@example.test", Email: "last-owner@example.test",
		Active: true, RoleName: models.SystemRoleOwner, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create last owner: %v", err)
	}
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_last_owner", SCIMUserID: onlyOwner.User.ID, UserName: onlyOwner.User.UserName, Email: onlyOwner.User.Email,
		ActiveSet: enterpriseBoolPtr(false), Now: now.Add(time.Minute),
	}); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("last owner deactivation err = %v, want ErrLastOwner", err)
	}
	reloaded, err := s.GetSCIMUser(ctx, "ws_scim_last_owner", onlyOwner.User.ID)
	if err != nil || !reloaded.Active {
		t.Fatalf("last owner after rollback = %+v err=%v", reloaded, err)
	}
}

func TestEnterpriseUserBoundAPIKeyLiveMembershipAndIntersection(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_key_auth")
	now := time.Now().UTC()
	seedEnterpriseUser(t, s, "ws_key_auth", "usr_key_admin", "key-admin@example.test", models.SystemRoleAdmin)
	seedEnterpriseUser(t, s, "ws_key_auth", "usr_key_viewer", "key-viewer@example.test", models.SystemRoleViewer)
	targetID := enterpriseRoleID(t, s, "ws_key_auth", models.SystemRoleViewer)
	adminRoleID := enterpriseRoleID(t, s, "ws_key_auth", models.SystemRoleAdmin)
	if err := s.CreateAPIKey(ctx, models.APIKey{ID: "key_admin_bound", WorkspaceID: "ws_key_auth", UserID: "usr_key_admin", Name: "admin bound", KeyHash: "kh_admin_bound", KeyPrefix: "vf_a", Scopes: []string{"admin"}, CreatedAt: now}); err != nil {
		t.Fatalf("create admin bound key: %v", err)
	}
	adminActor := store.MutationActor{Kind: store.MutationActorAPIKey, ID: "key_admin_bound", WorkspaceID: "ws_key_auth"}
	if _, err := s.UpdateWorkspaceMemberAuthorized(ctx, adminActor, "ws_key_auth", "usr_key_viewer", adminRoleID); err != nil {
		t.Fatalf("bound key valid live membership failed: %v", err)
	}
	if _, err := s.UpdateWorkspaceMemberAuthorized(ctx, adminActor, "ws_key_auth", "usr_key_viewer", targetID); err != nil {
		t.Fatalf("bound key restore role: %v", err)
	}
	if err := s.CreateAPIKey(ctx, models.APIKey{ID: "key_viewer_empty", WorkspaceID: "ws_key_auth", UserID: "usr_key_viewer", Name: "viewer empty", KeyHash: "kh_viewer_empty", KeyPrefix: "vf_v", Scopes: []string{models.PermMembersManage}, CreatedAt: now}); err != nil {
		t.Fatalf("create viewer bound key: %v", err)
	}
	viewerActor := store.MutationActor{Kind: store.MutationActorAPIKey, ID: "key_viewer_empty", WorkspaceID: "ws_key_auth"}
	if _, err := s.UpdateWorkspaceMemberAuthorized(ctx, viewerActor, "ws_key_auth", "usr_key_viewer", adminRoleID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("empty intersection err = %v, want ErrForbidden", err)
	}
	if err := s.CreateWorkspaceRole(ctx, models.WorkspaceRole{ID: "rol_key_custom", WorkspaceID: "ws_key_auth", Name: "custom_key_role", Permissions: []string{models.PermMembersManage}}); err != nil {
		t.Fatalf("create custom role: %v", err)
	}
	if err := s.UpsertWorkspaceMember(ctx, "ws_key_auth", "usr_key_admin", targetID); err != nil {
		t.Fatalf("demote admin member: %v", err)
	}
	if _, err := s.UpdateWorkspaceMemberAuthorized(ctx, adminActor, "ws_key_auth", "usr_key_viewer", adminRoleID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("removed permission live intersection err = %v, want ErrForbidden", err)
	}
	if err := s.UpsertWorkspaceMember(ctx, "ws_key_auth", "usr_key_admin", adminRoleID); err != nil {
		t.Fatalf("restore admin member: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, reason, denied_at) VALUES('scd_key_deny', 'ws_key_auth', 'usr_key_admin', 'key-admin@example.test', 'deprovisioned', ?)`,
		formatTime(now)); err != nil {
		t.Fatalf("insert denial: %v", err)
	}
	if _, err := s.UpdateWorkspaceMemberAuthorized(ctx, adminActor, "ws_key_auth", "usr_key_viewer", adminRoleID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("scim denied bound key err = %v, want ErrForbidden", err)
	}
}

func TestEnterpriseRiskAcceptanceUnionApplicability(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_risk")
	mustHost(t, s, "ws_risk", "host_risk", "risk-host")
	now := time.Now().UTC()
	finding := models.Finding{
		Fingerprint: "fp-risk-pkg", RuleID: "rule-cve", Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Title: "pkg vuln", Evidence: map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Ubuntu", "product_id": "prod-a"},
		CVEIDs: []string{"CVE-2024-0001", "CVE-2024-0002"},
	}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk", "host_risk", []models.Finding{finding}, now); err != nil {
		t.Fatalf("replace findings: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: "ws_risk", HostID: "host_risk", Fingerprint: "fp-manual", Reason: "manual"}); err != nil {
		t.Fatalf("manual suppression: %v", err)
	}
	expires := now.Add(time.Hour)
	acceptance := models.RiskAcceptance{
		ID: "ra_union", WorkspaceID: "ws_risk", TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2024-0001",
		Owner: "sec-owner", ApproverID: "approver", Justification: "accepted package risk", VEXStatus: "not_affected",
		ExpiresAt: expires,
	}
	coverages := []models.RiskAcceptanceCoverage{
		{WorkspaceID: "ws_risk", AcceptanceID: "ra_union", Fingerprint: "fp-risk-pkg", HostID: "host_risk", CVEID: "CVE-2024-0001", PackageName: "openssl", PackageVersion: "1.0", Ecosystem: "Ubuntu", ProductID: "prod-a"},
		{WorkspaceID: "ws_risk", AcceptanceID: "ra_union", Fingerprint: "fp-risk-pkg", HostID: "host_risk", CVEID: "CVE-2024-0002", PackageName: "openssl", PackageVersion: "1.0", Ecosystem: "Ubuntu", ProductID: "prod-a"},
	}
	created, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{Acceptance: acceptance, Coverages: coverages, Now: now})
	if err != nil {
		t.Fatalf("create risk acceptance: %v", err)
	}
	if created.Acceptance.ID != "ra_union" || len(created.AffectedHosts) != 1 || created.AffectedHosts[0] != "host_risk" {
		t.Fatalf("created result = %+v", created)
	}
	got, err := s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusSuppressed || got.Suppression == nil || got.Suppression.ID != "ra_union" {
		t.Fatalf("finding after risk acceptance = %+v err=%v", got, err)
	}

	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: "ws_risk", HostID: "host_risk", Fingerprint: "fp-risk-pkg", Reason: "manual overlap"}); err != nil {
		t.Fatalf("overlap manual suppression: %v", err)
	}
	if err := s.DeleteSuppressionByFingerprint(ctx, "ws_risk", "fp-risk-pkg"); err != nil {
		t.Fatalf("delete overlap manual suppression: %v", err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusSuppressed {
		t.Fatalf("finding after deleting overlapping manual suppression = %+v err=%v", got, err)
	}
	sups, err := s.ListSuppressions(ctx, "ws_risk")
	if err != nil || len(sups) != 1 || sups[0].Fingerprint != "fp-manual" {
		t.Fatalf("manual suppressions = %+v err=%v", sups, err)
	}

	extraCVE := finding
	extraCVE.CVEIDs = []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk", "host_risk", []models.Finding{extraCVE}, now.Add(time.Minute)); err != nil {
		t.Fatalf("replace extra cve: %v", err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusOpen || got.Suppression != nil {
		t.Fatalf("uncovered extra CVE finding = %+v err=%v, want open", got, err)
	}
	upgraded := finding
	upgraded.Evidence = map[string]any{"package": "openssl", "version": "2.0", "ecosystem": "Ubuntu", "product_id": "prod-a"}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk", "host_risk", []models.Finding{upgraded}, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("replace upgraded version: %v", err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusOpen {
		t.Fatalf("upgraded version finding = %+v err=%v, want open", got, err)
	}
	otherEco := finding
	otherEco.Evidence = map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Debian", "product_id": "prod-a"}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk", "host_risk", []models.Finding{otherEco}, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("replace other ecosystem: %v", err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusOpen {
		t.Fatalf("other ecosystem finding = %+v err=%v, want open", got, err)
	}
	otherProduct := finding
	otherProduct.Evidence = map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Ubuntu", "product_id": "prod-b"}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk", "host_risk", []models.Finding{otherProduct}, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("replace other product: %v", err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusOpen {
		t.Fatalf("other product finding = %+v err=%v, want open", got, err)
	}

	if _, err := s.ReplaceHostFindings(ctx, "ws_risk", "host_risk", []models.Finding{finding}, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("restore matching finding: %v", err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusSuppressed {
		t.Fatalf("restored matching finding = %+v err=%v, want suppressed", got, err)
	}
	revoked, err := s.RevokeRiskAcceptanceAtomic(ctx, store.RiskAcceptanceRevokeParams{WorkspaceID: "ws_risk", AcceptanceID: "ra_union", RevokedBy: "reviewer", RevokeReason: "expired", Now: now.Add(6 * time.Minute)})
	if err != nil || revoked.Acceptance.Status != models.RiskAcceptanceStatusRevoked {
		t.Fatalf("revoke risk acceptance = %+v err=%v", revoked, err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusOpen || got.Suppression != nil {
		t.Fatalf("finding after revoke = %+v err=%v, want open", got, err)
	}
	sups, err = s.ListSuppressions(ctx, "ws_risk")
	if err != nil || len(sups) != 1 || sups[0].Fingerprint != "fp-manual" {
		t.Fatalf("manual suppressions after revoke = %+v err=%v", sups, err)
	}

	expiring := acceptance
	expiring.ID = "ra_expire"
	expireAt := now.Add(10 * time.Minute)
	expiring.ExpiresAt = expireAt
	expCoverage := []models.RiskAcceptanceCoverage{coverages[0], coverages[1]}
	for i := range expCoverage {
		expCoverage[i].AcceptanceID = "ra_expire"
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{Acceptance: expiring, Coverages: expCoverage, Now: now.Add(6 * time.Minute)}); err != nil {
		t.Fatalf("create expiring acceptance: %v", err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusSuppressed {
		t.Fatalf("finding before expiry = %+v err=%v", got, err)
	}
	expiredCount, err := s.ExpireStaleRiskAcceptances(ctx, expireAt.Add(time.Second))
	if err != nil || expiredCount != 1 {
		t.Fatalf("expire stale = %d err=%v, want 1", expiredCount, err)
	}
	expiredAcceptance, err := s.GetRiskAcceptance(ctx, "ws_risk", "ra_expire")
	if err != nil || expiredAcceptance.Status != models.RiskAcceptanceStatusExpired {
		t.Fatalf("expired acceptance = %+v err=%v", expiredAcceptance, err)
	}
	got, err = s.GetFindingByFingerprint(ctx, "ws_risk", "fp-risk-pkg")
	if err != nil || got.Status != models.FindingStatusOpen {
		t.Fatalf("finding after expiry = %+v err=%v, want open", got, err)
	}
}

func TestEnterpriseReconcileOIDCDenialAndSCIMRolePrecedence(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_oidc_prec")
	now := time.Now().UTC()
	seedEnterpriseUser(t, s, "ws_oidc_prec", "usr_oidc_prec", "oidc-prec@example.test", models.SystemRoleMember)
	viewerRoleID := enterpriseRoleID(t, s, "ws_oidc_prec", models.SystemRoleViewer)
	scimUser, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_oidc_prec", SCIMUserID: "scu_oidc", UserID: "usr_oidc_prec", UserName: "oidc-prec@example.test", Email: "oidc-prec@example.test",
		Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create scim user: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE workspace_members SET role_id = ? WHERE workspace_id = 'ws_oidc_prec' AND user_id = 'usr_oidc_prec'`, viewerRoleID); err != nil {
		t.Fatalf("set viewer member: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_groups(id, workspace_id, display_name, mapped_role, created_at, updated_at) VALUES('scg_oidc', 'ws_oidc_prec', 'OIDC', ?, ?, ?)`,
		models.SystemRoleViewer, formatTime(now), formatTime(now)); err != nil {
		t.Fatalf("insert group: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES('ws_oidc_prec', 'scg_oidc', ?, ?)`,
		scimUser.User.ID, formatTime(now)); err != nil {
		t.Fatalf("insert group member: %v", err)
	}
	result, err := s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: "ws_oidc_prec", Issuer: "https://issuer.example.test", Subject: "oidc-sub", Email: "oidc-prec@example.test",
		EmailVerified: true, RoleName: models.SystemRoleAdmin, Now: now,
	})
	if err != nil || result.User.ID != "usr_oidc_prec" {
		t.Fatalf("oidc reconcile = %+v err=%v", result, err)
	}
	member, err := s.GetWorkspaceMember(ctx, "ws_oidc_prec", "usr_oidc_prec")
	if err != nil || member.RoleName != models.SystemRoleViewer {
		t.Fatalf("oidc scim mapping member = %+v err=%v, want viewer", member, err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, reason, denied_at) VALUES('scd_oidc', 'ws_oidc_prec', '', 'oidc-prec@example.test', 'deprovisioned', ?)`,
		formatTime(now)); err != nil {
		t.Fatalf("insert oidc denial: %v", err)
	}
	if _, err := s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: "ws_oidc_prec", Issuer: "https://issuer.example.test", Subject: "oidc-sub", Email: "oidc-prec@example.test",
		EmailVerified: true, RoleName: models.SystemRoleAdmin, Now: now,
	}); !errors.Is(err, store.ErrSCIMUserDisabled) {
		t.Fatalf("oidc denied err = %v, want ErrSCIMUserDisabled", err)
	}
}

func TestEnterpriseInviteAcceptDeniedBySCIMTombstone(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_invite")
	now := time.Now().UTC()
	roleID := enterpriseRoleID(t, s, "ws_invite", models.SystemRoleMember)
	if err := s.CreateUser(ctx, models.User{ID: "usr_invite_existing", WorkspaceID: "ws_invite", Email: "invite@example.test", Role: "member"}); err != nil {
		t.Fatalf("create invite user: %v", err)
	}
	invite := models.WorkspaceInvite{ID: "inv_1", WorkspaceID: "ws_invite", Email: "invite@example.test", RoleID: roleID, TokenHash: "inv_hash_1", TokenPrefix: "vf_inv", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := s.CreateWorkspaceInvite(ctx, invite); err != nil {
		t.Fatalf("create invite: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, reason, denied_at) VALUES('scd_inv', 'ws_invite', 'usr_invite_existing', 'invite@example.test', 'deprovisioned', ?)`,
		formatTime(now)); err != nil {
		t.Fatalf("insert invite denial: %v", err)
	}
	if err := s.AcceptWorkspaceInvite(ctx, "inv_1", "ws_invite", "usr_invite_existing", roleID, now); !errors.Is(err, store.ErrSCIMUserDisabled) && !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("denied invite accept err = %v, want SCIM/forbidden", err)
	}
	invite2 := models.WorkspaceInvite{ID: "inv_2", WorkspaceID: "ws_invite", Email: "newinvite@example.test", RoleID: roleID, TokenHash: "inv_hash_2", TokenPrefix: "vf_inv", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := s.CreateWorkspaceInvite(ctx, invite2); err != nil {
		t.Fatalf("create invite2: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, email_lower, reason, denied_at) VALUES('scd_inv2', 'ws_invite', 'newinvite@example.test', 'deprovisioned', ?)`,
		formatTime(now)); err != nil {
		t.Fatalf("insert invite2 denial: %v", err)
	}
	err := s.AcceptWorkspaceInviteWithNewUser(ctx, "inv_2", "ws_invite", roleID, models.User{ID: "usr_new_invite", Email: "newinvite@example.test", Role: "member"}, now)
	if !errors.Is(err, store.ErrSCIMUserDisabled) && !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("denied new user invite err = %v, want SCIM/forbidden", err)
	}
}

func TestEnterpriseMoveHostCleansRiskCoverageAndSuppressionCache(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_move_from")
	seedEnterpriseWorkspace(t, s, "ws_move_to")
	mustHost(t, s, "ws_move_from", "host_move_risk", "move-risk")
	now := time.Now().UTC()
	if _, err := s.ReplaceHostFindings(ctx, "ws_move_from", "host_move_risk", []models.Finding{{
		Fingerprint: "fp-move-risk", Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Evidence: map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Ubuntu"}, CVEIDs: []string{"CVE-2024-1111"},
	}}, now); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	acc := models.RiskAcceptance{
		ID: "ra_move", WorkspaceID: "ws_move_from", TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2024-1111",
		Owner: "owner", ApproverID: "approver", Justification: "move cleanup", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	cov := []models.RiskAcceptanceCoverage{{WorkspaceID: "ws_move_from", AcceptanceID: "ra_move", Fingerprint: "fp-move-risk", HostID: "host_move_risk", CVEID: "CVE-2024-1111", PackageName: "openssl", PackageVersion: "1.0", Ecosystem: "Ubuntu"}}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{Acceptance: acc, Coverages: cov, Now: now}); err != nil {
		t.Fatalf("create risk acceptance: %v", err)
	}
	if err := s.MoveHost(ctx, "ws_move_from", "ws_move_to", "host_move_risk"); err != nil {
		t.Fatalf("move host: %v", err)
	}
	var coverages int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM risk_acceptance_coverages WHERE workspace_id = 'ws_move_from' AND host_id = 'host_move_risk'`).Scan(&coverages); err != nil || coverages != 0 {
		t.Fatalf("host-scoped coverage rows after move = %d err=%v, want 0", coverages, err)
	}
	// The moved finding must not remain suppressed by the source workspace acceptance.
	got, err := s.GetFindingByFingerprint(ctx, "ws_move_to", "fp-move-risk")
	if err != nil || got.Status != models.FindingStatusOpen {
		t.Fatalf("moved finding = %+v err=%v, want open", got, err)
	}
}

func TestEnterpriseListSCIMFiltersAndPagination(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_page")
	now := time.Now().UTC()
	for i, name := range []string{"a@example.test", "b@example.test", "c@example.test"} {
		if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
			WorkspaceID: "ws_scim_page", SCIMUserID: "scu_p" + string(rune('a'+i)), UserName: name, Email: name, Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("create scim user %d: %v", i, err)
		}
	}
	all, total, err := s.ListSCIMUsers(ctx, "ws_scim_page", store.SCIMUserFilter{HasLimit: true, Limit: 0})
	if err != nil || total != 3 || len(all) != 0 {
		t.Fatalf("limit 0 result = %d/%d err=%v", len(all), total, err)
	}
	active := true
	filtered, total, err := s.ListSCIMUsers(ctx, "ws_scim_page", store.SCIMUserFilter{Email: "B@example.test", Active: &active, HasLimit: true, Limit: 10})
	if err != nil || total != 1 || len(filtered) != 1 || filtered[0].Email != "b@example.test" {
		t.Fatalf("filtered users = %+v total=%d err=%v", filtered, total, err)
	}
	page, total, err := s.ListSCIMUsers(ctx, "ws_scim_page", store.SCIMUserFilter{HasLimit: true, Limit: 1, Offset: 1})
	if err != nil || total != 3 || len(page) != 1 {
		t.Fatalf("paged users = %+v total=%d err=%v", page, total, err)
	}
}

func enterpriseStringPtr(v string) *string { return &v }
func enterpriseBoolPtr(v bool) *bool       { return &v }

func enterpriseAuditParams(workspaceID, eventID string, now time.Time) store.GovernanceAuditAppendParams {
	return store.GovernanceAuditAppendParams{
		WorkspaceID: workspaceID,
		EventID:     eventID,
		EventTimeMs: now.UnixMilli(),
		PayloadHash: sha256.Sum256([]byte(eventID)),
		PayloadJSON: `{"event":"` + eventID + `"}`,
		Now:         now,
	}
}

func TestEnterpriseSCIMUserAtomicPatchExplicitClearingAndCAS(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_patch")
	now := time.Now().UTC()
	created, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: "scu_patch", UserName: "patch@example.test", Email: "patch@example.test",
		DisplayName: "Patch User", ExternalID: "ext-1", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create scim user: %v", err)
	}
	deactivated, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: created.User.ID, IsPatch: true,
		ActiveSet: enterpriseBoolPtr(false), ExpectedUpdatedAt: &created.User.UpdatedAt, Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("patch deactivate: %v", err)
	}
	if deactivated.User.Active {
		t.Fatal("patch deactivation left user active")
	}
	if _, err := s.GetWorkspaceMember(ctx, "ws_scim_patch", created.User.UserID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("membership after patch deactivation err = %v, want ErrNotFound", err)
	}
	patched, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: created.User.ID, IsPatch: true,
		DisplayNameSet: enterpriseStringPtr("Renamed"), UserNameSet: enterpriseStringPtr("patch@example.test"),
		ExpectedUpdatedAt: &deactivated.User.UpdatedAt, Now: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("patch display name: %v", err)
	}
	if patched.User.Active || patched.User.DisplayName != "Renamed" || patched.User.ExternalID != "ext-1" {
		t.Fatalf("patched user = %+v, want inactive renamed user preserving external id", patched.User)
	}
	if denied, err := s.IsSCIMDeniedInWorkspace(ctx, "ws_scim_patch", created.User.UserID, created.User.Email); err != nil || !denied {
		t.Fatalf("denial after unrelated patch = %v err=%v, want true", denied, err)
	}
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: created.User.ID, IsPatch: true,
		DisplayNameSet: enterpriseStringPtr("Stale"), ExpectedUpdatedAt: &created.User.UpdatedAt, Now: now.Add(3 * time.Minute),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale patch err = %v, want ErrConflict", err)
	}

	clearTarget, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: "scu_clear", UserName: "clear@example.test", Email: "clear@example.test",
		DisplayName: "Clear Me", ExternalID: "ext-clear", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create clear target: %v", err)
	}
	cleared, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: clearTarget.User.ID, IsPatch: true,
		EmailSet: enterpriseStringPtr(""), DisplayNameSet: enterpriseStringPtr(""), ExternalIDSet: enterpriseStringPtr(""),
		ActiveSet: enterpriseBoolPtr(true), Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("patch clear fields: %v", err)
	}
	if !cleared.User.Active || cleared.User.Email != "" || cleared.User.DisplayName != "" || cleared.User.ExternalID != "" {
		t.Fatalf("cleared user = %+v, want empty email/display/external", cleared.User)
	}

	putTarget, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: "scu_put", UserName: "put@example.test", Email: "put@example.test",
		DisplayName: "Put User", ExternalID: "ext-put", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create put target: %v", err)
	}
	put, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_patch", SCIMUserID: putTarget.User.ID, UserName: putTarget.User.UserName,
		Email: "", DisplayName: "", ExternalID: "", Active: true, RoleName: models.SystemRoleMember, Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("put clear fields: %v", err)
	}
	if put.User.Email != "" || put.User.DisplayName != "" || put.User.ExternalID != "" || !put.User.Active {
		t.Fatalf("put user = %+v, want empty optional fields", put.User)
	}
}

func TestEnterpriseSCIMReprovisionReusesInternalUserID(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_repro")
	now := time.Now().UTC()
	first, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_repro", SCIMUserID: "scu_repro_old", UserName: "repro@example.test", Email: "repro@example.test",
		DisplayName: "Repro", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create original: %v", err)
	}
	if _, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{WorkspaceID: "ws_scim_repro", SCIMUserID: first.User.ID, Now: now.Add(time.Minute)}); err != nil {
		t.Fatalf("delete original: %v", err)
	}
	second, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_repro", UserName: "repro@example.test", Email: "repro@example.test",
		DisplayName: "Repro Again", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("reprovision: %v", err)
	}
	if second.User.ID == first.User.ID || !strings.HasPrefix(second.User.ID, "scu_") {
		t.Fatalf("reprovisioned scim id = %q, want new scu_ id distinct from %q", second.User.ID, first.User.ID)
	}
	if second.User.UserID != first.User.UserID {
		t.Fatalf("reprovisioned internal user id = %q, want reused %q", second.User.UserID, first.User.UserID)
	}
	var userCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE workspace_id = 'ws_scim_repro' AND lower(email) = 'repro@example.test'`).Scan(&userCount); err != nil || userCount != 1 {
		t.Fatalf("reprovisioned users count = %d err=%v, want 1", userCount, err)
	}
	if _, err := s.GetWorkspaceMember(ctx, "ws_scim_repro", second.User.UserID); err != nil {
		t.Fatalf("reprovisioned membership missing: %v", err)
	}
}

func TestEnterpriseSCIMReactivationHonorsMappedGroupRole(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_react")
	now := time.Now().UTC()
	viewerUser, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_react", SCIMUserID: "scu_react_viewer", UserName: "react-viewer@example.test", Email: "react-viewer@example.test",
		Active: true, RoleName: models.SystemRoleViewer, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create viewer user: %v", err)
	}
	group, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_react", SCIMGroupID: "scg_react_viewer", DisplayName: "React Viewers", IsCreate: true,
		MemberIDs: []string{viewerUser.User.ID}, Now: now,
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE scim_groups SET mapped_role = ? WHERE workspace_id = 'ws_scim_react' AND id = ?`, models.SystemRoleViewer, group.Group.ID); err != nil {
		t.Fatalf("map group role: %v", err)
	}
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_react", SCIMUserID: viewerUser.User.ID, IsPatch: true,
		ActiveSet: enterpriseBoolPtr(false), Now: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("deactivate viewer user: %v", err)
	}
	reactivated, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_react", SCIMUserID: viewerUser.User.ID, IsPatch: true,
		ActiveSet: enterpriseBoolPtr(true), RoleName: models.SystemRoleMember, Now: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("reactivate viewer user: %v", err)
	}
	if !reactivated.User.Active {
		t.Fatal("reactivated user is not active")
	}
	member, err := s.GetWorkspaceMember(ctx, "ws_scim_react", viewerUser.User.UserID)
	if err != nil || member.RoleName != models.SystemRoleViewer {
		t.Fatalf("reactivated member = %+v err=%v, want viewer from mapped group", member, err)
	}

	multi, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_react", SCIMUserID: "scu_react_multi", UserName: "react-multi@example.test", Email: "react-multi@example.test",
		Active: true, RoleName: models.SystemRoleViewer, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create multi user: %v", err)
	}
	for _, spec := range []struct{ id, name, role string }{
		{"scg_react_multi_viewer", "Multi Viewers", models.SystemRoleViewer},
		{"scg_react_multi_admin", "Multi Admins", models.SystemRoleAdmin},
		{"scg_react_multi_member", "Multi Members", models.SystemRoleMember},
	} {
		g, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
			WorkspaceID: "ws_scim_react", SCIMGroupID: spec.id, DisplayName: spec.name, IsCreate: true,
			MemberIDs: []string{multi.User.ID}, Now: now,
		})
		if err != nil {
			t.Fatalf("create group %s: %v", spec.id, err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE scim_groups SET mapped_role = ? WHERE workspace_id = 'ws_scim_react' AND id = ?`, spec.role, g.Group.ID); err != nil {
			t.Fatalf("map group %s: %v", spec.id, err)
		}
	}
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_react", SCIMUserID: multi.User.ID, IsPatch: true,
		ActiveSet: enterpriseBoolPtr(false), Now: now.Add(3 * time.Minute),
	}); err != nil {
		t.Fatalf("deactivate multi user: %v", err)
	}
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_react", SCIMUserID: multi.User.ID, IsPatch: true,
		ActiveSet: enterpriseBoolPtr(true), Now: now.Add(4 * time.Minute),
	}); err != nil {
		t.Fatalf("reactivate multi user: %v", err)
	}
	multiMember, err := s.GetWorkspaceMember(ctx, "ws_scim_react", multi.User.UserID)
	if err != nil || multiMember.RoleName != models.SystemRoleAdmin {
		t.Fatalf("reactivated multi-role member = %+v err=%v, want highest mapped admin", multiMember, err)
	}
}

func TestEnterpriseSCIMGroupPatchClearingAndCAS(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_group_patch")
	now := time.Now().UTC()
	created, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_group_patch", SCIMGroupID: "scg_patch", DisplayName: "Patch Group", ExternalID: "grp-ext-1", IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	patched, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_group_patch", SCIMGroupID: created.Group.ID, IsPatch: true,
		DisplayNameSet: enterpriseStringPtr("Patch Group Renamed"), ExternalIDSet: enterpriseStringPtr(""),
		ExpectedUpdatedAt: &created.Group.UpdatedAt, Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("patch group: %v", err)
	}
	if patched.Group.DisplayName != "Patch Group Renamed" || patched.Group.ExternalID != "" {
		t.Fatalf("patched group = %+v, want renamed with cleared external id", patched.Group)
	}
	if _, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_group_patch", SCIMGroupID: created.Group.ID, IsPatch: true,
		DisplayNameSet: enterpriseStringPtr("Stale Group"), ExpectedUpdatedAt: &created.Group.UpdatedAt, Now: now.Add(2 * time.Minute),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale group patch err = %v, want ErrConflict", err)
	}
	reloaded, err := s.GetSCIMGroup(ctx, "ws_scim_group_patch", created.Group.ID)
	if err != nil || reloaded.DisplayName != "Patch Group Renamed" {
		t.Fatalf("group after stale patch = %+v err=%v", reloaded, err)
	}
	putCreated, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_group_patch", SCIMGroupID: "scg_put_clear", DisplayName: "Put Group", ExternalID: "grp-ext-put", IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create put group: %v", err)
	}
	put, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: "ws_scim_group_patch", SCIMGroupID: putCreated.Group.ID, DisplayName: "Put Group", ExternalID: "", Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("put clear group external id: %v", err)
	}
	if put.Group.ExternalID != "" || put.Group.DisplayName != "Put Group" {
		t.Fatalf("put group = %+v, want cleared external id", put.Group)
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestEnterpriseOAuthIssuanceEnforcesSCIMDenialAndMembership(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_oauth_deny")
	now := time.Now().UTC()
	userID := "usr_oauth_deny"
	seedEnterpriseUser(t, s, "ws_oauth_deny", userID, "oauth-deny@example.test", models.SystemRoleMember)
	creds := seedEnterpriseCredentials(t, s, "ws_oauth_deny", userID, "oauthdeny")
	if err := s.ApproveOAuthDeviceCode(ctx, "UC-oauthdeny", userID, "ws_oauth_deny", []string{models.PermHostsRead}); err != nil {
		t.Fatalf("approve device code: %v", err)
	}
	refreshExp := now.Add(24 * time.Hour)
	oldTok := models.OAuthToken{
		ID: "otok_deny_old", TokenHash: "th_deny_old", RefreshTokenHash: "rh_deny_old",
		ClientID: "cli_x", UserID: userID, WorkspaceID: "ws_oauth_deny", Permissions: []string{models.PermHostsRead},
		ExpiresAt: now.Add(time.Hour), RefreshExpiresAt: &refreshExp, CreatedAt: now,
	}
	if err := s.CreateOAuthToken(ctx, oldTok); err != nil {
		t.Fatalf("create old refresh token: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, reason, denied_at) VALUES('scd_oauth_deny', 'ws_oauth_deny', ?, 'oauth-deny@example.test', 'deprovisioned', ?)`,
		userID, formatTime(now)); err != nil {
		t.Fatalf("insert denial: %v", err)
	}
	authTok := models.OAuthToken{ID: "otok_deny_auth", TokenHash: "th_deny_auth", ClientID: "cli_x", UserID: userID, WorkspaceID: "ws_oauth_deny", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := s.ExchangeOAuthAuthCode(ctx, creds.authCodeHash, now, authTok); !errors.Is(err, store.ErrSCIMUserDisabled) {
		t.Fatalf("denied auth code exchange err = %v, want ErrSCIMUserDisabled", err)
	}
	code, err := s.GetOAuthAuthCode(ctx, creds.authCodeHash)
	if err != nil || code.UsedAt != nil {
		t.Fatalf("auth code after denied exchange = %+v err=%v, want unused", code, err)
	}
	newTok := models.OAuthToken{ID: "otok_deny_new", TokenHash: "th_deny_new", RefreshTokenHash: "rh_deny_new", ClientID: "cli_x", UserID: userID, WorkspaceID: "ws_oauth_deny", ExpiresAt: now.Add(time.Hour), RefreshExpiresAt: &refreshExp, CreatedAt: now}
	if err := s.RotateOAuthRefreshToken(ctx, oldTok.ID, newTok, now); !errors.Is(err, store.ErrSCIMUserDisabled) {
		t.Fatalf("denied refresh rotate err = %v, want ErrSCIMUserDisabled", err)
	}
	stillActive, err := s.GetOAuthTokenByRefreshHash(ctx, oldTok.RefreshTokenHash)
	if err != nil || stillActive.RevokedAt != nil {
		t.Fatalf("old refresh token after denied rotate = %+v err=%v, want unrevoked", stillActive, err)
	}
	deviceTok := models.OAuthToken{ID: "otok_deny_device", TokenHash: "th_deny_device", ClientID: "cli_x", UserID: userID, WorkspaceID: "ws_oauth_deny", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, creds.deviceHash, now, deviceTok); !errors.Is(err, store.ErrSCIMUserDisabled) {
		t.Fatalf("denied device exchange err = %v, want ErrSCIMUserDisabled", err)
	}
	dc, err := s.GetOAuthDeviceCodeByHash(ctx, creds.deviceHash)
	if err != nil || dc.Status != models.DeviceCodeStatusApproved {
		t.Fatalf("device code after denied exchange = %+v err=%v, want approved", dc, err)
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE scim_workspace_denials SET cleared_at = ? WHERE workspace_id = 'ws_oauth_deny' AND user_id = ?`, formatTime(now), userID); err != nil {
		t.Fatalf("clear denial: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = 'ws_oauth_deny' AND user_id = ?`, userID); err != nil {
		t.Fatalf("remove membership: %v", err)
	}
	if err := s.ExchangeOAuthAuthCode(ctx, creds.authCodeHash, now, authTok); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("removed member auth code exchange err = %v, want ErrForbidden", err)
	}
	if err := s.RotateOAuthRefreshToken(ctx, oldTok.ID, newTok, now); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("removed member refresh rotate err = %v, want ErrForbidden", err)
	}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, creds.deviceHash, now, deviceTok); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("removed member device exchange err = %v, want ErrForbidden", err)
	}
}

func TestEnterpriseMoveHostRetiresOrphanedRiskAcceptances(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_move_retire_from")
	seedEnterpriseWorkspace(t, s, "ws_move_retire_to")
	mustHost(t, s, "ws_move_retire_from", "host_retire", "retire-host")
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	orphan := models.RiskAcceptance{
		ID: "ra_orphan", WorkspaceID: "ws_move_retire_from", TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp-orphan", Owner: "owner", ApproverID: "approver", Justification: "orphan", VEXStatus: "not_affected", ExpiresAt: expires,
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: orphan,
		Coverages:  []models.RiskAcceptanceCoverage{{WorkspaceID: "ws_move_retire_from", AcceptanceID: orphan.ID, Fingerprint: "fp-orphan", HostID: "host_retire"}},
		Now:        now,
	}); err != nil {
		t.Fatalf("create orphan acceptance: %v", err)
	}
	hostScoped := models.RiskAcceptance{
		ID: "ra_host_scoped", WorkspaceID: "ws_move_retire_from", TargetType: models.RiskAcceptanceTargetCVE,
		TargetValue: "CVE-2026-7777", HostID: "host_retire", Owner: "owner", ApproverID: "approver",
		Justification: "host scoped", VEXStatus: "not_affected", ExpiresAt: expires,
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: hostScoped,
		Coverages: []models.RiskAcceptanceCoverage{
			{WorkspaceID: "ws_move_retire_from", AcceptanceID: hostScoped.ID, Fingerprint: "fp-other", HostID: "host_other", CVEID: "CVE-2026-7777"},
		},
		Now: now,
	}); err != nil {
		t.Fatalf("create host scoped acceptance: %v", err)
	}
	kept := models.RiskAcceptance{
		ID: "ra_kept", WorkspaceID: "ws_move_retire_from", TargetType: models.RiskAcceptanceTargetCVE,
		TargetValue: "CVE-2026-8888", Owner: "owner", ApproverID: "approver",
		Justification: "multi host", VEXStatus: "not_affected", ExpiresAt: expires,
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: kept,
		Coverages: []models.RiskAcceptanceCoverage{
			{WorkspaceID: "ws_move_retire_from", AcceptanceID: kept.ID, Fingerprint: "fp-kept-1", HostID: "host_retire", CVEID: "CVE-2026-8888"},
			{WorkspaceID: "ws_move_retire_from", AcceptanceID: kept.ID, Fingerprint: "fp-kept-2", HostID: "host_stays", CVEID: "CVE-2026-8888"},
		},
		Now: now,
	}); err != nil {
		t.Fatalf("create multi-host acceptance: %v", err)
	}
	if err := s.MoveHost(ctx, "ws_move_retire_from", "ws_move_retire_to", "host_retire"); err != nil {
		t.Fatalf("move host: %v", err)
	}
	for _, id := range []string{"ra_orphan", "ra_host_scoped"} {
		got, err := s.GetRiskAcceptance(ctx, "ws_move_retire_from", id)
		if err != nil || got.Status != models.RiskAcceptanceStatusRevoked {
			t.Fatalf("acceptance %s after move = %+v err=%v, want revoked", id, got, err)
		}
	}
	keptGot, err := s.GetRiskAcceptance(ctx, "ws_move_retire_from", "ra_kept")
	if err != nil || keptGot.Status != models.RiskAcceptanceStatusActive {
		t.Fatalf("multi-host acceptance after move = %+v err=%v, want active", keptGot, err)
	}
}

func TestEnterpriseRiskAcceptanceEmptyCoverageFailsClosedAndCanonicalIdentity(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_risk_canon")
	mustHost(t, s, "ws_risk_canon", "host_canon", "canon-host")
	now := time.Now().UTC()
	finding := models.Finding{
		Fingerprint: "fp-canon-pkg", RuleID: "rule-canon", Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Title: "canonical package finding", Evidence: map[string]any{"package_name": "left-pad", "package_version": "1.3.0", "ecosystem": "npm"},
	}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk_canon", "host_canon", []models.Finding{finding}, now); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: models.RiskAcceptance{
			ID: "ra_no_cov", WorkspaceID: "ws_risk_canon", TargetType: models.RiskAcceptanceTargetFingerprint,
			TargetValue: "fp-canon-pkg", Owner: "owner", ApproverID: "approver", Justification: "no cov", ExpiresAt: now.Add(time.Hour),
		},
		Now: now,
	}); err == nil {
		t.Fatal("create risk acceptance with empty coverages unexpectedly succeeded")
	}
	if _, err := s.CreateRiskAcceptancesBatchAtomic(ctx, store.RiskAcceptanceBatchCreateParams{
		Items: []store.RiskAcceptanceBatchItem{{
			Acceptance: models.RiskAcceptance{
				ID: "ra_batch_no_cov", WorkspaceID: "ws_risk_canon", TargetType: models.RiskAcceptanceTargetFingerprint,
				TargetValue: "fp-canon-pkg", Owner: "owner", ApproverID: "approver", Justification: "no cov", ExpiresAt: now.Add(time.Hour),
			},
		}},
		Now: now,
	}); err == nil {
		t.Fatal("batch risk acceptance with empty coverages unexpectedly succeeded")
	}
	canonicalAcceptance := models.RiskAcceptance{
		ID: "ra_canon", WorkspaceID: "ws_risk_canon", TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp-canon-pkg", Owner: "owner", ApproverID: "approver", Justification: "canonical", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	canonicalProduct := models.CanonicalProductID("npm", "left-pad", "1.3.0")
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: canonicalAcceptance,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: "ws_risk_canon", AcceptanceID: canonicalAcceptance.ID, Fingerprint: "fp-canon-pkg", HostID: "host_canon",
			PackageName: "left-pad", PackageVersion: "1.3.0", Ecosystem: "npm", ProductID: canonicalProduct,
		}},
		Now: now,
	}); err != nil {
		t.Fatalf("create canonical acceptance: %v", err)
	}
	got, err := s.GetFindingByFingerprint(ctx, "ws_risk_canon", "fp-canon-pkg")
	if err != nil || got.Status != models.FindingStatusSuppressed || got.Suppression == nil || got.Suppression.ID != canonicalAcceptance.ID {
		t.Fatalf("canonical finding = %+v err=%v, want suppressed by canonical product identity", got, err)
	}

	mustHost(t, s, "ws_risk_canon", "host_zero", "zero-host")
	zeroFinding := models.Finding{
		Fingerprint: "fp-zero-cov", RuleID: "rule-zero", Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Title: "zero coverage finding", Evidence: map[string]any{"package": "openssl", "version": "1.0", "ecosystem": "Ubuntu"},
	}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk_canon", "host_zero", []models.Finding{zeroFinding}, now); err != nil {
		t.Fatalf("seed zero finding: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO risk_acceptances(id, workspace_id, target_type, target_value, owner, approver_id, justification, expires_at, status, created_at, updated_at)
		 VALUES('ra_zero_cov', 'ws_risk_canon', 'fingerprint', 'fp-zero-cov', 'owner', 'approver', 'legacy zero coverage', ?, 'active', ?, ?)`,
		formatTime(now.Add(time.Hour)), formatTime(now), formatTime(now)); err != nil {
		t.Fatalf("insert zero coverage acceptance: %v", err)
	}
	if _, err := s.ReplaceHostFindings(ctx, "ws_risk_canon", "host_zero", []models.Finding{zeroFinding}, now.Add(time.Minute)); err != nil {
		t.Fatalf("re-sync zero finding: %v", err)
	}
	zeroGot, err := s.GetFindingByFingerprint(ctx, "ws_risk_canon", "fp-zero-cov")
	if err != nil || zeroGot.Status != models.FindingStatusOpen || zeroGot.Suppression != nil {
		t.Fatalf("zero coverage finding = %+v err=%v, want open fail-closed", zeroGot, err)
	}
}

func TestEnterpriseOAuthUnscopedIssuanceRequiresEligibleWorkspace(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_oauth_u_a")
	seedEnterpriseWorkspace(t, s, "ws_oauth_u_b")
	now := time.Now().UTC()
	userID := "usr_oauth_u"
	seedEnterpriseUser(t, s, "ws_oauth_u_a", userID, "oauth-u@example.test", models.SystemRoleMember)
	if err := s.UpsertWorkspaceMember(ctx, "ws_oauth_u_b", userID, enterpriseRoleID(t, s, "ws_oauth_u_b", models.SystemRoleMember)); err != nil {
		t.Fatalf("add second workspace membership: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, reason, denied_at) VALUES('scd_u_a', 'ws_oauth_u_a', ?, 'oauth-u@example.test', 'deprovisioned', ?)`,
		userID, formatTime(now)); err != nil {
		t.Fatalf("insert ws a denial: %v", err)
	}
	refreshExp := now.Add(24 * time.Hour)
	type unscopedCreds struct {
		codeHash   string
		deviceHash string
		oldTokID   string
	}
	seed := func(suffix string) unscopedCreds {
		t.Helper()
		c := unscopedCreds{
			codeHash:   "ach_u_" + suffix,
			deviceHash: "dch_u_" + suffix,
			oldTokID:   "otok_u_old_" + suffix,
		}
		if err := s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
			CodeHash: c.codeHash, ClientID: "cli_x", UserID: userID, WorkspaceID: "",
			RedirectURI: "http://localhost/cb", CodeChallenge: "c", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("create unscoped auth code %s: %v", suffix, err)
		}
		if err := s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{
			DeviceCodeHash: c.deviceHash, UserCode: "UC-U-" + suffix, ClientID: "cli_x",
			WorkspaceID: "", UserID: userID, Status: models.DeviceCodeStatusApproved,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("create unscoped device code %s: %v", suffix, err)
		}
		if err := s.CreateOAuthToken(ctx, models.OAuthToken{
			ID: c.oldTokID, TokenHash: "thu_old_" + suffix, RefreshTokenHash: "rhu_old_" + suffix,
			ClientID: "cli_x", UserID: userID, WorkspaceID: "", RefreshExpiresAt: &refreshExp,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("create unscoped refresh token %s: %v", suffix, err)
		}
		return c
	}
	newTok := func(suffix string) models.OAuthToken {
		return models.OAuthToken{
			ID: "otok_u_new_" + suffix, TokenHash: "thu_new_" + suffix, RefreshTokenHash: "rhu_new_" + suffix,
			ClientID: "cli_x", UserID: userID, WorkspaceID: "", RefreshExpiresAt: &refreshExp,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}
	}
	allowed := seed("ok")
	if err := s.ExchangeOAuthAuthCode(ctx, allowed.codeHash, now, newTok("ok_a")); err != nil {
		t.Fatalf("unscoped auth code exchange with eligible workspace: %v", err)
	}
	if err := s.RotateOAuthRefreshToken(ctx, allowed.oldTokID, newTok("ok_b"), now); err != nil {
		t.Fatalf("unscoped refresh rotate with eligible workspace: %v", err)
	}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, allowed.deviceHash, now, newTok("ok_c")); err != nil {
		t.Fatalf("unscoped device exchange with eligible workspace: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, reason, denied_at) VALUES('scd_u_b', 'ws_oauth_u_b', '', 'oauth-u@example.test', 'deprovisioned', ?)`,
		formatTime(now)); err != nil {
		t.Fatalf("insert ws b email denial: %v", err)
	}
	denied := seed("no")
	if err := s.ExchangeOAuthAuthCode(ctx, denied.codeHash, now, newTok("no_a")); !errors.Is(err, store.ErrSCIMUserDisabled) {
		t.Fatalf("unscoped denied auth code exchange err = %v, want ErrSCIMUserDisabled", err)
	}
	if err := s.RotateOAuthRefreshToken(ctx, denied.oldTokID, newTok("no_b"), now); !errors.Is(err, store.ErrSCIMUserDisabled) {
		t.Fatalf("unscoped denied refresh rotate err = %v, want ErrSCIMUserDisabled", err)
	}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, denied.deviceHash, now, newTok("no_c")); !errors.Is(err, store.ErrSCIMUserDisabled) {
		t.Fatalf("unscoped denied device exchange err = %v, want ErrSCIMUserDisabled", err)
	}
	code, err := s.GetOAuthAuthCode(ctx, denied.codeHash)
	if err != nil || code.UsedAt != nil {
		t.Fatalf("denied unscoped auth code = %+v err=%v, want unused", code, err)
	}
	dc, err := s.GetOAuthDeviceCodeByHash(ctx, denied.deviceHash)
	if err != nil || dc.Status != models.DeviceCodeStatusApproved {
		t.Fatalf("denied unscoped device code = %+v err=%v, want approved", dc, err)
	}
	oldTok, err := s.GetOAuthTokenByRefreshHash(ctx, "rhu_old_no")
	if err != nil || oldTok.RevokedAt != nil {
		t.Fatalf("denied unscoped old refresh token = %+v err=%v, want unrevoked", oldTok, err)
	}
}

func TestEnterpriseSCIMPutCASAndOmittedActivePreservesLiveDeactivation(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	seedEnterpriseWorkspace(t, s, "ws_scim_put_cas")
	now := time.Now().UTC()
	created, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_put_cas", SCIMUserID: "scu_put_cas", UserName: "put-cas@example.test",
		Email: "put-cas@example.test", DisplayName: "Put CAS", Active: true,
		RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create scim user: %v", err)
	}
	deactivated, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_put_cas", SCIMUserID: created.User.ID, IsPatch: true,
		ActiveSet: enterpriseBoolPtr(false), ExpectedUpdatedAt: &created.User.UpdatedAt, Now: now.Add(time.Minute),
	})
	if err != nil || deactivated.User.Active {
		t.Fatalf("patch deactivate = %+v err=%v", deactivated, err)
	}
	put, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_put_cas", SCIMUserID: created.User.ID, UserName: created.User.UserName,
		Email: created.User.Email, DisplayName: "Put After Deactivation", Active: true,
		ExpectedUpdatedAt: &deactivated.User.UpdatedAt, Now: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("put after concurrent deactivation: %v", err)
	}
	if put.User.Active {
		t.Fatalf("put with omitted live active state reactivated user: %+v", put.User)
	}
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: "ws_scim_put_cas", SCIMUserID: created.User.ID, UserName: created.User.UserName,
		Email: created.User.Email, DisplayName: "Stale Put", Active: true,
		ExpectedUpdatedAt: &created.User.UpdatedAt, Now: now.Add(3 * time.Minute),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale PUT CAS err = %v, want ErrConflict", err)
	}
}

func TestEnterpriseDeleteSuppressionWithAuditAtomicReconcileAndRollback(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const ws = "ws_delete_sup_audit"
	seedEnterpriseWorkspace(t, s, ws)
	mustHost(t, s, ws, "host_del_sup", "del-sup")
	now := time.Now().UTC()
	makeFinding := func(fp string) models.Finding {
		return models.Finding{
			Fingerprint: fp, RuleID: "rule-" + fp, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Title: "delete suppression " + fp, Evidence: map[string]any{"package": "openssl", "version": "1.0"},
		}
	}
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_del_sup", []models.Finding{
		makeFinding("fp_del_manual"), makeFinding("fp_del_overlap"), makeFinding("fp_del_rollback"),
	}, now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	for _, fp := range []string{"fp_del_manual", "fp_del_overlap", "fp_del_rollback"} {
		if err := s.UpsertSuppression(ctx, models.Suppression{
			ID: "sup_" + fp, WorkspaceID: ws, HostID: "host_del_sup", Fingerprint: fp,
			Reason: "manual suppression", CreatedBy: "tester",
		}); err != nil {
			t.Fatalf("seed suppression %s: %v", fp, err)
		}
	}
	acceptance := models.RiskAcceptance{
		ID: "ra_del_overlap", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp_del_overlap", HostID: "host_del_sup", Owner: "owner", ApproverID: "approver",
		Justification: "keeps overlap suppressed", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: acceptance,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: ws, AcceptanceID: acceptance.ID, Fingerprint: "fp_del_overlap", HostID: "host_del_sup",
		}},
		Now: now,
	}); err != nil {
		t.Fatalf("create overlap acceptance: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET case_generation = 5, case_pending = 0, verification_snapshot_id = 'snap_verify', verification_case_gen = 7 WHERE workspace_id = ? AND id = ?`,
		ws, "host_del_sup"); err != nil {
		t.Fatalf("seed host verification state: %v", err)
	}
	auditRes, err := s.DeleteSuppressionWithAuditAtomic(ctx, store.DeleteSuppressionWithAuditParams{
		WorkspaceID: ws, Fingerprint: "fp_del_manual",
		Audit: enterpriseAuditParams(ws, "audit_unsup_manual", now),
	})
	if err != nil {
		t.Fatalf("delete manual suppression with audit: %v", err)
	}
	if auditRes == nil || auditRes.Entry.EventID != "audit_unsup_manual" {
		t.Fatalf("delete suppression audit = %+v", auditRes)
	}
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "audit_unsup_manual"); err != nil {
		t.Fatalf("governance entry missing: %v", err)
	}
	manualGot, err := s.GetFindingByFingerprint(ctx, ws, "fp_del_manual")
	if err != nil || manualGot.Status != models.FindingStatusOpen || manualGot.Suppression != nil {
		t.Fatalf("finding after manual unsuppress = %+v err=%v, want open", manualGot, err)
	}
	var gen int64
	var snapID string
	var verGen int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT case_generation, verification_snapshot_id, verification_case_gen FROM hosts WHERE workspace_id = ? AND id = ?`,
		ws, "host_del_sup").Scan(&gen, &snapID, &verGen); err != nil {
		t.Fatalf("load host after unsuppress: %v", err)
	}
	if gen != 6 || snapID != "" || verGen != 0 {
		t.Fatalf("host verification after unsuppress gen=%d snap=%q ver_gen=%d, want invalidated", gen, snapID, verGen)
	}
	if _, err := s.DeleteSuppressionWithAuditAtomic(ctx, store.DeleteSuppressionWithAuditParams{
		WorkspaceID: ws, Fingerprint: "fp_del_overlap",
		Audit: enterpriseAuditParams(ws, "audit_unsup_overlap", now.Add(time.Second)),
	}); err != nil {
		t.Fatalf("delete overlapping manual suppression: %v", err)
	}
	overlapGot, err := s.GetFindingByFingerprint(ctx, ws, "fp_del_overlap")
	if err != nil || overlapGot.Status != models.FindingStatusSuppressed || overlapGot.Suppression == nil || overlapGot.Suppression.ID != acceptance.ID {
		t.Fatalf("overlap finding after manual delete = %+v err=%v, want suppressed by acceptance", overlapGot, err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT case_generation FROM hosts WHERE workspace_id = ? AND id = ?`, ws, "host_del_sup").Scan(&gen); err != nil {
		t.Fatalf("load host generation before rollback: %v", err)
	}
	if _, err := s.DeleteSuppressionWithAuditAtomic(ctx, store.DeleteSuppressionWithAuditParams{
		WorkspaceID: ws, Fingerprint: "fp_del_rollback",
		Audit: enterpriseAuditParams(ws, "", now.Add(2*time.Second)),
	}); err == nil {
		t.Fatal("delete suppression with invalid audit unexpectedly succeeded")
	}
	rollbackGot, err := s.GetFindingByFingerprint(ctx, ws, "fp_del_rollback")
	if err != nil || rollbackGot.Status != models.FindingStatusSuppressed || rollbackGot.Suppression == nil || rollbackGot.Suppression.ID == acceptance.ID {
		t.Fatalf("rollback finding after failed audit = %+v err=%v, want manual suppressed", rollbackGot, err)
	}
	var genAfter int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT case_generation FROM hosts WHERE workspace_id = ? AND id = ?`, ws, "host_del_sup").Scan(&genAfter); err != nil {
		t.Fatalf("load host generation after rollback: %v", err)
	}
	if genAfter != gen {
		t.Fatalf("host case_generation after failed audit = %d, want %d", genAfter, gen)
	}
}

func TestEnterpriseRiskAcceptanceExpiryAndHostMoveGovernanceAudit(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const fromWS = "ws_ra_audit_from"
	const toWS = "ws_ra_audit_to"
	seedEnterpriseWorkspace(t, s, fromWS)
	seedEnterpriseWorkspace(t, s, toWS)
	mustHost(t, s, fromWS, "host_ra_audit", "ra-audit")
	now := time.Now().UTC()
	expiring := models.RiskAcceptance{
		ID: "ra_exp_audit", WorkspaceID: fromWS, TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp_exp_audit", HostID: "host_ra_audit", Owner: "owner", ApproverID: "approver",
		Justification: "expires soon", VEXStatus: "not_affected", ExpiresAt: now.Add(5 * time.Minute),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: expiring,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: fromWS, AcceptanceID: expiring.ID, Fingerprint: "fp_exp_audit", HostID: "host_ra_audit",
		}},
		Now: now,
	}); err != nil {
		t.Fatalf("create expiring acceptance: %v", err)
	}
	expireAt := now.Add(6 * time.Minute)
	count, err := s.ExpireStaleRiskAcceptances(ctx, expireAt)
	if err != nil || count != 1 {
		t.Fatalf("expire stale risk acceptance count=%d err=%v, want 1", count, err)
	}
	expEventID := "aud_ra_exp_" + expiring.ID
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, fromWS, expEventID); err != nil {
		t.Fatalf("expiry governance entry missing: %v", err)
	}
	var auditOutbox int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND kind = ? AND dedupe_key = ?`,
		fromWS, models.DeliveryKindAudit, "audit:"+expEventID).Scan(&auditOutbox); err != nil || auditOutbox != 1 {
		t.Fatalf("expiry audit outbox count=%d err=%v, want 1", auditOutbox, err)
	}
	retired := models.RiskAcceptance{
		ID: "ra_ret_audit", WorkspaceID: fromWS, TargetType: models.RiskAcceptanceTargetCVE,
		TargetValue: "CVE-2026-4242", HostID: "host_ra_audit", Owner: "owner", ApproverID: "approver",
		Justification: "retired on move", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: retired,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: fromWS, AcceptanceID: retired.ID, Fingerprint: "fp_ret_audit", HostID: "host_ra_audit",
		}},
		Now: expireAt.Add(time.Minute),
	}); err != nil {
		t.Fatalf("create host scoped acceptance: %v", err)
	}
	if err := s.MoveHost(ctx, fromWS, toWS, "host_ra_audit"); err != nil {
		t.Fatalf("move host: %v", err)
	}
	retEventID := "aud_ra_ret_" + retired.ID + "_host_ra_audit"
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, fromWS, retEventID); err != nil {
		t.Fatalf("retirement governance entry missing: %v", err)
	}
	retiredGot, err := s.GetRiskAcceptance(ctx, fromWS, retired.ID)
	if err != nil || retiredGot.Status != models.RiskAcceptanceStatusRevoked {
		t.Fatalf("retired acceptance after move = %+v err=%v, want revoked", retiredGot, err)
	}
}

func TestEnterpriseSCIMCleanupEmailSyncGroupCASAndReprovision(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const ws = "ws_scim_cleanup"
	seedEnterpriseWorkspace(t, s, ws)
	now := time.Now().UTC()
	deact, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_deact_cleanup", UserName: "deact@example.test",
		Email: "deact@example.test", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create deactivation user: %v", err)
	}
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: deact.User.ID, IsPatch: true,
		ActiveSet: enterpriseBoolPtr(false), ExpectedUpdatedAt: &deact.User.UpdatedAt, Now: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("deactivate cleanup user: %v", err)
	}
	if _, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{
		WorkspaceID: ws, SCIMUserID: deact.User.ID, Now: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("delete cleanup user: %v", err)
	}
	syncUser, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_sync_cleanup", UserName: "sync-user",
		Email: "sync-old@example.test", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create sync user: %v", err)
	}
	renamed, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: syncUser.User.ID, IsPatch: true,
		UserNameSet: enterpriseStringPtr("sync-new@example.test"), EmailSet: enterpriseStringPtr("sync-new@example.test"),
		ExpectedUpdatedAt: &syncUser.User.UpdatedAt, Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("update scim email: %v", err)
	}
	var usersEmail string
	if err := s.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ? AND workspace_id = ?`, syncUser.User.UserID, ws).Scan(&usersEmail); err != nil || usersEmail != "sync-new@example.test" {
		t.Fatalf("users.email after SCIM email update = %q err=%v, want sync-new@example.test", usersEmail, err)
	}
	seedEnterpriseUser(t, s, ws, "usr_email_collision", "taken@example.test", models.SystemRoleMember)
	if _, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: syncUser.User.ID, IsPatch: true,
		EmailSet: enterpriseStringPtr("taken@example.test"), ExpectedUpdatedAt: &renamed.User.UpdatedAt, Now: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("update scim colliding email: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ? AND workspace_id = ?`, syncUser.User.UserID, ws).Scan(&usersEmail); err != nil || usersEmail != "sync-new@example.test" {
		t.Fatalf("users.email after colliding SCIM email update = %q err=%v, want unchanged", usersEmail, err)
	}
	reproOld, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_repro_old_cleanup", UserName: "repro-name@example.test",
		Email: "repro-old@example.test", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create repro old user: %v", err)
	}
	if _, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{
		WorkspaceID: ws, SCIMUserID: reproOld.User.ID, Now: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("delete repro old user: %v", err)
	}
	reproNew, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_repro_new_cleanup", UserName: "repro-name@example.test",
		Email: "repro-new@example.test", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("reprovision with prior scim username: %v", err)
	}
	if reproNew.User.UserID != reproOld.User.UserID {
		t.Fatalf("reprovision internal user id = %q, want reused %q", reproNew.User.UserID, reproOld.User.UserID)
	}
	var internalCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, reproOld.User.UserID).Scan(&internalCount); err != nil || internalCount != 1 {
		t.Fatalf("internal user count = %d err=%v, want 1", internalCount, err)
	}
	groupUser, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_group_del_cleanup", UserName: "group-del@example.test",
		Email: "group-del@example.test", Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create group user: %v", err)
	}
	group, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: ws, SCIMGroupID: "scg_cleanup", DisplayName: "Cleanup Group", IsCreate: true,
		MemberIDs: []string{groupUser.User.ID}, Now: now,
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	oldGroupUpdated := group.Group.UpdatedAt
	if _, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{
		WorkspaceID: ws, SCIMUserID: groupUser.User.ID, Now: oldGroupUpdated,
	}); err != nil {
		t.Fatalf("delete group user: %v", err)
	}
	if _, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: ws, SCIMGroupID: group.Group.ID, IsPatch: true,
		DisplayNameSet: enterpriseStringPtr("Renamed Group"), ExpectedUpdatedAt: &oldGroupUpdated, Now: oldGroupUpdated.Add(time.Minute),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale group CAS after SCIM user deletion err = %v, want ErrConflict", err)
	}
	updatedGroup, err := s.GetSCIMGroup(ctx, ws, group.Group.ID)
	if err != nil || !updatedGroup.UpdatedAt.After(oldGroupUpdated) {
		t.Fatalf("group updated_at after SCIM user deletion = %+v err=%v, want advanced", updatedGroup, err)
	}
}

func TestEnterpriseCustomRoleRenameSyncAndDeleteProtection(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const ws = "ws_role_scim"
	seedEnterpriseWorkspace(t, s, ws)
	now := time.Now().UTC()
	ownerActor := seedEnterpriseActor(t, s, ws, "usr_role_scim_owner", "role-scim-owner@example.test", models.SystemRoleOwner)
	if err := s.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		ID: "rol_scim_direct", WorkspaceID: ws, Name: "auditor_direct", Permissions: []string{models.PermHostsRead},
	}); err != nil {
		t.Fatalf("create direct custom role: %v", err)
	}
	directGroup, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: ws, SCIMGroupID: "scg_direct_role", DisplayName: "Direct Role Group", IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create direct role group: %v", err)
	}
	if _, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, ownerActor, store.SCIMGroupRoleParams{
		WorkspaceID: ws, SCIMGroupID: directGroup.Group.ID, MappedRole: "auditor_direct", Now: now,
	}); err != nil {
		t.Fatalf("map direct role group: %v", err)
	}
	if err := s.UpdateWorkspaceRole(ctx, models.WorkspaceRole{
		ID: "rol_scim_direct", WorkspaceID: ws, Name: "auditor_renamed", Permissions: []string{models.PermHostsRead},
	}); err != nil {
		t.Fatalf("rename direct custom role: %v", err)
	}
	directReloaded, err := s.GetSCIMGroup(ctx, ws, directGroup.Group.ID)
	if err != nil || directReloaded.MappedRole != "auditor_renamed" {
		t.Fatalf("direct group mapped role after rename = %+v err=%v, want auditor_renamed", directReloaded, err)
	}
	if err := s.DeleteWorkspaceRole(ctx, ws, "rol_scim_direct"); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("delete referenced direct role err = %v, want ErrInUse", err)
	}
	if err := s.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		ID: "rol_scim_auth", WorkspaceID: ws, Name: "auditor_auth", Permissions: []string{models.PermHostsRead},
	}); err != nil {
		t.Fatalf("create authorized custom role: %v", err)
	}
	authGroup, err := s.UpsertSCIMGroupAtomic(ctx, store.SCIMGroupUpsertParams{
		WorkspaceID: ws, SCIMGroupID: "scg_auth_role", DisplayName: "Auth Role Group", IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create authorized role group: %v", err)
	}
	if _, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, ownerActor, store.SCIMGroupRoleParams{
		WorkspaceID: ws, SCIMGroupID: authGroup.Group.ID, MappedRole: "auditor_auth", Now: now,
	}); err != nil {
		t.Fatalf("map authorized role group: %v", err)
	}
	newName := "auditor_auth_renamed"
	if _, err := s.UpdateWorkspaceRoleAuthorized(ctx, ownerActor, ws, "rol_scim_auth", store.RolePatch{Name: &newName}); err != nil {
		t.Fatalf("rename authorized custom role: %v", err)
	}
	authReloaded, err := s.GetSCIMGroup(ctx, ws, authGroup.Group.ID)
	if err != nil || authReloaded.MappedRole != newName {
		t.Fatalf("authorized group mapped role after rename = %+v err=%v, want %s", authReloaded, err, newName)
	}
	if err := s.DeleteWorkspaceRoleAuthorized(ctx, ownerActor, ws, "rol_scim_auth"); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("delete referenced authorized role err = %v, want ErrInUse", err)
	}
	if _, err := s.SetSCIMGroupMappedRoleAuthorized(ctx, ownerActor, store.SCIMGroupRoleParams{
		WorkspaceID: ws, SCIMGroupID: authGroup.Group.ID, MappedRole: "", Now: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("clear mapped role: %v", err)
	}
	if err := s.DeleteWorkspaceRoleAuthorized(ctx, ownerActor, ws, "rol_scim_auth"); err != nil {
		t.Fatalf("delete unreferenced authorized role: %v", err)
	}
}

func TestEnterpriseRiskAcceptanceZeroCoverageRejectedAndStrictIdentity(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const ws = "ws_risk_strict"
	seedEnterpriseWorkspace(t, s, ws)
	seedEnterpriseWorkspace(t, s, "ws_risk_strict_other")
	mustHost(t, s, ws, "host_strict", "strict-host")
	now := time.Now().UTC()
	evidence := map[string]any{
		"package_name": "Left-Pad", "package_version": "1.3.0", "ecosystem": "NPM",
		"product_id": "pkg:NPM/Left-Pad@1.3.0?arch=X86#Sub/Path",
	}
	makeFinding := func(fp string) models.Finding {
		return models.Finding{
			Fingerprint: fp, RuleID: "rule-" + fp, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Title: "strict identity " + fp, Evidence: evidence,
		}
	}
	fps := []string{"fp_good", "fp_pkg_case", "fp_product_case", "fp_qualifier", "fp_version"}
	findings := make([]models.Finding, 0, len(fps))
	for _, fp := range fps {
		findings = append(findings, makeFinding(fp))
	}
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_strict", findings, now); err != nil {
		t.Fatalf("seed strict findings: %v", err)
	}
	zeroAcceptance := models.RiskAcceptance{
		ID: "ra_zero_reject", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp_good", HostID: "host_strict", Owner: "owner", ApproverID: "approver",
		Justification: "zero coverage row", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: zeroAcceptance,
		Coverages:  []models.RiskAcceptanceCoverage{{WorkspaceID: ws, AcceptanceID: zeroAcceptance.ID, HostID: "host_strict"}},
		Now:        now,
	}); err == nil {
		t.Fatal("create risk acceptance with zero-valued coverage row unexpectedly succeeded")
	}
	if _, err := s.CreateRiskAcceptancesBatchAtomic(ctx, store.RiskAcceptanceBatchCreateParams{
		Items: []store.RiskAcceptanceBatchItem{{
			Acceptance: zeroAcceptance,
			Coverages:  []models.RiskAcceptanceCoverage{{WorkspaceID: ws, AcceptanceID: zeroAcceptance.ID, HostID: "host_strict"}},
		}},
		Now: now,
	}); err == nil {
		t.Fatal("batch risk acceptance with zero-valued coverage row unexpectedly succeeded")
	}
	createCoverage := func(id, fp string, cov models.RiskAcceptanceCoverage) error {
		acc := models.RiskAcceptance{
			ID: id, WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint, TargetValue: fp,
			HostID: "host_strict", Owner: "owner", ApproverID: "approver", Justification: "strict identity test",
			VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
		}
		cov.WorkspaceID = ws
		cov.AcceptanceID = id
		cov.Fingerprint = fp
		cov.HostID = "host_strict"
		_, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
			Acceptance: acc, Coverages: []models.RiskAcceptanceCoverage{cov}, Now: now,
		})
		return err
	}
	if err := createCoverage("ra_good", "fp_good", models.RiskAcceptanceCoverage{
		PackageName: "Left-Pad", PackageVersion: "1.3.0", Ecosystem: "npm",
		ProductID: "pkg:npm/Left-Pad@1.3.0?arch=X86#Sub/Path",
	}); err != nil {
		t.Fatalf("create strict matching acceptance: %v", err)
	}
	goodGot, err := s.GetFindingByFingerprint(ctx, ws, "fp_good")
	if err != nil || goodGot.Status != models.FindingStatusSuppressed {
		t.Fatalf("strict matching finding = %+v err=%v, want suppressed", goodGot, err)
	}
	if err := createCoverage("ra_pkg_case", "fp_pkg_case", models.RiskAcceptanceCoverage{
		PackageName: "left-pad", PackageVersion: "1.3.0", Ecosystem: "npm",
		ProductID: "pkg:NPM/Left-Pad@1.3.0?arch=X86#Sub/Path",
	}); err != nil {
		t.Fatalf("create package case acceptance: %v", err)
	}
	if err := createCoverage("ra_product_case", "fp_product_case", models.RiskAcceptanceCoverage{
		PackageName: "Left-Pad", PackageVersion: "1.3.0", Ecosystem: "npm",
		ProductID: "pkg:npm/left-pad@1.3.0?arch=X86#Sub/Path",
	}); err != nil {
		t.Fatalf("create product case acceptance: %v", err)
	}
	if err := createCoverage("ra_qualifier", "fp_qualifier", models.RiskAcceptanceCoverage{
		PackageName: "Left-Pad", PackageVersion: "1.3.0", Ecosystem: "npm",
		ProductID: "pkg:npm/Left-Pad@1.3.0?arch=X64#Sub/Path",
	}); err != nil {
		t.Fatalf("create qualifier acceptance: %v", err)
	}
	if err := createCoverage("ra_version", "fp_version", models.RiskAcceptanceCoverage{
		PackageName: "Left-Pad", PackageVersion: "1.3", Ecosystem: "npm",
		ProductID: "pkg:npm/Left-Pad@1.3.0?arch=X86#Sub/Path",
	}); err != nil {
		t.Fatalf("create version acceptance: %v", err)
	}
	for _, fp := range []string{"fp_pkg_case", "fp_product_case", "fp_qualifier", "fp_version"} {
		got, err := s.GetFindingByFingerprint(ctx, ws, fp)
		if err != nil || got.Status != models.FindingStatusOpen || got.Suppression != nil {
			t.Fatalf("strict mismatch finding %s = %+v err=%v, want open", fp, got, err)
		}
	}
	coverages, err := s.ListWorkspaceRiskAcceptanceCoverages(ctx, ws)
	if err != nil || len(coverages) != 5 {
		t.Fatalf("workspace coverages = %d err=%v, want 5", len(coverages), err)
	}
	otherAcc := models.RiskAcceptance{
		ID: "ra_strict_other", WorkspaceID: "ws_risk_strict_other", TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp_other", Owner: "owner", ApproverID: "approver", Justification: "other workspace",
		VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: otherAcc,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: "ws_risk_strict_other", AcceptanceID: otherAcc.ID, Fingerprint: "fp_other",
		}},
		Now: now,
	}); err != nil {
		t.Fatalf("create other workspace acceptance: %v", err)
	}
	otherCoverages, err := s.ListWorkspaceRiskAcceptanceCoverages(ctx, "ws_risk_strict_other")
	if err != nil || len(otherCoverages) != 1 || otherCoverages[0].WorkspaceID != "ws_risk_strict_other" {
		t.Fatalf("other workspace coverages = %+v err=%v, want 1 scoped row", otherCoverages, err)
	}
	wsCoverages, err := s.ListWorkspaceRiskAcceptanceCoverages(ctx, ws)
	if err != nil || len(wsCoverages) != 5 {
		t.Fatalf("workspace coverages after other insert = %d err=%v, want 5", len(wsCoverages), err)
	}
}

func TestEnterpriseRound3SCIMPutPreservesActiveAndReprovisionEmail(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const ws = "ws_r3_scim_put"
	seedEnterpriseWorkspace(t, s, ws)
	now := time.Now().UTC()
	created, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_r3_put", UserName: "r3-put@example.test", Email: "r3-put@example.test",
		Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create eligible user: %v", err)
	}
	put, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: created.User.ID, UserName: created.User.UserName, Email: created.User.Email,
		Active: false, RoleName: models.SystemRoleMember, Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("put without active set: %v", err)
	}
	if !put.User.Active {
		t.Fatal("PUT with omitted active deactivated an active user")
	}
	if _, err := s.GetWorkspaceMember(ctx, ws, created.User.UserID); err != nil {
		t.Fatalf("membership after PUT without active set: %v", err)
	}

	oldUser, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_r3_repro_old", UserName: "r3-repro@example.test", Email: "r3-repro-old@example.test",
		Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now,
	})
	if err != nil {
		t.Fatalf("create reprovision source: %v", err)
	}
	if _, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{
		WorkspaceID: ws, SCIMUserID: oldUser.User.ID, Now: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("delete reprovision source: %v", err)
	}
	reprovisioned, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_r3_repro_new", UserName: "r3-repro@example.test", Email: "r3-repro-new@example.test",
		Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("reprovision user with new email: %v", err)
	}
	if reprovisioned.User.UserID != oldUser.User.UserID {
		t.Fatalf("reprovisioned internal user id = %q, want %q", reprovisioned.User.UserID, oldUser.User.UserID)
	}
	var userEmail string
	if err := s.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ? AND workspace_id = ?`, oldUser.User.UserID, ws).Scan(&userEmail); err != nil || userEmail != "r3-repro-new@example.test" {
		t.Fatalf("users.email after reprovision = %q err=%v, want r3-repro-new@example.test", userEmail, err)
	}
	if _, err := s.DeleteSCIMUserAtomic(ctx, store.SCIMUserDeleteParams{
		WorkspaceID: ws, SCIMUserID: reprovisioned.User.ID, Now: now.Add(150 * time.Second),
	}); err != nil {
		t.Fatalf("delete reprovisioned user: %v", err)
	}
	seedEnterpriseUser(t, s, ws, "usr_r3_taken", "r3-taken@example.test", models.SystemRoleMember)
	conflict, err := s.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: ws, SCIMUserID: "scu_r3_repro_conflict", UserID: oldUser.User.UserID, UserName: "r3-conflict@example.test", Email: "r3-taken@example.test",
		Active: true, RoleName: models.SystemRoleMember, IsCreate: true, Now: now.Add(3 * time.Minute),
	})
	if err != nil {
		t.Fatalf("reprovision user with colliding email: %v", err)
	}
	if conflict.User.UserID != oldUser.User.UserID {
		t.Fatalf("colliding reprovision internal user id = %q, want %q", conflict.User.UserID, oldUser.User.UserID)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ? AND workspace_id = ?`, oldUser.User.UserID, ws).Scan(&userEmail); err != nil || userEmail != "r3-repro-new@example.test" {
		t.Fatalf("users.email after colliding reprovision = %q err=%v, want unchanged", userEmail, err)
	}
}

func TestEnterpriseRound3GovernanceAuditOutboxCanonicalDelivery(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const fromWS = "ws_r3_deliver_from"
	const toWS = "ws_r3_deliver_to"
	seedEnterpriseWorkspace(t, s, fromWS)
	seedEnterpriseWorkspace(t, s, toWS)
	mustHost(t, s, fromWS, "host_r3_deliver", "r3-deliver")
	now := time.Now().UTC()
	expiring := models.RiskAcceptance{
		ID: "ra_r3_expire_deliver", WorkspaceID: fromWS, TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp_r3_exp_deliver", HostID: "host_r3_deliver", Owner: "owner", ApproverID: "approver",
		Justification: "expires for delivery test", VEXStatus: "not_affected", ExpiresAt: now.Add(5 * time.Minute),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: expiring,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: fromWS, AcceptanceID: expiring.ID, Fingerprint: "fp_r3_exp_deliver", HostID: "host_r3_deliver",
		}},
		Now: now,
	}); err != nil {
		t.Fatalf("create expiring acceptance: %v", err)
	}
	retired := models.RiskAcceptance{
		ID: "ra_r3_retire_deliver", WorkspaceID: fromWS, TargetType: models.RiskAcceptanceTargetCVE,
		TargetValue: "CVE-2026-9191", HostID: "host_r3_deliver", Owner: "owner", ApproverID: "approver",
		Justification: "retires for delivery test", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: retired,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: fromWS, AcceptanceID: retired.ID, Fingerprint: "fp_r3_ret_deliver", HostID: "host_r3_deliver", CVEID: "CVE-2026-9191",
		}},
		Now: now,
	}); err != nil {
		t.Fatalf("create retirement acceptance: %v", err)
	}
	if count, err := s.ExpireStaleRiskAcceptances(ctx, now.Add(6*time.Minute)); err != nil || count != 1 {
		t.Fatalf("expire stale count=%d err=%v, want 1", count, err)
	}
	if err := s.MoveHost(ctx, fromWS, toWS, "host_r3_deliver"); err != nil {
		t.Fatalf("move host: %v", err)
	}
	expEventID := "aud_ra_exp_" + expiring.ID
	retEventID := "aud_ra_ret_" + retired.ID + "_host_r3_deliver"
	wanted := map[string]bool{"audit:" + expEventID: false, "audit:" + retEventID: false}
	for eventID := range map[string]bool{expEventID: true, retEventID: true} {
		if _, err := s.GetGovernanceChainEntryByEventID(ctx, fromWS, eventID); err != nil {
			t.Fatalf("governance chain entry %s missing: %v", eventID, err)
		}
	}
	items, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindAudit}, now.Add(48*time.Hour), time.Minute, 16)
	if err != nil {
		t.Fatalf("claim audit outbox items: %v", err)
	}
	matched := map[string]models.DeliveryOutboxItem{}
	for _, item := range items {
		if _, ok := wanted[item.DedupeKey]; ok {
			matched[item.DedupeKey] = item
			wanted[item.DedupeKey] = true
		}
	}
	for key, found := range wanted {
		if !found {
			t.Fatalf("audit outbox item %s was not claimed", key)
		}
	}
	ls, err := logstore.NewParquetStore(filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatalf("open parquet logstore: %v", err)
	}
	defer func() { _ = ls.Close() }()
	svc := audit.NewService(audit.ServiceOptions{Store: s, LogStore: ls})
	for key := range wanted {
		if err := svc.DeliverOutboxItem(ctx, matched[key]); err != nil {
			t.Fatalf("deliver audit outbox item %s: %v", key, err)
		}
	}
}

func TestEnterpriseRound3ListFindingsExpiresRiskAcceptanceWithAudit(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const ws = "ws_r3_auto_expire"
	seedEnterpriseWorkspace(t, s, ws)
	mustHost(t, s, ws, "host_r3_auto", "r3-auto")
	createdAt := time.Now().UTC().Add(-2 * time.Minute)
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_r3_auto", []models.Finding{{
		Fingerprint: "fp_r3_auto", RuleID: "rule-r3-auto", Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Title: "auto expire finding", CVEIDs: []string{"CVE-2026-8181"},
	}}, createdAt); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	acc := models.RiskAcceptance{
		ID: "ra_r3_auto_expire", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetFingerprint,
		TargetValue: "fp_r3_auto", HostID: "host_r3_auto", Owner: "owner", ApproverID: "approver",
		Justification: "automatic expiry test", VEXStatus: "not_affected", ExpiresAt: time.Now().UTC().Add(-time.Minute),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: acc,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: ws, AcceptanceID: acc.ID, Fingerprint: "fp_r3_auto", HostID: "host_r3_auto",
		}},
		Now: createdAt,
	}); err != nil {
		t.Fatalf("create expired acceptance: %v", err)
	}
	if _, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: "host_r3_auto"}); err != nil {
		t.Fatalf("list findings triggers expiry: %v", err)
	}
	got, err := s.GetRiskAcceptance(ctx, ws, acc.ID)
	if err != nil || got.Status != models.RiskAcceptanceStatusExpired {
		t.Fatalf("acceptance after ListFindings = %+v err=%v, want expired", got, err)
	}
	eventID := "aud_ra_exp_" + acc.ID
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, ws, eventID); err != nil {
		t.Fatalf("automatic expiry governance entry missing: %v", err)
	}
	var outboxCount int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND kind = ? AND dedupe_key = ?`,
		ws, models.DeliveryKindAudit, "audit:"+eventID).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("automatic expiry audit outbox count=%d err=%v, want 1", outboxCount, err)
	}
	finding, err := s.GetFindingByFingerprint(ctx, ws, "fp_r3_auto")
	if err != nil || finding.Status != models.FindingStatusOpen || finding.Suppression != nil {
		t.Fatalf("finding after auto expiry = %+v err=%v, want open", finding, err)
	}
}

func TestEnterpriseRound3EvidenceOnlyCVESuppression(t *testing.T) {
	t.Parallel()
	s, ctx := openEnterpriseStore(t)
	const ws = "ws_r3_evidence_cve"
	seedEnterpriseWorkspace(t, s, ws)
	mustHost(t, s, ws, "host_r3_evidence", "r3-evidence")
	now := time.Now().UTC()
	if _, err := s.ReplaceHostFindings(ctx, ws, "host_r3_evidence", []models.Finding{{
		Fingerprint: "fp_r3_evidence", RuleID: "rule-r3-evidence", Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Title: "evidence only cve",
		Evidence: map[string]any{
			"package_name": "curl", "package_version": "8.0.0", "ecosystem": "deb", "cve": "CVE-2099-1111",
		},
	}}, now); err != nil {
		t.Fatalf("seed evidence cve finding: %v", err)
	}
	acc := models.RiskAcceptance{
		ID: "ra_r3_evidence_cve", WorkspaceID: ws, TargetType: models.RiskAcceptanceTargetCVE,
		TargetValue: "CVE-2099-1111", Owner: "owner", ApproverID: "approver",
		Justification: "evidence only cve acceptance", VEXStatus: "not_affected", ExpiresAt: now.Add(time.Hour),
	}
	if _, err := s.CreateRiskAcceptanceAtomic(ctx, store.RiskAcceptanceCreateParams{
		Acceptance: acc,
		Coverages: []models.RiskAcceptanceCoverage{{
			WorkspaceID: ws, AcceptanceID: acc.ID, Fingerprint: "fp_r3_evidence", HostID: "host_r3_evidence",
			CVEID: "CVE-2099-1111", PackageName: "curl", PackageVersion: "8.0.0", Ecosystem: "deb",
		}},
		Now: now,
	}); err != nil {
		t.Fatalf("create evidence cve acceptance: %v", err)
	}
	got, err := s.GetFindingByFingerprint(ctx, ws, "fp_r3_evidence")
	if err != nil || got.Status != models.FindingStatusSuppressed || got.Suppression == nil || got.Suppression.ID != acc.ID {
		t.Fatalf("evidence-only cve finding = %+v err=%v, want suppressed by %s", got, err, acc.ID)
	}
}
