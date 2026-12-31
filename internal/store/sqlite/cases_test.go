package sqlite

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func caseTestHash(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	out := make([]byte, 32)
	copy(out, sum[:])
	return out
}

func caseTestHashArray(seed string) [32]byte {
	return sha256.Sum256([]byte(seed))
}

type caseTestSigner struct {
	priv  *ecdsa.PrivateKey
	keyID string
}

func newCaseTestSigner(t *testing.T) caseTestSigner {
	t.Helper()
	privPEM, _, keyID, err := proof.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err := proof.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	return caseTestSigner{priv: priv, keyID: keyID}
}

func taggedCaseHash(b []byte) string {
	return "sha256:" + hex.EncodeToString(b)
}

func predicateSetJSON(t *testing.T, kind models.CaseKind, preds ...models.FrozenPredicate) string {
	t.Helper()
	b, err := json.Marshal(models.FrozenPredicateSet{Version: 1, CaseKind: kind, Predicates: preds})
	if err != nil {
		t.Fatalf("marshal predicate set: %v", err)
	}
	return string(b)
}

func closureFindingsFor(ws, hostID string, findingIDs ...string) []models.CaseProofClosureFinding {
	out := make([]models.CaseProofClosureFinding, 0, len(findingIDs))
	for _, fid := range findingIDs {
		out = append(out, models.CaseProofClosureFinding{
			FindingID: fid, Fingerprint: "fp-" + fid, RuleID: "rule-" + fid,
			Category: models.CategoryCVE, Title: "title-" + fid, Severity: models.SeverityHigh,
			HostID: hostID, Hostname: hostID + "-host",
			FirstSeenAt: time.Unix(1700000000, 0).UTC(),
		})
	}
	return out
}

func seedClosureFindings(t *testing.T, s *SQLiteStore, ws, hostID string, ids ...string) []models.CaseProofClosureFinding {
	t.Helper()
	ctx := context.Background()
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatal(err)
	}
	closed := closureFindingsFor(ws, hostID, ids...)
	for i := range closed {
		cf := &closed[i]
		cf.Hostname = host.Hostname
		cf.CVEs = []string{"CVE-2025-2222", "CVE-2025-1111", "CVE-2025-3333", "CVE-2025-4444"}
		if err := insertFinding(ctx, s.db, models.Finding{
			ID: cf.FindingID, WorkspaceID: ws, HostID: hostID, Fingerprint: cf.Fingerprint, RuleID: cf.RuleID,
			Category: cf.Category, Severity: cf.Severity, Title: cf.Title, Status: models.FindingStatusResolved,
			FirstSeenAt: cf.FirstSeenAt, LastSeenAt: cf.FirstSeenAt, CVEIDs: []string{cf.CVEs[0]},
			Evidence: map[string]any{"cve": cf.CVEs[1], "cve_id": cf.CVEs[2], "cve_ids": []string{cf.CVEs[3], cf.CVEs[0]}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	return closed
}

func proofResult(id, family, findingID string) proof.PredicateResult {
	return proof.PredicateResult{
		ID: id, Family: family, Status: "passed",
		EvidenceRefs: []proof.EvidenceRef{{
			Kind: "package_inventory", Collector: "packages", ID: findingID,
			Hash: taggedCaseHash(caseTestHash("evidence-ref-" + id)),
		}},
	}
}

type signedProofParams struct {
	signer            caseTestSigner
	workspaceID       string
	caseID            string
	changeID          string
	hostID            string
	snapshotID        string
	governanceEventID string
	proofID           string
	hostRevision      int64
	memberHash        []byte
	evidenceHash      []byte
	observedMs        int64
	verifiedMs        int64
	predicates        []proof.PredicateResult
	closureFindings   []models.CaseProofClosureFinding
}

func buildSignedCaseProof(t *testing.T, p signedProofParams) models.CaseProof {
	t.Helper()
	closureFindings := p.closureFindings
	if closureFindings == nil {
		closureFindings = []models.CaseProofClosureFinding{}
	}
	payload := proof.Payload{
		Schema: proof.SchemaVersion, WorkspaceID: p.workspaceID, CaseID: p.caseID,
		ChangeID: p.changeID, HostID: p.hostID, SnapshotID: p.snapshotID,
		HostRevision: p.hostRevision, MemberHash: taggedCaseHash(p.memberHash),
		EvidenceHash: taggedCaseHash(p.evidenceHash), PredicateVersion: 1,
		VerifierVersion: "v1", ObservedAtMs: p.observedMs, VerifiedAtMs: p.verifiedMs,
		GovernanceEventID: p.governanceEventID, Result: "passed", Predicates: p.predicates,
	}
	signed, err := proof.Sign(payload, p.signer.priv)
	if err != nil {
		t.Fatalf("sign proof: %v", err)
	}
	closureJSON, err := json.Marshal(closureFindings)
	if err != nil {
		t.Fatalf("marshal closure findings: %v", err)
	}
	return models.CaseProof{
		WorkspaceID: p.workspaceID, ID: p.proofID, CaseID: p.caseID, ChangeID: p.changeID,
		SnapshotID: p.snapshotID, HostRevision: p.hostRevision, PredicateVersion: 1,
		VerifierVersion: "v1", ObservedMs: p.observedMs, VerifiedMs: p.verifiedMs,
		MemberHash: append([]byte(nil), p.memberHash...), EvidenceHash: append([]byte(nil), p.evidenceHash...),
		PayloadJSON: signed.PayloadJSON, PayloadHash: append([]byte(nil), signed.PayloadHash[:]...),
		SignatureDER: append([]byte(nil), signed.SignatureDER...), SigningKeyID: signed.SigningKeyID,
		GovernanceEventID: p.governanceEventID, ClosureFindingsJSON: string(closureJSON),
	}
}

type verifiableCaseFixture struct {
	workspaceID     string
	hostID          string
	caseID          string
	changeID        string
	snapshotID      string
	epoch           string
	now             time.Time
	nowMs           int64
	findingIDs      []string
	closureFindings []models.CaseProofClosureFinding
	predicates      []proof.PredicateResult
	deployed        *store.RecordCaseChangeResult
	hostState       *models.HostCaseState
}

func setupVerifiableCaseFixture(t *testing.T, s *SQLiteStore, ws, hostID, caseID, changeID, snapshotID, epoch string, now time.Time, frozenPredicates ...models.FrozenPredicate) *verifiableCaseFixture {
	t.Helper()
	ctx := context.Background()
	nowMs := now.UnixMilli()
	if len(frozenPredicates) == 0 {
		frozenPredicates = []models.FrozenPredicate{{
			ID: "pred-1", Family: "package", FindingID: "fnd_" + caseID,
		}}
	}
	var findingIDs []string
	seen := map[string]bool{}
	var predicates []proof.PredicateResult
	for _, pred := range frozenPredicates {
		if pred.FindingID != "" && !seen[pred.FindingID] {
			seen[pred.FindingID] = true
			findingIDs = append(findingIDs, pred.FindingID)
		}
		predicates = append(predicates, proofResult(pred.ID, pred.Family, pred.FindingID))
	}
	if len(findingIDs) == 0 {
		t.Fatalf("verifiable case fixture requires at least one predicate finding id")
	}
	baselineSnapshot := "snap_base_" + caseID
	mustHost(t, s, ws, hostID, hostID+"-host")
	if err := s.UpsertHost(ctx, models.Host{
		ID: hostID, WorkspaceID: ws, Hostname: hostID + "-host", Status: models.HostStatusOnline,
		LatestSnapshotID: baselineSnapshot, Revision: 2,
	}); err != nil {
		t.Fatalf("set host revision: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_generation = 1 WHERE workspace_id = ? AND id = ?`, ws, hostID); err != nil {
		t.Fatalf("set host case generation: %v", err)
	}
	c := makeCaseForReconcile(ws, hostID, caseID, "key-"+caseID)
	caseFindings := make([]models.CaseFinding, 0, len(findingIDs))
	for _, fid := range findingIDs {
		caseFindings = append(caseFindings, models.CaseFinding{
			WorkspaceID: ws, CaseID: caseID, FindingID: fid, Fingerprint: "fp-" + fid,
			RuleID: "rule-" + fid, Category: models.CategoryCVE, TargetHash: caseTestHash("target-" + fid),
			FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
		})
	}
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, map[string][]models.CaseFinding{caseID: caseFindings})
	deployRev := int64(2)
	predicateVersion := 1
	dep, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: 1, ExpectedCaseGeneration: 1,
		Change: models.CaseChange{
			ID: changeID, IdempotencyKey: "idem-" + changeID, RequestHash: caseTestHash("req-" + changeID),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c",
			CommitDigest: "sha1:" + strings.Repeat("c", 40), Phase: models.CaseChangePhaseDeployed,
			ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
			DeploymentRevision: &deployRev, BaselineSnapshotID: baselineSnapshot,
			BaselineMemberHash: append([]byte(nil), c.MemberHash...),
			PredicateVersion:   &predicateVersion, PredicatesJSON: predicateSetJSON(t, models.CaseKindPackage, frozenPredicates...),
		},
		NewEvidenceEpoch: epoch, NowMs: nowMs,
	})
	if err != nil {
		t.Fatalf("record deployed change: %v", err)
	}
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws,
		models.Host{ID: hostID, Hostname: hostID + "-host"},
		models.Snapshot{ID: snapshotID, CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: snapshotID, HostID: hostID, EvidenceEpoch: epoch,
			CollectorsJSON: `{"osv":"ok"}`, CreatedMs: nowMs, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot with evidence: %v", err)
	}
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, host.Revision, models.OriginSnapshot, snapshotID, false, true, nil, nil, now); err != nil {
		t.Fatalf("commit snapshot analysis with evidence: %v", err)
	}
	hstate, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host case state: %v", err)
	}
	return &verifiableCaseFixture{
		workspaceID: ws, hostID: hostID, caseID: caseID, changeID: changeID,
		snapshotID: snapshotID, epoch: epoch, now: now, nowMs: nowMs,
		findingIDs: findingIDs, closureFindings: seedClosureFindings(t, s, ws, hostID, findingIDs...),
		predicates: predicates, deployed: dep, hostState: hstate,
	}
}

func seedWakeupCaseForTest(t *testing.T, s *SQLiteStore, workspaceID, caseID string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	mustHost(t, s, workspaceID, "host_unused", "unused-host")
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash, created_ms, updated_ms, last_seen_ms, delivery_state_json)
		 VALUES(?, ?, 'host_unused', ?, 1, 'fallback', '{}', 'open', 'high', 1, ?, ?, ?, ?, '{}')`,
		workspaceID, caseID, caseTestHash("case-key-"+workspaceID+"-"+caseID), caseTestHash("member-"+caseID), nowMs, nowMs, nowMs)
	if err != nil {
		t.Fatalf("seed wakeup case: %v", err)
	}
	if err := insertFinding(ctx, s.db, models.Finding{
		ID: "fnd_mint", WorkspaceID: workspaceID, HostID: "host_unused", Fingerprint: "fp-mint",
		RuleID: "rule-mint", Category: models.CategoryCVE, Severity: models.SeverityHigh,
		Status: models.FindingStatusOpen, Title: "mint finding", FirstSeenAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatalf("seed wakeup finding: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
		 VALUES(?, ?, 'fnd_mint', 'fp-mint', 'rule-mint', 'cve', ?, ?, ?, 1)`,
		workspaceID, caseID, caseTestHash("target-mint"), nowMs, nowMs); err != nil {
		t.Fatalf("seed wakeup case finding: %v", err)
	}
}

func makeCaseForReconcile(ws, hostID, id, key string) models.Case {
	nowMs := time.Now().UTC().UnixMilli()
	return models.Case{
		WorkspaceID: ws,
		ID:          id,
		HostID:      hostID,
		CaseKey:     caseTestHash(key),
		Kind:        models.CaseKindPackage,
		Target:      models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"},
		State:       models.CaseStateOpen,
		Severity:    models.SeverityHigh,
		MemberHash:  caseTestHash("member-" + id),
		CreatedMs:   nowMs,
		UpdatedMs:   nowMs,
		LastSeenMs:  nowMs,
	}
}

func applyInitialReconcile(t *testing.T, s *SQLiteStore, ws, hostID string, cases []models.Case, findings map[string][]models.CaseFinding) {
	t.Helper()
	ctx := context.Background()
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	state, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host case state: %v", err)
	}
	if err := s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            ws,
		HostID:                 hostID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   host.Revision,
		ExpectedSnapshotID:     state.VerificationSnapshotID,
		UpsertCases:            cases,
		CaseFindings:           findings,
		ClearCasePending:       true,
	}); err != nil {
		t.Fatalf("apply reconciliation: %v", err)
	}
}

func TestMigrationV19FreshAndUpgrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 26 {
		t.Fatalf("fresh schema version = %d (err=%v), want 26", version, err)
	}
	for _, table := range []string{"cases", "case_findings", "case_changes", "case_proofs", "maintenance_windows", "snapshot_evidence_meta"} {
		var sqlText string
		if err := s.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&sqlText); err != nil {
			t.Fatalf("table %s missing: %v", table, err)
		}
		if !strings.Contains(sqlText, "STRICT") {
			t.Fatalf("table %s is not STRICT", table)
		}
	}

	path := filepath.Join(t.TempDir(), "v18.db")
	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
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
	now := time.Now().UTC()
	nowStr := formatTime(now)
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES('ws_legacy', 'Legacy', ?)`, nowStr); err != nil {
		raw.Close()
		t.Fatalf("insert workspace: %v", err)
	}
	for _, u := range []struct{ id, email string }{{"usr_owner", "owner@example.com"}, {"usr_other", "other@example.com"}} {
		if _, err := raw.Exec(`INSERT INTO users(id, workspace_id, email, password_hash, role, created_at) VALUES(?, 'ws_legacy', ?, 'h', 'owner', ?)`, u.id, u.email, nowStr); err != nil {
			raw.Close()
			t.Fatalf("insert user: %v", err)
		}
	}
	roleInserts := []struct {
		id, name, perms string
		system          int
	}{
		{"role_owner", "Owner", `["hosts:read"]`, 1},
		{"role_admin", "admin", `["hosts:read","findings:read"]`, 1},
		{"role_member", "member", `["hosts:read"]`, 1},
		{"role_viewer", "viewer", `["hosts:read"]`, 1},
		{"role_custom", "Custom", `["hosts:read"]`, 0},
	}
	for _, r := range roleInserts {
		if _, err := raw.Exec(`INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES(?, 'ws_legacy', ?, '', ?, ?, ?, ?)`,
			r.id, r.name, r.perms, r.system, nowStr, nowStr); err != nil {
			raw.Close()
			t.Fatalf("insert role: %v", err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES('ws_legacy', 'usr_owner', 'role_owner', ?)`, nowStr); err != nil {
		raw.Close()
		t.Fatalf("insert member: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO oauth_clients(client_id, client_name, redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at) VALUES('vulnfrog-wakeup', 'wakeup', '[]', '[]', 'none', ?)`, nowStr); err != nil {
		raw.Close()
		t.Fatalf("insert wakeup client: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO oauth_tokens(id, token_hash, client_id, user_id, workspace_id, expires_at, created_at) VALUES('tok_legacy', 'legacy-hash', 'vulnfrog-wakeup', NULL, 'ws_legacy', ?, ?)`,
		formatTime(now.Add(time.Hour)), nowStr); err != nil {
		raw.Close()
		t.Fatalf("insert legacy token: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	upgraded, err := Open(path)
	if err != nil {
		t.Fatalf("open upgraded: %v", err)
	}
	defer upgraded.Close()
	if err := upgraded.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 26 {
		t.Fatalf("upgraded version = %d (err=%v), want 26", version, err)
	}
	legacyTok, err := upgraded.GetOAuthTokenByAccessHash(ctx, "legacy-hash")
	if err != nil {
		t.Fatalf("get legacy token: %v", err)
	}
	if legacyTok.RevokedAt == nil {
		t.Fatal("legacy unbound wakeup token was not revoked")
	}
	ownerRole, err := upgraded.GetWorkspaceRoleByName(ctx, "ws_legacy", "owner")
	if err != nil {
		t.Fatalf("get owner role: %v", err)
	}
	adminRole, err := upgraded.GetWorkspaceRoleByName(ctx, "ws_legacy", "admin")
	if err != nil {
		t.Fatalf("get admin role: %v", err)
	}
	for _, role := range []*models.WorkspaceRole{ownerRole, adminRole} {
		hasLink, hasEval := false, false
		for _, p := range role.Permissions {
			if p == models.PermCasesLinkChange {
				hasLink = true
			}
			if p == models.PermScansEvaluate {
				hasEval = true
			}
		}
		if !hasLink || !hasEval {
			t.Fatalf("role %s perms missing backfill: %v", role.Name, role.Permissions)
		}
	}
	for _, name := range []string{"member", "viewer", "Custom"} {
		role, err := upgraded.GetWorkspaceRoleByName(ctx, "ws_legacy", name)
		if err != nil {
			t.Fatalf("get role %s: %v", name, err)
		}
		for _, p := range role.Permissions {
			if p == models.PermCasesLinkChange || p == models.PermScansEvaluate {
				t.Fatalf("role %s unexpectedly backfilled: %v", name, role.Permissions)
			}
		}
	}
}

func TestCaseReconciliationLifecycleAndVerification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "host_cases_1"
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	mustHost(t, s, ws, hostID, "cases-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "cases-host", Status: models.HostStatusOnline, LatestSnapshotID: "snap_v1", Revision: 2}); err != nil {
		t.Fatalf("set host revision: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_generation = 1 WHERE workspace_id = ? AND id = ?`, ws, hostID); err != nil {
		t.Fatalf("set host case generation: %v", err)
	}

	c1 := makeCaseForReconcile(ws, hostID, "case_1", "case-key-1")
	finding := models.CaseFinding{
		WorkspaceID: ws, CaseID: "case_1", FindingID: "fnd_1", Fingerprint: "fp-fnd_1", RuleID: "rule-fnd_1",
		Category: models.CategoryCVE, TargetHash: caseTestHash("target-1"), FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
	}
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c1}, map[string][]models.CaseFinding{"case_1": {finding}})
	state, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || state.CasePending {
		t.Fatalf("host state after reconcile = %+v, %v", state, err)
	}
	gotCase, err := s.GetCase(ctx, ws, "case_1")
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if gotCase.Episode != 1 || gotCase.Version != 1 || gotCase.State != models.CaseStateOpen || gotCase.Target.PackageName != "openssl" {
		t.Fatalf("reconciled case = %+v", gotCase)
	}
	findings, err := s.ListCaseFindings(ctx, ws, "case_1", true)
	if err != nil || len(findings) != 1 || !findings[0].Active {
		t.Fatalf("active findings = %+v, %v", findings, err)
	}
	activeCase, err := s.GetActiveCaseForFinding(ctx, ws, "fnd_1")
	if err != nil || activeCase.ID != "case_1" {
		t.Fatalf("active case for finding = %+v, %v", activeCase, err)
	}

	listed, err := s.ListCases(ctx, ws, store.CaseFilter{HostID: hostID, Limit: 10})
	if err != nil || len(listed) != 1 || listed[0].ID != "case_1" {
		t.Fatalf("list cases = %+v, %v", listed, err)
	}

	// Idempotent ack.
	acked, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: gotCase.Version, Actor: "alice", NowMs: nowMs,
	})
	if err != nil {
		t.Fatalf("ack case: %v", err)
	}
	if acked.State != models.CaseStateInvestigating || acked.AcknowledgedBy != "alice" || acked.AcknowledgedMs == nil || acked.Version != gotCase.Version+1 {
		t.Fatalf("acked case = %+v", acked)
	}
	ackedAgain, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: acked.Version, Actor: "alice", NowMs: nowMs + 1,
	})
	if err != nil || ackedAgain.Version != acked.Version || ackedAgain.AcknowledgedBy != "alice" {
		t.Fatalf("idempotent ack = %+v, %v", ackedAgain, err)
	}
	if _, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: 1, Actor: "alice", NowMs: nowMs,
	}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("stale ack err = %v, want ErrStaleCaseVersion", err)
	}

	// Proposed change and superseding.
	commitDigest := "sha1:" + strings.Repeat("a", 40)
	change1 := models.CaseChange{
		ID: "chg_1", IdempotencyKey: "idem-1", RequestHash: caseTestHash("req-1"), Kind: models.CaseChangeKindCommit,
		RepositoryRef: "github.com/acme/app", ChangeRef: "c1", CommitDigest: commitDigest, Phase: models.CaseChangePhaseProposed,
		ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
	}
	proposed1, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: acked.Version, Change: change1, NowMs: nowMs,
	})
	if err != nil {
		t.Fatalf("record change1: %v", err)
	}
	if proposed1.Case.State != models.CaseStateChangeProposed || proposed1.Case.ActiveChangeID != "chg_1" {
		t.Fatalf("case after change1 = %+v", proposed1.Case)
	}
	change2 := change1
	change2.ID = "chg_2"
	change2.IdempotencyKey = "idem-2"
	change2.RequestHash = caseTestHash("req-2")
	change2.ChangeRef = "c2"
	proposed2, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: proposed1.Case.Version, Change: change2, NowMs: nowMs + 1,
	})
	if err != nil {
		t.Fatalf("record change2: %v", err)
	}
	if proposed2.Case.ActiveChangeID != "chg_2" {
		t.Fatalf("active change after change2 = %+v", proposed2.Case)
	}
	prior, err := s.GetCaseChange(ctx, ws, "chg_1")
	if err != nil || prior.Phase != models.CaseChangePhaseSuperseded {
		t.Fatalf("prior change phase = %+v, %v", prior, err)
	}
	hit, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: acked.Version, Change: change2, NowMs: nowMs + 2,
	})
	if err != nil || !hit.IdempotentHit || hit.Change.ID != "chg_2" {
		t.Fatalf("idempotent change hit = %+v, %v", hit, err)
	}
	replaySuperseded, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: 1, Change: change1, NowMs: nowMs + 2,
	})
	if err != nil || !replaySuperseded.IdempotentHit || replaySuperseded.Change.ID != "chg_1" ||
		replaySuperseded.Change.Phase != models.CaseChangePhaseSuperseded {
		t.Fatalf("idempotent replay of superseded change = %+v, %v", replaySuperseded, err)
	}
	byIdem, err := s.GetCaseChangeByIdempotencyKey(ctx, ws, "case_1", "idem-1")
	if err != nil || byIdem.ID != "chg_1" || byIdem.Phase != models.CaseChangePhaseSuperseded {
		t.Fatalf("get change by idempotency key = %+v, %v", byIdem, err)
	}
	conflictChange := change2
	conflictChange.RequestHash = caseTestHash("req-different")
	if _, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: proposed2.Case.Version, Change: conflictChange, NowMs: nowMs + 2,
	}); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("idempotency conflict err = %v, want ErrIdempotencyConflict", err)
	}
	staleChange := change1
	staleChange.ID = "chg_stale"
	staleChange.IdempotencyKey = "idem-stale"
	staleChange.RequestHash = caseTestHash("req-stale")
	if _, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: 1, Change: staleChange, NowMs: nowMs + 2,
	}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("stale change err = %v, want ErrStaleCaseVersion", err)
	}

	// Deployed change updates host evidence epoch atomically.
	predicateVersion := 1
	deployRevision := int64(2)
	deployedChange := change1
	deployedChange.ID = "chg_deploy"
	deployedChange.IdempotencyKey = "idem-deploy"
	deployedChange.RequestHash = caseTestHash("req-deploy")
	deployedChange.ChangeRef = "c-deploy"
	deployedChange.Phase = models.CaseChangePhaseDeployed
	deployedChange.DeploymentRevision = &deployRevision
	deployedChange.BaselineSnapshotID = "snap_v1"
	deployedChange.BaselineMemberHash = proposed2.Case.MemberHash
	deployedChange.PredicateVersion = &predicateVersion
	deployedChange.PredicatesJSON = predicateSetJSON(t, models.CaseKindPackage, models.FrozenPredicate{ID: "pred-1", Family: "package", FindingID: "fnd_1"})
	depRes, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_1", ExpectedCaseVersion: proposed2.Case.Version, ExpectedCaseGeneration: 1,
		Change: deployedChange, NewEvidenceEpoch: "epoch-deploy-2", NowMs: nowMs + 3,
	})
	if err != nil {
		t.Fatalf("record deployed change: %v", err)
	}
	if depRes.Case.State != models.CaseStateDeployed || depRes.Case.ActiveChangeID != "chg_deploy" || depRes.EvidenceEpoch != "epoch-deploy-2" {
		t.Fatalf("deployed result = %+v", depRes)
	}
	hstate, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || hstate.EvidenceEpoch != "epoch-deploy-2" {
		t.Fatalf("host evidence epoch = %+v, %v", hstate, err)
	}

	// Fresh post-deployment snapshot supplies verification evidence atomically.
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "cases-host"},
		models.Snapshot{ID: "snap_v2", CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_v2", HostID: hostID, EvidenceEpoch: "epoch-deploy-2",
			CollectorsJSON: `{"osv":"ok"}`, CreatedMs: nowMs, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot with evidence: %v", err)
	}
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, host.Revision, models.OriginSnapshot, "snap_v2", false, true, nil, nil, now); err != nil {
		t.Fatalf("commit snapshot analysis: %v", err)
	}
	hstate, err = s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || hstate.VerificationSnapshotID != "snap_v2" || !hstate.CasePending || hstate.CaseGeneration == 0 ||
		hstate.VerificationCaseGen != hstate.CaseGeneration || hstate.EvidenceEpoch != "epoch-deploy-2" {
		t.Fatalf("host state after snapshot analysis = %+v, %v", hstate, err)
	}

	signer := newCaseTestSigner(t)
	closedFindings := seedClosureFindings(t, s, ws, hostID, "fnd_1")
	verifyParams := store.CommitCaseVerificationParams{
		WorkspaceID: ws, SigningPublicKey: &signer.priv.PublicKey, CaseID: "case_1",
		ExpectedCaseVersion: depRes.Case.Version, ExpectedHostRev: hstate.Revision,
		ExpectedSnapshotID: "snap_v2", ExpectedChangeID: "chg_deploy",
		ExpectedCaseGeneration: hstate.CaseGeneration, ExpectedEvidenceEpoch: "epoch-deploy-2",
		ExpectedMemberHash: depRes.Case.MemberHash, NowMs: nowMs + 10,
		Proof: buildSignedCaseProof(t, signedProofParams{
			signer: signer, workspaceID: ws, caseID: "case_1", changeID: "chg_deploy", hostID: hostID,
			snapshotID: "snap_v2", governanceEventID: "aud_verify_1", proofID: "prf_1",
			hostRevision: hstate.Revision, memberHash: depRes.Case.MemberHash,
			evidenceHash: caseTestHash("evidence-1"), observedMs: nowMs, verifiedMs: nowMs + 10,
			predicates:      []proof.PredicateResult{proofResult("pred-1", "package", "fnd_1")},
			closureFindings: closedFindings,
		}),
		GovernanceAudit: store.GovernanceAuditAppendParams{
			WorkspaceID: ws, EventID: "aud_verify_1", EventTimeMs: nowMs + 10,
			PayloadHash: caseTestHashArray("audit-verify-1"), PayloadJSON: `{"event":"case.verified"}`,
		},
		OutboxItems: []models.DeliveryOutboxItem{{
			ID: "dlv_case_verified", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert, DedupeKey: "case:verified:case_1",
			PayloadJSON: `{"case_id":"case_1","action":"resolve"}`,
		}},
	}

	// Late failure after governance append rolls back chain, proof, case, and outbox.
	failParams := verifyParams
	failParams.Proof = buildSignedCaseProof(t, signedProofParams{
		signer: signer, workspaceID: ws, caseID: "case_1", changeID: "chg_deploy", hostID: hostID,
		snapshotID: "snap_v2", governanceEventID: "aud_verify_fail", proofID: "prf_fail",
		hostRevision: hstate.Revision, memberHash: depRes.Case.MemberHash,
		evidenceHash: caseTestHash("evidence-1"), observedMs: nowMs, verifiedMs: nowMs + 10,
		predicates:      []proof.PredicateResult{proofResult("pred-1", "package", "fnd_1")},
		closureFindings: closedFindings,
	})
	failParams.GovernanceAudit = store.GovernanceAuditAppendParams{
		WorkspaceID: ws, EventID: "aud_verify_fail", EventTimeMs: nowMs + 10,
		PayloadHash: caseTestHashArray("audit-verify-fail"), PayloadJSON: `{"event":"case.verify.fail"}`,
	}
	failParams.OutboxItems = []models.DeliveryOutboxItem{{
		ID: "dlv_foreign", WorkspaceID: "ws_foreign", Kind: models.DeliveryKindCaseAlert,
		DedupeKey: "case:verified:foreign", PayloadJSON: `{"action":"resolve"}`,
	}}
	_, err = s.CommitCaseVerification(ctx, failParams)
	wantErr := `delivery outbox item workspace "ws_foreign" does not match "` + ws + `"`
	if err == nil || err.Error() != wantErr {
		t.Fatalf("late verification failure err = %v, want %q", err, wantErr)
	}
	var chainCount, rolledProofCount, outboxCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain WHERE workspace_id = ?`, ws).Scan(&chainCount); err != nil || chainCount != 0 {
		t.Fatalf("governance chain count after rollback = %d, %v", chainCount, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM case_proofs WHERE workspace_id = ?`, ws).Scan(&rolledProofCount); err != nil || rolledProofCount != 0 {
		t.Fatalf("case proof count after rollback = %d, %v", rolledProofCount, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ?`, ws).Scan(&outboxCount); err != nil || outboxCount != 0 {
		t.Fatalf("delivery outbox count after rollback = %d, %v", outboxCount, err)
	}
	afterFail, err := s.GetCase(ctx, ws, "case_1")
	if err != nil || afterFail.State != models.CaseStateDeployed || afterFail.Version != depRes.Case.Version {
		t.Fatalf("case mutated after rollback: %+v, %v", afterFail, err)
	}

	verRes, err := s.CommitCaseVerification(ctx, verifyParams)
	if err != nil {
		t.Fatalf("commit verification: %v", err)
	}
	if verRes.Case.State != models.CaseStateVerified || verRes.Case.ClosedMs != nil || verRes.Case.ResolutionKind != models.CaseResolutionVerified {
		t.Fatalf("verified case = %+v", verRes.Case)
	}
	if verRes.Proof.GovernanceSeq != verRes.GovernanceEntry.Seq || verRes.GovernanceEntry.Seq < 1 || !strings.EqualFold(verRes.Proof.GovernanceEventID, "aud_verify_1") {
		t.Fatalf("proof governance binding = %+v / %+v", verRes.Proof, verRes.GovernanceEntry)
	}
	proofs, err := s.ListCaseProofs(ctx, ws, "case_1")
	if err != nil || len(proofs) != 1 || proofs[0].ID != "prf_1" || proofs[0].GovernanceSeq != verRes.GovernanceEntry.Seq ||
		proofs[0].ClosureFindingsJSON != verifyParams.Proof.ClosureFindingsJSON {
		t.Fatalf("case proofs = %+v, %v", proofs, err)
	}
	allProofs, err := s.ListWorkspaceVerifiedProofs(ctx, ws, 10)
	if err != nil || len(allProofs) != 1 {
		t.Fatalf("workspace proofs = %+v, %v", allProofs, err)
	}
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "aud_verify_1"); err != nil {
		t.Fatalf("governance entry missing: %v", err)
	}

	// Proof immutability.
	if _, err := s.db.ExecContext(ctx, `UPDATE case_proofs SET verifier_version = 'v2' WHERE workspace_id = ? AND id = 'prf_1'`, ws); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("update proof err = %v, want immutable error", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM case_proofs WHERE workspace_id = ? AND id = 'prf_1'`, ws); err == nil || !strings.Contains(err.Error(), "cannot be deleted while workspace exists") {
		t.Fatalf("delete proof err = %v, want workspace-exists error", err)
	}
	replaceProof := func(id, changeID, snapshotID, eventID string) error {
		_, err := s.db.ExecContext(ctx,
			`INSERT OR REPLACE INTO case_proofs(workspace_id, id, case_id, change_id, snapshot_id, host_revision, predicate_version,
			 verifier_version, observed_ms, verified_ms, member_hash, evidence_hash, payload_json, payload_hash,
			 signature_der, signing_key_id, governance_event_id, governance_seq, governance_entry_hash)
			 VALUES(?, ?, 'case_1', ?, ?, 1, 1, 'v1', 1, 1, ?, ?, '{}', ?, ?, 'key-1', ?, 1, ?)`,
			ws, id, changeID, snapshotID, caseTestHash("m"), caseTestHash("e"), caseTestHash("p"), []byte("sig"), eventID, caseTestHash("g"))
		return err
	}
	replaceCases := []struct {
		name                              string
		id, changeID, snapshotID, eventID string
	}{
		{"primary key", "prf_1", "chg_other", "snap_other", "aud_other_1"},
		{"case change snapshot", "prf_other_2", "chg_deploy", "snap_v2", "aud_other_2"},
		{"governance event", "prf_other_3", "chg_other_3", "snap_other_3", "aud_verify_1"},
	}
	for _, rc := range replaceCases {
		err := replaceProof(rc.id, rc.changeID, rc.snapshotID, rc.eventID)
		if err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatalf("INSERT OR REPLACE proof on %s unique constraint err = %v, want immutable", rc.name, err)
		}
	}
	var proofCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM case_proofs WHERE workspace_id = ?`, ws).Scan(&proofCount); err != nil || proofCount != 1 {
		t.Fatalf("proof count after replace attempts = %d, %v", proofCount, err)
	}

	// Workspace deletion cascades despite proof delete trigger.
	const auditWS = "ws_audit_v19"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: auditWS, Name: "Audit"}); err != nil {
		t.Fatalf("ensure audit ws: %v", err)
	}
	if _, err := s.DeleteWorkspaceWithAudit(ctx, ws, store.GovernanceAuditAppendParams{
		WorkspaceID: auditWS, EventID: "aud_ws_delete", EventTimeMs: nowMs + 30,
		PayloadHash: caseTestHashArray("audit-ws-delete"), PayloadJSON: `{"event":"workspace.delete"}`,
	}); err != nil {
		t.Fatalf("DeleteWorkspaceWithAudit with proofs: %v", err)
	}
	var remaining int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM case_proofs WHERE workspace_id = ?`, ws).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("proofs remaining after workspace delete = %d, %v", remaining, err)
	}
}

func TestCaseEpisodeRecurrenceAndManualResolution(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "host_recur"
	mustHost(t, s, ws, hostID, "recur-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "recur-host", Revision: 1}); err != nil {
		t.Fatalf("set host revision: %v", err)
	}
	c1 := makeCaseForReconcile(ws, hostID, "case_ep1", "same-key")
	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	finding := models.CaseFinding{
		WorkspaceID: ws, CaseID: "case_ep1", FindingID: "fnd_ep1", Fingerprint: "fp", RuleID: "rule",
		Category: models.CategoryCVE, TargetHash: caseTestHash("target"), FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
	}
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c1}, map[string][]models.CaseFinding{"case_ep1": {finding}})
	got, err := s.GetCase(ctx, ws, "case_ep1")
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_ep1", ExpectedCaseVersion: got.Version, Actor: "alice",
		Reason: "fixed upstream", ResolutionKind: models.CaseResolutionFalsePositive, NowMs: nowMs + 1,
	}); err != nil {
		t.Fatalf("manual resolve: %v", err)
	}
	closed, err := s.GetCase(ctx, ws, "case_ep1")
	if err != nil || closed.State != models.CaseStateClosed || closed.ClosedMs == nil || closed.ResolutionKind != models.CaseResolutionFalsePositive {
		t.Fatalf("closed case = %+v, %v", closed, err)
	}
	if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_ep1", ExpectedCaseVersion: closed.Version, Actor: "alice",
		Reason: "again", ResolutionKind: models.CaseResolutionManual, NowMs: nowMs + 2,
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("resolve closed case err = %v, want ErrInvalidTransition", err)
	}

	// Recurrence creates episode 2.
	c2 := makeCaseForReconcile(ws, hostID, "", "same-key")
	finding2 := finding
	finding2.CaseID = ""
	c2Now := nowMs + 5
	c2.CreatedMs = c2Now
	host, _ := s.GetHost(ctx, ws, hostID)
	state, _ := s.GetHostCaseState(ctx, ws, hostID)
	if err := s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: hostID,
		ExpectedCaseGeneration: state.CaseGeneration, ExpectedHostRevision: host.Revision,
		ExpectedSnapshotID: state.VerificationSnapshotID, NowMs: c2Now,
		UpsertCases: []models.Case{c2},
	}); err != nil {
		t.Fatalf("recurrence reconcile: %v", err)
	}
	cases, err := s.ListCases(ctx, ws, store.CaseFilter{HostID: hostID, Limit: 10})
	if err != nil {
		t.Fatalf("list cases: %v", err)
	}
	var active *models.Case
	for i := range cases {
		if cases[i].ID != "case_ep1" {
			active = &cases[i]
		}
	}
	if active == nil || active.Episode != 2 || active.State != models.CaseStateOpen {
		t.Fatalf("recurring case = %+v, cases=%+v", active, cases)
	}
	old, err := s.GetCase(ctx, ws, "case_ep1")
	if err != nil || old.Episode != 1 || old.ClosedMs == nil {
		t.Fatalf("old episode changed: %+v, %v", old, err)
	}
}

func TestMoveHostDetachesCasesRetainsProofsAndRevokesTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const src = "ws_move_src"
	const dst = "ws_move_dst"
	const hostID = "host_move_1"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: src, Name: "Source"}); err != nil {
		t.Fatalf("ensure src: %v", err)
	}
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: dst, Name: "Dest"}); err != nil {
		t.Fatalf("ensure dst: %v", err)
	}
	mustHost(t, s, src, hostID, "move-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: src, Hostname: "move-host", Status: models.HostStatusOnline, LatestSnapshotID: "snap_move", Revision: 2}); err != nil {
		t.Fatalf("set host revision: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_generation = 1 WHERE workspace_id = ? AND id = ?`, src, hostID); err != nil {
		t.Fatalf("set host case generation: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{
		ID: "chan_pd", WorkspaceID: src, Name: "PD", Type: models.AlertChannelPagerDuty, Enabled: true, MinSeverity: models.SeverityHigh,
	}); err != nil {
		t.Fatalf("create pagerduty channel: %v", err)
	}
	c1 := makeCaseForReconcile(src, hostID, "case_move", "move-key")
	c1.DeliveryState = map[string]models.CaseChannelDeliveryState{
		"chan_pd": {DedupKey: "pd-dedup-1", Triggered: true, Resolved: false},
	}
	finding := models.CaseFinding{
		WorkspaceID: src, CaseID: "case_move", FindingID: "fnd_move", Fingerprint: "fp-fnd_move", RuleID: "rule-fnd_move",
		Category: models.CategoryCVE, TargetHash: caseTestHash("target-move"), FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
	}
	applyInitialReconcile(t, s, src, hostID, []models.Case{c1}, map[string][]models.CaseFinding{"case_move": {finding}})
	c, _ := s.GetCase(ctx, src, "case_move")
	commitDigest := "sha1:" + strings.Repeat("b", 40)
	deployRev := int64(2)
	predicateVersion := 1
	dep, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: src, CaseID: "case_move", ExpectedCaseVersion: c.Version, ExpectedCaseGeneration: 1,
		Change: models.CaseChange{
			ID: "chg_move", IdempotencyKey: "idem-move", RequestHash: caseTestHash("req-move"),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c", CommitDigest: commitDigest,
			Phase: models.CaseChangePhaseDeployed, ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
			DeploymentRevision: &deployRev, BaselineSnapshotID: "snap_move",
			BaselineMemberHash: c.MemberHash, PredicateVersion: &predicateVersion,
			PredicatesJSON: predicateSetJSON(t, models.CaseKindPackage, models.FrozenPredicate{ID: "pred-1", Family: "package", FindingID: "fnd_move"}),
		},
		NewEvidenceEpoch: "epoch-move", NowMs: nowMs,
	})
	if err != nil {
		t.Fatalf("record deployed change: %v", err)
	}
	const verifySnapshot = "snap_move_v2"
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, src, models.Host{ID: hostID, Hostname: "move-host"},
		models.Snapshot{ID: verifySnapshot, CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: src, SnapshotID: verifySnapshot, HostID: hostID, EvidenceEpoch: "epoch-move",
			CollectorsJSON: `{"osv":"ok"}`, CreatedMs: nowMs, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot with evidence: %v", err)
	}
	h, _ := s.GetHost(ctx, src, hostID)
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, src, hostID, h.Revision, models.OriginSnapshot, verifySnapshot, false, true, nil, nil, now); err != nil {
		t.Fatalf("snapshot analysis: %v", err)
	}
	hstate, _ := s.GetHostCaseState(ctx, src, hostID)
	signer := newCaseTestSigner(t)
	proof := buildSignedCaseProof(t, signedProofParams{
		signer: signer, workspaceID: src, caseID: "case_move", changeID: "chg_move", hostID: hostID,
		snapshotID: verifySnapshot, governanceEventID: "aud_move", proofID: "prf_move",
		hostRevision: hstate.Revision, memberHash: dep.Case.MemberHash,
		evidenceHash: caseTestHash("evidence-move"), observedMs: nowMs, verifiedMs: nowMs,
		predicates:      []proof.PredicateResult{proofResult("pred-1", "package", "fnd_move")},
		closureFindings: seedClosureFindings(t, s, src, hostID, "fnd_move"),
	})
	if _, err := s.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
		WorkspaceID: src, SigningPublicKey: &signer.priv.PublicKey, CaseID: "case_move", ExpectedCaseVersion: dep.Case.Version,
		ExpectedHostRev: hstate.Revision, ExpectedSnapshotID: verifySnapshot, ExpectedChangeID: "chg_move",
		ExpectedCaseGeneration: hstate.CaseGeneration, ExpectedEvidenceEpoch: "epoch-move",
		ExpectedMemberHash: dep.Case.MemberHash, Proof: proof, NowMs: nowMs,
		GovernanceAudit: store.GovernanceAuditAppendParams{
			WorkspaceID: src, EventID: "aud_move", EventTimeMs: nowMs,
			PayloadHash: caseTestHashArray("audit-move"), PayloadJSON: `{"event":"verified"}`,
		},
	}); err != nil {
		t.Fatalf("commit verification: %v", err)
	}
	if err := s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "tok_case_move", TokenHash: "tok-case-move-hash", ClientID: "vulnfrog-wakeup", WorkspaceID: src,
		Scope: "read", CaseID: "case_move", WakeupID: "wkp_x", WakeupUpdatedAt: "x",
		WakeupBindingHash: caseTestHash("binding"), Resource: "mcp://case/case_move",
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create bound token: %v", err)
	}
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID: "dlv_case_wakeup_move", WorkspaceID: src, Kind: models.DeliveryKindCaseWakeup, DedupeKey: "case_wakeup:case_move",
		PayloadJSON: `{"case_id":"case_move","host_id":"host_move_1"}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now,
	}); err != nil {
		t.Fatalf("enqueue case wakeup: %v", err)
	}

	if err := s.MoveHost(ctx, src, dst, hostID); err != nil {
		t.Fatalf("move host: %v", err)
	}
	moved, err := s.GetCase(ctx, src, "case_move")
	if err != nil || moved.DetachedMs == nil || moved.Version <= dep.Case.Version+1 {
		t.Fatalf("source case after move = %+v, %v", moved, err)
	}
	activeFindings, err := s.ListCaseFindings(ctx, src, "case_move", true)
	if err != nil || len(activeFindings) != 0 {
		t.Fatalf("active findings after move = %+v, %v", activeFindings, err)
	}
	allFindings, err := s.ListCaseFindings(ctx, src, "case_move", false)
	if err != nil || len(allFindings) != 1 || allFindings[0].Active {
		t.Fatalf("historical findings after move = %+v, %v", allFindings, err)
	}
	srcProofs, err := s.ListCaseProofs(ctx, src, "case_move")
	if err != nil || len(srcProofs) != 1 || srcProofs[0].ID != "prf_move" {
		t.Fatalf("source proofs after move = %+v, %v", srcProofs, err)
	}
	dstProofs, err := s.ListCaseProofs(ctx, dst, "case_move")
	if err != nil || len(dstProofs) != 0 {
		t.Fatalf("destination proofs = %+v, %v", dstProofs, err)
	}
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, src, "aud_move"); err != nil {
		t.Fatalf("source governance entry missing after move: %v", err)
	}
	tok, err := s.GetOAuthTokenByAccessHash(ctx, "tok-case-move-hash")
	if err != nil || tok.RevokedAt == nil {
		t.Fatalf("bound token after move = %+v, %v", tok, err)
	}
	var pendingWakeups int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE id = 'dlv_case_wakeup_move' AND workspace_id = ?`, src).Scan(&pendingWakeups); err != nil || pendingWakeups != 0 {
		t.Fatalf("pending case wakeup after move = %d, %v", pendingWakeups, err)
	}
	var payload string
	var kind string
	if err := s.db.QueryRowContext(ctx, `SELECT kind, payload_json FROM delivery_outbox WHERE workspace_id = ? AND kind = ? ORDER BY created_at DESC LIMIT 1`, src, models.DeliveryKindCaseAlert).Scan(&kind, &payload); err != nil {
		t.Fatalf("resolve outbox row missing: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
		t.Fatalf("decode resolve payload: %v", err)
	}
	if decoded["action"] != "resolve" || decoded["case_id"] != "case_move" || decoded["channel_id"] != "chan_pd" {
		t.Fatalf("resolve payload = %+v", decoded)
	}
	destState, err := s.GetHostCaseState(ctx, dst, hostID)
	if err != nil {
		t.Fatalf("dest host state: %v", err)
	}
	if !destState.CasePending || destState.VerificationSnapshotID != "" || destState.EvidenceEpoch != "" || destState.CaseGeneration < 1 {
		t.Fatalf("dest host state after move = %+v", destState)
	}
}

func setupWakeupCaseEnv(t *testing.T, s *SQLiteStore, ws string, delegatorType, delegatorUserID, delegatorKeyID string) (models.AgentWakeup, string, string) {
	t.Helper()
	ctx := context.Background()
	mustUser(t, s, ws, "usr_wakeup_delegator", "wakeup-delegator@example.com")
	adminRole := mustRoleID(t, s, ws, models.SystemRoleAdmin)
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_wakeup_delegator", adminRole); err != nil {
		t.Fatalf("add delegator: %v", err)
	}
	hostID := "host_wakeup_case"
	caseID := "case_wakeup_1"
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "wakeup-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	c := makeCaseForReconcile(ws, hostID, caseID, "wakeup-key")
	nowMs := time.Now().UTC().UnixMilli()
	finding := models.CaseFinding{
		WorkspaceID: ws, CaseID: caseID, FindingID: "fnd_wakeup", Fingerprint: "fp-w", RuleID: "rule-w",
		Category: models.CategoryCVE, TargetHash: caseTestHash("target-w"), FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
	}
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, map[string][]models.CaseFinding{caseID: {finding}})
	if _, err := s.UpsertFindings(ctx, ws, hostID, []models.Finding{{
		ID: "fnd_wakeup", Fingerprint: "fp-w", RuleID: "rule-w", Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "wakeup finding",
	}}, time.Now().UTC()); err != nil {
		t.Fatalf("seed wakeup finding: %v", err)
	}
	w := models.AgentWakeup{
		ID: "wkp_case", WorkspaceID: ws, Name: "Case wakeup", TargetType: models.WakeupTargetOpenClaw,
		Enabled: true, Events: []string{models.WakeupEventFindingOpened},
		IncludeMCPToken: true, Config: map[string]string{"url": "https://hooks.example.com/case"},
		DelegatedByType: delegatorType, DelegatedByUserID: delegatorUserID, DelegatedByKeyID: delegatorKeyID,
		DelegatedPerms: models.ReadOnlyPermissions(),
	}
	if err := s.UpsertAgentWakeup(ctx, w); err != nil {
		t.Fatalf("upsert wakeup: %v", err)
	}
	stored, err := s.GetAgentWakeup(ctx, ws, w.ID)
	if err != nil {
		t.Fatalf("get wakeup: %v", err)
	}
	return *stored, hostID, caseID
}

func TestMintAndRevalidateCaseWakeupToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("mint and validations", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		wakeup, _, caseID := setupWakeupCaseEnv(t, s, ws, models.WakeupDelegatorSession, "usr_wakeup_delegator", "")
		token := func(id, hash string) models.OAuthToken {
			return models.OAuthToken{ID: id, TokenHash: hash, ClientID: "vulnfrog-wakeup", WorkspaceID: ws, Scope: "read", ExpiresAt: now.Add(10 * time.Minute)}
		}
		params := store.WakeupTokenMintParams{
			WorkspaceID: ws, WakeupID: wakeup.ID, ExpectedUpdatedAt: wakeup.UpdatedAt,
			ExpectedURL: "https://hooks.example.com/case", CaseID: caseID, ExpectedCaseVersion: 1,
			TriggerFindingID: "fnd_wakeup", TriggerEvent: models.WakeupEventFindingOpened,
			Resource: "mcp://cases/" + caseID, Token: token("otok_ok", "hash-ok"), Now: now,
		}
		if err := s.MintWakeupOAuthTokenAtomic(ctx, params); err != nil {
			t.Fatalf("mint: %v", err)
		}
		minted, err := s.GetOAuthTokenByAccessHash(ctx, "hash-ok")
		if err != nil {
			t.Fatalf("get minted token: %v", err)
		}
		if minted.CaseID != caseID || minted.WakeupID != wakeup.ID || minted.Resource != "mcp://cases/"+caseID ||
			len(minted.WakeupBindingHash) != 32 || minted.WakeupUpdatedAt == "" || len(minted.Permissions) != 0 {
			t.Fatalf("minted token binding = %+v", minted)
		}
		if err := s.RevalidateCaseWakeupToken(ctx, *minted, now.Add(time.Minute)); err != nil {
			t.Fatalf("revalidate minted token: %v", err)
		}

		missingCase := params
		missingCase.Token = token("otok_nocase", "hash-nocase")
		missingCase.CaseID = ""
		if err := s.MintWakeupOAuthTokenAtomic(ctx, missingCase); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("missing case err = %v", err)
		}
		missingResource := params
		missingResource.Token = token("otok_nores", "hash-nores")
		missingResource.Resource = ""
		if err := s.MintWakeupOAuthTokenAtomic(ctx, missingResource); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("missing resource err = %v", err)
		}
		refresh := params
		refresh.Token = token("otok_refresh", "hash-refresh")
		refresh.Token.RefreshTokenHash = "refresh"
		if err := s.MintWakeupOAuthTokenAtomic(ctx, refresh); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("refresh token err = %v", err)
		}
		longTTL := params
		longTTL.Token = token("otok_long", "hash-long")
		longTTL.Token.ExpiresAt = now.Add(20 * time.Minute)
		if err := s.MintWakeupOAuthTokenAtomic(ctx, longTTL); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("long ttl err = %v", err)
		}
		staleVersion := params
		staleVersion.Token = token("otok_stalev", "hash-stalev")
		staleVersion.ExpectedCaseVersion = 99
		if err := s.MintWakeupOAuthTokenAtomic(ctx, staleVersion); !errors.Is(err, store.ErrStaleCaseVersion) {
			t.Fatalf("stale case version err = %v", err)
		}
		inactiveFinding := params
		inactiveFinding.Token = token("otok_nofind", "hash-nofind")
		inactiveFinding.TriggerFindingID = "fnd_missing"
		if err := s.MintWakeupOAuthTokenAtomic(ctx, inactiveFinding); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("missing trigger finding err = %v", err)
		}
		c, _ := s.GetCase(ctx, ws, caseID)
		if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
			WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: c.Version, Actor: "alice",
			Reason: "done", ResolutionKind: models.CaseResolutionManual, NowMs: now.Add(time.Minute).UnixMilli(),
		}); err != nil {
			t.Fatalf("resolve case: %v", err)
		}
		closed := params
		closed.Token = token("otok_closed", "hash-closed")
		if err := s.MintWakeupOAuthTokenAtomic(ctx, closed); !errors.Is(err, store.ErrCaseDetached) {
			t.Fatalf("closed case mint err = %v", err)
		}
		if err := s.RevalidateCaseWakeupToken(ctx, *minted, now.Add(time.Minute)); !errors.Is(err, store.ErrCaseDetached) {
			t.Fatalf("revalidate closed case err = %v", err)
		}
	})

	t.Run("revalidate deleted user", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		wakeup, _, caseID := setupWakeupCaseEnv(t, s, ws, models.WakeupDelegatorSession, "usr_wakeup_delegator", "")
		if err := s.MintWakeupOAuthTokenAtomic(ctx, store.WakeupTokenMintParams{
			WorkspaceID: ws, WakeupID: wakeup.ID, ExpectedUpdatedAt: wakeup.UpdatedAt, ExpectedURL: "https://hooks.example.com/case",
			CaseID: caseID, ExpectedCaseVersion: 1, TriggerFindingID: "fnd_wakeup",
			TriggerEvent: models.WakeupEventFindingOpened, Resource: "mcp://cases/" + caseID,
			Token: models.OAuthToken{ID: "otok_user", TokenHash: "hash-user", ClientID: "vulnfrog-wakeup", WorkspaceID: ws, Scope: "read", ExpiresAt: now.Add(10 * time.Minute)},
			Now:   now,
		}); err != nil {
			t.Fatalf("mint: %v", err)
		}
		tok, _ := s.GetOAuthTokenByAccessHash(ctx, "hash-user")
		if _, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = 'usr_wakeup_delegator'`); err != nil {
			t.Fatalf("delete user: %v", err)
		}
		if err := s.RevalidateCaseWakeupToken(ctx, *tok, now.Add(time.Minute)); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("deleted user revalidate err = %v", err)
		}
	})

	t.Run("revalidate api key expiry and wakeup url change", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		if err := s.CreateAPIKey(ctx, models.APIKey{ID: "key_wake", WorkspaceID: ws, Name: "Key", KeyHash: "key-wake-hash", KeyPrefix: "vf_", Scopes: []string{"read", "write"}}); err != nil {
			t.Fatalf("create api key: %v", err)
		}
		wakeup, _, caseID := setupWakeupCaseEnv(t, s, ws, models.WakeupDelegatorAPIKey, "", "key_wake")
		if err := s.MintWakeupOAuthTokenAtomic(ctx, store.WakeupTokenMintParams{
			WorkspaceID: ws, WakeupID: wakeup.ID, ExpectedUpdatedAt: wakeup.UpdatedAt, ExpectedURL: "https://hooks.example.com/case",
			CaseID: caseID, ExpectedCaseVersion: 1, TriggerFindingID: "fnd_wakeup",
			TriggerEvent: models.WakeupEventFindingOpened, Resource: "mcp://cases/" + caseID,
			Token: models.OAuthToken{ID: "otok_key", TokenHash: "hash-key", ClientID: "vulnfrog-wakeup", WorkspaceID: ws, Scope: "read", ExpiresAt: now.Add(10 * time.Minute)},
			Now:   now,
		}); err != nil {
			t.Fatalf("mint api key token: %v", err)
		}
		tok, _ := s.GetOAuthTokenByAccessHash(ctx, "hash-key")
		if err := s.RevalidateCaseWakeupToken(ctx, *tok, now.Add(time.Minute)); err != nil {
			t.Fatalf("valid api key revalidate: %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE api_keys SET expires_at = ? WHERE workspace_id = ? AND id = 'key_wake'`, formatTime(now.Add(-time.Minute)), ws); err != nil {
			t.Fatalf("expire api key: %v", err)
		}
		if err := s.RevalidateCaseWakeupToken(ctx, *tok, now.Add(time.Minute)); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("expired api key revalidate err = %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE api_keys SET expires_at = NULL WHERE workspace_id = ? AND id = 'key_wake'`, ws); err != nil {
			t.Fatalf("clear api key expiry: %v", err)
		}
		if err := s.RevalidateCaseWakeupToken(ctx, *tok, now.Add(time.Minute)); err != nil {
			t.Fatalf("restored api key revalidate: %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE agent_wakeups SET config_json = ? WHERE workspace_id = ? AND id = ?`,
			`{"url":"https://evil.example.com/case"}`, ws, wakeup.ID); err != nil {
			t.Fatalf("change wakeup url: %v", err)
		}
		if err := s.RevalidateCaseWakeupToken(ctx, *tok, now.Add(time.Minute)); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("changed url revalidate err = %v", err)
		}
	})
}

func TestMaintenanceWindowsAndStormPause(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	start := now.Add(time.Hour)
	win := models.MaintenanceWindow{
		ID: "mwin_1", WorkspaceID: ws, Scope: models.MaintenanceScopeHost, HostID: "host_mw",
		StartsMs: start.UnixMilli(), EndsMs: start.Add(time.Hour).UnixMilli(),
		Reason: "patching", CreatedBy: "alice", CreatedMs: now.UnixMilli(),
	}
	if err := s.CreateMaintenanceWindow(ctx, win); err != nil {
		t.Fatalf("create maintenance window: %v", err)
	}
	got, err := s.GetMaintenanceWindow(ctx, ws, "mwin_1")
	if err != nil || got.Scope != models.MaintenanceScopeHost || got.HostID != "host_mw" || got.Version != 1 {
		t.Fatalf("get maintenance window = %+v, %v", got, err)
	}
	active, err := s.ListActiveMaintenanceWindows(ctx, ws, start.Add(10*time.Minute))
	if err != nil || len(active) != 1 || active[0].ID != "mwin_1" {
		t.Fatalf("active windows = %+v, %v", active, err)
	}
	active, err = s.ListActiveMaintenanceWindows(ctx, ws, start.Add(2*time.Hour))
	if err != nil || len(active) != 0 {
		t.Fatalf("expired active windows = %+v, %v", active, err)
	}
	if err := s.CancelMaintenanceWindow(ctx, ws, "mwin_1", start.Add(5*time.Minute)); err != nil {
		t.Fatalf("cancel window: %v", err)
	}
	if err := s.CancelMaintenanceWindow(ctx, ws, "mwin_1", start.Add(6*time.Minute)); err != nil {
		t.Fatalf("idempotent cancel: %v", err)
	}
	all, err := s.ListMaintenanceWindows(ctx, ws, true)
	if err != nil || len(all) != 1 || all[0].CancelledMs == nil {
		t.Fatalf("all windows = %+v, %v", all, err)
	}
	active, err = s.ListActiveMaintenanceWindows(ctx, ws, start.Add(10*time.Minute))
	if err != nil || len(active) != 0 {
		t.Fatalf("active after cancel = %+v, %v", active, err)
	}
	if err := s.CreateMaintenanceWindow(ctx, models.MaintenanceWindow{
		ID: "mwin_bad", WorkspaceID: ws, Scope: models.MaintenanceScopeWorkspace,
		StartsMs: start.UnixMilli(), EndsMs: start.Add(31 * 24 * time.Hour).UnixMilli(), Reason: "too long", CreatedBy: "alice",
	}); err == nil {
		t.Fatal("expected maintenance window >30d to fail")
	}

	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{
		ID: "chan_storm", WorkspaceID: ws, Name: "Storm", Type: models.AlertChannelWebhook, Enabled: true, MinSeverity: models.SeverityHigh,
	}); err != nil {
		t.Fatalf("create channel: %v", err)
	}
	t0 := now
	paused, justPaused, state, err := s.RecordAlertChannelStorm(ctx, ws, "chan_storm", t0, time.Minute, 3, 5*time.Minute)
	if err != nil || paused || justPaused || state.StormCount != 1 {
		t.Fatalf("storm hit 1 = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
	_, _, _, err = s.RecordAlertChannelStorm(ctx, ws, "chan_storm", t0.Add(10*time.Second), time.Minute, 3, 5*time.Minute)
	if err != nil {
		t.Fatalf("storm hit 2: %v", err)
	}
	paused, justPaused, state, err = s.RecordAlertChannelStorm(ctx, ws, "chan_storm", t0.Add(20*time.Second), time.Minute, 3, 5*time.Minute)
	if err != nil || !paused || !justPaused || state.StormCount != 3 || state.StormPausedUntilMs != t0.Add(20*time.Second).Add(5*time.Minute).UnixMilli() {
		t.Fatalf("storm hit 3 = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
	paused, justPaused, state, err = s.RecordAlertChannelStorm(ctx, ws, "chan_storm", t0.Add(40*time.Second), time.Minute, 3, 5*time.Minute)
	if err != nil || !paused || justPaused || state.StormCount != 3 {
		t.Fatalf("storm while paused = %v/%v/%+v/%v", paused, justPaused, state, err)
	}

	if err := s.UpsertAgentWakeup(ctx, models.AgentWakeup{
		ID: "wkp_storm", WorkspaceID: ws, Name: "Storm", TargetType: models.WakeupTargetOpenClaw, Enabled: true,
	}); err != nil {
		t.Fatalf("create wakeup: %v", err)
	}
	paused, justPaused, state, err = s.RecordWakeupStorm(ctx, ws, "wkp_storm", t0, time.Minute, 2, time.Minute)
	if err != nil || paused || justPaused || state.StormCount != 1 {
		t.Fatalf("wakeup storm hit 1 = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
	paused, justPaused, state, err = s.RecordWakeupStorm(ctx, ws, "wkp_storm", t0.Add(time.Second), time.Minute, 2, time.Minute)
	if err != nil || !paused || !justPaused || state.StormCount != 2 {
		t.Fatalf("wakeup storm hit 2 = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
}

func TestRecordAlertChannelStormShortPauseResetsBucket(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{
		ID: "chan_short_storm", WorkspaceID: ws, Name: "Short Storm", Type: models.AlertChannelWebhook, Enabled: true, MinSeverity: models.SeverityHigh,
	}); err != nil {
		t.Fatalf("create channel: %v", err)
	}
	t0 := time.Now().UTC().Truncate(time.Millisecond)
	window, pause := 2*time.Minute, 30*time.Second
	paused, justPaused, state, err := s.RecordAlertChannelStorm(ctx, ws, "chan_short_storm", t0, window, 2, pause)
	if err != nil || paused || justPaused || state.StormCount != 1 {
		t.Fatalf("storm hit 1 = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
	paused, justPaused, state, err = s.RecordAlertChannelStorm(ctx, ws, "chan_short_storm", t0.Add(10*time.Second), window, 2, pause)
	if err != nil || !paused || !justPaused || state.StormCount != 2 {
		t.Fatalf("storm hit 2 = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
	paused, justPaused, state, err = s.RecordAlertChannelStorm(ctx, ws, "chan_short_storm", t0.Add(20*time.Second), window, 2, pause)
	if err != nil || !paused || justPaused || state.StormCount != 2 {
		t.Fatalf("storm during pause = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
	paused, justPaused, state, err = s.RecordAlertChannelStorm(ctx, ws, "chan_short_storm", t0.Add(45*time.Second), window, 2, pause)
	if err != nil || paused || justPaused || state.StormCount != 1 || state.StormBucketMs != t0.Add(45*time.Second).UnixMilli() || state.StormPausedUntilMs != 0 {
		t.Fatalf("storm after short pause = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
	paused, justPaused, state, err = s.RecordAlertChannelStorm(ctx, ws, "chan_short_storm", t0.Add(50*time.Second), window, 2, pause)
	if err != nil || !paused || !justPaused || state.StormCount != 2 {
		t.Fatalf("storm re-tripped = %v/%v/%+v/%v", paused, justPaused, state, err)
	}
}

func TestCommitCaseVerificationRollbackOnFinalOutboxFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	type outboxCase struct {
		name    string
		items   func(ws string) []models.DeliveryOutboxItem
		wantErr string
	}
	cases := []outboxCase{
		{
			name: "duplicate outbox primary key",
			items: func(ws string) []models.DeliveryOutboxItem {
				return []models.DeliveryOutboxItem{
					{ID: "dlv_dup", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert, DedupeKey: "case:verified:dup1", PayloadJSON: `{"action":"resolve"}`},
					{ID: "dlv_dup", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert, DedupeKey: "case:verified:dup2", PayloadJSON: `{"action":"resolve"}`},
				}
			},
			wantErr: "constraint failed: UNIQUE constraint failed: delivery_outbox.id (1555)",
		},
		{
			name: "foreign workspace outbox item",
			items: func(ws string) []models.DeliveryOutboxItem {
				return []models.DeliveryOutboxItem{
					{ID: "dlv_first", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert, DedupeKey: "case:verified:first", PayloadJSON: `{"action":"resolve"}`},
					{ID: "dlv_foreign", WorkspaceID: "ws_foreign", Kind: models.DeliveryKindCaseAlert, DedupeKey: "case:verified:foreign", PayloadJSON: `{"action":"resolve"}`},
				}
			},
			wantErr: `delivery outbox item workspace "ws_foreign" does not match "ws_default"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newTestStore(t)
			defer s.Close()
			ws := models.DefaultWorkspaceID
			suffix := strings.ReplaceAll(tc.name, " ", "_")
			hostID := "host_rb_" + suffix
			caseID := "case_rb_" + suffix
			changeID := "chg_rb_" + suffix
			snapshotID := "snap_rb_" + suffix
			epoch := "epoch-rb-" + suffix
			eventID := "aud_rb_" + suffix
			fixture := setupVerifiableCaseFixture(t, s, ws, hostID, caseID, changeID, snapshotID, epoch, now)
			signer := newCaseTestSigner(t)
			proof := buildSignedCaseProof(t, signedProofParams{
				signer: signer, workspaceID: ws, caseID: caseID, changeID: changeID, hostID: hostID,
				snapshotID: snapshotID, governanceEventID: eventID, proofID: "prf_" + suffix,
				hostRevision: fixture.hostState.Revision, memberHash: fixture.deployed.Case.MemberHash,
				evidenceHash: caseTestHash("evidence-" + suffix), observedMs: nowMs, verifiedMs: nowMs,
				predicates: fixture.predicates, closureFindings: fixture.closureFindings,
			})
			_, err := s.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
				WorkspaceID: ws, SigningPublicKey: &signer.priv.PublicKey, CaseID: caseID, ExpectedCaseVersion: fixture.deployed.Case.Version,
				ExpectedHostRev: fixture.hostState.Revision, ExpectedSnapshotID: snapshotID, ExpectedChangeID: changeID,
				ExpectedCaseGeneration: fixture.hostState.CaseGeneration, ExpectedEvidenceEpoch: epoch,
				ExpectedMemberHash: fixture.deployed.Case.MemberHash, Proof: proof, NowMs: nowMs,
				GovernanceAudit: store.GovernanceAuditAppendParams{
					WorkspaceID: ws, EventID: eventID, EventTimeMs: nowMs,
					PayloadHash: caseTestHashArray("audit-" + eventID), PayloadJSON: `{"event":"case.verified"}`,
				},
				OutboxItems: tc.items(ws),
			})
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("verification outbox failure err = %v, want %q", err, tc.wantErr)
			}
			c, err := s.GetCase(ctx, ws, caseID)
			if err != nil || c.State != models.CaseStateDeployed || c.Version != fixture.deployed.Case.Version || c.ResolutionKind != "" {
				t.Fatalf("case after rollback = %+v, %v", c, err)
			}
			proofs, err := s.ListCaseProofs(ctx, ws, caseID)
			if err != nil || len(proofs) != 0 {
				t.Fatalf("proofs after rollback = %+v, %v", proofs, err)
			}
			var chainCount int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain WHERE workspace_id = ?`, ws).Scan(&chainCount); err != nil || chainCount != 0 {
				t.Fatalf("governance chain count after rollback = %d, %v", chainCount, err)
			}
			var outboxCount int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ?`, ws).Scan(&outboxCount); err != nil || outboxCount != 0 {
				t.Fatalf("delivery outbox count after rollback = %d, %v", outboxCount, err)
			}
			var proofCount int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM case_proofs WHERE workspace_id = ?`, ws).Scan(&proofCount); err != nil || proofCount != 0 {
				t.Fatalf("case proof count after rollback = %d, %v", proofCount, err)
			}
		})
	}
}

func TestSnapshotVerificationGenerationEligibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_gen_1"
	now := time.Now().UTC().Truncate(time.Millisecond)
	mustHost(t, s, ws, hostID, "gen-host")
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "gen-host"},
		models.Snapshot{ID: "snap_a", CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{WorkspaceID: ws, SnapshotID: "snap_a", HostID: hostID, EvidenceEpoch: "e1", CollectorsJSON: `{}`, CollectedAtPresent: true},
		false, "", 0); err != nil {
		t.Fatalf("accept snapshot with evidence: %v", err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, 1, models.OriginSnapshot, "snap_b", false, false, nil, nil, now); !errors.Is(err, store.ErrStaleRevision) {
		t.Fatalf("snapshot mismatch err = %v, want ErrStaleRevision", err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, 1, models.OriginSnapshot, "snap_a", false, false, nil, nil, now); err != nil {
		t.Fatalf("snapshot match with unrecorded osv: %v", err)
	}
	st, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || st.VerificationSnapshotID != "snap_a" || st.VerificationCaseGen != 1 || st.CaseGeneration != 1 || !st.CasePending {
		t.Fatalf("state after unrecorded osv = %+v, %v", st, err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, 1, models.OriginSnapshot, "snap_a", false, true, nil, nil, now); err != nil {
		t.Fatalf("snapshot osv recorded: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || st.VerificationSnapshotID != "snap_a" || st.CaseGeneration != 2 || st.VerificationCaseGen != 2 || !st.CasePending {
		t.Fatalf("state after osv recorded = %+v, %v", st, err)
	}
	if _, _, err := s.CommitHostAnalysisWithOrigin(ctx, ws, hostID, 1, models.OriginAdvisory, "snap_a", nil, nil, now); err != nil {
		t.Fatalf("non-snapshot analysis: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || st.VerificationSnapshotID != "" || st.VerificationCaseGen != 0 || st.CaseGeneration != 3 {
		t.Fatalf("state after non-snapshot = %+v, %v", st, err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, 1, models.OriginSnapshot, "snap_a", false, false, nil, nil, now); err != nil {
		t.Fatalf("snapshot analysis with prior recorded osv: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || st.VerificationSnapshotID != "snap_a" || st.CaseGeneration != 4 || st.VerificationCaseGen != 4 {
		t.Fatalf("state after recorded-osv snapshot = %+v, %v", st, err)
	}

	// A snapshot with no evidence metadata must fail closed even when analysis claims OSV was recorded.
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "gen-host"},
		models.Snapshot{ID: "snap_c", CollectedAt: now, CreatedAt: now}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept snapshot without evidence: %v", err)
	}
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, host.Revision, models.OriginSnapshot, "snap_c", false, true, nil, nil, now); err != nil {
		t.Fatalf("snapshot analysis without evidence: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || st.VerificationSnapshotID != "" || st.VerificationCaseGen != 0 || st.CaseGeneration != 5 {
		t.Fatalf("state after snapshot without evidence = %+v, %v", st, err)
	}
}

func TestCaseNotificationTransactions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws, hostID, caseID = models.DefaultWorkspaceID, "host_notify", "case_notify"
	mustHost(t, s, ws, hostID, "notify-host")
	state, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil {
		t.Fatal(err)
	}
	opened := models.DeliveryOutboxItem{Kind: models.DeliveryKindCaseOpened, DedupeKey: "case_opened:" + caseID, PayloadJSON: `{}`}
	update := store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: hostID, ExpectedHostRevision: state.Revision, ExpectedCaseGeneration: state.CaseGeneration,
		UpsertCases: []models.Case{makeCaseForReconcile(ws, hostID, caseID, "notify")},
		OutboxItems: []models.DeliveryOutboxItem{opened, {WorkspaceID: "other"}},
	}
	checkKey := func(workspace, key string, want bool) {
		t.Helper()
		if got, err := s.HasDeliveryDedupeKey(ctx, workspace, key); err != nil || got != want {
			t.Fatalf("key %s: %v %v", key, got, err)
		}
	}
	if err := s.ApplyHostCaseReconciliation(ctx, update); err == nil {
		t.Fatal("accepted foreign outbox item")
	}
	checkKey(ws, opened.DedupeKey, false)
	if _, err := s.GetCase(ctx, ws, caseID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rollback: %v", err)
	}
	update.OutboxItems = update.OutboxItems[:1]
	if err := s.ApplyHostCaseReconciliation(ctx, update); err != nil {
		t.Fatal(err)
	}
	checkKey(ws, opened.DedupeKey, true)
	checkKey("other", opened.DedupeKey, false)
	if c, err := s.GetCase(ctx, ws, caseID); err != nil || !c.OpenNotified {
		t.Fatalf("opened: %+v %v", c, err)
	}
	item := models.DeliveryOutboxItem{WorkspaceID: "other", Kind: models.DeliveryKindCaseAlert, DedupeKey: "alert:notify", PayloadJSON: `{}`}
	set := func(action string) error {
		_, err := s.SetCaseChannelDesiredActionWithOutbox(ctx, ws, caseID, "chan", action, "key", 0, &item)
		return err
	}
	if err := set("resolve"); err == nil {
		t.Fatal("accepted foreign outbox item")
	}
	checkKey(ws, item.DedupeKey, false)
	if c, err := s.GetCase(ctx, ws, caseID); err != nil || len(c.DeliveryState) != 0 {
		t.Fatalf("rollback: %+v %v", c, err)
	}
	item.WorkspaceID = ws
	if err := set("acknowledge"); err != nil {
		t.Fatal(err)
	}
	checkKey(ws, item.DedupeKey, true)
	if c, err := s.GetCase(ctx, ws, caseID); err != nil || c.DeliveryState["chan"].DesiredAction != "acknowledge" {
		t.Fatalf("action: %+v %v", c, err)
	}
}

func TestCaseChannelDesiredActionAndDeliveryStateMerge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_deliv"
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	mustHost(t, s, ws, hostID, "deliv-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "deliv-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	c := makeCaseForReconcile(ws, hostID, "case_deliv", "deliv-key")
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)

	desired, err := s.SetCaseChannelDesiredAction(ctx, ws, "case_deliv", "chan_1", "acknowledge", "dedup-1", nowMs)
	if err != nil || desired.DesiredAction != "acknowledge" || desired.DedupKey != "dedup-1" {
		t.Fatalf("set desired action = %+v, %v", desired, err)
	}
	if _, err := s.SetCaseChannelDesiredAction(ctx, ws, "case_deliv", "chan_2", "trigger", "dedup-2", nowMs); err != nil {
		t.Fatalf("set second desired action: %v", err)
	}
	if err := s.UpdateCaseDeliveryState(ctx, ws, "case_deliv", "chan_1", models.CaseChannelDeliveryState{
		DedupKey: "dedup-1", Triggered: true, LastAction: "trigger",
	}); err != nil {
		t.Fatalf("update delivery state: %v", err)
	}
	got, err := s.GetCase(ctx, ws, "case_deliv")
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if st := got.DeliveryState["chan_1"]; !st.Triggered || st.DesiredAction != "acknowledge" || st.DedupKey != "dedup-1" {
		t.Fatalf("chan_1 after merge = %+v", st)
	}
	if st := got.DeliveryState["chan_2"]; st.DesiredAction != "trigger" || st.DedupKey != "dedup-2" {
		t.Fatalf("chan_2 after merge = %+v", st)
	}
	if err := s.UpdateCaseDeliveryState(ctx, ws, "case_deliv", "chan_1", models.CaseChannelDeliveryState{
		DedupKey: "dedup-1", Triggered: true, Acknowledged: true, LastAction: "acknowledge",
	}); err != nil {
		t.Fatalf("complete desired action: %v", err)
	}
	got, err = s.GetCase(ctx, ws, "case_deliv")
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if st := got.DeliveryState["chan_1"]; st.DesiredAction != "" || !st.Triggered || !st.Acknowledged {
		t.Fatalf("chan_1 after completion = %+v", st)
	}
	if st := got.DeliveryState["chan_2"]; st.DesiredAction != "trigger" {
		t.Fatalf("chan_2 clobbered = %+v", st)
	}
}

func TestCancelPendingCaseAlertTriggerFenced(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	payload := func(caseID, channelID, action, dedupKey string) string {
		b, err := json.Marshal(map[string]string{
			"action": action, "case_id": caseID, "channel_id": channelID, "dedup_key": dedupKey,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	setup := func(t *testing.T, suffix string) (*SQLiteStore, string) {
		t.Helper()
		s := newTestStore(t)
		t.Cleanup(func() { s.Close() })
		hostID, caseID := "host_"+suffix, "case_"+suffix
		mustHost(t, s, ws, hostID, hostID)
		c := makeCaseForReconcile(ws, hostID, caseID, "key_"+suffix)
		c.DeliveryState = map[string]models.CaseChannelDeliveryState{
			"chan_cancel": {DedupKey: "dedup-cancel", DesiredAction: "trigger"},
		}
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
		return s, caseID
	}
	enqueuePending := func(t *testing.T, s *SQLiteStore, item models.DeliveryOutboxItem) {
		t.Helper()
		item.WorkspaceID, item.Kind, item.NextAttemptAt = ws, models.DeliveryKindCaseAlert, now
		if ok, err := s.EnqueueDelivery(ctx, item); err != nil || !ok {
			t.Fatalf("enqueue %s: ok=%v err=%v", item.ID, ok, err)
		}
	}
	countItem := func(t *testing.T, s *SQLiteStore, itemID string) int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE id = ?`, itemID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("fencing and payload mismatch", func(t *testing.T) {
		s, caseID := setup(t, "cancel_a")
		item := models.DeliveryOutboxItem{
			ID: "dlv_cancel_a", DedupeKey: "case_alert:chan_cancel:" + caseID + ":1:trigger",
			PayloadJSON: payload(caseID, "chan_cancel", "trigger", "dedup-cancel"),
		}
		enqueuePending(t, s, item)
		claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseAlert}, now, time.Minute, 10)
		if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 {
			t.Fatalf("claim = %+v, %v", claimed, err)
		}
		reject := func(label string, targetCase, targetChannel, expectedDedup string, attempts int) {
			t.Helper()
			cleared, err := s.CancelPendingCaseAlertTriggerFenced(ctx, ws, targetCase, targetChannel, expectedDedup, item.ID, attempts, now)
			if cleared || !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("%s = %v/%v, want false/ErrNotFound", label, cleared, err)
			}
			if got := countItem(t, s, item.ID); got != 1 {
				t.Fatalf("%s deleted item, count=%d", label, got)
			}
		}
		reject("zero attempts", caseID, "chan_cancel", "dedup-cancel", 0)
		reject("stale attempts", caseID, "chan_cancel", "dedup-cancel", 2)
		reject("wrong case", "case_other", "chan_cancel", "dedup-cancel", 1)
		reject("wrong channel", caseID, "chan_other", "dedup-cancel", 1)
		reject("wrong dedup", caseID, "chan_cancel", "dedup-other", 1)
		if got, err := s.GetCase(ctx, ws, caseID); err != nil || got.DeliveryState["chan_cancel"].DesiredAction != "trigger" {
			t.Fatalf("desired action after rejects = %+v, %v", got, err)
		}
		cleared, err := s.CancelPendingCaseAlertTriggerFenced(ctx, ws, caseID, "chan_cancel", "dedup-cancel", item.ID, 1, now)
		if err != nil || !cleared {
			t.Fatalf("cancel = %v/%v, want true/nil", cleared, err)
		}
		if got := countItem(t, s, item.ID); got != 0 {
			t.Fatalf("cancelled item count = %d", got)
		}
		if got, err := s.GetCase(ctx, ws, caseID); err != nil || got.DeliveryState["chan_cancel"].DesiredAction != "" {
			t.Fatalf("desired action after cancel = %+v, %v", got, err)
		}
	})

	t.Run("preserves desired action with sibling", func(t *testing.T) {
		s, caseID := setup(t, "cancel_b")
		item := models.DeliveryOutboxItem{
			ID: "dlv_cancel_b1", DedupeKey: "case_alert:chan_cancel:" + caseID + ":1:trigger",
			PayloadJSON: payload(caseID, "chan_cancel", "trigger", "dedup-cancel"),
		}
		enqueuePending(t, s, item)
		if claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseAlert}, now, time.Minute, 10); err != nil || len(claimed) != 1 {
			t.Fatalf("claim = %+v, %v", claimed, err)
		}
		enqueuePending(t, s, models.DeliveryOutboxItem{
			ID: "dlv_cancel_b2", DedupeKey: "case_alert:chan_cancel:" + caseID + ":2:trigger",
			PayloadJSON: payload(caseID, "chan_cancel", "trigger", "dedup-cancel"),
		})
		cleared, err := s.CancelPendingCaseAlertTriggerFenced(ctx, ws, caseID, "chan_cancel", "dedup-cancel", item.ID, 1, now)
		if err != nil || cleared {
			t.Fatalf("cancel with sibling = %v/%v, want false/nil", cleared, err)
		}
		if got := countItem(t, s, item.ID); got != 0 {
			t.Fatalf("cancelled item count = %d", got)
		}
		if got := countItem(t, s, "dlv_cancel_b2"); got != 1 {
			t.Fatalf("sibling count = %d", got)
		}
		if got, err := s.GetCase(ctx, ws, caseID); err != nil || got.DeliveryState["chan_cancel"].DesiredAction != "trigger" {
			t.Fatalf("desired action with sibling = %+v, %v", got, err)
		}
	})
}

func TestSnapshotEvidenceMetaAndProofPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	mustHost(t, s, ws, "host_meta", "meta-host")
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: "host_meta", Hostname: "meta-host"},
		models.Snapshot{ID: "snap_meta", CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{WorkspaceID: ws, SnapshotID: "snap_meta", HostID: "host_meta", EvidenceEpoch: "seed", CollectorsJSON: `{}`, CollectedAtPresent: true},
		false, "", 0); err != nil {
		t.Fatalf("seed snapshot evidence: %v", err)
	}
	if err := s.SaveSnapshotEvidenceMeta(ctx, models.SnapshotEvidenceMeta{
		WorkspaceID: ws, SnapshotID: "snap_meta", HostID: "host_meta", EvidenceEpoch: "epoch-1",
		CollectorsJSON: `{"osv":"ok"}`, CollectedAtPresent: true, CreatedMs: nowMs,
	}); err != nil {
		t.Fatalf("save snapshot evidence meta: %v", err)
	}
	meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta")
	if err != nil || meta.HostID != "host_meta" || meta.EvidenceEpoch != "epoch-1" || meta.OSVFailed || meta.OSVOutcomeRecorded ||
		!meta.CollectedAtPresent || meta.CollectorsJSON != `{"osv":"ok"}` || meta.CreatedMs != nowMs {
		t.Fatalf("get snapshot evidence meta = %+v, %v", meta, err)
	}
	if err := s.UpdateSnapshotEvidenceOSVFailed(ctx, ws, "snap_meta", true); err != nil {
		t.Fatalf("update osv failed: %v", err)
	}
	meta, err = s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta")
	if err != nil || !meta.OSVFailed || !meta.OSVOutcomeRecorded {
		t.Fatalf("meta after osv failed = %+v, %v", meta, err)
	}
	if _, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing meta err = %v, want ErrNotFound", err)
	}
	if err := s.UpdateSnapshotEvidenceOSVFailed(ctx, ws, "snap_missing", true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update missing meta err = %v, want ErrNotFound", err)
	}

	const hostID = "host_proof_page"
	mustHost(t, s, ws, hostID, "proof-page-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "proof-page-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	c := makeCaseForReconcile(ws, hostID, "case_page", "page-key")
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	for i := 0; i < 5; i++ {
		id := "prf_page_" + string(rune('a'+i))
		eventID := "aud_page_" + string(rune('a'+i))
		snapshotID := "snap_page_" + string(rune('a'+i))
		verifiedMs := nowMs + int64(i/2)
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO case_proofs(workspace_id, id, case_id, change_id, snapshot_id, host_revision, predicate_version,
			 verifier_version, observed_ms, verified_ms, member_hash, evidence_hash, payload_json, payload_hash,
			 signature_der, signing_key_id, governance_event_id, governance_seq, governance_entry_hash)
			 VALUES(?, ?, 'case_page', 'chg_page', ?, 1, 1, 'v1', ?, ?, ?, ?, '{}', ?, ?, 'key-1', ?, 1, ?)`,
			ws, id, snapshotID, nowMs, verifiedMs, caseTestHash("m"), caseTestHash("e"), caseTestHash("p"), []byte("sig"), eventID, caseTestHash("g")); err != nil {
			t.Fatalf("insert proof %d: %v", i, err)
		}
	}
	var collected []models.CaseProof
	var afterMs int64
	afterID := ""
	for {
		page, err := s.ListWorkspaceVerifiedProofsPage(ctx, ws, afterMs, afterID, 2)
		if err != nil {
			t.Fatalf("list proof page: %v", err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 2 {
			t.Fatalf("page size = %d, want <= 2", len(page))
		}
		collected = append(collected, page...)
		last := page[len(page)-1]
		afterMs = last.VerifiedMs
		afterID = last.ID
		if len(page) < 2 {
			break
		}
	}
	if len(collected) != 5 {
		t.Fatalf("collected proofs = %d, want 5", len(collected))
	}
	for i := 1; i < len(collected); i++ {
		prev, cur := collected[i-1], collected[i]
		if cur.VerifiedMs > prev.VerifiedMs || (cur.VerifiedMs == prev.VerifiedMs && cur.ID >= prev.ID) {
			t.Fatalf("proof page order violated at %d: prev=%+v cur=%+v", i, prev, cur)
		}
	}
	legacy, err := s.ListWorkspaceVerifiedProofs(ctx, ws, 10)
	if err != nil || len(legacy) != 5 {
		t.Fatalf("legacy list proofs = %d, %v", len(legacy), err)
	}
}

func TestCommitCaseVerificationRejectsInvalidProof(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	frozen := []models.FrozenPredicate{
		{ID: "pred-1", Family: "package", FindingID: "fnd_a"},
		{ID: "pred-2", Family: "package", FindingID: "fnd_b"},
	}
	fx := setupVerifiableCaseFixture(t, s, ws, "host_rej", "case_rej", "chg_rej", "snap_rej", "epoch-rej", now, frozen...)
	signer := newCaseTestSigner(t)
	buildProof := func(predicates []proof.PredicateResult, closed []models.CaseProofClosureFinding, evidenceHash []byte) models.CaseProof {
		if evidenceHash == nil {
			evidenceHash = caseTestHash("evidence-rej")
		}
		return buildSignedCaseProof(t, signedProofParams{
			signer: signer, workspaceID: ws, caseID: "case_rej", changeID: "chg_rej", hostID: "host_rej",
			snapshotID: "snap_rej", governanceEventID: "aud_rej", proofID: "prf_rej",
			hostRevision: fx.hostState.Revision, memberHash: fx.deployed.Case.MemberHash,
			evidenceHash: evidenceHash, observedMs: nowMs, verifiedMs: nowMs,
			predicates: predicates, closureFindings: closed,
		})
	}
	baseParams := func() store.CommitCaseVerificationParams {
		return store.CommitCaseVerificationParams{
			WorkspaceID: ws, SigningPublicKey: &signer.priv.PublicKey, CaseID: "case_rej",
			ExpectedCaseVersion: fx.deployed.Case.Version, ExpectedHostRev: fx.hostState.Revision,
			ExpectedSnapshotID: "snap_rej", ExpectedChangeID: "chg_rej",
			ExpectedCaseGeneration: fx.hostState.CaseGeneration, ExpectedEvidenceEpoch: "epoch-rej",
			ExpectedMemberHash: fx.deployed.Case.MemberHash,
			Proof:              buildProof(fx.predicates, fx.closureFindings, nil),
			NowMs:              nowMs,
			GovernanceAudit: store.GovernanceAuditAppendParams{
				WorkspaceID: ws, EventID: "aud_rej", EventTimeMs: nowMs,
				PayloadHash: caseTestHashArray("audit-rej"), PayloadJSON: `{"event":"case.verified"}`,
			},
		}
	}
	otherSigner := newCaseTestSigner(t)

	t.Run("invalid json", func(t *testing.T) {
		params := baseParams()
		params.Proof.PayloadJSON = `{"broken":`
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "not valid json") {
			t.Fatalf("invalid json err = %v", err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		params := baseParams()
		sig := append([]byte(nil), params.Proof.SignatureDER...)
		sig[len(sig)-1] ^= 0x01
		params.Proof.SignatureDER = sig
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
			t.Fatalf("bad signature err = %v", err)
		}
	})
	t.Run("wrong public key", func(t *testing.T) {
		params := baseParams()
		params.SigningPublicKey = &otherSigner.priv.PublicKey
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
			t.Fatalf("wrong public key err = %v", err)
		}
	})
	t.Run("missing public key", func(t *testing.T) {
		params := baseParams()
		params.SigningPublicKey = nil
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "signing public key is required") {
			t.Fatalf("missing public key err = %v", err)
		}
	})
	t.Run("payload hash mismatch", func(t *testing.T) {
		params := baseParams()
		params.Proof.PayloadHash = caseTestHash("wrong-payload-hash")
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "payload_hash does not match payload") {
			t.Fatalf("payload hash err = %v", err)
		}
	})
	t.Run("signed field mismatch", func(t *testing.T) {
		params := baseParams()
		pf := buildProof(fx.predicates, fx.closureFindings, caseTestHash("other-evidence"))
		pf.EvidenceHash = append([]byte(nil), params.Proof.EvidenceHash...)
		params.Proof = pf
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "signed payload evidence_hash mismatch") {
			t.Fatalf("signed field mismatch err = %v", err)
		}
	})
	t.Run("missing predicate", func(t *testing.T) {
		params := baseParams()
		params.Proof = buildProof(fx.predicates[:1], fx.closureFindings, nil)
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "do not match frozen predicate set") {
			t.Fatalf("missing predicate err = %v", err)
		}
	})
	t.Run("extra predicate", func(t *testing.T) {
		params := baseParams()
		extra := append(append([]proof.PredicateResult{}, fx.predicates...), proofResult("pred-extra", "package", "fnd_a"))
		params.Proof = buildProof(extra, fx.closureFindings, nil)
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "do not match frozen predicate set") {
			t.Fatalf("extra predicate err = %v", err)
		}
	})
	t.Run("missing closure findings", func(t *testing.T) {
		params := baseParams()
		params.Proof = buildProof(fx.predicates, []models.CaseProofClosureFinding{}, nil)
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "closure findings are required") {
			t.Fatalf("missing closure findings err = %v", err)
		}
	})
	t.Run("closure finding not owned by case", func(t *testing.T) {
		params := baseParams()
		closed := append(append([]models.CaseProofClosureFinding{}, fx.closureFindings...), closureFindingsFor(ws, "host_rej", "fnd_unknown")[0])
		params.Proof = buildProof(fx.predicates, closed, nil)
		if _, err := s.CommitCaseVerification(ctx, params); err == nil || !strings.Contains(err.Error(), "does not belong to case") {
			t.Fatalf("foreign closure finding err = %v", err)
		}
	})
}

func TestRecordCaseChangeDeployedValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	run := func(t *testing.T, mutate func(params *store.RecordCaseChangeParams, memberHash []byte)) error {
		t.Helper()
		s := newTestStore(t)
		defer s.Close()
		ws := models.DefaultWorkspaceID
		const hostID = "host_dep_val"
		const caseID = "case_dep_val"
		mustHost(t, s, ws, hostID, "dep-val-host")
		if err := s.UpsertHost(ctx, models.Host{
			ID: hostID, WorkspaceID: ws, Hostname: "dep-val-host", Status: models.HostStatusOnline,
			LatestSnapshotID: "snap_base", Revision: 2,
		}); err != nil {
			t.Fatalf("set host: %v", err)
		}
		c := makeCaseForReconcile(ws, hostID, caseID, "dep-val-key")
		finding := models.CaseFinding{
			WorkspaceID: ws, CaseID: caseID, FindingID: "fnd_active", Fingerprint: "fp-active", RuleID: "rule",
			Category: models.CategoryCVE, TargetHash: caseTestHash("target-active"), FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
		}
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, map[string][]models.CaseFinding{caseID: {finding}})
		if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_generation = 1, evidence_epoch = 'epoch-prev' WHERE workspace_id = ? AND id = ?`, ws, hostID); err != nil {
			t.Fatalf("set host generation/epoch: %v", err)
		}
		deployRev := int64(2)
		predVersion := 1
		params := store.RecordCaseChangeParams{
			WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: 1, ExpectedCaseGeneration: 1,
			Change: models.CaseChange{
				ID: "chg_dep_val", IdempotencyKey: "idem-dep-val", RequestHash: caseTestHash("req-dep-val"),
				Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c",
				CommitDigest: "sha1:" + strings.Repeat("d", 40), Phase: models.CaseChangePhaseDeployed,
				ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
				DeploymentRevision: &deployRev, BaselineSnapshotID: "snap_base",
				BaselineMemberHash: append([]byte(nil), c.MemberHash...), PredicateVersion: &predVersion,
				PredicatesJSON: predicateSetJSON(t, models.CaseKindPackage,
					models.FrozenPredicate{ID: "pred-1", Family: "package", FindingID: "fnd_active"}),
			},
			NewEvidenceEpoch: "epoch-dep-val", NowMs: nowMs,
		}
		if mutate != nil {
			mutate(&params, c.MemberHash)
		} else {
			for _, epoch := range []string{"A", "B"} {
				params.NewEvidenceEpoch = epoch
				params.Change.ID, params.Change.IdempotencyKey = "change-"+epoch, "key-"+epoch
				res, err := s.RecordCaseChange(ctx, params)
				if err != nil {
					t.Fatal(err)
				}
				params.ExpectedCaseVersion = res.Case.Version
			}
			params.Change.ID, params.Change.IdempotencyKey = "change-reuse", "key-reuse"
			params.NewEvidenceEpoch = "A"
		}
		_, err := s.RecordCaseChange(ctx, params)
		return err
	}

	t.Run("historical epoch A B A", func(t *testing.T) {
		if err := run(t, nil); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("reuse: %v", err)
		}
	})
	t.Run("missing predicates", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) { p.Change.PredicatesJSON = "" })
		if !errors.Is(err, store.ErrInvalidTransition) {
			t.Fatalf("missing predicates err = %v, want ErrInvalidTransition", err)
		}
	})
	t.Run("stale host revision", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) {
			v := int64(1)
			p.Change.DeploymentRevision = &v
		})
		if !errors.Is(err, store.ErrStaleRevision) {
			t.Fatalf("stale host revision err = %v, want ErrStaleRevision", err)
		}
	})
	t.Run("stale snapshot", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) { p.Change.BaselineSnapshotID = "snap_other" })
		if !errors.Is(err, store.ErrStaleRevision) {
			t.Fatalf("stale snapshot err = %v, want ErrStaleRevision", err)
		}
	})
	t.Run("stale case generation", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) { p.ExpectedCaseGeneration = 99 })
		if !errors.Is(err, store.ErrStaleRevision) {
			t.Fatalf("stale generation err = %v, want ErrStaleRevision", err)
		}
	})
	t.Run("zero case generation", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) { p.ExpectedCaseGeneration = 0 })
		if !errors.Is(err, store.ErrInvalidTransition) {
			t.Fatalf("zero generation err = %v, want ErrInvalidTransition", err)
		}
	})
	t.Run("empty evidence epoch", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) { p.NewEvidenceEpoch = "  " })
		if !errors.Is(err, store.ErrInvalidTransition) {
			t.Fatalf("empty epoch err = %v, want ErrInvalidTransition", err)
		}
	})
	t.Run("reused evidence epoch", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) { p.NewEvidenceEpoch = "epoch-prev" })
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("reused epoch err = %v, want ErrConflict", err)
		}
	})
	t.Run("incomplete active membership", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) {
			p.Change.PredicatesJSON = predicateSetJSON(t, models.CaseKindPackage,
				models.FrozenPredicate{ID: "pred-1", Family: "package", FindingID: "fnd_other"})
		})
		if !errors.Is(err, store.ErrStaleCaseVersion) {
			t.Fatalf("incomplete membership err = %v, want ErrStaleCaseVersion", err)
		}
	})
	t.Run("active finding not covered", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) {
			p.Change.PredicatesJSON = predicateSetJSON(t, models.CaseKindPackage,
				models.FrozenPredicate{ID: "pred-1", Family: "package"})
		})
		if !errors.Is(err, store.ErrStaleCaseVersion) {
			t.Fatalf("uncovered finding err = %v, want ErrStaleCaseVersion", err)
		}
	})
	t.Run("predicate family mismatch", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) {
			p.Change.PredicatesJSON = predicateSetJSON(t, models.CaseKindPackage,
				models.FrozenPredicate{ID: "pred-1", Family: "port", FindingID: "fnd_active"})
		})
		if !errors.Is(err, store.ErrInvalidTransition) {
			t.Fatalf("family mismatch err = %v, want ErrInvalidTransition", err)
		}
	})
	t.Run("predicate version mismatch", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) {
			v := 2
			p.Change.PredicateVersion = &v
		})
		if !errors.Is(err, store.ErrInvalidTransition) {
			t.Fatalf("version mismatch err = %v, want ErrInvalidTransition", err)
		}
	})
	t.Run("frozen set version mismatch", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) {
			p.Change.PredicatesJSON = `{"version":2,"case_kind":"package","predicates":[{"id":"pred-1","family":"package","finding_id":"fnd_active"}]}`
		})
		if !errors.Is(err, store.ErrInvalidTransition) {
			t.Fatalf("frozen version mismatch err = %v, want ErrInvalidTransition", err)
		}
	})
	t.Run("baseline member hash mismatch", func(t *testing.T) {
		err := run(t, func(p *store.RecordCaseChangeParams, _ []byte) {
			p.Change.BaselineMemberHash = caseTestHash("other-member")
		})
		if !errors.Is(err, store.ErrStaleCaseVersion) {
			t.Fatalf("member hash mismatch err = %v, want ErrStaleCaseVersion", err)
		}
	})
}

func TestApplyHostCaseReconciliationActiveVersionsAndStaleCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_reconcile_guard"
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	mustHost(t, s, ws, hostID, "guard-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "guard-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
		t.Fatalf("set host: %v", err)
	}
	c := makeCaseForReconcile(ws, hostID, "case_plan", "plan-key")
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	st, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get state: %v", err)
	}
	call := func(update store.CaseReconcileHostUpdate) error {
		update.WorkspaceID = ws
		update.HostID = hostID
		update.ExpectedCaseGeneration = st.CaseGeneration
		update.ExpectedHostRevision = host.Revision
		update.ExpectedSnapshotID = st.VerificationSnapshotID
		return s.ApplyHostCaseReconciliation(ctx, update)
	}

	createExisting := makeCaseForReconcile(ws, hostID, "case_plan", "plan-key")
	createExisting.Version = 0
	if err := call(store.CaseReconcileHostUpdate{UpsertCases: []models.Case{createExisting}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("create with existing id err = %v, want ErrStaleCaseVersion", err)
	}
	dupKey := makeCaseForReconcile(ws, hostID, "case_plan_dup", "plan-key")
	if err := call(store.CaseReconcileHostUpdate{UpsertCases: []models.Case{dupKey}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("create with duplicate case key err = %v, want ErrStaleCaseVersion", err)
	}
	staleUpdate := makeCaseForReconcile(ws, hostID, "case_plan", "plan-key")
	staleUpdate.Version = 2
	if err := call(store.CaseReconcileHostUpdate{UpsertCases: []models.Case{staleUpdate}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("stale planned version err = %v, want ErrStaleCaseVersion", err)
	}
	goodUpdate := makeCaseForReconcile(ws, hostID, "case_plan", "plan-key")
	goodUpdate.Version = 1
	goodUpdate.Severity = models.SeverityMedium
	if err := call(store.CaseReconcileHostUpdate{UpsertCases: []models.Case{goodUpdate}}); err != nil {
		t.Fatalf("valid planned update: %v", err)
	}
	got, _ := s.GetCase(ctx, ws, "case_plan")
	if got.Version != 2 || got.Severity != models.SeverityMedium {
		t.Fatalf("case after planned update = %+v", got)
	}
	staleAgain := goodUpdate
	staleAgain.Version = 1
	if err := call(store.CaseReconcileHostUpdate{UpsertCases: []models.Case{staleAgain}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("stale planned update after bump err = %v, want ErrStaleCaseVersion", err)
	}
	if err := call(store.CaseReconcileHostUpdate{ExpectedActiveCaseVersions: map[string]int64{"case_plan": 2}}); err != nil {
		t.Fatalf("matching active versions: %v", err)
	}
	if _, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_plan", ExpectedCaseVersion: 2,
		Change: models.CaseChange{
			ID: "chg_concurrent", IdempotencyKey: "idem-concurrent", RequestHash: caseTestHash("req-concurrent"),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c",
			CommitDigest: "sha1:" + strings.Repeat("e", 40), Phase: models.CaseChangePhaseProposed,
			ActorKind: "user", ActorID: "alice", CreatedMs: nowMs + 1,
		},
		NowMs: nowMs + 1,
	}); err != nil {
		t.Fatalf("concurrent proposed change: %v", err)
	}
	if err := call(store.CaseReconcileHostUpdate{ExpectedActiveCaseVersions: map[string]int64{"case_plan": 2}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("stale active versions after deployment err = %v, want ErrStaleCaseVersion", err)
	}
	if err := call(store.CaseReconcileHostUpdate{ExpectedActiveCaseVersions: map[string]int64{}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("missing active version entry err = %v, want ErrStaleCaseVersion", err)
	}
	if err := call(store.CaseReconcileHostUpdate{ExpectedActiveCaseVersions: map[string]int64{"case_plan": 3}}); err != nil {
		t.Fatalf("current active versions: %v", err)
	}
	if err := call(store.CaseReconcileHostUpdate{BlockedUpdates: []store.CaseBlockedUpdate{
		{CaseID: "case_plan", ExpectedVersion: 3, ActiveChangeID: "chg_concurrent", Reason: "wrong state"},
	}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("blocked update on non-deployed case err = %v, want ErrStaleCaseVersion", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE cases SET state = 'deployed', active_change_id = 'chg_concurrent' WHERE workspace_id = ? AND id = 'case_plan'`, ws); err != nil {
		t.Fatalf("mark deployed: %v", err)
	}
	if err := call(store.CaseReconcileHostUpdate{BlockedUpdates: []store.CaseBlockedUpdate{
		{CaseID: "case_plan", ExpectedVersion: 0, ActiveChangeID: "chg_concurrent", Reason: "missing version"},
	}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("blocked update zero version err = %v, want ErrStaleCaseVersion", err)
	}
	if err := call(store.CaseReconcileHostUpdate{BlockedUpdates: []store.CaseBlockedUpdate{
		{CaseID: "case_plan", ExpectedVersion: 3, Reason: "missing active change"},
	}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("blocked update missing active change err = %v, want ErrStaleCaseVersion", err)
	}
	if err := call(store.CaseReconcileHostUpdate{BlockedUpdates: []store.CaseBlockedUpdate{
		{CaseID: "case_plan", ExpectedVersion: 3, ActiveChangeID: "chg_wrong", Reason: "wrong active change"},
	}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("blocked update wrong active change err = %v, want ErrStaleCaseVersion", err)
	}
	if err := call(store.CaseReconcileHostUpdate{BlockedUpdates: []store.CaseBlockedUpdate{
		{CaseID: "case_plan", ExpectedVersion: 2, ActiveChangeID: "chg_concurrent", Reason: "stale version"},
	}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("blocked update stale version err = %v, want ErrStaleCaseVersion", err)
	}
	if err := call(store.CaseReconcileHostUpdate{BlockedUpdates: []store.CaseBlockedUpdate{
		{CaseID: "case_plan", ExpectedVersion: 3, ActiveChangeID: "chg_concurrent", Reason: "verification failed"},
	}}); err != nil {
		t.Fatalf("valid blocked update: %v", err)
	}
	got, _ = s.GetCase(ctx, ws, "case_plan")
	if got.State != models.CaseStateVerificationBlocked || got.Version != 4 || got.BlockedReason != "verification failed" || got.ActiveChangeID != "chg_concurrent" {
		t.Fatalf("blocked case = %+v", got)
	}
	if err := s.UpsertHost(ctx, models.Host{
		ID: "host_reconcile_other", WorkspaceID: ws, Hostname: "reconcile-other",
		Status: models.HostStatusOnline, Revision: 1,
	}); err != nil {
		t.Fatalf("upsert other host: %v", err)
	}
	if err := s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: "host_reconcile_other",
		ExpectedCaseGeneration: 0, ExpectedHostRevision: 1, ExpectedSnapshotID: "",
		BlockedUpdates: []store.CaseBlockedUpdate{{
			CaseID: "case_plan", ExpectedVersion: 4, ActiveChangeID: "chg_concurrent", Reason: "wrong host",
		}},
	}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("blocked update wrong host err = %v, want ErrStaleCaseVersion", err)
	}
}

func TestSuppressionChangesInvalidateVerificationEligibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	const hostA = "host_sup_a"
	const hostB = "host_sup_b"
	mustHost(t, s, ws, hostA, "sup-a")
	mustHost(t, s, ws, hostB, "sup-b")
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, hostID := range []string{hostA, hostB} {
		if _, err := s.UpsertFindings(ctx, ws, hostID, []models.Finding{{
			ID: "fnd_" + hostID, WorkspaceID: ws, HostID: hostID, Fingerprint: "fp-sup",
			RuleID: "rule-sup", Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "suppressed finding", Description: "d",
		}}, now); err != nil {
			t.Fatalf("seed finding %s: %v", hostID, err)
		}
	}
	setHost := func(hostID string, gen int64) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx,
			`UPDATE hosts SET case_generation = ?, case_pending = 0, verification_snapshot_id = 'snap_ver', verification_case_gen = ? WHERE workspace_id = ? AND id = ?`,
			gen, gen, ws, hostID); err != nil {
			t.Fatalf("reset host %s: %v", hostID, err)
		}
	}
	assertInvalidated := func(hostID string, before int64) {
		t.Helper()
		var gen, pending, verGen int64
		var verSnap string
		if err := s.db.QueryRowContext(ctx,
			`SELECT case_generation, case_pending, verification_snapshot_id, verification_case_gen FROM hosts WHERE workspace_id = ? AND id = ?`,
			ws, hostID).Scan(&gen, &pending, &verSnap, &verGen); err != nil {
			t.Fatalf("read host %s: %v", hostID, err)
		}
		if gen != before+1 || pending != 1 || verSnap != "" || verGen != 0 {
			t.Fatalf("host %s after invalidation = gen=%d pending=%d verSnap=%q verGen=%d", hostID, gen, pending, verSnap, verGen)
		}
	}

	setHost(hostA, 5)
	setHost(hostB, 5)
	if err := s.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_1", WorkspaceID: ws, HostID: hostA, Fingerprint: "fp-sup", Reason: "accepted", CreatedBy: "alice",
	}); err != nil {
		t.Fatalf("upsert host suppression: %v", err)
	}
	assertInvalidated(hostA, 5)
	var gen, pending, verGen int64
	var verSnap string
	if err := s.db.QueryRowContext(ctx,
		`SELECT case_generation, case_pending, verification_snapshot_id, verification_case_gen FROM hosts WHERE workspace_id = ? AND id = ?`,
		ws, hostB).Scan(&gen, &pending, &verSnap, &verGen); err != nil || gen != 5 || pending != 0 || verSnap != "snap_ver" || verGen != 5 {
		t.Fatalf("hostB unexpectedly invalidated: gen=%d pending=%d verSnap=%q verGen=%d err=%v", gen, pending, verSnap, verGen, err)
	}

	// Replacing the suppression host invalidates both the old and new target hosts.
	setHost(hostA, 10)
	setHost(hostB, 10)
	if err := s.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_1", WorkspaceID: ws, HostID: hostB, Fingerprint: "fp-sup", Reason: "moved", CreatedBy: "alice",
	}); err != nil {
		t.Fatalf("replace suppression host: %v", err)
	}
	assertInvalidated(hostA, 10)
	assertInvalidated(hostB, 10)

	// Deleting the suppression reopens suppressed findings and invalidates their host.
	setHost(hostB, 20)
	if err := s.DeleteSuppressionByFingerprint(ctx, ws, "fp-sup"); err != nil {
		t.Fatalf("delete suppression: %v", err)
	}
	assertInvalidated(hostB, 20)

	// Expiry invalidates affected hosts when stale suppressions reopen findings.
	if err := s.UpsertSuppression(ctx, models.Suppression{
		ID: "sup_exp", WorkspaceID: ws, Fingerprint: "fp-sup", Reason: "temporary", CreatedBy: "alice",
		ExpiresAt: func() *time.Time { t := now.Add(time.Hour); return &t }(),
	}); err != nil {
		t.Fatalf("upsert expiring suppression: %v", err)
	}
	setHost(hostA, 30)
	if _, err := s.db.ExecContext(ctx, `UPDATE suppressions SET expires_at = ? WHERE workspace_id = ? AND fingerprint = ?`,
		formatTime(now.Add(-time.Hour)), ws, "fp-sup"); err != nil {
		t.Fatalf("expire suppression row: %v", err)
	}
	s.invalidateSuppressionExpiry(ws)
	if _, err := s.ListFindings(ctx, ws, store.FindingFilter{HostID: hostA}); err != nil {
		t.Fatalf("list findings after expiry: %v", err)
	}
	assertInvalidated(hostA, 30)
	f, err := s.GetFinding(ctx, ws, "fnd_"+hostA)
	if err != nil || f.Status != models.FindingStatusOpen {
		t.Fatalf("finding after suppression expiry = %+v, %v", f, err)
	}
}

func TestAcceptSnapshotWithEvidenceAtomicAndOSVOutcome(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	const hostID = "host_evidence_1"
	mustHost(t, s, ws, hostID, "evidence-host")

	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "evidence-host"},
		models.Snapshot{ID: "snap_bad", CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{WorkspaceID: ws, SnapshotID: "snap_bad", HostID: hostID, CollectorsJSON: `{bad`},
		false, "", 0); err == nil || !strings.Contains(err.Error(), "collectors_json is not valid json") {
		t.Fatalf("invalid collectors err = %v", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshots WHERE workspace_id = ? AND id = 'snap_bad'`, ws).Scan(&count); err != nil || count != 0 {
		t.Fatalf("snapshot inserted after invalid evidence meta: %d, %v", count, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_evidence_meta WHERE workspace_id = ? AND snapshot_id = 'snap_bad'`, ws).Scan(&count); err != nil || count != 0 {
		t.Fatalf("evidence meta inserted after invalid evidence meta: %d, %v", count, err)
	}

	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "evidence-host"},
		models.Snapshot{ID: "snap_1", CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_1", HostID: hostID, EvidenceEpoch: "epoch-1",
			CollectorsJSON: `{"osv":"ok"}`, CreatedMs: nowMs,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot with evidence: %v", err)
	}
	meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_1")
	if err != nil || meta.HostID != hostID || meta.EvidenceEpoch != "epoch-1" || meta.CollectorsJSON != `{"osv":"ok"}` ||
		meta.OSVFailed || meta.OSVOutcomeRecorded || meta.CollectedAtPresent || meta.CreatedMs != nowMs {
		t.Fatalf("meta after accept = %+v, %v", meta, err)
	}
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil || host.LatestSnapshotID != "snap_1" || host.Revision != 1 {
		t.Fatalf("host after accept = %+v, %v", host, err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_1"); err != nil {
		t.Fatalf("snapshot row missing: %v", err)
	}

	const hostID2 = "host_evidence_2"
	mustHost(t, s, ws, hostID2, "evidence-host-2")
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID2, Hostname: "evidence-host-2"},
		models.Snapshot{ID: "snap_2", CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_2", HostID: hostID2, EvidenceEpoch: "epoch-2",
			CollectorsJSON: `{}`, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot with present collected_at: %v", err)
	}
	meta2, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_2")
	if err != nil || !meta2.CollectedAtPresent || meta2.OSVOutcomeRecorded {
		t.Fatalf("meta2 after accept = %+v, %v", meta2, err)
	}
	const hostIDZero = "host_evidence_zero"
	mustHost(t, s, ws, hostIDZero, "evidence-host-zero")
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostIDZero, Hostname: "evidence-host-zero"},
		models.Snapshot{ID: "snap_zero", CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_zero", HostID: hostIDZero, EvidenceEpoch: "epoch-zero",
			CollectorsJSON: `{}`, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot without collected_at: %v", err)
	}
	metaZero, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_zero")
	if err != nil || metaZero.CollectedAtPresent {
		t.Fatalf("metaZero after accept = %+v, %v", metaZero, err)
	}

	// Recording OSV outcome updates metadata and grants verification eligibility.
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, 1, models.OriginSnapshot, "snap_1", true, true, nil, nil, now); err != nil {
		t.Fatalf("commit host1 osv recorded: %v", err)
	}
	meta, err = s.GetSnapshotEvidenceMeta(ctx, ws, "snap_1")
	if err != nil || !meta.OSVFailed || !meta.OSVOutcomeRecorded {
		t.Fatalf("meta after osv recorded = %+v, %v", meta, err)
	}
	st, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || st.VerificationSnapshotID != "snap_1" || st.CaseGeneration != 1 || st.VerificationCaseGen != 1 || !st.CasePending {
		t.Fatalf("host1 state after osv recorded = %+v, %v", st, err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, 1, models.OriginSnapshot, "snap_1", false, false, nil, nil, now); err != nil {
		t.Fatalf("commit host1 with explicit osv_recorded=false: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || st.VerificationSnapshotID != "snap_1" || st.CaseGeneration != 2 || st.VerificationCaseGen != 2 {
		t.Fatalf("host1 state after explicit osv_recorded=false = %+v, %v", st, err)
	}
	meta, err = s.GetSnapshotEvidenceMeta(ctx, ws, "snap_1")
	if err != nil || meta.OSVOutcomeRecorded || meta.OSVFailed {
		t.Fatalf("meta after explicit osv_recorded=false = %+v, %v", meta, err)
	}

	// An explicit skipped OSV lookup keeps verification eligibility for non-package cases but records osv_recorded=false.
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID2, 1, models.OriginSnapshot, "snap_2", false, false, nil, nil, now); err != nil {
		t.Fatalf("commit host2 without recorded osv: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID2)
	if err != nil || st.VerificationSnapshotID != "snap_2" || st.VerificationCaseGen != 1 || st.CaseGeneration != 1 || !st.CasePending {
		t.Fatalf("host2 state without recorded osv = %+v, %v", st, err)
	}
	meta2, err = s.GetSnapshotEvidenceMeta(ctx, ws, "snap_2")
	if err != nil || meta2.OSVOutcomeRecorded {
		t.Fatalf("meta2 after skipped osv = %+v, %v", meta2, err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID2, 1, models.OriginSnapshot, "snap_2", false, true, nil, nil, now); err != nil {
		t.Fatalf("commit host2 osv recorded: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID2)
	if err != nil || st.VerificationSnapshotID != "snap_2" || st.CaseGeneration != 2 || st.VerificationCaseGen != 2 {
		t.Fatalf("host2 state after osv recorded = %+v, %v", st, err)
	}
	meta2, err = s.GetSnapshotEvidenceMeta(ctx, ws, "snap_2")
	if err != nil || meta2.OSVFailed || !meta2.OSVOutcomeRecorded {
		t.Fatalf("meta2 after osv recorded = %+v, %v", meta2, err)
	}

	// No evidence row at all fails closed even when claiming OSV was recorded.
	const hostID3 = "host_evidence_3"
	mustHost(t, s, ws, hostID3, "evidence-host-3")
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID3, Hostname: "evidence-host-3"},
		models.Snapshot{ID: "snap_3", CollectedAt: now, CreatedAt: now}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept snapshot3: %v", err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID3, 1, models.OriginSnapshot, "snap_3", false, true, nil, nil, now); err != nil {
		t.Fatalf("commit host3 without meta: %v", err)
	}
	st, err = s.GetHostCaseState(ctx, ws, hostID3)
	if err != nil || st.VerificationSnapshotID != "" || st.VerificationCaseGen != 0 || st.CaseGeneration != 1 {
		t.Fatalf("host3 state without meta = %+v, %v", st, err)
	}

	// Pruning a snapshot cascades deletion to snapshot_evidence_meta.
	const hostID4 = "host_evidence_prune"
	mustHost(t, s, ws, hostID4, "evidence-host-prune")
	old := now.Add(-72 * time.Hour)
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID4, Hostname: "evidence-host-prune"},
		models.Snapshot{ID: "snap_old", CollectedAt: old, CreatedAt: old}, nil, nil,
		&models.SnapshotEvidenceMeta{WorkspaceID: ws, SnapshotID: "snap_old", HostID: hostID4, CollectorsJSON: `{}`, CollectedAtPresent: true},
		false, "", 0); err != nil {
		t.Fatalf("accept old snapshot: %v", err)
	}
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID4, Hostname: "evidence-host-prune"},
		models.Snapshot{ID: "snap_new", CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{WorkspaceID: ws, SnapshotID: "snap_new", HostID: hostID4, CollectorsJSON: `{}`, CollectedAtPresent: true},
		false, "", 0); err != nil {
		t.Fatalf("accept new snapshot: %v", err)
	}
	if _, err := s.PruneExpiredHistory(ctx, 1, now); err != nil {
		t.Fatalf("prune expired history: %v", err)
	}
	if _, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_old"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pruned snapshot evidence meta err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_new"); err != nil {
		t.Fatalf("retained snapshot evidence meta: %v", err)
	}
}

func TestVerifiedCaseImmutability(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	fx := setupVerifiableCaseFixture(t, s, ws, "host_imm", "case_imm", "chg_imm", "snap_imm", "epoch-imm", now)
	signer := newCaseTestSigner(t)
	pf := buildSignedCaseProof(t, signedProofParams{
		signer: signer, workspaceID: ws, caseID: "case_imm", changeID: "chg_imm", hostID: "host_imm",
		snapshotID: "snap_imm", governanceEventID: "aud_imm", proofID: "prf_imm",
		hostRevision: fx.hostState.Revision, memberHash: fx.deployed.Case.MemberHash,
		evidenceHash: caseTestHash("evidence-imm"), observedMs: nowMs, verifiedMs: nowMs,
		predicates: fx.predicates, closureFindings: fx.closureFindings,
	})
	verified, err := s.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
		WorkspaceID: ws, SigningPublicKey: &signer.priv.PublicKey, CaseID: "case_imm",
		ExpectedCaseVersion: fx.deployed.Case.Version, ExpectedHostRev: fx.hostState.Revision,
		ExpectedSnapshotID: "snap_imm", ExpectedChangeID: "chg_imm",
		ExpectedCaseGeneration: fx.hostState.CaseGeneration, ExpectedEvidenceEpoch: "epoch-imm",
		ExpectedMemberHash: fx.deployed.Case.MemberHash, Proof: pf, NowMs: nowMs,
		GovernanceAudit: store.GovernanceAuditAppendParams{
			WorkspaceID: ws, EventID: "aud_imm", EventTimeMs: nowMs,
			PayloadHash: caseTestHashArray("audit-imm"), PayloadJSON: `{"event":"case.verified"}`,
		},
	})
	if err != nil {
		t.Fatalf("commit verification: %v", err)
	}
	caseVersion := verified.Case.Version
	acceptedUntil := nowMs + int64(time.Hour/time.Millisecond)
	if _, err := s.AcceptCaseRisk(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_imm", ExpectedCaseVersion: caseVersion,
		Actor: "alice", Reason: "accept", AcceptedUntilMs: &acceptedUntil, NowMs: nowMs + 1,
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("accept risk on verified case err = %v, want ErrInvalidTransition", err)
	}
	if _, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_imm", ExpectedCaseVersion: caseVersion, Actor: "alice", NowMs: nowMs + 1,
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("acknowledge verified case err = %v, want ErrInvalidTransition", err)
	}
	if _, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_imm", ExpectedCaseVersion: caseVersion,
		Change: models.CaseChange{
			ID: "chg_new_after_verify", IdempotencyKey: "idem-after-verify", RequestHash: caseTestHash("req-after-verify"),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c2",
			CommitDigest: "sha1:" + strings.Repeat("f", 40), Phase: models.CaseChangePhaseProposed,
			ActorKind: "user", ActorID: "alice", CreatedMs: nowMs + 1,
		},
		NowMs: nowMs + 1,
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("new change on verified case err = %v, want ErrInvalidTransition", err)
	}
	replay, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID: ws, CaseID: "case_imm", ExpectedCaseVersion: fx.deployed.Case.Version,
		Change: models.CaseChange{
			ID: "chg_imm", IdempotencyKey: "idem-chg_imm", RequestHash: caseTestHash("req-chg_imm"),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c",
			CommitDigest: "sha1:" + strings.Repeat("c", 40), Phase: models.CaseChangePhaseDeployed,
			ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
		},
		NowMs: nowMs + 2,
	})
	if err != nil || !replay.IdempotentHit || replay.Change.ID != "chg_imm" {
		t.Fatalf("idempotent replay on verified case = %+v, %v", replay, err)
	}
	if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_imm", ExpectedCaseVersion: caseVersion, Actor: "alice",
		Reason: "manual", ResolutionKind: models.CaseResolutionManual, NowMs: nowMs + 2,
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("manual resolve verified case err = %v, want ErrInvalidTransition", err)
	}
	hostRow, err := s.GetHost(ctx, ws, "host_imm")
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	hostState, err := s.GetHostCaseState(ctx, ws, "host_imm")
	if err != nil {
		t.Fatalf("get host state: %v", err)
	}
	badVerified := makeCaseForReconcile(ws, "host_imm", "case_verified_insert", "verified-insert-key")
	badVerified.State = models.CaseStateVerified
	if err := s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: "host_imm",
		ExpectedCaseGeneration: hostState.CaseGeneration, ExpectedHostRevision: hostRow.Revision,
		ExpectedSnapshotID: hostState.VerificationSnapshotID, NowMs: nowMs + 3,
		UpsertCases: []models.Case{badVerified},
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("insert verified case without proof err = %v, want ErrInvalidTransition", err)
	}
	badResolution := makeCaseForReconcile(ws, "host_imm", "case_verified_res", "verified-res-key")
	badResolution.ResolutionKind = models.CaseResolutionVerified
	if err := s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: "host_imm",
		ExpectedCaseGeneration: hostState.CaseGeneration, ExpectedHostRevision: hostRow.Revision,
		ExpectedSnapshotID: hostState.VerificationSnapshotID, NowMs: nowMs + 4,
		UpsertCases: []models.Case{badResolution},
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("insert verified resolution without proof err = %v, want ErrInvalidTransition", err)
	}
}

func TestDetachHostSetsPagerDutyDesiredResolveAndCancelsOutbox(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	t.Run("move host", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		const src = "ws_detach_src"
		const dst = "ws_detach_dst"
		const hostID = "host_detach_1"
		const caseID = "case_detach_1"
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: src, Name: "Source"}); err != nil {
			t.Fatalf("ensure src: %v", err)
		}
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: dst, Name: "Dest"}); err != nil {
			t.Fatalf("ensure dst: %v", err)
		}
		mustHost(t, s, src, hostID, "detach-host")
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: src, Hostname: "detach-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("set host: %v", err)
		}
		c := makeCaseForReconcile(src, hostID, caseID, "detach-key")
		c.DeliveryState = map[string]models.CaseChannelDeliveryState{
			"chan_inflight":  {DedupKey: "ded-1", Triggered: false, DesiredAction: "trigger"},
			"chan_triggered": {DedupKey: "ded-2", Triggered: true, DesiredAction: "acknowledge"},
			"chan_resolved":  {DedupKey: "ded-3", Triggered: true, Resolved: true},
			"chan_idle":      {DedupKey: "ded-4"},
		}
		applyInitialReconcile(t, s, src, hostID, []models.Case{c}, nil)
		for _, item := range []models.DeliveryOutboxItem{
			{ID: "dlv_wake_range", WorkspaceID: src, Kind: models.DeliveryKindCaseWakeup, DedupeKey: "case_wakeup:" + caseID + ":wkp_1:fp:evt", PayloadJSON: `{}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now},
			{ID: "dlv_wake_exact", WorkspaceID: src, Kind: models.DeliveryKindCaseWakeup, DedupeKey: "case_wakeup:" + caseID, PayloadJSON: `{}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now},
			{ID: "dlv_opened", WorkspaceID: src, Kind: models.DeliveryKindCaseOpened, DedupeKey: "case_opened:" + caseID, PayloadJSON: `{}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now},
			{ID: "dlv_wake_other", WorkspaceID: src, Kind: models.DeliveryKindCaseWakeup, DedupeKey: "case_wakeup:other_case:wkp:fp:evt", PayloadJSON: `{}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now},
		} {
			if _, err := s.EnqueueDelivery(ctx, item); err != nil {
				t.Fatalf("enqueue %s: %v", item.ID, err)
			}
		}
		if err := s.MoveHost(ctx, src, dst, hostID); err != nil {
			t.Fatalf("move host: %v", err)
		}
		moved, err := s.GetCase(ctx, src, caseID)
		if err != nil {
			t.Fatalf("get moved case: %v", err)
		}
		if st := moved.DeliveryState["chan_inflight"]; st.DesiredAction != "resolve" || st.Triggered || st.LastActionAtMs <= 0 {
			t.Fatalf("inflight channel state = %+v", st)
		}
		if st := moved.DeliveryState["chan_triggered"]; st.DesiredAction != "resolve" || !st.Triggered || st.LastActionAtMs <= 0 {
			t.Fatalf("triggered channel state = %+v", st)
		}
		if st := moved.DeliveryState["chan_resolved"]; st.DesiredAction != "" || st.LastActionAtMs != 0 || !st.Resolved {
			t.Fatalf("resolved channel state mutated = %+v", st)
		}
		if st := moved.DeliveryState["chan_idle"]; st.DesiredAction != "" || st.LastActionAtMs != 0 {
			t.Fatalf("idle channel state mutated = %+v", st)
		}
		var remaining []string
		rows, err := s.db.QueryContext(ctx, `SELECT id FROM delivery_outbox WHERE workspace_id = ? ORDER BY id`, src)
		if err != nil {
			t.Fatalf("query outbox: %v", err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				t.Fatalf("scan outbox id: %v", err)
			}
			remaining = append(remaining, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("outbox rows err: %v", err)
		}
		for _, id := range remaining {
			if id != "dlv_wake_other" && !strings.HasPrefix(id, "case_alert:resolve:") && !strings.HasPrefix(id, "dlv_") {
				continue
			}
			if id == "dlv_wake_range" || id == "dlv_wake_exact" || id == "dlv_opened" {
				t.Fatalf("detached outbox item survived: %s", id)
			}
		}
		var hasOther, hasResolve int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND id = 'dlv_wake_other'`, src).Scan(&hasOther); err != nil || hasOther != 1 {
			t.Fatalf("other case wakeup count = %d, %v", hasOther, err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND kind = ?`, src, models.DeliveryKindCaseAlert).Scan(&hasResolve); err != nil || hasResolve != 1 {
			t.Fatalf("resolve alert count = %d, %v", hasResolve, err)
		}
		var payload string
		if err := s.db.QueryRowContext(ctx, `SELECT payload_json FROM delivery_outbox WHERE workspace_id = ? AND kind = ?`, src, models.DeliveryKindCaseAlert).Scan(&payload); err != nil {
			t.Fatalf("get resolve payload: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(payload), &decoded); err != nil || decoded["channel_id"] != "chan_triggered" || decoded["action"] != "resolve" {
			t.Fatalf("resolve payload = %+v, %v", decoded, err)
		}
	})
	t.Run("delete host", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		const ws = models.DefaultWorkspaceID
		const hostID = "host_del_detach"
		const caseID = "case_del_detach"
		mustHost(t, s, ws, hostID, "del-host")
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "del-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("set host: %v", err)
		}
		c := makeCaseForReconcile(ws, hostID, caseID, "del-detach-key")
		c.DeliveryState = map[string]models.CaseChannelDeliveryState{
			"chan_pending": {DedupKey: "ded-d", Triggered: false, DesiredAction: "acknowledge"},
		}
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
		if err := s.DeleteHost(ctx, ws, hostID); err != nil {
			t.Fatalf("delete host: %v", err)
		}
		detached, err := s.GetCase(ctx, ws, caseID)
		if err != nil || detached.DetachedMs == nil {
			t.Fatalf("detached case = %+v, %v", detached, err)
		}
		if st := detached.DeliveryState["chan_pending"]; st.DesiredAction != "resolve" || st.Triggered || st.LastActionAtMs <= 0 {
			t.Fatalf("pending channel after delete = %+v", st)
		}
		var alertCount int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND kind = ?`, ws, models.DeliveryKindCaseAlert).Scan(&alertCount); err != nil || alertCount != 0 {
			t.Fatalf("unexpected immediate alert on delete = %d, %v", alertCount, err)
		}
	})
}

func TestListHostsWithPendingCasesAfterPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const wsA = "ws_cursor_a"
	const wsB = "ws_cursor_b"
	for _, ws := range []string{wsA, wsB} {
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
			t.Fatalf("ensure %s: %v", ws, err)
		}
	}
	hosts := []struct{ ws, id string }{
		{wsA, "host_a_2"}, {wsA, "host_a_1"}, {wsA, "host_a_3"},
		{wsB, "host_b_2"}, {wsB, "host_b_1"}, {wsB, "host_b_3"},
	}
	for _, h := range hosts {
		mustHost(t, s, h.ws, h.id, h.id)
		if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_pending = 1 WHERE workspace_id = ? AND id = ?`, h.ws, h.id); err != nil {
			t.Fatalf("mark pending %s/%s: %v", h.ws, h.id, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_pending = 0 WHERE workspace_id = ? AND id = ?`, wsA, "host_a_3"); err != nil {
		t.Fatalf("unmark pending: %v", err)
	}
	want := []string{wsA + "/host_a_1", wsA + "/host_a_2", wsB + "/host_b_1", wsB + "/host_b_2", wsB + "/host_b_3"}
	var got []string
	afterWS, afterHost := "", ""
	for {
		page, err := s.ListHostsWithPendingCasesAfter(ctx, afterWS, afterHost, 2)
		if err != nil {
			t.Fatalf("list pending page: %v", err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 2 {
			t.Fatalf("page size = %d, want <= 2", len(page))
		}
		for _, st := range page {
			got = append(got, st.WorkspaceID+"/"+st.HostID)
		}
		last := page[len(page)-1]
		afterWS, afterHost = last.WorkspaceID, last.HostID
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("cursor pages = %v, want %v", got, want)
	}
	legacy, err := s.ListPendingCaseHosts(ctx, 100)
	if err != nil || len(legacy) != len(want) {
		t.Fatalf("legacy pending hosts = %d, %v", len(legacy), err)
	}
	for i, st := range legacy {
		if st.WorkspaceID+"/"+st.HostID != want[i] || !st.CasePending {
			t.Fatalf("legacy pending host %d = %+v", i, st)
		}
	}
}

func TestListHostsWithPendingCasesAtAfterIncludesExpiredAcceptedRisk(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_risk_expiry"
	mustHost(t, s, ws, hostID, "risk-expiry-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "risk-expiry-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
		t.Fatalf("set host: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	until := nowMs + int64(time.Hour/time.Millisecond)
	c := makeCaseForReconcile(ws, hostID, "case_risk_expiry", "risk-expiry-key")
	c.State = models.CaseStateAcceptedRisk
	c.AcceptedUntilMs = &until
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	state, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil || state.CasePending {
		t.Fatalf("host state after accepted risk seed = %+v, %v", state, err)
	}
	hosts, err := s.ListHostsWithPendingCasesAtAfter(ctx, "", "", until-1, 10)
	if err != nil || len(hosts) != 0 {
		t.Fatalf("hosts before expiry = %+v, %v; want none", hosts, err)
	}
	hosts, err = s.ListHostsWithPendingCasesAtAfter(ctx, "", "", until, 10)
	if err != nil || len(hosts) != 1 || hosts[0].HostID != hostID {
		t.Fatalf("hosts at expiry = %+v, %v; want %s", hosts, err, hostID)
	}
}

func TestCaseQueryPlansUseIndexes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	type planRow struct {
		id, parent int
		detail     string
	}
	planRows := func(query string, args ...any) []planRow {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatalf("explain query plan: %v", err)
		}
		defer rows.Close()
		var out []planRow
		for rows.Next() {
			var id, parent, notUsed int
			var detail string
			if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
				t.Fatalf("scan query plan: %v", err)
			}
			out = append(out, planRow{id: id, parent: parent, detail: detail})
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("query plan rows: %v", err)
		}
		return out
	}
	joinPlan := func(rows []planRow) string {
		details := make([]string, 0, len(rows))
		for _, row := range rows {
			details = append(details, row.detail)
		}
		return strings.Join(details, " | ")
	}
	plan := func(query string, args ...any) string {
		t.Helper()
		return joinPlan(planRows(query, args...))
	}

	outboxPlan := plan(deleteDetachedCaseWakeupRangeSQL, models.DefaultWorkspaceID, models.DeliveryKindCaseWakeup, "case_wakeup:case_x:", "case_wakeup:case_x;")
	if !strings.Contains(outboxPlan, "idx_delivery_outbox_ws_kind_dedupe") {
		t.Fatalf("detach outbox cancellation plan = %s, want idx_delivery_outbox_ws_kind_dedupe", outboxPlan)
	}
	if strings.Contains(strings.ToUpper(outboxPlan), "TEMP B-TREE") {
		t.Fatalf("detach outbox cancellation plan uses temp b-tree: %s", outboxPlan)
	}

	casePlans := []struct {
		name  string
		query string
		args  []any
	}{
		{"list cases without cursor", func() string { q, _ := listCasesQuery(models.DefaultWorkspaceID, store.CaseFilter{}, 0, ""); return q }(), func() []any { _, a := listCasesQuery(models.DefaultWorkspaceID, store.CaseFilter{}, 0, ""); return a }()},
	}
	for _, tc := range casePlans {
		got := plan(tc.query, tc.args...)
		if !strings.Contains(got, "idx_cases_ws_updated_id") {
			t.Fatalf("%s plan = %s, want idx_cases_ws_updated_id", tc.name, got)
		}
		if strings.Contains(strings.ToUpper(got), "TEMP B-TREE") {
			t.Fatalf("%s plan uses temp b-tree: %s", tc.name, got)
		}
	}
	cursorQuery, cursorArgs := listCasesQuery(models.DefaultWorkspaceID, store.CaseFilter{Cursor: "case_x"}, 100, "case_x")
	cursorPlan := plan(cursorQuery, cursorArgs...)
	for _, want := range []string{
		"idx_cases_ws_updated_id (workspace_id=? AND updated_ms=? AND id>?)",
		"idx_cases_ws_updated_id (workspace_id=? AND updated_ms<?)",
	} {
		if !strings.Contains(cursorPlan, want) {
			t.Fatalf("list cases with cursor plan = %s, want %s", cursorPlan, want)
		}
	}
	if strings.Contains(cursorPlan, "SCAN c ") || strings.Contains(cursorPlan, "SCAN cases") {
		t.Fatalf("list cases with cursor plan scans cases: %s", cursorPlan)
	}

	for _, tc := range []struct {
		name  string
		query string
	}{
		{"list host cases active", listHostCasesQuery(false)},
		{"list host cases all", listHostCasesQuery(true)},
	} {
		got := plan(tc.query, models.DefaultWorkspaceID, "host_x")
		want := "SEARCH c USING INDEX idx_cases_ws_host_updated_id (workspace_id=? AND host_id=?)"
		if !strings.Contains(got, want) {
			t.Fatalf("%s plan = %s, want %s", tc.name, got, want)
		}
		if strings.Contains(got, "SCAN c ") || strings.Contains(got, "SCAN cases") || strings.Contains(strings.ToUpper(got), "TEMP B-TREE") {
			t.Fatalf("%s plan scans or sorts: %s", tc.name, got)
		}
	}
	maxEpisodePlan := plan(listHostCaseMaxEpisodesQuery, models.DefaultWorkspaceID, "host_x")
	if want := "SEARCH cases USING COVERING INDEX idx_cases_ws_host_key_episode (workspace_id=? AND host_id=?)"; !strings.Contains(maxEpisodePlan, want) {
		t.Fatalf("list host case max episodes plan = %s, want %s", maxEpisodePlan, want)
	}
	if strings.Contains(maxEpisodePlan, "SCAN cases") || strings.Contains(strings.ToUpper(maxEpisodePlan), "TEMP B-TREE") {
		t.Fatalf("list host case max episodes plan scans or sorts: %s", maxEpisodePlan)
	}
	hostListQuery, hostListArgs := listCasesQuery(models.DefaultWorkspaceID, store.CaseFilter{HostID: "host_x"}, 0, "")
	hostListPlan := plan(hostListQuery, hostListArgs...)
	if want := "SEARCH c USING INDEX idx_cases_ws_host_updated_id (workspace_id=? AND host_id=?)"; !strings.Contains(hostListPlan, want) {
		t.Fatalf("list cases host plan = %s, want %s", hostListPlan, want)
	}
	if strings.Contains(hostListPlan, "idx_cases_ws_updated_id") || strings.Contains(hostListPlan, "SCAN c ") || strings.Contains(strings.ToUpper(hostListPlan), "TEMP B-TREE") {
		t.Fatalf("list cases host plan scans or uses workspace index: %s", hostListPlan)
	}
	hostCursorQuery, hostCursorArgs := listCasesQuery(models.DefaultWorkspaceID, store.CaseFilter{HostID: "host_x", Cursor: "case_x"}, 100, "case_x")
	hostCursorPlan := plan(hostCursorQuery, hostCursorArgs...)
	for _, want := range []string{
		"idx_cases_ws_host_updated_id (workspace_id=? AND host_id=? AND updated_ms=? AND id>?)",
		"idx_cases_ws_host_updated_id (workspace_id=? AND host_id=? AND updated_ms<?)",
	} {
		if !strings.Contains(hostCursorPlan, want) {
			t.Fatalf("list cases host cursor plan = %s, want %s", hostCursorPlan, want)
		}
	}
	if strings.Contains(hostCursorPlan, "idx_cases_ws_updated_id") || strings.Contains(hostCursorPlan, "SCAN c ") {
		t.Fatalf("list cases host cursor plan scans or uses workspace index: %s", hostCursorPlan)
	}

	batchPlans := []struct {
		name  string
		query string
		args  []any
	}{
		{"findings by ids", findingsByIDsQuery, []any{encodeJSON([]string{"fnd_x"}), models.DefaultWorkspaceID}},
		{"case findings by case ids active", listCaseFindingsByCaseIDsQuery(true), []any{encodeJSON([]string{"case_x"}), models.DefaultWorkspaceID}},
		{"case findings by case ids all", listCaseFindingsByCaseIDsQuery(false), []any{encodeJSON([]string{"case_x"}), models.DefaultWorkspaceID}},
		{"case finding categories", listCaseFindingCategoriesQuery, []any{encodeJSON([]string{"case_x"}), models.DefaultWorkspaceID}},
		{"case changes by ids", getCaseChangesByIDsQuery, []any{encodeJSON([]string{"chg_x"}), models.DefaultWorkspaceID}},
	}
	for _, tc := range batchPlans {
		got := plan(tc.query, tc.args...)
		if !strings.Contains(got, "SCAN req VIRTUAL TABLE INDEX") {
			t.Fatalf("%s plan = %s, want driver on json_each", tc.name, got)
		}
		if strings.Contains(got, "idx_findings_fingerprint") {
			t.Fatalf("%s plan uses idx_findings_fingerprint: %s", tc.name, got)
		}
		if strings.Contains(got, "SCAN f ") || strings.Contains(got, "SCAN cf ") || strings.Contains(got, "SCAN cc ") {
			t.Fatalf("%s plan scans workspace table: %s", tc.name, got)
		}
	}
	if got := plan(findingsByIDsQuery, encodeJSON([]string{"fnd_x"}), models.DefaultWorkspaceID); !strings.Contains(got, "SEARCH f USING INDEX sqlite_autoindex_findings_1 (id=?)") {
		t.Fatalf("findings by ids plan = %s, want findings primary key seek", got)
	}
	if got := plan(listCaseFindingsByCaseIDsQuery(true), encodeJSON([]string{"case_x"}), models.DefaultWorkspaceID); !strings.Contains(got, "SEARCH cf USING INDEX idx_case_findings_ws_case_active (workspace_id=? AND case_id=?)") {
		t.Fatalf("case findings by case ids plan = %s, want active case_findings index seek", got)
	}
	if got := plan(listCaseFindingCategoriesQuery, encodeJSON([]string{"case_x"}), models.DefaultWorkspaceID); !strings.Contains(got, "SEARCH f USING INDEX sqlite_autoindex_findings_1 (id=?) LEFT-JOIN") {
		t.Fatalf("case finding categories plan = %s, want findings primary key seek", got)
	}
	if got := plan(getCaseChangesByIDsQuery, encodeJSON([]string{"chg_x"}), models.DefaultWorkspaceID); !strings.Contains(got, "SEARCH cc USING INDEX sqlite_autoindex_case_changes_1 (workspace_id=? AND id=?)") {
		t.Fatalf("case changes by ids plan = %s, want case_changes primary key seek", got)
	}

	proofPlans := []struct {
		name  string
		query string
		args  []any
	}{
		{"page without cursor", workspaceVerifiedProofsPageQuery(false), []any{models.DefaultWorkspaceID, 10}},
		{"page with cursor", workspaceVerifiedProofsPageQuery(true), []any{models.DefaultWorkspaceID, int64(100), "prf_x", 10}},
	}
	for _, tc := range proofPlans {
		got := plan(tc.query, tc.args...)
		if !strings.Contains(got, "idx_case_proofs_ws_verified") {
			t.Fatalf("%s plan = %s, want idx_case_proofs_ws_verified", tc.name, got)
		}
		if strings.Contains(strings.ToUpper(got), "TEMP B-TREE") {
			t.Fatalf("%s plan uses temp b-tree: %s", tc.name, got)
		}
	}

	probePlan := plan(pendingExpiredProbeQuery, int64(100), 257)
	if want := "SEARCH cases USING INDEX idx_cases_accepted_risk_expiry (state=? AND accepted_until_ms<?)"; !strings.Contains(probePlan, want) {
		t.Fatalf("pending expired-risk probe plan = %s, want %s", probePlan, want)
	}
	if strings.Contains(probePlan, "SCAN cases") {
		t.Fatalf("pending expired-risk probe plan scans cases: %s", probePlan)
	}

	pendingModes := []struct {
		name       string
		mode       pendingExpiredMode
		want       []string
		avoid      []string
		queryWant  []string
		queryAvoid []string
	}{
		{
			name:       "none",
			mode:       pendingExpiredNone,
			want:       []string{"idx_hosts_case_pending", "idx_cases_accepted_risk_expiry", "SEARCH h USING"},
			avoid:      []string{"idx_cases_accepted_risk_ws_host_expiry"},
			queryAvoid: []string{"accepted_until_ms <= ?", "idx_cases_accepted_risk_ws_host_expiry"},
		},
		{
			name: "sparse",
			mode: pendingExpiredSparse,
			want: []string{
				"idx_hosts_case_pending",
				"SEARCH c USING INDEX idx_cases_accepted_risk_expiry (state=? AND accepted_until_ms<?)",
				"SEARCH h USING",
			},
			avoid:      []string{"idx_cases_accepted_risk_ws_host_expiry", "TEMP B-TREE FOR GROUP BY"},
			queryWant:  []string{"INDEXED BY idx_cases_accepted_risk_expiry"},
			queryAvoid: []string{"+c.accepted_until_ms", "idx_cases_accepted_risk_ws_host_expiry"},
		},
		{
			name: "dense",
			mode: pendingExpiredDense,
			want: []string{
				"idx_hosts_case_pending",
				"idx_cases_accepted_risk_expiry",
				"USING INDEX idx_cases_accepted_risk_ws_host_expiry",
				"SEARCH h USING",
			},
			avoid:     []string{"TEMP B-TREE FOR DISTINCT", "TEMP B-TREE FOR GROUP BY"},
			queryWant: []string{"INDEXED BY idx_cases_accepted_risk_ws_host_expiry", "+c.accepted_until_ms <= ?"},
		},
	}
	for _, pm := range pendingModes {
		for _, hasCursor := range []bool{false, true} {
			afterWS, afterHost := "", ""
			if hasCursor {
				afterWS, afterHost = models.DefaultWorkspaceID, "hst_x"
			}
			name := pm.name + " without cursor"
			if hasCursor {
				name = pm.name + " with cursor"
			}
			query := pendingCaseHostsQuery(hasCursor, pm.mode)
			for _, want := range pm.queryWant {
				if !strings.Contains(query, want) {
					t.Fatalf("%s query = %s, want %s", name, query, want)
				}
			}
			for _, avoid := range pm.queryAvoid {
				if strings.Contains(query, avoid) {
					t.Fatalf("%s query contains %q: %s", name, avoid, query)
				}
			}
			args := pendingCaseHostsArgs(hasCursor, pm.mode, afterWS, afterHost, 100, 10)
			rows := planRows(query, args...)
			got := joinPlan(rows)
			for _, want := range pm.want {
				if !strings.Contains(got, want) {
					t.Fatalf("%s plan = %s, want %s", name, got, want)
				}
			}
			for _, avoid := range append([]string{"SCAN h ", "SCAN cases"}, pm.avoid...) {
				if strings.Contains(got, avoid) {
					t.Fatalf("%s plan contains %q: %s", name, avoid, got)
				}
			}
		}
	}

	for _, hasCursor := range []bool{false, true} {
		for _, bounded := range []bool{false, true} {
			afterWS, afterHost := "", ""
			if hasCursor {
				afterWS, afterHost = models.DefaultWorkspaceID, "hst_x"
			}
			upperWS, upperHost := "", ""
			if bounded {
				upperWS, upperHost = models.DefaultWorkspaceID, "hst_z"
			}
			query := pendingExpiredDenseHostsQuery(hasCursor, bounded)
			args := pendingExpiredDenseHostsArgs(hasCursor, bounded, afterWS, afterHost, upperWS, upperHost, 100, 10)
			got := plan(query, args...)
			if !strings.Contains(got, "USING INDEX idx_cases_accepted_risk_ws_host_expiry") {
				t.Fatalf("dense expired hosts cursor=%t bounded=%t plan = %s, want idx_cases_accepted_risk_ws_host_expiry", hasCursor, bounded, got)
			}
			if !strings.Contains(got, "SEARCH h EXISTS USING COVERING INDEX idx_hosts_ws_id (workspace_id=? AND id=?)") {
				t.Fatalf("dense expired hosts cursor=%t bounded=%t plan = %s, want hosts EXISTS seek", hasCursor, bounded, got)
			}
			if hasCursor && !strings.Contains(got, "(workspace_id,host_id)>(?,?)") {
				t.Fatalf("dense expired hosts cursor=%t bounded=%t plan = %s, want cursor range", hasCursor, bounded, got)
			}
			if bounded && !strings.Contains(got, "(workspace_id,host_id)<(?,?)") {
				t.Fatalf("dense expired hosts cursor=%t bounded=%t plan = %s, want upper range", hasCursor, bounded, got)
			}
			wantScan := "SCAN c USING INDEX idx_cases_accepted_risk_ws_host_expiry"
			if hasCursor || bounded {
				wantScan = "SEARCH c USING INDEX idx_cases_accepted_risk_ws_host_expiry"
			}
			if !strings.Contains(got, wantScan) {
				t.Fatalf("dense expired hosts cursor=%t bounded=%t plan = %s, want %s", hasCursor, bounded, got, wantScan)
			}
			for _, avoid := range []string{"TEMP B-TREE", "SCAN h "} {
				if strings.Contains(got, avoid) {
					t.Fatalf("dense expired hosts cursor=%t bounded=%t plan contains %q: %s", hasCursor, bounded, avoid, got)
				}
			}
		}
	}

	epochPlan := plan(deploymentEpochReuseQuery, models.DefaultWorkspaceID, "host_x", "epoch_x")
	if !strings.Contains(epochPlan, "idx_case_changes_ws_epoch_case") {
		t.Fatalf("deployment epoch plan = %s, want idx_case_changes_ws_epoch_case", epochPlan)
	}
	if !strings.Contains(epochPlan, "idx_snapshot_evidence_meta_ws_host_epoch") {
		t.Fatalf("deployment epoch plan = %s, want idx_snapshot_evidence_meta_ws_host_epoch", epochPlan)
	}

	dedupePlan := plan(hasDeliveryDedupeKeyQuery, models.DefaultWorkspaceID, "dedupe_x")
	if !strings.Contains(dedupePlan, "idx_delivery_outbox_ws_dedupe") {
		t.Fatalf("delivery dedupe plan = %s, want idx_delivery_outbox_ws_dedupe", dedupePlan)
	}
}

func TestCommitCaseVerificationClosureFindingsStrict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	frozen := []models.FrozenPredicate{
		{ID: "pred-1", Family: "package", FindingID: "fnd_a"},
		{ID: "pred-2", Family: "package", FindingID: "fnd_b"},
	}
	fx := setupVerifiableCaseFixture(t, s, ws, "host_clo", "case_clo", "chg_clo", "snap_clo", "epoch-clo", now, frozen...)
	signer := newCaseTestSigner(t)
	baseParams := func(closed []models.CaseProofClosureFinding) store.CommitCaseVerificationParams {
		return store.CommitCaseVerificationParams{
			WorkspaceID: ws, SigningPublicKey: &signer.priv.PublicKey, CaseID: "case_clo",
			ExpectedCaseVersion: fx.deployed.Case.Version, ExpectedHostRev: fx.hostState.Revision,
			ExpectedSnapshotID: "snap_clo", ExpectedChangeID: "chg_clo",
			ExpectedCaseGeneration: fx.hostState.CaseGeneration, ExpectedEvidenceEpoch: "epoch-clo",
			ExpectedMemberHash: fx.deployed.Case.MemberHash,
			Proof: buildSignedCaseProof(t, signedProofParams{
				signer: signer, workspaceID: ws, caseID: "case_clo", changeID: "chg_clo", hostID: "host_clo",
				snapshotID: "snap_clo", governanceEventID: "aud_clo", proofID: "prf_clo",
				hostRevision: fx.hostState.Revision, memberHash: fx.deployed.Case.MemberHash,
				evidenceHash: caseTestHash("evidence-clo"), observedMs: nowMs, verifiedMs: nowMs,
				predicates: fx.predicates, closureFindings: closed,
			}),
			NowMs: nowMs,
			GovernanceAudit: store.GovernanceAuditAppendParams{
				WorkspaceID: ws, EventID: "aud_clo", EventTimeMs: nowMs,
				PayloadHash: caseTestHashArray("audit-clo"), PayloadJSON: `{"event":"case.verified"}`,
			},
		}
	}
	mutate := func(fn func([]models.CaseProofClosureFinding) []models.CaseProofClosureFinding, want string) {
		t.Helper()
		closed := append([]models.CaseProofClosureFinding{}, fx.closureFindings...)
		closed = fn(closed)
		if _, err := s.CommitCaseVerification(ctx, baseParams(closed)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("closure verification err = %v, want %q", err, want)
		}
	}
	for name, change := range map[string]func(*models.CaseProofClosureFinding){
		"hostname":    func(cf *models.CaseProofClosureFinding) { cf.Hostname = "other" },
		"title":       func(cf *models.CaseProofClosureFinding) { cf.Title += " changed" },
		"blank title": func(cf *models.CaseProofClosureFinding) { cf.Title = " " },
		"severity":    func(cf *models.CaseProofClosureFinding) { cf.Severity = models.SeverityLow },
		"first seen":  func(cf *models.CaseProofClosureFinding) { cf.FirstSeenAt = cf.FirstSeenAt.Add(time.Millisecond) },
		"CVEs":        func(cf *models.CaseProofClosureFinding) { cf.CVEs = cf.CVEs[:3] },
	} {
		t.Run(name, func(t *testing.T) {
			closed := append([]models.CaseProofClosureFinding{}, fx.closureFindings...)
			change(&closed[0])
			if _, err := s.CommitCaseVerification(ctx, baseParams(closed)); !errors.Is(err, store.ErrInvalidTransition) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		return append(in, in[0])
	}, "duplicate closure finding")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		in[0].RuleID = "rule-wrong"
		return in
	}, "does not match case finding")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		in[0].Fingerprint = "fp-wrong"
		return in
	}, "does not match case finding")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		in[0].Category = models.CategoryTLS
		return in
	}, "does not match case finding")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		in[0].Hostname = ""
		return in
	}, "host or first_seen_at mismatch")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		in[0].HostID = "host_other"
		return in
	}, "host or first_seen_at mismatch")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		in[0].FirstSeenAt = time.Time{}
		return in
	}, "host or first_seen_at mismatch")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		in[0].Severity = ""
		return in
	}, "incomplete")
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		return in[:1]
	}, "closure findings missing predicate finding")
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
		 VALUES(?, 'case_clo', 'fnd_hist', 'fp-fnd_hist', 'rule-fnd_hist', 'cve', ?, ?, ?, 0)`,
		ws, caseTestHash("target-hist"), nowMs, nowMs); err != nil {
		t.Fatalf("insert historical case finding: %v", err)
	}
	mutate(func(in []models.CaseProofClosureFinding) []models.CaseProofClosureFinding {
		return append(in, closureFindingsFor(ws, "host_clo", "fnd_hist")[0])
	}, "does not belong to case")
	if _, err := s.CommitCaseVerification(ctx, baseParams(fx.closureFindings)); err != nil {
		t.Fatalf("valid closure verification: %v", err)
	}
}

func TestRecordCaseChangeContainerPackageFamily(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	run := func(t *testing.T, family string, wantErr error) {
		t.Helper()
		s := newTestStore(t)
		defer s.Close()
		ws := models.DefaultWorkspaceID
		const hostID = "host_cp"
		const caseID = "case_cp"
		now := time.Now().UTC().Truncate(time.Millisecond)
		nowMs := now.UnixMilli()
		mustHost(t, s, ws, hostID, "cp-host")
		if err := s.UpsertHost(ctx, models.Host{
			ID: hostID, WorkspaceID: ws, Hostname: "cp-host", Status: models.HostStatusOnline,
			LatestSnapshotID: "snap_cp", Revision: 2,
		}); err != nil {
			t.Fatalf("set host: %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_generation = 1 WHERE workspace_id = ? AND id = ?`, ws, hostID); err != nil {
			t.Fatalf("set generation: %v", err)
		}
		c := makeCaseForReconcile(ws, hostID, caseID, "cp-key")
		c.Kind = models.CaseKindContainerPackage
		c.Target = models.CaseTarget{Kind: models.CaseKindContainerPackage, ImageID: "img_1", PackageName: "openssl"}
		finding := models.CaseFinding{
			WorkspaceID: ws, CaseID: caseID, FindingID: "fnd_cp", Fingerprint: "fp-cp", RuleID: "rule-cp",
			Category: models.CategoryCVE, TargetHash: caseTestHash("target-cp"), FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
		}
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, map[string][]models.CaseFinding{caseID: {finding}})
		deployRev := int64(2)
		predVersion := 1
		ch := models.CaseChange{
			ID: "chg_cp", IdempotencyKey: "idem-cp", RequestHash: caseTestHash("req-cp"),
			Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c",
			CommitDigest: "sha1:" + strings.Repeat("a", 40), Phase: models.CaseChangePhaseDeployed,
			ActorKind: "user", ActorID: "alice", CreatedMs: nowMs,
			DeploymentRevision: &deployRev, BaselineSnapshotID: "snap_cp",
			BaselineMemberHash: append([]byte(nil), c.MemberHash...), PredicateVersion: &predVersion,
			PredicatesJSON: predicateSetJSON(t, models.CaseKindContainerPackage,
				models.FrozenPredicate{ID: "pred-cp", Family: family, FindingID: "fnd_cp"}),
		}
		_, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
			WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: 1, ExpectedCaseGeneration: 1,
			Change: ch, NewEvidenceEpoch: "epoch-cp", NowMs: nowMs,
		})
		if wantErr == nil && err != nil {
			t.Fatalf("container_package change err = %v", err)
		}
		if wantErr != nil && !errors.Is(err, wantErr) {
			t.Fatalf("container_package change err = %v, want %v", err, wantErr)
		}
	}
	t.Run("accepts container_package family", func(t *testing.T) {
		run(t, "container_package", nil)
	})
	t.Run("rejects package family for container case", func(t *testing.T) {
		run(t, "package", store.ErrInvalidTransition)
	})
}

func TestCompleteCaseAlertDeliveryAfterDeferredAcknowledgement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	const hostID, caseID = "host_deferred", "case_deferred"
	mustHost(t, s, ws, hostID, "deferred-host")
	c := makeCaseForReconcile(ws, hostID, caseID, "deferred-key")
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	acked, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: 1, Actor: "alice",
	})
	if err != nil || len(acked.DeliveryState) != 0 {
		t.Fatalf("ack before trigger = %+v, %v", acked, err)
	}
	ackItem := models.DeliveryOutboxItem{
		ID: "dlv_deferred_ack", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
		DedupeKey: "case_alert:reconciled:acknowledge:chan:case_deferred:1", PayloadJSON: `{"action":"acknowledge"}`,
	}
	next, err := s.CompleteCaseAlertDelivery(ctx, store.CompleteCaseAlertDeliveryParams{
		WorkspaceID: ws, CaseID: caseID, ChannelID: "chan", Action: "trigger",
		DedupKey: "deferred", ReconciledAckOutbox: &ackItem,
	})
	if err != nil || !next.Triggered || next.Acknowledged || next.DesiredAction != "acknowledge" {
		t.Fatalf("deferred trigger = %+v, %v", next, err)
	}
	found, err := s.HasDeliveryDedupeKey(ctx, ws, ackItem.DedupeKey)
	if err != nil || !found {
		t.Fatalf("reconciled acknowledgement queued = %v, %v", found, err)
	}
}

func TestCompleteCaseAlertDeliveryAtomic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_cad"
	const caseID = "case_cad"
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	mustHost(t, s, ws, hostID, "cad-host")
	if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "cad-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	c := makeCaseForReconcile(ws, hostID, caseID, "cad-key")
	c.DeliveryState = map[string]models.CaseChannelDeliveryState{
		"chan_resolve": {DedupKey: "d1", DesiredAction: "resolve"},
		"chan_ack":     {DedupKey: "d2", DesiredAction: "acknowledge"},
	}
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	resolveOutbox := &models.DeliveryOutboxItem{
		ID: "dlv_rec_resolve", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
		DedupeKey: "case_alert:reconciled:resolve:chan_resolve:case_cad:1", PayloadJSON: `{"action":"resolve"}`,
	}
	ackOutbox := &models.DeliveryOutboxItem{
		ID: "dlv_rec_ack", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
		DedupeKey: "case_alert:reconciled:acknowledge:chan_ack:case_cad:1", PayloadJSON: `{"action":"acknowledge"}`,
	}
	next, err := s.CompleteCaseAlertDelivery(ctx, store.CompleteCaseAlertDeliveryParams{
		WorkspaceID: ws, CaseID: caseID, ChannelID: "chan_resolve", Action: "trigger",
		DedupKey: "d1", NowMs: nowMs + 1, ReconciledResolveOutbox: resolveOutbox,
	})
	if err != nil {
		t.Fatalf("complete trigger with reconcile resolve: %v", err)
	}
	if !next.Triggered || next.Resolved || next.DesiredAction != "resolve" || next.LastAction != "trigger" || next.LastActionAtMs != nowMs+1 {
		t.Fatalf("next after trigger = %+v", next)
	}
	var outboxCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND id = ?`, ws, "dlv_rec_resolve").Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("reconciled resolve outbox count = %d, %v", outboxCount, err)
	}
	next, err = s.CompleteCaseAlertDelivery(ctx, store.CompleteCaseAlertDeliveryParams{
		WorkspaceID: ws, CaseID: caseID, ChannelID: "chan_ack", Action: "trigger",
		DedupKey: "d2", NowMs: nowMs + 2, ReconciledAckOutbox: ackOutbox,
	})
	if err != nil {
		t.Fatalf("complete trigger with reconcile ack: %v", err)
	}
	if !next.Triggered || next.Resolved || next.DesiredAction != "acknowledge" || next.LastActionAtMs != nowMs+2 {
		t.Fatalf("next after trigger ack = %+v", next)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND id = ?`, ws, "dlv_rec_ack").Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("reconciled ack outbox count = %d, %v", outboxCount, err)
	}
	badOutbox := &models.DeliveryOutboxItem{
		ID: "dlv_bad_ws", WorkspaceID: "ws_foreign", Kind: models.DeliveryKindCaseAlert,
		DedupeKey: "case_alert:reconciled:resolve:chan_resolve:case_cad:1:bad", PayloadJSON: `{"action":"resolve"}`,
	}
	if _, err := s.CompleteCaseAlertDelivery(ctx, store.CompleteCaseAlertDeliveryParams{
		WorkspaceID: ws, CaseID: caseID, ChannelID: "chan_resolve", Action: "acknowledge",
		DedupKey: "d1", NowMs: nowMs + 3, ReconciledResolveOutbox: badOutbox,
	}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("foreign reconciled outbox err = %v", err)
	}
	reloaded, err := s.GetCase(ctx, ws, caseID)
	if err != nil {
		t.Fatalf("reload case: %v", err)
	}
	if st := reloaded.DeliveryState["chan_resolve"]; st.LastAction != "trigger" || st.LastActionAtMs != nowMs+1 || !st.Triggered || st.DesiredAction != "resolve" {
		t.Fatalf("delivery state mutated on failed reconcile insert: %+v", st)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND id = ?`, "ws_foreign", "dlv_bad_ws").Scan(&outboxCount); err != nil || outboxCount != 0 {
		t.Fatalf("bad outbox inserted = %d, %v", outboxCount, err)
	}
}

func TestCaseLifecycleAtomicDesiredActions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()

	setup := func(hostID, caseID string, states map[string]models.CaseChannelDeliveryState) {
		t.Helper()
		mustHost(t, s, ws, hostID, hostID+"-host")
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: hostID + "-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("upsert host: %v", err)
		}
		c := makeCaseForReconcile(ws, hostID, caseID, "key-"+caseID)
		c.DeliveryState = states
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	}
	setup("host_ack", "case_ack", map[string]models.CaseChannelDeliveryState{
		"chan_triggered": {DedupKey: "d1", Triggered: true},
		"chan_desired":   {DedupKey: "d2", DesiredAction: "trigger"},
		"chan_acked":     {DedupKey: "d3", Triggered: true, Acknowledged: true},
		"chan_resolve":   {DedupKey: "d4", Triggered: true, DesiredAction: "resolve"},
		"chan_idle":      {DedupKey: "d5"},
	})
	ackNowMs := time.Now().UTC().UnixMilli() + 1
	acked, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_ack", ExpectedCaseVersion: 1, Actor: "alice", NowMs: ackNowMs,
	})
	if err != nil {
		t.Fatalf("ack case: %v", err)
	}
	for _, channelID := range []string{"chan_triggered", "chan_desired"} {
		if st := acked.DeliveryState[channelID]; st.DesiredAction != "acknowledge" || st.LastActionAtMs != ackNowMs {
			t.Fatalf("%s after ack = %+v", channelID, st)
		}
	}
	if st := acked.DeliveryState["chan_acked"]; st.DesiredAction != "" || st.LastActionAtMs != 0 {
		t.Fatalf("acked channel mutated: %+v", st)
	}
	if st := acked.DeliveryState["chan_resolve"]; st.DesiredAction != "resolve" || st.LastActionAtMs != 0 {
		t.Fatalf("resolve channel mutated: %+v", st)
	}
	if st := acked.DeliveryState["chan_idle"]; st.DesiredAction != "" || st.LastActionAtMs != 0 {
		t.Fatalf("idle channel mutated: %+v", st)
	}

	setup("host_res", "case_res", map[string]models.CaseChannelDeliveryState{
		"chan_triggered": {DedupKey: "d1", Triggered: true},
		"chan_desired":   {DedupKey: "d2", DesiredAction: "acknowledge"},
		"chan_resolved":  {DedupKey: "d3", Triggered: true, Resolved: true},
		"chan_idle":      {DedupKey: "d4"},
	})
	if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_res", ExpectedCaseVersion: 1, Actor: "alice",
		Reason: "fixed", ResolutionKind: models.CaseResolutionManual, NowMs: nowMs + 2,
		OutboxItems: []models.DeliveryOutboxItem{{ID: "dlv_bad", WorkspaceID: "ws_other", Kind: models.DeliveryKindCaseAlert, DedupeKey: "bad", PayloadJSON: `{}`}},
	}); err == nil {
		t.Fatal("expected foreign outbox workspace to fail")
	}
	stillOpen, err := s.GetCase(ctx, ws, "case_res")
	if err != nil || stillOpen.State != models.CaseStateOpen || stillOpen.Version != 1 {
		t.Fatalf("case mutated after failed resolve outbox: %+v, %v", stillOpen, err)
	}
	if st := stillOpen.DeliveryState["chan_triggered"]; st.DesiredAction != "" || st.LastActionAtMs != 0 {
		t.Fatalf("delivery state mutated after failed resolve: %+v", st)
	}
	resNowMs := time.Now().UTC().UnixMilli() + 3
	resolved, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_res", ExpectedCaseVersion: 1, Actor: "alice",
		Reason: "fixed", ResolutionKind: models.CaseResolutionManual, NowMs: resNowMs,
	})
	if err != nil {
		t.Fatalf("resolve case: %v", err)
	}
	for _, channelID := range []string{"chan_triggered", "chan_desired"} {
		if st := resolved.DeliveryState[channelID]; st.DesiredAction != "resolve" || st.LastActionAtMs != resNowMs {
			t.Fatalf("%s after resolve = %+v", channelID, st)
		}
	}
	if st := resolved.DeliveryState["chan_resolved"]; st.DesiredAction != "" || st.LastActionAtMs != 0 {
		t.Fatalf("resolved channel mutated: %+v", st)
	}
	if st := resolved.DeliveryState["chan_idle"]; st.DesiredAction != "" || st.LastActionAtMs != 0 {
		t.Fatalf("idle channel mutated: %+v", st)
	}

	fx := setupVerifiableCaseFixture(t, s, ws, "host_ver_deliv", "case_ver_deliv", "chg_ver_deliv", "snap_ver_deliv", "epoch-ver-deliv", now)
	if _, err := s.db.ExecContext(ctx,
		`UPDATE cases SET delivery_state_json = ? WHERE workspace_id = ? AND id = ?`,
		`{"chan_v":{"dedup_key":"dv","triggered":true}}`, ws, "case_ver_deliv"); err != nil {
		t.Fatalf("set verification delivery state: %v", err)
	}
	signer := newCaseTestSigner(t)
	makeProof := func(eventID, proofID string) models.CaseProof {
		return buildSignedCaseProof(t, signedProofParams{
			signer: signer, workspaceID: ws, caseID: "case_ver_deliv", changeID: "chg_ver_deliv", hostID: "host_ver_deliv",
			snapshotID: "snap_ver_deliv", governanceEventID: eventID, proofID: proofID,
			hostRevision: fx.hostState.Revision, memberHash: fx.deployed.Case.MemberHash,
			evidenceHash: caseTestHash("evidence-ver-deliv"), observedMs: nowMs, verifiedMs: nowMs,
			predicates: fx.predicates, closureFindings: fx.closureFindings,
		})
	}
	badParams := store.CommitCaseVerificationParams{
		WorkspaceID: ws, SigningPublicKey: &signer.priv.PublicKey, CaseID: "case_ver_deliv",
		ExpectedCaseVersion: fx.deployed.Case.Version, ExpectedHostRev: fx.hostState.Revision,
		ExpectedSnapshotID: "snap_ver_deliv", ExpectedChangeID: "chg_ver_deliv",
		ExpectedCaseGeneration: fx.hostState.CaseGeneration, ExpectedEvidenceEpoch: "epoch-ver-deliv",
		ExpectedMemberHash: fx.deployed.Case.MemberHash, NowMs: nowMs + 5,
		Proof: makeProof("aud_ver_deliv_bad", "prf_ver_deliv_bad"),
		GovernanceAudit: store.GovernanceAuditAppendParams{
			WorkspaceID: ws, EventID: "aud_ver_deliv_bad", EventTimeMs: nowMs + 5,
			PayloadHash: caseTestHashArray("audit-ver-deliv-bad"), PayloadJSON: `{"event":"case.verified"}`,
		},
		OutboxItems: []models.DeliveryOutboxItem{{ID: "dlv_bad_ver", WorkspaceID: "ws_other", Kind: models.DeliveryKindCaseAlert, DedupeKey: "bad", PayloadJSON: `{}`}},
	}
	if _, err := s.CommitCaseVerification(ctx, badParams); err == nil {
		t.Fatal("expected foreign verification outbox workspace to fail")
	}
	afterBad, err := s.GetCase(ctx, ws, "case_ver_deliv")
	if err != nil || afterBad.State != models.CaseStateDeployed || afterBad.Version != fx.deployed.Case.Version {
		t.Fatalf("case mutated after failed verification: %+v, %v", afterBad, err)
	}
	if st := afterBad.DeliveryState["chan_v"]; st.DesiredAction != "" || st.LastActionAtMs != 0 {
		t.Fatalf("delivery state mutated after failed verification: %+v", st)
	}
	goodParams := badParams
	goodParams.Proof = makeProof("aud_ver_deliv", "prf_ver_deliv")
	goodParams.GovernanceAudit = store.GovernanceAuditAppendParams{
		WorkspaceID: ws, EventID: "aud_ver_deliv", EventTimeMs: nowMs + 5,
		PayloadHash: caseTestHashArray("audit-ver-deliv"), PayloadJSON: `{"event":"case.verified"}`,
	}
	goodParams.OutboxItems = nil
	verified, err := s.CommitCaseVerification(ctx, goodParams)
	if err != nil {
		t.Fatalf("commit verification: %v", err)
	}
	if st := verified.Case.DeliveryState["chan_v"]; st.DesiredAction != "resolve" || st.LastActionAtMs != nowMs+5 {
		t.Fatalf("delivery state after verification = %+v", st)
	}
}

func TestCaseLifecycleTransitionBuildsChannelOutboxInTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()

	setup := func(hostID, caseID string, states map[string]models.CaseChannelDeliveryState) {
		t.Helper()
		mustHost(t, s, ws, hostID, hostID+"-host")
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: hostID + "-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("upsert host: %v", err)
		}
		c := makeCaseForReconcile(ws, hostID, caseID, "key-"+caseID)
		c.DeliveryState = states
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	}
	build := func(action string) func(models.Case, string) *models.DeliveryOutboxItem {
		return func(c models.Case, channelID string) *models.DeliveryOutboxItem {
			return &models.DeliveryOutboxItem{
				WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
				DedupeKey:   "case_alert:" + channelID + ":" + c.ID + ":" + action,
				PayloadJSON: `{"channel_id":"` + channelID + `","action":"` + action + `"}`,
			}
		}
	}

	setup("host_ack_tx", "case_ack_tx", map[string]models.CaseChannelDeliveryState{
		"chan_live": {DedupKey: "d1", Triggered: true},
	})
	if _, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_ack_tx", ExpectedCaseVersion: 1, Actor: "alice", NowMs: nowMs + 1,
		BuildChannelOutboxItem: build("acknowledge"),
	}); err != nil {
		t.Fatalf("ack case with builder: %v", err)
	}
	var dedupeKey, payloadJSON string
	if err := s.db.QueryRowContext(ctx,
		`SELECT dedupe_key, payload_json FROM delivery_outbox WHERE workspace_id = ? AND dedupe_key = ?`,
		ws, "case_alert:chan_live:case_ack_tx:acknowledge").Scan(&dedupeKey, &payloadJSON); err != nil {
		t.Fatalf("ack builder outbox missing: %v", err)
	}
	if !strings.Contains(payloadJSON, `"action":"acknowledge"`) {
		t.Fatalf("ack builder payload = %q", payloadJSON)
	}

	setup("host_res_tx", "case_res_tx", map[string]models.CaseChannelDeliveryState{
		"chan_live": {DedupKey: "d1", Triggered: true},
	})
	if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_res_tx", ExpectedCaseVersion: 1, Actor: "alice",
		Reason: "fixed", ResolutionKind: models.CaseResolutionManual, NowMs: nowMs + 2,
		BuildChannelOutboxItem: build("resolve"),
	}); err != nil {
		t.Fatalf("resolve case with builder: %v", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT dedupe_key, payload_json FROM delivery_outbox WHERE workspace_id = ? AND dedupe_key = ?`,
		ws, "case_alert:chan_live:case_res_tx:resolve").Scan(&dedupeKey, &payloadJSON); err != nil {
		t.Fatalf("resolve builder outbox missing: %v", err)
	}
	if !strings.Contains(payloadJSON, `"action":"resolve"`) {
		t.Fatalf("resolve builder payload = %q", payloadJSON)
	}

	setup("host_res_dedupe", "case_res_dedupe", map[string]models.CaseChannelDeliveryState{
		"chan_live": {DedupKey: "d1", Triggered: true},
	})
	dup := models.DeliveryOutboxItem{
		WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
		DedupeKey: "case_alert:chan_live:case_res_dedupe:resolve", PayloadJSON: `{"prebuilt":true}`,
	}
	if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_res_dedupe", ExpectedCaseVersion: 1, Actor: "alice",
		Reason: "fixed", ResolutionKind: models.CaseResolutionManual, NowMs: nowMs + 3,
		OutboxItems:            []models.DeliveryOutboxItem{dup},
		BuildChannelOutboxItem: build("resolve"),
	}); err != nil {
		t.Fatalf("resolve case with dedupe: %v", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM delivery_outbox WHERE workspace_id = ? AND dedupe_key = ?`,
		ws, "case_alert:chan_live:case_res_dedupe:resolve").Scan(&count); err != nil || count != 1 {
		t.Fatalf("deduped outbox count = %d, %v", count, err)
	}
}

func TestDeferDeliveryFencedRechecksMaintenanceWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	activeEndMs := nowMs + 2*60*60*1000
	for _, win := range []models.MaintenanceWindow{
		{ID: "mw_active", WorkspaceID: ws, Scope: models.MaintenanceScopeHost, HostID: "host_a", StartsMs: nowMs - 60000, EndsMs: activeEndMs, Reason: "maint", CreatedBy: "alice", CreatedMs: nowMs},
		{ID: "mw_cancelled", WorkspaceID: ws, Scope: models.MaintenanceScopeHost, HostID: "host_mw_cancelled", StartsMs: nowMs - 60000, EndsMs: nowMs + 29*24*60*60*1000, Reason: "maint", CreatedBy: "alice", CreatedMs: nowMs},
	} {
		if err := s.CreateMaintenanceWindow(ctx, win); err != nil {
			t.Fatalf("create maintenance window %s: %v", win.ID, err)
		}
	}
	if err := s.CancelMaintenanceWindow(ctx, ws, "mw_cancelled", now); err != nil {
		t.Fatalf("cancel maintenance window: %v", err)
	}
	for _, item := range []models.DeliveryOutboxItem{
		{ID: "dlv_mw_active", WorkspaceID: ws, Kind: models.DeliveryKindCaseOpened, DedupeKey: "opened:mw_active", PayloadJSON: `{"case_id":"case_a","host_id":"host_a"}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now},
		{ID: "dlv_mw_cancelled", WorkspaceID: ws, Kind: models.DeliveryKindCaseOpened, DedupeKey: "opened:mw_cancelled", PayloadJSON: `{"case_id":"case_b","host_id":"host_mw_cancelled"}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now},
	} {
		if _, err := s.EnqueueDelivery(ctx, item); err != nil {
			t.Fatalf("enqueue %s: %v", item.ID, err)
		}
	}
	claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, now, time.Minute, 10)
	if err != nil || len(claimed) != 2 {
		t.Fatalf("claim opened = %+v, %v", claimed, err)
	}
	thirtyDays := now.Add(30 * 24 * time.Hour)
	if err := s.DeferDeliveryFenced(ctx, "dlv_mw_active", 1, thirtyDays, now); err != nil {
		t.Fatalf("defer active window delivery: %v", err)
	}
	if err := s.DeferDeliveryFenced(ctx, "dlv_mw_cancelled", 1, thirtyDays, now); err != nil {
		t.Fatalf("defer cancelled window delivery: %v", err)
	}
	var activeNext, cancelledNext string
	if err := s.db.QueryRowContext(ctx, `SELECT next_attempt_at FROM delivery_outbox WHERE id = 'dlv_mw_active'`).Scan(&activeNext); err != nil {
		t.Fatalf("read active window deferred row: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT next_attempt_at FROM delivery_outbox WHERE id = 'dlv_mw_cancelled'`).Scan(&cancelledNext); err != nil {
		t.Fatalf("read cancelled window deferred row: %v", err)
	}
	if want := formatTime(time.UnixMilli(activeEndMs).UTC()); activeNext != want {
		t.Fatalf("active window next_attempt_at = %s, want %s", activeNext, want)
	}
	if want := formatTime(now); cancelledNext != want {
		t.Fatalf("cancelled window next_attempt_at = %s, want %s", cancelledNext, want)
	}
}

func TestDeferDeliveryFencedAndWakeDeferred(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	future := now.Add(2 * time.Hour)
	if err := s.CreateMaintenanceWindow(ctx, models.MaintenanceWindow{
		ID: "mw_defer", WorkspaceID: ws, Scope: models.MaintenanceScopeWorkspace,
		StartsMs: now.Add(-time.Minute).UnixMilli(), EndsMs: future.UnixMilli(),
		Reason: "maint", CreatedBy: "alice", CreatedMs: now.UnixMilli(),
	}); err != nil {
		t.Fatalf("create maintenance window: %v", err)
	}
	for _, item := range []models.DeliveryOutboxItem{
		{ID: "dlv_open", WorkspaceID: ws, Kind: models.DeliveryKindCaseOpened, DedupeKey: "opened:1", PayloadJSON: `{}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now},
		{ID: "dlv_wake_future", WorkspaceID: ws, Kind: models.DeliveryKindCaseWakeup, DedupeKey: "wake:1", PayloadJSON: `{}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: future},
	} {
		if _, err := s.EnqueueDelivery(ctx, item); err != nil {
			t.Fatalf("enqueue %s: %v", item.ID, err)
		}
	}
	claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, now, time.Minute, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != "dlv_open" || claimed[0].Attempts != 1 {
		t.Fatalf("claim opened = %+v, %v", claimed, err)
	}
	if err := s.DeferDeliveryFenced(ctx, "dlv_open", 1, future, now); err != nil {
		t.Fatalf("defer delivery: %v", err)
	}
	var status string
	var attempts, maxAttempts int
	var lease sql.NullString
	var nextAttempt string
	if err := s.db.QueryRowContext(ctx,
		`SELECT status, attempts, max_attempts, lease_until, next_attempt_at FROM delivery_outbox WHERE id = 'dlv_open'`).
		Scan(&status, &attempts, &maxAttempts, &lease, &nextAttempt); err != nil {
		t.Fatalf("read deferred row: %v", err)
	}
	if status != models.DeliveryStatusPending || attempts != 0 || lease.Valid || nextAttempt != formatTime(future) {
		t.Fatalf("deferred row = status=%s attempts=%d lease=%v next=%s", status, attempts, lease, nextAttempt)
	}
	if err := s.DeferDeliveryFenced(ctx, "dlv_open", 1, future, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("redefer pending err = %v, want ErrNotFound", err)
	}
	claimed, err = s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, now, time.Minute, 10)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("claimed deferred prematurely = %+v, %v", claimed, err)
	}
	if err := s.WakeDeferredDeliveriesByKind(ctx, ws, models.DeliveryKindCaseOpened, now); err != nil {
		t.Fatalf("wake deferred: %v", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT status, attempts, next_attempt_at FROM delivery_outbox WHERE id = 'dlv_open'`).
		Scan(&status, &attempts, &nextAttempt); err != nil {
		t.Fatalf("read woken row: %v", err)
	}
	if status != models.DeliveryStatusPending || attempts != 0 || nextAttempt != formatTime(now) {
		t.Fatalf("woken row = status=%s attempts=%d next=%s", status, attempts, nextAttempt)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT next_attempt_at FROM delivery_outbox WHERE id = 'dlv_wake_future'`).Scan(&nextAttempt); err != nil || nextAttempt != formatTime(future) {
		t.Fatalf("future wakeup next = %s, %v", nextAttempt, err)
	}
	claimed, err = s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, now, time.Minute, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != "dlv_open" || claimed[0].Attempts != 1 {
		t.Fatalf("claim woken = %+v, %v", claimed, err)
	}
	for i := 0; i < 10; i++ {
		if err := s.DeferDeliveryFenced(ctx, "dlv_open", 1, now, now); err != nil {
			t.Fatal(err)
		}
		claimed, err = s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, now, time.Minute, 10)
		if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 {
			t.Fatalf("cycle %d: %+v %v", i, claimed, err)
		}
	}
	if err := s.DeferDeliveryFenced(ctx, "dlv_open", 99, future, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("wrong attempts defer err = %v, want ErrNotFound", err)
	}
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID: "dlv_open_2", WorkspaceID: ws, Kind: models.DeliveryKindCaseOpened, DedupeKey: "opened:2",
		PayloadJSON: `{}`, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now,
	}); err != nil {
		t.Fatalf("enqueue second opened: %v", err)
	}
	claimed, err = s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, now, time.Minute, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != "dlv_open_2" || claimed[0].Attempts != 1 {
		t.Fatalf("claim second opened = %+v, %v", claimed, err)
	}
	if err := s.DeferDeliveryFenced(ctx, "dlv_open_2", 2, future, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("fenced wrong attempts err = %v, want ErrNotFound", err)
	}
	var secondStatus string
	if err := s.db.QueryRowContext(ctx, `SELECT status FROM delivery_outbox WHERE id = 'dlv_open_2'`).Scan(&secondStatus); err != nil || secondStatus != models.DeliveryStatusLeased {
		t.Fatalf("second opened status after wrong fence = %s, %v", secondStatus, err)
	}
}

func TestMintWakeupOAuthTokenAtomicStrictGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	wakeup, _, caseID := setupWakeupCaseEnv(t, s, ws, models.WakeupDelegatorSession, "usr_wakeup_delegator", "")
	token := func(id string) models.OAuthToken {
		return models.OAuthToken{ID: id, TokenHash: id + "-hash", ClientID: "vulnfrog-wakeup", WorkspaceID: ws, Scope: "read", ExpiresAt: now.Add(10 * time.Minute)}
	}
	base := store.WakeupTokenMintParams{
		WorkspaceID: ws, WakeupID: wakeup.ID, ExpectedUpdatedAt: wakeup.UpdatedAt,
		ExpectedURL: "https://hooks.example.com/case", CaseID: caseID, ExpectedCaseVersion: 1,
		TriggerFindingID: "fnd_wakeup", TriggerEvent: models.WakeupEventFindingOpened,
		Resource: "mcp://cases/" + caseID, Token: token("otok_guard_ok"), Now: now,
	}
	if err := s.MintWakeupOAuthTokenAtomic(ctx, base); err != nil {
		t.Fatalf("baseline mint: %v", err)
	}
	checkDenied := func(name string, mutate func(*store.WakeupTokenMintParams)) {
		t.Helper()
		params := base
		params.Token = token("otok_" + name)
		mutate(&params)
		if err := s.MintWakeupOAuthTokenAtomic(ctx, params); !errors.Is(err, store.ErrWakeupDelegationDenied) {
			t.Fatalf("%s err = %v, want ErrWakeupDelegationDenied", name, err)
		}
	}
	checkDenied("missing_url", func(p *store.WakeupTokenMintParams) { p.ExpectedURL = "" })
	checkDenied("missing_updated_at", func(p *store.WakeupTokenMintParams) { p.ExpectedUpdatedAt = time.Time{} })
	checkDenied("missing_trigger_finding", func(p *store.WakeupTokenMintParams) { p.TriggerFindingID = " " })
	checkDenied("missing_trigger_event", func(p *store.WakeupTokenMintParams) { p.TriggerEvent = "" })
	checkDenied("zero_case_version", func(p *store.WakeupTokenMintParams) { p.ExpectedCaseVersion = 0 })
	checkDenied("unsubscribed_event", func(p *store.WakeupTokenMintParams) { p.TriggerEvent = models.WakeupEventRuntimeDetection })
	checkDenied("unknown_finding", func(p *store.WakeupTokenMintParams) { p.TriggerFindingID = "fnd_missing" })

	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'suppressed' WHERE workspace_id = ? AND id = 'fnd_wakeup'`, ws); err != nil {
		t.Fatalf("suppress finding: %v", err)
	}
	checkDenied("suppressed_finding", func(*store.WakeupTokenMintParams) {})
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'resolved' WHERE workspace_id = ? AND id = 'fnd_wakeup'`, ws); err != nil {
		t.Fatalf("resolve finding: %v", err)
	}
	checkDenied("resolved_finding", func(*store.WakeupTokenMintParams) {})
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'open', severity = 'low' WHERE workspace_id = ? AND id = 'fnd_wakeup'`, ws); err != nil {
		t.Fatalf("downgrade finding: %v", err)
	}
	checkDenied("below_severity", func(*store.WakeupTokenMintParams) {})
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET severity = 'high' WHERE workspace_id = ? AND id = 'fnd_wakeup'`, ws); err != nil {
		t.Fatalf("restore finding severity: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE agent_wakeups SET enabled = 0 WHERE workspace_id = ? AND id = ?`, ws, wakeup.ID); err != nil {
		t.Fatalf("disable wakeup: %v", err)
	}
	checkDenied("disabled_wakeup", func(*store.WakeupTokenMintParams) {})
	if _, err := s.db.ExecContext(ctx, `UPDATE agent_wakeups SET enabled = 1, events_json = '["FINDING_OPENED"]' WHERE workspace_id = ? AND id = ?`, ws, wakeup.ID); err != nil {
		t.Fatalf("restore wakeup: %v", err)
	}
	params := base
	params.Token = token("otok_guard_ci")
	params.TriggerEvent = "finding_opened"
	if err := s.MintWakeupOAuthTokenAtomic(ctx, params); err != nil {
		t.Fatalf("case-insensitive subscribed event mint: %v", err)
	}
}

func TestNodePostureScorePersistsThroughAnalysisAndResolution(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "host_np_score"
	mustHost(t, s, ws, hostID, "np-score-host")
	now := time.Now().UTC().Truncate(time.Millisecond)
	facts := models.SnapshotFacts{
		CollectionMode: models.CollectionModeNodePosture,
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1},
			"ports":    {Status: models.CollectorStatusUnsupported},
			"firewall": {Status: models.CollectorStatusUnsupported},
			"ssh":      {Status: models.CollectorStatusUnsupported},
		},
	}
	updatedHost, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws,
		models.Host{ID: hostID, Hostname: "np-score-host"},
		models.Snapshot{ID: "snap_np_score", CollectedAt: now, CreatedAt: now, Facts: facts},
		nil, nil, nil, false, "", 0)
	if err != nil {
		t.Fatalf("accept node-posture snapshot: %v", err)
	}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, updatedHost.Revision, models.OriginSnapshot, "snap_np_score", false, false, nil, nil, now); err != nil {
		t.Fatalf("commit node-posture analysis: %v", err)
	}
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host after analysis: %v", err)
	}
	if host.PostureScore != 0 {
		t.Fatalf("node-posture analysis posture score = %d, want 0", host.PostureScore)
	}

	inserted, err := s.UpsertFindings(ctx, ws, hostID, []models.Finding{{
		Fingerprint: "fp-np-score", RuleID: "rule-np-score", Category: models.CategoryExposure,
		Severity: models.SeverityHigh, Title: "node posture finding",
	}}, now)
	if err != nil || len(inserted) != 1 {
		t.Fatalf("upsert finding for resolve = %+v, %v", inserted, err)
	}
	resolved, resolvedHost, err := s.ResolveFinding(ctx, ws, inserted[0].ID, now)
	if err != nil {
		t.Fatalf("resolve finding: %v", err)
	}
	if resolved.Status != models.FindingStatusResolved || resolvedHost == nil || resolvedHost.PostureScore != 0 {
		t.Fatalf("node-posture resolve outcome = finding %+v host %+v", resolved, resolvedHost)
	}
	stored, err := s.GetHost(ctx, ws, hostID)
	if err != nil || stored.PostureScore != 0 {
		t.Fatalf("node-posture stored posture after resolve = %+v, %v", stored, err)
	}
}

func TestCompleteNodePostureUsesPersistedCollectorReports(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "host_np_complete"
	mustHost(t, s, ws, hostID, "np-complete-host")
	now := time.Now().UTC().Truncate(time.Millisecond)
	reports := map[string]models.CollectorReport{}
	for _, name := range []string{"packages", "ports", "firewall", "ssh", "compliance"} {
		reports[name] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: 1}
	}
	facts := models.SnapshotFacts{
		CollectionMode:   models.CollectionModeNodePosture,
		CollectorReports: reports,
	}
	updatedHost, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws,
		models.Host{ID: hostID, Hostname: "np-complete-host"},
		models.Snapshot{ID: "snap_np_complete", CollectedAt: now, CreatedAt: now, Facts: facts},
		nil, nil, nil, false, "", 0)
	if err != nil {
		t.Fatalf("accept node-posture snapshot: %v", err)
	}
	findings := []models.Finding{{
		Fingerprint: "fp-np-complete", RuleID: "rule-np-complete",
		Category: models.CategoryExposure, Severity: models.SeverityHigh, Title: "node posture finding",
	}}
	if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, updatedHost.Revision, models.OriginSnapshot, "snap_np_complete", false, false, findings, nil, now); err != nil {
		t.Fatalf("commit complete node-posture analysis: %v", err)
	}
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host after analysis: %v", err)
	}
	if host.PostureScore <= 0 || host.PostureScore >= 100 {
		t.Fatalf("complete node-posture score = %d, want 1..99", host.PostureScore)
	}
}

func TestCountPendingDeliveriesByKind(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC()
	items := []models.DeliveryOutboxItem{
		{ID: "dlv_count_p1", WorkspaceID: ws, Kind: models.DeliveryKindAudit, DedupeKey: "audit:1", PayloadJSON: "{}", Status: models.DeliveryStatusPending},
		{ID: "dlv_count_p2", WorkspaceID: ws, Kind: models.DeliveryKindAudit, DedupeKey: "audit:2", PayloadJSON: "{}", Status: models.DeliveryStatusPending},
		{ID: "dlv_count_l1", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert, DedupeKey: "alert:1", PayloadJSON: "{}", Status: models.DeliveryStatusLeased},
		{ID: "dlv_count_d1", WorkspaceID: ws, Kind: models.DeliveryKindAudit, DedupeKey: "audit:3", PayloadJSON: "{}", Status: models.DeliveryStatusDelivered},
		{ID: "dlv_count_dl1", WorkspaceID: ws, Kind: models.DeliveryKindWakeup, DedupeKey: "wakeup:1", PayloadJSON: "{}", Status: models.DeliveryStatusDeadLetter},
	}
	for _, item := range items {
		item.CreatedAt, item.UpdatedAt, item.NextAttemptAt = now, now, now
		inserted, err := s.EnqueueDelivery(ctx, item)
		if err != nil || !inserted {
			t.Fatalf("enqueue %s = %t, %v", item.ID, inserted, err)
		}
	}
	counts, err := s.CountPendingDeliveriesByKind(ctx)
	if err != nil {
		t.Fatalf("CountPendingDeliveriesByKind: %v", err)
	}
	want := map[string]int{models.DeliveryKindAudit: 2, models.DeliveryKindCaseAlert: 1}
	if len(counts) != len(want) {
		t.Fatalf("pending delivery counts = %v, want %v", counts, want)
	}
	for kind, n := range want {
		if counts[kind] != n {
			t.Fatalf("pending delivery counts = %v, want %v", counts, want)
		}
	}
}

func insertCaseTestRow(t *testing.T, s *SQLiteStore, ws, hostID, caseID, keySeed, state string, episode int, updatedMs int64, acceptedUntilMs, closedMs *int64) {
	t.Helper()
	if _, err := s.db.ExecContext(context.Background(),
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash, created_ms, updated_ms, last_seen_ms, accepted_until_ms, closed_ms, delivery_state_json, open_notified, open_notified_severity)
		 VALUES(?, ?, ?, ?, ?, 'fallback', '{}', ?, 'high', 1, ?, ?, ?, ?, ?, ?, '{}', 0, '')`,
		ws, caseID, hostID, caseTestHash(keySeed), episode, state, caseTestHash("member-"+caseID),
		updatedMs, updatedMs, updatedMs, nullableInt64Ptr(acceptedUntilMs), nullableInt64Ptr(closedMs)); err != nil {
		t.Fatalf("insert case %s: %v", caseID, err)
	}
}

func TestCaseBatchLoaders(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	const hostID = "host_batch"
	const otherHost = "host_batch_other"
	mustHost(t, s, ws, hostID, "batch-host")
	mustHost(t, s, ws, otherHost, "batch-other-host")
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	for _, f := range []models.Finding{
		{ID: "fnd_b1", Fingerprint: "fp_b1", RuleID: "rule_b1", Category: models.CategoryTLS, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "b1"},
		{ID: "fnd_b2", Fingerprint: "fp_b2", RuleID: "rule_b2", Category: models.CategoryTLS, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "b2"},
		{ID: "fnd_b3", Fingerprint: "fp_b3", RuleID: "rule_b3", Category: models.CategoryTLS, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "b3"},
		{ID: "fnd_exp", Fingerprint: "fp_exp", RuleID: "rule_exp", Category: models.CategoryTLS, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "exp"},
	} {
		f.WorkspaceID = ws
		f.HostID = hostID
		f.FirstSeenAt = now
		f.LastSeenAt = now
		if err := insertFinding(ctx, s.db, f); err != nil {
			t.Fatalf("insert finding %s: %v", f.ID, err)
		}
	}
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: hostID, Fingerprint: "fp_b1", Reason: "expired", ExpiresAt: &past, CreatedAt: now}); err != nil {
		t.Fatalf("upsert expired suppression: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'suppressed' WHERE workspace_id = ? AND id = 'fnd_b1'`, ws); err != nil {
		t.Fatalf("force suppressed fnd_b1: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: hostID, Fingerprint: "fp_b2", Reason: "active", ExpiresAt: &future, CreatedAt: now}); err != nil {
		t.Fatalf("upsert active suppression: %v", err)
	}
	found, err := s.GetFindingsByIDs(ctx, ws, []string{" fnd_b1 ", "fnd_b1", "fnd_b2", "fnd_missing", "", "   "})
	if err != nil || len(found) != 2 {
		t.Fatalf("GetFindingsByIDs = %+v, %v; want 2 findings", found, err)
	}
	f1, ok := found["fnd_b1"]
	if !ok || f1.Status != models.FindingStatusOpen || f1.Suppression != nil {
		t.Fatalf("fnd_b1 after expiry = %+v, present=%t; want open without suppression", f1, ok)
	}
	f2, ok := found["fnd_b2"]
	if !ok || f2.Status != models.FindingStatusSuppressed || f2.Suppression == nil || f2.Suppression.ID == "" {
		t.Fatalf("fnd_b2 = %+v, present=%t; want suppressed with suppression", f2, ok)
	}
	if _, ok := found["fnd_missing"]; ok {
		t.Fatal("missing finding should be absent")
	}
	var status string
	if err := s.db.QueryRowContext(ctx, `SELECT status FROM findings WHERE workspace_id = ? AND id = 'fnd_b1'`, ws).Scan(&status); err != nil || status != string(models.FindingStatusOpen) {
		t.Fatalf("stored fnd_b1 status = %q, %v; want open", status, err)
	}
	emptyFindings, err := s.GetFindingsByIDs(ctx, ws, nil)
	if err != nil || emptyFindings == nil || len(emptyFindings) != 0 {
		t.Fatalf("empty GetFindingsByIDs = %+v, %v", emptyFindings, err)
	}
	manyIDs := make([]string, 0, 505)
	for i := 0; i < 504; i++ {
		manyIDs = append(manyIDs, fmt.Sprintf("fnd_missing_%03d", i))
	}
	manyIDs = append(manyIDs, "fnd_b3")
	chunkedFindings, err := s.GetFindingsByIDs(ctx, ws, manyIDs)
	if err != nil || len(chunkedFindings) != 1 {
		t.Fatalf("chunked GetFindingsByIDs = %d findings, %v; want 1", len(chunkedFindings), err)
	}
	if _, ok := chunkedFindings["fnd_b3"]; !ok {
		t.Fatal("chunked GetFindingsByIDs missing fnd_b3")
	}

	oldClosed := nowMs - 1000
	insertCaseTestRow(t, s, ws, hostID, "case_batch_old", "keyA", "closed", 1, nowMs, nil, &oldClosed)
	insertCaseTestRow(t, s, ws, hostID, "case_batch_1", "keyA", "open", 3, nowMs, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_batch_2", "keyB", "open", 1, nowMs, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_batch_3", "keyC", "open", 1, nowMs, nil, nil)
	insertCaseTestRow(t, s, ws, otherHost, "case_batch_other", "keyD", "open", 5, nowMs, nil, nil)
	episodes, err := s.ListHostCaseMaxEpisodes(ctx, ws, hostID)
	if err != nil || len(episodes) != 3 {
		t.Fatalf("ListHostCaseMaxEpisodes = %v, %v; want 3 entries", episodes, err)
	}
	if episodes[hex.EncodeToString(caseTestHash("keyA"))] != 3 ||
		episodes[hex.EncodeToString(caseTestHash("keyB"))] != 1 ||
		episodes[hex.EncodeToString(caseTestHash("keyC"))] != 1 {
		t.Fatalf("ListHostCaseMaxEpisodes = %v", episodes)
	}
	otherEpisodes, err := s.ListHostCaseMaxEpisodes(ctx, ws, otherHost)
	if err != nil || len(otherEpisodes) != 1 || otherEpisodes[hex.EncodeToString(caseTestHash("keyD"))] != 5 {
		t.Fatalf("other host ListHostCaseMaxEpisodes = %v, %v", otherEpisodes, err)
	}
	noneEpisodes, err := s.ListHostCaseMaxEpisodes(ctx, ws, "host_missing_episodes")
	if err != nil || len(noneEpisodes) != 0 {
		t.Fatalf("missing host ListHostCaseMaxEpisodes = %v, %v", noneEpisodes, err)
	}

	insertCaseFinding := func(caseID, findingID, fingerprint, ruleID, category string, firstSeen int64, active int) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ws, caseID, findingID, fingerprint, ruleID, category, caseTestHash("target-"+caseID+"-"+findingID), firstSeen, firstSeen+10, active); err != nil {
			t.Fatalf("insert case finding %s/%s: %v", caseID, findingID, err)
		}
	}
	insertCaseFinding("case_batch_1", "fnd_b2", "fp_b2", "rule_b2", string(models.CategoryCVE), 100, 1)
	insertCaseFinding("case_batch_1", "fnd_b1", "fp_b1", "rule_b1", string(models.CategoryCVE), 100, 1)
	insertCaseFinding("case_batch_1", "fnd_b3", "fp_b3", "rule_b3", string(models.CategoryCVE), 300, 0)
	insertCaseFinding("case_batch_2", "fnd_b4", "fp_b4", "rule_b4", string(models.CategoryTLS), 150, 1)
	insertCaseFinding("case_batch_3", "fnd_b3", "fp_b3", "rule_b3", string(models.CategoryCVE), 75, 1)

	activeCases, err := s.ListCaseFindingsByCaseIDs(ctx, ws, []string{" case_batch_1 ", "case_batch_1", "case_batch_2", "case_missing", "", "  "}, true)
	if err != nil || len(activeCases) != 2 {
		t.Fatalf("ListCaseFindingsByCaseIDs active = %+v, %v; want 2 cases", activeCases, err)
	}
	if got := activeCases["case_batch_1"]; len(got) != 2 || got[0].FindingID != "fnd_b1" || got[1].FindingID != "fnd_b2" || !got[0].Active || !got[1].Active {
		t.Fatalf("case_batch_1 active findings = %+v", got)
	}
	if got := activeCases["case_batch_2"]; len(got) != 1 || got[0].FindingID != "fnd_b4" || !got[0].Active {
		t.Fatalf("case_batch_2 active findings = %+v", got)
	}
	if _, ok := activeCases["case_missing"]; ok {
		t.Fatal("missing case should be absent from active map")
	}
	allCases, err := s.ListCaseFindingsByCaseIDs(ctx, ws, []string{"case_batch_1", "case_batch_2"}, false)
	if err != nil || len(allCases) != 2 {
		t.Fatalf("ListCaseFindingsByCaseIDs all = %+v, %v", allCases, err)
	}
	if got := allCases["case_batch_1"]; len(got) != 3 || got[0].FindingID != "fnd_b1" || got[1].FindingID != "fnd_b2" || got[2].FindingID != "fnd_b3" || got[2].Active {
		t.Fatalf("case_batch_1 all findings = %+v", got)
	}
	emptyCaseFindings, err := s.ListCaseFindingsByCaseIDs(ctx, ws, nil, true)
	if err != nil || emptyCaseFindings == nil || len(emptyCaseFindings) != 0 {
		t.Fatalf("empty ListCaseFindingsByCaseIDs = %+v, %v", emptyCaseFindings, err)
	}
	manyCaseIDs := make([]string, 0, 505)
	for i := 0; i < 504; i++ {
		manyCaseIDs = append(manyCaseIDs, fmt.Sprintf("case_missing_%03d", i))
	}
	manyCaseIDs = append(manyCaseIDs, "case_batch_2")
	chunkedCases, err := s.ListCaseFindingsByCaseIDs(ctx, ws, manyCaseIDs, true)
	if err != nil || len(chunkedCases) != 1 || len(chunkedCases["case_batch_2"]) != 1 {
		t.Fatalf("chunked ListCaseFindingsByCaseIDs = %+v, %v", chunkedCases, err)
	}

	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: hostID, Fingerprint: "fp_exp", Reason: "expired", ExpiresAt: &past, CreatedAt: now}); err != nil {
		t.Fatalf("upsert expiry suppression: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'suppressed' WHERE workspace_id = ? AND id = 'fnd_exp'`, ws); err != nil {
		t.Fatalf("force suppressed fnd_exp: %v", err)
	}
	cats, err := s.ListCaseFindingCategories(ctx, ws, []string{"case_batch_1", "case_batch_2", "case_batch_3", "case_missing"})
	if err != nil || len(cats) != 3 {
		t.Fatalf("ListCaseFindingCategories = %+v, %v; want 3 cases", cats, err)
	}
	c1Cats := cats["case_batch_1"]
	if len(c1Cats) != 3 ||
		c1Cats[0].FindingID != "fnd_b1" || !c1Cats[0].Active || c1Cats[0].LinkCategory != models.CategoryCVE || !c1Cats[0].FindingExists || c1Cats[0].FindingCategory != models.CategoryTLS ||
		c1Cats[1].FindingID != "fnd_b2" || !c1Cats[1].Active || c1Cats[1].LinkCategory != models.CategoryCVE || !c1Cats[1].FindingExists || c1Cats[1].FindingCategory != models.CategoryTLS ||
		c1Cats[2].FindingID != "fnd_b3" || c1Cats[2].Active || c1Cats[2].LinkCategory != models.CategoryCVE || !c1Cats[2].FindingExists || c1Cats[2].FindingCategory != models.CategoryTLS {
		t.Fatalf("case_batch_1 categories = %+v", c1Cats)
	}
	if c2Cats := cats["case_batch_2"]; len(c2Cats) != 1 || c2Cats[0].FindingID != "fnd_b4" || !c2Cats[0].Active ||
		c2Cats[0].LinkCategory != models.CategoryTLS || c2Cats[0].FindingExists || c2Cats[0].FindingCategory != "" {
		t.Fatalf("case_batch_2 categories = %+v", c2Cats)
	}
	if c3Cats := cats["case_batch_3"]; len(c3Cats) != 1 || c3Cats[0].FindingID != "fnd_b3" || !c3Cats[0].Active || !c3Cats[0].FindingExists || c3Cats[0].FindingCategory != models.CategoryTLS {
		t.Fatalf("case_batch_3 categories = %+v", c3Cats)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT status FROM findings WHERE workspace_id = ? AND id = 'fnd_exp'`, ws).Scan(&status); err != nil || status != string(models.FindingStatusOpen) {
		t.Fatalf("stored fnd_exp status after categories load = %q, %v; want open", status, err)
	}
	emptyCats, err := s.ListCaseFindingCategories(ctx, ws, nil)
	if err != nil || emptyCats == nil || len(emptyCats) != 0 {
		t.Fatalf("empty ListCaseFindingCategories = %+v, %v", emptyCats, err)
	}
	manyCatsIDs := make([]string, 0, 505)
	for i := 0; i < 504; i++ {
		manyCatsIDs = append(manyCatsIDs, fmt.Sprintf("case_missing_cat_%03d", i))
	}
	manyCatsIDs = append(manyCatsIDs, "case_batch_1")
	chunkedCats, err := s.ListCaseFindingCategories(ctx, ws, manyCatsIDs)
	if err != nil || len(chunkedCats) != 1 || len(chunkedCats["case_batch_1"]) != 3 {
		t.Fatalf("chunked ListCaseFindingCategories = %+v, %v", chunkedCats, err)
	}

	insertCaseChange := func(id, caseID string) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO case_changes(workspace_id, id, case_id, idempotency_key, request_hash, kind, repository_ref, change_ref, commit_digest, phase, actor_kind, actor_id, created_ms)
			 VALUES(?, ?, ?, ?, ?, 'commit', 'repo', 'ref', 'sha1:abc', 'proposed', 'user', 'alice', ?)`,
			ws, id, caseID, "idem-"+id, caseTestHash("req-"+id), nowMs); err != nil {
			t.Fatalf("insert case change %s: %v", id, err)
		}
	}
	insertCaseChange("chg_b1", "case_batch_1")
	insertCaseChange("chg_b2", "case_batch_2")
	changes, err := s.GetCaseChangesByIDs(ctx, ws, []string{" chg_b1 ", "chg_b1", "chg_b2", "chg_missing", ""})
	if err != nil || len(changes) != 2 {
		t.Fatalf("GetCaseChangesByIDs = %+v, %v; want 2 changes", changes, err)
	}
	if ch, ok := changes["chg_b1"]; !ok || ch.CaseID != "case_batch_1" || ch.Kind != models.CaseChangeKindCommit || ch.Phase != models.CaseChangePhaseProposed || ch.CreatedMs != nowMs {
		t.Fatalf("chg_b1 = %+v, present=%t", ch, ok)
	}
	if _, ok := changes["chg_b2"]; !ok {
		t.Fatal("GetCaseChangesByIDs missing chg_b2")
	}
	if _, ok := changes["chg_missing"]; ok {
		t.Fatal("missing change should be absent")
	}
	emptyChanges, err := s.GetCaseChangesByIDs(ctx, ws, nil)
	if err != nil || emptyChanges == nil || len(emptyChanges) != 0 {
		t.Fatalf("empty GetCaseChangesByIDs = %+v, %v", emptyChanges, err)
	}
	otherChanges, err := s.GetCaseChangesByIDs(ctx, "ws_other", []string{"chg_b1"})
	if err != nil || len(otherChanges) != 0 {
		t.Fatalf("other workspace GetCaseChangesByIDs = %+v, %v", otherChanges, err)
	}
	manyChangeIDs := make([]string, 0, 505)
	for i := 0; i < 504; i++ {
		manyChangeIDs = append(manyChangeIDs, fmt.Sprintf("chg_missing_%03d", i))
	}
	manyChangeIDs = append(manyChangeIDs, "chg_b2")
	chunkedChanges, err := s.GetCaseChangesByIDs(ctx, ws, manyChangeIDs)
	if err != nil || len(chunkedChanges) != 1 {
		t.Fatalf("chunked GetCaseChangesByIDs = %+v, %v", chunkedChanges, err)
	}
	if _, ok := chunkedChanges["chg_b2"]; !ok {
		t.Fatal("chunked GetCaseChangesByIDs missing chg_b2")
	}
}

func TestCaseFindingCategoriesPreserveFindingExistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	const hostID = "host_cat_presence"
	mustHost(t, s, ws, hostID, "cat-presence-host")
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	insertCaseTestRow(t, s, ws, hostID, "case_cat_presence", "cat-presence", "open", 1, nowMs, nil, nil)
	for _, f := range []models.Finding{
		{ID: "fnd_cat_empty", Fingerprint: "fp_cat_empty", RuleID: "rule_cat_empty", Category: "", Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "empty category", FirstSeenAt: now, LastSeenAt: now},
		{ID: "fnd_cat_tls", Fingerprint: "fp_cat_tls", RuleID: "rule_cat_tls", Category: models.CategoryTLS, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "tls", FirstSeenAt: now, LastSeenAt: now},
	} {
		f.WorkspaceID = ws
		f.HostID = hostID
		if err := insertFinding(ctx, s.db, f); err != nil {
			t.Fatalf("insert finding %s: %v", f.ID, err)
		}
	}
	for i, findingID := range []string{"fnd_cat_empty", "fnd_cat_missing", "fnd_cat_tls"} {
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
			 VALUES(?, 'case_cat_presence', ?, ?, ?, 'cve', ?, ?, ?, 1)`,
			ws, findingID, "fp-"+findingID, "rule-"+findingID, caseTestHash("target-cat-"+findingID), int64(100+i), nowMs); err != nil {
			t.Fatalf("insert case finding %s: %v", findingID, err)
		}
	}
	cats, err := s.ListCaseFindingCategories(ctx, ws, []string{"case_cat_presence"})
	if err != nil {
		t.Fatalf("ListCaseFindingCategories: %v", err)
	}
	got := cats["case_cat_presence"]
	if len(got) != 3 {
		t.Fatalf("categories = %+v, want 3", got)
	}
	if !got[0].FindingExists || got[0].FindingID != "fnd_cat_empty" || got[0].FindingCategory != "" {
		t.Fatalf("existing finding with empty category = %+v", got[0])
	}
	if got[1].FindingExists || got[1].FindingID != "fnd_cat_missing" || got[1].FindingCategory != "" {
		t.Fatalf("missing finding = %+v", got[1])
	}
	if !got[2].FindingExists || got[2].FindingID != "fnd_cat_tls" || got[2].FindingCategory != models.CategoryTLS {
		t.Fatalf("existing tls finding = %+v", got[2])
	}
}

func TestCaseAndProofCursorPaginationWithTies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	const hostID = "host_cursor_ties"
	mustHost(t, s, ws, hostID, "cursor-ties-host")
	insertCaseTestRow(t, s, ws, hostID, "case_c_1", "k1", "open", 1, 200, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_c_2", "k2", "open", 1, 200, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_c_3", "k3", "open", 1, 100, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_c_4", "k4", "open", 1, 300, nil, nil)
	caseIDs := func(cases []models.Case) []string {
		out := make([]string, 0, len(cases))
		for _, c := range cases {
			out = append(out, c.ID)
		}
		return out
	}
	page1, err := s.ListCases(ctx, ws, store.CaseFilter{Limit: 2})
	if err != nil || strings.Join(caseIDs(page1), ",") != "case_c_4,case_c_1" {
		t.Fatalf("case page 1 = %v, %v; want [case_c_4 case_c_1]", caseIDs(page1), err)
	}
	page2, err := s.ListCases(ctx, ws, store.CaseFilter{Limit: 2, Cursor: page1[1].ID})
	if err != nil || strings.Join(caseIDs(page2), ",") != "case_c_2,case_c_3" {
		t.Fatalf("case page 2 = %v, %v; want [case_c_2 case_c_3]", caseIDs(page2), err)
	}
	page3, err := s.ListCases(ctx, ws, store.CaseFilter{Limit: 2, Cursor: page2[1].ID})
	if err != nil || len(page3) != 0 {
		t.Fatalf("case page 3 = %v, %v; want empty", caseIDs(page3), err)
	}
	missingCursor, err := s.ListCases(ctx, ws, store.CaseFilter{Limit: 2, Cursor: "case_missing"})
	if err != nil || len(missingCursor) != 0 {
		t.Fatalf("missing cursor page = %v, %v; want empty", caseIDs(missingCursor), err)
	}

	insertCaseTestRow(t, s, ws, hostID, "case_proof_ties", "kproof", "open", 1, 500, nil, nil)
	verifiedByID := map[string]int64{"prf_a": 100, "prf_b": 100, "prf_c": 50, "prf_d": 200}
	for _, id := range []string{"prf_a", "prf_b", "prf_c", "prf_d"} {
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO case_proofs(workspace_id, id, case_id, change_id, snapshot_id, host_revision, predicate_version,
			 verifier_version, observed_ms, verified_ms, member_hash, evidence_hash, payload_json, payload_hash,
			 signature_der, signing_key_id, governance_event_id, governance_seq, governance_entry_hash)
			 VALUES(?, ?, 'case_proof_ties', 'chg_ties', ?, 1, 1, 'v1', ?, ?, ?, ?, '{}', ?, ?, 'key-1', ?, 1, ?)`,
			ws, id, "snap_"+id, verifiedByID[id], verifiedByID[id],
			caseTestHash("m-"+id), caseTestHash("e-"+id), caseTestHash("p-"+id), []byte("sig"), "aud_"+id, caseTestHash("g-"+id)); err != nil {
			t.Fatalf("insert proof %s: %v", id, err)
		}
	}
	proofIDs := func(proofs []models.CaseProof) []string {
		out := make([]string, 0, len(proofs))
		for _, p := range proofs {
			out = append(out, p.ID)
		}
		return out
	}
	proofPage1, err := s.ListWorkspaceVerifiedProofsPage(ctx, ws, 0, "", 2)
	if err != nil || strings.Join(proofIDs(proofPage1), ",") != "prf_d,prf_b" {
		t.Fatalf("proof page 1 = %v, %v; want [prf_d prf_b]", proofIDs(proofPage1), err)
	}
	proofPage2, err := s.ListWorkspaceVerifiedProofsPage(ctx, ws, 100, "prf_b", 2)
	if err != nil || strings.Join(proofIDs(proofPage2), ",") != "prf_a,prf_c" {
		t.Fatalf("proof page 2 = %v, %v; want [prf_a prf_c]", proofIDs(proofPage2), err)
	}
	proofPage3, err := s.ListWorkspaceVerifiedProofsPage(ctx, ws, 50, "prf_c", 2)
	if err != nil || len(proofPage3) != 0 {
		t.Fatalf("proof page 3 = %v, %v; want empty", proofIDs(proofPage3), err)
	}
	legacy, err := s.ListWorkspaceVerifiedProofs(ctx, ws, 10)
	if err != nil || strings.Join(proofIDs(legacy), ",") != "prf_d,prf_a,prf_b,prf_c" {
		t.Fatalf("legacy proofs = %v, %v; want [prf_d prf_a prf_b prf_c]", proofIDs(legacy), err)
	}
}

func TestCaseCursorPaginationManyTimestampTies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	const hostID = "host_cursor_many_ties"
	mustHost(t, s, ws, hostID, "cursor-many-ties-host")
	const tied = 12
	insertCaseTestRow(t, s, ws, hostID, "case_many_new", "knew", "open", 1, 300, nil, nil)
	for i := 0; i < tied; i++ {
		id := fmt.Sprintf("case_many_tie_%02d", i)
		insertCaseTestRow(t, s, ws, hostID, id, "ktie-"+id, "open", 1, 200, nil, nil)
	}
	insertCaseTestRow(t, s, ws, hostID, "case_many_old_a", "kold-a", "open", 1, 100, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_many_old_b", "kold-b", "open", 1, 100, nil, nil)
	want := []string{"case_many_new"}
	for i := 0; i < tied; i++ {
		want = append(want, fmt.Sprintf("case_many_tie_%02d", i))
	}
	want = append(want, "case_many_old_a", "case_many_old_b")
	var got []string
	seen := map[string]bool{}
	cursor := ""
	for pages := 0; pages < 20; pages++ {
		page, err := s.ListCases(ctx, ws, store.CaseFilter{Limit: 4, Cursor: cursor})
		if err != nil {
			t.Fatalf("list cases page %d: %v", pages, err)
		}
		if len(page) == 0 {
			break
		}
		for _, c := range page {
			if seen[c.ID] {
				t.Fatalf("duplicate case %s across cursor pages", c.ID)
			}
			seen[c.ID] = true
			got = append(got, c.ID)
		}
		cursor = page[len(page)-1].ID
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tie pagination = %v, want %v", got, want)
	}
}

func TestListHostsWithPendingCasesAtAfterFiltersAndPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	for _, hid := range []string{"host_a_pending", "host_b_null", "host_c_expired", "host_d_both", "host_e_future"} {
		mustHost(t, s, ws, hid, hid+"-host")
	}
	for _, hid := range []string{"host_a_pending", "host_d_both"} {
		if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_pending = 1 WHERE workspace_id = ? AND id = ?`, ws, hid); err != nil {
			t.Fatalf("mark pending %s: %v", hid, err)
		}
	}
	expiredUntil := nowMs - 100
	soonUntil := nowMs - 50
	futureUntil := nowMs + 1000
	insertCaseTestRow(t, s, ws, "host_b_null", "case_b_null", "pkey1", "accepted_risk", 1, nowMs, nil, nil)
	insertCaseTestRow(t, s, ws, "host_b_null", "case_b_exp", "pkey2", "accepted_risk", 1, nowMs, &soonUntil, nil)
	insertCaseTestRow(t, s, ws, "host_c_expired", "case_c_exp", "pkey3", "accepted_risk", 1, nowMs, &expiredUntil, nil)
	insertCaseTestRow(t, s, ws, "host_d_both", "case_d_null", "pkey4", "accepted_risk", 1, nowMs, nil, nil)
	insertCaseTestRow(t, s, ws, "host_e_future", "case_e_future", "pkey5", "accepted_risk", 1, nowMs, &futureUntil, nil)
	insertCaseTestRow(t, s, ws, "host_f_orphan", "case_f_orphan", "pkey6", "accepted_risk", 1, nowMs, nil, nil)

	all, err := s.ListHostsWithPendingCasesAtAfter(ctx, "", "", nowMs, 50)
	if err != nil || len(all) != 4 {
		t.Fatalf("pending hosts = %+v, %v; want 4", all, err)
	}
	wantIDs := []string{"host_a_pending", "host_b_null", "host_c_expired", "host_d_both"}
	pendingByID := map[string]bool{"host_a_pending": true, "host_b_null": false, "host_c_expired": false, "host_d_both": true}
	for i, st := range all {
		if st.HostID != wantIDs[i] || st.CasePending != pendingByID[st.HostID] {
			t.Fatalf("pending host %d = %+v, want %s pending=%t", i, st, wantIDs[i], pendingByID[wantIDs[i]])
		}
	}
	page1, err := s.ListHostsWithPendingCasesAtAfter(ctx, "", "", nowMs, 2)
	if err != nil || len(page1) != 2 || page1[0].HostID != "host_a_pending" || page1[1].HostID != "host_b_null" {
		t.Fatalf("pending page 1 = %+v, %v", page1, err)
	}
	page2, err := s.ListHostsWithPendingCasesAtAfter(ctx, page1[1].WorkspaceID, page1[1].HostID, nowMs, 2)
	if err != nil || len(page2) != 2 || page2[0].HostID != "host_c_expired" || page2[1].HostID != "host_d_both" {
		t.Fatalf("pending page 2 = %+v, %v", page2, err)
	}
	page3, err := s.ListHostsWithPendingCasesAtAfter(ctx, page2[1].WorkspaceID, page2[1].HostID, nowMs, 2)
	if err != nil || len(page3) != 0 {
		t.Fatalf("pending page 3 = %+v, %v; want empty", page3, err)
	}
}

func TestListHostsWithPendingCasesExpiredRiskPaginationAndFutureScan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	expiredUntil := nowMs - 1000
	futureUntil := nowMs + int64(time.Hour/time.Millisecond)
	mustHostWithPending := func(id string, pending bool) {
		mustHost(t, s, ws, id, id+"-host")
		if pending {
			if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_pending = 1 WHERE workspace_id = ? AND id = ?`, ws, id); err != nil {
				t.Fatalf("mark pending %s: %v", id, err)
			}
		}
	}
	var want []string
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("host_a_pending_%02d", i)
		mustHostWithPending(id, true)
		want = append(want, id)
	}
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("host_b_null_%02d", i)
		mustHostWithPending(id, false)
		insertCaseTestRow(t, s, ws, id, fmt.Sprintf("case_b_null_%02d_a", i), fmt.Sprintf("bnull-%02d-a", i), "accepted_risk", 1, nowMs, nil, nil)
		insertCaseTestRow(t, s, ws, id, fmt.Sprintf("case_b_null_%02d_b", i), fmt.Sprintf("bnull-%02d-b", i), "accepted_risk", 2, nowMs, nil, nil)
		want = append(want, id)
	}
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("host_c_expired_%02d", i)
		mustHostWithPending(id, false)
		insertCaseTestRow(t, s, ws, id, fmt.Sprintf("case_c_expired_%02d_a", i), fmt.Sprintf("cexp-%02d-a", i), "accepted_risk", 1, nowMs, &expiredUntil, nil)
		insertCaseTestRow(t, s, ws, id, fmt.Sprintf("case_c_expired_%02d_b", i), fmt.Sprintf("cexp-%02d-b", i), "accepted_risk", 2, nowMs, &expiredUntil, nil)
		want = append(want, id)
	}
	for i := 0; i < 80; i++ {
		id := fmt.Sprintf("host_d_future_%02d", i)
		mustHostWithPending(id, false)
		for j := 0; j < 3; j++ {
			insertCaseTestRow(t, s, ws, id, fmt.Sprintf("case_d_future_%02d_%d", i, j), fmt.Sprintf("dfuture-%02d-%d", i, j), "accepted_risk", j+1, nowMs, &futureUntil, nil)
		}
	}
	mustHostWithPending("host_e_closed", false)
	insertCaseTestRow(t, s, ws, "host_e_closed", "case_e_closed", "eclosed", "accepted_risk", 1, nowMs, &expiredUntil, &nowMs)
	insertCaseTestRow(t, s, ws, "host_f_orphan", "case_f_orphan", "forphan", "accepted_risk", 1, nowMs, &expiredUntil, nil)

	var got []string
	afterWS, afterHost := "", ""
	for pages := 0; pages < 20; pages++ {
		page, err := s.ListHostsWithPendingCasesAtAfter(ctx, afterWS, afterHost, nowMs, 2)
		if err != nil {
			t.Fatalf("pending expired-risk page %d: %v", pages, err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 2 {
			t.Fatalf("pending expired-risk page %d size = %d, want <= 2", pages, len(page))
		}
		for _, st := range page {
			got = append(got, st.HostID)
		}
		last := page[len(page)-1]
		afterWS, afterHost = last.WorkspaceID, last.HostID
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("expired-risk cursor pages = %v, want %v", got, want)
	}
	legacy, err := s.ListPendingCaseHosts(ctx, 50)
	if err != nil || len(legacy) != len(want) {
		t.Fatalf("legacy pending hosts = %d, %v; want %d", len(legacy), err, len(want))
	}
	for i, st := range legacy {
		if st.HostID != want[i] {
			t.Fatalf("legacy pending host %d = %+v, want %s", i, st, want[i])
		}
	}
	beforeExpiry, err := s.ListHostsWithPendingCasesAtAfter(ctx, "", "", nowMs-int64(2*time.Hour/time.Millisecond), 50)
	if err != nil || len(beforeExpiry) != 6 {
		t.Fatalf("pending hosts before expiry = %d (%+v), %v; want 6 non-expired hosts", len(beforeExpiry), beforeExpiry, err)
	}
}

func TestListHostsWithPendingCasesSparseAndDenseExpirationModes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	expiredUntil := nowMs - 1000
	futureUntil := nowMs + int64(time.Hour/time.Millisecond)

	t.Run("sparse", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		ws := models.DefaultWorkspaceID
		mustHost(t, s, ws, "host_a_expired_before", "expired-before-host")
		mustHost(t, s, ws, "host_z_expired_after", "expired-after-host")
		insertCaseTestRow(t, s, ws, "host_a_expired_before", "case_expired_before", "sparse-before", "accepted_risk", 1, nowMs, &expiredUntil, nil)
		insertCaseTestRow(t, s, ws, "host_z_expired_after", "case_expired_after", "sparse-after", "accepted_risk", 1, nowMs, &expiredUntil, nil)
		for i := 0; i < 50; i++ {
			hostID := fmt.Sprintf("host_b_future_%02d", i)
			mustHost(t, s, ws, hostID, hostID+"-host")
			for j := 0; j < 10; j++ {
				insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_future_%02d_%d", i, j), fmt.Sprintf("sparse-future-%02d-%d", i, j), "accepted_risk", j+1, nowMs, &futureUntil, nil)
			}
		}
		mode, err := s.pendingExpiredMode(ctx, nowMs, 2)
		if err != nil || mode != pendingExpiredSparse {
			t.Fatalf("pending expired mode = %v, %v; want sparse", mode, err)
		}
		all, err := s.ListHostsWithPendingCasesAtAfter(ctx, "", "", nowMs, 10)
		if err != nil || len(all) != 2 || all[0].HostID != "host_a_expired_before" || all[1].HostID != "host_z_expired_after" {
			t.Fatalf("sparse full list = %+v, %v", all, err)
		}
		afterBefore, err := s.ListHostsWithPendingCasesAtAfter(ctx, ws, "host_a_expired_before", nowMs, 10)
		if err != nil || len(afterBefore) != 1 || afterBefore[0].HostID != "host_z_expired_after" {
			t.Fatalf("sparse after before-cursor = %+v, %v", afterBefore, err)
		}
		var got []string
		afterWS, afterHost := "", ""
		for pages := 0; pages < 10; pages++ {
			page, err := s.ListHostsWithPendingCasesAtAfter(ctx, afterWS, afterHost, nowMs, 1)
			if err != nil {
				t.Fatalf("sparse page %d: %v", pages, err)
			}
			if len(page) == 0 {
				break
			}
			if len(page) > 1 {
				t.Fatalf("sparse page %d size = %d, want <= 1", pages, len(page))
			}
			got = append(got, page[0].HostID)
			afterWS, afterHost = page[0].WorkspaceID, page[0].HostID
		}
		if strings.Join(got, ",") != "host_a_expired_before,host_z_expired_after" {
			t.Fatalf("sparse cursor pages = %v", got)
		}
	})

	t.Run("dense", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		ws := models.DefaultWorkspaceID
		var want []string
		for i := 0; i < 160; i++ {
			hostID := fmt.Sprintf("host_d_expired_%03d", i)
			mustHost(t, s, ws, hostID, hostID+"-host")
			until := expiredUntil - int64(i)
			insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_d_expired_%03d_a", i), fmt.Sprintf("dense-%03d-a", i), "accepted_risk", 1, nowMs, &until, nil)
			insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_d_expired_%03d_b", i), fmt.Sprintf("dense-%03d-b", i), "accepted_risk", 2, nowMs, &until, nil)
			want = append(want, hostID)
		}
		for i := 0; i < 20; i++ {
			hostID := fmt.Sprintf("host_e_future_%02d", i)
			mustHost(t, s, ws, hostID, hostID+"-host")
			insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_e_future_%02d", i), fmt.Sprintf("dense-future-%02d", i), "accepted_risk", 1, nowMs, &futureUntil, nil)
		}
		mode, err := s.pendingExpiredMode(ctx, nowMs, 7)
		if err != nil || mode != pendingExpiredDense {
			t.Fatalf("pending expired mode = %v, %v; want dense", mode, err)
		}
		full, err := s.ListHostsWithPendingCasesAtAfter(ctx, "", "", nowMs, 1000)
		if err != nil || len(full) != len(want) {
			t.Fatalf("dense full list = %d rows, %v; want %d", len(full), err, len(want))
		}
		for i, st := range full {
			if st.HostID != want[i] {
				t.Fatalf("dense full host %d = %s, want %s", i, st.HostID, want[i])
			}
		}
		var got []string
		afterWS, afterHost := "", ""
		for pages := 0; pages < 100; pages++ {
			page, err := s.ListHostsWithPendingCasesAtAfter(ctx, afterWS, afterHost, nowMs, 7)
			if err != nil {
				t.Fatalf("dense page %d: %v", pages, err)
			}
			if len(page) == 0 {
				break
			}
			if len(page) > 7 {
				t.Fatalf("dense page %d size = %d, want <= 7", pages, len(page))
			}
			for _, st := range page {
				got = append(got, st.HostID)
			}
			last := page[len(page)-1]
			afterWS, afterHost = last.WorkspaceID, last.HostID
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("dense cursor pages = %v, want %v", got, want)
		}
	})
}

func TestListHostsWithPendingCasesDenseSkipsOrphanExpiredRisk(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	expiredUntil := nowMs - 1000
	const limit = 32
	for i := 0; i < 32; i++ {
		hostID := fmt.Sprintf("host_a_orphan_%02d", i)
		insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_a_orphan_%02d", i), fmt.Sprintf("orphan-%02d", i), "accepted_risk", 1, nowMs, &expiredUntil, nil)
	}
	var want []string
	for i := 0; i < 260; i++ {
		hostID := fmt.Sprintf("host_b_valid_%03d", i)
		mustHost(t, s, ws, hostID, hostID+"-host")
		insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_b_valid_%03d", i), fmt.Sprintf("valid-%03d", i), "accepted_risk", 1, nowMs, &expiredUntil, nil)
		want = append(want, hostID)
	}
	mode, err := s.pendingExpiredMode(ctx, nowMs, limit)
	if err != nil || mode != pendingExpiredDense {
		t.Fatalf("pending expired mode = %v, %v; want dense", mode, err)
	}
	direct, err := s.queryPendingCaseHosts(ctx, pendingCaseHostsQuery(false, pendingExpiredDense), pendingCaseHostsArgs(false, pendingExpiredDense, "", "", nowMs, limit)...)
	if err != nil || len(direct) != limit {
		t.Fatalf("dense query first page = %d rows, %v; want %d", len(direct), err, limit)
	}
	for i, st := range direct {
		if st.HostID != want[i] {
			t.Fatalf("dense query first page row %d = %s, want %s", i, st.HostID, want[i])
		}
	}
	var got []string
	afterWS, afterHost := "", ""
	for pages := 0; pages < 20; pages++ {
		page, err := s.ListHostsWithPendingCasesAtAfter(ctx, afterWS, afterHost, nowMs, limit)
		if err != nil {
			t.Fatalf("dense orphan page %d: %v", pages, err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > limit {
			t.Fatalf("dense orphan page %d size = %d, want <= %d", pages, len(page), limit)
		}
		for _, st := range page {
			got = append(got, st.HostID)
		}
		last := page[len(page)-1]
		afterWS, afterHost = last.WorkspaceID, last.HostID
	}
	if len(got) != len(want) {
		t.Fatalf("dense orphan pages = %d rows, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dense orphan host %d = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestListHostsWithPendingCasesDenseBoundsExpiredScanOnPendingPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	expiredUntil := nowMs - 1000
	futureUntil := nowMs + int64(time.Hour/time.Millisecond)
	const limit = 8
	const pendingCount = 40
	const futureCount = 1008
	const expiredCount = 260
	var want []string
	for i := 0; i < pendingCount; i++ {
		hostID := fmt.Sprintf("host_a_pending_%02d", i)
		mustHost(t, s, ws, hostID, hostID+"-host")
		if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET case_pending = 1 WHERE workspace_id = ? AND id = ?`, ws, hostID); err != nil {
			t.Fatalf("mark pending %s: %v", hostID, err)
		}
		want = append(want, hostID)
	}
	for i := 0; i < futureCount; i++ {
		hostID := fmt.Sprintf("host_b_future_%04d", i)
		mustHost(t, s, ws, hostID, hostID+"-host")
		insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_b_future_%04d", i), fmt.Sprintf("future-%04d", i), "accepted_risk", 1, nowMs, &futureUntil, nil)
	}
	for i := 0; i < expiredCount; i++ {
		hostID := fmt.Sprintf("host_c_expired_%03d", i)
		mustHost(t, s, ws, hostID, hostID+"-host")
		insertCaseTestRow(t, s, ws, hostID, fmt.Sprintf("case_c_expired_%03d", i), fmt.Sprintf("expired-%03d", i), "accepted_risk", 1, nowMs, &expiredUntil, nil)
		want = append(want, hostID)
	}
	mode, err := s.pendingExpiredMode(ctx, nowMs, limit)
	if err != nil || mode != pendingExpiredDense {
		t.Fatalf("pending expired mode = %v, %v; want dense", mode, err)
	}
	afterWS, afterHost := ws, fmt.Sprintf("host_a_pending_%02d", limit-1)
	baseQuery := pendingCaseHostsQuery(true, pendingExpiredNone)
	baseArgs := pendingCaseHostsArgs(true, pendingExpiredNone, afterWS, afterHost, nowMs, limit)
	base, err := s.queryPendingCaseHosts(ctx, baseQuery, baseArgs...)
	if err != nil || len(base) != limit {
		t.Fatalf("base pending page = %d rows, %v; want %d", len(base), err, limit)
	}
	boundedQuery, boundedArgs := selectPendingExpiredDenseQuery(true, base, afterWS, afterHost, nowMs, limit)
	for _, snippet := range []string{"(c.workspace_id, c.host_id) > (?, ?)", "(c.workspace_id, c.host_id) < (?, ?)"} {
		if !strings.Contains(boundedQuery, snippet) {
			t.Fatalf("production dense query missing %q: %s", snippet, boundedQuery)
		}
	}
	wantUpperHost := fmt.Sprintf("host_a_pending_%02d", limit*2-1)
	wantArgs := []any{nowMs, afterWS, afterHost, ws, wantUpperHost, limit}
	if !slices.Equal(boundedArgs, wantArgs) {
		t.Fatalf("production dense args = %v, want %v", boundedArgs, wantArgs)
	}
	bounded, err := s.queryPendingCaseHosts(ctx, boundedQuery, boundedArgs...)
	if err != nil || len(bounded) != 0 {
		t.Fatalf("bounded expired scan across future hosts = %d rows, %v; want 0", len(bounded), err)
	}
	unboundedQuery, unboundedArgs := selectPendingExpiredDenseQuery(true, base[:limit-1], afterWS, afterHost, nowMs, limit)
	if strings.Contains(unboundedQuery, "(c.workspace_id, c.host_id) < (?, ?)") {
		t.Fatalf("partial base page should not bound upper range: %s", unboundedQuery)
	}
	if !slices.Equal(unboundedArgs, []any{nowMs, afterWS, afterHost, limit}) {
		t.Fatalf("unbounded dense args = %v", unboundedArgs)
	}
	var got []string
	afterWS, afterHost = "", ""
	for pages := 0; pages < 60; pages++ {
		page, err := s.ListHostsWithPendingCasesAtAfter(ctx, afterWS, afterHost, nowMs, limit)
		if err != nil {
			t.Fatalf("dense future page %d: %v", pages, err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > limit {
			t.Fatalf("dense future page %d size = %d, want <= %d", pages, len(page), limit)
		}
		for _, st := range page {
			got = append(got, st.HostID)
		}
		last := page[len(page)-1]
		afterWS, afterHost = last.WorkspaceID, last.HostID
	}
	if len(got) != len(want) {
		t.Fatalf("dense future pages = %d rows, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dense future host %d = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestApplyHostCaseReconciliationBatchedFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	const hostID = "host_rec_batch"
	mustHost(t, s, ws, hostID, "rec-batch-host")
	c1 := makeCaseForReconcile(ws, hostID, "case_rec_a", "key-rec-a")
	c2 := makeCaseForReconcile(ws, hostID, "case_rec_b", "key-rec-b")
	initialFindings := []models.CaseFinding{
		{WorkspaceID: ws, CaseID: "case_rec_a", FindingID: "fnd_rec_00", Fingerprint: "fp-fnd_rec_00", RuleID: "rule-fnd_rec_00", Category: models.CategoryCVE, TargetHash: caseTestHash("target-fnd_rec_00"), FirstSeenMs: 1000, LastSeenMs: 1000, Active: true},
		{WorkspaceID: ws, CaseID: "case_rec_a", FindingID: "fnd_rec_01", Fingerprint: "fp-fnd_rec_01", RuleID: "rule-fnd_rec_01", Category: models.CategoryCVE, TargetHash: caseTestHash("target-fnd_rec_01"), FirstSeenMs: 2000, LastSeenMs: 2000, Active: true},
	}
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c1, c2}, map[string][]models.CaseFinding{"case_rec_a": initialFindings})
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	state, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host state: %v", err)
	}
	c1Update := c1
	c1Update.Version = 1
	c1Update.Severity = models.SeverityMedium
	c2Update := c2
	c2Update.Version = 1
	bigFindings := make([]models.CaseFinding, 0, 70)
	for i := 0; i < 70; i++ {
		fid := fmt.Sprintf("fnd_rec_%02d", i)
		firstSeen := int64(1000 + i)
		if fid == "fnd_rec_01" {
			firstSeen = 999999
		}
		cf := models.CaseFinding{
			WorkspaceID: ws, CaseID: "case_rec_a", FindingID: fid, Fingerprint: "fp-" + fid,
			RuleID: "rule-" + fid, Category: models.CategoryCVE, TargetHash: caseTestHash("target-" + fid),
			FirstSeenMs: firstSeen, LastSeenMs: firstSeen, Active: true,
		}
		if i == 1 {
			cf.EvidenceHash = caseTestHash("evidence-01")
		}
		bigFindings = append(bigFindings, cf)
	}
	c2Findings := []models.CaseFinding{{
		WorkspaceID: ws, CaseID: "case_rec_b", FindingID: "fnd_rec_00", Fingerprint: "fp-fnd_rec_00-moved",
		RuleID: "rule-fnd_rec_00-moved", Category: models.CategoryTLS, TargetHash: caseTestHash("target-moved-00"),
		FirstSeenMs: 3000, LastSeenMs: 3000, Active: true,
	}}
	for i := 70; i < 76; i++ {
		fid := fmt.Sprintf("fnd_rec_%02d", i)
		c2Findings = append(c2Findings, models.CaseFinding{
			WorkspaceID: ws, CaseID: "case_rec_b", FindingID: fid, Fingerprint: "fp-" + fid,
			RuleID: "rule-" + fid, Category: models.CategoryTLS, TargetHash: caseTestHash("target-" + fid),
			FirstSeenMs: 3000 + int64(i), LastSeenMs: 3000 + int64(i), Active: true,
		})
	}
	if err := s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:                ws,
		HostID:                     hostID,
		ExpectedCaseGeneration:     state.CaseGeneration,
		ExpectedHostRevision:       host.Revision,
		ExpectedSnapshotID:         state.VerificationSnapshotID,
		ExpectedActiveCaseVersions: map[string]int64{"case_rec_a": 1, "case_rec_b": 1},
		UpsertCases:                []models.Case{c1Update, c2Update},
		CaseFindings:               map[string][]models.CaseFinding{"case_rec_a": bigFindings, "case_rec_b": c2Findings},
	}); err != nil {
		t.Fatalf("batched reconciliation: %v", err)
	}
	findByID := func(list []models.CaseFinding, fid string) *models.CaseFinding {
		for i := range list {
			if list[i].FindingID == fid {
				return &list[i]
			}
		}
		return nil
	}
	activeMap, err := s.ListCaseFindingsByCaseIDs(ctx, ws, []string{"case_rec_a", "case_rec_b"}, true)
	if err != nil {
		t.Fatalf("list active findings: %v", err)
	}
	activeA := activeMap["case_rec_a"]
	activeB := activeMap["case_rec_b"]
	if len(activeA) != 69 || len(activeB) != 7 {
		t.Fatalf("active finding counts = a:%d b:%d, want 69/7", len(activeA), len(activeB))
	}
	if findByID(activeA, "fnd_rec_00") != nil {
		t.Fatal("fnd_rec_00 should have transferred off case_rec_a")
	}
	movedFrom := findByID(activeA, "fnd_rec_01")
	if movedFrom == nil || movedFrom.FirstSeenMs != 2000 || len(movedFrom.EvidenceHash) != 32 {
		t.Fatalf("fnd_rec_01 after update = %+v", movedFrom)
	}
	transferred := findByID(activeB, "fnd_rec_00")
	if transferred == nil || !transferred.Active || transferred.Fingerprint != "fp-fnd_rec_00-moved" ||
		transferred.RuleID != "rule-fnd_rec_00-moved" || transferred.Category != models.CategoryTLS || transferred.FirstSeenMs != 3000 {
		t.Fatalf("transferred fnd_rec_00 = %+v", transferred)
	}
	if findByID(activeB, "fnd_rec_75") == nil {
		t.Fatal("fnd_rec_75 missing from case_rec_b")
	}
	allMap, err := s.ListCaseFindingsByCaseIDs(ctx, ws, []string{"case_rec_a"}, false)
	if err != nil {
		t.Fatalf("list all case_rec_a findings: %v", err)
	}
	oldLink := findByID(allMap["case_rec_a"], "fnd_rec_00")
	if oldLink == nil || oldLink.Active || oldLink.Fingerprint != "fp-fnd_rec_00" || oldLink.FirstSeenMs != 1000 {
		t.Fatalf("historical fnd_rec_00 link = %+v", oldLink)
	}
	gotA, err := s.GetCase(ctx, ws, "case_rec_a")
	if err != nil || gotA.Version != 2 || gotA.Severity != models.SeverityMedium {
		t.Fatalf("case_rec_a after upsert = %+v, %v", gotA, err)
	}
	gotB, err := s.GetCase(ctx, ws, "case_rec_b")
	if err != nil || gotB.Version != 2 {
		t.Fatalf("case_rec_b after upsert = %+v, %v", gotB, err)
	}

	const otherHost = "host_rec_other"
	mustHost(t, s, ws, otherHost, "rec-other-host")
	cOther := makeCaseForReconcile(ws, otherHost, "case_rec_other", "key-rec-other")
	applyInitialReconcile(t, s, ws, otherHost, []models.Case{cOther}, nil)
	hostNow, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host for cross-host checks: %v", err)
	}
	stateNow, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host state for cross-host checks: %v", err)
	}
	call := func(update store.CaseReconcileHostUpdate) error {
		update.WorkspaceID = ws
		update.HostID = hostID
		update.ExpectedCaseGeneration = stateNow.CaseGeneration
		update.ExpectedHostRevision = hostNow.Revision
		update.ExpectedSnapshotID = stateNow.VerificationSnapshotID
		return s.ApplyHostCaseReconciliation(ctx, update)
	}
	crossID := makeCaseForReconcile(ws, hostID, "case_rec_other", "key-cross-new")
	crossID.Version = 0
	if err := call(store.CaseReconcileHostUpdate{UpsertCases: []models.Case{crossID}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("cross-host id collision err = %v, want ErrStaleCaseVersion", err)
	}
	crossKey := makeCaseForReconcile(ws, hostID, "case_rec_cross_key", "key-rec-other")
	crossKey.Version = 0
	if err := call(store.CaseReconcileHostUpdate{UpsertCases: []models.Case{crossKey}}); !errors.Is(err, store.ErrStaleCaseVersion) {
		t.Fatalf("cross-host key collision err = %v, want ErrStaleCaseVersion", err)
	}
}

func TestCommitCaseVerificationBatchedClosureFindingsAndPrecedence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	buildParams := func(fx *verifiableCaseFixture, signer caseTestSigner, closed []models.CaseProofClosureFinding) store.CommitCaseVerificationParams {
		return store.CommitCaseVerificationParams{
			WorkspaceID: ws, SigningPublicKey: &signer.priv.PublicKey, CaseID: fx.caseID,
			ExpectedCaseVersion: fx.deployed.Case.Version, ExpectedHostRev: fx.hostState.Revision,
			ExpectedSnapshotID: fx.snapshotID, ExpectedChangeID: fx.changeID,
			ExpectedCaseGeneration: fx.hostState.CaseGeneration, ExpectedEvidenceEpoch: fx.epoch,
			ExpectedMemberHash: fx.deployed.Case.MemberHash,
			Proof: buildSignedCaseProof(t, signedProofParams{
				signer: signer, workspaceID: ws, caseID: fx.caseID, changeID: fx.changeID, hostID: fx.hostID,
				snapshotID: fx.snapshotID, governanceEventID: "aud_" + fx.caseID, proofID: "prf_" + fx.caseID,
				hostRevision: fx.hostState.Revision, memberHash: fx.deployed.Case.MemberHash,
				evidenceHash: caseTestHash("evidence-" + fx.caseID), observedMs: fx.nowMs, verifiedMs: fx.nowMs,
				predicates: fx.predicates, closureFindings: closed,
			}),
			NowMs: fx.nowMs,
			GovernanceAudit: store.GovernanceAuditAppendParams{
				WorkspaceID: ws, EventID: "aud_" + fx.caseID, EventTimeMs: fx.nowMs,
				PayloadHash: caseTestHashArray("audit-" + fx.caseID), PayloadJSON: `{"event":"case.verified"}`,
			},
		}
	}
	t.Run("multi finding success", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		now := time.Now().UTC().Truncate(time.Millisecond)
		frozen := []models.FrozenPredicate{
			{ID: "pred-1", Family: "package", FindingID: "fnd_a"},
			{ID: "pred-2", Family: "package", FindingID: "fnd_b"},
			{ID: "pred-3", Family: "package", FindingID: "fnd_c"},
		}
		fx := setupVerifiableCaseFixture(t, s, ws, "host_ver_batch", "case_ver_batch", "chg_ver_batch", "snap_ver_batch", "epoch-ver-batch", now, frozen...)
		signer := newCaseTestSigner(t)
		res, err := s.CommitCaseVerification(ctx, buildParams(fx, signer, fx.closureFindings))
		if err != nil {
			t.Fatalf("commit multi-finding verification: %v", err)
		}
		if res.Case.State != models.CaseStateVerified || res.Case.Version != fx.deployed.Case.Version+1 || res.Case.ResolutionKind != models.CaseResolutionVerified {
			t.Fatalf("verified case = %+v", res.Case)
		}
		proofs, err := s.ListCaseProofs(ctx, ws, fx.caseID)
		if err != nil || len(proofs) != 1 {
			t.Fatalf("case proofs = %+v, %v", proofs, err)
		}
		var parsed []models.CaseProofClosureFinding
		if err := json.Unmarshal([]byte(proofs[0].ClosureFindingsJSON), &parsed); err != nil || len(parsed) != 3 {
			t.Fatalf("stored closure findings = %+v, %v", parsed, err)
		}
	})
	t.Run("closure error precedence", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		now := time.Now().UTC().Truncate(time.Millisecond)
		frozen := []models.FrozenPredicate{
			{ID: "pred-1", Family: "package", FindingID: "fnd_a"},
			{ID: "pred-2", Family: "package", FindingID: "fnd_b"},
			{ID: "pred-3", Family: "package", FindingID: "fnd_c"},
		}
		fx := setupVerifiableCaseFixture(t, s, ws, "host_ver_order", "case_ver_order", "chg_ver_order", "snap_ver_order", "epoch-ver-order", now, frozen...)
		signer := newCaseTestSigner(t)
		closed := append([]models.CaseProofClosureFinding(nil), fx.closureFindings...)
		closed[0].RuleID = "rule-wrong"
		closed[2].Title = "wrong-title"
		if _, err := s.CommitCaseVerification(ctx, buildParams(fx, signer, closed)); !errors.Is(err, store.ErrInvalidTransition) ||
			!strings.Contains(err.Error(), `closure finding "fnd_a" does not match case finding`) {
			t.Fatalf("first closure error = %v", err)
		}
		closed = append([]models.CaseProofClosureFinding(nil), fx.closureFindings...)
		closed[0].Title = "wrong-title"
		closed[1].RuleID = "rule-wrong"
		if _, err := s.CommitCaseVerification(ctx, buildParams(fx, signer, closed)); !errors.Is(err, store.ErrInvalidTransition) ||
			!strings.Contains(err.Error(), `closure finding "fnd_a" does not match persisted finding`) {
			t.Fatalf("ordered closure error = %v", err)
		}
		params := buildParams(fx, signer, closed)
		params.ExpectedCaseVersion++
		if _, err := s.CommitCaseVerification(ctx, params); !errors.Is(err, store.ErrStaleCaseVersion) {
			t.Fatalf("precondition precedence err = %v, want ErrStaleCaseVersion", err)
		}
	})
	t.Run("missing case finding", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		now := time.Now().UTC().Truncate(time.Millisecond)
		frozen := []models.FrozenPredicate{
			{ID: "pred-1", Family: "package", FindingID: "fnd_a"},
			{ID: "pred-2", Family: "package", FindingID: "fnd_b"},
		}
		fx := setupVerifiableCaseFixture(t, s, ws, "host_ver_miss_cf", "case_ver_miss_cf", "chg_ver_miss_cf", "snap_ver_miss_cf", "epoch-ver-miss-cf", now, frozen...)
		signer := newCaseTestSigner(t)
		if _, err := s.db.ExecContext(ctx,
			`DELETE FROM case_findings WHERE workspace_id = ? AND case_id = ? AND finding_id = 'fnd_b'`,
			ws, fx.caseID); err != nil {
			t.Fatalf("delete case finding: %v", err)
		}
		if _, err := s.CommitCaseVerification(ctx, buildParams(fx, signer, fx.closureFindings)); !errors.Is(err, store.ErrInvalidTransition) ||
			!strings.Contains(err.Error(), `closure finding "fnd_b" does not belong to case`) {
			t.Fatalf("missing case finding err = %v", err)
		}
	})
	t.Run("missing persisted finding", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		now := time.Now().UTC().Truncate(time.Millisecond)
		frozen := []models.FrozenPredicate{
			{ID: "pred-1", Family: "package", FindingID: "fnd_a"},
			{ID: "pred-2", Family: "package", FindingID: "fnd_b"},
		}
		fx := setupVerifiableCaseFixture(t, s, ws, "host_ver_miss_f", "case_ver_miss_f", "chg_ver_miss_f", "snap_ver_miss_f", "epoch-ver-miss-f", now, frozen...)
		signer := newCaseTestSigner(t)
		if _, err := s.db.ExecContext(ctx,
			`DELETE FROM findings WHERE workspace_id = ? AND id = 'fnd_b'`, ws); err != nil {
			t.Fatalf("delete finding: %v", err)
		}
		closed := append([]models.CaseProofClosureFinding(nil), fx.closureFindings...)
		closed[0].RuleID = "rule-wrong"
		if _, err := s.CommitCaseVerification(ctx, buildParams(fx, signer, closed)); !errors.Is(err, store.ErrInvalidTransition) ||
			!strings.Contains(err.Error(), `closure finding "fnd_a" does not match case finding`) {
			t.Fatalf("earlier closure error = %v", err)
		}
		if _, err := s.CommitCaseVerification(ctx, buildParams(fx, signer, fx.closureFindings)); !errors.Is(err, store.ErrInvalidTransition) ||
			!strings.Contains(err.Error(), `missing finding "fnd_b"`) {
			t.Fatalf("missing persisted finding err = %v", err)
		}
	})
}

func TestCaseLifecycleTransitionsNeverMoveUpdatedMsBackward(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := models.DefaultWorkspaceID

	seedCase := func(t *testing.T, s *SQLiteStore, id string) (models.Case, int64, int64) {
		t.Helper()
		hostID := "hst_" + id
		mustHost(t, s, ws, hostID, "host-"+id)
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "host-" + id, Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("upsert host: %v", err)
		}
		c := makeCaseForReconcile(ws, hostID, id, "key-"+id)
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
		baseMs := c.UpdatedMs
		advancedMs := baseMs + 5000
		// Advance cases.updated_ms without bumping version via real alert delivery completion.
		if _, err := s.CompleteCaseAlertDelivery(ctx, store.CompleteCaseAlertDeliveryParams{
			WorkspaceID: ws,
			CaseID:      id,
			ChannelID:   "ch_1",
			Action:      "trigger",
			DedupKey:    "dedup-" + id,
			NowMs:       advancedMs,
		}); err != nil {
			t.Fatalf("CompleteCaseAlertDelivery: %v", err)
		}
		loaded, err := s.GetCase(ctx, ws, id)
		if err != nil {
			t.Fatalf("GetCase: %v", err)
		}
		if loaded.Version != 1 || loaded.UpdatedMs != advancedMs || !loaded.DeliveryState["ch_1"].Triggered {
			t.Fatalf("seeded case version=%d updated_ms=%d delivery=%+v, want 1 / %d / triggered", loaded.Version, loaded.UpdatedMs, loaded.DeliveryState["ch_1"], advancedMs)
		}
		return *loaded, baseMs, advancedMs
	}

	s := newTestStore(t)
	defer s.Close()

	cAck, baseAck, advAck := seedCase(t, s, "case_mono_ack")
	acked, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         ws,
		CaseID:              cAck.ID,
		ExpectedCaseVersion: cAck.Version,
		Actor:               "usr_1",
		NowMs:               baseAck + 1000,
	})
	if err != nil {
		t.Fatalf("AcknowledgeCase: %v", err)
	}
	if acked.UpdatedMs < advAck || acked.AcknowledgedMs == nil || *acked.AcknowledgedMs < advAck || acked.DeliveryState["ch_1"].LastActionAtMs < advAck {
		t.Fatalf("AcknowledgeCase moved timestamp backward: updated_ms=%d acknowledged_ms=%v delivery=%+v, want >= %d", acked.UpdatedMs, acked.AcknowledgedMs, acked.DeliveryState["ch_1"], advAck)
	}

	cRes, baseRes, advRes := seedCase(t, s, "case_mono_res")
	resolved, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         ws,
		CaseID:              cRes.ID,
		ExpectedCaseVersion: cRes.Version,
		Actor:               "usr_1",
		ResolutionKind:      models.CaseResolutionMitigated,
		Reason:              "mitigated",
		NowMs:               baseRes + 1000,
	})
	if err != nil {
		t.Fatalf("ResolveCaseManual: %v", err)
	}
	if resolved.UpdatedMs < advRes || resolved.ClosedMs == nil || *resolved.ClosedMs < advRes || resolved.DeliveryState["ch_1"].LastActionAtMs < advRes {
		t.Fatalf("ResolveCaseManual moved timestamp backward: updated_ms=%d closed_ms=%v delivery=%+v, want >= %d", resolved.UpdatedMs, resolved.ClosedMs, resolved.DeliveryState["ch_1"], advRes)
	}

	cRisk, baseRisk, advRisk := seedCase(t, s, "case_mono_risk")
	staleUntilMs := advRisk - 1
	if _, err := s.AcceptCaseRisk(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         ws,
		CaseID:              cRisk.ID,
		ExpectedCaseVersion: cRisk.Version,
		Actor:               "usr_1",
		Reason:              "stale deadline",
		AcceptedUntilMs:     &staleUntilMs,
		NowMs:               baseRisk + 1000,
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("AcceptCaseRisk with accepted_until_ms <= c.UpdatedMs err = %v, want ErrInvalidTransition", err)
	}
	untilMs := advRisk + 60_000
	accepted, err := s.AcceptCaseRisk(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID:         ws,
		CaseID:              cRisk.ID,
		ExpectedCaseVersion: cRisk.Version,
		Actor:               "usr_1",
		Reason:              "accepted",
		AcceptedUntilMs:     &untilMs,
		NowMs:               baseRisk + 1000,
	})
	if err != nil {
		t.Fatalf("AcceptCaseRisk: %v", err)
	}
	if accepted.UpdatedMs < advRisk {
		t.Fatalf("AcceptCaseRisk moved timestamp backward: updated_ms=%d, want >= %d", accepted.UpdatedMs, advRisk)
	}
}

func TestLoadOpenCaseFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	const hostID = "host_case_open"
	const caseID = "case_open_load"
	mustHost(t, s, ws, hostID, "case-open-host")
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()
	insertCaseTestRow(t, s, ws, hostID, caseID, "case-open-key", "open", 1, nowMs, nil, nil)

	insertCaseLink := func(workspaceID, linkCaseID, findingID, fingerprint string, firstSeenMs int64, active int) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
			 VALUES(?, ?, ?, ?, ?, 'cve', ?, ?, ?, ?)`,
			workspaceID, linkCaseID, findingID, fingerprint, "rule-"+findingID, caseTestHash("target-"+workspaceID+"-"+findingID), firstSeenMs, firstSeenMs+1, active); err != nil {
			t.Fatalf("insert case link %s: %v", findingID, err)
		}
	}
	insertFindingFor := func(f models.Finding) {
		t.Helper()
		f.WorkspaceID = ws
		f.HostID = hostID
		if f.RuleID == "" {
			f.RuleID = "rule-" + f.ID
		}
		if f.Category == "" {
			f.Category = models.CategoryCVE
		}
		if f.Title == "" {
			f.Title = "title-" + f.ID
		}
		if f.FirstSeenAt.IsZero() {
			f.FirstSeenAt = now.Add(-time.Hour)
		}
		if f.LastSeenAt.IsZero() {
			f.LastSeenAt = now
		}
		if err := insertFinding(ctx, s.db, f); err != nil {
			t.Fatalf("insert finding %s: %v", f.ID, err)
		}
	}

	insertFindingFor(models.Finding{
		ID: "fnd_b", Fingerprint: "fp-b", Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		SnapshotID: "snap-open", Description: "desc-b", Evidence: map[string]any{"key": "value"},
		ToxicFactors: []string{"exposed:true"}, CVEIDs: []string{"CVE-2026-0001"}, Port: 443, Service: "https",
	})
	insertFindingFor(models.Finding{ID: "fnd_a", Fingerprint: "fp-a", Severity: models.SeverityMedium, Status: models.FindingStatusOpen})
	insertFindingFor(models.Finding{ID: "fnd_expired", Fingerprint: "fp-expired", Severity: models.SeverityLow, Status: models.FindingStatusSuppressed})
	insertFindingFor(models.Finding{ID: "fnd_resolved", Fingerprint: "fp-resolved", Severity: models.SeverityCritical, Status: models.FindingStatusResolved, ResolvedAt: &now})
	insertFindingFor(models.Finding{ID: "fnd_sup_active", Fingerprint: "fp-active", Severity: models.SeverityCritical, Status: models.FindingStatusSuppressed})
	insertFindingFor(models.Finding{ID: "fnd_inactive", Fingerprint: "fp-inactive", Severity: models.SeverityCritical, Status: models.FindingStatusOpen})

	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: hostID, Fingerprint: "fp-expired", Reason: "expired", CreatedAt: now, ExpiresAt: &past}); err != nil {
		t.Fatalf("upsert expired suppression: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'suppressed' WHERE workspace_id = ? AND id = 'fnd_expired'`, ws); err != nil {
		t.Fatalf("mark expired finding suppressed: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, HostID: hostID, Fingerprint: "fp-active", Reason: "active", CreatedAt: now, ExpiresAt: &future}); err != nil {
		t.Fatalf("upsert active suppression: %v", err)
	}

	insertCaseLink(ws, caseID, "fnd_b", "fp-b", 100, 1)
	insertCaseLink(ws, caseID, "fnd_a", "fp-a", 100, 1)
	insertCaseLink(ws, caseID, "fnd_expired", "fp-expired", 50, 1)
	insertCaseLink(ws, caseID, "fnd_resolved", "fp-resolved", 75, 1)
	insertCaseLink(ws, caseID, "fnd_dangling", "fp-dangling", 80, 1)
	insertCaseLink(ws, caseID, "fnd_sup_active", "fp-active", 90, 1)
	insertCaseLink(ws, caseID, "fnd_inactive", "fp-inactive", 10, 0)

	const otherWS = "ws_case_open_other"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other Open"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	const otherHost = "host_case_open_other"
	mustHost(t, s, otherWS, otherHost, "other-open-host")
	insertCaseTestRow(t, s, otherWS, otherHost, caseID, "case-open-other-key", "open", 1, nowMs, nil, nil)
	otherFinding := models.Finding{
		ID: "fnd_other_ws", WorkspaceID: otherWS, HostID: otherHost, Fingerprint: "fp-b", RuleID: "rule-other",
		Category: models.CategoryCVE, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Title: "other", FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now,
	}
	if err := insertFinding(ctx, s.db, otherFinding); err != nil {
		t.Fatalf("insert other workspace finding: %v", err)
	}
	if err := s.UpsertSuppression(ctx, models.Suppression{
		WorkspaceID: otherWS, HostID: otherHost, Fingerprint: "fp-b", Reason: "other workspace", CreatedAt: now,
	}); err != nil {
		t.Fatalf("upsert other workspace suppression: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = 'open' WHERE workspace_id = ? AND id = ?`, otherWS, otherFinding.ID); err != nil {
		t.Fatalf("reopen other workspace finding: %v", err)
	}
	insertCaseLink(otherWS, caseID, otherFinding.ID, "fp-b", 25, 1)

	got, err := s.LoadOpenCaseFindings(ctx, ws, caseID)
	if err != nil {
		t.Fatalf("LoadOpenCaseFindings: %v", err)
	}
	if got.ActiveLinkCount != 6 {
		t.Fatalf("ActiveLinkCount = %d, want 6", got.ActiveLinkCount)
	}
	if len(got.Findings) != 3 {
		t.Fatalf("findings = %+v, want 3", got.Findings)
	}
	order := []string{got.Findings[0].ID, got.Findings[1].ID, got.Findings[2].ID}
	if !slices.Equal(order, []string{"fnd_expired", "fnd_a", "fnd_b"}) {
		t.Fatalf("finding order = %v, want [fnd_expired fnd_a fnd_b]", order)
	}
	if got.MaxSeverity != models.SeverityHigh {
		t.Fatalf("MaxSeverity = %q, want high", got.MaxSeverity)
	}
	for _, f := range got.Findings {
		if f.Status != models.FindingStatusOpen || f.Suppression != nil {
			t.Fatalf("finding %s status=%q suppression=%+v, want open without suppression", f.ID, f.Status, f.Suppression)
		}
	}
	b := got.Findings[2]
	if b.Hostname != "case-open-host" || b.SnapshotID != "snap-open" || b.Description != "desc-b" ||
		b.Port != 443 || b.Service != "https" || b.Severity != models.SeverityHigh ||
		!b.FirstSeenAt.Equal(now.Add(-time.Hour)) || !b.LastSeenAt.Equal(now) ||
		b.Evidence["key"] != "value" || !slices.Equal(b.ToxicFactors, []string{"exposed:true"}) ||
		!slices.Equal(b.CVEIDs, []string{"CVE-2026-0001"}) {
		t.Fatalf("fnd_b decode = %+v", b)
	}
	var storedStatus string
	if err := s.db.QueryRowContext(ctx, `SELECT status FROM findings WHERE workspace_id = ? AND id = 'fnd_expired'`, ws).Scan(&storedStatus); err != nil || storedStatus != string(models.FindingStatusOpen) {
		t.Fatalf("stored expired finding status = %q, %v, want open", storedStatus, err)
	}

	otherGot, err := s.LoadOpenCaseFindings(ctx, otherWS, caseID)
	if err != nil {
		t.Fatalf("LoadOpenCaseFindings other workspace: %v", err)
	}
	if otherGot.ActiveLinkCount != 1 || len(otherGot.Findings) != 1 || otherGot.Findings[0].ID != otherFinding.ID ||
		otherGot.Findings[0].Hostname != "other-open-host" || otherGot.MaxSeverity != models.SeverityCritical ||
		otherGot.Findings[0].Suppression == nil {
		t.Fatalf("other workspace LoadOpenCaseFindings = %+v", otherGot)
	}
	missing, err := s.LoadOpenCaseFindings(ctx, ws, "case_missing_open")
	if err != nil || missing.ActiveLinkCount != 0 || len(missing.Findings) != 0 || missing.MaxSeverity != "" || missing.Findings == nil {
		t.Fatalf("missing case LoadOpenCaseFindings = %+v, %v", missing, err)
	}

	// Preserve exact finding IDs containing leading/trailing whitespace.
	const paddedCaseID = "case_open_padded"
	const paddedFindingID = " fnd_open_padded "
	insertFindingFor(models.Finding{
		ID:          paddedFindingID,
		Severity:    models.SeverityHigh,
		RuleID:      "rule-padded",
		Title:       "Padded Finding",
		Fingerprint: "fp-padded",
		Status:      models.FindingStatusOpen,
	})
	insertCaseTestRow(t, s, ws, hostID, paddedCaseID, "key-open-padded", "open", 1, 150, nil, nil)
	insertCaseLink(ws, paddedCaseID, paddedFindingID, "fp-padded", 100, 1)
	paddedGot, err := s.LoadOpenCaseFindings(ctx, ws, paddedCaseID)
	if err != nil {
		t.Fatalf("LoadOpenCaseFindings(padded): %v", err)
	}
	if paddedGot.ActiveLinkCount != 1 || len(paddedGot.Findings) != 1 || paddedGot.Findings[0].ID != paddedFindingID || paddedGot.MaxSeverity != models.SeverityHigh {
		t.Fatalf("padded LoadOpenCaseFindings = %+v", paddedGot)
	}
}

func TestGetActiveCasesForFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	const hostID = "host_active_cases"
	mustHost(t, s, ws, hostID, "active-cases-host")
	now := time.Now().UTC().Truncate(time.Millisecond)
	nowMs := now.UnixMilli()

	insertCaseLink := func(workspaceID, caseID, findingID string, active int) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
			 VALUES(?, ?, ?, ?, ?, 'cve', ?, ?, ?, ?)`,
			workspaceID, caseID, findingID, "fp-"+findingID, "rule-"+findingID, caseTestHash("target-"+workspaceID+"-"+findingID), int64(100), int64(101), active); err != nil {
			t.Fatalf("insert case link %s/%s: %v", caseID, findingID, err)
		}
	}

	insertCaseTestRow(t, s, ws, hostID, "case_shared", "key-shared", "open", 1, 200, nil, nil)
	sharedState := map[string]models.CaseChannelDeliveryState{
		"chan_a": {DedupKey: "dedup-a", Triggered: true, DesiredAction: "acknowledge"},
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE cases SET delivery_state_json = ? WHERE workspace_id = ? AND id = 'case_shared'`, encodeJSON(sharedState), ws); err != nil {
		t.Fatalf("set shared delivery state: %v", err)
	}
	insertCaseLink(ws, "case_shared", "fnd_shared_a", 1)
	insertCaseLink(ws, "case_shared", "fnd_shared_b", 1)
	insertCaseLink(ws, "case_shared", " fnd_shared_padded ", 1)
	insertCaseLink(ws, "case_shared", "fnd_shared_inactive", 0)

	closedMs := nowMs - 1000
	insertCaseTestRow(t, s, ws, hostID, "case_closed", "key-closed", "open", 1, 210, nil, &closedMs)
	insertCaseTestRow(t, s, ws, hostID, "case_closed_state", "key-closed-state", "closed", 1, 220, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_detached", "key-detached", "open", 1, 230, nil, nil)
	if _, err := s.db.ExecContext(ctx, `UPDATE cases SET detached_ms = ? WHERE workspace_id = ? AND id = 'case_detached'`, nowMs, ws); err != nil {
		t.Fatalf("mark case detached: %v", err)
	}
	insertCaseTestRow(t, s, ws, hostID, "case_inactive", "key-inactive", "open", 1, 240, nil, nil)
	insertCaseLink(ws, "case_closed", "fnd_closed", 1)
	insertCaseLink(ws, "case_closed_state", "fnd_closed_state", 1)
	insertCaseLink(ws, "case_detached", "fnd_detached", 1)
	insertCaseLink(ws, "case_inactive", "fnd_inactive", 0)

	got, err := s.GetActiveCasesForFindings(ctx, ws, []string{
		" fnd_shared_a ", "fnd_shared_a", "fnd_shared_b", "fnd_shared_a", " fnd_shared_padded ", "fnd_shared_padded",
		"fnd_closed", "fnd_closed_state", "fnd_detached", "fnd_inactive", "fnd_missing", "", "   ",
	})
	if err != nil {
		t.Fatalf("GetActiveCasesForFindings: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("active cases = %+v, want 3 exact active findings", got)
	}
	if _, ok := got[" fnd_shared_a "]; ok {
		t.Fatalf("whitespace-padded lookup erroneously aliased untrimmed finding")
	}
	if _, ok := got["fnd_shared_padded"]; ok {
		t.Fatalf("trimmed lookup erroneously aliased whitespace-padded finding")
	}
	for _, findingID := range []string{"fnd_shared_a", "fnd_shared_b", " fnd_shared_padded "} {
		c, ok := got[findingID]
		if !ok {
			t.Fatalf("missing active case for %q", findingID)
		}
		if c.ID != "case_shared" || c.WorkspaceID != ws || c.HostID != hostID || c.Hostname != "active-cases-host" ||
			c.ActiveFindingCount != 3 || c.State != models.CaseStateOpen || c.UpdatedMs != 200 ||
			c.DeliveryState["chan_a"].DedupKey != "dedup-a" || !c.DeliveryState["chan_a"].Triggered {
			t.Fatalf("%s hydrated case = %+v", findingID, c)
		}
	}
	mutated := got["fnd_shared_a"]
	mutated.DeliveryState["mutated"] = models.CaseChannelDeliveryState{DedupKey: "mutated"}
	got["fnd_shared_a"] = mutated
	if _, leaked := got["fnd_shared_b"].DeliveryState["mutated"]; leaked {
		t.Fatal("shared case delivery state maps are aliased")
	}

	empty, err := s.GetActiveCasesForFindings(ctx, ws, nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty GetActiveCasesForFindings = %+v, %v", empty, err)
	}

	const otherWS = "ws_active_cases_other"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other Active"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	const otherHost = "host_active_cases_other"
	mustHost(t, s, otherWS, otherHost, "other-active-host")
	insertCaseTestRow(t, s, otherWS, otherHost, "case_shared", "key-shared-other", "open", 1, 999, nil, nil)
	insertCaseLink(otherWS, "case_shared", "fnd_other_ws", 1)
	leak, err := s.GetActiveCasesForFindings(ctx, ws, []string{"fnd_other_ws"})
	if err != nil || len(leak) != 0 {
		t.Fatalf("cross-workspace GetActiveCasesForFindings = %+v, %v", leak, err)
	}
	otherGot, err := s.GetActiveCasesForFindings(ctx, otherWS, []string{"fnd_other_ws"})
	if err != nil || len(otherGot) != 1 {
		t.Fatalf("other workspace GetActiveCasesForFindings = %+v, %v", otherGot, err)
	}
	if c := otherGot["fnd_other_ws"]; c.ID != "case_shared" || c.Hostname != "other-active-host" || c.WorkspaceID != otherWS || c.UpdatedMs != 999 {
		t.Fatalf("other workspace hydrated case = %+v", c)
	}

	chunkCount := batchLoadChunkSize + 1
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin chunk tx: %v", err)
	}
	defer tx.Rollback()
	caseStmt, err := tx.PrepareContext(ctx,
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash, created_ms, updated_ms, last_seen_ms, delivery_state_json, open_notified, open_notified_severity)
		 VALUES(?, ?, ?, ?, 1, 'fallback', '{}', 'open', 'high', 1, ?, ?, ?, ?, '{}', 0, '')`)
	if err != nil {
		t.Fatalf("prepare chunk case insert: %v", err)
	}
	linkStmt, err := tx.PrepareContext(ctx,
		`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
		 VALUES(?, ?, ?, ?, ?, 'cve', ?, ?, ?, 1)`)
	if err != nil {
		caseStmt.Close()
		t.Fatalf("prepare chunk link insert: %v", err)
	}
	for i := 0; i < chunkCount; i++ {
		findingID := fmt.Sprintf("fnd_chunk_%03d", i)
		caseID := fmt.Sprintf("case_chunk_%03d", i)
		if _, err := caseStmt.ExecContext(ctx, ws, caseID, hostID, caseTestHash("chunk-key-"+caseID), caseTestHash("chunk-member-"+caseID), int64(1000+i), int64(1000+i), int64(1000+i)); err != nil {
			t.Fatalf("insert chunk case %d: %v", i, err)
		}
		if _, err := linkStmt.ExecContext(ctx, ws, caseID, findingID, "fp-"+findingID, "rule-"+findingID, caseTestHash("chunk-target-"+findingID), int64(i), int64(i+1)); err != nil {
			t.Fatalf("insert chunk link %d: %v", i, err)
		}
	}
	if err := caseStmt.Close(); err != nil {
		t.Fatalf("close chunk case stmt: %v", err)
	}
	if err := linkStmt.Close(); err != nil {
		t.Fatalf("close chunk link stmt: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit chunk seed: %v", err)
	}
	chunkFindingIDs := make([]string, 0, chunkCount)
	for i := 0; i < chunkCount; i++ {
		chunkFindingIDs = append(chunkFindingIDs, fmt.Sprintf("fnd_chunk_%03d", i))
	}
	chunkGot, err := s.GetActiveCasesForFindings(ctx, ws, chunkFindingIDs)
	if err != nil || len(chunkGot) != chunkCount {
		t.Fatalf("chunked GetActiveCasesForFindings = %d, %v; want %d", len(chunkGot), err, chunkCount)
	}
	for _, i := range []int{0, chunkCount - 1} {
		findingID := fmt.Sprintf("fnd_chunk_%03d", i)
		caseID := fmt.Sprintf("case_chunk_%03d", i)
		c, ok := chunkGot[findingID]
		if !ok || c.ID != caseID || c.Hostname != "active-cases-host" || c.ActiveFindingCount != 1 || c.UpdatedMs != int64(1000+i) {
			t.Fatalf("chunked mapping %s = %+v, present=%t", findingID, c, ok)
		}
	}
}

type detachChannelLookupCounter struct {
	*sql.Tx
	channelLookups int
}

func (c *detachChannelLookupCounter) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if strings.Contains(query, "SELECT channel_type FROM alert_channels") {
		c.channelLookups++
	}
	return c.Tx.QueryRowContext(ctx, query, args...)
}

func TestDetachHostCasesBatchedOutboxAndChannelTypeCache(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	t.Run("move host deletes exact keys in batches and preserves shared prefixes", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		const src = "ws_detach_batch_src"
		const dst = "ws_detach_batch_dst"
		const hostID = "host_detach_batch"
		const otherHost = "host_detach_batch_other"
		for _, ws := range []string{src, dst} {
			if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws}); err != nil {
				t.Fatalf("ensure workspace %s: %v", ws, err)
			}
		}
		mustHost(t, s, src, hostID, "detach-batch-host")
		mustHost(t, s, src, otherHost, "detach-batch-other")
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: src, Hostname: "detach-batch-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("set host: %v", err)
		}
		nowMs := now.UnixMilli()
		for _, c := range []struct{ id, host, key string }{
			{"case_p", hostID, "key-p"},
			{"case_b", hostID, "key-b"},
			{"case_done", hostID, "key-done"},
			{"case_p2", otherHost, "key-p2"},
			{"case_p0", otherHost, "key-p0"},
		} {
			insertCaseTestRow(t, s, src, c.host, c.id, c.key, "open", 1, nowMs, nil, nil)
		}
		type outboxSeed struct {
			id, ws, kind, dedupeKey, status string
		}
		seeds := []outboxSeed{
			{"dlv_p_wake_exact", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_p", "retry"},
			{"dlv_p_wake_range", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_p:wkp_1:fp:evt", models.DeliveryStatusPending},
			{"dlv_p_open_exact", src, models.DeliveryKindCaseOpened, "case_opened:case_p", models.DeliveryStatusPending},
			{"dlv_p_open_range", src, models.DeliveryKindCaseOpened, "case_opened:case_p:mw_1:host:case_p", models.DeliveryStatusPending},
			{"dlv_b_wake_exact", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_b", models.DeliveryStatusLeased},
			{"dlv_b_wake_range", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_b:wkp_1:fp:evt", models.DeliveryStatusPending},
			{"dlv_b_open_exact", src, models.DeliveryKindCaseOpened, "case_opened:case_b", models.DeliveryStatusPending},
			{"dlv_b_open_range", src, models.DeliveryKindCaseOpened, "case_opened:case_b:mw_1:host:case_b", models.DeliveryStatusPending},
			{"dlv_done_delivered", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_done", models.DeliveryStatusDelivered},
			{"dlv_p2_wake_exact", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_p2", models.DeliveryStatusPending},
			{"dlv_p2_wake_range", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_p2:wkp_1:fp:evt", models.DeliveryStatusPending},
			{"dlv_p2_open_exact", src, models.DeliveryKindCaseOpened, "case_opened:case_p2", models.DeliveryStatusPending},
			{"dlv_p2_open_range", src, models.DeliveryKindCaseOpened, "case_opened:case_p2:mw_1:host:case_p2", models.DeliveryStatusPending},
			{"dlv_p0_wake_range", src, models.DeliveryKindCaseWakeup, "case_wakeup:case_p0:wkp_1:fp:evt", models.DeliveryStatusPending},
			{"dlv_p0_open_range", src, models.DeliveryKindCaseOpened, "case_opened:case_p0:mw_1:host:case_p0", models.DeliveryStatusPending},
			{"dlv_dst_same_key", dst, models.DeliveryKindCaseWakeup, "case_wakeup:case_p", models.DeliveryStatusPending},
		}
		wantDeleted := map[string]bool{
			"dlv_p_wake_exact": true, "dlv_p_wake_range": true, "dlv_p_open_exact": true, "dlv_p_open_range": true,
			"dlv_b_wake_exact": true, "dlv_b_wake_range": true, "dlv_b_open_exact": true, "dlv_b_open_range": true,
		}
		for _, seed := range seeds {
			if ok, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
				ID: seed.id, WorkspaceID: seed.ws, Kind: seed.kind, DedupeKey: seed.dedupeKey,
				PayloadJSON: "{}", Status: seed.status, CreatedAt: now, UpdatedAt: now, NextAttemptAt: now,
			}); err != nil || !ok {
				t.Fatalf("enqueue %s: ok=%t err=%v", seed.id, ok, err)
			}
		}
		if err := s.MoveHost(ctx, src, dst, hostID); err != nil {
			t.Fatalf("move host: %v", err)
		}
		for _, caseID := range []string{"case_p", "case_b", "case_done"} {
			c, err := s.GetCase(ctx, src, caseID)
			if err != nil || c.DetachedMs == nil {
				t.Fatalf("target case %s after move = %+v, %v", caseID, c, err)
			}
		}
		for _, caseID := range []string{"case_p2", "case_p0"} {
			c, err := s.GetCase(ctx, src, caseID)
			if err != nil || c.DetachedMs != nil {
				t.Fatalf("unrelated case %s after move = %+v, %v", caseID, c, err)
			}
		}
		rows, err := s.db.QueryContext(ctx, `SELECT id FROM delivery_outbox WHERE workspace_id IN (?, ?)`, src, dst)
		if err != nil {
			t.Fatalf("query outbox: %v", err)
		}
		defer rows.Close()
		remaining := map[string]bool{}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatalf("scan outbox id: %v", err)
			}
			remaining[id] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("outbox rows err: %v", err)
		}
		for _, seed := range seeds {
			_, present := remaining[seed.id]
			if wantDeleted[seed.id] && present {
				t.Fatalf("outbox item %s survived detach", seed.id)
			}
			if !wantDeleted[seed.id] && !present {
				t.Fatalf("outbox item %s unexpectedly deleted", seed.id)
			}
		}
		if len(remaining) != len(seeds)-len(wantDeleted) {
			t.Fatalf("remaining outbox count = %d, want %d", len(remaining), len(seeds)-len(wantDeleted))
		}
	})

	t.Run("delete host uses configured channel type and falls back to pagerduty", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		const ws = models.DefaultWorkspaceID
		const hostID = "host_detach_channel_types"
		const caseID = "case_detach_channel_types"
		mustHost(t, s, ws, hostID, "detach-channel-host")
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "detach-channel-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("set host: %v", err)
		}
		if err := s.UpsertAlertChannel(ctx, models.AlertChannel{
			ID: "chan_slack_detach", WorkspaceID: ws, Name: "Slack", Type: models.AlertChannelSlack,
			Enabled: true, MinSeverity: models.SeverityHigh,
		}); err != nil {
			t.Fatalf("create slack channel: %v", err)
		}
		insertCaseTestRow(t, s, ws, hostID, caseID, "key-chan", "open", 1, now.UnixMilli(), nil, nil)
		states := map[string]models.CaseChannelDeliveryState{
			"chan_slack_detach":   {DedupKey: "dedup-slack", Triggered: true, DesiredAction: "acknowledge"},
			"chan_missing_detach": {DedupKey: "dedup-missing", Triggered: true, DesiredAction: "acknowledge"},
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE cases SET delivery_state_json = ? WHERE workspace_id = ? AND id = ?`, encodeJSON(states), ws, caseID); err != nil {
			t.Fatalf("set delivery state: %v", err)
		}
		if err := s.DeleteHost(ctx, ws, hostID); err != nil {
			t.Fatalf("delete host: %v", err)
		}
		rows, err := s.db.QueryContext(ctx, `SELECT payload_json FROM delivery_outbox WHERE workspace_id = ? AND kind = ?`, ws, models.DeliveryKindCaseAlert)
		if err != nil {
			t.Fatalf("query resolve outbox: %v", err)
		}
		defer rows.Close()
		channelTypes := map[string]string{}
		for rows.Next() {
			var payload string
			if err := rows.Scan(&payload); err != nil {
				t.Fatalf("scan resolve payload: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
				t.Fatalf("decode resolve payload: %v", err)
			}
			if decoded["action"] != "resolve" || decoded["case_id"] != caseID {
				t.Fatalf("resolve payload = %+v", decoded)
			}
			channelID, _ := decoded["channel_id"].(string)
			channelType, _ := decoded["channel_type"].(string)
			channelTypes[channelID] = channelType
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("resolve rows err: %v", err)
		}
		if len(channelTypes) != 2 || channelTypes["chan_slack_detach"] != string(models.AlertChannelSlack) ||
			channelTypes["chan_missing_detach"] != string(models.AlertChannelPagerDuty) {
			t.Fatalf("resolve channel types = %v", channelTypes)
		}
	})

	t.Run("channel type lookups are cached per detach transaction", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		defer s.Close()
		const ws = models.DefaultWorkspaceID
		const hostID = "host_detach_cache"
		mustHost(t, s, ws, hostID, "detach-cache-host")
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: "detach-cache-host", Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("set host: %v", err)
		}
		if err := s.UpsertAlertChannel(ctx, models.AlertChannel{
			ID: "chan_slack_cache", WorkspaceID: ws, Name: "Slack Cache", Type: models.AlertChannelSlack,
			Enabled: true, MinSeverity: models.SeverityHigh,
		}); err != nil {
			t.Fatalf("create slack channel: %v", err)
		}
		states := map[string]models.CaseChannelDeliveryState{
			"chan_slack_cache":   {DedupKey: "dedup-slack", Triggered: true, DesiredAction: "acknowledge"},
			"chan_missing_cache": {DedupKey: "dedup-missing", Triggered: true, DesiredAction: "acknowledge"},
		}
		nowMs := now.UnixMilli()
		for _, caseID := range []string{"case_cache_a", "case_cache_b"} {
			insertCaseTestRow(t, s, ws, hostID, caseID, "key-"+caseID, "open", 1, nowMs, nil, nil)
			if _, err := s.db.ExecContext(ctx, `UPDATE cases SET delivery_state_json = ? WHERE workspace_id = ? AND id = ?`, encodeJSON(states), ws, caseID); err != nil {
				t.Fatalf("set state %s: %v", caseID, err)
			}
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		defer tx.Rollback()
		counter := &detachChannelLookupCounter{Tx: tx}
		if err := detachHostCasesConn(ctx, counter, ws, hostID, now); err != nil {
			t.Fatalf("detach host cases: %v", err)
		}
		if counter.channelLookups != 3 {
			t.Fatalf("alert channel lookups = %d, want 3", counter.channelLookups)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit detach: %v", err)
		}
		rows, err := s.db.QueryContext(ctx, `SELECT payload_json FROM delivery_outbox WHERE workspace_id = ? AND kind = ?`, ws, models.DeliveryKindCaseAlert)
		if err != nil {
			t.Fatalf("query resolve outbox: %v", err)
		}
		defer rows.Close()
		resolveCounts := map[string]int{}
		for rows.Next() {
			var payload string
			if err := rows.Scan(&payload); err != nil {
				t.Fatalf("scan resolve payload: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
				t.Fatalf("decode resolve payload: %v", err)
			}
			channelID, _ := decoded["channel_id"].(string)
			channelType, _ := decoded["channel_type"].(string)
			if channelID == "chan_slack_cache" && channelType != string(models.AlertChannelSlack) {
				t.Fatalf("slack resolve channel_type = %q", channelType)
			}
			if channelID == "chan_missing_cache" && channelType != string(models.AlertChannelPagerDuty) {
				t.Fatalf("missing resolve channel_type = %q", channelType)
			}
			resolveCounts[channelID]++
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("resolve rows err: %v", err)
		}
		if resolveCounts["chan_slack_cache"] != 2 || resolveCounts["chan_missing_cache"] != 2 {
			t.Fatalf("resolve counts = %v, want 2 per channel", resolveCounts)
		}
	})
}

func TestCancelPendingCaseAlertTriggerPreservesAttemptedState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	s := newTestStore(t)
	defer s.Close()
	const hostID, caseID = "host_cancel_attempt", "case_cancel_attempt"
	mustHost(t, s, ws, hostID, hostID)
	c := makeCaseForReconcile(ws, hostID, caseID, "cancel-attempt-key")
	c.DeliveryState = map[string]models.CaseChannelDeliveryState{
		"chan_cancel": {DedupKey: "dedup-cancel", DesiredAction: "trigger", TriggerAttempted: true},
	}
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	item := models.DeliveryOutboxItem{
		ID: "dlv_cancel_attempt", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
		DedupeKey:     "case_alert:chan_cancel:" + caseID + ":1:trigger",
		PayloadJSON:   `{"action":"trigger","case_id":"` + caseID + `","channel_id":"chan_cancel","dedup_key":"dedup-cancel"}`,
		NextAttemptAt: now,
	}
	if ok, err := s.EnqueueDelivery(ctx, item); err != nil || !ok {
		t.Fatalf("enqueue: %v %v", ok, err)
	}
	if claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseAlert}, now, time.Minute, 10); err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	cleared, err := s.CancelPendingCaseAlertTriggerFenced(ctx, ws, caseID, "chan_cancel", "dedup-cancel", item.ID, 1, now)
	if err != nil || !cleared {
		t.Fatalf("cancel = %v, %v; want true, nil", cleared, err)
	}
	got, err := s.GetCase(ctx, ws, caseID)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := got.DeliveryState["chan_cancel"]
	if !ok || st.DesiredAction != "" || !st.TriggerAttempted || st.DedupKey != "dedup-cancel" || st.Triggered || st.Acknowledged || st.Resolved {
		t.Fatalf("state after cancel = %+v (present=%v)", st, ok)
	}
}

func TestListCasesOrderByIDPaginatesAcrossUpdatedMsMutations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws, hostID = models.DefaultWorkspaceID, "host_order_id"
	mustHost(t, s, ws, hostID, "order-id-host")
	insertCaseTestRow(t, s, ws, hostID, "case_ord_a", "ord-a", "open", 1, 400, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_ord_b", "ord-b", "open", 1, 300, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_ord_c", "ord-c", "open", 1, 200, nil, nil)
	insertCaseTestRow(t, s, ws, hostID, "case_ord_d", "ord-d", "open", 1, 100, nil, nil)
	page1, err := s.ListCases(ctx, ws, store.CaseFilter{OrderByID: true, Limit: 2})
	if err != nil || len(page1) != 2 || page1[0].ID != "case_ord_a" || page1[1].ID != "case_ord_b" {
		t.Fatalf("page1 = %+v, %v", page1, err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE cases SET updated_ms = 999 WHERE workspace_id = ? AND id IN ('case_ord_a', 'case_ord_b')`, ws); err != nil {
		t.Fatal(err)
	}
	page2, err := s.ListCases(ctx, ws, store.CaseFilter{OrderByID: true, Limit: 2, Cursor: page1[1].ID})
	if err != nil || len(page2) != 2 || page2[0].ID != "case_ord_c" || page2[1].ID != "case_ord_d" {
		t.Fatalf("page2 = %+v, %v", page2, err)
	}
}

func TestRequeueDeliveryFencedDecrementsAttempts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	next := now.Add(time.Minute)
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID: "dlv_requeue", WorkspaceID: ws, Kind: models.DeliveryKindCaseOpened,
		DedupeKey: "opened:requeue", PayloadJSON: `{}`, MaxAttempts: 1, NextAttemptAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, now, time.Minute, 10)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	if err := s.RequeueDeliveryFenced(ctx, "", 1, next, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty id err = %v, want ErrNotFound", err)
	}
	if err := s.RequeueDeliveryFenced(ctx, "dlv_requeue", 0, next, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("zero attempts err = %v, want ErrNotFound", err)
	}
	if err := s.RequeueDeliveryFenced(ctx, "dlv_requeue", 1, next, now); err != nil {
		t.Fatalf("requeue: %v", err)
	}
	var status string
	var attempts int
	var lease sql.NullString
	var nextAt string
	if err := s.db.QueryRowContext(ctx, `SELECT status, attempts, lease_until, next_attempt_at FROM delivery_outbox WHERE id = 'dlv_requeue'`).Scan(&status, &attempts, &lease, &nextAt); err != nil {
		t.Fatal(err)
	}
	if status != models.DeliveryStatusPending || attempts != 0 || lease.Valid || nextAt != formatTime(next) {
		t.Fatalf("requeued row = status=%s attempts=%d lease=%v next=%s", status, attempts, lease, nextAt)
	}
	if err := s.RequeueDeliveryFenced(ctx, "dlv_requeue", 1, next, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale requeue err = %v, want ErrNotFound", err)
	}
	claimed, err = s.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseOpened}, next.Add(time.Second), time.Minute, 10)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 {
		t.Fatalf("claim after requeue = %+v, %v", claimed, err)
	}
}

func TestCaseLifecycleOutboxInheritsNotificationMaxAttempts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)
	maxAttempts := 3
	policy := models.DefaultPolicy(ws)
	policy.NotificationMaxAttempts = &maxAttempts
	if err := s.UpsertPolicy(ctx, policy); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	setup := func(hostID, caseID string) {
		t.Helper()
		mustHost(t, s, ws, hostID, hostID)
		if err := s.UpsertHost(ctx, models.Host{ID: hostID, WorkspaceID: ws, Hostname: hostID, Status: models.HostStatusOnline, Revision: 1}); err != nil {
			t.Fatalf("upsert host: %v", err)
		}
		c := makeCaseForReconcile(ws, hostID, caseID, "key-"+caseID)
		c.DeliveryState = map[string]models.CaseChannelDeliveryState{
			"chan_live": {DedupKey: "d1", Triggered: true},
		}
		applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	}
	build := func(c models.Case, channelID string) *models.DeliveryOutboxItem {
		return &models.DeliveryOutboxItem{
			WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
			DedupeKey:   "case_alert:" + channelID + ":" + c.ID,
			PayloadJSON: `{}`,
		}
	}
	setup("host_attempts_ack", "case_attempts_ack")
	if _, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_attempts_ack", ExpectedCaseVersion: 1, Actor: "alice",
		NowMs: now.UnixMilli() + 1, BuildChannelOutboxItem: build,
	}); err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	setup("host_attempts_res", "case_attempts_res")
	if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_attempts_res", ExpectedCaseVersion: 1, Actor: "alice",
		Reason: "fixed", ResolutionKind: models.CaseResolutionManual, NowMs: now.UnixMilli() + 2,
		BuildChannelOutboxItem: build,
	}); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	for _, key := range []string{"case_alert:chan_live:case_attempts_ack", "case_alert:chan_live:case_attempts_res"} {
		var got int
		if err := s.db.QueryRowContext(ctx, `SELECT max_attempts FROM delivery_outbox WHERE workspace_id = ? AND dedupe_key = ?`, ws, key).Scan(&got); err != nil {
			t.Fatalf("query %s: %v", key, err)
		}
		if got != maxAttempts {
			t.Fatalf("outbox %s max_attempts = %d, want %d", key, got, maxAttempts)
		}
	}
}
