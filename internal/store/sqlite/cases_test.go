package sqlite

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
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
	ctx := context.Background()
	s := newTestStore(t)
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 19 {
		t.Fatalf("fresh schema version = %d (err=%v), want 19", version, err)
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
	if err := upgraded.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 19 {
		t.Fatalf("upgraded version = %d (err=%v), want 19", version, err)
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
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("mint and validations", func(t *testing.T) {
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

func TestCommitCaseVerificationRollbackOnFinalOutboxFailure(t *testing.T) {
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

func TestSnapshotEvidenceMetaAndProofPagination(t *testing.T) {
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
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	t.Run("move host", func(t *testing.T) {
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
	ctx := context.Background()
	s := newTestStore(t)
	defer s.Close()
	plan := func(query string, args ...any) string {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, args...)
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
			t.Fatalf("query plan rows: %v", err)
		}
		return strings.Join(details, " | ")
	}

	outboxPlan := plan(deleteDetachedCaseWakeupRangeSQL, models.DefaultWorkspaceID, models.DeliveryKindCaseWakeup, "case_wakeup:case_x:", "case_wakeup:case_x;")
	if !strings.Contains(outboxPlan, "idx_delivery_outbox_ws_kind_dedupe") {
		t.Fatalf("detach outbox cancellation plan = %s, want idx_delivery_outbox_ws_kind_dedupe", outboxPlan)
	}
	if strings.Contains(strings.ToUpper(outboxPlan), "TEMP B-TREE") {
		t.Fatalf("detach outbox cancellation plan uses temp b-tree: %s", outboxPlan)
	}

	proofPlans := []struct {
		name  string
		query string
		args  []any
	}{
		{"page without cursor", workspaceVerifiedProofsPageQuery(false), []any{models.DefaultWorkspaceID, 10}},
		{"page with cursor", workspaceVerifiedProofsPageQuery(true), []any{models.DefaultWorkspaceID, int64(100), int64(100), "prf_x", 10}},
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

	pendingPlans := []struct {
		name  string
		query string
		args  []any
	}{
		{"pending cases without cursor", pendingCaseHostsQuery(false), []any{int64(100), 10}},
		{"pending cases with cursor", pendingCaseHostsQuery(true), []any{int64(100), models.DefaultWorkspaceID, models.DefaultWorkspaceID, "hst_x", 10}},
	}
	for _, tc := range pendingPlans {
		got := plan(tc.query, tc.args...)
		if !strings.Contains(got, "idx_hosts_case_pending") {
			t.Fatalf("%s plan = %s, want idx_hosts_case_pending", tc.name, got)
		}
		if !strings.Contains(got, "idx_cases_accepted_risk_expiry") {
			t.Fatalf("%s plan = %s, want idx_cases_accepted_risk_expiry", tc.name, got)
		}
		if !strings.Contains(got, "SEARCH h USING") {
			t.Fatalf("%s plan does not seek hosts by candidate key: %s", tc.name, got)
		}
		if strings.Contains(got, "SCAN h ") || strings.Contains(got, "SCAN cases") {
			t.Fatalf("%s plan performs full table scan: %s", tc.name, got)
		}
	}
}

func TestCommitCaseVerificationClosureFindingsStrict(t *testing.T) {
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
	acked, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_ack", ExpectedCaseVersion: 1, Actor: "alice", NowMs: nowMs + 1,
	})
	if err != nil {
		t.Fatalf("ack case: %v", err)
	}
	for _, channelID := range []string{"chan_triggered", "chan_desired"} {
		if st := acked.DeliveryState[channelID]; st.DesiredAction != "acknowledge" || st.LastActionAtMs != nowMs+1 {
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
	resolved, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case_res", ExpectedCaseVersion: 1, Actor: "alice",
		Reason: "fixed", ResolutionKind: models.CaseResolutionManual, NowMs: nowMs + 3,
	})
	if err != nil {
		t.Fatalf("resolve case: %v", err)
	}
	for _, channelID := range []string{"chan_triggered", "chan_desired"} {
		if st := resolved.DeliveryState[channelID]; st.DesiredAction != "resolve" || st.LastActionAtMs != nowMs+3 {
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
