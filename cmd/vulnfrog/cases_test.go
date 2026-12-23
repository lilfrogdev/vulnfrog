package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type cliCasesEnv struct {
	t          *testing.T
	app        *cliApp
	out        bytes.Buffer
	errOut     bytes.Buffer
	configPath string
	server     *httptest.Server
	store      *sqlite.SQLiteStore
	apiKey     string
	workspace  string
	hostID     string
	priv       *ecdsa.PrivateKey
	pubPEM     []byte
	pubKey     *ecdsa.PublicKey
	keyID      string
}

func newCLICasesEnv(t *testing.T) *cliCasesEnv {
	t.Helper()
	for _, key := range []string{"VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_WORKSPACE"} {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Default"}); err != nil {
		t.Fatalf("ensure workspace: %v", err)
	}
	authn := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	if _, err := authn.SetupAdmin(ctx, ws, "admin@example.com", "supersecret"); err != nil {
		t.Fatalf("setup admin: %v", err)
	}
	_, rawKey, err := authn.CreateAPIKey(ctx, ws, "cases-cli-test", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	privPEM, pubPEM, keyID, err := proof.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate proof key: %v", err)
	}
	priv, err := proof.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	pub, err := proof.ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	srv := api.NewServer(api.Options{
		Store:              st,
		Auth:               authn,
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
		ProofSigningKey:    priv,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := saveConfigFile(configPath, CLIConfig{ServerURL: ts.URL, APIKey: rawKey}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	env := &cliCasesEnv{
		t:          t,
		configPath: configPath,
		server:     ts,
		store:      st,
		apiKey:     rawKey,
		workspace:  ws,
		hostID:     "hst_cli_cases",
		priv:       priv,
		pubPEM:     pubPEM,
		pubKey:     pub,
		keyID:      keyID,
	}
	env.app = newApp(&env.out, &env.errOut)
	env.app.configPath = configPath
	env.seed()
	return env
}

func (e *cliCasesEnv) run(args ...string) (int, string, string) {
	e.t.Helper()
	e.out.Reset()
	e.errOut.Reset()
	code := e.app.run(args)
	return code, e.out.String(), e.errOut.String()
}

func (e *cliCasesEnv) seed() {
	e.t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	host := models.Host{
		ID:               e.hostID,
		WorkspaceID:      e.workspace,
		Hostname:         "case-host",
		OS:               "linux",
		Distro:           "ubuntu",
		DistroVersion:    "24.04",
		Kernel:           "6.8",
		Arch:             "amd64",
		Status:           models.HostStatusOnline,
		Revision:         2,
		LatestSnapshotID: "snap_cli_proof",
		CreatedAt:        now,
		LastHeartbeatAt:  now,
	}
	if err := e.store.UpsertHost(ctx, host); err != nil {
		e.t.Fatalf("upsert host: %v", err)
	}
	findings, err := e.store.UpsertFindings(ctx, e.workspace, e.hostID, []models.Finding{{
		Fingerprint: "fp_cli_case",
		RuleID:      "cve.openssl",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "OpenSSL vulnerable package",
		Description: "openssl is vulnerable",
	}, {
		Fingerprint: "fp_cli_proof",
		RuleID:      "cve.proof",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "Proof fixture vulnerable package",
		Description: "proof fixture package is vulnerable",
	}}, now)
	if err != nil || len(findings) != 2 {
		e.t.Fatalf("upsert findings: %v len=%d", err, len(findings))
	}
	var finding, proofFinding models.Finding
	for _, f := range findings {
		switch f.Fingerprint {
		case "fp_cli_case":
			finding = f
		case "fp_cli_proof":
			proofFinding = f
		}
	}
	if finding.ID == "" || proofFinding.ID == "" {
		e.t.Fatalf("upsert findings missing fixtures: %+v", findings)
	}

	caseIDs := []string{"case_show", "case_ack", "case_resolve", "case_accept", "case_link", "case_proof"}
	nowMs := now.UnixMilli()
	upserts := make([]models.Case, 0, len(caseIDs))
	memberHashes := map[string][]byte{}
	for _, id := range caseIDs {
		keyHash := sha256.Sum256([]byte("key:" + id))
		memberHash := sha256.Sum256([]byte("member:" + id))
		memberHashes[id] = append([]byte(nil), memberHash[:]...)
		upserts = append(upserts, models.Case{
			ID:         id,
			Kind:       models.CaseKindPackage,
			Target:     models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "Ubuntu", Manager: "apt", PackageName: "openssl", Arch: "amd64"},
			State:      models.CaseStateOpen,
			Severity:   models.SeverityHigh,
			Version:    0,
			MemberHash: append([]byte(nil), memberHash[:]...),
			CaseKey:    append([]byte(nil), keyHash[:]...),
			CreatedMs:  nowMs,
		})
	}
	targetHash := sha256.Sum256([]byte("target:" + finding.ID))
	caseFindings := map[string][]models.CaseFinding{
		"case_show": {{
			CaseID:      "case_show",
			FindingID:   finding.ID,
			Fingerprint: finding.Fingerprint,
			RuleID:      finding.RuleID,
			Category:    finding.Category,
			TargetHash:  targetHash[:],
			FirstSeenMs: nowMs,
			LastSeenMs:  nowMs,
			Active:      true,
		}},
		"case_proof": {{
			CaseID:      "case_proof",
			FindingID:   proofFinding.ID,
			Fingerprint: proofFinding.Fingerprint,
			RuleID:      proofFinding.RuleID,
			Category:    proofFinding.Category,
			TargetHash:  targetHash[:],
			FirstSeenMs: nowMs,
			LastSeenMs:  nowMs,
			Active:      true,
		}},
	}
	hostRow, err := e.store.GetHost(ctx, e.workspace, e.hostID)
	if err != nil {
		e.t.Fatalf("reload host: %v", err)
	}
	hostState, err := e.store.GetHostCaseState(ctx, e.workspace, e.hostID)
	if err != nil {
		e.t.Fatalf("get host case state: %v", err)
	}
	if err := e.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            e.workspace,
		HostID:                 e.hostID,
		ExpectedHostRevision:   hostRow.Revision,
		ExpectedCaseGeneration: hostState.CaseGeneration,
		ExpectedSnapshotID:     hostRow.LatestSnapshotID,
		NowMs:                  nowMs,
		UpsertCases:            upserts,
		CaseFindings:           caseFindings,
	}); err != nil {
		e.t.Fatalf("seed cases: %v", err)
	}

	if _, _, err := e.store.CommitHostAnalysisWithOrigin(ctx, e.workspace, e.hostID, hostRow.Revision, models.OriginSnapshot, "snap_cli_proof", findings, nil, now); err != nil {
		e.t.Fatalf("commit host analysis for proof fixture: %v", err)
	}
	hostState, err = e.store.GetHostCaseState(ctx, e.workspace, e.hostID)
	if err != nil {
		e.t.Fatalf("reload host case state after analysis: %v", err)
	}
	proofCase, err := e.store.GetCase(ctx, e.workspace, "case_proof")
	if err != nil {
		e.t.Fatalf("load proof case: %v", err)
	}
	changeReqHash := sha256.Sum256([]byte("request:chg_cli_proof"))
	deployRevision := hostRow.Revision
	predicateVersion := 1
	predicateSet, err := json.Marshal(models.FrozenPredicateSet{
		Version:  1,
		CaseKind: models.CaseKindPackage,
		Predicates: []models.FrozenPredicate{{
			ID:        "pred_1",
			Family:    "package",
			FindingID: proofFinding.ID,
			RuleID:    proofFinding.RuleID,
		}},
	})
	if err != nil {
		e.t.Fatalf("encode frozen predicates: %v", err)
	}
	deployed, err := e.store.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID:            e.workspace,
		CaseID:                 "case_proof",
		ExpectedCaseVersion:    proofCase.Version,
		ExpectedCaseGeneration: hostState.CaseGeneration,
		Change: models.CaseChange{
			ID:                 "chg_cli_proof",
			IdempotencyKey:     "idem-chg_cli_proof",
			RequestHash:        changeReqHash[:],
			Kind:               models.CaseChangeKindCommit,
			RepositoryRef:      "github.com/acme/app",
			ChangeRef:          "cli-proof-ref",
			CommitDigest:       "sha1:" + strings.Repeat("b", 40),
			Phase:              models.CaseChangePhaseDeployed,
			ActorKind:          "user",
			ActorID:            "tester",
			DeploymentRevision: &deployRevision,
			BaselineSnapshotID: "snap_cli_proof",
			BaselineMemberHash: proofCase.MemberHash,
			PredicateVersion:   &predicateVersion,
			PredicatesJSON:     string(predicateSet),
			CreatedMs:          nowMs,
		},
		NewEvidenceEpoch: "epoch_cli_proof",
		NowMs:            nowMs,
	})
	if err != nil {
		e.t.Fatalf("record deployed change for proof fixture: %v", err)
	}
	if _, _, err := e.store.AcceptSnapshotWithEvidenceAtomic(ctx, e.workspace,
		models.Host{ID: e.hostID, Hostname: "case-host"},
		models.Snapshot{ID: "snap_cli_proof", CollectedAt: now, CreatedAt: now}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID:        e.workspace,
			SnapshotID:         "snap_cli_proof",
			HostID:             e.hostID,
			EvidenceEpoch:      "epoch_cli_proof",
			CollectorsJSON:     `{"packages":"ok"}`,
			CollectedAtPresent: true,
			CreatedMs:          nowMs,
		}, false, "", 0); err != nil {
		e.t.Fatalf("accept post-deployment snapshot for proof fixture: %v", err)
	}
	hostRow, err = e.store.GetHost(ctx, e.workspace, e.hostID)
	if err != nil {
		e.t.Fatalf("reload host after deployment: %v", err)
	}
	if _, _, err := e.store.CommitHostAnalysisWithEvidence(ctx, e.workspace, e.hostID, hostRow.Revision,
		models.OriginSnapshot, "snap_cli_proof", false, true, findings, nil, now); err != nil {
		e.t.Fatalf("commit post-deployment analysis for proof fixture: %v", err)
	}
	hstate, err := e.store.GetHostCaseState(ctx, e.workspace, e.hostID)
	if err != nil {
		e.t.Fatalf("reload host case state: %v", err)
	}
	memberHex := "sha256:" + hex.EncodeToString(proofCase.MemberHash)
	evidenceHash := sha256.Sum256([]byte("evidence:case_proof"))
	governanceEventID := "aud_case_proof"
	signed, err := proof.Sign(proof.Payload{
		Schema:            proof.SchemaVersion,
		WorkspaceID:       e.workspace,
		CaseID:            "case_proof",
		ChangeID:          "chg_cli_proof",
		HostID:            e.hostID,
		SnapshotID:        "snap_cli_proof",
		HostRevision:      hostRow.Revision,
		MemberHash:        memberHex,
		EvidenceHash:      "sha256:" + hex.EncodeToString(evidenceHash[:]),
		PredicateVersion:  1,
		VerifierVersion:   "test-verifier",
		ObservedAtMs:      nowMs,
		VerifiedAtMs:      nowMs,
		GovernanceEventID: governanceEventID,
		Result:            "passed",
		Predicates: []proof.PredicateResult{{
			ID:     "pred_1",
			Family: "package",
			Status: "passed",
			EvidenceRefs: []proof.EvidenceRef{{
				Kind:      "snapshot",
				Collector: "package",
				ID:        "snap_cli_proof",
				Hash:      "sha256:" + strings.Repeat("c", 64),
			}},
		}},
	}, e.priv)
	if err != nil {
		e.t.Fatalf("sign proof: %v", err)
	}
	closureJSON, err := json.Marshal([]models.CaseProofClosureFinding{{
		FindingID:   proofFinding.ID,
		Fingerprint: proofFinding.Fingerprint,
		RuleID:      proofFinding.RuleID,
		Category:    proofFinding.Category,
		Title:       proofFinding.Title,
		Severity:    proofFinding.Severity,
		CVEs:        proofFinding.CVEIDs,
		FirstSeenAt: proofFinding.FirstSeenAt,
		HostID:      e.hostID,
		Hostname:    "case-host",
	}})
	if err != nil {
		e.t.Fatalf("encode closure findings: %v", err)
	}
	auditHash := sha256.Sum256([]byte("audit:aud_case_proof"))
	if _, err := e.store.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
		WorkspaceID:            e.workspace,
		SigningPublicKey:       e.pubKey,
		CaseID:                 "case_proof",
		ExpectedCaseVersion:    deployed.Case.Version,
		ExpectedHostRev:        hstate.Revision,
		ExpectedSnapshotID:     "snap_cli_proof",
		ExpectedChangeID:       "chg_cli_proof",
		ExpectedCaseGeneration: hstate.CaseGeneration,
		ExpectedEvidenceEpoch:  "epoch_cli_proof",
		ExpectedMemberHash:     proofCase.MemberHash,
		Proof: models.CaseProof{
			WorkspaceID:         e.workspace,
			CaseID:              "case_proof",
			ChangeID:            "chg_cli_proof",
			SnapshotID:          "snap_cli_proof",
			HostRevision:        hostRow.Revision,
			PredicateVersion:    1,
			VerifierVersion:     "test-verifier",
			ObservedMs:          nowMs,
			VerifiedMs:          nowMs,
			MemberHash:          append([]byte(nil), memberHashes["case_proof"]...),
			EvidenceHash:        evidenceHash[:],
			PayloadJSON:         signed.PayloadJSON,
			PayloadHash:         append([]byte(nil), signed.PayloadHash[:]...),
			SignatureDER:        signed.SignatureDER,
			SigningKeyID:        signed.SigningKeyID,
			GovernanceEventID:   governanceEventID,
			ClosureFindingsJSON: string(closureJSON),
		},
		GovernanceAudit: store.GovernanceAuditAppendParams{
			WorkspaceID: e.workspace,
			EventID:     governanceEventID,
			EventTimeMs: nowMs,
			PayloadHash: auditHash,
			PayloadJSON: `{"event":"case.verified"}`,
		},
		NowMs: nowMs,
	}); err != nil {
		e.t.Fatalf("commit proof: %v", err)
	}
}

func (e *cliCasesEnv) proofEnvelopeJSON() []byte {
	e.t.Helper()
	code, out, errOut := e.run("cases", "proofs", "case_proof", "--json")
	if code != 0 {
		e.t.Fatalf("cases proofs --json exit=%d stderr=%s", code, errOut)
	}
	var resp CaseProofsResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		e.t.Fatalf("decode proofs: %v", err)
	}
	if len(resp.Envelopes) != 1 {
		e.t.Fatalf("envelopes = %d, want 1", len(resp.Envelopes))
	}
	data, err := json.MarshalIndent(resp.Envelopes[0], "", "  ")
	if err != nil {
		e.t.Fatalf("encode envelope: %v", err)
	}
	return data
}

func TestCasesCLICommands(t *testing.T) {
	env := newCLICasesEnv(t)

	code, out, errOut := env.run("cases", "list", "--json")
	if code != 0 {
		t.Fatalf("cases list --json exit=%d stderr=%s", code, errOut)
	}
	var list CaseListResponse
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("decode case list: %v\n%s", err, out)
	}
	if len(list.Cases) != 6 {
		t.Fatalf("cases = %d, want 6", len(list.Cases))
	}

	code, out, errOut = env.run("cases", "list", "--state", "verified")
	if code != 0 {
		t.Fatalf("cases list --state exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "case_proof") || strings.Contains(out, "case_show") {
		t.Fatalf("unexpected filtered case list:\n%s", out)
	}

	code, out, errOut = env.run("cases", "show", "case_show", "--json")
	if code != 0 {
		t.Fatalf("cases show --json exit=%d stderr=%s", code, errOut)
	}
	var detail CaseDetailResponse
	if err := json.Unmarshal([]byte(out), &detail); err != nil {
		t.Fatalf("decode case detail: %v", err)
	}
	if detail.Case.ID != "case_show" || len(detail.Findings) != 1 || detail.Findings[0].ID == "" {
		t.Fatalf("unexpected case detail: %+v", detail)
	}
	code, out, errOut = env.run("cases", "show", "case_show")
	if code != 0 || !strings.Contains(out, "OpenSSL vulnerable package") || !strings.Contains(out, "Findings (1)") {
		t.Fatalf("cases show text exit=%d out=%s stderr=%s", code, out, errOut)
	}

	// Omitting --expected-version auto-fetches and sends a positive case version.
	code, out, errOut = env.run("cases", "ack", "case_show", "--json")
	if code != 0 {
		t.Fatalf("cases ack without --expected-version exit=%d stderr=%s", code, errOut)
	}
	var autoAck struct {
		Case models.Case `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &autoAck); err != nil {
		t.Fatalf("decode auto ack: %v", err)
	}
	if autoAck.Case.State != models.CaseStateInvestigating || autoAck.Case.Version != 2 {
		t.Fatalf("auto-fetched ack case = %+v", autoAck.Case)
	}
	code, out, errOut = env.run("cases", "resolve", "case_show", "--kind", "manual", "--reason", "handled", "--json")
	if code != 0 {
		t.Fatalf("cases resolve without --expected-version exit=%d stderr=%s", code, errOut)
	}
	var autoResolve struct {
		Case models.Case `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &autoResolve); err != nil {
		t.Fatalf("decode auto resolve: %v", err)
	}
	if autoResolve.Case.State != models.CaseStateClosed || autoResolve.Case.Version != 3 {
		t.Fatalf("auto-fetched resolve case = %+v", autoResolve.Case)
	}
	// An explicit stale --expected-version is sent verbatim and rejected.
	code, _, errOut = env.run("cases", "ack", "case_show", "--expected-version", "1", "--json")
	if code == 0 {
		t.Fatal("explicit stale --expected-version unexpectedly succeeded")
	}

	code, out, errOut = env.run("cases", "ack", "case_ack", "--expected-version", "1", "--json")
	if code != 0 {
		t.Fatalf("cases ack exit=%d stderr=%s", code, errOut)
	}
	var ackResp struct {
		Case models.Case `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &ackResp); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	if ackResp.Case.State != models.CaseStateInvestigating || ackResp.Case.Version != 2 {
		t.Fatalf("ack case = %+v", ackResp.Case)
	}

	code, out, errOut = env.run("cases", "resolve", "case_resolve", "--kind", "false_positive", "--reason", "not exploitable", "--expected-version", "1", "--json")
	if code != 0 {
		t.Fatalf("cases resolve exit=%d stderr=%s", code, errOut)
	}
	var resolveResp struct {
		Case models.Case `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &resolveResp); err != nil {
		t.Fatalf("decode resolve: %v", err)
	}
	if resolveResp.Case.ResolutionKind != models.CaseResolutionFalsePositive || resolveResp.Case.State != models.CaseStateClosed {
		t.Fatalf("resolve case = %+v", resolveResp.Case)
	}

	code, out, errOut = env.run("cases", "accept-risk", "case_accept", "--reason", "compensating control", "--until", "7d", "--expected-version", "1", "--json")
	if code != 0 {
		t.Fatalf("cases accept-risk exit=%d stderr=%s", code, errOut)
	}
	var acceptResp struct {
		Case models.Case `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &acceptResp); err != nil {
		t.Fatalf("decode accept-risk: %v", err)
	}
	if acceptResp.Case.State != models.CaseStateAcceptedRisk || acceptResp.Case.AcceptedUntilMs == nil {
		t.Fatalf("accept-risk case = %+v", acceptResp.Case)
	}

	linkArgs := []string{
		"cases", "link-change", "case_link",
		"--phase", "proposed",
		"--kind", "commit",
		"--repo", "github.com/acme/app",
		"--change-ref", "abc1234",
		"--commit", "sha1:" + strings.Repeat("a", 40),
		"--expected-version", "1",
		"--idempotency-key", "cli-idem-1",
		"--json",
	}
	code, out, errOut = env.run(linkArgs...)
	if code != 0 {
		t.Fatalf("cases link-change exit=%d stderr=%s", code, errOut)
	}
	var linkResp LinkCaseChangeResponse
	if err := json.Unmarshal([]byte(out), &linkResp); err != nil {
		t.Fatalf("decode link-change: %v", err)
	}
	if linkResp.ChangeID == "" || linkResp.CaseID != "case_link" || linkResp.Phase != models.CaseChangePhaseProposed || linkResp.Idempotent {
		t.Fatalf("link response = %+v", linkResp)
	}
	code, out, errOut = env.run(linkArgs...)
	if code != 0 {
		t.Fatalf("idempotent cases link-change exit=%d stderr=%s", code, errOut)
	}
	var idemResp LinkCaseChangeResponse
	if err := json.Unmarshal([]byte(out), &idemResp); err != nil {
		t.Fatalf("decode idempotent link-change: %v", err)
	}
	if idemResp.ChangeID != linkResp.ChangeID || !idemResp.Idempotent {
		t.Fatalf("idempotent link response = %+v, want change %s", idemResp, linkResp.ChangeID)
	}
	if idemResp.CaseVersion < 1 || idemResp.CaseVersion != linkResp.CaseVersion {
		t.Fatalf("idempotent link response case_version = %d, want %d", idemResp.CaseVersion, linkResp.CaseVersion)
	}
	textLinkArgs := linkArgs[:len(linkArgs)-1]
	code, out, errOut = env.run(textLinkArgs...)
	if code != 0 {
		t.Fatalf("idempotent cases link-change text exit=%d stderr=%s", code, errOut)
	}
	if strings.Contains(out, "case_version=0") || !strings.Contains(out, "case_version=") {
		t.Fatalf("idempotent link-change text output missing non-zero case_version:\n%s", out)
	}

	code, out, errOut = env.run("cases", "proofs", "case_proof", "--json")
	if code != 0 {
		t.Fatalf("cases proofs exit=%d stderr=%s", code, errOut)
	}
	var proofsResp CaseProofsResponse
	if err := json.Unmarshal([]byte(out), &proofsResp); err != nil {
		t.Fatalf("decode proofs: %v", err)
	}
	if len(proofsResp.Proofs) != 1 || len(proofsResp.Envelopes) != 1 {
		t.Fatalf("proofs=%d envelopes=%d", len(proofsResp.Proofs), len(proofsResp.Envelopes))
	}
	if proofsResp.Envelopes[0].SigningKeyID != env.keyID {
		t.Fatalf("signing key id = %q, want %q", proofsResp.Envelopes[0].SigningKeyID, env.keyID)
	}
	envelopePath := filepath.Join(t.TempDir(), "envelope.json")
	code, out, errOut = env.run("cases", "proofs", "case_proof", "--output", envelopePath)
	if code != 0 || !strings.Contains(out, envelopePath) {
		t.Fatalf("cases proofs --output exit=%d out=%s stderr=%s", code, out, errOut)
	}
	if data, err := os.ReadFile(envelopePath); err != nil || !bytes.Contains(data, []byte(`"signature_b64"`)) {
		t.Fatalf("saved envelope invalid: err=%v data=%s", err, data)
	}

	code, out, errOut = env.run("maintenance", "create", "--scope", "workspace", "--starts", "now", "--duration", "2h", "--reason", "patch window", "--json")
	if code != 0 {
		t.Fatalf("maintenance create exit=%d stderr=%s", code, errOut)
	}
	var created struct {
		Window models.MaintenanceWindow `json:"maintenance_window"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("decode maintenance create: %v", err)
	}
	if created.Window.ID == "" || created.Window.Scope != models.MaintenanceScopeWorkspace || created.Window.Reason != "patch window" {
		t.Fatalf("created window = %+v", created.Window)
	}
	code, out, errOut = env.run("maintenance", "list", "--json")
	if code != 0 {
		t.Fatalf("maintenance list exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, created.Window.ID) {
		t.Fatalf("maintenance list missing created window:\n%s", out)
	}
	code, out, errOut = env.run("maintenance", "cancel", created.Window.ID, "--json")
	if code != 0 {
		t.Fatalf("maintenance cancel exit=%d stderr=%s", code, errOut)
	}
	code, out, errOut = env.run("maintenance", "list", "--json")
	if code != 0 {
		t.Fatalf("maintenance list after cancel exit=%d stderr=%s", code, errOut)
	}
	if strings.Contains(out, created.Window.ID) {
		t.Fatalf("cancelled window still in active list:\n%s", out)
	}
	code, out, errOut = env.run("maintenance", "list", "--all", "--json")
	if code != 0 {
		t.Fatalf("maintenance list --all exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, created.Window.ID) || !strings.Contains(out, "cancelled_ms") {
		t.Fatalf("cancelled window missing from --all list:\n%s", out)
	}
}

func TestCasesCLIRejectsNonPositiveExpectedVersion(t *testing.T) {
	env := newCLICasesEnv(t)
	base := map[string][]string{
		"ack":         {"cases", "ack", "case_show"},
		"resolve":     {"cases", "resolve", "case_show", "--kind", "manual", "--reason", "handled"},
		"accept-risk": {"cases", "accept-risk", "case_show", "--reason", "handled", "--until", "7d"},
		"link-change": {"cases", "link-change", "case_link", "--phase", "proposed", "--kind", "commit", "--repo", "github.com/acme/app", "--change-ref", "abc1234", "--commit", "sha1:" + strings.Repeat("a", 40)},
	}
	for _, args := range base {
		for _, raw := range []string{"0", "-1"} {
			cmdArgs := append(append([]string(nil), args...), "--expected-version", raw)
			code, _, errOut := env.run(cmdArgs...)
			if code != 2 || !strings.Contains(errOut, "--expected-version must be >= 1") {
				t.Fatalf("%v exit=%d stderr=%s, want exit 2 with validation error", cmdArgs, code, errOut)
			}
		}
	}

	// Omitting --expected-version still auto-fetches the current case version.
	code, out, errOut := env.run("cases", "accept-risk", "case_accept", "--reason", "compensating control", "--until", "7d", "--json")
	if code != 0 {
		t.Fatalf("cases accept-risk without --expected-version exit=%d stderr=%s", code, errOut)
	}
	var autoAccept struct {
		Case models.Case `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &autoAccept); err != nil {
		t.Fatalf("decode auto accept-risk: %v", err)
	}
	if autoAccept.Case.State != models.CaseStateAcceptedRisk || autoAccept.Case.Version != 2 {
		t.Fatalf("auto-fetched accept-risk case = %+v", autoAccept.Case)
	}
	code, _, errOut = env.run("cases", "link-change", "case_link", "--phase", "proposed", "--kind", "commit",
		"--repo", "github.com/acme/app", "--change-ref", "abc1234", "--commit", "sha1:"+strings.Repeat("a", 40))
	if code != 2 || !strings.Contains(errOut, "--expected-version must be >= 1") {
		t.Fatalf("link-change without --expected-version exit=%d stderr=%s, want exit 2", code, errOut)
	}
}

func newOfflineVerifyApp(t *testing.T) (*cliApp, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	for _, key := range []string{"VULNFROG_URL", "VULNFROG_API_KEY", "VULNFROG_WORKSPACE"} {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
	out := &bytes.Buffer{}
	errOut := &bytes.Buffer{}
	app := newApp(out, errOut)
	app.configPath = filepath.Join(t.TempDir(), "missing-config.yaml")
	return app, out, errOut
}

func TestCasesVerifyProofOffline(t *testing.T) {
	env := newCLICasesEnv(t)
	envelopeJSON := env.proofEnvelopeJSON()
	var envelope proof.OfflineEnvelope
	if err := json.Unmarshal(envelopeJSON, &envelope); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	dir := t.TempDir()
	envelopePath := filepath.Join(dir, "envelope.json")
	if err := os.WriteFile(envelopePath, envelopeJSON, 0o600); err != nil {
		t.Fatalf("write envelope: %v", err)
	}
	pubPath := filepath.Join(dir, "pubkey.pem")
	if err := os.WriteFile(pubPath, env.pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}

	app, out, errOut := newOfflineVerifyApp(t)
	code := app.run([]string{"cases", "verify-proof", "--proof", envelopePath, "--pubkey", pubPath, "--json"})
	if code != 0 {
		t.Fatalf("verify-proof offline exit=%d stderr=%s", code, errOut.String())
	}
	var result struct {
		Status                    string `json:"status"`
		Count                     int    `json:"count"`
		SignatureVerified         bool   `json:"signature_verified"`
		CheckpointMatched         bool   `json:"checkpoint_matched"`
		GovernanceReceiptVerified bool   `json:"governance_receipt_verified"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode verify output: %v\n%s", err, out.String())
	}
	if result.Status != "verified" || result.Count != 1 {
		t.Fatalf("verify result = %+v", result)
	}
	if !result.SignatureVerified || result.CheckpointMatched || !result.GovernanceReceiptVerified {
		t.Fatalf("verify flags for server envelope with receipt = %+v", result)
	}

	// Without a governance_receipt the CLI must not claim receipt/chain verification.
	noReceiptEnvelope := envelope
	noReceiptEnvelope.GovernanceReceipt = nil
	noReceiptJSON, err := json.Marshal(noReceiptEnvelope)
	if err != nil {
		t.Fatalf("encode no-receipt envelope: %v", err)
	}
	noReceiptPath := filepath.Join(dir, "no-receipt-envelope.json")
	if err := os.WriteFile(noReceiptPath, noReceiptJSON, 0o600); err != nil {
		t.Fatalf("write no-receipt envelope: %v", err)
	}
	app, out, errOut = newOfflineVerifyApp(t)
	code = app.run([]string{"cases", "verify-proof", "--proof", noReceiptPath, "--pubkey", pubPath, "--json"})
	if code != 0 {
		t.Fatalf("verify-proof without receipt exit=%d stderr=%s", code, errOut.String())
	}
	result = struct {
		Status                    string `json:"status"`
		Count                     int    `json:"count"`
		SignatureVerified         bool   `json:"signature_verified"`
		CheckpointMatched         bool   `json:"checkpoint_matched"`
		GovernanceReceiptVerified bool   `json:"governance_receipt_verified"`
	}{}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode no-receipt verify output: %v\n%s", err, out.String())
	}
	if !result.SignatureVerified || result.CheckpointMatched || result.GovernanceReceiptVerified {
		t.Fatalf("verify flags without receipt = %+v", result)
	}

	// Partial checkpoint flags are rejected with exit code 2.
	for _, partial := range [][]string{
		{"--checkpoint-workspace", env.workspace},
		{"--checkpoint-seq", "1"},
		{"--checkpoint-hash", envelope.GovernanceEntryHash},
		{"--checkpoint-workspace", env.workspace, "--checkpoint-seq", "1"},
	} {
		app, _, errOut = newOfflineVerifyApp(t)
		args := append([]string{"cases", "verify-proof", "--proof", envelopePath, "--pubkey", pubPath}, partial...)
		code = app.run(args)
		if code != 2 || !strings.Contains(errOut.String(), "must be provided together") {
			t.Fatalf("partial checkpoint %v exit=%d stderr=%s", partial, code, errOut.String())
		}
	}

	// Governance checkpoint verification succeeds with the exact checkpoint.
	app, out, errOut = newOfflineVerifyApp(t)
	code = app.run([]string{
		"cases", "verify-proof", "--proof", envelopePath, "--pubkey", pubPath,
		"--checkpoint-workspace", env.workspace,
		"--checkpoint-seq", "1",
		"--checkpoint-hash", envelope.GovernanceEntryHash,
		"--json",
	})
	if code != 0 {
		t.Fatalf("verify-proof with checkpoint exit=%d stderr=%s", code, errOut.String())
	}
	result = struct {
		Status                    string `json:"status"`
		Count                     int    `json:"count"`
		SignatureVerified         bool   `json:"signature_verified"`
		CheckpointMatched         bool   `json:"checkpoint_matched"`
		GovernanceReceiptVerified bool   `json:"governance_receipt_verified"`
	}{}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode checkpoint verify output: %v\n%s", err, out.String())
	}
	if !result.SignatureVerified || !result.CheckpointMatched || !result.GovernanceReceiptVerified {
		t.Fatalf("checkpoint verify flags = %+v", result)
	}

	// A valid governance receipt is the only way governance_receipt_verified is true.
	entry, err := env.store.GetGovernanceChainEntryByEventID(context.Background(), env.workspace, "aud_case_proof")
	if err != nil {
		t.Fatalf("load governance entry: %v", err)
	}
	receiptEnvelope := envelope
	receiptEnvelope.GovernanceReceipt = &proof.GovernanceReceipt{
		PrevHash:         hex.EncodeToString(entry.PrevHash),
		EventTimeMs:      entry.EventTimeMs,
		AuditPayloadHash: hex.EncodeToString(entry.PayloadHash),
	}
	receiptJSON, err := json.Marshal(receiptEnvelope)
	if err != nil {
		t.Fatalf("encode receipt envelope: %v", err)
	}
	receiptPath := filepath.Join(dir, "receipt-envelope.json")
	if err := os.WriteFile(receiptPath, receiptJSON, 0o600); err != nil {
		t.Fatalf("write receipt envelope: %v", err)
	}
	app, out, errOut = newOfflineVerifyApp(t)
	code = app.run([]string{
		"cases", "verify-proof", "--proof", receiptPath, "--pubkey", pubPath,
		"--checkpoint-workspace", env.workspace,
		"--checkpoint-seq", "1",
		"--checkpoint-hash", receiptEnvelope.GovernanceEntryHash,
		"--json",
	})
	if code != 0 {
		t.Fatalf("verify-proof with governance receipt exit=%d stderr=%s", code, errOut.String())
	}
	result = struct {
		Status                    string `json:"status"`
		Count                     int    `json:"count"`
		SignatureVerified         bool   `json:"signature_verified"`
		CheckpointMatched         bool   `json:"checkpoint_matched"`
		GovernanceReceiptVerified bool   `json:"governance_receipt_verified"`
	}{}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode receipt verify output: %v\n%s", err, out.String())
	}
	if !result.SignatureVerified || !result.CheckpointMatched || !result.GovernanceReceiptVerified {
		t.Fatalf("receipt verify flags = %+v", result)
	}

	// Wrong checkpoint sequence fails.
	app, _, errOut = newOfflineVerifyApp(t)
	code = app.run([]string{
		"cases", "verify-proof", "--proof", envelopePath, "--pubkey", pubPath,
		"--checkpoint-workspace", env.workspace,
		"--checkpoint-seq", "99",
		"--checkpoint-hash", envelope.GovernanceEntryHash,
	})
	if code == 0 || !strings.Contains(errOut.String(), "governance_seq") {
		t.Fatalf("wrong checkpoint exit=%d stderr=%s", code, errOut.String())
	}

	// Tampered payload fails signature verification.
	tampered := envelope
	tampered.PayloadJSON = strings.Replace(tampered.PayloadJSON, `"case_id":"case_proof"`, `"case_id":"case_other"`, 1)
	tamperedPath := filepath.Join(dir, "tampered.json")
	data, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("encode tampered envelope: %v", err)
	}
	if err := os.WriteFile(tamperedPath, data, 0o600); err != nil {
		t.Fatalf("write tampered envelope: %v", err)
	}
	app, _, errOut = newOfflineVerifyApp(t)
	code = app.run([]string{"cases", "verify-proof", "--proof", tamperedPath, "--pubkey", pubPath})
	if code == 0 || !strings.Contains(strings.ToLower(errOut.String()), "proof") {
		t.Fatalf("tampered proof exit=%d stderr=%s", code, errOut.String())
	}

	// Wrong public key fails.
	_, otherPubPEM, _, err := proof.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	otherPubPath := filepath.Join(dir, "other-pubkey.pem")
	if err := os.WriteFile(otherPubPath, otherPubPEM, 0o600); err != nil {
		t.Fatalf("write other pubkey: %v", err)
	}
	app, _, errOut = newOfflineVerifyApp(t)
	code = app.run([]string{"cases", "verify-proof", "--proof", envelopePath, "--pubkey", otherPubPath})
	if code == 0 || !strings.Contains(errOut.String(), "signing_key_id") {
		t.Fatalf("wrong pubkey exit=%d stderr=%s", code, errOut.String())
	}

	// Exported {"envelopes":[...]} response from `cases proofs --json` verifies too.
	exportedPath := filepath.Join(dir, "exported.json")
	exported, err := json.Marshal(map[string]any{"envelopes": []proof.OfflineEnvelope{envelope, envelope}})
	if err != nil {
		t.Fatalf("encode exported envelopes: %v", err)
	}
	if err := os.WriteFile(exportedPath, exported, 0o600); err != nil {
		t.Fatalf("write exported envelopes: %v", err)
	}
	app, out, errOut = newOfflineVerifyApp(t)
	code = app.run([]string{"cases", "verify-proof", "--proof", exportedPath, "--pubkey", pubPath, "--json"})
	if code != 0 {
		t.Fatalf("verify exported envelopes exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"count": 2`) {
		t.Fatalf("verify exported output = %s", out.String())
	}

	// Reading from stdin works offline.
	app, _, errOut = newOfflineVerifyApp(t)
	app.stdin = bytes.NewReader(envelopeJSON)
	code = app.run([]string{"cases", "verify-proof", "--proof", "-", "--pubkey", pubPath})
	if code != 0 {
		t.Fatalf("verify stdin exit=%d stderr=%s", code, errOut.String())
	}
}

func TestCasesCLIHelpAndFlagErrorsDoNotLeakAPIKey(t *testing.T) {
	const sentinel = "vfk_super_secret_sentinel"
	cases := [][]string{
		{"--key", sentinel, "cases", "list", "--help"},
		{"--key", sentinel, "cases", "list", "--bad-flag"},
	}
	for _, args := range cases {
		app, out, errOut := newOfflineVerifyApp(t)
		_ = app.run(args)
		combined := out.String() + errOut.String()
		if strings.Contains(combined, sentinel) {
			t.Fatalf("command %v leaked API key in output:\nstdout=%s\nstderr=%s", args, out.String(), errOut.String())
		}
	}
}
