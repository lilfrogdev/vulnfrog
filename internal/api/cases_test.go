package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
)

type versionedCaseOSV map[string][]analyzer.Vulnerability

func (v versionedCaseOSV) QueryBatch(_ context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	out := map[string][]analyzer.Vulnerability{}
	for _, pkg := range pkgs {
		key := pkg.Name + "@" + pkg.Version
		if vulns, ok := v[key]; ok {
			out[key] = vulns
		}
	}
	return out, nil
}

type proofTestKey struct {
	priv  *ecdsa.PrivateKey
	pub   *ecdsa.PublicKey
	keyID string
}

var testProofKey = sync.OnceValues(func() (*proofTestKey, error) {
	privPEM, pubPEM, keyID, err := proof.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	priv, err := proof.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		return nil, err
	}
	pub, err := proof.ParsePublicKeyPEM(pubPEM)
	if err != nil {
		return nil, err
	}
	return &proofTestKey{priv: priv, pub: pub, keyID: keyID}, nil
})

type casesTestEnv struct {
	*testEnv
	srv     *api.Server
	privKey *ecdsa.PrivateKey
	pubKey  *ecdsa.PublicKey
	keyID   string
	wakeRec *requestRecorder
	logs    *lifecycleLogStore
}

func newCasesTestEnv(t *testing.T) *casesTestEnv {
	t.Helper()
	return newCasesTestEnvWithStoreWrapper(t, nil)
}

func newCasesTestEnvWithStoreWrapper(t *testing.T, wrap func(*sqlite.SQLiteStore) store.Store, configure ...func(*api.Options)) *casesTestEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	key, err := testProofKey()
	if err != nil {
		t.Fatalf("load proof key: %v", err)
	}
	priv, pub, keyID := key.priv, key.pub, key.keyID
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	osv := versionedCaseOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID:       "CVE-2026-0001",
			Summary:  "openssl vulnerable package",
			Severity: models.SeverityCritical,
			Fixed:    "3.0.1",
		}},
	}
	logs := &lifecycleLogStore{}
	dispatcher := wakeups.NewDispatcher(st, a, nil)
	if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
		t.Fatalf("set canonical base URL: %v", err)
	}
	var serverStore store.Store = st
	if wrap != nil {
		serverStore = wrap(st)
	}
	opts := api.Options{
		Store:              serverStore,
		Auth:               a,
		OSVQuerier:         osv,
		Alerts:             alerts.NewRouter(st, nil),
		Wakeups:            dispatcher,
		LogStore:           logs,
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
		ProofSigningKey:    priv,
	}
	for _, fn := range configure {
		if fn != nil {
			fn(&opts)
		}
	}
	server := api.NewServer(opts)
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
		t.Fatalf("set canonical base URL: %v", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &casesTestEnv{
		testEnv: &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: serverStore, apiServer: server},
		srv:     server,
		privKey: priv,
		pubKey:  pub,
		keyID:   keyID,
		logs:    logs,
	}
	env.setupAdmin()
	return env
}

func caseTestFacts(opensslVersion string) models.SnapshotFacts {
	now := time.Now().UTC()
	return models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname:      "case-host",
			OS:            "linux",
			Distro:        "ubuntu",
			DistroVersion: "24.04",
			Kernel:        "6.8",
			Arch:          "amd64",
			IPs:           []string{"10.0.0.5"},
		},
		Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}},
		SSH:      models.SSHConfig{Present: false},
		Docker:   models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages: []models.PackageInfo{{Name: "openssl", Version: opensslVersion, Ecosystem: "Ubuntu", Manager: "apt"}},
		CollectorReports: map[string]models.CollectorReport{
			"host":       {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"packages":   {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"ports":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"firewall":   {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"ssh":        {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"docker":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"tls":        {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"compliance": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		},
	}
}

type caseListResponse struct {
	Cases      []models.Case `json:"cases"`
	NextCursor string        `json:"next_cursor"`
}

func (e *casesTestEnv) listCases(token string) caseListResponse {
	e.t.Helper()
	var out caseListResponse
	resp := e.request(http.MethodGet, "/api/v1/cases", nil, token, &out)
	requireStatus(e.t, resp, http.StatusOK)
	return out
}

func (e *casesTestEnv) findPackageCase(token, packageName string) models.Case {
	e.t.Helper()
	for _, c := range e.listCases(token).Cases {
		if c.Kind == models.CaseKindPackage && c.Target.PackageName == packageName {
			return c
		}
	}
	e.t.Fatalf("package case for %q not found", packageName)
	return models.Case{}
}

func (e *casesTestEnv) findCaseByKind(t *testing.T, kind models.CaseKind) models.Case {
	t.Helper()
	for _, c := range e.listCases("").Cases {
		if c.Kind == kind {
			return c
		}
	}
	t.Fatalf("case for kind %q not found", kind)
	return models.Case{}
}

func freshSnapshotBody(version, epoch string, startedAt, collectedAt time.Time) map[string]any {
	facts := caseTestFacts(version)
	facts.SSH.EffectiveObserved = true
	return map[string]any{
		"evidence_epoch": epoch,
		"collected_at":   collectedAt,
		"facts": map[string]any{
			"host":      facts.Host,
			"ports":     facts.Ports,
			"firewall":  facts.Firewall,
			"ssh":       facts.SSH,
			"docker":    facts.Docker,
			"packages":  facts.Packages,
			"tls_certs": facts.TLSCerts,
			"collector_reports": map[string]any{
				"host": map[string]any{
					"status": "complete", "authoritative": true, "coverage_version": 1,
					"started_at": startedAt, "collected_at": collectedAt,
				},
				"packages": map[string]any{
					"status":                  "complete",
					"authoritative":           true,
					"collected_at":            collectedAt,
					"started_at":              startedAt,
					"coverage_version":        1,
					"truncated":               false,
					"ssh_includes_readable":   true,
					"ssh_unresolved_match":    false,
					"ssh_effective_observed":  true,
					"ports_complete_families": true,
					"tls_trust_validated":     map[string]bool{},
				},
			},
		},
	}
}

func TestVerifiedCaseEndToEndAndComplianceClosures(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("case-host")
	_ = hostID

	wakeSrv, wakeRec := newRequestRecorder(t)
	alertSrv, alertRec := newRequestRecorder(t)

	// Wakeup target receives case tokens in the header and no hostname/title in the prompt.
	resp := env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":              "case-agent",
		"target_type":       "agent_webhook",
		"enabled":           true,
		"min_severity":      "info",
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": true,
		"config":            map[string]string{"url": wakeSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "pager",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "info",
		"config":       map[string]string{"routing_key": "rk-case-test-123456", "endpoint": alertSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	// 1. Vulnerable snapshot opens a case and dispatches a case wakeup with a header-only MCP token.
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	env.processOutboxUntil(t, 8*time.Second, func() bool {
		return len(wakeRec.all()) > 0 && len(alertRec.all()) > 0
	})

	wakeReqs := wakeRec.all()
	if len(wakeReqs) == 0 {
		t.Fatal("expected case wakeup delivery on snapshot ingest")
	}
	var caseToken string
	for _, req := range wakeReqs {
		if req.header.Get("X-Vulnfrog-MCP-Token") == "" {
			continue
		}
		caseToken = req.header.Get("X-Vulnfrog-MCP-Token")
		rawBody := string(req.body)
		if strings.Contains(rawBody, "case-host") {
			t.Fatalf("wakeup payload leaked hostname: %s", rawBody)
		}
		if strings.Contains(rawBody, caseToken) {
			t.Fatalf("wakeup payload leaked MCP token")
		}
		if strings.Contains(strings.ToLower(rawBody), "openssl vulnerable package") {
			t.Fatalf("wakeup prompt or payload leaked finding title: %s", rawBody)
		}
	}
	if !strings.HasPrefix(caseToken, "vfo_") {
		t.Fatalf("case wakeup token = %q, want vfo_ header token", caseToken)
	}

	c := env.findPackageCase("", "openssl")
	if c.State != models.CaseStateOpen {
		t.Fatalf("opened case state = %s, want open", c.State)
	}

	// 2. Case-scoped token is denied all REST endpoints.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/cases", nil},
		{http.MethodGet, "/api/v1/hosts", nil},
		{http.MethodGet, "/api/v1/auth/me", nil},
		{http.MethodPost, "/api/v1/cases/" + c.ID + "/changes", map[string]any{}},
	} {
		resp := env.request(tc.method, tc.path, tc.body, caseToken, nil)
		requireStatus(t, resp, http.StatusForbidden)
	}

	if len(alertRec.all()) == 0 {
		t.Fatal("expected PagerDuty trigger delivery")
	}

	// 3. Scoped CI key with only cases:link_change links a deployed change with idempotency and strict state errors.
	linkKeyID, linkKey := createTestAPIKey(t, env.testEnv, "ci-link", []string{models.PermCasesLinkChange})
	_ = linkKeyID
	_, suppressKey := createTestAPIKey(t, env.testEnv, "suppressor", []string{models.PermFindingsSuppress})

	deployBody := map[string]any{
		"phase":                 "deployed",
		"kind":                  "deployment",
		"repository_ref":        "github.com/acme/app",
		"change_ref":            "refs/heads/main",
		"commit_digest":         "sha1:" + strings.Repeat("a", 40),
		"artifact_digest":       "sha256:" + strings.Repeat("b", 64),
		"expected_case_version": c.Version,
	}
	resp, raw := env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", deployBody, linkKey, map[string]string{"Idempotency-Key": "deploy-key-1"})
	requireStatus(t, resp, http.StatusOK)
	var ack struct {
		ChangeID    string `json:"change_id"`
		CaseID      string `json:"case_id"`
		CaseVersion int64  `json:"case_version"`
		Phase       string `json:"phase"`
		Idempotent  bool   `json:"idempotent"`
	}
	if err := json.Unmarshal(raw, &ack); err != nil {
		t.Fatalf("decode link ack: %v: %s", err, raw)
	}
	if ack.ChangeID == "" || ack.CaseID != c.ID || ack.Phase != "deployed" || ack.Idempotent || ack.CaseVersion <= c.Version {
		t.Fatalf("unexpected link acknowledgment: %+v raw=%s", ack, raw)
	}
	if strings.Contains(string(raw), "predicates") || strings.Contains(string(raw), "baseline") || strings.Contains(string(raw), "evidence_epoch") {
		t.Fatalf("link acknowledgment was not minimal: %s", raw)
	}

	resp, raw = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", deployBody, linkKey, map[string]string{"Idempotency-Key": "deploy-key-1"})
	requireStatus(t, resp, http.StatusOK)
	var idemAck struct {
		ChangeID   string `json:"change_id"`
		Idempotent bool   `json:"idempotent"`
	}
	if err := json.Unmarshal(raw, &idemAck); err != nil {
		t.Fatalf("decode idempotent ack: %v", err)
	}
	if idemAck.ChangeID != ack.ChangeID || !idemAck.Idempotent {
		t.Fatalf("idempotent retry ack = %+v, want change %s idempotent=true", idemAck, ack.ChangeID)
	}

	conflictBody := cloneMap(deployBody)
	conflictBody["change_ref"] = "refs/heads/other"
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", conflictBody, linkKey, map[string]string{"Idempotency-Key": "deploy-key-1"})
	requireStatus(t, resp, http.StatusConflict)

	staleBody := cloneMap(deployBody)
	staleBody["expected_case_version"] = c.Version
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", staleBody, linkKey, map[string]string{"Idempotency-Key": "deploy-key-stale"})
	requireStatus(t, resp, http.StatusConflict)

	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", deployBody, suppressKey, map[string]string{"Idempotency-Key": "deploy-key-forbidden"})
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.request(http.MethodPost, "/api/v1/findings/suppress", map[string]any{"fingerprint": "anything"}, linkKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	// 4. Heartbeat returns the deployed evidence epoch.
	var hb struct {
		OK            bool   `json:"ok"`
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	if !hb.OK || hb.EvidenceEpoch == "" {
		t.Fatalf("heartbeat missing evidence_epoch: %+v", hb)
	}
	epoch := hb.EvidenceEpoch

	// 5. Predeployment collection blocks verification.
	preStarted := time.Now().UTC().Add(-10 * time.Minute)
	preCollected := preStarted.Add(time.Second)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", freshSnapshotBody("3.0.1", epoch, preStarted, preCollected), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	var blocked struct {
		Case models.Case `json:"case"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &blocked)
	requireStatus(t, resp, http.StatusOK)
	if blocked.Case.State != models.CaseStateVerificationBlocked || blocked.Case.BlockedReason == "" {
		t.Fatalf("predeployment snapshot did not block verification: %+v", blocked.Case)
	}

	// 6. Fresh authoritative patched snapshot verifies the case and queues signed proof + PagerDuty resolve.
	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", freshSnapshotBody("3.0.1", epoch, startedAt, collectedAt), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	var verified struct {
		Case models.Case `json:"case"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &verified)
	requireStatus(t, resp, http.StatusOK)
	if verified.Case.State != models.CaseStateVerified || verified.Case.ResolutionKind != models.CaseResolutionVerified {
		t.Fatalf("fresh snapshot did not verify case: %+v", verified.Case)
	}

	// 7. Signed proof and offline envelope are returned and verify cryptographically.
	var proofResp struct {
		Proofs    []models.CaseProof      `json:"proofs"`
		Envelopes []proof.OfflineEnvelope `json:"envelopes"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID+"/proofs", nil, "", &proofResp)
	requireStatus(t, resp, http.StatusOK)
	if len(proofResp.Proofs) != 1 || len(proofResp.Envelopes) != 1 {
		t.Fatalf("proofs=%d envelopes=%d, want 1 each", len(proofResp.Proofs), len(proofResp.Envelopes))
	}
	detail, err := proof.VerifyEnvelopeDetailed(proofResp.Envelopes[0], env.pubKey, nil)
	if err != nil {
		t.Fatalf("verify proof envelope: %v", err)
	}
	payload := detail.Payload
	if !detail.GovernanceReceiptVerified || proofResp.Envelopes[0].GovernanceReceipt == nil {
		t.Fatalf("proof envelope missing verified governance receipt: %+v", proofResp.Envelopes[0])
	}
	if payload.CaseID != c.ID || payload.ChangeID != ack.ChangeID || payload.Result != "passed" ||
		proofResp.Envelopes[0].SigningKeyID != env.keyID || proofResp.Proofs[0].GovernanceSeq <= 0 {
		t.Fatalf("unexpected proof payload: %+v envelope=%+v", payload, proofResp.Envelopes[0])
	}

	// Replaying the original idempotent deploy after verification must still ack without re-freezing predicates.
	resp, raw = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", deployBody, linkKey, map[string]string{"Idempotency-Key": "deploy-key-1"})
	requireStatus(t, resp, http.StatusOK)
	var verifiedReplay struct {
		ChangeID    string `json:"change_id"`
		CaseVersion int64  `json:"case_version"`
		Idempotent  bool   `json:"idempotent"`
	}
	if err := json.Unmarshal(raw, &verifiedReplay); err != nil {
		t.Fatalf("decode verified replay: %v: %s", err, raw)
	}
	if verifiedReplay.ChangeID != ack.ChangeID || !verifiedReplay.Idempotent || verifiedReplay.CaseVersion <= ack.CaseVersion {
		t.Fatalf("verified replay ack = %+v, want change %s idempotent=true with current case version", verifiedReplay, ack.ChangeID)
	}

	// Deliver queued PagerDuty resolve and assert resolve action reached the channel.
	env.srv.ProcessDeliveryOutboxOnce(context.Background())
	sawResolve := false
	for _, req := range alertRec.all() {
		payloadMap := decodeBodyMap(t, req.body)
		if payloadMap["event_action"] == alerts.CaseAlertActionResolve {
			sawResolve = true
		}
	}
	if !sawResolve {
		t.Fatalf("PagerDuty resolve was not delivered to channel; deliveries=%d", len(alertRec.all()))
	}

	// 8. Compliance default excludes verified closures; include_verified includes proof columns/rows.
	resp, csvRaw := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv", nil, "")
	requireStatus(t, resp, http.StatusOK)
	records, err := csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
	if err != nil {
		t.Fatalf("parse default POA&M: %v", err)
	}
	if len(records) == 0 || len(records[0]) != 12 {
		t.Fatalf("default POA&M header changed: %v", records[0])
	}
	if strings.Contains(string(csvRaw), c.ID) || strings.Contains(string(csvRaw), ack.ChangeID) {
		t.Fatalf("default POA&M leaked verified closure: %s", csvRaw)
	}

	resp, csvRaw = env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, "")
	requireStatus(t, resp, http.StatusOK)
	records, err = csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
	if err != nil {
		t.Fatalf("parse closure POA&M: %v", err)
	}
	if len(records) == 0 || len(records[0]) != 19 || !strings.Contains(strings.Join(records[0], ","), "Proof Payload Hash") {
		t.Fatalf("closure POA&M header = %v", records[0])
	}
	if !strings.Contains(string(csvRaw), c.ID) || !strings.Contains(string(csvRaw), "refs/heads/main") ||
		!strings.Contains(string(csvRaw), "sha256:"+proofResp.Proofs[0].PayloadHashHex) || !strings.Contains(string(csvRaw), env.keyID) {
		t.Fatalf("closure POA&M missing verified proof row: %s", csvRaw)
	}

	resp, oscalRaw := env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if bytes.Contains(oscalRaw, []byte(c.ID)) || bytes.Contains(oscalRaw, []byte(proofResp.Proofs[0].ID)) {
		t.Fatalf("default OSCAL leaked verified closure")
	}
	resp, oscalRaw = env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json?include_verified=true", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !bytes.Contains(oscalRaw, []byte(c.ID)) || !bytes.Contains(oscalRaw, []byte(proofResp.Proofs[0].ID)) ||
		!bytes.Contains(oscalRaw, []byte("proof-payload-hash")) {
		t.Fatalf("OSCAL closure missing proof metadata")
	}

	// Cross-workspace case access returns 404.
	otherWS := env.createWorkspace(t, "Other Team", "other-team")
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", otherWS, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/cases/"+c.ID+"/proofs", nil, "", otherWS, nil)
	requireStatus(t, resp, http.StatusNotFound)

	// Manual resolve must never accept the reserved "verified" resolution kind.
	resp = env.request(http.MethodPost, "/api/v1/cases/"+c.ID+"/resolve", map[string]any{
		"resolution_kind":       models.CaseResolutionVerified,
		"reason":                "faking it",
		"expected_case_version": verified.Case.Version,
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func TestCaseCategoryProjectionAndMaintenanceWindows(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("case-host")

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	packageCase := env.findPackageCase("", "openssl")

	// Ingest a runtime detection to open a runtime-category case.
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{
		"events": []models.RuntimeEvent{runtimeReverseShellEvent()},
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	var runtimeCase models.Case
	for _, c := range env.listCases("").Cases {
		if c.Kind == models.CaseKindPackage {
			continue
		}
		for _, cf := range mustCaseFindingCategories(t, env, c.ID) {
			if cf == models.CategoryRuntime {
				runtimeCase = c
			}
		}
	}
	if runtimeCase.ID == "" {
		t.Fatal("expected runtime category case")
	}

	role := env.createRole(t, models.DefaultWorkspaceID, "no-runtime", []string{
		models.PermFindingsRead,
		models.PermFindingsSuppress,
		models.PermHostsRead,
	})
	limitedClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "limited@example.com", role.Name)

	var visible caseListResponse
	resp = env.wsRequest(limitedClient, http.MethodGet, "/api/v1/cases", nil, "", models.DefaultWorkspaceID, &visible)
	requireStatus(t, resp, http.StatusOK)
	sawPackage := false
	for _, c := range visible.Cases {
		if c.ID == packageCase.ID {
			sawPackage = true
		}
		if c.ID == runtimeCase.ID {
			t.Fatalf("principal without runtime:read saw runtime case %s", c.ID)
		}
	}
	if !sawPackage {
		t.Fatal("principal with findings:read should see package case")
	}
	resp = env.wsRequest(limitedClient, http.MethodGet, "/api/v1/cases/"+runtimeCase.ID, nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.wsRequest(limitedClient, http.MethodGet, "/api/v1/cases/"+packageCase.ID, nil, "", models.DefaultWorkspaceID, nil)
	requireStatus(t, resp, http.StatusOK)

	// Manual resolve with a valid manual kind succeeds on the runtime case.
	resp = env.request(http.MethodPost, "/api/v1/cases/"+runtimeCase.ID+"/resolve", map[string]any{
		"resolution_kind":       models.CaseResolutionFalsePositive,
		"reason":                "authorized test process",
		"expected_case_version": runtimeCase.Version,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	// Maintenance windows CRUD, duration cap, and validation.
	now := time.Now().UTC()
	validWindow := map[string]any{
		"scope":     "workspace",
		"starts_at": now.Add(time.Minute),
		"ends_at":   now.Add(time.Hour),
		"reason":    "scheduled patching",
	}
	resp = env.request(http.MethodPost, "/api/v1/maintenance-windows", validWindow, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	var created struct {
		Window models.MaintenanceWindow `json:"maintenance_window"`
	}
	resp, raw := env.rawRequest(http.MethodPost, "/api/v1/maintenance-windows", validWindow, "")
	requireStatus(t, resp, http.StatusCreated)
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode maintenance window: %v", err)
	}
	if created.Window.ID == "" || created.Window.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("unexpected maintenance window: %+v", created.Window)
	}

	tooLong := map[string]any{
		"scope":     "workspace",
		"starts_at": now.Add(time.Minute),
		"ends_at":   now.Add(31 * 24 * time.Hour),
		"reason":    "too long",
	}
	resp = env.request(http.MethodPost, "/api/v1/maintenance-windows", tooLong, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	badTags := map[string]any{
		"scope":     "tags",
		"selector":  map[string]string{"bad key": "x"},
		"starts_at": now.Add(time.Minute),
		"ends_at":   now.Add(time.Hour),
		"reason":    "invalid selector",
	}
	resp = env.request(http.MethodPost, "/api/v1/maintenance-windows", badTags, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	missingHost := map[string]any{
		"scope":     "host",
		"host_id":   "hst_missing",
		"starts_at": now.Add(time.Minute),
		"ends_at":   now.Add(time.Hour),
		"reason":    "missing host",
	}
	resp = env.request(http.MethodPost, "/api/v1/maintenance-windows", missingHost, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var listed struct {
		Windows []models.MaintenanceWindow `json:"maintenance_windows"`
	}
	resp = env.request(http.MethodGet, "/api/v1/maintenance-windows", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.Windows) == 0 {
		t.Fatal("expected maintenance window in list")
	}

	resp = env.request(http.MethodDelete, "/api/v1/maintenance-windows/"+created.Window.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	var listedActive struct {
		Windows []models.MaintenanceWindow `json:"maintenance_windows"`
	}
	resp = env.request(http.MethodGet, "/api/v1/maintenance-windows", nil, "", &listedActive)
	requireStatus(t, resp, http.StatusOK)
	for _, w := range listedActive.Windows {
		if w.ID == created.Window.ID {
			t.Fatalf("cancelled maintenance window still listed as active")
		}
	}
	var listedAll struct {
		Windows []models.MaintenanceWindow `json:"maintenance_windows"`
	}
	resp = env.request(http.MethodGet, "/api/v1/maintenance-windows?include_cancelled=true", nil, "", &listedAll)
	requireStatus(t, resp, http.StatusOK)
	sawCancelled := false
	for _, w := range listedAll.Windows {
		if w.ID == created.Window.ID && w.CancelledMs != nil {
			sawCancelled = true
		}
	}
	if !sawCancelled {
		t.Fatal("cancelled maintenance window missing with include_cancelled=true")
	}
}

func mustCaseFindingCategories(t *testing.T, env *casesTestEnv, caseID string) []models.FindingCategory {
	t.Helper()
	findings, err := env.store.ListCaseFindings(context.Background(), models.DefaultWorkspaceID, caseID, false)
	if err != nil {
		t.Fatalf("list case findings: %v", err)
	}
	out := make([]models.FindingCategory, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.Category)
	}
	return out
}

func caseDeployChangeBody(expectedVersion int64) map[string]any {
	return map[string]any{
		"phase":                 "deployed",
		"kind":                  "deployment",
		"repository_ref":        "github.com/acme/app",
		"change_ref":            "refs/heads/main",
		"commit_digest":         "sha1:" + strings.Repeat("a", 40),
		"artifact_digest":       "sha256:" + strings.Repeat("b", 64),
		"expected_case_version": expectedVersion,
	}
}

func TestSnapshotCollectorAuthorityAndMalformedMetadata(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("case-authority-host")

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")

	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "authority-deploy"})
	requireStatus(t, resp, http.StatusOK)

	var hb struct {
		OK            bool   `json:"ok"`
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	if !hb.OK || hb.EvidenceEpoch == "" {
		t.Fatalf("heartbeat missing evidence epoch: %+v", hb)
	}

	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	body := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
	reports := body["facts"].(map[string]any)["collector_reports"].(map[string]any)
	packages := reports["packages"].(map[string]any)
	packages["authoritative"] = false
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	var blocked struct {
		Case models.Case `json:"case"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &blocked)
	requireStatus(t, resp, http.StatusOK)
	if blocked.Case.State != models.CaseStateVerificationBlocked {
		t.Fatalf("explicit authoritative=false did not block verification: %+v", blocked.Case)
	}
	proofs, err := env.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("list proofs: %v", err)
	}
	if len(proofs) != 0 {
		t.Fatalf("blocked verification committed %d proof(s), want 0", len(proofs))
	}

	for name, mutate := range map[string]func(map[string]any){
		"invalid_started_at":     func(p map[string]any) { p["started_at"] = "not-a-timestamp" },
		"invalid_coverage_type":  func(p map[string]any) { p["coverage_version"] = "version-one" },
		"invalid_truncated_type": func(p map[string]any) { p["truncated"] = "yes" },
	} {
		malformed := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
		report := malformed["facts"].(map[string]any)["collector_reports"].(map[string]any)["packages"].(map[string]any)
		mutate(report)
		resp, raw := env.doJSON(http.MethodPost, "/api/v1/ingest/snapshot", malformed, agentToken, nil)
		requireStatus(t, resp, http.StatusBadRequest)
		if !strings.Contains(string(raw), "invalid collector metadata") {
			t.Fatalf("%s response = %s, want invalid collector metadata", name, raw)
		}
	}
}

func TestSnapshotEvidenceMetadataSurvivesRestart(t *testing.T) {
	t.Parallel()
	key, err := testProofKey()
	if err != nil {
		t.Fatalf("load proof key: %v", err)
	}
	priv, pub, keyID := key.priv, key.pub, key.keyID
	osv := versionedCaseOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID:       "CVE-2026-0001",
			Summary:  "openssl vulnerable package",
			Severity: models.SeverityCritical,
			Fixed:    "3.0.1",
		}},
	}
	open := func(st *sqlite.SQLiteStore, disableWorkers bool) (*api.Server, *casesTestEnv, func()) {
		a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
		dispatcher := wakeups.NewDispatcher(st, a, nil)
		if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
			_ = st.Close()
			t.Fatalf("set canonical base URL: %v", err)
		}
		logs := &lifecycleLogStore{}
		srv := api.NewServer(api.Options{
			Store:                  st,
			Auth:                   a,
			OSVQuerier:             osv,
			Alerts:                 alerts.NewRouter(st, nil),
			Wakeups:                dispatcher,
			LogStore:               logs,
			BaseURL:                "http://hub.test",
			DisableRateLimit:       true,
			AllowHTTPBootstrap:     true,
			ProofSigningKey:        priv,
			DisableAnalysisWorkers: disableWorkers,
		})
		ts := httptest.NewServer(srv.Handler())
		if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
			ts.Close()
			_ = st.Close()
			t.Fatalf("set canonical base URL: %v", err)
		}
		jar, err := cookiejar.New(nil)
		if err != nil {
			ts.Close()
			_ = st.Close()
			t.Fatalf("cookie jar: %v", err)
		}
		env := &casesTestEnv{
			testEnv: &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: st, apiServer: srv},
			srv:     srv,
			privKey: priv,
			pubKey:  pub,
			keyID:   keyID,
			logs:    logs,
		}
		closed := false
		closeFn := func() {
			if closed {
				return
			}
			closed = true
			ts.Close()
			_ = st.Close()
		}
		return srv, env, closeFn
	}

	st1, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "restart.db", sqlite.Open)
	_, env1, close1 := open(st1, true)
	env1.setupAdmin()
	_, agentToken := env1.enrollNamedHost("restart-host")
	resp := env1.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env1.findPackageCase("", "openssl")
	resp, _ = env1.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "restart-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env1.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	if hb.EvidenceEpoch == "" {
		t.Fatal("heartbeat missing evidence epoch")
	}
	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	var accepted struct {
		SnapshotID string `json:"snapshot_id"`
	}
	resp = env1.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt), agentToken, &accepted)
	requireStatus(t, resp, http.StatusAccepted)
	if accepted.SnapshotID == "" {
		t.Fatal("async snapshot missing id")
	}
	close1()

	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	srv2, env2, close2 := open(st2, false)
	defer func() {
		_ = srv2.WaitBackgroundTimeout(10 * time.Second)
		close2()
	}()
	deadline := time.Now().Add(10 * time.Second)
	var verified models.Case
	for {
		got, gerr := env2.store.GetCase(context.Background(), models.DefaultWorkspaceID, c.ID)
		if gerr == nil && got.State == models.CaseStateVerified {
			verified = *got
			break
		}
		if time.Now().After(deadline) {
			if gerr != nil {
				t.Fatalf("load case after restart: %v", gerr)
			}
			t.Fatalf("case did not verify after restart: %+v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if verified.ResolutionKind != models.CaseResolutionVerified {
		t.Fatalf("verified case resolution = %q", verified.ResolutionKind)
	}
	proofs, err := env2.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("list proofs after restart: %v", err)
	}
	if len(proofs) != 1 || proofs[0].SnapshotID != accepted.SnapshotID {
		t.Fatalf("proofs after restart = %+v, want 1 for snapshot %s", proofs, accepted.SnapshotID)
	}
	meta, err := env2.store.GetSnapshotEvidenceMeta(context.Background(), models.DefaultWorkspaceID, accepted.SnapshotID)
	if err != nil {
		t.Fatalf("load persisted snapshot evidence meta: %v", err)
	}
	if meta.EvidenceEpoch != hb.EvidenceEpoch || meta.CollectorsJSON == "" || meta.CollectorsJSON == "{}" {
		t.Fatalf("persisted snapshot evidence meta = %+v", meta)
	}
}

func TestCaseRESTProjectionScrubsHiddenPredicatesAndProofAuth(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("case-projection-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")

	now := time.Now().UTC()
	hidden := models.Finding{
		ID:          "fnd_hidden_compliance",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "case-projection-host",
		Fingerprint: "fp-hidden-compliance-0001",
		RuleID:      analyzer.RuleComplianceFIPSDisabled,
		Category:    models.CategoryCompliance,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "Hidden compliance finding",
		Description: "Compliance finding hidden from principal without compliance:read",
		Evidence:    map[string]any{"package": "openssl", "ecosystem": "Ubuntu", "manager": "apt"},
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{hidden}, now); err != nil {
		t.Fatalf("insert hidden finding: %v", err)
	}
	if _, err := env.srv.CasesReconciler().ReconcileHost(context.Background(), models.DefaultWorkspaceID, hostID, nil); err != nil {
		t.Fatalf("reconcile host with hidden finding: %v", err)
	}
	caseFindings, err := env.store.ListCaseFindings(context.Background(), models.DefaultWorkspaceID, c.ID, true)
	if err != nil {
		t.Fatalf("list case findings: %v", err)
	}
	sawHidden := false
	for _, cf := range caseFindings {
		if cf.FindingID == hidden.ID {
			sawHidden = true
		}
	}
	if !sawHidden {
		t.Fatalf("hidden finding was not attached to case: %+v", caseFindings)
	}
	c = env.findPackageCase("", "openssl")
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "projection-deploy"})
	requireStatus(t, resp, http.StatusOK)

	role := env.createRole(t, models.DefaultWorkspaceID, "case-no-compliance", []string{
		models.PermFindingsRead,
		models.PermFindingsSuppress,
		models.PermHostsRead,
	})
	limitedClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "limited-case@example.com", role.Name)
	resp, raw := env.rawRequestWithClient(limitedClient, http.MethodGet, "/api/v1/cases/"+c.ID, nil, "")
	requireStatus(t, resp, http.StatusOK)
	if bytes.Contains(raw, []byte(hidden.ID)) || bytes.Contains(raw, []byte("Hidden compliance finding")) {
		t.Fatalf("case detail leaked hidden finding: %s", raw)
	}
	var projected struct {
		Findings []models.Finding    `json:"findings"`
		Changes  []models.CaseChange `json:"changes"`
	}
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatalf("decode projected case: %v: %s", err, raw)
	}
	if len(projected.Findings) != 1 || projected.Findings[0].ID == hidden.ID {
		t.Fatalf("projected findings = %+v", projected.Findings)
	}
	visibleID := projected.Findings[0].ID
	sawVisiblePredicate := false
	for _, ch := range projected.Changes {
		if strings.TrimSpace(ch.PredicatesJSON) == "" {
			continue
		}
		var set models.FrozenPredicateSet
		if err := json.Unmarshal([]byte(ch.PredicatesJSON), &set); err != nil {
			t.Fatalf("decode projected predicates: %v: %s", err, ch.PredicatesJSON)
		}
		for _, pred := range set.Predicates {
			if pred.FindingID == hidden.ID {
				t.Fatalf("change predicates leaked hidden finding: %s", ch.PredicatesJSON)
			}
			if pred.FindingID == visibleID {
				sawVisiblePredicate = true
			}
		}
	}
	if !sawVisiblePredicate {
		t.Fatalf("projected changes missing visible predicate: %+v", projected.Changes)
	}

	_, exporterOnly := createTestAPIKey(t, env.testEnv, "proof-export-only", []string{models.PermComplianceExport})
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID+"/proofs", nil, exporterOnly, nil)
	requireStatus(t, resp, http.StatusForbidden)
	_, proofsReader := createTestAPIKey(t, env.testEnv, "proof-reader", []string{models.PermComplianceExport, models.PermFindingsRead})
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID+"/proofs", nil, proofsReader, nil)
	requireStatus(t, resp, http.StatusOK)
}

func TestVerifiedClosureExportDerivesFromSignedPredicatesAndEnrichesCVE(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("case-closure-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")

	ctx := context.Background()
	openFindings, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
	if err != nil {
		t.Fatalf("list open findings: %v", err)
	}
	var primary *models.Finding
	for i := range openFindings {
		if openFindings[i].RuleID == analyzer.RuleCVEPackage {
			primary = &openFindings[i]
			break
		}
	}
	if primary == nil {
		t.Fatalf("missing primary CVE finding in %+v", openFindings)
	}
	now := time.Now().UTC()
	historical := models.Finding{
		ID:          "fnd_historical_openssl",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "case-closure-host",
		SnapshotID:  primary.SnapshotID,
		Fingerprint: "fp-historical-openssl-0001",
		RuleID:      analyzer.RuleCVEPackage,
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "Historical openssl finding",
		Description: "Historical finding that must not receive a verified closure",
		Evidence:    map[string]any{"package": "openssl", "ecosystem": "Ubuntu", "manager": "apt", "fixed_version": "3.0.1"},
		CVEIDs:      []string{"CVE-2025-9999"},
		FirstSeenAt: primary.FirstSeenAt,
		LastSeenAt:  primary.FirstSeenAt,
	}
	if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{historical}, now); err != nil {
		t.Fatalf("insert historical finding: %v", err)
	}
	if _, err := env.srv.CasesReconciler().ReconcileHost(ctx, models.DefaultWorkspaceID, hostID, nil); err != nil {
		t.Fatalf("reconcile with historical finding: %v", err)
	}
	active, err := env.store.ListCaseFindings(ctx, models.DefaultWorkspaceID, c.ID, true)
	if err != nil {
		t.Fatalf("list active case findings: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("active case findings before resolve = %+v, want 2", active)
	}
	allOpen, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
	if err != nil {
		t.Fatalf("reload open findings: %v", err)
	}
	remaining := make([]models.Finding, 0, len(allOpen))
	for _, f := range allOpen {
		if f.ID == historical.ID {
			continue
		}
		remaining = append(remaining, f)
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, hostID, remaining, time.Now().UTC()); err != nil {
		t.Fatalf("resolve historical finding: %v", err)
	}
	if _, err := env.srv.CasesReconciler().ReconcileHost(ctx, models.DefaultWorkspaceID, hostID, nil); err != nil {
		t.Fatalf("reconcile after resolving historical finding: %v", err)
	}
	afterResolve, err := env.store.ListCaseFindings(ctx, models.DefaultWorkspaceID, c.ID, true)
	if err != nil || len(afterResolve) != 1 || afterResolve[0].FindingID != primary.ID {
		t.Fatalf("active case findings after resolve = %+v, %v", afterResolve, err)
	}
	allCaseFindings, err := env.store.ListCaseFindings(ctx, models.DefaultWorkspaceID, c.ID, false)
	if err != nil || len(allCaseFindings) < 2 {
		t.Fatalf("historical case findings row missing: %+v, %v", allCaseFindings, err)
	}

	c = env.findPackageCase("", "openssl")
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "closure-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	body := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
	body["facts"].(map[string]any)["collector_reports"].(map[string]any)["compliance"] = map[string]any{
		"status":           "complete",
		"authoritative":    true,
		"collected_at":     collectedAt,
		"started_at":       startedAt,
		"coverage_version": 1,
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	var verified struct {
		Case models.Case `json:"case"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &verified)
	requireStatus(t, resp, http.StatusOK)
	if verified.Case.State != models.CaseStateVerified {
		t.Fatalf("case did not verify: %+v", verified.Case)
	}
	proofs, err := env.store.ListCaseProofs(ctx, models.DefaultWorkspaceID, c.ID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("proofs = %+v, %v", proofs, err)
	}
	var payload proof.Payload
	if err := json.Unmarshal([]byte(proofs[0].PayloadJSON), &payload); err != nil {
		t.Fatalf("decode proof payload: %v", err)
	}
	if len(payload.Predicates) != 1 || !strings.Contains(payload.Predicates[0].ID, primary.ID) {
		t.Fatalf("signed predicates = %+v, want only primary %s", payload.Predicates, primary.ID)
	}

	_, exporterOnly := createTestAPIKey(t, env.testEnv, "closure-export-only", []string{models.PermComplianceExport})
	resp = env.request(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, exporterOnly, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp, csvRaw := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if strings.Contains(string(csvRaw), historical.Title) || strings.Contains(string(csvRaw), historical.Fingerprint) {
		t.Fatalf("CSV attributed historical finding outside signed predicates: %s", csvRaw)
	}
	records, err := csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
	if err != nil {
		t.Fatalf("parse closure CSV: %v", err)
	}
	var closure []string
	for _, rec := range records[1:] {
		if len(rec) >= 19 && rec[12] == c.ID {
			closure = rec
			break
		}
	}
	if closure == nil {
		t.Fatalf("missing closure row for case %s: %s", c.ID, csvRaw)
	}
	if controls := closure[1]; !strings.Contains(controls, "RA-5") || !strings.Contains(controls, "SI-2") || strings.Contains(controls, "CM-6") {
		t.Fatalf("CVE closure controls = %q, want RA-5/SI-2 without CM-6", controls)
	}
	for _, idx := range []int{6, 7} {
		value := strings.TrimSpace(closure[idx])
		if value == "" || strings.HasPrefix(value, "0001-01-01") {
			t.Fatalf("CVE closure date column %d = %q, want a real date", idx, closure[idx])
		}
	}
}

func TestCaseNotificationsNotDuplicatedAcrossSnapshotsAndAdvisoryRefresh(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("case-dedup-host")
	alertSrv, alertRec := newRequestRecorder(t)

	resp := env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "pager-dedup",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "info",
		"config":       map[string]string{"routing_key": "rk-dedup-test-123456", "endpoint": alertSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	for i := 0; i < 3; i++ {
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		env.srv.WaitBackground()
	}
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
	}

	triggers := 0
	for _, req := range alertRec.all() {
		payload := decodeBodyMap(t, req.body)
		if payload["event_action"] == alerts.CaseAlertActionTrigger {
			triggers++
		}
	}
	if triggers != 1 {
		t.Fatalf("PagerDuty trigger count = %d, want exactly 1 across repeated snapshots and advisory refresh", triggers)
	}
}

func TestCaseAcknowledgementStrictVersionAndPolicyPromptValidation(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("case-ack-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")
	ackPath := "/api/v1/cases/" + c.ID + "/acknowledge"

	resp = env.request(http.MethodPost, ackPath, nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodPost, ackPath, json.RawMessage("null"), "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodPost, ackPath, map[string]any{}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodPost, ackPath, map[string]any{"expected_case_version": 0}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodPost, ackPath, map[string]any{"expected_case_version": c.Version}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, ackPath, map[string]any{"expected_case_version": c.Version}, "", nil)
	requireStatus(t, resp, http.StatusConflict)

	for _, prompt := range []string{"Investigate {{host}} now", "Use {{mcp_token}}", "Leak {{title}}"} {
		resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"default_triage_prompt": prompt}, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"default_triage_prompt": "Investigate {{case_id}} via {{resource_uri}} ({{severity}}, {{event}}, {{workspace_id}}, {{mcp_resource}})",
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
}

type failingEvidenceSnapshotStore struct {
	*sqlite.SQLiteStore
	failEvidence atomic.Bool
}

func (s *failingEvidenceSnapshotStore) AcceptSnapshotWithEvidenceAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error) {
	if s.failEvidence.Load() {
		return nil, nil, fmt.Errorf("injected snapshot evidence failure")
	}
	return s.SQLiteStore.AcceptSnapshotWithEvidenceAtomic(ctx, workspaceID, host, snap, drift, fimFindings, evidenceMeta, enqueueJob, baseURL, maxPending)
}

func (s *failingEvidenceSnapshotStore) AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int, confirm store.AgentTokenConfirmation, opts ...store.CommitAnalysisOptions) (*models.Host, *models.AnalysisJob, *store.AgentTokenConfirmResult, error) {
	if s.failEvidence.Load() {
		return nil, nil, nil, fmt.Errorf("injected snapshot evidence failure")
	}
	return s.SQLiteStore.AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx, workspaceID, host, snap, drift, fimFindings, evidenceMeta, enqueueJob, baseURL, maxPending, confirm, opts...)
}

type missingEvidenceMetaStore struct {
	*sqlite.SQLiteStore
}

func (s *missingEvidenceMetaStore) GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error) {
	return nil, store.ErrNotFound
}

func TestSnapshotEvidenceFailureAndMissingMetadataCommitZeroProofs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("evidence write failure aborts snapshot and commits zero proofs", func(t *testing.T) {
		t.Parallel()
		var wrapped *failingEvidenceSnapshotStore
		env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
			wrapped = &failingEvidenceSnapshotStore{SQLiteStore: st}
			return wrapped
		})
		_, agentToken := env.enrollNamedHost("evidence-failure-host")
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		c := env.findPackageCase("", "openssl")
		resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "evidence-failure-deploy"})
		requireStatus(t, resp, http.StatusOK)
		var hb struct {
			EvidenceEpoch string `json:"evidence_epoch"`
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
		requireStatus(t, resp, http.StatusOK)

		wrapped.failEvidence.Store(true)
		startedAt := time.Now().UTC()
		time.Sleep(5 * time.Millisecond)
		collectedAt := time.Now().UTC()
		body := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
		body["facts"].(map[string]any)["collector_reports"].(map[string]any)["compliance"] = map[string]any{
			"status":           "complete",
			"authoritative":    true,
			"collected_at":     collectedAt,
			"started_at":       startedAt,
			"coverage_version": 1,
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
		requireStatus(t, resp, http.StatusInternalServerError)
		proofs, err := env.store.ListCaseProofs(ctx, models.DefaultWorkspaceID, c.ID)
		if err != nil {
			t.Fatalf("list proofs: %v", err)
		}
		if len(proofs) != 0 {
			t.Fatalf("proofs committed after evidence failure: %+v", proofs)
		}
	})

	t.Run("missing evidence metadata blocks verification with zero proofs", func(t *testing.T) {
		t.Parallel()
		env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
			return &missingEvidenceMetaStore{SQLiteStore: st}
		})
		_, agentToken := env.enrollNamedHost("missing-meta-host")
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		c := env.findPackageCase("", "openssl")
		resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "missing-meta-deploy"})
		requireStatus(t, resp, http.StatusOK)
		var hb struct {
			EvidenceEpoch string `json:"evidence_epoch"`
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
		requireStatus(t, resp, http.StatusOK)
		startedAt := time.Now().UTC()
		time.Sleep(5 * time.Millisecond)
		collectedAt := time.Now().UTC()
		body := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
		body["facts"].(map[string]any)["collector_reports"].(map[string]any)["compliance"] = map[string]any{
			"status":           "complete",
			"authoritative":    true,
			"collected_at":     collectedAt,
			"started_at":       startedAt,
			"coverage_version": 1,
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		env.srv.WaitBackground()
		proofs, err := env.store.ListCaseProofs(ctx, models.DefaultWorkspaceID, c.ID)
		if err != nil {
			t.Fatalf("list proofs: %v", err)
		}
		if len(proofs) != 0 {
			t.Fatalf("proofs committed without evidence metadata: %+v", proofs)
		}
	})
}

func TestMixedCategoryProofAndRestrictedExportsHideRestrictedMembers(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("mixed-proof-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")

	now := time.Now().UTC()
	hidden := models.Finding{
		ID:          "fnd_mixed_hidden_compliance",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "mixed-proof-host",
		Fingerprint: "fp-mixed-hidden-compliance-0001",
		RuleID:      analyzer.RuleComplianceFIPSDisabled,
		Category:    models.CategoryCompliance,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Mixed hidden compliance finding",
		Description: "Restricted compliance member",
		Evidence:    map[string]any{"package": "openssl", "ecosystem": "Ubuntu", "manager": "apt", "fixed_version": "3.0.1"},
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{hidden}, now); err != nil {
		t.Fatalf("insert hidden finding: %v", err)
	}
	if _, err := env.srv.CasesReconciler().ReconcileHost(context.Background(), models.DefaultWorkspaceID, hostID, nil); err != nil {
		t.Fatalf("reconcile mixed host: %v", err)
	}
	c = env.findPackageCase("", "openssl")
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "mixed-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	body := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
	body["facts"].(map[string]any)["collector_reports"].(map[string]any)["compliance"] = map[string]any{
		"status":           "complete",
		"authoritative":    true,
		"collected_at":     collectedAt,
		"started_at":       startedAt,
		"coverage_version": 1,
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	proofs, err := env.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("proofs = %+v, err=%v, want 1 mixed proof", proofs, err)
	}
	proofID := proofs[0].ID
	payloadHash := "sha256:" + proofs[0].PayloadHashHex

	_, restricted := createTestAPIKey(t, env.testEnv, "restricted-exporter", []string{models.PermComplianceExport, models.PermFindingsRead})
	resp, raw := env.doJSON(http.MethodGet, "/api/v1/cases/"+c.ID, nil, restricted, nil)
	requireStatus(t, resp, http.StatusOK)
	for _, forbidden := range []string{proofID, payloadHash, hidden.ID, hidden.Title} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("restricted case detail leaked %q: %s", forbidden, raw)
		}
	}
	var detail struct {
		Proofs []models.CaseProof `json:"proofs"`
	}
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("decode restricted detail: %v", err)
	}
	if len(detail.Proofs) != 0 {
		t.Fatalf("restricted case detail returned %d mixed-category proof(s)", len(detail.Proofs))
	}

	resp, raw = env.doJSON(http.MethodGet, "/api/v1/cases/"+c.ID+"/proofs", nil, restricted, nil)
	requireStatus(t, resp, http.StatusOK)
	var proofResp struct {
		Proofs    []models.CaseProof      `json:"proofs"`
		Envelopes []proof.OfflineEnvelope `json:"envelopes"`
	}
	if err := json.Unmarshal(raw, &proofResp); err != nil {
		t.Fatalf("decode restricted proofs: %v", err)
	}
	if len(proofResp.Proofs) != 0 || len(proofResp.Envelopes) != 0 {
		t.Fatalf("restricted proof listing leaked mixed proof: %+v", proofResp)
	}
	for _, forbidden := range []string{proofID, payloadHash, hidden.Title} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("restricted proof listing leaked %q: %s", forbidden, raw)
		}
	}

	resp, raw = env.doJSON(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, restricted, nil)
	requireStatus(t, resp, http.StatusOK)
	for _, forbidden := range []string{c.ID, proofID, payloadHash, hidden.Title, hidden.Fingerprint} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("restricted POA&M leaked %q: %s", forbidden, raw)
		}
	}
	resp, raw = env.doJSON(http.MethodGet, "/api/v1/compliance/oscal.json?include_verified=true", nil, restricted, nil)
	requireStatus(t, resp, http.StatusOK)
	for _, forbidden := range []string{c.ID, proofID, payloadHash, hidden.Title, hidden.Fingerprint} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("restricted OSCAL leaked %q: %s", forbidden, raw)
		}
	}

	// Admin with full compliance visibility still sees the mixed proof and closure.
	resp, raw = env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !bytes.Contains(raw, []byte(c.ID)) || !bytes.Contains(raw, []byte(payloadHash)) {
		t.Fatalf("admin POA&M missing mixed closure: %s", raw)
	}
}

func TestCaseCategoryProjectionSeverityFiltersAndMutationResponses(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("projection-mutations-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.1")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	ctx := context.Background()
	now := time.Now().UTC()

	casesByPkg := map[string]models.Case{}
	for _, pkg := range []string{"openssl", "bash", "curl"} {
		hidden := models.Finding{
			ID:          "fnd_hidden_" + pkg,
			WorkspaceID: models.DefaultWorkspaceID,
			HostID:      hostID,
			Hostname:    "projection-mutations-host",
			Fingerprint: "fp-hidden-" + pkg,
			RuleID:      analyzer.RuleComplianceFIPSDisabled,
			Category:    models.CategoryCompliance,
			Severity:    models.SeverityCritical,
			Status:      models.FindingStatusOpen,
			Title:       "Hidden compliance " + pkg,
			Description: "Hidden compliance member",
			Evidence:    map[string]any{"package": pkg, "ecosystem": "Ubuntu", "manager": "apt", "fixed_version": "1.0.1"},
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{hidden}, now); err != nil {
			t.Fatalf("insert hidden finding %s: %v", pkg, err)
		}
		if _, err := env.srv.CasesReconciler().ReconcileHost(ctx, models.DefaultWorkspaceID, hostID, nil); err != nil {
			t.Fatalf("reconcile hidden %s: %v", pkg, err)
		}
		c := findPackageCaseByName(t, env, pkg)
		if pkg != "curl" {
			resp, _ := env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "hidden-only-deploy-" + pkg})
			requireStatus(t, resp, http.StatusOK)
		}
		visible := models.Finding{
			ID:          "fnd_visible_" + pkg,
			WorkspaceID: models.DefaultWorkspaceID,
			HostID:      hostID,
			Hostname:    "projection-mutations-host",
			Fingerprint: "fp-visible-" + pkg,
			RuleID:      analyzer.RuleCVEPackage,
			Category:    models.CategoryCVE,
			Severity:    models.SeverityHigh,
			Status:      models.FindingStatusOpen,
			Title:       "Visible finding " + pkg,
			Description: "Visible package member",
			Evidence:    map[string]any{"package": pkg, "ecosystem": "Ubuntu", "manager": "apt", "fixed_version": "1.0.1"},
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{visible}, now); err != nil {
			t.Fatalf("insert visible finding %s: %v", pkg, err)
		}
		if _, err := env.srv.CasesReconciler().ReconcileHost(ctx, models.DefaultWorkspaceID, hostID, nil); err != nil {
			t.Fatalf("reconcile visible %s: %v", pkg, err)
		}
		casesByPkg[pkg] = findPackageCaseByName(t, env, pkg)
	}

	role := env.createRole(t, models.DefaultWorkspaceID, "case-projection-role", []string{
		models.PermFindingsRead,
		models.PermFindingsSuppress,
		models.PermHostsRead,
	})
	restrictedClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "projection@example.com", role.Name)

	var criticalList caseListResponse
	resp = env.wsRequest(restrictedClient, http.MethodGet, "/api/v1/cases?severity=critical", nil, "", models.DefaultWorkspaceID, &criticalList)
	requireStatus(t, resp, http.StatusOK)
	for _, c := range criticalList.Cases {
		if c.Target.PackageName == "openssl" || c.Target.PackageName == "bash" || c.Target.PackageName == "curl" {
			t.Fatalf("severity=critical matched projected case with hidden critical-only severity: %+v", c)
		}
	}
	var highList caseListResponse
	resp = env.wsRequest(restrictedClient, http.MethodGet, "/api/v1/cases?severity=high", nil, "", models.DefaultWorkspaceID, &highList)
	requireStatus(t, resp, http.StatusOK)
	highIDs := map[string]models.Case{}
	for _, c := range highList.Cases {
		highIDs[c.ID] = c
	}
	for _, pkg := range []string{"openssl", "bash", "curl"} {
		projected, ok := highIDs[casesByPkg[pkg].ID]
		if !ok {
			t.Fatalf("severity=high missing projected case %s", pkg)
		}
		if projected.Severity != models.SeverityHigh || projected.ActiveFindingCount != 1 || projected.ActiveChangeID != "" {
			t.Fatalf("projected %s case = %+v, want high count=1 active_change_id empty", pkg, projected)
		}
	}

	resp, raw := env.rawRequestWithClient(restrictedClient, http.MethodGet, "/api/v1/cases/"+casesByPkg["openssl"].ID, nil, "")
	requireStatus(t, resp, http.StatusOK)
	if bytes.Contains(raw, []byte("fnd_hidden_openssl")) || bytes.Contains(raw, []byte("Hidden compliance openssl")) {
		t.Fatalf("case detail leaked hidden finding: %s", raw)
	}
	var detail struct {
		Case     models.Case         `json:"case"`
		Findings []models.Finding    `json:"findings"`
		Changes  []models.CaseChange `json:"changes"`
	}
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("decode projected detail: %v", err)
	}
	if detail.Case.Severity != models.SeverityHigh || detail.Case.ActiveFindingCount != 1 || detail.Case.ActiveChangeID != "" {
		t.Fatalf("projected detail case = %+v", detail.Case)
	}
	if len(detail.Findings) != 1 || detail.Findings[0].ID != "fnd_visible_openssl" {
		t.Fatalf("projected detail findings = %+v", detail.Findings)
	}
	if len(detail.Changes) != 0 {
		t.Fatalf("hidden-only change was not dropped: %+v", detail.Changes)
	}

	mutationCases := []struct {
		pkg  string
		path string
		body map[string]any
	}{
		{"curl", "/acknowledge", map[string]any{"expected_case_version": casesByPkg["curl"].Version}},
		{"openssl", "/accept-risk", map[string]any{"reason": "accepted", "accepted_until": now.Add(time.Hour), "expected_case_version": casesByPkg["openssl"].Version}},
		{"bash", "/resolve", map[string]any{"resolution_kind": models.CaseResolutionManual, "reason": "done", "expected_case_version": casesByPkg["bash"].Version}},
	}
	for _, mc := range mutationCases {
		latest, lerr := env.store.GetCase(context.Background(), models.DefaultWorkspaceID, casesByPkg[mc.pkg].ID)
		if lerr != nil {
			t.Fatalf("reload case %s: %v", mc.pkg, lerr)
		}
		delete(mc.body, "expected_case_version")
		mc.body["expected_case_version"] = latest.Version
		resp, raw = env.rawRequestWithClient(restrictedClient, http.MethodPost, "/api/v1/cases/"+casesByPkg[mc.pkg].ID+mc.path, mc.body, "")
		requireStatus(t, resp, http.StatusOK)
		var out struct {
			Case models.Case `json:"case"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode %s response: %v: %s", mc.path, err, raw)
		}
		if out.Case.Severity != models.SeverityHigh || out.Case.ActiveFindingCount != 1 || out.Case.ActiveChangeID != "" {
			t.Fatalf("%s response leaked unprojected case: %+v", mc.path, out.Case)
		}
		if bytes.Contains(raw, []byte("fnd_hidden_")) || bytes.Contains(raw, []byte("Hidden compliance")) {
			t.Fatalf("%s response leaked hidden member: %s", mc.path, raw)
		}
	}
}

func findPackageCaseByName(t *testing.T, env *casesTestEnv, pkg string) models.Case {
	t.Helper()
	for _, c := range env.listCases("").Cases {
		if c.Kind == models.CaseKindPackage && c.Target.PackageName == pkg {
			return c
		}
	}
	t.Fatalf("package case for %q not found", pkg)
	return models.Case{}
}

func TestVerifiedClosureExportKeepsImmutableEpisodeFactsAfterRecurrence(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("closure-recurrence-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")
	ctx := context.Background()
	openBefore, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID, Status: models.FindingStatusOpen})
	if err != nil {
		t.Fatalf("list open findings: %v", err)
	}
	var original models.Finding
	for _, f := range openBefore {
		if f.RuleID == analyzer.RuleCVEPackage {
			original = f
			break
		}
	}
	if original.ID == "" {
		t.Fatalf("missing original CVE finding in %+v", openBefore)
	}

	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "recurrence-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	body := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
	body["facts"].(map[string]any)["collector_reports"].(map[string]any)["compliance"] = map[string]any{
		"status":           "complete",
		"authoritative":    true,
		"collected_at":     collectedAt,
		"started_at":       startedAt,
		"coverage_version": 1,
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	proofs, err := env.store.ListCaseProofs(ctx, models.DefaultWorkspaceID, c.ID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("proofs = %+v, err=%v", proofs, err)
	}

	readClosureRow := func() []string {
		t.Helper()
		resp, csvRaw := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, "")
		requireStatus(t, resp, http.StatusOK)
		records, err := csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
		if err != nil {
			t.Fatalf("parse POA&M CSV: %v", err)
		}
		for _, rec := range records[1:] {
			if len(rec) >= 19 && rec[12] == c.ID {
				return rec
			}
		}
		t.Fatalf("missing verified closure row for case %s: %s", c.ID, csvRaw)
		return nil
	}
	beforeRow := readClosureRow()
	if beforeRow[4] != string(original.Severity) {
		t.Fatalf("closure severity = %q, want original %q", beforeRow[4], original.Severity)
	}

	// Simulate a later recurrence overwriting the mutable finding row.
	now := time.Now().UTC().Add(time.Minute)
	recurrence := models.Finding{
		ID:          original.ID,
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "closure-recurrence-host",
		Fingerprint: original.Fingerprint,
		RuleID:      analyzer.RuleCVEPackage,
		Category:    models.CategoryCVE,
		Severity:    models.SeverityLow,
		Status:      models.FindingStatusOpen,
		Title:       "Recurred changed finding",
		Description: "Changed mutable recurrence data",
		Evidence:    map[string]any{"package": "openssl", "ecosystem": "Ubuntu", "manager": "apt", "fixed_version": "3.0.1"},
		CVEIDs:      []string{"CVE-2099-9999"},
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{recurrence}, now); err != nil {
		t.Fatalf("upsert recurrence finding: %v", err)
	}
	if _, err := env.srv.CasesReconciler().ReconcileHost(ctx, models.DefaultWorkspaceID, hostID, nil); err != nil {
		t.Fatalf("reconcile recurrence: %v", err)
	}
	renamedHost, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host before rename: %v", err)
	}
	renamedHost.Hostname = "closure-recurrence-renamed"
	if err := env.store.UpsertHost(ctx, *renamedHost); err != nil {
		t.Fatalf("rename host: %v", err)
	}

	afterRow := readClosureRow()
	if afterRow[3] != "case-host" {
		t.Fatalf("closure hostname = %q, want immutable original %q", afterRow[3], "case-host")
	}
	for _, idx := range []int{1, 2, 3, 4, 5, 6, 7, 12, 13, 15, 16, 17, 18} {
		if afterRow[idx] != beforeRow[idx] {
			t.Fatalf("immutable closure column %d changed after recurrence: before=%q after=%q", idx, beforeRow[idx], afterRow[idx])
		}
	}
	if afterRow[4] == string(models.SeverityLow) {
		t.Fatalf("closure row used mutable recurrence severity: %v", afterRow)
	}
	resp, oscalRaw := env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json?include_verified=true", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !bytes.Contains(oscalRaw, []byte(c.ID)) || !bytes.Contains(oscalRaw, []byte("sha256:"+proofs[0].PayloadHashHex)) {
		t.Fatalf("OSCAL closure disappeared after recurrence")
	}
}

func TestBlockedWakeupReceiverDoesNotBlockSnapshotAndDeliversAfterRelease(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("blocked-wakeup-host")

	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	finished := make(chan struct{}, 1)
	var requests atomic.Int32
	blockedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		requests.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"evt_ok"}`)
		select {
		case finished <- struct{}{}:
		default:
		}
	}))
	defer blockedSrv.Close()
	var releaseOnce sync.Once
	releaseReceiver := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseReceiver()

	resp := env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":              "blocked-agent",
		"target_type":       "agent_webhook",
		"enabled":           true,
		"min_severity":      "info",
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": true,
		"config":            map[string]string{"url": blockedSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	loopCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go env.srv.RunDeliveryOutboxLoop(loopCtx)

	start := time.Now()
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	elapsed := time.Since(start)
	requireStatus(t, resp, http.StatusOK)
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("snapshot ingest blocked for %s with blocked wakeup receiver", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(12 * time.Second):
		t.Fatal("wakeup delivery never reached receiver")
	}
	releaseReceiver()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("wakeup delivery did not complete after release")
	}
	if requests.Load() != 1 {
		t.Fatalf("wakeup requests = %d, want 1", requests.Load())
	}
}

func TestLegacyUnsafeTriagePromptDoesNotBlockUnrelatedPolicyUpdate(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	ctx := context.Background()
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.DefaultTriagePrompt = "Unsafe legacy prompt {{mcp_token}}"
	if err := env.store.UpsertPolicy(ctx, policy); err != nil {
		t.Fatalf("seed legacy policy: %v", err)
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"cert_warn_days": 14}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	updated, err := env.store.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	if updated.CertWarnDays != 14 {
		t.Fatalf("cert_warn_days = %d, want 14", updated.CertWarnDays)
	}
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"default_triage_prompt": "Still unsafe {{mcp_token}}"}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestAdvisoryCaseEscalationUsesCaseDedupAndOutboxWithoutFindingOpened(t *testing.T) {
	t.Parallel()
	fx := newAdvisoryFixture(t)
	fx.setVulns("openssl", advisoryVuln("CVE-2024-1111"))
	fx.setVulns("bash")
	fx.setEPSS("CVE-2024-1111", 0.05)
	fx.setEPSS("CVE-2024-2222", 0.05)

	env := newAdvisoryReevalEnv(t, fx)
	env.setupAdmin()
	_, agentToken := env.enrollHost()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": reevalFacts()}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
	}

	alertSrv, alertRec := newRequestRecorder(t)
	wakeSrv, wakeRec := newRequestRecorder(t)
	var channelResp struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "case-escalation-pager",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "info",
		"config":       map[string]string{"routing_key": "rk-case-escalation-123456", "endpoint": alertSrv.URL},
	}, "", &channelResp)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":              "case-escalation-agent",
		"target_type":       "agent_webhook",
		"enabled":           true,
		"min_severity":      "info",
		"events":            []string{models.WakeupEventFindingOpened, models.WakeupEventKEVPromoted, models.WakeupEventKEVCVE, models.WakeupEventEPSSSpike},
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": true,
		"config":            map[string]string{"url": wakeSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	c := findPackageCaseByName(t, &casesTestEnv{testEnv: env.testEnv}, "openssl")
	fx.promote("CVE-2024-1111", `"kev-v2"`)
	fx.setEPSS("CVE-2024-1111", 0.45)
	resp = env.request(http.MethodPost, "/api/v1/advisories/refresh", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	processOutboxUntil(t, env.srv, 8*time.Second, func() bool {
		return len(alertRec.all()) > 0 && len(wakeRec.all()) > 0
	})

	expectedDedup := alerts.CasePagerDutyDedupKey(models.DefaultWorkspaceID, channelResp.Channel.ID, c.ID, c.Episode)
	sawEscalationAlert := false
	for _, req := range alertRec.all() {
		payload := decodeBodyMap(t, req.body)
		if payload["dedup_key"] == expectedDedup && payload["event_action"] == alerts.CaseAlertActionTrigger {
			sawEscalationAlert = true
		}
	}
	if !sawEscalationAlert {
		t.Fatalf("case escalation did not use case PagerDuty dedup key %q; alerts=%d", expectedDedup, len(alertRec.all()))
	}
	sawEscalationWakeup := false
	sawCaseFindingOpened := false
	for _, req := range wakeRec.all() {
		payload := decodeBodyMap(t, req.body)
		if payload["case_id"] != c.ID {
			continue
		}
		switch payload["event"] {
		case models.WakeupEventKEVPromoted, models.WakeupEventEPSSSpike, models.WakeupEventKEVCVE:
			sawEscalationWakeup = true
		case models.WakeupEventFindingOpened:
			sawCaseFindingOpened = true
		}
	}
	if !sawEscalationWakeup {
		t.Fatal("case escalation did not deliver through case wakeup outbox")
	}
	if sawCaseFindingOpened {
		t.Fatal("case escalation emitted finding_opened event")
	}
}

func deployCaseAndGetEvidenceEpoch(t *testing.T, env *casesTestEnv, agentToken, caseID string, expectedVersion int64, deployKey string) string {
	t.Helper()
	resp, _ := env.doJSON(http.MethodPost, "/api/v1/cases/"+caseID+"/changes", caseDeployChangeBody(expectedVersion), "", map[string]string{"Idempotency-Key": deployKey})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	return hb.EvidenceEpoch
}

func submitVerificationSnapshot(t *testing.T, env *casesTestEnv, agentToken, epoch string, mutate func(map[string]any)) {
	t.Helper()
	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	body := freshSnapshotBody("3.0.1", epoch, startedAt, collectedAt)
	if mutate != nil {
		mutate(body)
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
}

func requireVerificationBlockedWithoutProofs(t *testing.T, env *casesTestEnv, caseID, wantReason string) {
	t.Helper()
	var blocked struct {
		Case models.Case `json:"case"`
	}
	resp := env.request(http.MethodGet, "/api/v1/cases/"+caseID, nil, "", &blocked)
	requireStatus(t, resp, http.StatusOK)
	if blocked.Case.State != models.CaseStateVerificationBlocked || blocked.Case.BlockedReason != wantReason {
		t.Fatalf("case %s = %+v, want verification_blocked/%s", caseID, blocked.Case, wantReason)
	}
	proofs, err := env.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, caseID)
	if err != nil {
		t.Fatalf("list proofs: %v", err)
	}
	if len(proofs) != 0 {
		t.Fatalf("proofs committed for blocked case %s: %+v", caseID, proofs)
	}
}

func TestVerificationBlocksMissingCollectedAtWithZeroProofs(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("missing-collected-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")
	epoch := deployCaseAndGetEvidenceEpoch(t, env, agentToken, c.ID, c.Version, "missing-collected-deploy")
	submitVerificationSnapshot(t, env, agentToken, epoch, func(body map[string]any) {
		delete(body, "collected_at")
	})
	requireVerificationBlockedWithoutProofs(t, env, c.ID, "missing_collected_at")
}

func TestVerificationBlocksUnwiredAnalyzerOSVWithZeroProofs(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
		opts.Analyzer = analyzer.New(nil)
		opts.OSVQuerier = nil
		opts.OSVClient = nil
	})
	hostID, agentToken := env.enrollNamedHost("osv-unwired-host")
	var accepted struct {
		SnapshotID string `json:"snapshot_id"`
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, &accepted)
	requireStatus(t, resp, http.StatusOK)
	ctx := context.Background()
	meta, err := env.store.GetSnapshotEvidenceMeta(ctx, models.DefaultWorkspaceID, accepted.SnapshotID)
	if err != nil {
		t.Fatalf("get snapshot evidence meta: %v", err)
	}
	if meta.OSVOutcomeRecorded {
		t.Fatalf("unwired OSV analyzer recorded osv outcome: %+v", meta)
	}
	if meta.OSVFailed {
		t.Fatalf("unwired OSV analyzer flagged osv failure: %+v", meta)
	}

	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	hostRow, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("reload host: %v", err)
	}
	findings, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{{
		Fingerprint: "fp_unwired_osv",
		RuleID:      "cve.openssl",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Status:      models.FindingStatusOpen,
		Title:       "OpenSSL vulnerable package",
		Description: "openssl is vulnerable",
		CVEIDs:      []string{"CVE-2026-0001"},
		Evidence: map[string]any{
			"package": "openssl", "version": "3.0.0", "ecosystem": "ubuntu",
			"fixed_version": "3.0.1", "vulnerabilities": []string{"CVE-2026-0001"},
		},
	}}, now)
	if err != nil || len(findings) != 1 {
		t.Fatalf("upsert finding: %v len=%d", err, len(findings))
	}
	finding := findings[0]
	memberHash := sha256.Sum256([]byte("member:case_unwired"))
	keyHash := sha256.Sum256([]byte("key:case_unwired"))
	targetHash := sha256.Sum256([]byte("target:" + finding.ID))
	hostState, err := env.store.GetHostCaseState(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("get host case state: %v", err)
	}
	if err := env.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            models.DefaultWorkspaceID,
		HostID:                 hostID,
		ExpectedHostRevision:   hostRow.Revision,
		ExpectedCaseGeneration: hostState.CaseGeneration,
		ExpectedSnapshotID:     hostRow.LatestSnapshotID,
		NowMs:                  nowMs,
		UpsertCases: []models.Case{{
			ID:         "case_unwired",
			HostID:     hostID,
			Kind:       models.CaseKindPackage,
			Target:     models.CaseTarget{Kind: models.CaseKindPackage, Ecosystem: "Ubuntu", Manager: "apt", PackageName: "openssl", Arch: "amd64"},
			State:      models.CaseStateOpen,
			Severity:   models.SeverityHigh,
			Version:    0,
			MemberHash: append([]byte(nil), memberHash[:]...),
			CaseKey:    append([]byte(nil), keyHash[:]...),
			CreatedMs:  nowMs,
		}},
		CaseFindings: map[string][]models.CaseFinding{
			"case_unwired": {{
				CaseID:      "case_unwired",
				FindingID:   finding.ID,
				Fingerprint: finding.Fingerprint,
				RuleID:      finding.RuleID,
				Category:    finding.Category,
				TargetHash:  append([]byte(nil), targetHash[:]...),
				FirstSeenMs: nowMs,
				LastSeenMs:  nowMs,
				Active:      true,
			}},
		},
	}); err != nil {
		t.Fatalf("seed package case: %v", err)
	}

	epoch := deployCaseAndGetEvidenceEpoch(t, env, agentToken, "case_unwired", 1, "unwired-deploy")
	submitVerificationSnapshot(t, env, agentToken, epoch, nil)
	requireVerificationBlockedWithoutProofs(t, env, "case_unwired", "osv_outcome_missing")
}

func TestVerificationBlocksSkippedOSVWithZeroProofs(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("osv-skipped-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")
	epoch := deployCaseAndGetEvidenceEpoch(t, env, agentToken, c.ID, c.Version, "osv-skipped-deploy")
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"enable_osv": false}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	submitVerificationSnapshot(t, env, agentToken, epoch, nil)
	requireVerificationBlockedWithoutProofs(t, env, c.ID, "osv_outcome_missing")
}

func setupCaseNotificationReceivers(t *testing.T, env *casesTestEnv) (*requestRecorder, *requestRecorder) {
	t.Helper()
	alertSrv, alertRec := newRequestRecorder(t)
	wakeSrv, wakeRec := newRequestRecorder(t)
	resp := env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "maint-pager",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "info",
		"config":       map[string]string{"routing_key": "rk-maint-test-123456", "endpoint": alertSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":              "maint-agent",
		"target_type":       "agent_webhook",
		"enabled":           true,
		"min_severity":      "info",
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": true,
		"config":            map[string]string{"url": wakeSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	return alertRec, wakeRec
}

func createMaintenanceWindow(t *testing.T, env *casesTestEnv, startsAt, endsAt time.Time) models.MaintenanceWindow {
	t.Helper()
	var created struct {
		Window models.MaintenanceWindow `json:"maintenance_window"`
	}
	resp := env.request(http.MethodPost, "/api/v1/maintenance-windows", map[string]any{
		"scope":     "workspace",
		"starts_at": startsAt,
		"ends_at":   endsAt,
		"reason":    "scheduled maintenance",
	}, "", &created)
	requireStatus(t, resp, http.StatusCreated)
	return created.Window
}

func tlsCaseSnapshotBody(epoch string, certs []models.TLSCertInfo, startedAt, collectedAt time.Time, trustSupplement map[string]bool) map[string]any {
	facts := caseTestFacts("3.0.0")
	facts.Packages = nil
	facts.TLSCerts = certs
	tlsReport := map[string]any{
		"status":           "complete",
		"authoritative":    true,
		"started_at":       startedAt,
		"collected_at":     collectedAt,
		"coverage_version": 1,
		"truncated":        false,
	}
	if trustSupplement != nil {
		tlsReport["tls_trust_validated"] = trustSupplement
	}
	return map[string]any{
		"evidence_epoch": epoch,
		"collected_at":   collectedAt,
		"facts": map[string]any{
			"host":      facts.Host,
			"ports":     facts.Ports,
			"firewall":  facts.Firewall,
			"ssh":       facts.SSH,
			"docker":    facts.Docker,
			"packages":  facts.Packages,
			"tls_certs": facts.TLSCerts,
			"collector_reports": map[string]any{
				"tls": tlsReport,
			},
		},
	}
}

func portCaseSnapshotBody(epoch string, ports []models.ListeningSocket, startedAt, collectedAt time.Time, includeDockerReport bool) map[string]any {
	facts := caseTestFacts("3.0.0")
	facts.Packages = nil
	facts.Ports = ports
	facts.Firewall = models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "allow", Rules: []models.FirewallRule{}}
	reports := map[string]any{
		"ports": map[string]any{
			"status":                  "complete",
			"authoritative":           true,
			"started_at":              startedAt,
			"collected_at":            collectedAt,
			"coverage_version":        1,
			"truncated":               false,
			"ports_complete_families": true,
		},
	}
	if includeDockerReport {
		reports["docker"] = map[string]any{
			"status":           "unsupported",
			"error":            "",
			"authoritative":    false,
			"started_at":       startedAt,
			"collected_at":     collectedAt,
			"coverage_version": 1,
		}
	}
	return map[string]any{
		"evidence_epoch": epoch,
		"collected_at":   collectedAt,
		"facts": map[string]any{
			"host":              facts.Host,
			"ports":             facts.Ports,
			"firewall":          facts.Firewall,
			"ssh":               facts.SSH,
			"docker":            facts.Docker,
			"packages":          facts.Packages,
			"tls_certs":         facts.TLSCerts,
			"collector_reports": reports,
		},
	}
}

func TestVerificationBlocksTLSTrustErrorsAndDuplicates(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	trustedTrue := true
	trustedFalse := false
	baseCert := models.TLSCertInfo{
		Source: "probe", Target: "api.example.com:443", Subject: "CN=api.example.com", Issuer: "CN=Test CA",
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), DaysRemaining: 365,
		TLSVersion: "", CipherSuite: "TLS_AES_128_GCM_SHA256", PublicKeyAlgo: "ECDSA", PublicKeyBits: 256,
		SignatureAlgo: "SHA256-ECDSA",
	}
	initialCert := baseCert
	initialCert.SelfSigned = true

	cases := []struct {
		name     string
		fresh    func(startedAt, collectedAt time.Time) []models.TLSCertInfo
		supp     map[string]bool
		wantCode string
	}{
		{
			name: "trust_error_invalidates_trusted_cert",
			fresh: func(startedAt, collectedAt time.Time) []models.TLSCertInfo {
				cert := baseCert
				cert.TrustVerified = &trustedTrue
				cert.TrustError = "x509: certificate signed by unknown authority"
				return []models.TLSCertInfo{cert}
			},
			supp:     map[string]bool{"api.example.com:443": true},
			wantCode: "tls_trust_unvalidated",
		},
		{
			name: "duplicate_certs_sticky_false",
			fresh: func(startedAt, collectedAt time.Time) []models.TLSCertInfo {
				bad := baseCert
				bad.TrustVerified = &trustedFalse
				bad.TrustError = "x509: certificate signed by unknown authority"
				good := baseCert
				good.TrustVerified = &trustedTrue
				return []models.TLSCertInfo{bad, good}
			},
			wantCode: "tls_trust_unvalidated",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env := newCasesTestEnv(t)
			_, agentToken := env.enrollNamedHost("tls-trust-host")

			initial := tlsCaseSnapshotBody("", []models.TLSCertInfo{initialCert}, now.Add(-time.Minute), now.Add(-time.Minute), nil)
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", initial, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)
			c := env.findCaseByKind(t, models.CaseKindTLS)

			resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "tls-trust-" + tc.name})
			requireStatus(t, resp, http.StatusOK)
			var hb struct {
				EvidenceEpoch string `json:"evidence_epoch"`
			}
			resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
			requireStatus(t, resp, http.StatusOK)

			startedAt := time.Now().UTC()
			time.Sleep(5 * time.Millisecond)
			collectedAt := time.Now().UTC()
			body := tlsCaseSnapshotBody(hb.EvidenceEpoch, tc.fresh(startedAt, collectedAt), startedAt, collectedAt, tc.supp)
			resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
			requireStatus(t, resp, http.StatusOK)
			env.srv.WaitBackground()

			var blocked struct {
				Case models.Case `json:"case"`
			}
			resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &blocked)
			requireStatus(t, resp, http.StatusOK)
			if blocked.Case.State != models.CaseStateVerificationBlocked || blocked.Case.BlockedReason != tc.wantCode {
				t.Fatalf("case = %+v, want verification_blocked/%s", blocked.Case, tc.wantCode)
			}
			proofs, err := env.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
			if err != nil {
				t.Fatalf("list proofs: %v", err)
			}
			if len(proofs) != 0 {
				t.Fatalf("proofs committed despite invalid TLS trust: %+v", proofs)
			}
		})
	}
}

func TestRejectedSnapshotDoesNotMutateHostTags(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("tag-reject-host")
	now := time.Now().UTC()

	valid := freshSnapshotBody("3.0.1", "epoch-tags-1", now.Add(-time.Minute), now.Add(-time.Minute))
	valid["tags"] = map[string]string{"env": "prod"}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", valid, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"invalid_collection_mode", func(body map[string]any) {
			body["facts"].(map[string]any)["collection_mode"] = "bogus"
		}},
		{"invalid_evidence_epoch", func(body map[string]any) {
			body["evidence_epoch"] = "bad epoch"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := freshSnapshotBody("3.0.1", "epoch-tags-1", now, now)
			body["tags"] = map[string]string{"env": "hijacked", "role": "injected"}
			tc.mutate(body)
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
			requireStatus(t, resp, http.StatusBadRequest)

			var tags hostTagsResponse
			resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID+"/tags", nil, "", &tags)
			requireStatus(t, resp, http.StatusOK)
			if tags.Tags["env"] != "prod" {
				t.Fatalf("rejected snapshot changed env tag: %+v", tags.Tags)
			}
			if _, ok := tags.Tags["role"]; ok {
				t.Fatalf("rejected snapshot added role tag: %+v", tags.Tags)
			}
		})
	}
}

func sshCaseSnapshotBody(epoch string, ssh models.SSHConfig, startedAt, collectedAt time.Time, supplement map[string]any) map[string]any {
	facts := caseTestFacts("3.0.0")
	facts.Packages = nil
	facts.SSH = ssh
	sshReport := map[string]any{
		"status":           "complete",
		"authoritative":    true,
		"started_at":       startedAt,
		"collected_at":     collectedAt,
		"coverage_version": 1,
		"truncated":        false,
	}
	for key, value := range supplement {
		sshReport[key] = value
	}
	return map[string]any{
		"evidence_epoch": epoch,
		"collected_at":   collectedAt,
		"facts": map[string]any{
			"host":              facts.Host,
			"ports":             facts.Ports,
			"firewall":          facts.Firewall,
			"ssh":               facts.SSH,
			"docker":            facts.Docker,
			"packages":          facts.Packages,
			"tls_certs":         facts.TLSCerts,
			"collector_reports": map[string]any{"ssh": sshReport},
		},
	}
}

func TestSSHVerificationRejectsSupplementalEffectiveObservedWithoutFactsEvidence(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("ssh-supp-host")
	now := time.Now().UTC()

	initial := sshCaseSnapshotBody("", models.SSHConfig{
		Present: true, PermitRootLogin: "yes", PasswordAuthentication: "no",
		PermitEmptyPasswords: "no", EffectiveObserved: true,
	}, now.Add(-time.Minute), now.Add(-time.Minute), nil)
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", initial, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findCaseByKind(t, models.CaseKindSSH)

	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "ssh-supp-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)

	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	body := sshCaseSnapshotBody(hb.EvidenceEpoch, models.SSHConfig{
		Present: true, PermitRootLogin: "no", PasswordAuthentication: "no",
		PermitEmptyPasswords: "no", EffectiveObserved: false,
	}, startedAt, collectedAt, map[string]any{
		"ssh_effective_observed": true,
		"ssh_includes_readable":  true,
		"ssh_unresolved_match":   false,
	})
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	var blocked struct {
		Case models.Case `json:"case"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &blocked)
	requireStatus(t, resp, http.StatusOK)
	if blocked.Case.State != models.CaseStateVerificationBlocked {
		t.Fatalf("supplemental ssh_effective_observed bypassed facts evidence: %+v", blocked.Case)
	}
	proofs, err := env.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil {
		t.Fatalf("list proofs: %v", err)
	}
	if len(proofs) != 0 {
		t.Fatalf("blocked SSH verification committed %d proof(s), want 0", len(proofs))
	}
}

func TestVerifiedPortCaseEndToEndWithDockerUnsupported(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("port-case-host")
	now := time.Now().UTC()

	initialPorts := []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, PID: 4242, Process: "postgres", Public: true}}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", portCaseSnapshotBody("", initialPorts, now.Add(-time.Minute), now.Add(-time.Minute), false), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	var portCase models.Case
	for _, candidate := range env.listCases("").Cases {
		if candidate.Kind == models.CaseKindPort && candidate.Target.Port == 5432 {
			portCase = candidate
			break
		}
	}
	if portCase.ID == "" {
		t.Fatal("port case for 5432 not found")
	}
	c := portCase

	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "port-case-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)

	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", portCaseSnapshotBody(hb.EvidenceEpoch, nil, startedAt, collectedAt, true), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	var verified struct {
		Case models.Case `json:"case"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &verified)
	requireStatus(t, resp, http.StatusOK)
	if verified.Case.State != models.CaseStateVerified || verified.Case.ResolutionKind != models.CaseResolutionVerified {
		t.Fatalf("port case not verified: %+v", verified.Case)
	}
	var proofResp struct {
		Proofs    []models.CaseProof      `json:"proofs"`
		Envelopes []proof.OfflineEnvelope `json:"envelopes"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID+"/proofs", nil, "", &proofResp)
	requireStatus(t, resp, http.StatusOK)
	if len(proofResp.Proofs) != 1 || len(proofResp.Envelopes) != 1 {
		t.Fatalf("proofs=%d envelopes=%d, want 1 each", len(proofResp.Proofs), len(proofResp.Envelopes))
	}
	if _, err := proof.VerifyEnvelopeDetailed(proofResp.Envelopes[0], env.pubKey, nil); err != nil {
		t.Fatalf("verify port proof envelope: %v", err)
	}
}

func TestCaseOpenedDuringMaintenanceDefersThenDelivers(t *testing.T) {
	t.Parallel()
	t.Run("cancel wakes deferred case opening", func(t *testing.T) {
		t.Parallel()
		env := newCasesTestEnv(t)
		alertRec, wakeRec := setupCaseNotificationReceivers(t, env)
		_, agentToken := env.enrollNamedHost("maint-cancel-host")
		now := time.Now().UTC()
		window := createMaintenanceWindow(t, env, now.Add(-time.Minute), now.Add(time.Hour))
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		env.srv.WaitBackground()
		for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
		}
		if len(alertRec.all()) != 0 || len(wakeRec.all()) != 0 {
			t.Fatalf("maintenance window leaked notifications: alerts=%d wakeups=%d", len(alertRec.all()), len(wakeRec.all()))
		}
		resp = env.request(http.MethodDelete, "/api/v1/maintenance-windows/"+window.ID, nil, "", nil)
		requireStatus(t, resp, http.StatusOK)
		env.processOutboxUntil(t, 8*time.Second, func() bool {
			return len(alertRec.all()) > 0 && len(wakeRec.all()) > 0
		})
	})

	t.Run("expiry delivers deferred case opening", func(t *testing.T) {
		t.Parallel()
		env := newCasesTestEnv(t)
		alertRec, wakeRec := setupCaseNotificationReceivers(t, env)
		_, agentToken := env.enrollNamedHost("maint-expiry-host")
		now := time.Now().UTC()
		createMaintenanceWindow(t, env, now.Add(-time.Minute), now.Add(1500*time.Millisecond))
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		env.srv.WaitBackground()
		for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
		}
		if len(alertRec.all()) != 0 || len(wakeRec.all()) != 0 {
			t.Fatalf("maintenance window leaked notifications: alerts=%d wakeups=%d", len(alertRec.all()), len(wakeRec.all()))
		}
		env.processOutboxUntil(t, 8*time.Second, func() bool {
			return len(alertRec.all()) > 0 && len(wakeRec.all()) > 0
		})
	})
}

func TestCaseResolvedDuringMaintenanceProducesNoNotifications(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	alertRec, wakeRec := setupCaseNotificationReceivers(t, env)
	_, agentToken := env.enrollNamedHost("maint-resolve-host")
	now := time.Now().UTC()
	window := createMaintenanceWindow(t, env, now.Add(-time.Minute), now.Add(time.Hour))
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
	}
	c := env.findPackageCase("", "openssl")
	resp = env.request(http.MethodPost, "/api/v1/cases/"+c.ID+"/resolve", map[string]any{
		"resolution_kind":       models.CaseResolutionFalsePositive,
		"reason":                "resolved during maintenance",
		"expected_case_version": c.Version,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodDelete, "/api/v1/maintenance-windows/"+window.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	deadline := time.Now().Add(300 * time.Millisecond)
	for {
		for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(alertRec.all()) != 0 || len(wakeRec.all()) != 0 {
		t.Fatalf("resolved-in-maintenance case notified after cancel: alerts=%d wakeups=%d", len(alertRec.all()), len(wakeRec.all()))
	}
}

func TestUnreadableSSHIncludeDoesNotBlockPackageVerification(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("ssh-unreadable-pkg-host")
	now := time.Now().UTC()

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", freshSnapshotBody("3.0.0", "", now.Add(-time.Minute), now.Add(-time.Minute)), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")

	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "ssh-unreadable-pkg-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)

	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	body := freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt)
	facts := body["facts"].(map[string]any)
	sshCfg := facts["ssh"].(models.SSHConfig)
	sshCfg.Present = true
	sshCfg.UnreadableIncludes = []string{"/etc/ssh/sshd_config.d/99-secret.conf"}
	facts["ssh"] = sshCfg
	reports := facts["collector_reports"].(map[string]any)
	reports["ssh"] = map[string]any{
		"status":           "partial",
		"authoritative":    false,
		"started_at":       startedAt,
		"collected_at":     collectedAt,
		"coverage_version": 1,
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	var detail struct {
		Case   models.Case        `json:"case"`
		Proofs []models.CaseProof `json:"proofs"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Case.State != models.CaseStateVerified || len(detail.Proofs) != 1 {
		t.Fatalf("unreadable SSH include blocked unrelated package case: state=%s reason=%q proofs=%d", detail.Case.State, detail.Case.BlockedReason, len(detail.Proofs))
	}
}

func TestQueueFullSnapshotRejectionDoesNotMutateHostTags(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
		opts.DisableAnalysisWorkers = true
		opts.AsyncMaxPending = 1
	})

	_, token1 := env.enrollNamedHost("queue-host-1")
	host2, token2 := env.enrollNamedHost("queue-host-2")
	now := time.Now().UTC()

	seed := freshSnapshotBody("3.0.1", "ep-q1", now.Add(-time.Minute), now.Add(-time.Minute))
	seed["tags"] = map[string]string{"env": "prod"}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", seed, token2, nil)
	requireStatus(t, resp, http.StatusOK)

	fill := freshSnapshotBody("3.0.1", "ep-q2", now, now)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", fill, token1, nil)
	requireStatus(t, resp, http.StatusAccepted)

	overflow := freshSnapshotBody("3.0.1", "ep-q3", now, now)
	overflow["tags"] = map[string]string{"env": "mutated", "extra": "leak"}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", overflow, token2, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)

	var tags hostTagsResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+host2+"/tags", nil, "", &tags)
	requireStatus(t, resp, http.StatusOK)
	if tags.Tags["env"] != "prod" {
		t.Fatalf("503 rejected snapshot mutated env tag: %+v", tags.Tags)
	}
	if _, ok := tags.Tags["extra"]; ok {
		t.Fatalf("503 rejected snapshot added extra tag: %+v", tags.Tags)
	}
}

func TestIngestAcceptsManyLongTLSEndpointsWithoutCollectorMetaOverflow(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("many-tls-host")
	now := time.Now().UTC()
	trusted := true
	certs := make([]models.TLSCertInfo, 128)
	pad := strings.Repeat("a", 105)
	for i := range certs {
		certs[i] = models.TLSCertInfo{
			Source:        "probe",
			Target:        fmt.Sprintf("ep-%03d-%s.example.com:443", i, pad),
			Subject:       "CN=example.com",
			Issuer:        "CN=CA",
			NotBefore:     now.Add(-24 * time.Hour),
			NotAfter:      now.Add(60 * 24 * time.Hour),
			DaysRemaining: 60,
			TLSVersion:    "TLS 1.3",
			TrustVerified: &trusted,
		}
	}
	body := tlsCaseSnapshotBody("ep-many-tls", certs, now, now, nil)
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
}

func TestCaseSeverityEscalationNotifiesHighThresholdDestinations(t *testing.T) {
	t.Parallel()
	osv := versionedCaseOSV{
		"openssl@3.0.0": []analyzer.Vulnerability{{
			ID:       "CVE-2026-1001",
			Summary:  "low severity openssl advisory",
			Severity: models.SeverityLow,
			Fixed:    "3.0.1",
		}},
	}
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
		opts.OSVQuerier = osv
	})
	_, agentToken := env.enrollNamedHost("case-sev-escalation-host")
	highAlertSrv, highAlertRec := newRequestRecorder(t)
	lowAlertSrv, lowAlertRec := newRequestRecorder(t)
	highWakeSrv, highWakeRec := newRequestRecorder(t)
	lowWakeSrv, lowWakeRec := newRequestRecorder(t)

	var highChannelResp struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp := env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "high-only-pager",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "high",
		"config":       map[string]string{"routing_key": "rk-high-escalation-123456", "endpoint": highAlertSrv.URL},
	}, "", &highChannelResp)
	requireStatus(t, resp, http.StatusOK)

	var lowChannelResp struct {
		Channel models.AlertChannel `json:"channel"`
	}
	resp = env.request(http.MethodPost, "/api/v1/alert-channels", map[string]any{
		"name":         "low-all-pager",
		"type":         "pagerduty",
		"enabled":      true,
		"min_severity": "low",
		"config":       map[string]string{"routing_key": "rk-low-escalation-123456", "endpoint": lowAlertSrv.URL},
	}, "", &lowChannelResp)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":              "high-only-agent",
		"target_type":       "agent_webhook",
		"enabled":           true,
		"min_severity":      "high",
		"repeat_mode":       models.WakeupRepeatOnce,
		"events":            []string{models.WakeupEventFindingOpened},
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": true,
		"config":            map[string]string{"url": highWakeSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":              "low-once-agent",
		"target_type":       "agent_webhook",
		"enabled":           true,
		"min_severity":      "low",
		"repeat_mode":       models.WakeupRepeatOnce,
		"events":            []string{models.WakeupEventFindingOpened},
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": true,
		"config":            map[string]string{"url": lowWakeSrv.URL},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	processOutboxUntil(t, env.srv, 8*time.Second, func() bool {
		return len(lowAlertRec.all()) == 1 && len(lowWakeRec.all()) == 1
	})

	c := env.findPackageCase("", "openssl")
	if c.Severity != models.SeverityLow {
		t.Fatalf("initial case severity = %s, want low", c.Severity)
	}
	if len(highAlertRec.all()) != 0 {
		t.Fatalf("low-severity case triggered high-threshold alert channel: %d", len(highAlertRec.all()))
	}
	if len(highWakeRec.all()) != 0 {
		t.Fatalf("low-severity case triggered high-threshold wakeup: %d", len(highWakeRec.all()))
	}
	if len(lowAlertRec.all()) != 1 || len(lowWakeRec.all()) != 1 {
		t.Fatalf("low-threshold initial deliveries: alerts=%d wakeups=%d, want 1/1", len(lowAlertRec.all()), len(lowWakeRec.all()))
	}

	// Prune delivered outbox rows so escalation tests durable per-destination dedupe, not just outbox keys.
	if _, err := env.store.PruneDeliveryOutbox(context.Background(), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("prune delivery outbox: %v", err)
	}
	time.Sleep(15 * time.Millisecond)

	osv["openssl@3.0.0"] = append(osv["openssl@3.0.0"], analyzer.Vulnerability{
		ID:       "CVE-2026-2002",
		Summary:  "high severity openssl advisory",
		Severity: models.SeverityHigh,
		Fixed:    "3.0.2",
	})
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	processOutboxUntil(t, env.srv, 8*time.Second, func() bool {
		return len(highAlertRec.all()) > 0 && len(highWakeRec.all()) > 0
	})

	expectedDedup := alerts.CasePagerDutyDedupKey(models.DefaultWorkspaceID, highChannelResp.Channel.ID, c.ID, c.Episode)
	triggers := 0
	for _, req := range highAlertRec.all() {
		payload := decodeBodyMap(t, req.body)
		if payload["dedup_key"] == expectedDedup && payload["event_action"] == alerts.CaseAlertActionTrigger {
			triggers++
		}
	}
	if triggers != 1 {
		t.Fatalf("escalated case PagerDuty trigger count = %d, want 1", triggers)
	}
	wakeupsDelivered := 0
	for _, req := range highWakeRec.all() {
		payload := decodeBodyMap(t, req.body)
		if payload["case_id"] == c.ID && payload["event"] == models.WakeupEventFindingOpened {
			wakeupsDelivered++
		}
	}
	if wakeupsDelivered != 1 {
		t.Fatalf("escalated case wakeup count = %d, want 1", wakeupsDelivered)
	}
	if len(lowAlertRec.all()) != 1 || len(lowWakeRec.all()) != 1 {
		t.Fatalf("already-notified low-threshold destinations duplicated after post-prune escalation: alerts=%d wakeups=%d", len(lowAlertRec.all()), len(lowWakeRec.all()))
	}

	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
	}
	if len(highAlertRec.all()) != 1 || len(highWakeRec.all()) != 1 || len(lowAlertRec.all()) != 1 || len(lowWakeRec.all()) != 1 {
		t.Fatalf("repeat snapshot at same high severity produced duplicates: high=%d/%d low=%d/%d",
			len(highAlertRec.all()), len(highWakeRec.all()), len(lowAlertRec.all()), len(lowWakeRec.all()))
	}
}

type caseQueryCountingStore struct {
	*sqlite.SQLiteStore
	getFinding                atomic.Int64
	listCases                 atomic.Int64
	listCaseFindings          atomic.Int64
	listCaseChanges           atomic.Int64
	listCaseFindingsByCaseIDs atomic.Int64
	getFindingsByIDs          atomic.Int64
}

func (s *caseQueryCountingStore) reset() {
	s.getFinding.Store(0)
	s.listCases.Store(0)
	s.listCaseFindings.Store(0)
	s.listCaseChanges.Store(0)
	s.listCaseFindingsByCaseIDs.Store(0)
	s.getFindingsByIDs.Store(0)
}

func (s *caseQueryCountingStore) ListCases(ctx context.Context, workspaceID string, filter store.CaseFilter) ([]models.Case, error) {
	s.listCases.Add(1)
	return s.SQLiteStore.ListCases(ctx, workspaceID, filter)
}

func (s *caseQueryCountingStore) GetFinding(ctx context.Context, workspaceID, findingID string) (*models.Finding, error) {
	s.getFinding.Add(1)
	return s.SQLiteStore.GetFinding(ctx, workspaceID, findingID)
}

func (s *caseQueryCountingStore) ListCaseFindings(ctx context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error) {
	s.listCaseFindings.Add(1)
	return s.SQLiteStore.ListCaseFindings(ctx, workspaceID, caseID, activeOnly)
}

func (s *caseQueryCountingStore) ListCaseChanges(ctx context.Context, workspaceID, caseID string) ([]models.CaseChange, error) {
	s.listCaseChanges.Add(1)
	return s.SQLiteStore.ListCaseChanges(ctx, workspaceID, caseID)
}

func (s *caseQueryCountingStore) ListCaseFindingsByCaseIDs(ctx context.Context, workspaceID string, caseIDs []string, activeOnly bool) (map[string][]models.CaseFinding, error) {
	s.listCaseFindingsByCaseIDs.Add(1)
	return s.SQLiteStore.ListCaseFindingsByCaseIDs(ctx, workspaceID, caseIDs, activeOnly)
}

func (s *caseQueryCountingStore) GetFindingsByIDs(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Finding, error) {
	s.getFindingsByIDs.Add(1)
	return s.SQLiteStore.GetFindingsByIDs(ctx, workspaceID, findingIDs)
}

func TestCaseListBatchesCaseProjectionQueries(t *testing.T) {
	t.Parallel()
	var counting *caseQueryCountingStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		counting = &caseQueryCountingStore{SQLiteStore: st}
		return counting
	})
	ctx := context.Background()
	hostID, _ := env.enrollNamedHost("case-batch-list-host")
	now := time.Now().UTC()
	nowMs := now.UnixMilli()

	const caseCount = 25
	const findingsPerCase = 4
	rawFindings := make([]models.Finding, 0, caseCount*findingsPerCase)
	for ci := 0; ci < caseCount; ci++ {
		for fi := 0; fi < findingsPerCase; fi++ {
			rawFindings = append(rawFindings, models.Finding{
				Fingerprint: fmt.Sprintf("fp_case_batch_%02d_%02d", ci, fi),
				RuleID:      "cve.batch",
				Category:    models.CategoryCVE,
				Severity:    models.SeverityHigh,
				Status:      models.FindingStatusOpen,
				Title:       fmt.Sprintf("batch finding %d-%d", ci, fi),
				Description: "batch listing finding",
			})
		}
	}
	findings, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, rawFindings, now)
	if err != nil || len(findings) != len(rawFindings) {
		t.Fatalf("seed findings: len=%d err=%v", len(findings), err)
	}
	host, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host: %v", err)
	}
	state, err := env.store.GetHostCaseState(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host case state: %v", err)
	}
	upsertCases := make([]models.Case, 0, caseCount)
	caseFindings := make(map[string][]models.CaseFinding, caseCount)
	for ci := 0; ci < caseCount; ci++ {
		caseID := fmt.Sprintf("cas_batch_%02d", ci)
		key := sha256.Sum256([]byte("case-key:" + caseID))
		member := sha256.Sum256([]byte("member:" + caseID))
		group := findings[ci*findingsPerCase : (ci+1)*findingsPerCase]
		links := make([]models.CaseFinding, 0, findingsPerCase)
		for fi, f := range group {
			targetHash := sha256.Sum256([]byte(fmt.Sprintf("target:%s:%d", caseID, fi)))
			links = append(links, models.CaseFinding{
				WorkspaceID:  models.DefaultWorkspaceID,
				CaseID:       caseID,
				FindingID:    f.ID,
				Fingerprint:  f.Fingerprint,
				RuleID:       f.RuleID,
				Category:     f.Category,
				TargetHash:   append([]byte(nil), targetHash[:]...),
				FirstSeenMs:  nowMs,
				LastSeenMs:   nowMs,
				Active:       true,
				EvidenceHash: append([]byte(nil), member[:]...),
			})
		}
		caseFindings[caseID] = links
		upsertCases = append(upsertCases, models.Case{
			WorkspaceID:       models.DefaultWorkspaceID,
			ID:                caseID,
			HostID:            hostID,
			Hostname:          host.Hostname,
			CaseKey:           append([]byte(nil), key[:]...),
			Episode:           1,
			Kind:              models.CaseKindFallback,
			Target:            models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: group[0].Fingerprint},
			TargetJSON:        "{}",
			State:             models.CaseStateOpen,
			Severity:          models.SeverityHigh,
			Version:           0,
			MemberHash:        append([]byte(nil), member[:]...),
			CreatedMs:         nowMs,
			UpdatedMs:         nowMs,
			LastSeenMs:        nowMs,
			DeliveryStateJSON: "{}",
		})
	}
	if err := env.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            models.DefaultWorkspaceID,
		HostID:                 hostID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   host.Revision,
		ExpectedSnapshotID:     state.VerificationSnapshotID,
		NowMs:                  nowMs,
		UpsertCases:            upsertCases,
		CaseFindings:           caseFindings,
	}); err != nil {
		t.Fatalf("seed cases: %v", err)
	}

	counting.reset()
	var listed caseListResponse
	resp := env.request(http.MethodGet, "/api/v1/cases?limit=25", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.Cases) != caseCount {
		t.Fatalf("listed cases = %d, want %d", len(listed.Cases), caseCount)
	}
	if got := counting.getFinding.Load(); got != 0 {
		t.Fatalf("case list GetFinding calls = %d, want 0", got)
	}
	if got := counting.listCaseFindings.Load(); got != 0 {
		t.Fatalf("case list ListCaseFindings calls = %d, want 0", got)
	}
	if got := counting.listCaseChanges.Load(); got != 0 {
		t.Fatalf("case list ListCaseChanges calls = %d, want 0", got)
	}
	if got := counting.listCaseFindingsByCaseIDs.Load(); got != 1 {
		t.Fatalf("case list ListCaseFindingsByCaseIDs calls = %d, want 1", got)
	}
	if got := counting.getFindingsByIDs.Load(); got != 1 {
		t.Fatalf("case list GetFindingsByIDs calls = %d, want 1", got)
	}
}

func TestCaseListBoundedBatchesPastFilteredTail(t *testing.T) {
	t.Parallel()
	var counting *caseQueryCountingStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		counting = &caseQueryCountingStore{SQLiteStore: st}
		return counting
	})
	ctx := context.Background()
	hostID, _ := env.enrollNamedHost("case-filter-tail-host")
	now := time.Now().UTC()
	nowMs := now.UnixMilli()

	const (
		totalCases  = 46
		visibleHead = 5
		visibleTail = 1
	)
	rawFindings := make([]models.Finding, 0, totalCases)
	severities := make([]models.Severity, totalCases)
	for i := 0; i < totalCases; i++ {
		severity := models.SeverityMedium
		if i < visibleHead || i >= totalCases-visibleTail {
			severity = models.SeverityHigh
		}
		severities[i] = severity
		rawFindings = append(rawFindings, models.Finding{
			Fingerprint: fmt.Sprintf("fp_case_tail_%02d", i),
			RuleID:      "cve.tail",
			Category:    models.CategoryCVE,
			Severity:    severity,
			Status:      models.FindingStatusOpen,
			Title:       fmt.Sprintf("tail finding %02d", i),
			Description: "tail listing finding",
		})
	}
	findings, err := env.store.UpsertFindings(ctx, models.DefaultWorkspaceID, hostID, rawFindings, now)
	if err != nil || len(findings) != len(rawFindings) {
		t.Fatalf("seed findings: len=%d err=%v", len(findings), err)
	}
	host, err := env.store.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host: %v", err)
	}
	state, err := env.store.GetHostCaseState(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host case state: %v", err)
	}
	upsertCases := make([]models.Case, 0, totalCases)
	caseFindings := make(map[string][]models.CaseFinding, totalCases)
	for i := 0; i < totalCases; i++ {
		caseID := fmt.Sprintf("cas_tail_%02d", i)
		key := sha256.Sum256([]byte("case-key:" + caseID))
		member := sha256.Sum256([]byte("member:" + caseID))
		targetHash := sha256.Sum256([]byte("target:" + caseID))
		f := findings[i]
		caseFindings[caseID] = []models.CaseFinding{{
			WorkspaceID:  models.DefaultWorkspaceID,
			CaseID:       caseID,
			FindingID:    f.ID,
			Fingerprint:  f.Fingerprint,
			RuleID:       f.RuleID,
			Category:     f.Category,
			TargetHash:   append([]byte(nil), targetHash[:]...),
			FirstSeenMs:  nowMs,
			LastSeenMs:   nowMs,
			Active:       true,
			EvidenceHash: append([]byte(nil), member[:]...),
		}}
		upsertCases = append(upsertCases, models.Case{
			WorkspaceID:       models.DefaultWorkspaceID,
			ID:                caseID,
			HostID:            hostID,
			Hostname:          host.Hostname,
			CaseKey:           append([]byte(nil), key[:]...),
			Episode:           1,
			Kind:              models.CaseKindFallback,
			Target:            models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: f.Fingerprint},
			TargetJSON:        "{}",
			State:             models.CaseStateOpen,
			Severity:          severities[i],
			Version:           0,
			MemberHash:        append([]byte(nil), member[:]...),
			CreatedMs:         nowMs,
			UpdatedMs:         nowMs,
			LastSeenMs:        nowMs,
			DeliveryStateJSON: "{}",
		})
	}
	if err := env.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            models.DefaultWorkspaceID,
		HostID:                 hostID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   host.Revision,
		ExpectedSnapshotID:     state.VerificationSnapshotID,
		NowMs:                  nowMs,
		UpsertCases:            upsertCases,
		CaseFindings:           caseFindings,
	}); err != nil {
		t.Fatalf("seed cases: %v", err)
	}

	counting.reset()
	var listed caseListResponse
	resp := env.request(http.MethodGet, "/api/v1/cases?limit=5&severity=high", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.Cases) != visibleHead {
		t.Fatalf("listed cases = %d, want %d: %+v", len(listed.Cases), visibleHead, listed.Cases)
	}
	for i, c := range listed.Cases {
		wantID := fmt.Sprintf("cas_tail_%02d", i)
		if c.ID != wantID || c.Severity != models.SeverityHigh {
			t.Fatalf("listed case %d = %s severity=%s, want %s high", i, c.ID, c.Severity, wantID)
		}
	}
	if listed.NextCursor != "cas_tail_04" {
		t.Fatalf("next_cursor = %q, want cas_tail_04", listed.NextCursor)
	}
	if got := counting.listCases.Load(); got > 3 {
		t.Fatalf("ListCases calls = %d, want <= 3", got)
	}
	if got := counting.listCaseFindingsByCaseIDs.Load(); got > 3 {
		t.Fatalf("ListCaseFindingsByCaseIDs calls = %d, want <= 3", got)
	}
}

func TestCaseDeployLoadsActiveFindingsInBatch(t *testing.T) {
	t.Parallel()
	var counting *caseQueryCountingStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		counting = &caseQueryCountingStore{SQLiteStore: st}
		return counting
	})
	_, agentToken := env.enrollNamedHost("case-batch-deploy-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	for env.srv.ProcessDeliveryOutboxOnce(context.Background()) > 0 {
	}
	c := env.findPackageCase("", "openssl")

	counting.reset()
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "batch-deploy"})
	requireStatus(t, resp, http.StatusOK)
	if got := counting.getFinding.Load(); got != 0 {
		t.Fatalf("deploy change GetFinding calls = %d, want 0", got)
	}
	if got := counting.getFindingsByIDs.Load(); got != 1 {
		t.Fatalf("deploy change GetFindingsByIDs calls = %d, want 1", got)
	}
	if got := counting.listCaseFindings.Load(); got != 1 {
		t.Fatalf("deploy change ListCaseFindings calls = %d, want 1", got)
	}
}

func TestR103PersistedPackageVerification(t *testing.T) {
	for _, tc := range []struct{ name, reason string }{
		{"missing host", "missing_collector_report"}, {"architecture alias", "package_version_below_fix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCasesTestEnv(t)
			_, token := env.enrollNamedHost("package-identity")
			initial := caseTestFacts("3.0.0")
			initial.Packages[0].Arch = "amd64"
			resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": initial}, token, nil)
			requireStatus(t, resp, http.StatusOK)
			c := env.findPackageCase("", "openssl")
			epoch := deployCaseAndGetEvidenceEpoch(t, env, token, c.ID, c.Version, "package-identity-deploy")
			submitVerificationSnapshot(t, env, token, epoch, func(body map[string]any) {
				facts := body["facts"].(map[string]any)
				pkgs := facts["packages"].([]models.PackageInfo)
				pkgs[0].Arch = "amd64"
				if tc.name == "missing host" {
					delete(facts["collector_reports"].(map[string]any), "host")
				} else {
					vulnerable := initial.Packages[0]
					vulnerable.Arch = "x86_64"
					facts["packages"] = append(pkgs, vulnerable)
				}
			})
			requireVerificationBlockedWithoutProofs(t, env, c.ID, tc.reason)
		})
	}
}
