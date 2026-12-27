package api_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/vex"
)

func TestServerHandlerRegistersWithoutPanic(t *testing.T) {
	server := api.NewServer(api.Options{DisableRateLimit: true, DisableAnalysisWorkers: true})
	handler := server.Handler()
	if handler == nil {
		t.Fatal("Handler returned nil")
	}
}

func seedEnterpriseHostFindings(t *testing.T, st *sqlite.SQLiteStore, hostID string, findings ...models.Finding) []models.Finding {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	host := models.Host{
		ID:              hostID,
		WorkspaceID:     models.DefaultWorkspaceID,
		Hostname:        "host-" + hostID,
		OS:              "linux",
		Status:          models.HostStatusOnline,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	prepared := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		f.WorkspaceID = models.DefaultWorkspaceID
		f.HostID = host.ID
		f.Hostname = host.Hostname
		if f.Status == "" {
			f.Status = models.FindingStatusOpen
		}
		if f.RuleID == "" {
			f.RuleID = "enterprise-test-rule"
		}
		if f.FirstSeenAt.IsZero() {
			f.FirstSeenAt = now.Add(-time.Hour)
		}
		if f.LastSeenAt.IsZero() {
			f.LastSeenAt = now
		}
		prepared = append(prepared, f)
	}
	out, err := st.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, host.ID, prepared, now)
	if err != nil {
		t.Fatalf("replace host findings: %v", err)
	}
	return out
}

func createMemberUser(t *testing.T, env *testEnv, email, password, roleName string) (models.User, string) {
	t.Helper()
	ctx := context.Background()
	user, err := env.auth.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, email, password, roleName)
	if err != nil {
		t.Fatalf("create user %s: %v", email, err)
	}
	role, err := env.store.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, roleName)
	if err != nil {
		t.Fatalf("load role %s: %v", roleName, err)
	}
	if err := env.store.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID, role.ID); err != nil {
		t.Fatalf("add member %s: %v", email, err)
	}
	token, err := env.auth.CreateSessionTokenContext(ctx, *user)
	if err != nil {
		t.Fatalf("create session %s: %v", email, err)
	}
	return *user, token
}

func TestSIEMExportSinksOCSFAndDispatch(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	seedEnterpriseHostFindings(t, env.store, "hst_siem",
		models.Finding{ID: "fnd_siem_visible", Fingerprint: "fp-siem-visible", Category: models.CategoryExposure, Severity: models.SeverityHigh, Title: "Visible exposure finding"},
		models.Finding{ID: "fnd_siem_logs", Fingerprint: "fp-siem-logs", Category: models.CategoryLogs, Severity: models.SeverityHigh, Title: "Restricted log finding"},
	)

	secretValue := "super-secret-hec-token-1234"
	var created models.SIEMExportSink
	resp := env.request(http.MethodPost, "/api/v1/export/siem/sinks", map[string]any{
		"name":         "splunk-primary",
		"kind":         "splunk_hec",
		"enabled":      true,
		"min_severity": "low",
		"event_types":  []string{"finding"},
		"config": map[string]string{
			"url":       "https://splunk.example.com:8088/services/collector",
			"hec_token": secretValue,
		},
	}, "", &created)
	requireStatus(t, resp, http.StatusCreated)
	if created.ID == "" || created.Config["hec_token"] == secretValue || !strings.HasPrefix(created.Config["hec_token"], "****") {
		t.Fatalf("unexpected created sink: %+v", created)
	}

	var listed struct {
		Sinks []models.SIEMExportSink `json:"sinks"`
	}
	resp = env.request(http.MethodGet, "/api/v1/export/siem/sinks", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.Sinks) != 1 || listed.Sinks[0].Config["hec_token"] == secretValue {
		t.Fatalf("unexpected listed sinks: %+v", listed.Sinks)
	}

	masked := created.Config["hec_token"]
	resp = env.request(http.MethodPut, "/api/v1/export/siem/sinks/"+created.ID, map[string]any{
		"name":         "splunk-primary",
		"kind":         "splunk_hec",
		"enabled":      true,
		"min_severity": "low",
		"event_types":  []string{"finding"},
		"config": map[string]string{
			"url":       "https://evil.example.com/services/collector",
			"hec_token": masked,
		},
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var updated models.SIEMExportSink
	resp = env.request(http.MethodPut, "/api/v1/export/siem/sinks/"+created.ID, map[string]any{
		"name":         "splunk-primary",
		"kind":         "splunk_hec",
		"enabled":      true,
		"min_severity": "low",
		"event_types":  []string{"finding"},
		"config": map[string]string{
			"url":       "https://splunk.example.com:8088/services/collector",
			"hec_token": masked,
		},
	}, "", &updated)
	requireStatus(t, resp, http.StatusOK)
	storedSink, err := env.store.GetSIEMSink(context.Background(), models.DefaultWorkspaceID, created.ID)
	if err != nil || storedSink == nil || storedSink.Config["hec_token"] != secretValue {
		t.Fatalf("stored sink credential changed: %+v err=%v", storedSink, err)
	}

	_, readKey := createTestAPIKey(t, env, "siem-reader", []string{models.PermAlertsRead})
	resp = env.request(http.MethodPost, "/api/v1/export/siem/dispatch", map[string]any{"types": []string{"finding"}}, readKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	_, alertsWriteKey := createTestAPIKey(t, env, "siem-dispatch", []string{models.PermAlertsWrite})
	resp = env.request(http.MethodPost, "/api/v1/export/siem/dispatch", map[string]any{"types": []string{"finding"}}, alertsWriteKey, nil)
	requireStatus(t, resp, http.StatusForbidden)
	_, runtimeKey := createTestAPIKey(t, env, "siem-runtime-dispatch", []string{models.PermAlertsWrite, models.PermRuntimeRead})
	resp = env.request(http.MethodPost, "/api/v1/export/siem/dispatch", map[string]any{"types": []string{"runtime"}}, runtimeKey, nil)
	requireStatus(t, resp, http.StatusOK)

	var dispatchAdmin struct {
		Enqueued int `json:"enqueued"`
		Events   int `json:"events"`
	}
	resp = env.request(http.MethodPost, "/api/v1/export/siem/dispatch", map[string]any{"types": []string{"finding"}, "sink_id": created.ID}, "", &dispatchAdmin)
	requireStatus(t, resp, http.StatusOK)
	if dispatchAdmin.Events != 2 || dispatchAdmin.Enqueued < 1 {
		t.Fatalf("unexpected admin dispatch response: %+v", dispatchAdmin)
	}

	_, ocsfKey := createTestAPIKey(t, env, "ocsf-findings", []string{models.PermComplianceExport, models.PermFindingsRead})
	var export struct {
		Version string       `json:"version"`
		Events  []ocsf.Event `json:"events"`
	}
	resp = env.request(http.MethodGet, "/api/v1/export/ocsf?types=finding", nil, ocsfKey, &export)
	requireStatus(t, resp, http.StatusOK)
	if export.Version != ocsf.OCSFVersion || len(export.Events) != 1 {
		t.Fatalf("unexpected restricted ocsf export: %+v", export)
	}
	if export.Events[0].Finding == nil || export.Events[0].Finding.Title != "Visible exposure finding" {
		t.Fatalf("unexpected exported finding event: %+v", export.Events[0])
	}
	resp = env.request(http.MethodGet, "/api/v1/export/ocsf?types=runtime", nil, ocsfKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.request(http.MethodGet, "/api/v1/export/ocsf?types=finding", nil, "", &export)
	requireStatus(t, resp, http.StatusOK)
	if len(export.Events) != 2 {
		t.Fatalf("admin ocsf export events = %d, want 2", len(export.Events))
	}
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/export/ocsf?types=finding&format=ndjson", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		t.Fatalf("ndjson content type = %q", ct)
	}
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 2 {
		t.Fatalf("ndjson lines = %d, want 2: %s", len(lines), raw)
	}

	resp = env.request(http.MethodDelete, "/api/v1/export/siem/sinks/"+created.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/export/siem/sinks", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.Sinks) != 0 {
		t.Fatalf("sink was not deleted: %+v", listed.Sinks)
	}
}

type fakeGitHubServer struct {
	mu       sync.Mutex
	creates  int
	comments []string
	state    string
	closed   bool
	server   *httptest.Server
}

func newFakeGitHubServer(t *testing.T) *fakeGitHubServer {
	t.Helper()
	f := &fakeGitHubServer{state: "open"}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues":
			f.creates++
			number := f.creates
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"number":%d,"html_url":"http://%s/issues/%d","state":"open"}`, number, r.Host, number)
		case r.Method == http.MethodGet && r.URL.Path == "/search/issues":
			_, _ = io.WriteString(w, `{"items":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/1":
			_, _ = fmt.Fprintf(w, `{"state":%q}`, f.state)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/issues/1/comments":
			type comment struct {
				Body string `json:"body"`
			}
			out := make([]comment, 0, len(f.comments))
			for _, body := range f.comments {
				out = append(out, comment{Body: body})
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/issues/1/comments":
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.comments = append(f.comments, body.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/issues/1":
			f.closed = true
			f.state = "closed"
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGitHubServer) createCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates
}

func (f *fakeGitHubServer) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func TestTicketSyncProofOutboxAndOpenVEXFixed(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	fake := newFakeGitHubServer(t)

	_, agentToken := env.enrollNamedHost("case-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	c := env.findPackageCase("", "openssl")
	var caseDetail struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/cases/"+c.ID, nil, "", &caseDetail)
	requireStatus(t, resp, http.StatusOK)
	if len(caseDetail.Findings) == 0 {
		t.Fatal("case finding not visible")
	}
	finding := caseDetail.Findings[0]

	var beforeDoc vex.Document
	resp = env.request(http.MethodGet, "/api/v1/vex/openvex.json", nil, "", &beforeDoc)
	requireStatus(t, resp, http.StatusOK)
	for _, stmt := range beforeDoc.Statements {
		if stmt.Status == vex.VEXStatusFixed {
			t.Fatalf("unexpected fixed statement before verified proof: %+v", stmt)
		}
	}

	integrationConfig := map[string]string{
		"base_url": fake.server.URL,
		"token":    "ghp_test_token_1234567890",
		"repo":     "acme/app",
	}
	var integ models.TicketIntegration
	resp = env.request(http.MethodPost, "/api/v1/tickets/integrations", map[string]any{
		"name":     "github-main",
		"provider": "github",
		"enabled":  true,
		"config":   integrationConfig,
	}, "", &integ)
	requireStatus(t, resp, http.StatusCreated)
	if integ.ID == "" || integ.Config["token"] == integrationConfig["token"] || !strings.HasPrefix(integ.Config["token"], "****") {
		t.Fatalf("unexpected ticket integration: %+v", integ)
	}

	resp = env.request(http.MethodPut, "/api/v1/tickets/integrations/"+integ.ID, map[string]any{
		"name":     "github-main",
		"provider": "github",
		"enabled":  true,
		"config": map[string]string{
			"base_url": "http://127.0.0.1:1",
			"token":    integ.Config["token"],
			"repo":     "acme/app",
		},
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	var putInteg models.TicketIntegration
	resp = env.request(http.MethodPut, "/api/v1/tickets/integrations/"+integ.ID, map[string]any{
		"name":     "github-main",
		"provider": "github",
		"enabled":  true,
		"config": map[string]string{
			"base_url": fake.server.URL,
			"token":    integ.Config["token"],
			"repo":     "acme/app",
		},
	}, "", &putInteg)
	requireStatus(t, resp, http.StatusOK)
	storedInteg, err := env.store.GetTicketIntegration(context.Background(), models.DefaultWorkspaceID, integ.ID)
	if err != nil || storedInteg == nil || storedInteg.Config["token"] != integrationConfig["token"] {
		t.Fatalf("stored ticket token changed: %+v err=%v", storedInteg, err)
	}

	var syncResp struct {
		Ticket  models.TicketLink `json:"ticket"`
		Created bool              `json:"created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/tickets/sync", map[string]any{
		"integration_id": integ.ID,
		"entity_type":    "finding",
		"entity_id":      finding.ID,
		"owner_tag":      "platform",
	}, "", &syncResp)
	requireStatus(t, resp, http.StatusCreated)
	if !syncResp.Created || syncResp.Ticket.ExternalID != "1" {
		t.Fatalf("unexpected first ticket sync: %+v", syncResp)
	}
	syncResp = struct {
		Ticket  models.TicketLink `json:"ticket"`
		Created bool              `json:"created"`
	}{}
	resp = env.request(http.MethodPost, "/api/v1/tickets/sync", map[string]any{
		"integration_id": integ.ID,
		"entity_type":    "finding",
		"entity_id":      finding.ID,
		"owner_tag":      "platform",
	}, "", &syncResp)
	requireStatus(t, resp, http.StatusOK)
	if syncResp.Created || fake.createCount() != 1 {
		t.Fatalf("ticket sync was not deduped: %+v creates=%d", syncResp, fake.createCount())
	}

	var pulled models.TicketLink
	resp = env.request(http.MethodPost, "/api/v1/tickets/"+syncResp.Ticket.ID+"/pull", nil, "", &pulled)
	requireStatus(t, resp, http.StatusOK)
	if pulled.Status != "open" {
		t.Fatalf("pulled ticket status = %q, want open", pulled.Status)
	}
	var listedTickets struct {
		Tickets []models.TicketLink `json:"tickets"`
	}
	resp = env.request(http.MethodGet, "/api/v1/tickets?integration_id="+integ.ID, nil, "", &listedTickets)
	requireStatus(t, resp, http.StatusOK)
	if len(listedTickets.Tickets) != 1 {
		t.Fatalf("listed tickets = %+v", listedTickets.Tickets)
	}

	epoch := deployCaseAndGetEvidenceEpoch(t, env, agentToken, c.ID, c.Version, "deploy-ticket-proof")
	submitVerificationSnapshot(t, env, agentToken, epoch, nil)

	proofs, err := env.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil || len(proofs) == 0 {
		t.Fatalf("expected verified proof: %+v err=%v", proofs, err)
	}
	claimed, err := env.store.ClaimPendingDeliveriesByKinds(context.Background(), []string{models.DeliveryKindTicketSync}, time.Now().UTC().Add(time.Second), time.Minute, 10)
	if err != nil {
		t.Fatalf("claim ticket_sync outbox: %v", err)
	}
	foundOutbox := false
	for _, item := range claimed {
		if item.Kind == models.DeliveryKindTicketSync && strings.HasPrefix(item.DedupeKey, "ticket_sync:verified:"+c.ID+":") {
			foundOutbox = true
		}
	}
	if !foundOutbox {
		t.Fatalf("verified case did not enqueue ticket_sync outbox item: %+v", claimed)
	}

	var afterDoc vex.Document
	resp = env.request(http.MethodGet, "/api/v1/vex/openvex.json", nil, "", &afterDoc)
	requireStatus(t, resp, http.StatusOK)
	hasFixed := false
	for _, stmt := range afterDoc.Statements {
		if stmt.Status == vex.VEXStatusFixed && strings.EqualFold(stmt.Vulnerability.Name, "CVE-2026-0001") {
			hasFixed = true
		}
	}
	if !hasFixed {
		t.Fatalf("OpenVEX export missing fixed proof statement: %+v", afterDoc.Statements)
	}

	var syncProofResp struct {
		Closed int    `json:"closed"`
		CaseID string `json:"case_id"`
	}
	resp = env.request(http.MethodPost, "/api/v1/cases/"+c.ID+"/tickets/sync-proof", nil, "", &syncProofResp)
	requireStatus(t, resp, http.StatusOK)
	if syncProofResp.Closed < 1 || syncProofResp.CaseID != c.ID || !fake.isClosed() {
		t.Fatalf("unexpected sync-proof response: %+v closed=%v", syncProofResp, fake.isClosed())
	}
	listedTickets = struct {
		Tickets []models.TicketLink `json:"tickets"`
	}{}
	resp = env.request(http.MethodGet, "/api/v1/tickets?integration_id="+integ.ID, nil, "", &listedTickets)
	requireStatus(t, resp, http.StatusOK)
	if len(listedTickets.Tickets) != 1 || listedTickets.Tickets[0].Status != "closed" || !listedTickets.Tickets[0].RemoteClosed {
		t.Fatalf("ticket link not closed after proof sync: %+v", listedTickets.Tickets)
	}
}

func slackActionHeaders(secret, ts string, body []byte) map[string]string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(ts))
	mac.Write([]byte(":"))
	mac.Write(body)
	return map[string]string{
		"Content-Type":              "application/json",
		"X-Slack-Request-Timestamp": ts,
		"X-Slack-Signature":         "v0=" + hex.EncodeToString(mac.Sum(nil)),
	}
}

func teamsActionHeaders(secretBytes []byte, body []byte) map[string]string {
	mac := hmac.New(sha256.New, secretBytes)
	mac.Write(body)
	return map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "HMAC " + base64.StdEncoding.EncodeToString(mac.Sum(nil)),
	}
}

func TestChatOpsSignedActionsAndIntegrationUpdate(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	members, err := env.store.ListWorkspaceMembers(ctx, models.DefaultWorkspaceID)
	if err != nil || len(members) == 0 {
		t.Fatalf("list members: %+v err=%v", members, err)
	}
	adminUserID := members[0].UserID

	slackSecret := "slack-signing-secret-0123456789abcd"
	var slackInteg models.ChatOpsIntegration
	resp := env.request(http.MethodPost, "/api/v1/chatops/integrations", map[string]any{
		"name":               "slack-main",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T1",
		"signing_secret":     slackSecret,
	}, "", &slackInteg)
	requireStatus(t, resp, http.StatusCreated)
	if slackInteg.ID == "" || !slackInteg.SigningSecretConfigured || slackInteg.SigningSecretMasked == "" || slackInteg.SigningSecret != "" {
		t.Fatalf("unexpected slack integration response: %+v", slackInteg)
	}
	_, rawList := env.rawRequest(http.MethodGet, "/api/v1/chatops/integrations", nil, "")
	if strings.Contains(string(rawList), slackSecret) {
		t.Fatalf("chatops list leaked plaintext secret: %s", rawList)
	}

	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations/"+slackInteg.ID+"/users", map[string]any{
		"external_user_id": "U1",
		"user_id":          adminUserID,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations/"+slackInteg.ID+"/users", map[string]any{
		"external_user_id": "U-missing",
		"user_id":          "usr_missing",
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	viewer, _ := createMemberUser(t, env, "viewer@example.com", "viewerpass123", models.SystemRoleViewer)
	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations/"+slackInteg.ID+"/users", map[string]any{
		"external_user_id": "U2",
		"user_id":          viewer.ID,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	body := []byte(`{"team":{"id":"T1"},"user":{"id":"U1"},"action":"suppress","fingerprint":"fp-chatops","reason":"accepted risk for test","expires_hours":24}`)
	badHeaders := slackActionHeaders(slackSecret, ts, body)
	badHeaders["X-Slack-Signature"] = "v0=" + strings.Repeat("0", 64)
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/slack/"+slackInteg.ID+"/actions", body, "", badHeaders)
	requireStatus(t, resp, http.StatusUnauthorized)

	headers := slackActionHeaders(slackSecret, ts, body)
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/slack/"+slackInteg.ID+"/actions", body, "", headers)
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/slack/"+slackInteg.ID+"/actions", body, "", headers)
	requireStatus(t, resp, http.StatusConflict)
	sups, err := env.store.ListSuppressions(ctx, models.DefaultWorkspaceID)
	if err != nil || len(sups) == 0 {
		t.Fatalf("chatops suppression not stored: %+v err=%v", sups, err)
	}

	viewerBody := []byte(`{"team":{"id":"T1"},"user":{"id":"U2"},"action":"suppress","fingerprint":"fp-chatops-viewer","reason":"not allowed","expires_hours":24}`)
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/slack/"+slackInteg.ID+"/actions", viewerBody, "", slackActionHeaders(slackSecret, ts, viewerBody))
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.request(http.MethodPut, "/api/v1/chatops/integrations/"+slackInteg.ID, map[string]any{
		"name":               "slack-main",
		"provider":           "teams",
		"enabled":            true,
		"external_tenant_id": "T1",
		"signing_secret":     "another-secret-0123456789abcdef",
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodPut, "/api/v1/chatops/integrations/"+slackInteg.ID, map[string]any{
		"name":               "slack-main",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T2",
		"signing_secret":     slackInteg.SigningSecretMasked,
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	var updated models.ChatOpsIntegration
	resp = env.request(http.MethodPut, "/api/v1/chatops/integrations/"+slackInteg.ID, map[string]any{
		"name":               "slack-main",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T2",
		"signing_secret":     "fresh-slack-secret-0123456789abcd",
	}, "", &updated)
	requireStatus(t, resp, http.StatusOK)
	if updated.ExternalTenantID != "T2" || updated.SigningSecret != "" {
		t.Fatalf("unexpected updated integration: %+v", updated)
	}
	var links struct {
		Users []models.ChatOpsUserLink `json:"users"`
	}
	resp = env.request(http.MethodGet, "/api/v1/chatops/integrations/"+slackInteg.ID+"/users", nil, "", &links)
	requireStatus(t, resp, http.StatusOK)
	if len(links.Users) != 0 {
		t.Fatalf("tenant change did not wipe chatops user links: %+v", links.Users)
	}

	teamsKey := make([]byte, 32)
	for i := range teamsKey {
		teamsKey[i] = byte(i + 1)
	}
	teamsSecret := base64.StdEncoding.EncodeToString(teamsKey)
	var teamsInteg models.ChatOpsIntegration
	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations", map[string]any{
		"name":               "teams-main",
		"provider":           "teams",
		"enabled":            true,
		"external_tenant_id": "tenant-1",
		"signing_secret":     teamsSecret,
	}, "", &teamsInteg)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations/"+teamsInteg.ID+"/users", map[string]any{
		"external_user_id": "teams-user-1",
		"user_id":          adminUserID,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	teamsPayload := []byte(fmt.Sprintf(`{"id":"msg-1","timestamp":%q,"channelData":{"tenant":{"id":"tenant-1"}},"from":{"aadObjectId":"teams-user-1"},"action":"suppress","fingerprint":"fp-teams","reason":"accepted risk via teams","expires_hours":24}`, time.Now().UTC().Format(time.RFC3339)))
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/teams/"+teamsInteg.ID+"/actions", teamsPayload, "", teamsActionHeaders(teamsKey, teamsPayload))
	requireStatus(t, resp, http.StatusOK)
	sups, _ = env.store.ListSuppressions(ctx, models.DefaultWorkspaceID)
	foundTeams := false
	for _, sup := range sups {
		if sup.Fingerprint == "fp-teams" {
			foundTeams = true
		}
	}
	if !foundTeams {
		t.Fatalf("teams suppression not stored: %+v", sups)
	}
}

func TestRiskAcceptanceOpenVEXAndFailClosedImport(t *testing.T) {
	env := newTestEnv(t)
	env.setupAdmin()
	findings := seedEnterpriseHostFindings(t, env.store, "hst_vex", models.Finding{
		ID:          "fnd_vex_curl",
		Fingerprint: "fp-vex-curl",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Title:       "curl vulnerable package",
		CVEIDs:      []string{"CVE-2026-0002"},
		Evidence:    map[string]any{"package_name": "curl", "package_version": "8.0.0", "ecosystem": "deb"},
	})
	if len(findings) != 1 {
		t.Fatalf("seeded findings = %+v", findings)
	}
	now := time.Now().UTC()

	resp := env.request(http.MethodPost, "/api/v1/risk-acceptances", map[string]any{
		"target_type":        "cve",
		"target_value":       "CVE-2026-0002",
		"owner":              "security@example.com",
		"justification_code": "vulnerable_code_not_in_execute_path",
		"justification":      "vulnerable code is not reachable in this deployment",
		"vex_status":         "not_affected",
		"expires_at":         now.Add(400 * 24 * time.Hour).Format(time.RFC3339),
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var created models.RiskAcceptance
	resp = env.request(http.MethodPost, "/api/v1/risk-acceptances", map[string]any{
		"target_type":        "cve",
		"target_value":       "CVE-2026-0002",
		"owner":              "security@example.com",
		"justification_code": "vulnerable_code_not_in_execute_path",
		"justification":      "vulnerable code is not reachable in this deployment",
		"vex_status":         "not_affected",
		"expires_at":         now.Add(24 * time.Hour).Format(time.RFC3339),
	}, "", &created)
	requireStatus(t, resp, http.StatusCreated)
	if created.ID == "" || created.Status != models.RiskAcceptanceStatusActive || created.ApproverID == "" {
		t.Fatalf("unexpected risk acceptance: %+v", created)
	}
	finding, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, "fnd_vex_curl")
	if err != nil || finding == nil || finding.Status != models.FindingStatusSuppressed {
		t.Fatalf("risk acceptance did not suppress finding: %+v err=%v", finding, err)
	}
	resp = env.request(http.MethodPost, "/api/v1/risk-acceptances", map[string]any{
		"target_type":        "cve",
		"target_value":       "CVE-2026-7777",
		"owner":              "security@example.com",
		"justification_code": "component_not_present",
		"justification":      "component is not installed in the final image",
		"vex_status":         "not_affected",
		"expires_at":         now.Add(24 * time.Hour).Format(time.RFC3339),
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	var listed struct {
		RiskAcceptances []models.RiskAcceptance `json:"risk_acceptances"`
	}
	resp = env.request(http.MethodGet, "/api/v1/risk-acceptances", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.RiskAcceptances) != 1 || listed.RiskAcceptances[0].Status != models.RiskAcceptanceStatusActive {
		t.Fatalf("unexpected risk acceptance list: %+v", listed.RiskAcceptances)
	}

	var doc vex.Document
	resp = env.request(http.MethodGet, "/api/v1/vex/openvex.json", nil, "", &doc)
	requireStatus(t, resp, http.StatusOK)
	foundNotAffected := false
	for _, stmt := range doc.Statements {
		if strings.EqualFold(stmt.Vulnerability.Name, "CVE-2026-0002") && stmt.Status == vex.VEXStatusNotAffected {
			foundNotAffected = true
		}
	}
	if !foundNotAffected {
		t.Fatalf("OpenVEX missing not_affected statement: %+v", doc.Statements)
	}

	var revoked models.RiskAcceptance
	resp = env.request(http.MethodPost, "/api/v1/risk-acceptances/"+created.ID+"/revoke", map[string]any{"reason": "risk no longer accepted"}, "", &revoked)
	requireStatus(t, resp, http.StatusOK)
	if revoked.Status != models.RiskAcceptanceStatusRevoked || revoked.RevokeReason != "risk no longer accepted" {
		t.Fatalf("unexpected revoked acceptance: %+v", revoked)
	}
	finding, err = env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, "fnd_vex_curl")
	if err != nil || finding == nil || finding.Status != models.FindingStatusOpen {
		t.Fatalf("revoked risk acceptance did not reopen finding: %+v err=%v", finding, err)
	}

	importDoc := map[string]any{
		"@context":  "https://openvex.dev/ns/v0.2.0",
		"@id":       "https://example.com/vex/import-1",
		"author":    "security@example.com",
		"timestamp": now.Format(time.RFC3339),
		"version":   1,
		"statements": []map[string]any{{
			"vulnerability": map[string]any{"name": "CVE-2026-0002"},
			"products":      []map[string]any{{"@id": "pkg:deb/curl@8.0.0"}},
			"status":        "not_affected",
			"justification": "component_not_present",
		}},
	}
	var imported struct {
		Imported        int                     `json:"imported"`
		RiskAcceptances []models.RiskAcceptance `json:"risk_acceptances"`
	}
	resp = env.request(http.MethodPost, "/api/v1/vex/import", map[string]any{
		"owner":      "security@example.com",
		"expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
		"document":   importDoc,
	}, "", &imported)
	requireStatus(t, resp, http.StatusCreated)
	if imported.Imported != 1 || len(imported.RiskAcceptances) != 1 || imported.RiskAcceptances[0].TargetValue != "CVE-2026-0002" {
		t.Fatalf("unexpected import response: %+v", imported)
	}

	badDoc := map[string]any{
		"@context":  "https://openvex.dev/ns/v0.2.0",
		"@id":       "https://example.com/vex/unmatched",
		"author":    "security@example.com",
		"timestamp": now.Format(time.RFC3339),
		"version":   1,
		"statements": []map[string]any{{
			"vulnerability": map[string]any{"name": "CVE-2026-9999"},
			"products":      []map[string]any{{"@id": "pkg:deb/curl@8.0.0"}},
			"status":        "not_affected",
			"justification": "component_not_present",
		}},
	}
	resp = env.request(http.MethodPost, "/api/v1/vex/import", map[string]any{
		"owner":      "security@example.com",
		"expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
		"document":   badDoc,
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/risk-acceptances", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.RiskAcceptances) != 2 {
		t.Fatalf("failed import mutated risk acceptances: %+v", listed.RiskAcceptances)
	}
}

type movingClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *movingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *movingClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestRiskAcceptanceAutoExpiry(t *testing.T) {
	clock := &movingClock{now: time.Now().UTC()}
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
		opts.Now = clock.Now
	})
	seedEnterpriseHostFindings(t, env.store, "hst_expiry", models.Finding{
		ID:          "fnd_expiry_curl",
		Fingerprint: "fp-expiry-curl",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Title:       "curl expiring risk",
		CVEIDs:      []string{"CVE-2026-0003"},
		Evidence:    map[string]any{"package_name": "curl", "package_version": "8.0.0", "ecosystem": "deb"},
	})
	var created models.RiskAcceptance
	resp := env.request(http.MethodPost, "/api/v1/risk-acceptances", map[string]any{
		"target_type":        "cve",
		"target_value":       "CVE-2026-0003",
		"owner":              "security@example.com",
		"justification_code": "component_not_present",
		"justification":      "component is not installed in the final image",
		"vex_status":         "not_affected",
		"expires_at":         clock.Now().Add(time.Hour).Format(time.RFC3339),
	}, "", &created)
	requireStatus(t, resp, http.StatusCreated)
	clock.Advance(2 * time.Hour)
	var listed struct {
		RiskAcceptances []models.RiskAcceptance `json:"risk_acceptances"`
	}
	resp = env.request(http.MethodGet, "/api/v1/risk-acceptances", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.RiskAcceptances) != 1 || listed.RiskAcceptances[0].Status != models.RiskAcceptanceStatusExpired {
		t.Fatalf("risk acceptance did not report expired: %+v", listed.RiskAcceptances)
	}
	if _, err := env.store.ExpireStaleRiskAcceptances(context.Background(), clock.Now()); err != nil {
		t.Fatalf("expire stale risk acceptances: %v", err)
	}
	finding, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, "fnd_expiry_curl")
	if err != nil || finding == nil || finding.Status != models.FindingStatusOpen {
		t.Fatalf("expired risk acceptance did not reopen finding: %+v err=%v", finding, err)
	}
}

type pagingRuntimeLogStore struct {
	mu                sync.Mutex
	events            []models.SecurityLogEvent
	queries           []models.LogQuery
	truncatedWhenMore bool
	partialOnFirst    bool
}

func (p *pagingRuntimeLogStore) Driver() string { return "paging" }

func (p *pagingRuntimeLogStore) Append(_ context.Context, _ string, events []models.SecurityLogEvent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, events...)
	return nil
}

func (p *pagingRuntimeLogStore) Query(_ context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queries = append(p.queries, q)
	matched := make([]models.SecurityLogEvent, 0, len(p.events))
	for _, ev := range p.events {
		if workspaceID != "" && ev.WorkspaceID != "" && ev.WorkspaceID != workspaceID {
			continue
		}
		if q.Source != "" && ev.Source != q.Source {
			continue
		}
		matched = append(matched, ev)
	}
	start := 0
	if q.Cursor != "" {
		if _, err := fmt.Sscanf(q.Cursor, "off:%d", &start); err != nil {
			return models.LogQueryResult{}, err
		}
	}
	if start < 0 || start > len(matched) {
		start = len(matched)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	end := start + limit
	if end > len(matched) {
		end = len(matched)
	}
	next := ""
	if end < len(matched) {
		next = fmt.Sprintf("off:%d", end)
	}
	page := append([]models.SecurityLogEvent(nil), matched[start:end]...)
	return models.LogQueryResult{
		Events:        page,
		Total:         len(matched),
		ReturnedCount: len(page),
		MatchedCount:  len(matched),
		Truncated:     p.truncatedWhenMore && next != "",
		Partial:       p.partialOnFirst && start == 0,
		NextCursor:    next,
		Stats:         models.LogStoreStats{Driver: "paging"},
	}, nil
}

func (p *pagingRuntimeLogStore) Stats(context.Context, string) (models.LogStoreStats, error) {
	return models.LogStoreStats{Driver: "paging"}, nil
}

func (p *pagingRuntimeLogStore) Prune(context.Context, int) (int, error) { return 0, nil }
func (p *pagingRuntimeLogStore) Close() error                            { return nil }

func TestOCSFExportRuntimePaginationAndTruncation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		total         int
		wantEvents    int
		wantTruncated bool
	}{
		{name: "paginates beyond 2000", total: 2050, wantEvents: 2050},
		{name: "caps at 10000", total: 10005, wantEvents: 10000, wantTruncated: true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logs := &pagingRuntimeLogStore{events: make([]models.SecurityLogEvent, 0, tc.total)}
			base := time.Now().UTC().Add(-time.Hour)
			for i := 0; i < tc.total; i++ {
				logs.events = append(logs.events, models.SecurityLogEvent{
					ID:          fmt.Sprintf("evt_runtime_%05d", i),
					WorkspaceID: models.DefaultWorkspaceID,
					Source:      "ebpf",
					Category:    "exec",
					Severity:    models.SeverityLow,
					Timestamp:   base.Add(time.Duration(i) * time.Millisecond),
					Process:     "sh",
					Message:     "exec",
					Fields:      map[string]string{"kind": "exec", "comm": "sh", "exe": "/bin/sh", "args": "-c true"},
				})
			}
			env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
				opts.LogStore = logs
			})
			var out struct {
				Events    []ocsf.Event `json:"events"`
				Partial   bool         `json:"partial"`
				Truncated bool         `json:"truncated"`
			}
			resp := env.request(http.MethodGet, "/api/v1/export/ocsf?types=runtime", nil, "", &out)
			requireStatus(t, resp, http.StatusOK)
			if len(out.Events) != tc.wantEvents {
				t.Fatalf("runtime export events = %d, want %d", len(out.Events), tc.wantEvents)
			}
			if out.Partial != tc.wantTruncated || out.Truncated != tc.wantTruncated {
				t.Fatalf("runtime export flags partial=%v truncated=%v, want %v", out.Partial, out.Truncated, tc.wantTruncated)
			}
			if len(logs.queries) < 2 {
				t.Fatalf("runtime export did not paginate: queries=%d", len(logs.queries))
			}
			if logs.queries[0].Limit != runtimeExportPageSizeForTest {
				t.Fatalf("first runtime page limit = %d, want %d", logs.queries[0].Limit, runtimeExportPageSizeForTest)
			}
			if logs.queries[1].Cursor == "" {
				t.Fatalf("second runtime page missing cursor: %+v", logs.queries[1])
			}
		})
	}
}

const runtimeExportPageSizeForTest = 2000

func TestOCSFExportRejectsOversizedEventForJSONAndNDJSON(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	seedEnterpriseHostFindings(t, env.store, "hst_ocsf_cap", models.Finding{
		ID:          "fnd_ocsf_cap",
		Fingerprint: "fp-ocsf-cap",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityMedium,
		Title:       "oversized finding",
		Evidence:    map[string]any{"blob": strings.Repeat("a", ocsf.MaxEventBytes+4096)},
	})
	resp, _ := env.rawRequest(http.MethodGet, "/api/v1/export/ocsf?types=finding", nil, "")
	requireStatus(t, resp, http.StatusInternalServerError)
	resp, _ = env.rawRequest(http.MethodGet, "/api/v1/export/ocsf?types=finding&format=ndjson", nil, "")
	requireStatus(t, resp, http.StatusInternalServerError)
}

func TestOpenVEXFiltersRiskAcceptanceCoverageByProjection(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	seedEnterpriseHostFindings(t, env.store, "hst_vex_filter",
		models.Finding{
			ID:          "fnd_vex_visible_pkg",
			Fingerprint: "fp-vex-visible-pkg",
			Category:    models.CategoryCVE,
			Severity:    models.SeverityHigh,
			Title:       "visible package",
			CVEIDs:      []string{"CVE-2026-0042"},
			Evidence:    map[string]any{"package_name": "visiblepkg", "package_version": "1.0.0", "ecosystem": "deb"},
		},
		models.Finding{
			ID:          "fnd_vex_hidden_logs",
			Fingerprint: "fp-vex-hidden-logs",
			Category:    models.CategoryLogs,
			Severity:    models.SeverityHigh,
			Title:       "hidden logs finding",
			CVEIDs:      []string{"CVE-2026-0042"},
			Evidence:    map[string]any{"package_name": "hiddenpkg", "package_version": "2.0.0", "ecosystem": "deb"},
		},
	)
	now := time.Now().UTC()
	resp := env.request(http.MethodPost, "/api/v1/risk-acceptances", map[string]any{
		"target_type":        "cve",
		"target_value":       "CVE-2026-0042",
		"owner":              "security@example.com",
		"justification_code": "component_not_present",
		"justification":      "component is not installed in the final image",
		"vex_status":         "not_affected",
		"expires_at":         now.Add(24 * time.Hour).Format(time.RFC3339),
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	_, restrictedKey := createTestAPIKey(t, env, "vex-restricted", []string{models.PermComplianceExport, models.PermFindingsRead})
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/vex/openvex.json", nil, restrictedKey)
	requireStatus(t, resp, http.StatusOK)
	body := string(raw)
	if !strings.Contains(body, "visiblepkg") {
		t.Fatalf("restricted OpenVEX missing visible finding: %s", body)
	}
	if strings.Contains(body, "hiddenpkg") || strings.Contains(body, "hidden logs finding") {
		t.Fatalf("restricted OpenVEX leaked hidden logs finding: %s", body)
	}
	resp, adminRaw := env.rawRequest(http.MethodGet, "/api/v1/vex/openvex.json", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(adminRaw), "hiddenpkg") {
		t.Fatalf("admin OpenVEX missing logs finding: %s", adminRaw)
	}
}

type proofInjectionStore struct {
	*sqlite.SQLiteStore
	proofs []models.CaseProof
}

func (s *proofInjectionStore) ListWorkspaceVerifiedProofsPage(_ context.Context, _ string, afterVerifiedMs int64, afterID string, _ int) ([]models.CaseProof, error) {
	if afterVerifiedMs == 0 && afterID == "" {
		return append([]models.CaseProof(nil), s.proofs...), nil
	}
	return nil, nil
}

func TestOpenVEXHidesUnauthorizedProofClosure(t *testing.T) {
	t.Parallel()
	var wrapper *proofInjectionStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		wrapper = &proofInjectionStore{SQLiteStore: st}
		return wrapper
	})
	firstSeen := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	seedEnterpriseHostFindings(t, env.store, "hst_vex_proof",
		models.Finding{
			ID:          "fnd_vex_proof_visible",
			Fingerprint: "fp-vex-proof-visible",
			Category:    models.CategoryCVE,
			Severity:    models.SeverityHigh,
			Title:       "visible proof related finding",
			CVEIDs:      []string{"CVE-2026-0050"},
			Evidence:    map[string]any{"package_name": "vispkg", "package_version": "1.0.0", "ecosystem": "deb"},
		},
		models.Finding{
			ID:          "fnd_hidden_logs",
			Fingerprint: "fp-hidden-logs",
			Category:    models.CategoryLogs,
			Severity:    models.SeverityHigh,
			Status:      models.FindingStatusResolved,
			Title:       "resolved logs finding",
			CVEIDs:      []string{"CVE-2026-0099"},
			Evidence:    map[string]any{"package_name": "hiddenlogspkg", "package_version": "3.0.0", "ecosystem": "deb"},
			FirstSeenAt: firstSeen,
		},
	)
	wrapper.proofs = []models.CaseProof{{
		WorkspaceID:         models.DefaultWorkspaceID,
		ID:                  "prf_hidden_logs",
		VerifiedMs:          time.Now().UTC().UnixMilli(),
		PayloadJSON:         `{"predicates":[{"id":"pred1"}]}`,
		ClosureFindingsJSON: fmt.Sprintf(`[{"finding_id":"fnd_hidden_logs","fingerprint":"fp-hidden-logs","rule_id":"rule-logs","category":"logs","cves":["CVE-2026-0099"],"host_id":"host-hst_vex_proof","first_seen_at":%q}]`, firstSeen.Format(time.RFC3339Nano)),
	}}
	_, restrictedKey := createTestAPIKey(t, env.testEnv, "vex-proof-restricted", []string{models.PermComplianceExport, models.PermFindingsRead})
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/vex/openvex.json", nil, restrictedKey)
	requireStatus(t, resp, http.StatusOK)
	if strings.Contains(string(raw), "CVE-2026-0099") {
		t.Fatalf("restricted OpenVEX leaked unauthorized proof statement: %s", raw)
	}
	resp, adminRaw := env.rawRequest(http.MethodGet, "/api/v1/vex/openvex.json", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !strings.Contains(string(adminRaw), "CVE-2026-0099") {
		t.Fatalf("admin OpenVEX missing proof statement: %s", adminRaw)
	}
}

type chatOpsControlStore struct {
	store.Store
	mu             sync.Mutex
	staleChatOps   bool
	staleTimestamp time.Time
	staleSecret    string
	failSCIM       bool
}

func (s *chatOpsControlStore) GetChatOpsIntegration(ctx context.Context, workspaceID, integrationID string) (*models.ChatOpsIntegration, error) {
	integ, err := s.Store.GetChatOpsIntegration(ctx, workspaceID, integrationID)
	if err != nil || integ == nil {
		return integ, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.staleChatOps {
		cp := *integ
		cp.UpdatedAt = s.staleTimestamp
		if s.staleSecret != "" {
			cp.SigningSecret = s.staleSecret
		}
		return &cp, nil
	}
	return integ, nil
}

func (s *chatOpsControlStore) IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error) {
	s.mu.Lock()
	fail := s.failSCIM
	s.mu.Unlock()
	if fail {
		return false, errors.New("scim lookup failed")
	}
	return s.Store.IsSCIMDeniedInWorkspace(ctx, workspaceID, userID, email)
}

func TestChatOpsIntegrationUpdateRejectsStaleCAS(t *testing.T) {
	t.Parallel()
	var ctl *chatOpsControlStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		ctl = &chatOpsControlStore{Store: st}
		return ctl
	})
	ctx := context.Background()
	oldSecret := "slack-cas-secret-0123456789abcdef"
	freshSecret := "fresh-slack-cas-secret-0123456789"
	var initial models.ChatOpsIntegration
	resp := env.request(http.MethodPost, "/api/v1/chatops/integrations", map[string]any{
		"name":               "cas-integration",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T1",
		"signing_secret":     oldSecret,
	}, "", &initial)
	requireStatus(t, resp, http.StatusCreated)

	time.Sleep(5 * time.Millisecond)
	var rotated models.ChatOpsIntegration
	resp = env.request(http.MethodPut, "/api/v1/chatops/integrations/"+initial.ID, map[string]any{
		"name":               "cas-integration",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T2",
		"signing_secret":     freshSecret,
	}, "", &rotated)
	requireStatus(t, resp, http.StatusOK)
	if rotated.UpdatedAt.Equal(initial.UpdatedAt) {
		t.Fatalf("integration updated_at did not advance: %+v", rotated)
	}

	ctl.mu.Lock()
	ctl.staleChatOps = true
	ctl.staleTimestamp = initial.UpdatedAt
	ctl.staleSecret = oldSecret
	ctl.mu.Unlock()
	resp = env.request(http.MethodPut, "/api/v1/chatops/integrations/"+initial.ID, map[string]any{
		"name":               "stale-overwrite",
		"provider":           "slack",
		"enabled":            false,
		"external_tenant_id": "T2",
	}, "", nil)
	requireStatus(t, resp, http.StatusConflict)

	stored, err := env.store.GetChatOpsIntegration(ctx, models.DefaultWorkspaceID, initial.ID)
	if err != nil || stored == nil {
		t.Fatalf("load stored integration: %+v err=%v", stored, err)
	}
	if stored.Name != "cas-integration" || stored.ExternalTenantID != "T2" || stored.SigningSecret != freshSecret || !stored.Enabled {
		t.Fatalf("stale update mutated integration or restored secret: %+v", stored)
	}
}

func TestChatOpsActionFailsClosedOnSCIMLookupError(t *testing.T) {
	t.Parallel()
	var ctl *chatOpsControlStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		ctl = &chatOpsControlStore{Store: st}
		return ctl
	})
	ctx := context.Background()
	members, err := env.store.ListWorkspaceMembers(ctx, models.DefaultWorkspaceID)
	if err != nil || len(members) == 0 {
		t.Fatalf("list members: %+v err=%v", members, err)
	}
	slackSecret := "slack-scim-error-secret-0123456789"
	var integ models.ChatOpsIntegration
	resp := env.request(http.MethodPost, "/api/v1/chatops/integrations", map[string]any{
		"name":               "scim-fail-closed",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T1",
		"signing_secret":     slackSecret,
	}, "", &integ)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations/"+integ.ID+"/users", map[string]any{
		"external_user_id": "U1",
		"user_id":          members[0].UserID,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	ctl.mu.Lock()
	ctl.failSCIM = true
	ctl.mu.Unlock()
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	body := []byte(`{"team":{"id":"T1"},"user":{"id":"U1"},"action":"suppress","fingerprint":"fp-scim-error","reason":"test","expires_hours":24}`)
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/slack/"+integ.ID+"/actions", body, "", slackActionHeaders(slackSecret, ts, body))
	requireStatus(t, resp, http.StatusInternalServerError)
	sups, err := env.store.ListSuppressions(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list suppressions: %v", err)
	}
	if len(sups) != 0 {
		t.Fatalf("SCIM lookup failure still mutated suppressions: %+v", sups)
	}
}

func TestManualSuppressionRecordsGovernanceAudit(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	seedEnterpriseHostFindings(t, env.store, "hst_manual_sup", models.Finding{
		ID:          "fnd_manual_sup",
		Fingerprint: "fp-manual-sup",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityHigh,
		Title:       "manual suppression finding",
	})
	before, err := env.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("snapshot before suppression: %v", err)
	}
	resp := env.request(http.MethodPost, "/api/v1/findings/suppress", map[string]any{
		"fingerprint":   "fp-manual-sup",
		"reason":        "accepted risk",
		"expires_hours": 24,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	after, err := env.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("snapshot after suppression: %v", err)
	}
	if after.HeadSeq != before.HeadSeq+1 {
		t.Fatalf("governance chain seq = %d, want %d", after.HeadSeq, before.HeadSeq+1)
	}
	var audit models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	found := false
	for _, ev := range audit.Events {
		if ev.Category == "finding.suppress" {
			found = true
		}
	}
	if !found {
		t.Fatalf("finding.suppress audit event missing: %+v", audit.Events)
	}
	status, res := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", "")
	if status != http.StatusOK || !res.Valid {
		t.Fatalf("audit verify status=%d res=%+v", status, res)
	}
	finding, err := env.store.GetFinding(ctx, models.DefaultWorkspaceID, "fnd_manual_sup")
	if err != nil || finding == nil || finding.Status != models.FindingStatusSuppressed {
		t.Fatalf("finding not suppressed: %+v err=%v", finding, err)
	}
}

func TestOAuthBoundSessionConsentRestrictsWorkspaceAndPermissions(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	resp := env.request(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Other", "slug": "other"}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	if err := env.store.EnsureSystemRoles(ctx, "ws_other"); err != nil {
		t.Fatalf("seed other roles: %v", err)
	}
	otherAdminRole, err := env.store.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("other admin role: %v", err)
	}
	viewerRole, err := env.store.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("viewer role: %v", err)
	}
	user, err := env.auth.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "bound-viewer@example.com", "boundpass123", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := env.store.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID, viewerRole.ID); err != nil {
		t.Fatalf("add viewer member: %v", err)
	}
	if err := env.store.UpsertWorkspaceMember(ctx, "ws_other", user.ID, otherAdminRole.ID); err != nil {
		t.Fatalf("add other admin member: %v", err)
	}
	token, err := env.auth.CreateWorkspaceBoundSessionTokenContext(ctx, *user)
	if err != nil {
		t.Fatalf("create bound session: %v", err)
	}
	registration := oauthRegisterClient(t, env, "http://127.0.0.1:9999/callback")
	clientID := registration["client_id"].(string)
	_, challenge := oauthPKCE(t)
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:9999/callback"},
		"state":                 {"bound-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, raw := requestWithClientRaw(t, noRedirect, http.MethodGet, env.server.URL+"/oauth/authorize?"+params.Encode(), nil, map[string]string{"Cookie": "vf_session=" + token})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("consent status=%d body=%s", resp.StatusCode, raw)
	}
	body := string(raw)
	if strings.Contains(body, `value="ws_other"`) {
		t.Fatalf("consent exposed non-bound workspace: %s", body)
	}
	if !strings.Contains(body, models.PermFindingsRead) {
		t.Fatalf("consent missing bound workspace read permission: %s", body)
	}
	if strings.Contains(body, models.PermFindingsSuppress) || strings.Contains(body, models.PermWorkspaceManage) {
		t.Fatalf("consent enumerated permissions from non-bound workspace: %s", body)
	}
}

func createSCIMTokenForTest(t *testing.T, env *testEnv) string {
	t.Helper()
	var created struct {
		Token    models.SCIMToken `json:"token"`
		RawToken string           `json:"raw_token"`
	}
	resp := env.request(http.MethodPost, "/api/v1/scim/tokens", map[string]any{"name": "oauth-scim"}, "", &created)
	requireStatus(t, resp, http.StatusCreated)
	if created.RawToken == "" {
		t.Fatalf("missing SCIM raw token: %+v", created)
	}
	return created.RawToken
}

func TestOAuthTokenEndpointsRejectSCIMDeniedUsers(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	scimToken := createSCIMTokenForTest(t, env)
	var scimUserResource struct {
		ID string `json:"id"`
	}
	resp := env.request(http.MethodPost, "/scim/v2/Users", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "oauth-denied@corp.example.com",
		"displayName": "OAuth Denied",
		"emails":      []map[string]any{{"value": "oauth-denied@corp.example.com", "primary": true}},
		"active":      true,
	}, scimToken, &scimUserResource)
	requireStatus(t, resp, http.StatusCreated)
	scimUser, err := env.store.GetSCIMUser(ctx, models.DefaultWorkspaceID, scimUserResource.ID)
	if err != nil || scimUser == nil || scimUser.UserID == "" {
		t.Fatalf("load SCIM user: %+v err=%v", scimUser, err)
	}
	userID := scimUser.UserID
	verifier, challenge := oauthPKCE(t)
	const rawCode = "vfc_oauth_scim_denied"
	now := time.Now().UTC()
	if err := env.store.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash:            env.auth.HashToken(rawCode),
		ClientID:            "vulnfrog-cli",
		UserID:              userID,
		WorkspaceID:         models.DefaultWorkspaceID,
		RedirectURI:         "http://127.0.0.1:9999/callback",
		Scope:               "read",
		Permissions:         models.ReadOnlyPermissions(),
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(time.Hour),
		CreatedAt:           now,
	}); err != nil {
		t.Fatalf("create auth code: %v", err)
	}
	refreshExpires := now.Add(24 * time.Hour)
	if err := env.store.CreateOAuthToken(ctx, models.OAuthToken{
		ID:               "otok_scim_denied",
		TokenHash:        "access_hash_scim_denied",
		RefreshTokenHash: env.auth.HashToken("vfr_scim_denied"),
		ClientID:         "vulnfrog-cli",
		UserID:           userID,
		WorkspaceID:      models.DefaultWorkspaceID,
		Scope:            "read",
		Permissions:      models.ReadOnlyPermissions(),
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: &refreshExpires,
		CreatedAt:        now,
	}); err != nil {
		t.Fatalf("create refresh token: %v", err)
	}
	if err := env.store.CreateOAuthToken(ctx, models.OAuthToken{
		ID:               "otok_scim_denied_unscoped",
		TokenHash:        "access_hash_scim_denied_unscoped",
		RefreshTokenHash: env.auth.HashToken("vfr_scim_denied_unscoped"),
		ClientID:         "vulnfrog-cli",
		UserID:           userID,
		Scope:            "read",
		Permissions:      models.ReadOnlyPermissions(),
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: &refreshExpires,
		CreatedAt:        now,
	}); err != nil {
		t.Fatalf("create unscoped refresh token: %v", err)
	}
	var device map[string]any
	resp = env.request(http.MethodPost, "/oauth/device", map[string]any{"client_id": "vulnfrog-cli", "scope": "read"}, "", &device)
	requireStatus(t, resp, http.StatusOK)
	deviceCode, _ := device["device_code"].(string)
	userCode, _ := device["user_code"].(string)
	if deviceCode == "" || userCode == "" {
		t.Fatalf("unexpected device response: %+v", device)
	}
	if err := env.store.ApproveOAuthDeviceCode(ctx, userCode, userID, models.DefaultWorkspaceID, models.ReadOnlyPermissions()); err != nil {
		t.Fatalf("approve device code: %v", err)
	}

	resp = env.request(http.MethodDelete, "/scim/v2/Users/"+scimUserResource.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNoContent)

	checkRejected := func(name string, payload map[string]any, wantCodes ...string) {
		t.Helper()
		var out map[string]any
		resp := env.request(http.MethodPost, "/oauth/token", payload, "", &out)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status=%d out=%+v, want 400", name, resp.StatusCode, out)
		}
		got, _ := out["error"].(string)
		for _, want := range wantCodes {
			if got == want {
				return
			}
		}
		t.Fatalf("%s error=%q, want one of %v", name, got, wantCodes)
	}
	checkRejected("authorization_code", map[string]any{
		"grant_type":    "authorization_code",
		"code":          rawCode,
		"redirect_uri":  "http://127.0.0.1:9999/callback",
		"code_verifier": verifier,
		"client_id":     "vulnfrog-cli",
	}, "invalid_grant", "access_denied")
	checkRejected("refresh_token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": "vfr_scim_denied",
		"client_id":     "vulnfrog-cli",
	}, "invalid_grant", "access_denied")
	checkRejected("unscoped_refresh_token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": "vfr_scim_denied_unscoped",
		"client_id":     "vulnfrog-cli",
	}, "invalid_grant", "access_denied")
	checkRejected("device_code", map[string]any{
		"grant_type":  "urn:ietf:params:oauth:grant-type:device_code",
		"device_code": deviceCode,
	}, "access_denied", "invalid_grant")
}

func TestRiskAcceptanceDirectFindingAndFingerprintSuppress(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	seedEnterpriseHostFindings(t, env.store, "hst_direct_ra",
		models.Finding{
			ID:          "fnd_direct_finding",
			Fingerprint: "fp-direct-finding",
			Category:    models.CategoryExposure,
			Severity:    models.SeverityHigh,
			Title:       "direct exposure finding",
		},
		models.Finding{
			ID:          "fnd_direct_fpr",
			Fingerprint: "fp-direct-fingerprint",
			Category:    models.CategoryTLS,
			Severity:    models.SeverityMedium,
			Title:       "direct tls finding",
		},
	)
	now := time.Now().UTC()
	cases := []struct {
		targetType  string
		targetValue string
		findingID   string
	}{
		{targetType: "finding", targetValue: "fnd_direct_finding", findingID: "fnd_direct_finding"},
		{targetType: "fingerprint", targetValue: "fp-direct-fingerprint", findingID: "fnd_direct_fpr"},
	}
	for _, tc := range cases {
		var created models.RiskAcceptance
		resp := env.request(http.MethodPost, "/api/v1/risk-acceptances", map[string]any{
			"target_type":        tc.targetType,
			"target_value":       tc.targetValue,
			"owner":              "security@example.com",
			"justification_code": "accepted_business_risk",
			"justification":      "accepted business risk for direct finding",
			"vex_status":         "affected",
			"expires_at":         now.Add(24 * time.Hour).Format(time.RFC3339),
		}, "", &created)
		requireStatus(t, resp, http.StatusCreated)
		if created.ID == "" || created.Status != models.RiskAcceptanceStatusActive {
			t.Fatalf("unexpected direct acceptance for %s: %+v", tc.targetType, created)
		}
		finding, err := env.store.GetFinding(ctx, models.DefaultWorkspaceID, tc.findingID)
		if err != nil || finding == nil || finding.Status != models.FindingStatusSuppressed {
			t.Fatalf("direct %s acceptance did not suppress finding: %+v err=%v", tc.targetType, finding, err)
		}
	}
}

func TestTicketIntegrationProviderImmutableAndDestinationGuard(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	fake := newFakeGitHubServer(t)
	seedEnterpriseHostFindings(t, env.store, "hst_ticket_guard", models.Finding{
		ID:          "fnd_ticket_guard",
		Fingerprint: "fp-ticket-guard",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityHigh,
		Title:       "ticket guard finding",
	})
	var integ models.TicketIntegration
	resp := env.request(http.MethodPost, "/api/v1/tickets/integrations", map[string]any{
		"name":     "github-guard",
		"provider": "github",
		"enabled":  true,
		"config": map[string]string{
			"base_url": fake.server.URL,
			"token":    "ghp_guard_token_1234567890",
			"repo":     "acme/app",
		},
	}, "", &integ)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodPut, "/api/v1/tickets/integrations/"+integ.ID, map[string]any{
		"name":     "github-guard",
		"provider": "jira",
		"enabled":  true,
		"config": map[string]string{
			"base_url": fake.server.URL,
			"token":    "ghp_guard_token_1234567890",
			"repo":     "acme/app",
		},
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var synced struct {
		Ticket  models.TicketLink `json:"ticket"`
		Created bool              `json:"created"`
	}
	resp = env.request(http.MethodPost, "/api/v1/tickets/sync", map[string]any{
		"integration_id": integ.ID,
		"entity_type":    "finding",
		"entity_id":      "fnd_ticket_guard",
	}, "", &synced)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodPut, "/api/v1/tickets/integrations/"+integ.ID, map[string]any{
		"name":     "github-guard",
		"provider": "github",
		"enabled":  true,
		"config": map[string]string{
			"base_url": fake.server.URL,
			"token":    "ghp_fresh_guard_token_123456",
			"repo":     "acme/other",
		},
	}, "", nil)
	requireStatus(t, resp, http.StatusConflict)

	stored, err := env.store.GetTicketIntegration(context.Background(), models.DefaultWorkspaceID, integ.ID)
	if err != nil || stored == nil || stored.Provider != models.TicketProviderGitHub || stored.Config["repo"] != "acme/app" {
		t.Fatalf("rejected destination change mutated integration: %+v err=%v", stored, err)
	}
}

type ticketIntegrationAtomicStore struct {
	*sqlite.SQLiteStore
	mu          sync.Mutex
	armed       bool
	injected    bool
	atomicCalls int
	listCalls   int
}

func (s *ticketIntegrationAtomicStore) setArmed(armed bool) {
	s.mu.Lock()
	s.armed = armed
	s.mu.Unlock()
}

func (s *ticketIntegrationAtomicStore) injectReservation(ctx context.Context, workspaceID, integrationID string) error {
	s.mu.Lock()
	if !s.armed || s.injected {
		s.mu.Unlock()
		return nil
	}
	s.armed = false
	s.injected = true
	s.mu.Unlock()
	_, _, _, err := s.SQLiteStore.ReserveTicketLink(ctx, store.TicketLinkReservationParams{
		Link: models.TicketLink{WorkspaceID: workspaceID, IntegrationID: integrationID, DedupeKey: "race-reservation", EntityType: "finding", EntityID: "fnd_race"},
		Now:  time.Now().UTC(),
	})
	return err
}

func (s *ticketIntegrationAtomicStore) ListTicketLinks(ctx context.Context, workspaceID, integrationID string) ([]models.TicketLink, error) {
	links, err := s.SQLiteStore.ListTicketLinks(ctx, workspaceID, integrationID)
	s.mu.Lock()
	s.listCalls++
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if reserveErr := s.injectReservation(ctx, workspaceID, integrationID); reserveErr != nil {
		return nil, reserveErr
	}
	return links, nil
}

func (s *ticketIntegrationAtomicStore) UpdateTicketIntegrationAtomic(ctx context.Context, integ models.TicketIntegration, expectedUpdatedAt *time.Time, rejectIfActiveLinks bool) error {
	s.mu.Lock()
	s.atomicCalls++
	s.mu.Unlock()
	if reserveErr := s.injectReservation(ctx, integ.WorkspaceID, integ.ID); reserveErr != nil {
		return reserveErr
	}
	return s.SQLiteStore.UpdateTicketIntegrationAtomic(ctx, integ, expectedUpdatedAt, rejectIfActiveLinks)
}

func TestTicketIntegrationDestinationChangeAtomicRejectsRacingReservation(t *testing.T) {
	t.Parallel()
	var spy *ticketIntegrationAtomicStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		spy = &ticketIntegrationAtomicStore{SQLiteStore: st}
		return spy
	})
	fake := newFakeGitHubServer(t)
	var integ models.TicketIntegration
	resp := env.request(http.MethodPost, "/api/v1/tickets/integrations", map[string]any{
		"name":     "github-atomic",
		"provider": "github",
		"enabled":  true,
		"config": map[string]string{
			"base_url": fake.server.URL,
			"token":    "ghp_atomic_token_1234567890",
			"repo":     "acme/app",
		},
	}, "", &integ)
	requireStatus(t, resp, http.StatusCreated)
	spy.setArmed(true)
	resp = env.request(http.MethodPut, "/api/v1/tickets/integrations/"+integ.ID, map[string]any{
		"name":     "github-atomic",
		"provider": "github",
		"enabled":  true,
		"config": map[string]string{
			"base_url": fake.server.URL,
			"token":    "ghp_atomic_fresh_token_1234",
			"repo":     "acme/other",
		},
	}, "", nil)
	requireStatus(t, resp, http.StatusConflict)
	spy.mu.Lock()
	atomicCalls := spy.atomicCalls
	listCalls := spy.listCalls
	injected := spy.injected
	spy.mu.Unlock()
	if atomicCalls != 1 || listCalls != 0 || !injected {
		t.Fatalf("destination change atomic calls=%d listCalls=%d injected=%v, want atomic only", atomicCalls, listCalls, injected)
	}
	stored, err := env.store.GetTicketIntegration(context.Background(), models.DefaultWorkspaceID, integ.ID)
	if err != nil || stored == nil || stored.Config["repo"] != "acme/app" {
		t.Fatalf("rejected destination change mutated integration: %+v err=%v", stored, err)
	}
}

type ticketPendingReservationStore struct {
	*sqlite.SQLiteStore
}

func (s *ticketPendingReservationStore) GetCase(_ context.Context, workspaceID, caseID string) (*models.Case, error) {
	return &models.Case{ID: caseID, WorkspaceID: workspaceID}, nil
}

func (s *ticketPendingReservationStore) ListCaseProofs(_ context.Context, workspaceID, caseID string) ([]models.CaseProof, error) {
	return []models.CaseProof{{ID: "proof_pending", WorkspaceID: workspaceID, CaseID: caseID, ClosureFindingsJSON: "[]"}}, nil
}

func (s *ticketPendingReservationStore) ListTicketLinksByEntity(ctx context.Context, workspaceID, entityType, entityID string) ([]models.TicketLink, error) {
	if entityType == "case" {
		return []models.TicketLink{{ID: "tkl_pending", WorkspaceID: workspaceID, EntityType: "case", EntityID: entityID, SyncState: "creating", UpdatedAt: time.Now().UTC()}}, nil
	}
	return s.SQLiteStore.ListTicketLinksByEntity(ctx, workspaceID, entityType, entityID)
}

func TestTicketSyncOutboxRetriesPendingReservationWithoutDeadLetter(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		return &ticketPendingReservationStore{SQLiteStore: st}
	})
	ctx := context.Background()
	now := time.Now().UTC()
	item := models.DeliveryOutboxItem{
		WorkspaceID:   models.DefaultWorkspaceID,
		Kind:          models.DeliveryKindTicketSync,
		DedupeKey:     "ticket_sync:pending:case_pending",
		PayloadJSON:   `{"case_id":"case_pending","action":"close_verified"}`,
		MaxAttempts:   1,
		NextAttemptAt: now.Add(-time.Minute),
		CreatedAt:     now.Add(-time.Minute),
		UpdatedAt:     now.Add(-time.Minute),
	}
	if _, err := env.store.EnqueueDelivery(ctx, item); err != nil {
		t.Fatalf("enqueue ticket sync outbox: %v", err)
	}
	if processed := env.srv.ProcessDeliveryOutboxOnce(ctx); processed != 1 {
		t.Fatalf("processed deliveries = %d, want 1", processed)
	}
	stats, err := env.store.DeliveryOutboxStats(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("delivery stats: %v", err)
	}
	if stats.Pending != 1 || stats.Leased != 0 || stats.DeadLetter != 0 {
		t.Fatalf("pending reservation outbox stats = %+v, want pending retry", stats)
	}
	dead, err := env.store.ListDeadLetterDeliveries(ctx, models.DefaultWorkspaceID, 10)
	if err != nil || len(dead) != 0 {
		t.Fatalf("pending reservation dead letters = %+v err=%v, want none", dead, err)
	}
}

type vexCoverageSpyStore struct {
	*sqlite.SQLiteStore
	mu                 sync.Mutex
	workspaceCalls     int
	perAcceptanceCalls int
}

func (s *vexCoverageSpyStore) ListWorkspaceRiskAcceptanceCoverages(ctx context.Context, workspaceID string) ([]models.RiskAcceptanceCoverage, error) {
	s.mu.Lock()
	s.workspaceCalls++
	s.mu.Unlock()
	return s.SQLiteStore.ListWorkspaceRiskAcceptanceCoverages(ctx, workspaceID)
}

func (s *vexCoverageSpyStore) ListRiskAcceptanceCoverages(ctx context.Context, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error) {
	s.mu.Lock()
	s.perAcceptanceCalls++
	s.mu.Unlock()
	return s.SQLiteStore.ListRiskAcceptanceCoverages(ctx, workspaceID, acceptanceID)
}

func TestOpenVEXExportVisiblePersistedCoveragesBatch(t *testing.T) {
	t.Parallel()
	var spy *vexCoverageSpyStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		spy = &vexCoverageSpyStore{SQLiteStore: st}
		return spy
	})
	seedEnterpriseHostFindings(t, env.store, "hst_vex_hidden_only", models.Finding{
		ID:          "fnd_vex_hidden_only",
		Fingerprint: "fp-vex-hidden-only",
		Category:    models.CategoryLogs,
		Severity:    models.SeverityHigh,
		Title:       "hidden logs coverage source",
		CVEIDs:      []string{"CVE-2026-0044"},
		Evidence:    map[string]any{"package_name": "hiddenpkg", "package_version": "1.0.0", "ecosystem": "deb"},
	})
	now := time.Now().UTC()
	resp := env.request(http.MethodPost, "/api/v1/risk-acceptances", map[string]any{
		"target_type":        "cve",
		"target_value":       "CVE-2026-0044",
		"owner":              "security@example.com",
		"justification_code": "component_not_present",
		"justification":      "component is not installed in the final image",
		"vex_status":         "not_affected",
		"expires_at":         now.Add(24 * time.Hour).Format(time.RFC3339),
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	seedEnterpriseHostFindings(t, env.store, "hst_vex_visible_later", models.Finding{
		ID:          "fnd_vex_visible_later",
		Fingerprint: "fp-vex-visible-later",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityHigh,
		Title:       "visible later finding",
		CVEIDs:      []string{"CVE-2026-0044"},
		Evidence:    map[string]any{"package_name": "visiblepkg", "package_version": "1.0.0", "ecosystem": "deb"},
	})
	_, restrictedKey := createTestAPIKey(t, env.testEnv, "vex-batch-restricted", []string{models.PermComplianceExport, models.PermFindingsRead})
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/vex/openvex.json", nil, restrictedKey)
	requireStatus(t, resp, http.StatusOK)
	body := string(raw)
	if strings.Contains(body, "hiddenpkg") {
		t.Fatalf("restricted OpenVEX leaked hidden coverage: %s", body)
	}
	var doc vex.Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode OpenVEX: %v", err)
	}
	for _, stmt := range doc.Statements {
		if strings.EqualFold(stmt.Vulnerability.Name, "CVE-2026-0044") && stmt.Status == vex.VEXStatusNotAffected {
			t.Fatalf("acceptance with zero visible persisted coverages was admitted: %+v", stmt)
		}
	}
	if !strings.Contains(body, "visiblepkg") {
		t.Fatalf("restricted OpenVEX missing visible finding: %s", body)
	}
	spy.mu.Lock()
	workspaceCalls := spy.workspaceCalls
	perAcceptanceCalls := spy.perAcceptanceCalls
	spy.mu.Unlock()
	if workspaceCalls != 1 || perAcceptanceCalls != 0 {
		t.Fatalf("coverage queries workspace=%d per_acceptance=%d, want 1 and 0", workspaceCalls, perAcceptanceCalls)
	}
}

func TestOpenVEXImportHonorsCallerProjection(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	seedEnterpriseHostFindings(t, env.store, "hst_vex_import_hidden", models.Finding{
		ID:          "fnd_vex_import_hidden",
		Fingerprint: "fp-vex-import-hidden",
		Category:    models.CategoryLogs,
		Severity:    models.SeverityHigh,
		Title:       "hidden logs import finding",
		CVEIDs:      []string{"CVE-2026-0055"},
		Evidence:    map[string]any{"package_name": "hiddenpkg", "package_version": "1.0.0", "ecosystem": "deb"},
	})
	now := time.Now().UTC()
	doc := map[string]any{
		"@context":  "https://openvex.dev/ns/v0.2.0",
		"@id":       "https://example.com/vex/projection-import",
		"author":    "security@example.com",
		"timestamp": now.Format(time.RFC3339),
		"version":   1,
		"statements": []map[string]any{{
			"vulnerability": map[string]any{"name": "CVE-2026-0055"},
			"products":      []map[string]any{{"@id": "pkg:deb/hiddenpkg@1.0.0"}},
			"status":        "not_affected",
			"justification": "component_not_present",
		}},
	}
	payload := map[string]any{
		"owner":      "security@example.com",
		"expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
		"document":   doc,
	}
	_, restrictedKey := createTestAPIKey(t, env, "vex-import-projection", []string{models.PermFindingsSuppress, models.PermFindingsRead})
	resp := env.request(http.MethodPost, "/api/v1/vex/import", payload, restrictedKey, nil)
	requireStatus(t, resp, http.StatusBadRequest)
	var listed struct {
		RiskAcceptances []models.RiskAcceptance `json:"risk_acceptances"`
	}
	resp = env.request(http.MethodGet, "/api/v1/risk-acceptances", nil, "", &listed)
	requireStatus(t, resp, http.StatusOK)
	if len(listed.RiskAcceptances) != 0 {
		t.Fatalf("projection-restricted import created risk acceptances: %+v", listed.RiskAcceptances)
	}
	resp = env.request(http.MethodPost, "/api/v1/vex/import", payload, "", nil)
	requireStatus(t, resp, http.StatusCreated)
}

func seedChatOpsAckCase(t *testing.T, st *sqlite.SQLiteStore, hostID, caseID, channelID string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	host := models.Host{
		ID:              hostID,
		WorkspaceID:     models.DefaultWorkspaceID,
		Hostname:        "host-" + hostID,
		OS:              "linux",
		Status:          models.HostStatusOnline,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed chatops host: %v", err)
	}
	findings, err := st.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{{
		ID:          "fnd_" + caseID,
		Fingerprint: "fp-" + caseID,
		Category:    models.CategoryExposure,
		Severity:    models.SeverityHigh,
		Title:       "chatops ack finding",
		Status:      models.FindingStatusOpen,
		RuleID:      "rule-chatops-ack",
		FirstSeenAt: now.Add(-time.Hour),
		LastSeenAt:  now,
	}}, now)
	if err != nil || len(findings) != 1 {
		t.Fatalf("seed chatops finding: %+v err=%v", findings, err)
	}
	finding := findings[0]
	loaded, err := st.GetHost(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load chatops host: %v", err)
	}
	state, err := st.GetHostCaseState(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load chatops host state: %v", err)
	}
	deliveryJSON, err := json.Marshal(map[string]models.CaseChannelDeliveryState{
		channelID: {Triggered: true, DesiredAction: "trigger"},
	})
	if err != nil {
		t.Fatalf("encode delivery state: %v", err)
	}
	caseKey := sha256.Sum256([]byte("case-key:" + caseID))
	member := sha256.Sum256([]byte("member:" + caseID))
	target := sha256.Sum256([]byte("target:" + finding.ID))
	if err := st.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            models.DefaultWorkspaceID,
		HostID:                 hostID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   loaded.Revision,
		ExpectedSnapshotID:     state.VerificationSnapshotID,
		NowMs:                  nowMs,
		UpsertCases: []models.Case{{
			WorkspaceID:       models.DefaultWorkspaceID,
			ID:                caseID,
			HostID:            hostID,
			Hostname:          host.Hostname,
			CaseKey:           caseKey[:],
			Episode:           1,
			Kind:              models.CaseKindFallback,
			Target:            models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: finding.Fingerprint},
			TargetJSON:        "{}",
			State:             models.CaseStateOpen,
			Severity:          models.SeverityHigh,
			Version:           0,
			MemberHash:        member[:],
			CreatedMs:         nowMs,
			UpdatedMs:         nowMs,
			LastSeenMs:        nowMs,
			DeliveryStateJSON: string(deliveryJSON),
		}},
		CaseFindings: map[string][]models.CaseFinding{
			caseID: {{
				WorkspaceID:  models.DefaultWorkspaceID,
				CaseID:       caseID,
				FindingID:    finding.ID,
				Fingerprint:  finding.Fingerprint,
				RuleID:       finding.RuleID,
				Category:     finding.Category,
				TargetHash:   target[:],
				FirstSeenMs:  nowMs,
				LastSeenMs:   nowMs,
				Active:       true,
				EvidenceHash: member[:],
			}},
		},
	}); err != nil {
		t.Fatalf("seed chatops case: %v", err)
	}
}

func TestChatOpsAcknowledgeEmitsAlertOutboxItem(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	ctx := context.Background()
	const caseID = "cas_chatops_ack_outbox"
	const channelID = "ch_chatops_ack_outbox"
	seedChatOpsAckCase(t, env.store, "hst_chatops_ack_outbox", caseID, channelID)
	members, err := env.store.ListWorkspaceMembers(ctx, models.DefaultWorkspaceID)
	if err != nil || len(members) == 0 {
		t.Fatalf("list members: %+v err=%v", members, err)
	}
	adminUserID := members[0].UserID
	secretValue := "slack-ack-outbox-secret-0123456789"
	var integ models.ChatOpsIntegration
	resp := env.request(http.MethodPost, "/api/v1/chatops/integrations", map[string]any{
		"name":               "slack-ack-outbox",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T1",
		"signing_secret":     secretValue,
	}, "", &integ)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations/"+integ.ID+"/users", map[string]any{
		"external_user_id": "U1",
		"user_id":          adminUserID,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	body := []byte(fmt.Sprintf(`{"team":{"id":"T1"},"user":{"id":"U1"},"action":"acknowledge","case_id":%q,"reason":"ack via chatops"}`, caseID))
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/slack/"+integ.ID+"/actions", body, "", slackActionHeaders(secretValue, ts, body))
	requireStatus(t, resp, http.StatusOK)
	c, err := env.store.GetCase(ctx, models.DefaultWorkspaceID, caseID)
	if err != nil || c.State != models.CaseStateInvestigating || c.AcknowledgedBy != adminUserID {
		t.Fatalf("chatops acknowledged case = %+v err=%v", c, err)
	}
	dedupe := fmt.Sprintf("case_alert:%s:%s:1:acknowledge", channelID, caseID)
	found, err := env.store.HasDeliveryDedupeKey(ctx, models.DefaultWorkspaceID, dedupe)
	if err != nil || !found {
		t.Fatalf("chatops acknowledge alert outbox item %q missing: %v err=%v", dedupe, found, err)
	}
}

type rotatingChatOpsStore struct {
	*sqlite.SQLiteStore
	integrationID string
	rotateErr     error
}

func (s *rotatingChatOpsStore) AcknowledgeCaseWithAuditAtomic(ctx context.Context, params store.ChatOpsAcknowledgeParams) (*models.Case, *store.GovernanceAuditAppendResult, error) {
	if id := strings.TrimSpace(s.integrationID); id != "" {
		integ, err := s.SQLiteStore.GetChatOpsIntegration(ctx, models.DefaultWorkspaceID, id)
		if err != nil {
			s.rotateErr = err
		} else if integ != nil {
			updated := *integ
			updated.ExternalTenantID = "T-ROTATED"
			updated.SigningSecret = "rotated-slack-secret-0123456789"
			updated.UpdatedAt = integ.UpdatedAt.Add(time.Second)
			s.rotateErr = s.SQLiteStore.UpdateChatOpsIntegrationAtomic(ctx, store.ChatOpsIntegrationUpdateParams{
				Integration:       updated,
				ExpectedUpdatedAt: &integ.UpdatedAt,
				ClearLinks:        true,
			})
		}
		s.integrationID = ""
	}
	return s.SQLiteStore.AcknowledgeCaseWithAuditAtomic(ctx, params)
}

func TestChatOpsActionRejectsIntegrationRotatedInsideTx(t *testing.T) {
	t.Parallel()
	var rotator *rotatingChatOpsStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		rotator = &rotatingChatOpsStore{SQLiteStore: st}
		return rotator
	})
	ctx := context.Background()
	const caseID = "cas_chatops_stale_tx"
	const channelID = "ch_chatops_stale_tx"
	seedChatOpsAckCase(t, env.store, "hst_chatops_stale_tx", caseID, channelID)
	members, err := env.store.ListWorkspaceMembers(ctx, models.DefaultWorkspaceID)
	if err != nil || len(members) == 0 {
		t.Fatalf("list members: %+v err=%v", members, err)
	}
	secretValue := "slack-stale-tx-secret-0123456789"
	var integ models.ChatOpsIntegration
	resp := env.request(http.MethodPost, "/api/v1/chatops/integrations", map[string]any{
		"name":               "slack-stale-tx",
		"provider":           "slack",
		"enabled":            true,
		"external_tenant_id": "T1",
		"signing_secret":     secretValue,
	}, "", &integ)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/chatops/integrations/"+integ.ID+"/users", map[string]any{
		"external_user_id": "U1",
		"user_id":          members[0].UserID,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	rotator.integrationID = integ.ID
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	body := []byte(fmt.Sprintf(`{"team":{"id":"T1"},"user":{"id":"U1"},"action":"acknowledge","case_id":%q,"reason":"stale ack"}`, caseID))
	resp, _ = env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/chatops/slack/"+integ.ID+"/actions", body, "", slackActionHeaders(secretValue, ts, body))
	if resp.StatusCode != http.StatusConflict && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("chatops ack after integration rotation status = %d, want 409 or 403", resp.StatusCode)
	}
	if rotator.rotateErr != nil {
		t.Fatalf("rotate integration inside tx hook: %v", rotator.rotateErr)
	}
	c, err := env.store.GetCase(ctx, models.DefaultWorkspaceID, caseID)
	if err != nil || c.State != models.CaseStateOpen || c.AcknowledgedBy != "" {
		t.Fatalf("stale chatops ack mutated case: %+v err=%v", c, err)
	}
}

func TestManualUnsuppressionAppendsGovernanceAuditAtomically(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	seedEnterpriseHostFindings(t, env.store, "hst_manual_unsup", models.Finding{
		ID:          "fnd_manual_unsup",
		Fingerprint: "fp-manual-unsup",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityHigh,
		Title:       "manual unsuppression finding",
	})
	resp := env.request(http.MethodPost, "/api/v1/findings/suppress", map[string]any{
		"fingerprint":   "fp-manual-unsup",
		"reason":        "accepted risk",
		"expires_hours": 24,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	before, err := env.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("snapshot before unsuppress: %v", err)
	}
	resp = env.request(http.MethodPost, "/api/v1/findings/unsuppress", map[string]any{
		"fingerprint": "fp-manual-unsup",
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	after, err := env.store.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("snapshot after unsuppress: %v", err)
	}
	if after.HeadSeq != before.HeadSeq+1 {
		t.Fatalf("governance chain seq = %d, want %d", after.HeadSeq, before.HeadSeq+1)
	}
	var audit models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	found := false
	for _, ev := range audit.Events {
		if ev.Category == "finding.unsuppress" {
			found = true
		}
	}
	if !found {
		t.Fatalf("finding.unsuppress audit event missing: %+v", audit.Events)
	}
	status, res := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", "")
	if status != http.StatusOK || !res.Valid {
		t.Fatalf("audit verify status=%d res=%+v", status, res)
	}
	finding, err := env.store.GetFinding(ctx, models.DefaultWorkspaceID, "fnd_manual_unsup")
	if err != nil || finding == nil || finding.Status != models.FindingStatusOpen {
		t.Fatalf("finding after manual unsuppression = %+v err=%v", finding, err)
	}
}

func runtimeExportTestEvents(total int) []models.SecurityLogEvent {
	events := make([]models.SecurityLogEvent, 0, total)
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < total; i++ {
		events = append(events, models.SecurityLogEvent{
			ID:          fmt.Sprintf("evt_runtime_%05d", i),
			WorkspaceID: models.DefaultWorkspaceID,
			Source:      "ebpf",
			Category:    "exec",
			Severity:    models.SeverityLow,
			Timestamp:   base.Add(time.Duration(i) * time.Millisecond),
			Process:     "sh",
			Message:     "exec",
			Fields:      map[string]string{"kind": "exec", "comm": "sh", "exe": "/bin/sh", "args": "-c true"},
		})
	}
	return events
}

func TestOCSFExportRuntimePaginationNotFalselyTruncated(t *testing.T) {
	t.Parallel()
	logs := &pagingRuntimeLogStore{events: runtimeExportTestEvents(2050), truncatedWhenMore: true}
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
		opts.LogStore = logs
	})
	var out struct {
		Events    []ocsf.Event `json:"events"`
		Partial   bool         `json:"partial"`
		Truncated bool         `json:"truncated"`
	}
	resp := env.request(http.MethodGet, "/api/v1/export/ocsf?types=runtime", nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	if len(out.Events) != 2050 {
		t.Fatalf("runtime export events = %d, want 2050", len(out.Events))
	}
	if out.Truncated || out.Partial {
		t.Fatalf("multi-page runtime export falsely flagged truncated=%v partial=%v", out.Truncated, out.Partial)
	}
	if len(logs.queries) < 2 {
		t.Fatalf("runtime export did not paginate: queries=%d", len(logs.queries))
	}
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/export/ocsf?types=runtime&format=ndjson", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if resp.Header.Get("X-Vulnfrog-Truncated") != "" || resp.Header.Get("X-Vulnfrog-Partial") != "" {
		t.Fatalf("ndjson headers truncated=%q partial=%q, want empty", resp.Header.Get("X-Vulnfrog-Truncated"), resp.Header.Get("X-Vulnfrog-Partial"))
	}
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 2050 {
		t.Fatalf("ndjson lines = %d, want 2050", len(lines))
	}
}

func TestOCSFExportRuntimePartialAndTruncatedReporting(t *testing.T) {
	t.Parallel()
	t.Run("partial page", func(t *testing.T) {
		t.Parallel()
		logs := &pagingRuntimeLogStore{events: runtimeExportTestEvents(100), partialOnFirst: true}
		env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
			opts.LogStore = logs
		})
		var out struct {
			Events    []ocsf.Event `json:"events"`
			Partial   bool         `json:"partial"`
			Truncated bool         `json:"truncated"`
		}
		resp := env.request(http.MethodGet, "/api/v1/export/ocsf?types=runtime", nil, "", &out)
		requireStatus(t, resp, http.StatusOK)
		if !out.Partial || out.Truncated {
			t.Fatalf("partial runtime export flags partial=%v truncated=%v, want true/false", out.Partial, out.Truncated)
		}
		resp, _ = env.rawRequest(http.MethodGet, "/api/v1/export/ocsf?types=runtime&format=ndjson", nil, "")
		requireStatus(t, resp, http.StatusOK)
		if resp.Header.Get("X-Vulnfrog-Partial") != "true" || resp.Header.Get("X-Vulnfrog-Truncated") != "" {
			t.Fatalf("partial ndjson headers partial=%q truncated=%q", resp.Header.Get("X-Vulnfrog-Partial"), resp.Header.Get("X-Vulnfrog-Truncated"))
		}
		var dispatch struct {
			Partial   bool `json:"partial"`
			Truncated bool `json:"truncated"`
		}
		resp = env.request(http.MethodPost, "/api/v1/export/siem/dispatch", map[string]any{"types": []string{"runtime"}}, "", &dispatch)
		requireStatus(t, resp, http.StatusOK)
		if !dispatch.Partial || dispatch.Truncated {
			t.Fatalf("partial dispatch response partial=%v truncated=%v, want true/false", dispatch.Partial, dispatch.Truncated)
		}
	})
	t.Run("cap truncated", func(t *testing.T) {
		t.Parallel()
		logs := &pagingRuntimeLogStore{events: runtimeExportTestEvents(10005), truncatedWhenMore: true}
		env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
			opts.LogStore = logs
		})
		resp, _ := env.rawRequest(http.MethodGet, "/api/v1/export/ocsf?types=runtime&format=ndjson", nil, "")
		requireStatus(t, resp, http.StatusOK)
		if resp.Header.Get("X-Vulnfrog-Truncated") != "true" || resp.Header.Get("X-Vulnfrog-Partial") != "true" {
			t.Fatalf("truncated ndjson headers partial=%q truncated=%q", resp.Header.Get("X-Vulnfrog-Partial"), resp.Header.Get("X-Vulnfrog-Truncated"))
		}
		var dispatch struct {
			Partial   bool `json:"partial"`
			Truncated bool `json:"truncated"`
		}
		resp = env.request(http.MethodPost, "/api/v1/export/siem/dispatch", map[string]any{"types": []string{"runtime"}}, "", &dispatch)
		requireStatus(t, resp, http.StatusOK)
		if !dispatch.Partial || !dispatch.Truncated {
			t.Fatalf("truncated dispatch response partial=%v truncated=%v, want true/true", dispatch.Partial, dispatch.Truncated)
		}
	})
}
