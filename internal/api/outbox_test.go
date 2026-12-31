package api_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

type flakeyLogStore struct {
	logstore.LogStore
	failAppend atomic.Bool
}

func (f *flakeyLogStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	if f.failAppend.Load() {
		return errors.New("transient log store outage token=vf_secret_should_not_leak")
	}
	return f.LogStore.Append(ctx, workspaceID, events)
}

func makeOutboxDue(t *testing.T, dbPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	past := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	if _, err := db.Exec(`UPDATE delivery_outbox SET next_attempt_at = ?`, past); err != nil {
		t.Fatalf("update next_attempt_at: %v", err)
	}
}

func seedOutboxActiveCase(t *testing.T, st *sqlite.SQLiteStore, host models.Host, finding models.Finding) {
	t.Helper()
	ctx := context.Background()
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed outbox host: %v", err)
	}
	if _, err := st.UpsertFindings(ctx, host.WorkspaceID, host.ID, []models.Finding{finding}, time.Now().UTC()); err != nil {
		t.Fatalf("seed outbox finding: %v", err)
	}
	loaded, err := st.GetHost(ctx, host.WorkspaceID, host.ID)
	if err != nil {
		t.Fatalf("load outbox host: %v", err)
	}
	state, err := st.GetHostCaseState(ctx, host.WorkspaceID, host.ID)
	if err != nil {
		t.Fatalf("load outbox host state: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	caseID := "cas_outbox_" + host.ID
	key := sha256.Sum256([]byte("case-key:" + caseID))
	member := sha256.Sum256([]byte("member:" + caseID))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("seed outbox case: %v", err)
		}
	}
	must(st.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            host.WorkspaceID,
		HostID:                 host.ID,
		ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision:   loaded.Revision,
		ExpectedSnapshotID:     state.VerificationSnapshotID,
		NowMs:                  nowMs,
		UpsertCases: []models.Case{{
			WorkspaceID:       host.WorkspaceID,
			ID:                caseID,
			HostID:            host.ID,
			Hostname:          host.Hostname,
			CaseKey:           key[:],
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
			DeliveryStateJSON: "{}",
		}},
		CaseFindings: map[string][]models.CaseFinding{
			caseID: {{
				WorkspaceID:  host.WorkspaceID,
				CaseID:       caseID,
				FindingID:    finding.ID,
				Fingerprint:  finding.Fingerprint,
				RuleID:       finding.RuleID,
				Category:     finding.Category,
				TargetHash:   key[:],
				FirstSeenMs:  nowMs,
				LastSeenMs:   nowMs,
				Active:       true,
				EvidenceHash: member[:],
			}},
		},
	}))
}

func readOutboxPayloads(t *testing.T, dbPath string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT payload_json FROM delivery_outbox`)
	if err != nil {
		t.Fatalf("query payload_json: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatalf("scan payload_json: %v", err)
		}
		out = append(out, p)
	}
	return out
}

func TestDeliveryOutboxWebhooksAuditAndHealth(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "vulnfrog.db", sqlite.Open)

	parquetStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	flakeyLogs := &flakeyLogStore{LogStore: parquetStore}

	var findingFail atomic.Bool
	findingFail.Store(true)
	var findingDelivered atomic.Int32
	findingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if findingFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		findingDelivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer findingSrv.Close()

	var webhookFail atomic.Bool
	webhookFail.Store(true)
	var keysMu sync.Mutex
	var keys []string
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload webhooks.NativePayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode case delivery: %v", err)
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" || key != payload.DeliveryID || key != r.Header.Get(webhooks.HeaderDeliveryID) {
			t.Errorf("webhook idempotency key %q does not identify delivery %q", key, payload.DeliveryID)
		}
		keysMu.Lock()
		keys = append(keys, key)
		keysMu.Unlock()
		if webhookFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"webhook_ok"}`)
	}))
	defer webhookSrv.Close()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	dispatcher := webhooks.NewDispatcher(st, a, httpClient)
	server := api.NewServer(api.Options{
		Store:                st,
		Auth:                 a,
		Analyzer:             analyzer.New(nil),
		Webhooks:             dispatcher,
		LogStore:             flakeyLogs,
		BaseURL:              "http://hub.test",
		DisableRateLimit:     true,
		DisableOutboxWorkers: true,
		OutboxRetryBackoff:   time.Millisecond,
		AllowHTTPBootstrap:   true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()

	const (
		findingSecret = "super-secret-finding-hmac-123456"
		webhookSecret = "super-secret-webhook-hmac-654321"
		webhookToken  = "super-secret-webhook-bearer-999"
	)
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC()
	if err := st.UpsertWebhook(ctx, models.Webhook{
		ID:            "whk_finding",
		WorkspaceID:   ws,
		Name:          "Finding Webhook",
		Events:        []string{models.WebhookEventFindingCritical},
		Enabled:       true,
		MinSeverity:   models.SeverityHigh,
		URL:           findingSrv.URL + "/hook?token=" + findingSecret,
		SigningSecret: findingSecret,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("UpsertWebhook: %v", err)
	}
	if err := st.UpsertWebhook(ctx, models.Webhook{
		ID:            "whk_outbox",
		WorkspaceID:   ws,
		Name:          "Triage Webhook",
		Enabled:       true,
		MinSeverity:   models.SeverityHigh,
		Events:        []string{models.WebhookEventCaseOpened},
		URL:           webhookSrv.URL + "/case",
		Headers:       map[string]string{"Authorization": "Bearer " + webhookToken},
		SigningSecret: webhookSecret,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("UpsertWebhook: %v", err)
	}

	host := models.Host{ID: "hst_1", WorkspaceID: ws, Hostname: "web-01", Status: models.HostStatusOnline}
	finding := models.Finding{
		ID:          "fnd_1",
		WorkspaceID: ws,
		HostID:      host.ID,
		Fingerprint: "fp-outbox-1",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Exposed database",
		Description: "Port 5432 open",
		FirstSeenAt: now,
	}

	seedOutboxActiveCase(t, st, host, finding)

	// Fail both webhook receivers and the audit store.
	flakeyLogs.failAppend.Store(true)
	c, err := st.GetCase(ctx, ws, "cas_outbox_"+host.ID)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.DispatchCaseEvent(ctx, ws, models.WebhookEventCaseOpened, host, *c, []models.Finding{finding}, nil, "http://hub.test")
	finding.ID = "fnd_unassociated"
	dispatcher.DispatchFindings(ctx, ws, host, []models.Finding{finding}, "http://hub.test")
	var wsResp map[string]any
	resp := env.request(http.MethodPost, "/api/v1/workspaces", map[string]string{"name": "Outbox Audit WS"}, "", &wsResp)
	requireStatus(t, resp, http.StatusCreated)

	// Outbox payloads must never store destination secrets or bearer tokens.
	payloads := readOutboxPayloads(t, dbPath)
	if len(payloads) < 3 {
		t.Fatalf("expected >= 3 outbox rows (finding, case, audit), got %d", len(payloads))
	}
	for _, raw := range payloads {
		for _, forbidden := range []string{findingSecret, webhookSecret, webhookToken, "vf_secret_should_not_leak"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("outbox payload leaked secret %q: %s", forbidden, raw)
			}
		}
	}

	var health map[string]any
	resp = env.request(http.MethodGet, "/api/v1/health", nil, "", &health)
	requireStatus(t, resp, http.StatusOK)
	if got := int(health["outbox_pending"].(float64)); got < 3 {
		t.Fatalf("health outbox_pending = %d, want >= 3", got)
	}

	// Recover both receivers and the log store, then drain the outbox.
	findingFail.Store(false)
	webhookFail.Store(false)
	flakeyLogs.failAppend.Store(false)
	makeOutboxDue(t, dbPath)
	if processed := server.ProcessDeliveryOutboxOnce(ctx); processed < 3 {
		t.Fatalf("ProcessDeliveryOutboxOnce processed %d, want >= 3", processed)
	}
	if findingDelivered.Load() != 1 {
		t.Fatalf("findingDelivered = %d, want 1", findingDelivered.Load())
	}
	keysMu.Lock()
	if len(keys) != 2 || keys[0] != keys[1] {
		t.Errorf("case webhook keys = %q, want the same key on the first attempt and retry", keys)
	}
	keysMu.Unlock()

	var auditRes models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=workspace.create", nil, "", &auditRes)
	requireStatus(t, resp, http.StatusOK)
	if auditRes.ReturnedCount < 1 {
		t.Fatalf("retried audit event missing from /api/v1/audit: %+v", auditRes)
	}

	// 3. Invalid audit cursor returns 400.
	var errOut map[string]any
	resp = env.request(http.MethodGet, "/api/v1/audit?cursor=not-a-cursor", nil, "", &errOut)
	requireStatus(t, resp, http.StatusBadRequest)

	// 4. Exhausted item moves to dead_letter and surfaces in /api/v1/health.
	if _, err := st.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID:            "dlv_dead",
		WorkspaceID:   ws,
		Kind:          models.DeliveryKindWebhook,
		DedupeKey:     "webhook:dead:1",
		PayloadJSON:   `{invalid-json`,
		MaxAttempts:   1,
		NextAttemptAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("enqueue dead-letter test item: %v", err)
	}
	server.ProcessDeliveryOutboxOnce(ctx)
	health = nil
	resp = env.request(http.MethodGet, "/api/v1/health", nil, "", &health)
	requireStatus(t, resp, http.StatusOK)
	if got := int(health["outbox_dead_letter"].(float64)); got != 1 {
		t.Fatalf("health outbox_dead_letter = %d, want 1", got)
	}

	if _, err := st.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		WorkspaceID: ws, Kind: "unsupported", DedupeKey: "unsupported:1", PayloadJSON: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	if processed := server.ProcessDeliveryOutboxOnce(ctx); processed != 0 {
		t.Fatalf("worker with audit enabled claimed %d unsupported deliveries", processed)
	}
}

func newWebhookOutboxEnv(t *testing.T, httpClient *http.Client) (*testEnv, *api.Server, string) {
	t.Helper()
	st, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "vulnfrog.db", sqlite.Open)

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	dispatcher := webhooks.NewDispatcher(st, a, httpClient)
	server := api.NewServer(api.Options{
		Store:                st,
		Auth:                 a,
		Analyzer:             analyzer.New(nil),
		Webhooks:             dispatcher,
		BaseURL:              "http://hub.test",
		DisableRateLimit:     true,
		DisableOutboxWorkers: true,
		OutboxRetryBackoff:   time.Millisecond,
		AllowHTTPBootstrap:   true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	if err := dispatcher.SetCanonicalBaseURL("https://hub.test"); err != nil {
		t.Fatalf("set canonical base URL: %v", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()
	seedOutboxActiveCase(t, st,
		models.Host{ID: "hst_outbox", WorkspaceID: models.DefaultWorkspaceID, Hostname: "web-01", Status: models.HostStatusOnline},
		models.Finding{ID: "fnd_outbox", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_outbox", Fingerprint: "fp-outbox-1", Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen})
	return env, server, dbPath
}

func webhookOutboxPayload(t *testing.T, webhookID, eventID, baseURL string) string {
	t.Helper()
	raw, err := json.Marshal(webhooks.WebhookOutboxPayload{
		WebhookID:   webhookID,
		DeliveryID:  eventID,
		EventType:   models.WebhookEventCaseOpened,
		BaseURL:     baseURL,
		HostID:      "hst_outbox",
		CaseID:      "cas_outbox_hst_outbox",
		FindingID:   "fnd_outbox",
		Fingerprint: "fp-outbox-1",
		Severity:    models.SeverityHigh,
		Title:       "Outbox webhook",
		FirstSeenAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("encode webhook outbox payload: %v", err)
	}
	return string(raw)
}

func countOAuthTokens(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM oauth_tokens`).Scan(&n); err != nil {
		t.Fatalf("count oauth_tokens: %v", err)
	}
	return n
}

func TestWebhookOutboxDeadLetterAndTransientRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("revoked delegator dead letters without HTTP or minted tokens", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int32
		webhookSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer webhookSrv.Close()
		env, server, dbPath := newWebhookOutboxEnv(t, webhookSrv.Client())

		delegatorPerms := append(models.ReadOnlyPermissions(), models.PermAlertsWrite)
		role := env.createRole(t, models.DefaultWorkspaceID, "webhook-delegator", delegatorPerms)
		userClient, userID := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "delegator@example.com", role.Name)
		var created webhookResponse
		resp := env.wsRequest(userClient, http.MethodPost, "/api/v1/webhooks", map[string]any{
			"name": "revoked-delegator", "include_mcp_token": true, "url": webhookSrv.URL,
		}, "", "", &created)
		requireStatus(t, resp, http.StatusCreated)
		resp = env.request(http.MethodDelete, "/api/v1/members/"+userID, nil, "", nil)
		requireStatus(t, resp, http.StatusOK)

		if _, err := env.store.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
			ID:            "dlv_webhook_dead",
			WorkspaceID:   models.DefaultWorkspaceID,
			Kind:          models.DeliveryKindCaseWebhook,
			DedupeKey:     "webhook:dead:1",
			PayloadJSON:   webhookOutboxPayload(t, created.Webhook.ID, "evt_dead", "https://hub.test"),
			MaxAttempts:   5,
			NextAttemptAt: time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatalf("enqueue webhook dead-letter item: %v", err)
		}
		if processed := server.ProcessDeliveryOutboxOnce(ctx); processed != 1 {
			t.Fatalf("ProcessDeliveryOutboxOnce processed %d, want 1", processed)
		}
		stats, err := env.store.DeliveryOutboxStats(ctx, models.DefaultWorkspaceID)
		if err != nil {
			t.Fatalf("DeliveryOutboxStats: %v", err)
		}
		if stats.DeadLetter != 1 || stats.Pending != 0 {
			t.Fatalf("stats = %+v, want DeadLetter=1 Pending=0", stats)
		}
		dead, err := env.store.ListDeadLetterDeliveries(ctx, models.DefaultWorkspaceID, 10)
		if err != nil || len(dead) != 1 || dead[0].Attempts != 1 {
			t.Fatalf("dead letters = %+v, err=%v, want 1 item with 1 attempt", dead, err)
		}
		if requests.Load() != 0 {
			t.Fatalf("revoked webhook made %d HTTP request(s), want 0", requests.Load())
		}
		if n := countOAuthTokens(t, dbPath); n != 0 {
			t.Fatalf("revoked webhook minted %d token(s), want 0", n)
		}
	})

	t.Run("transient HTTP 500 stays pending for retry", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int32
		webhookSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer webhookSrv.Close()
		env, server, _ := newWebhookOutboxEnv(t, webhookSrv.Client())

		var created webhookResponse
		resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
			"name": "transient", "include_mcp_token": true, "url": webhookSrv.URL,
		}, "", &created)
		requireStatus(t, resp, http.StatusCreated)
		if _, err := env.store.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
			ID:            "dlv_webhook_retry",
			WorkspaceID:   models.DefaultWorkspaceID,
			Kind:          models.DeliveryKindCaseWebhook,
			DedupeKey:     "webhook:retry:1",
			PayloadJSON:   webhookOutboxPayload(t, created.Webhook.ID, "evt_retry", "https://hub.test"),
			MaxAttempts:   5,
			NextAttemptAt: time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatalf("enqueue webhook retry item: %v", err)
		}
		if processed := server.ProcessDeliveryOutboxOnce(ctx); processed != 1 {
			t.Fatalf("ProcessDeliveryOutboxOnce processed %d, want 1", processed)
		}
		if requests.Load() != 1 {
			t.Fatalf("webhook HTTP requests = %d, want 1", requests.Load())
		}
		stats, err := env.store.DeliveryOutboxStats(ctx, models.DefaultWorkspaceID)
		if err != nil {
			t.Fatalf("DeliveryOutboxStats: %v", err)
		}
		if stats.Pending != 1 || stats.DeadLetter != 0 {
			t.Fatalf("stats = %+v, want Pending=1 DeadLetter=0", stats)
		}
	})
}
