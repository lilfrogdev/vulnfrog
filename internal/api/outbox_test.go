package api_test

import (
	"context"
	"database/sql"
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

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/wakeups"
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

func TestDeliveryOutboxAlertWakeupAuditAndHealth(t *testing.T) {
	ctx := context.Background()
	dbPath := t.TempDir() + "/vulnfrog.db"
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	parquetStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	flakeyLogs := &flakeyLogStore{LogStore: parquetStore}

	var alertFail atomic.Bool
	alertFail.Store(true)
	var alertDelivered atomic.Int32
	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if alertFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		alertDelivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer alertSrv.Close()

	var wakeupFail atomic.Bool
	wakeupFail.Store(true)
	var wakeupMu sync.Mutex
	var wakeupKeys []string
	wakeupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		wakeupMu.Lock()
		wakeupKeys = append(wakeupKeys, r.Header.Get("Idempotency-Key"))
		wakeupMu.Unlock()
		if wakeupFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"wake_ok"}`)
	}))
	defer wakeupSrv.Close()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	router := alerts.NewRouter(st, httpClient)
	dispatcher := wakeups.NewDispatcher(st, a, httpClient)
	server := api.NewServer(api.Options{
		Store:                st,
		Auth:                 a,
		Analyzer:             analyzer.New(nil),
		Alerts:               router,
		Wakeups:              dispatcher,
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
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st}
	env.setupAdmin()

	const (
		alertSecret  = "super-secret-alert-hmac-123456"
		wakeupSecret = "super-secret-wakeup-hmac-654321"
		wakeupToken  = "super-secret-wakeup-bearer-999"
	)
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC()
	if err := st.UpsertAlertChannel(ctx, models.AlertChannel{
		ID:          "ch_outbox",
		WorkspaceID: ws,
		Name:        "Webhook",
		Type:        models.AlertChannelWebhook,
		Enabled:     true,
		MinSeverity: models.SeverityHigh,
		Config:      map[string]string{"url": alertSrv.URL + "/hook?token=" + alertSecret, "secret": alertSecret},
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
	}
	if err := st.UpsertAgentWakeup(ctx, models.AgentWakeup{
		ID:          "wk_outbox",
		WorkspaceID: ws,
		Name:        "Triage Webhook",
		TargetType:  models.WakeupTargetAgentWebhook,
		Enabled:     true,
		MinSeverity: models.SeverityHigh,
		Events:      []string{models.WakeupEventFindingOpened},
		Config: map[string]string{
			"url":        wakeupSrv.URL + "/wake",
			"auth_token": wakeupToken,
			"secret":     wakeupSecret,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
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

	// 1. Trigger alert + wakeup failures and audit append failure to populate delivery_outbox.
	flakeyLogs.failAppend.Store(true)
	router.DispatchFindings(ctx, ws, host, []models.Finding{finding}, models.DefaultPolicy(ws), "http://hub.test")
	dispatcher.DispatchFindings(ctx, ws, host, []models.Finding{finding}, "http://hub.test")
	var wsResp map[string]any
	resp := env.request(http.MethodPost, "/api/v1/workspaces", map[string]string{"name": "Outbox Audit WS"}, "", &wsResp)
	requireStatus(t, resp, http.StatusCreated)

	// Outbox payloads must never store destination secrets or bearer tokens.
	payloads := readOutboxPayloads(t, dbPath)
	if len(payloads) < 3 {
		t.Fatalf("expected >= 3 outbox rows (alert, wakeup, audit), got %d", len(payloads))
	}
	for _, raw := range payloads {
		for _, forbidden := range []string{alertSecret, wakeupSecret, wakeupToken, "vf_secret_should_not_leak"} {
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

	// 2. Recover downstream receivers & log store, drain outbox, verify stable wakeup Idempotency-Key.
	alertFail.Store(false)
	wakeupFail.Store(false)
	flakeyLogs.failAppend.Store(false)
	makeOutboxDue(t, dbPath)
	if processed := server.ProcessDeliveryOutboxOnce(ctx); processed < 3 {
		t.Fatalf("ProcessDeliveryOutboxOnce processed %d, want >= 3", processed)
	}
	if alertDelivered.Load() != 1 {
		t.Fatalf("alertDelivered = %d, want 1", alertDelivered.Load())
	}
	wakeupMu.Lock()
	keys := append([]string(nil), wakeupKeys...)
	wakeupMu.Unlock()
	if len(keys) != 2 || keys[0] == "" || keys[0] != keys[1] {
		t.Fatalf("wakeup retry must reuse Idempotency-Key, got %v", keys)
	}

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
		Kind:          models.DeliveryKindAlert,
		DedupeKey:     "alert:dead:1",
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
}
