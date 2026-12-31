package api_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

func TestPolicyCustomizationOptionsValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	type policyResponse struct {
		Policy models.Policy `json:"policy"`
	}
	var got policyResponse
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"enforce_min_alert_severity":     true,
		"storm":                          map[string]any{"window_seconds": 120, "threshold": 30, "pause_seconds": 1800},
		"notification_max_attempts":      3,
		"notification_retry_seconds":     45,
		"verification_freshness_minutes": 10,
	}, "", &got)
	requireStatus(t, resp, http.StatusOK)
	if !got.Policy.EnforceMinAlertSeverity || got.Policy.Storm == nil || got.Policy.Storm.WindowSeconds != 120 || got.Policy.Storm.Threshold != 30 || got.Policy.Storm.PauseSeconds != 1800 {
		t.Fatalf("policy custom options = %+v", got.Policy.PolicyOptions)
	}
	if got.Policy.NotificationMaxAttempts == nil || *got.Policy.NotificationMaxAttempts != 3 || got.Policy.NotificationRetrySeconds == nil || *got.Policy.NotificationRetrySeconds != 45 || got.Policy.VerificationFreshnessMinutes == nil || *got.Policy.VerificationFreshnessMinutes != 10 {
		t.Fatalf("policy notification options = %+v", got.Policy.PolicyOptions)
	}

	var partialPolicy policyResponse
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"storm": map[string]any{"threshold": 40}, "notification_max_attempts": nil}, "", &partialPolicy)
	requireStatus(t, resp, http.StatusOK)
	if partialPolicy.Policy.Storm == nil || partialPolicy.Policy.Storm.WindowSeconds != 120 || partialPolicy.Policy.Storm.Threshold != 40 || partialPolicy.Policy.Storm.PauseSeconds != 1800 {
		t.Fatalf("partial storm overlay = %+v", partialPolicy.Policy.Storm)
	}
	if partialPolicy.Policy.NotificationMaxAttempts != nil || !partialPolicy.Policy.EnforceMinAlertSeverity || partialPolicy.Policy.NotificationRetrySeconds == nil || *partialPolicy.Policy.NotificationRetrySeconds != 45 {
		t.Fatalf("partial policy update clobbered options: %+v", partialPolicy.Policy.PolicyOptions)
	}

	var clearedStorm policyResponse
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"storm": nil}, "", &clearedStorm)
	requireStatus(t, resp, http.StatusOK)
	if clearedStorm.Policy.Storm != nil {
		t.Fatalf("storm null did not clear policy: %+v", clearedStorm.Policy.Storm)
	}
	var defaultStorm policyResponse
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"storm": map[string]any{"window_seconds": 90}}, "", &defaultStorm)
	requireStatus(t, resp, http.StatusOK)
	if defaultStorm.Policy.Storm == nil || defaultStorm.Policy.Storm.WindowSeconds != 90 || defaultStorm.Policy.Storm.Threshold != 20 || defaultStorm.Policy.Storm.PauseSeconds != 900 {
		t.Fatalf("storm defaults not applied: %+v", defaultStorm.Policy.Storm)
	}

	var boundsPolicy policyResponse
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{"verification_freshness_minutes": 15, "notification_max_attempts": 10, "notification_retry_seconds": 300}, "", &boundsPolicy)
	requireStatus(t, resp, http.StatusOK)
	if boundsPolicy.Policy.VerificationFreshnessMinutes == nil || *boundsPolicy.Policy.VerificationFreshnessMinutes != 15 || boundsPolicy.Policy.NotificationMaxAttempts == nil || *boundsPolicy.Policy.NotificationMaxAttempts != 10 || boundsPolicy.Policy.NotificationRetrySeconds == nil || *boundsPolicy.Policy.NotificationRetrySeconds != 300 {
		t.Fatalf("policy max bounds = %+v", boundsPolicy.Policy.PolicyOptions)
	}

	var fetchedPolicy policyResponse
	resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &fetchedPolicy)
	requireStatus(t, resp, http.StatusOK)
	if fetchedPolicy.Policy.Storm == nil || fetchedPolicy.Policy.Storm.WindowSeconds != 90 || fetchedPolicy.Policy.VerificationFreshnessMinutes == nil || *fetchedPolicy.Policy.VerificationFreshnessMinutes != 15 {
		t.Fatalf("GET policy = %+v", fetchedPolicy.Policy.PolicyOptions)
	}

	invalidBodies := []map[string]any{
		{"notification_max_attempts": 0},
		{"notification_max_attempts": 11},
		{"notification_retry_seconds": 0},
		{"notification_retry_seconds": 301},
		{"verification_freshness_minutes": 0},
		{"verification_freshness_minutes": 16},
		{"storm": map[string]any{"window_seconds": 9}},
		{"storm": map[string]any{"window_seconds": 3601}},
		{"storm": map[string]any{"threshold": 1}},
		{"storm": map[string]any{"threshold": 1001}},
		{"storm": map[string]any{"pause_seconds": 29}},
		{"storm": map[string]any{"pause_seconds": 86401}},
	}
	for _, body := range invalidBodies {
		resp = env.request(http.MethodPut, "/api/v1/policy", body, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
}

func TestHostTagUpdateRouteRecheckNotifiesNewDestinationsWithoutDuplicates(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := enrollTaggedHost(t, env.testEnv, "route-recheck-host", map[string]string{"env": "staging"})

	alwaysWakeSrv, alwaysWakeRec := newRequestRecorder(t)
	prodWakeSrv, prodWakeRec := newRequestRecorder(t)

	createWebhook := func(name, url string, hostTags map[string]string) models.Webhook {
		t.Helper()
		body := map[string]any{
			"name":             name,
			"repeat_mode":      models.WebhookRepeatOnce,
			"enabled":          true,
			"min_severity":     "info",
			"events":           []string{models.WebhookEventCaseOpened},
			"cooldown_minutes": 0,
			"max_per_hour":     0,
			"url":              url,
		}
		if hostTags != nil {
			body["host_tags"] = hostTags
		}
		var out webhookResponse
		resp := env.request(http.MethodPost, "/api/v1/webhooks", body, "", &out)
		requireStatus(t, resp, http.StatusCreated)
		return out.Webhook
	}
	createWebhook("always-webhook", alwaysWakeSrv.URL, nil)
	createWebhook("prod-webhook", prodWakeSrv.URL, map[string]string{"env": "prod"})

	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	env.processOutboxUntil(t, 8*time.Second, func() bool {
		return len(alwaysWakeRec.all()) >= 1
	})
	if len(alwaysWakeRec.all()) != 1 {
		t.Fatalf("initial deliveries webhooks=%d, want 1", len(alwaysWakeRec.all()))
	}
	if len(prodWakeRec.all()) != 0 {
		t.Fatalf("unmatched routes delivered early: webhooks=%d", len(prodWakeRec.all()))
	}

	resp = env.request(http.MethodPatch, "/api/v1/hosts/"+hostID+"/tags", map[string]any{"set": map[string]string{"env": "prod"}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	env.processOutboxUntil(t, 8*time.Second, func() bool {
		return len(prodWakeRec.all()) >= 1
	})
	if len(prodWakeRec.all()) != 1 {
		t.Fatalf("retagged route deliveries webhooks=%d, want 1", len(prodWakeRec.all()))
	}
	if len(alwaysWakeRec.all()) != 1 {
		t.Fatalf("already-notified destinations duplicated: webhooks=%d", len(alwaysWakeRec.all()))
	}
}

func TestBlockedRouteDeliveryCancelledOnRetagAndRedeliveredAfterRestore(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := enrollTaggedHost(t, env.testEnv, "live-revalidate-host", map[string]string{"env": "prod"})

	wakeSrv, wakeRec := newRequestRecorder(t)
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name":             "prod-webhook",
		"enabled":          true,
		"min_severity":     "info",
		"events":           []string{models.WebhookEventCaseOpened},
		"cooldown_minutes": 0,
		"max_per_hour":     0,
		"host_tags":        map[string]string{"env": "prod"},
		"url":              wakeSrv.URL,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	resp = env.request(http.MethodPatch, "/api/v1/hosts/"+hostID+"/tags", map[string]any{"set": map[string]string{"env": "dev"}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	for i := 0; i < 8; i++ {
		processed := env.srv.ProcessDeliveryOutboxOnce(context.Background())
		if processed == 0 {
			break
		}
	}
	if len(wakeRec.all()) != 0 {
		t.Fatalf("cancelled deliveries still sent: webhooks=%d", len(wakeRec.all()))
	}

	resp = env.request(http.MethodPut, "/api/v1/hosts/"+hostID+"/tags", map[string]any{"tags": map[string]string{"env": "prod"}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	env.processOutboxUntil(t, 8*time.Second, func() bool {
		return len(wakeRec.all()) >= 1
	})
	if len(wakeRec.all()) != 1 {
		t.Fatalf("restored route deliveries webhooks=%d, want 1", len(wakeRec.all()))
	}
}

func newCustomizationOutboxEnv(t *testing.T) (*testEnv, *api.Server, string) {
	t.Helper()
	st, dbPath := testdb.OpenFile(t, apiTestDBTemplate, "vulnfrog.db", sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	dispatcher := webhooks.NewDispatcher(st, a, webhookTestClient())
	server := api.NewServer(api.Options{
		Store:                st,
		Auth:                 a,
		Analyzer:             analyzer.New(nil),
		Webhooks:             dispatcher,
		BaseURL:              "http://hub.test",
		DisableRateLimit:     true,
		DisableOutboxWorkers: true,
		AllowHTTPBootstrap:   true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a, serverStore: st, apiServer: server}
	env.setupAdmin()
	seedOutboxActiveCase(t, st,
		models.Host{ID: "hst_retry", WorkspaceID: models.DefaultWorkspaceID, Hostname: "retry-host", Status: models.HostStatusOnline},
		models.Finding{ID: "fnd_retry", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_retry", Fingerprint: "fp-retry", Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Retry finding"})
	return env, server, dbPath
}

type outboxRowState struct {
	Status      string
	Attempts    int
	MaxAttempts int
	NextAttempt time.Time
}

func readOutboxRow(t *testing.T, dbPath, kind string) outboxRowState {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	var row outboxRowState
	var next string
	err = db.QueryRow(`SELECT status, attempts, max_attempts, next_attempt_at FROM delivery_outbox WHERE kind = ? ORDER BY created_at DESC LIMIT 1`, kind).Scan(&row.Status, &row.Attempts, &row.MaxAttempts, &next)
	if err != nil {
		t.Fatalf("query outbox %s row: %v", kind, err)
	}
	row.NextAttempt, err = time.Parse(time.RFC3339Nano, next)
	if err != nil {
		t.Fatalf("parse next_attempt_at %q: %v", next, err)
	}
	return row
}

func makeOutboxKindDue(t *testing.T, dbPath, kind string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	past := time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z07:00")
	if _, err := db.Exec(`UPDATE delivery_outbox SET next_attempt_at = ? WHERE kind = ? AND status = 'pending'`, past, kind); err != nil {
		t.Fatalf("make %s due: %v", kind, err)
	}
}

func triggerRetryRoute(t *testing.T, env *testEnv, server *api.Server, failSrv *httptest.Server, maxAttempts, retrySeconds int) {
	t.Helper()
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name":             "failing-hook",
		"enabled":          true,
		"min_severity":     "high",
		"cooldown_minutes": 0,
		"url":              failSrv.URL,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"notification_max_attempts":  maxAttempts,
		"notification_retry_seconds": retrySeconds,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPut, "/api/v1/hosts/hst_retry/tags", map[string]any{"tags": map[string]string{"env": "prod"}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if processed := server.ProcessDeliveryOutboxOnce(context.Background()); processed != 1 {
		t.Fatalf("route recheck sweep processing = %d, want 1", processed)
	}
	if processed := server.ProcessDeliveryOutboxOnce(context.Background()); processed != 1 {
		t.Fatalf("route recheck case delivery processing = %d, want 1", processed)
	}
}

func TestOutboxNotificationRetryPolicy(t *testing.T) {
	t.Parallel()

	t.Run("max attempts controls retry count", func(t *testing.T) {
		t.Parallel()
		env, server, dbPath := newCustomizationOutboxEnv(t)
		var requests atomic.Int32
		failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			requests.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer failSrv.Close()

		triggerRetryRoute(t, env, server, failSrv, 2, 1)
		if requests.Load() != 1 {
			t.Fatalf("first failure requests = %d, want 1", requests.Load())
		}
		row := readOutboxRow(t, dbPath, models.DeliveryKindCaseWebhook)
		if row.Status != models.DeliveryStatusPending || row.Attempts != 1 || row.MaxAttempts != 2 {
			t.Fatalf("pending retry row = %+v", row)
		}
		if row.NextAttempt.Before(time.Now().UTC().Add(300 * time.Millisecond)) {
			t.Fatalf("next_attempt_at = %s, want policy retry delay applied", row.NextAttempt)
		}
		if processed := server.ProcessDeliveryOutboxOnce(context.Background()); processed != 0 {
			t.Fatalf("retry processed before due time: %d", processed)
		}

		makeOutboxKindDue(t, dbPath, models.DeliveryKindCaseWebhook)
		if processed := server.ProcessDeliveryOutboxOnce(context.Background()); processed != 1 {
			t.Fatalf("second attempt processing = %d, want 1", processed)
		}
		if requests.Load() != 2 {
			t.Fatalf("second attempt requests = %d, want 2", requests.Load())
		}
		row = readOutboxRow(t, dbPath, models.DeliveryKindCaseWebhook)
		if row.Status != models.DeliveryStatusDeadLetter || row.Attempts != 2 || row.MaxAttempts != 2 {
			t.Fatalf("exhausted row = %+v", row)
		}
		makeOutboxKindDue(t, dbPath, models.DeliveryKindCaseWebhook)
		if processed := server.ProcessDeliveryOutboxOnce(context.Background()); processed != 0 {
			t.Fatalf("dead letter item retried: %d", processed)
		}
		if requests.Load() != 2 {
			t.Fatalf("dead letter requests = %d, want 2", requests.Load())
		}
	})

	t.Run("retry seconds sets backoff and thirty minute ceiling", func(t *testing.T) {
		t.Parallel()
		env, server, dbPath := newCustomizationOutboxEnv(t)
		var requests atomic.Int32
		failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			requests.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer failSrv.Close()

		triggerRetryRoute(t, env, server, failSrv, 10, 300)
		row := readOutboxRow(t, dbPath, models.DeliveryKindCaseWebhook)
		delay := time.Until(row.NextAttempt)
		if delay < 290*time.Second || delay > 310*time.Second {
			t.Fatalf("first retry delay = %s, want about 300s", delay)
		}

		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		defer db.Close()
		past := time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z07:00")
		if _, err := db.Exec(`UPDATE delivery_outbox SET next_attempt_at = ?, attempts = 5, status = 'pending', lease_until = NULL WHERE kind = ?`, past, models.DeliveryKindCaseWebhook); err != nil {
			t.Fatalf("reset attempts: %v", err)
		}
		if processed := server.ProcessDeliveryOutboxOnce(context.Background()); processed != 1 {
			t.Fatalf("ceiling attempt processing = %d, want 1", processed)
		}
		if requests.Load() != 2 {
			t.Fatalf("ceiling attempt requests = %d, want 2", requests.Load())
		}
		row = readOutboxRow(t, dbPath, models.DeliveryKindCaseWebhook)
		delay = time.Until(row.NextAttempt)
		if row.Status != models.DeliveryStatusPending || row.Attempts != 6 || row.MaxAttempts != 10 {
			t.Fatalf("ceiling row = %+v", row)
		}
		if delay < 1780*time.Second || delay > 1820*time.Second {
			t.Fatalf("capped retry delay = %s, want about 30m", delay)
		}
	})
}

func TestWorkspaceRouteRecheckPaginatesBeyondHundredCases(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	host := models.Host{ID: "hst_many_routes", WorkspaceID: ws, Hostname: "many-routes", Status: models.HostStatusOnline}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	now := time.Now().UTC()
	findings := make([]models.Finding, 105)
	for i := range findings {
		fid := fmt.Sprintf("fnd_many_%03d", i)
		findings[i] = models.Finding{ID: fid, WorkspaceID: ws, HostID: host.ID, Fingerprint: "fp-" + fid, Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Many route finding", FirstSeenAt: now, LastSeenAt: now}
	}
	if _, err := env.store.UpsertFindings(ctx, ws, host.ID, findings, now); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}
	loaded, err := env.store.GetHost(ctx, ws, host.ID)
	if err != nil {
		t.Fatalf("load host: %v", err)
	}
	state, err := env.store.GetHostCaseState(ctx, ws, host.ID)
	if err != nil {
		t.Fatalf("load host case state: %v", err)
	}
	nowMs := now.UnixMilli()
	cases := make([]models.Case, 0, len(findings))
	caseFindings := map[string][]models.CaseFinding{}
	for i, f := range findings {
		caseID := fmt.Sprintf("cas_many_%03d", i)
		key := sha256.Sum256([]byte("case-key:" + caseID))
		member := sha256.Sum256([]byte("member:" + caseID))
		cases = append(cases, models.Case{WorkspaceID: ws, ID: caseID, HostID: host.ID, Hostname: host.Hostname, CaseKey: key[:], Episode: 1, Kind: models.CaseKindFallback, Target: models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: f.Fingerprint}, TargetJSON: "{}", State: models.CaseStateOpen, Severity: models.SeverityHigh, Version: 0, MemberHash: member[:], CreatedMs: nowMs, UpdatedMs: nowMs, LastSeenMs: nowMs, DeliveryStateJSON: "{}"})
		caseFindings[caseID] = []models.CaseFinding{{WorkspaceID: ws, CaseID: caseID, FindingID: f.ID, Fingerprint: f.Fingerprint, RuleID: f.RuleID, Category: f.Category, TargetHash: key[:], FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true, EvidenceHash: member[:]}}
	}
	if err := env.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{WorkspaceID: ws, HostID: host.ID, ExpectedCaseGeneration: state.CaseGeneration, ExpectedHostRevision: loaded.Revision, ExpectedSnapshotID: state.VerificationSnapshotID, NowMs: nowMs, UpsertCases: cases, CaseFindings: caseFindings}); err != nil {
		t.Fatalf("seed cases: %v", err)
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"storm": map[string]any{"threshold": 1000}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	alertSrv, alertRec := newRequestRecorder(t)
	resp = env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "many-routes", "min_severity": "info", "cooldown_minutes": 0, "max_per_hour": 0, "url": alertSrv.URL,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"enforce_min_alert_severity": true, "min_alert_severity": "high"}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	env.processOutboxUntil(t, 20*time.Second, func() bool { return len(alertRec.all()) >= 105 })
	reqs := alertRec.all()
	if len(reqs) != 105 {
		t.Fatalf("route recheck deliveries = %d, want 105", len(reqs))
	}
	foundLast := false
	for _, req := range reqs {
		if strings.Contains(string(req.body), "cas_many_104") {
			foundLast = true
		}
	}
	if !foundLast {
		t.Fatal("route recheck did not reach case 105 on continuation page")
	}
}

func TestPolicyFloorLoweringTriggersRouteRecheck(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	ws := models.DefaultWorkspaceID
	seedOutboxActiveCase(t, env.store,
		models.Host{ID: "hst_floor", WorkspaceID: ws, Hostname: "floor-host", Status: models.HostStatusOnline},
		models.Finding{ID: "fnd_floor", WorkspaceID: ws, HostID: "hst_floor", Fingerprint: "fp-floor", Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Floor finding"})
	wakeSrv, wakeRec := newRequestRecorder(t)
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"enforce_min_alert_severity": true, "min_alert_severity": "critical"}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "floor-webhook", "enabled": true, "min_severity": "high", "events": []string{models.WebhookEventCaseOpened}, "cooldown_minutes": 0, "max_per_hour": 0, "url": wakeSrv.URL,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	for i := 0; i < 4; i++ {
		if env.srv.ProcessDeliveryOutboxOnce(context.Background()) == 0 {
			break
		}
	}
	if len(wakeRec.all()) != 0 {
		t.Fatalf("delivered before floor lowering: webhooks=%d", len(wakeRec.all()))
	}
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"min_alert_severity": "high"}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	env.processOutboxUntil(t, 8*time.Second, func() bool { return len(wakeRec.all()) >= 1 })
	if len(wakeRec.all()) != 1 {
		t.Fatalf("floor lowering deliveries webhooks=%d, want 1", len(wakeRec.all()))
	}
}

type tamperClaimStore struct {
	store.Store
	tamper func([]models.DeliveryOutboxItem)
}

func (s *tamperClaimStore) ClaimPendingDeliveries(ctx context.Context, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error) {
	items, err := s.Store.ClaimPendingDeliveries(ctx, now, leaseDuration, limit)
	if err == nil && s.tamper != nil {
		s.tamper(items)
	}
	return items, err
}

func (s *tamperClaimStore) ClaimPendingDeliveriesByKinds(ctx context.Context, kinds []string, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error) {
	items, err := s.Store.ClaimPendingDeliveriesByKinds(ctx, kinds, now, leaseDuration, limit)
	if err == nil && s.tamper != nil {
		s.tamper(items)
	}
	return items, err
}

func TestStaleDeliveryLeaseDoesNotSendOrClear(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		expectPending bool
		tamper        func(*models.DeliveryOutboxItem)
	}{
		{name: "expired lease", expectPending: true, tamper: func(item *models.DeliveryOutboxItem) {
			past := time.Now().UTC().Add(-time.Minute)
			item.LeaseUntil = &past
		}},
		{name: "mismatched attempts", tamper: func(item *models.DeliveryOutboxItem) {
			past := time.Now().UTC().Add(-time.Minute)
			item.LeaseUntil = &past
			item.Attempts++
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			var wrapped *tamperClaimStore
			env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
				wrapped = &tamperClaimStore{Store: st}
				return wrapped
			})
			ws := models.DefaultWorkspaceID
			seedOutboxActiveCase(t, env.store,
				models.Host{ID: "hst_stale", WorkspaceID: ws, Hostname: "stale-host", Status: models.HostStatusOnline},
				models.Finding{ID: "fnd_stale", WorkspaceID: ws, HostID: "hst_stale", Fingerprint: "fp-stale", Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Stale finding"})
			alertSrv, alertRec := newRequestRecorder(t)
			resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
				"name": "stale-webhook", "enabled": true, "min_severity": "info", "cooldown_minutes": 0, "url": alertSrv.URL,
			}, "", nil)
			requireStatus(t, resp, http.StatusCreated)
			resp = env.request(http.MethodPut, "/api/v1/hosts/hst_stale/tags", map[string]any{"tags": map[string]string{"env": "prod"}}, "", nil)
			requireStatus(t, resp, http.StatusOK)
			if len(alertRec.all()) != 0 {
				t.Fatalf("delivered before stale claim: %d", len(alertRec.all()))
			}
			wrapped.tamper = func(items []models.DeliveryOutboxItem) {
				for i := range items {
					tc.tamper(&items[i])
				}
			}
			if processed := env.srv.ProcessDeliveryOutboxOnce(ctx); processed != 1 {
				t.Fatalf("stale claim processing = %d, want 1", processed)
			}
			if len(alertRec.all()) != 0 {
				t.Fatalf("stale lease sent request: %d", len(alertRec.all()))
			}
			stats, err := env.store.DeliveryOutboxStats(ctx, ws)
			if err != nil {
				t.Fatalf("outbox stats: %v", err)
			}
			if tc.expectPending {
				if stats.Pending < 1 {
					t.Fatalf("stale lease row not pending: %+v", stats)
				}
				wrapped.tamper = nil
				if err := env.store.WakeDeferredDeliveriesByKind(ctx, ws, models.DeliveryKindCaseOpened, time.Now().UTC()); err != nil {
					t.Fatalf("wake deferred deliveries: %v", err)
				}
				env.processOutboxUntil(t, 5*time.Second, func() bool { return len(alertRec.all()) == 1 })
			} else {
				if stats.Leased < 1 {
					t.Fatalf("mismatched attempts cleared lease: %+v", stats)
				}
			}
		})
	}
}

type routingOutboxFaultStore struct {
	store.Store
	failEnqueue atomic.Bool
	failPolicy  atomic.Bool
}

func (s *routingOutboxFaultStore) EnqueueDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	if s.failEnqueue.Load() {
		return false, fmt.Errorf("injected enqueue failure")
	}
	return s.Store.EnqueueDelivery(ctx, item)
}

func (s *routingOutboxFaultStore) GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error) {
	if s.failPolicy.Load() {
		return nil, fmt.Errorf("injected policy failure")
	}
	return s.Store.GetPolicy(ctx, workspaceID)
}

func seedRouteRecheckCases(t *testing.T, st *sqlite.SQLiteStore, ws string, host models.Host, ids []string, updatedMs int64, withFindings bool) {
	t.Helper()
	ctx := context.Background()
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert host %s: %v", host.ID, err)
	}
	now := time.Now().UTC()
	cases := make([]models.Case, 0, len(ids))
	caseFindings := map[string][]models.CaseFinding{}
	var findings []models.Finding
	for _, caseID := range ids {
		key := sha256.Sum256([]byte("case-key:" + caseID))
		member := sha256.Sum256([]byte("member:" + caseID))
		fp := "fp-" + caseID
		cases = append(cases, models.Case{
			WorkspaceID: ws, ID: caseID, HostID: host.ID, Hostname: host.Hostname, CaseKey: key[:], Episode: 1,
			Kind: models.CaseKindFallback, Target: models.CaseTarget{Kind: models.CaseKindFallback, Fingerprint: fp},
			TargetJSON: "{}", State: models.CaseStateOpen, Severity: models.SeverityHigh, Version: 0, MemberHash: member[:],
			CreatedMs: updatedMs, UpdatedMs: updatedMs, LastSeenMs: updatedMs, DeliveryStateJSON: "{}",
		})
		if withFindings {
			fid := "fnd_" + caseID
			findings = append(findings, models.Finding{
				ID: fid, WorkspaceID: ws, HostID: host.ID, Fingerprint: fp, Category: models.CategoryExposure,
				Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Route recheck finding",
				FirstSeenAt: now, LastSeenAt: now,
			})
			caseFindings[caseID] = []models.CaseFinding{{
				WorkspaceID: ws, CaseID: caseID, FindingID: fid, Fingerprint: fp, Category: models.CategoryExposure,
				TargetHash: key[:], FirstSeenMs: updatedMs, LastSeenMs: updatedMs, Active: true, EvidenceHash: member[:],
			}}
		}
	}
	if len(findings) > 0 {
		if _, err := st.UpsertFindings(ctx, ws, host.ID, findings, now); err != nil {
			t.Fatalf("upsert findings %s: %v", host.ID, err)
		}
	}
	loaded, err := st.GetHost(ctx, ws, host.ID)
	if err != nil {
		t.Fatalf("load host %s: %v", host.ID, err)
	}
	state, err := st.GetHostCaseState(ctx, ws, host.ID)
	if err != nil {
		t.Fatalf("load host case state %s: %v", host.ID, err)
	}
	if err := st.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: host.ID, ExpectedCaseGeneration: state.CaseGeneration,
		ExpectedHostRevision: loaded.Revision, ExpectedSnapshotID: state.VerificationSnapshotID,
		NowMs: updatedMs, UpsertCases: cases, CaseFindings: caseFindings,
	}); err != nil {
		t.Fatalf("seed cases %s: %v", host.ID, err)
	}
}

func TestRouteRecheckPaginationUsesImmutableCaseIDOrder(t *testing.T) {
	t.Parallel()
	env, server, dbPath := newCustomizationOutboxEnv(t)
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	updatedMs := time.Now().UTC().Add(-time.Minute).UnixMilli()
	otherIDs := make([]string, 104)
	for i := range otherIDs {
		otherIDs[i] = fmt.Sprintf("cas_aa_%03d", i)
	}
	otherHost := models.Host{ID: "hst_route_other", WorkspaceID: ws, Hostname: "route-other", Status: models.HostStatusOnline}
	seedRouteRecheckCases(t, env.store, ws, otherHost, otherIDs, updatedMs, false)
	targetHost := models.Host{ID: "hst_route_target", WorkspaceID: ws, Hostname: "route-target", Status: models.HostStatusOnline, Tags: map[string]string{"env": "prod"}}
	seedRouteRecheckCases(t, env.store, ws, targetHost, []string{"cas_zz_target"}, updatedMs, true)

	alertSrv, alertRec := newRequestRecorder(t)
	defer alertSrv.Close()
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "paged-routes", "min_severity": "info",
		"host_tags": map[string]string{"env": "prod"}, "cooldown_minutes": 0,
		"url": alertSrv.URL,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"enforce_min_alert_severity": true, "min_alert_severity": "high"}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if processed := server.ProcessDeliveryOutboxOnce(ctx); processed != 1 {
		t.Fatalf("first page processing = %d, want 1", processed)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE cases SET updated_ms = ? WHERE workspace_id = ? AND id = ?`, updatedMs+5000, ws, "cas_zz_target"); err != nil {
		t.Fatalf("mutate unvisited case updated_ms: %v", err)
	}
	env.processOutboxUntil(t, 5*time.Second, func() bool { return len(alertRec.all()) >= 1 })
	if len(alertRec.all()) != 1 || !strings.Contains(string(alertRec.all()[0].body), "cas_zz_target") {
		t.Fatalf("mutated case was skipped or duplicated: deliveries=%d", len(alertRec.all()))
	}
}

func TestRouteRecheckSweepDefersCaseInMaintenance(t *testing.T) {
	t.Parallel()
	env, server, dbPath := newCustomizationOutboxEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	endsAt := now.Add(1500 * time.Millisecond)
	resp := env.request(http.MethodPost, "/api/v1/maintenance-windows", map[string]any{
		"scope": "workspace", "starts_at": now.Add(-time.Minute), "ends_at": endsAt, "reason": "route maintenance",
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	alertSrv, alertRec := newRequestRecorder(t)
	defer alertSrv.Close()
	resp = env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "maint-routes", "min_severity": "info",
		"cooldown_minutes": 0, "url": alertSrv.URL,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"enforce_min_alert_severity": true, "min_alert_severity": "high"}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if processed := server.ProcessDeliveryOutboxOnce(ctx); processed != 1 {
		t.Fatalf("maintenance sweep processing = %d, want 1", processed)
	}
	if len(alertRec.all()) != 0 {
		t.Fatalf("delivery sent during maintenance: %d", len(alertRec.all()))
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	var dedupe, payload, status, nextRaw string
	err = db.QueryRow(`SELECT dedupe_key, payload_json, status, next_attempt_at FROM delivery_outbox WHERE kind = ? AND payload_json LIKE ? ORDER BY created_at DESC LIMIT 1`,
		models.DeliveryKindCaseOpened, `%"case_id":"cas_outbox_hst_retry"%`).Scan(&dedupe, &payload, &status, &nextRaw)
	if err != nil {
		t.Fatalf("load deferred maintenance recheck: %v", err)
	}
	if !strings.HasSuffix(dedupe, ":m:cas_outbox_hst_retry") || status != models.DeliveryStatusPending ||
		!strings.Contains(payload, `"expected_route_sig":`) || !strings.Contains(payload, `"route_recheck":true`) {
		t.Fatalf("deferred recheck row = %s %s %s", dedupe, status, payload)
	}
	next, err := time.Parse(time.RFC3339Nano, nextRaw)
	if err != nil {
		t.Fatalf("parse deferred next_attempt_at %q: %v", nextRaw, err)
	}
	if next.Before(endsAt.Add(-time.Second)) || next.After(endsAt.Add(time.Second)) {
		t.Fatalf("deferred next_attempt_at = %s, want near maintenance end %s", next, endsAt)
	}
	if processed := server.ProcessDeliveryOutboxOnce(ctx); processed != 0 {
		t.Fatalf("deferred recheck processed before maintenance end: %d", processed)
	}
	env.processOutboxUntil(t, 8*time.Second, func() bool { return len(alertRec.all()) >= 1 })
	if len(alertRec.all()) != 1 {
		t.Fatalf("deferred recheck deliveries = %d, want 1", len(alertRec.all()))
	}
}

func TestRouteRecheckEnqueueFailureRollsBackAndReturns500(t *testing.T) {
	t.Parallel()
	t.Run("policy floor", func(t *testing.T) {
		t.Parallel()
		var faults *routingOutboxFaultStore
		env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
			faults = &routingOutboxFaultStore{Store: st}
			return faults
		})
		ctx := context.Background()
		ws := models.DefaultWorkspaceID
		resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
			"enforce_min_alert_severity": true, "min_alert_severity": "critical",
		}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		faults.failEnqueue.Store(true)
		resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"min_alert_severity": "high"}, "", nil)
		requireStatus(t, resp, http.StatusInternalServerError)
		stored, err := env.store.GetPolicy(ctx, ws)
		if err != nil {
			t.Fatalf("reload policy: %v", err)
		}
		if stored.MinAlertSeverity != models.SeverityCritical {
			t.Fatalf("policy rollback min_alert_severity = %q, want critical", stored.MinAlertSeverity)
		}
	})

	t.Run("host tags preserve ownership and durable case_pending", func(t *testing.T) {
		t.Parallel()
		var faults *routingOutboxFaultStore
		env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
			faults = &routingOutboxFaultStore{Store: st}
			return faults
		})
		ctx := context.Background()
		ws := models.DefaultWorkspaceID
		seedOutboxActiveCase(t, env.store,
			models.Host{ID: "hst_tags_rollback", WorkspaceID: ws, Hostname: "tags-rollback", Status: models.HostStatusOnline},
			models.Finding{ID: "fnd_tags_rollback", WorkspaceID: ws, HostID: "hst_tags_rollback", Fingerprint: "fp-tags-rollback", Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Tags rollback finding"})
		if _, err := env.store.SyncAgentHostTags(ctx, ws, "hst_tags_rollback", map[string]string{"role": "db"}, time.Now().UTC()); err != nil {
			t.Fatalf("seed agent tag: %v", err)
		}
		faults.failEnqueue.Store(true)
		resp := env.request(http.MethodPatch, "/api/v1/hosts/hst_tags_rollback/tags", map[string]any{"set": map[string]string{"env": "prod"}}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		st, err := env.store.GetHostCaseState(ctx, ws, "hst_tags_rollback")
		if err != nil || !st.CasePending {
			t.Fatalf("host case_pending after tag change = (%+v, %v), want pending", st, err)
		}
		merged, err := env.store.SyncAgentHostTags(ctx, ws, "hst_tags_rollback", map[string]string{"role": "cache"}, time.Now().UTC())
		if err != nil || merged["role"] != "cache" || merged["env"] != "prod" {
			t.Fatalf("agent tag ownership corrupted after server tag update: %+v, %v", merged, err)
		}
	})
}

func TestDestinationCreationPolicyLoadFailureReturns500(t *testing.T) {
	t.Parallel()
	var faults *routingOutboxFaultStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		faults = &routingOutboxFaultStore{Store: st}
		return faults
	})
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	faults.failPolicy.Store(true)
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "policy-fail-webhook", "enabled": true,
		"events": []string{models.WebhookEventCaseOpened}, "url": "https://example.com/hook",
	}, "", nil)
	requireStatus(t, resp, http.StatusInternalServerError)
	webhookList, err := env.store.ListWebhooks(ctx, ws)
	if err != nil || len(webhookList) != 0 {
		t.Fatalf("webhook persisted despite policy load failure: %d, %v", len(webhookList), err)
	}
}
