package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

type webhookResponse struct {
	Webhook models.Webhook `json:"webhook"`
}

// All httptest TLS receivers use the same test certificate.
var webhookTestClient = sync.OnceValue(func() *http.Client {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	return srv.Client()
})

type recordedRequest struct {
	header http.Header
	body   []byte
}

type requestRecorder struct {
	mu   sync.Mutex
	reqs []recordedRequest
}

func newRequestRecorder(t *testing.T) (*httptest.Server, *requestRecorder) {
	t.Helper()
	rec := &requestRecorder{}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, recordedRequest{header: r.Header.Clone(), body: body})
		rec.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"evt_recorded"}`)
	}))
	t.Cleanup(ts.Close)
	return ts, rec
}

func (r *requestRecorder) all() []recordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reqs)
}

func decodeBodyMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode payload: %v: %s", err, raw)
	}
	return out
}

func TestWebhookCaseLifecycle(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("webhook-case-host")
	receiver, rec := newRequestRecorder(t)
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "case lifecycle", "url": receiver.URL,
		"events": []string{models.WebhookEventCaseOpened, models.WebhookEventCaseAcknowledged, models.WebhookEventCaseResolved, models.WebhookEventCaseReopened},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	delivered := 0
	expect := func(event string, state models.CaseState) webhooks.NativeCaseSummary {
		t.Helper()
		env.srv.WaitBackground()
		for env.srv.ProcessDeliveryOutboxOnce(t.Context()) > 0 {
		}
		reqs := rec.all()
		if len(reqs) != delivered+1 {
			t.Fatalf("%s: received %d additional deliveries, want 1", event, len(reqs)-delivered)
		}
		var payload webhooks.NativePayload
		if err := json.Unmarshal(reqs[delivered].body, &payload); err != nil {
			t.Fatal(err)
		}
		delivered++
		if payload.Event != event || payload.Case == nil || payload.Case.State != state {
			t.Fatalf("want %s with state %s, got %s with case %+v", event, state, payload.Event, payload.Case)
		}
		return *payload.Case
	}
	ingest := func() {
		t.Helper()
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
	}
	ingest()
	opened := expect(models.WebhookEventCaseOpened, models.CaseStateOpen)
	path := "/api/v1/cases/" + opened.ID
	resp = env.request(http.MethodPost, path+"/acknowledge", map[string]any{"expected_case_version": opened.Version}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	ack := expect(models.WebhookEventCaseAcknowledged, models.CaseStateInvestigating)
	resp = env.request(http.MethodPost, path+"/acknowledge", map[string]any{"expected_case_version": ack.Version}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, path+"/resolve", map[string]any{
		"expected_case_version": ack.Version, "resolution_kind": models.CaseResolutionManual, "reason": "manual closure",
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	closed := expect(models.WebhookEventCaseResolved, models.CaseStateClosed)
	if closed.ID != opened.ID || closed.Resolution != models.CaseResolutionManual {
		t.Fatalf("resolved case = %+v", closed)
	}

	ingest()
	reopened := expect(models.WebhookEventCaseReopened, models.CaseStateOpen)
	if reopened.ID == opened.ID || reopened.Episode != opened.Episode+1 {
		t.Fatalf("reopened case = %+v, initial case = %+v", reopened, opened)
	}
	resp = env.request(http.MethodPost, "/api/v1/cases/"+reopened.ID+"/accept-risk", map[string]any{
		"expected_case_version": reopened.Version, "reason": "temporary exception", "accepted_until": time.Now().Add(time.Hour),
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	expect(models.WebhookEventCaseResolved, models.CaseStateAcceptedRisk)
}

func TestWebhookMaintenanceCancellationResumesFindingDeliveries(t *testing.T) {
	t.Parallel()
	var dispatcher *webhooks.Dispatcher
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(opts *api.Options) {
		dispatcher = opts.Webhooks
	})
	_, agentToken := env.enrollNamedHost("maintenance-case-host")
	receiver, rec := newRequestRecorder(t)
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "maintenance", "url": receiver.URL, "events": []string{models.WebhookEventFindingCritical},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	now := time.Now().UTC()
	window := createMaintenanceWindow(t, env, now.Add(-time.Minute), now.Add(time.Hour))
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	findings := seedEnterpriseHostFindings(t, env.store, "standalone", models.Finding{
		ID: "fnd_standalone", Fingerprint: "fp-standalone", Category: models.CategoryExposure, Severity: models.SeverityCritical,
	})
	host, err := env.store.GetHost(t.Context(), models.DefaultWorkspaceID, "standalone")
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.DispatchFindings(t.Context(), models.DefaultWorkspaceID, *host, findings, "")
	pending, err := env.store.CountPendingDeliveriesByKind(t.Context())
	if err != nil || pending[models.DeliveryKindCaseWebhook] != 1 || pending[models.DeliveryKindWebhook] != 1 || len(rec.all()) != 0 {
		t.Fatalf("expected both finding deliveries deferred, pending=%v sent=%d err=%v", pending, len(rec.all()), err)
	}
	resp = env.request(http.MethodDelete, "/api/v1/maintenance-windows/"+window.ID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	for env.srv.ProcessDeliveryOutboxOnce(t.Context()) > 0 {
	}
	if got := len(rec.all()); got != 2 {
		t.Fatalf("finding deliveries after cancellation = %d, want 2", got)
	}
}

func TestWebhookVerificationRetainsProofAcrossMaintenance(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	_, agentToken := env.enrollNamedHost("maintenance-proof-host")
	receiver, rec := newRequestRecorder(t)
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name": "verification", "url": receiver.URL, "events": []string{models.WebhookEventCaseVerified},
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	c := env.findPackageCase("", "openssl")
	epoch := deployCaseAndGetEvidenceEpoch(t, env, agentToken, c.ID, c.Version, "maintenance-deploy")
	now := time.Now().UTC()
	_ = createMaintenanceWindow(t, env, now.Add(-time.Minute), now.Add(time.Hour))
	submitVerificationSnapshot(t, env, agentToken, epoch, nil)
	for env.srv.ProcessDeliveryOutboxOnce(t.Context()) > 0 {
	}
	proofs, err := env.store.ListCaseProofs(t.Context(), models.DefaultWorkspaceID, c.ID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("verification during maintenance: proofs=%d err=%v", len(proofs), err)
	}
	reqs := rec.all()
	if len(reqs) != 1 {
		t.Fatalf("verification deliveries during maintenance = %d, want 1 (closure exempt)", len(reqs))
	}
	var payload webhooks.NativePayload
	if err := json.Unmarshal(reqs[0].body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Event != models.WebhookEventCaseVerified || payload.Proof == nil || payload.Proof.ID != proofs[0].ID {
		t.Fatalf("expected committed verification proof %s, got %+v", proofs[0].ID, payload.Proof)
	}
}
