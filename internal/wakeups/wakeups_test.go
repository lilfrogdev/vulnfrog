package wakeups

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

var fixedNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func (s *fakeStore) GetAgentWakeup(_ context.Context, workspaceID, id string) (*models.AgentWakeup, error) {
	for _, v := range s.wakeups {
		if v.ID == id && (v.WorkspaceID == "" || v.WorkspaceID == workspaceID) {
			return &v, nil
		}
	}
	return nil, store.ErrNotFound
}
func (s *fakeStore) EnqueueDelivery(_ context.Context, item models.DeliveryOutboxItem) (bool, error) {
	if item.DedupeKey != "" {
		for _, existing := range s.outbox {
			if existing.WorkspaceID == item.WorkspaceID && existing.Kind == item.Kind && existing.DedupeKey == item.DedupeKey {
				return false, nil
			}
		}
	}
	s.outbox = append(s.outbox, item)
	return true, nil
}

type fakeStore struct {
	outbox []models.DeliveryOutboxItem
	store.Store
	wakeups   []models.AgentWakeup
	events    []models.WakeupEvent
	lastSent  map[string]*time.Time
	policies  map[string]*models.Policy
	count     int
	lastErr   error
	countErr  error
	policyErr error
}

func (s *fakeStore) ListAgentWakeups(ctx context.Context, workspaceID string) ([]models.AgentWakeup, error) {
	return s.wakeups, nil
}

func (s *fakeStore) CreateWakeupEvent(ctx context.Context, ev models.WakeupEvent) error {
	s.events = append(s.events, ev)
	if ev.Status == statusSent {
		if s.lastSent == nil {
			s.lastSent = map[string]*time.Time{}
		}
		sentAt := ev.SentAt
		s.lastSent[ev.WakeupID+"/"+ev.Fingerprint] = &sentAt
	}
	return nil
}

func (s *fakeStore) GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error) {
	if s.policyErr != nil {
		return nil, s.policyErr
	}
	if s.policies == nil {
		return nil, nil
	}
	return s.policies[workspaceID], nil
}

func (s *fakeStore) GetLastWakeupSentAt(ctx context.Context, workspaceID, wakeupID, fingerprint string) (*time.Time, error) {
	if s.lastErr != nil {
		return nil, s.lastErr
	}
	if s.lastSent == nil {
		return nil, nil
	}
	return s.lastSent[wakeupID+"/"+fingerprint], nil
}

func (s *fakeStore) CountWakeupEventsSince(ctx context.Context, workspaceID, wakeupID string, since time.Time) (int, error) {
	if s.countErr != nil {
		return 0, s.countErr
	}
	count := s.count
	for _, ev := range s.events {
		if ev.WakeupID == wakeupID && ev.Status == statusSent && !ev.SentAt.Before(since) {
			count++
		}
	}
	return count, nil
}

type fakeMinter struct {
	token string
	calls int
}

func (m *fakeMinter) MintWakeupMCPToken(ctx context.Context, workspaceID string, wakeup models.AgentWakeup, ttl time.Duration) (string, time.Time, error) {
	m.calls++
	return m.token, fixedNow.Add(ttl), nil
}

type capturedRequest struct {
	path    string
	headers http.Header
	body    []byte
}

func newCaptureServer(t *testing.T, status int, response string) (*httptest.Server, <-chan capturedRequest) {
	t.Helper()
	ch := make(chan capturedRequest, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ch <- capturedRequest{path: r.URL.Path, headers: r.Header.Clone(), body: body}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)
	return srv, ch
}

func requireCaptured(t *testing.T, ch <-chan capturedRequest) capturedRequest {
	t.Helper()
	select {
	case req := <-ch:
		return req
	default:
		t.Fatal("expected an HTTP request, got none")
		return capturedRequest{}
	}
}

func assertNoRequest(t *testing.T, ch <-chan capturedRequest) {
	t.Helper()
	select {
	case req := <-ch:
		t.Fatalf("expected no HTTP request, got %s", req.path)
	default:
	}
}

func baseWakeup(target models.WakeupTargetType, rawURL string) models.AgentWakeup {
	return models.AgentWakeup{
		ID:          "wk_1",
		WorkspaceID: "ws_1",
		Name:        "Primary gateway",
		TargetType:  target,
		Enabled:     true,
		MinSeverity: models.SeverityHigh,
		Events:      DefaultEvents(),
		Config:      map[string]string{"url": rawURL},
	}
}

func testHost() models.Host {
	return models.Host{
		ID:          "host_1",
		WorkspaceID: "ws_1",
		Hostname:    "web-1",
		OS:          "linux",
		Distro:      "ubuntu",
		IPs:         []string{"10.0.0.5"},
	}
}

func testFinding(category models.FindingCategory, severity models.Severity) models.Finding {
	return models.Finding{
		ID:             "fnd_1",
		WorkspaceID:    "ws_1",
		HostID:         "host_1",
		Hostname:       "web-1",
		Fingerprint:    "fp-1",
		RuleID:         "rule.exec",
		Category:       category,
		Severity:       severity,
		Status:         models.FindingStatusOpen,
		Title:          "Suspicious process execution",
		Description:    "curl piped to bash from a temp directory.",
		Remediation:    "Kill the process and inspect the host.",
		RemediationCmd: "kill -9 4242",
		Controls:       []string{"AU-6"},
		CVEIDs:         []string{"CVE-2026-0001"},
		KEV:            true,
	}
}

func newTestDispatcher(st store.Store, minter TokenMinter, client *http.Client) *Dispatcher {
	d := NewDispatcher(st, minter, client)
	d.now = func() time.Time { return fixedNow }
	return d
}

func TestDispatchOpenClawAgentMode(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{"runId":"run_123"}`)
	st := &fakeStore{}
	w := baseWakeup(models.WakeupTargetOpenClaw, srv.URL)
	w.Config["token"] = "tok_123"
	w.Config["agent_id"] = "ops"
	w.Config["wake_mode"] = "next-heartbeat"
	w.Config["deliver"] = "false"
	st.wakeups = []models.AgentWakeup{w}

	d := newTestDispatcher(st, nil, srv.Client())
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryRuntime, models.SeverityCritical)}, "https://vulnfrog.example")

	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Status != "sent" || ev.HTTPStatus != http.StatusOK || ev.ResponseID != "run_123" {
		t.Fatalf("event = %+v, want sent/200/run_123", ev)
	}
	if ev.TriggerEvent != models.WakeupEventRuntimeDetection {
		t.Fatalf("trigger = %q, want runtime_detection", ev.TriggerEvent)
	}

	req := requireCaptured(t, requests)
	if req.path != "/hooks/agent" {
		t.Fatalf("path = %q, want /hooks/agent", req.path)
	}
	if got := req.headers.Get("Authorization"); got != "Bearer tok_123" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.headers.Get("Idempotency-Key"); got != ev.ID {
		t.Fatalf("Idempotency-Key = %q, want %q", got, ev.ID)
	}
	if got := req.headers.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}

	var payload openClawAgentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.Name != "Vulnfrog" || payload.AgentID != "ops" || payload.WakeMode != "next-heartbeat" || payload.Deliver {
		t.Fatalf("payload = %+v", payload)
	}
	if !strings.Contains(payload.Message, "Vulnfrog incident brief") {
		t.Fatalf("message missing brief: %q", payload.Message)
	}
	if !strings.Contains(payload.Message, "https://vulnfrog.example/mcp") {
		t.Fatalf("message missing MCP endpoint: %q", payload.Message)
	}
	if len(st.events) != 1 || st.events[0].Status != "sent" {
		t.Fatalf("stored events = %+v", st.events)
	}
}

func TestDispatchOpenClawWakeMode(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{"id":"wake_1"}`)
	st := &fakeStore{}
	w := baseWakeup(models.WakeupTargetOpenClaw, srv.URL+"/")
	w.Config["endpoint_mode"] = "wake"
	st.wakeups = []models.AgentWakeup{w}

	d := newTestDispatcher(st, nil, srv.Client())
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryFIM, models.SeverityHigh)}, "https://vulnfrog.example")
	if len(events) != 1 || events[0].Status != "sent" || events[0].TriggerEvent != models.WakeupEventFIMChange {
		t.Fatalf("events = %+v", events)
	}

	req := requireCaptured(t, requests)
	if req.path != "/hooks/wake" {
		t.Fatalf("path = %q, want /hooks/wake", req.path)
	}
	if got := req.headers.Get("Authorization"); got != "" {
		t.Fatalf("unexpected Authorization %q", got)
	}
	var payload openClawWakePayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.Mode != "now" {
		t.Fatalf("mode = %q, want now", payload.Mode)
	}
	if !strings.Contains(payload.Text, "[HIGH]") || !strings.Contains(payload.Text, "Suspicious process execution") {
		t.Fatalf("text = %q", payload.Text)
	}
}

func TestDispatchHermesSignsAndStructuresPayload(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{"job_id":"job_9"}`)
	st := &fakeStore{}
	w := baseWakeup(models.WakeupTargetHermes, srv.URL)
	w.Config["secret"] = "topsecret-hermes-key-16b"
	w.Config["token"] = "hermes-token"
	st.wakeups = []models.AgentWakeup{w}

	d := newTestDispatcher(st, nil, srv.Client())
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryToxicCombo, models.SeverityCritical)}, "https://vulnfrog.example")
	if len(events) != 1 || events[0].Status != "sent" || events[0].ResponseID != "job_9" {
		t.Fatalf("events = %+v", events)
	}
	ev := events[0]
	if ev.TriggerEvent != models.WakeupEventAttackPath {
		t.Fatalf("trigger = %q, want attack_path", ev.TriggerEvent)
	}

	req := requireCaptured(t, requests)
	mac := hmac.New(sha256.New, []byte("topsecret-hermes-key-16b"))
	_, _ = mac.Write(req.body)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := req.headers.Get("X-Hub-Signature-256"); got != wantSig {
		t.Fatalf("X-Hub-Signature-256 = %q, want %q", got, wantSig)
	}
	if got := req.headers.Get("X-Vulnfrog-Signature"); got != wantSig {
		t.Fatalf("X-Vulnfrog-Signature = %q, want %q", got, wantSig)
	}
	if got := req.headers.Get("Authorization"); got != "Bearer hermes-token" {
		t.Fatalf("Authorization = %q", got)
	}

	var payload incidentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.EventID != ev.ID || payload.Event != models.WakeupEventAttackPath || payload.WorkspaceID != "ws_1" {
		t.Fatalf("payload = %+v", payload)
	}
	if payload.Host.ID != "host_1" || payload.Host.Hostname != "web-1" || payload.Host.OS != "linux" {
		t.Fatalf("host payload = %+v", payload.Host)
	}
	if payload.Finding.Fingerprint != "fp-1" || payload.Finding.RuleID != "rule.exec" || !payload.Finding.KEV {
		t.Fatalf("finding payload = %+v", payload.Finding)
	}
	if payload.MCP.URL != "https://vulnfrog.example/mcp" || payload.MCP.Token != "" {
		t.Fatalf("mcp payload = %+v", payload.MCP)
	}
	if !strings.Contains(payload.Prompt, "Suspicious process execution") {
		t.Fatalf("prompt = %q", payload.Prompt)
	}
}

func TestDispatchAgentWebhookWithMCPToken(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	st := &fakeStore{}
	minter := &fakeMinter{token: "vfo_test_token"}
	w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
	w.IncludeMCPToken = true
	w.Config["secret"] = "hooksecret-webhook-16b"
	w.Config["token"] = "gw-token"
	st.wakeups = []models.AgentWakeup{w}

	d := newTestDispatcher(st, minter, srv.Client())
	finding := testFinding(models.CategoryExposure, models.SeverityHigh)
	finding.KEV = false
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{finding}, "https://vulnfrog.example/")
	if len(events) != 1 || events[0].Status != "sent" {
		t.Fatalf("events = %+v", events)
	}
	if minter.calls != 1 {
		t.Fatalf("minter calls = %d, want 1", minter.calls)
	}

	req := requireCaptured(t, requests)
	if got := req.headers.Get("Authorization"); got != "Bearer gw-token" {
		t.Fatalf("Authorization = %q", got)
	}
	mac := hmac.New(sha256.New, []byte("hooksecret-webhook-16b"))
	_, _ = mac.Write(req.body)
	if got, want := req.headers.Get("X-Vulnfrog-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("X-Vulnfrog-Signature = %q, want %q", got, want)
	}
	if got := req.headers.Get("X-Hub-Signature-256"); got != "" {
		t.Fatalf("agent_webhook should not set X-Hub-Signature-256, got %q", got)
	}

	var payload incidentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.MCP.URL != "https://vulnfrog.example/mcp" {
		t.Fatalf("mcp.url = %q", payload.MCP.URL)
	}
	if payload.MCP.Token != "vfo_test_token" {
		t.Fatalf("mcp.token = %q", payload.MCP.Token)
	}
	if payload.MCP.TokenExpiresAt != fixedNow.Add(15*time.Minute).Format(time.RFC3339) {
		t.Fatalf("mcp.token_expires_at = %q", payload.MCP.TokenExpiresAt)
	}
	if !strings.Contains(payload.Prompt, "vfo_test_token") {
		t.Fatalf("prompt missing token: %q", payload.Prompt)
	}
	if payload.Event != models.WakeupEventFindingOpened {
		t.Fatalf("event = %q, want finding_opened", payload.Event)
	}
}

func TestDispatchAgentWebhookWithoutMCPToken(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	st := &fakeStore{}
	minter := &fakeMinter{token: "vfo_test_token"}
	w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
	w.Config["auth_header"] = "Bearer custom"
	st.wakeups = []models.AgentWakeup{w}

	d := newTestDispatcher(st, minter, srv.Client())
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
	if len(events) != 1 || events[0].Status != "sent" {
		t.Fatalf("events = %+v", events)
	}
	if minter.calls != 0 {
		t.Fatalf("minter calls = %d, want 0", minter.calls)
	}
	req := requireCaptured(t, requests)
	if got := req.headers.Get("Authorization"); got != "Bearer custom" {
		t.Fatalf("Authorization = %q", got)
	}
	var payload incidentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.MCP.URL != "" || payload.MCP.Token != "" || payload.MCP.TokenExpiresAt != "" {
		t.Fatalf("mcp payload = %+v, want empty", payload.MCP)
	}
}

func TestCooldownAndRateLimiting(t *testing.T) {
	t.Run("cooldown skipped", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		recent := fixedNow.Add(-5 * time.Minute)
		st := &fakeStore{lastSent: map[string]*time.Time{"wk_1/fp-1": &recent}}
		w := baseWakeup(models.WakeupTargetHermes, srv.URL)
		w.CooldownMinutes = 30
		st.wakeups = []models.AgentWakeup{w}

		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryCVE, models.SeverityHigh)}, "")
		if len(events) != 1 || events[0].Status != "cooldown_skipped" {
			t.Fatalf("events = %+v", events)
		}
		assertNoRequest(t, requests)
		if len(st.events) != 1 || st.events[0].Status != "cooldown_skipped" {
			t.Fatalf("stored events = %+v", st.events)
		}
	})

	t.Run("hourly budget", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{count: 10}
		w := baseWakeup(models.WakeupTargetHermes, srv.URL)
		w.MaxPerHour = 10
		st.wakeups = []models.AgentWakeup{w}

		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryCVE, models.SeverityHigh)}, "")
		if len(events) != 1 || events[0].Status != "rate_limited" {
			t.Fatalf("events = %+v", events)
		}
		assertNoRequest(t, requests)
	})

	t.Run("explicit zero cooldown sends", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		recent := fixedNow.Add(-time.Minute)
		st := &fakeStore{lastSent: map[string]*time.Time{"wk_1/fp-1": &recent}, count: 100}
		w := baseWakeup(models.WakeupTargetHermes, srv.URL)
		w.CooldownMinutes = 0
		w.MaxPerHour = 0
		st.wakeups = []models.AgentWakeup{w}

		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryCVE, models.SeverityHigh)}, "")
		if len(events) != 1 || events[0].Status != "sent" {
			t.Fatalf("events = %+v", events)
		}
		requireCaptured(t, requests)
	})

	t.Run("disabled and severity filters", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		disabled := baseWakeup(models.WakeupTargetHermes, srv.URL)
		disabled.Enabled = false
		low := baseWakeup(models.WakeupTargetHermes, srv.URL)
		low.ID = "wk_2"
		st := &fakeStore{wakeups: []models.AgentWakeup{disabled, low}}

		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryCVE, models.SeverityMedium)}, "")
		if len(events) != 0 {
			t.Fatalf("events = %+v, want none", events)
		}
		assertNoRequest(t, requests)
	})
}

func TestRepeatModeOnce(t *testing.T) {
	t.Run("skips unchanged finding without burning quota", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{}
		w := baseWakeup(models.WakeupTargetHermes, srv.URL)
		w.RepeatMode = models.WakeupRepeatOnce
		w.MaxPerHour = 2
		st.wakeups = []models.AgentWakeup{w}

		d := newTestDispatcher(st, nil, srv.Client())
		finding := testFinding(models.CategoryRuntime, models.SeverityCritical)
		finding.FirstSeenAt = fixedNow.Add(-time.Hour)

		first := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{finding}, "")
		if len(first) != 1 || first[0].Status != statusSent {
			t.Fatalf("first dispatch = %+v, want sent", first)
		}
		requireCaptured(t, requests)

		second := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{finding}, "")
		if len(second) != 1 || second[0].Status != statusOnceSkipped {
			t.Fatalf("second dispatch = %+v, want once_skipped", second)
		}
		assertNoRequest(t, requests)

		other := finding
		other.ID = "fnd_2"
		other.Fingerprint = "fp-2"
		third := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{other}, "")
		if len(third) != 1 || third[0].Status != statusSent {
			t.Fatalf("third dispatch = %+v, want sent (skips must not consume quota)", third)
		}
		requireCaptured(t, requests)

		if len(st.events) != 3 || st.events[0].Status != statusSent || st.events[1].Status != statusOnceSkipped || st.events[2].Status != statusSent {
			t.Fatalf("stored events = %+v", st.events)
		}
	})

	t.Run("reopen after first_seen advances sends again", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{}
		w := baseWakeup(models.WakeupTargetHermes, srv.URL)
		w.RepeatMode = models.WakeupRepeatOnce
		st.wakeups = []models.AgentWakeup{w}

		d := newTestDispatcher(st, nil, srv.Client())
		finding := testFinding(models.CategoryRuntime, models.SeverityCritical)
		finding.FirstSeenAt = fixedNow.Add(-2 * time.Hour)

		first := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{finding}, "")
		if len(first) != 1 || first[0].Status != statusSent {
			t.Fatalf("first dispatch = %+v, want sent", first)
		}
		requireCaptured(t, requests)

		reopened := finding
		reopened.FirstSeenAt = fixedNow.Add(time.Minute)
		second := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{reopened}, "")
		if len(second) != 1 || second[0].Status != statusSent {
			t.Fatalf("reopened dispatch = %+v, want sent", second)
		}
		requireCaptured(t, requests)
	})
}

func TestWorkspaceDefaultTriagePromptInheritance(t *testing.T) {
	t.Run("built-in default when unset", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{wakeups: []models.AgentWakeup{baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)}}

		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
		if len(events) != 1 || events[0].Status != statusSent {
			t.Fatalf("events = %+v", events)
		}
		req := requireCaptured(t, requests)
		var payload incidentPayload
		if err := json.Unmarshal(req.body, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if !strings.HasPrefix(payload.Prompt, "Vulnfrog incident brief") {
			t.Fatalf("prompt = %q, want built-in brief", payload.Prompt)
		}
	})

	t.Run("workspace policy prompt with template rendering", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{
			wakeups:  []models.AgentWakeup{baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)},
			policies: map[string]*models.Policy{"ws_1": {DefaultTriagePrompt: "Workspace brief: {{title}} on {{host}} ({{severity}})"}},
		}

		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
		if len(events) != 1 || events[0].Status != statusSent {
			t.Fatalf("events = %+v", events)
		}
		req := requireCaptured(t, requests)
		var payload incidentPayload
		if err := json.Unmarshal(req.body, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		want := "Workspace brief: Suspicious process execution on web-1 (high)"
		if payload.Prompt != want {
			t.Fatalf("prompt = %q, want %q", payload.Prompt, want)
		}
	})

	t.Run("per-wakeup prompt overrides workspace policy", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		w.Config["prompt_template"] = "Wakeup brief: {{rule_id}}"
		st := &fakeStore{
			wakeups:  []models.AgentWakeup{w},
			policies: map[string]*models.Policy{"ws_1": {DefaultTriagePrompt: "Workspace brief: {{title}}"}},
		}

		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
		if len(events) != 1 || events[0].Status != statusSent {
			t.Fatalf("events = %+v", events)
		}
		req := requireCaptured(t, requests)
		var payload incidentPayload
		if err := json.Unmarshal(req.body, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload.Prompt != "Wakeup brief: rule.exec" {
			t.Fatalf("prompt = %q, want per-wakeup template", payload.Prompt)
		}
	})
}

func TestTriggerClassification(t *testing.T) {
	cases := []struct {
		name      string
		finding   models.Finding
		events    []string
		want      string
		wantMatch bool
	}{
		{"runtime wins", testFinding(models.CategoryRuntime, models.SeverityHigh), DefaultEvents(), models.WakeupEventRuntimeDetection, true},
		{"attack path", testFinding(models.CategoryToxicCombo, models.SeverityHigh), DefaultEvents(), models.WakeupEventAttackPath, true},
		{"fim change", testFinding(models.CategoryFIM, models.SeverityHigh), DefaultEvents(), models.WakeupEventFIMChange, true},
		{"kev", testFinding(models.CategoryCVE, models.SeverityHigh), DefaultEvents(), models.WakeupEventKEVCVE, true},
		{"generic open", func() models.Finding {
			f := testFinding(models.CategoryCVE, models.SeverityHigh)
			f.KEV = false
			return f
		}(), DefaultEvents(), models.WakeupEventFindingOpened, true},
		{"only subscribed generic", testFinding(models.CategoryRuntime, models.SeverityHigh), []string{models.WakeupEventFindingOpened}, models.WakeupEventFindingOpened, true},
		{"only subscribed kev", testFinding(models.CategoryRuntime, models.SeverityHigh), []string{models.WakeupEventKEVCVE}, models.WakeupEventKEVCVE, true},
		{"not subscribed", testFinding(models.CategoryRuntime, models.SeverityHigh), []string{models.WakeupEventFIMChange}, "", false},
		{"not open", func() models.Finding {
			f := testFinding(models.CategoryRuntime, models.SeverityHigh)
			f.Status = models.FindingStatusResolved
			return f
		}(), DefaultEvents(), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := models.AgentWakeup{Events: tc.events}
			got, ok := matchTrigger(w, tc.finding)
			if ok != tc.wantMatch || got != tc.want {
				t.Fatalf("matchTrigger = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantMatch)
			}
		})
	}
}

func TestOneEventPerFinding(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	st := &fakeStore{}
	w := baseWakeup(models.WakeupTargetHermes, srv.URL)
	st.wakeups = []models.AgentWakeup{w}

	d := newTestDispatcher(st, nil, srv.Client())
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryRuntime, models.SeverityCritical)}, "")
	if len(events) != 1 {
		t.Fatalf("events = %d, want exactly 1", len(events))
	}
	requireCaptured(t, requests)
	assertNoRequest(t, requests)
}

func TestProactiveTriggerEvents(t *testing.T) {
	for _, ev := range []string{models.WakeupEventKEVPromoted, models.WakeupEventEPSSSpike} {
		if !ValidTriggerEvent(ev) {
			t.Fatalf("ValidTriggerEvent(%q) = false, want true", ev)
		}
	}
	defaults := DefaultEvents()
	for _, want := range []string{models.WakeupEventKEVPromoted, models.WakeupEventEPSSSpike} {
		found := false
		for _, ev := range defaults {
			if ev == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("DefaultEvents missing %q: %v", want, defaults)
		}
	}
}

func TestProactiveTriggerMatching(t *testing.T) {
	promoted := testFinding(models.CategoryCVE, models.SeverityHigh)
	promoted.KEV = true
	promoted.Evidence = map[string]any{"kev_promoted": true}
	if got, ok := matchTrigger(models.AgentWakeup{Events: DefaultEvents()}, promoted); !ok || got != models.WakeupEventKEVPromoted {
		t.Fatalf("matchTrigger = (%q, %v), want kev_promoted", got, ok)
	}

	spike := testFinding(models.CategoryCVE, models.SeverityHigh)
	spike.KEV = false
	spike.Evidence = map[string]any{"epss_spike": "yes"}
	if got, ok := matchTrigger(models.AgentWakeup{Events: DefaultEvents()}, spike); !ok || got != models.WakeupEventEPSSSpike {
		t.Fatalf("matchTrigger = (%q, %v), want epss_spike", got, ok)
	}

	if got, ok := matchTrigger(models.AgentWakeup{Events: []string{models.WakeupEventKEVPromoted}}, promoted); !ok || got != models.WakeupEventKEVPromoted {
		t.Fatalf("subscribed promotion match = (%q, %v)", got, ok)
	}
}

func TestDispatchKEVPromotion(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	st := &fakeStore{wakeups: []models.AgentWakeup{baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)}}

	d := newTestDispatcher(st, nil, srv.Client())
	finding := testFinding(models.CategoryCVE, models.SeverityHigh)
	finding.KEV = true
	finding.Evidence = map[string]any{"kev_promoted": true}

	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{finding}, "")
	if len(events) != 1 || events[0].Status != statusSent || events[0].TriggerEvent != models.WakeupEventKEVPromoted {
		t.Fatalf("events = %+v", events)
	}
	if events[0].Fingerprint != "fp-1:"+models.WakeupEventKEVPromoted {
		t.Fatalf("event fingerprint = %q, want dedup key", events[0].Fingerprint)
	}

	req := requireCaptured(t, requests)
	var payload incidentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.Event != models.WakeupEventKEVPromoted {
		t.Fatalf("payload event = %q", payload.Event)
	}
	if payload.Finding.Fingerprint != "fp-1" {
		t.Fatalf("payload fingerprint = %q, want real finding fingerprint", payload.Finding.Fingerprint)
	}
}

func TestPromotionOnceDeduplication(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	w := baseWakeup(models.WakeupTargetHermes, srv.URL)
	w.RepeatMode = models.WakeupRepeatOnce
	st := &fakeStore{wakeups: []models.AgentWakeup{w}}

	d := newTestDispatcher(st, nil, srv.Client())
	opened := testFinding(models.CategoryCVE, models.SeverityHigh)
	opened.KEV = false
	opened.FirstSeenAt = fixedNow.Add(-2 * time.Hour)

	first := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{opened}, "")
	if len(first) != 1 || first[0].Status != statusSent || first[0].TriggerEvent != models.WakeupEventFindingOpened {
		t.Fatalf("first dispatch = %+v, want sent finding_opened", first)
	}
	requireCaptured(t, requests)

	promoted := opened
	promoted.KEV = true
	promoted.Evidence = map[string]any{"kev_promoted": true}
	second := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{promoted}, "")
	if len(second) != 1 || second[0].Status != statusSent || second[0].TriggerEvent != models.WakeupEventKEVPromoted {
		t.Fatalf("second dispatch = %+v, want sent kev_promoted after finding_opened", second)
	}
	requireCaptured(t, requests)

	third := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{promoted}, "")
	if len(third) != 1 || third[0].Status != statusOnceSkipped {
		t.Fatalf("third dispatch = %+v, want once_skipped for repeated promotion", third)
	}
	assertNoRequest(t, requests)
}

func TestEffectiveMinSeverityInheritance(t *testing.T) {
	policy := &models.Policy{DefaultAlertSeverity: models.SeverityCritical}
	if got := effectiveMinSeverity(models.AgentWakeup{}, policy); got != models.SeverityCritical {
		t.Fatalf("effectiveMinSeverity(empty) = %q, want critical", got)
	}
	if got := effectiveMinSeverity(models.AgentWakeup{MinSeverity: models.SeverityLow}, policy); got != models.SeverityLow {
		t.Fatalf("effectiveMinSeverity(explicit low) = %q, want low", got)
	}
	if got := effectiveMinSeverity(models.AgentWakeup{}, nil); got != models.SeverityHigh {
		t.Fatalf("effectiveMinSeverity(nil policy) = %q, want high", got)
	}
	if got := effectiveMinSeverity(models.AgentWakeup{}, &models.Policy{}); got != models.SeverityHigh {
		t.Fatalf("effectiveMinSeverity(invalid default) = %q, want high", got)
	}

	t.Run("dispatch inherits workspace default", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		w := baseWakeup(models.WakeupTargetHermes, srv.URL)
		w.MinSeverity = ""
		st := &fakeStore{
			wakeups:  []models.AgentWakeup{w},
			policies: map[string]*models.Policy{"ws_1": {DefaultAlertSeverity: models.SeverityCritical}},
		}
		d := newTestDispatcher(st, nil, srv.Client())
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
		if len(events) != 0 {
			t.Fatalf("events = %+v, want none below critical", events)
		}
		assertNoRequest(t, requests)
	})
}

func TestValidateWakeupWithDefault(t *testing.T) {
	w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, Config: map[string]string{"url": "https://gw.example.com"}}
	if err := ValidateWakeupWithDefault(&w, models.SeverityCritical); err != nil {
		t.Fatalf("ValidateWakeupWithDefault: %v", err)
	}
	if w.MinSeverity != models.SeverityCritical {
		t.Fatalf("min_severity = %q, want inherited critical", w.MinSeverity)
	}

	explicit := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, MinSeverity: models.SeverityLow, Config: map[string]string{"url": "https://gw.example.com"}}
	if err := ValidateWakeupWithDefault(&explicit, models.SeverityCritical); err != nil {
		t.Fatalf("ValidateWakeupWithDefault: %v", err)
	}
	if explicit.MinSeverity != models.SeverityLow {
		t.Fatalf("min_severity = %q, want explicit low to win", explicit.MinSeverity)
	}
}

func TestValidateWakeup(t *testing.T) {
	t.Run("normalizes fields", func(t *testing.T) {
		w := models.AgentWakeup{
			Name:       "  Primary gateway  ",
			TargetType: models.WakeupTargetType("OPENCLAW"),
			Events:     []string{"RUNTIME_DETECTION", "runtime_detection", "fim_change"},
			Config:     map[string]string{"url": "http://127.0.0.1:8080"},
		}
		if err := ValidateWakeup(&w); err != nil {
			t.Fatalf("ValidateWakeup: %v", err)
		}
		if w.Name != "Primary gateway" {
			t.Fatalf("name = %q", w.Name)
		}
		if w.TargetType != models.WakeupTargetOpenClaw || w.MinSeverity != models.SeverityHigh {
			t.Fatalf("target/min = %q/%q", w.TargetType, w.MinSeverity)
		}
		if len(w.Events) != 2 || w.Events[0] != models.WakeupEventRuntimeDetection || w.Events[1] != models.WakeupEventFIMChange {
			t.Fatalf("events = %v", w.Events)
		}
		if w.CooldownMinutes != 0 || w.MaxPerHour != 0 {
			t.Fatalf("cooldown/max = %d/%d", w.CooldownMinutes, w.MaxPerHour)
		}
		if w.Config["url"] != "http://127.0.0.1:8080/hooks/agent" {
			t.Fatalf("url = %q", w.Config["url"])
		}
	})

	t.Run("defaults events and wake path", func(t *testing.T) {
		w := models.AgentWakeup{
			Name:       "gw",
			TargetType: models.WakeupTargetOpenClaw,
			Config:     map[string]string{"url": "https://gw.example.com/", "endpoint_mode": "wake"},
		}
		if err := ValidateWakeup(&w); err != nil {
			t.Fatalf("ValidateWakeup: %v", err)
		}
		if len(w.Events) != len(DefaultEvents()) {
			t.Fatalf("events = %v", w.Events)
		}
		if w.Config["url"] != "https://gw.example.com/hooks/wake" {
			t.Fatalf("url = %q", w.Config["url"])
		}
	})

	t.Run("preserves explicit path", func(t *testing.T) {
		for _, raw := range []string{"https://gw.local/hooks/agent", "http://127.0.0.1:9999/custom"} {
			w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetOpenClaw, Config: map[string]string{"url": raw}}
			if err := ValidateWakeup(&w); err != nil {
				t.Fatalf("ValidateWakeup(%q): %v", raw, err)
			}
			if w.Config["url"] != raw {
				t.Fatalf("url = %q, want %q", w.Config["url"], raw)
			}
		}
	})

	t.Run("rejects bad urls", func(t *testing.T) {
		urls := []string{
			"",
			"file:///etc/passwd",
			"http://",
			"http://user:pass@example.com/hook",
			"http://169.254.169.254/latest/meta-data",
			"http://169.254.170.2/creds",
			"http://[fd00:ec2::254]/",
			"http://metadata.google.internal/computeMetadata/v1",
			"http://metadata.goog/",
			"http://0.0.0.0:8080/hook",
			"http://[::]:8080/hook",
			"http://exa\nmple.com/hook",
		}
		for _, raw := range urls {
			w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, Config: map[string]string{"url": raw}}
			if err := ValidateWakeup(&w); err == nil {
				t.Fatalf("ValidateWakeup(%q) = nil, want error", raw)
			}
		}
	})

	t.Run("allows self-hosted and private urls", func(t *testing.T) {
		urls := []string{
			"http://127.0.0.1:8080",
			"https://gw.example.com",
			"http://192.168.1.10:9000/hooks/agent",
			"http://100.64.0.5:8080/hooks/agent",
			"http://localhost:8080/hooks/agent",
		}
		for _, raw := range urls {
			w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetOpenClaw, Config: map[string]string{"url": raw}}
			if err := ValidateWakeup(&w); err != nil {
				t.Fatalf("ValidateWakeup(%q): %v", raw, err)
			}
		}
	})

	t.Run("rejects invalid fields", func(t *testing.T) {
		cases := []models.AgentWakeup{
			{Name: "", TargetType: models.WakeupTargetHermes, Config: map[string]string{"url": "https://gw.example.com"}},
			{Name: "gw", TargetType: models.WakeupTargetType("bad"), Config: map[string]string{"url": "https://gw.example.com"}},
			{Name: "gw", TargetType: models.WakeupTargetHermes, MinSeverity: models.Severity("urgent"), Config: map[string]string{"url": "https://gw.example.com"}},
			{Name: "gw", TargetType: models.WakeupTargetHermes, Events: []string{"bogus"}, Config: map[string]string{"url": "https://gw.example.com"}},
			{Name: "gw", TargetType: models.WakeupTargetHermes, CooldownMinutes: -1, Config: map[string]string{"url": "https://gw.example.com"}},
			{Name: "gw", TargetType: models.WakeupTargetHermes, MaxPerHour: -1, Config: map[string]string{"url": "https://gw.example.com"}},
			{Name: "gw", TargetType: models.WakeupTargetOpenClaw, Config: map[string]string{"url": "https://gw.example.com", "endpoint_mode": "bad"}},
			{Name: "gw", TargetType: models.WakeupTargetOpenClaw, Config: map[string]string{"url": "https://gw.example.com", "wake_mode": "later"}},
		}
		for i := range cases {
			if err := ValidateWakeup(&cases[i]); err == nil {
				t.Fatalf("case %d: ValidateWakeup = nil, want error", i)
			}
		}
	})

	t.Run("repeat mode defaults and validation", func(t *testing.T) {
		w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, Config: map[string]string{"url": "https://gw.example.com"}}
		if err := ValidateWakeup(&w); err != nil {
			t.Fatalf("ValidateWakeup: %v", err)
		}
		if w.RepeatMode != models.WakeupRepeatCooldown {
			t.Fatalf("repeat_mode = %q, want cooldown", w.RepeatMode)
		}

		for _, mode := range []string{"once", "ONCE", " cooldown "} {
			w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, RepeatMode: mode, Config: map[string]string{"url": "https://gw.example.com"}}
			if err := ValidateWakeup(&w); err != nil {
				t.Fatalf("ValidateWakeup(repeat_mode=%q): %v", mode, err)
			}
			if w.RepeatMode != NormalizeRepeatMode(mode) {
				t.Fatalf("repeat_mode = %q, want %q", w.RepeatMode, NormalizeRepeatMode(mode))
			}
		}

		bad := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, RepeatMode: "always", Config: map[string]string{"url": "https://gw.example.com"}}
		if err := ValidateWakeup(&bad); err == nil {
			t.Fatal("ValidateWakeup(repeat_mode=always) = nil, want error")
		}
	})
}

func TestRepeatModeHelpers(t *testing.T) {
	for _, mode := range []string{"cooldown", "once", " ONCE ", "Cooldown"} {
		if !ValidRepeatMode(mode) {
			t.Fatalf("ValidRepeatMode(%q) = false, want true", mode)
		}
	}
	for _, mode := range []string{"", "always", "repeat"} {
		if ValidRepeatMode(mode) {
			t.Fatalf("ValidRepeatMode(%q) = true, want false", mode)
		}
	}
	if got := NormalizeRepeatMode("  ONCE "); got != models.WakeupRepeatOnce {
		t.Fatalf("NormalizeRepeatMode(  ONCE ) = %q, want once", got)
	}
	if got := NormalizeRepeatMode(""); got != models.WakeupRepeatCooldown {
		t.Fatalf("NormalizeRepeatMode(empty) = %q, want cooldown", got)
	}
}

func TestMasking(t *testing.T) {
	w := models.AgentWakeup{
		Config: map[string]string{
			"url":         "https://gw.example.com/hooks/agent",
			"agent_id":    "main",
			"token":       "supersecret1234",
			"secret":      "abcdef",
			"auth_header": "Bearer abc",
		},
	}
	masked := MaskWakeupSecrets(w)
	if w.Config["token"] != "supersecret1234" || w.Config["secret"] != "abcdef" {
		t.Fatalf("original config mutated: %+v", w.Config)
	}
	if masked.Config["token"] != "****1234" {
		t.Fatalf("masked token = %q", masked.Config["token"])
	}
	if masked.Config["secret"] != "****cdef" {
		t.Fatalf("masked secret = %q", masked.Config["secret"])
	}
	if masked.Config["url"] != w.Config["url"] || masked.Config["agent_id"] != "main" {
		t.Fatalf("non-sensitive config changed: %+v", masked.Config)
	}

	existing := map[string]string{"token": "stored-token", "secret": "stored-secret", "url": "https://old.example.com"}
	incoming := map[string]string{"token": "********", "secret": "****cret", "url": "https://new.example.com", "agent_id": "ops"}
	merged := MergeMaskedWakeupConfig(incoming, existing)
	if merged["token"] != "stored-token" || merged["secret"] != "stored-secret" {
		t.Fatalf("masked secrets not preserved: %+v", merged)
	}
	if merged["url"] != "https://new.example.com" || merged["agent_id"] != "ops" {
		t.Fatalf("merged config = %+v", merged)
	}
	if existing["token"] != "stored-token" || incoming["token"] != "********" {
		t.Fatalf("inputs mutated: existing=%+v incoming=%+v", existing, incoming)
	}

	newToken := MergeMaskedWakeupConfig(map[string]string{"token": "brand-new"}, existing)
	if newToken["token"] != "brand-new" {
		t.Fatalf("real token not applied: %+v", newToken)
	}
}

func TestMergeMaskedWakeupKeepsStarPrefixedSecret(t *testing.T) {
	existing := map[string]string{"token": "old-secret"}
	merged := MergeMaskedWakeupConfig(map[string]string{"token": "****new-secret"}, existing)
	if merged["token"] != "****new-secret" {
		t.Fatalf("token = %q, want genuine new secret to win", merged["token"])
	}
}

func TestBlockedMetadataHosts(t *testing.T) {
	for _, host := range []string{"::ffff:169.254.169.254", "100.100.100.200", "169.254.169.254", "fd00:ec2::254"} {
		if !isBlockedHost(host) {
			t.Fatalf("isBlockedHost(%q) = false, want true", host)
		}
	}
	if isBlockedHost("not169.254.169.254") {
		t.Fatal("isBlockedHost(not169.254.169.254) = true, want false")
	}

	for _, raw := range []string{"http://[::ffff:169.254.169.254]/", "http://100.100.100.200/"} {
		w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, Config: map[string]string{"url": raw}}
		if err := ValidateWakeup(&w); err == nil {
			t.Fatalf("ValidateWakeup(%q) = nil, want error", raw)
		}
	}
	w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, Config: map[string]string{"url": "http://not169.254.169.254:8080/hook"}}
	if err := ValidateWakeup(&w); err != nil {
		t.Fatalf("ValidateWakeup(not169.254.169.254): %v", err)
	}
}

func TestDefaultClientDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)

	var redirectHits atomic.Int32
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)

	st := &fakeStore{}
	w := baseWakeup(models.WakeupTargetAgentWebhook, redirect.URL)
	w.Config["token"] = "secret-token"
	st.wakeups = []models.AgentWakeup{w}

	d := newTestDispatcher(st, nil, nil)
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	if events[0].Status != "failed" || events[0].HTTPStatus != http.StatusTemporaryRedirect {
		t.Fatalf("event = %+v, want failed/307", events[0])
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times, want 0", targetHits.Load())
	}
	if redirectHits.Load() != 1 {
		t.Fatalf("redirect source hits = %d, want 1", redirectHits.Load())
	}
	if strings.Contains(events[0].Error, "secret-token") {
		t.Fatalf("error leaked token: %q", events[0].Error)
	}
}

func TestCustomPromptWithMCPURLStillIncludesToken(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	minter := &fakeMinter{token: "vfo_custom_token"}
	w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
	w.IncludeMCPToken = true
	w.Config["prompt_template"] = "Investigate {{title}} using {{mcp_url}}"
	st := &fakeStore{wakeups: []models.AgentWakeup{w}}

	d := newTestDispatcher(st, minter, srv.Client())
	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "https://vulnfrog.example")
	if len(events) != 1 || events[0].Status != "sent" {
		t.Fatalf("events = %+v", events)
	}

	req := requireCaptured(t, requests)
	var payload incidentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !strings.Contains(payload.Prompt, "vfo_custom_token") {
		t.Fatalf("prompt missing minted token: %q", payload.Prompt)
	}
	if !strings.Contains(payload.Prompt, fixedNow.Add(15*time.Minute).Format(time.RFC3339)) {
		t.Fatalf("prompt missing token expiry: %q", payload.Prompt)
	}
}

func TestTestWakeupBypassesRateLimits(t *testing.T) {
	srv, requests := newCaptureServer(t, http.StatusOK, `{"runId":"run_t"}`)
	recent := fixedNow.Add(-time.Minute)
	st := &fakeStore{lastSent: map[string]*time.Time{"wk_1/fp-1": &recent}, count: 100}
	minter := &fakeMinter{token: "vfo_live_token"}
	w := baseWakeup(models.WakeupTargetOpenClaw, srv.URL)
	w.CooldownMinutes = 30
	w.MaxPerHour = 1
	w.IncludeMCPToken = true

	d := newTestDispatcher(st, minter, srv.Client())
	ev, err := d.TestWakeup(context.Background(), "ws_1", w, "https://vulnfrog.example")
	if err != nil {
		t.Fatalf("TestWakeup: %v", err)
	}
	if ev.Status != "sent" || ev.HTTPStatus != http.StatusOK || ev.ResponseID != "run_t" {
		t.Fatalf("event = %+v", ev)
	}
	req := requireCaptured(t, requests)
	var payload openClawAgentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !strings.Contains(payload.Message, "vfo_live_token") || !strings.Contains(payload.Message, "https://vulnfrog.example/mcp") {
		t.Fatalf("message missing MCP access: %q", payload.Message)
	}
	if len(st.events) != 1 {
		t.Fatalf("stored events = %+v", st.events)
	}

	bad := baseWakeup(models.WakeupTargetHermes, "http://169.254.169.254/latest/meta-data")
	if ev, err := d.TestWakeup(context.Background(), "ws_1", bad, ""); err == nil || ev != nil {
		t.Fatalf("expected validation error, got ev=%+v err=%v", ev, err)
	}
}

func TestValidateWakeupRejectsExtendedMetadataTargets(t *testing.T) {
	urls := []string{
		"http://168.63.129.16/",
		"http://224.0.0.1/",
		"http://255.255.255.255/",
		"http://[fd00:ec2::254%25eth0]/",
	}
	for _, raw := range urls {
		w := models.AgentWakeup{Name: "gw", TargetType: models.WakeupTargetHermes, Config: map[string]string{"url": raw}}
		if err := ValidateWakeup(&w); err == nil {
			t.Fatalf("ValidateWakeup(%q) = nil, want error", raw)
		}
	}

	for _, host := range []string{"168.63.129.16", "224.0.0.1", "255.255.255.255", "fd00:ec2::254"} {
		if !isBlockedHost(host) {
			t.Fatalf("isBlockedHost(%q) = false, want true", host)
		}
	}
}

func TestMaskWakeupSecretsSanitizesURL(t *testing.T) {
	w := models.AgentWakeup{Config: map[string]string{
		"url": "https://user:pass@gw.example.com/hook?token=sekret&page=2",
	}}
	masked := MaskWakeupSecrets(w)
	got := masked.Config["url"]
	for _, leak := range []string{"pass", "sekret"} {
		if strings.Contains(got, leak) {
			t.Fatalf("url leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "page=2") {
		t.Fatalf("non-sensitive query lost: %s", got)
	}

	clean := "https://gw.example.com/hooks/agent"
	if got := MaskWakeupSecrets(models.AgentWakeup{Config: map[string]string{"url": clean}}).Config["url"]; got != clean {
		t.Fatalf("clean url changed: %q", got)
	}
}

func TestMergeMaskedWakeupConfigURLRoundTrip(t *testing.T) {
	existing := map[string]string{"url": "https://user:pass@gw.example.com/hook?token=sekret&page=2"}
	masked := MaskWakeupSecrets(models.AgentWakeup{Config: existing}).Config
	if merged := MergeMaskedWakeupConfig(masked, existing); merged["url"] != existing["url"] {
		t.Fatalf("url = %q, want original secret url preserved", merged["url"])
	}
}

func TestValidateWakeupHMACSecrets(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		value   string
		wantErr bool
	}{
		{"empty secret allowed", "secret", "", false},
		{"16 byte secret accepted", "secret", strings.Repeat("a", 16), false},
		{"32 byte webhook secret accepted", "webhook_secret", strings.Repeat("b", 32), false},
		{"short secret rejected", "secret", "short", true},
		{"15 byte webhook secret rejected", "webhook_secret", strings.Repeat("c", 15), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := models.AgentWakeup{
				Name:       "gw",
				TargetType: models.WakeupTargetHermes,
				Config:     map[string]string{"url": "https://gw.example.com", tc.key: tc.value},
			}
			err := ValidateWakeup(&w)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateWakeup(%s=%q) = nil, want error", tc.key, tc.value)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateWakeup(%s=%q) = %v, want nil", tc.key, tc.value, err)
			}
		})
	}
}

func TestDispatchRejectsLegacyShortHMACSecret(t *testing.T) {
	for _, key := range []string{"secret", "webhook_secret"} {
		t.Run(key, func(t *testing.T) {
			srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
			w := baseWakeup(models.WakeupTargetHermes, srv.URL)
			w.Config[key] = "short"
			st := &fakeStore{wakeups: []models.AgentWakeup{w}}

			d := newTestDispatcher(st, nil, srv.Client())
			events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
			if len(events) != 1 || events[0].Status != statusFailed {
				t.Fatalf("events = %+v, want one failed delivery", events)
			}
			if events[0].Error == "" || !strings.Contains(events[0].Error, "16") {
				t.Fatalf("error = %q, want FIPS HMAC length error", events[0].Error)
			}
			assertNoRequest(t, requests)
		})
	}
}

func TestDispatchScrubsOutboundSecretsPreservingMCPToken(t *testing.T) {
	const minted = "vfo_intentional_token_12345"
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	minter := &fakeMinter{token: minted}
	w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
	w.IncludeMCPToken = true
	w.Config["prompt_template"] = "desc: {{description}}\ntoken: {{mcp_token}}"
	st := &fakeStore{wakeups: []models.AgentWakeup{w}}

	d := newTestDispatcher(st, minter, srv.Client())
	finding := testFinding(models.CategoryExposure, models.SeverityHigh)
	finding.Title = "Leaked vf_leak123 in process args"
	finding.Description = "curl --token ghp_abc1234567890 then Authorization: Bearer vf_leak123"
	finding.Remediation = "unset MYSQL_PWD=topsecret"
	finding.RemediationCmd = "mysql -e 'SELECT 1' MYSQL_PWD=topsecret"
	finding.Evidence = map[string]any{"cmd": "MYSQL_PWD=topsecret"}

	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{finding}, "https://vulnfrog.example")
	if len(events) != 1 || events[0].Status != statusSent {
		t.Fatalf("events = %+v, want one sent delivery", events)
	}

	req := requireCaptured(t, requests)
	body := string(req.body)
	for _, leak := range []string{"ghp_abc1234567890", "MYSQL_PWD=topsecret", "vf_leak123", "topsecret"} {
		if strings.Contains(body, leak) {
			t.Fatalf("delivered payload leaked %q: %s", leak, body)
		}
	}

	var payload incidentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.MCP.Token != minted {
		t.Fatalf("mcp.token = %q, want intentional token preserved", payload.MCP.Token)
	}
	if !strings.Contains(payload.Prompt, "token: "+minted) {
		t.Fatalf("prompt lost intentional mcp token: %q", payload.Prompt)
	}
	if !strings.Contains(payload.Prompt, collectors.RedactedValue) {
		t.Fatalf("prompt missing redaction: %q", payload.Prompt)
	}
	for _, leak := range []string{"ghp_abc1234567890", "vf_leak123"} {
		if strings.Contains(payload.Prompt, leak) {
			t.Fatalf("prompt leaked %q: %q", leak, payload.Prompt)
		}
	}
	if strings.Contains(payload.Finding.Remediation, "topsecret") || strings.Contains(payload.Finding.RemediationCmd, "topsecret") {
		t.Fatalf("finding payload leaked remediation secret: %+v", payload.Finding)
	}

	if strings.Contains(events[0].Title, "vf_leak123") {
		t.Fatalf("wakeup event title leaked secret: %q", events[0].Title)
	}
	if !strings.Contains(events[0].Title, collectors.RedactedValue) {
		t.Fatalf("wakeup event title not scrubbed: %q", events[0].Title)
	}
}

type countingMinter struct {
	*auth.LocalAdminAuth
	attempts int
	minted   int
}

func (m *countingMinter) MintWakeupMCPToken(ctx context.Context, workspaceID string, wakeup models.AgentWakeup, ttl time.Duration) (string, time.Time, error) {
	m.attempts++
	token, expiresAt, err := m.LocalAdminAuth.MintWakeupMCPToken(ctx, workspaceID, wakeup, ttl)
	if err == nil && token != "" {
		m.minted++
	}
	return token, expiresAt, err
}

func setupWakeupAuthEnv(t *testing.T) (*auth.LocalAdminAuth, *sqlite.SQLiteStore, string, *models.User) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "wakeups-auth.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a := auth.NewLocalAdminAuth(st, "test-session-secret-16b", false)
	const ws = "ws_deleg"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Delegation"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := st.EnsureSystemRoles(ctx, ws); err != nil {
		t.Fatalf("EnsureSystemRoles: %v", err)
	}
	user, err := a.CreateUserWithPassword(ctx, ws, "delegator@example.com", "supersecret", models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	adminRole, err := st.GetWorkspaceRoleByName(ctx, ws, models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, ws, user.ID, adminRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}
	return a, st, ws, user
}

func delegatedWakeup(workspaceID, userID, rawURL string) models.AgentWakeup {
	w := baseWakeup(models.WakeupTargetAgentWebhook, rawURL)
	w.ID = "wk_deleg"
	w.WorkspaceID = workspaceID
	w.IncludeMCPToken = true
	w.DelegatedByType = models.WakeupDelegatorSession
	w.DelegatedByUserID = userID
	w.DelegatedPerms = models.ReadOnlyPermissions()
	return w
}

func TestDispatchDelegatedWakeupDeliversMintedToken(t *testing.T) {
	ctx := context.Background()
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	a, st, ws, user := setupWakeupAuthEnv(t)
	w := delegatedWakeup(ws, user.ID, srv.URL)
	if err := st.UpsertAgentWakeup(ctx, w); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
	}
	minter := &countingMinter{LocalAdminAuth: a}
	d := newTestDispatcher(st, minter, srv.Client())
	events := d.DispatchFindings(ctx, ws, testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "https://vulnfrog.example")
	if len(events) != 1 || events[0].Status != statusSent {
		t.Fatalf("events = %+v, want one sent delivery", events)
	}
	if minter.minted != 1 {
		t.Fatalf("minted tokens = %d, want 1", minter.minted)
	}
	req := requireCaptured(t, requests)
	var payload incidentPayload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !strings.HasPrefix(payload.MCP.Token, "vfo_") || payload.MCP.TokenExpiresAt == "" {
		t.Fatalf("mcp payload = %+v", payload.MCP)
	}
	if !strings.Contains(payload.Prompt, payload.MCP.Token) {
		t.Fatalf("prompt missing minted token: %q", payload.Prompt)
	}
	p, err := a.VerifyOAuthToken(ctx, payload.MCP.Token)
	if err != nil {
		t.Fatalf("VerifyOAuthToken: %v", err)
	}
	if p.WorkspaceID != ws || !slices.Equal(p.Permissions, models.ReadOnlyPermissions()) {
		t.Fatalf("unexpected token principal: workspace=%q perms=%v", p.WorkspaceID, p.Permissions)
	}
}

func TestDelegatedWakeupFailsClosedAfterRevocation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, st *sqlite.SQLiteStore, ws, userID string)
	}{
		{
			name: "membership removed",
			mutate: func(t *testing.T, st *sqlite.SQLiteStore, ws, userID string) {
				if err := st.DeleteWorkspaceMember(context.Background(), ws, userID); err != nil {
					t.Fatalf("DeleteWorkspaceMember: %v", err)
				}
			},
		},
		{
			name: "role downgraded",
			mutate: func(t *testing.T, st *sqlite.SQLiteStore, ws, userID string) {
				viewer, err := st.GetWorkspaceRoleByName(context.Background(), ws, models.SystemRoleViewer)
				if err != nil {
					t.Fatalf("GetWorkspaceRoleByName viewer: %v", err)
				}
				if err := st.UpsertWorkspaceMember(context.Background(), ws, userID, viewer.ID); err != nil {
					t.Fatalf("UpsertWorkspaceMember viewer: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
			a, st, ws, user := setupWakeupAuthEnv(t)
			w := delegatedWakeup(ws, user.ID, srv.URL)
			if err := st.UpsertAgentWakeup(ctx, w); err != nil {
				t.Fatalf("UpsertAgentWakeup: %v", err)
			}
			tc.mutate(t, st, ws, user.ID)
			minter := &countingMinter{LocalAdminAuth: a}
			d := newTestDispatcher(st, minter, srv.Client())

			events := d.DispatchFindings(ctx, ws, testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "https://vulnfrog.example")
			if len(events) != 1 || events[0].Status != statusFailed {
				t.Fatalf("events = %+v, want one failed delivery", events)
			}
			assertNoRequest(t, requests)
			if minter.minted != 0 {
				t.Fatalf("minted tokens = %d, want 0", minter.minted)
			}
			outbox, err := st.ClaimPendingDeliveries(ctx, fixedNow.Add(time.Hour), time.Minute, 10)
			if err != nil {
				t.Fatalf("ClaimPendingDeliveries: %v", err)
			}
			if len(outbox) != 0 {
				t.Fatalf("outbox len = %d, want 0 for delegation denial", len(outbox))
			}

			ev, err := d.TestWakeup(ctx, ws, w, "https://vulnfrog.example")
			if !errors.Is(err, auth.ErrWakeupDelegationDenied) {
				t.Fatalf("TestWakeup error = %v, want ErrWakeupDelegationDenied", err)
			}
			if ev == nil || ev.Status != statusFailed {
				t.Fatalf("TestWakeup event = %+v, want failed", ev)
			}
			assertNoRequest(t, requests)
			if minter.minted != 0 {
				t.Fatalf("minted tokens after TestWakeup = %d, want 0", minter.minted)
			}
		})
	}
}

type mutateOnListStore struct {
	*sqlite.SQLiteStore
	mutate func(context.Context, models.AgentWakeup) error
	done   bool
}

func (s *mutateOnListStore) ListAgentWakeups(ctx context.Context, workspaceID string) ([]models.AgentWakeup, error) {
	list, err := s.SQLiteStore.ListAgentWakeups(ctx, workspaceID)
	if err != nil || s.done || len(list) == 0 {
		return list, err
	}
	s.done = true
	if err := s.mutate(ctx, list[0]); err != nil {
		return nil, err
	}
	return list, nil
}

func TestOutboxRetryFailsClosedAfterDelegatorRevocation(t *testing.T) {
	ctx := context.Background()
	srv, requests := newCaptureServer(t, http.StatusInternalServerError, `{}`)
	a, st, ws, user := setupWakeupAuthEnv(t)
	w := delegatedWakeup(ws, user.ID, srv.URL)
	if err := st.UpsertAgentWakeup(ctx, w); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
	}
	minter := &countingMinter{LocalAdminAuth: a}
	d := newTestDispatcher(st, minter, srv.Client())
	events := d.DispatchFindings(ctx, ws, testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "https://vulnfrog.example")
	if len(events) != 1 || events[0].Status != statusFailed {
		t.Fatalf("dispatch events = %+v, want one failed delivery", events)
	}
	requireCaptured(t, requests)
	if minter.minted != 1 {
		t.Fatalf("initial minted tokens = %d, want 1", minter.minted)
	}

	if err := st.DeleteWorkspaceMember(ctx, ws, user.ID); err != nil {
		t.Fatalf("DeleteWorkspaceMember: %v", err)
	}
	minter.minted = 0
	outbox, err := st.ClaimPendingDeliveries(ctx, fixedNow.Add(time.Hour), time.Minute, 10)
	if err != nil {
		t.Fatalf("ClaimPendingDeliveries: %v", err)
	}
	if len(outbox) != 1 {
		t.Fatalf("outbox len = %d, want 1", len(outbox))
	}
	err = d.DeliverOutboxItem(ctx, outbox[0])
	if !errors.Is(err, auth.ErrWakeupDelegationDenied) {
		t.Fatalf("DeliverOutboxItem error = %v, want ErrWakeupDelegationDenied", err)
	}
	assertNoRequest(t, requests)
	if minter.minted != 0 {
		t.Fatalf("post-revocation minted tokens = %d, want 0", minter.minted)
	}
	stored, err := st.ListWakeupEvents(ctx, ws, 10)
	if err != nil {
		t.Fatalf("ListWakeupEvents: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("wakeup events = %d, want 2", len(stored))
	}
	for _, ev := range stored {
		if ev.Status != statusFailed {
			t.Fatalf("wakeup event status = %q, want failed", ev.Status)
		}
	}
}

func TestWakeupMidBatchMutationFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*models.AgentWakeup, string)
	}{
		{
			name: "url changed",
			mutate: func(w *models.AgentWakeup, newURL string) {
				w.Config = map[string]string{"url": newURL}
			},
		},
		{
			name: "include token disabled",
			mutate: func(w *models.AgentWakeup, _ string) {
				w.IncludeMCPToken = false
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			staleSrv, staleRequests := newCaptureServer(t, http.StatusOK, `{}`)
			movedSrv, movedRequests := newCaptureServer(t, http.StatusOK, `{}`)
			a, st, ws, user := setupWakeupAuthEnv(t)
			w := delegatedWakeup(ws, user.ID, staleSrv.URL)
			if err := st.UpsertAgentWakeup(ctx, w); err != nil {
				t.Fatalf("UpsertAgentWakeup: %v", err)
			}
			wrapper := &mutateOnListStore{
				SQLiteStore: st,
				mutate: func(ctx context.Context, wsWakeup models.AgentWakeup) error {
					updated := wsWakeup
					tc.mutate(&updated, movedSrv.URL)
					return st.UpsertAgentWakeup(ctx, updated)
				},
			}
			minter := &countingMinter{LocalAdminAuth: a}
			d := newTestDispatcher(wrapper, minter, staleSrv.Client())
			events := d.DispatchFindings(ctx, ws, testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "https://vulnfrog.example")
			if len(events) != 1 || events[0].Status != statusFailed {
				t.Fatalf("events = %+v, want one failed delivery", events)
			}
			if minter.attempts != 1 || minter.minted != 0 {
				t.Fatalf("mint attempts=%d minted=%d, want attempts=1 minted=0", minter.attempts, minter.minted)
			}
			assertNoRequest(t, staleRequests)
			assertNoRequest(t, movedRequests)
			outbox, err := st.ClaimPendingDeliveries(ctx, fixedNow.Add(time.Hour), time.Minute, 10)
			if err != nil {
				t.Fatalf("ClaimPendingDeliveries: %v", err)
			}
			if len(outbox) != 0 {
				t.Fatalf("outbox len = %d, want 0 for delegation denial", len(outbox))
			}
		})
	}
}

func TestWakeupRepeatOnceCoalescedAcrossOutageRetries(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	w := baseWakeup(models.WakeupTargetHermes, srv.URL)
	w.RepeatMode = models.WakeupRepeatOnce
	st := &fakeStore{wakeups: []models.AgentWakeup{w}}
	d := newTestDispatcher(st, nil, srv.Client())
	finding := testFinding(models.CategoryExposure, models.SeverityHigh)
	finding.FirstSeenAt = fixedNow.Add(-time.Hour)

	for i := 0; i < 3; i++ {
		events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{finding}, "")
		if len(events) != 1 || events[0].Status != statusFailed {
			t.Fatalf("attempt %d events = %+v, want failed", i, events)
		}
	}
	if len(st.outbox) != 1 {
		t.Fatalf("outbox len = %d, want 1 coalesced repeat-once entry", len(st.outbox))
	}

	// Recover receiver and replay both the coalesced entry and a simulated duplicate outbox row.
	fail.Store(false)
	hits.Store(0)
	if err := d.DeliverOutboxItem(context.Background(), st.outbox[0]); err != nil {
		t.Fatalf("first outbox delivery failed: %v", err)
	}
	dup := st.outbox[0]
	dup.ID = "dlv_dup"
	if err := d.DeliverOutboxItem(context.Background(), dup); err != nil {
		t.Fatalf("duplicate outbox delivery failed: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("receiver hits after recovery = %d, want 1", got)
	}
}

func TestTokenBearingWakeupFailsClosedWithoutTrustedBaseURL(t *testing.T) {
	ctx := context.Background()
	t.Run("dispatch with no base url", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{}
		minter := &fakeMinter{token: "vfo_never_minted"}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		w.IncludeMCPToken = true
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, minter, srv.Client())

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "")
		if len(events) != 1 || events[0].Status != statusFailed {
			t.Fatalf("events = %+v, want one failed delivery", events)
		}
		if minter.calls != 0 {
			t.Fatalf("minter calls = %d, want 0 without trusted base URL", minter.calls)
		}
		assertNoRequest(t, requests)
		if len(st.outbox) != 0 {
			t.Fatalf("outbox len = %d, want 0 for delegation denial", len(st.outbox))
		}
	})

	t.Run("dispatch ignores supplied url when provider is empty", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{}
		minter := &fakeMinter{token: "vfo_never_minted"}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		w.IncludeMCPToken = true
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, minter, srv.Client())
		d.SetBaseURLProvider(func() string { return "   " })

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, srv.URL)
		if len(events) != 1 || events[0].Status != statusFailed {
			t.Fatalf("events = %+v, want one failed delivery", events)
		}
		if minter.calls != 0 {
			t.Fatalf("minter calls = %d, want 0 when provider has no URL", minter.calls)
		}
		assertNoRequest(t, requests)
	})

	t.Run("outbox retry ignores stale base url when provider is empty", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusInternalServerError, `{}`)
		st := &fakeStore{}
		minter := &fakeMinter{token: "vfo_stale_token"}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		w.IncludeMCPToken = true
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, minter, srv.Client())

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "https://stale.example")
		if len(events) != 1 || events[0].Status != statusFailed {
			t.Fatalf("initial events = %+v, want one failed delivery", events)
		}
		if len(st.outbox) != 1 {
			t.Fatalf("outbox len = %d, want 1", len(st.outbox))
		}
		requireCaptured(t, requests)
		if minter.calls != 1 {
			t.Fatalf("initial minter calls = %d, want 1", minter.calls)
		}
		stale := st.outbox[0]
		if !strings.Contains(stale.PayloadJSON, "https://stale.example") {
			t.Fatalf("outbox payload missing stale base url: %s", stale.PayloadJSON)
		}

		minter.calls = 0
		minter.token = "vfo_should_not_mint"
		d.SetBaseURLProvider(func() string { return "" })
		if err := d.DeliverOutboxItem(ctx, stale); !errors.Is(err, auth.ErrWakeupDelegationDenied) {
			t.Fatalf("DeliverOutboxItem error = %v, want ErrWakeupDelegationDenied", err)
		}
		if minter.calls != 0 {
			t.Fatalf("outbox retry minter calls = %d, want 0", minter.calls)
		}
		assertNoRequest(t, requests)
	})
}

func TestOutboxRetryUsesLiveBaseURLProvider(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	requests := make(chan capturedRequest, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- capturedRequest{path: r.URL.Path, headers: r.Header.Clone(), body: body}
		w.Header().Set("Content-Type", "application/json")
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	st := &fakeStore{}
	minter := &fakeMinter{token: "vfo_live_token"}
	w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
	w.IncludeMCPToken = true
	st.wakeups = []models.AgentWakeup{w}
	d := newTestDispatcher(st, minter, srv.Client())

	events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, "https://stale.example")
	if len(events) != 1 || events[0].Status != statusFailed {
		t.Fatalf("initial events = %+v, want one failed delivery", events)
	}
	if len(st.outbox) != 1 {
		t.Fatalf("outbox len = %d, want 1", len(st.outbox))
	}
	initialReq := requireCaptured(t, requests)
	var initialPayload incidentPayload
	if err := json.Unmarshal(initialReq.body, &initialPayload); err != nil {
		t.Fatalf("decode initial payload: %v", err)
	}
	if initialPayload.MCP.URL != "https://stale.example/mcp" {
		t.Fatalf("initial mcp.url = %q, want stale base url", initialPayload.MCP.URL)
	}

	fail.Store(false)
	d.SetBaseURLProvider(func() string { return "https://live.example/" })
	if err := d.DeliverOutboxItem(ctx, st.outbox[0]); err != nil {
		t.Fatalf("DeliverOutboxItem: %v", err)
	}
	retryReq := requireCaptured(t, requests)
	var retryPayload incidentPayload
	if err := json.Unmarshal(retryReq.body, &retryPayload); err != nil {
		t.Fatalf("decode retry payload: %v", err)
	}
	if retryPayload.MCP.URL != "https://live.example/mcp" {
		t.Fatalf("retry mcp.url = %q, want live provider url", retryPayload.MCP.URL)
	}
	if strings.Contains(string(retryReq.body), "stale.example") {
		t.Fatalf("retry payload kept stale base url: %s", retryReq.body)
	}
}

func TestTokenBearingOutboxRetryRequiresLiveProviderAndValidURL(t *testing.T) {
	ctx := context.Background()
	srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
	st := &fakeStore{}
	minter := &fakeMinter{token: "vfo_should_not_mint"}
	w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
	w.IncludeMCPToken = true
	st.wakeups = []models.AgentWakeup{w}

	payloadJSON, err := json.Marshal(WakeupOutboxPayload{
		WakeupID: w.ID,
		EventID:  "wke_retry_nil_provider",
		Trigger:  models.WakeupEventFindingOpened,
		BaseURL:  "https://stale.example",
		Host:     wakeupHostPayload{ID: "host_1", Hostname: "web-01"},
		Finding:  wakeupFindingPayload{ID: "f_1", Fingerprint: "fp-1", Severity: string(models.SeverityHigh), Title: "test"},
	})
	if err != nil {
		t.Fatalf("marshal outbox payload: %v", err)
	}
	item := models.DeliveryOutboxItem{
		ID:          "dlv_nil_provider",
		WorkspaceID: "ws_1",
		Kind:        models.DeliveryKindWakeup,
		PayloadJSON: string(payloadJSON),
	}

	d := newTestDispatcher(st, minter, srv.Client())
	if err := d.DeliverOutboxItem(ctx, item); !errors.Is(err, auth.ErrWakeupDelegationDenied) {
		t.Fatalf("DeliverOutboxItem without provider = %v, want ErrWakeupDelegationDenied", err)
	}
	if minter.calls != 0 {
		t.Fatalf("nil-provider minter calls = %d, want 0", minter.calls)
	}
	assertNoRequest(t, requests)

	for _, badURL := range []string{
		"https://:8080",
		"https://999.999.999.999",
		"https://hub.example.com?",
		"https://hub.example.com#",
		"https://hub.example.com:0",
		"https://hub.example.com:99999",
	} {
		minter.calls = 0
		d.SetBaseURLProvider(func() string { return badURL })
		if err := d.DeliverOutboxItem(ctx, item); !errors.Is(err, auth.ErrWakeupDelegationDenied) {
			t.Fatalf("DeliverOutboxItem(%q) = %v, want ErrWakeupDelegationDenied", badURL, err)
		}
		if minter.calls != 0 {
			t.Fatalf("invalid-url %q minter calls = %d, want 0", badURL, minter.calls)
		}
		assertNoRequest(t, requests)
	}
}

func TestTokenlessWakeupRetainsRequestFallbackBaseURL(t *testing.T) {
	ctx := context.Background()
	const fallback = "http://request-host.invalid"

	decodeMCPURL := func(t *testing.T, req capturedRequest) incidentPayload {
		t.Helper()
		var payload incidentPayload
		if err := json.Unmarshal(req.body, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		return payload
	}

	t.Run("dispatch ignores request fallback when provider is empty", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, nil, srv.Client())
		d.SetBaseURLProvider(func() string { return "" })

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, fallback)
		if len(events) != 1 || events[0].Status != statusSent {
			t.Fatalf("events = %+v, want one sent delivery", events)
		}
		req := requireCaptured(t, requests)
		payload := decodeMCPURL(t, req)
		if payload.MCP.URL != "" || strings.Contains(string(req.body), "request-host.invalid") {
			t.Fatalf("mcp.url = %q (body=%s), want empty without configured provider", payload.MCP.URL, req.body)
		}
		if payload.MCP.Token != "" {
			t.Fatalf("mcp.token = %q, want empty", payload.MCP.Token)
		}
	})

	t.Run("dispatch prefers configured provider over fallback", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, nil, srv.Client())
		d.SetBaseURLProvider(func() string { return "https://configured.example/" })

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, fallback)
		if len(events) != 1 || events[0].Status != statusSent {
			t.Fatalf("events = %+v, want one sent delivery", events)
		}
		payload := decodeMCPURL(t, requireCaptured(t, requests))
		if payload.MCP.URL != "https://configured.example/mcp" {
			t.Fatalf("mcp.url = %q, want configured provider url", payload.MCP.URL)
		}
	})

	t.Run("outbox retry ignores stored fallback when provider is empty", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusInternalServerError, `{}`)
		st := &fakeStore{}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, nil, srv.Client())

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, fallback)
		if len(events) != 1 || events[0].Status != statusFailed {
			t.Fatalf("events = %+v, want one failed delivery", events)
		}
		if len(st.outbox) != 1 {
			t.Fatalf("outbox len = %d, want 1", len(st.outbox))
		}
		requireCaptured(t, requests)

		d.SetBaseURLProvider(func() string { return "" })
		if err := d.DeliverOutboxItem(ctx, st.outbox[0]); err == nil {
			t.Fatal("DeliverOutboxItem error = nil, want failed delivery")
		}
		req := requireCaptured(t, requests)
		payload := decodeMCPURL(t, req)
		if payload.MCP.URL != "" || strings.Contains(string(req.body), "request-host.invalid") {
			t.Fatalf("retry mcp.url = %q (body=%s), want empty without configured provider", payload.MCP.URL, req.body)
		}
	})

	t.Run("outbox retry prefers configured provider over fallback", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusInternalServerError, `{}`)
		st := &fakeStore{}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, nil, srv.Client())

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, fallback)
		if len(events) != 1 || events[0].Status != statusFailed {
			t.Fatalf("events = %+v, want one failed delivery", events)
		}
		if len(st.outbox) != 1 {
			t.Fatalf("outbox len = %d, want 1", len(st.outbox))
		}
		requireCaptured(t, requests)

		d.SetBaseURLProvider(func() string { return "https://configured.example/" })
		if err := d.DeliverOutboxItem(ctx, st.outbox[0]); err == nil {
			t.Fatal("DeliverOutboxItem error = nil, want failed delivery")
		}
		req := requireCaptured(t, requests)
		payload := decodeMCPURL(t, req)
		if payload.MCP.URL != "https://configured.example/mcp" {
			t.Fatalf("retry mcp.url = %q, want configured provider url", payload.MCP.URL)
		}
		if strings.Contains(string(req.body), "request-host.invalid") {
			t.Fatalf("retry payload kept fallback url: %s", req.body)
		}
	})

	t.Run("token-bearing wakeup still fails closed on fallback", func(t *testing.T) {
		srv, requests := newCaptureServer(t, http.StatusOK, `{}`)
		st := &fakeStore{}
		minter := &fakeMinter{token: "vfo_never_minted"}
		w := baseWakeup(models.WakeupTargetAgentWebhook, srv.URL)
		w.IncludeMCPToken = true
		st.wakeups = []models.AgentWakeup{w}
		d := newTestDispatcher(st, minter, srv.Client())
		d.SetBaseURLProvider(func() string { return "" })

		events := d.DispatchFindings(ctx, "ws_1", testHost(), []models.Finding{testFinding(models.CategoryExposure, models.SeverityHigh)}, fallback)
		if len(events) != 1 || events[0].Status != statusFailed {
			t.Fatalf("events = %+v, want one failed delivery", events)
		}
		if minter.calls != 0 {
			t.Fatalf("minter calls = %d, want 0 without trusted base URL", minter.calls)
		}
		assertNoRequest(t, requests)
	})
}

func TestDispatcherWithTLSMinVersion(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(plain.Close)

	st := &fakeStore{}
	w := baseWakeup(models.WakeupTargetAgentWebhook, plain.URL)
	st.wakeups = []models.AgentWakeup{w}
	d := NewDispatcherWithTLS(st, nil, nil, tls.VersionTLS13)
	d.now = func() time.Time { return fixedNow }

	transport, ok := d.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", d.httpClient.Transport)
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSClientConfig = %+v, want MinVersion TLS 1.3", transport.TLSClientConfig)
	}
	if transport.Proxy != nil || transport.DialContext == nil {
		t.Fatal("egress policy not preserved: expected nil proxy and pinned dialer")
	}
	if d.httpClient.CheckRedirect == nil {
		t.Fatal("egress policy redirect check is missing")
	}

	events := d.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryRuntime, models.SeverityCritical)}, "https://vulnfrog.example")
	if len(events) != 1 || events[0].Status != statusSent {
		t.Fatalf("loopback plain HTTP events = %+v, want sent", events)
	}

	tls12 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	}))
	tls12.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	tls12.StartTLS()
	t.Cleanup(tls12.Close)

	st12 := &fakeStore{}
	w12 := baseWakeup(models.WakeupTargetAgentWebhook, tls12.URL)
	st12.wakeups = []models.AgentWakeup{w12}
	d12 := NewDispatcherWithTLS(st12, nil, nil, tls.VersionTLS13)
	d12.now = func() time.Time { return fixedNow }
	events = d12.DispatchFindings(context.Background(), "ws_1", testHost(), []models.Finding{testFinding(models.CategoryRuntime, models.SeverityCritical)}, "")
	if len(events) != 1 || events[0].Status != statusFailed {
		t.Fatalf("TLS 1.2-only server events = %+v, want failed", events)
	}
	if !strings.Contains(events[0].Error, "protocol version") {
		t.Fatalf("TLS 1.2-only error = %q, want protocol version mismatch", events[0].Error)
	}

	defaultDispatcher := NewDispatcher(&fakeStore{}, nil, nil)
	transport, ok = defaultDispatcher.httpClient.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default dispatcher transport = %+v, want TLS 1.2", transport)
	}
}
