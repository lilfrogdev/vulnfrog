package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func routingIntPtr(v int) *int {
	return &v
}

func routingFinding(sev models.Severity, cat models.FindingCategory, id, fp string) models.Finding {
	f := testFinding(sev)
	f.ID = id
	f.Fingerprint = fp
	f.Category = cat
	f.RuleID = "rule-" + id
	f.Title = "Finding " + id
	f.Description = "desc " + id
	return f
}

func routingSignature(t *testing.T, secret string, req recordedRequest) {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(req.body)
	requireEqual(t, req.header.Get("X-Vulnfrog-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)))
}

func routingStringField(t *testing.T, got map[string]any, key string) string {
	t.Helper()
	v, ok := got[key].(string)
	if !ok {
		t.Fatalf("%q = %#v, want string", key, got[key])
	}
	return v
}

type routingLastSentTracker struct {
	*fakeStore
	mu    sync.Mutex
	calls int
}

func (s *routingLastSentTracker) GetLastAlertSentAt(ctx context.Context, workspaceID, channelID, fingerprint string) (*time.Time, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return s.fakeStore.GetLastAlertSentAt(ctx, workspaceID, channelID, fingerprint)
}

func (s *routingLastSentTracker) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func routingFakeStormSnapshot(st *fakeStore) map[string]fakeStormState {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make(map[string]fakeStormState, len(st.storms))
	for k, v := range st.storms {
		if v != nil {
			out[k] = *v
		}
	}
	return out
}

func routingFakeOutboxSnapshot(st *fakeStore) []models.DeliveryOutboxItem {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]models.DeliveryOutboxItem(nil), st.outbox...)
}

func TestDirectAlertRoutingFiltersBeforeCooldownAndStorm(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tags := map[string]string{"env": "prod", "owner": "alice"}

	chMatch := webhookChannel("ch_match", srv, models.SeverityHigh)
	chMatch.HostTags = map[string]string{"env": "prod"}
	chMatch.Categories = []models.FindingCategory{models.CategoryRuntime}
	chPresence := webhookChannel("ch_presence", srv, models.SeverityHigh)
	chPresence.HostTags = map[string]string{"owner": ""}
	chPresence.Categories = []models.FindingCategory{models.CategoryRuntime}
	chWrongTag := webhookChannel("ch_wrong_tag", srv, models.SeverityHigh)
	chWrongTag.HostTags = map[string]string{"env": "dev"}
	chWrongTag.Categories = []models.FindingCategory{models.CategoryRuntime}

	st := newFakeStore(chMatch, chPresence, chWrongTag)
	tracker := &routingLastSentTracker{fakeStore: st}
	r := NewRouter(tracker, nil)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()
	policy := testPolicy()
	policy.AlertCooldownMinutes = 60
	host := testHost()
	host.Tags = tags

	cveFinding := routingFinding(models.SeverityHigh, models.CategoryCVE, "fnd_filter_cve", "fp-filter-cve")
	events := r.DispatchFindings(ctx, models.DefaultWorkspaceID, host, []models.Finding{cveFinding}, policy, "")
	requireEqual(t, len(events), 0)
	requireEqual(t, len(requests()), 0)
	requireEqual(t, tracker.callCount(), 0)
	requireEqual(t, len(routingFakeStormSnapshot(st)), 0)

	runtimeFinding := routingFinding(models.SeverityHigh, models.CategoryRuntime, "fnd_filter_runtime", "fp-filter-runtime")
	events = r.DispatchFindings(ctx, models.DefaultWorkspaceID, host, []models.Finding{runtimeFinding}, policy, "")
	requireEqual(t, len(events), 2)
	requireEqual(t, len(requests()), 2)
	requireEqual(t, tracker.callCount(), 2)
	storms := routingFakeStormSnapshot(st)
	requireEqual(t, len(storms), 2)
	requireEqual(t, storms["ch_match"].count, 1)
	requireEqual(t, storms["ch_presence"].count, 1)
	if _, ok := storms["ch_wrong_tag"]; ok {
		t.Fatal("tag-mismatched channel recorded storm state")
	}

	events = r.DispatchFindings(ctx, models.DefaultWorkspaceID, host, []models.Finding{runtimeFinding}, policy, "")
	requireEqual(t, len(events), 0)
	requireEqual(t, len(requests()), 2)
	requireEqual(t, tracker.callCount(), 4)
	storms = routingFakeStormSnapshot(st)
	requireEqual(t, storms["ch_match"].count, 1)
	requireEqual(t, storms["ch_presence"].count, 1)

	r.now = func() time.Time { return fixed.Add(61 * time.Minute) }
	hostNoOwner := testHost()
	hostNoOwner.Tags = map[string]string{"env": "prod"}
	events = r.DispatchFindings(ctx, models.DefaultWorkspaceID, hostNoOwner, []models.Finding{runtimeFinding}, policy, "")
	requireEqual(t, len(events), 1)
	requireEqual(t, len(requests()), 3)
	requireEqual(t, tracker.callCount(), 5)
	storms = routingFakeStormSnapshot(st)
	requireEqual(t, storms["ch_presence"].count, 1)
}

func TestEnforceMinAlertSeverityFloor(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		enforce bool
		want    int
	}{
		{"floor disabled allows channel low", false, 1},
		{"floor enabled clamps to workspace min", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, requests := newRecorder(t)
			ch := webhookChannel("ch_floor", srv, models.SeverityLow)
			policy := testPolicy()
			policy.MinAlertSeverity = models.SeverityHigh
			policy.EnforceMinAlertSeverity = tc.enforce
			r := NewRouter(newFakeStore(ch), nil)
			r.now = func() time.Time { return fixed }
			low := routingFinding(models.SeverityLow, models.CategoryExposure, "fnd_floor_low", "fp-floor-low")
			events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{low}, policy, "")
			requireEqual(t, len(events), tc.want)
			requireEqual(t, len(requests()), tc.want)
		})
	}

	t.Run("floor enabled still sends at workspace min", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_floor_hi", srv, models.SeverityLow)
		policy := testPolicy()
		policy.MinAlertSeverity = models.SeverityHigh
		policy.EnforceMinAlertSeverity = true
		r := NewRouter(newFakeStore(ch), nil)
		r.now = func() time.Time { return fixed }
		high := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_floor_hi", "fp-floor-hi")
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{high}, policy, "")
		requireEqual(t, len(events), 1)
		requireEqual(t, len(requests()), 1)
	})
}

func newSQLiteRoutingStore(t *testing.T, baseURL string, channels []models.AlertChannel, findings []models.Finding, hostTags map[string]string, hostID, caseID string) (*sqlite.SQLiteStore, *Router, models.Host, models.Case, time.Time) {
	t.Helper()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	s := newAlertSQLite(t)
	for _, ch := range channels {
		ch.WorkspaceID = ws
		if ch.Name == "" {
			ch.Name = ch.ID
		}
		if ch.Type == "" {
			ch.Type = models.AlertChannelWebhook
		}
		ch.Enabled = true
		cfg := make(map[string]string, len(ch.Config)+1)
		for k, v := range ch.Config {
			cfg[k] = v
		}
		cfg["url"] = baseURL
		ch.Config = cfg
		if err := s.UpsertAlertChannel(ctx, ch); err != nil {
			t.Fatalf("upsert channel %s: %v", ch.ID, err)
		}
	}
	for i := range findings {
		if findings[i].Status == "" {
			findings[i].Status = models.FindingStatusOpen
		}
	}
	c := seedSQLiteAlertCase(t, s, hostID, caseID, models.SeverityCritical, findings, nil, "", 1)
	if len(hostTags) > 0 {
		if _, err := s.SetHostTags(ctx, ws, hostID, hostTags, fixed); err != nil {
			t.Fatalf("set host tags: %v", err)
		}
	}
	hostPtr, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	r := NewRouter(s, nil)
	r.now = func() time.Time { return fixed }
	return s, r, *hostPtr, c, fixed
}

func claimRoutingItems(t *testing.T, s *sqlite.SQLiteStore, at time.Time, want int) []models.DeliveryOutboxItem {
	t.Helper()
	items, err := s.ClaimPendingDeliveries(context.Background(), at, time.Minute, 20)
	if err != nil {
		t.Fatalf("claim deliveries: %v", err)
	}
	if len(items) != want {
		t.Fatalf("claimed %d deliveries, want %d", len(items), want)
	}
	return items
}

func routingCasePayload(t *testing.T, item models.DeliveryOutboxItem) CaseAlertOutboxPayload {
	t.Helper()
	var p CaseAlertOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
		t.Fatalf("decode case alert payload: %v", err)
	}
	return p
}

func newFailingThenRecordingServer(t *testing.T, failures int) (*httptest.Server, func() []recordedRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []recordedRequest
	var count int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, recordedRequest{path: r.URL.Path, header: r.Header.Clone(), body: body})
		count++
		n := count
		mu.Unlock()
		if n <= failures {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), requests...)
	}
}

func TestMixedCategoryCaseUsesChannelEligibleFindings(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	const baseURL = "https://vulnfrog.example"
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	ctx := context.Background()
	ch := models.AlertChannel{
		ID: "ch_runtime", WorkspaceID: ws, Name: "runtime", Type: models.AlertChannelWebhook,
		Enabled: true, MinSeverity: models.SeverityHigh,
		RouteOptions: models.RouteOptions{Categories: []models.FindingCategory{models.CategoryRuntime}},
		Config:       map[string]string{"url": srv.URL},
	}
	s := newAlertSQLite(t)
	if err := s.UpsertAlertChannel(ctx, ch); err != nil {
		t.Fatalf("upsert channel: %v", err)
	}
	cve := routingFinding(models.SeverityCritical, models.CategoryCVE, "fnd_mixed_cve", "fp-mixed-cve")
	runtimeMedium := routingFinding(models.SeverityMedium, models.CategoryRuntime, "fnd_mixed_runtime", "fp-mixed-runtime")
	c := seedSQLiteAlertCase(t, s, "host_mixed", "case_mixed", models.SeverityCritical, []models.Finding{cve, runtimeMedium}, nil, "", 1)
	hostPtr, err := s.GetHost(ctx, ws, "host_mixed")
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	host := *hostPtr
	r := NewRouter(s, nil)
	r.now = func() time.Time { return fixed }

	if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
		t.Fatalf("dispatch mixed trigger: %v", err)
	}
	items := claimRoutingItems(t, s, fixed.Add(time.Second), 0)
	requireEqual(t, len(items), 0)

	runtimeHigh := routingFinding(models.SeverityHigh, models.CategoryRuntime, "fnd_mixed_runtime", "fp-mixed-runtime")
	if _, err := s.UpsertFindings(ctx, ws, "host_mixed", []models.Finding{runtimeHigh}, fixed); err != nil {
		t.Fatalf("upgrade runtime finding: %v", err)
	}
	fresh, err := s.GetCase(ctx, ws, c.ID)
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
		t.Fatalf("dispatch upgraded trigger: %v", err)
	}
	items = claimRoutingItems(t, s, fixed.Add(2*time.Second), 1)
	payload := routingCasePayload(t, items[0])
	requireEqual(t, payload.Severity, models.SeverityHigh)
	if err := r.DeliverOutboxItem(ctx, items[0]); err != nil {
		t.Fatalf("deliver mixed trigger: %v", err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got AlertPayload
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	requireEqual(t, got.Severity, models.SeverityHigh)
}

func TestDispatchCaseEscalationFiltersPerChannel(t *testing.T) {
	t.Parallel()
	const baseURL = "https://vulnfrog.example"
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, _ := newRecorder(t)
	chCVE := webhookChannel("ch_cve", srv, "")
	chCVE.Categories = []models.FindingCategory{models.CategoryCVE}
	chRuntime := webhookChannel("ch_runtime", srv, "")
	chRuntime.Categories = []models.FindingCategory{models.CategoryRuntime}
	chLogs := webhookChannel("ch_logs", srv, "")
	chLogs.Categories = []models.FindingCategory{models.CategoryLogs}
	st := newFakeStore(chCVE, chRuntime, chLogs)
	c := testCase("case_escalation_filter")
	st.cases = map[string]models.Case{c.ID: c}
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	policy := testPolicy()
	maxAttempts := 3
	policy.NotificationMaxAttempts = &maxAttempts
	crit := routingFinding(models.SeverityCritical, models.CategoryCVE, "fnd_esc_cve", "fp-esc-cve")
	high := routingFinding(models.SeverityHigh, models.CategoryRuntime, "fnd_esc_runtime", "fp-esc-runtime")
	if err := r.DispatchCaseEscalation(context.Background(), models.DefaultWorkspaceID, testHost(), c, []models.Finding{crit, high}, policy, baseURL); err != nil {
		t.Fatalf("dispatch escalation: %v", err)
	}
	items := routingFakeOutboxSnapshot(st)
	requireEqual(t, len(items), 2)
	wantHashes := map[string]string{
		"ch_cve":     escalationFingerprintHash([]models.Finding{crit}),
		"ch_runtime": escalationFingerprintHash([]models.Finding{high}),
	}
	fullHash := escalationFingerprintHash([]models.Finding{crit, high})
	seen := map[string]models.Severity{}
	for _, item := range items {
		payload := routingCasePayload(t, item)
		wantSeverity, ok := wantHashes[payload.ChannelID]
		if !ok {
			t.Fatalf("unexpected channel %q", payload.ChannelID)
		}
		requireEqual(t, item.MaxAttempts, 3)
		requireContains(t, payload.Description, "1 open finding(s)")
		if strings.HasSuffix(item.DedupeKey, ":"+fullHash) {
			t.Fatal("escalation hash used ineligible findings")
		}
		if !strings.HasSuffix(item.DedupeKey, ":"+wantSeverity) {
			t.Fatalf("dedupe key %q did not use per-channel eligible hash", item.DedupeKey)
		}
		if payload.ChannelID == "ch_cve" {
			requireEqual(t, payload.Severity, models.SeverityCritical)
		} else {
			requireEqual(t, payload.Severity, models.SeverityHigh)
		}
		seen[payload.ChannelID] = payload.Severity
	}
	requireEqual(t, len(seen), 2)
}

func TestDispatchHostOfflineRoutingOptions(t *testing.T) {
	t.Parallel()
	const baseURL = "https://vulnfrog.example"
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	chProd := webhookChannel("ch_prod_tags", srv, models.SeverityHigh)
	chProd.HostTags = map[string]string{"env": "prod"}
	chPresence := webhookChannel("ch_presence", srv, models.SeverityHigh)
	chPresence.HostTags = map[string]string{"owner": ""}
	chWrongTags := webhookChannel("ch_wrong_tags", srv, models.SeverityHigh)
	chWrongTags.HostTags = map[string]string{"env": "dev"}
	chCategory := webhookChannel("ch_category", srv, models.SeverityHigh)
	chCategory.Categories = []models.FindingCategory{models.CategoryRuntime}
	chCritical := webhookChannel("ch_critical", srv, models.SeverityCritical)
	chDefaultCritical := webhookChannel("ch_default_critical", srv, "")
	st := newFakeStore(chProd, chPresence, chWrongTags, chCategory, chCritical, chDefaultCritical)
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	policy := testPolicy()
	policy.DefaultAlertSeverity = models.SeverityCritical
	host := testHost()
	host.Tags = map[string]string{"env": "prod", "owner": "alice"}

	events := r.DispatchHostOffline(context.Background(), models.DefaultWorkspaceID, host, policy, baseURL)
	requireEqual(t, len(events), 2)
	requireEqual(t, len(requests()), 2)
	got := map[string]bool{}
	for _, ev := range events {
		requireEqual(t, ev.Status, "sent")
		requireEqual(t, ev.Severity, models.SeverityHigh)
		got[ev.ChannelID] = true
	}
	requireEqual(t, got["ch_prod_tags"], true)
	requireEqual(t, got["ch_presence"], true)
	requireEqual(t, len(got), 2)
}

func TestPerChannelCooldownMinutesOverride(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	t.Run("zero disables workspace cooldown", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_zero", srv, "")
		ch.CooldownMinutes = routingIntPtr(0)
		st := newFakeStore(ch)
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		policy := testPolicy()
		policy.AlertCooldownMinutes = 60
		finding := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_cooldown_zero", "fp-cooldown-zero")
		for i := 0; i < 2; i++ {
			events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, policy, "")
			requireEqual(t, len(events), 1)
		}
		requireEqual(t, len(requests()), 2)
		requireEqual(t, len(st.events), 2)
	})

	t.Run("custom minutes override workspace default", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_custom", srv, "")
		ch.CooldownMinutes = routingIntPtr(5)
		st := newFakeStore(ch)
		r := NewRouter(st, nil)
		now := fixed
		r.now = func() time.Time { return now }
		policy := testPolicy()
		policy.AlertCooldownMinutes = 60
		finding := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_cooldown_custom", "fp-cooldown-custom")
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, policy, "")
		requireEqual(t, len(events), 1)
		now = fixed.Add(4 * time.Minute)
		events = r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, policy, "")
		requireEqual(t, len(events), 0)
		now = fixed.Add(6 * time.Minute)
		events = r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, policy, "")
		requireEqual(t, len(events), 1)
		requireEqual(t, len(requests()), 2)
	})

	t.Run("nil inherits workspace default", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_inherit", srv, "")
		st := newFakeStore(ch)
		r := NewRouter(st, nil)
		now := fixed
		r.now = func() time.Time { return now }
		policy := testPolicy()
		policy.AlertCooldownMinutes = 60
		finding := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_cooldown_inherit", "fp-cooldown-inherit")
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, policy, "")
		requireEqual(t, len(events), 1)
		now = fixed.Add(59 * time.Minute)
		events = r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, policy, "")
		requireEqual(t, len(events), 0)
		now = fixed.Add(61 * time.Minute)
		events = r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, policy, "")
		requireEqual(t, len(events), 1)
		requireEqual(t, len(requests()), 2)
	})
}

func TestWorkspaceStormPolicyPausesChannelWithSummary(t *testing.T) {
	t.Parallel()
	const baseURL = "https://vulnfrog.example"
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	ch := webhookChannel("ch_storm", srv, models.SeverityHigh)
	st := newFakeStore(ch)
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	policy := testPolicy()
	maxAttempts := 3
	policy.NotificationMaxAttempts = &maxAttempts
	policy.Storm = &models.StormPolicy{WindowSeconds: 60, Threshold: 2, PauseSeconds: 120}
	ctx := context.Background()
	f1 := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_storm_1", "fp-storm-1")
	events := r.DispatchFindings(ctx, models.DefaultWorkspaceID, testHost(), []models.Finding{f1}, policy, baseURL)
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")

	f2 := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_storm_2", "fp-storm-2")
	events = r.DispatchFindings(ctx, models.DefaultWorkspaceID, testHost(), []models.Finding{f2}, policy, baseURL)
	requireEqual(t, len(events), 0)
	requireEqual(t, len(requests()), 1)

	outbox := routingFakeOutboxSnapshot(st)
	requireEqual(t, len(outbox), 1)
	summary := outbox[0]
	requireEqual(t, summary.Kind, models.DeliveryKindAlert)
	requireEqual(t, summary.MaxAttempts, 3)
	if !strings.Contains(summary.DedupeKey, "storm") {
		t.Fatalf("storm summary dedupe key = %q", summary.DedupeKey)
	}
	var summaryPayload AlertOutboxPayload
	if err := json.Unmarshal([]byte(summary.PayloadJSON), &summaryPayload); err != nil {
		t.Fatalf("decode storm summary: %v", err)
	}
	requireEqual(t, summaryPayload.Payload.RuleID, "alert-storm-pause")
	storms := routingFakeStormSnapshot(st)
	requireEqual(t, storms["ch_storm"].count, 2)
	requireEqual(t, storms["ch_storm"].bucketMs, fixed.UnixMilli())

	f3 := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_storm_3", "fp-storm-3")
	events = r.DispatchFindings(ctx, models.DefaultWorkspaceID, testHost(), []models.Finding{f3}, policy, baseURL)
	requireEqual(t, len(events), 0)
	requireEqual(t, len(routingFakeOutboxSnapshot(st)), 1)
	storms = routingFakeStormSnapshot(st)
	requireEqual(t, storms["ch_storm"].count, 2)

	if err := r.DeliverOutboxItem(ctx, summary); err != nil {
		t.Fatalf("deliver storm summary: %v", err)
	}
	requireEqual(t, len(requests()), 2)
	storms = routingFakeStormSnapshot(st)
	requireEqual(t, storms["ch_storm"].count, 2)
}

func TestLiveRevalidationCancelsMatchingQueuedTrigger(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	const baseURL = "https://vulnfrog.example"
	ctx := context.Background()

	t.Run("retagging host cancels only matching channel", func(t *testing.T) {
		srv, requests := newRecorder(t)
		chProd := models.AlertChannel{ID: "ch_prod", MinSeverity: models.SeverityHigh, RouteOptions: models.RouteOptions{HostTags: map[string]string{"env": "prod"}}}
		chAny := models.AlertChannel{ID: "ch_any", MinSeverity: models.SeverityHigh}
		finding := routingFinding(models.SeverityHigh, models.CategoryCVE, "fnd_retag", "fp-retag")
		s, r, host, c, fixed := newSQLiteRoutingStore(t, srv.URL, []models.AlertChannel{chProd, chAny}, []models.Finding{finding}, map[string]string{"env": "prod"}, "host_retag", "case_retag")
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		items := claimRoutingItems(t, s, fixed.Add(time.Second), 2)
		byChannel := map[string]models.DeliveryOutboxItem{}
		for _, item := range items {
			byChannel[routingCasePayload(t, item).ChannelID] = item
		}
		prodItem, ok := byChannel["ch_prod"]
		if !ok {
			t.Fatal("missing ch_prod trigger item")
		}
		if _, err := s.SetHostTags(ctx, ws, host.ID, map[string]string{"env": "dev"}, fixed.Add(2*time.Second)); err != nil {
			t.Fatalf("retag host: %v", err)
		}
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, prodItem)
		if err != nil || !cancelled {
			t.Fatalf("cancel retagged trigger = %v, %v; want true, nil", cancelled, err)
		}
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, byChannel["ch_any"])
		if err != nil || cancelled {
			t.Fatalf("deliver unmatched channel = %v, %v; want false, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 1)
		fresh, err := s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case: %v", err)
		}
		prodState := fresh.DeliveryState["ch_prod"]
		requireEqual(t, prodState.Triggered, false)
		requireEqual(t, prodState.TriggerAttempted, false)
		requireEqual(t, prodState.DesiredAction, "")
		prodKey, err := s.HasDeliveryDedupeKey(ctx, ws, prodItem.DedupeKey)
		if err != nil {
			t.Fatalf("check cancelled dedupe key: %v", err)
		}
		requireEqual(t, prodKey, false)
		anyKey, err := s.HasDeliveryDedupeKey(ctx, ws, byChannel["ch_any"].DedupeKey)
		if err != nil {
			t.Fatalf("check delivered dedupe key: %v", err)
		}
		requireEqual(t, anyKey, true)
		requireEqual(t, fresh.DeliveryState["ch_any"].Triggered, true)

		if _, err := s.SetHostTags(ctx, ws, host.ID, map[string]string{"env": "prod"}, fixed.Add(3*time.Second)); err != nil {
			t.Fatalf("restore host tags: %v", err)
		}
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after restore: %v", err)
		}
		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch restored trigger: %v", err)
		}
		retriggered := claimRoutingItems(t, s, fixed.Add(4*time.Second), 1)
		requireEqual(t, routingCasePayload(t, retriggered[0]).ChannelID, "ch_prod")
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, retriggered[0])
		if err != nil || cancelled {
			t.Fatalf("deliver restored trigger = %v, %v; want false, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 2)
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get final case: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_prod"].Triggered, true)
	})

	t.Run("narrowing selector cancels pending trigger", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := models.AlertChannel{ID: "ch_narrow", MinSeverity: models.SeverityHigh, RouteOptions: models.RouteOptions{Categories: []models.FindingCategory{models.CategoryCVE}}}
		finding := routingFinding(models.SeverityHigh, models.CategoryCVE, "fnd_narrow", "fp-narrow")
		s, r, host, c, fixed := newSQLiteRoutingStore(t, srv.URL, []models.AlertChannel{ch}, []models.Finding{finding}, nil, "host_narrow", "case_narrow")
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		item := claimRoutingItems(t, s, fixed.Add(time.Second), 1)[0]
		cur, err := s.GetAlertChannel(ctx, ws, "ch_narrow")
		if err != nil {
			t.Fatalf("get channel: %v", err)
		}
		cur.Categories = []models.FindingCategory{models.CategoryRuntime}
		if err := s.UpsertAlertChannel(ctx, *cur); err != nil {
			t.Fatalf("narrow channel: %v", err)
		}
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
		if err != nil || !cancelled {
			t.Fatalf("cancel narrow trigger = %v, %v; want true, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 0)
		fresh, err := s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_narrow"].DesiredAction, "")
		hasKey, err := s.HasDeliveryDedupeKey(ctx, ws, item.DedupeKey)
		if err != nil {
			t.Fatalf("check dedupe key: %v", err)
		}
		requireEqual(t, hasKey, false)

		cur, err = s.GetAlertChannel(ctx, ws, "ch_narrow")
		if err != nil {
			t.Fatalf("get channel after narrow: %v", err)
		}
		cur.Categories = []models.FindingCategory{models.CategoryCVE}
		if err := s.UpsertAlertChannel(ctx, *cur); err != nil {
			t.Fatalf("restore channel: %v", err)
		}
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after restore: %v", err)
		}
		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch restored trigger: %v", err)
		}
		retriggered := claimRoutingItems(t, s, fixed.Add(2*time.Second), 1)
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, retriggered[0])
		if err != nil || cancelled {
			t.Fatalf("deliver restored trigger = %v, %v; want false, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 1)
	})

	t.Run("suppressing finding cancels pending trigger", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := models.AlertChannel{ID: "ch_suppress", MinSeverity: models.SeverityHigh}
		finding := routingFinding(models.SeverityHigh, models.CategoryCVE, "fnd_suppress", "fp-suppress")
		s, r, host, c, fixed := newSQLiteRoutingStore(t, srv.URL, []models.AlertChannel{ch}, []models.Finding{finding}, nil, "host_suppress", "case_suppress")
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		item := claimRoutingItems(t, s, fixed.Add(time.Second), 1)[0]
		if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, Fingerprint: finding.Fingerprint, Reason: "test", CreatedBy: "tester"}); err != nil {
			t.Fatalf("suppress finding: %v", err)
		}
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
		if err != nil || !cancelled {
			t.Fatalf("cancel suppressed trigger = %v, %v; want true, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 0)
		fresh, err := s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_suppress"].DesiredAction, "")
		hasKey, err := s.HasDeliveryDedupeKey(ctx, ws, item.DedupeKey)
		if err != nil {
			t.Fatalf("check dedupe key: %v", err)
		}
		requireEqual(t, hasKey, false)

		if err := s.DeleteSuppressionByFingerprint(ctx, ws, finding.Fingerprint); err != nil {
			t.Fatalf("unsuppress finding: %v", err)
		}
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after unsuppress: %v", err)
		}
		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch unsuppressed trigger: %v", err)
		}
		retriggered := claimRoutingItems(t, s, fixed.Add(2*time.Second), 1)
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, retriggered[0])
		if err != nil || cancelled {
			t.Fatalf("deliver unsuppressed trigger = %v, %v; want false, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 1)
	})

	t.Run("selector changes preserve attempt and ack resolve delivery", func(t *testing.T) {
		srv, requests := newFailingThenRecordingServer(t, 1)
		ch := models.AlertChannel{
			ID: "ch_attempt", MinSeverity: models.SeverityHigh,
			RouteOptions: models.RouteOptions{
				HostTags:   map[string]string{"env": "prod"},
				Categories: []models.FindingCategory{models.CategoryCVE},
			},
		}
		finding := routingFinding(models.SeverityHigh, models.CategoryCVE, "fnd_attempt", "fp-attempt")
		s, r, host, c, fixed := newSQLiteRoutingStore(t, srv.URL, []models.AlertChannel{ch}, []models.Finding{finding}, map[string]string{"env": "prod"}, "host_attempt", "case_attempt")
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		item := claimRoutingItems(t, s, fixed.Add(time.Second), 1)[0]
		if err := r.DeliverOutboxItem(ctx, item); err == nil {
			t.Fatal("expected first trigger delivery failure")
		}
		requireEqual(t, len(requests()), 1)
		fresh, err := s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_attempt"].TriggerAttempted, true)
		requireEqual(t, fresh.DeliveryState["ch_attempt"].Triggered, false)

		if _, err := s.SetHostTags(ctx, ws, host.ID, map[string]string{"env": "dev"}, fixed.Add(2*time.Second)); err != nil {
			t.Fatalf("retag host: %v", err)
		}
		cur, err := s.GetAlertChannel(ctx, ws, "ch_attempt")
		if err != nil {
			t.Fatalf("get channel: %v", err)
		}
		cur.Categories = []models.FindingCategory{models.CategoryRuntime}
		if err := s.UpsertAlertChannel(ctx, *cur); err != nil {
			t.Fatalf("narrow channel: %v", err)
		}
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
		if err != nil || !cancelled {
			t.Fatalf("cancel attempted trigger = %v, %v; want true, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 1)
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after cancel: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_attempt"].TriggerAttempted, true)
		requireEqual(t, fresh.DeliveryState["ch_attempt"].Triggered, false)
		requireEqual(t, fresh.DeliveryState["ch_attempt"].DesiredAction, "")
		if fresh.DeliveryState["ch_attempt"].DedupKey == "" {
			t.Fatal("cancel cleared dedup key")
		}

		cur, err = s.GetAlertChannel(ctx, ws, "ch_attempt")
		if err != nil {
			t.Fatalf("get channel for retry: %v", err)
		}
		cur.Categories = []models.FindingCategory{models.CategoryCVE}
		if err := s.UpsertAlertChannel(ctx, *cur); err != nil {
			t.Fatalf("restore channel: %v", err)
		}
		if _, err := s.SetHostTags(ctx, ws, host.ID, map[string]string{"env": "prod"}, fixed.Add(3*time.Second)); err != nil {
			t.Fatalf("restore host tags: %v", err)
		}
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case for retry: %v", err)
		}
		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch retry trigger: %v", err)
		}
		retryItems := claimRoutingItems(t, s, fixed.Add(3*time.Second), 1)
		if err := r.DeliverOutboxItem(ctx, retryItems[0]); err != nil {
			t.Fatalf("deliver retry trigger: %v", err)
		}
		requireEqual(t, len(requests()), 2)
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after retry trigger: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_attempt"].Triggered, true)

		cur, err = s.GetAlertChannel(ctx, ws, "ch_attempt")
		if err != nil {
			t.Fatalf("get channel after retry: %v", err)
		}
		cur.Categories = []models.FindingCategory{models.CategoryRuntime}
		if err := s.UpsertAlertChannel(ctx, *cur); err != nil {
			t.Fatalf("narrow channel after retry: %v", err)
		}
		if _, err := s.SetHostTags(ctx, ws, host.ID, map[string]string{"env": "dev"}, fixed.Add(4*time.Second)); err != nil {
			t.Fatalf("retag host after retry: %v", err)
		}
		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionAcknowledge, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch ack after retry: %v", err)
		}
		ackItems := claimRoutingItems(t, s, fixed.Add(4*time.Second), 1)
		if err := r.DeliverOutboxItem(ctx, ackItems[0]); err != nil {
			t.Fatalf("deliver ack after retry: %v", err)
		}
		requireEqual(t, len(requests()), 3)
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after ack: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_attempt"].Acknowledged, true)

		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionResolve, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch resolve after retry: %v", err)
		}
		resolveItems := claimRoutingItems(t, s, fixed.Add(5*time.Second), 1)
		if err := r.DeliverOutboxItem(ctx, resolveItems[0]); err != nil {
			t.Fatalf("deliver resolve after retry: %v", err)
		}
		requireEqual(t, len(requests()), 4)
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after resolve: %v", err)
		}
		requireEqual(t, fresh.DeliveryState["ch_attempt"].Resolved, true)
	})

	t.Run("triggered delivery and ack resolve survive selector changes", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := models.AlertChannel{
			ID: "ch_triggered", MinSeverity: models.SeverityHigh,
			RouteOptions: models.RouteOptions{
				HostTags:   map[string]string{"env": "prod"},
				Categories: []models.FindingCategory{models.CategoryCVE},
			},
		}
		finding := routingFinding(models.SeverityHigh, models.CategoryCVE, "fnd_triggered", "fp-triggered")
		s, r, host, c, fixed := newSQLiteRoutingStore(t, srv.URL, []models.AlertChannel{ch}, []models.Finding{finding}, map[string]string{"env": "prod"}, "host_triggered", "case_triggered")
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		triggerItem := claimRoutingItems(t, s, fixed.Add(time.Second), 1)[0]
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, triggerItem)
		if err != nil || cancelled {
			t.Fatalf("deliver trigger = %v, %v; want false, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 1)
		fresh, err := s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case: %v", err)
		}
		state := fresh.DeliveryState["ch_triggered"]
		requireEqual(t, state.Triggered, true)
		requireEqual(t, state.TriggerAttempted, true)

		if _, err := s.SetHostTags(ctx, ws, host.ID, map[string]string{"env": "dev"}, fixed.Add(2*time.Second)); err != nil {
			t.Fatalf("retag host: %v", err)
		}
		cur, err := s.GetAlertChannel(ctx, ws, "ch_triggered")
		if err != nil {
			t.Fatalf("get channel: %v", err)
		}
		cur.Categories = []models.FindingCategory{models.CategoryRuntime}
		if err := s.UpsertAlertChannel(ctx, *cur); err != nil {
			t.Fatalf("narrow channel: %v", err)
		}

		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionAcknowledge, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch ack: %v", err)
		}
		ackItems := claimRoutingItems(t, s, fixed.Add(3*time.Second), 1)
		requireEqual(t, routingCasePayload(t, ackItems[0]).Action, CaseAlertActionAcknowledge)
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, ackItems[0])
		if err != nil || cancelled {
			t.Fatalf("deliver ack = %v, %v; want false, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 2)
		var ackPayload AlertPayload
		if err := json.Unmarshal(requests()[1].body, &ackPayload); err != nil {
			t.Fatalf("decode ack payload: %v", err)
		}
		requireEqual(t, ackPayload.EventAction, CaseAlertActionAcknowledge)
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after ack: %v", err)
		}
		state = fresh.DeliveryState["ch_triggered"]
		requireEqual(t, state.Acknowledged, true)
		requireEqual(t, state.Triggered, true)
		requireEqual(t, state.TriggerAttempted, true)

		if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionResolve, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch resolve: %v", err)
		}
		resolveItems := claimRoutingItems(t, s, fixed.Add(4*time.Second), 1)
		requireEqual(t, routingCasePayload(t, resolveItems[0]).Action, CaseAlertActionResolve)
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, resolveItems[0])
		if err != nil || cancelled {
			t.Fatalf("deliver resolve = %v, %v; want false, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 3)
		var resolvePayload AlertPayload
		if err := json.Unmarshal(requests()[2].body, &resolvePayload); err != nil {
			t.Fatalf("decode resolve payload: %v", err)
		}
		requireEqual(t, resolvePayload.EventAction, CaseAlertActionResolve)
		fresh, err = s.GetCase(ctx, ws, c.ID)
		if err != nil {
			t.Fatalf("get case after resolve: %v", err)
		}
		state = fresh.DeliveryState["ch_triggered"]
		requireEqual(t, state.Resolved, true)
		requireEqual(t, state.Triggered, true)
		requireEqual(t, state.TriggerAttempted, true)
	})
}

func TestPerTargetTimeoutBoundsSlowDelivery(t *testing.T) {
	t.Parallel()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-done:
		case <-time.After(4 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(done) })
	timeoutSec := 1
	ch := webhookChannel("ch_slow", srv, "")
	ch.TimeoutSeconds = &timeoutSec
	r := NewRouter(newFakeStore(ch), nil)
	finding := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_slow", "fp-slow")
	start := time.Now()
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "")
	elapsed := time.Since(start)
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	if elapsed < 500*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("slow delivery elapsed %v, want bounded by timeout", elapsed)
	}
}

func TestWebhookPayloadModeCompactAndStandard(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	secretValue := strings.Repeat("k", 32)
	makeFinding := func() models.Finding {
		f := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_payload", "fp-payload")
		f.Description = "verbose description"
		f.Remediation = "remediate it"
		f.RemediationCmd = "echo fix"
		f.Controls = []string{"CIS-1"}
		f.ToxicFactors = []string{"factor-a"}
		f.RuleID = "rule-payload"
		return f
	}

	t.Run("compact omits verbose fields and signs body", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := models.AlertChannel{
			ID: "ch_compact", WorkspaceID: models.DefaultWorkspaceID, Name: "compact",
			Type: models.AlertChannelWebhook, Enabled: true,
			RouteOptions: models.RouteOptions{PayloadMode: "compact"},
			Config:       map[string]string{"url": srv.URL, "secret": secretValue},
		}
		r := NewRouter(newFakeStore(ch), nil)
		r.now = func() time.Time { return fixed }
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{makeFinding()}, testPolicy(), "https://vulnfrog.example")
		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "sent")
		reqs := requests()
		requireEqual(t, len(reqs), 1)
		routingSignature(t, secretValue, reqs[0])
		var got map[string]any
		if err := json.Unmarshal(reqs[0].body, &got); err != nil {
			t.Fatalf("decode compact payload: %v", err)
		}
		for _, key := range []string{"description", "remediation", "remediation_cmd", "controls", "toxic_factors"} {
			if _, ok := got[key]; ok {
				t.Fatalf("compact payload included %q", key)
			}
		}
		for _, key := range []string{"workspace_id", "host_id", "hostname", "fingerprint", "title", "url", "severity", "category", "rule_id", "sent_at"} {
			if _, ok := got[key]; !ok {
				t.Fatalf("compact payload missing %q", key)
			}
		}
		requireEqual(t, routingStringField(t, got, "severity"), "high")
		requireEqual(t, routingStringField(t, got, "fingerprint"), "fp-payload")
		requireEqual(t, routingStringField(t, got, "category"), "exposure")
		requireEqual(t, routingStringField(t, got, "url"), "https://vulnfrog.example/findings/fnd_payload")
	})

	t.Run("standard payload unchanged", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := models.AlertChannel{
			ID: "ch_standard", WorkspaceID: models.DefaultWorkspaceID, Name: "standard",
			Type: models.AlertChannelWebhook, Enabled: true,
			Config: map[string]string{"url": srv.URL, "secret": secretValue},
		}
		r := NewRouter(newFakeStore(ch), nil)
		r.now = func() time.Time { return fixed }
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{makeFinding()}, testPolicy(), "https://vulnfrog.example")
		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "sent")
		reqs := requests()
		requireEqual(t, len(reqs), 1)
		routingSignature(t, secretValue, reqs[0])
		want := `{"workspace_id":"ws_default","host_id":"host_1","hostname":"web-01","fingerprint":"fp-payload","title":"Finding fnd_payload","description":"verbose description","remediation":"remediate it","url":"https://vulnfrog.example/findings/fnd_payload","severity":"high","category":"exposure","toxic_factors":["factor-a"],"rule_id":"rule-payload","controls":["CIS-1"],"remediation_cmd":"echo fix","sent_at":"2026-12-22T12:00:00Z"}`
		requireEqual(t, string(reqs[0].body), want)
	})
}

func TestTestChannelBypassesRoutingFilters(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	secretValue := strings.Repeat("t", 32)
	cooldown := 60
	ch := models.AlertChannel{
		ID: "ch_test_bypass", WorkspaceID: models.DefaultWorkspaceID, Name: "test",
		Type: models.AlertChannelWebhook, Enabled: true, MinSeverity: models.SeverityCritical,
		CooldownMinutes: &cooldown,
		RouteOptions: models.RouteOptions{
			HostTags:    map[string]string{"env": "prod"},
			Categories:  []models.FindingCategory{models.CategoryCVE},
			PayloadMode: "compact",
		},
		Config: map[string]string{"url": srv.URL, "secret": secretValue},
	}
	st := newFakeStore(ch)
	st.lastSent[ch.ID+"|test:"+ch.ID] = fixed
	st.storms = map[string]*fakeStormState{
		ch.ID: {bucketMs: fixed.UnixMilli(), count: 20, pausedUntil: fixed.Add(time.Hour).UnixMilli()},
	}
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	if err := r.TestChannel(context.Background(), models.DefaultWorkspaceID, ch, "https://vulnfrog.example"); err != nil {
		t.Fatalf("test channel: %v", err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	routingSignature(t, secretValue, reqs[0])
	var got map[string]any
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode test payload: %v", err)
	}
	if _, ok := got["description"]; ok {
		t.Fatal("test channel did not honor compact payload mode")
	}
	requireEqual(t, routingStringField(t, got, "fingerprint"), "test:"+ch.ID)
	storms := routingFakeStormSnapshot(st)
	requireEqual(t, storms[ch.ID].count, 20)
	requireEqual(t, len(st.events), 1)
	requireEqual(t, st.events[0].Status, "sent")

	badURL := ch
	badURL.Config = map[string]string{"url": "http://169.254.169.254/latest/meta-data/"}
	if err := r.TestChannel(context.Background(), models.DefaultWorkspaceID, badURL, "https://vulnfrog.example"); err == nil {
		t.Fatal("test channel should still enforce egress policy")
	}
	masked := ch
	masked.Config = map[string]string{"url": srv.URL, "secret": secret.Masked}
	if err := r.TestChannel(context.Background(), models.DefaultWorkspaceID, masked, "https://vulnfrog.example"); err == nil {
		t.Fatal("test channel should still reject unresolved masked secret")
	}
	requireEqual(t, len(requests()), 1)
}

type routingPolicyErrorStore struct {
	*fakeStore
}

func (routingPolicyErrorStore) GetPolicy(context.Context, string) (*models.Policy, error) {
	return nil, errors.New("policy lookup failed")
}

func TestPolicyLookupFailurePropagates(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("direct alert retry", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_policy", srv, "")
		st := newFakeStore(ch)
		r := NewRouter(routingPolicyErrorStore{fakeStore: st}, nil)
		r.now = func() time.Time { return fixed }
		data, err := json.Marshal(AlertOutboxPayload{
			ChannelID: ch.ID, HostID: "host_1",
			Payload: AlertPayload{
				WorkspaceID: ws, HostID: "host_1", Hostname: "web-01",
				Fingerprint: "fp-policy", Title: "Queued alert", Severity: models.SeverityHigh, SentAt: fixed,
			},
		})
		if err != nil {
			t.Fatalf("marshal alert payload: %v", err)
		}
		err = r.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
			WorkspaceID: ws, Kind: models.DeliveryKindAlert, PayloadJSON: string(data),
		})
		if err == nil {
			t.Fatal("expected policy lookup failure for direct alert retry")
		}
		requireEqual(t, len(requests()), 0)
	})

	t.Run("case trigger delivery", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_policy_case", srv, "")
		st := newFakeStore(ch)
		c := testCase("case_policy")
		st.cases = map[string]models.Case{c.ID: c}
		st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
		r := NewRouter(routingPolicyErrorStore{fakeStore: st}, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEvent(ctx, ws, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		if len(st.outbox) != 1 {
			t.Fatalf("outbox items = %d, want 1", len(st.outbox))
		}
		err := r.DeliverOutboxItem(ctx, st.outbox[0])
		if err == nil {
			t.Fatal("expected policy lookup failure for case trigger delivery")
		}
		requireEqual(t, len(requests()), 0)
	})
}

func TestOfflineHostRecoveryCancelsQueuedAlert(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("recovered host cancels leased delivery", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_offline_recover", srv, models.SeverityHigh)
		st := newFakeStore(ch)
		hostID := "host_offline_recover"
		st.hosts = map[string]models.Host{
			hostID: {ID: hostID, WorkspaceID: ws, Hostname: "recovered", Status: models.HostStatusOnline},
		}
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		data, err := json.Marshal(AlertOutboxPayload{
			ChannelID: ch.ID, HostID: hostID,
			Payload: AlertPayload{
				WorkspaceID: ws, HostID: hostID, Hostname: "down-host",
				Fingerprint: "host-offline:" + hostID, Title: "Host offline: down-host",
				Severity: models.SeverityHigh, SentAt: fixed,
			},
		})
		if err != nil {
			t.Fatalf("marshal offline payload: %v", err)
		}
		item := models.DeliveryOutboxItem{
			ID: "dlv_offline_recover", WorkspaceID: ws, Kind: models.DeliveryKindAlert,
			Status: models.DeliveryStatusLeased, Attempts: 1, PayloadJSON: string(data),
		}
		st.outbox = []models.DeliveryOutboxItem{item}
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
		if err != nil || !cancelled {
			t.Fatalf("deliver recovered host alert = %v, %v; want true, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 0)
		requireEqual(t, len(routingFakeOutboxSnapshot(st)), 0)
	})

	t.Run("offline host sends with live hostname", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_offline_send", srv, models.SeverityHigh)
		st := newFakeStore(ch)
		hostID := "host_offline_send"
		st.hosts = map[string]models.Host{
			hostID: {ID: hostID, WorkspaceID: ws, Hostname: "live-offline", Status: models.HostStatusOffline},
		}
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		data, err := json.Marshal(AlertOutboxPayload{
			ChannelID: ch.ID, HostID: hostID,
			Payload: AlertPayload{
				WorkspaceID: ws, HostID: hostID, Hostname: "stale-host",
				Fingerprint: "host-offline:" + hostID, Title: "Host offline",
				Severity: models.SeverityHigh, SentAt: fixed,
			},
		})
		if err != nil {
			t.Fatalf("marshal offline payload: %v", err)
		}
		err = r.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
			WorkspaceID: ws, Kind: models.DeliveryKindAlert, PayloadJSON: string(data),
		})
		if err != nil {
			t.Fatalf("deliver offline host alert: %v", err)
		}
		reqs := requests()
		requireEqual(t, len(reqs), 1)
		var got AlertPayload
		if err := json.Unmarshal(reqs[0].body, &got); err != nil {
			t.Fatalf("decode offline payload: %v", err)
		}
		requireEqual(t, got.Hostname, "live-offline")
		requireEqual(t, got.Title, "Host offline: live-offline")
		requireEqual(t, got.Description, "live-offline has stopped sending heartbeats.")
	})
}

func TestCaseTriggerRefreshesSeverityAndDescriptionFromLiveFindings(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	const baseURL = "https://vulnfrog.example"
	ctx := context.Background()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{ID: "ch_live_sev", MinSeverity: models.SeverityHigh}
	critical := routingFinding(models.SeverityCritical, models.CategoryCVE, "fnd_live_crit", "fp-live-crit")
	high := routingFinding(models.SeverityHigh, models.CategoryCVE, "fnd_live_high", "fp-live-high")
	s, r, host, c, fixed := newSQLiteRoutingStore(t, srv.URL, []models.AlertChannel{ch}, []models.Finding{critical, high}, nil, "host_live_sev", "case_live_sev")
	if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
		t.Fatalf("dispatch trigger: %v", err)
	}
	item := claimRoutingItems(t, s, fixed.Add(time.Second), 1)[0]
	requireEqual(t, routingCasePayload(t, item).Severity, models.SeverityCritical)
	if err := s.UpsertSuppression(ctx, models.Suppression{WorkspaceID: ws, Fingerprint: critical.Fingerprint, Reason: "test", CreatedBy: "tester"}); err != nil {
		t.Fatalf("suppress critical finding: %v", err)
	}
	cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
	if err != nil || cancelled {
		t.Fatalf("deliver refreshed trigger = %v, %v; want false, nil", cancelled, err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got AlertPayload
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode trigger payload: %v", err)
	}
	requireEqual(t, got.Severity, models.SeverityHigh)
	if !strings.Contains(got.Description, "severity high") {
		t.Fatalf("description %q did not refresh severity", got.Description)
	}
	if strings.Contains(got.Description, "critical") {
		t.Fatalf("description %q retained stale severity", got.Description)
	}
}

func TestLegacyEscalationWithoutFindingIDsCancels(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	srv, requests := newRecorder(t)
	ch := webhookChannel("ch_legacy_esc", srv, "")
	st := newFakeStore(ch)
	c := testCase("case_legacy_esc")
	original := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_legacy_orig", "fp_legacy_orig")
	st.cases = map[string]models.Case{c.ID: c}
	st.findings = map[string]models.Finding{original.ID: original}
	st.caseFindings = map[string][]models.CaseFinding{
		c.ID: {{WorkspaceID: ws, CaseID: c.ID, FindingID: original.ID, Active: true}},
	}
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	if err := r.DispatchCaseEscalation(ctx, ws, testHost(), c, []models.Finding{original}, testPolicy(), ""); err != nil {
		t.Fatalf("dispatch escalation: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)
	item := st.outbox[0]
	queued := routingCasePayload(t, item)
	queued.EscalationFindingIDs = nil
	raw, err := json.Marshal(queued)
	if err != nil {
		t.Fatalf("marshal legacy escalation: %v", err)
	}
	item.PayloadJSON = string(raw)
	item.ID, item.Status, item.Attempts = "dlv_legacy_esc", models.DeliveryStatusLeased, 1
	st.mu.Lock()
	st.outbox[0] = item
	st.mu.Unlock()
	cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
	if err != nil || !cancelled {
		t.Fatalf("deliver legacy escalation = %v, %v; want true, nil", cancelled, err)
	}
	requireEqual(t, len(requests()), 0)
	requireEqual(t, len(routingFakeOutboxSnapshot(st)), 0)
}

func TestFindingAlertRetryRebuildsMutableFields(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	srv, requests := newRecorder(t)
	ch := webhookChannel("ch_finding_retry", srv, "")
	st := newFakeStore(ch)
	hostID := "host_finding_retry"
	st.hosts = map[string]models.Host{
		hostID: {ID: hostID, WorkspaceID: ws, Hostname: "live-host", Status: models.HostStatusOnline},
	}
	live := routingFinding(models.SeverityCritical, models.CategoryRuntime, "fnd_retry_live", "fp_retry_live")
	live.WorkspaceID = ws
	live.HostID = hostID
	live.Hostname = "finding-host"
	live.Title = "Live title"
	live.Description = "Live description"
	live.Remediation = "Live remediation"
	live.RemediationCmd = "live-cmd"
	live.RuleID = "live-rule"
	live.Controls = []string{"CIS-9.1"}
	live.ToxicFactors = []string{"kev", "exposed"}
	st.findings = map[string]models.Finding{live.ID: live}
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	data, err := json.Marshal(AlertOutboxPayload{
		ChannelID: ch.ID, HostID: hostID, FindingID: live.ID,
		Payload: AlertPayload{
			WorkspaceID: ws, HostID: hostID, Hostname: "stale-host", Fingerprint: "fp_retry_live",
			Title: "Stale title", Description: "Stale description", Remediation: "Stale remediation",
			RemediationCmd: "stale-cmd", URL: "https://vulnfrog.example/findings/" + live.ID,
			Severity: models.SeverityLow, Category: models.CategoryExposure,
			ToxicFactors: []string{"stale"}, RuleID: "stale-rule", Controls: []string{"STALE"},
			SentAt: fixed,
		},
	})
	if err != nil {
		t.Fatalf("marshal finding retry: %v", err)
	}
	if err := r.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{WorkspaceID: ws, Kind: models.DeliveryKindAlert, PayloadJSON: string(data)}); err != nil {
		t.Fatalf("deliver finding retry: %v", err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got AlertPayload
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode finding retry: %v", err)
	}
	requireEqual(t, got.Hostname, "finding-host")
	requireEqual(t, got.Title, "Live title")
	requireEqual(t, got.Description, "Live description")
	requireEqual(t, got.Remediation, "Live remediation")
	requireEqual(t, got.RemediationCmd, "live-cmd")
	requireEqual(t, got.Category, models.CategoryRuntime)
	requireEqual(t, got.Severity, models.SeverityCritical)
	requireEqual(t, got.RuleID, "live-rule")
	requireEqual(t, len(got.Controls), 1)
	requireEqual(t, got.Controls[0], "CIS-9.1")
	requireEqual(t, len(got.ToxicFactors), 2)
	requireEqual(t, got.ToxicFactors[0], "kev")
	requireEqual(t, got.WorkspaceID, ws)
	requireEqual(t, got.HostID, hostID)
	requireEqual(t, got.Fingerprint, "fp_retry_live")
	requireEqual(t, got.URL, "https://vulnfrog.example/findings/"+live.ID)
	requireEqual(t, got.SentAt, fixed)
}

func TestUnsendableAlertsCancelInsteadOfReportingDelivered(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		action  string
		enabled bool
		missing bool
	}{
		{"ack disabled channel", CaseAlertActionAcknowledge, false, false},
		{"resolve disabled channel", CaseAlertActionResolve, false, false},
		{"ack missing channel", CaseAlertActionAcknowledge, true, true},
		{"resolve missing channel", CaseAlertActionResolve, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, requests := newRecorder(t)
			ch := webhookChannel("ch_unsent", srv, "")
			ch.Enabled = tc.enabled
			st := newFakeStore()
			if !tc.missing {
				st.channels = []models.AlertChannel{ch}
			}
			c := testCase("case_unsent")
			c.DeliveryState = map[string]models.CaseChannelDeliveryState{
				ch.ID: {Triggered: true, DedupKey: CasePagerDutyDedupKey(ws, ch.ID, c.ID, c.Episode)},
			}
			st.cases = map[string]models.Case{c.ID: c}
			payload := buildCaseAlertPayload(ws, testHost(), c, ch.ID, tc.action, "")
			item, err := newCaseAlertOutboxItem(ws, caseAlertOutboxDedupeKey(ch.ID, c.ID, c.Episode, tc.action), payload, fixed)
			if err != nil {
				t.Fatalf("build item: %v", err)
			}
			item.ID, item.Status, item.Attempts = "dlv_unsent", models.DeliveryStatusLeased, 1
			st.outbox = []models.DeliveryOutboxItem{item}
			r := NewRouter(st, nil)
			r.now = func() time.Time { return fixed }
			cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
			if err != nil || !cancelled {
				t.Fatalf("deliver %s = %v, %v; want true, nil", tc.action, cancelled, err)
			}
			requireEqual(t, len(requests()), 0)
			requireEqual(t, len(routingFakeOutboxSnapshot(st)), 0)
		})
	}

	t.Run("direct alert empty channel", func(t *testing.T) {
		_, requests := newRecorder(t)
		st := newFakeStore()
		data, err := json.Marshal(AlertOutboxPayload{
			ChannelID: "  ", HostID: "host_1",
			Payload: AlertPayload{WorkspaceID: ws, HostID: "host_1", Fingerprint: "fp-empty-channel", Severity: models.SeverityHigh, SentAt: fixed},
		})
		if err != nil {
			t.Fatalf("marshal direct alert: %v", err)
		}
		item := models.DeliveryOutboxItem{
			ID: "dlv_empty_channel", WorkspaceID: ws, Kind: models.DeliveryKindAlert,
			Status: models.DeliveryStatusLeased, Attempts: 1, PayloadJSON: string(data),
		}
		st.outbox = []models.DeliveryOutboxItem{item}
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
		if !errors.Is(err, ErrInvalidAlertPayload) || cancelled {
			t.Fatalf("deliver empty channel alert = %v, %v; want false, ErrInvalidAlertPayload", cancelled, err)
		}
		requireEqual(t, len(requests()), 0)

		caseData, err := json.Marshal(CaseAlertOutboxPayload{CaseID: "case_empty_ch", ChannelID: " ", Action: CaseAlertActionTrigger})
		if err != nil {
			t.Fatalf("marshal case alert: %v", err)
		}
		caseItem := models.DeliveryOutboxItem{
			ID: "dlv_empty_case_channel", WorkspaceID: ws, Kind: models.DeliveryKindCaseAlert,
			Status: models.DeliveryStatusLeased, Attempts: 1, PayloadJSON: string(caseData),
		}
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, caseItem)
		if !errors.Is(err, ErrInvalidAlertPayload) || cancelled {
			t.Fatalf("deliver empty channel case alert = %v, %v; want false, ErrInvalidAlertPayload", cancelled, err)
		}
		caseData2, err := json.Marshal(CaseAlertOutboxPayload{CaseID: " ", ChannelID: "ch_valid", Action: CaseAlertActionTrigger})
		if err != nil {
			t.Fatalf("marshal empty case alert: %v", err)
		}
		caseItem.ID, caseItem.PayloadJSON = "dlv_empty_case_id", string(caseData2)
		cancelled, err = r.DeliverOutboxItemWithOutcome(ctx, caseItem)
		if !errors.Is(err, ErrInvalidAlertPayload) || cancelled {
			t.Fatalf("deliver empty case_id case alert = %v, %v; want false, ErrInvalidAlertPayload", cancelled, err)
		}
		requireEqual(t, len(requests()), 0)
	})
}

func TestQueuedEscalationIntersectsOriginalMembers(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("drops findings added after queue", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_esc_intersect", srv, "")
		st := newFakeStore(ch)
		c := testCase("case_esc_intersect")
		original := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_esc_orig", "fp_esc_orig")
		st.cases = map[string]models.Case{c.ID: c}
		st.findings = map[string]models.Finding{original.ID: original}
		st.caseFindings = map[string][]models.CaseFinding{
			c.ID: {{WorkspaceID: ws, CaseID: c.ID, FindingID: original.ID, Active: true}},
		}
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEscalation(ctx, ws, testHost(), c, []models.Finding{original}, testPolicy(), "https://vulnfrog.example"); err != nil {
			t.Fatalf("dispatch escalation: %v", err)
		}
		requireEqual(t, len(st.outbox), 1)
		var queued CaseAlertOutboxPayload
		if err := json.Unmarshal([]byte(st.outbox[0].PayloadJSON), &queued); err != nil {
			t.Fatalf("decode escalation payload: %v", err)
		}
		requireEqual(t, len(queued.EscalationFindingIDs), 1)
		requireEqual(t, queued.EscalationFindingIDs[0], original.ID)

		added := routingFinding(models.SeverityCritical, models.CategoryExposure, "fnd_esc_added", "fp_esc_added")
		st.mu.Lock()
		st.findings[added.ID] = added
		st.caseFindings[c.ID] = append(st.caseFindings[c.ID], models.CaseFinding{WorkspaceID: ws, CaseID: c.ID, FindingID: added.ID, Active: true})
		st.mu.Unlock()
		if err := r.DeliverOutboxItem(ctx, st.outbox[0]); err != nil {
			t.Fatalf("deliver escalation: %v", err)
		}
		reqs := requests()
		requireEqual(t, len(reqs), 1)
		var got AlertPayload
		if err := json.Unmarshal(reqs[0].body, &got); err != nil {
			t.Fatalf("decode escalation request: %v", err)
		}
		requireEqual(t, got.Severity, models.SeverityHigh)
		requireContains(t, got.Description, "1 open finding(s)")
	})

	t.Run("cancels when original members are no longer open", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_esc_cancel", srv, "")
		st := newFakeStore(ch)
		c := testCase("case_esc_cancel")
		original := routingFinding(models.SeverityHigh, models.CategoryExposure, "fnd_esc_cancel_orig", "fp_esc_cancel_orig")
		st.cases = map[string]models.Case{c.ID: c}
		st.findings = map[string]models.Finding{original.ID: original}
		st.caseFindings = map[string][]models.CaseFinding{
			c.ID: {{WorkspaceID: ws, CaseID: c.ID, FindingID: original.ID, Active: true}},
		}
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEscalation(ctx, ws, testHost(), c, []models.Finding{original}, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch escalation: %v", err)
		}
		requireEqual(t, len(st.outbox), 1)
		item := st.outbox[0]
		item.ID, item.Status, item.Attempts = "dlv_esc_cancel", models.DeliveryStatusLeased, 1
		added := routingFinding(models.SeverityCritical, models.CategoryExposure, "fnd_esc_cancel_added", "fp_esc_cancel_added")
		st.mu.Lock()
		st.outbox[0] = item
		closed := st.findings[original.ID]
		closed.Status = models.FindingStatusSuppressed
		st.findings[original.ID] = closed
		st.findings[added.ID] = added
		st.caseFindings[c.ID] = append(st.caseFindings[c.ID], models.CaseFinding{WorkspaceID: ws, CaseID: c.ID, FindingID: added.ID, Active: true})
		st.mu.Unlock()
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
		if err != nil || !cancelled {
			t.Fatalf("deliver stale escalation = %v, %v; want true, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 0)
		requireEqual(t, len(routingFakeOutboxSnapshot(st)), 0)
	})
}

func TestAcceptedRiskTriggerCancelsAndResolveStillDelivers(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("queued trigger cancels", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := webhookChannel("ch_accepted_risk", srv, "")
		st := newFakeStore(ch)
		c := testCase("case_accepted_risk")
		st.cases = map[string]models.Case{c.ID: c}
		st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEvent(ctx, ws, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		requireEqual(t, len(st.outbox), 1)
		item := st.outbox[0]
		item.ID, item.Status, item.Attempts = "dlv_accepted_risk", models.DeliveryStatusLeased, 1
		st.mu.Lock()
		st.outbox[0] = item
		cur := st.cases[c.ID]
		cur.State = models.CaseStateAcceptedRisk
		st.cases[c.ID] = cur
		st.mu.Unlock()
		cancelled, err := r.DeliverOutboxItemWithOutcome(ctx, item)
		if err != nil || !cancelled {
			t.Fatalf("deliver accepted risk trigger = %v, %v; want true, nil", cancelled, err)
		}
		requireEqual(t, len(requests()), 0)
		requireEqual(t, len(routingFakeOutboxSnapshot(st)), 0)
	})

	for _, action := range []string{CaseAlertActionAcknowledge, CaseAlertActionResolve} {
		t.Run(action+" bypasses accepted risk", func(t *testing.T) {
			srv, requests := newRecorder(t)
			ch := webhookChannel("ch_risk_"+action, srv, "")
			st := newFakeStore(ch)
			c := testCase("case_risk_" + action)
			c.State = models.CaseStateAcceptedRisk
			c.DeliveryState = map[string]models.CaseChannelDeliveryState{
				ch.ID: {Triggered: true, DedupKey: CasePagerDutyDedupKey(ws, ch.ID, c.ID, c.Episode)},
			}
			st.cases = map[string]models.Case{c.ID: c}
			r := NewRouter(st, nil)
			r.now = func() time.Time { return fixed }
			if err := r.DispatchCaseEvent(ctx, ws, testHost(), c, action, testPolicy(), ""); err != nil {
				t.Fatalf("dispatch %s: %v", action, err)
			}
			requireEqual(t, len(st.outbox), 1)
			if err := r.DeliverOutboxItem(ctx, st.outbox[0]); err != nil {
				t.Fatalf("deliver %s: %v", action, err)
			}
			reqs := requests()
			requireEqual(t, len(reqs), 1)
			var got AlertPayload
			if err := json.Unmarshal(reqs[0].body, &got); err != nil {
				t.Fatalf("decode %s payload: %v", action, err)
			}
			requireEqual(t, got.EventAction, action)
		})
	}
}

func TestConcurrentCaseRechecksDoNotDoubleCountStorm(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, _ := newRecorder(t)
	ch := webhookChannel("ch_recheck", srv, "")
	st := newFakeStore(ch)
	c := testCase("case_recheck")
	st.cases = map[string]models.Case{c.ID: c}
	st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := r.DispatchCaseEventForChannel(context.Background(), ws, testHost(), c, CaseAlertActionTrigger, testPolicy(), "https://vulnfrog.example", ch.ID); err != nil {
				t.Errorf("dispatch trigger: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	storms := routingFakeStormSnapshot(st)
	requireEqual(t, storms[ch.ID].count, 1)
	requireEqual(t, len(routingFakeOutboxSnapshot(st)), 1)
	requireEqual(t, r.incidentLocks.Len(), 0)
}
