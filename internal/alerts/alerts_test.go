//go:debug x509usefallbackroots=1

package alerts

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

var alertsTestServerCertificate tls.Certificate

func TestMain(m *testing.M) {
	cert, ca, err := newAlertsTestCertificate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate alerts test certificate: %v\n", err)
		os.Exit(1)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	x509.SetFallbackRoots(roots)
	alertsTestServerCertificate = cert
	os.Exit(m.Run())
}

func newAlertsTestCertificate() (tls.Certificate, *x509.Certificate, error) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vulnfrog-alerts-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, ca, nil
}

func newAlertsTLSServer(t *testing.T, minVersion, maxVersion uint16) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		Certificates: []tls.Certificate{alertsTestServerCertificate},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func (s *fakeStore) GetAlertChannel(_ context.Context, workspaceID, id string) (*models.AlertChannel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.channels {
		if v.ID == id && (v.WorkspaceID == "" || v.WorkspaceID == workspaceID) {
			return &v, nil
		}
	}
	return nil, store.ErrNotFound
}
func (s *fakeStore) enqueueDeliveryLocked(item models.DeliveryOutboxItem) (bool, error) {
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

func (s *fakeStore) EnqueueDelivery(_ context.Context, item models.DeliveryOutboxItem) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enqueueDeliveryLocked(item)
}

func (s *fakeStore) GetPolicy(_ context.Context, workspaceID string) (*models.Policy, error) {
	p := testPolicy()
	p.WorkspaceID = workspaceID
	return &p, nil
}

func fakeAlertActionPriority(action string) int {
	switch action {
	case CaseAlertActionTrigger:
		return 1
	case CaseAlertActionAcknowledge:
		return 2
	case CaseAlertActionResolve:
		return 3
	default:
		return 0
	}
}

func (s *fakeStore) CompleteCaseAlertDelivery(_ context.Context, params store.CompleteCaseAlertDeliveryParams) (models.CaseChannelDeliveryState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cases[params.CaseID]
	if !ok || (c.WorkspaceID != "" && c.WorkspaceID != params.WorkspaceID) {
		return models.CaseChannelDeliveryState{}, store.ErrNotFound
	}
	states := make(map[string]models.CaseChannelDeliveryState, len(c.DeliveryState)+1)
	for k, v := range c.DeliveryState {
		states[k] = v
	}
	cur := states[params.ChannelID]
	next := cur
	if params.DedupKey != "" {
		next.DedupKey = params.DedupKey
	}
	next.LastAction = params.Action
	next.LastActionAtMs = params.NowMs
	switch params.Action {
	case CaseAlertActionTrigger:
		next.Triggered = true
		next.TriggerAttempted = true
		next.Acknowledged = false
		next.Resolved = false
	case CaseAlertActionAcknowledge:
		next.Acknowledged = true
	case CaseAlertActionResolve:
		next.Resolved = true
	}
	if cur.DesiredAction != "" {
		if cur.DesiredAction == params.Action || fakeAlertActionPriority(cur.DesiredAction) <= fakeAlertActionPriority(params.Action) {
			next.DesiredAction = ""
		} else {
			next.DesiredAction = cur.DesiredAction
		}
	}
	states[params.ChannelID] = next
	c.DeliveryState = states
	s.cases[params.CaseID] = c
	if (params.Action == CaseAlertActionTrigger || params.Action == CaseAlertActionAcknowledge) && next.Triggered && !next.Resolved && next.DesiredAction == CaseAlertActionResolve && params.ReconciledResolveOutbox != nil {
		if _, err := s.enqueueDeliveryLocked(*params.ReconciledResolveOutbox); err != nil {
			return models.CaseChannelDeliveryState{}, err
		}
	} else if params.Action == CaseAlertActionTrigger && next.Triggered && !next.Acknowledged && !next.Resolved && next.DesiredAction == CaseAlertActionAcknowledge && params.ReconciledAckOutbox != nil {
		if _, err := s.enqueueDeliveryLocked(*params.ReconciledAckOutbox); err != nil {
			return models.CaseChannelDeliveryState{}, err
		}
	}
	return next, nil
}

func (f *fakeStore) CancelDeliveryFenced(_ context.Context, itemID string, expectedAttempts int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, item := range f.outbox {
		if item.ID != itemID {
			continue
		}
		if item.Status != models.DeliveryStatusLeased || (expectedAttempts > 0 && item.Attempts != expectedAttempts) {
			return store.ErrNotFound
		}
		f.outbox = append(f.outbox[:i], f.outbox[i+1:]...)
		return nil
	}
	return store.ErrNotFound
}

func (f *fakeStore) CancelPendingCaseAlertTriggerFenced(_ context.Context, workspaceID, caseID, channelID, expectedDedupKey, itemID string, expectedAttempts int, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	removed := false
	for i, item := range f.outbox {
		if item.ID != itemID {
			continue
		}
		if item.Status != models.DeliveryStatusLeased || (expectedAttempts > 0 && item.Attempts != expectedAttempts) {
			return false, store.ErrNotFound
		}
		f.outbox = append(f.outbox[:i], f.outbox[i+1:]...)
		removed = true
		break
	}
	if !removed {
		return false, store.ErrNotFound
	}
	c, ok := f.cases[caseID]
	if !ok || (c.WorkspaceID != "" && c.WorkspaceID != workspaceID) {
		return false, nil
	}
	states := make(map[string]models.CaseChannelDeliveryState, len(c.DeliveryState)+1)
	for k, v := range c.DeliveryState {
		states[k] = v
	}
	cur, ok := states[channelID]
	if !ok || cur.Triggered || cur.TriggerAttempted || cur.Acknowledged || cur.Resolved ||
		cur.DesiredAction != "trigger" ||
		(expectedDedupKey != "" && cur.DedupKey != "" && cur.DedupKey != expectedDedupKey) {
		return false, nil
	}
	cur.DesiredAction = ""
	if cur.LastAction == "" {
		delete(states, channelID)
	} else {
		states[channelID] = cur
	}
	c.DeliveryState = states
	f.cases[caseID] = c
	return true, nil
}

func (f *fakeStore) seedOpenCaseFinding(caseID string, severity models.Severity) models.Finding {
	finding := testFinding(severity)
	finding.ID = "fnd_" + caseID
	finding.Fingerprint = "fp_" + caseID
	if f.findings == nil {
		f.findings = map[string]models.Finding{}
	}
	f.findings[finding.ID] = finding
	if f.caseFindings == nil {
		f.caseFindings = map[string][]models.CaseFinding{}
	}
	f.caseFindings[caseID] = append(f.caseFindings[caseID], models.CaseFinding{
		WorkspaceID: models.DefaultWorkspaceID,
		CaseID:      caseID,
		FindingID:   finding.ID,
		Fingerprint: finding.Fingerprint,
		Active:      true,
	})
	return finding
}
func (s *fakeStore) GetHost(_ context.Context, workspaceID, hostID string) (*models.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.hosts[hostID]; ok {
		cp := h
		return &cp, nil
	}
	return &models.Host{ID: hostID, WorkspaceID: workspaceID}, nil
}

func (s *fakeStore) GetFindingByFingerprint(_ context.Context, workspaceID, fingerprint string) (*models.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, fnd := range s.findings {
		if fnd.Fingerprint == fingerprint && (fnd.WorkspaceID == "" || fnd.WorkspaceID == workspaceID) {
			cp := fnd
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

type fakeStormState struct {
	bucketMs    int64
	count       int
	pausedUntil int64
}

type fakeStore struct {
	mu     sync.Mutex
	outbox []models.DeliveryOutboxItem
	store.Store
	channels           []models.AlertChannel
	events             []models.AlertEvent
	lastSent           map[string]time.Time
	cases              map[string]models.Case
	caseFindings       map[string][]models.CaseFinding
	findings           map[string]models.Finding
	maintenanceWindows []models.MaintenanceWindow
	storms             map[string]*fakeStormState
	hosts              map[string]models.Host
}

func (f *fakeStore) ListCaseFindings(_ context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []models.CaseFinding
	for _, cf := range f.caseFindings[caseID] {
		if workspaceID != "" && cf.WorkspaceID != "" && cf.WorkspaceID != workspaceID {
			continue
		}
		if activeOnly && !cf.Active {
			continue
		}
		out = append(out, cf)
	}
	return out, nil
}

func (f *fakeStore) GetFinding(_ context.Context, workspaceID, findingID string) (*models.Finding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fnd, ok := f.findings[findingID]
	if !ok || (fnd.WorkspaceID != "" && fnd.WorkspaceID != workspaceID) {
		return nil, store.ErrNotFound
	}
	cp := fnd
	return &cp, nil
}

func (f *fakeStore) GetActiveCaseForFinding(_ context.Context, workspaceID, findingID string) (*models.Case, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for caseID, cfs := range f.caseFindings {
		for _, cf := range cfs {
			if cf.FindingID != findingID || !cf.Active {
				continue
			}
			if workspaceID != "" && cf.WorkspaceID != "" && cf.WorkspaceID != workspaceID {
				continue
			}
			c, ok := f.cases[caseID]
			if !ok || (c.WorkspaceID != "" && c.WorkspaceID != workspaceID) {
				continue
			}
			if c.State == models.CaseStateClosed || c.ClosedMs != nil || c.DetachedMs != nil {
				continue
			}
			cp := c
			if c.DeliveryState != nil {
				cp.DeliveryState = make(map[string]models.CaseChannelDeliveryState, len(c.DeliveryState))
				for k, v := range c.DeliveryState {
					cp.DeliveryState[k] = v
				}
			}
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) LoadOpenCaseFindings(_ context.Context, workspaceID, caseID string) (store.OpenCaseFindings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out store.OpenCaseFindings
	for _, cf := range f.caseFindings[caseID] {
		if workspaceID != "" && cf.WorkspaceID != "" && cf.WorkspaceID != workspaceID {
			continue
		}
		if !cf.Active {
			continue
		}
		out.ActiveLinkCount++
		fnd, ok := f.findings[cf.FindingID]
		if !ok || (fnd.WorkspaceID != "" && fnd.WorkspaceID != workspaceID) {
			continue
		}
		if fnd.Status != models.FindingStatusOpen {
			continue
		}
		out.Findings = append(out.Findings, fnd)
		if models.SeverityRank(fnd.Severity) > models.SeverityRank(out.MaxSeverity) {
			out.MaxSeverity = fnd.Severity
		}
	}
	return out, nil
}

func (f *fakeStore) GetActiveCasesForFindings(_ context.Context, workspaceID string, findingIDs []string) (map[string]models.Case, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]models.Case{}
	for _, findingID := range findingIDs {
		if _, done := out[findingID]; done {
			continue
		}
		for caseID, cfs := range f.caseFindings {
			matched := false
			for _, cf := range cfs {
				if cf.FindingID != findingID || !cf.Active {
					continue
				}
				if workspaceID != "" && cf.WorkspaceID != "" && cf.WorkspaceID != workspaceID {
					continue
				}
				c, ok := f.cases[caseID]
				if !ok || (c.WorkspaceID != "" && c.WorkspaceID != workspaceID) {
					continue
				}
				if c.State == models.CaseStateClosed || c.ClosedMs != nil || c.DetachedMs != nil {
					continue
				}
				cp := c
				if c.DeliveryState != nil {
					cp.DeliveryState = make(map[string]models.CaseChannelDeliveryState, len(c.DeliveryState))
					for k, v := range c.DeliveryState {
						cp.DeliveryState[k] = v
					}
				}
				out[findingID] = cp
				matched = true
				break
			}
			if matched {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeStore) ListActiveMaintenanceWindows(_ context.Context, workspaceID string, at time.Time) ([]models.MaintenanceWindow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	atMs := at.UTC().UnixMilli()
	var out []models.MaintenanceWindow
	for _, w := range f.maintenanceWindows {
		if w.WorkspaceID != "" && w.WorkspaceID != workspaceID {
			continue
		}
		if w.CancelledMs != nil || w.StartsMs > atMs || atMs >= w.EndsMs {
			continue
		}
		out = append(out, w)
	}
	return out, nil
}

func (f *fakeStore) GetCase(_ context.Context, workspaceID, caseID string) (*models.Case, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cases[caseID]
	if !ok || (c.WorkspaceID != "" && c.WorkspaceID != workspaceID) {
		return nil, store.ErrNotFound
	}
	cc := c
	if c.DeliveryState != nil {
		cc.DeliveryState = make(map[string]models.CaseChannelDeliveryState, len(c.DeliveryState))
		for k, v := range c.DeliveryState {
			cc.DeliveryState[k] = v
		}
	}
	return &cc, nil
}

func (f *fakeStore) UpdateCaseDeliveryState(_ context.Context, workspaceID, caseID, channelID string, state models.CaseChannelDeliveryState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cases[caseID]
	if !ok || (c.WorkspaceID != "" && c.WorkspaceID != workspaceID) {
		return store.ErrNotFound
	}
	next := make(map[string]models.CaseChannelDeliveryState, len(c.DeliveryState)+1)
	for k, v := range c.DeliveryState {
		next[k] = v
	}
	if existing, ok := next[channelID]; ok {
		if existing.TriggerAttempted {
			state.TriggerAttempted = true
		}
		if state.DesiredAction == "" && existing.DesiredAction != "" && state.LastAction != existing.DesiredAction {
			state.DesiredAction = existing.DesiredAction
		}
		if state.DedupKey == "" {
			state.DedupKey = existing.DedupKey
		}
	}
	next[channelID] = state
	c.DeliveryState = next
	f.cases[caseID] = c
	return nil
}

func (f *fakeStore) SetCaseChannelDesiredAction(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64) (models.CaseChannelDeliveryState, error) {
	return f.SetCaseChannelDesiredActionWithOutbox(ctx, workspaceID, caseID, channelID, desiredAction, dedupKey, nowMs, nil)
}

func (f *fakeStore) SetCaseChannelDesiredActionWithOutbox(_ context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64, item *models.DeliveryOutboxItem) (models.CaseChannelDeliveryState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cases[caseID]
	if !ok || (c.WorkspaceID != "" && c.WorkspaceID != workspaceID) {
		return models.CaseChannelDeliveryState{}, store.ErrNotFound
	}
	next := make(map[string]models.CaseChannelDeliveryState, len(c.DeliveryState)+1)
	for k, v := range c.DeliveryState {
		next[k] = v
	}
	cur := next[channelID]
	if desiredAction != "" {
		cur.DesiredAction = desiredAction
	}
	if cur.DedupKey == "" && dedupKey != "" {
		cur.DedupKey = dedupKey
	}
	next[channelID] = cur
	c.DeliveryState = next
	f.cases[caseID] = c
	if item != nil {
		if _, err := f.enqueueDeliveryLocked(*item); err != nil {
			return models.CaseChannelDeliveryState{}, err
		}
	}
	return cur, nil
}

func (f *fakeStore) HasDeliveryDedupeKey(_ context.Context, workspaceID, dedupeKey string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range f.outbox {
		if item.WorkspaceID == workspaceID && item.DedupeKey == dedupeKey {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeStore) RecordAlertChannelStorm(_ context.Context, workspaceID, channelID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.storms == nil {
		f.storms = map[string]*fakeStormState{}
	}
	st := f.storms[channelID]
	if st == nil {
		st = &fakeStormState{}
		f.storms[channelID] = st
	}
	nowMs := now.UTC().UnixMilli()
	windowMs := window.Milliseconds()
	pauseMs := pauseDuration.Milliseconds()
	if st.pausedUntil > nowMs {
		return true, false, models.StormState{StormBucketMs: st.bucketMs, StormCount: st.count, StormPausedUntilMs: st.pausedUntil}, nil
	}
	if st.bucketMs == 0 || nowMs-st.bucketMs >= windowMs {
		st.bucketMs = nowMs
		st.count = 0
	}
	st.count++
	if st.count >= threshold {
		st.pausedUntil = nowMs + pauseMs
		return true, true, models.StormState{StormBucketMs: st.bucketMs, StormCount: st.count, StormPausedUntilMs: st.pausedUntil}, nil
	}
	st.pausedUntil = 0
	return false, false, models.StormState{StormBucketMs: st.bucketMs, StormCount: st.count}, nil
}

func newFakeStore(channels ...models.AlertChannel) *fakeStore {
	return &fakeStore{channels: channels, lastSent: map[string]time.Time{}}
}

func (f *fakeStore) ListAlertChannels(ctx context.Context, workspaceID string) ([]models.AlertChannel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.channels, nil
}

func (f *fakeStore) CreateAlertEvent(ctx context.Context, ev models.AlertEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
	if ev.Status == "sent" {
		f.lastSent[ev.ChannelID+"|"+ev.Fingerprint] = ev.SentAt
	}
	return nil
}

func (f *fakeStore) GetLastAlertSentAt(ctx context.Context, workspaceID, channelID, fingerprint string) (*time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	at, ok := f.lastSent[channelID+"|"+fingerprint]
	if !ok {
		return nil, nil
	}
	return &at, nil
}

type recordedRequest struct {
	path   string
	header http.Header
	body   []byte
}

func newRecorder(t *testing.T) (*httptest.Server, func() []recordedRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []recordedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, recordedRequest{path: r.URL.Path, header: r.Header.Clone(), body: body})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), requests...)
	}
}

func testHost() models.Host {
	return models.Host{ID: "host_1", WorkspaceID: models.DefaultWorkspaceID, Hostname: "web-01"}
}

func testFinding(severity models.Severity) models.Finding {
	return models.Finding{
		ID:          "finding_1",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      "host_1",
		Fingerprint: "fp-1",
		Category:    models.CategoryExposure,
		Severity:    severity,
		Status:      models.FindingStatusOpen,
		Title:       "Port 22 exposed",
		Description: "SSH is reachable from the internet.",
		Remediation: "Restrict SSH with a firewall.",
	}
}

func testPolicy() models.Policy {
	return models.Policy{
		WorkspaceID:          models.DefaultWorkspaceID,
		MinAlertSeverity:     models.SeverityLow,
		AlertCooldownMinutes: 0,
	}
}

func webhookChannel(id string, srv *httptest.Server, min models.Severity) models.AlertChannel {
	return models.AlertChannel{
		ID:          id,
		WorkspaceID: models.DefaultWorkspaceID,
		Name:        id,
		Type:        models.AlertChannelWebhook,
		Enabled:     true,
		MinSeverity: min,
		Config:      map[string]string{"url": srv.URL},
	}
}

func requireEqual[T comparable](t *testing.T, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func requireContains(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("expected %q to contain %q", got, want)
	}
}

func TestDiscordNotifier(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_discord", Name: "Discord", Type: models.AlertChannelDiscord, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityCritical)}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)

	var got struct {
		Embeds []struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			URL         string `json:"url"`
			Color       int    `json:"color"`
			Timestamp   string `json:"timestamp"`
			Fields      []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"fields"`
		} `json:"embeds"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode discord payload: %v", err)
	}
	requireEqual(t, len(got.Embeds), 1)
	requireEqual(t, got.Embeds[0].Title, "Port 22 exposed")
	requireEqual(t, got.Embeds[0].Description, "SSH is reachable from the internet.")
	requireEqual(t, got.Embeds[0].URL, "https://vulnfrog.example/findings/finding_1")
	requireEqual(t, got.Embeds[0].Color, 0xE01E37)
	if got.Embeds[0].Timestamp == "" {
		t.Fatal("expected a timestamp")
	}
	fields := map[string]string{}
	for _, f := range got.Embeds[0].Fields {
		fields[f.Name] = f.Value
	}
	requireEqual(t, fields["Host"], "web-01")
	requireEqual(t, fields["Severity"], "CRITICAL")
	requireEqual(t, fields["Category"], "exposure")
	requireEqual(t, fields["Remediation"], "Restrict SSH with a firewall.")
}

func TestSlackNotifier(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_slack", Name: "Slack", Type: models.AlertChannelSlack, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)

	var got struct {
		Text   string `json:"text"`
		Blocks []struct {
			Type     string      `json:"type"`
			Text     *slackText  `json:"text"`
			Elements []slackText `json:"elements"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode slack payload: %v", err)
	}
	requireContains(t, got.Text, "Port 22 exposed")
	if len(got.Blocks) < 3 {
		t.Fatalf("expected header, section and context blocks, got %d", len(got.Blocks))
	}
	requireEqual(t, got.Blocks[0].Type, "header")
	requireEqual(t, got.Blocks[0].Text.Text, "Port 22 exposed")
	requireEqual(t, got.Blocks[1].Type, "section")
	requireEqual(t, got.Blocks[1].Text.Text, "SSH is reachable from the internet.")
	requireEqual(t, got.Blocks[2].Type, "context")
	requireContains(t, got.Blocks[2].Elements[0].Text, "*Severity:* HIGH")
	requireContains(t, got.Blocks[2].Elements[0].Text, "*Host:* web-01")
}

func TestSlackNotifierEscapesMrkdwn(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_slack", Name: "Slack", Type: models.AlertChannelSlack, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Title = "SSH <b>open</b> & exposed"
	finding.Description = "a < b & c > d"
	finding.Remediation = "run <cmd> & verify"
	finding.Hostname = "web<01>&"
	finding.ToxicFactors = []string{"priv&leged", "root<user>"}

	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	reqs := requests()
	requireEqual(t, len(reqs), 1)

	var got struct {
		Text   string `json:"text"`
		Blocks []struct {
			Type     string      `json:"type"`
			Text     *slackText  `json:"text"`
			Elements []slackText `json:"elements"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode slack payload: %v", err)
	}
	if strings.Contains(got.Text, "<b>") || strings.Contains(got.Text, "& exposed") {
		t.Fatalf("slack text is not escaped: %q", got.Text)
	}
	requireContains(t, got.Text, "&lt;b&gt;open&lt;/b&gt; &amp; exposed")
	requireEqual(t, got.Blocks[0].Text.Text, "SSH &lt;b&gt;open&lt;/b&gt; &amp; exposed")
	requireEqual(t, got.Blocks[1].Text.Text, "a &lt; b &amp; c &gt; d")
	requireContains(t, got.Blocks[2].Elements[0].Text, "*Host:* web&lt;01&gt;&amp;")
	requireContains(t, got.Blocks[3].Text.Text, "run &lt;cmd&gt; &amp; verify")
	requireContains(t, got.Blocks[4].Elements[0].Text, "priv&amp;leged, root&lt;user&gt;")
}

func TestSlackNotifierTruncatesLongDescription(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_slack", Name: "Slack", Type: models.AlertChannelSlack, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Description = strings.Repeat("é", 5000)

	r := NewRouter(newFakeStore(ch), nil)
	if events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), ""); len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got struct {
		Blocks []struct {
			Text *struct {
				Text string `json:"text"`
			} `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode slack payload: %v", err)
	}
	if len(got.Blocks) < 2 || got.Blocks[1].Text == nil {
		t.Fatal("missing slack description block")
	}
	if runes := []rune(got.Blocks[1].Text.Text); len(runes) > 2800 {
		t.Fatalf("slack section length = %d, want <= 2800", len(runes))
	}
}

func TestDiscordNotifierTruncatesLongDescription(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_discord", Name: "Discord", Type: models.AlertChannelDiscord, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Description = strings.Repeat("é", 5000)

	r := NewRouter(newFakeStore(ch), nil)
	if events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), ""); len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got struct {
		Embeds []struct {
			Description string `json:"description"`
		} `json:"embeds"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode discord payload: %v", err)
	}
	if len(got.Embeds) != 1 {
		t.Fatalf("embeds = %d, want 1", len(got.Embeds))
	}
	if runes := []rune(got.Embeds[0].Description); len(runes) > 3800 {
		t.Fatalf("discord description length = %d, want <= 3800", len(runes))
	}
}

func TestTelegramNotifier(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_telegram", Name: "Telegram", Type: models.AlertChannelTelegram, Enabled: true,
		Config: map[string]string{"bot_token": "TOKEN", "chat_id": "-100", "api_base": srv.URL},
	}
	finding := testFinding(models.SeverityMedium)
	finding.Title = "SSH <b>open</b> & exposed"
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	requireEqual(t, reqs[0].path, "/botTOKEN/sendMessage")

	var got struct {
		ChatID    string `json:"chat_id"`
		Text      string `json:"text"`
		ParseMode string `json:"parse_mode"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode telegram payload: %v", err)
	}
	requireEqual(t, got.ChatID, "-100")
	requireEqual(t, got.ParseMode, "HTML")
	requireContains(t, got.Text, "&lt;b&gt;open&lt;/b&gt; &amp; exposed")
	requireContains(t, got.Text, "<b>Severity:</b> MEDIUM")
	requireContains(t, got.Text, "<b>Host:</b> web-01")
}

func TestWebhookNotifier(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	secret := "s3cr3t-webhook-signing-key"
	ch := models.AlertChannel{
		ID: "ch_webhook", Name: "Webhook", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": srv.URL, "secret": secret, "auth_header": "Bearer token-123"},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	requireEqual(t, reqs[0].header.Get("Authorization"), "Bearer token-123")

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(reqs[0].body)
	requireEqual(t, reqs[0].header.Get("X-Vulnfrog-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)))

	var got AlertPayload
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	requireEqual(t, got.Fingerprint, "fp-1")
	requireEqual(t, got.Title, "Port 22 exposed")
	requireEqual(t, got.Hostname, "web-01")
	requireEqual(t, got.Severity, models.SeverityHigh)
	requireEqual(t, got.Category, models.CategoryExposure)
	requireEqual(t, got.URL, "https://vulnfrog.example/findings/finding_1")
	requireEqual(t, got.SentAt.IsZero(), false)
}

func TestSeverityFiltering(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	policy := testPolicy()
	policy.MinAlertSeverity = models.SeverityHigh
	channels := []models.AlertChannel{
		webhookChannel("ch_policy", srv, ""),
		webhookChannel("ch_critical", srv, models.SeverityCritical),
	}
	findings := []models.Finding{
		testFinding(models.SeverityCritical),
		testFinding(models.SeverityHigh),
		testFinding(models.SeverityMedium),
	}
	r := NewRouter(newFakeStore(channels...), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")

	requireEqual(t, len(events), 3)
	requireEqual(t, len(requests()), 3)
	counts := map[string]int{}
	for _, ev := range events {
		counts[ev.ChannelID+"|"+string(ev.Severity)]++
	}
	requireEqual(t, counts["ch_policy|critical"], 1)
	requireEqual(t, counts["ch_policy|high"], 1)
	requireEqual(t, counts["ch_critical|critical"], 1)
	requireEqual(t, counts["ch_critical|high"], 0)
}

func TestChannelInheritsDefaultAlertSeverity(t *testing.T) {
	t.Parallel()
	t.Run("critical suppresses high", func(t *testing.T) {
		srv, requests := newRecorder(t)
		policy := testPolicy()
		policy.DefaultAlertSeverity = models.SeverityCritical
		channels := []models.AlertChannel{webhookChannel("ch_default", srv, "")}
		r := NewRouter(newFakeStore(channels...), nil)

		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, policy, "")
		requireEqual(t, len(events), 0)
		requireEqual(t, len(requests()), 0)
	})

	t.Run("medium permits medium", func(t *testing.T) {
		srv, requests := newRecorder(t)
		policy := testPolicy()
		policy.DefaultAlertSeverity = models.SeverityMedium
		channels := []models.AlertChannel{webhookChannel("ch_default", srv, "")}
		r := NewRouter(newFakeStore(channels...), nil)

		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityMedium)}, policy, "")
		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "sent")
		requireEqual(t, len(requests()), 1)
	})
}

func TestChannelExplicitMinSeverityOverridesDefault(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	policy := testPolicy()
	policy.DefaultAlertSeverity = models.SeverityCritical
	channels := []models.AlertChannel{webhookChannel("ch_explicit", srv, models.SeverityMedium)}
	r := NewRouter(newFakeStore(channels...), nil)

	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityMedium)}, policy, "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, len(requests()), 1)
}

func TestSuppressedFindingsExcluded(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	open := testFinding(models.SeverityHigh)
	suppressed := testFinding(models.SeverityCritical)
	suppressed.Fingerprint = "fp-suppressed"
	suppressed.Status = models.FindingStatusSuppressed
	resolved := testFinding(models.SeverityCritical)
	resolved.Fingerprint = "fp-resolved"
	resolved.Status = models.FindingStatusResolved

	r := NewRouter(newFakeStore(webhookChannel("ch_webhook", srv, "")), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{open, suppressed, resolved}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Fingerprint, open.Fingerprint)
	requireEqual(t, len(requests()), 1)
}

func TestCooldownDeduplication(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	fixed := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	policy := testPolicy()
	policy.AlertCooldownMinutes = 60
	st := newFakeStore(webhookChannel("ch_webhook", srv, ""))
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	findings := []models.Finding{testFinding(models.SeverityHigh)}

	first := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")
	requireEqual(t, len(first), 1)
	requireEqual(t, len(requests()), 1)

	second := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")
	requireEqual(t, len(second), 0)
	requireEqual(t, len(requests()), 1)
	requireEqual(t, len(st.events), 1)

	r.now = func() time.Time { return fixed.Add(61 * time.Minute) }
	third := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")
	requireEqual(t, len(third), 1)
	requireEqual(t, len(requests()), 2)
	requireEqual(t, len(st.events), 2)
}

func TestDispatchHostOffline(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	r := NewRouter(newFakeStore(webhookChannel("ch_webhook", srv, "")), nil)
	events := r.DispatchHostOffline(context.Background(), models.DefaultWorkspaceID, testHost(), testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, events[0].Fingerprint, "host-offline:host_1")
	requireEqual(t, events[0].Severity, models.SeverityHigh)
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got AlertPayload
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	requireEqual(t, got.Fingerprint, "host-offline:host_1")
	requireEqual(t, got.Severity, models.SeverityHigh)
	requireEqual(t, got.URL, "https://vulnfrog.example/hosts/host_1")
}

func TestTestChannel(t *testing.T) {
	t.Parallel()
	t.Run("sends and records", func(t *testing.T) {
		srv, requests := newRecorder(t)
		st := newFakeStore()
		r := NewRouter(st, nil)
		ch := webhookChannel("ch_webhook", srv, models.SeverityCritical)
		if err := r.TestChannel(context.Background(), models.DefaultWorkspaceID, ch, "https://vulnfrog.example"); err != nil {
			t.Fatalf("TestChannel: %v", err)
		}
		reqs := requests()
		requireEqual(t, len(reqs), 1)
		var got AlertPayload
		if err := json.Unmarshal(reqs[0].body, &got); err != nil {
			t.Fatalf("decode webhook payload: %v", err)
		}
		requireEqual(t, got.Fingerprint, "test:ch_webhook")
		requireContains(t, got.Title, "test notification")
		requireEqual(t, len(st.events), 1)
		requireEqual(t, st.events[0].Fingerprint, "test:ch_webhook")
		requireEqual(t, st.events[0].Status, "sent")
	})

	t.Run("records failure", func(t *testing.T) {
		st := newFakeStore()
		r := NewRouter(st, nil)
		ch := models.AlertChannel{ID: "ch_email", Name: "Email", Type: models.AlertChannelEmail, Enabled: true}
		if err := r.TestChannel(context.Background(), models.DefaultWorkspaceID, ch, ""); err == nil {
			t.Fatal("expected missing config error")
		}
		requireEqual(t, len(st.events), 1)
		requireEqual(t, st.events[0].Fingerprint, "test:ch_email")
		requireEqual(t, st.events[0].Status, "failed")
		requireContains(t, st.events[0].Error, "smtp_host")
	})
}

func TestEmailNotifier(t *testing.T) {
	t.Parallel()
	var gotHost, gotPort, gotUser, gotPass, gotFrom string
	var gotTo []string
	var gotMsg []byte
	ch := models.AlertChannel{
		ID: "ch_email", Name: "Email", Type: models.AlertChannelEmail, Enabled: true,
		Config: map[string]string{
			"smtp_host": "smtp.example.com",
			"username":  "alerts",
			"password":  "hunter2",
			"from":      "alerts@example.com",
			"to":        "a@example.com, b@example.com",
		},
	}
	r := NewRouter(newFakeStore(ch), nil)
	r.smtpSend = func(host, port, username, password, from string, to []string, msg []byte) error {
		gotHost, gotPort, gotUser, gotPass, gotFrom = host, port, username, password, from
		gotTo = to
		gotMsg = msg
		return nil
	}
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, gotHost, "smtp.example.com")
	requireEqual(t, gotPort, "587")
	requireEqual(t, gotUser, "alerts")
	requireEqual(t, gotPass, "hunter2")
	requireEqual(t, gotFrom, "alerts@example.com")
	requireEqual(t, len(gotTo), 2)
	requireEqual(t, gotTo[0], "a@example.com")
	requireEqual(t, gotTo[1], "b@example.com")

	msg := string(gotMsg)
	requireContains(t, msg, "From: alerts@example.com\r\n")
	requireContains(t, msg, "To: a@example.com, b@example.com\r\n")
	requireContains(t, msg, "Subject: [Vulnfrog][HIGH] Port 22 exposed\r\n")
	requireContains(t, msg, "MIME-Version: 1.0")
	requireContains(t, msg, "Severity: HIGH")
	requireContains(t, msg, "Host: web-01")
	requireContains(t, msg, "Fingerprint: fp-1")
	requireContains(t, msg, "Details: https://vulnfrog.example/findings/finding_1")
}

type pagerDutyRequest struct {
	RoutingKey  string `json:"routing_key"`
	EventAction string `json:"event_action"`
	DedupKey    string `json:"dedup_key"`
	Payload     struct {
		Summary       string         `json:"summary"`
		Source        string         `json:"source"`
		Severity      string         `json:"severity"`
		Timestamp     string         `json:"timestamp"`
		Component     string         `json:"component"`
		Group         string         `json:"group"`
		Class         string         `json:"class"`
		CustomDetails map[string]any `json:"custom_details"`
	} `json:"payload"`
	Links []struct {
		Href string `json:"href"`
		Text string `json:"text"`
	} `json:"links"`
}

func pagerDutyChannel(id string, srv *httptest.Server) models.AlertChannel {
	return models.AlertChannel{
		ID: id, Name: id, Type: models.AlertChannelPagerDuty, Enabled: true,
		Config: map[string]string{"routing_key": "rk-test", "endpoint": srv.URL},
	}
}

func TestPagerDutyNotifier(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	finding := testFinding(models.SeverityCritical)
	finding.RuleID = "rule-ssh-exposed"
	finding.Controls = []string{"AC-17", "SC-7"}
	finding.RemediationCmd = "ufw deny 22/tcp"
	finding.ToxicFactors = []string{"internet_exposed", "root_ssh"}

	r := NewRouter(newFakeStore(pagerDutyChannel("ch_pd", srv)), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	requireEqual(t, reqs[0].path, "/")

	var got pagerDutyRequest
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode pagerduty payload: %v", err)
	}
	requireEqual(t, got.RoutingKey, "rk-test")
	requireEqual(t, got.EventAction, "trigger")
	requireEqual(t, got.DedupKey, "fp-1")
	requireEqual(t, got.Payload.Severity, "critical")
	requireEqual(t, got.Payload.Source, "web-01")
	requireEqual(t, got.Payload.Component, "exposure")
	requireEqual(t, got.Payload.Group, models.DefaultWorkspaceID)
	requireEqual(t, got.Payload.Class, "rule-ssh-exposed")
	requireContains(t, got.Payload.Summary, "[CRITICAL] Port 22 exposed (web-01)")
	if got.Payload.Timestamp == "" {
		t.Fatal("expected a timestamp")
	}

	details := got.Payload.CustomDetails
	requireEqual(t, details["host"], "web-01")
	requireEqual(t, details["host_id"], "host_1")
	requireEqual(t, details["workspace_id"], models.DefaultWorkspaceID)
	requireEqual(t, details["rule_id"], "rule-ssh-exposed")
	requireEqual(t, details["category"], "exposure")
	requireEqual(t, details["fingerprint"], "fp-1")
	requireEqual(t, details["description"], "SSH is reachable from the internet.")
	requireEqual(t, details["remediation"], "Restrict SSH with a firewall.")
	requireEqual(t, details["remediation_cmd"], "ufw deny 22/tcp")
	controls, err := json.Marshal(details["controls"])
	if err != nil {
		t.Fatalf("encode controls: %v", err)
	}
	requireEqual(t, string(controls), `["AC-17","SC-7"]`)
	toxic, err := json.Marshal(details["toxic_factors"])
	if err != nil {
		t.Fatalf("encode toxic factors: %v", err)
	}
	requireEqual(t, string(toxic), `["internet_exposed","root_ssh"]`)

	requireEqual(t, len(got.Links), 1)
	requireEqual(t, got.Links[0].Href, "https://vulnfrog.example/findings/finding_1")
	requireEqual(t, got.Links[0].Text, "View in Vulnfrog")
}

func TestPagerDutySeverityMapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		severity models.Severity
		want     string
	}{
		{models.SeverityCritical, "critical"},
		{models.SeverityHigh, "error"},
		{models.SeverityMedium, "warning"},
		{models.SeverityLow, "info"},
	}
	for _, tc := range cases {
		t.Run(string(tc.severity), func(t *testing.T) {
			srv, requests := newRecorder(t)
			r := NewRouter(newFakeStore(pagerDutyChannel("ch_pd", srv)), nil)
			policy := testPolicy()
			policy.MinAlertSeverity = models.SeverityInfo
			events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(tc.severity)}, policy, "")
			requireEqual(t, len(events), 1)
			requireEqual(t, events[0].Status, "sent")
			reqs := requests()
			requireEqual(t, len(reqs), 1)
			var got pagerDutyRequest
			if err := json.Unmarshal(reqs[0].body, &got); err != nil {
				t.Fatalf("decode pagerduty payload: %v", err)
			}
			requireEqual(t, got.Payload.Severity, tc.want)
		})
	}
}

func TestPagerDutyNotifierRequiresRoutingKey(t *testing.T) {
	t.Parallel()
	r := NewRouter(newFakeStore(), nil)
	_, err := r.notifierFor(models.AlertChannel{ID: "ch_pd", Type: models.AlertChannelPagerDuty})
	if err == nil {
		t.Fatal("expected routing_key error")
	}
	requireContains(t, err.Error(), "pagerduty: routing_key is required")
}

func TestPagerDutyNotifierRejectsBadEndpoint(t *testing.T) {
	t.Parallel()
	r := NewRouter(newFakeStore(), nil)
	for _, endpoint := range []string{"ftp://example.com", "not a url", "https://"} {
		ch := models.AlertChannel{
			ID: "ch_pd", Type: models.AlertChannelPagerDuty,
			Config: map[string]string{"routing_key": "rk", "endpoint": endpoint},
		}
		if _, err := r.notifierFor(ch); err == nil {
			t.Fatalf("expected invalid endpoint error for %q", endpoint)
		}
	}
}

func TestPagerDutyNotifierRecordsFailure(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	st := newFakeStore(pagerDutyChannel("ch_pd", srv))
	r := NewRouter(st, nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "unexpected status 503")
	requireEqual(t, len(st.events), 1)
}

func TestMaskChannelSecrets(t *testing.T) {
	t.Parallel()
	src := map[string]string{
		"routing_key": "abcdefghijkl",
		"secret":      "shh",
		"webhook_url": "https://hooks.example/very-secret",
		"bot_token":   "1234567890:ABC",
		"password":    "hunter2",
		"auth_header": "Bearer token",
		"url":         "https://example.com/hook",
		"chat_id":     "-100",
	}
	masked := MaskChannelSecrets(models.AlertChannel{ID: "ch", Config: src})

	requireEqual(t, masked.Config["routing_key"], "****ijkl")
	requireEqual(t, masked.Config["secret"], RedactedPlaceholder)
	requireEqual(t, masked.Config["webhook_url"], "****cret")
	requireEqual(t, masked.Config["bot_token"], "****:ABC")
	requireEqual(t, masked.Config["password"], RedactedPlaceholder)
	requireEqual(t, masked.Config["auth_header"], "****oken")
	requireEqual(t, masked.Config["url"], "https://example.com/hook")
	requireEqual(t, masked.Config["chat_id"], "-100")

	requireEqual(t, src["routing_key"], "abcdefghijkl")
	requireEqual(t, src["secret"], "shh")
	requireEqual(t, src["auth_header"], "Bearer token")

	if got := MaskChannelSecrets(models.AlertChannel{}).Config; got != nil {
		t.Fatalf("nil config should stay nil, got %v", got)
	}
}

func TestMergeMaskedConfig(t *testing.T) {
	t.Parallel()
	existing := map[string]string{
		"routing_key": "abcdefghijkl",
		"secret":      "shh",
		"password":    "hunter2",
		"webhook_url": "https://hooks.example/very-secret",
		"bot_token":   "1234567890:ABC",
		"auth_header": "Bearer token",
		"url":         "https://old.example",
	}
	masked := MaskChannelSecrets(models.AlertChannel{Config: existing})
	incoming := map[string]string{
		"routing_key": masked.Config["routing_key"],
		"secret":      RedactedPlaceholder,
		"password":    "newpass123",
		"webhook_url": masked.Config["webhook_url"],
		"bot_token":   masked.Config["bot_token"],
		"auth_header": masked.Config["auth_header"],
		"url":         "https://new.example",
	}
	merged := MergeMaskedConfig(incoming, existing)

	requireEqual(t, merged["routing_key"], "abcdefghijkl")
	requireEqual(t, merged["secret"], "shh")
	requireEqual(t, merged["password"], "newpass123")
	requireEqual(t, merged["webhook_url"], "https://hooks.example/very-secret")
	requireEqual(t, merged["bot_token"], "1234567890:ABC")
	requireEqual(t, merged["auth_header"], "Bearer token")
	requireEqual(t, merged["url"], "https://new.example")

	requireEqual(t, incoming["routing_key"], "****ijkl")
	requireEqual(t, incoming["secret"], RedactedPlaceholder)
	requireEqual(t, existing["password"], "hunter2")

	if got := MergeMaskedConfig(nil, existing); got != nil {
		t.Fatalf("nil incoming should stay nil, got %v", got)
	}
}

func TestMergeMaskedConfigPreservesOmittedKeys(t *testing.T) {
	t.Parallel()
	existing := map[string]string{
		"bot_token":   "real-bot-token",
		"webhook_url": "https://hooks.example/secret",
		"chat_id":     "-100",
		"url":         "https://old.example",
	}
	merged := MergeMaskedConfig(map[string]string{"url": "https://new.example"}, existing)

	requireEqual(t, merged["bot_token"], "real-bot-token")
	requireEqual(t, merged["webhook_url"], "https://hooks.example/secret")
	requireEqual(t, merged["chat_id"], "-100")
	requireEqual(t, merged["url"], "https://new.example")

	cleared := MergeMaskedConfig(map[string]string{"chat_id": ""}, existing)
	requireEqual(t, cleared["chat_id"], "")
	requireEqual(t, cleared["bot_token"], "real-bot-token")

	fresh := MergeMaskedConfig(map[string]string{"secret": RedactedPlaceholder}, nil)
	if fresh["secret"] == RedactedPlaceholder {
		t.Fatalf("unresolved mask stored literally: %v", fresh)
	}
	if !HasUnresolvedMask(map[string]string{"secret": RedactedPlaceholder}) {
		t.Fatal("HasUnresolvedMask should flag a literal redacted secret")
	}
	if !HasUnresolvedMask(map[string]string{"secret": "****real-secret"}) {
		t.Fatal("HasUnresolvedMask should flag a masked prefix sentinel")
	}
	if HasUnresolvedMask(map[string]string{"secret": "real-secret"}) {
		t.Fatal("HasUnresolvedMask should not flag a genuine secret")
	}
}

func closedServerURL(t *testing.T, suffix string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	raw := srv.URL + suffix
	srv.Close()
	return raw
}

func TestNotifierErrorsRedactSecrets(t *testing.T) {
	t.Parallel()
	t.Run("telegram bot token", func(t *testing.T) {
		const token = "123456:SECRET-TELEGRAM-TOKEN"
		ch := models.AlertChannel{
			ID: "ch_tg", Name: "Telegram", Type: models.AlertChannelTelegram, Enabled: true,
			Config: map[string]string{"bot_token": token, "chat_id": "-100", "api_base": closedServerURL(t, "")},
		}
		r := NewRouter(newFakeStore(ch), nil)
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "failed")
		if events[0].Error == "" {
			t.Fatal("expected a send error")
		}
		if strings.Contains(events[0].Error, token) {
			t.Fatalf("error leaked bot_token: %q", events[0].Error)
		}
	})

	t.Run("discord webhook path", func(t *testing.T) {
		const secretPath = "SECRET-WEBHOOK-PATH"
		ch := models.AlertChannel{
			ID: "ch_dc", Name: "Discord", Type: models.AlertChannelDiscord, Enabled: true,
			Config: map[string]string{"webhook_url": closedServerURL(t, "/api/webhooks/1/"+secretPath)},
		}
		r := NewRouter(newFakeStore(ch), nil)
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "failed")
		if events[0].Error == "" {
			t.Fatal("expected a send error")
		}
		if strings.Contains(events[0].Error, secretPath) {
			t.Fatalf("error leaked webhook path: %q", events[0].Error)
		}
	})
}

var metadataEgressURLs = []string{
	"http://169.254.169.254/latest/meta-data/",
	"http://[::ffff:169.254.169.254]/",
	"http://metadata.google.internal/",
	"http://0.0.0.0/",
	"http://168.63.129.16/",
}

func TestValidateChannelConfigRejectsMetadataEgress(t *testing.T) {
	t.Parallel()
	cases := []struct{ chType, field string }{
		{"webhook", "url"},
		{"discord", "webhook_url"},
		{"slack", "webhook_url"},
		{"telegram", "api_base"},
		{"pagerduty", "endpoint"},
	}
	for _, tc := range cases {
		for _, raw := range metadataEgressURLs {
			if err := ValidateChannelConfig(tc.chType, map[string]string{tc.field: raw}); err == nil {
				t.Fatalf("ValidateChannelConfig(%s, %s=%s) = nil, want error", tc.chType, tc.field, raw)
			}
		}
	}

	srv, _ := newRecorder(t)
	if err := ValidateChannelConfig("webhook", map[string]string{"url": srv.URL}); err != nil {
		t.Fatalf("loopback relay rejected: %v", err)
	}
	if err := ValidateChannelConfig("webhook", map[string]string{"url": RedactedPlaceholder}); err != nil {
		t.Fatalf("masked sentinel should be skipped: %v", err)
	}
}

func TestNotifiersRejectMetadataEgress(t *testing.T) {
	t.Parallel()
	r := NewRouter(newFakeStore(), nil)
	build := func(raw string) []models.AlertChannel {
		return []models.AlertChannel{
			{Type: models.AlertChannelWebhook, Config: map[string]string{"url": raw}},
			{Type: models.AlertChannelDiscord, Config: map[string]string{"webhook_url": raw}},
			{Type: models.AlertChannelSlack, Config: map[string]string{"webhook_url": raw}},
			{Type: models.AlertChannelTelegram, Config: map[string]string{"bot_token": "t", "chat_id": "1", "api_base": raw}},
			{Type: models.AlertChannelPagerDuty, Config: map[string]string{"routing_key": "rk", "endpoint": raw}},
		}
	}
	for _, raw := range metadataEgressURLs {
		for _, ch := range build(raw) {
			if _, err := r.notifierFor(ch); err == nil {
				t.Fatalf("notifierFor(%s, %s) = nil, want error", ch.Type, raw)
			}
		}
	}
}

func TestAlertRedirectToMetadataNotFollowed(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	r := NewRouter(newFakeStore(webhookChannel("ch_redirect", srv, "")), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "302")
}

func TestEmailNotifierHonorsCanceledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	n, err := newEmailNotifier(map[string]string{
		"smtp_host": "127.0.0.1",
		"smtp_port": "1",
		"from":      "from@example.com",
		"to":        "to@example.com",
	}, nil, tls.VersionTLS12)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := n.Notify(ctx, AlertPayload{Title: "test", SentAt: time.Now()}); err == nil {
		t.Fatal("expected canceled context error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("email Notify took %v, want immediate return on canceled ctx", elapsed)
	}
}

func TestEmailNotifierRejectsMetadataHost(t *testing.T) {
	t.Parallel()
	_, err := newEmailNotifier(map[string]string{
		"smtp_host": "169.254.169.254",
		"from":      "a@b.c",
		"to":        "d@e.f",
	}, nil, tls.VersionTLS12)
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("newEmailNotifier error = %v, want blocked SMTP metadata host error", err)
	}
}

func TestNewEmailNotifierRejectsRawControlSMTPConfig(t *testing.T) {
	t.Parallel()
	for _, cfg := range []map[string]string{
		{"smtp_host": "smtp.example.com\r\n", "from": "a@example.com", "to": "b@example.com"},
		{"smtp_host": "smtp.example.com", "smtp_port": "587\n", "from": "a@example.com", "to": "b@example.com"},
		{"smtp_host": "smtp.example.com", "require_starttls": "true\r\n", "from": "a@example.com", "to": "b@example.com"},
	} {
		if _, err := newEmailNotifier(cfg, nil, tls.VersionTLS12); err == nil {
			t.Fatalf("newEmailNotifier(%v) = nil, want error", cfg)
		}
	}
}

func TestValidateChannelConfigEmail(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		cfg     map[string]string
		wantErr bool
	}{
		{"valid public host", map[string]string{"smtp_host": "smtp.example.com"}, false},
		{"valid host and port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "2525"}, false},
		{"valid loopback relay", map[string]string{"smtp_host": "127.0.0.1", "smtp_port": "25"}, false},
		{"valid private relay", map[string]string{"smtp_host": "10.0.0.5"}, false},
		{"valid require_starttls true", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "true"}, false},
		{"valid require_starttls false", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "false"}, false},
		{"valid port only", map[string]string{"smtp_port": "587"}, false},
		{"reject metadata ip", map[string]string{"smtp_host": "169.254.169.254"}, true},
		{"reject metadata hostname", map[string]string{"smtp_host": "metadata.google.internal"}, true},
		{"reject scheme", map[string]string{"smtp_host": "smtps://smtp.example.com"}, true},
		{"reject path", map[string]string{"smtp_host": "smtp.example.com/path"}, true},
		{"reject userinfo", map[string]string{"smtp_host": "user@smtp.example.com"}, true},
		{"reject invalid port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "70000"}, true},
		{"reject nonnumeric port", map[string]string{"smtp_port": "abc"}, true},
		{"reject zero port", map[string]string{"smtp_port": "0"}, true},
		{"reject invalid require_starttls", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "maybe"}, true},
		{"reject control smtp_host", map[string]string{"smtp_host": "smtp.example.com\r\n"}, true},
		{"reject control smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "587\n"}, true},
		{"reject control require_starttls", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "true\r\n"}, true},
		{"reject masked prefix smtp_host", map[string]string{"smtp_host": "****smtp.example.com"}, true},
		{"reject masked smtp_host", map[string]string{"smtp_host": secret.Masked}, true},
		{"reject masked prefix smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "****\r\n"}, true},
		{"reject masked smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": secret.Masked}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateChannelConfig("email", tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateChannelConfig(email, %v) = nil, want error", tc.cfg)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateChannelConfig(email, %v) = %v, want nil", tc.cfg, err)
			}
		})
	}
}

type loopbackSMTP struct {
	ln       net.Listener
	host     string
	port     string
	mu       sync.Mutex
	commands []string
	data     string
}

func newLoopbackSMTP(t *testing.T) *loopbackSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srv := &loopbackSMTP{ln: ln, host: "127.0.0.1", port: port}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func (s *loopbackSMTP) handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	write("220 localhost ESMTP")
	var body strings.Builder
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if inData {
			if line == "." {
				inData = false
				s.mu.Lock()
				s.data = body.String()
				s.mu.Unlock()
				write("250 OK")
				continue
			}
			body.WriteString(line)
			body.WriteByte('\n')
			continue
		}
		s.mu.Lock()
		s.commands = append(s.commands, line)
		s.mu.Unlock()
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			_, _ = conn.Write([]byte("250-localhost\r\n250 OK\r\n"))
		case strings.HasPrefix(upper, "HELO"), strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
			write("250 OK")
		case strings.HasPrefix(upper, "AUTH"):
			write("535 5.7.8 Authentication failed")
		case strings.HasPrefix(upper, "DATA"):
			inData = true
			write("354 End data with <CR><LF>.<CR><LF>")
		case strings.HasPrefix(upper, "QUIT"):
			write("221 Bye")
			return
		default:
			write("500 unexpected command")
		}
	}
}

func (s *loopbackSMTP) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func (s *loopbackSMTP) delivered() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data
}

func TestEmailNotifierRequireStartTLS(t *testing.T) {
	t.Parallel()
	t.Run("require_starttls fails closed without auth or mail", func(t *testing.T) {
		srv := newLoopbackSMTP(t)
		n, err := newEmailNotifier(map[string]string{
			"smtp_host":        srv.host,
			"smtp_port":        srv.port,
			"username":         "alerts",
			"password":         "hunter2",
			"from":             "alerts@example.com",
			"to":               "ops@example.com",
			"require_starttls": "true",
		}, nil, tls.VersionTLS12)
		if err != nil {
			t.Fatal(err)
		}
		err = n.Notify(context.Background(), AlertPayload{Title: "test", Severity: models.SeverityHigh, SentAt: time.Now()})
		if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
			t.Fatalf("Notify error = %v, want STARTTLS failure", err)
		}
		for _, cmd := range srv.recorded() {
			upper := strings.ToUpper(cmd)
			if strings.HasPrefix(upper, "AUTH") || strings.HasPrefix(upper, "MAIL FROM") || strings.HasPrefix(upper, "DATA") {
				t.Fatalf("SMTP server received %q after STARTTLS failure", cmd)
			}
		}
		if got := srv.delivered(); got != "" {
			t.Fatalf("SMTP server received message body after STARTTLS failure: %q", got)
		}
	})

	for _, tc := range []struct {
		name string
		tls  string
	}{
		{"default", ""},
		{"explicit false", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newLoopbackSMTP(t)
			cfg := map[string]string{
				"smtp_host": srv.host,
				"smtp_port": srv.port,
				"from":      "alerts@example.com",
				"to":        "ops@example.com",
			}
			if tc.tls != "" {
				cfg["require_starttls"] = tc.tls
			}
			n, err := newEmailNotifier(cfg, nil, tls.VersionTLS12)
			if err != nil {
				t.Fatal(err)
			}
			err = n.Notify(context.Background(), AlertPayload{Title: "test", Severity: models.SeverityHigh, SentAt: time.Now()})
			if err != nil {
				t.Fatalf("Notify error = %v, want success against loopback relay", err)
			}
			var sawMail, sawRcpt, sawData bool
			for _, cmd := range srv.recorded() {
				upper := strings.ToUpper(cmd)
				if strings.HasPrefix(upper, "MAIL FROM") {
					sawMail = true
				}
				if strings.HasPrefix(upper, "RCPT TO") {
					sawRcpt = true
				}
				if strings.HasPrefix(upper, "DATA") {
					sawData = true
				}
			}
			if !sawMail || !sawRcpt || !sawData {
				t.Fatalf("SMTP commands = %v, want MAIL, RCPT, and DATA", srv.recorded())
			}
			if got := srv.delivered(); !strings.Contains(got, "Subject: [Vulnfrog][HIGH] test") {
				t.Fatalf("delivered body = %q, want alert message", got)
			}
		})
	}
}

func TestMaskChannelSecretsSanitizesURLSecrets(t *testing.T) {
	t.Parallel()
	masked := MaskChannelSecrets(models.AlertChannel{Config: map[string]string{
		"url": "https://user:pass@example.com/hook?token=sekret&page=2",
	}})
	got := masked.Config["url"]
	for _, leak := range []string{"pass", "sekret"} {
		if strings.Contains(got, leak) {
			t.Fatalf("url leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "page=2") {
		t.Fatalf("non-sensitive query lost: %s", got)
	}

	clean := "https://example.com/hook?page=2"
	if got := MaskChannelSecrets(models.AlertChannel{Config: map[string]string{"url": clean}}).Config["url"]; got != clean {
		t.Fatalf("clean url changed: %q", got)
	}
}

func TestMergeMaskedConfigURLRoundTrip(t *testing.T) {
	t.Parallel()
	existing := map[string]string{"url": "https://user:pass@example.com/hook?token=sekret&page=2"}
	masked := MaskChannelSecrets(models.AlertChannel{Config: existing}).Config
	if merged := MergeMaskedConfig(masked, existing); merged["url"] != existing["url"] {
		t.Fatalf("url = %q, want original secret url preserved", merged["url"])
	}
}

func TestValidateChannelConfigWebhookSecret(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		secret  string
		wantErr bool
	}{
		{"empty allowed", "", false},
		{"short rejected", "short", true},
		{"15 bytes rejected", strings.Repeat("a", 15), true},
		{"16 bytes accepted", strings.Repeat("a", 16), false},
		{"long accepted", strings.Repeat("a", 32), false},
		{"masked placeholder skipped", RedactedPlaceholder, false},
		{"masked prefix skipped", "****cret", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateChannelConfig("webhook", map[string]string{
				"url":    "https://hooks.example.com/hook",
				"secret": tc.secret,
			})
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateChannelConfig(secret=%q) = nil, want error", tc.secret)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateChannelConfig(secret=%q) = %v, want nil", tc.secret, err)
			}
		})
	}

	if err := ValidateChannelConfig("slack", map[string]string{
		"webhook_url": "https://hooks.example.com/x",
		"secret":      "short",
	}); err != nil {
		t.Fatalf("non-webhook channel secret should not be HMAC validated: %v", err)
	}
}

func TestWebhookDeliveryRejectsLegacyShortSecret(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_webhook", Name: "Webhook", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": srv.URL, "secret": "short"},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "16")
	requireEqual(t, len(requests()), 0)
}

func TestScrubAlertPayload(t *testing.T) {
	t.Parallel()
	src := AlertPayload{
		Title:          "token vf_secret999 leaked",
		Description:    "--password supersecret",
		Remediation:    "postgres://admin:toppass@db:5432/prod",
		RemediationCmd: "Authorization: Bearer vf_secret999",
		ToxicFactors:   []string{"MYSQL_PWD=topsecret", "safe_factor"},
	}
	got := scrubAlertPayload(src)

	for _, leak := range []string{"supersecret", "vf_secret999", "toppass", "topsecret"} {
		for _, field := range []string{got.Title, got.Description, got.Remediation, got.RemediationCmd, strings.Join(got.ToxicFactors, ",")} {
			if strings.Contains(field, leak) {
				t.Fatalf("scrubbed payload still contains %q: %q", leak, field)
			}
		}
	}
	requireContains(t, got.Title, collectors.RedactedValue)
	requireEqual(t, got.ToxicFactors[1], "safe_factor")
	if src.Description != "--password supersecret" {
		t.Fatalf("caller payload mutated: %+v", src)
	}
}

func TestDispatchFindingsScrubsOutboundSecrets(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_webhook", Name: "Webhook", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": srv.URL, "secret": strings.Repeat("k", 16)},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Title = "Leaked token vf_leak123 in process args"
	finding.Description = "process ran --password supersecret then Authorization: Bearer vf_tokenabc1234"
	finding.Remediation = "rotate postgres://admin:toppass@db:5432/prod credentials"
	finding.RemediationCmd = "psql postgres://admin:toppass@db:5432/prod"
	finding.ToxicFactors = []string{"MYSQL_PWD=topsecret", "internet_exposed"}

	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")

	reqs := requests()
	requireEqual(t, len(reqs), 1)
	body := string(reqs[0].body)
	for _, leak := range []string{"supersecret", "vf_leak123", "vf_tokenabc1234", "toppass", "topsecret"} {
		if strings.Contains(body, leak) {
			t.Fatalf("delivered payload leaked %q: %s", leak, body)
		}
	}
	requireContains(t, body, collectors.RedactedValue)

	if strings.Contains(events[0].Title, "vf_leak123") {
		t.Fatalf("alert event title leaked secret: %q", events[0].Title)
	}
	requireContains(t, events[0].Title, collectors.RedactedValue)
	if finding.Description != "process ran --password supersecret then Authorization: Bearer vf_tokenabc1234" {
		t.Fatalf("source finding mutated: %q", finding.Description)
	}
}

func TestRouterWithTLSMinVersionWebhook(t *testing.T) {
	t.Parallel()
	srv12, hits12 := newAlertsTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
	r12 := NewRouterWithTLS(newFakeStore(webhookChannel("ch_tls12", srv12, "")), nil, tls.VersionTLS13)
	if r12.tlsMinVersion != tls.VersionTLS13 {
		t.Fatalf("tlsMinVersion = %#x, want %#x", r12.tlsMinVersion, tls.VersionTLS13)
	}
	events := r12.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "protocol version")
	requireEqual(t, hits12.Load(), 0)

	srv13, hits13 := newAlertsTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	r13 := NewRouterWithTLS(newFakeStore(webhookChannel("ch_tls13", srv13, "")), nil, tls.VersionTLS13)
	events = r13.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, hits13.Load(), 1)

	metaCh := models.AlertChannel{
		ID: "ch_meta", Name: "Metadata", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": "http://169.254.169.254/latest/meta-data/"},
	}
	rMeta := NewRouterWithTLS(newFakeStore(metaCh), nil, tls.VersionTLS13)
	events = rMeta.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "not allowed")
}

type mockSMTPResult struct {
	version uint16
	err     error
}

func startMockSMTPServer(t *testing.T, serverTLS *tls.Config) (string, string, <-chan mockSMTPResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	results := make(chan mockSMTPResult, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			results <- mockSMTPResult{err: err}
			return
		}
		version, err := serveMockSMTP(conn, serverTLS)
		results <- mockSMTPResult{version: version, err: err}
	}()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split mock smtp address: %v", err)
	}
	return host, port, results
}

func serveMockSMTP(conn net.Conn, serverTLS *tls.Config) (uint16, error) {
	defer conn.Close()
	reader := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) error {
		if _, err := reader.WriteString(line + "\r\n"); err != nil {
			return err
		}
		return reader.Flush()
	}
	if err := writeLine("220 localhost ESMTP"); err != nil {
		return 0, err
	}
	var version uint16
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return version, err
		}
		upper := strings.ToUpper(strings.TrimRight(line, "\r\n"))
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			if version == 0 {
				if err := writeLine("250-localhost"); err != nil {
					return version, err
				}
				if err := writeLine("250 STARTTLS"); err != nil {
					return version, err
				}
			} else if err := writeLine("250 localhost"); err != nil {
				return version, err
			}
		case strings.HasPrefix(upper, "HELO"):
			if err := writeLine("250 localhost"); err != nil {
				return version, err
			}
		case upper == "STARTTLS":
			if err := writeLine("220 2.0.0 Ready to start TLS"); err != nil {
				return version, err
			}
			tlsConn := tls.Server(conn, serverTLS.Clone())
			if err := tlsConn.Handshake(); err != nil {
				return version, err
			}
			version = tlsConn.ConnectionState().Version
			conn = tlsConn
			reader = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		case strings.HasPrefix(upper, "MAIL FROM:"):
			if err := writeLine("250 2.1.0 OK"); err != nil {
				return version, err
			}
		case strings.HasPrefix(upper, "RCPT TO:"):
			if err := writeLine("250 2.1.5 OK"); err != nil {
				return version, err
			}
		case upper == "DATA":
			if err := writeLine("354 End data with <CR><LF>.<CR><LF>"); err != nil {
				return version, err
			}
			for {
				dataLine, err := reader.ReadString('\n')
				if err != nil {
					return version, err
				}
				if strings.TrimRight(dataLine, "\r\n") == "." {
					break
				}
			}
			if err := writeLine("250 2.0.0 OK"); err != nil {
				return version, err
			}
		case upper == "QUIT":
			_ = writeLine("221 2.0.0 Bye")
			return version, nil
		case upper == "RSET", upper == "NOOP":
			if err := writeLine("250 OK"); err != nil {
				return version, err
			}
		default:
			if err := writeLine("500 Unknown command"); err != nil {
				return version, err
			}
		}
	}
}

func TestEmailNotifierTLSMinVersion(t *testing.T) {
	t.Parallel()
	payload := AlertPayload{
		Title:    "TLS 1.3 SMTP check",
		Severity: models.SeverityHigh,
		SentAt:   time.Now().UTC(),
	}
	t.Run("rejects TLS 1.2 only", func(t *testing.T) {
		host, port, _ := startMockSMTPServer(t, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{alertsTestServerCertificate},
		})
		n, err := newEmailNotifier(map[string]string{
			"smtp_host":        host,
			"smtp_port":        port,
			"from":             "from@example.com",
			"to":               "to@example.com",
			"require_starttls": "true",
		}, nil, tls.VersionTLS13)
		if err != nil {
			t.Fatalf("newEmailNotifier: %v", err)
		}
		err = n.Notify(context.Background(), payload)
		if err == nil {
			t.Fatal("expected TLS 1.2-only SMTP server to be rejected")
		}
		requireContains(t, err.Error(), "protocol version")
	})

	t.Run("accepts TLS 1.3", func(t *testing.T) {
		host, port, results := startMockSMTPServer(t, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{alertsTestServerCertificate},
		})
		n, err := newEmailNotifier(map[string]string{
			"smtp_host":        host,
			"smtp_port":        port,
			"from":             "from@example.com",
			"to":               "to@example.com",
			"require_starttls": "true",
		}, nil, tls.VersionTLS13)
		if err != nil {
			t.Fatalf("newEmailNotifier: %v", err)
		}
		if err := n.Notify(context.Background(), payload); err != nil {
			t.Fatalf("email Notify: %v", err)
		}
		result := <-results
		if result.err != nil {
			t.Fatalf("mock SMTP server: %v", result.err)
		}
		if result.version != tls.VersionTLS13 {
			t.Fatalf("negotiated TLS version %#x, want %#x", result.version, tls.VersionTLS13)
		}
	})
}

func testCase(id string) models.Case {
	return models.Case{
		WorkspaceID: models.DefaultWorkspaceID,
		ID:          id,
		HostID:      "host_1",
		Hostname:    "web-01",
		Episode:     1,
		Kind:        models.CaseKindPort,
		Target:      models.CaseTarget{Kind: models.CaseKindPort, Port: 22},
		State:       models.CaseStateOpen,
		Severity:    models.SeverityCritical,
	}
}

func TestCasePagerDutyDedupKey(t *testing.T) {
	t.Parallel()
	base := CasePagerDutyDedupKey("ws_1", "ch_1", "case_1", 1)
	if len(base) != 64 {
		t.Fatalf("dedup key length = %d, want 64", len(base))
	}
	if _, err := hex.DecodeString(base); err != nil {
		t.Fatalf("dedup key is not hex: %v", err)
	}
	requireEqual(t, CasePagerDutyDedupKey("ws_1", "ch_1", "case_1", 1), base)
	if base == CasePagerDutyDedupKey("ws_1", "ch_1", "case_1", 2) {
		t.Fatal("episode did not change dedup key")
	}
	if base == CasePagerDutyDedupKey("ws_2", "ch_1", "case_1", 1) ||
		base == CasePagerDutyDedupKey("ws_1", "ch_2", "case_1", 1) ||
		base == CasePagerDutyDedupKey("ws_1", "ch_1", "case_2", 1) {
		t.Fatal("dedup key did not separate inputs")
	}
}

type pagerDutyLifecycleRequest struct {
	RoutingKey  string          `json:"routing_key"`
	EventAction string          `json:"event_action"`
	DedupKey    string          `json:"dedup_key"`
	Payload     json.RawMessage `json:"payload"`
}

func TestCasePagerDutyLifecycle(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_1")
	st.cases = map[string]models.Case{c.ID: c}
	st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
	r := NewRouter(st, nil)
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()
	wantKey := CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)

	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch trigger: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)
	requireEqual(t, len(requests()), 0)
	triggerItem := st.outbox[0]
	requireEqual(t, triggerItem.Kind, models.DeliveryKindCaseAlert)
	requireEqual(t, triggerItem.DedupeKey, "case_alert:ch_pd:case_1:1:trigger")
	var tp CaseAlertOutboxPayload
	if err := json.Unmarshal([]byte(triggerItem.PayloadJSON), &tp); err != nil {
		t.Fatalf("decode case alert payload: %v", err)
	}
	requireEqual(t, tp.Action, CaseAlertActionTrigger)
	requireEqual(t, tp.DedupKey, wantKey)
	requireEqual(t, tp.CaseID, c.ID)
	requireEqual(t, tp.Episode, 1)

	if err := r.DeliverOutboxItem(ctx, triggerItem); err != nil {
		t.Fatalf("deliver trigger: %v", err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got pagerDutyLifecycleRequest
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode pagerduty trigger: %v", err)
	}
	requireEqual(t, got.RoutingKey, "rk-test")
	requireEqual(t, got.EventAction, "trigger")
	requireEqual(t, got.DedupKey, wantKey)
	if len(got.Payload) == 0 {
		t.Fatal("trigger payload missing")
	}
	state := st.cases[c.ID].DeliveryState[ch.ID]
	requireEqual(t, state.Triggered, true)
	requireEqual(t, state.Resolved, false)
	requireEqual(t, state.DedupKey, wantKey)

	current := st.cases[c.ID]
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), current, CaseAlertActionTrigger, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch duplicate trigger: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)

	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), current, CaseAlertActionAcknowledge, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch acknowledge: %v", err)
	}
	requireEqual(t, len(st.outbox), 2)
	ackItem := st.outbox[1]
	requireEqual(t, ackItem.DedupeKey, "case_alert:ch_pd:case_1:1:acknowledge")
	if err := r.DeliverOutboxItem(ctx, ackItem); err != nil {
		t.Fatalf("deliver acknowledge: %v", err)
	}
	reqs = requests()
	requireEqual(t, len(reqs), 2)
	got = pagerDutyLifecycleRequest{}
	if err := json.Unmarshal(reqs[1].body, &got); err != nil {
		t.Fatalf("decode pagerduty acknowledge: %v", err)
	}
	requireEqual(t, got.EventAction, "acknowledge")
	requireEqual(t, got.DedupKey, wantKey)
	if len(got.Payload) != 0 {
		t.Fatalf("acknowledge must not include payload: %s", reqs[1].body)
	}
	requireEqual(t, st.cases[c.ID].DeliveryState[ch.ID].Acknowledged, true)

	current = st.cases[c.ID]
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), current, CaseAlertActionAcknowledge, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch duplicate acknowledge: %v", err)
	}
	requireEqual(t, len(st.outbox), 2)

	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), current, CaseAlertActionResolve, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch resolve: %v", err)
	}
	requireEqual(t, len(st.outbox), 3)
	resolveItem := st.outbox[2]
	requireEqual(t, resolveItem.DedupeKey, "case_alert:ch_pd:case_1:1:resolve")
	if err := r.DeliverOutboxItem(ctx, resolveItem); err != nil {
		t.Fatalf("deliver resolve: %v", err)
	}
	reqs = requests()
	requireEqual(t, len(reqs), 3)
	var gotResolve pagerDutyLifecycleRequest
	if err := json.Unmarshal(reqs[2].body, &gotResolve); err != nil {
		t.Fatalf("decode pagerduty resolve: %v", err)
	}
	requireEqual(t, gotResolve.EventAction, "resolve")
	requireEqual(t, gotResolve.DedupKey, wantKey)
	if len(gotResolve.Payload) != 0 {
		t.Fatalf("resolve must not include payload: %s", reqs[2].body)
	}
	requireEqual(t, st.cases[c.ID].DeliveryState[ch.ID].Resolved, true)

	current = st.cases[c.ID]
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), current, CaseAlertActionResolve, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch duplicate resolve: %v", err)
	}
	requireEqual(t, len(st.outbox), 3)

	untriggered := testCase("case_2")
	st.cases[untriggered.ID] = untriggered
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), untriggered, CaseAlertActionResolve, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch untriggered resolve: %v", err)
	}
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), untriggered, CaseAlertActionAcknowledge, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch untriggered acknowledge: %v", err)
	}
	requireEqual(t, len(st.outbox), 3)

	forced := CaseAlertOutboxPayload{
		ChannelID: ch.ID, CaseID: untriggered.ID, HostID: untriggered.HostID, Hostname: untriggered.Hostname,
		Episode: 1, Action: CaseAlertActionResolve,
		DedupKey: CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, untriggered.ID, 1),
		Severity: untriggered.Severity, Title: "Case resolved",
	}
	forcedJSON, err := json.Marshal(forced)
	if err != nil {
		t.Fatalf("marshal forced resolve: %v", err)
	}
	if err := r.DeliverOutboxItem(ctx, models.DeliveryOutboxItem{
		WorkspaceID: models.DefaultWorkspaceID, Kind: models.DeliveryKindCaseAlert, PayloadJSON: string(forcedJSON),
	}); err != nil {
		t.Fatalf("deliver forced resolve: %v", err)
	}
	requireEqual(t, len(requests()), 3)
	requireEqual(t, st.cases[untriggered.ID].DeliveryState[ch.ID].Resolved, false)
}

func TestQueuedCaseTriggerDroppedWhenCaseObsolete(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		state  models.CaseState
		detach bool
	}{
		{"verified", models.CaseStateVerified, false},
		{"closed", models.CaseStateClosed, false},
		{"detached", models.CaseStateOpen, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, requests := newRecorder(t)
			ch := pagerDutyChannel("ch_pd", srv)
			st := newFakeStore(ch)
			c := testCase("case_obsolete")
			st.cases = map[string]models.Case{c.ID: c}
			r := NewRouter(st, nil)
			if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
				t.Fatalf("dispatch trigger: %v", err)
			}
			requireEqual(t, len(st.outbox), 1)
			updated := st.cases[c.ID]
			updated.State = tc.state
			if tc.detach {
				ms := time.Now().UTC().UnixMilli()
				updated.DetachedMs = &ms
			}
			st.cases[c.ID] = updated
			if err := r.DeliverOutboxItem(context.Background(), st.outbox[0]); err != nil {
				t.Fatalf("deliver obsolete trigger: %v", err)
			}
			requireEqual(t, len(requests()), 0)
			requireEqual(t, st.cases[c.ID].DeliveryState[ch.ID].Triggered, false)
		})
	}
}

func TestMaintenanceSuppressesTriggerButNotResolve(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	start := fixed.Add(-time.Hour).UnixMilli()
	end := fixed.Add(time.Hour).UnixMilli()
	cases := []struct {
		name string
		win  models.MaintenanceWindow
		tags map[string]string
	}{
		{
			name: "workspace",
			win:  models.MaintenanceWindow{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_ws", Scope: models.MaintenanceScopeWorkspace, StartsMs: start, EndsMs: end},
		},
		{
			name: "host",
			win:  models.MaintenanceWindow{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_host", Scope: models.MaintenanceScopeHost, HostID: "host_1", StartsMs: start, EndsMs: end},
		},
		{
			name: "tags",
			win:  models.MaintenanceWindow{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_tags", Scope: models.MaintenanceScopeTags, Selector: map[string]string{"env": "prod"}, StartsMs: start, EndsMs: end},
			tags: map[string]string{"env": "prod", "role": "web"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, requests := newRecorder(t)
			ch := pagerDutyChannel("ch_pd", srv)
			st := newFakeStore(ch)
			st.maintenanceWindows = []models.MaintenanceWindow{tc.win}
			c := testCase("case_maint")
			st.cases = map[string]models.Case{c.ID: c}
			r := NewRouter(st, nil)
			r.now = func() time.Time { return fixed }
			host := testHost()
			host.Tags = tc.tags

			if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, host, c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
				t.Fatalf("dispatch trigger: %v", err)
			}
			requireEqual(t, len(st.outbox), 0)
			requireEqual(t, len(requests()), 0)
			requireEqual(t, len(r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, host, []models.Finding{testFinding(models.SeverityCritical)}, testPolicy(), "")), 0)

			triggered := st.cases[c.ID]
			triggered.DeliveryState = map[string]models.CaseChannelDeliveryState{
				ch.ID: {Triggered: true, DedupKey: CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)},
			}
			st.cases[c.ID] = triggered
			if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, host, triggered, CaseAlertActionResolve, testPolicy(), ""); err != nil {
				t.Fatalf("dispatch resolve: %v", err)
			}
			requireEqual(t, len(st.outbox), 1)
			requireEqual(t, st.outbox[0].Kind, models.DeliveryKindCaseAlert)
			requireEqual(t, st.outbox[0].DedupeKey, "case_alert:ch_pd:case_maint:1:resolve")
			if err := r.DeliverOutboxItem(context.Background(), st.outbox[0]); err != nil {
				t.Fatalf("deliver resolve during maintenance: %v", err)
			}
			reqs := requests()
			requireEqual(t, len(reqs), 1)
			var got pagerDutyLifecycleRequest
			if err := json.Unmarshal(reqs[0].body, &got); err != nil {
				t.Fatalf("decode resolve: %v", err)
			}
			requireEqual(t, got.EventAction, "resolve")
		})
	}
}

func TestStormAutoPauseSuppressesTriggersButNotResolve(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	st.cases = map[string]models.Case{}
	r := NewRouter(st, nil)
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()

	for i := 0; i < 20; i++ {
		c := testCase(fmt.Sprintf("case_%02d", i))
		st.cases[c.ID] = c
		if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), "https://vulnfrog.example"); err != nil {
			t.Fatalf("dispatch trigger %d: %v", i, err)
		}
	}
	requireEqual(t, len(st.outbox), 20)
	var triggers, summaries int
	for _, item := range st.outbox {
		switch item.Kind {
		case models.DeliveryKindCaseAlert:
			triggers++
			var p CaseAlertOutboxPayload
			if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
				t.Fatalf("decode trigger: %v", err)
			}
			if p.CaseID == "case_19" {
				t.Fatal("20th case trigger should be suppressed by storm pause")
			}
		case models.DeliveryKindAlert:
			summaries++
			if !strings.Contains(item.DedupeKey, "storm") {
				t.Fatalf("summary dedupe key missing storm marker: %q", item.DedupeKey)
			}
			var p AlertOutboxPayload
			if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
				t.Fatalf("decode summary: %v", err)
			}
			requireContains(t, strings.ToLower(p.Payload.Title), "storm")
		default:
			t.Fatalf("unexpected outbox kind %q", item.Kind)
		}
	}
	requireEqual(t, triggers, 19)
	requireEqual(t, summaries, 1)

	extra := testCase("case_20")
	st.cases[extra.ID] = extra
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), extra, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
		t.Fatalf("dispatch paused trigger: %v", err)
	}
	requireEqual(t, len(st.outbox), 20)

	first := st.cases["case_00"]
	first.DeliveryState = map[string]models.CaseChannelDeliveryState{
		ch.ID: {Triggered: true, DedupKey: CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, first.ID, first.Episode)},
	}
	st.cases[first.ID] = first
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), first, CaseAlertActionResolve, testPolicy(), ""); err != nil {
		t.Fatalf("dispatch resolve during storm: %v", err)
	}
	requireEqual(t, len(st.outbox), 21)
	resolveItem := st.outbox[20]
	requireEqual(t, resolveItem.Kind, models.DeliveryKindCaseAlert)
	requireEqual(t, resolveItem.DedupeKey, "case_alert:ch_pd:case_00:1:resolve")
	if err := r.DeliverOutboxItem(ctx, resolveItem); err != nil {
		t.Fatalf("deliver resolve during storm: %v", err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got pagerDutyLifecycleRequest
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode resolve: %v", err)
	}
	requireEqual(t, got.EventAction, "resolve")
}

func TestCaseTriggerInFlightResolveStillIssued(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	triggerStarted := make(chan struct{})
	releaseTrigger := make(chan struct{})
	var startOnce sync.Once
	var mu sync.Mutex
	var actions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var event pagerDutyLifecycleRequest
		_ = json.Unmarshal(body, &event)
		mu.Lock()
		actions = append(actions, event.EventAction)
		mu.Unlock()
		if event.EventAction == CaseAlertActionTrigger {
			startOnce.Do(func() { close(triggerStarted) })
			<-releaseTrigger
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_race")
	st.cases = map[string]models.Case{c.ID: c}
	st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()

	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch trigger: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)
	triggerItem := st.outbox[0]

	done := make(chan error, 1)
	go func() {
		done <- r.DeliverOutboxItem(ctx, triggerItem)
	}()
	select {
	case <-triggerStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("trigger request did not start")
	}

	st.mu.Lock()
	current := st.cases[c.ID]
	st.mu.Unlock()
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), current, CaseAlertActionResolve, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch in-flight resolve: %v", err)
	}
	st.mu.Lock()
	outboxDuringTrigger := len(st.outbox)
	st.mu.Unlock()
	requireEqual(t, outboxDuringTrigger, 1)

	close(releaseTrigger)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("deliver trigger: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("trigger delivery did not complete")
	}

	st.mu.Lock()
	outbox := append([]models.DeliveryOutboxItem(nil), st.outbox...)
	st.mu.Unlock()
	requireEqual(t, len(outbox), 2)
	var resolvePayload CaseAlertOutboxPayload
	if err := json.Unmarshal([]byte(outbox[1].PayloadJSON), &resolvePayload); err != nil {
		t.Fatalf("decode resolve payload: %v", err)
	}
	requireEqual(t, resolvePayload.Action, CaseAlertActionResolve)
	if err := r.DeliverOutboxItem(ctx, outbox[1]); err != nil {
		t.Fatalf("deliver reconciled resolve: %v", err)
	}

	mu.Lock()
	gotActions := append([]string(nil), actions...)
	mu.Unlock()
	requireEqual(t, len(gotActions), 2)
	requireEqual(t, gotActions[0], CaseAlertActionTrigger)
	requireEqual(t, gotActions[1], CaseAlertActionResolve)

	st.mu.Lock()
	finalState := st.cases[c.ID].DeliveryState[ch.ID]
	st.mu.Unlock()
	requireEqual(t, finalState.Triggered, true)
	requireEqual(t, finalState.Resolved, true)
	requireEqual(t, finalState.DesiredAction, "")
}

func TestQueuedAlertsRecheckMaintenanceBeforeDelivery(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	activeMaintenance := []models.MaintenanceWindow{{
		WorkspaceID: models.DefaultWorkspaceID,
		ID:          "mw_active",
		Scope:       models.MaintenanceScopeWorkspace,
		StartsMs:    fixed.Add(-time.Hour).UnixMilli(),
		EndsMs:      fixed.Add(time.Hour).UnixMilli(),
	}}

	t.Run("queued case trigger dropped when maintenance starts", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := pagerDutyChannel("ch_pd", srv)
		st := newFakeStore(ch)
		c := testCase("case_queued_maint")
		st.cases = map[string]models.Case{c.ID: c}
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		requireEqual(t, len(st.outbox), 1)
		st.maintenanceWindows = activeMaintenance
		if err := r.DeliverOutboxItem(context.Background(), st.outbox[0]); err != nil {
			t.Fatalf("deliver queued trigger during maintenance: %v", err)
		}
		requireEqual(t, len(requests()), 0)
		requireEqual(t, st.cases[c.ID].DeliveryState[ch.ID].Triggered, false)
	})

	t.Run("host offline suppressed during maintenance", func(t *testing.T) {
		srv, requests := newRecorder(t)
		st := newFakeStore(webhookChannel("ch_webhook", srv, ""))
		st.maintenanceWindows = activeMaintenance
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		events := r.DispatchHostOffline(context.Background(), models.DefaultWorkspaceID, testHost(), testPolicy(), "https://vulnfrog.example")
		requireEqual(t, len(events), 0)
		requireEqual(t, len(requests()), 0)
	})

	t.Run("queued legacy trigger dropped when maintenance starts", func(t *testing.T) {
		srv, requests := newRecorder(t)
		st := newFakeStore(webhookChannel("ch_webhook", srv, ""))
		st.maintenanceWindows = activeMaintenance
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		payload := AlertOutboxPayload{
			ChannelID: "ch_webhook",
			HostID:    "host_1",
			Payload: AlertPayload{
				WorkspaceID: models.DefaultWorkspaceID,
				HostID:      "host_1",
				Hostname:    "web-01",
				Fingerprint: "fp-queued",
				Title:       "Queued trigger",
				Severity:    models.SeverityHigh,
				SentAt:      fixed,
			},
		}
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal legacy payload: %v", err)
		}
		if err := r.DeliverOutboxItem(context.Background(), models.DeliveryOutboxItem{
			WorkspaceID: models.DefaultWorkspaceID,
			Kind:        models.DeliveryKindAlert,
			PayloadJSON: string(data),
		}); err != nil {
			t.Fatalf("deliver legacy trigger during maintenance: %v", err)
		}
		requireEqual(t, len(requests()), 0)
		requireEqual(t, len(st.events), 0)
	})
}

var alertsTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) { return sqlite.Open(path) })

func newAlertSQLite(t *testing.T) *sqlite.SQLiteStore {
	t.Helper()
	s, _ := testdb.OpenFile(t, alertsTestDBTemplate, "alerts.db", sqlite.Open)
	return s
}

func alertHash(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	return sum[:]
}

func alertHashArray(seed string) [32]byte {
	return sha256.Sum256([]byte(seed))
}

func seedSQLiteAlertCase(t *testing.T, s *sqlite.SQLiteStore, hostID, caseID string, caseSeverity models.Severity, findings []models.Finding, suppressed map[string]bool, baselineSnapshot string, hostRevision int64) models.Case {
	t.Helper()
	ctx := context.Background()
	const ws = models.DefaultWorkspaceID
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	if err := s.UpsertHost(ctx, models.Host{
		ID: hostID, WorkspaceID: ws, Hostname: hostID + "-host", Status: models.HostStatusOnline,
		LatestSnapshotID: baselineSnapshot, Revision: hostRevision,
	}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	for _, f := range findings {
		if suppressed[f.Fingerprint] {
			if err := s.UpsertSuppression(ctx, models.Suppression{
				WorkspaceID: ws, Fingerprint: f.Fingerprint, Reason: "test", CreatedBy: "tester",
			}); err != nil {
				t.Fatalf("upsert suppression: %v", err)
			}
		}
	}
	if len(findings) > 0 {
		if _, err := s.UpsertFindings(ctx, ws, hostID, findings, now); err != nil {
			t.Fatalf("upsert findings: %v", err)
		}
	}
	host, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	state, err := s.GetHostCaseState(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host case state: %v", err)
	}
	c := models.Case{
		WorkspaceID: ws, ID: caseID, HostID: hostID, Hostname: hostID + "-host",
		CaseKey: alertHash("case-key-" + caseID), Episode: 1, Kind: models.CaseKindPackage,
		Target: models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"},
		State:  models.CaseStateOpen, Severity: caseSeverity,
		MemberHash: alertHash("member-" + caseID), CreatedMs: nowMs, UpdatedMs: nowMs, LastSeenMs: nowMs,
	}
	caseFindings := make([]models.CaseFinding, 0, len(findings))
	for _, f := range findings {
		caseFindings = append(caseFindings, models.CaseFinding{
			WorkspaceID: ws, CaseID: caseID, FindingID: f.ID, Fingerprint: f.Fingerprint,
			RuleID: f.RuleID, Category: f.Category, TargetHash: alertHash("target-" + f.ID),
			FirstSeenMs: nowMs, LastSeenMs: nowMs, Active: true,
		})
	}
	if err := s.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: ws, HostID: hostID,
		ExpectedCaseGeneration: state.CaseGeneration, ExpectedHostRevision: host.Revision,
		ExpectedSnapshotID: state.VerificationSnapshotID,
		UpsertCases:        []models.Case{c},
		CaseFindings:       map[string][]models.CaseFinding{caseID: caseFindings},
		ClearCasePending:   true,
	}); err != nil {
		t.Fatalf("apply reconciliation: %v", err)
	}
	got, err := s.GetCase(ctx, ws, caseID)
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	return *got
}

func alertPredicateSetJSON(t *testing.T, kind models.CaseKind, preds ...models.FrozenPredicate) string {
	t.Helper()
	raw, err := json.Marshal(models.FrozenPredicateSet{Version: 1, CaseKind: kind, Predicates: preds})
	if err != nil {
		t.Fatalf("marshal predicate set: %v", err)
	}
	return string(raw)
}

func alertCaseProofResult(id, family, findingID string) proof.PredicateResult {
	return proof.PredicateResult{
		ID: id, Family: family, Status: "passed",
		EvidenceRefs: []proof.EvidenceRef{{
			Kind: "package_inventory", Collector: "packages", ID: findingID,
			Hash: "sha256:" + hex.EncodeToString(alertHash("evidence-ref-"+id)),
		}},
	}
}

func alertSignedCaseProof(t *testing.T, priv *ecdsa.PrivateKey, ws, caseID, changeID, hostID, snapshotID, govID, proofID string, hostRev int64, memberHash, evidenceHash []byte, observedMs, verifiedMs int64, predicates []proof.PredicateResult, closure []models.CaseProofClosureFinding) models.CaseProof {
	t.Helper()
	payload := proof.Payload{
		Schema: proof.SchemaVersion, WorkspaceID: ws, CaseID: caseID, ChangeID: changeID,
		HostID: hostID, SnapshotID: snapshotID, HostRevision: hostRev,
		MemberHash:       "sha256:" + hex.EncodeToString(memberHash),
		EvidenceHash:     "sha256:" + hex.EncodeToString(evidenceHash),
		PredicateVersion: 1, VerifierVersion: "v1", ObservedAtMs: observedMs, VerifiedAtMs: verifiedMs,
		GovernanceEventID: govID, Result: "passed", Predicates: predicates,
	}
	signed, err := proof.Sign(payload, priv)
	if err != nil {
		t.Fatalf("sign proof: %v", err)
	}
	closureJSON, err := json.Marshal(closure)
	if err != nil {
		t.Fatalf("marshal closure findings: %v", err)
	}
	return models.CaseProof{
		WorkspaceID: ws, ID: proofID, CaseID: caseID, ChangeID: changeID, SnapshotID: snapshotID,
		HostRevision: hostRev, PredicateVersion: 1, VerifierVersion: "v1",
		ObservedMs: observedMs, VerifiedMs: verifiedMs,
		MemberHash: append([]byte(nil), memberHash...), EvidenceHash: append([]byte(nil), evidenceHash...),
		PayloadJSON: signed.PayloadJSON, PayloadHash: append([]byte(nil), signed.PayloadHash[:]...),
		SignatureDER: append([]byte(nil), signed.SignatureDER...), SigningKeyID: signed.SigningKeyID,
		GovernanceEventID: govID, ClosureFindingsJSON: string(closureJSON),
	}
}

type alertBlockingPagerDuty struct {
	srv        *httptest.Server
	started    chan struct{}
	release    chan struct{}
	startOnce  sync.Once
	releaseOne sync.Once
	mu         sync.Mutex
	actions    []string
	dedupKeys  []string
}

func newAlertBlockingPagerDuty(t *testing.T, blockAction string) *alertBlockingPagerDuty {
	t.Helper()
	b := &alertBlockingPagerDuty{started: make(chan struct{}), release: make(chan struct{})}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req pagerDutyLifecycleRequest
		_ = json.Unmarshal(body, &req)
		b.mu.Lock()
		b.actions = append(b.actions, req.EventAction)
		b.dedupKeys = append(b.dedupKeys, req.DedupKey)
		b.mu.Unlock()
		if req.EventAction == blockAction {
			b.startOnce.Do(func() { close(b.started) })
			<-b.release
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() {
		b.releaseAll()
		b.srv.Close()
	})
	return b
}

func (b *alertBlockingPagerDuty) releaseAll() {
	b.releaseOne.Do(func() { close(b.release) })
}

func (b *alertBlockingPagerDuty) snapshot() ([]string, []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.actions...), append([]string(nil), b.dedupKeys...)
}

func TestCaseResolveOutboxReconciliationSQLite(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_b5"
	const caseID = "case_b5"
	const findingID = "fnd_b5"
	const baseURL = "https://vulnfrog.example"
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	for _, path := range []string{"manual_resolution", "case_verification", "host_detach"} {
		t.Run(path, func(t *testing.T) {
			ctx := context.Background()
			s := newAlertSQLite(t)
			pd := newAlertBlockingPagerDuty(t, CaseAlertActionTrigger)
			ch := pagerDutyChannel("ch_pd", pd.srv)
			ch.WorkspaceID = ws
			if err := s.UpsertAlertChannel(ctx, ch); err != nil {
				t.Fatalf("upsert channel: %v", err)
			}
			finding := models.Finding{
				ID: findingID, Fingerprint: "fp-b5", RuleID: "rule-b5",
				Category: models.CategoryCVE, Severity: models.SeverityCritical,
				Title: "vuln", Description: "desc",
			}
			baseline := ""
			revision := int64(1)
			if path == "case_verification" {
				baseline = "snap_base_b5"
				revision = 2
			}
			c := seedSQLiteAlertCase(t, s, hostID, caseID, models.SeverityCritical, []models.Finding{finding}, nil, baseline, revision)
			hostPtr, err := s.GetHost(ctx, ws, hostID)
			if err != nil {
				t.Fatalf("get host: %v", err)
			}
			host := *hostPtr
			r := NewRouter(s, nil)
			r.now = func() time.Time { return fixed }

			if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
				t.Fatalf("dispatch trigger: %v", err)
			}
			triggerItems, err := s.ClaimPendingDeliveries(ctx, fixed.Add(time.Second), time.Minute, 20)
			if err != nil || len(triggerItems) != 1 {
				t.Fatalf("claim trigger items = %+v, %v", triggerItems, err)
			}
			triggerItem := triggerItems[0]
			requireEqual(t, triggerItem.DedupeKey, "case_alert:ch_pd:case_b5:1:trigger")
			done := make(chan error, 1)
			go func() { done <- r.DeliverOutboxItem(ctx, triggerItem) }()
			select {
			case <-pd.started:
			case <-time.After(2 * time.Second):
				t.Fatal("trigger request did not start")
			}

			fresh, err := s.GetCase(ctx, ws, caseID)
			if err != nil {
				t.Fatalf("get fresh case: %v", err)
			}
			if err := r.DispatchCaseEvent(ctx, ws, host, *fresh, CaseAlertActionAcknowledge, testPolicy(), baseURL); err != nil {
				t.Fatalf("dispatch acknowledge: %v", err)
			}

			switch path {
			case "manual_resolution":
				fresh, err = s.GetCase(ctx, ws, caseID)
				if err != nil {
					t.Fatalf("get case before resolve: %v", err)
				}
				outbox := BuildCaseResolveOutboxItems(ws, host, *fresh, baseURL, fixed)
				if len(outbox) != 1 {
					t.Fatalf("BuildCaseResolveOutboxItems returned %d items, want 1", len(outbox))
				}
				requireEqual(t, outbox[0].DedupeKey, "case_alert:ch_pd:case_b5:1:resolve")
				if _, err := s.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
					WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: fresh.Version,
					Actor: "alice", Reason: "resolved", ResolutionKind: models.CaseResolutionManual,
					NowMs: fixed.UnixMilli(), OutboxItems: outbox,
				}); err != nil {
					t.Fatalf("resolve case manual: %v", err)
				}
			case "case_verification":
				fresh, err = s.GetCase(ctx, ws, caseID)
				if err != nil {
					t.Fatalf("get case before verification: %v", err)
				}
				preHS, err := s.GetHostCaseState(ctx, ws, hostID)
				if err != nil {
					t.Fatalf("get host case state before change: %v", err)
				}
				predicate := models.FrozenPredicate{ID: "pred-1", Family: "package", FindingID: findingID}
				deployRevision := int64(2)
				predicateVersion := 1
				epoch := "ep_b5"
				changeID := "chg_b5"
				dep, err := s.RecordCaseChange(ctx, store.RecordCaseChangeParams{
					WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: fresh.Version,
					ExpectedCaseGeneration: preHS.CaseGeneration,
					Change: models.CaseChange{
						ID: changeID, IdempotencyKey: "idem-chg-b5", RequestHash: alertHash("req-chg-b5"),
						Kind: models.CaseChangeKindCommit, RepositoryRef: "repo", ChangeRef: "c1",
						CommitDigest: "sha1:" + strings.Repeat("c", 40), Phase: models.CaseChangePhaseDeployed,
						ActorKind: "user", ActorID: "alice", CreatedMs: fixed.UnixMilli(),
						DeploymentRevision: &deployRevision, BaselineSnapshotID: baseline,
						BaselineMemberHash: append([]byte(nil), fresh.MemberHash...),
						PredicateVersion:   &predicateVersion,
						PredicatesJSON:     alertPredicateSetJSON(t, models.CaseKindPackage, predicate),
					},
					NewEvidenceEpoch: epoch, NowMs: fixed.UnixMilli(),
				})
				if err != nil {
					t.Fatalf("record deployed change: %v", err)
				}
				snapVerify := "snap_verify_b5"
				if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: hostID + "-host"},
					models.Snapshot{ID: snapVerify, CollectedAt: fixed, CreatedAt: fixed}, nil, nil,
					&models.SnapshotEvidenceMeta{
						WorkspaceID: ws, SnapshotID: snapVerify, HostID: hostID, EvidenceEpoch: epoch,
						CollectorsJSON: `{"osv":"ok"}`, CreatedMs: fixed.UnixMilli(),
					}, false, "", 0); err != nil {
					t.Fatalf("accept verification snapshot: %v", err)
				}
				h, err := s.GetHost(ctx, ws, hostID)
				if err != nil {
					t.Fatalf("get host before analysis: %v", err)
				}
				if _, _, err := s.CommitHostAnalysisWithEvidence(ctx, ws, hostID, h.Revision, models.OriginSnapshot, snapVerify, false, true, nil, nil, fixed); err != nil {
					t.Fatalf("commit host analysis: %v", err)
				}
				hs, err := s.GetHostCaseState(ctx, ws, hostID)
				if err != nil {
					t.Fatalf("get host case state: %v", err)
				}
				cur, err := s.GetCase(ctx, ws, caseID)
				if err != nil {
					t.Fatalf("get case before resolve outbox: %v", err)
				}
				hostNow, err := s.GetHost(ctx, ws, hostID)
				if err != nil {
					t.Fatalf("get host for outbox: %v", err)
				}
				outbox := BuildCaseResolveOutboxItems(ws, *hostNow, *cur, baseURL, fixed)
				if len(outbox) != 1 {
					t.Fatalf("BuildCaseResolveOutboxItems returned %d items, want 1", len(outbox))
				}
				requireEqual(t, outbox[0].DedupeKey, "case_alert:ch_pd:case_b5:1:resolve")
				privPEM, _, _, err := proof.GenerateKeyPair()
				if err != nil {
					t.Fatalf("generate proof key: %v", err)
				}
				priv, err := proof.ParsePrivateKeyPEM(privPEM)
				if err != nil {
					t.Fatalf("parse proof key: %v", err)
				}
				closure := []models.CaseProofClosureFinding{{
					FindingID: findingID, Fingerprint: finding.Fingerprint, RuleID: finding.RuleID,
					Category: finding.Category, Title: finding.Title, Severity: finding.Severity,
					FirstSeenAt: fixed, HostID: hostID, Hostname: hostID + "-host",
				}}
				prf := alertSignedCaseProof(t, priv, ws, caseID, changeID, hostID, snapVerify, "aud_verify_b5", "prf_b5",
					hs.Revision, cur.MemberHash, alertHash("evidence-b5"), fixed.UnixMilli(), fixed.UnixMilli(),
					[]proof.PredicateResult{alertCaseProofResult("pred-1", "package", findingID)}, closure)
				if _, err := s.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
					WorkspaceID: ws, SigningPublicKey: &priv.PublicKey, CaseID: caseID,
					ExpectedCaseVersion: dep.Case.Version, ExpectedHostRev: hs.Revision,
					ExpectedSnapshotID: snapVerify, ExpectedChangeID: changeID,
					ExpectedCaseGeneration: hs.CaseGeneration, ExpectedEvidenceEpoch: epoch,
					ExpectedMemberHash: dep.Case.MemberHash, Proof: prf,
					GovernanceAudit: store.GovernanceAuditAppendParams{
						WorkspaceID: ws, EventID: "aud_verify_b5", EventTimeMs: fixed.UnixMilli(),
						PayloadHash: alertHashArray("audit-b5"), PayloadJSON: `{"event":"case.verified"}`,
					},
					OutboxItems: outbox, NowMs: fixed.UnixMilli(),
				}); err != nil {
					t.Fatalf("commit case verification: %v", err)
				}
			case "host_detach":
				if err := s.DeleteHost(ctx, ws, hostID); err != nil {
					t.Fatalf("delete host: %v", err)
				}
			}

			type blockedDelivery struct {
				item models.DeliveryOutboxItem
				done chan error
			}
			var blocked []blockedDelivery
			for i := 0; i < 4; i++ {
				items, err := s.ClaimPendingDeliveries(ctx, fixed.Add(time.Second), time.Minute, 20)
				if err != nil {
					t.Fatalf("claim pre-release deliveries: %v", err)
				}
				if len(items) == 0 {
					break
				}
				for _, item := range items {
					if item.ID == triggerItem.ID {
						t.Fatal("in-flight trigger item was reclaimed before completion")
					}
					b := blockedDelivery{item: item, done: make(chan error, 1)}
					go func() { b.done <- r.DeliverOutboxItem(ctx, b.item) }()
					blocked = append(blocked, b)
				}
			}
			for _, b := range blocked {
				select {
				case err := <-b.done:
					t.Fatalf("pre-release delivery %s bypassed incident lock: %v", b.item.DedupeKey, err)
				default:
				}
			}

			pd.releaseAll()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("deliver trigger: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("trigger delivery did not complete")
			}
			if err := s.MarkDeliverySucceeded(ctx, triggerItem.ID, fixed); err != nil {
				t.Fatalf("mark trigger delivery succeeded: %v", err)
			}
			for _, b := range blocked {
				select {
				case err := <-b.done:
					if err != nil {
						t.Fatalf("deliver pre-release outbox item %s: %v", b.item.DedupeKey, err)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("blocked pre-release delivery %s did not complete", b.item.DedupeKey)
				}
				if err := s.MarkDeliverySucceeded(ctx, b.item.ID, fixed); err != nil {
					t.Fatalf("mark pre-release delivery succeeded: %v", err)
				}
			}

			reconciledKey := ""
			for i := 0; i < 8; i++ {
				items, err := s.ClaimPendingDeliveries(ctx, fixed.Add(time.Second), time.Minute, 20)
				if err != nil {
					t.Fatalf("claim reconciled deliveries: %v", err)
				}
				if len(items) == 0 {
					break
				}
				for _, item := range items {
					if strings.HasPrefix(item.DedupeKey, "case_alert:reconciled:resolve:") {
						reconciledKey = item.DedupeKey
					}
					if err := r.DeliverOutboxItem(ctx, item); err != nil {
						t.Fatalf("deliver reconciled outbox item %s: %v", item.DedupeKey, err)
					}
					if err := s.MarkDeliverySucceeded(ctx, item.ID, fixed); err != nil {
						t.Fatalf("mark reconciled delivery succeeded: %v", err)
					}
				}
			}
			requireEqual(t, reconciledKey, "case_alert:reconciled:resolve:ch_pd:case_b5:1")

			actions, dedupKeys := pd.snapshot()
			if len(actions) != 2 {
				t.Fatalf("pagerduty actions = %v, want [trigger resolve]", actions)
			}
			requireEqual(t, actions[0], CaseAlertActionTrigger)
			requireEqual(t, actions[1], CaseAlertActionResolve)
			wantKey := CasePagerDutyDedupKey(ws, ch.ID, caseID, 1)
			requireEqual(t, dedupKeys[0], wantKey)
			requireEqual(t, dedupKeys[1], wantKey)
		})
	}
}

func TestDispatchCaseEscalationUsesCaseDedupKey(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_escalate")
	c.DeliveryState = map[string]models.CaseChannelDeliveryState{
		ch.ID: {Triggered: true, DedupKey: CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)},
	}
	st.cases = map[string]models.Case{c.ID: c}
	st.seedOpenCaseFinding(c.ID, models.SeverityHigh)
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()
	wantKey := CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)

	open := testFinding(models.SeverityHigh)
	open.ID = "fnd_case_escalate"
	open.Fingerprint = "fp_case_escalate"
	suppressed := testFinding(models.SeverityCritical)
	suppressed.ID = "fnd_suppressed"
	suppressed.Fingerprint = "fp-suppressed"
	suppressed.Status = models.FindingStatusSuppressed
	if err := r.DispatchCaseEscalation(ctx, models.DefaultWorkspaceID, testHost(), c, []models.Finding{suppressed, open}, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch escalation: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)
	item := st.outbox[0]
	requireEqual(t, item.Kind, models.DeliveryKindCaseAlert)
	if !strings.HasPrefix(item.DedupeKey, "case_alert:escalation:ch_pd:case_escalate:1:") {
		t.Fatalf("escalation dedupe key = %q", item.DedupeKey)
	}
	var payload CaseAlertOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		t.Fatalf("decode escalation payload: %v", err)
	}
	requireEqual(t, payload.CaseID, c.ID)
	requireEqual(t, payload.DedupKey, wantKey)
	requireEqual(t, payload.Action, CaseAlertActionTrigger)
	requireEqual(t, payload.Severity, models.SeverityHigh)
	requireEqual(t, payload.Escalation, true)

	if err := r.DeliverOutboxItem(ctx, item); err != nil {
		t.Fatalf("deliver escalation: %v", err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got pagerDutyLifecycleRequest
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode pagerduty escalation: %v", err)
	}
	requireEqual(t, got.EventAction, CaseAlertActionTrigger)
	requireEqual(t, got.DedupKey, wantKey)

	fresh := st.cases[c.ID]
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), fresh, CaseAlertActionResolve, testPolicy(), ""); err != nil {
		t.Fatalf("dispatch resolve after escalation: %v", err)
	}
	requireEqual(t, len(st.outbox), 2)
	if err := r.DeliverOutboxItem(ctx, st.outbox[1]); err != nil {
		t.Fatalf("deliver resolve after escalation: %v", err)
	}
	reqs = requests()
	requireEqual(t, len(reqs), 2)
	got = pagerDutyLifecycleRequest{}
	if err := json.Unmarshal(reqs[1].body, &got); err != nil {
		t.Fatalf("decode pagerduty resolve: %v", err)
	}
	requireEqual(t, got.EventAction, CaseAlertActionResolve)
	requireEqual(t, got.DedupKey, wantKey)
}

func TestDispatchCaseEscalationMaintenanceAndFilters(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	t.Run("suppressed or closed cases are skipped", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := pagerDutyChannel("ch_pd", srv)
		st := newFakeStore(ch)
		c := testCase("case_skip")
		st.cases = map[string]models.Case{c.ID: c}
		r := NewRouter(st, nil)
		suppressed := testFinding(models.SeverityCritical)
		suppressed.Status = models.FindingStatusSuppressed
		if err := r.DispatchCaseEscalation(context.Background(), models.DefaultWorkspaceID, testHost(), c, []models.Finding{suppressed}, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch suppressed-only escalation: %v", err)
		}
		closed := c
		closed.State = models.CaseStateClosed
		if err := r.DispatchCaseEscalation(context.Background(), models.DefaultWorkspaceID, testHost(), closed, []models.Finding{testFinding(models.SeverityCritical)}, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch closed escalation: %v", err)
		}
		requireEqual(t, len(st.outbox), 0)
		requireEqual(t, len(requests()), 0)
	})
	t.Run("maintenance fails closed", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := pagerDutyChannel("ch_pd", srv)
		st := newFakeStore(ch)
		c := testCase("case_maint_err")
		st.cases = map[string]models.Case{c.ID: c}
		r := NewRouter(failingMaintenanceStore{fakeStore: st}, nil)
		err := r.DispatchCaseEscalation(context.Background(), models.DefaultWorkspaceID, testHost(), c, []models.Finding{testFinding(models.SeverityCritical)}, testPolicy(), "")
		if err == nil {
			t.Fatal("expected maintenance lookup error")
		}
		requireEqual(t, len(st.outbox), 0)
		requireEqual(t, len(requests()), 0)

		st.maintenanceWindows = []models.MaintenanceWindow{{
			WorkspaceID: models.DefaultWorkspaceID, ID: "mw", Scope: models.MaintenanceScopeWorkspace,
			StartsMs: fixed.Add(-time.Hour).UnixMilli(), EndsMs: fixed.Add(time.Hour).UnixMilli(),
		}}
		r = NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEscalation(context.Background(), models.DefaultWorkspaceID, testHost(), c, []models.Finding{testFinding(models.SeverityCritical)}, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch during maintenance: %v", err)
		}
		requireEqual(t, len(st.outbox), 0)
		requireEqual(t, len(requests()), 0)
	})
}

func TestPagerDutyCaseAlertRequiresDedupKey(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	n, err := newPagerDutyNotifier(map[string]string{"routing_key": "rk-test", "endpoint": srv.URL}, nil)
	if err != nil {
		t.Fatalf("new pagerduty notifier: %v", err)
	}
	err = n.Notify(context.Background(), AlertPayload{
		WorkspaceID: models.DefaultWorkspaceID, CaseID: "case_1",
		Fingerprint: "fp-1", Title: "Case opened", Severity: models.SeverityHigh,
	})
	if err == nil || err.Error() != "pagerduty: case alert missing dedup_key" {
		t.Fatalf("notify err = %v, want missing dedup_key", err)
	}
	requireEqual(t, len(requests()), 0)

	if err := n.Notify(context.Background(), AlertPayload{
		WorkspaceID: models.DefaultWorkspaceID, CaseID: "case_1", DedupKey: "case-dedup",
		Fingerprint: "fp-1", Title: "Case opened", Severity: models.SeverityHigh,
	}); err != nil {
		t.Fatalf("notify with dedup key: %v", err)
	}
	requireEqual(t, len(requests()), 1)
}

func TestDispatchFindingsRoutesActiveCaseUnderCaseDedupKey(t *testing.T) {
	t.Parallel()
	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_route")
	st.cases = map[string]models.Case{c.ID: c}
	finding := testFinding(models.SeverityHigh)
	st.findings = map[string]models.Finding{finding.ID: finding}
	st.caseFindings = map[string][]models.CaseFinding{
		c.ID: {{WorkspaceID: models.DefaultWorkspaceID, CaseID: c.ID, FindingID: finding.ID, Active: true}},
	}
	r := NewRouter(st, nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "https://vulnfrog.example")
	requireEqual(t, len(events), 0)
	requireEqual(t, len(requests()), 0)
	requireEqual(t, len(st.outbox), 1)
	item := st.outbox[0]
	requireEqual(t, item.Kind, models.DeliveryKindCaseAlert)
	if !strings.HasPrefix(item.DedupeKey, "case_alert:escalation:ch_pd:case_route:1:") {
		t.Fatalf("active case finding not routed as escalation: %q", item.DedupeKey)
	}
	var payload CaseAlertOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		t.Fatalf("decode escalation payload: %v", err)
	}
	wantKey := CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)
	requireEqual(t, payload.CaseID, c.ID)
	requireEqual(t, payload.DedupKey, wantKey)
	requireEqual(t, payload.DedupKey == finding.Fingerprint, false)
}

func TestDispatchCaseEventUsesOpenFindingSeverityOnly(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_b7"
	const baseURL = "https://vulnfrog.example"
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	newCase := func(t *testing.T, caseID string, findings []models.Finding, suppressed map[string]bool, minSeverity models.Severity) (*sqlite.SQLiteStore, *Router, *alertBlockingPagerDuty, models.Case, models.Host, models.AlertChannel) {
		t.Helper()
		s := newAlertSQLite(t)
		pd := newAlertBlockingPagerDuty(t, "never")
		ch := pagerDutyChannel("ch_pd", pd.srv)
		ch.WorkspaceID = ws
		ch.MinSeverity = minSeverity
		if err := s.UpsertAlertChannel(ctx, ch); err != nil {
			t.Fatalf("upsert channel: %v", err)
		}
		c := seedSQLiteAlertCase(t, s, hostID, caseID, models.SeverityCritical, findings, suppressed, "", 1)
		hostPtr, err := s.GetHost(ctx, ws, hostID)
		if err != nil {
			t.Fatalf("get host: %v", err)
		}
		r := NewRouter(s, nil)
		r.now = func() time.Time { return fixed }
		return s, r, pd, c, *hostPtr, ch
	}

	t.Run("suppressed-only critical case triggers nothing", func(t *testing.T) {
		crit := models.Finding{
			ID: "fnd_sup_only", Fingerprint: "fp-sup-only", RuleID: "rule-sup-only",
			Category: models.CategoryCVE, Severity: models.SeverityCritical,
			Title: "suppressed critical", Description: "desc",
		}
		s, r, pd, c, host, _ := newCase(t, "case_sup_only", []models.Finding{crit}, map[string]bool{crit.Fingerprint: true}, models.SeverityLow)
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		items, err := s.ClaimPendingDeliveries(ctx, fixed.Add(time.Second), time.Minute, 20)
		if err != nil || len(items) != 0 {
			t.Fatalf("outbox items = %+v, %v; want none", items, err)
		}
		actions, _ := pd.snapshot()
		requireEqual(t, len(actions), 0)
	})

	t.Run("mixed suppressed critical plus open low below threshold triggers nothing", func(t *testing.T) {
		crit := models.Finding{
			ID: "fnd_mix_sup", Fingerprint: "fp-mix-sup", RuleID: "rule-mix-sup",
			Category: models.CategoryCVE, Severity: models.SeverityCritical,
			Title: "suppressed critical", Description: "desc",
		}
		low := models.Finding{
			ID: "fnd_mix_low", Fingerprint: "fp-mix-low", RuleID: "rule-mix-low",
			Category: models.CategoryCVE, Severity: models.SeverityLow,
			Title: "open low", Description: "desc",
		}
		s, r, pd, c, host, _ := newCase(t, "case_mix_low", []models.Finding{crit, low}, map[string]bool{crit.Fingerprint: true}, models.SeverityHigh)
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		items, err := s.ClaimPendingDeliveries(ctx, fixed.Add(time.Second), time.Minute, 20)
		if err != nil || len(items) != 0 {
			t.Fatalf("outbox items = %+v, %v; want none", items, err)
		}
		actions, _ := pd.snapshot()
		requireEqual(t, len(actions), 0)
	})

	t.Run("mixed suppressed critical plus open high triggers at high severity", func(t *testing.T) {
		crit := models.Finding{
			ID: "fnd_mix_sup_hi", Fingerprint: "fp-mix-sup-hi", RuleID: "rule-mix-sup-hi",
			Category: models.CategoryCVE, Severity: models.SeverityCritical,
			Title: "suppressed critical", Description: "desc",
		}
		high := models.Finding{
			ID: "fnd_mix_hi", Fingerprint: "fp-mix-hi", RuleID: "rule-mix-hi",
			Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Title: "open high", Description: "desc",
		}
		s, r, pd, c, host, ch := newCase(t, "case_mix_hi", []models.Finding{crit, high}, map[string]bool{crit.Fingerprint: true}, models.SeverityHigh)
		if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		items, err := s.ClaimPendingDeliveries(ctx, fixed.Add(time.Second), time.Minute, 20)
		if err != nil || len(items) != 1 {
			t.Fatalf("outbox items = %+v, %v; want 1", items, err)
		}
		var payload CaseAlertOutboxPayload
		if err := json.Unmarshal([]byte(items[0].PayloadJSON), &payload); err != nil {
			t.Fatalf("decode trigger payload: %v", err)
		}
		requireEqual(t, payload.Severity, models.SeverityHigh)
		if err := r.DeliverOutboxItem(ctx, items[0]); err != nil {
			t.Fatalf("deliver trigger: %v", err)
		}
		actions, dedupKeys := pd.snapshot()
		requireEqual(t, len(actions), 1)
		requireEqual(t, actions[0], CaseAlertActionTrigger)
		requireEqual(t, dedupKeys[0], CasePagerDutyDedupKey(ws, ch.ID, c.ID, c.Episode))
	})
}

type failingMaintenanceStore struct {
	*fakeStore
}

func (f failingMaintenanceStore) ListActiveMaintenanceWindows(context.Context, string, time.Time) ([]models.MaintenanceWindow, error) {
	return nil, errors.New("maintenance lookup failed")
}

func TestMaintenanceLookupErrorsFailClosed(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	t.Run("DispatchFindings sends nothing", func(t *testing.T) {
		srv, requests := newRecorder(t)
		st := newFakeStore(webhookChannel("ch_webhook", srv, ""))
		r := NewRouter(failingMaintenanceStore{fakeStore: st}, nil)
		r.now = func() time.Time { return fixed }
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityCritical)}, testPolicy(), "")
		requireEqual(t, len(events), 0)
		requireEqual(t, len(requests()), 0)
		requireEqual(t, len(st.events), 0)
	})
	t.Run("DispatchHostOffline sends nothing", func(t *testing.T) {
		srv, requests := newRecorder(t)
		st := newFakeStore(webhookChannel("ch_webhook", srv, ""))
		r := NewRouter(failingMaintenanceStore{fakeStore: st}, nil)
		r.now = func() time.Time { return fixed }
		events := r.DispatchHostOffline(context.Background(), models.DefaultWorkspaceID, testHost(), testPolicy(), "")
		requireEqual(t, len(events), 0)
		requireEqual(t, len(requests()), 0)
	})
	t.Run("DeliverOutboxItem returns error for retry", func(t *testing.T) {
		srv, requests := newRecorder(t)
		st := newFakeStore(webhookChannel("ch_webhook", srv, ""))
		r := NewRouter(failingMaintenanceStore{fakeStore: st}, nil)
		r.now = func() time.Time { return fixed }
		payload := AlertOutboxPayload{
			ChannelID: "ch_webhook", HostID: "host_1",
			Payload: AlertPayload{
				WorkspaceID: models.DefaultWorkspaceID, HostID: "host_1", Hostname: "web-01",
				Fingerprint: "fp-1", Title: "Queued alert", Severity: models.SeverityHigh, SentAt: fixed,
			},
		}
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal alert payload: %v", err)
		}
		err = r.DeliverOutboxItem(context.Background(), models.DeliveryOutboxItem{
			WorkspaceID: models.DefaultWorkspaceID, Kind: models.DeliveryKindAlert, PayloadJSON: string(data),
		})
		if err == nil {
			t.Fatal("expected maintenance lookup error for retry")
		}
		requireEqual(t, len(requests()), 0)
		requireEqual(t, len(st.events), 0)

		c := testCase("case_maint_err_deliver")
		ch := pagerDutyChannel("ch_pd", srv)
		st.channels = append(st.channels, ch)
		st.cases = map[string]models.Case{c.ID: c}
		if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err == nil {
			t.Fatal("expected dispatch trigger maintenance error")
		}
		requireEqual(t, len(st.outbox), 0)
	})
}

func TestDispatchCaseEscalationDistinctTransitionEvents(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_esc_events")
	st.cases = map[string]models.Case{c.ID: c}
	finding := st.seedOpenCaseFinding(c.ID, models.SeverityHigh)
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()
	wantKey := CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)

	kevPromoted := finding
	kevPromoted.Evidence = map[string]any{models.WakeupEventKEVPromoted: true}
	kevPromoted.LastSeenAt = fixed
	if err := r.DispatchCaseEscalation(ctx, models.DefaultWorkspaceID, testHost(), c, []models.Finding{kevPromoted}, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch kev escalation: %v", err)
	}
	epssSpike := finding
	epssSpike.Evidence = map[string]any{models.WakeupEventEPSSSpike: true, "epss_score": 0.91}
	epssSpike.LastSeenAt = fixed.Add(time.Minute)
	if err := r.DispatchCaseEscalation(ctx, models.DefaultWorkspaceID, testHost(), c, []models.Finding{epssSpike}, testPolicy(), "https://vulnfrog.example"); err != nil {
		t.Fatalf("dispatch epss escalation: %v", err)
	}
	requireEqual(t, len(st.outbox), 2)
	if st.outbox[0].DedupeKey == st.outbox[1].DedupeKey {
		t.Fatalf("distinct escalations collided on dedupe key %q", st.outbox[0].DedupeKey)
	}
	for i, item := range st.outbox {
		if err := r.DeliverOutboxItem(ctx, item); err != nil {
			t.Fatalf("deliver escalation %d: %v", i, err)
		}
	}
	reqs := requests()
	requireEqual(t, len(reqs), 2)
	for i, req := range reqs {
		var got pagerDutyLifecycleRequest
		if err := json.Unmarshal(req.body, &got); err != nil {
			t.Fatalf("decode escalation request %d: %v", i, err)
		}
		requireEqual(t, got.EventAction, CaseAlertActionTrigger)
		requireEqual(t, got.DedupKey, wantKey)
	}
}

func TestQueuedCaseTriggerRechecksLiveOpenFindings(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	t.Run("suppressed after queue drops delivery", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := pagerDutyChannel("ch_pd", srv)
		st := newFakeStore(ch)
		c := testCase("case_suppress_queued")
		st.cases = map[string]models.Case{c.ID: c}
		finding := st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		requireEqual(t, len(st.outbox), 1)
		st.mu.Lock()
		suppressed := st.findings[finding.ID]
		suppressed.Status = models.FindingStatusSuppressed
		st.findings[finding.ID] = suppressed
		st.mu.Unlock()
		if err := r.DeliverOutboxItem(context.Background(), st.outbox[0]); err != nil {
			t.Fatalf("deliver queued trigger: %v", err)
		}
		requireEqual(t, len(requests()), 0)
		st.mu.Lock()
		state := st.cases[c.ID].DeliveryState[ch.ID]
		st.mu.Unlock()
		requireEqual(t, state.Triggered, false)
	})
	t.Run("severity drop below threshold drops delivery", func(t *testing.T) {
		srv, requests := newRecorder(t)
		ch := pagerDutyChannel("ch_pd", srv)
		ch.MinSeverity = models.SeverityHigh
		st := newFakeStore(ch)
		c := testCase("case_downgrade_queued")
		st.cases = map[string]models.Case{c.ID: c}
		finding := st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
		r := NewRouter(st, nil)
		r.now = func() time.Time { return fixed }
		if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
			t.Fatalf("dispatch trigger: %v", err)
		}
		requireEqual(t, len(st.outbox), 1)
		st.mu.Lock()
		downgraded := st.findings[finding.ID]
		downgraded.Severity = models.SeverityLow
		st.findings[finding.ID] = downgraded
		st.mu.Unlock()
		if err := r.DeliverOutboxItem(context.Background(), st.outbox[0]); err != nil {
			t.Fatalf("deliver queued trigger: %v", err)
		}
		requireEqual(t, len(requests()), 0)
		st.mu.Lock()
		state := st.cases[c.ID].DeliveryState[ch.ID]
		st.mu.Unlock()
		requireEqual(t, state.Triggered, false)
	})
}

func TestSanitizeCaseBaseURL(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"https://user:secret@hub.example.com/app?token=abc": "https://hub.example.com/app",
		"https://hub.example.com/app/":                      "https://hub.example.com/app",
		"http://hub.example.com":                            "http://hub.example.com",
		"ftp://hub.example.com/app":                         "",
		"javascript:alert(1)":                               "",
		"//hub.example.com/app":                             "",
		"not a url":                                         "",
		"":                                                  "",
	}
	for raw, want := range cases {
		requireEqual(t, SanitizeCaseBaseURL(raw), want)
	}

	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_url")
	st.cases = map[string]models.Case{c.ID: c}
	st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
	r := NewRouter(st, nil)
	raw := "https://user:secret@hub.example.com/app?token=abc"
	if err := r.DispatchCaseEvent(context.Background(), models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), raw); err != nil {
		t.Fatalf("dispatch trigger: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)
	if strings.Contains(st.outbox[0].PayloadJSON, "secret") || strings.Contains(st.outbox[0].PayloadJSON, "token=abc") {
		t.Fatalf("outbox payload leaked credentials or query: %s", st.outbox[0].PayloadJSON)
	}
	var payload CaseAlertOutboxPayload
	if err := json.Unmarshal([]byte(st.outbox[0].PayloadJSON), &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	requireEqual(t, payload.URL, "https://hub.example.com/app/cases/case_url")
	if err := r.DeliverOutboxItem(context.Background(), st.outbox[0]); err != nil {
		t.Fatalf("deliver trigger: %v", err)
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got pagerDutyRequest
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode pagerduty request: %v", err)
	}
	requireEqual(t, len(got.Links), 1)
	requireEqual(t, got.Links[0].Href, "https://hub.example.com/app/cases/case_url")
	if strings.Contains(string(reqs[0].body), "secret") || strings.Contains(string(reqs[0].body), "token=abc") {
		t.Fatalf("pagerduty request leaked credentials or query: %s", reqs[0].body)
	}
}

func TestBuildCaseAcknowledgeOutboxItems(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	c := testCase("case_ack_build")
	c.DeliveryState = map[string]models.CaseChannelDeliveryState{
		"ch_1": {Triggered: true},
		"ch_2": {Triggered: true, DesiredAction: CaseAlertActionResolve},
		"ch_3": {DesiredAction: CaseAlertActionAcknowledge},
		"ch_4": {Triggered: true, Acknowledged: true},
		"ch_5": {Triggered: true, Resolved: true},
		"ch_6": {Triggered: true, DesiredAction: CaseAlertActionAcknowledge},
		"ch_7": {DesiredAction: CaseAlertActionTrigger},
	}
	items := BuildCaseAcknowledgeOutboxItems(models.DefaultWorkspaceID, testHost(), c, "https://user:secret@hub.example.com/app/?token=abc", fixed)
	requireEqual(t, len(items), 3)
	requireEqual(t, items[0].DedupeKey, caseAlertOutboxDedupeKey("ch_1", c.ID, c.Episode, CaseAlertActionAcknowledge))
	requireEqual(t, items[1].DedupeKey, caseAlertOutboxDedupeKey("ch_6", c.ID, c.Episode, CaseAlertActionAcknowledge))
	requireEqual(t, items[2].DedupeKey, caseAlertOutboxDedupeKey("ch_7", c.ID, c.Episode, CaseAlertActionAcknowledge))
	for i, item := range items {
		requireEqual(t, item.Kind, models.DeliveryKindCaseAlert)
		var payload CaseAlertOutboxPayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode ack payload %d: %v", i, err)
		}
		requireEqual(t, payload.Action, CaseAlertActionAcknowledge)
		requireEqual(t, payload.URL, "https://hub.example.com/app/cases/case_ack_build")
	}
}

func TestPrebuiltAckOutboxWhenTriggerCompletesBeforeAckCommit(t *testing.T) {
	t.Parallel()
	const ws = models.DefaultWorkspaceID
	const hostID = "host_ack_race"
	const caseID = "case_ack_race"
	const findingID = "fnd_ack_race"
	const baseURL = "https://vulnfrog.example"
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	s := newAlertSQLite(t)
	pd := newAlertBlockingPagerDuty(t, CaseAlertActionTrigger)
	ch := pagerDutyChannel("ch_pd", pd.srv)
	ch.WorkspaceID = ws
	if err := s.UpsertAlertChannel(ctx, ch); err != nil {
		t.Fatalf("upsert channel: %v", err)
	}
	finding := models.Finding{
		ID: findingID, Fingerprint: "fp-ack-race", RuleID: "rule-ack-race",
		Category: models.CategoryCVE, Severity: models.SeverityCritical,
		Title: "vuln", Description: "desc",
	}
	c := seedSQLiteAlertCase(t, s, hostID, caseID, models.SeverityCritical, []models.Finding{finding}, nil, "", 1)
	hostPtr, err := s.GetHost(ctx, ws, hostID)
	if err != nil {
		t.Fatalf("get host: %v", err)
	}
	host := *hostPtr
	r := NewRouter(s, nil)
	r.now = func() time.Time { return fixed }

	if err := r.DispatchCaseEvent(ctx, ws, host, c, CaseAlertActionTrigger, testPolicy(), baseURL); err != nil {
		t.Fatalf("dispatch trigger: %v", err)
	}
	triggerItems, err := s.ClaimPendingDeliveries(ctx, fixed.Add(time.Second), time.Minute, 20)
	if err != nil || len(triggerItems) != 1 {
		t.Fatalf("claim trigger items = %+v, %v", triggerItems, err)
	}
	triggerDone := make(chan error, 1)
	go func() { triggerDone <- r.DeliverOutboxItem(ctx, triggerItems[0]) }()
	select {
	case <-pd.started:
	case <-time.After(2 * time.Second):
		t.Fatal("trigger request did not start")
	}

	fresh, err := s.GetCase(ctx, ws, caseID)
	if err != nil {
		t.Fatalf("get fresh case: %v", err)
	}
	ackOutbox := BuildCaseAcknowledgeOutboxItems(ws, host, *fresh, baseURL, fixed)
	if len(ackOutbox) != 1 {
		t.Fatalf("BuildCaseAcknowledgeOutboxItems returned %d items, want 1", len(ackOutbox))
	}
	requireEqual(t, ackOutbox[0].DedupeKey, "case_alert:ch_pd:case_ack_race:1:acknowledge")

	pd.releaseAll()
	select {
	case err := <-triggerDone:
		if err != nil {
			t.Fatalf("deliver trigger: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("trigger delivery did not finish")
	}
	if err := s.MarkDeliverySucceeded(ctx, triggerItems[0].ID, fixed.Add(time.Second)); err != nil {
		t.Fatalf("mark trigger delivered: %v", err)
	}

	if _, err := s.AcknowledgeCase(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: caseID, ExpectedCaseVersion: fresh.Version,
		Actor: "alice", NowMs: fixed.UnixMilli(), OutboxItems: ackOutbox,
	}); err != nil {
		t.Fatalf("acknowledge case: %v", err)
	}

	ackItems, err := s.ClaimPendingDeliveries(ctx, fixed.Add(2*time.Second), time.Minute, 20)
	if err != nil || len(ackItems) != 1 {
		t.Fatalf("claim ack items = %+v, %v", ackItems, err)
	}
	requireEqual(t, ackItems[0].DedupeKey, ackOutbox[0].DedupeKey)
	if err := r.DeliverOutboxItem(ctx, ackItems[0]); err != nil {
		t.Fatalf("deliver ack: %v", err)
	}
	actions, _ := pd.snapshot()
	requireEqual(t, len(actions), 2)
	requireEqual(t, actions[0], CaseAlertActionTrigger)
	requireEqual(t, actions[1], CaseAlertActionAcknowledge)
	after, err := s.GetCase(ctx, ws, caseID)
	if err != nil {
		t.Fatalf("get case after ack: %v", err)
	}
	requireEqual(t, after.DeliveryState[ch.ID].Acknowledged, true)
}

func TestAckOutboxBeforeTriggerPersistsDesiredAction(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_ack_pretrigger")
	c.DeliveryState = map[string]models.CaseChannelDeliveryState{
		ch.ID: {DesiredAction: CaseAlertActionTrigger, DedupKey: CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)},
	}
	st.cases = map[string]models.Case{c.ID: c}
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()
	items := BuildCaseAcknowledgeOutboxItems(models.DefaultWorkspaceID, testHost(), c, "", fixed)
	if len(items) != 1 {
		t.Fatalf("BuildCaseAcknowledgeOutboxItems returned %d items, want 1", len(items))
	}
	if err := r.DeliverOutboxItem(ctx, items[0]); err != nil {
		t.Fatalf("deliver pre-trigger ack: %v", err)
	}
	requireEqual(t, len(requests()), 0)
	state := st.cases[c.ID].DeliveryState[ch.ID]
	requireEqual(t, state.DesiredAction, CaseAlertActionAcknowledge)
	requireEqual(t, state.Triggered, false)
}

func TestActiveMaintenanceEndsAt(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	host := testHost()
	host.Tags = map[string]string{"env": "prod"}
	cancelled := fixed.Add(time.Hour).UnixMilli()
	st := newFakeStore()
	st.maintenanceWindows = []models.MaintenanceWindow{
		{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_ws", Scope: models.MaintenanceScopeWorkspace, StartsMs: fixed.Add(-time.Hour).UnixMilli(), EndsMs: fixed.Add(time.Hour).UnixMilli()},
		{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_tags", Scope: models.MaintenanceScopeTags, Selector: map[string]string{"env": "prod"}, StartsMs: fixed.Add(-time.Hour).UnixMilli(), EndsMs: fixed.Add(2 * time.Hour).UnixMilli()},
		{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_host", Scope: models.MaintenanceScopeHost, HostID: host.ID, StartsMs: fixed.Add(-time.Hour).UnixMilli(), EndsMs: fixed.Add(3 * time.Hour).UnixMilli()},
		{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_other", Scope: models.MaintenanceScopeHost, HostID: "host_other", StartsMs: fixed.Add(-time.Hour).UnixMilli(), EndsMs: fixed.Add(5 * time.Hour).UnixMilli()},
		{WorkspaceID: models.DefaultWorkspaceID, ID: "mw_cancelled", Scope: models.MaintenanceScopeWorkspace, StartsMs: fixed.Add(-time.Hour).UnixMilli(), EndsMs: fixed.Add(6 * time.Hour).UnixMilli(), CancelledMs: &cancelled},
	}
	active, endsAt, err := ActiveMaintenanceEndsAt(context.Background(), st, models.DefaultWorkspaceID, host, fixed)
	if err != nil {
		t.Fatalf("active maintenance ends at: %v", err)
	}
	requireEqual(t, active, true)
	requireEqual(t, endsAt, fixed.Add(3*time.Hour))
	inMaint, err := IsHostInMaintenance(context.Background(), st, models.DefaultWorkspaceID, host, fixed)
	if err != nil || !inMaint {
		t.Fatalf("IsHostInMaintenance = %v, %v; want true, nil", inMaint, err)
	}

	unmatched := testHost()
	unmatched.ID = "host_unmatched"
	st.maintenanceWindows = []models.MaintenanceWindow{{
		WorkspaceID: models.DefaultWorkspaceID, ID: "mw_host_only", Scope: models.MaintenanceScopeHost,
		HostID: host.ID, StartsMs: fixed.Add(-time.Hour).UnixMilli(), EndsMs: fixed.Add(time.Hour).UnixMilli(),
	}}
	active, endsAt, err = ActiveMaintenanceEndsAt(context.Background(), st, models.DefaultWorkspaceID, unmatched, fixed)
	if err != nil {
		t.Fatalf("unmatched maintenance: %v", err)
	}
	requireEqual(t, active, false)
	requireEqual(t, endsAt, time.Time{})

	failing := failingMaintenanceStore{fakeStore: st}
	active, endsAt, err = ActiveMaintenanceEndsAt(context.Background(), failing, models.DefaultWorkspaceID, host, fixed)
	if err == nil {
		t.Fatal("expected maintenance lookup error")
	}
	requireEqual(t, active, false)
	requireEqual(t, endsAt, time.Time{})
}

type failFirstCompleteStore struct {
	*fakeStore
	mu     sync.Mutex
	action string
	failed bool
}

func (s *failFirstCompleteStore) CompleteCaseAlertDelivery(ctx context.Context, params store.CompleteCaseAlertDeliveryParams) (models.CaseChannelDeliveryState, error) {
	s.mu.Lock()
	fail := !s.failed && params.Action == s.action
	if fail {
		s.failed = true
	}
	s.mu.Unlock()
	if fail {
		return models.CaseChannelDeliveryState{}, errors.New("simulated hub crash after send")
	}
	return s.fakeStore.CompleteCaseAlertDelivery(ctx, params)
}

func TestTriggerAttemptedRecoversResolveAfterCrash(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, requests := newRecorder(t)
	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_crash")
	st.cases = map[string]models.Case{c.ID: c}
	st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
	crashing := &failFirstCompleteStore{fakeStore: st, action: CaseAlertActionTrigger}
	r := NewRouter(crashing, nil)
	r.now = func() time.Time { return fixed }
	ctx := context.Background()
	wantKey := CasePagerDutyDedupKey(models.DefaultWorkspaceID, ch.ID, c.ID, c.Episode)

	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
		t.Fatalf("dispatch trigger: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)
	triggerItem := st.outbox[0]

	if err := r.DeliverOutboxItem(ctx, triggerItem); err == nil {
		t.Fatal("expected simulated crash error")
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var triggerReq pagerDutyLifecycleRequest
	if err := json.Unmarshal(reqs[0].body, &triggerReq); err != nil {
		t.Fatalf("decode trigger: %v", err)
	}
	requireEqual(t, triggerReq.EventAction, CaseAlertActionTrigger)
	requireEqual(t, triggerReq.DedupKey, wantKey)
	state := st.cases[c.ID].DeliveryState[ch.ID]
	requireEqual(t, state.TriggerAttempted, true)
	requireEqual(t, state.Triggered, false)
	requireEqual(t, state.DedupKey, wantKey)

	closed := st.cases[c.ID]
	closed.State = models.CaseStateClosed
	closedMs := fixed.UnixMilli()
	closed.ClosedMs = &closedMs
	st.mu.Lock()
	st.cases[c.ID] = closed
	st.mu.Unlock()

	if err := r.DeliverOutboxItem(ctx, triggerItem); err != nil {
		t.Fatalf("retried closed trigger: %v", err)
	}
	requireEqual(t, len(requests()), 1)

	built := BuildCaseResolveOutboxItems(models.DefaultWorkspaceID, testHost(), closed, "", fixed)
	requireEqual(t, len(built), 1)
	requireEqual(t, built[0].DedupeKey, caseAlertOutboxDedupeKey(ch.ID, c.ID, c.Episode, CaseAlertActionResolve))

	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), closed, CaseAlertActionResolve, testPolicy(), ""); err != nil {
		t.Fatalf("dispatch resolve: %v", err)
	}
	requireEqual(t, len(st.outbox), 2)
	resolveItem := st.outbox[1]
	requireEqual(t, resolveItem.DedupeKey, caseAlertOutboxDedupeKey(ch.ID, c.ID, c.Episode, CaseAlertActionResolve))
	if err := r.DeliverOutboxItem(ctx, resolveItem); err != nil {
		t.Fatalf("deliver resolve: %v", err)
	}
	reqs = requests()
	requireEqual(t, len(reqs), 2)
	var resolveReq pagerDutyLifecycleRequest
	if err := json.Unmarshal(reqs[1].body, &resolveReq); err != nil {
		t.Fatalf("decode resolve: %v", err)
	}
	requireEqual(t, resolveReq.EventAction, CaseAlertActionResolve)
	requireEqual(t, resolveReq.DedupKey, wantKey)
	finalState := st.cases[c.ID].DeliveryState[ch.ID]
	requireEqual(t, finalState.TriggerAttempted, true)
	requireEqual(t, finalState.Triggered, false)
	requireEqual(t, finalState.Resolved, true)
}

func TestIncidentLocksSerializeAndEvict(t *testing.T) {
	t.Parallel()
	r := NewRouter(newFakeStore(), nil)
	var inFlight, maxInFlight int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := r.lockIncident("ws", "case", "ch")
			cur := atomic.AddInt32(&inFlight, 1)
			for {
				max := atomic.LoadInt32(&maxInFlight)
				if cur <= max || atomic.CompareAndSwapInt32(&maxInFlight, max, cur) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			atomic.AddInt32(&inFlight, -1)
			unlock()
		}()
	}
	wg.Wait()
	requireEqual(t, atomic.LoadInt32(&maxInFlight), int32(1))
	checkEmpty := func() {
		requireEqual(t, r.incidentLocks.Len(), 0)
	}
	checkEmpty()

	var wgKeys sync.WaitGroup
	for i := 0; i < 64; i++ {
		wgKeys.Add(1)
		go func(i int) {
			defer wgKeys.Done()
			unlock := r.lockIncident("ws", fmt.Sprintf("case_%d", i), fmt.Sprintf("ch_%d", i%4))
			time.Sleep(time.Millisecond)
			unlock()
		}(i)
	}
	wgKeys.Wait()
	checkEmpty()
}

func TestIncidentLockSerializesDeliverOutboxItem(t *testing.T) {
	t.Parallel()
	var inFlight, maxInFlight int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			max := atomic.LoadInt32(&maxInFlight)
			if cur <= max || atomic.CompareAndSwapInt32(&maxInFlight, max, cur) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	ch := pagerDutyChannel("ch_pd", srv)
	st := newFakeStore(ch)
	c := testCase("case_lock")
	st.cases = map[string]models.Case{c.ID: c}
	st.seedOpenCaseFinding(c.ID, models.SeverityCritical)
	r := NewRouter(st, nil)
	ctx := context.Background()
	if err := r.DispatchCaseEvent(ctx, models.DefaultWorkspaceID, testHost(), c, CaseAlertActionTrigger, testPolicy(), ""); err != nil {
		t.Fatalf("dispatch trigger: %v", err)
	}
	requireEqual(t, len(st.outbox), 1)
	item := st.outbox[0]
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.DeliverOutboxItem(ctx, item); err != nil {
				t.Errorf("deliver item: %v", err)
			}
		}()
	}
	wg.Wait()
	requireEqual(t, atomic.LoadInt32(&maxInFlight), int32(1))
	requireEqual(t, r.incidentLocks.Len(), 0)
}
