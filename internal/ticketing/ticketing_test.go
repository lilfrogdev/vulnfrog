package ticketing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type stubStore struct {
	store.Store
	mu            sync.Mutex
	integrations  map[string]*models.TicketIntegration
	links         map[string]*models.TicketLink
	byDedupe      map[string]string
	cases         map[string]*models.Case
	proofs        map[string][]models.CaseProof
	finalizeErr   error
	finalizeCalls []store.TicketLinkFinalizeParams
	reserveCalls  int
	updateCalls   int
	updateFailAt  int
	updateErr     error
}

func newStubStore() *stubStore {
	return &stubStore{
		integrations: map[string]*models.TicketIntegration{},
		links:        map[string]*models.TicketLink{},
		byDedupe:     map[string]string{},
		cases:        map[string]*models.Case{},
		proofs:       map[string][]models.CaseProof{},
	}
}

func stubWSKey(ws, id string) string { return ws + "\x00" + id }
func stubDedupeKey(ws, integ, dedupe string) string {
	return ws + "\x00" + integ + "\x00" + dedupe
}

func cloneLink(link models.TicketLink) models.TicketLink {
	out := link
	if link.SLADueAt != nil {
		v := *link.SLADueAt
		out.SLADueAt = &v
	}
	if link.LastSyncedAt != nil {
		v := *link.LastSyncedAt
		out.LastSyncedAt = &v
	}
	return out
}

func cloneIntegration(integ models.TicketIntegration) models.TicketIntegration {
	out := integ
	out.Config = map[string]string{}
	for k, v := range integ.Config {
		out.Config[k] = v
	}
	return out
}

func (s *stubStore) addIntegration(ws string, integ models.TicketIntegration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := cloneIntegration(integ)
	s.integrations[stubWSKey(ws, integ.ID)] = &copied
}

func (s *stubStore) addLink(link models.TicketLink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := cloneLink(link)
	s.links[link.ID] = &copied
	s.byDedupe[stubDedupeKey(link.WorkspaceID, link.IntegrationID, link.DedupeKey)] = link.ID
}

func (s *stubStore) GetTicketIntegration(ctx context.Context, workspaceID, integrationID string) (*models.TicketIntegration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	integ, ok := s.integrations[stubWSKey(workspaceID, integrationID)]
	if !ok {
		return nil, models.ErrNotFound
	}
	copied := cloneIntegration(*integ)
	return &copied, nil
}

func (s *stubStore) ReserveTicketLink(ctx context.Context, params store.TicketLinkReservationParams) (*models.TicketLink, bool, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reserveCalls++
	key := stubDedupeKey(params.Link.WorkspaceID, params.Link.IntegrationID, params.Link.DedupeKey)
	if id, ok := s.byDedupe[key]; ok {
		link := s.links[id]
		if link == nil {
			return nil, false, 0, models.ErrNotFound
		}
		if link.SyncState == "synced" || link.SyncState == "closed" {
			copied := cloneLink(*link)
			return &copied, false, link.AttemptVersion, nil
		}
		staleAfter := params.StaleAfter
		if staleAfter <= 0 {
			staleAfter = store.TicketLinkReservationStaleAfter
		}
		stale := link.SyncState == "failed" || (link.SyncState == "creating" && params.Now.Sub(link.UpdatedAt) > staleAfter)
		if !stale {
			return nil, false, 0, store.ErrTicketReservationPending
		}
		link.AttemptVersion++
		link.SyncState = "creating"
		link.LastError = ""
		link.UpdatedAt = params.Now
		copied := cloneLink(*link)
		return &copied, true, link.AttemptVersion, nil
	}
	fresh := cloneLink(params.Link)
	if fresh.ID == "" {
		fresh.ID = "tl_stub"
	}
	fresh.AttemptVersion = 1
	fresh.SyncState = "creating"
	if fresh.CreatedAt.IsZero() {
		fresh.CreatedAt = params.Now
	}
	fresh.UpdatedAt = params.Now
	stored := fresh
	s.links[fresh.ID] = &stored
	s.byDedupe[key] = fresh.ID
	return nil, true, 1, nil
}

func (s *stubStore) FinalizeTicketLink(ctx context.Context, params store.TicketLinkFinalizeParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finalizeCalls = append(s.finalizeCalls, params)
	if s.finalizeErr != nil {
		return s.finalizeErr
	}
	link, ok := s.links[params.LinkID]
	if !ok {
		return models.ErrNotFound
	}
	if link.WorkspaceID != params.WorkspaceID || link.SyncState != "creating" || link.AttemptVersion != params.ExpectedAttemptVersion {
		return store.ErrTicketStaleAttempt
	}
	link.ExternalID = params.ExternalID
	link.ExternalURL = params.ExternalURL
	link.Status = params.Status
	link.SyncState = params.SyncState
	link.LastError = params.LastError
	link.LastSyncedAt = params.LastSyncedAt
	link.UpdatedAt = params.UpdatedAt
	return nil
}

func (s *stubStore) UpdateTicketLinkSyncState(ctx context.Context, params store.TicketLinkSyncStateParams) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateCalls++
	if s.updateFailAt > 0 && s.updateCalls == s.updateFailAt {
		if s.updateErr != nil {
			return s.updateErr
		}
		return errors.New("injected update failure")
	}
	link, ok := s.links[params.LinkID]
	if !ok || link.WorkspaceID != params.WorkspaceID {
		return models.ErrNotFound
	}
	if params.RequireNotClosed && (link.RemoteClosed || link.Status == "closed" || link.SyncState == "closing" || link.SyncState == "close_pending" || link.SyncState == "closed") {
		return store.ErrConflict
	}
	if params.ExpectedAttemptVersion > 0 && link.AttemptVersion != params.ExpectedAttemptVersion {
		return store.ErrConflict
	}
	if len(params.AllowedStates) > 0 {
		allowed := false
		for _, state := range params.AllowedStates {
			if link.SyncState == state {
				allowed = true
				break
			}
		}
		if !allowed && link.SyncState == "closing" && params.StaleClosingBefore != nil && !link.UpdatedAt.After(*params.StaleClosingBefore) {
			allowed = true
		}
		if !allowed {
			return store.ErrConflict
		}
	}
	if params.IncrementAttemptVersion {
		link.AttemptVersion++
	}
	link.Status = params.Status
	link.SyncState = params.SyncState
	link.CommentPosted = params.CommentPosted
	link.RemoteClosed = params.RemoteClosed
	link.VerifiedProofID = params.VerifiedProofID
	link.OwnerTag = params.OwnerTag
	link.SLADueAt = params.SLADueAt
	link.LastError = params.LastError
	link.LastSyncedAt = params.LastSyncedAt
	link.UpdatedAt = params.UpdatedAt
	return nil
}

func (s *stubStore) GetTicketLink(ctx context.Context, workspaceID, linkID string) (*models.TicketLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	link, ok := s.links[linkID]
	if !ok || link.WorkspaceID != workspaceID {
		return nil, models.ErrNotFound
	}
	copied := cloneLink(*link)
	return &copied, nil
}

func (s *stubStore) ListTicketLinksByEntity(ctx context.Context, workspaceID, entityType, entityID string) ([]models.TicketLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []models.TicketLink{}
	for _, link := range s.links {
		if link.WorkspaceID == workspaceID && link.EntityType == entityType && link.EntityID == entityID {
			out = append(out, cloneLink(*link))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *stubStore) GetCase(ctx context.Context, workspaceID, caseID string) (*models.Case, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cases[stubWSKey(workspaceID, caseID)]
	if !ok {
		return nil, models.ErrNotFound
	}
	copied := *c
	return &copied, nil
}

func (s *stubStore) ListCaseProofs(ctx context.Context, workspaceID, caseID string) ([]models.CaseProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	proofs := s.proofs[stubWSKey(workspaceID, caseID)]
	out := make([]models.CaseProof, len(proofs))
	copy(out, proofs)
	return out, nil
}

type fakeAdapter struct {
	mu             sync.Mutex
	createCalls    int
	findCalls      int
	statusCalls    int
	hasMarkerCalls int
	postCalls      int
	closeCalls     int
	created        []CreateTicketRequest
	findResult     *RemoteTicket
	findErr        error
	createErr      error
	statusResult   string
	statusErr      error
	postErr        error
	remoteComments map[string][]string
	closed         map[string]bool
}

func newFakeAdapter() *fakeAdapter {
	return &fakeAdapter{
		remoteComments: map[string][]string{},
		closed:         map[string]bool{},
	}
}

func (f *fakeAdapter) CreateIssue(ctx context.Context, req CreateTicketRequest) (RemoteTicket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createCalls++
	f.created = append(f.created, req)
	if f.createErr != nil {
		return RemoteTicket{}, f.createErr
	}
	id := fmt.Sprintf("EXT-%d", f.createCalls)
	return RemoteTicket{ExternalID: id, ExternalURL: "https://tracker.example/" + id, Status: "open"}, nil
}

func (f *fakeAdapter) FindByDedupeKey(ctx context.Context, dedupeTag string) (*RemoteTicket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.findCalls++
	if f.findErr != nil {
		return nil, f.findErr
	}
	if f.findResult == nil {
		return nil, nil
	}
	copied := *f.findResult
	return &copied, nil
}

func (f *fakeAdapter) GetStatus(ctx context.Context, externalID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusCalls++
	if f.statusErr != nil {
		return "", f.statusErr
	}
	if f.closed[externalID] {
		return "closed", nil
	}
	return f.statusResult, nil
}

func (f *fakeAdapter) HasCommentMarker(ctx context.Context, externalID, marker string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hasMarkerCalls++
	for _, body := range f.remoteComments[externalID] {
		if strings.Contains(body, marker) {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeAdapter) PostComment(ctx context.Context, externalID, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.postCalls++
	if f.postErr != nil {
		return f.postErr
	}
	f.remoteComments[externalID] = append(f.remoteComments[externalID], body)
	return nil
}

func (f *fakeAdapter) CloseIssue(ctx context.Context, externalID, resolutionNote string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closeCalls++
	f.closed[externalID] = true
	return nil
}

func withFakeAdapter(t *testing.T, adapter ProviderAdapter) {
	t.Helper()
	prev := newAdapter
	newAdapter = func(models.TicketIntegration) (ProviderAdapter, error) { return adapter, nil }
	t.Cleanup(func() { newAdapter = prev })
}

func baseIntegration(provider models.TicketProvider) models.TicketIntegration {
	return models.TicketIntegration{
		ID:          "integ_1",
		WorkspaceID: "ws_1",
		Name:        "Tracker",
		Provider:    provider,
		Enabled:     true,
		Config: map[string]string{
			"base_url":    "https://tracker.example",
			"token":       "super-secret-token-value",
			"email":       "ops@example.com",
			"api_token":   "super-secret-api-token",
			"project_key": "SEC",
			"repo":        "acme/repo",
			"project_id":  "42",
			"api_key":     "linear-api-key-value",
			"team_id":     "team_1",
			"username":    "svc",
			"password":    "super-secret-password",
		},
	}
}

func newTestTLSConfig(srv *httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cfg := netutil.ClientTLSConfig()
	cfg.RootCAs = pool
	return cfg
}

func TestProviderAdaptersAllProviders(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name          string
		provider      models.TicketProvider
		config        func(base string) map[string]string
		handler       func(state *adapterMockState) http.HandlerFunc
		initialStatus string
		closedStatus  string
	}{
		{
			name:     "jira",
			provider: models.TicketProviderJira,
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base, "email": "ops@example.com", "api_token": "jira-token", "project_key": "SEC"}
			},
			handler:       jiraMockHandler,
			initialStatus: "in_progress",
			closedStatus:  "closed",
		},
		{
			name:     "github",
			provider: models.TicketProviderGitHub,
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base, "token": "gh-token", "repo": "acme/repo"}
			},
			handler:       githubMockHandler,
			initialStatus: "open",
			closedStatus:  "closed",
		},
		{
			name:     "gitlab",
			provider: models.TicketProviderGitLab,
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base + "/api/v4", "token": "gl-token", "project_id": "42"}
			},
			handler:       gitlabMockHandler,
			initialStatus: "open",
			closedStatus:  "closed",
		},
		{
			name:     "linear",
			provider: models.TicketProviderLinear,
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base + "/graphql", "api_key": "lin-key", "team_id": "team_1"}
			},
			handler:       linearMockHandler,
			initialStatus: "in_progress",
			closedStatus:  "resolved",
		},
		{
			name:     "servicenow",
			provider: models.TicketProviderServiceNow,
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base, "username": "svc", "password": "sn-password"}
			},
			handler:       serviceNowMockHandler,
			initialStatus: "in_progress",
			closedStatus:  "resolved",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := newAdapterMockState()
			srv := httptest.NewTLSServer(tc.handler(state))
			defer srv.Close()
			integ := models.TicketIntegration{
				ID:          "integ_" + tc.name,
				WorkspaceID: "ws_1",
				Provider:    tc.provider,
				Enabled:     true,
				Config:      tc.config(srv.URL),
			}
			if err := ValidateIntegrationConfig(tc.provider, integ.Config); err != nil {
				t.Fatalf("validate config: %v", err)
			}
			adapter, err := NewProviderAdapterWithTLSConfig(integ, newTestTLSConfig(srv))
			if err != nil {
				t.Fatalf("new adapter: %v", err)
			}
			created, err := adapter.CreateIssue(ctx, CreateTicketRequest{
				WorkspaceID:   "ws_1",
				IntegrationID: integ.ID,
				DedupeKey:     "dedupe-key",
				DedupeTag:     "vulnfrog-tag",
				EntityType:    "finding",
				EntityID:      "f1",
				Title:         "Fix CVE",
				Description:   "Upgrade package",
				Severity:      models.SeverityHigh,
			})
			if err != nil {
				t.Fatalf("create issue: %v", err)
			}
			if created.ExternalID == "" || created.ExternalURL == "" {
				t.Fatalf("create returned incomplete ticket: %+v", created)
			}
			if state.authHeader == "" {
				t.Fatalf("expected provider authorization header")
			}
			found, err := adapter.FindByDedupeKey(ctx, "vulnfrog-tag")
			if err != nil {
				t.Fatalf("find by dedupe: %v", err)
			}
			if found == nil || found.ExternalID != created.ExternalID {
				t.Fatalf("find mismatch: got %+v want %s", found, created.ExternalID)
			}
			status, err := adapter.GetStatus(ctx, created.ExternalID)
			if err != nil {
				t.Fatalf("get status: %v", err)
			}
			if status != tc.initialStatus {
				t.Fatalf("initial status = %q want %q", status, tc.initialStatus)
			}
			marker := "vulnfrog-proof:proof_1"
			has, err := adapter.HasCommentMarker(ctx, created.ExternalID, marker)
			if err != nil {
				t.Fatalf("has marker before: %v", err)
			}
			if has {
				t.Fatalf("marker unexpectedly present before post")
			}
			if err := adapter.PostComment(ctx, created.ExternalID, "verification "+marker); err != nil {
				t.Fatalf("post comment: %v", err)
			}
			has, err = adapter.HasCommentMarker(ctx, created.ExternalID, marker)
			if err != nil {
				t.Fatalf("has marker after: %v", err)
			}
			if !has {
				t.Fatalf("marker not found after post")
			}
			if err := adapter.CloseIssue(ctx, created.ExternalID, "closing "+marker); err != nil {
				t.Fatalf("close issue: %v", err)
			}
			status, err = adapter.GetStatus(ctx, created.ExternalID)
			if err != nil {
				t.Fatalf("get status after close: %v", err)
			}
			if status != tc.closedStatus {
				t.Fatalf("closed status = %q want %q", status, tc.closedStatus)
			}
			if !state.closed {
				t.Fatalf("mock provider not marked closed")
			}
		})
	}
}

type adapterMockState struct {
	mu               sync.Mutex
	comments         []string
	closed           bool
	authHeader       string
	createdTag       string
	failClose        bool
	closeCalls       int
	lastClosePayload map[string]string
}

func newAdapterMockState() *adapterMockState {
	return &adapterMockState{}
}

func (s *adapterMockState) setFailClose(fail bool) {
	s.mu.Lock()
	s.failClose = fail
	s.mu.Unlock()
}

func (s *adapterMockState) closeShouldFail() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failClose
}

func (s *adapterMockState) commentCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.comments)
}

func (s *adapterMockState) setAuth(r *http.Request) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		auth = r.Header.Get("PRIVATE-TOKEN")
	}
	s.mu.Lock()
	s.authHeader = auth
	s.mu.Unlock()
}

func (s *adapterMockState) addComment(body string) {
	s.mu.Lock()
	s.comments = append(s.comments, body)
	s.mu.Unlock()
}

func (s *adapterMockState) hasMarker(marker string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, comment := range s.comments {
		if strings.Contains(comment, marker) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func jiraMockHandler(state *adapterMockState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state.setAuth(r)
		if state.authHeader != "Basic "+base64.StdEncoding.EncodeToString([]byte("ops@example.com:jira-token")) {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue":
			var body struct {
				Fields struct {
					Labels []string `json:"labels"`
				} `json:"fields"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Fields.Labels) > 0 {
				state.createdTag = body.Fields.Labels[0]
			}
			writeJSON(w, map[string]any{"key": "VF-1", "self": "https://jira.example/rest/api/2/issue/VF-1"})
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/search":
			writeJSON(w, map[string]any{"issues": []map[string]string{{"key": "VF-1"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/issue/VF-1":
			status := "In Progress"
			state.mu.Lock()
			if state.closed {
				status = "Closed"
			}
			state.mu.Unlock()
			writeJSON(w, map[string]any{"fields": map[string]any{"status": map[string]string{"name": status}}})
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/issue/VF-1/comment":
			comments := []map[string]string{}
			state.mu.Lock()
			for _, c := range state.comments {
				comments = append(comments, map[string]string{"body": c})
			}
			state.mu.Unlock()
			writeJSON(w, map[string]any{"comments": comments})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue/VF-1/comment":
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.addComment(body.Body)
			writeJSON(w, map[string]any{"id": "1"})
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/issue/VF-1/transitions":
			writeJSON(w, map[string]any{"transitions": []map[string]string{{"id": "31", "name": "Done"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue/VF-1/transitions":
			if state.closeShouldFail() {
				http.Error(w, "close failed", http.StatusInternalServerError)
				return
			}
			var body struct {
				Update struct {
					Comment []struct {
						Add struct {
							Body string `json:"body"`
						} `json:"add"`
					} `json:"comment"`
				} `json:"update"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, c := range body.Update.Comment {
				state.addComment(c.Add.Body)
			}
			state.mu.Lock()
			state.closed = true
			state.closeCalls++
			state.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}
}

func githubMockHandler(state *adapterMockState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state.setAuth(r)
		if r.Header.Get("Authorization") != "Bearer gh-token" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/repo/issues":
			var body struct {
				Labels []string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Labels) > 0 {
				state.createdTag = body.Labels[0]
			}
			writeJSON(w, map[string]any{"number": 7, "html_url": "https://github.example/acme/repo/issues/7", "state": "open"})
		case r.Method == http.MethodGet && r.URL.Path == "/search/issues":
			writeJSON(w, map[string]any{"items": []map[string]any{{"number": 7, "html_url": "https://github.example/acme/repo/issues/7", "state": "open"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/repo/issues/7":
			state.mu.Lock()
			status := "open"
			if state.closed {
				status = "closed"
			}
			state.mu.Unlock()
			writeJSON(w, map[string]any{"state": status})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/repo/issues/7/comments":
			comments := []map[string]string{}
			state.mu.Lock()
			for _, c := range state.comments {
				comments = append(comments, map[string]string{"body": c})
			}
			state.mu.Unlock()
			writeJSON(w, comments)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/repo/issues/7/comments":
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.addComment(body.Body)
			writeJSON(w, map[string]any{"id": 1})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/repo/issues/7":
			var body struct {
				State string `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.State == "closed" {
				if state.closeShouldFail() {
					http.Error(w, "close failed", http.StatusInternalServerError)
					return
				}
				state.mu.Lock()
				state.closed = true
				state.closeCalls++
				state.mu.Unlock()
			}
			writeJSON(w, map[string]any{"number": 7, "state": body.State})
		default:
			http.NotFound(w, r)
		}
	}
}

func gitlabMockHandler(state *adapterMockState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state.setAuth(r)
		if r.Header.Get("PRIVATE-TOKEN") != "gl-token" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/42/issues":
			var body struct {
				Labels string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.createdTag = body.Labels
			writeJSON(w, map[string]any{"iid": 9, "web_url": "https://gitlab.example/group/proj/-/issues/9", "state": "opened"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/42/issues":
			writeJSON(w, []map[string]any{{"iid": 9, "web_url": "https://gitlab.example/group/proj/-/issues/9", "state": "opened"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/42/issues/9":
			state.mu.Lock()
			status := "opened"
			if state.closed {
				status = "closed"
			}
			state.mu.Unlock()
			writeJSON(w, map[string]any{"state": status})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/42/issues/9/notes":
			notes := []map[string]string{}
			state.mu.Lock()
			for _, c := range state.comments {
				notes = append(notes, map[string]string{"body": c})
			}
			state.mu.Unlock()
			writeJSON(w, notes)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/42/issues/9/notes":
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.addComment(body.Body)
			writeJSON(w, map[string]any{"id": 1})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v4/projects/42/issues/9":
			var body struct {
				StateEvent string `json:"state_event"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.StateEvent == "close" {
				state.mu.Lock()
				state.closed = true
				state.mu.Unlock()
			}
			writeJSON(w, map[string]any{"iid": 9})
		default:
			http.NotFound(w, r)
		}
	}
}

func linearMockHandler(state *adapterMockState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state.setAuth(r)
		if r.Header.Get("Authorization") != "lin-key" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		q := body.Query
		switch {
		case strings.Contains(q, "issueCreate"):
			input, _ := body.Variables["input"].(map[string]any)
			if desc, ok := input["description"].(string); ok {
				state.createdTag = desc
			}
			writeJSON(w, map[string]any{"data": map[string]any{"issueCreate": map[string]any{
				"success": true,
				"issue": map[string]any{
					"id": "lin-1", "identifier": "ENG-1", "url": "https://linear.example/ENG-1",
					"state": map[string]string{"name": "Todo", "type": "unstarted"},
				},
			}}})
		case strings.Contains(q, "query Issues"):
			state.mu.Lock()
			tag := state.createdTag
			state.mu.Unlock()
			writeJSON(w, map[string]any{"data": map[string]any{"issues": map[string]any{"nodes": []map[string]any{{
				"id": "lin-1", "identifier": "ENG-1", "url": "https://linear.example/ENG-1", "description": "desc " + tag,
				"state": map[string]string{"name": "Todo", "type": "unstarted"},
			}}}}})
		case strings.Contains(q, "commentCreate"):
			input, _ := body.Variables["input"].(map[string]any)
			if commentBody, ok := input["body"].(string); ok {
				state.addComment(commentBody)
			}
			writeJSON(w, map[string]any{"data": map[string]any{"commentCreate": map[string]any{"success": true, "comment": map[string]string{"id": "c1"}}}})
		case strings.Contains(q, "query IssueComments"):
			comments := []map[string]string{}
			state.mu.Lock()
			for _, c := range state.comments {
				comments = append(comments, map[string]string{"body": c})
			}
			state.mu.Unlock()
			writeJSON(w, map[string]any{"data": map[string]any{"issue": map[string]any{"comments": map[string]any{"nodes": comments}}}})
		case strings.Contains(q, "query IssueStates"):
			writeJSON(w, map[string]any{"data": map[string]any{"issue": map[string]any{"team": map[string]any{"states": map[string]any{"nodes": []map[string]string{
				{"id": "st_done", "name": "Done", "type": "completed"},
			}}}}}})
		case strings.Contains(q, "issueUpdate"):
			state.mu.Lock()
			state.closed = true
			state.mu.Unlock()
			writeJSON(w, map[string]any{"data": map[string]any{"issueUpdate": map[string]any{"success": true}}})
		case strings.Contains(q, "query Issue("):
			state.mu.Lock()
			closed := state.closed
			state.mu.Unlock()
			stateName := "In Progress"
			stateType := "started"
			if closed {
				stateName = "Done"
				stateType = "completed"
			}
			writeJSON(w, map[string]any{"data": map[string]any{"issue": map[string]any{"state": map[string]string{"name": stateName, "type": stateType}}}})
		default:
			http.Error(w, "unknown graphql", http.StatusBadRequest)
		}
	}
}

func serviceNowMockHandler(state *adapterMockState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state.setAuth(r)
		if state.authHeader != "Basic "+base64.StdEncoding.EncodeToString([]byte("svc:sn-password")) {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/now/table/incident":
			var body struct {
				Description string `json:"description"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.createdTag = body.Description
			writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1", "number": "INC001"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/now/table/incident":
			writeJSON(w, map[string]any{"result": []map[string]string{{"sys_id": "sn-1", "number": "INC001", "state": "1"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/now/table/incident/sn-1":
			state.mu.Lock()
			status := "2"
			if state.closed {
				status = "6"
			}
			comments := strings.Join(state.comments, "\n")
			state.mu.Unlock()
			writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1", "state": status, "work_notes": comments, "comments": ""}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/now/table/sys_journal_field":
			writeJSON(w, map[string]any{"result": []map[string]string{}})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/now/table/incident/sn-1":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if note := body["work_notes"]; note != "" {
				state.addComment(note)
			}
			if body["state"] != "" {
				if state.closeShouldFail() {
					http.Error(w, "close failed", http.StatusInternalServerError)
					return
				}
				state.mu.Lock()
				state.closed = true
				state.closeCalls++
				state.lastClosePayload = map[string]string{}
				for k, v := range body {
					state.lastClosePayload[k] = v
				}
				state.mu.Unlock()
			}
			writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1"}})
		default:
			http.NotFound(w, r)
		}
	}
}

func TestIntegrationConfigValidationMaskingAndTransferGuard(t *testing.T) {
	ctx := context.Background()
	cfg := map[string]string{
		"base_url":    "https://tracker.example",
		"token":       "abcdefghijklmnop-token",
		"api_token":   "abcdefghijklmnop-api",
		"password":    "abcdefghijklmnop-pass",
		"email":       "ops@example.com",
		"project_key": "SEC",
		"api_key":     "abcdefghijklmnop-key",
		"team_id":     "team_1",
		"repo":        "acme/repo",
		"project_id":  "42",
		"username":    "svc",
	}
	for _, provider := range []models.TicketProvider{
		models.TicketProviderJira,
		models.TicketProviderGitHub,
		models.TicketProviderGitLab,
		models.TicketProviderLinear,
		models.TicketProviderServiceNow,
	} {
		if err := ValidateIntegrationConfig(provider, cfg); err != nil {
			t.Fatalf("provider %s valid config rejected: %v", provider, err)
		}
	}
	if err := ValidateIntegrationConfig(models.TicketProviderJira, map[string]string{
		"base_url": "http://169.254.169.254", "email": "a@b.com", "api_token": "tok", "project_key": "SEC",
	}); err == nil {
		t.Fatalf("metadata endpoint must be rejected")
	}
	if err := ValidateIntegrationConfig(models.TicketProviderJira, map[string]string{
		"base_url": "http://tracker.example", "email": "a@b.com", "api_token": "tok", "project_key": "SEC",
	}); err == nil {
		t.Fatalf("plain http public endpoint must be rejected")
	}
	if err := ValidateIntegrationConfig(models.TicketProviderGitHub, map[string]string{
		"base_url": "https://api.github.com", "token": secretMaskedSample(), "repo": "acme/repo",
	}); err == nil {
		t.Fatalf("masked token must be rejected by validation")
	}
	existing := map[string]string{
		"base_url": "https://tracker.example",
		"token":    "super-secret-token-value",
	}
	masked := MaskIntegrationConfig(models.TicketProviderGitHub, existing)
	if masked["token"] == existing["token"] || !strings.Contains(masked["token"], "****") {
		t.Fatalf("token was not masked: %q", masked["token"])
	}
	if masked["base_url"] != existing["base_url"] {
		t.Fatalf("base_url must not be masked")
	}
	mergedSame, err := MergeIntegrationConfig(models.TicketProviderGitHub, existing, map[string]string{
		"base_url": "https://tracker.example",
		"token":    masked["token"],
	})
	if err != nil {
		t.Fatalf("merge same endpoint with masked token: %v", err)
	}
	if mergedSame["token"] != existing["token"] {
		t.Fatalf("masked token did not preserve existing value")
	}
	if _, err := MergeIntegrationConfig(models.TicketProviderGitHub, existing, map[string]string{
		"base_url": "https://evil.example",
		"token":    masked["token"],
	}); err == nil {
		t.Fatalf("masked credential transfer to changed endpoint must be rejected")
	}
	mergedNewEndpoint, err := MergeIntegrationConfig(models.TicketProviderGitHub, existing, map[string]string{
		"base_url": "https://other.example",
		"token":    "brand-new-token-value",
	})
	if err != nil {
		t.Fatalf("unmasked credential with changed endpoint should merge: %v", err)
	}
	if mergedNewEndpoint["token"] != "brand-new-token-value" {
		t.Fatalf("new token not applied")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"key": "VF-1"})
	}))
	defer srv.Close()
	integ := models.TicketIntegration{
		ID: "i1", WorkspaceID: "ws_1", Provider: models.TicketProviderJira, Enabled: true,
		Config: map[string]string{"base_url": srv.URL, "email": "a@b.com", "api_token": "tok", "project_key": "SEC"},
	}
	adapter, err := NewProviderAdapter(integ)
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	if _, err := adapter.CreateIssue(ctx, CreateTicketRequest{Title: "x"}); err == nil {
		t.Fatalf("self-signed test certificate must fail default verification")
	}
}

func secretMaskedSample() string { return "********" }

func TestAdapterRejectsRedirectsAndOversizedResponses(t *testing.T) {
	ctx := context.Background()
	redirectTargetHit := 0
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit++
		writeJSON(w, map[string]any{"key": "VF-1"})
	}))
	defer target.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/rest/api/2/issue", http.StatusFound)
	}))
	defer redirector.Close()
	integ := models.TicketIntegration{
		ID: "i1", WorkspaceID: "ws_1", Provider: models.TicketProviderJira, Enabled: true,
		Config: map[string]string{"base_url": redirector.URL, "email": "a@b.com", "api_token": "tok", "project_key": "SEC"},
	}
	adapter, err := NewProviderAdapterWithTLSConfig(integ, newTestTLSConfig(redirector))
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	if _, err := adapter.CreateIssue(ctx, CreateTicketRequest{Title: "x"}); err == nil {
		t.Fatalf("redirect response must be rejected")
	}
	if redirectTargetHit != 0 {
		t.Fatalf("redirect target was contacted %d times", redirectTargetHit)
	}
	big := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Repeat("a", maxProviderResponseBytes+100))
	}))
	defer big.Close()
	bigInteg := integ
	bigInteg.Config = map[string]string{"base_url": big.URL, "email": "a@b.com", "api_token": "tok", "project_key": "SEC"}
	bigAdapter, err := NewProviderAdapterWithTLSConfig(bigInteg, newTestTLSConfig(big))
	if err != nil {
		t.Fatalf("new big adapter: %v", err)
	}
	if _, err := bigAdapter.CreateIssue(ctx, CreateTicketRequest{Title: "x"}); err == nil {
		t.Fatalf("oversized response must be rejected")
	}
}

func TestComputeDedupeKeyAndOccurrenceAwareness(t *testing.T) {
	expectedSum := sha256.Sum256([]byte("vulnfrog.ticket.v1\x00ws_1\x00finding\x00fp1:1700000000000"))
	got := ComputeDedupeKey("ws_1", "finding", "fp1:1700000000000")
	if got != hex.EncodeToString(expectedSum[:]) {
		t.Fatalf("dedupe key mismatch: %s", got)
	}
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	ctx := context.Background()
	now := time.Unix(1700001000, 0).UTC()
	_, _, err := SyncTicket(ctx, st, "ws_1", SyncTicketRequest{
		IntegrationID: integ.ID,
		EntityType:    "finding",
		EntityID:      "f1",
		Fingerprint:   "fp1",
	}, nil, now)
	if err == nil {
		t.Fatalf("finding without first_seen must fail")
	}
	first := time.UnixMilli(1700000000000).UTC()
	second := time.UnixMilli(1700000005000).UTC()
	linkA, created, err := SyncTicket(ctx, st, "ws_1", SyncTicketRequest{
		IntegrationID: integ.ID,
		EntityType:    "finding",
		EntityID:      "f1",
		Fingerprint:   "fp1",
		FirstSeenAt:   first,
		Title:         "First",
		Severity:      models.SeverityHigh,
	}, nil, now)
	if err != nil || !created {
		t.Fatalf("sync first: created=%v err=%v", created, err)
	}
	wantKeyA := ComputeDedupeKey("ws_1", "finding", "fp1:"+strconv.FormatInt(first.UnixMilli(), 10))
	if linkA.DedupeKey != wantKeyA || linkA.FindingFirstSeenMs != first.UnixMilli() {
		t.Fatalf("occurrence A link mismatch: %+v", linkA)
	}
	linkB, created, err := SyncTicket(ctx, st, "ws_1", SyncTicketRequest{
		IntegrationID: integ.ID,
		EntityType:    "finding",
		EntityID:      "f1",
		Fingerprint:   "fp1",
		FirstSeenAt:   second,
		Title:         "Second",
		Severity:      models.SeverityHigh,
	}, nil, now)
	if err != nil || !created {
		t.Fatalf("sync second: created=%v err=%v", created, err)
	}
	if linkA.ID == linkB.ID || linkA.DedupeKey == linkB.DedupeKey {
		t.Fatalf("different occurrences must have distinct links and keys")
	}
	if fake.createCalls != 2 {
		t.Fatalf("expected 2 creates, got %d", fake.createCalls)
	}
}

func TestSyncTicketIdempotencyStaleTakeoverAndCAS(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700001000, 0).UTC()
	t.Run("idempotent synced", func(t *testing.T) {
		st := newStubStore()
		integ := baseIntegration(models.TicketProviderGitHub)
		st.addIntegration("ws_1", integ)
		fake := newFakeAdapter()
		withFakeAdapter(t, fake)
		req := SyncTicketRequest{
			IntegrationID: integ.ID,
			EntityType:    "finding",
			EntityID:      "f1",
			Fingerprint:   "fp1",
			FirstSeenAt:   time.Unix(1700000000, 0).UTC(),
			Title:         "Title",
			Severity:      models.SeverityCritical,
		}
		first, created, err := SyncTicket(ctx, st, "ws_1", req, nil, now)
		if err != nil || !created {
			t.Fatalf("first sync: created=%v err=%v", created, err)
		}
		if first.ExternalID == "" || first.SyncState != "synced" {
			t.Fatalf("first link not synced: %+v", first)
		}
		second, created, err := SyncTicket(ctx, st, "ws_1", req, nil, now.Add(time.Minute))
		if err != nil {
			t.Fatalf("second sync: %v", err)
		}
		if created || second.ID != first.ID || second.ExternalID != first.ExternalID {
			t.Fatalf("second sync not idempotent: created=%v link=%+v", created, second)
		}
		if fake.createCalls != 1 {
			t.Fatalf("expected one create, got %d", fake.createCalls)
		}
		if st.reserveCalls != 2 {
			t.Fatalf("expected two reserve calls, got %d", st.reserveCalls)
		}
	})
	t.Run("stale failed reservation reconciles via provider lookup", func(t *testing.T) {
		st := newStubStore()
		integ := baseIntegration(models.TicketProviderGitHub)
		st.addIntegration("ws_1", integ)
		firstSeen := time.Unix(1700000000, 0).UTC()
		dedupe := ComputeDedupeKey("ws_1", "finding", "fp1:"+strconv.FormatInt(firstSeen.UnixMilli(), 10))
		st.addLink(models.TicketLink{
			ID: "tl_old", WorkspaceID: "ws_1", IntegrationID: integ.ID,
			DedupeKey: dedupe, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
			FindingFirstSeenMs: firstSeen.UnixMilli(), Status: "open", SyncState: "failed",
			AttemptVersion: 1, CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute),
		})
		fake := newFakeAdapter()
		fake.findResult = &RemoteTicket{ExternalID: "REMOTE-9", ExternalURL: "https://tracker.example/9", Status: "open"}
		withFakeAdapter(t, fake)
		link, created, err := SyncTicket(ctx, st, "ws_1", SyncTicketRequest{
			IntegrationID: integ.ID, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
			FirstSeenAt: firstSeen, Title: "Title", Severity: models.SeverityHigh,
		}, nil, now)
		if err != nil || !created {
			t.Fatalf("stale takeover: created=%v err=%v", created, err)
		}
		if fake.findCalls != 1 || fake.createCalls != 0 {
			t.Fatalf("expected lookup before create, find=%d create=%d", fake.findCalls, fake.createCalls)
		}
		if link.ID != "tl_old" || link.ExternalID != "REMOTE-9" || link.AttemptVersion != 2 || link.SyncState != "synced" {
			t.Fatalf("stale takeover link mismatch: %+v", link)
		}
		stored, _ := st.GetTicketLink(ctx, "ws_1", "tl_old")
		if stored.ExternalID != "REMOTE-9" || stored.AttemptVersion != 2 || stored.SyncState != "synced" {
			t.Fatalf("stored link mismatch: %+v", stored)
		}
		if len(st.finalizeCalls) != 1 || st.finalizeCalls[0].ExpectedAttemptVersion != 2 {
			t.Fatalf("finalize CAS version mismatch: %+v", st.finalizeCalls)
		}
	})
	t.Run("stale creating reservation falls through to create when lookup empty", func(t *testing.T) {
		st := newStubStore()
		integ := baseIntegration(models.TicketProviderGitHub)
		st.addIntegration("ws_1", integ)
		firstSeen := time.Unix(1700000000, 0).UTC()
		dedupe := ComputeDedupeKey("ws_1", "finding", "fp1:"+strconv.FormatInt(firstSeen.UnixMilli(), 10))
		st.addLink(models.TicketLink{
			ID: "tl_stale", WorkspaceID: "ws_1", IntegrationID: integ.ID,
			DedupeKey: dedupe, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
			FindingFirstSeenMs: firstSeen.UnixMilli(), Status: "open", SyncState: "creating",
			AttemptVersion: 1, CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-store.TicketLinkReservationStaleAfter - time.Minute),
		})
		fake := newFakeAdapter()
		withFakeAdapter(t, fake)
		link, created, err := SyncTicket(ctx, st, "ws_1", SyncTicketRequest{
			IntegrationID: integ.ID, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
			FirstSeenAt: firstSeen, Title: "Title", Severity: models.SeverityHigh,
		}, nil, now)
		if err != nil || !created {
			t.Fatalf("stale creating takeover: created=%v err=%v", created, err)
		}
		if fake.findCalls != 1 || fake.createCalls != 1 {
			t.Fatalf("expected lookup then create, find=%d create=%d", fake.findCalls, fake.createCalls)
		}
		if link.AttemptVersion != 2 || link.SyncState != "synced" || link.ExternalID == "" {
			t.Fatalf("unexpected link: %+v", link)
		}
	})
	t.Run("CAS mismatch propagates stale attempt", func(t *testing.T) {
		st := newStubStore()
		integ := baseIntegration(models.TicketProviderGitHub)
		st.addIntegration("ws_1", integ)
		st.finalizeErr = store.ErrTicketStaleAttempt
		fake := newFakeAdapter()
		withFakeAdapter(t, fake)
		_, created, err := SyncTicket(ctx, st, "ws_1", SyncTicketRequest{
			IntegrationID: integ.ID, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
			FirstSeenAt: time.Unix(1700000000, 0).UTC(), Title: "Title", Severity: models.SeverityHigh,
		}, nil, now)
		if created || !errors.Is(err, store.ErrTicketStaleAttempt) {
			t.Fatalf("expected stale attempt error, created=%v err=%v", created, err)
		}
	})
	t.Run("pending reservation returns pending error", func(t *testing.T) {
		st := newStubStore()
		integ := baseIntegration(models.TicketProviderGitHub)
		st.addIntegration("ws_1", integ)
		firstSeen := time.Unix(1700000000, 0).UTC()
		dedupe := ComputeDedupeKey("ws_1", "finding", "fp1:"+strconv.FormatInt(firstSeen.UnixMilli(), 10))
		st.addLink(models.TicketLink{
			ID: "tl_pending", WorkspaceID: "ws_1", IntegrationID: integ.ID,
			DedupeKey: dedupe, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
			FindingFirstSeenMs: firstSeen.UnixMilli(), Status: "open", SyncState: "creating",
			AttemptVersion: 1, CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute),
		})
		fake := newFakeAdapter()
		withFakeAdapter(t, fake)
		_, _, err := SyncTicket(ctx, st, "ws_1", SyncTicketRequest{
			IntegrationID: integ.ID, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
			FirstSeenAt: firstSeen, Title: "Title", Severity: models.SeverityHigh,
		}, nil, now)
		if !errors.Is(err, store.ErrTicketReservationPending) {
			t.Fatalf("expected pending reservation error, got %v", err)
		}
		if fake.createCalls != 0 {
			t.Fatalf("pending reservation must not create")
		}
	})
}

func TestSLAComputationAndSyncLink(t *testing.T) {
	policy := models.DefaultPolicy("ws_1")
	policy.SLADays = &models.SLAPolicy{KEV: 2, Critical: 7, High: 14, Medium: 30, Low: 60, DueSoon: 2}
	anchor := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	criticalDue := ComputeSLADueAt(models.SeverityCritical, false, anchor, &policy)
	if criticalDue == nil || !criticalDue.Equal(anchor.Add(7*24*time.Hour)) {
		t.Fatalf("critical SLA mismatch: %v", criticalDue)
	}
	kevDue := ComputeSLADueAt(models.SeverityHigh, true, anchor, &policy)
	if kevDue == nil || !kevDue.Equal(anchor.Add(2*24*time.Hour)) {
		t.Fatalf("KEV SLA override mismatch: %v", kevDue)
	}
	highDue := ComputeSLADueAt(models.SeverityHigh, false, anchor, &policy)
	if highDue == nil || !highDue.Equal(anchor.Add(14*24*time.Hour)) {
		t.Fatalf("high SLA mismatch: %v", highDue)
	}
	if ComputeSLADueAt(models.SeverityInfo, false, anchor, &policy) != nil {
		t.Fatalf("info SLA should be unset")
	}
	if ComputeSLADueAt(models.SeverityCritical, false, time.Time{}, &policy) != nil {
		t.Fatalf("zero anchor should yield nil")
	}
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	now := time.Unix(1700001000, 0).UTC()
	firstSeen := time.Unix(1700000000, 0).UTC()
	link, created, err := SyncTicket(context.Background(), st, "ws_1", SyncTicketRequest{
		IntegrationID: integ.ID, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
		FirstSeenAt: firstSeen, Title: "KEV finding", Severity: models.SeverityHigh, KEV: true,
	}, &policy, now)
	if err != nil || !created {
		t.Fatalf("sync: created=%v err=%v", created, err)
	}
	if link.SLADueAt == nil || !link.SLADueAt.Equal(firstSeen.Add(2*24*time.Hour)) {
		t.Fatalf("link SLA due mismatch: %v", link.SLADueAt)
	}
	casePolicy := models.DefaultPolicy("ws_1")
	casePolicy.SLADays = &models.SLAPolicy{KEV: 2, Critical: 7, High: 14, Medium: 30, Low: 60, DueSoon: 2}
	caseCreated := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	caseLink, _, err := SyncTicket(context.Background(), st, "ws_1", SyncTicketRequest{
		IntegrationID: integ.ID, EntityType: "case", EntityID: "case_1",
		Severity: models.SeverityMedium, Case: &models.Case{ID: "case_1", Severity: models.SeverityMedium, CreatedMs: caseCreated.UnixMilli()},
	}, &casePolicy, now)
	if err != nil {
		t.Fatalf("case sync: %v", err)
	}
	if caseLink.SLADueAt == nil || !caseLink.SLADueAt.Equal(caseCreated.Add(30*24*time.Hour)) {
		t.Fatalf("case link SLA due mismatch: %v", caseLink.SLADueAt)
	}
}

func TestPullTicketStatusNormalization(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	st.addLink(models.TicketLink{
		ID: "tl_1", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d1",
		EntityType: "case", EntityID: "c1", ExternalID: "EXT-1", Status: "open", SyncState: "synced",
		AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	fake := newFakeAdapter()
	fake.statusResult = "In Progress"
	withFakeAdapter(t, fake)
	now := time.Unix(1700001000, 0).UTC()
	updated, err := PullTicketStatus(ctx, st, "ws_1", "tl_1", now)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if updated.Status != "in_progress" || updated.SyncState != "synced" || updated.RemoteClosed {
		t.Fatalf("unexpected updated link: %+v", updated)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "tl_1")
	if stored.Status != "in_progress" {
		t.Fatalf("stored status not updated: %+v", stored)
	}
	fake.statusResult = "Closed"
	closed, err := PullTicketStatus(ctx, st, "ws_1", "tl_1", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("pull closed: %v", err)
	}
	if closed.Status != "closed" || !closed.RemoteClosed || closed.SyncState != "closed" {
		t.Fatalf("closed link mismatch: %+v", closed)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}

func TestCloseTicketsForProofOccurrenceMatchingAndIdempotency(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	now := time.Unix(1700001000, 0).UTC()
	tA := time.UnixMilli(1700000000000).UTC()
	tB := time.UnixMilli(1700000005000).UTC()
	tC := time.UnixMilli(1700000010000).UTC()
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{
		WorkspaceID: "ws_1", ID: "proof_1", CaseID: "case_1", SnapshotID: "snap_1",
		PayloadHashHex: "payloadhash123", GovernanceSeq: 42, VerifiedMs: 1700000500000,
		ClosureFindingsJSON: mustJSON(t, []models.CaseProofClosureFinding{
			{FindingID: "f1", Fingerprint: "fp1", FirstSeenAt: tA},
			{FindingID: "f2", Fingerprint: "fp2", FirstSeenAt: tC},
		}),
	}
	fake.remoteComments["EXT-case"] = []string{"existing vulnfrog-proof:proof_1"}
	addSeed := func(id, entityType, entityID, fp string, firstSeenMs int64, externalID string) {
		st.addLink(models.TicketLink{
			ID: id, WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-" + id,
			EntityType: entityType, EntityID: entityID, Fingerprint: fp, FindingFirstSeenMs: firstSeenMs,
			ExternalID: externalID, Status: "open", SyncState: "synced", AttemptVersion: 1, OwnerTag: "vulnfrog",
		})
	}
	addSeed("l-case", "case", "case_1", "", 0, "EXT-case")
	addSeed("l-f1", "finding", "f1", "fp1", tA.UnixMilli(), "EXT-f1")
	addSeed("l-f2", "finding", "f2", "fp2", tC.UnixMilli(), "EXT-f2")
	addSeed("l-reused", "finding", "f1", "fp1", tB.UnixMilli(), "EXT-reused")
	addSeed("l-zeroseen", "finding", "f2", "fp2", 0, "EXT-zeroseen")
	addSeed("l-wrongfp", "finding", "f2", "other", tC.UnixMilli(), "EXT-wrongfp")
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
	if err != nil {
		t.Fatalf("close for proof: %v", err)
	}
	if count != 3 {
		t.Fatalf("closed count = %d want 3", count)
	}
	for _, id := range []string{"l-case", "l-f1", "l-f2"} {
		link, _ := st.GetTicketLink(ctx, "ws_1", id)
		if !link.CommentPosted || !link.RemoteClosed || link.Status != "closed" || link.SyncState != "closed" || link.VerifiedProofID != proof.ID {
			t.Fatalf("closed link %s incomplete: %+v", id, link)
		}
	}
	for _, id := range []string{"l-reused", "l-zeroseen", "l-wrongfp"} {
		link, _ := st.GetTicketLink(ctx, "ws_1", id)
		if link.CommentPosted || link.RemoteClosed || link.SyncState != "synced" || link.Status != "open" {
			t.Fatalf("non-matching link %s was modified: %+v", id, link)
		}
	}
	fake.mu.Lock()
	postCalls := fake.postCalls
	closeCalls := fake.closeCalls
	_, casePosted := fake.remoteComments["EXT-case"]
	fake.mu.Unlock()
	if !casePosted || len(fake.remoteComments["EXT-case"]) != 1 {
		t.Fatalf("existing marker link received a duplicate comment")
	}
	if postCalls != 2 {
		t.Fatalf("expected 2 posted proof comments, got %d", postCalls)
	}
	if closeCalls != 3 {
		t.Fatalf("expected 3 close calls, got %d", closeCalls)
	}
	for _, extID := range []string{"EXT-f1", "EXT-f2"} {
		comments := fake.remoteComments[extID]
		if len(comments) != 1 {
			t.Fatalf("expected one comment for %s, got %d", extID, len(comments))
		}
		comment := comments[0]
		for _, needle := range []string{"vulnfrog-proof:proof_1", "snap_1", "payloadhash123", "42", "1700000500000"} {
			if !strings.Contains(comment, needle) {
				t.Fatalf("proof comment missing %q: %s", needle, comment)
			}
		}
	}
	count, err = CloseTicketsForProof(ctx, st, "ws_1", c, proof, now.Add(time.Minute))
	if err != nil || count != 0 {
		t.Fatalf("second close should be no-op: count=%d err=%v", count, err)
	}
	fake.mu.Lock()
	postCallsAfter := fake.postCalls
	closeCallsAfter := fake.closeCalls
	fake.mu.Unlock()
	if postCallsAfter != postCalls || closeCallsAfter != closeCalls {
		t.Fatalf("idempotent retry called provider again")
	}
}

func TestCloseTicketsForProofMarkerDedupeAfterPartialFailure(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	now := time.Unix(1700001000, 0).UTC()
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{WorkspaceID: "ws_1", ID: "proof_2", CaseID: "case_1", SnapshotID: "snap_2", PayloadHashHex: "hash2", GovernanceSeq: 7, VerifiedMs: 1700000600000}
	st.addLink(models.TicketLink{
		ID: "l-partial", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-partial",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-partial", Status: "open", SyncState: "synced",
		AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	st.updateFailAt = 2
	st.updateErr = errors.New("simulated persistence failure")
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
	if err == nil || count != 0 {
		t.Fatalf("expected partial failure, count=%d err=%v", count, err)
	}
	fake.mu.Lock()
	postsAfterFirst := fake.postCalls
	closesAfterFirst := fake.closeCalls
	fake.mu.Unlock()
	if postsAfterFirst != 1 || closesAfterFirst != 0 {
		t.Fatalf("first attempt provider calls post=%d close=%d", postsAfterFirst, closesAfterFirst)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "l-partial")
	if !stored.CommentPosted || stored.RemoteClosed || stored.SyncState != "close_pending" || stored.VerifiedProofID != proof.ID {
		t.Fatalf("failed persistence should roll back to close_pending: %+v", stored)
	}
	st.updateFailAt = 0
	count, err = CloseTicketsForProof(ctx, st, "ws_1", c, proof, now.Add(time.Minute))
	if err != nil || count != 1 {
		t.Fatalf("retry after partial failure: count=%d err=%v", count, err)
	}
	fake.mu.Lock()
	if fake.postCalls != 1 {
		t.Fatalf("retry posted duplicate comment, total posts=%d", fake.postCalls)
	}
	if fake.closeCalls != 1 {
		t.Fatalf("expected one close, got %d", fake.closeCalls)
	}
	fake.mu.Unlock()
	stored, _ = st.GetTicketLink(ctx, "ws_1", "l-partial")
	if !stored.CommentPosted || !stored.RemoteClosed || stored.VerifiedProofID != proof.ID || stored.SyncState != "closed" {
		t.Fatalf("retry did not complete link: %+v", stored)
	}
}

func TestIntegrationConfigDestinationFieldsAndCredentialAliases(t *testing.T) {
	existing := map[string]string{
		"base_url":      "https://tracker.example",
		"repo":          "acme/repo",
		"project":       "42",
		"project_key":   "SEC",
		"team_id":       "team_1",
		"table":         "incident",
		"token":         "super-secret-token-value",
		"api_token":     "super-secret-api-token",
		"password":      "super-secret-password",
		"api_key":       "super-secret-api-key",
		"pass":          "super-secret-pass-alias",
		"pat":           "super-secret-pat-alias",
		"client_secret": "super-secret-client",
		"bearer_token":  "super-secret-bearer",
	}
	masked := MaskIntegrationConfig(models.TicketProviderServiceNow, existing)
	for _, key := range []string{"token", "api_token", "password", "api_key", "pass", "pat", "client_secret", "bearer_token"} {
		if !strings.Contains(masked[key], "****") {
			t.Fatalf("sensitive key %s not masked: %q", key, masked[key])
		}
		if masked[key] == existing[key] {
			t.Fatalf("sensitive key %s leaked plaintext: %q", key, masked[key])
		}
	}
	if _, err := MergeIntegrationConfig(models.TicketProviderJira, map[string]string{
		"base_url": "https://tracker.example", "password": secretMaskedSample(),
	}, nil); err == nil {
		t.Fatalf("existing masked credential must be rejected")
	}
	destinationChanges := []map[string]string{
		{"base_url": "https://evil.example"},
		{"endpoint": "https://evil.example"},
		{"api_url": "https://evil.example"},
		{"instance_url": "https://evil.example"},
		{"repo": "evil/repo"},
		{"owner": "evil"},
		{"project": "99"},
		{"project_key": "EVIL"},
		{"team_id": "evil-team"},
		{"table": "problem"},
	}
	for _, change := range destinationChanges {
		merged, err := MergeIntegrationConfig(models.TicketProviderServiceNow, existing, change)
		if err != nil {
			t.Fatalf("destination change %v without credentials rejected: %v", change, err)
		}
		for k, v := range merged {
			if isSensitiveTicketConfigKey(k) {
				t.Fatalf("destination change %v inherited credential %s=%q", change, k, v)
			}
		}
		maskedIncoming := map[string]string{"token": masked["token"]}
		for k, v := range change {
			maskedIncoming[k] = v
		}
		if _, err := MergeIntegrationConfig(models.TicketProviderServiceNow, existing, maskedIncoming); err == nil {
			t.Fatalf("masked credential transfer for change %v must be rejected", change)
		}
		maskedAlias := map[string]string{"pass": masked["pass"]}
		for k, v := range change {
			maskedAlias[k] = v
		}
		if _, err := MergeIntegrationConfig(models.TicketProviderServiceNow, existing, maskedAlias); err == nil {
			t.Fatalf("masked pass alias transfer for change %v must be rejected", change)
		}
		freshIncoming := map[string]string{"token": "brand-new-token-value"}
		for k, v := range change {
			freshIncoming[k] = v
		}
		mergedFresh, err := MergeIntegrationConfig(models.TicketProviderServiceNow, existing, freshIncoming)
		if err != nil {
			t.Fatalf("destination change %v with fresh token rejected: %v", change, err)
		}
		if mergedFresh["token"] != "brand-new-token-value" {
			t.Fatalf("fresh token not applied for change %v: %+v", change, mergedFresh)
		}
		for k := range mergedFresh {
			if isSensitiveTicketConfigKey(k) && k != "token" {
				t.Fatalf("destination change %v inherited credential key %s: %+v", change, k, mergedFresh)
			}
		}
	}
	mergedFresh, err := MergeIntegrationConfig(models.TicketProviderServiceNow, existing, map[string]string{
		"base_url": "https://other.example", "token": "brand-new-token-value",
	})
	if err != nil {
		t.Fatalf("merge fresh credential on changed destination: %v", err)
	}
	if mergedFresh["token"] != "brand-new-token-value" {
		t.Fatalf("fresh token not applied: %+v", mergedFresh)
	}
	for _, k := range []string{"api_token", "password", "api_key", "pass", "pat", "client_secret", "bearer_token"} {
		if _, ok := mergedFresh[k]; ok {
			t.Fatalf("inherited credential key %s survived destination change: %+v", k, mergedFresh)
		}
	}
	snCfg := map[string]string{"base_url": "https://sn.example", "username": "svc", "pass": "super-secret-pass"}
	if err := ValidateIntegrationConfig(models.TicketProviderServiceNow, snCfg); err != nil {
		t.Fatalf("pass alias should validate: %v", err)
	}
	if snCfg["password"] != "super-secret-pass" {
		t.Fatalf("pass alias not canonicalized on validate: %+v", snCfg)
	}
	if _, ok := snCfg["pass"]; ok {
		t.Fatalf("pass alias key must be removed on validation: %+v", snCfg)
	}
	mergedAlias, err := MergeIntegrationConfig(models.TicketProviderGitHub, map[string]string{
		"base_url": "https://tracker.example", "pass": "super-secret-pass",
	}, map[string]string{"base_url": "https://tracker.example", "pat": "super-secret-pat"})
	if err != nil {
		t.Fatalf("merge aliases same destination: %v", err)
	}
	if mergedAlias["password"] != "super-secret-pass" || mergedAlias["token"] != "super-secret-pat" {
		t.Fatalf("aliases not canonicalized on merge: %+v", mergedAlias)
	}
	if _, ok := mergedAlias["pass"]; ok {
		t.Fatalf("alias pass survived merge: %+v", mergedAlias)
	}
	if _, ok := mergedAlias["pat"]; ok {
		t.Fatalf("alias pat survived merge: %+v", mergedAlias)
	}
	if err := ValidateIntegrationConfig(models.TicketProviderServiceNow, map[string]string{
		"base_url": "https://sn.example", "username": "svc", "pass": "********",
	}); err == nil {
		t.Fatalf("masked pass alias must be rejected by validation")
	}
}

func withTLSAdapterForServer(t *testing.T, srv *httptest.Server) {
	t.Helper()
	prev := newAdapter
	tlsCfg := newTestTLSConfig(srv)
	newAdapter = func(integ models.TicketIntegration) (ProviderAdapter, error) {
		return NewProviderAdapterWithTLSConfig(integ, tlsCfg)
	}
	t.Cleanup(func() { newAdapter = prev })
}

func newTLSAdapterForTest(t *testing.T, provider models.TicketProvider, cfg map[string]string, srv *httptest.Server) ProviderAdapter {
	t.Helper()
	integ := models.TicketIntegration{
		ID: "integ_test", WorkspaceID: "ws_1", Name: "Tracker", Provider: provider, Enabled: true, Config: cfg,
	}
	adapter, err := NewProviderAdapterWithTLSConfig(integ, newTestTLSConfig(srv))
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	return adapter
}

func TestCloseIssueDoesNotPostCommentAndRetryDeduplicatesAcrossProviders(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		provider   models.TicketProvider
		handler    func(*adapterMockState) http.HandlerFunc
		config     func(base string) map[string]string
		externalID string
		checkClose func(t *testing.T, state *adapterMockState)
	}{
		{
			name:       "jira",
			provider:   models.TicketProviderJira,
			handler:    jiraMockHandler,
			externalID: "VF-1",
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base, "email": "ops@example.com", "api_token": "jira-token", "project_key": "SEC"}
			},
			checkClose: func(t *testing.T, state *adapterMockState) {
				state.mu.Lock()
				defer state.mu.Unlock()
				if state.closeCalls != 1 {
					t.Fatalf("jira close calls = %d want 1", state.closeCalls)
				}
			},
		},
		{
			name:       "github",
			provider:   models.TicketProviderGitHub,
			handler:    githubMockHandler,
			externalID: "7",
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base, "token": "gh-token", "repo": "acme/repo"}
			},
			checkClose: func(t *testing.T, state *adapterMockState) {
				state.mu.Lock()
				defer state.mu.Unlock()
				if state.closeCalls != 1 {
					t.Fatalf("github close calls = %d want 1", state.closeCalls)
				}
			},
		},
		{
			name:       "servicenow",
			provider:   models.TicketProviderServiceNow,
			handler:    serviceNowMockHandler,
			externalID: "sn-1",
			config: func(base string) map[string]string {
				return map[string]string{"base_url": base, "username": "svc", "password": "sn-password"}
			},
			checkClose: func(t *testing.T, state *adapterMockState) {
				state.mu.Lock()
				payload := map[string]string{}
				for k, v := range state.lastClosePayload {
					payload[k] = v
				}
				closeCalls := state.closeCalls
				state.mu.Unlock()
				if closeCalls != 1 {
					t.Fatalf("servicenow close calls = %d want 1", closeCalls)
				}
				if payload["state"] != "6" {
					t.Fatalf("servicenow close state = %q want 6", payload["state"])
				}
				if payload["close_code"] == "" || payload["close_notes"] == "" {
					t.Fatalf("servicenow close payload incomplete: %+v", payload)
				}
				if _, ok := payload["work_notes"]; ok {
					t.Fatalf("servicenow close must not write work_notes: %+v", payload)
				}
				if strings.Contains(payload["close_notes"], "vulnfrog-proof:") {
					t.Fatalf("servicenow close_notes duplicated proof marker: %q", payload["close_notes"])
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := newAdapterMockState()
			srv := httptest.NewTLSServer(tc.handler(state))
			defer srv.Close()
			st := newStubStore()
			integ := models.TicketIntegration{
				ID: "integ_1", WorkspaceID: "ws_1", Name: "Tracker", Provider: tc.provider, Enabled: true, Config: tc.config(srv.URL),
			}
			st.addIntegration("ws_1", integ)
			st.addLink(models.TicketLink{
				ID: "l-retry", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-retry",
				EntityType: "case", EntityID: "case_1", ExternalID: tc.externalID, Status: "open", SyncState: "synced",
				AttemptVersion: 1, OwnerTag: "vulnfrog",
			})
			withTLSAdapterForServer(t, srv)
			state.setFailClose(true)
			c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
			proof := models.CaseProof{
				WorkspaceID: "ws_1", ID: "proof_retry", CaseID: "case_1", SnapshotID: "snap_retry",
				PayloadHashHex: "hash_retry", GovernanceSeq: 9, VerifiedMs: 1700000700000,
			}
			now := time.Unix(1700001000, 0).UTC()
			count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
			if err == nil || count != 0 {
				t.Fatalf("first close with failing transition: count=%d err=%v", count, err)
			}
			if state.commentCount() != 1 {
				t.Fatalf("step 1 should post exactly one comment, got %d", state.commentCount())
			}
			stored, _ := st.GetTicketLink(ctx, "ws_1", "l-retry")
			if !stored.CommentPosted || stored.RemoteClosed || stored.SyncState != "close_pending" {
				t.Fatalf("first attempt state mismatch: %+v", stored)
			}
			state.setFailClose(false)
			count, err = CloseTicketsForProof(ctx, st, "ws_1", c, proof, now.Add(time.Minute))
			if err != nil || count != 1 {
				t.Fatalf("retry close: count=%d err=%v", count, err)
			}
			if state.commentCount() != 1 {
				t.Fatalf("retry posted duplicate comment, total comments=%d", state.commentCount())
			}
			stored, _ = st.GetTicketLink(ctx, "ws_1", "l-retry")
			if !stored.CommentPosted || !stored.RemoteClosed || stored.SyncState != "closed" || stored.Status != "closed" {
				t.Fatalf("retry did not complete link: %+v", stored)
			}
			if tc.checkClose != nil {
				tc.checkClose(t, state)
			}
		})
	}
}

func TestJiraCloseIssueRequiresTransitionAndHonorsConfiguredID(t *testing.T) {
	ctx := context.Background()
	var closeID string
	var postCommentCalls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/issue/VF-9/transitions":
			writeJSON(w, map[string]any{"transitions": []map[string]string{}})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue/VF-9/transitions":
			var body struct {
				Transition struct {
					ID string `json:"id"`
				} `json:"transition"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			closeID = body.Transition.ID
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue/VF-9/comment":
			postCommentCalls++
			writeJSON(w, map[string]any{"id": "1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := map[string]string{"base_url": srv.URL, "email": "ops@example.com", "api_token": "jira-token", "project_key": "SEC"}
	adapter := newTLSAdapterForTest(t, models.TicketProviderJira, cfg, srv)
	if err := adapter.CloseIssue(ctx, "VF-9", "vulnfrog-proof:p1 closing"); err == nil {
		t.Fatalf("jira close without available transition must fail")
	}
	if postCommentCalls != 0 {
		t.Fatalf("jira close failure posted comment %d times", postCommentCalls)
	}
	cfgWithTransition := map[string]string{
		"base_url": srv.URL, "email": "ops@example.com", "api_token": "jira-token",
		"project_key": "SEC", "close_transition_id": "99",
	}
	adapter = newTLSAdapterForTest(t, models.TicketProviderJira, cfgWithTransition, srv)
	if err := adapter.CloseIssue(ctx, "VF-9", "vulnfrog-proof:p1 closing"); err != nil {
		t.Fatalf("jira close with configured transition: %v", err)
	}
	if closeID != "99" {
		t.Fatalf("jira close transition id = %q want 99", closeID)
	}
	if postCommentCalls != 0 {
		t.Fatalf("jira close posted comment %d times", postCommentCalls)
	}
}

func TestSyncTicketCreateFailureFinalizesAttemptViaCAS(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	fake := newFakeAdapter()
	fake.createErr = errors.New("provider create failed")
	withFakeAdapter(t, fake)
	req := SyncTicketRequest{
		IntegrationID: integ.ID, EntityType: "finding", EntityID: "f1", Fingerprint: "fp1",
		FirstSeenAt: time.Unix(1700000000, 0).UTC(), Title: "Title", Severity: models.SeverityHigh,
	}
	now := time.Unix(1700001000, 0).UTC()
	_, created, err := SyncTicket(ctx, st, "ws_1", req, nil, now)
	if err == nil || created {
		t.Fatalf("expected create failure, created=%v err=%v", created, err)
	}
	if len(st.finalizeCalls) != 1 {
		t.Fatalf("create failure should call FinalizeTicketLink once, got %d", len(st.finalizeCalls))
	}
	fin := st.finalizeCalls[0]
	if fin.ExpectedAttemptVersion != 1 || fin.SyncState != "failed" || fin.LastError == "" {
		t.Fatalf("create failure finalize mismatch: %+v", fin)
	}
	stored, err := st.GetTicketLink(ctx, "ws_1", fin.LinkID)
	if err != nil {
		t.Fatalf("get failed link: %v", err)
	}
	if stored.SyncState != "failed" || stored.LastError == "" || stored.AttemptVersion != 1 {
		t.Fatalf("failed link not persisted with CAS state: %+v", stored)
	}
	fake.createErr = nil
	link, created, err := SyncTicket(ctx, st, "ws_1", req, nil, now.Add(time.Minute))
	if err != nil || !created {
		t.Fatalf("retry after failed create: created=%v err=%v", created, err)
	}
	if link.SyncState != "synced" || link.AttemptVersion != 2 || link.ExternalID == "" {
		t.Fatalf("retry link mismatch: %+v", link)
	}
	if len(st.finalizeCalls) != 2 || st.finalizeCalls[1].ExpectedAttemptVersion != 2 || st.finalizeCalls[1].SyncState != "synced" {
		t.Fatalf("retry finalize mismatch: %+v", st.finalizeCalls)
	}
	if err := st.FinalizeTicketLink(ctx, store.TicketLinkFinalizeParams{
		WorkspaceID: "ws_1", LinkID: fin.LinkID, ExpectedAttemptVersion: 1, SyncState: "failed", UpdatedAt: now,
	}); !errors.Is(err, store.ErrTicketStaleAttempt) {
		t.Fatalf("stale worker finalize err = %v want stale attempt", err)
	}
	stored, _ = st.GetTicketLink(ctx, "ws_1", fin.LinkID)
	if stored.SyncState != "synced" || stored.AttemptVersion != 2 {
		t.Fatalf("stale worker overwrote newer attempt: %+v", stored)
	}
}

func TestCloseTicketsForProofRejectsCreatingLinks(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	now := time.Unix(1700001000, 0).UTC()
	st.addLink(models.TicketLink{
		ID: "l-creating", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-creating",
		EntityType: "case", EntityID: "case_1", Status: "open", SyncState: "creating",
		AttemptVersion: 1, OwnerTag: "vulnfrog", UpdatedAt: now.Add(-time.Minute),
	})
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{WorkspaceID: "ws_1", ID: "proof_pending", CaseID: "case_1"}
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
	if count != 0 || !errors.Is(err, store.ErrTicketReservationPending) {
		t.Fatalf("creating link closure result: count=%d err=%v", count, err)
	}
	if fake.postCalls != 0 || fake.closeCalls != 0 {
		t.Fatalf("creating link triggered provider calls post=%d close=%d", fake.postCalls, fake.closeCalls)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "l-creating")
	if stored.SyncState != "creating" || stored.RemoteClosed || stored.CommentPosted {
		t.Fatalf("creating link was modified: %+v", stored)
	}
	count, err = CloseTicketsForProof(ctx, st, "ws_1", c, proof, now.Add(store.TicketLinkReservationStaleAfter+time.Minute))
	if err != nil || count != 0 {
		t.Fatalf("stale creating link should be retired without blocking: count=%d err=%v", count, err)
	}
	stored, _ = st.GetTicketLink(ctx, "ws_1", "l-creating")
	if stored.SyncState != "failed" {
		t.Fatalf("stale creating link sync_state = %q, want failed", stored.SyncState)
	}
}

func TestAdapterCommentAndDedupePagination(t *testing.T) {
	ctx := context.Background()
	t.Run("github comments", func(t *testing.T) {
		pages := []string{}
		var mu sync.Mutex
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			page := r.URL.Query().Get("page")
			mu.Lock()
			pages = append(pages, page)
			mu.Unlock()
			if page == "1" {
				w.Header().Set("Link", `<https://api.github.com/repos/acme/repo/issues/7/comments?page=2>; rel="next"`)
				writeJSON(w, []map[string]string{{"body": "first page"}})
				return
			}
			if page == "2" {
				writeJSON(w, []map[string]string{{"body": "later vulnfrog-proof:gh"}})
				return
			}
			writeJSON(w, []map[string]string{})
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderGitHub, map[string]string{
			"base_url": srv.URL, "token": "gh-token", "repo": "acme/repo",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "7", "vulnfrog-proof:gh")
		if err != nil || !found {
			t.Fatalf("github marker pagination found=%v err=%v", found, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(pages) != 2 || pages[1] != "2" {
			t.Fatalf("github pages requested = %v", pages)
		}
	})
	t.Run("gitlab comments", func(t *testing.T) {
		pages := []string{}
		var mu sync.Mutex
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("PRIVATE-TOKEN") != "gl-token" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			page := r.URL.Query().Get("page")
			mu.Lock()
			pages = append(pages, page)
			mu.Unlock()
			if page == "1" {
				w.Header().Set("X-Next-Page", "2")
				writeJSON(w, []map[string]string{{"body": "first page"}})
				return
			}
			writeJSON(w, []map[string]string{{"body": "later vulnfrog-proof:gl"}})
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderGitLab, map[string]string{
			"base_url": srv.URL + "/api/v4", "token": "gl-token", "project_id": "42",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "9", "vulnfrog-proof:gl")
		if err != nil || !found {
			t.Fatalf("gitlab marker pagination found=%v err=%v", found, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(pages) != 2 || pages[1] != "2" {
			t.Fatalf("gitlab pages requested = %v", pages)
		}
	})
	t.Run("jira comments", func(t *testing.T) {
		startAts := []string{}
		var mu sync.Mutex
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			startAt := r.URL.Query().Get("startAt")
			mu.Lock()
			startAts = append(startAts, startAt)
			mu.Unlock()
			if startAt == "0" {
				writeJSON(w, map[string]any{"comments": []map[string]string{{"body": "first page"}}, "total": 2})
				return
			}
			writeJSON(w, map[string]any{"comments": []map[string]string{{"body": "later vulnfrog-proof:jira"}}, "total": 2})
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderJira, map[string]string{
			"base_url": srv.URL, "email": "ops@example.com", "api_token": "jira-token", "project_key": "SEC",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "VF-1", "vulnfrog-proof:jira")
		if err != nil || !found {
			t.Fatalf("jira marker pagination found=%v err=%v", found, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(startAts) != 2 || startAts[1] != "1" {
			t.Fatalf("jira startAt pages = %v", startAts)
		}
	})
	t.Run("linear comments and dedupe", func(t *testing.T) {
		var mu sync.Mutex
		seenAfter := map[string]bool{}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "lin-key" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			var body struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			after, _ := body.Variables["after"].(string)
			switch {
			case strings.Contains(body.Query, "IssueComments"):
				mu.Lock()
				seenAfter["comments:"+after] = true
				mu.Unlock()
				if after == "" {
					writeJSON(w, map[string]any{"data": map[string]any{"issue": map[string]any{"comments": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "cur-1"},
						"nodes":    []map[string]string{{"body": "first page"}},
					}}}})
					return
				}
				if after == "cur-1" {
					writeJSON(w, map[string]any{"data": map[string]any{"issue": map[string]any{"comments": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"nodes":    []map[string]string{{"body": "later vulnfrog-proof:lin"}},
					}}}})
					return
				}
			case strings.Contains(body.Query, "query Issues"):
				mu.Lock()
				seenAfter["issues:"+after] = true
				mu.Unlock()
				if after == "" {
					writeJSON(w, map[string]any{"data": map[string]any{"issues": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "iss-1"},
						"nodes":    []map[string]any{{"id": "lin-0", "identifier": "ENG-0", "url": "https://linear.example/ENG-0", "description": "other", "state": map[string]string{"name": "Todo", "type": "unstarted"}}},
					}}})
					return
				}
				if after == "iss-1" {
					writeJSON(w, map[string]any{"data": map[string]any{"issues": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"nodes":    []map[string]any{{"id": "lin-2", "identifier": "ENG-2", "url": "https://linear.example/ENG-2", "description": "tag vulnfrog-dedupe-tag", "state": map[string]string{"name": "Todo", "type": "unstarted"}}},
					}}})
					return
				}
			}
			http.Error(w, "unexpected query", http.StatusBadRequest)
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderLinear, map[string]string{
			"base_url": srv.URL + "/graphql", "api_key": "lin-key", "team_id": "team_1",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "issue-1", "vulnfrog-proof:lin")
		if err != nil || !found {
			t.Fatalf("linear marker pagination found=%v err=%v", found, err)
		}
		remote, err := adapter.FindByDedupeKey(ctx, "vulnfrog-dedupe-tag")
		if err != nil || remote == nil || remote.ExternalID != "lin-2" {
			t.Fatalf("linear dedupe pagination remote=%+v err=%v", remote, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if !seenAfter["comments:"] || !seenAfter["comments:cur-1"] {
			t.Fatalf("linear comment cursor not followed: %+v", seenAfter)
		}
		if !seenAfter["issues:"] || !seenAfter["issues:iss-1"] {
			t.Fatalf("linear issue cursor not followed: %+v", seenAfter)
		}
	})
	t.Run("servicenow comments", func(t *testing.T) {
		offsets := []string{}
		var mu sync.Mutex
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/now/table/incident/sn-1":
				writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1", "work_notes": "first page", "comments": ""}})
			case "/api/now/table/sys_journal_field":
				if r.URL.Query().Get("sysparm_query") != "element_id=sn-1" || r.URL.Query().Get("sysparm_fields") != "value" {
					http.Error(w, "bad journal query", http.StatusBadRequest)
					return
				}
				offset := r.URL.Query().Get("sysparm_offset")
				mu.Lock()
				offsets = append(offsets, offset)
				mu.Unlock()
				if offset == "0" {
					entries := make([]map[string]string, 100)
					for i := range entries {
						entries[i] = map[string]string{"value": "first page note"}
					}
					writeJSON(w, map[string]any{"result": entries})
					return
				}
				if offset == "100" {
					writeJSON(w, map[string]any{"result": []map[string]string{{"value": "later vulnfrog-proof:sn"}}})
					return
				}
				writeJSON(w, map[string]any{"result": []map[string]string{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderServiceNow, map[string]string{
			"base_url": srv.URL, "username": "svc", "password": "sn-password",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "sn-1", "vulnfrog-proof:sn")
		if err != nil || !found {
			t.Fatalf("servicenow marker pagination found=%v err=%v", found, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(offsets) != 2 || offsets[0] != "0" || offsets[1] != "100" {
			t.Fatalf("servicenow offsets = %v", offsets)
		}
	})
}

func TestServiceNowCloseStateConfigurable(t *testing.T) {
	ctx := context.Background()
	var payload map[string]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		payload = body
		writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1"}})
	}))
	defer srv.Close()
	adapter := newTLSAdapterForTest(t, models.TicketProviderServiceNow, map[string]string{
		"base_url": srv.URL, "username": "svc", "password": "sn-password", "close_state": "7",
	}, srv)
	if err := adapter.CloseIssue(ctx, "sn-1", "Closed by proof vulnfrog-proof:p9"); err != nil {
		t.Fatalf("servicenow close: %v", err)
	}
	if payload["state"] != "7" {
		t.Fatalf("configured close_state not applied: %+v", payload)
	}
	if _, ok := payload["work_notes"]; ok {
		t.Fatalf("servicenow close wrote work_notes: %+v", payload)
	}
	if strings.Contains(payload["close_notes"], "vulnfrog-proof:") {
		t.Fatalf("servicenow close_notes includes proof marker: %q", payload["close_notes"])
	}
}

func TestDeliverTicketSyncOutboxItem(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	st.cases["ws_1\x00case_9"] = &models.Case{WorkspaceID: "ws_1", ID: "case_9"}
	st.proofs["ws_1\x00case_9"] = []models.CaseProof{
		{
			WorkspaceID: "ws_1", ID: "proof_new", CaseID: "case_9", SnapshotID: "snap_new",
			PayloadHashHex: "hnew", GovernanceSeq: 9, VerifiedMs: 1700000900000,
			ClosureFindingsJSON: mustJSON(t, []models.CaseProofClosureFinding{
				{FindingID: "f9", Fingerprint: "fp9", FirstSeenAt: time.UnixMilli(1700000009000).UTC()},
			}),
		},
		{WorkspaceID: "ws_1", ID: "proof_old", CaseID: "case_9", SnapshotID: "snap_old", VerifiedMs: 1700000100000},
	}
	st.addLink(models.TicketLink{
		ID: "l-f9", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-f9",
		EntityType: "finding", EntityID: "f9", Fingerprint: "fp9", FindingFirstSeenMs: 1700000009000,
		ExternalID: "EXT-f9", Status: "open", SyncState: "synced", AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	item := models.DeliveryOutboxItem{
		WorkspaceID: "ws_1",
		Kind:        models.DeliveryKindTicketSync,
		PayloadJSON: `{"case_id":"case_9","action":"close_verified","host_id":"host_1"}`,
	}
	if err := DeliverTicketSyncOutboxItem(ctx, st, item); err != nil {
		t.Fatalf("deliver outbox: %v", err)
	}
	link, _ := st.GetTicketLink(ctx, "ws_1", "l-f9")
	if !link.RemoteClosed || !link.CommentPosted || link.VerifiedProofID != "proof_new" {
		t.Fatalf("outbox did not close matching finding ticket: %+v", link)
	}
	if err := DeliverTicketSyncOutboxItem(ctx, st, models.DeliveryOutboxItem{
		WorkspaceID: "ws_1",
		PayloadJSON: `{"case_id":"case_missing","action":"close_verified"}`,
	}); err == nil {
		t.Fatalf("missing case must error")
	}
	if err := DeliverTicketSyncOutboxItem(ctx, st, models.DeliveryOutboxItem{
		WorkspaceID: "ws_1",
		PayloadJSON: `{"case_id":"case_9","action":"bogus"}`,
	}); err == nil {
		t.Fatalf("unsupported action must error")
	}
}

func signSlackBody(secret string, ts int64, raw []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte(":"))
	mac.Write(raw)
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func TestValidateChatOpsConfig(t *testing.T) {
	if err := ValidateChatOpsConfig(models.ChatOpsProviderSlack, "T123", "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("valid slack config rejected: %v", err)
	}
	if err := ValidateChatOpsConfig(models.ChatOpsProviderSlack, "T123", "short"); err == nil {
		t.Fatalf("short slack secret accepted")
	}
	if err := ValidateChatOpsConfig(models.ChatOpsProviderSlack, "", "0123456789abcdef0123456789abcdef"); err == nil {
		t.Fatalf("empty tenant accepted")
	}
	validTeams := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	if err := ValidateChatOpsConfig(models.ChatOpsProviderTeams, "tenant-1", validTeams); err != nil {
		t.Fatalf("valid teams config rejected: %v", err)
	}
	if err := ValidateChatOpsConfig(models.ChatOpsProviderTeams, "tenant-1", "not-base64!!!"); err == nil {
		t.Fatalf("invalid teams base64 accepted")
	}
	if err := ValidateChatOpsConfig(models.ChatOpsProviderTeams, "tenant-1", base64.StdEncoding.EncodeToString([]byte("too-short"))); err == nil {
		t.Fatalf("short teams decoded key accepted")
	}
	if err := ValidateChatOpsConfig(models.ChatOpsProvider("irc"), "T1", "0123456789abcdef"); err == nil {
		t.Fatalf("unknown provider accepted")
	}
}

func TestVerifySlackActionValidBadSkewTenantAndReplay(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	tenant := "T123"
	now := time.Unix(1700000000, 0).UTC()
	raw := []byte(`{"team":{"id":"T123"},"user":{"id":"U123"},"action":"suppress","case_id":"case_1","fingerprint":"fp1","reason":"risk accepted","expires_hours":24}`)
	ts := now.Unix()
	headers := http.Header{}
	headers.Set("X-Slack-Request-Timestamp", strconv.FormatInt(ts, 10))
	headers.Set("X-Slack-Signature", signSlackBody(secret, ts, raw))
	action, err := VerifySlackAction(headers, raw, secret, tenant, now)
	if err != nil {
		t.Fatalf("verify valid slack action: %v", err)
	}
	if action.Action != "suppress" || action.CaseID != "case_1" || action.Fingerprint != "fp1" || action.ExternalUserID != "U123" || action.ExpiresHours != 24 || action.Provider != models.ChatOpsProviderSlack {
		t.Fatalf("unexpected slack action: %+v", action)
	}
	if action.Reason != "risk accepted" {
		t.Fatalf("reason mismatch: %q", action.Reason)
	}
	sum := sha256.New()
	sum.Write([]byte("slack\x00" + tenant + "\x00" + strconv.FormatInt(ts, 10) + "\x00"))
	sum.Write(raw)
	wantReplay := hex.EncodeToString(sum.Sum(nil))
	if action.ReplayKey != wantReplay {
		t.Fatalf("replay key mismatch: got %s want %s", action.ReplayKey, wantReplay)
	}
	again, err := VerifySlackAction(headers, raw, secret, tenant, now)
	if err != nil || again.ReplayKey != action.ReplayKey {
		t.Fatalf("replay key not deterministic: %+v err=%v", again, err)
	}
	otherRaw := []byte(strings.Replace(string(raw), "case_1", "case_2", 1))
	headers2 := http.Header{}
	headers2.Set("X-Slack-Request-Timestamp", strconv.FormatInt(ts, 10))
	headers2.Set("X-Slack-Signature", signSlackBody(secret, ts, otherRaw))
	other, err := VerifySlackAction(headers2, otherRaw, secret, tenant, now)
	if err != nil || other.ReplayKey == action.ReplayKey {
		t.Fatalf("different body must change replay key: %+v err=%v", other, err)
	}
	badSig := http.Header{}
	badSig.Set("X-Slack-Request-Timestamp", strconv.FormatInt(ts, 10))
	badSig.Set("X-Slack-Signature", signSlackBody(secret, ts+1, raw))
	if _, err := VerifySlackAction(badSig, raw, secret, tenant, now); err == nil {
		t.Fatalf("bad slack signature accepted")
	}
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-2] = ' '
	if _, err := VerifySlackAction(headers, tampered, secret, tenant, now); err == nil {
		t.Fatalf("tampered body accepted")
	}
	expired := time.Unix(ts+301, 0).UTC()
	if _, err := VerifySlackAction(headers, raw, secret, tenant, expired); err == nil {
		t.Fatalf("expired slack timestamp accepted")
	}
	if _, err := VerifySlackAction(headers, raw, secret, tenant, now.Add(-301*time.Second)); err == nil {
		t.Fatalf("future-skewed slack timestamp accepted")
	}
	if _, err := VerifySlackAction(headers, raw, secret, "T999", now); err == nil {
		t.Fatalf("mismatched tenant accepted")
	}
	formRaw := []byte(url.Values{"payload": {`{"team":{"id":"T123"},"user":{"id":"U9"},"actions":[{"action_id":"vulnfrog_acknowledge","value":"{\"case_id\":\"case_2\",\"reason\":\"ok\"}"}]}`}}.Encode())
	formHeaders := http.Header{}
	formHeaders.Set("X-Slack-Request-Timestamp", strconv.FormatInt(ts, 10))
	formHeaders.Set("X-Slack-Signature", signSlackBody(secret, ts, formRaw))
	formAction, err := VerifySlackAction(formHeaders, formRaw, secret, tenant, now)
	if err != nil {
		t.Fatalf("verify slack form action: %v", err)
	}
	if formAction.Action != "acknowledge" || formAction.CaseID != "case_2" || formAction.ExternalUserID != "U9" {
		t.Fatalf("unexpected slack form action: %+v", formAction)
	}
}

func signTeamsBody(key []byte, raw []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(raw)
	return "HMAC " + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestVerifyTeamsActionValidBadSkewTenantKeyAndReplay(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	keyB64 := base64.StdEncoding.EncodeToString(key)
	tenant := "tenant-1"
	now := time.Date(2026, 1, 2, 3, 4, 5, 123000000, time.UTC)
	payload := map[string]any{
		"id":        "msg-1",
		"timestamp": now.Format(time.RFC3339Nano),
		"channelData": map[string]any{
			"tenant": map[string]string{"id": tenant},
		},
		"from":          map[string]string{"aadObjectId": "aad-user-1"},
		"action":        "acknowledge",
		"case_id":       "case_1",
		"reason":        "triaged",
		"expires_hours": 4,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	headers := http.Header{}
	headers.Set("Authorization", signTeamsBody(key, raw))
	action, err := VerifyTeamsAction(headers, raw, keyB64, tenant, now)
	if err != nil {
		t.Fatalf("verify valid teams action: %v", err)
	}
	if action.Action != "acknowledge" || action.CaseID != "case_1" || action.ExternalUserID != "aad-user-1" || action.ExpiresHours != 4 || action.MessageID != "msg-1" || action.Provider != models.ChatOpsProviderTeams {
		t.Fatalf("unexpected teams action: %+v", action)
	}
	sum := sha256.New()
	sum.Write([]byte("teams\x00" + tenant + "\x00msg-1\x00" + now.UTC().Format(time.RFC3339Nano)))
	wantReplay := hex.EncodeToString(sum.Sum(nil))
	if action.ReplayKey != wantReplay {
		t.Fatalf("teams replay mismatch: got %s want %s", action.ReplayKey, wantReplay)
	}
	again, err := VerifyTeamsAction(headers, raw, keyB64, tenant, now)
	if err != nil || again.ReplayKey != action.ReplayKey {
		t.Fatalf("teams replay key not deterministic")
	}
	tamperedPayload := map[string]any{}
	for k, v := range payload {
		tamperedPayload[k] = v
	}
	tamperedPayload["case_id"] = "case_2"
	tampered, _ := json.Marshal(tamperedPayload)
	if _, err := VerifyTeamsAction(headers, tampered, keyB64, tenant, now); err == nil {
		t.Fatalf("tampered teams body accepted")
	}
	badSig := http.Header{}
	badSig.Set("Authorization", signTeamsBody([]byte("ffffffffffffffffffffffffffffffff"), raw))
	if _, err := VerifyTeamsAction(badSig, raw, keyB64, tenant, now); err == nil {
		t.Fatalf("bad teams signature accepted")
	}
	if _, err := VerifyTeamsAction(headers, raw, keyB64, tenant, now.Add(301*time.Second)); err == nil {
		t.Fatalf("expired teams body timestamp accepted")
	}
	if _, err := VerifyTeamsAction(headers, raw, keyB64, "other-tenant", now); err == nil {
		t.Fatalf("mismatched teams tenant accepted")
	}
	unsignedTimestampBody := map[string]any{
		"id": "msg-2",
		"channelData": map[string]any{
			"tenant": map[string]string{"id": tenant},
		},
		"from":    map[string]string{"id": "user-2"},
		"action":  "suppress",
		"case_id": "case_2",
	}
	unsignedRaw, _ := json.Marshal(unsignedTimestampBody)
	unsignedHeaders := http.Header{}
	unsignedHeaders.Set("X-Teams-Timestamp", now.Format(time.RFC3339))
	unsignedHeaders.Set("Authorization", signTeamsBody(key, unsignedRaw))
	if _, err := VerifyTeamsAction(unsignedHeaders, unsignedRaw, keyB64, tenant, now); err == nil {
		t.Fatalf("unsigned header timestamp must not be accepted")
	}
	missingID := map[string]any{
		"timestamp": now.Format(time.RFC3339),
		"channelData": map[string]any{
			"tenant": map[string]string{"id": tenant},
		},
		"from":    map[string]string{"id": "user-2"},
		"action":  "suppress",
		"case_id": "case_2",
	}
	missingIDRaw, _ := json.Marshal(missingID)
	missingIDHeaders := http.Header{}
	missingIDHeaders.Set("Authorization", signTeamsBody(key, missingIDRaw))
	if _, err := VerifyTeamsAction(missingIDHeaders, missingIDRaw, keyB64, tenant, now); err == nil {
		t.Fatalf("teams payload without id accepted")
	}
	if _, err := VerifyTeamsAction(headers, raw, base64.StdEncoding.EncodeToString([]byte("short-key")), tenant, now); err == nil {
		t.Fatalf("short teams key accepted at verification")
	}
	if _, err := VerifyTeamsAction(headers, raw, "not-base64!!!", tenant, now); err == nil {
		t.Fatalf("invalid base64 teams key accepted at verification")
	}
	// Ensure the signature verifies against the exact raw body bytes.
	spaced := append(append([]byte{}, raw...), '\n')
	spacedHeaders := http.Header{}
	spacedHeaders.Set("Authorization", signTeamsBody(key, spaced))
	if _, err := VerifyTeamsAction(spacedHeaders, spaced, keyB64, tenant, now); err != nil {
		t.Fatalf("teams exact-body signature verification failed: %v", err)
	}
}

func TestProviderIdentityDefaultDestinationAndAPIKeyAlias(t *testing.T) {
	githubDefault := map[string]string{
		"repo":  "acme/repo",
		"token": "super-secret-github-token",
	}
	defaultEndpoints := []struct {
		provider models.TicketProvider
		url      string
	}{
		{models.TicketProviderGitHub, "https://api.github.com"},
		{models.TicketProviderGitLab, "https://gitlab.com/api/v4"},
		{models.TicketProviderLinear, "https://api.linear.app/graphql"},
	}
	for _, tc := range defaultEndpoints {
		if DestinationChanged(tc.provider, tc.provider, map[string]string{}, map[string]string{"base_url": tc.url}) {
			t.Fatalf("%s explicit default endpoint should match omitted endpoint", tc.provider)
		}
		if !DestinationChanged(tc.provider, tc.provider, map[string]string{}, map[string]string{"base_url": "https://evil.example"}) {
			t.Fatalf("%s custom endpoint should be a destination change", tc.provider)
		}
	}
	if DestinationChanged(models.TicketProviderGitLab, models.TicketProviderGitLab, map[string]string{}, map[string]string{"base_url": "https://gitlab.com"}) {
		t.Fatalf("gitlab root default endpoint should match omitted endpoint")
	}
	if !DestinationChanged(models.TicketProviderGitHub, models.TicketProviderGitHub, githubDefault, map[string]string{"repo": "evil/repo"}) {
		t.Fatalf("repo change should be a destination change")
	}
	if !DestinationChanged(models.TicketProviderGitHub, models.TicketProviderGitLab, githubDefault, githubDefault) {
		t.Fatalf("provider change should be a destination change")
	}
	githubExisting := map[string]string{
		"base_url": "https://api.github.com",
		"repo":     "acme/repo",
		"token":    "super-secret-github-token",
	}
	maskedToken := MaskIntegrationConfig(models.TicketProviderGitHub, githubExisting)["token"]
	if !isMaskedCredential(maskedToken) {
		t.Fatalf("token was not masked: %q", maskedToken)
	}
	sameMerged, err := MergeIntegrationConfig(models.TicketProviderGitHub, githubExisting, map[string]string{
		"base_url": "https://api.github.com",
		"repo":     "acme/repo",
		"token":    maskedToken,
	})
	if err != nil || sameMerged["token"] != githubExisting["token"] {
		t.Fatalf("same destination masked token merge: %+v err=%v", sameMerged, err)
	}
	providerSwitched, err := MergeIntegrationConfigForProvider(models.TicketProviderGitHub, models.TicketProviderGitLab, githubExisting, map[string]string{
		"base_url": "https://api.github.com",
		"repo":     "acme/repo",
	})
	if err != nil {
		t.Fatalf("provider switch without credentials: %v", err)
	}
	for k := range providerSwitched {
		if isSensitiveTicketConfigKey(k) {
			t.Fatalf("provider switch inherited credential %s", k)
		}
	}
	if _, err := MergeIntegrationConfigForProvider(models.TicketProviderGitHub, models.TicketProviderGitLab, githubExisting, map[string]string{
		"base_url": "https://api.github.com",
		"repo":     "acme/repo",
		"token":    maskedToken,
	}); err == nil {
		t.Fatalf("provider switch must reject masked credential transfer")
	}
	freshSwitched, err := MergeIntegrationConfigForProvider(models.TicketProviderGitHub, models.TicketProviderGitLab, githubExisting, map[string]string{
		"base_url":   "https://gitlab.example/api/v4",
		"project_id": "42",
		"token":      "fresh-gitlab-token",
	})
	if err != nil || freshSwitched["token"] != "fresh-gitlab-token" {
		t.Fatalf("provider switch with fresh credential: %+v err=%v", freshSwitched, err)
	}
	for k := range freshSwitched {
		if isSensitiveTicketConfigKey(k) && k != "token" {
			t.Fatalf("provider switch inherited credential %s", k)
		}
	}
	aliasCfg := map[string]string{
		"base_url": "https://linear.example/graphql",
		"apikey":   "super-secret-linear-key",
		"team_id":  "team_1",
	}
	if !isSensitiveTicketConfigKey("apikey") || canonicalSensitiveTicketConfigKey("apikey") != "api_key" {
		t.Fatalf("apikey alias not registered as api_key credential")
	}
	maskedAlias := MaskIntegrationConfig(models.TicketProviderLinear, aliasCfg)
	if !strings.Contains(maskedAlias["apikey"], "****") || maskedAlias["apikey"] == aliasCfg["apikey"] {
		t.Fatalf("apikey alias was not masked: %q", maskedAlias["apikey"])
	}
	if err := ValidateIntegrationConfig(models.TicketProviderLinear, aliasCfg); err != nil {
		t.Fatalf("apikey alias validation failed: %v", err)
	}
	if aliasCfg["api_key"] != "super-secret-linear-key" {
		t.Fatalf("apikey alias not canonicalized: %+v", aliasCfg)
	}
	if _, ok := aliasCfg["apikey"]; ok {
		t.Fatalf("apikey alias key survived canonicalization: %+v", aliasCfg)
	}
	existingAlias := map[string]string{
		"base_url": "https://linear.example/graphql",
		"apikey":   "super-secret-linear-key",
		"team_id":  "team_1",
	}
	mergedAlias, err := MergeIntegrationConfig(models.TicketProviderLinear, existingAlias, map[string]string{
		"base_url": "https://linear.example/graphql",
		"apikey":   MaskIntegrationConfig(models.TicketProviderLinear, existingAlias)["apikey"],
		"team_id":  "team_1",
	})
	if err != nil || mergedAlias["api_key"] != "super-secret-linear-key" {
		t.Fatalf("apikey alias masked merge: %+v err=%v", mergedAlias, err)
	}
	if _, ok := mergedAlias["apikey"]; ok {
		t.Fatalf("apikey alias key survived merge: %+v", mergedAlias)
	}
	changedAlias, err := MergeIntegrationConfig(models.TicketProviderLinear, existingAlias, map[string]string{
		"base_url": "https://other.example/graphql",
		"team_id":  "team_1",
	})
	if err != nil {
		t.Fatalf("apikey alias destination change: %v", err)
	}
	for k := range changedAlias {
		if isSensitiveTicketConfigKey(k) {
			t.Fatalf("apikey alias survived destination change as %s", k)
		}
	}
	if _, err := MergeIntegrationConfig(models.TicketProviderLinear, existingAlias, map[string]string{
		"base_url": "https://other.example/graphql",
		"apikey":   MaskIntegrationConfig(models.TicketProviderLinear, existingAlias)["apikey"],
		"team_id":  "team_1",
	}); err == nil {
		t.Fatalf("changed destination must reject masked apikey alias")
	}
}

func TestPullTicketStatusBlockedOnVerifiedClosedLink(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	st.addLink(models.TicketLink{
		ID: "tl_closed", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-closed",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-1", Status: "closed", SyncState: "closed",
		CommentPosted: true, RemoteClosed: true, VerifiedProofID: "proof_1", AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	fake := newFakeAdapter()
	fake.statusResult = "open"
	withFakeAdapter(t, fake)
	now := time.Unix(1700001000, 0).UTC()
	_, err := PullTicketStatus(ctx, st, "ws_1", "tl_closed", now)
	if err == nil || !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale pull on closed link err = %v want conflict", err)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "tl_closed")
	if stored.Status != "closed" || stored.SyncState != "closed" || !stored.RemoteClosed || stored.VerifiedProofID != "proof_1" {
		t.Fatalf("verified closed link was overwritten: %+v", stored)
	}
}

type gatedPostAdapter struct {
	*fakeAdapter
	mu       sync.Mutex
	started  chan struct{}
	release  chan struct{}
	gateOnce sync.Once
}

func (g *gatedPostAdapter) PostComment(ctx context.Context, externalID, body string) error {
	g.gateOnce.Do(func() {
		close(g.started)
		<-g.release
	})
	return g.fakeAdapter.PostComment(ctx, externalID, body)
}

func TestCloseTicketsForProofConcurrentClaimSerialized(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	st.addLink(models.TicketLink{
		ID: "l-race", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-race",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-race", Status: "open", SyncState: "synced",
		AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	fake := newFakeAdapter()
	gated := &gatedPostAdapter{fakeAdapter: fake, started: make(chan struct{}), release: make(chan struct{})}
	withFakeAdapter(t, gated)
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{
		WorkspaceID: "ws_1", ID: "proof_race", CaseID: "case_1", SnapshotID: "snap_race",
		PayloadHashHex: "hash_race", GovernanceSeq: 3, VerifiedMs: 1700000300000,
	}
	now := time.Unix(1700001000, 0).UTC()
	type closeResult struct {
		count int
		err   error
	}
	firstCh := make(chan closeResult, 1)
	go func() {
		count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
		firstCh <- closeResult{count: count, err: err}
	}()
	<-gated.started
	secondCount, secondErr := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now.Add(time.Second))
	if !errors.Is(secondErr, store.ErrTicketReservationPending) || secondCount != 0 {
		close(gated.release)
		t.Fatalf("concurrent closure should be retryable: count=%d err=%v", secondCount, secondErr)
	}
	close(gated.release)
	first := <-firstCh
	if first.err != nil || first.count != 1 {
		t.Fatalf("first closure result: count=%d err=%v", first.count, first.err)
	}
	fake.mu.Lock()
	postCalls := fake.postCalls
	closeCalls := fake.closeCalls
	comments := len(fake.remoteComments["EXT-race"])
	fake.mu.Unlock()
	if postCalls != 1 || closeCalls != 1 || comments != 1 {
		t.Fatalf("concurrent provider calls post=%d close=%d comments=%d", postCalls, closeCalls, comments)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "l-race")
	if stored.SyncState != "closed" || !stored.RemoteClosed || !stored.CommentPosted {
		t.Fatalf("race link not closed: %+v", stored)
	}
}

func TestCloseTicketsForProofRollsBackClaimOnPostFailure(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	st.addLink(models.TicketLink{
		ID: "l-postfail", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-postfail",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-postfail", Status: "open", SyncState: "synced",
		AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	fake := newFakeAdapter()
	fake.postErr = errors.New("simulated post failure")
	withFakeAdapter(t, fake)
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{WorkspaceID: "ws_1", ID: "proof_postfail", CaseID: "case_1", SnapshotID: "snap_pf", PayloadHashHex: "hash_pf", GovernanceSeq: 4, VerifiedMs: 1700000400000}
	now := time.Unix(1700001000, 0).UTC()
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
	if err == nil || count != 0 {
		t.Fatalf("post failure result count=%d err=%v", count, err)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "l-postfail")
	if stored.SyncState != "synced" || stored.CommentPosted || stored.RemoteClosed {
		t.Fatalf("post failure should roll back claim to synced: %+v", stored)
	}
	fake.mu.Lock()
	fake.postErr = nil
	closeCalls := fake.closeCalls
	fake.mu.Unlock()
	if closeCalls != 0 {
		t.Fatalf("post failure called close %d times", closeCalls)
	}
	count, err = CloseTicketsForProof(ctx, st, "ws_1", c, proof, now.Add(time.Minute))
	if err != nil || count != 1 {
		t.Fatalf("retry after post failure count=%d err=%v", count, err)
	}
	stored, _ = st.GetTicketLink(ctx, "ws_1", "l-postfail")
	if stored.SyncState != "closed" || !stored.RemoteClosed || !stored.CommentPosted {
		t.Fatalf("retry after post failure did not close: %+v", stored)
	}
}

func TestJiraCloseIssueSucceedsWhenAlreadyClosedRemotely(t *testing.T) {
	ctx := context.Background()
	t.Run("no available transition and issue closed", func(t *testing.T) {
		issueGets := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/issue/VF-9/transitions":
				writeJSON(w, map[string]any{"transitions": []map[string]string{}})
			case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/issue/VF-9":
				issueGets++
				writeJSON(w, map[string]any{"fields": map[string]any{"status": map[string]string{"name": "Closed"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderJira, map[string]string{
			"base_url": srv.URL, "email": "ops@example.com", "api_token": "jira-token", "project_key": "SEC",
		}, srv)
		if err := adapter.CloseIssue(ctx, "VF-9", "closing"); err != nil {
			t.Fatalf("jira close already closed: %v", err)
		}
		if issueGets != 1 {
			t.Fatalf("jira status checks = %d want 1", issueGets)
		}
	})
	t.Run("configured transition fails and issue resolved", func(t *testing.T) {
		postCalls := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue/VF-9/transitions":
				postCalls++
				http.Error(w, "issue already resolved", http.StatusBadRequest)
			case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/issue/VF-9":
				writeJSON(w, map[string]any{"fields": map[string]any{"status": map[string]string{"name": "Resolved"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderJira, map[string]string{
			"base_url": srv.URL, "email": "ops@example.com", "api_token": "jira-token",
			"project_key": "SEC", "close_transition_id": "99",
		}, srv)
		if err := adapter.CloseIssue(ctx, "VF-9", "closing"); err != nil {
			t.Fatalf("jira configured transition already resolved: %v", err)
		}
		if postCalls != 1 {
			t.Fatalf("jira transition attempts = %d want 1", postCalls)
		}
	})
}

func TestServiceNowJournalPaginationAndTruncation(t *testing.T) {
	ctx := context.Background()
	t.Run("target record check skips journal", func(t *testing.T) {
		journalCalls := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/now/table/incident/sn-1":
				writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1", "work_notes": "has vulnfrog-proof:sn", "comments": ""}})
			case "/api/now/table/sys_journal_field":
				journalCalls++
				writeJSON(w, map[string]any{"result": []map[string]string{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderServiceNow, map[string]string{
			"base_url": srv.URL, "username": "svc", "password": "sn-password",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "sn-1", "vulnfrog-proof:sn")
		if err != nil || !found {
			t.Fatalf("target record marker found=%v err=%v", found, err)
		}
		if journalCalls != 0 {
			t.Fatalf("journal queried %d times after target record match", journalCalls)
		}
	})
	t.Run("finds marker on later journal page", func(t *testing.T) {
		offsets := []string{}
		var mu sync.Mutex
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/now/table/incident/sn-1":
				writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1", "work_notes": "", "comments": ""}})
			case "/api/now/table/sys_journal_field":
				if r.URL.Query().Get("sysparm_query") != "element_id=sn-1" || r.URL.Query().Get("sysparm_fields") != "value" {
					http.Error(w, "bad journal query", http.StatusBadRequest)
					return
				}
				offset := r.URL.Query().Get("sysparm_offset")
				mu.Lock()
				offsets = append(offsets, offset)
				mu.Unlock()
				if offset == "0" {
					entries := make([]map[string]string, 100)
					for i := range entries {
						entries[i] = map[string]string{"value": "unrelated journal"}
					}
					writeJSON(w, map[string]any{"result": entries})
					return
				}
				if offset == "100" {
					writeJSON(w, map[string]any{"result": []map[string]string{{"value": "later vulnfrog-proof:sn"}}})
					return
				}
				writeJSON(w, map[string]any{"result": []map[string]string{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderServiceNow, map[string]string{
			"base_url": srv.URL, "username": "svc", "password": "sn-password",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "sn-1", "vulnfrog-proof:sn")
		if err != nil || !found {
			t.Fatalf("journal marker found=%v err=%v", found, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(offsets) != 2 || offsets[0] != "0" || offsets[1] != "100" {
			t.Fatalf("journal offsets = %v", offsets)
		}
	})
	t.Run("page cap returns truncation error", func(t *testing.T) {
		journalCalls := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/now/table/incident/sn-1":
				writeJSON(w, map[string]any{"result": map[string]string{"sys_id": "sn-1", "work_notes": "", "comments": ""}})
			case "/api/now/table/sys_journal_field":
				journalCalls++
				entries := make([]map[string]string, 100)
				for i := range entries {
					entries[i] = map[string]string{"value": "unrelated journal"}
				}
				writeJSON(w, map[string]any{"result": entries})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderServiceNow, map[string]string{
			"base_url": srv.URL, "username": "svc", "password": "sn-password",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "sn-1", "vulnfrog-proof:sn")
		if err == nil || found || !strings.Contains(err.Error(), "truncated") {
			t.Fatalf("journal page cap found=%v err=%v", found, err)
		}
		if journalCalls != maxTicketListPages {
			t.Fatalf("journal pages requested = %d want %d", journalCalls, maxTicketListPages)
		}
	})
}

func TestLinearPaginationExhaustionReturnsError(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	issuesCalls := 0
	commentsCalls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "lin-key" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		switch {
		case strings.Contains(body.Query, "query Issues"):
			mu.Lock()
			issuesCalls++
			cursor := fmt.Sprintf("iss-%d", issuesCalls)
			mu.Unlock()
			writeJSON(w, map[string]any{"data": map[string]any{"issues": map[string]any{
				"pageInfo": map[string]any{"hasNextPage": true, "endCursor": cursor},
				"nodes": []map[string]any{{
					"id": "lin-x", "identifier": "ENG-X", "url": "https://linear.example/ENG-X",
					"description": "no match", "state": map[string]string{"name": "Todo", "type": "unstarted"},
				}},
			}}})
		case strings.Contains(body.Query, "IssueComments"):
			mu.Lock()
			commentsCalls++
			cursor := fmt.Sprintf("com-%d", commentsCalls)
			mu.Unlock()
			writeJSON(w, map[string]any{"data": map[string]any{"issue": map[string]any{"comments": map[string]any{
				"pageInfo": map[string]any{"hasNextPage": true, "endCursor": cursor},
				"nodes":    []map[string]string{{"body": "no match"}},
			}}}})
		default:
			http.Error(w, "unexpected query", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	adapter := newTLSAdapterForTest(t, models.TicketProviderLinear, map[string]string{
		"base_url": srv.URL + "/graphql", "api_key": "lin-key", "team_id": "team_1",
	}, srv)
	remote, err := adapter.FindByDedupeKey(ctx, "vulnfrog-dedupe-tag")
	if err == nil || remote != nil {
		t.Fatalf("linear dedupe exhaustion remote=%+v err=%v", remote, err)
	}
	mu.Lock()
	gotIssueCalls := issuesCalls
	mu.Unlock()
	if gotIssueCalls != maxTicketListPages {
		t.Fatalf("linear dedupe pages = %d want %d", gotIssueCalls, maxTicketListPages)
	}
	found, err := adapter.HasCommentMarker(ctx, "issue-1", "vulnfrog-proof:lin")
	if err == nil || found {
		t.Fatalf("linear comment exhaustion found=%v err=%v", found, err)
	}
	mu.Lock()
	gotCommentCalls := commentsCalls
	mu.Unlock()
	if gotCommentCalls != maxTicketListPages {
		t.Fatalf("linear comment pages = %d want %d", gotCommentCalls, maxTicketListPages)
	}
}

func TestPullTicketStatusRejectsStaleStatesAndPreservesProofFields(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700001000, 0).UTC()
	slaDue := time.Unix(1700090000, 0).UTC()
	for _, state := range []string{"closing", "close_pending"} {
		t.Run("rejects "+state, func(t *testing.T) {
			st := newStubStore()
			integ := baseIntegration(models.TicketProviderGitHub)
			st.addIntegration("ws_1", integ)
			st.addLink(models.TicketLink{
				ID: "tl_stale_pull", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-pull",
				EntityType: "case", EntityID: "case_1", ExternalID: "EXT-1", Status: "open", SyncState: state,
				CommentPosted: true, VerifiedProofID: "proof_keep", OwnerTag: "team-a", SLADueAt: &slaDue,
				AttemptVersion: 1,
			})
			fake := newFakeAdapter()
			fake.statusResult = "closed"
			withFakeAdapter(t, fake)
			_, err := PullTicketStatus(ctx, st, "ws_1", "tl_stale_pull", now)
			if !errors.Is(err, store.ErrConflict) {
				t.Fatalf("pull on %s link err = %v want conflict", state, err)
			}
			stored, _ := st.GetTicketLink(ctx, "ws_1", "tl_stale_pull")
			if stored.SyncState != state || stored.Status != "open" || !stored.CommentPosted || stored.VerifiedProofID != "proof_keep" || stored.RemoteClosed {
				t.Fatalf("stale pull overwrote %s link: %+v", state, stored)
			}
		})
	}
	t.Run("preserves proof fields on synced link", func(t *testing.T) {
		st := newStubStore()
		integ := baseIntegration(models.TicketProviderGitHub)
		st.addIntegration("ws_1", integ)
		st.addLink(models.TicketLink{
			ID: "tl_synced", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-pull-synced",
			EntityType: "case", EntityID: "case_1", ExternalID: "EXT-2", Status: "open", SyncState: "synced",
			CommentPosted: true, VerifiedProofID: "proof_keep", OwnerTag: "team-a", SLADueAt: &slaDue,
			AttemptVersion: 1,
		})
		fake := newFakeAdapter()
		fake.statusResult = "in_progress"
		withFakeAdapter(t, fake)
		updated, err := PullTicketStatus(ctx, st, "ws_1", "tl_synced", now)
		if err != nil {
			t.Fatalf("pull on synced link: %v", err)
		}
		if updated.Status != "in_progress" || !updated.CommentPosted || updated.VerifiedProofID != "proof_keep" || updated.OwnerTag != "team-a" || updated.SLADueAt == nil || !updated.SLADueAt.Equal(slaDue) {
			t.Fatalf("pull lost proof fields: %+v", updated)
		}
	})
}

func TestCloseTicketsForProofStaleClosingClaimReclaimed(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	now := time.Unix(1700001000, 0).UTC()
	st.addLink(models.TicketLink{
		ID: "l-stale-closing", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-stale-closing",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-stale", Status: "open", SyncState: "closing",
		AttemptVersion: 1, OwnerTag: "vulnfrog", UpdatedAt: now.Add(-3 * time.Minute),
	})
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{WorkspaceID: "ws_1", ID: "proof_stale", CaseID: "case_1", SnapshotID: "snap_s", PayloadHashHex: "hash_s", GovernanceSeq: 5, VerifiedMs: 1700000500000}
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
	if err != nil || count != 1 {
		t.Fatalf("stale closing claim reclaim: count=%d err=%v", count, err)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "l-stale-closing")
	if stored.SyncState != "closed" || !stored.RemoteClosed || !stored.CommentPosted || stored.VerifiedProofID != proof.ID {
		t.Fatalf("reclaimed closing link not closed: %+v", stored)
	}
}

func TestCloseTicketsForProofLiveClosingConflictRetryable(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	now := time.Unix(1700001000, 0).UTC()
	st.addLink(models.TicketLink{
		ID: "l-live-closing", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-live-closing",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-live", Status: "open", SyncState: "closing",
		AttemptVersion: 1, OwnerTag: "vulnfrog", UpdatedAt: now.Add(-30 * time.Second),
	})
	fake := newFakeAdapter()
	withFakeAdapter(t, fake)
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{WorkspaceID: "ws_1", ID: "proof_live", CaseID: "case_1"}
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
	if count != 0 || !errors.Is(err, store.ErrTicketReservationPending) {
		t.Fatalf("live closing conflict: count=%d err=%v", count, err)
	}
	if fake.postCalls != 0 || fake.closeCalls != 0 || fake.hasMarkerCalls != 0 {
		t.Fatalf("live conflict called provider post=%d close=%d marker=%d", fake.postCalls, fake.closeCalls, fake.hasMarkerCalls)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "l-live-closing")
	if stored.SyncState != "closing" || stored.CommentPosted || stored.RemoteClosed {
		t.Fatalf("live closing link modified: %+v", stored)
	}
}

type cancelingPostAdapter struct {
	*fakeAdapter
	cancel context.CancelFunc
	err    error
}

func (a *cancelingPostAdapter) PostComment(ctx context.Context, externalID, body string) error {
	a.cancel()
	return a.err
}

func TestCloseTicketsForProofRollbackSurvivesCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	st.addLink(models.TicketLink{
		ID: "l-cancel", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-cancel",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-cancel", Status: "open", SyncState: "synced",
		AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	fake := newFakeAdapter()
	loaner := &cancelingPostAdapter{fakeAdapter: fake, cancel: cancel, err: errors.New("post failed after cancel")}
	withFakeAdapter(t, loaner)
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{WorkspaceID: "ws_1", ID: "proof_cancel", CaseID: "case_1"}
	now := time.Unix(1700001000, 0).UTC()
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, now)
	if count != 0 || err == nil {
		t.Fatalf("post failure with canceled ctx: count=%d err=%v", count, err)
	}
	stored, _ := st.GetTicketLink(ctx, "ws_1", "l-cancel")
	if stored.SyncState != "synced" || stored.CommentPosted || stored.RemoteClosed {
		t.Fatalf("rollback did not survive canceled context: %+v", stored)
	}
}

func TestCloseTicketsForProofJoinsRollbackError(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	integ := baseIntegration(models.TicketProviderGitHub)
	st.addIntegration("ws_1", integ)
	st.addLink(models.TicketLink{
		ID: "l-rollback-err", WorkspaceID: "ws_1", IntegrationID: integ.ID, DedupeKey: "d-rollback-err",
		EntityType: "case", EntityID: "case_1", ExternalID: "EXT-rb", Status: "open", SyncState: "synced",
		AttemptVersion: 1, OwnerTag: "vulnfrog",
	})
	fake := newFakeAdapter()
	postErr := errors.New("post boom")
	rollbackErr := errors.New("rollback boom")
	fake.postErr = postErr
	st.updateFailAt = 2
	st.updateErr = rollbackErr
	withFakeAdapter(t, fake)
	c := models.Case{WorkspaceID: "ws_1", ID: "case_1"}
	proof := models.CaseProof{WorkspaceID: "ws_1", ID: "proof_rb", CaseID: "case_1"}
	count, err := CloseTicketsForProof(ctx, st, "ws_1", c, proof, time.Unix(1700001000, 0).UTC())
	if count != 0 || !errors.Is(err, postErr) || !errors.Is(err, rollbackErr) {
		t.Fatalf("rollback error not joined: count=%d err=%v", count, err)
	}
}

func TestGitLabBaseURLAPIVersionNormalization(t *testing.T) {
	ctx := context.Background()
	if DestinationChanged(models.TicketProviderGitLab, models.TicketProviderGitLab,
		map[string]string{"base_url": "https://gitlab.example.com"},
		map[string]string{"base_url": "https://gitlab.example.com/api/v4"}) {
		t.Fatalf("gitlab root and /api/v4 base_url should compare equal")
	}
	if DestinationChanged(models.TicketProviderGitLab, models.TicketProviderGitLab,
		map[string]string{"base_url": "https://gitlab.example.com/api/v4"},
		map[string]string{"base_url": "https://gitlab.example.com"}) {
		t.Fatalf("gitlab /api/v4 and root base_url should compare equal")
	}
	var mu sync.Mutex
	paths := []string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "gl-token" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		writeJSON(w, map[string]any{"state": "opened"})
	}))
	defer srv.Close()
	for _, base := range []string{srv.URL, srv.URL + "/api/v4", srv.URL + "/api/v4/"} {
		adapter := newTLSAdapterForTest(t, models.TicketProviderGitLab, map[string]string{
			"base_url": base, "token": "gl-token", "project_id": "42",
		}, srv)
		status, err := adapter.GetStatus(ctx, "9")
		if err != nil || status != "open" {
			t.Fatalf("gitlab get status base=%s status=%q err=%v", base, status, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 3 {
		t.Fatalf("gitlab request count = %d want 3", len(paths))
	}
	for i, p := range paths {
		if p != "/api/v4/projects/42/issues/9" {
			t.Fatalf("gitlab request %d path = %q", i, p)
		}
	}
}

func TestCommentMarkerPaginationExhaustionReturnsError(t *testing.T) {
	ctx := context.Background()
	t.Run("jira", func(t *testing.T) {
		calls := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			comments := make([]map[string]string, 100)
			for i := range comments {
				comments[i] = map[string]string{"body": "unrelated"}
			}
			writeJSON(w, map[string]any{"comments": comments, "total": 100000})
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderJira, map[string]string{
			"base_url": srv.URL, "email": "ops@example.com", "api_token": "jira-token", "project_key": "SEC",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "VF-1", "vulnfrog-proof:jira")
		if err == nil || found {
			t.Fatalf("jira comment exhaustion found=%v err=%v", found, err)
		}
		if calls != maxTicketListPages {
			t.Fatalf("jira comment pages = %d want %d", calls, maxTicketListPages)
		}
	})
	t.Run("github", func(t *testing.T) {
		calls := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com/repos/acme/repo/issues/7/comments?page=%d>; rel="next"`, calls+1))
			comments := make([]map[string]string, 100)
			for i := range comments {
				comments[i] = map[string]string{"body": "unrelated"}
			}
			writeJSON(w, comments)
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderGitHub, map[string]string{
			"base_url": srv.URL, "token": "gh-token", "repo": "acme/repo",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "7", "vulnfrog-proof:gh")
		if err == nil || found {
			t.Fatalf("github comment exhaustion found=%v err=%v", found, err)
		}
		if calls != maxTicketListPages {
			t.Fatalf("github comment pages = %d want %d", calls, maxTicketListPages)
		}
	})
	t.Run("gitlab", func(t *testing.T) {
		calls := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("X-Next-Page", strconv.Itoa(calls+1))
			notes := make([]map[string]string, 100)
			for i := range notes {
				notes[i] = map[string]string{"body": "unrelated"}
			}
			writeJSON(w, notes)
		}))
		defer srv.Close()
		adapter := newTLSAdapterForTest(t, models.TicketProviderGitLab, map[string]string{
			"base_url": srv.URL, "token": "gl-token", "project_id": "42",
		}, srv)
		found, err := adapter.HasCommentMarker(ctx, "9", "vulnfrog-proof:gl")
		if err == nil || found {
			t.Fatalf("gitlab comment exhaustion found=%v err=%v", found, err)
		}
		if calls != maxTicketListPages {
			t.Fatalf("gitlab comment pages = %d want %d", calls, maxTicketListPages)
		}
	})
}
