package scim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type stubStore struct {
	store.Store
	mu       sync.Mutex
	tokens   map[string]*models.SCIMToken
	users    map[string]map[string]*models.SCIMUser
	groups   map[string]map[string]*models.SCIMGroup
	touches  map[string]int
	forbidUs map[string]bool
	forbidGs map[string]bool

	lastUserFilter   store.SCIMUserFilter
	lastGroupFilter  store.SCIMGroupFilter
	lastUserUpsert   store.SCIMUserUpsertParams
	lastGroupUpsert  store.SCIMGroupUpsertParams
	lastAuditParams  store.GovernanceAuditAppendParams
	lastAuditCalled  bool
	upsertUserCalls  int
	upsertGroupCalls int
	delUserCalls     int
	delGroupCalls    int
	markSuccess      int

	forceUserConflict  bool
	forceGroupConflict bool

	concurrentGroupUpdate bool
}

func newStubStore() *stubStore {
	return &stubStore{
		tokens:   map[string]*models.SCIMToken{},
		users:    map[string]map[string]*models.SCIMUser{},
		groups:   map[string]map[string]*models.SCIMGroup{},
		touches:  map[string]int{},
		forbidUs: map[string]bool{},
		forbidGs: map[string]bool{},
	}
}

func (s *stubStore) putToken(tok models.SCIMToken) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copyTok := tok
	s.tokens[tok.TokenHash] = &copyTok
}

func (s *stubStore) GetSCIMTokenByHash(ctx context.Context, tokenHash string) (*models.SCIMToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.tokens[tokenHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	copyTok := *tok
	return &copyTok, nil
}

func (s *stubStore) TouchSCIMToken(ctx context.Context, workspaceID, tokenID string, usedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.touches[tokenID]++
	for _, tok := range s.tokens {
		if tok.ID == tokenID && tok.WorkspaceID == workspaceID {
			used := usedAt
			tok.LastUsedAt = &used
		}
	}
	return nil
}

func cloneSCIMUser(user models.SCIMUser) models.SCIMUser {
	if user.DeletedAt != nil {
		deleted := *user.DeletedAt
		user.DeletedAt = &deleted
	}
	return user
}

func cloneSCIMGroup(group models.SCIMGroup) models.SCIMGroup {
	group.MemberIDs = append([]string(nil), group.MemberIDs...)
	return group
}

func (s *stubStore) userAuditResultLocked(build func(models.SCIMUser, models.CredentialRevocationSummary, time.Time) (store.GovernanceAuditAppendParams, error), user models.SCIMUser, revocation models.CredentialRevocationSummary, now time.Time) (*store.GovernanceAuditAppendResult, error) {
	if build == nil {
		return nil, nil
	}
	params, err := build(user, revocation, now)
	if err != nil {
		return nil, err
	}
	s.lastAuditParams = params
	s.lastAuditCalled = true
	return &store.GovernanceAuditAppendResult{
		Entry:            models.GovernanceChainEntry{WorkspaceID: params.WorkspaceID, EventID: params.EventID, EventTimeMs: params.EventTimeMs, PayloadHash: append([]byte(nil), params.PayloadHash[:]...)},
		OutboxID:         params.OutboxID,
		Attempts:         1,
		LeaseAcquired:    true,
		AlreadyDelivered: false,
	}, nil
}

func (s *stubStore) groupAuditResultLocked(build func(models.SCIMGroup, map[string]models.CredentialRevocationSummary, time.Time) (store.GovernanceAuditAppendParams, error), group models.SCIMGroup, revocations map[string]models.CredentialRevocationSummary, now time.Time) (*store.GovernanceAuditAppendResult, error) {
	if build == nil {
		return nil, nil
	}
	params, err := build(group, revocations, now)
	if err != nil {
		return nil, err
	}
	s.lastAuditParams = params
	s.lastAuditCalled = true
	return &store.GovernanceAuditAppendResult{
		Entry:            models.GovernanceChainEntry{WorkspaceID: params.WorkspaceID, EventID: params.EventID, EventTimeMs: params.EventTimeMs, PayloadHash: append([]byte(nil), params.PayloadHash[:]...)},
		OutboxID:         params.OutboxID,
		Attempts:         1,
		LeaseAcquired:    true,
		AlreadyDelivered: false,
	}, nil
}

func (s *stubStore) ProvisionOrUpdateSCIMUserAtomic(ctx context.Context, params store.SCIMUserUpsertParams) (*store.SCIMUserMutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsertUserCalls++
	s.lastUserUpsert = params
	ws := params.WorkspaceID
	if s.users[ws] == nil {
		s.users[ws] = map[string]*models.SCIMUser{}
	}
	var existing *models.SCIMUser
	var candidate *models.SCIMUser
	if params.IsCreate {
		candidate = &models.SCIMUser{
			ID:          params.SCIMUserID,
			WorkspaceID: ws,
			UserID:      params.UserID,
			ExternalID:  strings.TrimSpace(params.ExternalID),
			UserName:    strings.TrimSpace(params.UserName),
			Email:       strings.TrimSpace(params.Email),
			DisplayName: strings.TrimSpace(params.DisplayName),
			Active:      params.Active,
			CreatedAt:   params.Now,
			UpdatedAt:   params.Now,
		}
		if candidate.ID == "" {
			candidate.ID = id.New("scu")
		}
		if candidate.UserID == "" {
			candidate.UserID = id.New("usr")
		}
	} else {
		if s.forceUserConflict {
			return nil, store.ErrConflict
		}
		existing = s.users[ws][params.SCIMUserID]
		if existing == nil || existing.DeletedAt != nil {
			return nil, store.ErrSCIMNotFound
		}
		if params.ExpectedUpdatedAt != nil && !existing.UpdatedAt.Equal(*params.ExpectedUpdatedAt) {
			return nil, store.ErrConflict
		}
		c := *existing
		if params.IsPatch {
			if params.UserNameSet != nil {
				c.UserName = *params.UserNameSet
			}
			if params.ExternalIDSet != nil {
				c.ExternalID = *params.ExternalIDSet
			}
			if params.EmailSet != nil {
				c.Email = *params.EmailSet
			}
			if params.DisplayNameSet != nil {
				c.DisplayName = *params.DisplayNameSet
			}
			if params.ActiveSet != nil {
				c.Active = *params.ActiveSet
			}
		} else {
			c.ExternalID = params.ExternalID
			c.UserName = params.UserName
			c.Email = params.Email
			c.DisplayName = params.DisplayName
			if params.ActiveSet != nil {
				c.Active = *params.ActiveSet
			}
		}
		c.UpdatedAt = params.Now
		candidate = &c
	}
	for _, other := range s.users[ws] {
		if other.DeletedAt != nil || other.ID == candidate.ID {
			continue
		}
		if strings.EqualFold(other.UserName, candidate.UserName) {
			return nil, store.ErrConflict
		}
		if candidate.ExternalID != "" && other.ExternalID != "" && strings.EqualFold(other.ExternalID, candidate.ExternalID) {
			return nil, store.ErrConflict
		}
	}
	revocation := models.CredentialRevocationSummary{}
	if existing != nil && existing.Active && !candidate.Active {
		revocation.SessionsRevoked = 1
		revocation.APIKeysRevoked = 1
	}
	auditResult, err := s.userAuditResultLocked(params.BuildAudit, *candidate, revocation, params.Now)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		*existing = *candidate
		s.users[ws][candidate.ID] = existing
	} else {
		s.users[ws][candidate.ID] = candidate
	}
	return &store.SCIMUserMutationResult{User: cloneSCIMUser(*candidate), Revocation: revocation, AuditResult: auditResult}, nil
}

func (s *stubStore) DeleteSCIMUserAtomic(ctx context.Context, params store.SCIMUserDeleteParams) (*store.SCIMUserMutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ws := params.WorkspaceID
	existing := s.users[ws][params.SCIMUserID]
	if existing == nil || existing.DeletedAt != nil {
		return nil, store.ErrSCIMNotFound
	}
	if s.forbidUs[existing.UserName] {
		return nil, store.ErrLastOwner
	}
	s.delUserCalls++
	deletedAt := params.Now
	candidate := *existing
	candidate.DeletedAt = &deletedAt
	candidate.UpdatedAt = params.Now
	revocation := models.CredentialRevocationSummary{SessionsRevoked: 1, APIKeysRevoked: 1}
	auditResult, err := s.userAuditResultLocked(params.BuildAudit, candidate, revocation, params.Now)
	if err != nil {
		return nil, err
	}
	*existing = candidate
	return &store.SCIMUserMutationResult{User: cloneSCIMUser(candidate), Revocation: revocation, Deleted: true, AuditResult: auditResult}, nil
}

func (s *stubStore) GetSCIMUser(ctx context.Context, workspaceID, scimUserID string) (*models.SCIMUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user := s.users[workspaceID][scimUserID]
	if user == nil || user.DeletedAt != nil {
		return nil, store.ErrSCIMNotFound
	}
	copyUser := cloneSCIMUser(*user)
	return &copyUser, nil
}

func (s *stubStore) ListSCIMUsers(ctx context.Context, workspaceID string, filter store.SCIMUserFilter) ([]models.SCIMUser, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUserFilter = filter
	all := make([]models.SCIMUser, 0)
	for _, user := range s.users[workspaceID] {
		if user.DeletedAt != nil {
			continue
		}
		if filter.UserName != "" && !strings.EqualFold(user.UserName, filter.UserName) {
			continue
		}
		if filter.ExternalID != "" && !strings.EqualFold(user.ExternalID, filter.ExternalID) {
			continue
		}
		if filter.Email != "" && !strings.EqualFold(user.Email, filter.Email) {
			continue
		}
		if filter.Active != nil && user.Active != *filter.Active {
			continue
		}
		all = append(all, cloneSCIMUser(*user))
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	total := len(all)
	if !filter.HasLimit {
		return all, total, nil
	}
	if filter.Limit <= 0 {
		return []models.SCIMUser{}, total, nil
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	if offset >= len(all) {
		return []models.SCIMUser{}, total, nil
	}
	end := offset + filter.Limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], total, nil
}

func (s *stubStore) UpsertSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupUpsertParams) (*store.SCIMGroupMutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsertGroupCalls++
	s.lastGroupUpsert = params
	ws := params.WorkspaceID
	if s.groups[ws] == nil {
		s.groups[ws] = map[string]*models.SCIMGroup{}
	}
	var existing *models.SCIMGroup
	var candidate *models.SCIMGroup
	if params.IsCreate {
		memberIDs := []string{}
		if params.ReplaceMembers {
			memberIDs = uniqueMemberIDs(params.MemberIDs)
		} else {
			memberIDs = uniqueMemberIDs(append([]string(nil), params.AddMemberIDs...))
		}
		candidate = &models.SCIMGroup{
			ID:          params.SCIMGroupID,
			WorkspaceID: ws,
			ExternalID:  strings.TrimSpace(params.ExternalID),
			DisplayName: strings.TrimSpace(params.DisplayName),
			MemberIDs:   memberIDs,
			CreatedAt:   params.Now,
			UpdatedAt:   params.Now,
		}
		if candidate.ID == "" {
			candidate.ID = id.New("scg")
		}
	} else {
		if s.forceGroupConflict {
			return nil, store.ErrConflict
		}
		existing = s.groups[ws][params.SCIMGroupID]
		if existing == nil {
			return nil, store.ErrSCIMNotFound
		}
		if s.concurrentGroupUpdate {
			existing.UpdatedAt = existing.UpdatedAt.Add(time.Minute)
			s.concurrentGroupUpdate = false
		}
		if params.ExpectedUpdatedAt != nil && !existing.UpdatedAt.Equal(*params.ExpectedUpdatedAt) {
			return nil, store.ErrConflict
		}
		c := cloneSCIMGroup(*existing)
		if params.IsPatch {
			if params.DisplayNameSet != nil {
				c.DisplayName = *params.DisplayNameSet
			}
			if params.ExternalIDSet != nil {
				c.ExternalID = *params.ExternalIDSet
			}
			if params.ReplaceMembers {
				c.MemberIDs = uniqueMemberIDs(params.MemberIDs)
			} else {
				c.MemberIDs = removeMemberIDs(c.MemberIDs, params.RemoveMemberIDs)
				c.MemberIDs = appendMemberIDs(c.MemberIDs, params.AddMemberIDs)
			}
		} else {
			c.ExternalID = params.ExternalID
			c.DisplayName = params.DisplayName
			if params.ReplaceMembers {
				c.MemberIDs = uniqueMemberIDs(params.MemberIDs)
			} else {
				c.MemberIDs = removeMemberIDs(c.MemberIDs, params.RemoveMemberIDs)
				c.MemberIDs = appendMemberIDs(c.MemberIDs, params.AddMemberIDs)
			}
		}
		c.UpdatedAt = params.Now
		candidate = &c
	}
	for _, other := range s.groups[ws] {
		if other.ID == candidate.ID {
			continue
		}
		if strings.EqualFold(other.DisplayName, candidate.DisplayName) {
			return nil, store.ErrConflict
		}
		if candidate.ExternalID != "" && other.ExternalID != "" && strings.EqualFold(other.ExternalID, candidate.ExternalID) {
			return nil, store.ErrConflict
		}
	}
	auditResult, err := s.groupAuditResultLocked(params.BuildAudit, *candidate, map[string]models.CredentialRevocationSummary{}, params.Now)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		*existing = *candidate
		s.groups[ws][candidate.ID] = existing
	} else {
		s.groups[ws][candidate.ID] = candidate
	}
	return &store.SCIMGroupMutationResult{Group: cloneSCIMGroup(*candidate), Revocations: map[string]models.CredentialRevocationSummary{}, AuditResult: auditResult}, nil
}

func (s *stubStore) DeleteSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupDeleteParams) (*store.SCIMGroupMutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ws := params.WorkspaceID
	existing := s.groups[ws][params.SCIMGroupID]
	if existing == nil {
		return nil, store.ErrSCIMNotFound
	}
	if s.forbidGs[existing.DisplayName] {
		return nil, store.ErrLastOwner
	}
	s.delGroupCalls++
	candidate := cloneSCIMGroup(*existing)
	revocations := map[string]models.CredentialRevocationSummary{}
	auditResult, err := s.groupAuditResultLocked(params.BuildAudit, candidate, revocations, params.Now)
	if err != nil {
		return nil, err
	}
	delete(s.groups[ws], params.SCIMGroupID)
	return &store.SCIMGroupMutationResult{Group: candidate, Revocations: revocations, AuditResult: auditResult}, nil
}

func (s *stubStore) GetSCIMGroup(ctx context.Context, workspaceID, scimGroupID string) (*models.SCIMGroup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	group := s.groups[workspaceID][scimGroupID]
	if group == nil {
		return nil, store.ErrSCIMNotFound
	}
	copyGroup := cloneSCIMGroup(*group)
	return &copyGroup, nil
}

func (s *stubStore) ListSCIMGroups(ctx context.Context, workspaceID string, filter store.SCIMGroupFilter) ([]models.SCIMGroup, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastGroupFilter = filter
	all := make([]models.SCIMGroup, 0)
	for _, group := range s.groups[workspaceID] {
		if filter.DisplayName != "" && !strings.EqualFold(group.DisplayName, filter.DisplayName) {
			continue
		}
		if filter.ExternalID != "" && !strings.EqualFold(group.ExternalID, filter.ExternalID) {
			continue
		}
		all = append(all, cloneSCIMGroup(*group))
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	total := len(all)
	if !filter.HasLimit {
		return all, total, nil
	}
	if filter.Limit <= 0 {
		return []models.SCIMGroup{}, total, nil
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	if offset >= len(all) {
		return []models.SCIMGroup{}, total, nil
	}
	end := offset + filter.Limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], total, nil
}

func (s *stubStore) MarkDeliverySucceededFenced(ctx context.Context, itemID string, expectedAttempts int, deliveredAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markSuccess++
	return nil
}

func (s *stubStore) MarkDeliveryRetryOrDeadLetterFenced(ctx context.Context, itemID string, expectedAttempts int, errMsg string, nextAttemptAt time.Time, now time.Time) (bool, error) {
	return false, nil
}

type stubLogStore struct {
	mu     sync.Mutex
	events []models.SecurityLogEvent
}

func (l *stubLogStore) Driver() string { return "stub" }

func (l *stubLogStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, events...)
	return nil
}

func (l *stubLogStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	return models.LogQueryResult{}, nil
}

func (l *stubLogStore) Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	return models.LogStoreStats{}, nil
}

func (l *stubLogStore) Prune(ctx context.Context, retentionDays int) (int, error) { return 0, nil }

func (l *stubLogStore) Close() error { return nil }

func (l *stubLogStore) snapshot() []models.SecurityLogEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]models.SecurityLogEvent(nil), l.events...)
}

type testEnv struct {
	t        *testing.T
	store    *stubStore
	logStore *stubLogStore
	audit    *audit.Service
	handler  *Handler
	now      time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st := newStubStore()
	ls := &stubLogStore{}
	auditSvc := audit.NewService(audit.ServiceOptions{Store: st, LogStore: ls})
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := NewHandler(HandlerOptions{
		Store: st,
		Audit: auditSvc,
		BaseURL: func(r *http.Request) string {
			return "https://scim.example.test/"
		},
		Now: func() time.Time { return now },
	})
	return &testEnv{t: t, store: st, logStore: ls, audit: auditSvc, handler: h, now: now}
}

func (e *testEnv) issueToken(workspaceID, name string) (string, models.SCIMToken) {
	e.t.Helper()
	raw, hash, prefix, err := GenerateSCIMToken()
	if err != nil {
		e.t.Fatalf("GenerateSCIMToken: %v", err)
	}
	tok := models.SCIMToken{
		ID:          id.New("sct"),
		WorkspaceID: workspaceID,
		Name:        name,
		TokenHash:   hash,
		TokenPrefix: prefix,
		CreatedAt:   e.now,
	}
	e.store.putToken(tok)
	return raw, tok
}

func (e *testEnv) do(method, path, rawToken string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.doWithContentType(method, path, rawToken, "application/scim+json", body)
}

func (e *testEnv) doWithContentType(method, path, rawToken, contentType string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			reader = strings.NewReader(v)
		case []byte:
			reader = bytes.NewReader(v)
		default:
			data, err := json.Marshal(v)
			if err != nil {
				e.t.Fatalf("marshal body: %v", err)
			}
			reader = bytes.NewReader(data)
		}
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if rawToken != "" {
		req.Header.Set("Authorization", "Bearer "+rawToken)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func decodeBodyMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != "application/scim+json" {
		t.Fatalf("Content-Type = %q, want %q", ct, "application/scim+json")
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response body %q: %v", rec.Body.String(), err)
	}
	return out
}

func assertError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantScimType string) map[string]any {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, wantStatus, rec.Body.String())
	}
	body := decodeBodyMap(t, rec)
	if status, _ := body["status"].(string); status != itoa(wantStatus) {
		t.Fatalf("error status = %v, want %d", body["status"], wantStatus)
	}
	if wantScimType != "" {
		if scimType, _ := body["scimType"].(string); scimType != wantScimType {
			t.Fatalf("scimType = %v, want %q; body=%v", body["scimType"], wantScimType, body)
		}
	}
	schemas, _ := body["schemas"].([]any)
	if len(schemas) != 1 || schemas[0] != errorResponseURI {
		t.Fatalf("error schemas = %v, want [%s]", body["schemas"], errorResponseURI)
	}
	if detail, _ := body["detail"].(string); strings.TrimSpace(detail) == "" {
		t.Fatalf("error detail missing: %v", body)
	}
	return body
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [8]byte
	pos := len(digits)
	for n > 0 {
		pos--
		digits[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[pos:])
}

func (e *testEnv) createUser(token, userName, externalID, displayName, email string, active *bool) map[string]any {
	e.t.Helper()
	payload := map[string]any{
		"schemas":     []string{userSchemaURI},
		"userName":    userName,
		"externalId":  externalID,
		"displayName": displayName,
		"emails":      []map[string]any{{"value": email, "primary": true}},
	}
	if active != nil {
		payload["active"] = *active
	}
	rec := e.do(http.MethodPost, "/scim/v2/Users", token, payload)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create user status = %d body=%s", rec.Code, rec.Body.String())
	}
	return decodeBodyMap(e.t, rec)
}

func (e *testEnv) createGroup(token, displayName, externalID string, memberIDs ...string) map[string]any {
	e.t.Helper()
	members := make([]map[string]any, 0, len(memberIDs))
	for _, memberID := range memberIDs {
		members = append(members, map[string]any{"value": memberID})
	}
	payload := map[string]any{
		"schemas":     []string{groupSchemaURI},
		"displayName": displayName,
		"externalId":  externalID,
		"members":     members,
	}
	rec := e.do(http.MethodPost, "/scim/v2/Groups", token, payload)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create group status = %d body=%s", rec.Code, rec.Body.String())
	}
	return decodeBodyMap(e.t, rec)
}

func patchPayload(ops ...map[string]any) map[string]any {
	return map[string]any{
		"schemas":    []string{patchOpURI},
		"Operations": ops,
	}
}

func TestGenerateSCIMToken(t *testing.T) {
	raw, hash, prefix, err := GenerateSCIMToken()
	if err != nil {
		t.Fatalf("GenerateSCIMToken: %v", err)
	}
	if !strings.HasPrefix(raw, "vf_scim_") {
		t.Fatalf("raw token = %q, want vf_scim_ prefix", raw)
	}
	encoded := strings.TrimPrefix(raw, "vf_scim_")
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode token payload: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded payload length = %d, want 32", len(decoded))
	}
	sum := sha256.Sum256([]byte(raw))
	if hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash mismatch")
	}
	if len(hash) != 64 {
		t.Fatalf("hash length = %d, want 64", len(hash))
	}
	if prefix != raw[:12] || len(prefix) != 12 {
		t.Fatalf("prefix = %q, want first 12 chars", prefix)
	}
	raw2, _, _, err := GenerateSCIMToken()
	if err != nil {
		t.Fatalf("GenerateSCIMToken second: %v", err)
	}
	if raw2 == raw {
		t.Fatal("generated duplicate tokens")
	}
}

func TestDiscoveryEndpoints(t *testing.T) {
	env := newTestEnv(t)
	token, _ := env.issueToken("ws_discovery", "idp")

	rec := env.do(http.MethodGet, "/scim/v2/ServiceProviderConfig", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ServiceProviderConfig status = %d body=%s", rec.Code, rec.Body.String())
	}
	cfg := decodeBodyMap(t, rec)
	schemas, _ := cfg["schemas"].([]any)
	if len(schemas) != 1 || schemas[0] != serviceConfigURI {
		t.Fatalf("schemas = %v", cfg["schemas"])
	}
	patch, _ := cfg["patch"].(map[string]any)
	if patch["supported"] != true {
		t.Fatalf("patch = %v, want supported true", cfg["patch"])
	}
	bulk, _ := cfg["bulk"].(map[string]any)
	if bulk == nil || bulk["supported"] != false || bulk["maxOperations"] != float64(0) || bulk["maxPayloadSize"] != float64(0) {
		t.Fatalf("bulk = %v", cfg["bulk"])
	}
	filter, _ := cfg["filter"].(map[string]any)
	if filter == nil || filter["supported"] != true || filter["maxResults"] != float64(200) {
		t.Fatalf("filter = %v", cfg["filter"])
	}
	for _, key := range []string{"changePassword", "sort", "etag"} {
		capability, _ := cfg[key].(map[string]any)
		if capability == nil || capability["supported"] != false {
			t.Fatalf("%s = %v, want supported false", key, cfg[key])
		}
	}
	authSchemes, ok := cfg["authenticationSchemes"].([]any)
	if !ok || len(authSchemes) != 1 {
		t.Fatalf("authenticationSchemes = %v, want single-element array", cfg["authenticationSchemes"])
	}
	scheme, _ := authSchemes[0].(map[string]any)
	wantScheme := map[string]any{
		"type":        "oauthbearertoken",
		"name":        "OAuth Bearer Token",
		"description": "Authentication scheme using the OAuth Bearer Token Standard",
		"specUri":     "http://www.rfc-editor.org/info/rfc6750",
		"primary":     true,
	}
	for key, want := range wantScheme {
		if scheme[key] != want {
			t.Fatalf("auth scheme %s = %v, want %v", key, scheme[key], want)
		}
	}

	rec = env.do(http.MethodPost, "/scim/v2/ServiceProviderConfig", token, map[string]any{})
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST ServiceProviderConfig status = %d, want 405", rec.Code)
	}
	decodeBodyMap(t, rec)

	rec = env.do(http.MethodGet, "/scim/v2/Schemas", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("Schemas status = %d body=%s", rec.Code, rec.Body.String())
	}
	schemaList := decodeBodyMap(t, rec)
	if schemaList["totalResults"] != float64(2) {
		t.Fatalf("Schemas totalResults = %v, want 2", schemaList["totalResults"])
	}
	resources, _ := schemaList["Resources"].([]any)
	if len(resources) != 2 {
		t.Fatalf("Schemas resources length = %d, want 2", len(resources))
	}
	seenSchemas := map[string]bool{}
	for _, item := range resources {
		obj, _ := item.(map[string]any)
		schemaID, _ := obj["id"].(string)
		seenSchemas[schemaID] = true
		attrs, _ := obj["attributes"].([]any)
		if len(attrs) == 0 {
			t.Fatalf("schema %s has no attributes", schemaID)
		}
	}
	if !seenSchemas[userSchemaURI] || !seenSchemas[groupSchemaURI] {
		t.Fatalf("Schemas resources missing core schemas: %v", seenSchemas)
	}

	rec = env.do(http.MethodGet, "/scim/v2/Schemas/"+userSchemaURI, token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("Schema by id status = %d body=%s", rec.Code, rec.Body.String())
	}
	userSchema := decodeBodyMap(t, rec)
	if userSchema["id"] != userSchemaURI || userSchema["name"] != "User" {
		t.Fatalf("schema by id = %v", userSchema)
	}
	rec = env.do(http.MethodGet, "/scim/v2/Schemas/urn:unknown", token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")

	rec = env.do(http.MethodGet, "/scim/v2/ResourceTypes", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ResourceTypes status = %d body=%s", rec.Code, rec.Body.String())
	}
	rtList := decodeBodyMap(t, rec)
	if rtList["totalResults"] != float64(2) {
		t.Fatalf("ResourceTypes totalResults = %v, want 2", rtList["totalResults"])
	}
	rtResources, _ := rtList["Resources"].([]any)
	if len(rtResources) != 2 {
		t.Fatalf("ResourceTypes resources length = %d, want 2", len(rtResources))
	}
	rec = env.do(http.MethodGet, "/scim/v2/ResourceTypes/User", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ResourceType User status = %d body=%s", rec.Code, rec.Body.String())
	}
	rtUser := decodeBodyMap(t, rec)
	if rtUser["endpoint"] != "/Users" || rtUser["schema"] != userSchemaURI || rtUser["name"] != "User" {
		t.Fatalf("ResourceType User = %v", rtUser)
	}
	rec = env.do(http.MethodGet, "/scim/v2/ResourceTypes/Group", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ResourceType Group status = %d", rec.Code)
	}
	rtGroup := decodeBodyMap(t, rec)
	if rtGroup["endpoint"] != "/Groups" || rtGroup["schema"] != groupSchemaURI {
		t.Fatalf("ResourceType Group = %v", rtGroup)
	}
	rec = env.do(http.MethodGet, "/scim/v2/ResourceTypes/Unknown", token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodGet, "/scim/v2/Unknown", token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
}

func TestBearerTokenAuthentication(t *testing.T) {
	env := newTestEnv(t)
	validToken, validTok := env.issueToken("ws_auth", "okta")

	rec := env.do(http.MethodGet, "/scim/v2/Users", "", nil)
	assertError(t, rec, http.StatusUnauthorized, "")

	revokedToken, revokedTok := env.issueToken("ws_auth", "revoked")
	revokedAt := env.now.Add(-time.Minute)
	revokedTok.RevokedAt = &revokedAt
	env.store.putToken(revokedTok)
	rec = env.do(http.MethodGet, "/scim/v2/Users", revokedToken, nil)
	assertError(t, rec, http.StatusUnauthorized, "")

	expiredToken, expiredTok := env.issueToken("ws_auth", "expired")
	expiresAt := env.now
	expiredTok.ExpiresAt = &expiresAt
	env.store.putToken(expiredTok)
	rec = env.do(http.MethodGet, "/scim/v2/Users", expiredToken, nil)
	assertError(t, rec, http.StatusUnauthorized, "")

	futureToken, futureTok := env.issueToken("ws_auth", "future")
	futureExpiry := env.now.Add(time.Minute)
	futureTok.ExpiresAt = &futureExpiry
	env.store.putToken(futureTok)
	rec = env.do(http.MethodGet, "/scim/v2/Users", futureToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpired token status = %d body=%s", rec.Code, rec.Body.String())
	}
	decodeBodyMap(t, rec)

	wrongHashRaw, _, _, err := GenerateSCIMToken()
	if err != nil {
		t.Fatalf("GenerateSCIMToken: %v", err)
	}
	sum := sha256.Sum256([]byte(wrongHashRaw))
	mismatch := models.SCIMToken{
		ID:          id.New("sct"),
		WorkspaceID: "ws_auth",
		Name:        "mismatch",
		TokenHash:   strings.Repeat("0", 64),
		CreatedAt:   env.now,
	}
	env.store.mu.Lock()
	env.store.tokens[hex.EncodeToString(sum[:])] = &mismatch
	env.store.mu.Unlock()
	rec = env.do(http.MethodGet, "/scim/v2/Users", wrongHashRaw, nil)
	assertError(t, rec, http.StatusUnauthorized, "")

	emptyWSToken, _ := env.issueToken("", "empty")
	rec = env.do(http.MethodGet, "/scim/v2/Users", emptyWSToken, nil)
	assertError(t, rec, http.StatusUnauthorized, "")

	for _, header := range []string{"", "Bearer", "Basic abc", "Bearer ", "Bearer a b"} {
		req := httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		assertError(t, rec, http.StatusUnauthorized, "")
	}

	rec = env.do(http.MethodGet, "/scim/v2/Users", validToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d body=%s", rec.Code, rec.Body.String())
	}
	deadline := time.Now().Add(time.Second)
	for {
		env.store.mu.Lock()
		calls := env.store.touches[validTok.ID]
		env.store.mu.Unlock()
		if calls > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("token %s was not touched asynchronously", validTok.ID)
		}
		time.Sleep(2 * time.Millisecond)
	}
	env.store.mu.Lock()
	callsBefore := env.store.touches[validTok.ID]
	env.store.mu.Unlock()
	rec = env.do(http.MethodGet, "/scim/v2/Users", validToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("second valid token request status = %d", rec.Code)
	}
	time.Sleep(20 * time.Millisecond)
	env.store.mu.Lock()
	callsAfter := env.store.touches[validTok.ID]
	env.store.mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("touch calls within throttle = %d, want unchanged %d", callsAfter, callsBefore)
	}
}

func TestFilterParser(t *testing.T) {
	validUserCases := []struct {
		raw      string
		userName string
		extID    string
		email    string
		active   *bool
	}{
		{raw: `userName eq "alice"`, userName: "alice"},
		{raw: `USERNAME EQ "Alice"`, userName: "Alice"},
		{raw: "  externalId\teq\t\"ext-1\"  ", extID: "ext-1"},
		{raw: `emails.value eq "a@example.com"`, email: "a@example.com"},
		{raw: `Emails.Value eq "A@Example.com"`, email: "A@Example.com"},
		{raw: `userName eq "a\"b"`, userName: `a"b`},
		{raw: `userName eq "a\\b"`, userName: `a\b`},
	}
	for _, tc := range validUserCases {
		filter, err := ParseUserFilter(tc.raw)
		if err != nil {
			t.Fatalf("ParseUserFilter(%q): %v", tc.raw, err)
		}
		if filter.UserName != tc.userName || filter.ExternalID != tc.extID || filter.Email != tc.email {
			t.Fatalf("ParseUserFilter(%q) = %+v", tc.raw, filter)
		}
		if filter.Active != nil {
			t.Fatalf("ParseUserFilter(%q) unexpected active %v", tc.raw, *filter.Active)
		}
	}
	trueFilter, err := ParseUserFilter(`active eq true`)
	if err != nil || trueFilter.Active == nil || !*trueFilter.Active {
		t.Fatalf("active true filter = %+v err=%v", trueFilter, err)
	}
	falseFilter, err := ParseUserFilter(`ACTIVE eq FALSE`)
	if err != nil || falseFilter.Active == nil || *falseFilter.Active {
		t.Fatalf("active false filter = %+v err=%v", falseFilter, err)
	}

	invalidUserFilters := []string{
		`userName eq alice`,
		`userName eq "alice`,
		`userName co "alice"`,
		`userName ne "alice"`,
		`userName pr`,
		`userName eq "alice" and active eq true`,
		`userName eq "alice" or ${true}`,
		`(userName eq "alice")`,
		`name.givenName eq "alice"`,
		`active eq "true"`,
		`active eq 1`,
		`active eq true extra`,
		`active eq true or active eq false`,
		`userName eq "alice" active eq true`,
		`   `,
		`userName eq "` + strings.Repeat("a", MaxFilterBytes) + `"`,
		`userName eq "bad\qescape"`,
		`userName eq "x" AND`,
	}
	for _, raw := range invalidUserFilters {
		_, err := ParseUserFilter(raw)
		if err == nil {
			t.Fatalf("ParseUserFilter(%q) succeeded, want error", raw)
		}
		var fe *FilterError
		if !errors.As(err, &fe) {
			t.Fatalf("ParseUserFilter(%q) error type = %T, want *FilterError", raw, err)
		}
		if !errors.Is(err, ErrInvalidFilter) {
			t.Fatalf("ParseUserFilter(%q) error does not wrap ErrInvalidFilter", raw)
		}
	}
	oversized := `userName eq "` + strings.Repeat("z", MaxFilterBytes) + `"`
	if len(oversized) <= MaxFilterBytes {
		t.Fatal("test setup: oversized filter not oversized")
	}
	if _, err := ParseUserFilter(oversized); err == nil {
		t.Fatal("oversized filter accepted")
	}

	groupFilter, err := ParseGroupFilter(`displayName eq "Sec\"Ops"`)
	if err != nil || groupFilter.DisplayName != `Sec"Ops` {
		t.Fatalf("ParseGroupFilter displayName = %+v err=%v", groupFilter, err)
	}
	groupFilter, err = ParseGroupFilter(`EXTERNALID EQ "g-1"`)
	if err != nil || groupFilter.ExternalID != "g-1" {
		t.Fatalf("ParseGroupFilter externalId = %+v err=%v", groupFilter, err)
	}
	for _, raw := range []string{
		`userName eq "alice"`,
		`active eq true`,
		`displayName co "x"`,
		`displayName eq "x" and externalId eq "y"`,
		`displayName eq "x`,
	} {
		if _, err := ParseGroupFilter(raw); err == nil {
			t.Fatalf("ParseGroupFilter(%q) succeeded, want error", raw)
		}
	}
	if filter, err := ParseUserFilter(""); err != nil || filter.UserName != "" || filter.Active != nil {
		t.Fatalf("empty filter = %+v err=%v, want zero filter", filter, err)
	}
	if filter, err := ParseGroupFilter(""); err != nil || filter.DisplayName != "" {
		t.Fatalf("empty group filter = %+v err=%v, want zero filter", filter, err)
	}
}

func TestPaginationAndListFilters(t *testing.T) {
	env := newTestEnv(t)
	token, _ := env.issueToken("ws_pag", "idp")
	for _, name := range []string{"alice", "bob", "carol"} {
		env.createUser(token, name+"@example.com", "ext-"+name, strings.ToUpper(name[:1])+name[1:], name+"@example.com", nil)
	}

	rec := env.do(http.MethodGet, "/scim/v2/Users?count=0&startIndex=2", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("count=0 status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := decodeBodyMap(t, rec)
	if body["totalResults"] != float64(3) || body["itemsPerPage"] != float64(0) || body["startIndex"] != float64(2) {
		t.Fatalf("count=0 response = %v", body)
	}
	resources, _ := body["Resources"].([]any)
	if len(resources) != 0 {
		t.Fatalf("count=0 Resources length = %d, want 0", len(resources))
	}
	filter := env.store.lastUserFilter
	if !filter.HasLimit || filter.Limit != 0 || filter.Offset != 1 {
		t.Fatalf("count=0 store filter = %+v", filter)
	}

	rec = env.do(http.MethodGet, "/scim/v2/Users?count=-5", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("count=-5 status = %d", rec.Code)
	}
	body = decodeBodyMap(t, rec)
	if body["totalResults"] != float64(3) || body["itemsPerPage"] != float64(0) || body["startIndex"] != float64(1) {
		t.Fatalf("count=-5 response = %v", body)
	}
	filter = env.store.lastUserFilter
	if !filter.HasLimit || filter.Limit != 0 || filter.Offset != 0 {
		t.Fatalf("count=-5 store filter = %+v", filter)
	}

	rec = env.do(http.MethodGet, "/scim/v2/Users?count=500&startIndex=0", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("count=500 status = %d", rec.Code)
	}
	body = decodeBodyMap(t, rec)
	if body["totalResults"] != float64(3) || body["itemsPerPage"] != float64(3) || body["startIndex"] != float64(1) {
		t.Fatalf("count=500 response = %v", body)
	}
	filter = env.store.lastUserFilter
	if !filter.HasLimit || filter.Limit != 200 || filter.Offset != 0 {
		t.Fatalf("count=500 store filter = %+v", filter)
	}

	rec = env.do(http.MethodGet, "/scim/v2/Users", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("default list status = %d", rec.Code)
	}
	filter = env.store.lastUserFilter
	if !filter.HasLimit || filter.Limit != 100 || filter.Offset != 0 {
		t.Fatalf("default list store filter = %+v", filter)
	}

	rec = env.do(http.MethodGet, "/scim/v2/Users?count=1&startIndex=2", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("page status = %d", rec.Code)
	}
	body = decodeBodyMap(t, rec)
	resources, _ = body["Resources"].([]any)
	if len(resources) != 1 || body["itemsPerPage"] != float64(1) || body["startIndex"] != float64(2) {
		t.Fatalf("page response = %v", body)
	}

	query := url.Values{}
	query.Set("filter", `USERNAME EQ "bob@example.com"`)
	rec = env.do(http.MethodGet, "/scim/v2/Users?"+query.Encode(), token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("filter list status = %d body=%s", rec.Code, rec.Body.String())
	}
	body = decodeBodyMap(t, rec)
	if body["totalResults"] != float64(1) {
		t.Fatalf("filtered total = %v, want 1", body["totalResults"])
	}
	resources, _ = body["Resources"].([]any)
	if len(resources) != 1 {
		t.Fatalf("filtered resources = %v", body["Resources"])
	}
	if resources[0].(map[string]any)["userName"] != "bob@example.com" {
		t.Fatalf("filtered user = %v", resources[0])
	}

	query = url.Values{}
	query.Set("filter", `active eq true`)
	rec = env.do(http.MethodGet, "/scim/v2/Users?"+query.Encode(), token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("active filter status = %d", rec.Code)
	}
	if env.store.lastUserFilter.Active == nil || !*env.store.lastUserFilter.Active {
		t.Fatalf("active filter not passed to store: %+v", env.store.lastUserFilter)
	}

	query = url.Values{}
	query.Set("filter", `name.givenName eq "x"`)
	rec = env.do(http.MethodGet, "/scim/v2/Users?"+query.Encode(), token, nil)
	assertError(t, rec, http.StatusBadRequest, "invalidFilter")

	query = url.Values{}
	query.Set("filter", `userName co "a"`)
	rec = env.do(http.MethodGet, "/scim/v2/Users?"+query.Encode(), token, nil)
	assertError(t, rec, http.StatusBadRequest, "invalidFilter")

	rec = env.do(http.MethodGet, "/scim/v2/Users?count=abc", token, nil)
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
	rec = env.do(http.MethodGet, "/scim/v2/Users?startIndex=xyz", token, nil)
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
}

func TestUsersCRUDAndPatch(t *testing.T) {
	env := newTestEnv(t)
	token, tok := env.issueToken("ws_users", "okta")

	created := env.createUser(token, "alice@example.com", "ext-alice", "Alice", "alice@example.com", nil)
	userID, _ := created["id"].(string)
	if !strings.HasPrefix(userID, "scu_") {
		t.Fatalf("user id = %q, want scu_ prefix", userID)
	}
	if created["userName"] != "alice@example.com" || created["displayName"] != "Alice" || created["externalId"] != "ext-alice" || created["active"] != true {
		t.Fatalf("created user = %v", created)
	}
	emails, _ := created["emails"].([]any)
	if len(emails) != 1 || emails[0].(map[string]any)["value"] != "alice@example.com" {
		t.Fatalf("created emails = %v", created["emails"])
	}
	schemas, _ := created["schemas"].([]any)
	if len(schemas) != 1 || schemas[0] != userSchemaURI {
		t.Fatalf("created schemas = %v", created["schemas"])
	}
	meta, _ := created["meta"].(map[string]any)
	if meta["resourceType"] != "User" || meta["location"] != "https://scim.example.test/scim/v2/Users/"+userID || meta["created"] == "" || meta["lastModified"] == "" {
		t.Fatalf("created meta = %v", meta)
	}
	events := env.logStore.snapshot()
	if len(events) != 1 || events[0].Category != "scim.user.create" || events[0].WorkspaceID != "ws_users" {
		t.Fatalf("audit events after create = %+v", events)
	}
	if strings.Contains(events[0].Fields["actor_id"], token) || events[0].Fields["actor_id"] != tok.ID {
		t.Fatalf("audit actor_id = %v, want token id", events[0].Fields["actor_id"])
	}
	if env.store.lastAuditParams.WorkspaceID != "ws_users" || env.store.lastAuditParams.EventID == "" || env.store.lastAuditParams.PayloadJSON == "" {
		t.Fatalf("captured audit params = %+v", env.store.lastAuditParams)
	}
	if strings.Contains(env.store.lastAuditParams.PayloadJSON, token) {
		t.Fatal("audit payload leaked raw bearer token")
	}

	rec := env.do(http.MethodPost, "/scim/v2/Users", token, map[string]any{"userName": "ALICE@example.com"})
	assertError(t, rec, http.StatusConflict, "uniqueness")
	rec = env.do(http.MethodPost, "/scim/v2/Users", token, map[string]any{"userName": "other@example.com", "externalId": "EXT-ALICE"})
	assertError(t, rec, http.StatusConflict, "uniqueness")
	rec = env.do(http.MethodPost, "/scim/v2/Users", token, map[string]any{"displayName": "No Name"})
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
	rec = env.do(http.MethodPost, "/scim/v2/Users", token, map[string]any{"id": "scu_injected", "userName": "inject@example.com"})
	assertError(t, rec, http.StatusBadRequest, "mutability")
	rec = env.do(http.MethodPost, "/scim/v2/Users", token, map[string]any{"meta": map[string]any{"created": "x"}, "userName": "inject2@example.com"})
	assertError(t, rec, http.StatusBadRequest, "mutability")
	callsBefore := env.store.upsertUserCalls

	inactivePayload := map[string]any{"userName": "inactive@example.com", "active": false}
	rec = env.do(http.MethodPost, "/scim/v2/Users", token, inactivePayload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("inactive create status = %d body=%s", rec.Code, rec.Body.String())
	}
	inactive := decodeBodyMap(t, rec)
	if inactive["active"] != false {
		t.Fatalf("inactive user active = %v", inactive["active"])
	}
	callsAfterInactive := env.store.upsertUserCalls
	if callsAfterInactive != callsBefore+1 {
		t.Fatalf("unexpected upsert calls: %d -> %d", callsBefore, callsAfterInactive)
	}

	rec = env.do(http.MethodGet, "/scim/v2/Users/"+userID, token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get user status = %d body=%s", rec.Code, rec.Body.String())
	}
	got := decodeBodyMap(t, rec)
	if got["userName"] != "alice@example.com" {
		t.Fatalf("get user = %v", got)
	}
	rec = env.do(http.MethodGet, "/scim/v2/Users/scu_missing", token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")

	putPayload := map[string]any{
		"schemas":     []string{userSchemaURI},
		"userName":    "alice@example.com",
		"displayName": "Alice Updated",
		"externalId":  "ext-alice-2",
		"emails":      []map[string]any{{"value": "alice2@example.com", "primary": true}},
		"active":      false,
	}
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, putPayload)
	if rec.Code != http.StatusOK {
		t.Fatalf("put user status = %d body=%s", rec.Code, rec.Body.String())
	}
	updated := decodeBodyMap(t, rec)
	if updated["displayName"] != "Alice Updated" || updated["externalId"] != "ext-alice-2" || updated["active"] != false {
		t.Fatalf("put response = %v", updated)
	}
	updatedEmails, _ := updated["emails"].([]any)
	if len(updatedEmails) != 1 || updatedEmails[0].(map[string]any)["value"] != "alice2@example.com" {
		t.Fatalf("put emails = %v", updated["emails"])
	}

	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{"id": userID, "userName": "alice@example.com"})
	assertError(t, rec, http.StatusBadRequest, "mutability")
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{"meta.location": "x", "userName": "alice@example.com"})
	assertError(t, rec, http.StatusBadRequest, "mutability")
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{"displayName": "No UserName"})
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
	rec = env.do(http.MethodPut, "/scim/v2/Users/scu_missing", token, putPayload)
	assertError(t, rec, http.StatusNotFound, "notFound")

	env.createUser(token, "bob@example.com", "ext-bob", "Bob", "bob@example.com", nil)
	callsBefore = env.store.upsertUserCalls
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{
		"userName": "bob@example.com", "displayName": "Conflict", "active": true,
	})
	assertError(t, rec, http.StatusConflict, "uniqueness")
	if env.store.upsertUserCalls != callsBefore+1 {
		t.Fatalf("put conflict calls = %d, want %d", env.store.upsertUserCalls, callsBefore+1)
	}
	rec = env.do(http.MethodGet, "/scim/v2/Users/"+userID, token, nil)
	if decodeBodyMap(t, rec)["userName"] != "alice@example.com" {
		t.Fatal("failed put changed user")
	}

	env.store.mu.Lock()
	callsBefore = env.store.upsertUserCalls
	env.store.mu.Unlock()
	eventsBefore := len(env.logStore.snapshot())
	patchBody := patchPayload(
		map[string]any{"op": "replace", "value": map[string]any{"active": false, "displayName": "Patched User"}},
		map[string]any{"op": "Replace", "path": "USERNAME", "value": "alice-patched@example.com"},
		map[string]any{"op": "replace", "path": "emails.value", "value": "alice-patched@example.com"},
		map[string]any{"op": "add", "path": "externalId", "value": "ext-patched"},
	)
	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch user status = %d body=%s", rec.Code, rec.Body.String())
	}
	patched := decodeBodyMap(t, rec)
	if patched["active"] != false || patched["userName"] != "alice-patched@example.com" || patched["displayName"] != "Patched User" || patched["externalId"] != "ext-patched" {
		t.Fatalf("patched user = %v", patched)
	}
	patchedEmails, _ := patched["emails"].([]any)
	if len(patchedEmails) != 1 || patchedEmails[0].(map[string]any)["value"] != "alice-patched@example.com" {
		t.Fatalf("patched emails = %v", patched["emails"])
	}
	env.store.mu.Lock()
	upsertCalls := env.store.upsertUserCalls
	env.store.mu.Unlock()
	if upsertCalls != callsBefore+1 {
		t.Fatalf("multi-op patch upsert calls = %d, want %d", upsertCalls, callsBefore+1)
	}
	events = env.logStore.snapshot()
	if len(events) != eventsBefore+1 || events[len(events)-1].Category != "scim.user.update" {
		t.Fatalf("audit events after patch = %+v", events)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "remove", "path": "externalId"},
		map[string]any{"op": "remove", "path": "emails"},
		map[string]any{"op": "remove", "path": "displayName"},
		map[string]any{"op": "replace", "path": `emails[type eq "work"].value`, "value": "work@example.com"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("patch remove status = %d body=%s", rec.Code, rec.Body.String())
	}
	patched = decodeBodyMap(t, rec)
	if patched["externalId"] != nil || patched["displayName"] != nil {
		t.Fatalf("removed attrs still present: %v", patched)
	}
	removedEmails, _ := patched["emails"].([]any)
	if len(removedEmails) != 1 || removedEmails[0].(map[string]any)["value"] != "work@example.com" {
		t.Fatalf("emails after nested replace = %v", patched["emails"])
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "replace", "path": "DISPLAYNAME", "value": "Case Path"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("case-insensitive patch path status = %d", rec.Code)
	}
	if decodeBodyMap(t, rec)["displayName"] != "Case Path" {
		t.Fatal("case-insensitive patch path did not apply")
	}

	env.store.mu.Lock()
	callsBefore = env.store.upsertUserCalls
	env.store.mu.Unlock()
	beforeState := decodeBodyMap(t, env.do(http.MethodGet, "/scim/v2/Users/"+userID, token, nil))
	badPatches := []struct {
		body     any
		scimType string
	}{
		{body: map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "displayName", "value": "x"}}}, scimType: "invalidSyntax"},
		{body: patchPayload(map[string]any{"op": "move", "path": "displayName", "value": "x"}), scimType: "invalidSyntax"},
		{body: patchPayload(), scimType: "invalidValue"},
		{body: patchPayload(map[string]any{"op": "replace", "path": "id", "value": "x"}), scimType: "mutability"},
		{body: patchPayload(map[string]any{"op": "replace", "path": "meta.created", "value": "x"}), scimType: "mutability"},
		{body: patchPayload(map[string]any{"op": "replace", "value": map[string]any{"meta": map[string]any{"version": "1"}}}), scimType: "mutability"},
		{body: patchPayload(map[string]any{"op": "replace", "value": map[string]any{"id": "scu_other"}}), scimType: "mutability"},
		{body: patchPayload(map[string]any{"op": "replace", "path": "name.givenName", "value": "x"}), scimType: "invalidPath"},
		{body: patchPayload(map[string]any{"op": "replace", "path": "active", "value": "false"}), scimType: "invalidValue"},
		{body: patchPayload(map[string]any{"op": "remove", "path": "userName"}), scimType: "invalidValue"},
	}
	for _, tc := range badPatches {
		rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, tc.body)
		assertError(t, rec, http.StatusBadRequest, tc.scimType)
	}
	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, "{not-json")
	assertError(t, rec, http.StatusBadRequest, "invalidSyntax")
	env.store.mu.Lock()
	if env.store.upsertUserCalls != callsBefore {
		t.Fatalf("rejected patches called store: %d -> %d", callsBefore, env.store.upsertUserCalls)
	}
	env.store.mu.Unlock()
	afterState := decodeBodyMap(t, env.do(http.MethodGet, "/scim/v2/Users/"+userID, token, nil))
	if afterState["displayName"] != beforeState["displayName"] || afterState["userName"] != beforeState["userName"] || afterState["active"] != beforeState["active"] {
		t.Fatalf("rejected patch mutated state: before=%v after=%v", beforeState, afterState)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "replace", "path": "userName", "value": "bob@example.com"},
	))
	assertError(t, rec, http.StatusConflict, "uniqueness")
	if decodeBodyMap(t, env.do(http.MethodGet, "/scim/v2/Users/"+userID, token, nil))["userName"] == "bob@example.com" {
		t.Fatal("conflicting patch mutated userName")
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Users/scu_missing", token, patchPayload(
		map[string]any{"op": "replace", "path": "displayName", "value": "x"},
	))
	assertError(t, rec, http.StatusNotFound, "notFound")

	dave := env.createUser(token, "dave@example.com", "ext-dave", "Dave", "dave@example.com", nil)
	daveID := dave["id"].(string)
	rec = env.do(http.MethodDelete, "/scim/v2/Users/"+daveID, token, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete user status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("delete user body = %q, want empty", rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/scim/v2/Users/"+daveID, token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodDelete, "/scim/v2/Users/"+daveID, token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+daveID, token, patchPayload(
		map[string]any{"op": "replace", "path": "displayName", "value": "Resurrect"},
	))
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+daveID, token, map[string]any{"userName": "dave@example.com"})
	assertError(t, rec, http.StatusNotFound, "notFound")

	recreated := env.createUser(token, "dave@example.com", "ext-dave", "Dave New", "dave@example.com", nil)
	if recreated["id"] == daveID || !strings.HasPrefix(recreated["id"].(string), "scu_") {
		t.Fatalf("recreated id = %v, old = %s", recreated["id"], daveID)
	}

	owner := env.createUser(token, "owner@example.com", "ext-owner", "Owner", "owner@example.com", nil)
	ownerID := owner["id"].(string)
	env.store.mu.Lock()
	env.store.forbidUs["owner@example.com"] = true
	env.store.mu.Unlock()
	rec = env.do(http.MethodDelete, "/scim/v2/Users/"+ownerID, token, nil)
	assertError(t, rec, http.StatusConflict, "mutability")

	query := url.Values{}
	query.Set("filter", `active eq false`)
	rec = env.do(http.MethodGet, "/scim/v2/Users?"+query.Encode(), token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("inactive list status = %d", rec.Code)
	}
	if decodeBodyMap(t, rec)["totalResults"] != float64(2) {
		t.Fatalf("inactive total = %v, want 2", decodeBodyMap(t, rec)["totalResults"])
	}
}

func TestGroupsCRUDAndPatch(t *testing.T) {
	env := newTestEnv(t)
	token, _ := env.issueToken("ws_groups", "okta")
	u1 := env.createUser(token, "u1@example.com", "u1", "U1", "u1@example.com", nil)["id"].(string)
	u2 := env.createUser(token, "u2@example.com", "u2", "U2", "u2@example.com", nil)["id"].(string)
	u3 := env.createUser(token, "u3@example.com", "u3", "U3", "u3@example.com", nil)["id"].(string)

	group := env.createGroup(token, "Engineers", "g-ext", u1, u2)
	groupID := group["id"].(string)
	if !strings.HasPrefix(groupID, "scg_") {
		t.Fatalf("group id = %q, want scg_ prefix", groupID)
	}
	if group["displayName"] != "Engineers" || group["externalId"] != "g-ext" {
		t.Fatalf("created group = %v", group)
	}
	members, _ := group["members"].([]any)
	if len(members) != 2 {
		t.Fatalf("created group members = %v", members)
	}
	groupMeta, _ := group["meta"].(map[string]any)
	if groupMeta["resourceType"] != "Group" || groupMeta["location"] != "https://scim.example.test/scim/v2/Groups/"+groupID || groupMeta["created"] == "" || groupMeta["lastModified"] == "" {
		t.Fatalf("group meta = %v", groupMeta)
	}
	events := env.logStore.snapshot()
	if len(events) == 0 || events[len(events)-1].Category != "scim.group.create" || events[len(events)-1].WorkspaceID != "ws_groups" {
		t.Fatalf("group create audit = %+v", events)
	}

	rec := env.do(http.MethodPost, "/scim/v2/Groups", token, map[string]any{"displayName": "engineers"})
	assertError(t, rec, http.StatusConflict, "uniqueness")
	rec = env.do(http.MethodPost, "/scim/v2/Groups", token, map[string]any{"displayName": "Other", "externalId": "G-EXT"})
	assertError(t, rec, http.StatusConflict, "uniqueness")
	rec = env.do(http.MethodPost, "/scim/v2/Groups", token, map[string]any{"externalId": "no-name"})
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
	rec = env.do(http.MethodPost, "/scim/v2/Groups", token, map[string]any{"id": "scg_injected", "displayName": "Injected"})
	assertError(t, rec, http.StatusBadRequest, "mutability")
	rec = env.do(http.MethodPost, "/scim/v2/Groups", token, map[string]any{"meta": map[string]any{}, "displayName": "Injected"})
	assertError(t, rec, http.StatusBadRequest, "mutability")

	rec = env.do(http.MethodGet, "/scim/v2/Groups/"+groupID, token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get group status = %d body=%s", rec.Code, rec.Body.String())
	}
	if decodeBodyMap(t, rec)["displayName"] != "Engineers" {
		t.Fatal("get group mismatch")
	}
	rec = env.do(http.MethodGet, "/scim/v2/Groups/scg_missing", token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")

	putGroup := map[string]any{
		"schemas":     []string{groupSchemaURI},
		"displayName": "Engineering",
		"externalId":  "g-ext-2",
		"members":     []map[string]any{{"value": u2}, {"value": u3}},
	}
	rec = env.do(http.MethodPut, "/scim/v2/Groups/"+groupID, token, putGroup)
	if rec.Code != http.StatusOK {
		t.Fatalf("put group status = %d body=%s", rec.Code, rec.Body.String())
	}
	updatedGroup := decodeBodyMap(t, rec)
	if updatedGroup["displayName"] != "Engineering" || updatedGroup["externalId"] != "g-ext-2" {
		t.Fatalf("put group = %v", updatedGroup)
	}
	updatedMembers, _ := updatedGroup["members"].([]any)
	if len(updatedMembers) != 2 {
		t.Fatalf("put group members = %v", updatedMembers)
	}
	rec = env.do(http.MethodPut, "/scim/v2/Groups/"+groupID, token, map[string]any{"id": groupID, "displayName": "Engineering"})
	assertError(t, rec, http.StatusBadRequest, "mutability")
	rec = env.do(http.MethodPut, "/scim/v2/Groups/"+groupID, token, map[string]any{"externalId": "g-ext-2"})
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
	rec = env.do(http.MethodPut, "/scim/v2/Groups/scg_missing", token, putGroup)
	assertError(t, rec, http.StatusNotFound, "notFound")

	env.store.mu.Lock()
	groupCallsBefore := env.store.upsertGroupCalls
	env.store.mu.Unlock()
	eventsBefore := len(env.logStore.snapshot())
	patchBody := patchPayload(
		map[string]any{"op": "replace", "value": map[string]any{"displayName": "Platform", "externalId": "g-ext-3"}},
		map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": u1}}},
		map[string]any{"op": "remove", "path": `members[value eq "` + u2 + `"]`},
	)
	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch group status = %d body=%s", rec.Code, rec.Body.String())
	}
	patchedGroup := decodeBodyMap(t, rec)
	if patchedGroup["displayName"] != "Platform" || patchedGroup["externalId"] != "g-ext-3" {
		t.Fatalf("patched group = %v", patchedGroup)
	}
	patchedMembers := memberIDsOf(t, patchedGroup)
	if len(patchedMembers) != 2 || !containsMember(patchedMembers, u3) || !containsMember(patchedMembers, u1) || containsMember(patchedMembers, u2) {
		t.Fatalf("patched members = %v, want [%s %s]", patchedMembers, u3, u1)
	}
	env.store.mu.Lock()
	groupCalls := env.store.upsertGroupCalls
	env.store.mu.Unlock()
	if groupCalls != groupCallsBefore+1 {
		t.Fatalf("group patch upsert calls = %d, want %d", groupCalls, groupCallsBefore+1)
	}
	events = env.logStore.snapshot()
	if len(events) != eventsBefore+1 || events[len(events)-1].Category != "scim.group.update" {
		t.Fatalf("group patch audit = %+v", events)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "remove", "path": `MEMBERS[VALUE eq "` + u3 + `"]`},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("group member filter remove status = %d body=%s", rec.Code, rec.Body.String())
	}
	patchedMembers = memberIDsOf(t, decodeBodyMap(t, rec))
	if len(patchedMembers) != 1 || patchedMembers[0] != u1 {
		t.Fatalf("members after filter remove = %v", patchedMembers)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "replace", "path": "members", "value": []map[string]any{{"value": u1}, {"value": u2}, {"value": u1}}},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("group replace members status = %d body=%s", rec.Code, rec.Body.String())
	}
	patchedMembers = memberIDsOf(t, decodeBodyMap(t, rec))
	if len(patchedMembers) != 2 || !containsMember(patchedMembers, u1) || !containsMember(patchedMembers, u2) {
		t.Fatalf("members after replace = %v", patchedMembers)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": u2}, {"value": u3}}},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("group add members status = %d", rec.Code)
	}
	patchedMembers = memberIDsOf(t, decodeBodyMap(t, rec))
	if len(patchedMembers) != 3 {
		t.Fatalf("members after add = %v, want 3", patchedMembers)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "remove", "path": `members[value eq "scu_not_a_member"]`},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("remove absent member status = %d", rec.Code)
	}
	patchedMembers = memberIDsOf(t, decodeBodyMap(t, rec))
	if len(patchedMembers) != 3 {
		t.Fatalf("members after absent remove = %v", patchedMembers)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "remove", "path": "members"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("clear members status = %d", rec.Code)
	}
	patchedMembers = memberIDsOf(t, decodeBodyMap(t, rec))
	if len(patchedMembers) != 0 {
		t.Fatalf("members after clear = %v", patchedMembers)
	}

	env.store.mu.Lock()
	groupCallsBefore = env.store.upsertGroupCalls
	env.store.mu.Unlock()
	for _, tc := range []struct {
		body     any
		scimType string
	}{
		{body: patchPayload(map[string]any{"op": "replace", "path": "id", "value": "scg_x"}), scimType: "mutability"},
		{body: patchPayload(map[string]any{"op": "replace", "path": "meta.lastModified", "value": "x"}), scimType: "mutability"},
		{body: patchPayload(map[string]any{"op": "replace", "value": map[string]any{"meta": map[string]any{}}}), scimType: "mutability"},
		{body: patchPayload(map[string]any{"op": "replace", "path": `members[value eq ]`, "value": "x"}), scimType: "invalidPath"},
		{body: patchPayload(map[string]any{"op": "replace", "path": `members[other eq "x"]`, "value": "x"}), scimType: "invalidPath"},
		{body: patchPayload(map[string]any{"op": "replace", "path": `members[value ne "x"]`, "value": "x"}), scimType: "invalidPath"},
		{body: patchPayload(map[string]any{"op": "replace", "path": "unknown", "value": "x"}), scimType: "invalidPath"},
		{body: patchPayload(map[string]any{"op": "replace", "path": "displayName", "value": ""}), scimType: "invalidValue"},
		{body: patchPayload(map[string]any{"op": "remove", "path": "displayName"}), scimType: "invalidValue"},
		{body: patchPayload(map[string]any{"op": "bad", "path": "displayName", "value": "x"}), scimType: "invalidSyntax"},
		{body: map[string]any{"schemas": []string{patchOpURI}, "Operations": map[string]any{}}, scimType: "invalidSyntax"},
	} {
		rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, tc.body)
		assertError(t, rec, http.StatusBadRequest, tc.scimType)
	}
	env.store.mu.Lock()
	if env.store.upsertGroupCalls != groupCallsBefore {
		t.Fatalf("rejected group patches called store: %d -> %d", groupCallsBefore, env.store.upsertGroupCalls)
	}
	env.store.mu.Unlock()

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/scg_missing", token, patchPayload(
		map[string]any{"op": "replace", "path": "displayName", "value": "Missing"},
	))
	assertError(t, rec, http.StatusNotFound, "notFound")

	groupsQuery := url.Values{}
	groupsQuery.Set("filter", `displayName eq "PLATFORM"`)
	rec = env.do(http.MethodGet, "/scim/v2/Groups?"+groupsQuery.Encode(), token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("group filter list status = %d body=%s", rec.Code, rec.Body.String())
	}
	groupList := decodeBodyMap(t, rec)
	if groupList["totalResults"] != float64(1) {
		t.Fatalf("group filtered total = %v, want 1", groupList["totalResults"])
	}
	if env.store.lastGroupFilter.DisplayName != "PLATFORM" || !env.store.lastGroupFilter.HasLimit || env.store.lastGroupFilter.Limit != 100 {
		t.Fatalf("group store filter = %+v", env.store.lastGroupFilter)
	}
	groupsQuery = url.Values{}
	groupsQuery.Set("filter", `userName eq "x"`)
	rec = env.do(http.MethodGet, "/scim/v2/Groups?"+groupsQuery.Encode(), token, nil)
	assertError(t, rec, http.StatusBadRequest, "invalidFilter")
	rec = env.do(http.MethodGet, "/scim/v2/Groups?count=0", token, nil)
	if rec.Code != http.StatusOK || decodeBodyMap(t, rec)["totalResults"] != float64(1) || decodeBodyMap(t, rec)["itemsPerPage"] != float64(0) {
		t.Fatalf("group count=0 response = %d %s", rec.Code, rec.Body.String())
	}

	rec = env.do(http.MethodDelete, "/scim/v2/Groups/"+groupID, token, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete group status = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/scim/v2/Groups/"+groupID, token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodDelete, "/scim/v2/Groups/"+groupID, token, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")

	owners := env.createGroup(token, "Owners", "owners-ext")
	ownersID := owners["id"].(string)
	env.store.mu.Lock()
	env.store.forbidGs["Owners"] = true
	env.store.mu.Unlock()
	rec = env.do(http.MethodDelete, "/scim/v2/Groups/"+ownersID, token, nil)
	assertError(t, rec, http.StatusConflict, "mutability")
}

func memberIDsOf(t *testing.T, group map[string]any) []string {
	t.Helper()
	members, _ := group["members"].([]any)
	out := make([]string, 0, len(members))
	for _, item := range members {
		obj, _ := item.(map[string]any)
		value, _ := obj["value"].(string)
		out = append(out, value)
	}
	return out
}

func TestPutGroupCASConflict(t *testing.T) {
	env := newTestEnv(t)
	token, _ := env.issueToken("ws_group_cas", "okta")
	u1 := env.createUser(token, "cas1@example.com", "cas1", "Cas One", "cas1@example.com", nil)["id"].(string)
	group := env.createGroup(token, "CAS Group", "cas-ext", u1)
	groupID := group["id"].(string)
	put := map[string]any{
		"schemas":     []string{groupSchemaURI},
		"displayName": "CAS Group Updated",
		"externalId":  "cas-ext",
		"members":     []map[string]any{{"value": u1}},
	}
	rec := env.do(http.MethodPut, "/scim/v2/Groups/"+groupID, token, put)
	if rec.Code != http.StatusOK {
		t.Fatalf("put group status = %d body=%s", rec.Code, rec.Body.String())
	}
	g := env.store.lastGroupUpsert
	if g.IsCreate || g.ExpectedUpdatedAt == nil || !g.ExpectedUpdatedAt.Equal(env.now) {
		t.Fatalf("put group ExpectedUpdatedAt = %v, want %v", g.ExpectedUpdatedAt, env.now)
	}
	env.store.mu.Lock()
	env.store.concurrentGroupUpdate = true
	env.store.mu.Unlock()
	rec = env.do(http.MethodPut, "/scim/v2/Groups/"+groupID, token, map[string]any{
		"schemas":     []string{groupSchemaURI},
		"displayName": "CAS Group Stale",
		"externalId":  "cas-ext",
		"members":     []map[string]any{{"value": u1}},
	})
	assertError(t, rec, http.StatusConflict, "uniqueness")
	env.store.mu.Lock()
	consumed := !env.store.concurrentGroupUpdate
	env.store.mu.Unlock()
	if !consumed {
		t.Fatal("concurrent group update hook was not exercised")
	}
}

func TestWorkspaceIsolation(t *testing.T) {
	env := newTestEnv(t)
	tokenA, _ := env.issueToken("ws_a", "tenant-a")
	tokenB, _ := env.issueToken("ws_b", "tenant-b")

	userA := env.createUser(tokenA, "shared@example.com", "ext-shared", "Shared", "shared@example.com", nil)
	userAID := userA["id"].(string)
	groupA := env.createGroup(tokenA, "Shared Group", "grp-shared", userAID)
	groupAID := groupA["id"].(string)

	rec := env.do(http.MethodGet, "/scim/v2/Users/"+userAID, tokenB, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodGet, "/scim/v2/Users", tokenB, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B list status = %d", rec.Code)
	}
	body := decodeBodyMap(t, rec)
	if body["totalResults"] != float64(0) {
		t.Fatalf("tenant B sees users: %v", body)
	}
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userAID, tokenB, map[string]any{"userName": "hijack@example.com"})
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userAID, tokenB, patchPayload(
		map[string]any{"op": "replace", "path": "active", "value": false},
	))
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodDelete, "/scim/v2/Users/"+userAID, tokenB, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	if env.store.delUserCalls != 0 {
		t.Fatalf("tenant B delete calls = %d, want 0", env.store.delUserCalls)
	}
	rec = env.do(http.MethodGet, "/scim/v2/Groups/"+groupAID, tokenB, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	rec = env.do(http.MethodGet, "/scim/v2/Groups", tokenB, nil)
	if rec.Code != http.StatusOK || decodeBodyMap(t, rec)["totalResults"] != float64(0) {
		t.Fatalf("tenant B group list = %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodDelete, "/scim/v2/Groups/"+groupAID, tokenB, nil)
	assertError(t, rec, http.StatusNotFound, "notFound")
	if env.store.delGroupCalls != 0 {
		t.Fatalf("tenant B group delete calls = %d, want 0", env.store.delGroupCalls)
	}

	userB := env.createUser(tokenB, "shared@example.com", "ext-shared", "Shared B", "shared@example.com", nil)
	userBID := userB["id"].(string)
	if userBID == userAID {
		t.Fatalf("cross-workspace user id collision: %s", userAID)
	}
	rec = env.do(http.MethodGet, "/scim/v2/Users/"+userAID, tokenA, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant A user disappeared status = %d", rec.Code)
	}
	rec = env.do(http.MethodGet, "/scim/v2/Users", tokenA, nil)
	if decodeBodyMap(t, rec)["totalResults"] != float64(1) {
		t.Fatalf("tenant A total = %v, want 1", decodeBodyMap(t, rec)["totalResults"])
	}
}

func TestRequestLimitsAndContentTypes(t *testing.T) {
	env := newTestEnv(t)
	token, _ := env.issueToken("ws_limits", "idp")

	rec := env.doWithContentType(http.MethodPost, "/scim/v2/Users", token, "text/plain", `{"userName":"x@example.com"}`)
	assertError(t, rec, http.StatusUnsupportedMediaType, "")

	rec = env.doWithContentType(http.MethodPost, "/scim/v2/Users", token, "application/json", `{"userName":"json@example.com"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("application/json create status = %d body=%s", rec.Code, rec.Body.String())
	}
	decodeBodyMap(t, rec)

	rec = env.doWithContentType(http.MethodPost, "/scim/v2/Users", token, "application/scim+json; charset=utf-8", `{"userName":"scim@example.com"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("scim+json create status = %d body=%s", rec.Code, rec.Body.String())
	}
	decodeBodyMap(t, rec)

	large := `{"userName":"` + strings.Repeat("a", maxBodyBytes) + `"}`
	rec = env.do(http.MethodPost, "/scim/v2/Users", token, large)
	assertError(t, rec, http.StatusRequestEntityTooLarge, "")

	rec = env.do(http.MethodPost, "/scim/v2/Users", token, `[]`)
	assertError(t, rec, http.StatusBadRequest, "invalidSyntax")
	rec = env.do(http.MethodPost, "/scim/v2/Users", token, `null`)
	assertError(t, rec, http.StatusBadRequest, "invalidSyntax")

	req := httptest.NewRequest(http.MethodGet, "/scim/v2/Users/unknown", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	mux := http.NewServeMux()
	env.handler.RegisterRoutes(mux)
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("mux route status = %d, want 404", rr.Code)
	}
}

func TestSCIMPatchPartialFieldsExplicitRemovalAndReprovision(t *testing.T) {
	env := newTestEnv(t)
	token, _ := env.issueToken("ws_patch_params", "okta")

	created := env.createUser(token, "alice@example.com", "ext-alice", "Alice", "alice@example.com", nil)
	userID := created["id"].(string)
	createParams := env.store.lastUserUpsert
	if !createParams.IsCreate || createParams.IsPatch {
		t.Fatalf("create params flags = %+v", createParams)
	}
	if createParams.UserID != "" {
		t.Fatalf("create UserID = %q, want empty so store resolves existing user", createParams.UserID)
	}
	if !strings.HasPrefix(createParams.SCIMUserID, "scu_") || createParams.SCIMUserID != userID {
		t.Fatalf("create SCIMUserID = %q, response id = %q", createParams.SCIMUserID, userID)
	}

	rec := env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "replace", "path": "displayName", "value": "Alice New"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("partial patch user status = %d body=%s", rec.Code, rec.Body.String())
	}
	p := env.store.lastUserUpsert
	if !p.IsPatch || p.IsCreate {
		t.Fatalf("user patch flags = %+v", p)
	}
	if p.ExpectedUpdatedAt == nil || !p.ExpectedUpdatedAt.Equal(env.now) {
		t.Fatalf("user patch ExpectedUpdatedAt = %v, want %v", p.ExpectedUpdatedAt, env.now)
	}
	if p.DisplayNameSet == nil || *p.DisplayNameSet != "Alice New" {
		t.Fatalf("user patch DisplayNameSet = %v", p.DisplayNameSet)
	}
	if p.ActiveSet != nil || p.UserNameSet != nil || p.ExternalIDSet != nil || p.EmailSet != nil {
		t.Fatalf("user patch sent unmodified setters: %+v", p)
	}
	if p.Active || p.UserName != "" || p.Email != "" || p.DisplayName != "" || p.ExternalID != "" {
		t.Fatalf("user patch echoed stale plain fields: %+v", p)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "remove", "path": "displayName"},
		map[string]any{"op": "remove", "path": "externalId"},
		map[string]any{"op": "remove", "path": "emails"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("remove patch user status = %d body=%s", rec.Code, rec.Body.String())
	}
	p = env.store.lastUserUpsert
	if p.ActiveSet != nil || p.UserNameSet != nil {
		t.Fatalf("remove patch sent unmodified setters: %+v", p)
	}
	if p.DisplayNameSet == nil || *p.DisplayNameSet != "" {
		t.Fatalf("displayName removal pointer = %v, want empty string", p.DisplayNameSet)
	}
	if p.ExternalIDSet == nil || *p.ExternalIDSet != "" {
		t.Fatalf("externalId removal pointer = %v, want empty string", p.ExternalIDSet)
	}
	if p.EmailSet == nil || *p.EmailSet != "" {
		t.Fatalf("emails removal pointer = %v, want empty string", p.EmailSet)
	}
	body := decodeBodyMap(t, rec)
	if body["displayName"] != nil || body["externalId"] != nil || body["emails"] != nil {
		t.Fatalf("removed user attributes still returned: %v", body)
	}

	u2 := env.createUser(token, "bob@example.com", "ext-bob", "Bob", "bob@example.com", nil)["id"].(string)
	u3 := env.createUser(token, "carol@example.com", "ext-carol", "Carol", "carol@example.com", nil)["id"].(string)
	group := env.createGroup(token, "Engineers", "g-ext", u2)
	groupID := group["id"].(string)

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "replace", "path": "displayName", "value": "Platform"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("partial patch group status = %d body=%s", rec.Code, rec.Body.String())
	}
	g := env.store.lastGroupUpsert
	if !g.IsPatch || g.IsCreate || g.ExpectedUpdatedAt == nil || !g.ExpectedUpdatedAt.Equal(env.now) {
		t.Fatalf("group patch params = %+v", g)
	}
	if g.DisplayNameSet == nil || *g.DisplayNameSet != "Platform" {
		t.Fatalf("group patch DisplayNameSet = %v", g.DisplayNameSet)
	}
	if g.ExternalIDSet != nil || g.ReplaceMembers || len(g.MemberIDs) != 0 || len(g.AddMemberIDs) != 0 || len(g.RemoveMemberIDs) != 0 {
		t.Fatalf("group patch sent unmodified fields: %+v", g)
	}
	if g.DisplayName != "" || g.ExternalID != "" {
		t.Fatalf("group patch echoed stale plain fields: %+v", g)
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "remove", "path": "externalId"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("remove group externalId status = %d body=%s", rec.Code, rec.Body.String())
	}
	g = env.store.lastGroupUpsert
	if g.DisplayNameSet != nil || g.ExternalIDSet == nil || *g.ExternalIDSet != "" {
		t.Fatalf("group externalId removal params = %+v", g)
	}
	if g.ReplaceMembers || len(g.MemberIDs) != 0 || len(g.AddMemberIDs) != 0 || len(g.RemoveMemberIDs) != 0 {
		t.Fatalf("group externalId removal touched members: %+v", g)
	}
	if decodeBodyMap(t, rec)["externalId"] != nil {
		t.Fatal("removed group externalId still returned")
	}

	rec = env.do(http.MethodPatch, "/scim/v2/Groups/"+groupID, token, patchPayload(
		map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": u3}}},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("add group member status = %d body=%s", rec.Code, rec.Body.String())
	}
	g = env.store.lastGroupUpsert
	if g.DisplayNameSet != nil || g.ExternalIDSet != nil || g.ReplaceMembers {
		t.Fatalf("group member add sent unrelated setters: %+v", g)
	}
	if len(g.AddMemberIDs) != 1 || g.AddMemberIDs[0] != u3 || len(g.RemoveMemberIDs) != 0 {
		t.Fatalf("group member add lists = add:%v remove:%v", g.AddMemberIDs, g.RemoveMemberIDs)
	}

	env.store.mu.Lock()
	env.store.forceUserConflict = true
	env.store.mu.Unlock()
	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "replace", "path": "active", "value": false},
	))
	assertError(t, rec, http.StatusConflict, "uniqueness")
	env.store.mu.Lock()
	env.store.forceUserConflict = false
	env.store.mu.Unlock()

	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{
		"userName": "alice@example.com", "displayName": "Put Omitted Active",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put omitted active status = %d body=%s", rec.Code, rec.Body.String())
	}
	p = env.store.lastUserUpsert
	if p.IsCreate || p.IsPatch || p.ExpectedUpdatedAt == nil || !p.ExpectedUpdatedAt.Equal(env.now) {
		t.Fatalf("put CAS params = %+v", p)
	}
	if p.ActiveSet != nil {
		t.Fatalf("put omitted active ActiveSet = %v, want nil", *p.ActiveSet)
	}
	if decodeBodyMap(t, rec)["active"] != true {
		t.Fatal("put omitted active did not preserve live active state")
	}
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{
		"userName": "alice@example.com", "displayName": "Put Deactivated", "active": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put deactivate status = %d body=%s", rec.Code, rec.Body.String())
	}
	p = env.store.lastUserUpsert
	if p.ActiveSet == nil || *p.ActiveSet != false {
		t.Fatalf("put active false ActiveSet = %v", p.ActiveSet)
	}
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{
		"userName": "alice@example.com", "displayName": "Put Omitted After Deactivate",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put omitted active status = %d body=%s", rec.Code, rec.Body.String())
	}
	p = env.store.lastUserUpsert
	if p.ActiveSet != nil {
		t.Fatalf("put omitted active ActiveSet = %v, want nil", *p.ActiveSet)
	}
	if decodeBodyMap(t, rec)["active"] != false {
		t.Fatal("put omitted active undid live deactivation")
	}
	env.store.mu.Lock()
	env.store.forceUserConflict = true
	env.store.mu.Unlock()
	rec = env.do(http.MethodPut, "/scim/v2/Users/"+userID, token, map[string]any{
		"userName": "alice@example.com", "displayName": "Put Conflict",
	})
	assertError(t, rec, http.StatusConflict, "uniqueness")
	env.store.mu.Lock()
	env.store.forceUserConflict = false
	env.store.mu.Unlock()

	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "replace", "path": "active", "value": nil},
	))
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "remove", "path": "active"},
	))
	assertError(t, rec, http.StatusBadRequest, "invalidValue")
	for _, selector := range []string{
		`emails[bogus].value`,
		`emails[type eq "home"].value`,
		`emails[type ne "work"].value`,
		`emails[type eq ]`,
		`emails[primary eq true].bogus`,
	} {
		rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
			map[string]any{"op": "replace", "path": selector, "value": "bad@example.com"},
		))
		assertError(t, rec, http.StatusBadRequest, "invalidPath")
	}
	rec = env.do(http.MethodPatch, "/scim/v2/Users/"+userID, token, patchPayload(
		map[string]any{"op": "replace", "path": `emails[primary eq true].value`, "value": "primary@example.com"},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("patch primary email selector status = %d body=%s", rec.Code, rec.Body.String())
	}
	patchedEmails, _ := decodeBodyMap(t, rec)["emails"].([]any)
	if len(patchedEmails) != 1 || patchedEmails[0].(map[string]any)["value"] != "primary@example.com" {
		t.Fatalf("patch primary email selector emails = %v", patchedEmails)
	}

	rec = env.do(http.MethodDelete, "/scim/v2/Users/"+userID, token, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete user before reprovision status = %d body=%s", rec.Code, rec.Body.String())
	}
	reprovisioned := env.createUser(token, "alice@example.com", "ext-alice", "Alice Again", "alice@example.com", nil)
	reproParams := env.store.lastUserUpsert
	if reproParams.UserID != "" || !reproParams.IsCreate {
		t.Fatalf("reprovision create params = %+v", reproParams)
	}
	if !strings.HasPrefix(reproParams.SCIMUserID, "scu_") || reproParams.SCIMUserID == userID {
		t.Fatalf("reprovision SCIMUserID = %q, old = %q", reproParams.SCIMUserID, userID)
	}
	if reprovisioned["id"] != reproParams.SCIMUserID {
		t.Fatalf("reprovision response id = %v, params id = %q", reprovisioned["id"], reproParams.SCIMUserID)
	}
}
