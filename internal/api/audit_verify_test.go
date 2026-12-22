package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func auditVerifyRequest(t *testing.T, env *testEnv, path, token string) (int, models.AuditVerifyResult) {
	t.Helper()
	resp, raw := env.rawRequest(http.MethodGet, path, nil, token)
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, models.AuditVerifyResult{}
	}
	var out models.AuditVerifyResult
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode audit verify response: %v: %s", err, string(raw))
	}
	return resp.StatusCode, out
}

func TestAuditVerifyRequiresLogsReadAndChainsRESTWrites(t *testing.T) {
	env := newLogTestEnv(t)
	env.setupAdmin()

	deniedKey := v09CreateScopedKey(t, env.testEnv, "verify-denied", []string{models.PermFindingsRead})
	status, _ := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", deniedKey)
	if status != http.StatusForbidden {
		t.Fatalf("audit verify without logs:read status = %d, want 403", status)
	}

	logsKey := v09CreateScopedKey(t, env.testEnv, "verify-reader", []string{models.PermLogsRead})
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"default_triage_prompt": "verify audit chain",
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]string{
		"name": "Audit Verify Team",
		"slug": "audit-verify",
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	status, res := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", logsKey)
	if status != http.StatusOK {
		t.Fatalf("audit verify status = %d, want 200", status)
	}
	if !res.Valid || res.Status != models.AuditVerifyStatusValid || len(res.Issues) != 0 {
		t.Fatalf("audit verify result = %+v", res)
	}
	if res.VerifiedCount < 1 || res.Checkpoint.Seq < 1 {
		t.Fatalf("audit verify counts = %+v", res)
	}
	if res.WorkspaceID != models.DefaultWorkspaceID || res.Checkpoint.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("audit verify workspace = %+v", res)
	}
	if res.HeadSeq != res.Checkpoint.Seq || len(res.Checkpoint.HeadHash) != 64 {
		t.Fatalf("audit verify checkpoint = %+v", res)
	}
	if res.LogDriver != logstore.DriverParquet {
		t.Fatalf("audit verify log driver = %q", res.LogDriver)
	}

	var audit models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	seen := map[string]bool{}
	for _, event := range audit.Events {
		seen[event.Category] = true
	}
	for _, action := range []string{"policy.update", "workspace.create"} {
		if !seen[action] {
			t.Fatalf("audit log missing %q event: %+v", action, audit.Events)
		}
	}

	db, err := sql.Open("sqlite", env.dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	var total, withPayload int
	if err := db.QueryRow(`SELECT COUNT(*) FROM delivery_outbox WHERE kind = 'audit'`).Scan(&total); err != nil {
		t.Fatalf("count audit outbox: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM delivery_outbox WHERE kind = 'audit' AND payload_json != ''`).Scan(&withPayload); err != nil {
		t.Fatalf("count audit outbox payloads: %v", err)
	}
	if total == 0 || withPayload != 0 {
		t.Fatalf("audit outbox rows = %d, rows with payload_json = %d", total, withPayload)
	}
}

func TestAuditVerifyCheckpointsAndWorkspaceScoping(t *testing.T) {
	env := newLogTestEnv(t)
	env.setupAdmin()

	wsB := env.createWorkspace(t, "Team B", "teamb")
	logsKey := v09CreateScopedKey(t, env.testEnv, "verify-reader", []string{models.PermLogsRead})
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"cert_warn_days": 14}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	status, base := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", logsKey)
	if status != http.StatusOK || !base.Valid || base.Checkpoint.Seq < 1 {
		t.Fatalf("base verify status=%d result=%+v", status, base)
	}
	cp := base.Checkpoint

	for _, path := range []string{
		"/api/v1/audit/verify?checkpoint=" + cp.HeadHash + "&checkpoint_seq=0",
		"/api/v1/audit/verify?checkpoint=bad",
		"/api/v1/audit/verify?checkpoint_seq=1",
		"/api/v1/audit/verify?checkpoint_hash=" + cp.HeadHash,
		"/api/v1/audit/verify?checkpoint=" + fmt.Sprintf("%d:%s", cp.Seq, cp.HeadHash) + "&checkpoint_hash=" + cp.HeadHash,
	} {
		resp := env.request(http.MethodGet, path, nil, logsKey, nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}

	for _, path := range []string{
		fmt.Sprintf("/api/v1/audit/verify?checkpoint=%d:%s", cp.Seq, cp.HeadHash),
		fmt.Sprintf("/api/v1/audit/verify?checkpoint=%s:%d:%s", cp.WorkspaceID, cp.Seq, cp.HeadHash),
		fmt.Sprintf("/api/v1/audit/verify?checkpoint_seq=%d&checkpoint_hash=%s", cp.Seq, cp.HeadHash),
	} {
		status, res := auditVerifyRequest(t, env.testEnv, path, logsKey)
		if status != http.StatusOK || !res.Valid || res.CheckpointVerified == nil || !*res.CheckpointVerified {
			t.Fatalf("checkpoint verify %s status=%d result=%+v", path, status, res)
		}
	}

	badHash := strings.Repeat("0", 64)
	if badHash == cp.HeadHash {
		badHash = strings.Repeat("1", 64)
	}
	status, res := auditVerifyRequest(t, env.testEnv, fmt.Sprintf("/api/v1/audit/verify?checkpoint=%d:%s", cp.Seq, badHash), logsKey)
	if status != http.StatusOK || res.Valid || res.Status != models.AuditVerifyStatusTampered || res.CheckpointVerified == nil || *res.CheckpointVerified {
		t.Fatalf("mismatched checkpoint status=%d result=%+v", status, res)
	}
	if len(res.Issues) == 0 || res.Issues[0].Kind != "checkpoint_hash_mismatch" {
		t.Fatalf("mismatched checkpoint issues = %+v", res.Issues)
	}

	status, res = auditVerifyRequest(t, env.testEnv, fmt.Sprintf("/api/v1/audit/verify?checkpoint=%d:%s", cp.Seq+50, cp.HeadHash), logsKey)
	if status != http.StatusOK || res.Valid || res.Status != models.AuditVerifyStatusTampered || res.CheckpointVerified == nil || *res.CheckpointVerified {
		t.Fatalf("truncated checkpoint status=%d result=%+v", status, res)
	}
	foundTruncated := false
	for _, issue := range res.Issues {
		if issue.Kind == "checkpoint_truncated" {
			foundTruncated = true
		}
	}
	if !foundTruncated {
		t.Fatalf("truncated checkpoint issues = %+v", res.Issues)
	}

	var wsBKey struct {
		RawKey string `json:"raw_key"`
	}
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "verify-ws-b",
		"scopes": []string{models.PermLogsRead},
	}, "", wsB, &wsBKey)
	requireStatus(t, resp, http.StatusCreated)
	status, other := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", wsBKey.RawKey)
	if status != http.StatusOK || !other.Valid {
		t.Fatalf("workspace B verify status=%d result=%+v", status, other)
	}
	if other.WorkspaceID != wsB || other.HeadSeq != 1 || other.VerifiedCount != 1 || other.Checkpoint.Seq != 1 {
		t.Fatalf("workspace B verify should only include its own event: %+v", other)
	}
	if other.Checkpoint.HeadHash == cp.HeadHash || other.HeadSeq == base.HeadSeq {
		t.Fatalf("workspace B verification shares workspace A chain: other=%+v base=%+v", other, base)
	}
	status, crossed := auditVerifyRequest(t, env.testEnv, fmt.Sprintf("/api/v1/audit/verify?checkpoint=%s:%d:%s", cp.WorkspaceID, cp.Seq, cp.HeadHash), wsBKey.RawKey)
	if status != http.StatusOK || crossed.Valid || crossed.Status != models.AuditVerifyStatusTampered || crossed.CheckpointVerified == nil || *crossed.CheckpointVerified {
		t.Fatalf("cross-workspace checkpoint status=%d result=%+v", status, crossed)
	}
	foundWorkspaceMismatch := false
	for _, issue := range crossed.Issues {
		if issue.Kind == "checkpoint_workspace_mismatch" {
			foundWorkspaceMismatch = true
		}
	}
	if !foundWorkspaceMismatch {
		t.Fatalf("cross-workspace checkpoint issues = %+v", crossed.Issues)
	}
}

func newAuditVerifyEnvWithLogDir(t *testing.T) (*testEnv, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "vulnfrog.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logDir := t.TempDir()
	logStore, err := logstore.NewParquetStore(logDir)
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	t.Cleanup(func() { _ = logStore.Close() })

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		Alerts:             alerts.NewRouter(st, nil),
		BaseURL:            "http://hub.test",
		LogStore:           logStore,
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st}, logDir
}

type auditVerifyParquetRow struct {
	ID          string `parquet:"id"`
	WorkspaceID string `parquet:"workspace_id"`
	HostID      string `parquet:"host_id"`
	Hostname    string `parquet:"hostname"`
	Timestamp   int64  `parquet:"timestamp"`
	Source      string `parquet:"source"`
	Category    string `parquet:"category"`
	Severity    string `parquet:"severity"`
	Actor       string `parquet:"actor"`
	SrcIP       string `parquet:"src_ip"`
	Process     string `parquet:"process"`
	Message     string `parquet:"message"`
	FieldsJSON  string `parquet:"fields_json"`
}

func rewriteAuditVerifyParquet(t *testing.T, logDir string, mutate func(*auditVerifyParquetRow)) {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(logDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".parquet") || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		t.Fatalf("walk parquet dir: %v", err)
	}
	if len(paths) == 0 {
		t.Fatalf("no parquet files under %s", logDir)
	}
	for _, path := range paths {
		rows, err := parquet.ReadFile[auditVerifyParquetRow](path)
		if err != nil {
			t.Fatalf("read parquet %s: %v", path, err)
		}
		for i := range rows {
			mutate(&rows[i])
		}
		var buf bytes.Buffer
		writer := parquet.NewGenericWriter[auditVerifyParquetRow](&buf, parquet.Compression(&parquet.Zstd))
		if len(rows) > 0 {
			if _, err := writer.Write(rows); err != nil {
				t.Fatalf("write parquet rows: %v", err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("close parquet writer: %v", err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".rewrite-*.parquet")
		if err != nil {
			t.Fatalf("create temp parquet: %v", err)
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(buf.Bytes()); err != nil {
			tmp.Close()
			os.Remove(tmpName)
			t.Fatalf("write temp parquet: %v", err)
		}
		if err := tmp.Close(); err != nil {
			os.Remove(tmpName)
			t.Fatalf("close temp parquet: %v", err)
		}
		if err := os.Rename(tmpName, path); err != nil {
			os.Remove(tmpName)
			t.Fatalf("rename parquet: %v", err)
		}
	}
}

func TestAuditVerifyDetectsTamperedParquetEvent(t *testing.T) {
	env, logDir := newAuditVerifyEnvWithLogDir(t)
	env.setupAdmin()
	logsKey := v09CreateScopedKey(t, env, "verify-reader", []string{models.PermLogsRead})
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"cert_warn_days": 21}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	status, clean := auditVerifyRequest(t, env, "/api/v1/audit/verify", logsKey)
	if status != http.StatusOK || !clean.Valid || clean.VerifiedCount < 1 {
		t.Fatalf("clean verify status=%d result=%+v", status, clean)
	}

	tamperedOne := false
	rewriteAuditVerifyParquet(t, logDir, func(row *auditVerifyParquetRow) {
		if row.Source == "audit" && !tamperedOne && row.Category == "policy.update" {
			row.Message = "tampered audit message " + strings.Repeat("x", 64)
			tamperedOne = true
		}
	})
	if !tamperedOne {
		t.Fatal("no audit parquet row was tampered")
	}

	status, res := auditVerifyRequest(t, env, "/api/v1/audit/verify", logsKey)
	if status != http.StatusOK || res.Valid || res.Status != models.AuditVerifyStatusTampered {
		t.Fatalf("tampered verify status=%d result=%+v", status, res)
	}
	found := false
	for _, issue := range res.Issues {
		if issue.Kind == "payload_hash_mismatch" {
			found = true
		}
	}
	if !found {
		t.Fatalf("tampered verify issues = %+v", res.Issues)
	}
}

func TestDeleteDefaultWorkspaceAuditsOnSurvivingWorkspace(t *testing.T) {
	env := newLogTestEnv(t)
	env.setupAdmin()
	wsB := env.createWorkspace(t, "Team B", "teamb")

	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "delete-verify-ws-b",
		"scopes": []string{models.PermLogsRead},
	}, "", wsB, &keyResp)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.request(http.MethodDelete, "/api/v1/workspaces/"+models.DefaultWorkspaceID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	status, res := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", keyResp.RawKey)
	if status != http.StatusOK || !res.Valid || res.Status != models.AuditVerifyStatusValid || len(res.Issues) != 0 {
		t.Fatalf("surviving workspace verify status=%d result=%+v", status, res)
	}
	if res.WorkspaceID != wsB || res.VerifiedCount < 1 {
		t.Fatalf("surviving workspace verify counts = %+v", res)
	}
	q, err := env.logStore.Query(context.Background(), wsB, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query surviving workspace audit: %v", err)
	}
	foundDelete := false
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("workspace.delete audit event not recorded on surviving workspace: %+v", q.Events)
	}
}

func TestAPIKeyDeleteOwnWorkspaceAuditsOnSurvivingWorkspace(t *testing.T) {
	env := newLogTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")

	var keyResp struct {
		RawKey string        `json:"raw_key"`
		APIKey models.APIKey `json:"api_key"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "ws-a-admin",
		"scopes": []string{"admin"},
	}, "", wsA, &keyResp)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(&http.Client{}, http.MethodDelete, "/api/v1/workspaces/"+wsA, nil, keyResp.RawKey, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if _, err := env.store.GetWorkspace(context.Background(), wsA); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetWorkspace(%s) after delete err = %v, want ErrNotFound", wsA, err)
	}

	status, res := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", "")
	if status != http.StatusOK || !res.Valid || res.Status != models.AuditVerifyStatusValid || len(res.Issues) != 0 || res.VerifiedCount < 1 {
		t.Fatalf("surviving workspace verify status=%d result=%+v", status, res)
	}

	q, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query surviving workspace audit: %v", err)
	}
	wantResourceID := opaqueTestWorkspaceID(wsA)
	found := false
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" {
			if ev.Actor != keyResp.APIKey.ID || ev.Actor == "ws-a-admin" || ev.Actor == "admin@example.com" {
				t.Fatalf("workspace.delete actor = %q, want opaque API key id %q", ev.Actor, keyResp.APIKey.ID)
			}
			if ev.Fields["resource_id"] != wantResourceID || ev.Fields["resource_id"] == wsA || strings.Contains(ev.Fields["resource_id"], "teama") {
				t.Fatalf("workspace.delete resource_id = %q, want opaque %q", ev.Fields["resource_id"], wantResourceID)
			}
			if ev.Fields["actor_type"] != "api_key" || ev.Fields["actor_id"] != keyResp.APIKey.ID || ev.Fields["outcome"] != "success" {
				t.Fatalf("workspace.delete audit fields = %+v", ev.Fields)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("workspace.delete audit event missing for API key delete: %+v", q.Events)
	}
}

func TestSingleMembershipUserDeleteWorkspaceAuditsOnSurvivingWorkspace(t *testing.T) {
	env := newLogTestEnv(t)
	env.setupAdmin()
	wsSolo := env.createWorkspace(t, "Team Solo", "solo")
	soloClient, soloUserID := env.createWorkspaceUser(t, wsSolo, "solo@example.com", models.SystemRoleOwner, "solopassword")

	resp := env.wsRequest(soloClient, http.MethodDelete, "/api/v1/workspaces/"+wsSolo, nil, "", "", nil)
	requireStatus(t, resp, http.StatusOK)
	if _, err := env.store.GetWorkspace(context.Background(), wsSolo); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetWorkspace(%s) after delete err = %v, want ErrNotFound", wsSolo, err)
	}

	var res models.AuditVerifyResult
	resp = env.request(http.MethodGet, "/api/v1/audit/verify", nil, "", &res)
	requireStatus(t, resp, http.StatusOK)
	if !res.Valid || res.Status != models.AuditVerifyStatusValid || len(res.Issues) != 0 {
		t.Fatalf("surviving workspace verify result = %+v", res)
	}

	q, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query surviving workspace audit: %v", err)
	}
	wantResourceID := opaqueTestWorkspaceID(wsSolo)
	found := false
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" {
			if ev.Actor != soloUserID || ev.Actor == "solo@example.com" {
				t.Fatalf("workspace.delete actor = %q, want opaque user id %q", ev.Actor, soloUserID)
			}
			if ev.Fields["resource_id"] != wantResourceID || ev.Fields["resource_id"] == wsSolo || strings.Contains(ev.Fields["resource_id"], "solo") {
				t.Fatalf("workspace.delete resource_id = %q, want opaque %q", ev.Fields["resource_id"], wantResourceID)
			}
			if ev.Fields["actor_type"] != "user" || ev.Fields["actor_id"] != soloUserID || ev.Fields["outcome"] != "success" {
				t.Fatalf("workspace.delete audit fields = %+v", ev.Fields)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("workspace.delete audit event missing for single-membership user delete: %+v", q.Events)
	}
}

func TestDeleteLastWorkspaceStillRejectedBeforeMutation(t *testing.T) {
	env := newLogTestEnv(t)
	env.setupAdmin()

	resp := env.request(http.MethodDelete, "/api/v1/workspaces/"+models.DefaultWorkspaceID, nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	if _, err := env.store.GetWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("last workspace was mutated: %v", err)
	}
	q, err := env.logStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" {
			t.Fatalf("rejected last-workspace delete recorded audit event: %+v", ev)
		}
	}
}

type auditDeleteFaultStore struct {
	store.Store
	getWorkspaceErrFor    string
	getWorkspaceErr       error
	listUserWorkspacesErr error
	listWorkspacesErr     error
	deleteCalls           atomic.Int64
	deleteWithAuditCalls  atomic.Int64
	deleteWithAuditHook   func(ctx context.Context, workspaceID string, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error)
}

func (s *auditDeleteFaultStore) GetWorkspace(ctx context.Context, workspaceID string) (*models.Workspace, error) {
	if s.getWorkspaceErr != nil && (s.getWorkspaceErrFor == "" || workspaceID == s.getWorkspaceErrFor) {
		return nil, s.getWorkspaceErr
	}
	return s.Store.GetWorkspace(ctx, workspaceID)
}

func (s *auditDeleteFaultStore) ListUserWorkspaces(ctx context.Context, userID string) ([]models.WorkspaceSummary, error) {
	if s.listUserWorkspacesErr != nil {
		return nil, s.listUserWorkspacesErr
	}
	return s.Store.ListUserWorkspaces(ctx, userID)
}

func (s *auditDeleteFaultStore) ListWorkspaces(ctx context.Context) ([]models.Workspace, error) {
	if s.listWorkspacesErr != nil {
		return nil, s.listWorkspacesErr
	}
	return s.Store.ListWorkspaces(ctx)
}

func (s *auditDeleteFaultStore) DeleteWorkspace(ctx context.Context, workspaceID string) error {
	s.deleteCalls.Add(1)
	return s.Store.DeleteWorkspace(ctx, workspaceID)
}

func (s *auditDeleteFaultStore) DeleteWorkspaceWithAudit(ctx context.Context, workspaceID string, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	s.deleteWithAuditCalls.Add(1)
	if s.deleteWithAuditHook != nil {
		return s.deleteWithAuditHook(ctx, workspaceID, params)
	}
	return s.Store.DeleteWorkspaceWithAudit(ctx, workspaceID, params)
}

func newAuditFaultEnv(t *testing.T, logs logstore.LogStore) (*testEnv, *api.Server, *auditDeleteFaultStore, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "vulnfrog.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	wrapped := &auditDeleteFaultStore{Store: st}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:                wrapped,
		Auth:                 a,
		Analyzer:             analyzer.New(nil),
		Alerts:               alerts.NewRouter(st, nil),
		BaseURL:              "http://hub.test",
		LogStore:             logs,
		DisableRateLimit:     true,
		DisableOutboxWorkers: true,
		OutboxRetryBackoff:   time.Millisecond,
		AllowHTTPBootstrap:   true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st}
	env.setupAdmin()
	return env, server, wrapped, dbPath
}

func TestDeleteWorkspaceFailsClosedWhenAuditLookupFails(t *testing.T) {
	t.Run("GetWorkspace", func(t *testing.T) {
		env, _, wrapped, _ := newAuditFaultEnv(t, nil)
		wsTarget := env.createWorkspace(t, "Team Target", "target")
		wrapped.getWorkspaceErrFor = models.DefaultWorkspaceID
		wrapped.getWorkspaceErr = errors.New("injected get workspace failure")

		resp := env.request(http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, "", nil)
		requireStatus(t, resp, http.StatusInternalServerError)
		if wrapped.deleteCalls.Load() != 0 || wrapped.deleteWithAuditCalls.Load() != 0 {
			t.Fatalf("delete called on audit lookup failure: delete=%d deleteWithAudit=%d", wrapped.deleteCalls.Load(), wrapped.deleteWithAuditCalls.Load())
		}
		if _, err := env.store.GetWorkspace(context.Background(), wsTarget); err != nil {
			t.Fatalf("target workspace mutated on GetWorkspace lookup failure: %v", err)
		}
	})

	t.Run("ListUserWorkspaces", func(t *testing.T) {
		env, _, wrapped, _ := newAuditFaultEnv(t, nil)
		wsTarget := env.createWorkspace(t, "Team Solo Target", "solotarget")
		soloClient, _ := env.createWorkspaceUser(t, wsTarget, "solo@example.com", models.SystemRoleOwner, "solopassword")
		wrapped.listUserWorkspacesErr = errors.New("injected list user workspaces failure")

		resp := env.wsRequest(soloClient, http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, "", "", nil)
		requireStatus(t, resp, http.StatusInternalServerError)
		if wrapped.deleteCalls.Load() != 0 || wrapped.deleteWithAuditCalls.Load() != 0 {
			t.Fatalf("delete called on audit lookup failure: delete=%d deleteWithAudit=%d", wrapped.deleteCalls.Load(), wrapped.deleteWithAuditCalls.Load())
		}
		if _, err := env.store.GetWorkspace(context.Background(), wsTarget); err != nil {
			t.Fatalf("target workspace mutated on ListUserWorkspaces lookup failure: %v", err)
		}
	})

	t.Run("ListWorkspaces", func(t *testing.T) {
		env, _, wrapped, _ := newAuditFaultEnv(t, nil)
		wsTarget := env.createWorkspace(t, "Team Key Target", "keytarget")
		var keyResp struct {
			RawKey string `json:"raw_key"`
		}
		resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
			"name":   "target-admin",
			"scopes": []string{"admin"},
		}, "", wsTarget, &keyResp)
		requireStatus(t, resp, http.StatusCreated)
		wrapped.listWorkspacesErr = errors.New("injected list workspaces failure")

		resp = env.wsRequest(&http.Client{}, http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, keyResp.RawKey, "", nil)
		requireStatus(t, resp, http.StatusInternalServerError)
		if wrapped.deleteCalls.Load() != 0 || wrapped.deleteWithAuditCalls.Load() != 0 {
			t.Fatalf("delete called on audit lookup failure: delete=%d deleteWithAudit=%d", wrapped.deleteCalls.Load(), wrapped.deleteWithAuditCalls.Load())
		}
		if _, err := env.store.GetWorkspace(context.Background(), wsTarget); err != nil {
			t.Fatalf("target workspace mutated on ListWorkspaces lookup failure: %v", err)
		}
	})
}

func TestDeleteWorkspaceAuditTargetTieBreaking(t *testing.T) {
	t.Run("EqualCreatedAtPicksSmallestID", func(t *testing.T) {
		parquetStore, err := logstore.NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatalf("open parquet store: %v", err)
		}
		env, _, _, _ := newAuditFaultEnv(t, parquetStore)
		sameTime := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		for _, ws := range []struct{ id, name string }{
			{"ws_zeta", "Alpha"},
			{"ws_alpha", "Zeta"},
		} {
			if err := env.store.EnsureWorkspace(context.Background(), models.Workspace{ID: ws.id, Name: ws.name, CreatedAt: sameTime}); err != nil {
				t.Fatalf("EnsureWorkspace(%s): %v", ws.id, err)
			}
		}

		resp := env.request(http.MethodDelete, "/api/v1/workspaces/"+models.DefaultWorkspaceID, nil, "", nil)
		requireStatus(t, resp, http.StatusOK)

		alpha, err := parquetStore.Query(context.Background(), "ws_alpha", models.LogQuery{Source: "audit", Limit: 50})
		if err != nil {
			t.Fatalf("query ws_alpha audit: %v", err)
		}
		if len(alpha.Events) != 1 || alpha.Events[0].Category != "workspace.delete" || alpha.Events[0].Fields["resource_id"] != opaqueTestWorkspaceID(models.DefaultWorkspaceID) {
			t.Fatalf("ws_alpha audit events = %+v, want single workspace.delete with opaque resource_id", alpha.Events)
		}
		zeta, err := parquetStore.Query(context.Background(), "ws_zeta", models.LogQuery{Source: "audit", Limit: 50})
		if err != nil {
			t.Fatalf("query ws_zeta audit: %v", err)
		}
		if len(zeta.Events) != 0 {
			t.Fatalf("ws_zeta unexpectedly received audit events: %+v", zeta.Events)
		}
	})

	t.Run("DefaultWorkspacePreferred", func(t *testing.T) {
		parquetStore, err := logstore.NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatalf("open parquet store: %v", err)
		}
		env, _, _, _ := newAuditFaultEnv(t, parquetStore)
		wsTarget := env.createWorkspace(t, "Team Target", "target")
		if err := env.store.EnsureWorkspace(context.Background(), models.Workspace{
			ID: "ws_early", Name: "Early", CreatedAt: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		}); err != nil {
			t.Fatalf("EnsureWorkspace(ws_early): %v", err)
		}
		var keyResp struct {
			RawKey string `json:"raw_key"`
		}
		resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
			"name":   "target-admin",
			"scopes": []string{"admin"},
		}, "", wsTarget, &keyResp)
		requireStatus(t, resp, http.StatusCreated)

		resp = env.wsRequest(&http.Client{}, http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, keyResp.RawKey, "", nil)
		requireStatus(t, resp, http.StatusOK)

		q, err := parquetStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
		if err != nil {
			t.Fatalf("query default audit: %v", err)
		}
		wantResourceID := opaqueTestWorkspaceID(wsTarget)
		found := false
		for _, ev := range q.Events {
			if ev.Category == "workspace.delete" && ev.Fields["resource_id"] == wantResourceID {
				found = true
			}
		}
		if !found {
			t.Fatalf("default workspace did not receive workspace.delete: %+v", q.Events)
		}
		early, err := parquetStore.Query(context.Background(), "ws_early", models.LogQuery{Source: "audit", Limit: 50})
		if err != nil {
			t.Fatalf("query ws_early audit: %v", err)
		}
		if len(early.Events) != 0 {
			t.Fatalf("ws_early unexpectedly received audit events: %+v", early.Events)
		}
	})
}

func TestDeleteWorkspaceRecoversFromConcurrentAuditDestinationDeletion(t *testing.T) {
	parquetStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	env, _, wrapped, _ := newAuditFaultEnv(t, parquetStore)
	wsTarget := env.createWorkspace(t, "Team Target", "target")
	wsC := env.createWorkspace(t, "Team C", "c")
	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "ws-c-reader",
		"scopes": []string{models.PermLogsRead},
	}, "", wsC, &keyResp)
	requireStatus(t, resp, http.StatusCreated)

	var first atomic.Bool
	wrapped.deleteWithAuditHook = func(ctx context.Context, workspaceID string, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
		if first.CompareAndSwap(false, true) {
			if err := wrapped.Store.DeleteWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
				return nil, err
			}
			return nil, store.ErrAuditWorkspaceNotFound
		}
		return wrapped.Store.DeleteWorkspaceWithAudit(ctx, workspaceID, params)
	}

	resp = env.request(http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if wrapped.deleteWithAuditCalls.Load() != 2 {
		t.Fatalf("DeleteWorkspaceWithAudit calls = %d, want 2", wrapped.deleteWithAuditCalls.Load())
	}
	if _, err := env.store.GetWorkspace(context.Background(), wsTarget); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetWorkspace(%s) after delete err = %v, want ErrNotFound", wsTarget, err)
	}

	status, res := auditVerifyRequest(t, env, "/api/v1/audit/verify", keyResp.RawKey)
	if status != http.StatusOK || !res.Valid || res.Status != models.AuditVerifyStatusValid || len(res.Issues) != 0 {
		t.Fatalf("ws_c verify status=%d result=%+v", status, res)
	}
	q, err := parquetStore.Query(context.Background(), wsC, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query ws_c audit: %v", err)
	}
	found := false
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" && ev.Fields["resource_id"] == wsTarget {
			found = true
		}
	}
	if !found {
		t.Fatalf("ws_c missing workspace.delete audit event: %+v", q.Events)
	}
}

func TestDeleteWorkspacePreCommitAuditFailureRollsBack(t *testing.T) {
	parquetStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	env, _, wrapped, _ := newAuditFaultEnv(t, parquetStore)
	wsTarget := env.createWorkspace(t, "Team Target", "target")
	wrapped.deleteWithAuditHook = func(context.Context, string, store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
		return nil, errors.New("injected audit append failure")
	}

	resp := env.request(http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, "", nil)
	requireStatus(t, resp, http.StatusInternalServerError)
	if wrapped.deleteWithAuditCalls.Load() != 1 {
		t.Fatalf("DeleteWorkspaceWithAudit calls = %d, want 1", wrapped.deleteWithAuditCalls.Load())
	}
	if _, err := env.store.GetWorkspace(context.Background(), wsTarget); err != nil {
		t.Fatalf("target workspace deleted despite audit failure: %v", err)
	}
	q, err := parquetStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query default audit: %v", err)
	}
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" {
			t.Fatalf("workspace.delete audit event recorded despite failure: %+v", ev)
		}
	}
}

func TestDeleteWorkspaceCommittedAuditDeliveryFailureRetriesWithoutDuplicate(t *testing.T) {
	parquetStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	flakey := &flakeyLogStore{LogStore: parquetStore}
	env, server, _, dbPath := newAuditFaultEnv(t, flakey)
	wsTarget := env.createWorkspace(t, "Team Target", "target")

	flakey.failAppend.Store(true)
	resp := env.request(http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if _, err := env.store.GetWorkspace(context.Background(), wsTarget); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetWorkspace(%s) after delete err = %v, want ErrNotFound", wsTarget, err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	var deleteEventID string
	if err := db.QueryRow(
		`SELECT dedupe_key FROM delivery_outbox
		 WHERE workspace_id = ? AND kind = 'audit' AND payload_json LIKE '%"category":"workspace.delete"%'`,
		models.DefaultWorkspaceID).Scan(&deleteEventID); err != nil {
		t.Fatalf("find workspace.delete outbox row: %v", err)
	}
	deleteEventID = strings.TrimPrefix(deleteEventID, "audit:")
	countDeleteChainEntries := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM governance_chain WHERE workspace_id = ? AND event_id = ?`,
			models.DefaultWorkspaceID, deleteEventID).Scan(&n); err != nil {
			t.Fatalf("count workspace.delete chain entries: %v", err)
		}
		return n
	}
	if got := countDeleteChainEntries(); got != 1 {
		t.Fatalf("workspace.delete governance chain entries = %d, want 1", got)
	}

	flakey.failAppend.Store(false)
	makeOutboxDue(t, dbPath)
	if processed := server.ProcessDeliveryOutboxOnce(context.Background()); processed < 1 {
		t.Fatalf("ProcessDeliveryOutboxOnce processed %d, want >= 1", processed)
	}
	if got := countDeleteChainEntries(); got != 1 {
		t.Fatalf("workspace.delete governance chain entries after retry = %d, want 1", got)
	}
	status, res := auditVerifyRequest(t, env, "/api/v1/audit/verify", "")
	if status != http.StatusOK || !res.Valid || res.Status != models.AuditVerifyStatusValid || len(res.Issues) != 0 {
		t.Fatalf("audit verify after retry status=%d result=%+v", status, res)
	}
	q, err := parquetStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query default audit: %v", err)
	}
	deleteEvents := 0
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" && ev.Fields["resource_id"] == wsTarget {
			deleteEvents++
		}
	}
	if deleteEvents != 1 {
		t.Fatalf("workspace.delete delivered events = %d, want 1: %+v", deleteEvents, q.Events)
	}
}

func opaqueTestWorkspaceID(workspaceID string) string {
	sum := sha256.Sum256([]byte("workspace:" + workspaceID))
	return "ws_sha256_" + hex.EncodeToString(sum[:16])
}

func TestNilLogStoreDeferredAuditSurvivesLeaseExpiryAndRecovers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "vulnfrog.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	nilServer := api.NewServer(api.Options{
		Store:                st,
		Auth:                 a,
		Analyzer:             analyzer.New(nil),
		Alerts:               alerts.NewRouter(st, nil),
		BaseURL:              "http://hub.test",
		DisableRateLimit:     true,
		AllowHTTPBootstrap:   true,
		DisableOutboxWorkers: true,
		OutboxLeaseDuration:  20 * time.Millisecond,
		OutboxRetryBackoff:   5 * time.Millisecond,
	})
	ts := httptest.NewServer(nilServer.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st}
	env.setupAdmin()
	wsTarget := env.createWorkspace(t, "Team Deferred", "deferred")

	resp := env.request(http.MethodDelete, "/api/v1/workspaces/"+wsTarget, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	now := time.Now().UTC()
	if _, err := st.EnqueueDelivery(context.Background(), models.DeliveryOutboxItem{
		ID:            "dlv_alert_still_runs",
		WorkspaceID:   models.DefaultWorkspaceID,
		Kind:          models.DeliveryKindAlert,
		DedupeKey:     "alert:test-nil-logstore",
		PayloadJSON:   `{}`,
		Status:        models.DeliveryStatusPending,
		MaxAttempts:   3,
		NextAttemptAt: now.Add(-time.Second),
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("EnqueueDelivery alert: %v", err)
	}

	expireOutbox := func() {
		t.Helper()
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		defer db.Close()
		past := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
		if _, err := db.Exec(`UPDATE delivery_outbox SET next_attempt_at = ?, lease_until = ?`, past, past); err != nil {
			t.Fatalf("expire outbox rows: %v", err)
		}
	}

	expireOutbox()
	if processed := nilServer.ProcessDeliveryOutboxOnce(context.Background()); processed != 1 {
		t.Fatalf("first ProcessDeliveryOutboxOnce = %d, want 1 (alert only)", processed)
	}
	for i := 0; i < 6; i++ {
		expireOutbox()
		_ = nilServer.ProcessDeliveryOutboxOnce(context.Background())
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	var auditStatus string
	var auditAttempts int
	if err := db.QueryRow(
		`SELECT status, attempts FROM delivery_outbox
		 WHERE workspace_id = ? AND kind = 'audit' AND payload_json LIKE '%"category":"workspace.delete"%'`,
		models.DefaultWorkspaceID).Scan(&auditStatus, &auditAttempts); err != nil {
		t.Fatalf("query deferred audit outbox row: %v", err)
	}
	if auditStatus != models.DeliveryStatusLeased || auditAttempts != 1 {
		t.Fatalf("deferred audit row = (status=%q, attempts=%d), want (leased, 1)", auditStatus, auditAttempts)
	}
	var alertAttempts int
	if err := db.QueryRow(`SELECT attempts FROM delivery_outbox WHERE id = 'dlv_alert_still_runs'`).Scan(&alertAttempts); err != nil {
		t.Fatalf("query alert outbox row: %v", err)
	}
	if alertAttempts < 1 {
		t.Fatalf("alert outbox attempts = %d, want >= 1", alertAttempts)
	}

	parquetStore, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet store: %v", err)
	}
	recoveredServer := api.NewServer(api.Options{
		Store:                st,
		Auth:                 a,
		Analyzer:             analyzer.New(nil),
		Alerts:               alerts.NewRouter(st, nil),
		LogStore:             parquetStore,
		BaseURL:              "http://hub.test",
		DisableRateLimit:     true,
		AllowHTTPBootstrap:   true,
		DisableOutboxWorkers: true,
		OutboxLeaseDuration:  20 * time.Millisecond,
		OutboxRetryBackoff:   5 * time.Millisecond,
	})
	expireOutbox()
	if processed := recoveredServer.ProcessDeliveryOutboxOnce(context.Background()); processed < 1 {
		t.Fatalf("recovered ProcessDeliveryOutboxOnce = %d, want >= 1", processed)
	}

	if err := db.QueryRow(
		`SELECT status FROM delivery_outbox WHERE workspace_id = ? AND kind = 'audit'`,
		models.DefaultWorkspaceID).Scan(&auditStatus); err != nil {
		t.Fatalf("query recovered audit outbox row: %v", err)
	}
	if auditStatus != models.DeliveryStatusDelivered {
		t.Fatalf("recovered audit status = %q, want delivered", auditStatus)
	}

	tsRec := httptest.NewServer(recoveredServer.Handler())
	t.Cleanup(tsRec.Close)
	envRec := &testEnv{t: t, server: tsRec, client: env.client, store: st}
	status, res := auditVerifyRequest(t, envRec, "/api/v1/audit/verify", "")
	if status != http.StatusOK || !res.Valid || res.Status != models.AuditVerifyStatusValid || len(res.Issues) != 0 {
		t.Fatalf("recovered audit verify status=%d result=%+v", status, res)
	}
	q, err := parquetStore.Query(context.Background(), models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 50})
	if err != nil {
		t.Fatalf("query recovered audit log: %v", err)
	}
	found := false
	for _, ev := range q.Events {
		if ev.Category == "workspace.delete" && ev.Fields["resource_id"] == wsTarget {
			found = true
		}
	}
	if !found {
		t.Fatalf("recovered audit log missing workspace.delete event: %+v", q.Events)
	}
}
