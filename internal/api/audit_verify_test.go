package api_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/parquet-go/parquet-go"

	"github.com/lilfrogdev/vulnfrog/internal/alerts"
	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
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
