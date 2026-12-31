package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type ebpfBaselineEnv struct {
	*testEnv
	nowMu     sync.Mutex
	now       time.Time
	failStore *failingEBPFBaselineStore
}

func newEBPFBaselineEnv(t *testing.T) *ebpfBaselineEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	wrapped := &failingEBPFBaselineStore{Store: st}
	rawLogs, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	env := &ebpfBaselineEnv{now: time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC), failStore: wrapped}
	a := auth.NewLocalAdminAuth(wrapped, "test-session-secret", false)
	server := api.NewServer(api.Options{
		Store:                  wrapped,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		LogStore:               rawLogs,
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
		Now:                    env.currentNow,
		EBPFBaselineConfig:     &ebpf.BaselineConfig{MinObservations: 2, MinLearningWindow: time.Second},
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env.testEnv = &testEnv{
		t:           t,
		server:      ts,
		client:      &http.Client{Jar: jar},
		store:       st,
		auth:        a,
		serverStore: wrapped,
		apiServer:   server,
	}
	return env
}

func (e *ebpfBaselineEnv) currentNow() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *ebpfBaselineEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *ebpfBaselineEnv) postRuntime(t *testing.T, token string, events ...models.RuntimeEvent) runtimeIngestResponse {
	t.Helper()
	var out runtimeIngestResponse
	resp := e.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": events}, token, &out)
	requireStatus(t, resp, http.StatusOK)
	return out
}

type ebpfBaselineListResponse struct {
	Baselines []models.EBPFBaseline `json:"baselines"`
}

type ebpfBaselineResponse struct {
	Baseline models.EBPFBaseline `json:"baseline"`
}

type ebpfBaselineDeleteResponse struct {
	OK      bool   `json:"ok"`
	Deleted string `json:"deleted"`
}

func (e *ebpfBaselineEnv) listBaselines(t *testing.T, query string) []models.EBPFBaseline {
	t.Helper()
	path := "/api/v1/ebpf/baselines"
	if query != "" {
		path += "?" + query
	}
	var out ebpfBaselineListResponse
	resp := e.request(http.MethodGet, path, nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Baselines == nil {
		t.Fatalf("%s returned null baselines", path)
	}
	return out.Baselines
}

func (e *ebpfBaselineEnv) getBaseline(t *testing.T, baselineID string) models.EBPFBaseline {
	t.Helper()
	var out ebpfBaselineResponse
	resp := e.request(http.MethodGet, "/api/v1/ebpf/baselines/"+baselineID, nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	return out.Baseline
}

func (e *ebpfBaselineEnv) runtimeFindings(t *testing.T) []models.Finding {
	t.Helper()
	var out struct {
		Findings []models.Finding `json:"findings"`
	}
	resp := e.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open&limit=200", nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	return out.Findings
}

func (e *ebpfBaselineEnv) runtimeLogs(t *testing.T) models.LogQueryResult {
	t.Helper()
	var out models.LogQueryResult
	resp := e.request(http.MethodGet, "/api/v1/logs?source=ebpf&limit=500", nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	return out
}

func baselineExec(container, comm, exe string, uid, pid uint32) models.RuntimeEvent {
	return models.RuntimeEvent{
		Kind:          models.RuntimeKindExec,
		PID:           pid,
		UID:           uid,
		Comm:          comm,
		Exe:           exe,
		ContainerName: container,
	}
}

func baselineConnect(container, comm, exe, destIP string, destPort uint16, uid, pid uint32) models.RuntimeEvent {
	return models.RuntimeEvent{
		Kind:          models.RuntimeKindNetConnect,
		PID:           pid,
		UID:           uid,
		Comm:          comm,
		Exe:           exe,
		ContainerName: container,
		DestIP:        destIP,
		DestPort:      destPort,
	}
}

func baselineDeviationLogID(workspaceID, hostID, eventID string) string {
	sum := sha256.Sum256([]byte(workspaceID + "\x00" + hostID + "\x00" + eventID + "\x00" + ebpf.RuleBaselineDeviation))
	return "rte_" + hex.EncodeToString(sum[:12])
}

func findFindingByRule(findings []models.Finding, ruleID string) *models.Finding {
	for i := range findings {
		if findings[i].RuleID == ruleID {
			copied := findings[i]
			return &copied
		}
	}
	return nil
}

func findLogByID(logs models.LogQueryResult, eventID string) *models.SecurityLogEvent {
	for i := range logs.Events {
		if logs.Events[i].ID == eventID {
			copied := logs.Events[i]
			return &copied
		}
	}
	return nil
}

func TestEBPFBaselineLifecycleRuntimeIngestAndAPI(t *testing.T) {
	t.Parallel()
	env := newEBPFBaselineEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()

	resp := env.request(http.MethodGet, "/api/v1/ebpf/baselines?status=bogus", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/ebpf/baselines?limit=0", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/ebpf/baselines/missing", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	first := baselineExec("web", "nginx", "/usr/sbin/nginx", 101, 100)
	first.ID = "rte_bl_exec_1"
	out := env.postRuntime(t, token, first)
	if out.Accepted != 1 {
		t.Fatalf("first runtime ingest = %+v", out)
	}
	list := env.listBaselines(t, "host_id="+hostID)
	if len(list) != 1 {
		t.Fatalf("baselines after first event = %+v", list)
	}
	baseline := list[0]
	if baseline.Status != models.EBPFBaselineStatusLearning || baseline.ObservationCount != 1 || len(baseline.Processes) != 1 || baseline.HostID != hostID {
		t.Fatalf("learning baseline = %+v", baseline)
	}
	baselineID := baseline.ID

	env.advance(2 * time.Second)
	connect := baselineConnect("web", "nginx", "/usr/sbin/nginx", "203.0.113.44", 443, 101, 100)
	connect.ID = "rte_bl_conn_1"
	out = env.postRuntime(t, token, connect)
	if out.Accepted != 1 {
		t.Fatalf("candidate runtime ingest = %+v", out)
	}
	baseline = env.getBaseline(t, baselineID)
	if baseline.Status != models.EBPFBaselineStatusCandidate || baseline.ObservationCount != 2 || len(baseline.Processes) != 1 || len(baseline.Egress) != 1 {
		t.Fatalf("candidate baseline = %+v", baseline)
	}
	if baseline.ObservedSpan() < time.Second {
		t.Fatalf("candidate span = %s", baseline.ObservedSpan())
	}
	if candidates := env.listBaselines(t, "status=candidate"); len(candidates) != 1 || candidates[0].ID != baselineID {
		t.Fatalf("candidate filter = %+v", candidates)
	}

	var promoted ebpfBaselineResponse
	resp = env.request(http.MethodPost, "/api/v1/ebpf/baselines/"+baselineID+"/promote", nil, "", &promoted)
	requireStatus(t, resp, http.StatusOK)
	if promoted.Baseline.Status != models.EBPFBaselineStatusActive || promoted.Baseline.PromotedAt == nil || promoted.Baseline.PromotedBy == "" {
		t.Fatalf("promoted baseline = %+v", promoted.Baseline)
	}

	findingsBeforeSuppression := env.runtimeFindings(t)
	env.advance(2 * time.Second)
	suppressedConnect := baselineConnect("web", "nginx", "/usr/sbin/nginx", "203.0.113.44", 443, 101, 100)
	suppressedConnect.ID = "rte_bl_conn_2"
	env.postRuntime(t, token, suppressedConnect)
	findingsAfterSuppression := env.runtimeFindings(t)
	if len(findingsAfterSuppression) != len(findingsBeforeSuppression) {
		t.Fatalf("active baseline suppression created findings: before=%+v after=%+v", findingsBeforeSuppression, findingsAfterSuppression)
	}
	logs := env.runtimeLogs(t)
	suppressedLog := findLogByID(logs, "rte_bl_conn_2")
	if suppressedLog == nil || suppressedLog.Fields["rule_id"] != "" || suppressedLog.Severity != models.SeverityInfo {
		t.Fatalf("suppressed runtime log = %+v", suppressedLog)
	}
	baseline = env.getBaseline(t, baselineID)
	if len(baseline.Egress) != 1 || baseline.Egress[0].Count != 2 {
		t.Fatalf("active egress counters = %+v", baseline.Egress)
	}

	env.advance(2 * time.Second)
	helper := baselineExec("web", "helper", "/usr/bin/helper", 101, 200)
	helper.ID = "rte_bl_helper_1"
	env.postRuntime(t, token, helper)
	medium := findFindingByRule(env.runtimeFindings(t), ebpf.RuleBaselineDeviation)
	if medium == nil {
		t.Fatal("medium baseline deviation finding missing")
	}
	if medium.Severity != models.SeverityMedium || medium.HostID != hostID ||
		medium.Evidence["deviation_kind"] != "process" || medium.Evidence["baseline_id"] != baselineID ||
		medium.Evidence["baseline_status"] != string(models.EBPFBaselineStatusActive) ||
		medium.Evidence["comm"] != "helper" || medium.Evidence["exe_path"] != "/usr/bin/helper" {
		t.Fatalf("medium deviation finding = %+v", medium)
	}
	logs = env.runtimeLogs(t)
	mediumLog := findLogByID(logs, baselineDeviationLogID(models.DefaultWorkspaceID, hostID, helper.ID))
	if mediumLog == nil || mediumLog.Fields["rule_id"] != ebpf.RuleBaselineDeviation || mediumLog.Severity != models.SeverityMedium {
		t.Fatalf("medium deviation log = %+v", mediumLog)
	}

	env.advance(2 * time.Second)
	untrusted := baselineExec("web", "helper", "/tmp/helper", 101, 201)
	untrusted.ID = "rte_bl_tmp_1"
	env.postRuntime(t, token, untrusted)
	findings := env.runtimeFindings(t)
	var high *models.Finding
	for i := range findings {
		finding := findings[i]
		if finding.RuleID == ebpf.RuleBaselineDeviation && finding.Severity == models.SeverityHigh && finding.Evidence["exe_path"] == "/tmp/helper" {
			high = &finding
			break
		}
	}
	if high == nil || high.Evidence["deviation_kind"] != "process" || high.Evidence["deviation_escalated"] != true {
		t.Fatalf("untrusted exe deviation finding = %+v", high)
	}
	highLog := findLogByID(env.runtimeLogs(t), baselineDeviationLogID(models.DefaultWorkspaceID, hostID, untrusted.ID))
	if highLog == nil || highLog.Severity != models.SeverityHigh || highLog.Fields["rule_id"] != ebpf.RuleBaselineDeviation {
		t.Fatalf("untrusted exe deviation log = %+v", highLog)
	}

	env.advance(2 * time.Second)
	deleted := baselineExec("web", "nginx", "/usr/sbin/nginx", 101, 202)
	deleted.ExeDeleted = true
	deleted.ID = "rte_bl_deleted_1"
	env.postRuntime(t, token, deleted)
	deletedFindings := env.runtimeFindings(t)
	deletedDeviation := false
	for _, finding := range deletedFindings {
		if finding.RuleID == ebpf.RuleBaselineDeviation && finding.Severity == models.SeverityHigh && finding.Evidence["baseline_id"] == baselineID {
			if finding.Evidence["deviation_kind"] == "process" && finding.Evidence["comm"] == "nginx" {
				deletedDeviation = true
			}
		}
	}
	if !deletedDeviation {
		t.Fatalf("deleted exe escalation missing: %+v", deletedFindings)
	}

	var frozen ebpfBaselineResponse
	resp = env.request(http.MethodPost, "/api/v1/ebpf/baselines/"+baselineID+"/freeze", nil, "", &frozen)
	requireStatus(t, resp, http.StatusOK)
	if frozen.Baseline.Status != models.EBPFBaselineStatusFrozen || frozen.Baseline.FrozenAt == nil || frozen.Baseline.FrozenBy == "" {
		t.Fatalf("frozen baseline = %+v", frozen.Baseline)
	}
	frozenBefore := env.getBaseline(t, baselineID)

	env.advance(2 * time.Second)
	frozenApproved := baselineConnect("web", "nginx", "/usr/sbin/nginx", "203.0.113.44", 443, 101, 100)
	frozenApproved.ID = "rte_bl_conn_frozen"
	env.postRuntime(t, token, frozenApproved)

	env.advance(2 * time.Second)
	frozenDrift := baselineExec("web", "helper", "/tmp/helper", 101, 203)
	frozenDrift.ID = "rte_bl_frozen_drift"
	env.postRuntime(t, token, frozenDrift)
	if driftLog := findLogByID(env.runtimeLogs(t), baselineDeviationLogID(models.DefaultWorkspaceID, hostID, frozenDrift.ID)); driftLog == nil || driftLog.Severity != models.SeverityHigh {
		t.Fatalf("frozen drift log = %+v", driftLog)
	}
	frozenAfter := env.getBaseline(t, baselineID)
	if !reflect.DeepEqual(frozenBefore, frozenAfter) {
		t.Fatalf("frozen baseline mutated: before=%+v after=%+v", frozenBefore, frozenAfter)
	}

	var deletedResp ebpfBaselineDeleteResponse
	resp = env.request(http.MethodDelete, "/api/v1/ebpf/baselines/"+baselineID, nil, "", &deletedResp)
	requireStatus(t, resp, http.StatusOK)
	if !deletedResp.OK || deletedResp.Deleted != baselineID {
		t.Fatalf("delete response = %+v", deletedResp)
	}
	resp = env.request(http.MethodGet, "/api/v1/ebpf/baselines/"+baselineID, nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
	if remaining := env.listBaselines(t, "host_id="+hostID); len(remaining) != 0 {
		t.Fatalf("baselines after delete = %+v", remaining)
	}
}

func TestEBPFBaselineHardInvariantGuardrails(t *testing.T) {
	t.Parallel()
	env := newEBPFBaselineEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()

	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"canary_paths": []string{"/etc/vulnfrog/canary"},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	learnOne := baselineExec("web", "app", "/usr/bin/app", 1000, 100)
	learnOne.ID = "rte_inv_learn_1"
	env.postRuntime(t, token, learnOne)
	env.advance(2 * time.Second)
	learnTwo := baselineExec("web", "app", "/usr/bin/app", 1000, 101)
	learnTwo.ID = "rte_inv_learn_2"
	env.postRuntime(t, token, learnTwo)
	baselines := env.listBaselines(t, "")
	if len(baselines) != 1 || baselines[0].Status != models.EBPFBaselineStatusCandidate {
		t.Fatalf("invariant guardrail baseline = %+v", baselines)
	}
	resp = env.request(http.MethodPost, "/api/v1/ebpf/baselines/"+baselines[0].ID+"/promote", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	cases := []struct {
		name string
		rule string
		evt  models.RuntimeEvent
	}{
		{
			name: "canary",
			rule: ebpf.RuleCanaryAccess,
			evt: models.RuntimeEvent{
				ID: "rte_inv_canary", Kind: models.RuntimeKindFileOpen, PID: 300, UID: 1000,
				Comm: "app", Exe: "/usr/bin/app", ContainerName: "web", FilePath: "/etc/vulnfrog/canary",
			},
		},
		{
			name: "memfd",
			rule: ebpf.RuleMemfdExec,
			evt: func() models.RuntimeEvent {
				evt := baselineExec("web", "app", "/dev/shm/payload", 1000, 301)
				evt.ID = "rte_inv_memfd"
				return evt
			}(),
		},
		{
			name: "preload",
			rule: ebpf.RulePreloadPersistence,
			evt: models.RuntimeEvent{
				ID: "rte_inv_preload", Kind: models.RuntimeKindFileOpen, PID: 302, UID: 1000,
				Comm: "app", Exe: "/usr/bin/app", ContainerName: "web", FilePath: "/etc/ld.so.preload", OpenFlags: 0x41,
			},
		},
		{
			name: "container_escape",
			rule: ebpf.RuleContainerEscape,
			evt: models.RuntimeEvent{
				ID: "rte_inv_escape", Kind: models.RuntimeKindExec, PID: 303, UID: 0,
				Comm: "nsenter", Exe: "/usr/bin/nsenter", Args: "-t 1 --mount", ContainerName: "web",
			},
		},
		{
			name: "process_masquerade",
			rule: ebpf.RuleProcessMasquerade,
			evt: func() models.RuntimeEvent {
				evt := baselineExec("web", "kworker/0:1", "/usr/bin/kworker", 0, 304)
				evt.ID = "rte_inv_masquerade"
				return evt
			}(),
		},
		{
			name: "offensive_tooling",
			rule: ebpf.RuleOffensiveTooling,
			evt: func() models.RuntimeEvent {
				evt := baselineExec("web", "nmap", "/usr/bin/nmap", 0, 305)
				evt.ID = "rte_inv_tooling"
				return evt
			}(),
		},
	}
	for _, tc := range cases {
		env.advance(2 * time.Second)
		out := env.postRuntime(t, token, tc.evt)
		if out.Accepted != 1 || out.FindingsCreated < 1 {
			t.Fatalf("%s ingest = %+v", tc.name, out)
		}
		finding := findFindingByRule(env.runtimeFindings(t), tc.rule)
		if finding == nil {
			t.Fatalf("%s invariant %s was suppressed", tc.name, tc.rule)
		}
		log := findLogByID(env.runtimeLogs(t), tc.evt.ID)
		if log == nil || log.Fields["rule_id"] != tc.rule {
			t.Fatalf("%s runtime log rule = %+v, want %s", tc.name, log, tc.rule)
		}
	}
}

func TestEBPFBaselineAntiPoisoning(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"learning", "candidate"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			env := newEBPFBaselineEnv(t)
			env.setupAdmin()
			_, token := env.enrollHost()

			benign := baselineExec("web", "app", "/usr/bin/app", 1000, 100)
			benign.ID = "rte_poison_benign_1"
			env.postRuntime(t, token, benign)
			if stage == "candidate" {
				env.advance(2 * time.Second)
				second := baselineExec("web", "app", "/usr/bin/app", 1000, 101)
				second.ID = "rte_poison_benign_2"
				env.postRuntime(t, token, second)
				baselines := env.listBaselines(t, "")
				if len(baselines) != 1 || baselines[0].Status != models.EBPFBaselineStatusCandidate {
					t.Fatalf("pre-poison baseline = %+v", baselines)
				}
			}

			env.advance(2 * time.Second)
			critical := baselineExec("web", "app", "/dev/shm/payload", 1000, 102)
			critical.ID = "rte_poison_critical"
			env.postRuntime(t, token, critical)

			baselines := env.listBaselines(t, "")
			if len(baselines) != 1 {
				t.Fatalf("poisoned baselines = %+v", baselines)
			}
			poisoned := baselines[0]
			if !poisoned.Poisoned || poisoned.CriticalAlertCount != 1 || poisoned.Status != models.EBPFBaselineStatusLearning || poisoned.LastCriticalAlertAt == nil {
				t.Fatalf("poisoned baseline = %+v", poisoned)
			}
			var errResp struct {
				Error string `json:"error"`
			}
			resp := env.request(http.MethodPost, "/api/v1/ebpf/baselines/"+poisoned.ID+"/promote", nil, "", &errResp)
			requireStatus(t, resp, http.StatusConflict)
			if errResp.Error != "baseline cannot be promoted" {
				t.Fatalf("promote conflict error = %q", errResp.Error)
			}
		})
	}
}

func TestEBPFBaselineReplayAndStaleEventSafety(t *testing.T) {
	t.Parallel()
	env := newEBPFBaselineEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()
	start := env.currentNow()

	first := baselineExec("web", "app", "/usr/bin/app", 1000, 100)
	first.ID = "rte_replay_1"
	env.postRuntime(t, token, first)
	baselines := env.listBaselines(t, "host_id="+hostID)
	if len(baselines) != 1 || baselines[0].ObservationCount != 1 {
		t.Fatalf("baseline after first event = %+v", baselines)
	}
	baselineID := baselines[0].ID
	before := env.getBaseline(t, baselineID)

	env.advance(2 * time.Second)
	out := env.postRuntime(t, token, first)
	if out.Accepted != 0 || out.Duplicates != 1 {
		t.Fatalf("replay response = %+v", out)
	}
	afterReplay := env.getBaseline(t, baselineID)
	if !reflect.DeepEqual(before, afterReplay) {
		t.Fatalf("replay changed baseline: before=%+v after=%+v", before, afterReplay)
	}

	staleBenign := baselineExec("web", "app", "/usr/bin/app", 1000, 101)
	staleBenign.ID = "rte_stale_benign"
	staleBenign.Timestamp = start.Add(-10 * time.Minute)
	out = env.postRuntime(t, token, staleBenign)
	if out.Accepted != 1 {
		t.Fatalf("stale benign response = %+v", out)
	}
	afterStaleBenign := env.getBaseline(t, baselineID)
	if !reflect.DeepEqual(before, afterStaleBenign) {
		t.Fatalf("stale benign changed baseline: before=%+v after=%+v", before, afterStaleBenign)
	}

	staleCritical := baselineExec("web", "app", "/dev/shm/payload", 1000, 102)
	staleCritical.ID = "rte_stale_critical"
	staleCritical.Timestamp = start.Add(-10 * time.Minute)
	out = env.postRuntime(t, token, staleCritical)
	if out.Accepted != 1 || out.FindingsCreated < 1 {
		t.Fatalf("stale critical response = %+v", out)
	}
	afterStaleCritical := env.getBaseline(t, baselineID)
	if !reflect.DeepEqual(before, afterStaleCritical) {
		t.Fatalf("stale critical changed baseline: before=%+v after=%+v", before, afterStaleCritical)
	}
	if afterStaleCritical.Poisoned || afterStaleCritical.CriticalAlertCount != 0 {
		t.Fatalf("stale critical poisoned baseline = %+v", afterStaleCritical)
	}
}

func TestEBPFBaselineRBACAndDelegatedGrantRejected(t *testing.T) {
	t.Parallel()
	env := newEBPFBaselineEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()

	learn := baselineExec("web", "app", "/usr/bin/app", 1000, 100)
	learn.ID = "rte_rbac_learn_1"
	env.postRuntime(t, token, learn)
	env.advance(2 * time.Second)
	learnTwo := baselineExec("web", "app", "/usr/bin/app", 1000, 101)
	learnTwo.ID = "rte_rbac_learn_2"
	env.postRuntime(t, token, learnTwo)
	baselines := env.listBaselines(t, "host_id="+hostID)
	if len(baselines) != 1 {
		t.Fatalf("rbac baseline = %+v", baselines)
	}
	baselineID := baselines[0].ID

	env.createRole(t, models.DefaultWorkspaceID, "baseline-viewer", []string{models.PermHostsRead})
	viewerClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "baseline-viewer@example.com", "baseline-viewer")
	for _, path := range []string{"/api/v1/ebpf/baselines", "/api/v1/ebpf/baselines/" + baselineID} {
		resp := env.wsRequest(viewerClient, http.MethodGet, path, nil, "", "", nil)
		requireStatus(t, resp, http.StatusOK)
	}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/ebpf/baselines/" + baselineID + "/promote"},
		{http.MethodPost, "/api/v1/ebpf/baselines/" + baselineID + "/freeze"},
		{http.MethodDelete, "/api/v1/ebpf/baselines/" + baselineID},
	} {
		resp := env.wsRequest(viewerClient, tc.method, tc.path, nil, "", "", nil)
		requireStatus(t, resp, http.StatusForbidden)
	}

	minted := mintDelegatedGrantREST(t, env.testEnv, env.client, "", map[string]any{
		"child_subject": "baseline-agent",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "5m",
	})
	grantClient := &http.Client{}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/ebpf/baselines"},
		{http.MethodGet, "/api/v1/ebpf/baselines/" + baselineID},
		{http.MethodPost, "/api/v1/ebpf/baselines/" + baselineID + "/promote"},
		{http.MethodPost, "/api/v1/ebpf/baselines/" + baselineID + "/freeze"},
		{http.MethodDelete, "/api/v1/ebpf/baselines/" + baselineID},
	} {
		resp := env.wsRequest(grantClient, tc.method, tc.path, nil, minted.Token, "", nil)
		requireStatus(t, resp, http.StatusForbidden)
	}
}

func TestEBPFBaselineCrossWorkspaceIsolationAndGovernanceAudit(t *testing.T) {
	t.Parallel()
	env := newEBPFBaselineEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()

	learn := baselineExec("web", "app", "/usr/bin/app", 1000, 100)
	learn.ID = "rte_iso_learn_1"
	env.postRuntime(t, token, learn)
	env.advance(2 * time.Second)
	learnTwo := baselineExec("web", "app", "/usr/bin/app", 1000, 101)
	learnTwo.ID = "rte_iso_learn_2"
	env.postRuntime(t, token, learnTwo)
	baselines := env.listBaselines(t, "host_id="+hostID)
	if len(baselines) != 1 || baselines[0].Status != models.EBPFBaselineStatusCandidate {
		t.Fatalf("isolation baseline = %+v", baselines)
	}
	baselineID := baselines[0].ID

	wsB := env.createWorkspace(t, "Team B", "teamb")
	resp := env.wsRequest(env.client, http.MethodGet, "/api/v1/ebpf/baselines/"+baselineID, nil, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/ebpf/baselines/"+baselineID+"/promote", nil, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/ebpf/baselines/"+baselineID, nil, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)
	var workspaceList ebpfBaselineListResponse
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/ebpf/baselines", nil, "", wsB, &workspaceList)
	requireStatus(t, resp, http.StatusOK)
	if workspaceList.Baselines == nil || len(workspaceList.Baselines) != 0 {
		t.Fatalf("cross-workspace list = %+v", workspaceList.Baselines)
	}
	if still := env.getBaseline(t, baselineID); still.Status != models.EBPFBaselineStatusCandidate {
		t.Fatalf("cross-workspace mutation changed baseline = %+v", still)
	}

	var promoted ebpfBaselineResponse
	resp = env.request(http.MethodPost, "/api/v1/ebpf/baselines/"+baselineID+"/promote", nil, "", &promoted)
	requireStatus(t, resp, http.StatusOK)
	if promoted.Baseline.Status != models.EBPFBaselineStatusActive {
		t.Fatalf("promote audit baseline = %+v", promoted.Baseline)
	}
	var frozen ebpfBaselineResponse
	resp = env.request(http.MethodPost, "/api/v1/ebpf/baselines/"+baselineID+"/freeze", nil, "", &frozen)
	requireStatus(t, resp, http.StatusOK)
	if frozen.Baseline.Status != models.EBPFBaselineStatusFrozen {
		t.Fatalf("freeze audit baseline = %+v", frozen.Baseline)
	}
	env.advance(time.Hour)
	deleteAt := env.currentNow()
	var deleted ebpfBaselineDeleteResponse
	resp = env.request(http.MethodDelete, "/api/v1/ebpf/baselines/"+baselineID, nil, "", &deleted)
	requireStatus(t, resp, http.StatusOK)
	if !deleted.OK || deleted.Deleted != baselineID {
		t.Fatalf("audit delete response = %+v", deleted)
	}

	var auditLog models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?limit=500", nil, "", &auditLog)
	requireStatus(t, resp, http.StatusOK)
	seenActions := map[string]models.SecurityLogEvent{}
	for _, event := range auditLog.Events {
		if event.Fields["resource_id"] == baselineID {
			seenActions[event.Category] = event
		}
	}
	for _, action := range []string{"ebpf_baseline.promote", "ebpf_baseline.freeze", "ebpf_baseline.delete"} {
		if _, ok := seenActions[action]; !ok {
			t.Fatalf("audit log missing %q for baseline %s: %+v", action, baselineID, auditLog.Events)
		}
	}
	if !seenActions["ebpf_baseline.delete"].Timestamp.Equal(deleteAt) {
		t.Fatalf("delete audit timestamp = %v, want %v", seenActions["ebpf_baseline.delete"].Timestamp, deleteAt)
	}

	status, verify := auditVerifyRequest(t, env.testEnv, "/api/v1/audit/verify", "")
	if status != http.StatusOK || !verify.Valid || verify.Status != models.AuditVerifyStatusValid || len(verify.Issues) != 0 {
		t.Fatalf("audit verify status=%d result=%+v", status, verify)
	}
	if verify.Checkpoint.Seq < 3 || verify.VerifiedCount < 3 || len(verify.Checkpoint.HeadHash) != 64 {
		t.Fatalf("audit verify checkpoint = %+v verified=%d", verify.Checkpoint, verify.VerifiedCount)
	}
}

func TestEBPFBaselineMoveHostResetsPIDCacheAndCommitFailureRetries(t *testing.T) {
	t.Parallel()
	env := newEBPFBaselineEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()

	parent := baselineExec("web", "oldparent", "/usr/bin/oldparent", 1000, 500)
	parent.ID = "rte_move_parent"
	env.postRuntime(t, token, parent)

	wsB := env.createWorkspace(t, "Move Target", "move-target")
	resp := env.request(http.MethodPost, "/api/v1/hosts/"+hostID+"/move", map[string]any{"target_workspace_id": wsB}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/hosts/"+hostID+"/move", map[string]any{"target_workspace_id": models.DefaultWorkspaceID}, "", wsB, nil)
	requireStatus(t, resp, http.StatusOK)

	child := baselineExec("web", "worker", "/usr/bin/worker", 1000, 501)
	child.PPID = 500
	child.ID = "rte_move_child"
	env.postRuntime(t, token, child)
	baselines := env.listBaselines(t, "host_id="+hostID)
	if len(baselines) != 1 || len(baselines[0].Processes) != 1 {
		t.Fatalf("baselines after round-trip move = %+v", baselines)
	}
	if baselines[0].Processes[0].ParentComm != "" {
		t.Fatalf("stale parent_comm leaked across host move: %q", baselines[0].Processes[0].ParentComm)
	}

	// Simulate transient baseline commit failure; event must NOT be marked as committed duplicate.
	env.failStore.failUpsert.Store(true)
	retryEvt := baselineExec("web", "worker", "/usr/bin/worker", 1000, 502)
	retryEvt.ID = "rte_commit_retry"
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []models.RuntimeEvent{retryEvt}}, token, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)

	env.failStore.failUpsert.Store(false)
	out := env.postRuntime(t, token, retryEvt)
	if out.Accepted != 1 || out.Duplicates != 0 {
		t.Fatalf("retry after failed baseline commit was deduplicated: %+v", out)
	}
	baselines = env.listBaselines(t, "host_id="+hostID)
	if len(baselines) != 1 || baselines[0].ObservationCount != 2 {
		t.Fatalf("retried observation not persisted: %+v", baselines)
	}

	// Host delete must remove persisted baselines and reset cached PIDs.
	resp = env.request(http.MethodDelete, "/api/v1/hosts/"+hostID, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if left := env.listBaselines(t, "host_id="+hostID); len(left) != 0 {
		t.Fatalf("baselines retained after host delete: %+v", left)
	}
}

func TestEBPFBaselineMultiProfilePartialRetryAndCriticalCustomRulePoisoning(t *testing.T) {
	t.Parallel()
	env := newEBPFBaselineEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()

	// 1. Failing the 2nd profile write in a 2-profile batch must not double-count profile 1 or duplicate logs on retry.
	env.failStore.failAtCall.Store(2)
	evtA := baselineExec("svc-a", "worker-a", "/usr/bin/worker-a", 1000, 801)
	evtA.ID = "rte_multi_a"
	evtB := baselineExec("svc-b", "worker-b", "/usr/bin/worker-b", 1000, 802)
	evtB.ID = "rte_multi_b"
	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []models.RuntimeEvent{evtA, evtB}}, token, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)

	env.failStore.failAtCall.Store(0)
	out := env.postRuntime(t, token, evtA, evtB)
	if out.Accepted != 2 || out.Duplicates != 0 {
		t.Fatalf("multi-profile retry response = %+v, want accepted=2 duplicates=0", out)
	}
	baselines := env.listBaselines(t, "host_id="+hostID)
	if len(baselines) != 2 {
		t.Fatalf("expected 2 baselines after multi-profile retry, got %+v", baselines)
	}
	for _, b := range baselines {
		if b.ObservationCount != 1 {
			t.Fatalf("baseline %s double-counted on retry: obs=%d status=%s", b.WorkloadKey, b.ObservationCount, b.Status)
		}
	}
	var eventsResp models.RuntimeEventsResponse
	resp = env.request(http.MethodGet, "/api/v1/runtime/events?host_id="+hostID+"&limit=50", nil, "", &eventsResp)
	requireStatus(t, resp, http.StatusOK)
	if len(eventsResp.Events) != 2 {
		t.Fatalf("retry duplicated runtime log entries: got %d, want 2", len(eventsResp.Events))
	}

	// 2. Critical custom runtime rule must poison learning and stay at critical_alert_count=1 across benign batches.
	rulesYAML := []byte(`rules:
  - id: custom-critical-exec
    title: Critical Custom Runtime Rule
    description: Flags forbidden custom argument
    severity: critical
    category: runtime
    source: runtime
    condition:
      all:
        - field: comm
          op: eq
          value: custom-app
`)
	if err := env.apiServer.SetLiveDetectionYAML(models.DefaultWorkspaceID, rulesYAML, nil); err != nil {
		t.Fatalf("SetLiveDetectionYAML: %v", err)
	}
	critEvt := baselineExec("custom-svc", "custom-app", "/usr/bin/custom-app", 1000, 900)
	critEvt.ID = "rte_custom_crit_1"
	env.postRuntime(t, token, critEvt)
	for i := range 3 {
		env.advance(2 * time.Second)
		benign := baselineExec("custom-svc", "helper", "/usr/bin/helper", 1000, uint32(901+i))
		benign.ID = "rte_custom_clean_" + string(rune('a'+i))
		env.postRuntime(t, token, benign)
	}
	var customBaseline *models.EBPFBaseline
	for _, b := range env.listBaselines(t, "host_id="+hostID) {
		if b.WorkloadKey == "container:container/custom-svc" {
			copied := b
			customBaseline = &copied
			break
		}
	}
	if customBaseline == nil || !customBaseline.Poisoned || customBaseline.CriticalAlertCount != 1 || customBaseline.Status != models.EBPFBaselineStatusLearning {
		t.Fatalf("critical custom rule did not poison or inflated count: %+v", customBaseline)
	}
	resp = env.request(http.MethodPost, "/api/v1/ebpf/baselines/"+customBaseline.ID+"/promote", nil, "", nil)
	requireStatus(t, resp, http.StatusConflict)

	// 3. Allowlisted earlier event must not shift custom critical match attribution onto the wrong workload.
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"runtime_allowlist": []string{"/usr/bin/allowlisted"},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	allowEvt := baselineExec("innocent-svc", "allowlisted", "/usr/bin/allowlisted", 1000, 950)
	allowEvt.ID = "rte_allow_first"
	victimEvt := baselineExec("victim-svc", "custom-app", "/usr/bin/custom-app", 1000, 951)
	victimEvt.ID = "rte_victim_second"
	env.postRuntime(t, token, allowEvt, victimEvt)
	var innocentB, victimB *models.EBPFBaseline
	for _, b := range env.listBaselines(t, "host_id="+hostID) {
		copied := b
		switch b.WorkloadKey {
		case "container:container/innocent-svc":
			innocentB = &copied
		case "container:container/victim-svc":
			victimB = &copied
		}
	}
	if innocentB == nil || innocentB.Poisoned || innocentB.CriticalAlertCount != 0 {
		t.Fatalf("allowlisted event shifted critical poison onto innocent workload: %+v", innocentB)
	}
	if victimB == nil || !victimB.Poisoned || victimB.CriticalAlertCount != 1 {
		t.Fatalf("victim workload missed critical custom rule poisoning after allowlist shift: %+v", victimB)
	}

	// 4. BeginHostBatch failure right after ResumePendingCommit succeeds must preserve dedup and prevent double-count.
	env.failStore.failUpsert.Store(true)
	busyEvt := baselineExec("resume-svc", "resume-app", "/usr/bin/resume-app", 1000, 960)
	busyEvt.ID = "rte_resume_list_busy"
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []models.RuntimeEvent{busyEvt}}, token, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)

	env.failStore.failUpsert.Store(false)
	env.failStore.failList.Store(true)
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", map[string]any{"events": []models.RuntimeEvent{busyEvt}}, token, nil)
	requireStatus(t, resp, http.StatusServiceUnavailable)

	env.failStore.failList.Store(false)
	outRetry := env.postRuntime(t, token, busyEvt)
	if outRetry.Accepted != 0 || outRetry.Duplicates != 1 {
		t.Fatalf("third retry after resumed pending commit + BeginHostBatch ErrBusy was not deduplicated: %+v", outRetry)
	}
	var resumeB *models.EBPFBaseline
	for _, b := range env.listBaselines(t, "host_id="+hostID) {
		if b.WorkloadKey == "container:container/resume-svc" {
			copied := b
			resumeB = &copied
			break
		}
	}
	if resumeB == nil || resumeB.ObservationCount != 1 {
		t.Fatalf("resume-svc double-counted after BeginHostBatch failure: %+v", resumeB)
	}
}

type failingEBPFBaselineStore struct {
	store.Store
	failUpsert atomic.Bool
	failList   atomic.Bool
	failAtCall atomic.Int32
	calls      atomic.Int32
}

func (f *failingEBPFBaselineStore) ListEBPFBaselines(ctx context.Context, workspaceID string, filter store.EBPFBaselineFilter) ([]models.EBPFBaseline, error) {
	if f.failList.Load() {
		return nil, store.ErrBusy
	}
	return f.Store.ListEBPFBaselines(ctx, workspaceID, filter)
}

func (f *failingEBPFBaselineStore) UpsertEBPFBaseline(ctx context.Context, b models.EBPFBaseline) (*models.EBPFBaseline, error) {
	n := f.calls.Add(1)
	if f.failUpsert.Load() {
		return nil, store.ErrBusy
	}
	if target := f.failAtCall.Load(); target > 0 && n == target {
		return nil, store.ErrBusy
	}
	return f.Store.UpsertEBPFBaseline(ctx, b)
}
