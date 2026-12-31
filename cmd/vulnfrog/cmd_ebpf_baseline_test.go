package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type ebpfBaselineRecordedRequest struct {
	Method      string
	Path        string
	EscapedPath string
	Query       url.Values
	Body        []byte
	Auth        string
}

type ebpfBaselineRecorder struct {
	mu   sync.Mutex
	reqs []ebpfBaselineRecordedRequest
}

func (r *ebpfBaselineRecorder) record(req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.reqs = append(r.reqs, ebpfBaselineRecordedRequest{
		Method:      req.Method,
		Path:        req.URL.Path,
		EscapedPath: req.URL.EscapedPath(),
		Query:       req.URL.Query(),
		Body:        body,
		Auth:        req.Header.Get("Authorization"),
	})
	r.mu.Unlock()
}

func (r *ebpfBaselineRecorder) reset() {
	r.mu.Lock()
	r.reqs = nil
	r.mu.Unlock()
}

func (r *ebpfBaselineRecorder) all() []ebpfBaselineRecordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ebpfBaselineRecordedRequest{}, r.reqs...)
}

func (r *ebpfBaselineRecorder) last(t *testing.T) ebpfBaselineRecordedRequest {
	t.Helper()
	reqs := r.all()
	if len(reqs) == 0 {
		t.Fatal("no HTTP request recorded")
	}
	return reqs[len(reqs)-1]
}

func ebpfBaselineWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestRuntimeBaselinesCLI(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	promotedAt := now.Add(-time.Hour)
	activeSummary := models.EBPFBaseline{
		ID:                 "bl_active",
		WorkspaceID:        "ws_1",
		HostID:             "hst_1",
		WorkloadKey:        "workload:nginx",
		ContainerScope:     "container:web",
		Status:             models.EBPFBaselineStatusActive,
		ObservationCount:   77,
		CriticalAlertCount: 0,
		Processes: []models.EBPFBaselineProcessEntry{
			{Comm: "nginx", ExePath: "/usr/sbin/nginx", ParentComm: "systemd", ContainerScope: "container:web", Count: 5},
		},
		Egress: []models.EBPFBaselineEgressEntry{
			{Comm: "nginx", DstPort: 443, Proto: "tcp", DstScope: "public", Count: 9},
		},
		FirstObservedAt: now.Add(-24 * time.Hour),
		LastObservedAt:  now,
		PromotedAt:      &promotedAt,
		PromotedBy:      "analyst",
	}
	learningBaseline := models.EBPFBaseline{
		ID:                 "bl_learning",
		WorkspaceID:        "ws_1",
		HostID:             "hst_2",
		WorkloadKey:        "workload:api",
		ContainerScope:     "container:api",
		Status:             models.EBPFBaselineStatusLearning,
		ObservationCount:   12,
		CriticalAlertCount: 1,
		Poisoned:           true,
		PoisonedReason:     "critical alert observed",
		FirstObservedAt:    now.Add(-2 * time.Hour),
		LastObservedAt:     now,
	}
	detailBaseline := models.EBPFBaseline{
		ID:                 "bl_detail",
		WorkspaceID:        "ws_1",
		HostID:             "hst_1",
		WorkloadKey:        "workload:nginx",
		ContainerScope:     "container:web",
		Status:             models.EBPFBaselineStatusActive,
		ObservationCount:   123,
		CriticalAlertCount: 2,
		Processes: []models.EBPFBaselineProcessEntry{
			{Comm: "nginx", ExePath: "/usr/sbin/nginx", ParentComm: "systemd", UID: 0, ContainerScope: "container:web", Count: 42},
		},
		Egress: []models.EBPFBaselineEgressEntry{
			{Comm: "nginx", DstPort: 443, Proto: "tcp", DstScope: "public", Count: 17},
		},
		FirstObservedAt: now.Add(-24 * time.Hour),
		LastObservedAt:  now,
		PromotedAt:      &promotedAt,
		PromotedBy:      "analyst",
	}

	rec := &ebpfBaselineRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/hosts":
			ebpfBaselineWriteJSON(w, map[string]any{
				"hosts": []models.Host{{ID: "hst_1", Hostname: "web-01"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/ebpf/baselines":
			ebpfBaselineWriteJSON(w, map[string]any{
				"baselines": []models.EBPFBaseline{activeSummary, learningBaseline},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/ebpf/baselines/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/ebpf/baselines/")
			if id == "bl_missing" {
				w.WriteHeader(http.StatusNotFound)
				ebpfBaselineWriteJSON(w, map[string]any{"error": "not_found", "error_description": "baseline not found"})
				return
			}
			b := detailBaseline
			b.ID = id
			ebpfBaselineWriteJSON(w, map[string]any{"baseline": b})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/ebpf/baselines/") && strings.HasSuffix(r.URL.Path, "/promote"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/ebpf/baselines/"), "/promote")
			if strings.HasPrefix(id, "bl_poisoned") {
				w.WriteHeader(http.StatusConflict)
				ebpfBaselineWriteJSON(w, map[string]any{"error": "baseline_not_promotable", "error_description": "baseline is poisoned"})
				return
			}
			b := activeSummary
			b.ID = id
			b.Status = models.EBPFBaselineStatusActive
			ebpfBaselineWriteJSON(w, map[string]any{"baseline": b})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/ebpf/baselines/") && strings.HasSuffix(r.URL.Path, "/freeze"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/ebpf/baselines/"), "/freeze")
			b := activeSummary
			b.ID = id
			b.Status = models.EBPFBaselineStatusFrozen
			frozenAt := now
			b.FrozenAt = &frozenAt
			ebpfBaselineWriteJSON(w, map[string]any{"baseline": b})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/ebpf/baselines/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/ebpf/baselines/")
			ebpfBaselineWriteJSON(w, map[string]any{"ok": true, "deleted": id})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}
	run := func(args ...string) (int, string, string) {
		full := append(append([]string{}, args...), base...)
		return h.run(full...)
	}
	runOK := func(args ...string) string {
		t.Helper()
		code, out, errOut := run(args...)
		if code != 0 {
			t.Fatalf("args %v exit code = %d, stderr: %s", args, code, errOut)
		}
		return out
	}

	t.Run("usage and help", func(t *testing.T) {
		h := newCLI(t)
		for _, tc := range []struct {
			args []string
			code int
			text string
		}{
			{[]string{"runtime", "baselines"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "bogus"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "list", "--status", "nope"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "list", "--limit", "0"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "list", "--limit", "501"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "show"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "show", ""}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "promote"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "freeze"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "delete"}, 2, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "-h"}, 0, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "--help"}, 0, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "help"}, 0, runtimeBaselinesUsage},
			{[]string{"runtime", "baselines", "list", "--help"}, 0, runtimeBaselinesUsage},
		} {
			code, out, errOut := h.run(tc.args...)
			if code != tc.code {
				t.Fatalf("args %v exit code = %d, want %d (stdout: %s stderr: %s)", tc.args, code, tc.code, out, errOut)
			}
			combined := out + errOut
			if !strings.Contains(combined, tc.text) {
				t.Fatalf("args %v output missing %q\n--- output ---\n%s", tc.args, tc.text, combined)
			}
		}
		if len(rec.all()) != 0 {
			t.Fatalf("usage validation issued requests: %+v", rec.all())
		}
	})

	t.Run("list table with host status and limit", func(t *testing.T) {
		rec.reset()
		out := runOK("runtime", "baselines", "list", "--host", "web-01", "--status", "active", "--limit", "25")
		for _, want := range []string{"ID", "HOST", "WORKLOAD", "SCOPE", "STATUS", "OBS", "PROCS", "EGRESS", "POISONED", "bl_active", "hst_1", "workload:nginx", "active", "yes"} {
			requireContains(t, out, want)
		}
		reqs := rec.all()
		if len(reqs) != 2 {
			t.Fatalf("request count = %d, want 2: %+v", len(reqs), reqs)
		}
		listReq := reqs[1]
		if listReq.Method != http.MethodGet || listReq.Path != "/api/v1/ebpf/baselines" || listReq.Auth != "Bearer test-key" {
			t.Fatalf("list request = %+v", listReq)
		}
		if got := listReq.Query.Get("host_id"); got != "hst_1" {
			t.Fatalf("host_id query = %q, want hst_1", got)
		}
		if got := listReq.Query.Get("status"); got != "active" {
			t.Fatalf("status query = %q, want active", got)
		}
		if got := listReq.Query.Get("limit"); got != "25" {
			t.Fatalf("limit query = %q, want 25", got)
		}
	})

	t.Run("list json flag placement and default limit", func(t *testing.T) {
		for _, args := range [][]string{
			{"--json", "runtime", "baselines", "list"},
			{"runtime", "baselines", "--json", "list"},
			{"runtime", "baselines", "list", "--json"},
		} {
			rec.reset()
			out := runOK(args...)
			requireValidJSON(t, out)
			var payload struct {
				Baselines []models.EBPFBaseline `json:"baselines"`
			}
			if err := json.Unmarshal([]byte(out), &payload); err != nil {
				t.Fatalf("decode list json: %v", err)
			}
			if len(payload.Baselines) != 2 || payload.Baselines[0].ID != "bl_active" || payload.Baselines[1].ID != "bl_learning" {
				t.Fatalf("baselines = %+v", payload.Baselines)
			}
			listReq := rec.last(t)
			if got := listReq.Query.Get("limit"); got != "100" {
				t.Fatalf("default limit query = %q, want 100", got)
			}
			if listReq.Query.Get("host_id") != "" || listReq.Query.Get("status") != "" {
				t.Fatalf("unexpected filters in query: %v", listReq.Query)
			}
		}
	})

	t.Run("show table and json", func(t *testing.T) {
		rec.reset()
		out := runOK("runtime", "baselines", "show", "bl_detail")
		for _, want := range []string{
			"ID: bl_detail",
			"Host: hst_1",
			"Workload: workload:nginx",
			"Scope: container:web",
			"Status: active",
			"Observations: 123",
			"Critical Alerts: 2",
			"Poisoned: no",
			"First Observed: ",
			"Last Observed: ",
			"Promoted: ",
			"Promoted By: analyst",
			"Frozen: -",
			"Frozen By: -",
			"Processes:",
			"nginx",
			"/usr/sbin/nginx",
			"systemd",
			"Egress:",
			"tcp",
			"443",
			"public",
		} {
			requireContains(t, out, want)
		}
		req := rec.last(t)
		if req.Method != http.MethodGet || req.Path != "/api/v1/ebpf/baselines/bl_detail" {
			t.Fatalf("show request = %+v", req)
		}

		rec.reset()
		out = runOK("runtime", "baselines", "show", "bl_detail", "--json")
		requireValidJSON(t, out)
		var payload struct {
			Baseline models.EBPFBaseline `json:"baseline"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("decode show json: %v", err)
		}
		if payload.Baseline.ID != "bl_detail" || len(payload.Baseline.Processes) != 1 || len(payload.Baseline.Egress) != 1 {
			t.Fatalf("show baseline = %+v", payload.Baseline)
		}
	})

	t.Run("path escaping", func(t *testing.T) {
		rec.reset()
		out := runOK("runtime", "baselines", "show", "bl/with space", "--json")
		requireValidJSON(t, out)
		req := rec.last(t)
		wantPath := "/api/v1/ebpf/baselines/bl%2Fwith%20space"
		if req.EscapedPath != wantPath {
			t.Fatalf("show escaped path = %q, want %q", req.EscapedPath, wantPath)
		}

		rec.reset()
		out = runOK("runtime", "baselines", "delete", "bl/with space", "--json")
		requireValidJSON(t, out)
		req = rec.last(t)
		if req.Method != http.MethodDelete || req.EscapedPath != wantPath {
			t.Fatalf("delete request = %+v", req)
		}
		var deleted map[string]any
		if err := json.Unmarshal([]byte(out), &deleted); err != nil {
			t.Fatalf("decode delete json: %v", err)
		}
		if deleted["ok"] != true || deleted["deleted"] != "bl/with space" {
			t.Fatalf("delete json = %v", deleted)
		}
	})

	t.Run("promote", func(t *testing.T) {
		rec.reset()
		out := runOK("runtime", "baselines", "promote", "bl_active")
		requireContains(t, out, "Promoted baseline bl_active")
		requireContains(t, out, "workload:nginx")
		requireContains(t, out, "status active")
		req := rec.last(t)
		if req.Method != http.MethodPost || req.Path != "/api/v1/ebpf/baselines/bl_active/promote" {
			t.Fatalf("promote request = %+v", req)
		}
		if len(req.Body) != 0 {
			t.Fatalf("promote body = %q, want empty", string(req.Body))
		}

		rec.reset()
		out = runOK("runtime", "baselines", "promote", "bl_active", "--json")
		requireValidJSON(t, out)
		var payload struct {
			Baseline models.EBPFBaseline `json:"baseline"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("decode promote json: %v", err)
		}
		if payload.Baseline.ID != "bl_active" || payload.Baseline.Status != models.EBPFBaselineStatusActive {
			t.Fatalf("promote baseline = %+v", payload.Baseline)
		}
	})

	t.Run("promote conflict", func(t *testing.T) {
		rec.reset()
		code, out, errOut := run("runtime", "baselines", "promote", "bl_poisoned")
		if code != 1 {
			t.Fatalf("promote conflict exit code = %d, want 1 (stdout: %s stderr: %s)", code, out, errOut)
		}
		if strings.TrimSpace(out) != "" {
			t.Fatalf("promote conflict stdout = %q, want empty", out)
		}
		requireContains(t, errOut, "HTTP 409")
		requireContains(t, errOut, "baseline is poisoned")
	})

	t.Run("freeze", func(t *testing.T) {
		rec.reset()
		out := runOK("runtime", "baselines", "freeze", "bl_active")
		requireContains(t, out, "Frozen baseline bl_active")
		requireContains(t, out, "status frozen")
		req := rec.last(t)
		if req.Method != http.MethodPost || req.Path != "/api/v1/ebpf/baselines/bl_active/freeze" {
			t.Fatalf("freeze request = %+v", req)
		}
		if len(req.Body) != 0 {
			t.Fatalf("freeze body = %q, want empty", string(req.Body))
		}

		rec.reset()
		out = runOK("runtime", "baselines", "freeze", "bl_active", "--json")
		requireValidJSON(t, out)
		var payload struct {
			Baseline models.EBPFBaseline `json:"baseline"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("decode freeze json: %v", err)
		}
		if payload.Baseline.ID != "bl_active" || payload.Baseline.Status != models.EBPFBaselineStatusFrozen {
			t.Fatalf("freeze baseline = %+v", payload.Baseline)
		}
	})

	t.Run("delete", func(t *testing.T) {
		rec.reset()
		out := runOK("runtime", "baselines", "delete", "bl_active")
		requireContains(t, out, "Deleted baseline bl_active")
		req := rec.last(t)
		if req.Method != http.MethodDelete || req.Path != "/api/v1/ebpf/baselines/bl_active" {
			t.Fatalf("delete request = %+v", req)
		}

		rec.reset()
		out = runOK("runtime", "baselines", "delete", "bl_active", "--json")
		requireValidJSON(t, out)
		var payload struct {
			OK      bool   `json:"ok"`
			Deleted string `json:"deleted"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("decode delete json: %v", err)
		}
		if !payload.OK || payload.Deleted != "bl_active" {
			t.Fatalf("delete json = %+v", payload)
		}
	})

	t.Run("show API error", func(t *testing.T) {
		rec.reset()
		code, out, errOut := run("runtime", "baselines", "show", "bl_missing")
		if code != 1 {
			t.Fatalf("show missing exit code = %d, want 1 (stdout: %s stderr: %s)", code, out, errOut)
		}
		requireContains(t, errOut, "HTTP 404")
		requireContains(t, errOut, "baseline not found")
	})
}

func TestRuntimeLegacyRouting(t *testing.T) {
	rec := &ebpfBaselineRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch r.URL.Path {
		case "/api/v1/runtime/summary":
			ebpfBaselineWriteJSON(w, models.RuntimeSummaryResponse{TotalHosts: 1, ActiveSensors: 1, LogDriver: "sqlite"})
		case "/api/v1/runtime/events":
			ebpfBaselineWriteJSON(w, models.RuntimeEventsResponse{Total: 0})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := newCLI(t)
	out := func(args ...string) string {
		t.Helper()
		full := append(append([]string{}, args...), "--url", srv.URL, "--key", "test-key")
		code, out, errOut := h.run(full...)
		if code != 0 {
			t.Fatalf("args %v exit code = %d, stderr: %s", args, code, errOut)
		}
		return out
	}

	table := out("runtime")
	requireContains(t, table, "Active Sensors: 1/1")
	jsonOut := out("runtime", "--json")
	requireValidJSON(t, jsonOut)
	requireContains(t, jsonOut, `"summary"`)
	requireContains(t, jsonOut, `"events"`)

	var sawSummary, sawEvents bool
	for _, req := range rec.all() {
		if strings.Contains(req.Path, "/baselines") {
			t.Fatalf("legacy runtime hit baselines path: %+v", req)
		}
		switch req.Path {
		case "/api/v1/runtime/summary":
			sawSummary = true
		case "/api/v1/runtime/events":
			sawEvents = true
		}
	}
	if !sawSummary || !sawEvents {
		t.Fatalf("legacy runtime requests missing endpoints: summary=%t events=%t", sawSummary, sawEvents)
	}
}
