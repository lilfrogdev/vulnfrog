package metrics

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateLoopbackAddr(t *testing.T) {
	valid := []string{
		"127.0.0.1:9091",
		"[::1]:9091",
		"127.0.0.1:1",
		"[::1]:65535",
	}
	for _, addr := range valid {
		if err := ValidateLoopbackAddr(addr); err != nil {
			t.Errorf("ValidateLoopbackAddr(%q) = %v, want nil", addr, err)
		}
	}

	invalid := []string{
		"",
		":9091",
		"0.0.0.0:9091",
		"[::]:9091",
		"localhost:9091",
		"10.0.0.1:9091",
		"192.168.1.1:9091",
		"8.8.8.8:9091",
		"[fe80::1%eth0]:9091",
		"[::ffff:127.0.0.1]:9091",
		"127.0.0.2:9091",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:-1",
		"127.0.0.1:abc",
		"127.0.0.1:+80",
		"127.0.0.1",
		"http://127.0.0.1:9091",
	}
	for _, addr := range invalid {
		if err := ValidateLoopbackAddr(addr); err == nil {
			t.Errorf("ValidateLoopbackAddr(%q) = nil, want error", addr)
		}
	}
}

func TestPrometheusExpositionFormat(t *testing.T) {
	reg := NewRegistry()
	reg.IncSnapshot("accepted")
	reg.ObserveSnapshotAnalysis(10 * time.Millisecond)
	reg.SetAnalysisQueueDepth(3)
	reg.IncAnalysisJob("completed")
	reg.IncDeliveryAttempt("alert", "delivered")
	reg.SetDeliveryQueueDepth("wakeup", 2)
	reg.IncCollectorReport("packages", "complete")
	reg.IncCaseTransition("verified")
	reg.IncVerification("passed")
	reg.IncExternalScan("pass")
	reg.IncReachability("reachable")
	reg.SetRuntimeOverseerHosts(2, 3)
	reg.IncRuntimeOverseerSignal("stalled")
	reg.IncRuntimeOverseerSignal("sustained_drops")
	reg.IncRuntimeOverseerSignal("counter_reset")

	rec := httptest.NewRecorder()
	NewHandler(reg).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	res := rec.Result()
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	if got := res.Header.Get("Content-Type"); got != contentType {
		t.Fatalf("Content-Type = %q, want %q", got, contentType)
	}
	bodyBytes, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(bodyBytes)

	requiredFamilies := []string{
		"vulnfrog_build_info",
		"vulnfrog_snapshots_total",
		"vulnfrog_snapshot_analysis_seconds",
		"vulnfrog_analysis_queue_depth",
		"vulnfrog_analysis_jobs_total",
		"vulnfrog_delivery_attempts_total",
		"vulnfrog_delivery_queue_depth",
		"vulnfrog_collector_reports_total",
		"vulnfrog_case_transitions_total",
		"vulnfrog_verification_total",
		"vulnfrog_external_scans_total",
		"vulnfrog_reachability_total",
		"vulnfrog_runtime_overseer_stalled_hosts",
		"vulnfrog_runtime_overseer_sustained_drop_hosts",
		"vulnfrog_runtime_overseer_events_total",
	}
	for _, family := range requiredFamilies {
		if !strings.Contains(body, "# HELP "+family+" ") || !strings.Contains(body, "# TYPE "+family+" ") {
			t.Errorf("missing HELP/TYPE for %s", family)
		}
	}
	if rss, ok := processRSSBytes(); ok {
		if !strings.Contains(body, "vulnfrog_process_resident_memory_bytes ") || rss <= 0 {
			t.Errorf("expected resident memory metric with positive value, got rss=%d ok=%v", rss, ok)
		}
	} else if strings.Contains(body, "vulnfrog_process_resident_memory_bytes") {
		t.Error("resident memory metric emitted when OS RSS is unavailable")
	}

	sample := regexp.MustCompile(`^[a-z_][a-z0-9_]*(\{[a-z_]+="[^"]*"(,[a-z_]+="[^"]*")*\})? -?[0-9]+(\.[0-9]+)?(e[+-]?[0-9]+)?$`)
	scanners := bufio.NewScanner(strings.NewReader(body))
	for scanners.Scan() {
		line := scanners.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !sample.MatchString(line) {
			t.Errorf("malformed sample line: %q", line)
		}
	}
	if err := scanners.Err(); err != nil {
		t.Fatal(err)
	}

	checks := []string{
		`vulnfrog_snapshots_total{outcome="accepted"} 1`,
		`vulnfrog_analysis_queue_depth 3`,
		`vulnfrog_analysis_jobs_total{outcome="completed"} 1`,
		`vulnfrog_delivery_attempts_total{kind="alert",outcome="delivered"} 1`,
		`vulnfrog_delivery_queue_depth{kind="wakeup"} 2`,
		`vulnfrog_collector_reports_total{collector="packages",status="complete"} 1`,
		`vulnfrog_case_transitions_total{state="verified"} 1`,
		`vulnfrog_verification_total{outcome="passed"} 1`,
		`vulnfrog_external_scans_total{outcome="pass"} 1`,
		`vulnfrog_reachability_total{state="reachable"} 1`,
		`vulnfrog_runtime_overseer_stalled_hosts 2`,
		`vulnfrog_runtime_overseer_sustained_drop_hosts 3`,
		`vulnfrog_runtime_overseer_events_total{signal="stalled"} 1`,
		`vulnfrog_runtime_overseer_events_total{signal="sustained_drops"} 1`,
		`vulnfrog_runtime_overseer_events_total{signal="counter_reset"} 1`,
		`vulnfrog_runtime_overseer_events_total{signal="other"} 0`,
		`vulnfrog_build_info{version="`,
		`,fips="`,
	}
	for _, want := range checks {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

func TestCaseLifecycleStatesNotCollapsed(t *testing.T) {
	reg := NewRegistry()
	states := []string{"open", "investigating", "change_proposed", "deployed", "verification_blocked", "verified", "closed", "accepted_risk"}
	for _, s := range states {
		reg.IncCaseTransition(s)
	}
	reg.IncCaseTransition("bogus_state")
	var b strings.Builder
	w := bufio.NewWriter(&b)
	if err := reg.Write(w); err != nil {
		t.Fatal(err)
	}
	body := b.String()
	for _, s := range states {
		want := `vulnfrog_case_transitions_total{state="` + s + `"} 1`
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
	if !strings.Contains(body, `vulnfrog_case_transitions_total{state="other"} 1`) {
		t.Error("unknown case state was not coerced to other")
	}
	if _, ok := processRSSBytes(); ok != (runtime.GOOS == "linux") {
		t.Errorf("processRSSBytes ok = %v on %s", ok, runtime.GOOS)
	}
}

func TestHistogramBucketsMonotonic(t *testing.T) {
	reg := NewRegistry()
	observations := []time.Duration{
		2 * time.Millisecond,
		7 * time.Millisecond,
		30 * time.Millisecond,
		300 * time.Millisecond,
		2 * time.Second,
		20 * time.Second,
	}
	for _, d := range observations {
		reg.ObserveSnapshotAnalysis(d)
	}
	var b strings.Builder
	w := bufio.NewWriter(&b)
	if err := reg.Write(w); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(b.String(), "\n")
	var prev uint64
	var sawInf bool
	bucketRe := regexp.MustCompile(`^vulnfrog_snapshot_analysis_seconds_bucket\{le="([^"]+)"\} (\d+)$`)
	for _, line := range lines {
		m := bucketRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		got, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil {
			t.Fatalf("parse bucket %q: %v", line, err)
		}
		if got < prev {
			t.Fatalf("bucket le=%s = %d fell below previous %d", m[1], got, prev)
		}
		prev = got
		if m[1] == "+Inf" {
			sawInf = true
			if got != uint64(len(observations)) {
				t.Fatalf("+Inf bucket = %d, want %d", got, len(observations))
			}
		}
	}
	if !sawInf {
		t.Fatal("missing +Inf bucket")
	}
	if !strings.Contains(b.String(), "vulnfrog_snapshot_analysis_seconds_count 6\n") {
		t.Fatal("histogram count should be 6")
	}
	if !strings.Contains(b.String(), "vulnfrog_snapshot_analysis_seconds_sum ") {
		t.Fatal("histogram sum missing")
	}
}

func TestLabelCardinalityCoercion(t *testing.T) {
	reg := NewRegistry()
	reg.IncSnapshot("host-12345")
	reg.IncSnapshot("accepted")
	reg.IncAnalysisJob("CVE-2026-0001")
	reg.IncDeliveryAttempt("slack", "delivered")
	reg.IncDeliveryAttempt("alert", "rate_limited")
	reg.SetDeliveryQueueDepth("/etc/passwd", 9)
	reg.IncCollectorReport("secret_collector", "complete")
	reg.IncCollectorReport("packages", "partial-ish")
	reg.IncCaseTransition("workspace_42")
	reg.IncVerification("passed\x00")
	reg.IncExternalScan("trivy-123")
	reg.IncReachability("reachable")
	reg.IncRuntimeOverseerSignal("secret_signal")
	reg.SetRuntimeOverseerHosts(-3, -4)

	var b strings.Builder
	w := bufio.NewWriter(&b)
	if err := reg.Write(w); err != nil {
		t.Fatal(err)
	}
	body := b.String()
	for _, leaked := range []string{"host-12345", "CVE-2026-0001", "slack", "rate_limited", "/etc/passwd", "secret_collector", "partial-ish", "workspace_42", "trivy-123", "secret_signal"} {
		if strings.Contains(body, leaked) {
			t.Errorf("unbounded label value %q leaked into metrics output", leaked)
		}
	}
	checks := []string{
		`vulnfrog_snapshots_total{outcome="other"} 1`,
		`vulnfrog_analysis_jobs_total{outcome="other"} 1`,
		`vulnfrog_delivery_attempts_total{kind="other",outcome="delivered"} 1`,
		`vulnfrog_delivery_attempts_total{kind="alert",outcome="other"} 1`,
		`vulnfrog_delivery_queue_depth{kind="other"} 9`,
		`vulnfrog_collector_reports_total{collector="other",status="complete"} 1`,
		`vulnfrog_collector_reports_total{collector="packages",status="other"} 1`,
		`vulnfrog_case_transitions_total{state="other"} 1`,
		`vulnfrog_verification_total{outcome="other"} 1`,
		`vulnfrog_external_scans_total{outcome="other"} 1`,
		`vulnfrog_runtime_overseer_events_total{signal="other"} 1`,
		`vulnfrog_runtime_overseer_stalled_hosts 0`,
		`vulnfrog_runtime_overseer_sustained_drop_hosts 0`,
	}
	for _, want := range checks {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

func TestHandlerRoutesAndMethods(t *testing.T) {
	h := NewHandler(NewRegistry())

	cases := []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/metrics", http.StatusOK},
		{http.MethodHead, "/metrics", http.StatusOK},
		{http.MethodPost, "/metrics", http.StatusMethodNotAllowed},
		{http.MethodPut, "/metrics", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/metrics", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/health", http.StatusNotFound},
		{http.MethodGet, "/debug/pprof/", http.StatusNotFound},
		{http.MethodGet, "/metrics/extra", http.StatusNotFound},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") == "" {
			t.Errorf("%s %s missing Allow header", tc.method, tc.path)
		}
	}
}

func TestNewServerLoopbackAndTimeouts(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:9091", "[::]:9091", "localhost:9091", ":9091", "10.1.2.3:9091"} {
		if srv, err := NewServer(addr, NewRegistry()); err == nil || srv != nil {
			t.Errorf("NewServer(%q) = (%v, %v), want rejection", addr, srv, err)
		}
	}
	srv, err := NewServer("127.0.0.1:9091", NewRegistry())
	if err != nil {
		t.Fatalf("NewServer(loopback) error: %v", err)
	}
	if srv.Addr != "127.0.0.1:9091" {
		t.Errorf("Addr = %q", srv.Addr)
	}
	if srv.ReadHeaderTimeout != 3*time.Second || srv.ReadTimeout != 5*time.Second || srv.WriteTimeout != 5*time.Second || srv.IdleTimeout != 30*time.Second {
		t.Errorf("unexpected timeouts: header=%s read=%s write=%s idle=%s", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
	if srv.Handler == nil {
		t.Error("Handler is nil")
	}
}

func TestRegistryConcurrentUpdates(t *testing.T) {
	reg := NewRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				reg.IncSnapshot("accepted")
				reg.ObserveSnapshotAnalysis(time.Millisecond)
				reg.IncDeliveryAttempt("audit", "retried")
				reg.SetDeliveryQueueDepth("audit", j)
			}
		}()
	}
	wg.Wait()
	var b strings.Builder
	w := bufio.NewWriter(&b)
	if err := reg.Write(w); err != nil {
		t.Fatal(err)
	}
	body := b.String()
	if !strings.Contains(body, `vulnfrog_snapshots_total{outcome="accepted"} 800`) {
		t.Error("lost concurrent snapshot increments")
	}
	if !strings.Contains(body, `vulnfrog_delivery_attempts_total{kind="audit",outcome="retried"} 800`) {
		t.Error("lost concurrent delivery increments")
	}
	if !strings.Contains(body, "vulnfrog_snapshot_analysis_seconds_count 800") {
		t.Error("lost concurrent histogram observations")
	}
}
