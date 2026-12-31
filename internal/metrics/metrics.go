package metrics

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const contentType = "text/plain; version=0.0.4; charset=utf-8"

func ValidateLoopbackAddr(addr string) error {
	return netutil.ValidateLoopbackAddr(addr)
}

type histogram struct {
	buckets [12]uint64
	count   uint64
	sum     float64
}

var histogramBounds = [11]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

func (h *histogram) observe(seconds float64) {
	h.count++
	h.sum += seconds
	for i, bound := range histogramBounds {
		if seconds <= bound {
			h.buckets[i+1]++
			return
		}
	}
	h.buckets[0]++
}

func (h *histogram) snapshot() ([12]uint64, uint64, float64) {
	return h.buckets, h.count, h.sum
}

var (
	snapshotOutcomes  = []string{"accepted", "rejected", "error", "deduplicated", "other"}
	analysisOutcomes  = []string{"completed", "failed", "retried", "stale", "other"}
	deliveryKinds     = []string{"alert", "wakeup", "audit", "other"}
	deliveryOutcomes  = []string{"delivered", "failed", "retried", "dead_letter", "suppressed", "other"}
	collectorNames    = []string{"host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim", "compliance", "packages", "tls", "container_packages", "stale_libraries", "loaded_libraries", "crypto_assets", "other"}
	collectorStatuses = []string{"complete", "partial", "unavailable", "unsupported", "skipped", "other"}
	caseStates        = []string{"open", "investigating", "change_proposed", "deployed", "verification_blocked", "verified", "closed", "accepted_risk", "other"}
	verificationOut   = []string{"passed", "failed", "unknown", "blocked", "other"}
	externalScanOut   = []string{"pass", "fail", "unknown", "error", "other"}
	reachabilityState = []string{"reachable", "not_observed", "unknown", "other"}
	overseerSignals   = []string{"stalled", "sustained_drops", "counter_reset", "other"}
)

func enumSet(values []string) map[string]struct{} {
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		m[v] = struct{}{}
	}
	return m
}

func coerce(value string, allowed map[string]struct{}) string {
	if _, ok := allowed[value]; ok {
		return value
	}
	return "other"
}

type labelPair struct {
	a, b string
}

type Registry struct {
	mu sync.RWMutex

	snapshots     map[string]uint64
	analysisJobs  map[string]uint64
	delivery      map[labelPair]uint64
	collector     map[labelPair]uint64
	caseStates    map[string]uint64
	verification  map[string]uint64
	externalScans map[string]uint64
	reachability  map[string]uint64
	overseer      map[string]uint64
	hist          histogram

	analysisQueue          int64
	deliveryQueue          map[string]int64
	overseerStalledHosts   int64
	overseerSustainedDrops int64

	allowedSnapshots     map[string]struct{}
	allowedAnalysis      map[string]struct{}
	allowedDeliveryKind  map[string]struct{}
	allowedDeliveryOut   map[string]struct{}
	allowedCollectors    map[string]struct{}
	allowedStatuses      map[string]struct{}
	allowedCases         map[string]struct{}
	allowedVerification  map[string]struct{}
	allowedExternalScans map[string]struct{}
	allowedReachability  map[string]struct{}
	allowedOverseer      map[string]struct{}
}

func NewRegistry() *Registry {
	r := &Registry{
		snapshots:            make(map[string]uint64),
		analysisJobs:         make(map[string]uint64),
		delivery:             make(map[labelPair]uint64),
		collector:            make(map[labelPair]uint64),
		caseStates:           make(map[string]uint64),
		verification:         make(map[string]uint64),
		externalScans:        make(map[string]uint64),
		reachability:         make(map[string]uint64),
		overseer:             make(map[string]uint64),
		deliveryQueue:        make(map[string]int64),
		allowedSnapshots:     enumSet(snapshotOutcomes),
		allowedAnalysis:      enumSet(analysisOutcomes),
		allowedDeliveryKind:  enumSet(deliveryKinds),
		allowedDeliveryOut:   enumSet(deliveryOutcomes),
		allowedCollectors:    enumSet(collectorNames),
		allowedStatuses:      enumSet(collectorStatuses),
		allowedCases:         enumSet(caseStates),
		allowedVerification:  enumSet(verificationOut),
		allowedExternalScans: enumSet(externalScanOut),
		allowedReachability:  enumSet(reachabilityState),
		allowedOverseer:      enumSet(overseerSignals),
	}
	for _, v := range snapshotOutcomes {
		r.snapshots[v] = 0
	}
	for _, v := range analysisOutcomes {
		r.analysisJobs[v] = 0
	}
	for _, k := range deliveryKinds {
		r.deliveryQueue[k] = 0
		for _, o := range deliveryOutcomes {
			r.delivery[labelPair{k, o}] = 0
		}
	}
	for _, c := range collectorNames {
		for _, s := range collectorStatuses {
			r.collector[labelPair{c, s}] = 0
		}
	}
	for _, v := range caseStates {
		r.caseStates[v] = 0
	}
	for _, v := range verificationOut {
		r.verification[v] = 0
	}
	for _, v := range externalScanOut {
		r.externalScans[v] = 0
	}
	for _, v := range reachabilityState {
		r.reachability[v] = 0
	}
	for _, v := range overseerSignals {
		r.overseer[v] = 0
	}
	return r
}

func (r *Registry) IncSnapshot(outcome string) {
	k := coerce(outcome, r.allowedSnapshots)
	r.mu.Lock()
	r.snapshots[k]++
	r.mu.Unlock()
}

func (r *Registry) ObserveSnapshotAnalysis(d time.Duration) {
	if d < 0 {
		d = 0
	}
	sec := d.Seconds()
	r.mu.Lock()
	r.hist.observe(sec)
	r.mu.Unlock()
}

func (r *Registry) SetAnalysisQueueDepth(n int) {
	if n < 0 {
		n = 0
	}
	atomic.StoreInt64(&r.analysisQueue, int64(n))
}

func (r *Registry) IncAnalysisJob(outcome string) {
	k := coerce(outcome, r.allowedAnalysis)
	r.mu.Lock()
	r.analysisJobs[k]++
	r.mu.Unlock()
}

func (r *Registry) IncDeliveryAttempt(kind, outcome string) {
	k := coerce(kind, r.allowedDeliveryKind)
	o := coerce(outcome, r.allowedDeliveryOut)
	r.mu.Lock()
	r.delivery[labelPair{k, o}]++
	r.mu.Unlock()
}

func (r *Registry) SetDeliveryQueueDepth(kind string, n int) {
	k := coerce(kind, r.allowedDeliveryKind)
	if n < 0 {
		n = 0
	}
	r.mu.Lock()
	r.deliveryQueue[k] = int64(n)
	r.mu.Unlock()
}

func (r *Registry) IncCollectorReport(collector, status string) {
	c := coerce(collector, r.allowedCollectors)
	s := coerce(status, r.allowedStatuses)
	r.mu.Lock()
	r.collector[labelPair{c, s}]++
	r.mu.Unlock()
}

func (r *Registry) IncCaseTransition(state string) {
	s := coerce(state, r.allowedCases)
	r.mu.Lock()
	r.caseStates[s]++
	r.mu.Unlock()
}

func (r *Registry) IncVerification(outcome string) {
	o := coerce(outcome, r.allowedVerification)
	r.mu.Lock()
	r.verification[o]++
	r.mu.Unlock()
}

func (r *Registry) IncExternalScan(outcome string) {
	o := coerce(outcome, r.allowedExternalScans)
	r.mu.Lock()
	r.externalScans[o]++
	r.mu.Unlock()
}

func (r *Registry) IncReachability(state string) {
	s := coerce(state, r.allowedReachability)
	r.mu.Lock()
	r.reachability[s]++
	r.mu.Unlock()
}

func (r *Registry) SetRuntimeOverseerHosts(stalled, sustainedDrops int) {
	if stalled < 0 {
		stalled = 0
	}
	if sustainedDrops < 0 {
		sustainedDrops = 0
	}
	atomic.StoreInt64(&r.overseerStalledHosts, int64(stalled))
	atomic.StoreInt64(&r.overseerSustainedDrops, int64(sustainedDrops))
}

func (r *Registry) IncRuntimeOverseerSignal(signal string) {
	s := coerce(signal, r.allowedOverseer)
	r.mu.Lock()
	r.overseer[s]++
	r.mu.Unlock()
}

func escapeLabel(v string) string {
	v = strings.ReplaceAll(v, "\\", "\\\\")
	v = strings.ReplaceAll(v, "\n", "\\n")
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

func formatFloat(v float64) string {
	if v == 0 {
		return "0"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func processRSSBytes() (int64, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	f, err := os.Open("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	var size, resident uint64
	if _, err := fmt.Fscan(bufio.NewReader(f), &size, &resident); err != nil || resident == 0 {
		return 0, false
	}
	return int64(resident) * int64(os.Getpagesize()), true
}

func (r *Registry) writeMetrics(w *bufio.Writer) {
	r.mu.RLock()
	snapshots := cloneMap(r.snapshots)
	analysisJobs := cloneMap(r.analysisJobs)
	delivery := clonePairMap(r.delivery)
	collector := clonePairMap(r.collector)
	cases := cloneMap(r.caseStates)
	verification := cloneMap(r.verification)
	externalScans := cloneMap(r.externalScans)
	reachability := cloneMap(r.reachability)
	overseer := cloneMap(r.overseer)
	buckets, histCount, histSum := r.hist.snapshot()
	deliveryQueue := make(map[string]int64, len(r.deliveryQueue))
	for k, v := range r.deliveryQueue {
		deliveryQueue[k] = v
	}
	r.mu.RUnlock()
	analysisQueue := atomic.LoadInt64(&r.analysisQueue)
	overseerStalled := atomic.LoadInt64(&r.overseerStalledHosts)
	overseerDrops := atomic.LoadInt64(&r.overseerSustainedDrops)

	writeHeader := func(name, help, typ string) {
		fmt.Fprintf(w, "# HELP %s %s\n", name, help)
		fmt.Fprintf(w, "# TYPE %s %s\n", name, typ)
	}

	writeHeader("vulnfrog_build_info", "Build information for Vulnfrog.", "gauge")
	fmt.Fprintf(w, "vulnfrog_build_info{version=\"%s\",go_version=\"%s\",fips=\"%t\"} 1\n",
		escapeLabel(version.Version), escapeLabel(runtime.Version()), version.IsFIPS())

	if rss, ok := processRSSBytes(); ok {
		writeHeader("vulnfrog_process_resident_memory_bytes", "Resident memory size in bytes.", "gauge")
		fmt.Fprintf(w, "vulnfrog_process_resident_memory_bytes %d\n", rss)
	}

	writeHeader("vulnfrog_snapshots_total", "Snapshot ingest outcomes.", "counter")
	for _, v := range snapshotOutcomes {
		fmt.Fprintf(w, "vulnfrog_snapshots_total{outcome=\"%s\"} %d\n", escapeLabel(v), snapshots[v])
	}

	writeHeader("vulnfrog_snapshot_analysis_seconds", "Snapshot analysis duration in seconds.", "histogram")
	var cumulative uint64
	for i, bound := range histogramBounds {
		cumulative += buckets[i+1]
		fmt.Fprintf(w, "vulnfrog_snapshot_analysis_seconds_bucket{le=\"%s\"} %d\n", formatFloat(bound), cumulative)
	}
	cumulative += buckets[0]
	fmt.Fprintf(w, "vulnfrog_snapshot_analysis_seconds_bucket{le=\"+Inf\"} %d\n", cumulative)
	fmt.Fprintf(w, "vulnfrog_snapshot_analysis_seconds_sum %s\n", formatFloat(histSum))
	fmt.Fprintf(w, "vulnfrog_snapshot_analysis_seconds_count %d\n", histCount)

	writeHeader("vulnfrog_analysis_queue_depth", "Queued snapshot analysis jobs.", "gauge")
	fmt.Fprintf(w, "vulnfrog_analysis_queue_depth %d\n", analysisQueue)

	writeHeader("vulnfrog_analysis_jobs_total", "Snapshot analysis job outcomes.", "counter")
	for _, v := range analysisOutcomes {
		fmt.Fprintf(w, "vulnfrog_analysis_jobs_total{outcome=\"%s\"} %d\n", escapeLabel(v), analysisJobs[v])
	}

	writeHeader("vulnfrog_delivery_attempts_total", "Outbox delivery attempts.", "counter")
	for _, k := range deliveryKinds {
		for _, o := range deliveryOutcomes {
			fmt.Fprintf(w, "vulnfrog_delivery_attempts_total{kind=\"%s\",outcome=\"%s\"} %d\n",
				escapeLabel(k), escapeLabel(o), delivery[labelPair{k, o}])
		}
	}

	writeHeader("vulnfrog_delivery_queue_depth", "Queued outbox deliveries by kind.", "gauge")
	for _, k := range deliveryKinds {
		fmt.Fprintf(w, "vulnfrog_delivery_queue_depth{kind=\"%s\"} %d\n", escapeLabel(k), deliveryQueue[k])
	}

	writeHeader("vulnfrog_collector_reports_total", "Agent collector report statuses.", "counter")
	for _, c := range collectorNames {
		for _, s := range collectorStatuses {
			fmt.Fprintf(w, "vulnfrog_collector_reports_total{collector=\"%s\",status=\"%s\"} %d\n",
				escapeLabel(c), escapeLabel(s), collector[labelPair{c, s}])
		}
	}

	writeHeader("vulnfrog_case_transitions_total", "Case lifecycle transitions.", "counter")
	for _, v := range caseStates {
		fmt.Fprintf(w, "vulnfrog_case_transitions_total{state=\"%s\"} %d\n", escapeLabel(v), cases[v])
	}

	writeHeader("vulnfrog_verification_total", "Verification run outcomes.", "counter")
	for _, v := range verificationOut {
		fmt.Fprintf(w, "vulnfrog_verification_total{outcome=\"%s\"} %d\n", escapeLabel(v), verification[v])
	}

	writeHeader("vulnfrog_external_scans_total", "External scanner ingest outcomes.", "counter")
	for _, v := range externalScanOut {
		fmt.Fprintf(w, "vulnfrog_external_scans_total{outcome=\"%s\"} %d\n", escapeLabel(v), externalScans[v])
	}

	writeHeader("vulnfrog_reachability_total", "Reachability verdict states.", "counter")
	for _, v := range reachabilityState {
		fmt.Fprintf(w, "vulnfrog_reachability_total{state=\"%s\"} %d\n", escapeLabel(v), reachability[v])
	}

	writeHeader("vulnfrog_runtime_overseer_stalled_hosts", "Hosts with stalled runtime sensors.", "gauge")
	fmt.Fprintf(w, "vulnfrog_runtime_overseer_stalled_hosts %d\n", overseerStalled)

	writeHeader("vulnfrog_runtime_overseer_sustained_drop_hosts", "Hosts with sustained runtime telemetry drops.", "gauge")
	fmt.Fprintf(w, "vulnfrog_runtime_overseer_sustained_drop_hosts %d\n", overseerDrops)

	writeHeader("vulnfrog_runtime_overseer_events_total", "Runtime overseer lifecycle signals.", "counter")
	for _, v := range overseerSignals {
		fmt.Fprintf(w, "vulnfrog_runtime_overseer_events_total{signal=\"%s\"} %d\n", escapeLabel(v), overseer[v])
	}
}

func cloneMap(in map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func clonePairMap(in map[labelPair]uint64) map[labelPair]uint64 {
	out := make(map[labelPair]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (r *Registry) Write(w *bufio.Writer) error {
	r.writeMetrics(w)
	return w.Flush()
}

func (r *Registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", contentType)
	if req.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	bw := bufio.NewWriter(w)
	if err := r.Write(bw); err != nil {
		return
	}
}

func NewHandler(reg *Registry) http.Handler {
	if reg == nil {
		reg = NewRegistry()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", reg.ServeHTTP)
	return mux
}

func NewServer(listenAddr string, reg *Registry) (*http.Server, error) {
	if err := ValidateLoopbackAddr(listenAddr); err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:              listenAddr,
		Handler:           NewHandler(reg),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}, nil
}
